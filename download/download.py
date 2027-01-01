import glob
import json
import logging
import os
import shutil
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import boto3
import duckdb
from boto3.s3.transfer import TransferConfig
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

TEMP_PREFIX = "ioc-download-"
FEEDS = ("full", "quarterlyupdate", "quarterlyremove", "malware", "dailyupdate", "dailyremove")
DAILY_FEEDS = ("dailyupdate", "dailyremove")
MANIFEST_KEY = "daily/manifest.json"
BATCH_BYTES = 128 * 1024 * 1024
RESERVE_BYTES = 256 * 1024 * 1024
TRANSFER_CONFIG = TransferConfig(
    multipart_threshold=64 * 1024 * 1024,
    multipart_chunksize=64 * 1024 * 1024,
    max_concurrency=2,
)


def check_time(context):
    if context is not None and context.get_remaining_time_in_millis() <= 30000:
        raise TimeoutError("Download stopped with less than 30 seconds remaining")


def check_space(directory, required=RESERVE_BYTES):
    free = shutil.disk_usage(directory).free
    if free < required:
        raise OSError(f"Insufficient temporary storage: {free} bytes free, {required} needed")


def download_feed(path, key, context, feed):
    check_time(context)
    url = f"https://domains-monitor.com/api/v1/{urllib.parse.quote(key, safe='')}/get/{feed}/list/zip/"
    request = urllib.request.Request(url, headers={"User-Agent": "ioc-download"})
    size = 0
    try:
        with urllib.request.urlopen(request, timeout=30) as response, open(path, "wb") as output:
            expected = response.headers.get("Content-Length")
            while True:
                check_time(context)
                chunk = response.read(8 * 1024 * 1024)
                if not chunk:
                    break
                check_space(os.path.dirname(path), len(chunk) + RESERVE_BYTES)
                output.write(chunk)
                size += len(chunk)
            if expected is not None and size != int(expected):
                raise ValueError(f"Incomplete {feed} domain download")
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"Domain download HTTP status {error.code}") from None
    except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
        raise RuntimeError(f"Domain download failed ({type(error).__name__})") from None
    if not zipfile.is_zipfile(path):
        raise ValueError("Domain download did not return a ZIP archive")
    if not size:
        raise ValueError(f"Empty {feed} domain download")
    return size


def cached_feed(s3, path, context, feed):
    check_time(context)
    day = datetime.now(ZoneInfo("Europe/Berlin")).date().isoformat()
    archive_key = f"downloads/{day}-{feed}.zip"
    bucket = os.environ["BUCKET"]
    try:
        metadata = s3.head_object(Bucket=bucket, Key=archive_key)
    except ClientError as error:
        if error.response["ResponseMetadata"]["HTTPStatusCode"] != 404:
            raise
    else:
        size = metadata["ContentLength"]
        check_space(os.path.dirname(path), size + RESERVE_BYTES)
        s3.download_file(bucket, archive_key, path, Config=TRANSFER_CONFIG)
        if not size or os.path.getsize(path) != size or not zipfile.is_zipfile(path):
            raise ValueError(f"Cached {feed} domain feed is incomplete or invalid")
        logger.info("Reusing s3://%s/%s (%s bytes)", bucket, archive_key, size)
        return size, True, archive_key

    value = boto3.client("secretsmanager").get_secret_value(SecretId=os.environ["SECRET"])
    key = json.loads(value["SecretString"]).get("key")
    if not isinstance(key, str) or not key.strip():
        raise ValueError('Set the ioc secret to JSON {"key":"YOUR_API_KEY"} before downloading')
    size = download_feed(path, key, context, feed)
    check_time(context)
    s3.upload_file(path, bucket, archive_key, Config=TRANSFER_CONFIG)
    logger.info("Cached %s domain feed at s3://%s/%s (%s bytes)", feed, bucket, archive_key, size)
    return size, False, archive_key


def build_database(archive_path, output_path, context, feed, batch_bytes=BATCH_BYTES):
    directory = os.path.dirname(output_path)
    batch_path = os.path.join(directory, "batch.txt")
    connection = duckdb.connect(output_path, config={"storage_compatibility_version": "v1.4.0"})
    deadline = None
    input_rows = 0
    rejected = 0
    expanded_bytes = 0
    try:
        check_time(context)
        if context is not None:
            deadline = threading.Timer(
                (context.get_remaining_time_in_millis() - 30000) / 1000,
                connection.interrupt,
            )
            deadline.daemon = True
            deadline.start()
        connection.execute("SET memory_limit = '6GB'")
        connection.execute("SET threads = 4")
        connection.execute("SET preserve_insertion_order = true")
        connection.execute("SET temp_directory = ?", [os.path.join(directory, "spill")])
        connection.execute("CREATE TABLE dns (sld VARCHAR, tld VARCHAR)")
        with zipfile.ZipFile(archive_path) as archive:
            members = [member for member in archive.infolist() if not member.is_dir()]
            if not members:
                raise ValueError("Domain ZIP is empty")
            for member in members:
                with archive.open(member) as source:
                    while True:
                        check_time(context)
                        check_space(directory, batch_bytes + RESERVE_BYTES)
                        data = source.read(batch_bytes)
                        if not data:
                            break
                        if not data.endswith(b"\n"):
                            tail = source.readline(4096)
                            if tail and not tail.endswith(b"\n") and len(tail) == 4096:
                                raise ValueError("Domain feed contains an overlong line")
                            data += tail
                        expanded_bytes += len(data)
                        with open(batch_path, "wb") as batch:
                            batch.write(data)
                        del data
                        connection.execute("""
                            CREATE OR REPLACE TEMP TABLE feed AS
                            SELECT lower(trim(domain)) AS domain
                            FROM read_csv(?, header=false, auto_detect=false,
                                columns={'domain': 'VARCHAR'}, delim='\\t',
                                quote='', escape='', max_line_size=1048576)
                        """, [batch_path])
                        total, invalid = connection.execute("""
                            SELECT count(*), count(*) FILTER (
                                WHERE domain IS NULL OR NOT regexp_full_match(
                                    domain, '[a-z0-9_-]+(\\.[a-z0-9_-]+)+'))
                            FROM feed
                        """).fetchone()
                        input_rows += total
                        rejected += invalid
                        connection.execute("""
                            INSERT INTO dns
                            SELECT regexp_replace(domain, '\\.[^.]+$', ''), split_part(domain, '.', -1)
                            FROM feed
                            WHERE regexp_full_match(domain, '[a-z0-9_-]+(\\.[a-z0-9_-]+)+')
                        """)
                        connection.execute("DROP TABLE feed")
                        os.remove(batch_path)
        if rejected:
            logger.warning("Rejected %s malformed domain rows of %s", rejected, input_rows)
        check_time(context)
        os.remove(archive_path)
        rows = connection.execute("SELECT count(*) FROM dns").fetchone()[0]
        if not rows:
            raise ValueError("No valid domains found; previous S3 database is unchanged")
        connection.execute("""
            CREATE TABLE metadata AS
            SELECT ? AS feed, ? AS source, ? AS last_updated,
                   1 AS source_count, ? AS row_count
        """, [feed, "Domains Monitor", datetime.now(timezone.utc).isoformat(), rows])
        connection.execute("CHECKPOINT")
    finally:
        if deadline is not None:
            deadline.cancel()
            deadline.join()
        connection.close()
    return {"rows": rows, "input_rows": input_rows, "rejected_rows": rejected,
            "expanded_bytes": expanded_bytes}


def process_feed(s3, feed, context):
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix=TEMP_PREFIX) as directory:
        archive_path = os.path.join(directory, f"{feed}.zip")
        output_path = os.path.join(directory, f"{feed}.duckdb")
        download_bytes, cache_hit, archive_key = cached_feed(s3, archive_path, context, feed)
        downloaded = time.monotonic()
        logger.info("%s ZIP ready: %s bytes, cache hit %s, %.1f seconds",
                    feed, download_bytes, cache_hit, downloaded - start)
        result = build_database(archive_path, output_path, context, feed)
        built = time.monotonic()
        size = os.path.getsize(output_path)
        logger.info("Built %s database: %s, %s bytes, %.1f seconds", feed, result, size, built - downloaded)
        check_time(context)
        s3.upload_file(
            output_path, os.environ["BUCKET"], f"{feed}.duckdb",
            Config=TRANSFER_CONFIG,
        )
        result.update(database_bytes=size, download_bytes=download_bytes,
                      cache_hit=cache_hit, archive_key=archive_key,
                      download_seconds=downloaded - start, build_seconds=built - downloaded,
                      upload_seconds=time.monotonic() - built, total_seconds=time.monotonic() - start)
        logger.info("Published s3://%s/%s.duckdb: %s", os.environ["BUCKET"], feed, json.dumps(result))
        return result


def handler(event, context):
    logger.info("DuckDB %s; database storage compatibility v1.4.0", duckdb.__version__)
    for path in glob.glob(os.path.join(tempfile.gettempdir(), TEMP_PREFIX + "*")):
        if os.path.islink(path) or not os.path.isdir(path):
            raise RuntimeError(f"Unexpected download temporary path: {path}")
        shutil.rmtree(path)
    check_time(context)
    run_id = str(uuid.uuid4())
    s3 = boto3.client("s3")
    bucket = os.environ["BUCKET"]
    s3.delete_object(Bucket=bucket, Key=MANIFEST_KEY)
    run_day = datetime.now(ZoneInfo("Europe/Berlin")).date().isoformat()
    results = {}
    failures = []
    for feed in FEEDS:
        try:
            results[feed] = process_feed(s3, feed, context)
        except Exception:
            logger.exception("Failed to process %s feed", feed)
            failures.append(feed)
    if failures:
        raise RuntimeError(f"Failed feeds: {', '.join(failures)}; see logs for details")
    for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=os.environ["BUCKET"], Prefix="temporary/",
    ):
        objects = [{"Key": item["Key"]} for item in page.get("Contents", [])]
        if objects:
            check_time(context)
            deleted = s3.delete_objects(
                Bucket=os.environ["BUCKET"], Delete={"Objects": objects, "Quiet": True},
            )
            if deleted.get("Errors"):
                logger.error("Temporary result cleanup failed: %s", deleted["Errors"])
                raise RuntimeError("Temporary result cleanup failed; see logs for details")
            logger.info("Deleted %s temporary search objects", len(objects))
    identities = {
        feed: s3.head_object(Bucket=bucket, Key=f"{feed}.duckdb")["ETag"]
        for feed in DAILY_FEEDS
    }
    if datetime.now(ZoneInfo("Europe/Berlin")).date().isoformat() != run_day:
        raise RuntimeError("Download crossed the Berlin calendar day")
    s3.put_object(
        Bucket=bucket, Key=MANIFEST_KEY, ContentType="application/json",
        Body=json.dumps({"run_id": run_id, "day": run_day, "feeds": identities}).encode(),
    )
    return results
