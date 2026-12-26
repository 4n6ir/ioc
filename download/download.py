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
import zipfile
from datetime import datetime
from zoneinfo import ZoneInfo

import boto3
import duckdb
from boto3.s3.transfer import TransferConfig
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

TEMP_PREFIX = "ioc-download-"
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


def download_feed(path, key, context, kind):
    check_time(context)
    if kind not in ("full", "malware"):
        raise ValueError(f"Unsupported domain feed: {kind}")
    format_ = "zip" if kind == "full" else "text"
    url = f"https://domains-monitor.com/api/v1/{urllib.parse.quote(key, safe='')}/get/{kind}/list/{format_}/"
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
                raise ValueError(f"Incomplete {kind} domain download")
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"Domain download HTTP status {error.code}") from None
    except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
        raise RuntimeError(f"Domain download failed ({type(error).__name__})") from None
    if kind == "full" and not zipfile.is_zipfile(path):
        raise ValueError("Domain download did not return a ZIP archive")
    if not size:
        raise ValueError(f"Empty {kind} domain download")
    return size


def cached_feed(s3, path, context, kind):
    check_time(context)
    if kind not in ("full", "malware"):
        raise ValueError(f"Unsupported domain feed: {kind}")
    day = datetime.now(ZoneInfo("Europe/Berlin")).date().isoformat()
    archive_key = f"downloads/{day}.zip" if kind == "full" else f"downloads/{day}-malware.txt"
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
        if not size or os.path.getsize(path) != size or (kind == "full" and not zipfile.is_zipfile(path)):
            raise ValueError(f"Cached {kind} domain feed is incomplete or invalid")
        logger.info("Reusing s3://%s/%s (%s bytes)", bucket, archive_key, size)
        return size, True, archive_key

    value = boto3.client("secretsmanager").get_secret_value(SecretId=os.environ["SECRET"])
    key = json.loads(value["SecretString"]).get("key")
    if not isinstance(key, str) or not key.strip():
        raise ValueError('Set the ioc secret to JSON {"key":"YOUR_API_KEY"} before downloading')
    size = download_feed(path, key, context, kind)
    check_time(context)
    s3.upload_file(path, bucket, archive_key, Config=TRANSFER_CONFIG)
    logger.info("Cached %s domain feed at s3://%s/%s (%s bytes)", kind, bucket, archive_key, size)
    return size, False, archive_key


def build_database(archive_path, malware_path, output_path, context, batch_bytes=BATCH_BYTES):
    directory = os.path.dirname(output_path)
    batch_path = os.path.join(directory, "batch.txt")
    connection = duckdb.connect(output_path)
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
        connection.execute("CREATE TABLE dns (sld VARCHAR, tld VARCHAR, malware UTINYINT)")
        connection.execute("""
            CREATE TEMP TABLE malware_feed AS
            SELECT lower(trim(domain)) AS domain
            FROM read_csv(?, header=false, auto_detect=false,
                columns={'domain': 'VARCHAR'}, delim='\\t',
                quote='', escape='', max_line_size=1048576)
        """, [malware_path])
        malware_rejected = connection.execute("""
            SELECT count(*) FROM malware_feed
            WHERE domain IS NULL OR NOT regexp_full_match(domain, '[a-z0-9_-]+(\\.[a-z0-9_-]+)+')
        """).fetchone()[0]
        if malware_rejected:
            logger.warning("Rejected %s malformed malware domain rows", malware_rejected)
        connection.execute("""
            CREATE TEMP TABLE malware_domains AS SELECT DISTINCT domain FROM malware_feed
            WHERE regexp_full_match(domain, '[a-z0-9_-]+(\\.[a-z0-9_-]+)+')
        """)
        malware_rows = connection.execute("SELECT count(*) FROM malware_domains").fetchone()[0]
        if not malware_rows:
            raise ValueError("No valid malware domains; previous S3 database is unchanged")
        connection.execute("DROP TABLE malware_feed")
        os.remove(malware_path)
        logger.info("Loaded %s unique malware domains", malware_rows)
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
                            SELECT lower(trim(domain)) AS domain, 0::UTINYINT AS malware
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
                            UPDATE feed SET malware = 1 FROM malware_domains
                            WHERE feed.domain = malware_domains.domain
                        """)
                        connection.execute("""
                            INSERT INTO dns
                            SELECT regexp_replace(domain, '\\.[^.]+$', ''), split_part(domain, '.', -1),
                                malware
                            FROM feed
                            WHERE regexp_full_match(domain, '[a-z0-9_-]+(\\.[a-z0-9_-]+)+')
                        """)
                        connection.execute("DROP TABLE feed")
                        os.remove(batch_path)
        if rejected:
            logger.warning("Rejected %s malformed domain rows of %s", rejected, input_rows)
        check_time(context)
        os.remove(archive_path)
        rows, malware_matches = connection.execute(
            "SELECT count(*), coalesce(sum(malware), 0) FROM dns"
        ).fetchone()
        if not rows:
            raise ValueError("No valid domains found; previous S3 database is unchanged")
        connection.execute("CHECKPOINT")
    finally:
        if deadline is not None:
            deadline.cancel()
            deadline.join()
        connection.close()
    return {"rows": rows, "input_rows": input_rows, "rejected_rows": rejected,
            "expanded_bytes": expanded_bytes, "malware_rows": malware_rows,
            "malware_rejected_rows": malware_rejected, "malware_matches": malware_matches}


def handler(event, context):
    start = time.monotonic()
    for path in glob.glob(os.path.join(tempfile.gettempdir(), TEMP_PREFIX + "*")):
        if os.path.islink(path) or not os.path.isdir(path):
            raise RuntimeError(f"Unexpected download temporary path: {path}")
        shutil.rmtree(path)
    check_time(context)
    s3 = boto3.client("s3")
    with tempfile.TemporaryDirectory(prefix=TEMP_PREFIX) as directory:
        archive_path = os.path.join(directory, "domains.zip")
        malware_path = os.path.join(directory, "malware.txt")
        output_path = os.path.join(directory, "dns.duckdb")
        download_bytes, cache_hit, archive_key = cached_feed(s3, archive_path, context, "full")
        malware_start = time.monotonic()
        malware_bytes, malware_cache_hit, malware_key = cached_feed(s3, malware_path, context, "malware")
        downloaded = time.monotonic()
        logger.info("ZIP ready: %s bytes, cache hit %s, %.1f seconds",
                    download_bytes, cache_hit, downloaded - start)
        result = build_database(archive_path, malware_path, output_path, context)
        built = time.monotonic()
        size = os.path.getsize(output_path)
        logger.info("Built database: %s, %s bytes, %.1f seconds", result, size, built - downloaded)
        check_time(context)
        s3.upload_file(
            output_path, os.environ["BUCKET"], "dns.duckdb",
            Config=TRANSFER_CONFIG,
        )
        result.update(database_bytes=size, download_bytes=download_bytes,
                      cache_hit=cache_hit, archive_key=archive_key,
                      malware_bytes=malware_bytes, malware_cache_hit=malware_cache_hit,
                      malware_key=malware_key, malware_download_seconds=downloaded - malware_start,
                      download_seconds=downloaded - start, build_seconds=built - downloaded,
                      upload_seconds=time.monotonic() - built, total_seconds=time.monotonic() - start)
        logger.info("Published s3://%s/dns.duckdb: %s", os.environ["BUCKET"], json.dumps(result))
        return result
