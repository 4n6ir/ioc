import json
import logging
import os
import re
import shutil
import tempfile
import threading
import time
from pathlib import Path

import boto3
import duckdb
from boto3.s3.transfer import TransferConfig

logger = logging.getLogger()
logger.setLevel(logging.INFO)

FEEDS = ("full", "quarterlyupdate", "quarterlyremove", "malware")
DAILY_FEEDS = ("dailyupdate", "dailyremove")
TEMP_PREFIX = "ioc-local-"
RESERVE_BYTES = 512 * 1024 * 1024
TRANSFER_CONFIG = TransferConfig(max_concurrency=4)
KEYBOARD = {
    "a": "qwsz", "b": "vghn", "c": "xdfv", "d": "erfcxs", "e": "rdsw",
    "f": "rtgvcd", "g": "tyhbvf", "h": "yujnbg", "i": "uojk", "j": "uikmnh",
    "k": "iolmj", "l": "opk", "m": "njk", "n": "bhjm", "o": "pikl",
    "p": "ol", "q": "wa", "r": "tfde", "s": "wedxza", "t": "ygfr",
    "u": "yihj", "v": "cfgb", "w": "qase", "x": "zsdc", "y": "uhgt",
    "z": "asx", "0": "9", "1": "2", "2": "13", "3": "24", "4": "35",
    "5": "46", "6": "57", "7": "68", "8": "79", "9": "80",
}
LOOKALIKES = {
    "o": "0", "0": "o", "i": "1l", "1": "il", "l": "1i", "s": "5",
    "5": "s", "a": "4", "4": "a", "e": "3", "3": "e", "g": "9", "9": "g",
}


class InvalidDomain(ValueError):
    pass


def input_domain(event):
    if not isinstance(event, dict) or set(event) != {"domain"} or not isinstance(event["domain"], str):
        raise InvalidDomain('Provide a single "domain" string')
    domain = event["domain"].strip().lower().rstrip(".")
    labels = domain.split(".")
    if len(domain) > 253 or len(labels) != 2:
        raise InvalidDomain("Domain must contain exactly one dot (no subdomains allowed)")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        raise InvalidDomain("Invalid domain label; use ASCII or punycode")
    return domain


def valid_tlds():
    response = boto3.client("dynamodb").get_item(
        TableName=os.environ["TLD_TABLE"],
        Key={"pk": {"S": "TLD#"}, "sk": {"S": "TLD#"}},
        ProjectionExpression="tlds",
        ConsistentRead=True,
    )
    labels = response.get("Item", {}).get("tlds", {}).get("SS")
    if not isinstance(labels, list) or not labels or not all(isinstance(label, str) for label in labels):
        raise ValueError("TLD table contains no valid TLD set")
    return sorted(set(labels))


def validate_tld(domain):
    if domain.rsplit(".", 1)[1] not in valid_tlds():
        raise InvalidDomain("Domain TLD is not in the TLD table")


def permutations(sld):
    strategies = {"homoglyph": set(), "transposition": set()}
    if len(sld) >= 5:
        strategies["replacement"] = set()
    if len(sld) > 5:
        for name in ("omission", "repetition", "hyphenation", "insertion",
                     "addition", "bitsquatting", "vowel_swap"):
            strategies[name] = set()

    for index, char in enumerate(sld):
        before, after = sld[:index], sld[index + 1:]
        for replacement in LOOKALIKES.get(char, ""):
            strategies["homoglyph"].add(before + replacement + after)
        if index + 1 < len(sld) and char != sld[index + 1]:
            strategies["transposition"].add(before + sld[index + 1] + char + sld[index + 2:])
        if len(sld) >= 5:
            for replacement in KEYBOARD.get(char, ""):
                strategies["replacement"].add(before + replacement + after)
        if len(sld) <= 5:
            continue
        strategies["omission"].add(before + after)
        strategies["repetition"].add(before + char + char + after)
        if index:
            strategies["hyphenation"].add(before + "-" + char + after)
        for replacement in KEYBOARD.get(char, ""):
            strategies["insertion"].add(before + replacement + char + after)
            strategies["insertion"].add(before + char + replacement + after)
        for bit in (1, 2, 4, 8, 16, 32, 64):
            replacement = chr(ord(char) ^ bit)
            if replacement.isalnum() or replacement == "-":
                strategies["bitsquatting"].add(before + replacement + after)
        if char in "aeiou":
            for replacement in "aeiou":
                if replacement != char:
                    strategies["vowel_swap"].add(before + replacement + after)

    if len(sld) > 5:
        for char in "abcdefghijklmnopqrstuvwxyz0123456789":
            strategies["addition"].update((char + sld, sld + char))
    return {
        name: sorted(
            candidate.lower() for candidate in candidates
            if len(candidate) >= 2 and sld not in candidate.lower()
            and all(char.isalnum() or char == "-" for char in candidate)
        )
        for name, candidates in strategies.items()
    }


def check_time(context):
    if context is not None and context.get_remaining_time_in_millis() <= 15000:
        raise TimeoutError("Search stopped with less than 15 seconds remaining")


def record_match(section, entry, limited=True):
    section["count"] += 1
    if not limited or section["count"] <= 42:
        section["matches"].append(entry)
    elif section["count"] == 43:
        section["matches"].clear()
        section["matches_omitted"] = True


def search(domain, directory, context, working_directory, feeds=FEEDS):
    sld = domain.split(".")[0]
    strategies = permutations(sld)
    terms = sorted({term for values in strategies.values() for term in values})
    pattern = "|".join(re.escape(term) for term in [sld, *terms])
    if len(sld) < 5:
        pattern = rf"(^|\.)({pattern})$"

    sections = {
        name: {"count": 0, "matches": [], "matches_omitted": False}
        for name in ("sld_exact", "subdomains", "sld_contains")
    }
    matches = {
        term: {"count": 0, "matches": [], "matches_omitted": False}
        for term in terms
    }
    term_lengths = {len(term) for term in terms}
    metadata = {}
    timings = {}
    check_time(context)
    connection = duckdb.connect(config={"memory_limit": "6GB", "threads": 4})
    timer = None
    try:
        connection.execute("SET temp_directory = ?", [os.path.join(working_directory, "spill")])
        connection.execute("CREATE TEMP TABLE candidates (sld VARCHAR, tld VARCHAR, feed VARCHAR)")
        if context is not None:
            timer = threading.Timer(
                (context.get_remaining_time_in_millis() - 15000) / 1000, connection.interrupt,
            )
            timer.daemon = True
            timer.start()

        for index, feed in enumerate(feeds):
            check_time(context)
            start = time.perf_counter()
            path = os.path.join(directory, f"{feed}.duckdb").replace("'", "''")
            alias = f"feed{index}"
            connection.execute(f"ATTACH '{path}' AS {alias} (READ_ONLY)")
            has_metadata = connection.execute("""
                SELECT count(*) FROM duckdb_tables()
                WHERE database_name = ? AND schema_name = 'main' AND table_name = 'metadata'
            """, [alias]).fetchone()[0]
            if not has_metadata:
                raise ValueError(f"Missing metadata in {feed}.duckdb; rebuild the feed")
            rows = connection.execute(
                f"SELECT feed, source, last_updated, source_count, row_count FROM {alias}.metadata"
            ).fetchall()
            if len(rows) != 1 or rows[0][0] != feed or rows[0][1] != "Domains Monitor" or rows[0][3] != 1:
                raise ValueError(f"Invalid metadata in {feed}.duckdb")
            _, source, updated, source_count, row_count = rows[0]
            metadata[feed] = {
                "source": source, "last_updated": updated,
                "source_count": source_count, "row_count": row_count,
            }
            connection.execute(
                f"INSERT INTO candidates SELECT sld, tld, ? FROM {alias}.dns WHERE regexp_matches(sld, ?)",
                [feed, pattern],
            )
            timings[feed] = time.perf_counter() - start
            logger.info("%s search: %.3f seconds", feed, timings[feed])

        start = time.perf_counter()
        cursor = connection.execute("""
            SELECT sld, tld,
                   bool_or(feed IN ('quarterlyupdate', 'dailyupdate')),
                   bool_or(feed IN ('quarterlyremove', 'dailyremove')),
                   bool_or(feed = 'malware')
            FROM candidates GROUP BY sld, tld
        """)
        while rows := cursor.fetchmany(2048):
            check_time(context)
            for found, tld, new, expired, malware in rows:
                label = found.rsplit(".", 1)[-1]
                entry = {
                    "domain": f"{found}.{tld}", "attribution": ["Domains Monitor"],
                    "new": new, "expired": expired, "malware": malware,
                }
                if label == sld:
                    category = "sld_exact" if found == sld else "subdomains"
                    record_match(sections[category], entry, limited=False)
                elif len(sld) >= 5 and sld in found:
                    record_match(sections["sld_contains"], entry, limited=False)
                if len(sld) < 5:
                    found_terms = {label} if label in matches else set()
                else:
                    found_terms = {
                        found[index:index + length]
                        for length in term_lengths
                        for index in range(len(found) - length + 1)
                        if found[index:index + length] in matches
                    }
                for term in found_terms:
                    record_match(matches[term], entry)
        timings["merge"] = time.perf_counter() - start
    finally:
        if timer is not None:
            timer.cancel()
            timer.join()
        connection.close()

    for section in (*sections.values(), *matches.values()):
        section["matches"].sort(key=lambda entry: entry["domain"])
    return {
        "domain": domain,
        "matches": {
            **sections,
            "permutations": {
                name: [{"permutation": term, **matches[term]}
                       for term in values if matches[term]["count"]]
                for name, values in strategies.items()
            },
        },
        "omitted_permutation_count": sum(section["matches_omitted"] for section in matches.values()),
        "last_updated": metadata[feeds[0]]["last_updated"],
        "source_count": 1,
        "feeds": metadata,
        "timings": {"search_seconds": timings},
    }


def object_identity(metadata):
    return json.dumps({
        "etag": metadata["ETag"],
        "size": metadata["ContentLength"],
        "last_modified": metadata["LastModified"].isoformat(),
    }, sort_keys=True)


def cached_database(s3, bucket, feed, cache, working_directory, context):
    key = f"{feed}.duckdb"
    path = cache / key
    identity_path = cache / f"{feed}.identity"
    if path.is_symlink() or identity_path.is_symlink():
        raise RuntimeError(f"Unexpected symlink in search cache for {feed}")
    check_time(context)
    metadata = s3.head_object(Bucket=bucket, Key=key)
    identity = object_identity(metadata)
    size = metadata["ContentLength"]
    if (path.is_file() and identity_path.is_file()
            and path.stat().st_size == size
            and identity_path.read_text(encoding="utf-8") == identity):
        logger.info("%s S3 copy: cache hit (%s bytes)", feed, size)
        return 0.0, True

    identity_path.unlink(missing_ok=True)
    path.unlink(missing_ok=True)
    free = shutil.disk_usage(cache).free
    if free < size + RESERVE_BYTES:
        raise OSError(f"Insufficient temporary storage for {key}: {free} bytes free")
    temporary_path = Path(working_directory) / key
    start = time.perf_counter()
    s3.download_file(bucket, key, str(temporary_path), Config=TRANSFER_CONFIG)
    seconds = time.perf_counter() - start
    if temporary_path.stat().st_size != size:
        raise ValueError(f"Incomplete S3 copy of {key}")
    if object_identity(s3.head_object(Bucket=bucket, Key=key)) != identity:
        raise RuntimeError(f"{key} changed during download; retry the search")
    check_time(context)
    os.replace(temporary_path, path)
    temporary_identity = Path(working_directory) / f"{feed}.identity"
    temporary_identity.write_text(identity, encoding="utf-8")
    os.replace(temporary_identity, identity_path)
    logger.info("%s S3 copy: %s bytes, %.3f seconds", feed, size, seconds)
    return seconds, False


def run(value, context, feeds=FEEDS, expected_etags=None):
    domain = input_domain({"domain": value})
    check_time(context)
    validate_tld(domain)
    s3 = boto3.client("s3")
    bucket = os.environ["BUCKET"]
    for path in Path(tempfile.gettempdir()).glob(TEMP_PREFIX + "*"):
        if path.is_symlink() or not path.is_dir():
            raise RuntimeError(f"Unexpected search temporary path: {path}")
        shutil.rmtree(path)

    cache = Path(tempfile.gettempdir()) / "ioc-search-cache"
    if cache.is_symlink() or (cache.exists() and not cache.is_dir()):
        raise RuntimeError(f"Unexpected search cache path: {cache}")
    cache.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=TEMP_PREFIX) as directory:
        copies = {}
        cache_hits = {}
        for feed in feeds:
            if expected_etags is not None:
                metadata = s3.head_object(Bucket=bucket, Key=f"{feed}.duckdb")
                if metadata["ETag"] != expected_etags[feed]:
                    raise RuntimeError(f"{feed}.duckdb does not match the download run")
            copies[feed], cache_hits[feed] = cached_database(
                s3, bucket, feed, cache, directory, context,
            )
            if expected_etags is not None:
                metadata = s3.head_object(Bucket=bucket, Key=f"{feed}.duckdb")
                if metadata["ETag"] != expected_etags[feed]:
                    raise RuntimeError(f"{feed}.duckdb changed during the download run")
        payload = search(domain, str(cache), context, directory, feeds)
        payload["timings"]["copy_seconds"] = copies
        payload["timings"]["cache_hits"] = cache_hits
        check_time(context)
        return payload
