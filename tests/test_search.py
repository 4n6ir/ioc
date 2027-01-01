import shutil
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock

import duckdb
import pytest

from indicator import indicator as search


def databases(directory, feeds):
    for feed in search.FEEDS:
        with duckdb.connect(str(directory / f"{feed}.duckdb")) as connection:
            connection.execute("CREATE TABLE dns (sld VARCHAR, tld VARCHAR)")
            for domain in feeds.get(feed, []):
                connection.execute("INSERT INTO dns VALUES (?, ?)", domain.rsplit(".", 1))
            connection.execute("""
                CREATE TABLE metadata AS
                SELECT ? AS feed, 'Domains Monitor' AS source,
                       '2026-12-27T00:00:00+00:00' AS last_updated,
                       1 AS source_count, ? AS row_count
            """, [feed, len(feeds.get(feed, []))])


def test_search_merges_feeds_and_classifies_matches(tmp_path):
    databases(tmp_path, {
        "full": ["lukach.com", "lukach.com", "a.lukach.net", "ilukach.org", "lukcah.com"],
        "quarterlyupdate": ["lukach.com", "newlukach.net"],
        "quarterlyremove": ["lukach.com", "expired.lukach.org"],
        "malware": ["lukach.com", "lukachbad.com"],
    })
    result = search.search("lukach.io", str(tmp_path), None, str(tmp_path))
    exact = result["matches"]["sld_exact"]
    assert exact["count"] == 1
    assert exact["matches"] == [{
        "domain": "lukach.com", "attribution": ["Domains Monitor"],
        "new": True, "expired": True, "malware": True,
    }]
    subdomains = result["matches"]["subdomains"]["matches"]
    assert [entry["domain"] for entry in subdomains] == ["a.lukach.net", "expired.lukach.org"]
    assert subdomains[1]["expired"] is True
    contains = result["matches"]["sld_contains"]["matches"]
    assert [entry["domain"] for entry in contains] == [
        "ilukach.org", "lukachbad.com", "newlukach.net",
    ]
    assert contains[1]["malware"] is True
    assert contains[2]["new"] is True
    transpositions = result["matches"]["permutations"]["transposition"]
    assert any(item["permutation"] == "lukcah" and item["matches"][0]["domain"] == "lukcah.com"
               for item in transpositions)
    assert result["feeds"]["full"]["row_count"] == 5


def test_daily_search_uses_only_daily_feeds_and_flags(tmp_path):
    for feed, domains in {
        "dailyupdate": ["lukach.com", "newlukach.net", "lukcah.org"],
        "dailyremove": ["lukach.com", "oldlukach.net"],
    }.items():
        with duckdb.connect(str(tmp_path / f"{feed}.duckdb")) as connection:
            connection.execute("CREATE TABLE dns (sld VARCHAR, tld VARCHAR)")
            for domain in domains:
                connection.execute("INSERT INTO dns VALUES (?, ?)", domain.rsplit(".", 1))
            connection.execute("""
                CREATE TABLE metadata AS
                SELECT ? AS feed, 'Domains Monitor' AS source,
                       '2026-12-27T00:00:00+00:00' AS last_updated,
                       1 AS source_count, ? AS row_count
            """, [feed, len(domains)])
    result = search.search("lukach.io", str(tmp_path), None, str(tmp_path), search.DAILY_FEEDS)
    exact = result["matches"]["sld_exact"]["matches"]
    assert exact[0]["domain"] == "lukach.com"
    assert exact[0]["new"] and exact[0]["expired"] and not exact[0]["malware"]
    assert {item["domain"]: (item["new"], item["expired"])
            for item in result["matches"]["sld_contains"]["matches"]} == {
        "newlukach.net": (True, False), "oldlukach.net": (False, True),
    }
    assert any(item["permutation"] == "lukcah" for item in result["matches"]["permutations"]["transposition"])
    assert set(result["feeds"]) == set(search.DAILY_FEEDS)


def test_short_names_only_match_entire_label(tmp_path):
    databases(tmp_path, {"full": ["abc.com", "x.abc.com", "zabc.com", "acb.org"]})
    result = search.search("abc.com", str(tmp_path), None, str(tmp_path))
    assert result["matches"]["sld_exact"]["count"] == 1
    assert result["matches"]["subdomains"]["matches"][0]["domain"] == "x.abc.com"
    assert result["matches"]["sld_contains"]["count"] == 0
    assert any(item["permutation"] == "acb"
               for item in result["matches"]["permutations"]["transposition"])


def test_large_sld_groups_are_retained_but_variations_remain_capped(tmp_path):
    subdomains = [f"sub{i}.lukach.com" for i in range(43)]
    contains = [f"prefix{i}lukach.com" for i in range(43)]
    variations = [f"prefix{i}lukcah.com" for i in range(43)]
    names = subdomains + contains + variations
    databases(tmp_path, {"full": names, "quarterlyremove": names})
    result = search.search("lukach.com", str(tmp_path), None, str(tmp_path))
    for key, domains in (("subdomains", subdomains), ("sld_contains", contains)):
        section = result["matches"][key]
        assert section["count"] == 43
        assert section["matches_omitted"] is False
        assert [entry["domain"] for entry in section["matches"]] == sorted(domains)
        assert all(entry["expired"] for entry in section["matches"])
    variation = next(item for item in result["matches"]["permutations"]["transposition"]
                     if item["permutation"] == "lukcah")
    assert variation["count"] == 43
    assert variation["matches"] == []
    assert variation["matches_omitted"] is True


@pytest.mark.parametrize("event", [{}, {"domain": "bad"},
                                  {"domain": "../example.com"}, {"domain": "x.y.com"}])
def test_invalid_input(event):
    with pytest.raises(ValueError):
        search.input_domain(event)


def test_tld_is_read_from_dynamodb_each_time(monkeypatch):
    monkeypatch.setenv("TLD_TABLE", "tld-arn")
    dynamodb = Mock()
    dynamodb.get_item.side_effect = [
        {"Item": {"tlds": {"SS": ["com"]}}},
        {"Item": {"tlds": {"SS": ["com", "example"]}}},
    ]
    monkeypatch.setattr(search.boto3, "client", lambda service: dynamodb)
    with pytest.raises(ValueError, match="TLD is not"):
        search.validate_tld("test.example")
    search.validate_tld("test.example")
    assert dynamodb.get_item.call_count == 2
    assert dynamodb.get_item.call_args.kwargs["TableName"] == "tld-arn"
    assert dynamodb.get_item.call_args.kwargs["ConsistentRead"] is True


def test_missing_tld_table_data_fails(monkeypatch):
    monkeypatch.setenv("TLD_TABLE", "tld-arn")
    dynamodb = Mock()
    dynamodb.get_item.return_value = {}
    monkeypatch.setattr(search.boto3, "client", lambda service: dynamodb)
    with pytest.raises(ValueError, match="no valid TLD set"):
        search.validate_tld("test.com")


def test_search_normalizes_and_reuses_cached_databases(tmp_path, monkeypatch):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    databases(inputs, {"full": ["lukach.io"]})
    monkeypatch.setenv("BUCKET", "test-bucket")
    monkeypatch.setenv("TLD_TABLE", "tld-arn")
    monkeypatch.setattr(search.tempfile, "gettempdir", lambda: str(tmp_path))
    s3 = Mock()
    def head(Bucket, Key):
        stat = (inputs / Key).stat()
        return {"ContentLength": stat.st_size, "ETag": str(stat.st_mtime_ns),
                "LastModified": datetime(2026, 12, 27, tzinfo=timezone.utc)}

    s3.head_object.side_effect = head
    s3.download_file.side_effect = lambda bucket, key, path, Config: shutil.copyfile(inputs / key, path)
    dynamodb = Mock()
    dynamodb.get_item.return_value = {"Item": {"tlds": {"SS": ["io"]}}}
    monkeypatch.setattr(search.boto3, "client", lambda service: s3 if service == "s3" else dynamodb)

    first = search.run("Lukach.io", None)
    assert not any(first["timings"]["cache_hits"].values())
    second = search.run("lukach.io.", None)
    assert first["domain"] == second["domain"] == "lukach.io"
    assert set(second["timings"]["copy_seconds"]) == set(search.FEEDS)
    assert set(second["timings"]["search_seconds"]) == {*search.FEEDS, "merge"}
    s3.put_object.assert_not_called()
    assert s3.download_file.call_count == 4
    assert all(second["timings"]["cache_hits"].values())

    with duckdb.connect(str(inputs / "full.duckdb")) as connection:
        connection.execute("INSERT INTO dns VALUES ('lukach', 'com')")
    third = search.run("lukach.io", None)
    assert s3.download_file.call_count == 5
    assert third["timings"]["cache_hits"] == {
        "full": False, "quarterlyupdate": True, "quarterlyremove": True, "malware": True,
    }
    assert third["matches"]["sld_exact"]["count"] == 2


def test_changed_object_is_not_cached(tmp_path):
    cache = tmp_path / "cache"
    cache.mkdir()
    metadata = {
        "ContentLength": 4, "ETag": "old",
        "LastModified": datetime(2026, 12, 27, tzinfo=timezone.utc),
    }
    s3 = Mock()
    s3.head_object.side_effect = [metadata, {**metadata, "ETag": "new"}]
    s3.download_file.side_effect = lambda bucket, key, path, Config: Path(path).write_bytes(b"data")
    with pytest.raises(RuntimeError, match="changed during download"):
        search.cached_database(s3, "bucket", "full", cache, tmp_path, None)
    assert not (cache / "full.duckdb").exists()
    assert not (cache / "full.identity").exists()


def test_missing_metadata_fails_without_publishing(tmp_path, monkeypatch):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    databases(inputs, {})
    with duckdb.connect(str(inputs / "full.duckdb")) as connection:
        connection.execute("DROP TABLE metadata")
    monkeypatch.setenv("BUCKET", "test-bucket")
    monkeypatch.setenv("TLD_TABLE", "tld-arn")
    monkeypatch.setattr(search.tempfile, "gettempdir", lambda: str(tmp_path))
    s3 = Mock()
    s3.head_object.side_effect = lambda Bucket, Key: {
        "ContentLength": (inputs / Key).stat().st_size, "ETag": "test",
        "LastModified": datetime(2026, 12, 27, tzinfo=timezone.utc),
    }
    s3.download_file.side_effect = lambda bucket, key, path, Config: shutil.copyfile(inputs / key, path)
    dynamodb = Mock()
    dynamodb.get_item.return_value = {"Item": {"tlds": {"SS": ["io"]}}}
    monkeypatch.setattr(search.boto3, "client", lambda service: s3 if service == "s3" else dynamodb)
    with pytest.raises(ValueError, match="Missing metadata"):
        search.run("lukach.io", None)
    s3.put_object.assert_not_called()
