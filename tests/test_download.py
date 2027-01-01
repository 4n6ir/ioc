import importlib.util
import io
import zipfile
from datetime import datetime
from pathlib import Path
from unittest.mock import Mock

import duckdb
import pytest
from botocore.exceptions import ClientError

spec = importlib.util.spec_from_file_location("download", "download/download.py")
download = importlib.util.module_from_spec(spec)
spec.loader.exec_module(download)


def test_build_full_feed_in_batches(tmp_path):
    archive = tmp_path / "domains.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as source:
        source.writestr("nested/domains.txt",
                        "EXAMPLE.com\r\nexample.com\nexample.co.uk\nsub.example.com\nbad\n")
        source.writestr("second.txt", "z.org\nhttps://bad.com\nexample.not-a-tld\n")
    output = tmp_path / "dns.duckdb"
    result = download.build_database(str(archive), str(output), None, "full", batch_bytes=8)
    with duckdb.connect(str(output), read_only=True) as connection:
        assert connection.execute("SHOW TABLES").fetchall() == [("dns",), ("metadata",)]
        feed, source, updated, sources, rows = connection.execute(
            "SELECT feed, source, last_updated, source_count, row_count FROM metadata"
        ).fetchone()
        assert (feed, source, sources, rows) == ("full", "Domains Monitor", 1, 6)
        assert datetime.fromisoformat(updated).utcoffset().total_seconds() == 0
        tags = connection.execute(
            "SELECT tags FROM duckdb_databases() WHERE database_name = current_database()"
        ).fetchone()[0]
        assert tags["storage_version"] == "v1.4.0+"
        assert [row[0] for row in connection.execute("DESCRIBE dns").fetchall()] == ["sld", "tld"]
        assert connection.execute("SELECT * FROM dns ORDER BY sld, tld").fetchall() == [
            ("example", "com"), ("example", "com"), ("example", "not-a-tld"),
            ("example.co", "uk"), ("sub.example", "com"), ("z", "org"),
        ]
        assert connection.execute("SELECT sld, tld FROM dns ORDER BY rowid").fetchall() == [
            ("example", "com"), ("example", "com"), ("example.co", "uk"),
            ("sub.example", "com"), ("z", "org"), ("example", "not-a-tld"),
        ]
    assert result["rows"] == 6
    assert result["input_rows"] == 8
    assert result["rejected_rows"] == 2
    assert not (tmp_path / "nested").exists()
    assert not archive.exists()
    assert not (tmp_path / "stage.duckdb").exists()


@pytest.mark.parametrize("content", ["", "invalid\n"])
def test_empty_or_invalid_feed_fails(tmp_path, content):
    archive = tmp_path / "domains.zip"
    with zipfile.ZipFile(archive, "w") as source:
        source.writestr("domains.txt", content)
    with pytest.raises(ValueError, match="No valid domains"):
        download.build_database(str(archive), str(tmp_path / "dns.duckdb"), None, "full")


def test_http_error_does_not_expose_key(tmp_path, monkeypatch):
    error = download.urllib.error.HTTPError(
        "https://domains-monitor.com/private-key", 403, "private-key", {}, None,
    )
    monkeypatch.setattr(download.urllib.request, "urlopen", Mock(side_effect=error))
    with pytest.raises(RuntimeError, match="HTTP status 403") as caught:
        download.download_feed(str(tmp_path / "domains.zip"), "private-key", None, "full")
    assert "private-key" not in str(caught.value)
    assert caught.value.__suppress_context__


@pytest.mark.parametrize("feed", download.FEEDS)
def test_download_requests_feed_zip(tmp_path, monkeypatch, feed):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("domains.txt", "example.com\n")
    response = io.BytesIO(data.getvalue())
    response.headers = {"Content-Length": str(len(data.getvalue()))}
    request = Mock(return_value=response)
    monkeypatch.setattr(download.urllib.request, "urlopen", request)

    path = tmp_path / "domains.zip"
    assert download.download_feed(str(path), "test-key", None, feed) == len(data.getvalue())
    assert request.call_args.args[0].full_url == (
        f"https://domains-monitor.com/api/v1/test-key/get/{feed}/list/zip/"
    )
    assert zipfile.is_zipfile(path)


def test_truncated_download_fails(tmp_path, monkeypatch):
    response = io.BytesIO(b"short")
    response.headers = {"Content-Length": "100"}
    monkeypatch.setattr(download.urllib.request, "urlopen", Mock(return_value=response))
    with pytest.raises(ValueError, match="Incomplete"):
        download.download_feed(str(tmp_path / "domains.zip"), "key", None, "full")


def test_deadline_prevents_download(tmp_path, monkeypatch):
    context = Mock()
    context.get_remaining_time_in_millis.return_value = 30000
    request = Mock()
    monkeypatch.setattr(download.urllib.request, "urlopen", request)
    with pytest.raises(TimeoutError, match="30 seconds"):
        download.download_feed(str(tmp_path / "domains.zip"), "key", context, "full")
    request.assert_not_called()


@pytest.mark.parametrize("failure", [None, "build", "upload"])
def test_handler_publishes_only_completed_databases(monkeypatch, failure, caplog):
    monkeypatch.setenv("SECRET", "test-secret")
    monkeypatch.setenv("BUCKET", "test-bucket")
    secrets = Mock()
    secrets.get_secret_value.return_value = {"SecretString": '{"key":"test-key"}'}
    s3 = Mock()
    s3.get_paginator.return_value.paginate.return_value = []
    def head(Bucket, Key):
        if Key.startswith("downloads/"):
            raise ClientError(
                {"Error": {"Code": "404"}, "ResponseMetadata": {"HTTPStatusCode": 404}}, "HeadObject",
            )
        return {"ETag": f'"{Key}"'}

    s3.head_object.side_effect = head
    monkeypatch.setattr(download.boto3, "client",
                        lambda service: secrets if service == "secretsmanager" else s3)

    def archive(path, key, context, feed):
        assert key == "test-key"
        with zipfile.ZipFile(path, "w") as source:
            source.writestr("domains.txt", "invalid\n" if failure == "build" and feed == "quarterlyupdate"
                            else f"{feed}.com\n")
        return 100

    published = {"quarterlyupdate.duckdb": "previous complete database"}

    def upload(path, bucket, key, Config):
        if key.startswith("downloads/"):
            assert key.endswith(".zip")
            assert zipfile.is_zipfile(path)
            return
        assert bucket == "test-bucket"
        with duckdb.connect(path, read_only=True) as connection:
            assert connection.execute("SELECT * FROM dns").fetchall() == [(key.removesuffix(".duckdb"), "com")]
        if failure == "upload" and key == "quarterlyupdate.duckdb":
            raise OSError("upload failed")
        published[key] = "new complete database"

    internet = Mock(side_effect=archive)
    monkeypatch.setattr(download, "download_feed", internet)
    s3.upload_file.side_effect = upload
    if failure is None:
        result = download.handler({}, None)
        assert list(result) == list(download.FEEDS)
        manifest = s3.put_object.call_args.kwargs
        assert manifest["Key"] == download.MANIFEST_KEY
        assert all(feed.encode() in manifest["Body"] for feed in download.DAILY_FEEDS)
        for stats in result.values():
            assert stats["rows"] == 1
            assert stats["database_bytes"] > 0
            assert stats["download_bytes"] == 100
            assert stats["cache_hit"] is False
        assert all(value == "new complete database" for value in published.values())
    else:
        with pytest.raises(RuntimeError, match="Failed feeds: quarterlyupdate"):
            download.handler({}, None)
        assert published["quarterlyupdate.duckdb"] == "previous complete database"
        assert ("No valid domains" if failure == "build" else "upload failed") in caplog.text
    assert [call.args[3] for call in internet.call_args_list] == list(download.FEEDS)
    assert set(published) == {f"{feed}.duckdb" for feed in download.FEEDS}
    assert s3.upload_file.call_count == 12 - (failure == "build")
    if failure is not None:
        s3.get_paginator.assert_not_called()
        s3.put_object.assert_not_called()
    s3.delete_object.assert_called_once_with(Bucket="test-bucket", Key=download.MANIFEST_KEY)


@pytest.mark.parametrize("delete_error", [False, True])
def test_temporary_cleanup_precedes_manifest(monkeypatch, delete_error):
    monkeypatch.setenv("BUCKET", "test-bucket")
    s3 = Mock()
    s3.head_object.return_value = {"ETag": '"etag"'}
    order = []
    monkeypatch.setattr(download.boto3, "client", lambda service: s3)

    def process(client, feed, context):
        order.append(feed)
        return {"rows": 1}

    def pages(**kwargs):
        assert order == list(download.FEEDS)
        assert kwargs == {"Bucket": "test-bucket", "Prefix": "temporary/"}
        return [
            {"Contents": [{"Key": f"temporary/name{i}.com.json"} for i in range(1000)]},
            {"Contents": [{"Key": "temporary/last.com.json"}]},
        ]

    def delete(Bucket, Delete):
        order.append("cleanup")
        assert Bucket == "test-bucket"
        assert all(item["Key"].startswith("temporary/") for item in Delete["Objects"])
        return {"Errors": [{"Key": "temporary/last.com.json", "Code": "AccessDenied"}]} if delete_error else {}

    def publish(**kwargs):
        assert order[-1] == "cleanup"
        assert kwargs["Key"] == download.MANIFEST_KEY

    monkeypatch.setattr(download, "process_feed", process)
    s3.get_paginator.return_value.paginate.side_effect = pages
    s3.delete_objects.side_effect = delete
    s3.put_object.side_effect = publish
    if delete_error:
        with pytest.raises(RuntimeError, match="Temporary result cleanup failed"):
            download.handler({}, None)
        s3.put_object.assert_not_called()
    else:
        assert list(download.handler({}, None)) == list(download.FEEDS)
        assert [len(call.kwargs["Delete"]["Objects"]) for call in s3.delete_objects.call_args_list] == [1000, 1]
    assert order[:len(download.FEEDS)] == list(download.FEEDS)
    assert all(item == "cleanup" for item in order[len(download.FEEDS):])


def test_daily_feed_failure_never_publishes_manifest(monkeypatch):
    monkeypatch.setenv("BUCKET", "test-bucket")
    s3 = Mock()
    monkeypatch.setattr(download.boto3, "client", lambda service: s3)

    def process(client, feed, context):
        if feed == "dailyremove":
            raise RuntimeError("daily feed unavailable")
        return {"rows": 1}

    monkeypatch.setattr(download, "process_feed", process)
    with pytest.raises(RuntimeError, match="dailyremove"):
        download.handler({}, None)
    s3.delete_object.assert_called_once_with(Bucket="test-bucket", Key=download.MANIFEST_KEY)
    s3.put_object.assert_not_called()


def test_handler_reports_all_failures_after_trying_every_feed(monkeypatch):
    attempted = []
    monkeypatch.setenv("BUCKET", "test-bucket")

    def process(s3, feed, context):
        attempted.append(feed)
        if feed in ("full", "quarterlyremove"):
            raise ValueError(f"{feed} failed")
        return {"rows": 1}

    monkeypatch.setattr(download.boto3, "client", Mock())
    monkeypatch.setattr(download, "process_feed", process)
    with pytest.raises(RuntimeError, match="Failed feeds: full, quarterlyremove"):
        download.handler({}, None)
    assert attempted == list(download.FEEDS)


def test_preserves_source_order_across_batches(tmp_path):
    archive = tmp_path / "domains.zip"
    domains = [f"name{i % 300:03d}.{'org' if i % 2 else 'com'}" for i in range(3000)]
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as source:
        source.writestr("domains.txt", "\n".join(reversed(domains)))
    output = tmp_path / "dns.duckdb"
    result = download.build_database(str(archive), str(output), None, "full", batch_bytes=4096)
    expected = [tuple(domain.rsplit(".", 1)) for domain in reversed(domains)]
    with duckdb.connect(str(output), read_only=True) as connection:
        assert connection.execute("SELECT sld, tld FROM dns ORDER BY rowid").fetchall() == expected
    assert result["rows"] == len(expected)


@pytest.mark.parametrize("feed", ["full", "quarterlyupdate", "quarterlyremove", "malware"])
def test_archive_reused_same_day_and_downloaded_next_day(tmp_path, monkeypatch, feed):
    monkeypatch.setenv("BUCKET", "test-bucket")
    monkeypatch.setenv("SECRET", "test-secret")
    clock = Mock()
    clock.now.side_effect = [datetime(2026, 12, 26), datetime(2026, 12, 26), datetime(2026, 12, 27)]
    monkeypatch.setattr(download, "datetime", clock)
    secrets = Mock()
    secrets.get_secret_value.return_value = {"SecretString": '{"key":"test-key"}'}
    monkeypatch.setattr(download.boto3, "client", Mock(return_value=secrets))
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("domains.txt", "example.com\n")
    zip_bytes = data.getvalue()
    internet = Mock(side_effect=lambda path, key, context, feed: (
        Path(path).write_bytes(zip_bytes) and len(zip_bytes)))
    monkeypatch.setattr(download, "download_feed", internet)
    objects = {}
    s3 = Mock()

    def head(Bucket, Key):
        if Key not in objects:
            raise ClientError(
                {"Error": {"Code": "404"}, "ResponseMetadata": {"HTTPStatusCode": 404}}, "HeadObject",
            )
        return {"ContentLength": len(objects[Key])}

    s3.head_object.side_effect = head
    s3.upload_file.side_effect = lambda path, bucket, key, Config: objects.update({key: Path(path).read_bytes()})
    s3.download_file.side_effect = lambda bucket, key, path, Config: Path(path).write_bytes(objects[key])
    path = str(tmp_path / "domains.zip")
    assert download.cached_feed(s3, path, None, feed) == (
        len(zip_bytes), False, f"downloads/2026-12-26-{feed}.zip")
    Path(path).unlink()
    assert download.cached_feed(s3, path, None, feed) == (
        len(zip_bytes), True, f"downloads/2026-12-26-{feed}.zip")
    assert download.cached_feed(s3, path, None, feed) == (
        len(zip_bytes), False, f"downloads/2026-12-27-{feed}.zip")
    assert internet.call_count == 2
    assert secrets.get_secret_value.call_count == 2
    s3.download_file.assert_called_once()
    assert str(clock.now.call_args.args[0]) == "Europe/Berlin"


def test_cache_access_error_does_not_download_from_internet(tmp_path, monkeypatch):
    monkeypatch.setenv("BUCKET", "test-bucket")
    s3 = Mock()
    s3.head_object.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied"}, "ResponseMetadata": {"HTTPStatusCode": 403}}, "HeadObject",
    )
    internet = Mock()
    monkeypatch.setattr(download, "download_feed", internet)
    with pytest.raises(ClientError):
        download.cached_feed(s3, str(tmp_path / "domains.zip"), None, "full")
    internet.assert_not_called()
    s3.upload_file.assert_not_called()


def test_failed_download_is_not_cached(tmp_path, monkeypatch):
    monkeypatch.setenv("BUCKET", "test-bucket")
    monkeypatch.setenv("SECRET", "test-secret")
    s3 = Mock()
    s3.head_object.side_effect = ClientError(
        {"Error": {"Code": "404"}, "ResponseMetadata": {"HTTPStatusCode": 404}}, "HeadObject",
    )
    secrets = Mock()
    secrets.get_secret_value.return_value = {"SecretString": '{"key":"test-key"}'}
    monkeypatch.setattr(download.boto3, "client", Mock(return_value=secrets))
    monkeypatch.setattr(download, "download_feed", Mock(side_effect=ValueError("Incomplete download")))
    with pytest.raises(ValueError, match="Incomplete"):
        download.cached_feed(s3, str(tmp_path / "domains.zip"), None, "full")
    s3.upload_file.assert_not_called()


def test_invalid_cached_zip_does_not_trigger_internet_download(tmp_path, monkeypatch):
    monkeypatch.setenv("BUCKET", "test-bucket")
    s3 = Mock()
    s3.head_object.return_value = {"ContentLength": 7}
    s3.download_file.side_effect = lambda bucket, key, path, Config: Path(path).write_bytes(b"invalid")
    internet = Mock()
    monkeypatch.setattr(download, "download_feed", internet)
    with pytest.raises(ValueError, match="Cached full domain feed"):
        download.cached_feed(s3, str(tmp_path / "domains.zip"), None, "full")
    internet.assert_not_called()
    s3.upload_file.assert_not_called()
