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


def test_build_malware_flags_and_batched(tmp_path):
    archive = tmp_path / "domains.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as source:
        source.writestr("nested/domains.txt",
                        "EXAMPLE.com\r\nexample.com\nexample.co.uk\nsub.example.com\nbad\n")
        source.writestr("second.txt", "z.org\nhttps://bad.com\nexample.not-a-tld\n")
    output = tmp_path / "dns.duckdb"
    malware = tmp_path / "malware.txt"
    malware.write_text(" EXAMPLE.COM \nexample.com\nexample.co.uk\nmalware-only.com\ninvalid\n")
    result = download.build_database(str(archive), str(malware), str(output), None, batch_bytes=8)
    with duckdb.connect(str(output), read_only=True) as connection:
        assert connection.execute("SHOW TABLES").fetchall() == [("dns",)]
        assert [row[0] for row in connection.execute("DESCRIBE dns").fetchall()] == ["sld", "tld", "malware"]
        assert connection.execute("SELECT * FROM dns ORDER BY sld, tld").fetchall() == [
            ("example", "com", 1), ("example", "com", 1), ("example", "not-a-tld", 0),
            ("example.co", "uk", 1), ("sub.example", "com", 0), ("z", "org", 0),
        ]
        assert connection.execute("SELECT sld, tld FROM dns ORDER BY rowid").fetchall() == [
            ("example", "com"), ("example", "com"), ("example.co", "uk"),
            ("sub.example", "com"), ("z", "org"), ("example", "not-a-tld"),
        ]
    assert result["rows"] == 6
    assert result["input_rows"] == 8
    assert result["rejected_rows"] == 2
    assert result["malware_rows"] == 3
    assert result["malware_matches"] == 3
    assert result["malware_rejected_rows"] == 1
    assert not (tmp_path / "nested").exists()
    assert not archive.exists()
    assert not (tmp_path / "stage.duckdb").exists()


@pytest.mark.parametrize("content", ["", "invalid\n"])
def test_empty_or_invalid_feed_fails(tmp_path, content):
    archive = tmp_path / "domains.zip"
    with zipfile.ZipFile(archive, "w") as source:
        source.writestr("domains.txt", content)
    malware = tmp_path / "malware.txt"
    malware.write_text("example.com\n")
    with pytest.raises(ValueError, match="No valid domains"):
        download.build_database(str(archive), str(malware), str(tmp_path / "dns.duckdb"), None)


def test_http_error_does_not_expose_key(tmp_path, monkeypatch):
    error = download.urllib.error.HTTPError(
        "https://domains-monitor.com/private-key", 403, "private-key", {}, None,
    )
    monkeypatch.setattr(download.urllib.request, "urlopen", Mock(side_effect=error))
    with pytest.raises(RuntimeError, match="HTTP status 403") as caught:
        download.download_feed(str(tmp_path / "domains.zip"), "private-key", None, "full")
    assert "private-key" not in str(caught.value)
    assert caught.value.__suppress_context__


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


@pytest.mark.parametrize("valid", [True, False])
def test_handler_publishes_only_completed_database(monkeypatch, valid):
    monkeypatch.setenv("SECRET", "test-secret")
    monkeypatch.setenv("BUCKET", "test-bucket")
    secrets = Mock()
    secrets.get_secret_value.return_value = {"SecretString": '{"key":"test-key"}'}
    s3 = Mock()
    s3.head_object.side_effect = ClientError(
        {"Error": {"Code": "404"}, "ResponseMetadata": {"HTTPStatusCode": 404}}, "HeadObject",
    )
    monkeypatch.setattr(download.boto3, "client",
                        lambda service: secrets if service == "secretsmanager" else s3)

    def archive(path, key, context, kind):
        assert key == "test-key"
        if kind == "malware":
            Path(path).write_text("example.com\n")
            return 12
        with zipfile.ZipFile(path, "w") as source:
            source.writestr("domains.txt", "example.com\n" if valid else "invalid\n")
        return 100

    def upload(path, bucket, key, Config):
        if key.startswith("downloads/"):
            if key.endswith(".zip"):
                assert zipfile.is_zipfile(path)
            else:
                assert Path(path).read_text() == "example.com\n"
            return
        assert (bucket, key) == ("test-bucket", "dns.duckdb")
        with duckdb.connect(path, read_only=True) as connection:
            assert connection.execute("SELECT * FROM dns").fetchall() == [("example", "com", 1)]

    monkeypatch.setattr(download, "download_feed", archive)
    s3.upload_file.side_effect = upload
    if valid:
        result = download.handler({}, None)
        assert result["rows"] == 1
        assert result["database_bytes"] > 0
        assert result["download_bytes"] == 100
        assert s3.upload_file.call_count == 3
        assert result["cache_hit"] is False
    else:
        with pytest.raises(ValueError, match="No valid domains"):
            download.handler({}, None)
        assert s3.upload_file.call_count == 2
        assert all(call.args[2].startswith("downloads/") for call in s3.upload_file.call_args_list)


def test_preserves_source_order_across_batches(tmp_path):
    archive = tmp_path / "domains.zip"
    domains = [f"name{i % 300:03d}.{'org' if i % 2 else 'com'}" for i in range(3000)]
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as source:
        source.writestr("domains.txt", "\n".join(reversed(domains)))
    output = tmp_path / "dns.duckdb"
    malware = tmp_path / "malware.txt"
    malware.write_text("name000.com\nname001.org\n")
    result = download.build_database(str(archive), str(malware), str(output), None, batch_bytes=4096)
    expected = [tuple(domain.rsplit(".", 1)) for domain in reversed(domains)]
    with duckdb.connect(str(output), read_only=True) as connection:
        assert connection.execute("SELECT sld, tld FROM dns ORDER BY rowid").fetchall() == expected
    assert result["rows"] == len(expected)


def test_archive_reused_same_day_and_downloaded_next_day(tmp_path, monkeypatch):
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
    internet = Mock(side_effect=lambda path, key, context, kind: (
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
    assert download.cached_feed(s3, path, None, "full") == (len(zip_bytes), False, "downloads/2026-12-26.zip")
    Path(path).unlink()
    assert download.cached_feed(s3, path, None, "full") == (len(zip_bytes), True, "downloads/2026-12-26.zip")
    assert download.cached_feed(s3, path, None, "full") == (len(zip_bytes), False, "downloads/2026-12-27.zip")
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


@pytest.mark.parametrize("content", ["", "invalid\n"])
def test_invalid_malware_list_fails_instead_of_marking_everything_zero(tmp_path, content):
    archive = tmp_path / "domains.zip"
    with zipfile.ZipFile(archive, "w") as source:
        source.writestr("domains.txt", "example.com\n")
    malware = tmp_path / "malware.txt"
    malware.write_text(content)
    with pytest.raises(ValueError, match="No valid malware"):
        download.build_database(str(archive), str(malware), str(tmp_path / "dns.duckdb"), None)


def test_cached_malware_is_reused_without_secret_or_internet(tmp_path, monkeypatch):
    monkeypatch.setenv("BUCKET", "test-bucket")
    clock = Mock()
    clock.now.return_value = datetime(2026, 12, 26)
    monkeypatch.setattr(download, "datetime", clock)
    s3 = Mock()
    s3.head_object.return_value = {"ContentLength": 12}
    s3.download_file.side_effect = lambda bucket, key, path, Config: Path(path).write_text("example.com\n")
    internet = Mock()
    secrets = Mock()
    monkeypatch.setattr(download, "download_feed", internet)
    monkeypatch.setattr(download.boto3, "client", secrets)
    assert download.cached_feed(s3, str(tmp_path / "malware.txt"), None, "malware") == (
        12, True, "downloads/2026-12-26-malware.txt",
    )
    internet.assert_not_called()
    secrets.assert_not_called()
