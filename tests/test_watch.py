import io
import json
import re
import shutil
from datetime import datetime, timedelta
from unittest.mock import Mock
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

import duckdb
import pytest
from botocore.exceptions import ClientError

from indicator import watch


@pytest.fixture
def environment(monkeypatch):
    monkeypatch.setenv("WATCH_TABLE", "watch")
    monkeypatch.setenv("WATCH_QUEUE", "queue")
    monkeypatch.setenv("BUCKET", "bucket")
    monkeypatch.setenv("NOTIFY_GATEWAY", "gateway")
    monkeypatch.setattr(watch.search, "validate_tld", lambda domain: None)


def item(claims=None):
    claims = claims or {"sub": "user-1", "email": "user@example.com"}
    return {
        "pk": {"S": "WATCH"}, "sk": {"S": watch.sort_key(watch.owner_key(claims), "example.com")},
        "domain": {"S": "example.com"}, "email": {"S": claims["email"]},
        "watch_id": {"S": "watch-id"},
    }


def result(found=True):
    section = {"count": int(found), "matches": [], "matches_omitted": False}
    empty = {"count": 0, "matches": [], "matches_omitted": False}
    return {"matches": {"sld_exact": section, "subdomains": empty, "sld_contains": empty,
                        "permutations": {}}, "last_updated": "2027-01-01T00:00:00+00:00"}


def current_manifest():
    return {
        "run_id": "run-id",
        "day": datetime.now(ZoneInfo("Europe/Berlin")).date().isoformat(),
        "feeds": {"dailyupdate": '"new"', "dailyremove": '"old"'},
    }


def test_watch_add_uses_authenticated_email_and_owner(environment):
    client = Mock()
    claims = {"sub": "user-1", "email": "user@example.com"}
    watch.add(client, claims, "example.com")
    saved = client.put_item.call_args.kwargs
    assert saved["Item"]["email"] == {"S": claims["email"]}
    assert saved["Item"]["sk"] == {"S": watch.sort_key(watch.owner_key(claims), "example.com")}
    assert saved["ConditionExpression"] == "attribute_not_exists(pk)"
    assert watch.owner_key(claims) != watch.owner_key({"sub": "user-2"})
    with pytest.raises(watch.MissingEmail):
        watch.add(client, {"sub": "user-1"}, "example.com")


def test_query_paginates_without_scan(environment):
    client = Mock()
    cursor = {"pk": {"S": "WATCH"}, "sk": {"S": "last"}}
    client.query.side_effect = [
        {"Items": [item()], "LastEvaluatedKey": cursor},
        {"Items": [item({"sub": "user-2", "email": "other@example.com"})]},
    ]
    assert len(list(watch.query(client))) == 2
    assert client.query.call_args.kwargs["ExclusiveStartKey"] == cursor
    client.scan.assert_not_called()


@pytest.mark.parametrize("change", ["day", "etag"])
def test_manifest_rejects_stale_or_replaced_feeds(environment, change):
    data = current_manifest()
    if change == "day":
        data["day"] = (datetime.now(ZoneInfo("Europe/Berlin")).date() - timedelta(days=1)).isoformat()
    s3 = Mock()
    s3.get_object.return_value = {"Body": io.BytesIO(json.dumps(data).encode())}
    s3.head_object.side_effect = lambda Bucket, Key: {
        "ETag": '"wrong"' if change == "etag" else data["feeds"][Key.removesuffix(".duckdb")]
    }
    with pytest.raises(RuntimeError):
        watch.manifest(s3)


def test_enqueue_all_pages_with_run_identity(environment, monkeypatch):
    run = current_manifest()
    monkeypatch.setattr(watch, "manifest", lambda s3: run)
    dynamodb, s3, sqs = Mock(), Mock(), Mock()
    dynamodb.query.side_effect = [
        {"Items": [item()], "LastEvaluatedKey": {"pk": {"S": "WATCH"}, "sk": {"S": "next"}}},
        {"Items": [item({"sub": "user-2", "email": "other@example.com"})]},
    ]
    monkeypatch.setattr(watch.boto3, "client", lambda service: {
        "s3": s3, "dynamodb": dynamodb, "sqs": sqs,
    }[service])
    watch.enqueue()
    messages = [json.loads(call.kwargs["MessageBody"]) for call in sqs.send_message.call_args_list]
    assert len(messages) == 2
    assert all(message["run_id"] == run["run_id"] for message in messages)
    assert len({message["sk"] for message in messages}) == 2
    dynamodb.scan.assert_not_called()


@pytest.mark.parametrize("found", [True, False])
def test_worker_publishes_latest_and_alerts_only_for_matches(environment, monkeypatch, found):
    saved = item()
    run = current_manifest()
    monkeypatch.setattr(watch, "manifest", lambda s3: run)
    matcher = Mock(return_value=result(found))
    monkeypatch.setattr(watch.search, "run", matcher)
    dynamodb, s3, gateway = Mock(), Mock(), Mock()
    dynamodb.query.return_value = {"Items": [saved]}
    dynamodb.update_item.return_value = {"Attributes": {"result_key": {"S": "watch/old.json"}}}
    gateway.invoke.return_value = {"Payload": io.BytesIO(b'{"accepted":["user@example.com"]}')}
    monkeypatch.setattr(watch.boto3, "client", lambda service: {
        "s3": s3, "dynamodb": dynamodb, "lambda": gateway,
    }[service])
    message = {"body": json.dumps({"sk": saved["sk"]["S"], "watch_id": "watch-id", "run_id": "run-id"})}
    watch.process(message, None)
    assert matcher.call_args.kwargs == {"feeds": watch.search.DAILY_FEEDS, "expected_etags": run["feeds"]}
    assert dynamodb.update_item.call_args.kwargs["ConditionExpression"] == "watch_id = :watch_id"
    s3.delete_object.assert_called_once_with(Bucket="bucket", Key="watch/old.json")
    assert gateway.invoke.call_count == int(found)
    if found:
        payload = json.loads(gateway.invoke.call_args.kwargs["Payload"])
        assert payload["to"] == ["user@example.com"]
        urls = re.findall(r"https?://[^\s\"'<>]+", payload["html"])
        parsed_urls = [urlparse(url) for url in urls]
        assert any(parsed.scheme == "https" and parsed.hostname == "ioc.4n6ir.com" for parsed in parsed_urls)
        assert "review the New or Expired matching domains" in payload["html"]


def test_deleted_watch_does_not_publish_or_send(environment, monkeypatch):
    saved = item()
    monkeypatch.setattr(watch, "manifest", lambda s3: current_manifest())
    matcher = Mock(return_value=result())
    monkeypatch.setattr(watch.search, "run", matcher)
    dynamodb, s3 = Mock(), Mock()
    dynamodb.query.return_value = {"Items": [saved]}
    dynamodb.update_item.side_effect = ClientError(
        {"Error": {"Code": "ConditionalCheckFailedException"}}, "UpdateItem",
    )
    monkeypatch.setattr(watch.boto3, "client", lambda service: {"s3": s3, "dynamodb": dynamodb}[service])
    watch.process({"body": json.dumps({"sk": saved["sk"]["S"], "watch_id": "watch-id", "run_id": "run-id"})}, None)
    assert s3.delete_object.call_args.kwargs["Key"] == s3.put_object.call_args.kwargs["Key"]


def test_rejected_gateway_result_fails_explicitly(environment):
    client = Mock()
    client.invoke.return_value = {"Payload": io.BytesIO(b'{"blocked":["user@example.com"]}')}
    with pytest.raises(RuntimeError, match="did not accept"):
        watch.notify(client, item(), "run-id", result())


def test_gateway_normalizes_recipient_domain(environment):
    client = Mock()
    client.invoke.return_value = {"Payload": io.BytesIO(b'{"accepted":["User@example.com"]}')}
    watch.notify(client, item({"sub": "user-1", "email": "User@EXAMPLE.COM"}), "run-id", result())


def test_notification_summarizes_matching_categories(environment):
    client = Mock()
    client.invoke.return_value = {"Payload": io.BytesIO(b'{"accepted":["user@example.com"]}')}
    payload = result(False)
    payload["matches"]["subdomains"] = {"count": 2, "matches": [], "matches_omitted": False}
    payload["matches"]["permutations"] = {
        "vowel_swap": [{"count": 9}],
        "omission": [{"count": 2}, {"count": 3}],
        "bitsquatting": [],
    }
    watch.notify(client, item(), "run-id", payload)
    message = json.loads(client.invoke.call_args.kwargs["Payload"])
    expected = [
        ("Full SLD matches", "0"),
        ("Subdomain matches", "2"),
        ("Contains SLD", "0"),
        ("Omission variations", "2 permutations"),
        ("Vowel swap variations", "1 permutation"),
    ]
    for label, count in expected:
        assert f"{label} - {count}" in message["text"]
        assert f">{label}</td>" in message["html"]
        assert f">{count}</td>" in message["html"]
    assert "Bitsquatting variations" not in message["text"]
    assert "Bitsquatting variations" not in message["html"]
    assert message["text"].index("Sign in to") < message["text"].index("Full SLD matches")
    assert message["html"].index("uglygreen.png") < message["html"].index("Sign in to")
    assert message["html"].index("Sign in to") < message["html"].index("Full SLD matches")
    assert message["text"].index("Omission variations") < message["text"].index("Vowel swap variations")


def test_enqueue_rejects_unavailable_daily_manifest(environment, monkeypatch):
    monkeypatch.setattr(watch, "manifest", Mock(side_effect=RuntimeError("daily feed unavailable")))
    sqs = Mock()
    monkeypatch.setattr(watch.boto3, "client", lambda service: sqs)
    with pytest.raises(RuntimeError, match="daily feed unavailable"):
        watch.enqueue()
    sqs.send_message.assert_not_called()


def test_worker_searches_daily_duckdb_and_sends_alert(environment, monkeypatch, tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    run = current_manifest()
    for feed, domain in (("dailyupdate", "example.net"), ("dailyremove", "exampel.org")):
        with duckdb.connect(str(source / f"{feed}.duckdb")) as connection:
            connection.execute("CREATE TABLE dns (sld VARCHAR, tld VARCHAR)")
            connection.execute("INSERT INTO dns VALUES (?, ?)", domain.rsplit(".", 1))
            connection.execute("""
                CREATE TABLE metadata AS
                SELECT ? AS feed, 'Domains Monitor' AS source,
                       '2027-01-01T00:00:00+00:00' AS last_updated,
                       1 AS source_count, 1 AS row_count
            """, [feed])
    monkeypatch.setattr(watch.search.tempfile, "gettempdir", lambda: str(tmp_path))
    saved = item()
    dynamodb, s3, gateway = Mock(), Mock(), Mock()
    dynamodb.query.return_value = {"Items": [saved]}
    dynamodb.update_item.return_value = {}
    s3.get_object.side_effect = lambda **kwargs: {"Body": io.BytesIO(json.dumps(run).encode())}
    s3.head_object.side_effect = lambda Bucket, Key: {
        "ETag": run["feeds"][Key.removesuffix(".duckdb")],
        "ContentLength": (source / Key).stat().st_size,
        "LastModified": datetime(2027, 1, 1, tzinfo=ZoneInfo("UTC")),
    }
    s3.download_file.side_effect = lambda bucket, key, path, Config: shutil.copyfile(source / key, path)
    gateway.invoke.return_value = {"Payload": io.BytesIO(b'{"accepted":["user@example.com"]}')}
    monkeypatch.setattr(watch.boto3, "client", lambda service: {
        "s3": s3, "dynamodb": dynamodb, "lambda": gateway,
    }[service])
    watch.process({"body": json.dumps({"sk": saved["sk"]["S"], "watch_id": "watch-id", "run_id": "run-id"})}, None)
    payload = json.loads(s3.put_object.call_args.kwargs["Body"])
    assert payload["matches"]["sld_exact"]["matches"][0]["new"] is True
    assert any(section["matches"][0]["expired"]
               for section in payload["matches"]["permutations"]["transposition"])
    assert {call.args[1] for call in s3.download_file.call_args_list} == {
        "dailyupdate.duckdb", "dailyremove.duckdb",
    }
    gateway.invoke.assert_called_once()
