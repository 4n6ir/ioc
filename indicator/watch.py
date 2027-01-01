import hashlib
import json
import logging
import os
import uuid
from datetime import datetime
from html import escape
from zoneinfo import ZoneInfo

import boto3
from botocore.exceptions import ClientError

if __package__:
    from . import indicator as search
else:
    import indicator as search


LOG = logging.getLogger(__name__)
PARTITION = "WATCH"
MANIFEST_KEY = "daily/manifest.json"
ORIGIN = "https://ioc.4n6ir.com"


class WatchConflict(Exception):
    pass


class MissingEmail(Exception):
    pass


def owner_key(claims):
    return hashlib.sha256(claims["sub"].encode("utf-8")).hexdigest()


def sort_key(owner, domain):
    return f"{owner}#{domain}"


def query(client, *, prefix=None, exact=None):
    arguments = {
        "TableName": os.environ["WATCH_TABLE"],
        "KeyConditionExpression": "pk = :pk",
        "ExpressionAttributeValues": {":pk": {"S": PARTITION}},
        "ConsistentRead": True,
    }
    if prefix is not None:
        arguments["KeyConditionExpression"] += " AND begins_with(sk, :sk)"
        arguments["ExpressionAttributeValues"][":sk"] = {"S": prefix}
    elif exact is not None:
        arguments["KeyConditionExpression"] += " AND sk = :sk"
        arguments["ExpressionAttributeValues"][":sk"] = {"S": exact}
    while True:
        page = client.query(**arguments)
        yield from page.get("Items", [])
        if not page.get("LastEvaluatedKey"):
            return
        arguments["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def get_watch(client, key):
    return next(query(client, exact=key), None)


def add(client, claims, domain):
    email = claims.get("email")
    if not isinstance(email, str) or not email.strip():
        raise MissingEmail("Your signed-in account does not have an email address.")
    search.validate_tld(domain)
    key = sort_key(owner_key(claims), domain)
    try:
        client.put_item(
            TableName=os.environ["WATCH_TABLE"],
            Item={
                "pk": {"S": PARTITION}, "sk": {"S": key},
                "domain": {"S": domain}, "email": {"S": email},
                "watch_id": {"S": str(uuid.uuid4())},
            },
            ConditionExpression="attribute_not_exists(pk)",
        )
    except ClientError as error:
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            raise WatchConflict("This domain is already being watched.") from error
        raise


def remove(client, s3, claims, domain):
    result = client.delete_item(
        TableName=os.environ["WATCH_TABLE"],
        Key={"pk": {"S": PARTITION}, "sk": {"S": sort_key(owner_key(claims), domain)}},
        ReturnValues="ALL_OLD",
    )
    item = result.get("Attributes")
    if item is None:
        raise WatchConflict("This watch no longer exists.")
    if "result_key" in item:
        s3.delete_object(Bucket=os.environ["BUCKET"], Key=item["result_key"]["S"])


def manifest(s3):
    stored = s3.get_object(Bucket=os.environ["BUCKET"], Key=MANIFEST_KEY)
    with stored["Body"] as stream:
        data = json.load(stream)
    if (not isinstance(data, dict)
            or data.get("day") != datetime.now(ZoneInfo("Europe/Berlin")).date().isoformat()
            or not isinstance(data.get("run_id"), str)
            or not isinstance(data.get("feeds"), dict)
            or set(data["feeds"]) != set(search.DAILY_FEEDS)
            or not all(isinstance(value, str) and value for value in data["feeds"].values())):
        raise RuntimeError("The daily download has not completed for today")
    for feed, etag in data["feeds"].items():
        if s3.head_object(Bucket=os.environ["BUCKET"], Key=f"{feed}.duckdb")["ETag"] != etag:
            raise RuntimeError(f"{feed}.duckdb does not match the completed download")
    return data


def enqueue():
    s3 = boto3.client("s3")
    run = manifest(s3)
    client = boto3.client("dynamodb")
    queue = boto3.client("sqs")
    count = 0
    for item in query(client):
        body = {"sk": item["sk"]["S"], "watch_id": item["watch_id"]["S"], "run_id": run["run_id"]}
        queue.send_message(QueueUrl=os.environ["WATCH_QUEUE"], MessageBody=json.dumps(body))
        count += 1
    if manifest(s3) != run:
        raise RuntimeError("The daily download changed while watches were queued")
    LOG.info("Queued %s watched domains for run %s", count, run["run_id"])


def has_matches(payload):
    matches = payload["matches"]
    return (any(matches[name]["count"] for name in ("sld_exact", "subdomains", "sld_contains"))
            or any(sections for sections in matches["permutations"].values()))


def notify(client, item, run_id, payload):
    domain = item["domain"]["S"]
    address = item["email"]["S"]
    request_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"ioc-watch:{run_id}:{item['watch_id']['S']}"))
    subject = f"Domain Watch: {domain}"
    matches = payload["matches"]
    counts = [
        ("Full SLD matches", str(matches["sld_exact"]["count"])),
        ("Subdomain matches", str(matches["subdomains"]["count"])),
        ("Contains SLD", str(matches["sld_contains"]["count"])),
    ]
    for strategy, permutations in sorted(matches["permutations"].items()):
        if permutations:
            count = len(permutations)
            label = strategy.replace("_", " ").capitalize() + " variations"
            counts.append((label, f"{count} permutation{'s' if count != 1 else ''}"))
    text = "Sign in to ioc.4n6ir.com to review the New or Expired matching domains.\n\n"
    text += "\n".join(f"{label} - {count}" for label, count in counts)
    rows = "".join(
        '<tr><td style="padding:6px 12px 6px 0;border-bottom:1px solid #e5e5e5;">'
        f'{escape(label)}</td><td style="padding:6px 0;text-align:right;white-space:nowrap;'
        f'border-bottom:1px solid #e5e5e5;">{escape(count)}</td></tr>'
        for label, count in counts
    )
    body = (
        '<!doctype html><html lang="en"><head>'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '</head><body style="margin:0;padding:24px;background:#fff;'
        'color:#727272;font:16px/1.5 Arial,Helvetica,sans-serif;">'
        '<table role="presentation" style="width:100%;max-width:500px;'
        'margin:0 auto;border-collapse:collapse;"><tr><td>'
        '<img src="https://cdn.4n6ir.com/uglygreen.png" alt="" width="180" '
        'style="display:block;max-width:100%;height:auto;margin-bottom:24px;">'
        f'<p style="margin:0 0 20px;">Sign in to <a href="{ORIGIN}/" style="color:#267cb9;">ioc.4n6ir.com</a> '
        'to review the New or Expired matching domains.</p>'
        f'<table role="presentation" style="width:100%;border-collapse:collapse;">{rows}</table>'
        '</td></tr></table></body></html>'
    )
    result = client.invoke(
        FunctionName=os.environ["NOTIFY_GATEWAY"], InvocationType="RequestResponse",
        Payload=json.dumps({"request_id": request_id, "to": [address], "subject": subject,
                            "text": text, "html": body}).encode(),
    )
    response = json.loads(result["Payload"].read())
    if result.get("FunctionError"):
        raise RuntimeError("Notify gateway invocation failed")
    local, separator, domain_part = address.rpartition("@")
    normalized = f"{local}@{domain_part.lower()}" if separator else address
    if normalized not in response.get("accepted", []) and normalized not in response.get("already_sent", []):
        raise RuntimeError("Notify gateway did not accept the watch alert")


def process(message, context):
    data = json.loads(message["body"])
    if (not isinstance(data, dict) or set(data) != {"sk", "watch_id", "run_id"}
            or not all(isinstance(value, str) and value for value in data.values())):
        raise ValueError("Invalid watch queue message")
    s3 = boto3.client("s3")
    run = manifest(s3)
    if run["run_id"] != data["run_id"]:
        raise RuntimeError("Watch message does not match the completed download")
    client = boto3.client("dynamodb")
    item = get_watch(client, data["sk"])
    if item is None or item["watch_id"]["S"] != data["watch_id"]:
        return
    domain = item["domain"]["S"]
    payload = search.run(domain, context, feeds=search.DAILY_FEEDS, expected_etags=run["feeds"])
    body = json.dumps(payload).encode("utf-8")
    if len(json.dumps(body.decode("utf-8")).encode("utf-8")) > 4 * 1024 * 1024:
        raise ValueError("Watch result is too large to display")
    if manifest(s3) != run:
        raise RuntimeError("The daily download changed during the watch search")
    key = f"watch/{data['sk'].split('#', 1)[0]}/{domain}/{uuid.uuid4()}.json"
    s3.put_object(Bucket=os.environ["BUCKET"], Key=key, Body=body, ContentType="application/json")
    try:
        updated = client.update_item(
            TableName=os.environ["WATCH_TABLE"],
            Key={"pk": {"S": PARTITION}, "sk": {"S": data["sk"]}},
            UpdateExpression="SET result_key = :result",
            ConditionExpression="watch_id = :watch_id",
            ExpressionAttributeValues={":result": {"S": key}, ":watch_id": {"S": data["watch_id"]}},
            ReturnValues="ALL_OLD",
        )
    except ClientError as error:
        s3.delete_object(Bucket=os.environ["BUCKET"], Key=key)
        if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
            return
        raise
    previous = updated.get("Attributes", {}).get("result_key", {}).get("S")
    if previous:
        s3.delete_object(Bucket=os.environ["BUCKET"], Key=previous)
    if has_matches(payload):
        if manifest(s3) != run:
            raise RuntimeError("The daily download changed before sending the alert")
        current = get_watch(client, data["sk"])
        if current and current["watch_id"]["S"] == data["watch_id"]:
            notify(boto3.client("lambda"), current, run["run_id"], payload)
