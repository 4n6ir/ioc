import base64
import hashlib
import io
import json
import re
import time
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import aws_cdk as cdk
import jwt
import pytest
from aws_cdk.assertions import Template
from cryptography.hazmat.primitives.asymmetric import rsa
from botocore.exceptions import ClientError

from indicator import app as indicator_app
from ioc.ioc_stack import IocStack


def test_indicator_resources():
    app = cdk.App(analytics_reporting=True)
    env = cdk.Environment(account="123456789012", region="us-east-2")
    template = Template.from_stack(IocStack(app, "Test", env=env))
    template.resource_count_is("AWS::ECR::Repository", 0)
    policies = template.find_resources("AWS::IAM::Policy")
    statements = [statement for policy in policies.values()
                  for statement in policy["Properties"]["PolicyDocument"]["Statement"]]
    secret_reads = [statement for statement in statements
                    if statement["Action"] == "secretsmanager:GetSecretValue"]
    assert len(secret_reads) == 2
    assert all("credentials-*" in json.dumps(statement["Resource"]) for statement in secret_reads)
    decrypts = [statement for statement in statements if statement["Action"] == "kms:Decrypt"]
    assert len(decrypts) == 2
    assert all("kms:EncryptionContext:SecretARN" in statement["Condition"]["ArnLike"] for statement in decrypts)
    assert any(
        "s3:PutObject" in statement["Action"]
        and "/temporary/*" in json.dumps(statement.get("Resource"))
        for statement in statements
    )
    assert any(
        any(action.startswith("s3:DeleteObject") for action in (
            [statement["Action"]] if isinstance(statement["Action"], str) else statement["Action"]
        ))
        and "/temporary/*" in json.dumps(statement.get("Resource"))
        for statement in statements
    )

    template.has_resource_properties("AWS::Lambda::Function", {
        "FunctionName": "indicator", "Runtime": "python3.15", "Architectures": ["arm64"],
        "MemorySize": 10240, "EphemeralStorage": {"Size": 10240}, "Timeout": 120,
        "ReservedConcurrentExecutions": 5,
    })
    layers = [resource["Properties"] for resource in template.find_resources("AWS::Lambda::LayerVersion").values()
              if re.fullmatch(r"\d{4}-\d{2}-\d{2} deployment", resource["Properties"].get("Description", ""))]
    assert {layer["Content"]["S3Key"] for layer in layers} == {
        "python3.15/duckdb.zip", "python3.15/PyJWT.zip",
    }
    assert all(layer["CompatibleRuntimes"] == ["python3.15"]
               and layer["CompatibleArchitectures"] == ["arm64"]
               and re.fullmatch(r"\d{4}-\d{2}-\d{2} deployment", layer["Description"])
               for layer in layers)
    template.has_resource_properties("AWS::Lambda::Url", {"AuthType": "AWS_IAM"})
    parameters = template.to_json()["Parameters"]
    account_parameter = next(
        name for name, value in parameters.items()
        if value.get("Default") == "/account/domains"
        and value["Type"] == "AWS::SSM::Parameter::Value<String>"
    )
    distribution_arn = {"Fn::Join": ["", [
        "arn:", {"Ref": "AWS::Partition"},
        ":cloudfront::", {"Ref": account_parameter}, ":distribution/EEMH064LJA6JG",
    ]]}
    template.has_resource_properties("AWS::Lambda::Permission", {
        "Action": "lambda:InvokeFunctionUrl", "Principal": "cloudfront.amazonaws.com",
        "FunctionUrlAuthType": "AWS_IAM", "SourceArn": distribution_arn,
    })
    template.has_resource_properties("AWS::Lambda::Permission", {
        "Action": "lambda:InvokeFunction", "Principal": "cloudfront.amazonaws.com",
        "InvokedViaFunctionUrl": True, "SourceArn": distribution_arn,
    })
    url_id = next(iter(template.find_resources("AWS::Lambda::Url")))
    template.has_resource_properties("AWS::SSM::Parameter", {
        "Name": "/ioc/indicator/function-url",
        "Value": {"Fn::GetAtt": [url_id, "FunctionUrl"]},
    })


@pytest.fixture
def auth(monkeypatch):
    settings = {
        "issuer": "https://issuer-cognito-idp.us-east-1.amazonaws.com/us-east-1_Example",
        "client_id": "indicatorclient",
        "client_secret": "test-client-secret",
    }
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    monkeypatch.setattr(indicator_app, "config", lambda: settings)
    monkeypatch.setattr(
        indicator_app, "jwks_client",
        lambda url: SimpleNamespace(get_signing_key_from_jwt=lambda token: SimpleNamespace(key=key.public_key())),
    )
    calls = []

    def token(nonce=None, groups=None, **extra):
        claims = {
            "iss": settings["issuer"], "aud": settings["client_id"], "sub": "user-1",
            "token_use": "id", "iat": int(time.time()), "exp": int(time.time()) + 900,
            "cognito:groups": ["Indicator"] if groups is None else groups,
        }
        if nonce is not None:
            claims["nonce"] = nonce
        claims.update(extra)
        return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "test-key"})

    def fake_http(url, *, data=None, headers=None):
        calls.append((url, data, headers))
        if url.endswith("/userInfo"):
            return 200, {"sub": "user-1"}
        if url.endswith("/revoke"):
            return 200, {}
        raise AssertionError(f"Unexpected request: {url}")

    monkeypatch.setattr(indicator_app, "http_json", fake_http)
    return SimpleNamespace(settings=settings, token=token, calls=calls, monkeypatch=monkeypatch)


def event(path="/", method="GET", cookies=(), query="", headers=None):
    return {
        "rawPath": path, "rawQueryString": query,
        "requestContext": {"http": {"method": method}},
        "headers": headers or {}, "cookies": list(cookies),
    }


@pytest.fixture
def saved_s3(monkeypatch):
    objects = {}
    s3 = Mock()

    def failure(status):
        return ClientError(
            {"Error": {"Code": str(status)}, "ResponseMetadata": {"HTTPStatusCode": status}}, "S3",
        )

    def put(Bucket, Key, Body, ContentType, Metadata, IfNoneMatch=None, IfMatch=None):
        if IfNoneMatch == "*" and Key in objects:
            raise failure(412)
        if IfMatch is not None and Key not in objects:
            raise failure(404)
        if IfMatch is not None and objects.get(Key, {}).get("ETag") != IfMatch:
            raise failure(412)
        etag = '"' + hashlib.sha256(Body).hexdigest() + '"'
        objects[Key] = {"Body": Body, "ETag": etag, "Metadata": Metadata}
        return {"ETag": etag}

    def delete(Bucket, Key, IfMatch):
        if Key in objects and objects[Key]["ETag"] != IfMatch:
            raise failure(412)
        objects.pop(Key, None)

    def head(Bucket, Key):
        if Key not in objects:
            raise failure(404)
        return objects[Key]

    def get(Bucket, Key):
        return {**head(Bucket, Key), "Body": io.BytesIO(objects[Key]["Body"])}

    s3.put_object.side_effect = put
    s3.delete_object.side_effect = delete
    s3.head_object.side_effect = head
    s3.get_object.side_effect = get
    s3.get_paginator.return_value.paginate.side_effect = lambda **kwargs: [
        {"Contents": [{"Key": key} for key in objects if key.startswith(kwargs["Prefix"])]},
    ]
    monkeypatch.setenv("BUCKET", "test-bucket")
    monkeypatch.setattr(indicator_app.boto3, "client", lambda service: s3)
    monkeypatch.setattr(indicator_app.search, "valid_tlds", lambda: ["com", "io"])
    return SimpleNamespace(client=s3, objects=objects, failure=failure)


def search_event(auth, domain="Lukach.io", **kwargs):
    return event(
        f"/dns/{domain}", method="POST",
        cookies=[f"__Host-id={auth.token()}", "__Host-access=valid"],
        headers={"origin": indicator_app.ORIGIN}, **kwargs,
    )


def browser_cookies(result):
    return [header.split(";", 1)[0] for header in result.get("cookies", [])
            if "Max-Age=0" not in header]


def login_flow(auth, groups=None, nonce_override=None):
    start = indicator_app.handler(event(), None)
    query = parse_qs(urlsplit(start["headers"]["location"]).query)
    flow_cookie = browser_cookies(start)
    flow = indicator_app.unseal(flow_cookie[0].split("=", 1)[1], auth.settings, 600)
    tokens = {
        "id_token": auth.token(nonce=flow["nonce"] if nonce_override is None else nonce_override, groups=groups),
        "access_token": "access-token", "refresh_token": "refresh-token",
    }
    auth.monkeypatch.setattr(indicator_app, "token_request", lambda settings, endpoint, fields: (200, tokens))
    result = indicator_app.handler(
        event("/callback", cookies=flow_cookie, query=f"state={query['state'][0]}&code=code"), None,
    )
    return start, result


def test_login_and_authorized_session(auth):
    start, callback = login_flow(auth)
    query = parse_qs(urlsplit(start["headers"]["location"]).query)
    flow_cookie = browser_cookies(start)[0]
    flow = indicator_app.unseal(flow_cookie.split("=", 1)[1], auth.settings, 600)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(flow["verifier"].encode()).digest()).rstrip(b"=").decode()
    assert start["statusCode"] == 302
    assert urlsplit(start["headers"]["location"]).netloc == "auth.4n6ir.com"
    assert query["client_id"] == ["indicatorclient"]
    assert query["redirect_uri"] == ["https://ioc.4n6ir.com/callback"]
    assert query["code_challenge_method"] == ["S256"]
    assert query["code_challenge"] == [challenge]
    assert callback["statusCode"] == 302
    assert callback["headers"]["location"] == "/"
    session = browser_cookies(callback)
    result = indicator_app.handler(event(cookies=session), None)
    assert result["statusCode"] == 200
    assert "<h2>Indicator R&amp;D</h2>" in result["body"]
    assert '<form id="search-form"' in result["body"]
    assert '<button id="submit"' in result["body"]
    assert '<script src="/indicator.js" defer></script>' in result["body"]
    assert "Forensic Incident Response" not in result["body"]
    assert 'class="tile"' not in result["body"]
    assert "https://cdn.4n6ir.com/uglygreen.png" in result["body"]
    assert '<script src="/logout.js" defer></script>' in result["body"]
    assert result["headers"]["cache-control"] == "no-store"
    assert all("Secure; HttpOnly; SameSite=Lax" in c for c in callback["cookies"])


def test_search_requires_indicator_session_and_returns_json(auth, saved_s3):
    searches = []
    auth.monkeypatch.setattr(
        indicator_app.search, "run",
        lambda domain, context: searches.append(domain) or {"domain": domain},
    )
    assert indicator_app.handler(event("/dns/Lukach.io"), None)["statusCode"] == 401
    no_group = auth.token(groups=["Dashboard"])
    denied = indicator_app.handler(
        event("/dns/Lukach.io", cookies=[f"__Host-id={no_group}", "__Host-access=valid"]), None,
    )
    assert denied["statusCode"] == 403
    assert not searches

    result = indicator_app.handler(
        search_event(auth), None,
    )
    assert result["statusCode"] == 200
    assert result["headers"]["content-type"] == "application/json"
    assert result["headers"]["cache-control"] == "no-store"
    assert json.loads(result["body"]) == {"domain": "lukach.io"}
    assert searches == ["lukach.io"]
    assert saved_s3.objects["temporary/lukach.io.json"]["Body"] == result["body"].encode()
    duplicate = indicator_app.handler(search_event(auth, "LUKACH.IO."), None)
    assert duplicate["statusCode"] == 409
    assert searches == ["lukach.io"]


def test_search_errors_are_reported_without_affecting_login(auth, saved_s3):
    request = search_event(auth)

    def fail(error):
        def run(domain, context):
            raise error
        return run

    auth.monkeypatch.setattr(indicator_app.search, "run", fail(indicator_app.search.InvalidDomain("Bad domain")))
    invalid = indicator_app.handler(request, None)
    assert invalid["statusCode"] == 400
    assert json.loads(invalid["body"]) == {"error": "Bad domain"}
    auth.monkeypatch.setattr(indicator_app.search, "run", fail(OSError("S3 unavailable")))
    unavailable = indicator_app.handler(request, None)
    assert unavailable["statusCode"] == 503
    assert json.loads(unavailable["body"]) == {"error": "Search is temporarily unavailable."}
    assert not saved_s3.objects


def test_search_rejects_oversized_lambda_response(auth, saved_s3):
    auth.monkeypatch.setattr(indicator_app.search, "run", lambda domain, context: {"data": "x" * (5 * 1024 * 1024)})
    result = indicator_app.handler(
        search_event(auth, "example.com"), None,
    )
    assert result["statusCode"] == 413
    assert json.loads(result["body"]) == {"error": "Search result is too large."}
    assert not saved_s3.objects


def test_only_same_origin_authenticated_submit_can_start_search(auth, saved_s3):
    run = Mock(return_value={"domain": "lukach.io"})
    auth.monkeypatch.setattr(indicator_app.search, "run", run)
    assert indicator_app.handler(event("/dns/lukach.io", "POST"), None)["statusCode"] == 401
    cookies = [f"__Host-id={auth.token()}", "__Host-access=valid"]
    assert indicator_app.handler(event("/dns/lukach.io", cookies=cookies), None)["statusCode"] == 405
    assert indicator_app.handler(
        event("/dns/lukach.io", "POST", cookies, headers={"origin": "https://evil.example"}), None,
    )["statusCode"] == 403
    assert indicator_app.handler(event("/dns/lukach.io", "POST", cookies), None)["statusCode"] == 403
    assert indicator_app.handler(search_event(auth, "invalid"), None)["statusCode"] == 400
    assert indicator_app.handler(search_event(auth, "name.invalid"), None)["statusCode"] == 400
    run.assert_not_called()
    saved_s3.client.put_object.assert_not_called()


def test_watch_routes_use_session_identity_and_enforce_origin(auth, monkeypatch):
    claims_token = auth.token(email="user@example.com")
    cookies = [f"__Host-id={claims_token}", "__Host-access=valid"]
    client = Mock()
    add = Mock()
    monkeypatch.setattr(indicator_app.boto3, "client", lambda service: client)
    monkeypatch.setattr(indicator_app.watch, "add", add)
    denied = indicator_app.handler(
        event("/watch/add/example.com", "POST", cookies, headers={"origin": "https://evil.example"}), None,
    )
    assert denied["statusCode"] == 403
    add.assert_not_called()
    accepted = indicator_app.handler(
        event("/watch/add/EXAMPLE.com", "POST", cookies, headers={"origin": indicator_app.ORIGIN}), None,
    )
    assert accepted["statusCode"] == 200
    assert add.call_args.args[1]["sub"] == "user-1"
    assert add.call_args.args[1]["email"] == "user@example.com"
    assert add.call_args.args[2] == "example.com"
    assert indicator_app.handler(event("/watch", cookies=[]), None)["statusCode"] == 401


def test_watch_listing_and_results_are_scoped_to_session(auth, monkeypatch):
    cookies = [f"__Host-id={auth.token(email='user@example.com')}", "__Host-access=valid"]
    client = Mock()
    query = Mock(return_value=iter([{"domain": {"S": "example.com"}}]))
    lookup = Mock(return_value=None)
    monkeypatch.setattr(indicator_app.boto3, "client", lambda service: client)
    monkeypatch.setattr(indicator_app.watch, "query", query)
    monkeypatch.setattr(indicator_app.watch, "get_watch", lookup)
    listing = indicator_app.handler(event("/watch", cookies=cookies), None)
    assert json.loads(listing["body"]) == {"domains": ["example.com"]}
    owner = indicator_app.watch.owner_key({"sub": "user-1"})
    assert query.call_args.kwargs["prefix"] == owner + "#"
    missing = indicator_app.handler(event("/watch/results/example.com", cookies=cookies), None)
    assert missing["statusCode"] == 404
    assert lookup.call_args.args[1] == f"{owner}#example.com"


def test_watch_result_download_uses_latest_owned_result(auth, monkeypatch):
    cookies = [f"__Host-id={auth.token()}", "__Host-access=valid"]
    client = Mock()
    lookup = Mock(return_value={"result_key": {"S": "watch/owned.json"}})
    raw = b'{"domain": "example.com"}'
    client.get_object.side_effect = lambda **kwargs: {"Body": io.BytesIO(raw)}
    monkeypatch.setenv("BUCKET", "bucket")
    monkeypatch.setattr(indicator_app.boto3, "client", lambda service: client)
    monkeypatch.setattr(indicator_app.watch, "get_watch", lookup)

    loaded = indicator_app.handler(event("/watch/results/example.com", cookies=cookies), None)
    downloaded = indicator_app.handler(event("/watch/results/example.com", cookies=cookies, query="download=1"), None)
    assert loaded["body"].encode() == raw
    assert "content-disposition" not in loaded["headers"]
    assert downloaded["body"] == loaded["body"]
    assert downloaded["headers"]["content-disposition"] == 'attachment; filename="example.com.json"'
    client.get_object.assert_called_with(Bucket="bucket", Key="watch/owned.json")
    owner = indicator_app.watch.owner_key({"sub": "user-1"})
    assert lookup.call_args.args[1] == f"{owner}#example.com"
    lookup.return_value = None
    missing = indicator_app.handler(event("/watch/results/example.com", cookies=cookies, query="download=1"), None)
    assert missing["statusCode"] == 404
    assert "content-disposition" not in missing["headers"]
    assert indicator_app.handler(event("/watch/results/example.com", query="download=1"), None)["statusCode"] == 401


@pytest.mark.parametrize("replacement", [False, True])
def test_pending_search_blocks_duplicate_and_feed_cleanup_prevents_publish(auth, saved_s3, replacement):
    nested = []

    def run(domain, context):
        nested.append(indicator_app.handler(search_event(auth, domain), None)["statusCode"])
        saved_s3.objects.clear()
        if replacement:
            saved_s3.objects[f"temporary/{domain}.json"] = {
                "Body": b"new reservation", "ETag": '"new"', "Metadata": {"state": "pending"},
            }
        return {"domain": domain}

    auth.monkeypatch.setattr(indicator_app.search, "run", run)
    result = indicator_app.handler(search_event(auth), None)
    assert nested == [409]
    assert result["statusCode"] == 409
    if replacement:
        assert saved_s3.objects["temporary/lukach.io.json"]["Body"] == b"new reservation"
    else:
        assert not saved_s3.objects


def test_saved_results_are_sorted_loaded_and_downloaded_without_search(auth, saved_s3):
    raw = b'{"domain": "a.com", "matches": []}'
    saved_s3.objects.update({
        "temporary/z.io.json": {"Body": b'{}', "Metadata": {"state": "complete"}},
        "temporary/a.com.json": {"Body": raw, "Metadata": {"state": "complete"}},
        "temporary/pending.io.json": {"Body": b"reservation", "Metadata": {"state": "pending"}},
    })
    saved_s3.client.get_paginator.return_value.paginate.return_value = [
        {"Contents": [{"Key": "temporary/z.io.json"}, {"Key": "temporary/pending.io.json"}]},
        {"Contents": [{"Key": "temporary/a.com.json"}]},
    ]
    saved_s3.client.get_paginator.return_value.paginate.side_effect = None
    run = Mock()
    auth.monkeypatch.setattr(indicator_app.search, "run", run)
    cookies = [f"__Host-id={auth.token()}", "__Host-access=valid"]
    listed = indicator_app.handler(event("/temporary", cookies=cookies), None)
    assert json.loads(listed["body"]) == {"domains": ["a.com", "z.io"]}
    loaded = indicator_app.handler(event("/results/a.com", cookies=cookies), None)
    assert loaded["body"].encode() == raw
    downloaded = indicator_app.handler(event("/results/a.com", cookies=cookies, query="download=1"), None)
    assert downloaded["body"] == loaded["body"]
    assert downloaded["headers"]["content-disposition"] == 'attachment; filename="a.com.json"'
    assert indicator_app.handler(event("/results/missing.com", cookies=cookies), None)["statusCode"] == 404
    assert indicator_app.handler(event("/results/pending.io", cookies=cookies), None)["statusCode"] == 409
    for path in ("/temporary", "/results/a.com", "/tlds"):
        assert indicator_app.handler(event(path), None)["statusCode"] == 401
    run.assert_not_called()


@pytest.mark.parametrize("path", ["/temporary", "/results/a.com", "/tlds", "/dns/a.com"])
def test_expired_data_requests_return_json_without_cognito_redirect(auth, path):
    expired = auth.token(exp=int(time.time()) - 1)
    result = indicator_app.handler(event(path, cookies=[f"__Host-id={expired}"]), None)
    assert result["statusCode"] == 401
    assert result["headers"]["content-type"] == "application/json"
    assert "location" not in result["headers"]
    assert "Reload the page to sign in again." in json.loads(result["body"])["error"]
    assert all("Max-Age=0" in value for value in result["cookies"])
    assert indicator_app.handler(event(), None)["statusCode"] == 302


def test_data_authentication_failure_returns_json(auth):
    auth.monkeypatch.setattr(indicator_app, "config", Mock(side_effect=indicator_app.AuthServiceError("unavailable")))
    result = indicator_app.handler(event("/temporary"), None)
    assert result["statusCode"] == 503
    assert json.loads(result["body"]) == {"error": "Authentication is temporarily unavailable."}
    assert "location" not in result["headers"]


def test_saved_result_storage_errors_are_not_hidden(auth, saved_s3):
    saved_s3.client.put_object.side_effect = saved_s3.failure(403)
    run = Mock()
    auth.monkeypatch.setattr(indicator_app.search, "run", run)
    assert indicator_app.handler(search_event(auth), None)["statusCode"] == 503
    run.assert_not_called()


def test_result_response_enforces_exact_serialized_limit():
    base = indicator_app.result_response("", "example.com", download=True)
    size = len(json.dumps(base).encode("utf-8"))
    body = "x" * (5 * 1024 * 1024 - size)
    accepted = indicator_app.result_response(body, "example.com", download=True)
    assert accepted["statusCode"] == 200
    assert len(json.dumps(accepted).encode("utf-8")) == 5 * 1024 * 1024
    assert indicator_app.result_response(body + "x", "example.com", download=True)["statusCode"] == 413


def test_indicator_page_escapes_account_and_authorizes_its_styles(auth):
    token = auth.token(email='user"><script>alert(1)</script>')
    result = indicator_app.handler(event(cookies=[f"__Host-id={token}", "__Host-access=valid"]), None)
    assert "user&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;" in result["body"]
    assert '<script>alert(1)</script>' not in result["body"]
    style = result["body"].split("<style>", 1)[1].split("</style>", 1)[0]
    digest = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
    assert f"style-src 'sha256-{digest}'" in result["headers"]["content-security-policy"]


def test_callback_rejects_bad_state_nonce_and_missing_group(auth):
    start = indicator_app.handler(event(), None)
    result = indicator_app.handler(event("/callback", cookies=browser_cookies(start), query="state=bad&code=x"), None)
    assert result["statusCode"] == 400
    _, result = login_flow(auth, nonce_override="wrong")
    assert result["statusCode"] != 200 and result["statusCode"] != 302
    _, result = login_flow(auth, groups=["Dashboard"])
    assert result["statusCode"] == 403


def test_rejects_wrong_audience_and_group_on_existing_session(auth):
    wrong_audience = auth.token(aud="dashboardclient")
    result = indicator_app.handler(event(cookies=[f"__Host-id={wrong_audience}"]), None)
    assert result["statusCode"] == 302
    no_group = auth.token(groups=["Dashboard"])
    result = indicator_app.handler(event(cookies=[f"__Host-id={no_group}", "__Host-access=valid"]), None)
    assert result["statusCode"] == 403
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    forged = jwt.encode({
        "iss": auth.settings["issuer"], "aud": auth.settings["client_id"], "sub": "user-1",
        "token_use": "id", "iat": int(time.time()), "exp": int(time.time()) + 900,
        "cognito:groups": ["Indicator"],
    }, other_key, algorithm="RS256", headers={"kid": "test-key"})
    assert indicator_app.handler(event(cookies=[f"__Host-id={forged}"]), None)["statusCode"] == 302


def test_refresh_rotates_session_and_does_not_extend_expiry(auth):
    expires = time.time() + 300
    old = indicator_app.session_cookies({
        "id_token": auth.token(exp=int(time.time()) - 1),
        "access_token": "old-access", "refresh_token": "old-refresh",
    }, auth.settings, expires)
    tokens = {"id_token": auth.token(), "access_token": "new-access", "refresh_token": "new-refresh"}
    auth.monkeypatch.setattr(indicator_app, "token_request", lambda settings, endpoint, fields: (200, tokens))
    result = indicator_app.handler(event(cookies=browser_cookies({"cookies": old})), None)
    assert result["statusCode"] == 200
    new_refresh = next(c for c in browser_cookies(result) if c.startswith("__Host-refresh="))
    value = indicator_app.unseal(new_refresh.split("=", 1)[1], auth.settings, 86400)
    assert value == {"token": "new-refresh", "expires": expires}


def test_logout_revokes_indicator_and_redirects_through_cognito(auth):
    _, callback = login_flow(auth)
    session = browser_cookies(callback)
    denied = indicator_app.handler(event("/logout", "POST", session, headers={"origin": "https://evil.example"}), None)
    assert denied["statusCode"] == 403
    calls = []
    auth.monkeypatch.setattr(
        indicator_app, "token_request",
        lambda settings, endpoint, fields: (calls.append((endpoint, fields)) or (200, {})),
    )
    result = indicator_app.handler(event("/logout", "POST", session, headers={"origin": indicator_app.ORIGIN}), None)
    assert calls == [("revoke", {"token": "refresh-token", "client_id": "indicatorclient"})]
    assert result["statusCode"] == 200
    logout_url = urlsplit(json.loads(result["body"])["logout_url"])
    assert (logout_url.scheme, logout_url.netloc, logout_url.path) == ("https", "auth.4n6ir.com", "/logout")
    assert parse_qs(logout_url.query) == {
        "client_id": ["indicatorclient"], "logout_uri": ["https://ioc.4n6ir.com/"],
    }
    assert all("Max-Age=0" in c for c in result["cookies"][:-1])
    assert browser_cookies(result) == ["__Host-signed-out=1"]
    redirect = indicator_app.handler(event(cookies=browser_cookies(result)), None)
    assert redirect["headers"]["location"] == "/signed-out"
    assert "Max-Age=0" in redirect["cookies"][0]
    script = indicator_app.handler(event("/logout.js"), None)
    assert script["headers"]["content-type"] == "application/javascript; charset=utf-8"
    assert hashlib.sha256(b"").hexdigest() in script["body"]


def test_signed_out_page_matches_authenticated_design(auth):
    result = indicator_app.handler(event("/signed-out"), None)
    assert result["statusCode"] == 200
    assert "<h2>Indicator R&amp;D</h2>" in result["body"]
    assert "https://cdn.4n6ir.com/uglygreen.png" in result["body"]
    assert '<div class="notice" role="status">' in result["body"]
    assert "<strong>Signed out.</strong>" in result["body"]
    assert "Other applications may still be signed in." in result["body"]
    assert '<a href="/login">Sign in</a>' in result["body"]
    assert "<h3" not in result["body"]


def test_rejects_duplicate_session_cookies(auth):
    result = indicator_app.handler(event(cookies=["__Host-id=one", "__Host-id=two"]), None)
    assert result["statusCode"] == 400


def test_configuration_fails_over_and_fails_closed(monkeypatch, auth):
    seen = []

    def load(region):
        seen.append(region)
        if region == "us-east-1":
            raise indicator_app.AuthServiceError("unavailable")
        return auth.settings

    monkeypatch.setattr(indicator_app, "load_region", load)
    assert indicator_app.config_for_interval(123) == auth.settings
    assert seen == ["us-east-1", "us-west-2"]
    indicator_app.config_for_interval.cache_clear()


def test_revocation_failure_does_not_report_success(auth):
    _, callback = login_flow(auth)
    auth.monkeypatch.setattr(indicator_app, "token_request", lambda settings, endpoint, fields: (500, {}))
    result = indicator_app.handler(
        event("/logout", "POST", browser_cookies(callback), headers={"origin": indicator_app.ORIGIN}), None,
    )
    assert result["statusCode"] == 503
    assert "cookies" not in result


def test_invalid_refresh_cookie_cannot_authenticate(auth):
    result = indicator_app.handler(event(cookies=["__Host-refresh=tampered"]), None)
    assert result["statusCode"] == 302
    assert urlsplit(result["headers"]["location"]).path == "/oauth2/authorize"


def test_configuration_failure_returns_error_not_session(auth):
    def unavailable():
        raise indicator_app.AuthServiceError("unavailable")

    auth.monkeypatch.setattr(indicator_app, "config", unavailable)
    result = indicator_app.handler(event(), None)
    assert result["statusCode"] == 503
    assert "location" not in result["headers"]


def test_real_jwks_client_verifies_signed_tokens(auth):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
    jwk.update({"kid": "signing-key", "use": "sig", "alg": "RS256"})
    requests = []

    def fake_http(url, *, data=None, headers=None):
        requests.append(url)
        return 200, {"keys": [jwk]}

    auth.monkeypatch.setattr(indicator_app, "http_json", fake_http)
    client = indicator_app.CognitoJWKClient("https://example.invalid/jwks")
    auth.monkeypatch.setattr(indicator_app, "jwks_client", lambda url: client)
    token = jwt.encode({
        "iss": auth.settings["issuer"], "aud": auth.settings["client_id"], "sub": "user-1",
        "token_use": "id", "iat": int(time.time()), "exp": int(time.time()) + 900,
    }, key, algorithm="RS256", headers={"kid": "signing-key"})
    assert indicator_app.verify_id(token, auth.settings)["sub"] == "user-1"
    assert indicator_app.verify_id(token, auth.settings)["sub"] == "user-1"
    assert len(requests) == 1
