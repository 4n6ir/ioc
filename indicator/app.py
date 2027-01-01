import base64
import hashlib
import html
import hmac
import json
import logging
import os
import re
import secrets
import time
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, unquote, urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

import boto3
import jwt
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from cryptography.fernet import Fernet, InvalidToken as InvalidCookie

if __package__:
    from . import indicator as search
    from . import watch
else:
    import indicator as search
    import watch


LOG = logging.getLogger(__name__)
ORIGIN = "https://ioc.4n6ir.com"
AUTH = "https://auth.4n6ir.com"
REGIONS = ("us-east-1", "us-west-2")
COOKIE_NAMES = ("flow", "id", "access", "refresh")
AWS_CONFIG = Config(connect_timeout=2, read_timeout=3, retries={"max_attempts": 1})
RESULT_PREFIX = "temporary/"
PAGE_STYLE = """
*{box-sizing:border-box}body{margin:0;padding:50px;background:#fff;color:#727272;font:14px/1.5 "Noto Sans","Helvetica Neue",Helvetica,Arial,sans-serif}
a{color:#267cb9;text-decoration:none}a:hover,a:focus{color:#069;text-decoration:underline}
.signout{border:0;padding:0;background:none;color:#267cb9;font:inherit;cursor:pointer}.signout:hover,.signout:focus-visible{color:#069;text-decoration:underline}
.wrapper{display:flex;flex-direction:column;max-width:860px;min-height:calc(100vh - 100px);margin:0 auto}
.topbar{display:flex;justify-content:flex-end;align-items:center;flex-wrap:wrap;gap:20px;min-height:32px;margin-bottom:20px;overflow-wrap:anywhere}
.layout{display:grid;grid-template-columns:270px minmax(0,500px);justify-content:space-between;gap:40px}
.brand img{display:block;width:270px;max-width:100%}
h2{color:#393939;font-size:21px;line-height:1.1;margin:0 0 20px}
p{margin:0 0 20px}.content{padding-bottom:50px}
.notice{padding:16px 20px;border:1px solid #d5e0e7;border-radius:8px;background:#f8fafb}
.notice p{margin:0}.notice p+p{margin-top:8px}
footer{margin-top:auto}
input,button{font:inherit}button,input,a{-webkit-tap-highlight-color:transparent}
button:focus-visible,a:focus-visible,input:focus-visible{outline:2px solid #267cb9;outline-offset:3px}
.search-form label{display:block;color:#393939;margin-bottom:8px;font-weight:600}
.search-controls{display:flex;gap:8px;align-items:center}.search-controls input{min-width:0;width:100%;flex:1;border:1px solid #b9c5cc;border-radius:6px;padding:10px 12px;color:#393939;background:#fff;font-size:16px;min-height:44px}
.action{display:inline-flex;align-items:center;justify-content:center;gap:6px;border:1px solid #b9c5cc;border-radius:6px;background:#f8fafb;color:#267cb9;padding:10px;min-width:44px;min-height:44px;cursor:pointer}
.action:hover{background:#eef4f7}.action.primary{background:#267cb9;border-color:#267cb9;color:#fff}.action:disabled{opacity:.45;cursor:not-allowed}
.views{display:flex;gap:8px;margin:0 0 20px}.views button[aria-pressed="true"]{background:#267cb9;border-color:#267cb9;color:#fff}
.saved-list .domain-link{flex:1}
.icon{width:20px;height:20px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;flex-shrink:0}
.hint{font-size:13px;margin:8px 0 16px}.status{margin:0 0 16px;overflow-wrap:anywhere}.status:empty{display:none}
.saved-list{list-style:none;margin:0 0 20px;padding:0;border-top:1px solid #e5e5e5}.saved-list li{display:flex;align-items:center;gap:8px;border-bottom:1px solid #e5e5e5;padding:4px 0}
.download{display:inline-flex;align-items:center;justify-content:center;width:44px;min-height:44px;flex-shrink:0}.domain-link{overflow-wrap:anywhere;padding:8px 0;min-height:44px;display:flex;align-items:center}
.result{min-width:0}.result h3{color:#393939;font-size:16px;overflow-wrap:anywhere}.result pre{background:#f8fafb;border:1px solid #e5e5e5;border-radius:6px;padding:16px;font:13px/1.6 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;overflow-wrap:anywhere;max-height:65vh;overflow:auto;margin:0}
.result-meta{font-size:13px;overflow-wrap:anywhere;margin-bottom:12px}.match-legend{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:16px;font-size:13px}
.match-exact{background:#fff0e4;color:#983d00}.match-variation{background:#e9f4fb;color:#1f5c85}mark{border-radius:3px;padding:0 2px;font-weight:600}.match-legend span{border-radius:4px;padding:3px 8px}
.match-group{border:1px solid #d5e0e7;border-radius:6px;margin:0 0 12px;overflow:hidden}.match-group summary{cursor:pointer;min-height:44px;padding:12px;background:#f8fafb;color:#393939;overflow-wrap:anywhere;font-weight:600}.match-group[open]>summary{border-bottom:1px solid #d5e0e7}
.match-group summary:focus-visible,.raw-json summary:focus-visible{outline:2px solid #267cb9;outline-offset:-3px}.match-group.exact>summary{color:#983d00}.match-group.variation>summary{color:#1f5c85}
.match-list{margin:0;padding:0 16px 0 40px}.match-list li{padding:12px 0;border-bottom:1px solid #e5e5e5}.match-list li:last-child{border-bottom:0}.match-domain{color:#393939;overflow-wrap:anywhere}
.match-tags{display:flex;flex-wrap:wrap;gap:6px;margin-top:6px}.match-tag{font-size:12px;border:1px solid #d5e0e7;border-radius:12px;padding:1px 8px;color:#52616b;background:#f8fafb}
.match-tag.new{color:#246439;background:#eef8f0}.match-tag.expired{color:#735022;background:#fff7e9}.match-tag.malware{color:#9b3030;background:#fff0f0}
.match-note{margin:0;padding:12px 16px;font-size:13px}.permutation-heading{font-size:14px;font-weight:600;color:#393939;overflow-wrap:anywhere;margin:0;padding:12px 16px;background:#f8fafb}.raw-json{margin-top:20px}.raw-json summary{cursor:pointer;padding:10px 0;min-height:44px;color:#267cb9}
@media(max-width:960px){.layout{grid-template-columns:1fr;gap:20px}.content{border:1px solid #e5e5e5;border-width:1px 0;padding:20px 0;margin-bottom:20px}}
@media(max-width:480px){body{padding:15px}.wrapper{min-height:calc(100vh - 30px)}.topbar{gap:10px}.brand img{margin:0 auto}}
"""
PAGE_STYLE_HASH = base64.b64encode(hashlib.sha256(PAGE_STYLE.encode()).digest()).decode()
EMPTY_PAYLOAD_HASH = hashlib.sha256(b"").hexdigest()
LOGOUT_SCRIPT = (
    "document.getElementById('logout').addEventListener('click', async () => {"
    "try {"
    f"const result = await fetch('/logout', {{method: 'POST', headers: "
    f"{{'x-amz-content-sha256': '{EMPTY_PAYLOAD_HASH}'}}}});"
    "if (!result.ok) throw new Error();"
    "const target = new URL((await result.json()).logout_url);"
    f"if (target.origin !== '{AUTH}' || target.pathname !== '/logout') throw new Error();"
    "location.assign(target.href);"
    "} catch { document.getElementById('error').textContent = 'Sign-out failed. Please try again.'; }"
    "});"
)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


HTTP = build_opener(NoRedirect())


class AuthServiceError(Exception):
    pass


class InvalidRequest(Exception):
    pass


def response(status, body="", location=None, cookies=()):
    headers = {
        "cache-control": "no-store",
        "content-type": "text/html; charset=utf-8",
        "content-security-policy": (
            "default-src 'none'; script-src 'self'; connect-src 'self'; "
            f"style-src 'sha256-{PAGE_STYLE_HASH}'; img-src https://cdn.4n6ir.com; "
            "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        ),
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
    }
    if location:
        headers["location"] = location
    result = {"statusCode": status, "headers": headers, "body": body}
    if cookies:
        result["cookies"] = list(cookies)
    return result


def cookie(name, value, max_age):
    result = f"__Host-{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}"
    if len(result) > 4000:
        raise AuthServiceError("Session cookie exceeds browser limit")
    return result


def clear_cookies():
    return [cookie(name, "", 0) for name in COOKIE_NAMES]


def indicator_page(claims=None):
    email = claims.get("email") if claims is not None else None
    account = f"<span>{html.escape(email)}</span>" if isinstance(email, str) else ""
    if claims is not None:
        account += '<button class="signout" id="logout" type="button">Sign out</button>'
        content = """<nav class="views" aria-label="Indicator views">
<button id="research-view-button" class="action" type="button" aria-pressed="true" aria-controls="research-view">Research</button>
<button id="watch-view-button" class="action" type="button" aria-pressed="false" aria-controls="watch-view">Watch</button>
</nav><section id="research-view">
<form id="search-form" class="search-form">
<label for="domain">Domain</label><div class="search-controls">
<input id="domain" name="domain" type="text" placeholder="4n6ir.com" required maxlength="253"
autocomplete="off" autocapitalize="none" spellcheck="false" inputmode="url" aria-describedby="domain-hint">
<button id="submit" class="action primary" type="submit" disabled>Submit</button>
<button id="refresh" class="action" type="button" aria-label="Refresh saved domains" title="Refresh saved domains">
<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 7v5h-5M4 17v-5h5M6 7a7 7 0 0 1 12-1l2 3M18 17a7 7 0 0 1-12 1l-2-3"/></svg>
</button></div>
<p id="domain-hint" class="hint">Enter a domain with a valid TLD. Saved domains cannot be submitted again until the feeds refresh.</p>
</form><p id="status" class="status" role="status" aria-live="polite"></p>
<p id="error" class="status" role="alert"></p>
<ul id="saved-domains" class="saved-list" aria-label="Saved domains"></ul>
</section><section id="watch-view" hidden>
<form id="watch-form" class="search-form">
<label for="watch-domain">Domain</label><div class="search-controls">
<input id="watch-domain" name="domain" type="text" placeholder="4n6ir.com" required maxlength="253"
autocomplete="off" autocapitalize="none" spellcheck="false" inputmode="url" aria-describedby="watch-hint">
<button id="watch-submit" class="action primary" type="submit" disabled>Add</button></div>
<p id="watch-hint" class="hint">Enter a domain with a valid TLD to receive daily alerts.</p>
</form><p id="watch-status" class="status" role="status" aria-live="polite"></p>
<p id="watch-error" class="status" role="alert"></p>
<ul id="watched-domains" class="saved-list" aria-label="Watched domains"></ul></section>
<section id="result" class="result" aria-label="Saved search result" hidden>
<h3 id="result-domain"></h3><p id="result-meta" class="result-meta"></p>
<div class="match-legend" aria-label="Match highlights"><span class="match-exact">Full SLD text</span>
<span class="match-variation">Variation text</span></div>
<div id="result-groups"></div><details class="raw-json"><summary>Raw JSON</summary>
<pre id="result-json" tabindex="0"></pre></details></section>
<noscript>JavaScript is required to search and sign out.</noscript>
<script src="/logout.js" defer></script><script src="/indicator.js" defer></script>"""
    else:
        account = '<a href="/login">Sign in</a>'
        content = ('<div class="notice" role="status"><p><strong>Signed out.</strong></p>'
                   '<p>Other applications may still be signed in.</p></div>')
    year = datetime.now(timezone.utc).year
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Indicator R&amp;D | 4n6ir.com</title>
<link rel="icon" href="https://cdn.4n6ir.com/favicon.ico" type="image/x-icon">
<style>{PAGE_STYLE}</style></head><body><div class="wrapper">
<div class="topbar">{account}</div>
<div class="layout"><header class="brand"><img src="https://cdn.4n6ir.com/uglygreen.png" alt="4n6ir logo"></header>
<main class="content"><h2>Indicator R&amp;D</h2>
{content}
</main></div><footer><p>&copy; {year} 4n6ir.com</p></footer>
</div></body></html>"""


def request_cookies(event):
    result = {}
    for header in event.get("cookies", []):
        for item in header.split(";"):
            name, separator, value = item.strip().partition("=")
            if separator and name.startswith("__Host-"):
                if name in result:
                    raise InvalidRequest("Duplicate cookie")
                result[name] = value
    return result


def load_region(region):
    account = os.environ["COGNITO_ACCOUNT"]
    if not re.fullmatch(r"\d{12}", account):
        raise AuthServiceError("Invalid Cognito account")
    ssm = boto3.client("ssm", region_name=region, config=AWS_CONFIG)
    expected = {f"/cognito/{name}" for name in ("issuer", "secret")}
    arns = {}
    paginator = ssm.get_paginator("describe_parameters")
    for page in paginator.paginate(Shared=True, ParameterFilters=[
        {"Key": "Name", "Option": "Equals", "Values": sorted(expected)},
    ]):
        for parameter in page.get("Parameters", []):
            name = parameter["Name"]
            arn = parameter["ARN"]
            if name in expected:
                if name in arns and arns[name] != arn:
                    raise AuthServiceError("Ambiguous shared Cognito parameter")
                arns[name] = arn
    for name in expected:
        if arns.get(name) != f"arn:aws:ssm:{region}:{account}:parameter{name}":
            raise AuthServiceError("Missing or unexpected shared Cognito parameter")
    issuer = ssm.get_parameter(Name=arns["/cognito/issuer"])["Parameter"]["Value"]
    secret_arn = ssm.get_parameter(Name=arns["/cognito/secret"])["Parameter"]["Value"]
    if not re.fullmatch(r"https://issuer-cognito-idp\.us-east-1\.amazonaws\.com/us-east-1_[A-Za-z0-9]+", issuer):
        raise AuthServiceError("Invalid Cognito issuer")
    if not re.fullmatch(
        rf"arn:aws:secretsmanager:{region}:{account}:secret:credentials-[A-Za-z0-9/_+=.@-]+",
        secret_arn,
    ):
        raise AuthServiceError("Invalid Cognito secret ARN")
    client = boto3.client("secretsmanager", region_name=region, config=AWS_CONFIG)
    credentials = json.loads(client.get_secret_value(SecretId=secret_arn)["SecretString"])["Indicator"]
    client_id, client_secret = credentials["CLIENT_ID"], credentials["CLIENT_SECRET"]
    if not re.fullmatch(r"[a-z0-9]+", client_id) or not isinstance(client_secret, str) or not client_secret:
        raise AuthServiceError("Invalid Indicator credentials")
    return {"issuer": issuer, "client_id": client_id, "client_secret": client_secret}


@lru_cache(maxsize=1)
def config_for_interval(interval):
    for region in REGIONS:
        try:
            return load_region(region)
        except (BotoCoreError, ClientError, AuthServiceError, KeyError, TypeError, ValueError) as error:
            LOG.warning("Cognito configuration unavailable in %s: %s", region, type(error).__name__)
    raise AuthServiceError("Cognito configuration unavailable")


def config():
    return config_for_interval(int(time.time()) // 300)


def cipher(settings):
    key = hashlib.sha256(b"4n6ir indicator cookies:" + settings["client_secret"].encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def seal(value, settings):
    return cipher(settings).encrypt(json.dumps(value, separators=(",", ":")).encode()).decode()


def unseal(value, settings, ttl):
    if len(value) > 4000:
        return None
    try:
        result = json.loads(cipher(settings).decrypt(value.encode(), ttl=ttl))
        return result if isinstance(result, dict) else None
    except (InvalidCookie, ValueError, UnicodeError):
        return None


def http_json(url, *, data=None, headers=None):
    request = Request(url, data=data, headers=headers or {})
    try:
        with HTTP.open(request, timeout=5) as result:
            status, body = result.status, result.read(1024 * 1024 + 1)
    except HTTPError as error:
        status, body = error.code, error.read(1024 * 1024 + 1)
    if len(body) > 1024 * 1024:
        raise AuthServiceError("Cognito response too large")
    if not body:
        return status, {}
    try:
        parsed = json.loads(body)
    except (ValueError, UnicodeError) as error:
        raise AuthServiceError("Invalid Cognito response") from error
    if not isinstance(parsed, dict):
        raise AuthServiceError("Invalid Cognito response")
    return status, parsed


def token_request(settings, endpoint, fields):
    credentials = f'{settings["client_id"]}:{settings["client_secret"]}'.encode()
    return http_json(
        f"{AUTH}/oauth2/{endpoint}", data=urlencode(fields).encode(),
        headers={
            "Authorization": "Basic " + base64.b64encode(credentials).decode(),
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )


class CognitoJWKClient(jwt.PyJWKClient):
    def fetch_data(self):
        status, data = http_json(self.uri)
        if status != 200 or not isinstance(data.get("keys"), list):
            raise jwt.PyJWKClientError("Invalid Cognito signing keys")
        if self.jwk_set_cache is not None:
            self.jwk_set_cache.put(data)
        return data


@lru_cache(maxsize=4)
def jwks_client(url):
    return CognitoJWKClient(url, cache_jwk_set=True, lifespan=3600)


def verify_id(token, settings, nonce=None):
    if not isinstance(token, str) or len(token) > 4000:
        raise jwt.InvalidTokenError("Invalid token")
    header = jwt.get_unverified_header(token)
    if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
        raise jwt.InvalidTokenError("Invalid token header")
    pool = settings["issuer"].rsplit("/", 1)[1]
    key = None
    for region in REGIONS:
        url = f"https://issuer-cognito-idp.{region}.amazonaws.com/{pool}/.well-known/jwks.json"
        try:
            key = jwks_client(url).get_signing_key_from_jwt(token).key
            break
        except (jwt.PyJWKClientError, AuthServiceError, URLError, TimeoutError) as error:
            LOG.warning("Cognito signing key unavailable in %s: %s", region, type(error).__name__)
    if key is None:
        raise AuthServiceError("Cognito signing key unavailable")
    claims = jwt.decode(
        token, key, algorithms=["RS256"], audience=settings["client_id"], issuer=settings["issuer"],
        options={"require": ["exp", "iat", "sub", "iss", "aud", "token_use"]},
    )
    if claims["token_use"] != "id" or not isinstance(claims["sub"], str) or not claims["sub"]:
        raise jwt.InvalidTokenError("Invalid token claims")
    if nonce is not None and (not isinstance(claims.get("nonce"), str)
                              or not hmac.compare_digest(claims["nonce"], nonce)):
        raise jwt.InvalidTokenError("Invalid token nonce")
    return claims


def active(access_token, claims):
    if not access_token:
        return False
    status, result = http_json(
        f"{AUTH}/oauth2/userInfo", headers={"Authorization": f"Bearer {access_token}"},
    )
    if status == 200:
        return result.get("sub") == claims["sub"]
    if 400 <= status < 500:
        return False
    raise AuthServiceError("Cognito session check failed")


def authorized(claims):
    groups = claims.get("cognito:groups")
    return isinstance(groups, list) and "Indicator" in groups


def start_login(settings):
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    query = urlencode({
        "response_type": "code", "client_id": settings["client_id"],
        "redirect_uri": f"{ORIGIN}/callback", "scope": "openid email profile",
        "state": state, "nonce": nonce, "code_challenge_method": "S256",
        "code_challenge": challenge,
    })
    flow = seal({"state": state, "verifier": verifier, "nonce": nonce}, settings)
    return response(302, location=f"{AUTH}/oauth2/authorize?{query}",
                    cookies=[*(cookie(name, "", 0) for name in COOKIE_NAMES if name != "flow"),
                             cookie("signed-out", "", 0),
                             cookie("flow", flow, 600)])


def session_cookies(tokens, settings, expires):
    if any(not isinstance(tokens.get(name), str) or not tokens[name]
           for name in ("id_token", "access_token", "refresh_token")):
        raise AuthServiceError("Incomplete token response")
    remaining = max(0, int(expires - time.time()))
    return [
        cookie("id", tokens["id_token"], remaining),
        cookie("access", tokens["access_token"], remaining),
        cookie("refresh", seal({"token": tokens["refresh_token"], "expires": expires}, settings), remaining),
    ]


def refresh_session(cookies, settings):
    refresh = unseal(cookies.get("__Host-refresh", ""), settings, 86400)
    if not refresh or not isinstance(refresh.get("token"), str) or not isinstance(refresh.get("expires"), (int, float)):
        return None
    if refresh["expires"] <= time.time():
        return None
    status, tokens = token_request(settings, "token", {
        "grant_type": "refresh_token", "client_id": settings["client_id"], "refresh_token": refresh["token"],
    })
    if 400 <= status < 500:
        return None
    if status != 200:
        raise AuthServiceError("Cognito token refresh failed")
    claims = verify_id(tokens.get("id_token"), settings)
    return claims, session_cookies(tokens, settings, refresh["expires"]), tokens["access_token"]


class ResultConflict(Exception):
    pass


def json_response(status, payload, cookies=()):
    result = response(status, json.dumps(payload), cookies=cookies)
    result["headers"]["content-type"] = "application/json"
    return result


def is_data_path(path):
    return path in ("/tlds", "/temporary", "/watch") or path.startswith(("/dns/", "/results/", "/watch/"))


def result_response(body, domain, cookies=(), download=False):
    result = response(200, body, cookies=cookies)
    result["headers"]["content-type"] = "application/json"
    if download:
        result["headers"]["content-disposition"] = f'attachment; filename="{domain}.json"'
    if len(json.dumps(result).encode("utf-8")) > 5 * 1024 * 1024:
        return json_response(413, {"error": "Search result is too large."}, cookies)
    return result


def saved_search(s3, domain, context, cookies):
    bucket, key = os.environ["BUCKET"], f"{RESULT_PREFIX}{domain}.json"
    search.validate_tld(domain)
    try:
        reservation = s3.put_object(
            Bucket=bucket, Key=key, Body=secrets.token_hex(32).encode(),
            ContentType="application/json", Metadata={"state": "pending"}, IfNoneMatch="*",
        )
    except ClientError as error:
        if error.response["ResponseMetadata"]["HTTPStatusCode"] in (409, 412):
            raise ResultConflict("This domain is already saved or being searched. Refresh the list.") from error
        raise
    completed = False
    try:
        body = json.dumps(search.run(domain, context))
        result = result_response(body, domain, cookies, download=True)
        if result["statusCode"] != 200:
            return result
        try:
            s3.put_object(
                Bucket=bucket, Key=key, Body=body.encode("utf-8"),
                ContentType="application/json", Metadata={"state": "complete"},
                IfMatch=reservation["ETag"],
            )
        except ClientError as error:
            if error.response["ResponseMetadata"]["HTTPStatusCode"] in (404, 409, 412):
                raise ResultConflict("The feeds refreshed during this search. Please submit again.") from error
            raise
        completed = True
        return result_response(body, domain, cookies)
    finally:
        if not completed:
            try:
                s3.delete_object(Bucket=bucket, Key=key, IfMatch=reservation["ETag"])
            except ClientError as error:
                if error.response["ResponseMetadata"]["HTTPStatusCode"] not in (404, 412):
                    raise
                LOG.warning("Search reservation was already removed or replaced for %s", domain)


def saved_domains(s3):
    bucket = os.environ["BUCKET"]
    domains = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=RESULT_PREFIX):
        for item in page.get("Contents", []):
            name = item["Key"][len(RESULT_PREFIX):]
            if not name.endswith(".json"):
                continue
            try:
                domain = search.input_domain({"domain": name[:-5]})
            except search.InvalidDomain:
                LOG.warning("Ignoring invalid saved result key %s", item["Key"])
                continue
            if name != domain + ".json":
                LOG.warning("Ignoring noncanonical saved result key %s", item["Key"])
                continue
            try:
                metadata = s3.head_object(Bucket=bucket, Key=item["Key"])
            except ClientError as error:
                if error.response["ResponseMetadata"]["HTTPStatusCode"] != 404:
                    raise
                continue
            if metadata.get("Metadata", {}).get("state") != "pending":
                domains.append(domain)
    return sorted(set(domains))


def load_result(s3, domain, cookies, download):
    try:
        stored = s3.get_object(Bucket=os.environ["BUCKET"], Key=f"{RESULT_PREFIX}{domain}.json")
    except ClientError as error:
        if error.response["ResponseMetadata"]["HTTPStatusCode"] != 404:
            raise
        return json_response(404, {"error": "Saved result no longer exists. Refresh the list."}, cookies)
    with stored["Body"] as stream:
        if stored.get("Metadata", {}).get("state") == "pending":
            return json_response(409, {"error": "This domain is still being searched."}, cookies)
        body = stream.read(5 * 1024 * 1024 + 1)
    if len(body) > 5 * 1024 * 1024:
        return json_response(413, {"error": "Search result is too large."}, cookies)
    return result_response(body.decode("utf-8"), domain, cookies, download)


def search_request(event, context, cookies):
    path = event["rawPath"]
    method = event["requestContext"]["http"]["method"]
    try:
        if path == "/tlds":
            return json_response(200, {"tlds": search.valid_tlds()}, cookies)
        s3 = boto3.client("s3")
        if path == "/temporary":
            return json_response(200, {"domains": saved_domains(s3)}, cookies)
        if path.startswith("/dns/"):
            if method != "POST":
                return json_response(405, {"error": "Use the Submit button to start a search."}, cookies)
            headers = event.get("headers") or {}
            origin, referer = headers.get("origin"), headers.get("referer", "")
            if origin != ORIGIN and not (origin is None and referer.startswith(ORIGIN + "/")):
                return json_response(403, {"error": "Invalid search request."}, cookies)
            if event.get("body"):
                return json_response(400, {"error": "Search requests must have an empty body."}, cookies)
            domain = search.input_domain({"domain": unquote(path[len("/dns/"):])})
            return saved_search(s3, domain, context, cookies)
        domain = search.input_domain({"domain": unquote(path[len("/results/"):])})
        query = parse_qs(event.get("rawQueryString", ""), max_num_fields=20)
        return load_result(s3, domain, cookies, query.get("download") == ["1"])
    except search.InvalidDomain as error:
        LOG.info("Rejected invalid search domain: %s", error)
        return json_response(400, {"error": str(error)}, cookies)
    except ResultConflict as error:
        LOG.info("Rejected conflicting search: %s", error)
        return json_response(409, {"error": str(error)}, cookies)
    except (BotoCoreError, ClientError, OSError, RuntimeError, ValueError, search.duckdb.Error):
        LOG.exception("Indicator search or saved result request failed")
        return json_response(503, {"error": "Search is temporarily unavailable."}, cookies)


def watch_request(event, claims, cookies):
    path = event["rawPath"]
    method = event["requestContext"]["http"]["method"]
    try:
        client = boto3.client("dynamodb")
        if path == "/watch":
            if method != "GET":
                return json_response(405, {"error": "Method not allowed."}, cookies)
            items = watch.query(client, prefix=watch.owner_key(claims) + "#")
            return json_response(200, {"domains": sorted(item["domain"]["S"] for item in items)}, cookies)
        if path.startswith("/watch/results/"):
            if method != "GET":
                return json_response(405, {"error": "Method not allowed."}, cookies)
            domain = search.input_domain({"domain": unquote(path[len("/watch/results/"):])})
            item = watch.get_watch(client, watch.sort_key(watch.owner_key(claims), domain))
            if not item or "result_key" not in item:
                return json_response(404, {"error": "No daily result is available for this watch yet."}, cookies)
            stored = boto3.client("s3").get_object(Bucket=os.environ["BUCKET"], Key=item["result_key"]["S"])
            with stored["Body"] as stream:
                body = stream.read(5 * 1024 * 1024 + 1)
            if len(body) > 5 * 1024 * 1024:
                return json_response(413, {"error": "Watch result is too large."}, cookies)
            query = parse_qs(event.get("rawQueryString", ""), max_num_fields=20)
            return result_response(body.decode("utf-8"), domain, cookies, query.get("download") == ["1"])
        if method != "POST":
            return json_response(405, {"error": "Method not allowed."}, cookies)
        headers = event.get("headers") or {}
        origin, referer = headers.get("origin"), headers.get("referer", "")
        if origin != ORIGIN and not (origin is None and referer.startswith(ORIGIN + "/")):
            return json_response(403, {"error": "Invalid watch request."}, cookies)
        if event.get("body"):
            return json_response(400, {"error": "Watch requests must have an empty body."}, cookies)
        if path.startswith("/watch/add/"):
            domain = search.input_domain({"domain": unquote(path[len("/watch/add/"):])})
            watch.add(client, claims, domain)
        elif path.startswith("/watch/delete/"):
            domain = search.input_domain({"domain": unquote(path[len("/watch/delete/"):])})
            watch.remove(client, boto3.client("s3"), claims, domain)
        else:
            return json_response(404, {"error": "Not found."}, cookies)
        return json_response(200, {"domain": domain}, cookies)
    except search.InvalidDomain as error:
        return json_response(400, {"error": str(error)}, cookies)
    except watch.WatchConflict as error:
        return json_response(409, {"error": str(error)}, cookies)
    except watch.MissingEmail as error:
        return json_response(400, {"error": str(error)}, cookies)
    except (BotoCoreError, ClientError, OSError, RuntimeError, ValueError):
        LOG.exception("Watch request failed")
        return json_response(503, {"error": "Watch is temporarily unavailable."}, cookies)


def handle(event, context):
    method = event.get("requestContext", {}).get("http", {}).get("method")
    path = event.get("rawPath", "")
    data_request = is_data_path(path)
    if method not in ("GET", "POST") or (
        method == "POST" and path != "/logout" and not path.startswith(("/dns/", "/watch/"))
    ):
        return response(405, "Method not allowed")
    cookies = request_cookies(event)
    if path == "/signed-out" and method == "GET":
        return response(200, indicator_page())
    if path == "/" and method == "GET" and cookies.get("__Host-signed-out") == "1":
        return response(302, location="/signed-out", cookies=[cookie("signed-out", "", 0)])
    if path == "/logout.js" and method == "GET":
        result = response(200, LOGOUT_SCRIPT)
        result["headers"]["content-type"] = "application/javascript; charset=utf-8"
        return result
    if path == "/indicator.js" and method == "GET":
        result = response(200, Path(__file__).with_name("indicator.js").read_text(encoding="utf-8"))
        result["headers"]["content-type"] = "application/javascript; charset=utf-8"
        return result
    settings = config()
    if path == "/logout":
        if method != "POST":
            return response(405, "Method not allowed")
        headers = event.get("headers") or {}
        origin = headers.get("origin")
        referer = headers.get("referer", "")
        if origin != ORIGIN and not (origin is None and referer.startswith(ORIGIN + "/")):
            return response(403, "Invalid sign-out request")
        value = cookies.get("__Host-refresh")
        if value:
            refresh = unseal(value, settings, 86400)
            if not refresh or not isinstance(refresh.get("token"), str) or not refresh["token"]:
                raise AuthServiceError("Invalid sign-out session")
            status, _ = token_request(settings, "revoke", {
                "token": refresh["token"], "client_id": settings["client_id"],
            })
            if status != 200:
                raise AuthServiceError("Cognito token revocation failed")
        query = urlencode({"client_id": settings["client_id"], "logout_uri": f"{ORIGIN}/"})
        result = response(
            200, json.dumps({"logout_url": f"{AUTH}/logout?{query}"}),
            cookies=[*clear_cookies(), cookie("signed-out", "1", 600)],
        )
        result["headers"]["content-type"] = "application/json"
        return result
    if path == "/login":
        return start_login(settings)
    if path == "/callback":
        flow = unseal(cookies.get("__Host-flow", ""), settings, 600)
        query = parse_qs(event.get("rawQueryString", ""), keep_blank_values=True, max_num_fields=20)
        if (not flow or any(not isinstance(flow.get(key), str) for key in ("state", "verifier", "nonce"))
                or len(query.get("state", [])) != 1 or len(query.get("code", [])) != 1
                or not query["code"][0] or not hmac.compare_digest(query["state"][0], flow["state"])):
            return response(400, "Invalid or expired sign-in request")
        status, tokens = token_request(settings, "token", {
            "grant_type": "authorization_code", "client_id": settings["client_id"],
            "code": query["code"][0], "redirect_uri": f"{ORIGIN}/callback", "code_verifier": flow["verifier"],
        })
        if status != 200:
            raise AuthServiceError("Cognito authorization code exchange failed")
        claims = verify_id(tokens.get("id_token"), settings, flow["nonce"])
        if not authorized(claims):
            return response(403, "Your account does not have Indicator access.", cookies=clear_cookies())
        return response(302, location="/", cookies=[
            cookie("flow", "", 0), *session_cookies(tokens, settings, time.time() + 86400),
        ])
    claims = None
    if cookies.get("__Host-id"):
        try:
            claims = verify_id(cookies["__Host-id"], settings)
        except jwt.InvalidTokenError:
            pass
    updated = []
    if claims and not active(cookies.get("__Host-access"), claims):
        claims = None
    if not claims and cookies.get("__Host-refresh"):
        refreshed = refresh_session(cookies, settings)
        if refreshed:
            claims, updated, access_token = refreshed
            if not active(access_token, claims):
                raise AuthServiceError("Refreshed Cognito session is not active")
    if not claims:
        if data_request:
            return json_response(401, {"error": "Your session has expired. Reload the page to sign in again."},
                                 clear_cookies())
        return start_login(settings)
    if not authorized(claims):
        if data_request:
            return json_response(403, {"error": "Your account does not have Indicator access."}, clear_cookies())
        return response(403, "Your account does not have Indicator access.", cookies=clear_cookies())
    if data_request:
        if path == "/watch" or path.startswith("/watch/"):
            return watch_request(event, claims, updated)
        return search_request(event, context, updated)
    if path != "/":
        return response(404, "Not found", cookies=updated)
    return response(200, indicator_page(claims), cookies=updated)


def handler(event, context):
    if event.get("action") == "monitor":
        return watch.enqueue()
    if event.get("Records") and all(record.get("eventSource") == "aws:sqs" for record in event["Records"]):
        for record in event["Records"]:
            watch.process(record, context)
        return
    try:
        return handle(event, context)
    except InvalidRequest:
        return response(400, "Invalid request")
    except (AuthServiceError, BotoCoreError, ClientError, jwt.PyJWTError, URLError, TimeoutError, ValueError) as error:
        LOG.error("Indicator authentication failed: %s", type(error).__name__)
        if is_data_path(event.get("rawPath", "")):
            return json_response(503, {"error": "Authentication is temporarily unavailable."})
        return response(503, "Authentication is temporarily unavailable.")
