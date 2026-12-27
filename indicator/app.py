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
else:
    import indicator as search


LOG = logging.getLogger(__name__)
ORIGIN = "https://ioc.4n6ir.com"
AUTH = "https://auth.4n6ir.com"
REGIONS = ("us-east-1", "us-west-2")
COOKIE_NAMES = ("flow", "id", "access", "refresh")
AWS_CONFIG = Config(connect_timeout=2, read_timeout=3, retries={"max_attempts": 1})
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
        content = ('<p id="error" role="alert"></p><noscript>JavaScript is required to sign out.</noscript>'
                   '<script src="/logout.js" defer></script>')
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


def handle(event, context):
    method = event.get("requestContext", {}).get("http", {}).get("method")
    path = event.get("rawPath", "")
    if method not in ("GET", "POST") or (method == "POST" and path != "/logout"):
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
        return start_login(settings)
    if not authorized(claims):
        return response(403, "Your account does not have Indicator access.", cookies=clear_cookies())
    if path.startswith("/dns/") and method == "GET":
        try:
            payload = search.run(unquote(path[len("/dns/"):]), context)
        except search.InvalidDomain as error:
            result = response(400, json.dumps({"error": str(error)}), cookies=updated)
        except (BotoCoreError, ClientError, OSError, RuntimeError, ValueError, search.duckdb.Error):
            LOG.exception("Indicator search failed")
            result = response(503, json.dumps({"error": "Search is temporarily unavailable."}), cookies=updated)
        else:
            result = response(200, json.dumps(payload), cookies=updated)
            if len(json.dumps(result).encode("utf-8")) > 5 * 1024 * 1024:
                result = response(413, json.dumps({"error": "Search result is too large."}), cookies=updated)
        result["headers"]["content-type"] = "application/json"
        return result
    if path != "/":
        return response(404, "Not found", cookies=updated)
    return response(200, indicator_page(claims), cookies=updated)


def handler(event, context):
    try:
        return handle(event, context)
    except InvalidRequest:
        return response(400, "Invalid request")
    except (AuthServiceError, BotoCoreError, ClientError, jwt.PyJWTError, URLError, TimeoutError, ValueError) as error:
        LOG.error("Indicator authentication failed: %s", type(error).__name__)
        return response(503, "Authentication is temporarily unavailable.")
