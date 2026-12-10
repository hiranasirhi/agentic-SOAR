"""OpenID Connect single sign-on (Authorization Code flow + PKCE).

Works with Keycloak and other standard OIDC providers. The browser is sent to
the provider; the provider returns a one-time code; PROTEGO exchanges it on
the back channel and validates the ID token with Authlib:
  signature (provider JWKS; asymmetric algorithms only), iss, aud, azp, exp,
  iat/nbf (60 s leeway), nonce, and acr when OIDC_REQUIRED_ACR is set.
state, nonce and the PKCE verifier live in a short-lived signed cookie, so a
callback that the browser did not start here is refused.

Roles come from a claim (OIDC_ROLE_CLAIM, default "groups") mapped through
OIDC_ADMIN_GROUPS / OIDC_ANALYST_GROUPS / OIDC_VIEWER_GROUPS. Users in none of
them get OIDC_DEFAULT_ROLE, which is "none" (refused) unless set to viewer;
it can never be admin. The provider is authoritative: the role is refreshed
at every SSO sign-in and cannot be changed in PROTEGO.
"""

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from urllib.parse import urlencode

import requests
from authlib.jose import JsonWebKey, JsonWebToken
from authlib.jose.errors import JoseError

from shared import settings

ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"]
ENABLED = settings.env_bool("OIDC_ENABLED")
ISSUER = (settings.env("OIDC_ISSUER", default="") or "").rstrip("/")
DISCOVERY_URL = settings.env("OIDC_DISCOVERY_URL", default="") or (f"{ISSUER}/.well-known/openid-configuration" if ISSUER else "")
CLIENT_ID = settings.env("OIDC_CLIENT_ID", default="")
CLIENT_SECRET = settings.env("OIDC_CLIENT_SECRET", default="")
REDIRECT_URI = settings.env("OIDC_REDIRECT_URI", default="")
POST_LOGOUT_URI = settings.env("OIDC_POST_LOGOUT_REDIRECT_URI", default="")
SCOPES = settings.env("OIDC_SCOPES", default="openid profile email")
ROLE_CLAIM = settings.env("OIDC_ROLE_CLAIM", default="groups")
REQUIRED_ACR = settings.env("OIDC_REQUIRED_ACR", default="")
LABEL = settings.env("OIDC_LABEL", default="Sign in with SSO")
VERIFY = settings.env("OIDC_CA_BUNDLE", default="") or True
TIMEOUT = (5, 15)
COOKIE = "protego_oidc"
COOKIE_SECONDS = 600


def _groups(name: str) -> set:
    return {g.strip().lstrip("/").lower() for g in (settings.env(name, default="") or "").split(",") if g.strip()}


ROLE_GROUPS = {"admin": _groups("OIDC_ADMIN_GROUPS"), "analyst": _groups("OIDC_ANALYST_GROUPS"),
               "viewer": _groups("OIDC_VIEWER_GROUPS")}
DEFAULT_ROLE = (settings.env("OIDC_DEFAULT_ROLE", default="none") or "none").lower()
if DEFAULT_ROLE not in ("none", "viewer"):
    print(f"[oidc] OIDC_DEFAULT_ROLE={DEFAULT_ROLE!r} is not allowed (none or viewer); using none")
    DEFAULT_ROLE = "none"


class OIDCError(Exception):
    """code is shown to the user as #/signin?error=sso_<code>; detail is audited."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(detail or code)
        self.code, self.detail = code, detail


def configured() -> bool:
    return bool(ENABLED and ISSUER and CLIENT_ID and REDIRECT_URI)


_meta = {"at": 0.0, "doc": None, "jwks": None, "jwks_at": 0.0}


def metadata() -> dict:
    if _meta["doc"] and time.time() - _meta["at"] < 3600:
        return _meta["doc"]
    try:
        r = requests.get(DISCOVERY_URL, timeout=TIMEOUT, verify=VERIFY)
        r.raise_for_status()
        doc = r.json()
    except (requests.RequestException, ValueError) as e:
        raise OIDCError("provider_unreachable", f"discovery failed: {type(e).__name__}")
    if doc.get("issuer", "").rstrip("/") != ISSUER:
        raise OIDCError("provider_misconfigured", f"discovery issuer {doc.get('issuer')!r} != OIDC_ISSUER")
    if "S256" not in (doc.get("code_challenge_methods_supported") or ["S256"]):
        raise OIDCError("provider_misconfigured", "provider does not support PKCE S256")
    _meta.update(doc=doc, at=time.time())
    return doc


def _jwks(force=False):
    if _meta["jwks"] and not force and time.time() - _meta["jwks_at"] < 3600:
        return _meta["jwks"]
    try:
        r = requests.get(metadata()["jwks_uri"], timeout=TIMEOUT, verify=VERIFY)
        r.raise_for_status()
        keys = JsonWebKey.import_key_set(r.json())
    except (requests.RequestException, ValueError, KeyError) as e:
        raise OIDCError("provider_unreachable", f"JWKS fetch failed: {type(e).__name__}")
    _meta.update(jwks=keys, jwks_at=time.time())
    return keys


# ------------------------------------------------------------------ signed state cookie
def _seal(key: bytes, data: dict) -> str:
    body = base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode()).decode()
    return f"{body}.{hmac.new(key, body.encode(), hashlib.sha256).hexdigest()}"


def _open(key: bytes, value: str):
    body, _, sig = (value or "").rpartition(".")
    if not body or not hmac.compare_digest(sig, hmac.new(key, body.encode(), hashlib.sha256).hexdigest()):
        return None
    try:
        data = json.loads(base64.urlsafe_b64decode(body.encode()))
    except ValueError:
        return None
    return data if data.get("exp", 0) > time.time() else None


def start(key: bytes, next_hash: str = "") -> tuple:
    """(authorization URL, cookie value)."""
    doc = metadata()
    state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    params = {"response_type": "code", "client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI, "scope": SCOPES,
              "state": state, "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256"}
    if REQUIRED_ACR:
        params["acr_values"] = REQUIRED_ACR
    nxt = next_hash if re.fullmatch(r"#/[A-Za-z0-9/_\-?=&%.]{0,200}", next_hash or "") else ""
    cookie = _seal(key, {"s": state, "n": nonce, "v": verifier, "next": nxt, "exp": int(time.time()) + COOKIE_SECONDS})
    return f"{doc['authorization_endpoint']}?{urlencode(params)}", cookie


def finish(key: bytes, cookie: str, code: str, state: str) -> dict:
    """Validated claims plus 'next'. Raises OIDCError."""
    saved = _open(key, cookie)
    if not saved:
        raise OIDCError("expired", "no or invalid sign-in state cookie")
    if not state or not hmac.compare_digest(state, saved["s"]):
        raise OIDCError("state", "state mismatch")
    if not code:
        raise OIDCError("denied", "no authorization code")
    doc = metadata()
    data = {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT_URI,
            "code_verifier": saved["v"], "client_id": CLIENT_ID}
    auth = (CLIENT_ID, CLIENT_SECRET) if CLIENT_SECRET else None
    try:
        r = requests.post(doc["token_endpoint"], data=data, auth=auth, timeout=TIMEOUT, verify=VERIFY)
    except requests.RequestException as e:
        raise OIDCError("provider_unreachable", f"token request failed: {type(e).__name__}")
    if r.status_code != 200:
        raise OIDCError("token", f"token endpoint HTTP {r.status_code}")
    tokens = r.json()
    id_token = tokens.get("id_token")
    if not id_token:
        raise OIDCError("token", "no id_token in the token response")
    claims = validate_id_token(id_token, saved["n"])
    if ROLE_CLAIM not in claims and tokens.get("access_token") and doc.get("userinfo_endpoint"):
        try:
            u = requests.get(doc["userinfo_endpoint"], headers={"Authorization": f"Bearer {tokens['access_token']}"},
                             timeout=TIMEOUT, verify=VERIFY)
            if u.status_code == 200 and u.json().get("sub") == claims["sub"]:
                claims[ROLE_CLAIM] = u.json().get(ROLE_CLAIM)
        except (requests.RequestException, ValueError):
            pass
    claims["_next"] = saved.get("next") or ""
    claims["_id_token"] = id_token
    return claims


def validate_id_token(id_token: str, nonce: str) -> dict:
    options = {"iss": {"essential": True, "value": ISSUER}, "aud": {"essential": True, "value": CLIENT_ID},
               "exp": {"essential": True}, "iat": {"essential": True}, "sub": {"essential": True},
               "nonce": {"essential": True, "value": nonce}}
    if REQUIRED_ACR:
        options["acr"] = {"essential": True, "values": [v.strip() for v in REQUIRED_ACR.split()]}
    jwt = JsonWebToken(ALGORITHMS)
    for attempt in (0, 1):  # a rotated signing key: refetch JWKS once
        try:
            claims = jwt.decode(id_token, _jwks(force=bool(attempt)), claims_options=options)
            claims.validate(leeway=60)
            break
        except JoseError as e:
            if attempt or "key" not in str(e).lower():
                raise OIDCError("invalid_token", f"ID token rejected: {type(e).__name__}")
    aud = claims.get("aud")
    if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") != CLIENT_ID:
        raise OIDCError("invalid_token", "azp does not name this client")
    return dict(claims)


def map_role(claims: dict):
    """admin / analyst / viewer, or None when the user may not sign in."""
    raw = claims.get(ROLE_CLAIM) or []
    if isinstance(raw, str):
        raw = [raw]
    groups = {str(g).strip().lstrip("/").lower() for g in raw if g}
    for role in ("admin", "analyst", "viewer"):
        if groups & ROLE_GROUPS[role]:
            return role
    return "viewer" if DEFAULT_ROLE == "viewer" else None


def logout_url(id_token: str = "") -> str:
    try:
        end = metadata().get("end_session_endpoint")
    except OIDCError:
        return ""
    if not end:
        return ""
    params = {"client_id": CLIENT_ID}
    if POST_LOGOUT_URI:
        params["post_logout_redirect_uri"] = POST_LOGOUT_URI
    if id_token:
        params["id_token_hint"] = id_token
    return f"{end}?{urlencode(params)}"
