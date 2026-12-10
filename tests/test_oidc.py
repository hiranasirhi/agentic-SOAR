"""OIDC: ID-token validation (signature, iss, aud, azp, exp, nonce, algorithm),
role mapping, and the signed state cookie. Keys are generated locally; no IdP."""
import time
from urllib.parse import parse_qs, urlparse

import pytest

pytest.importorskip("authlib")
from authlib.jose import JsonWebKey, jwt as jose_jwt  # noqa: E402

import oidc  # noqa: E402

ISS, CID = "https://idp.example.test/realms/protego", "protego-dashboard"


@pytest.fixture
def idp(monkeypatch):
    key = JsonWebKey.generate_key("RSA", 2048, is_private=True, options={"kid": "k1"})
    other = JsonWebKey.generate_key("RSA", 2048, is_private=True, options={"kid": "k1"})
    keyset = JsonWebKey.import_key_set({"keys": [key.as_dict(is_private=False)]})
    monkeypatch.setattr(oidc, "ISSUER", ISS)
    monkeypatch.setattr(oidc, "CLIENT_ID", CID)
    monkeypatch.setattr(oidc, "REQUIRED_ACR", "")
    monkeypatch.setattr(oidc, "_jwks", lambda force=False: keyset)

    def token(signer=key, alg="RS256", **claims):
        now = int(time.time())
        body = {"iss": ISS, "aud": CID, "sub": "u-123", "iat": now, "exp": now + 300, "nonce": "n-1",
                "preferred_username": "alice", "groups": ["protego-analysts"]}
        body.update(claims)
        body = {k: v for k, v in body.items() if v is not None}
        return jose_jwt.encode({"alg": alg, "kid": "k1"}, body, signer).decode()
    return token, other


def test_valid_token(idp):
    token, _ = idp
    claims = oidc.validate_id_token(token(), "n-1")
    assert claims["sub"] == "u-123" and claims["preferred_username"] == "alice"


@pytest.mark.parametrize("change", [
    {"aud": "someone-else"},
    {"iss": "https://evil.example/realms/protego"},
    {"exp": int(time.time()) - 3600},
    {"nonce": "replayed"},
    {"sub": None},
    {"aud": [CID, "other-client"]},                 # several audiences and no azp
    {"aud": [CID, "other-client"], "azp": "other-client"},
])
def test_rejected_claims(idp, change):
    token, _ = idp
    with pytest.raises(oidc.OIDCError) as e:
        oidc.validate_id_token(token(**change), "n-1")
    assert e.value.code == "invalid_token"


def test_azp_accepts_several_audiences(idp):
    token, _ = idp
    assert oidc.validate_id_token(token(aud=[CID, "x"], azp=CID), "n-1")["sub"] == "u-123"


def test_wrong_signing_key_rejected(idp):
    token, other = idp
    with pytest.raises(oidc.OIDCError):
        oidc.validate_id_token(token(signer=other), "n-1")


def test_symmetric_and_none_algorithms_rejected(idp):
    token, _ = idp
    now = int(time.time())
    body = {"iss": ISS, "aud": CID, "sub": "x", "iat": now, "exp": now + 300, "nonce": "n-1"}
    hs = jose_jwt.encode({"alg": "HS256"}, body, b"secret-guessed-by-attacker-32bytes!!").decode()
    with pytest.raises(oidc.OIDCError):
        oidc.validate_id_token(hs, "n-1")
    import base64
    import json
    b64 = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    with pytest.raises(oidc.OIDCError):
        oidc.validate_id_token(f"{b64({'alg': 'none'})}.{b64(body)}.", "n-1")


def test_required_acr(idp, monkeypatch):
    token, _ = idp
    monkeypatch.setattr(oidc, "REQUIRED_ACR", "mfa")
    with pytest.raises(oidc.OIDCError):
        oidc.validate_id_token(token(acr="pwd"), "n-1")
    assert oidc.validate_id_token(token(acr="mfa"), "n-1")


# ------------------------------------------------------------------ roles
@pytest.fixture
def roles(monkeypatch):
    monkeypatch.setattr(oidc, "ROLE_CLAIM", "groups")
    monkeypatch.setattr(oidc, "ROLE_GROUPS", {"admin": {"protego-admins"}, "analyst": {"protego-analysts"},
                                              "viewer": {"protego-viewers"}})


@pytest.mark.parametrize("groups,role", [
    (["protego-admins"], "admin"), (["/protego-analysts"], "analyst"), ("protego-viewers", "viewer"),
    (["Protego-Analysts", "protego-viewers"], "analyst"), (["protego-admins", "protego-viewers"], "admin"),
])
def test_role_mapping(roles, groups, role):
    assert oidc.map_role({"groups": groups}) == role


def test_no_group_means_no_access_by_default(roles, monkeypatch):
    monkeypatch.setattr(oidc, "DEFAULT_ROLE", "none")
    assert oidc.map_role({"groups": ["finance"]}) is None
    assert oidc.map_role({}) is None


def test_default_role_can_only_be_viewer(roles, monkeypatch):
    monkeypatch.setattr(oidc, "DEFAULT_ROLE", "admin")          # misconfiguration
    assert oidc.map_role({"groups": []}) is None
    monkeypatch.setattr(oidc, "DEFAULT_ROLE", "viewer")
    assert oidc.map_role({"groups": []}) == "viewer"


# ------------------------------------------------------------------ flow state
KEY = b"k" * 32


def test_state_cookie_tamper_and_expiry():
    sealed = oidc._seal(KEY, {"s": "state", "exp": time.time() + 60})
    assert oidc._open(KEY, sealed)["s"] == "state"
    body, sig = sealed.rsplit(".", 1)
    assert oidc._open(KEY, body + "." + "0" * len(sig)) is None
    assert oidc._open(b"x" * 32, sealed) is None
    assert oidc._open(KEY, oidc._seal(KEY, {"s": "old", "exp": time.time() - 1})) is None
    assert oidc._open(KEY, "garbage") is None


def test_start_uses_pkce_state_nonce(monkeypatch):
    monkeypatch.setattr(oidc, "metadata", lambda: {"authorization_endpoint": ISS + "/auth"})
    monkeypatch.setattr(oidc, "CLIENT_ID", CID)
    monkeypatch.setattr(oidc, "REDIRECT_URI", "https://protego.test/api/auth/oidc/callback")
    url, cookie = oidc.start(KEY, "#/incidents")
    q = {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}
    assert q["response_type"] == "code" and q["code_challenge_method"] == "S256"
    assert len(q["state"]) >= 20 and len(q["nonce"]) >= 20 and len(q["code_challenge"]) == 43
    saved = oidc._open(KEY, cookie)
    assert saved and q["state"] in saved.values() and q["nonce"] in saved.values()
    # the verifier stays server-side in the sealed cookie, never in the URL
    assert not any(v in url for v in saved.values() if isinstance(v, str) and len(v) >= 43)
    assert saved["next"] == "#/incidents"
    _, c2 = oidc.start(KEY, "https://evil.example/")           # off-site "next" is dropped
    assert oidc._open(KEY, c2)["next"] == ""


def test_finish_refuses_state_mismatch(monkeypatch):
    monkeypatch.setattr(oidc, "metadata", lambda: {"authorization_endpoint": ISS + "/auth", "token_endpoint": ISS + "/t"})
    monkeypatch.setattr(oidc, "REDIRECT_URI", "https://protego.test/cb")
    _, cookie = oidc.start(KEY, "")
    with pytest.raises(oidc.OIDCError) as e:
        oidc.finish(KEY, cookie, "code", "not-the-state")
    assert e.value.code == "state"
    with pytest.raises(oidc.OIDCError) as e:
        oidc.finish(KEY, "", "code", "x")
    assert e.value.code == "expired"
