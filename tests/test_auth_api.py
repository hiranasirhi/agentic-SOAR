"""Dashboard sign-in, RBAC, sessions and MFA through the real FastAPI app
(TestClient) and a disposable PostgreSQL."""
import uuid

import pytest

pytestmark = pytest.mark.db
pyotp = pytest.importorskip("pyotp")

ADMIN_PW = "test-admin-Passw0rd-long"
ANALYST_PW = "test-analyst-Passw0rd-long"
USER_PW = "Test-user-passw0rd-123"


@pytest.fixture
def app(database):
    from fastapi.testclient import TestClient
    import auth
    import main
    from shared import session
    for bucket in (auth._failures, auth._mfa_failures, auth._signups):
        bucket.clear()
    session._drop_cached()

    def client():
        c = TestClient(main.app)
        c.headers["X-Protego"] = "1"
        return c
    return client


def login(c, user, pw):
    return c.post("/api/login", json={"username": user, "password": pw})


@pytest.fixture
def account(app, sql):
    """A registered, approved local account with the given role."""
    def make(role="analyst", status="active"):
        name = f"t{uuid.uuid4().hex[:10]}"
        r = app().post("/api/register", json={"username": name, "email": f"{name}@example.test",
                                               "display_name": "Test User", "password": USER_PW})
        assert r.status_code == 201, r.text
        sql("UPDATE dashboard_users SET status = %s, role = %s WHERE username = %s", (status, role, name))
        from shared import session
        session.forget(name)
        return name
    return make


# ------------------------------------------------------------------ basics
def test_requires_sign_in(app):
    c = app()
    assert c.get("/api/incidents").status_code == 401
    assert c.get("/api/session").json()["login_required"] is True


def test_writes_need_csrf_header(app):
    c = app()
    del c.headers["X-Protego"]
    assert c.post("/api/login", json={"username": "admin", "password": ADMIN_PW}).status_code == 403


def test_builtin_admin_sign_in_and_cookie(app):
    c = app()
    r = login(c, "admin", ADMIN_PW)
    assert r.status_code == 200 and r.json()["profile"]["role"] == "admin"
    ck = r.headers["set-cookie"].lower()
    assert "httponly" in ck and "samesite=strict" in ck and "path=/" in ck
    assert c.get("/api/users").status_code == 200


def test_security_headers(app):
    r = app().get("/api/session")
    assert r.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["cache-control"] == "no-store"


def test_wrong_password_and_lockout(app):
    c = app()
    for _ in range(8):
        assert login(c, "admin", "wrong").status_code == 401
    assert login(c, "admin", ADMIN_PW).status_code == 429


def test_unknown_user(app):
    assert login(app(), "nobody-here", "whatever-password").status_code == 401


def test_pending_and_disabled_accounts_refused(app, account):
    assert login(app(), account(status="pending"), USER_PW).status_code == 403
    assert login(app(), account(status="disabled"), USER_PW).status_code == 403


def test_sso_account_cannot_use_password(app, sql):
    sql("""INSERT INTO dashboard_users (username, email, display_name, password_hash, role, status, auth_source,
           oidc_issuer, oidc_subject) VALUES ('sso-x', 'sso@x.test', 'SSO', 'oidc$abc', 'analyst', 'active', 'oidc',
           'https://idp.test', 'sub-1')""")
    assert login(app(), "sso-x", "oidc$abc").status_code == 401


def test_register_refuses_reserved_and_sso_names(app):
    c = app()
    for name in ("admin", "sso-someone"):
        r = c.post("/api/register", json={"username": name, "email": f"{uuid.uuid4().hex[:6]}@x.test",
                                          "display_name": "X", "password": USER_PW})
        assert r.status_code in (400, 409, 422)


# ------------------------------------------------------------------ RBAC
def test_viewer_cannot_change_or_approve(app, account):
    c = app()
    assert login(c, account("viewer"), USER_PW).status_code == 200
    assert c.get("/api/incidents").status_code == 200
    assert c.post(f"/api/approvals/{uuid.uuid4()}/approve", json={"action_hash": "x"}).status_code == 403
    assert c.get("/api/users").status_code == 403


def test_analyst_cannot_open_admin_api(app, account):
    c = app()
    login(c, account("analyst"), USER_PW)
    assert c.get("/api/users").status_code == 403
    assert c.post("/api/users/admin/mfa_reset", json={}).status_code == 403


def test_approval_forwards_the_session_not_a_claimed_identity(app, account, monkeypatch):
    """The dashboard never tells the orchestrator who approved: it forwards the
    analyst's own session token, which the orchestrator verifies itself."""
    import main
    from shared import session
    seen = {}

    class R:
        status_code = 200
        def json(self):
            return {"ok": True}

    def fake(method, url, timeout=None, headers=None, json=None, **kw):
        seen.update(url=url, headers=headers or {}, json=json)
        return R()
    monkeypatch.setattr(main.requests, "request", fake)
    c = app()
    name = account("analyst")
    login(c, name, USER_PW)
    aid = str(uuid.uuid4())
    assert c.post(f"/api/approvals/{aid}/approve", json={"action_hash": "h", "reason": "ok"}).status_code == 200
    token = seen["headers"]["Authorization"].removeprefix("Bearer ")
    assert session.verify(token) == name
    assert seen["url"].endswith(f"/api/v1/approvals/{aid}/approve")


# ------------------------------------------------------------------ sessions
def test_forged_and_tampered_tokens(app, account):
    from shared import session
    c = app()
    login(c, account("analyst"), USER_PW)
    token = c.cookies.get("protego_session")
    subject, exp, sid, method, sig = token.split("|")
    for bad in (f"u:admin|{exp}|{sid}|{method}|{sig}", f"{subject}|{int(exp) + 9999}|{sid}|{method}|{sig}",
                f"{subject}|{exp}|{sid}|mfa|{sig}", f"{subject}|{exp}|other|{method}|{sig}", "admin", ""):
        assert session.verify(bad) is None
    assert session.verify(token)


def test_logout_revokes_server_side(app, account):
    from shared import session
    c = app()
    login(c, account("analyst"), USER_PW)
    token = c.cookies.get("protego_session")
    assert c.post("/api/logout", json={}).status_code == 200
    session._drop_cached()
    assert session.verify(token) is None            # a copied cookie no longer works


def test_sign_out_other_sessions(app, account):
    from shared import session
    name = account("analyst")
    a, b = app(), app()
    login(a, name, USER_PW)
    login(b, name, USER_PW)
    sessions = b.get("/api/account/sessions").json()["sessions"]
    assert len(sessions) == 2 and sum(1 for s in sessions if s["current"]) == 1
    assert b.post("/api/account/sessions/revoke", json={"all_others": True}).status_code == 200
    session._drop_cached()
    assert a.get("/api/incidents").status_code == 401
    assert b.get("/api/incidents").status_code == 200


def test_session_limit(app, account, monkeypatch):
    from shared import session
    monkeypatch.setattr(session, "MAX_SESSIONS", 2)
    name = account("analyst")
    clients = [app() for _ in range(3)]
    for c in clients:
        login(c, name, USER_PW)
    session._drop_cached()
    assert clients[0].get("/api/incidents").status_code == 401      # oldest dropped
    assert clients[2].get("/api/incidents").status_code == 200


def test_idle_timeout(app, account, sql):
    from shared import session
    c = app()
    name = account("analyst")
    login(c, name, USER_PW)
    sql("UPDATE user_sessions SET last_seen_at = NOW() - INTERVAL '1 day' WHERE username = %s", (name,))
    session._drop_cached()
    assert c.get("/api/incidents").status_code == 401


def test_role_change_ends_sessions(app, account):
    from shared import session
    name = account("analyst")
    user, admin = app(), app()
    login(user, name, USER_PW)
    login(admin, "admin", ADMIN_PW)
    assert admin.post(f"/api/users/{name}", json={"role": "viewer"}).status_code == 200
    session._drop_cached()
    assert user.get("/api/incidents").status_code == 401


def test_admin_signs_user_out_everywhere(app, account):
    from shared import session
    name = account("analyst")
    user, admin = app(), app()
    login(user, name, USER_PW)
    login(admin, "admin", ADMIN_PW)
    assert admin.post(f"/api/users/{name}/sessions_revoke", json={}).status_code == 200
    session._drop_cached()
    assert user.get("/api/incidents").status_code == 401


# ------------------------------------------------------------------ MFA
def enrol(c):
    secret = c.post("/api/mfa/enroll", json={}).json()["secret"]
    r = c.post("/api/mfa/confirm", json={"code": pyotp.TOTP(secret).now()})
    assert r.status_code == 200, r.text
    return secret, r.json()["recovery_codes"]


def test_mfa_enrolment_and_sign_in(app, account, sql):
    name = account("analyst")
    c = app()
    login(c, name, USER_PW)
    r = c.post("/api/mfa/enroll", json={})
    assert r.json()["qr"].startswith("data:image/svg+xml") and "otpauth://totp/" in r.json()["otpauth_uri"]
    secret = r.json()["secret"]
    assert c.post("/api/mfa/confirm", json={"code": "000000" if pyotp.TOTP(secret).now() != "000000" else "111111"}).status_code in (400, 401)
    r = c.post("/api/mfa/confirm", json={"code": pyotp.TOTP(secret).now()})
    codes = r.json()["recovery_codes"]
    assert len(codes) == 10 and len(set(codes)) == 10
    # the secret is stored encrypted and the codes only as hashes
    row = sql("SELECT secret_enc, recovery_hashes FROM user_mfa WHERE username = %s", (name,))[0]
    assert secret not in row["secret_enc"] and not set(codes) & set(row["recovery_hashes"])

    d = app()
    r = login(d, name, USER_PW)
    assert r.json() == {"mfa_required": True} and "protego_session" not in d.cookies
    assert d.get("/api/incidents").status_code == 401
    # the code used at enrolment cannot be replayed
    assert d.post("/api/mfa/verify", json={"code": pyotp.TOTP(secret).now()}).status_code == 401
    r = d.post("/api/mfa/verify", json={"recovery_code": codes[0]})
    assert r.status_code == 200 and r.json()["profile"]["session_method"] == "mfa"
    assert d.get("/api/incidents").status_code == 200


def test_recovery_code_single_use(app, account):
    name = account("analyst")
    c = app()
    login(c, name, USER_PW)
    _, codes = enrol(c)
    for expected in (200, 401):
        d = app()
        login(d, name, USER_PW)
        assert d.post("/api/mfa/verify", json={"recovery_code": codes[3]}).status_code == expected


def test_mfa_verify_needs_password_step_first(app, account):
    name = account("analyst")
    c = app()
    login(c, name, USER_PW)
    _, codes = enrol(c)
    stranger = app()
    assert stranger.post("/api/mfa/verify", json={"recovery_code": codes[0]}).status_code in (400, 401)


def test_mfa_code_brute_force_limited(app, account):
    name = account("analyst")
    c = app()
    login(c, name, USER_PW)
    enrol(c)
    d = app()
    login(d, name, USER_PW)
    codes = [d.post("/api/mfa/verify", json={"code": f"{i:06d}"}).status_code for i in range(6)]
    assert codes[-1] == 429 and codes.count(401) >= 4


def test_disable_mfa_needs_password_and_code(app, account):
    name = account("analyst")
    c = app()
    login(c, name, USER_PW)
    secret, codes = enrol(c)
    assert c.post("/api/mfa/disable", json={"password": "wrong", "recovery_code": codes[0]}).status_code in (401, 403)
    assert c.post("/api/mfa/disable", json={"password": USER_PW}).status_code in (400, 401)
    assert c.post("/api/mfa/disable", json={"password": USER_PW, "recovery_code": codes[1]}).status_code == 200
    assert c.get("/api/mfa/status").json()["enabled"] is False


def test_required_mfa_gives_setup_only_session(app, account, monkeypatch):
    import mfa
    monkeypatch.setattr(mfa, "required_roles", lambda: {"analyst"})
    name = account("analyst")
    c = app()
    r = login(c, name, USER_PW)
    assert r.json()["profile"]["mfa_setup_required"] is True
    blocked = c.get("/api/incidents")
    assert blocked.status_code == 403 and blocked.json()["mfa_setup_required"] is True
    from shared import session
    assert session.verify(c.cookies.get("protego_session")) is None     # the orchestrator would refuse it too
    enrol(c)
    assert c.get("/api/incidents").status_code == 200                  # re-issued as a full session
    assert c.post("/api/mfa/disable", json={"password": USER_PW, "recovery_code": "x"}).status_code in (400, 403, 409)


def test_admin_resets_mfa(app, account):
    name = account("analyst")
    c, admin = app(), app()
    login(c, name, USER_PW)
    enrol(c)
    login(admin, "admin", ADMIN_PW)
    assert admin.post(f"/api/users/{name}/mfa_reset", json={}).status_code == 200
    r = login(app(), name, USER_PW)
    assert r.status_code == 200 and "mfa_required" not in r.json()


def test_audit_trail(app, account, sql):
    name = account("analyst")
    c = app()
    login(c, name, "wrong-password")
    login(c, name, USER_PW)
    rows = sql("SELECT action, outcome FROM audit_log WHERE actor = %s ORDER BY id", (name,))
    assert ("sign_in", "failed") in {(r["action"], r["outcome"]) for r in rows}
    assert ("sign_in", "ok") in {(r["action"], r["outcome"]) for r in rows}
