"""Dashboard sign-in, sign-up, MFA, SSO, roles and the audit log.

Accounts:
  * built-in   DASHBOARD_ADMIN_PASSWORD / DASHBOARD_ANALYST_PASSWORD in .env
  * registered sign-up creates a *pending* viewer account; an admin activates it
               and chooses its role (shared/session.py, table dashboard_users)
  * SSO        created at first OpenID Connect sign-in, role from the provider's
               groups (oidc.py); never admin by default
With no built-in password set the dashboard is open, which is only acceptable
because docker-compose publishes it on 127.0.0.1 by default (DASHBOARD_BIND).

Sign-in policy:
  AUTH_LOCAL_ENABLED=false  turns password sign-in off (SSO only). Emergency
                            access: AUTH_BREAK_GLASS=true lets the built-in
                            admin sign in with its password anyway; setting it
                            needs access to the server's .env, and every use is
                            audited as break_glass.
  MFA_REQUIRED_ROLES        roles that must use TOTP with a password. A user in
                            such a role without MFA gets an enrolment-only
                            session that can do nothing but enrol.
A password sign-in for an account with MFA returns mfa_required and a 5-minute,
single-use pending cookie; /api/mfa/verify turns that into a session.

Roles: viewer reads; analyst also writes notes, marks false alarms, assigns
incidents and decides on held response actions; admin also manages accounts and
reads the audit log. The orchestrator re-checks approval rights itself.

State-changing requests must also carry the X-Protego header. Browsers cannot
add it cross-site without a CORS preflight, so another web page open in the
analyst's browser cannot approve a containment action.
"""

import hashlib
import hmac
import secrets
import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse

import mfa
from shared import session, settings
from shared.approvals import run
from shared.redact import redact
from shared.session import ENABLED, SESSION_SECONDS, USERS  # noqa: F401  (SESSION_SECONDS is used by main.py)

COOKIE = "protego_session"
MFA_COOKIE = "protego_mfa"
MFA_PENDING_SECONDS = 300
OPEN_PATHS = {"/api/login", "/api/session", "/api/logout", "/api/register", "/api/mfa/verify",
              "/api/auth/oidc/start", "/api/auth/oidc/callback"}
# What an enrolment-only session (MFA required but not set up) may call
SETUP_PATHS = {"/api/session", "/api/logout", "/api/mfa/status", "/api/mfa/enroll", "/api/mfa/confirm"}
ADMIN_PATHS = ("/api/users", "/api/audit")
# POSTs a viewer may make (their own account security)
VIEWER_POSTS = {"/api/logout", "/api/mfa/enroll", "/api/mfa/confirm", "/api/mfa/disable",
                "/api/mfa/recovery", "/api/account/sessions/revoke"}

LOCAL_ENABLED = settings.env_bool("AUTH_LOCAL_ENABLED", default=True)
BREAK_GLASS = settings.env_bool("AUTH_BREAK_GLASS", default=False)
# Behind the TLS proxy cookies must be Secure. COOKIE_SECURE=auto follows the
# request scheme reported by the trusted proxy (uvicorn --proxy-headers).
COOKIE_SECURE = (settings.env("COOKIE_SECURE", default="auto") or "auto").lower()

_failures = defaultdict(lambda: deque(maxlen=50))
_signups = defaultdict(lambda: deque(maxlen=20))
_mfa_failures = defaultdict(lambda: deque(maxlen=50))
_used_pending, _used_lock = {}, threading.Lock()
# A wrong user name costs the same time as a wrong password.
_DUMMY_HASH = session.hash_password("protego-timing-equaliser-0")
_PENDING_KEY = hashlib.sha256(b"protego-mfa-pending:" + session._SECRET).digest()
STATE_KEY = hashlib.sha256(b"protego-oidc-state:" + session._SECRET).digest()


def client_ip(request: Request) -> str:
    return (request.client.host if request.client else "") or "unknown"


def user_agent(request: Request) -> str:
    return (request.headers.get("user-agent") or "")[:200]


def secure_cookie(request: Request) -> bool:
    if COOKIE_SECURE in ("1", "true", "yes", "on"):
        return True
    if COOKIE_SECURE in ("0", "false", "no", "off"):
        return False
    return request.url.scheme == "https"


def audit(actor, action: str, target: str = "", outcome: str = "ok", detail: str = "", ip: str = ""):
    """Never raises: an audit row must not break the request it records."""
    try:
        run("""INSERT INTO audit_log (actor, action, target, outcome, detail, client_ip)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            ((actor or "")[:64] or None, action[:40], (target or "")[:255], outcome[:10],
             redact(detail)[:2000] if detail else None, (ip or "")[:64]))
    except Exception as e:
        print(f"[audit] could not record {action}: {type(e).__name__}")


def current_session(request: Request):
    """{user, sid, method} for this request (enrolment-only sessions included), or None."""
    if not ENABLED:
        return {"user": "admin", "sid": None, "method": "open"}
    cached = getattr(request.state, "auth", "unset")
    if cached != "unset":
        return cached
    value = session.verify_full(request.cookies.get(COOKIE) or "", allow_setup=True)
    request.state.auth = value
    return value


def current_user(request: Request):
    """Signed-in user name with a full session, or None."""
    s = current_session(request)
    return s["user"] if s and s["method"] != "setup" else None


def current_role(request: Request):
    return "admin" if not ENABLED else session.role(current_user(request))


def current_role_of(user: str):
    return "admin" if not ENABLED else session.role(user)


def _limited(bucket, key: str, limit: int, window: int = 60) -> bool:
    now = time.time()
    return sum(1 for t in bucket[key] if now - t < window) >= limit


# ------------------------------------------------------------------ password sign-in
def login(username: str, password: str, ip: str) -> tuple:
    """(next step, user): 'session' | 'setup' (must enrol MFA) | 'mfa' (code needed)."""
    username = username.strip() if username.strip() in USERS else username.strip().lower()
    if _limited(_failures, ip, 8) or _limited(_failures, "*", 40):
        audit(username, "sign_in", outcome="blocked", detail="too many failed attempts", ip=ip)
        raise HTTPException(status_code=429, detail="Too many failed sign-ins. Wait a minute and try again.")

    def fail(detail="Wrong user name or password.", code=401, why="wrong password"):
        _failures[ip].append(time.time())
        _failures["*"].append(time.time())
        audit(username, "sign_in", outcome="failed", detail=why, ip=ip)
        raise HTTPException(status_code=code, detail=detail)

    break_glass = False
    if not LOCAL_ENABLED:
        if not (BREAK_GLASS and username == "admin" and "admin" in USERS):
            audit(username, "sign_in", outcome="failed", detail="password sign-in is turned off", ip=ip)
            raise HTTPException(status_code=403, detail="Password sign-in is turned off on this server. Use single sign-on.")
        break_glass = True

    expected = USERS.get(username)
    if expected is not None:
        if not hmac.compare_digest(password.encode(), expected.encode()):
            fail()
    else:
        row = None
        if session.USERNAME_RE.match(username):
            row = run("SELECT username, password_hash, status, auth_source FROM dashboard_users WHERE username = %s",
                      (username,), one=True)
        if not row:
            session.check_password(password, _DUMMY_HASH)
            fail(why="unknown user")
        if row["auth_source"] != "local":
            session.check_password(password, _DUMMY_HASH)
            fail(why="SSO account tried a password")
        if not session.check_password(password, row["password_hash"]):
            fail()
        if row["status"] == "pending":
            audit(username, "sign_in", outcome="failed", detail="account awaiting approval", ip=ip)
            raise HTTPException(status_code=403, detail="Your account is waiting for an administrator to approve it.")
        if row["status"] != "active":
            audit(username, "sign_in", outcome="failed", detail="account disabled", ip=ip)
            raise HTTPException(status_code=403, detail="This account has been disabled. Contact your administrator.")
        session.forget(username)
        run("UPDATE dashboard_users SET last_login_at = NOW() WHERE username = %s", (username,))
    if break_glass:
        audit(username, "break_glass", outcome="warn", detail="password sign-in while AUTH_LOCAL_ENABLED=false", ip=ip)
    if mfa.enabled(username):
        audit(username, "sign_in", outcome="pending", detail="password ok, waiting for MFA code", ip=ip)
        return "mfa", username
    if session.role(username) in mfa.required_roles():
        audit(username, "sign_in", outcome="ok", detail="MFA enrolment required before access", ip=ip)
        return "setup", username
    audit(username, "sign_in", ip=ip)
    return "session", username


def pending_token(user: str) -> str:
    exp, nonce = str(int(time.time()) + MFA_PENDING_SECONDS), secrets.token_urlsafe(16)
    sig = hmac.new(_PENDING_KEY, f"{user}|{exp}|{nonce}".encode(), hashlib.sha256).hexdigest()
    return f"{user}|{exp}|{nonce}|{sig}"


def pending_user(token: str):
    parts = (token or "").split("|")
    if len(parts) != 4 or not parts[1].isdigit() or time.time() > int(parts[1]):
        return None, None
    user, exp, nonce, sig = parts
    good = hmac.new(_PENDING_KEY, f"{user}|{exp}|{nonce}".encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, good):
        return None, None
    with _used_lock:
        if nonce in _used_pending:
            return None, None
    return user, nonce


def use_pending(nonce: str):
    now = time.time()
    with _used_lock:
        for k in [k for k, t in _used_pending.items() if now - t > MFA_PENDING_SECONDS]:
            _used_pending.pop(k, None)
        _used_pending[nonce] = now


def check_mfa(user: str, code: str, recovery: str, ip: str, action: str = "mfa") -> str:
    """'totp'/'recovery' or raises 401/429. Brute force is limited per user and per IP."""
    if _limited(_mfa_failures, f"u:{user}", 5, 300) or _limited(_mfa_failures, ip, 10, 300):
        audit(user, action, outcome="blocked", detail="too many wrong codes", ip=ip)
        raise HTTPException(status_code=429, detail="Too many wrong codes. Wait five minutes and try again.")
    how = mfa.verify(user, code=code, recovery_code=recovery)
    if not how:
        _mfa_failures[f"u:{user}"].append(time.time())
        _mfa_failures[ip].append(time.time())
        audit(user, action, outcome="failed", detail="wrong code", ip=ip)
        raise HTTPException(status_code=401, detail="That code is not correct.")
    audit(user, action, detail="recovery code used" if how == "recovery" else "authenticator code", ip=ip)
    return how


# ------------------------------------------------------------------ SSO
def sso_account(claims: dict, role: str, ip: str) -> str:
    """Local user name for a validated OIDC identity, creating or updating it.
    Never links to an existing local account, and never claims a reserved name."""
    import re
    issuer, subject = claims["iss"], claims["sub"]
    row = run("SELECT username, status FROM dashboard_users WHERE oidc_issuer = %s AND oidc_subject = %s",
              (issuer, subject), one=True)
    if row:
        if row["status"] == "disabled":
            audit(row["username"], "sso_sign_in", outcome="failed", detail="account disabled in PROTEGO", ip=ip)
            raise HTTPException(status_code=403, detail="disabled")
        run("""UPDATE dashboard_users SET role = %s, status = 'active', last_login_at = NOW(),
                  display_name = COALESCE(NULLIF(%s, ''), display_name) WHERE username = %s""",
            (role, (claims.get("name") or "")[:80], row["username"]))
        session.forget(row["username"])
        return row["username"]
    base = (claims.get("preferred_username") or claims.get("email", "").split("@")[0] or "").lower()
    name = re.sub(r"[^a-z0-9._-]", "-", base)[:32].strip("-._")
    if not session.USERNAME_RE.match(name) or name in session.RESERVED:
        name = f"sso-{hashlib.sha256(f'{issuer}|{subject}'.encode()).hexdigest()[:10]}"
    if run("SELECT 1 AS x FROM dashboard_users WHERE username = %s", (name,), one=True):
        audit(name, "sso_sign_in", outcome="failed", detail="user name already used by another account", ip=ip)
        raise HTTPException(status_code=409, detail="conflict")
    email = (claims.get("email") or f"{name}@sso.invalid")[:254].lower()
    if not claims.get("email_verified", True) or run("SELECT 1 AS x FROM dashboard_users WHERE email = %s", (email,), one=True):
        email = f"{name}+{subject[:12]}@sso.invalid"[:254]
    run("""INSERT INTO dashboard_users (username, email, display_name, password_hash, role, status,
               auth_source, oidc_issuer, oidc_subject, decided_by, decided_at, last_login_at)
           VALUES (%s, %s, %s, %s, %s, 'active', 'oidc', %s, %s, 'sso', NOW(), NOW())""",
        (name, email, (claims.get("name") or name)[:80], "oidc$" + secrets.token_hex(16), role, issuer, subject))
    audit(name, "sso_account_created", detail=f"role {role} from identity provider groups", ip=ip)
    return name


# ------------------------------------------------------------------ sign-up
def register(username: str, email: str, display_name: str, password: str, note: str, ip: str) -> dict:
    if session.signup_mode() == "off":
        raise HTTPException(status_code=403, detail="Sign-up is turned off on this PROTEGO server.")
    if not LOCAL_ENABLED:
        raise HTTPException(status_code=403, detail="Accounts on this server come from single sign-on.")
    if _limited(_signups, ip, 5, 3600) or _limited(_signups, "*", 50, 3600):
        raise HTTPException(status_code=429, detail="Too many sign-up requests. Try again later.")
    username, email, display_name = username.strip().lower(), email.strip().lower(), " ".join(display_name.split())
    problems = {}
    if not session.USERNAME_RE.match(username):
        problems["username"] = "3–32 characters: lowercase letters, numbers, dot, dash or underscore."
    elif username in session.RESERVED or username.startswith("sso-"):
        problems["username"] = "This user name is reserved."
    if not session.EMAIL_RE.match(email):
        problems["email"] = "Enter a valid email address."
    if not 2 <= len(display_name) <= 80:
        problems["display_name"] = "Enter your name (2–80 characters)."
    why = session.password_problem(password, username)
    if why:
        problems["password"] = why
    if problems:
        raise HTTPException(status_code=422, detail={"message": "Please correct the highlighted fields.", "fields": problems})
    _signups[ip].append(time.time())
    _signups["*"].append(time.time())
    taken = run("SELECT username, email FROM dashboard_users WHERE username = %s OR email = %s",
                (username, email))
    if taken:
        # Same answer either way, so sign-up cannot be used to find accounts.
        audit(username, "sign_up", outcome="failed", detail="user name or email already registered", ip=ip)
        raise HTTPException(status_code=409, detail={"message": "That user name or email cannot be used. Choose another or sign in.",
                                                     "fields": {"username": "Not available.", "email": "Not available."}})
    run("""INSERT INTO dashboard_users (username, email, display_name, password_hash, requested_note)
           VALUES (%s, %s, %s, %s, %s)""",
        (username, email, display_name, session.hash_password(password), (note or "").strip()[:500] or None))
    audit(username, "sign_up", detail="account requested; waiting for an administrator", ip=ip)
    return {"username": username, "status": "pending"}


# ------------------------------------------------------------------ request guard
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; "
       "form-action 'self'")


async def guard(request: Request, call_next):
    path = request.url.path
    if path.startswith("/api/"):
        writing = request.method not in ("GET", "HEAD", "OPTIONS")
        if writing and request.headers.get("x-protego") != "1":
            return JSONResponse({"detail": "missing X-Protego header"}, status_code=403)
        if path not in OPEN_PATHS:
            s = current_session(request)
            if s is None:
                return JSONResponse({"detail": "sign in required"}, status_code=401)
            if s["method"] == "setup" and path not in SETUP_PATHS:
                return JSONResponse({"detail": "Set up multi-factor authentication before using PROTEGO.",
                                     "mfa_setup_required": True}, status_code=403)
            role = current_role(request) if s["method"] != "setup" else session.role(s["user"])
            if path.startswith(ADMIN_PATHS) and role != "admin":
                return JSONResponse({"detail": "Only an administrator can do this."}, status_code=403)
            if writing and role == "viewer" and path not in VIEWER_POSTS:
                return JSONResponse({"detail": "Your account can view but not change anything. Ask an administrator for the analyst role."},
                                    status_code=403)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    if not path.startswith(("/docs", "/redoc", "/openapi")):
        response.headers["Content-Security-Policy"] = CSP
        response.headers["Cache-Control"] = "no-store" if path.startswith("/api/") else "no-cache"
    return response
