"""Dashboard sign-in, sign-up, roles and the audit log.

Accounts:
  * built-in   DASHBOARD_ADMIN_PASSWORD / DASHBOARD_ANALYST_PASSWORD in .env
  * registered sign-up creates a *pending* viewer account; an admin activates it
               and chooses its role (shared/session.py, table dashboard_users).
With no built-in password set the dashboard is open, which is only acceptable
because docker-compose publishes it on 127.0.0.1 by default (DASHBOARD_BIND).

Roles: viewer reads; analyst also writes notes, marks false alarms, assigns
incidents and decides on held response actions; admin also manages accounts and
reads the audit log. The orchestrator re-checks approval rights itself.

State-changing requests must also carry the X-Protego header. Browsers cannot
add it cross-site without a CORS preflight, so another web page open in the
analyst's browser cannot approve a containment action.
"""

import hmac
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse

from shared import session
from shared.approvals import run
from shared.redact import redact
from shared.session import ENABLED, SESSION_SECONDS, USERS

COOKIE = "protego_session"
OPEN_PATHS = {"/api/login", "/api/session", "/api/logout", "/api/register"}
ADMIN_PATHS = ("/api/users", "/api/audit")
# POSTs a viewer may make
VIEWER_POSTS = {"/api/logout"}

_failures = defaultdict(lambda: deque(maxlen=50))
_signups = defaultdict(lambda: deque(maxlen=20))
# A wrong user name costs the same time as a wrong password.
_DUMMY_HASH = session.hash_password("protego-timing-equaliser-0")


def client_ip(request: Request) -> str:
    return (request.client.host if request.client else "") or "unknown"


def audit(actor, action: str, target: str = "", outcome: str = "ok", detail: str = "", ip: str = ""):
    """Never raises: an audit row must not break the request it records."""
    try:
        run("""INSERT INTO audit_log (actor, action, target, outcome, detail, client_ip)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            ((actor or "")[:64] or None, action[:40], (target or "")[:255], outcome[:10],
             redact(detail)[:2000] if detail else None, (ip or "")[:64]))
    except Exception as e:
        print(f"[audit] could not record {action}: {type(e).__name__}")


def current_user(request: Request):
    """Signed-in user name, or None."""
    if not ENABLED:
        return "admin"
    return session.verify(request.cookies.get(COOKIE) or "")


def current_role(request: Request):
    return "admin" if not ENABLED else session.role(current_user(request))


def current_role_of(user: str):
    return "admin" if not ENABLED else session.role(user)


def _limited(bucket, key: str, limit: int, window: int = 60) -> bool:
    now = time.time()
    return sum(1 for t in bucket[key] if now - t < window) >= limit


def login(username: str, password: str, ip: str) -> str:
    username = username.strip() if username.strip() in USERS else username.strip().lower()
    if _limited(_failures, ip, 8) or _limited(_failures, "*", 40):
        audit(username, "sign_in", outcome="blocked", detail="too many failed attempts", ip=ip)
        raise HTTPException(status_code=429, detail="Too many failed sign-ins. Wait a minute and try again.")

    def fail(detail="Wrong user name or password.", code=401, why="wrong password"):
        _failures[ip].append(time.time())
        _failures["*"].append(time.time())
        audit(username, "sign_in", outcome="failed", detail=why, ip=ip)
        raise HTTPException(status_code=code, detail=detail)

    expected = USERS.get(username)
    if expected is not None:
        if not hmac.compare_digest(password.encode(), expected.encode()):
            fail()
    else:
        row = None
        if session.USERNAME_RE.match(username):
            row = run("SELECT username, password_hash, status FROM dashboard_users WHERE username = %s",
                      (username,), one=True)
        if not row:
            session.check_password(password, _DUMMY_HASH)
            fail(why="unknown user")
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
    audit(username, "sign_in", ip=ip)
    return session.issue(username), username


def register(username: str, email: str, display_name: str, password: str, note: str, ip: str) -> dict:
    if session.signup_mode() == "off":
        raise HTTPException(status_code=403, detail="Sign-up is turned off on this PROTEGO server.")
    if _limited(_signups, ip, 5, 3600) or _limited(_signups, "*", 50, 3600):
        raise HTTPException(status_code=429, detail="Too many sign-up requests. Try again later.")
    username, email, display_name = username.strip().lower(), email.strip().lower(), " ".join(display_name.split())
    problems = {}
    if not session.USERNAME_RE.match(username):
        problems["username"] = "3–32 characters: lowercase letters, numbers, dot, dash or underscore."
    elif username in session.RESERVED:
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


async def guard(request: Request, call_next):
    path = request.url.path
    if path.startswith("/api/"):
        writing = request.method not in ("GET", "HEAD", "OPTIONS")
        if writing and request.headers.get("x-protego") != "1":
            return JSONResponse({"detail": "missing X-Protego header"}, status_code=403)
        if path not in OPEN_PATHS:
            user = current_user(request)
            if user is None:
                return JSONResponse({"detail": "sign in required"}, status_code=401)
            role = current_role(request)
            if path.startswith(ADMIN_PATHS) and role != "admin":
                return JSONResponse({"detail": "Only an administrator can do this."}, status_code=403)
            if writing and role == "viewer" and path not in VIEWER_POSTS:
                return JSONResponse({"detail": "Your account can view but not change anything. Ask an administrator for the analyst role."},
                                    status_code=403)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    if not path.startswith(("/docs", "/redoc", "/openapi")):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        response.headers["Cache-Control"] = "no-cache"
    return response
