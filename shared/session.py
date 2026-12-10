"""Analyst sign-in tokens and roles, shared by dashboard-api (issues them) and the
orchestrator (checks them itself, so it never has to trust a name in a request).

Two kinds of account:
  * built-in  - DASHBOARD_ADMIN_PASSWORD / DASHBOARD_ANALYST_PASSWORD in .env
                (unchanged behaviour; the signing key is derived from the password).
  * registered - rows in the dashboard_users table, created by sign-up and
                activated by an admin. Passwords are stored as scrypt hashes. The
                signing key mixes a server secret with the stored hash, so a new
                password ends old sessions, and every check re-reads the account,
                so a disabled account stops working within CACHE_SECONDS.

Roles: admin (everything, manages users) > analyst (decides on response actions,
writes notes) > viewer (read only).

Sessions: a token is "subject|expires|session_id|method|signature". It is only
valid while its user_sessions row is live: not revoked, not past its absolute
lifetime (SESSION_MAX_HOURS) and used within SESSION_IDLE_MINUTES. Sign-out,
an admin, a role change or disabling the account revokes rows; a revocation
reaches every process within CACHE_SECONDS. method is pwd, mfa, sso or setup;
"setup" tokens (MFA enrolment still required) are refused by verify() unless
the caller explicitly allows them, so they can never approve an action.
"""

import hashlib
import hmac
import re
import secrets
import threading
import time

from shared import settings

SESSION_SECONDS = max(1, settings.env_int("SESSION_MAX_HOURS", default=12)) * 3600
IDLE_SECONDS = max(5, settings.env_int("SESSION_IDLE_MINUTES", default=60)) * 60
MAX_SESSIONS = max(1, settings.env_int("SESSION_MAX_PER_USER", default=5))
METHODS = ("pwd", "mfa", "sso", "setup")
TOUCH_SECONDS = 60
CACHE_SECONDS = 10
ROLES = ("admin", "analyst", "viewer")

USERS = {name: pw for name, pw in {
    "admin": settings.env("DASHBOARD_ADMIN_PASSWORD"),
    "analyst": settings.env("DASHBOARD_ANALYST_PASSWORD"),
}.items() if pw}
BUILTIN_ROLES = {"admin": "admin", "analyst": "analyst"}
ENABLED = bool(USERS)
# Built-in users who may approve or reject response actions.
APPROVERS = {u.strip() for u in settings.env("APPROVAL_USERS", default="admin,analyst").split(",") if u.strip()}
# Names a registered account may never use.
RESERVED = {"admin", "analyst", "root", "system", "protego", "administrator", "viewer"} | set(USERS)

_KEYS = {u: hashlib.pbkdf2_hmac("sha256", pw.encode(), b"protego-dashboard:" + u.encode(), 100_000)
         for u, pw in USERS.items()}
_SECRET = (settings.env("DASHBOARD_SESSION_SECRET") or
           hashlib.sha256(b"protego-session:" + settings.postgres_dsn().encode()).hexdigest()).encode()

# ------------------------------------------------------------------ passwords
_N, _R, _P = 2 ** 14, 8, 1


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${digest.hex()}"


def check_password(password: str, stored: str) -> bool:
    try:
        kind, n, r, p, salt, digest = stored.split("$")
        if kind != "scrypt":
            return False
        got = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p),
                             dklen=len(digest) // 2)
        return hmac.compare_digest(got.hex(), digest)
    except (ValueError, TypeError):
        return False


USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[a-z]{2,24}$", re.I)


def password_problem(password: str, username: str = "") -> str:
    """Why a password is not acceptable, or ''."""
    if len(password) < 12:
        return "Use at least 12 characters."
    if len(password) > 256:
        return "Use at most 256 characters."
    if not (re.search(r"[A-Za-z]", password) and re.search(r"\d", password)):
        return "Use letters and at least one number."
    if username and username.lower() in password.lower():
        return "The password must not contain the user name."
    return ""


# ------------------------------------------------------------------ registered accounts
_cache, _cache_lock = {}, threading.Lock()


def _db_user(name: str):
    """Active registered account {role, password_hash} or None (cached briefly)."""
    now = time.time()
    with _cache_lock:
        hit = _cache.get(name)
        if hit and now - hit[0] < CACHE_SECONDS:
            return hit[1]
    row = None
    try:
        import psycopg2
        import psycopg2.extras
        conn = psycopg2.connect(settings.postgres_dsn(), connect_timeout=3)
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute("SELECT role, password_hash FROM dashboard_users "
                            "WHERE username = %s AND status = 'active'", (name,))
                row = cur.fetchone()
        finally:
            conn.close()
    except Exception:
        return None  # database down: registered accounts cannot sign in, built-in ones still can
    value = dict(row) if row else None
    with _cache_lock:
        _cache[name] = (now, value)
    return value


def forget(name: str):
    """Drop a cached account after it changed."""
    with _cache_lock:
        _cache.pop(name, None)


def _db_key(name: str, password_hash: str) -> bytes:
    return hmac.new(_SECRET, f"user:{name}:{password_hash}".encode(), hashlib.sha256).digest()


# ------------------------------------------------------------------ sessions
_sess_cache, _sess_lock = {}, threading.Lock()


def _pg(sql: str, params=(), one=False):
    import psycopg2
    import psycopg2.extras
    conn = psycopg2.connect(settings.postgres_dsn(), connect_timeout=3)
    try:
        with conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(sql, params)
            rows = [dict(r) for r in cur.fetchall()] if cur.description else []
    finally:
        conn.close()
    return (rows[0] if rows else None) if one else rows


def _session_row(sid: str):
    now = time.time()
    with _sess_lock:
        hit = _sess_cache.get(sid)
        if hit and now - hit[0] < CACHE_SECONDS:
            return hit[1]
    try:
        row = _pg("""SELECT username, auth_method, revoked_at, EXTRACT(EPOCH FROM expires_at) AS exp,
                            EXTRACT(EPOCH FROM last_seen_at) AS seen FROM user_sessions WHERE session_id = %s""",
                  (sid,), one=True)
    except Exception:
        return None  # cannot confirm the session: fail closed
    with _sess_lock:
        _sess_cache[sid] = (now, row)
    return row


def _drop_cached(sid=None):
    with _sess_lock:
        if sid:
            _sess_cache.pop(sid, None)
        else:
            _sess_cache.clear()


def revoke(sid: str, reason: str = "signed_out"):
    _pg("UPDATE user_sessions SET revoked_at = NOW(), revoked_reason = %s WHERE session_id = %s AND revoked_at IS NULL",
        (reason[:40], sid))
    _drop_cached(sid)


def revoke_user(user: str, reason: str, except_sid: str = None) -> int:
    rows = _pg("""UPDATE user_sessions SET revoked_at = NOW(), revoked_reason = %s
                  WHERE username = %s AND revoked_at IS NULL AND session_id <> COALESCE(%s, '')
                  RETURNING session_id""", (reason[:40], user, except_sid))
    _drop_cached()
    return len(rows)


def sessions_of(user: str) -> list:
    return _pg("""SELECT session_id, auth_method, created_at, last_seen_at, expires_at, client_ip, user_agent
                  FROM user_sessions WHERE username = %s AND revoked_at IS NULL AND expires_at > NOW()
                    AND last_seen_at > NOW() - %s * INTERVAL '1 second'
                  ORDER BY last_seen_at DESC""", (user, IDLE_SECONDS))


# ------------------------------------------------------------------ tokens
def _sign(key: bytes, *parts) -> str:
    return hmac.new(key, "|".join(parts).encode(), hashlib.sha256).hexdigest()


def _key_for(subject: str):
    """(user, key) for a token subject, or (None, None)."""
    if subject in USERS:
        return subject, _KEYS[subject]
    if subject.startswith("u:") and USERNAME_RE.match(subject[2:]):
        acct = _db_user(subject[2:])
        if acct:
            return subject[2:], _db_key(subject[2:], acct["password_hash"])
    return None, None


def idp_token(sid: str) -> str:
    """The encrypted IdP ID token stored with an SSO session ('' if none)."""
    row = _pg("SELECT idp_token_enc FROM user_sessions WHERE session_id = %s", (sid,), one=True)
    return (row or {}).get("idp_token_enc") or ""


def issue(user: str, method: str = "pwd", ip: str = "", user_agent: str = "", idp_token_enc: str = "") -> str:
    """New session for an already authenticated user."""
    if method not in METHODS:
        raise ValueError(method)
    subject = user if user in USERS else f"u:{user}"
    _, key = _key_for(subject)
    if key is None:
        raise ValueError("no such active account")
    sid = secrets.token_urlsafe(24)
    expires = str(int(time.time() + SESSION_SECONDS))
    _pg("""INSERT INTO user_sessions (session_id, username, auth_method, expires_at, client_ip, user_agent, idp_token_enc)
           VALUES (%s, %s, %s, to_timestamp(%s), %s, %s, %s)""",
        (sid, user, method, int(expires), (ip or "")[:64], (user_agent or "")[:200], idp_token_enc or None))
    # Keep at most MAX_SESSIONS live sessions per user (oldest go first).
    _pg("""UPDATE user_sessions SET revoked_at = NOW(), revoked_reason = 'session_limit'
           WHERE session_id IN (SELECT session_id FROM user_sessions WHERE username = %s AND revoked_at IS NULL
                                ORDER BY created_at DESC OFFSET %s)""", (user, MAX_SESSIONS))
    _drop_cached()
    return f"{subject}|{expires}|{sid}|{method}|{_sign(key, subject, expires, sid, method)}"


def verify_full(token: str, allow_setup: bool = False):
    """{user, sid, method} for a valid, live session, else None."""
    parts = (token or "").split("|")
    if len(parts) != 5 or not (parts[1].isascii() and parts[1].isdigit()) or time.time() > int(parts[1]):
        return None
    subject, expires, sid, method, sig = parts
    if method not in METHODS or (method == "setup" and not allow_setup):
        return None
    user, key = _key_for(subject)
    if key is None or not hmac.compare_digest(sig.encode(), _sign(key, subject, expires, sid, method).encode()):
        return None
    row = _session_row(sid)
    now = time.time()
    if (not row or row["username"] != user or row["revoked_at"] is not None or now > float(row["exp"])
            or now - float(row["seen"]) > IDLE_SECONDS):
        return None
    if now - float(row["seen"]) > TOUCH_SECONDS:
        try:
            _pg("UPDATE user_sessions SET last_seen_at = NOW() WHERE session_id = %s", (sid,))
            row["seen"] = now
        except Exception:
            pass
    return {"user": user, "sid": sid, "method": method}


def verify(token: str):
    """User name for a valid session token (never an enrolment-only one), else None."""
    v = verify_full(token)
    return v["user"] if v else None


def role(user: str):
    if not user:
        return None
    if user in USERS:
        return BUILTIN_ROLES.get(user, "viewer")
    acct = _db_user(user)
    return acct["role"] if acct else None


def is_approver(user: str) -> bool:
    """May decide on held response actions."""
    if user in USERS:
        return user in APPROVERS
    return role(user) in ("admin", "analyst")


def signup_mode() -> str:
    """'approval' (default): sign-up creates a pending account an admin activates.
    'off': no sign-up."""
    mode = (settings.env("DASHBOARD_SIGNUP", default="approval") or "approval").lower()
    return mode if mode in ("approval", "off") else "approval"

