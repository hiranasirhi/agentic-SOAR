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
"""

import hashlib
import hmac
import re
import secrets
import threading
import time

from shared import settings

SESSION_SECONDS = 12 * 3600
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


# ------------------------------------------------------------------ tokens
def _sign(key: bytes, subject: str, expires: str) -> str:
    return hmac.new(key, f"{subject}|{expires}".encode(), hashlib.sha256).hexdigest()


def issue(user: str) -> str:
    expires = str(int(time.time() + SESSION_SECONDS))
    if user in USERS:
        return f"{user}|{expires}|{_sign(_KEYS[user], user, expires)}"
    acct = _db_user(user)
    if not acct:
        raise ValueError("no such active account")
    subject = f"u:{user}"
    return f"{subject}|{expires}|{_sign(_db_key(user, acct['password_hash']), subject, expires)}"


def verify(token: str):
    """User name for a valid token, else None."""
    parts = (token or "").split("|")
    if len(parts) != 3 or not (parts[1].isascii() and parts[1].isdigit()) or time.time() > int(parts[1]):
        return None
    subject, expires, sig = parts
    if subject in USERS:
        key, user = _KEYS[subject], subject
    elif subject.startswith("u:") and USERNAME_RE.match(subject[2:]):
        user = subject[2:]
        acct = _db_user(user)
        if not acct:
            return None
        key = _db_key(user, acct["password_hash"])
    else:
        return None
    return user if hmac.compare_digest(sig.encode(), _sign(key, subject, expires).encode()) else None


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

