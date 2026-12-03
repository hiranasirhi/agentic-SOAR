"""Analyst sign-in tokens, shared by dashboard-api (issues them) and the
orchestrator (checks them itself, so it never has to trust a name in a request).

Users come from DASHBOARD_ADMIN_PASSWORD / DASHBOARD_ANALYST_PASSWORD. The
signing key is derived from the password, so changing it ends old sessions.
"""

import hashlib
import hmac
import time

from shared import settings

SESSION_SECONDS = 12 * 3600
USERS = {name: pw for name, pw in {
    "admin": settings.env("DASHBOARD_ADMIN_PASSWORD"),
    "analyst": settings.env("DASHBOARD_ANALYST_PASSWORD"),
}.items() if pw}
ENABLED = bool(USERS)
# Who may approve or reject response actions.
APPROVERS = {u.strip() for u in settings.env("APPROVAL_USERS", default="admin,analyst").split(",") if u.strip()}

_KEYS = {u: hashlib.pbkdf2_hmac("sha256", pw.encode(), b"protego-dashboard:" + u.encode(), 100_000)
         for u, pw in USERS.items()}


def _sign(user: str, expires: str) -> str:
    return hmac.new(_KEYS[user], f"{user}|{expires}".encode(), hashlib.sha256).hexdigest()


def issue(user: str) -> str:
    expires = str(int(time.time() + SESSION_SECONDS))
    return f"{user}|{expires}|{_sign(user, expires)}"


def verify(token: str):
    """User name for a valid token, else None."""
    parts = (token or "").split("|")
    if len(parts) != 3 or parts[0] not in USERS or not (parts[1].isascii() and parts[1].isdigit()):
        return None
    user, expires, sig = parts
    if not hmac.compare_digest(sig.encode(), _sign(user, expires).encode()) or time.time() > int(expires):
        return None
    return user
