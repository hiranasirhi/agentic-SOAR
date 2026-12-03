"""Dashboard login.

Set DASHBOARD_ADMIN_PASSWORD and/or DASHBOARD_ANALYST_PASSWORD to require a
login. With neither set the dashboard is open, which is only acceptable because
docker-compose publishes it on 127.0.0.1 by default (DASHBOARD_BIND).

State-changing requests must also carry the X-Protego header. Browsers cannot
add it cross-site without a CORS preflight, so another web page open in the
analyst's browser cannot approve a containment action.
"""

import hmac
import time
from collections import deque

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse

from shared import session
from shared.session import ENABLED, SESSION_SECONDS, USERS

COOKIE = "protego_session"
OPEN_PATHS = {"/api/login", "/api/session", "/api/logout"}

_failures = deque(maxlen=50)


def current_user(request: Request):
    """Signed-in user name, or None."""
    if not ENABLED:
        return "admin"
    return session.verify(request.cookies.get(COOKIE) or "")


def login(username: str, password: str) -> str:
    now = time.time()
    if sum(1 for t in _failures if now - t < 60) >= 8:
        raise HTTPException(status_code=429, detail="Too many failed sign-ins. Wait a minute and try again.")
    expected = USERS.get(username, "")
    if not expected or not hmac.compare_digest(password.encode(), expected.encode()):
        _failures.append(now)
        raise HTTPException(status_code=401, detail="Wrong user name or password.")
    return session.issue(username)


async def guard(request: Request, call_next):
    path = request.url.path
    if path.startswith("/api/"):
        if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get("x-protego") != "1":
            return JSONResponse({"detail": "missing X-Protego header"}, status_code=403)
        if path not in OPEN_PATHS and current_user(request) is None:
            return JSONResponse({"detail": "sign in required"}, status_code=401)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    if not path.startswith(("/docs", "/redoc", "/openapi")):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "frame-ancestors 'none'; base-uri 'none'")
        response.headers["Cache-Control"] = "no-cache"
    return response
