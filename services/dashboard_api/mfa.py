"""TOTP multi-factor authentication for local accounts (RFC 6238, via pyotp).

  * The shared secret is encrypted at rest with Fernet. Key: MFA_ENCRYPTION_KEY
    (a Fernet key) or, if unset, one derived from DASHBOARD_SESSION_SECRET.
  * A code is accepted once: the last accepted time step is stored, so the
    same or an older code cannot be replayed.
  * Ten recovery codes are shown once at enrolment, stored as keyed hashes,
    and each one works a single time.
  * Secrets, codes and recovery codes are never logged or audited.
SSO users get MFA from their identity provider instead (see oidc.py).
"""

import base64
import hashlib
import hmac
import io
import json
import secrets
import time

import pyotp
import qrcode
import qrcode.image.svg
from cryptography.fernet import Fernet, InvalidToken

from shared import settings
from shared.approvals import run

ISSUER = settings.env("MFA_ISSUER", default="PROTEGO")
RECOVERY_CODES = 10
_RAW_KEY = settings.env("MFA_ENCRYPTION_KEY")
if _RAW_KEY:
    _FERNET = Fernet(_RAW_KEY.encode())
else:
    _seed = settings.env("DASHBOARD_SESSION_SECRET") or ("protego-mfa:" + settings.postgres_dsn())
    _FERNET = Fernet(base64.urlsafe_b64encode(hashlib.sha256(b"protego-mfa-key:" + _seed.encode()).digest()))
_PEPPER = hashlib.sha256(b"protego-recovery:" + (_RAW_KEY or settings.env("DASHBOARD_SESSION_SECRET") or
                                                 settings.postgres_dsn()).encode()).digest()


def seal(text: str) -> str:
    """Encrypt a short secret for storage (same key as the TOTP secrets)."""
    return _FERNET.encrypt(text.encode()).decode() if text else ""


def unseal(token: str) -> str:
    try:
        return _FERNET.decrypt(token.encode()).decode() if token else ""
    except Exception:
        return ""


def required_roles() -> set:
    """Roles that must use MFA when signing in with a password (MFA_REQUIRED_ROLES)."""
    return {r.strip() for r in (settings.env("MFA_REQUIRED_ROLES", default="") or "").split(",") if r.strip()}


def _enc(secret: str) -> str:
    return _FERNET.encrypt(secret.encode()).decode()


def _dec(token: str) -> str:
    return _FERNET.decrypt(token.encode()).decode()


def _hash_code(code: str) -> str:
    return hmac.new(_PEPPER, code.replace("-", "").strip().lower().encode(), hashlib.sha256).hexdigest()


def status(user: str) -> dict:
    row = run("SELECT enabled, recovery_hashes, enabled_at FROM user_mfa WHERE username = %s", (user,), one=True)
    if not row or not row["enabled"]:
        return {"enabled": False, "recovery_left": 0}
    return {"enabled": True, "recovery_left": len(row["recovery_hashes"] or []), "enabled_at": row["enabled_at"]}


def enabled(user: str) -> bool:
    return status(user)["enabled"]


def _qr_svg(uri: str) -> str:
    img = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    buf = io.BytesIO()
    img.save(buf)
    return "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode()


def begin_enrolment(user: str) -> dict:
    """New (not yet active) secret. Replaces an unfinished enrolment only."""
    if enabled(user):
        raise ValueError("MFA is already turned on for this account")
    secret = pyotp.random_base32()
    run("""INSERT INTO user_mfa (username, secret_enc, enabled) VALUES (%s, %s, FALSE)
           ON CONFLICT (username) DO UPDATE SET secret_enc = EXCLUDED.secret_enc, enabled = FALSE,
             recovery_hashes = '[]'::jsonb, last_step = NULL, created_at = NOW()""", (user, _enc(secret)))
    uri = pyotp.TOTP(secret).provisioning_uri(name=user, issuer_name=ISSUER)
    return {"secret": secret, "otpauth_uri": uri, "qr": _qr_svg(uri)}


def _check_totp(user: str, code: str, require_enabled: bool) -> bool:
    code = "".join(ch for ch in str(code or "") if ch.isdigit())
    if len(code) != 6:
        return False
    row = run("SELECT secret_enc, enabled, last_step FROM user_mfa WHERE username = %s", (user,), one=True)
    if not row or (require_enabled and not row["enabled"]):
        return False
    try:
        totp = pyotp.TOTP(_dec(row["secret_enc"]))
    except InvalidToken:
        return False
    now = int(time.time())
    for drift in (0, -1, 1):  # one 30 s step of clock drift either way
        step = now // 30 + drift
        if hmac.compare_digest(totp.at(step * 30), code):
            # atomic: accept only a step newer than the last accepted one
            ok = run("""UPDATE user_mfa SET last_step = %s WHERE username = %s
                        AND (last_step IS NULL OR last_step < %s) RETURNING 1 AS ok""",
                     (step, user, step), one=True)
            return bool(ok)
    return False


def _new_recovery_codes() -> tuple:
    codes = ["-".join(secrets.token_hex(5)[i:i + 5] for i in (0, 5)) for _ in range(RECOVERY_CODES)]
    return codes, [_hash_code(c) for c in codes]


def confirm_enrolment(user: str, code: str) -> list:
    """Activates MFA after a correct first code; returns the recovery codes (once)."""
    if not _check_totp(user, code, require_enabled=False):
        raise ValueError("That code is not correct. Check the time on your phone and try the newest code.")
    codes, hashes = _new_recovery_codes()
    run("UPDATE user_mfa SET enabled = TRUE, enabled_at = NOW(), recovery_hashes = %s WHERE username = %s",
        (json.dumps(hashes), user))
    return codes


def verify(user: str, code: str = "", recovery_code: str = "") -> str:
    """'totp' or 'recovery' when accepted, '' otherwise. A recovery code is used up."""
    if code and _check_totp(user, code, require_enabled=True):
        return "totp"
    if recovery_code:
        h = _hash_code(recovery_code)
        row = run("""UPDATE user_mfa SET recovery_hashes = recovery_hashes - %s
                     WHERE username = %s AND enabled AND recovery_hashes ? %s RETURNING 1 AS ok""",
                  (h, user, h), one=True)
        if row:
            return "recovery"
    return ""


def regenerate_recovery(user: str) -> list:
    codes, hashes = _new_recovery_codes()
    run("UPDATE user_mfa SET recovery_hashes = %s WHERE username = %s AND enabled", (json.dumps(hashes), user))
    return codes


def disable(user: str):
    run("DELETE FROM user_mfa WHERE username = %s", (user,))
