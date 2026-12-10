"""TheHive client (THEHIVE_URL, THEHIVE_API_KEY).

The server is asked for its version first and the matching case schema is used:
  TheHive 5  /api/v1/case, /case/{id}/comment, /case/{id}/observable, /case/{id}/procedure
  TheHive 4  /api/case, /case/{id}/artifact   (no comments: everything is in the description)
Case payloads must not carry alert fields (source, sourceRef, type): those belong
to /alert only. An unknown version is refused instead of guessed.
"""

import re
import time
from urllib.parse import urlparse

import requests

from shared import settings
from shared.redact import redact

URL = (settings.env("THEHIVE_URL", default="") or "").strip().rstrip("/")
KEY = (settings.env("THEHIVE_API_KEY", default="") or "").strip()
TIMEOUT = (settings.env_int("THEHIVE_CONNECT_TIMEOUT", default=5), settings.env_int("THEHIVE_READ_TIMEOUT", default=20))
# https TheHive with a private CA: path to its CA bundle (mounted read-only)
VERIFY = settings.env("THEHIVE_CA_BUNDLE", default="") or True
_version = {"major": None, "full": None, "at": 0.0}

# Why a call failed. Licence problems are told apart from authentication and
# permission problems so the operator knows which fix is needed.
UNREACHABLE, AUTH, LICENCE, PERMISSION, INCOMPATIBLE, SERVER, RATE, REQUEST = (
    "unreachable", "authentication", "licence", "permission", "incompatible_api", "server_error",
    "rate_limited", "bad_request")
_LICENCE_RE = re.compile(r"licen[cs]e|subscription|plan does not|not allowed by your|platinum|gold edition|expired", re.I)


def classify(status: int, text: str) -> str:
    if status == 401:
        return AUTH
    if status in (402, 403):
        return LICENCE if (status == 402 or _LICENCE_RE.search(text or "")) else PERMISSION
    if status in (404, 405, 501):
        return INCOMPATIBLE
    if status == 429:
        return RATE
    if status >= 500:
        return SERVER
    return REQUEST


class HiveError(Exception):
    """retry=True: may succeed later without changing the request (network,
    5xx, 429, and auth/licence/permission problems an operator can fix).
    retry=False: the request itself is wrong."""

    def __init__(self, message: str, retry: bool, kind: str = ""):
        super().__init__(redact(message))
        self.retry = retry
        self.kind = kind or (UNREACHABLE if "cannot reach" in message else REQUEST)


def configured() -> bool:
    return bool(URL and KEY)


def _call(method: str, path: str, body=None, auth=True):
    headers = {"Authorization": f"Bearer {KEY}"} if auth else {}
    try:
        r = requests.request(method, f"{URL}{path}", headers=headers, json=body, timeout=TIMEOUT,
                             allow_redirects=False, verify=VERIFY)
    except requests.exceptions.RequestException as e:
        raise HiveError(f"cannot reach TheHive ({type(e).__name__})", retry=True, kind=UNREACHABLE)
    if r.status_code >= 300:
        kind = classify(r.status_code, r.text)
        raise HiveError(f"{method} {path.split('?')[0]}: HTTP {r.status_code} [{kind}] {r.text[:200]}",
                        retry=kind in (UNREACHABLE, AUTH, LICENCE, PERMISSION, SERVER, RATE), kind=kind)
    try:
        return r.json() if r.content else {}
    except ValueError:
        raise HiveError("the answer is not JSON; is this really TheHive?", retry=False)


def version() -> int:
    """Major version, asked once an hour."""
    if _version["major"] and time.time() - _version["at"] < 3600:
        return _version["major"]
    full = None
    for path in ("/api/v1/status/public", "/api/status"):
        try:
            data = _call("GET", path, auth=False)
        except HiveError as e:
            if "cannot reach" in str(e):
                raise
            continue
        versions = data.get("versions") or {}
        full = versions.get("TheHive") or versions.get("Scalligraph") or data.get("version")
        if full:
            break
    major = int(str(full).split(".")[0]) if full and str(full).split(".")[0].isdigit() else None
    if major not in (4, 5):
        raise HiveError(f"TheHive version {full or 'unknown'} is not supported (4 and 5 are)", retry=True)
    _version.update(major=major, full=str(full), at=time.time())
    return major


def severity(level) -> int:
    """PROTEGO 1-10 to TheHive 1 low, 2 medium, 3 high, 4 critical."""
    level = int(level or 5)
    return 4 if level >= 9 else 3 if level >= 7 else 2 if level >= 4 else 1


def case_url(case_id: str) -> str:
    return f"{URL}/cases/{case_id}/details" if version() == 5 else f"{URL}/index.html#!/case/{case_id}/details"


def create_case(title, description, level, tags) -> tuple:
    """(case id, case number)"""
    body = {"title": title[:500], "description": description, "severity": severity(level),
            "tags": tags, "tlp": 2, "pap": 2, "flag": int(level or 0) >= 9}
    if version() == 5:
        case = _call("POST", "/api/v1/case", {**body, "status": "New"})
        return case["_id"], str(case.get("number", ""))
    case = _call("POST", "/api/case", body)
    return case.get("_id") or case["id"], str(case.get("caseId", ""))


def find_case(title) -> tuple:
    """An earlier create may have worked although its answer was lost."""
    if version() == 5:
        hits = _call("POST", "/api/v1/query", {"query": [
            {"_name": "listCase"}, {"_name": "filter", "_eq": {"_field": "title", "_value": title[:500]}},
            {"_name": "page", "from": 0, "to": 2}]})
    else:
        hits = _call("POST", "/api/case/_search?range=0-2", {"query": {"_field": "title", "_value": title[:500]}})
    for c in hits if isinstance(hits, list) else []:
        if c.get("title") == title[:500]:
            return c.get("_id") or c["id"], str(c.get("number", c.get("caseId", "")))
    return None, None


def update_case(case_id, description, level):
    path = f"/api/v1/case/{case_id}" if version() == 5 else f"/api/case/{case_id}"
    _call("PATCH", path, {"description": description, "severity": severity(level)})


def close_case(case_id, verdict: str, summary: str):
    """verdict: TruePositive | FalsePositive | Indeterminate"""
    if version() == 5:
        _call("PATCH", f"/api/v1/case/{case_id}", {"status": verdict, "summary": summary[:2000]})
    else:
        _call("PATCH", f"/api/case/{case_id}", {"status": "Resolved", "resolutionStatus": verdict,
                                                "impactStatus": "NotApplicable", "summary": summary[:2000]})


def add_comment(case_id, message):
    if version() == 5:
        _call("POST", f"/api/v1/case/{case_id}/comment", {"message": message[:10000]})


def add_observable(case_id, kind, value, message, ioc):
    """Already existing observables are not an error."""
    body = {"dataType": kind, "data": [str(value)], "message": message, "tlp": 2, "ioc": bool(ioc),
            "tags": ["PROTEGO"]}
    path = f"/api/v1/case/{case_id}/observable" if version() == 5 else f"/api/case/{case_id}/artifact"
    try:
        _call("POST", path, body)
    except HiveError as e:
        if e.retry:
            raise
        print(f"[THEHIVE] observable {kind} not added: {e}")


def add_procedure(case_id, technique, occurred_ms, description):
    """MITRE technique (TheHive 5). Needs the ATT&CK catalogue on the server, so
    a refusal only loses the tag: the technique is in the description too."""
    if version() != 5:
        return
    try:
        _call("POST", f"/api/v1/case/{case_id}/procedure",
              {"patternId": technique, "occurDate": occurred_ms, "description": description})
    except HiveError as e:
        if e.retry:
            raise
        print(f"[THEHIVE] technique {technique} not added: {e}")


# ------------------------------------------------------------------ health
STATUS_KEY = "integration:thehive"
ADVICE = {
    UNREACHABLE: "TheHive does not answer at THEHIVE_URL from the PROTEGO containers. Check that the TheHive service runs, "
                 "that its port is open in the TheHive host's firewall, and that the URL uses an address the Docker "
                 "host can route to (for a Tailscale peer: its 100.x address, with Tailscale up on the Docker host).",
    AUTH: "TheHive rejected the API key. Create a new key for the PROTEGO user in TheHive and set THEHIVE_API_KEY.",
    LICENCE: "TheHive refused the call because of its licence. An administrator must renew or install a valid licence "
             "in TheHive (Platform management > License). PROTEGO keeps the case updates queued and retries.",
    PERMISSION: "The PROTEGO user in TheHive lacks a permission (manageCase, manageObservable, manageProcedure). "
                "Give it an analyst profile in the target organisation.",
    INCOMPATIBLE: "The endpoint does not exist on this TheHive. PROTEGO supports TheHive 4 and 5.",
    SERVER: "TheHive returned a server error. Check the TheHive logs.",
    RATE: "TheHive is rate limiting PROTEGO; it backs off and retries.",
    REQUEST: "TheHive refused the request as invalid; see the error text.",
}


def diagnose(write_probe: bool = False) -> dict:
    """Step-by-step check; never raises and never includes the API key.
    write_probe=True also tries to create (and then delete) a test case."""
    host = urlparse(URL).hostname if URL else None
    out = {"configured": configured(), "host": host, "port": urlparse(URL).port if URL else None,
           "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "steps": [], "status": "not_configured"}

    def step(name, ok, detail="", kind=""):
        out["steps"].append({"step": name, "ok": ok, "detail": redact(detail)[:300], **({"kind": kind} if kind else {})})
        if not ok and out["status"] in ("not_configured", "ok"):
            out["status"], out["advice"] = kind or "error", ADVICE.get(kind, "")
        return ok

    if not configured():
        out["advice"] = "Set THEHIVE_URL and THEHIVE_API_KEY in .env."
        return out
    out["status"] = "ok"
    try:
        major = version()
        step("reachable + version", True, f"TheHive {_version['full']}")
    except HiveError as e:
        step("reachable + version", False, str(e), e.kind)
        return out
    try:
        me = _call("GET", "/api/v1/user/current" if major == 5 else "/api/user/current")
        perms = me.get("permissions") or []
        step("authentication", True, f"user {me.get('login', '?')} org {me.get('organisation', '?')}")
        missing = [p for p in ("manageCase", "manageObservable") if perms and p not in perms]
        step("permissions", not missing, "missing " + ", ".join(missing) if missing else "case and observable rights",
             PERMISSION if missing else "")
    except HiveError as e:
        step("authentication", False, str(e), e.kind)
        return out
    if major == 5:
        try:
            lic = _call("GET", "/api/v1/license/current")
            out["licence"] = {k: lic.get(k) for k in ("type", "plan", "expiresAt", "expirationDate", "valid") if k in lic}
            step("licence", lic.get("valid", True) is not False, str(out["licence"]) or "present",
                 "" if lic.get("valid", True) is not False else LICENCE)
        except HiveError as e:
            # Some versions have no licence endpoint; that is not a failure.
            out["licence"] = {"unknown": e.kind}
            step("licence", e.kind not in (LICENCE,), f"licence endpoint: {e.kind}", e.kind if e.kind == LICENCE else "")
    try:
        if major == 5:
            _call("POST", "/api/v1/query", {"query": [{"_name": "listCase"}, {"_name": "page", "from": 0, "to": 1}]})
        else:
            _call("POST", "/api/case/_search?range=0-1", {"query": {}})
        step("read cases", True)
    except HiveError as e:
        step("read cases", False, str(e), e.kind)
    if write_probe:
        try:
            cid, _ = create_case("[PROTEGO connectivity test] safe to delete", "Created by thehive_check.", 1,
                                 ["PROTEGO", "connectivity-test"])
            step("create case", True, f"test case {cid}")
            try:
                _call("DELETE", f"/api/v1/case/{cid}" if major == 5 else f"/api/case/{cid}/force")
            except HiveError:
                pass
        except HiveError as e:
            step("create case", False, str(e), e.kind)
    return out


def publish_status(redis_client, status: dict):
    """Store the latest diagnosis for the dashboard (no secrets in it)."""
    import json
    try:
        redis_client.setex(STATUS_KEY, 3600, json.dumps(status))
    except Exception as e:
        print(f"[THEHIVE] could not publish status: {type(e).__name__}")
