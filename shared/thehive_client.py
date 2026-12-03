"""TheHive client (THEHIVE_URL, THEHIVE_API_KEY).

The server is asked for its version first and the matching case schema is used:
  TheHive 5  /api/v1/case, /case/{id}/comment, /case/{id}/observable, /case/{id}/procedure
  TheHive 4  /api/case, /case/{id}/artifact   (no comments: everything is in the description)
Case payloads must not carry alert fields (source, sourceRef, type): those belong
to /alert only. An unknown version is refused instead of guessed.
"""

import time

import requests

from shared import settings
from shared.redact import redact

URL = (settings.env("THEHIVE_URL", default="") or "").strip().rstrip("/")
KEY = (settings.env("THEHIVE_API_KEY", default="") or "").strip()
TIMEOUT = (5, 20)
_version = {"major": None, "full": None, "at": 0.0}


class HiveError(Exception):
    """retry=True: temporary (network, 5xx, 429). retry=False: our request is wrong."""

    def __init__(self, message: str, retry: bool):
        super().__init__(redact(message))
        self.retry = retry


def configured() -> bool:
    return bool(URL and KEY)


def _call(method: str, path: str, body=None, auth=True):
    headers = {"Authorization": f"Bearer {KEY}"} if auth else {}
    try:
        r = requests.request(method, f"{URL}{path}", headers=headers, json=body, timeout=TIMEOUT,
                             allow_redirects=False)
    except requests.exceptions.RequestException as e:
        raise HiveError(f"cannot reach TheHive ({type(e).__name__})", retry=True)
    if r.status_code >= 300:
        raise HiveError(f"{method} {path.split('?')[0]}: HTTP {r.status_code} {r.text[:200]}",
                        retry=r.status_code == 429 or r.status_code >= 500 or r.status_code in (401, 403))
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
