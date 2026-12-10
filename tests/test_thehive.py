"""TheHive error classification and health check (HTTP mocked)."""
import json

import pytest
import requests

from shared import thehive_client as th


# ------------------------------------------------------------------ TheHive
@pytest.mark.parametrize("status,body,kind", [
    (401, "Authentication failure", th.AUTH),
    (402, "", th.LICENCE),
    (403, "Your licence does not allow this feature", th.LICENCE),
    (403, "The plan does not include more users", th.LICENCE),
    (403, "User has no permission manageCase", th.PERMISSION),
    (404, "", th.INCOMPATIBLE),
    (429, "", th.RATE),
    (500, "", th.SERVER),
    (503, "", th.SERVER),
    (400, "bad field", th.REQUEST),
])
def test_classify(status, body, kind):
    assert th.classify(status, body) == kind


class FakeResponse:
    def __init__(self, status, data=None, text=None):
        self.status_code = status
        self._data = data
        self.text = text if text is not None else json.dumps(data or {})
        self.content = self.text.encode()

    def json(self):
        if self._data is None:
            raise ValueError("not json")
        return self._data


@pytest.fixture
def hive(monkeypatch):
    """Route TheHive HTTP calls to a table of fake answers."""
    monkeypatch.setattr(th, "URL", "https://hive.invalid:9000")
    monkeypatch.setattr(th, "KEY", "test-key-not-real")
    th._version.update(major=None, full=None, at=0.0)
    routes, seen = {}, []

    def fake(method, url, headers=None, **kw):
        path = url.split(":9000", 1)[1].split("?")[0]
        seen.append((method, path, headers or {}))
        answer = routes.get((method, path), FakeResponse(404, text="no route"))
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr(th.requests, "request", fake)
    return routes, seen


def _healthy(routes):
    routes[("GET", "/api/v1/status/public")] = FakeResponse(200, {"versions": {"TheHive": "5.2.9"}})
    routes[("GET", "/api/v1/user/current")] = FakeResponse(200, {"login": "protego@x", "organisation": "SOC",
                                                                 "permissions": ["manageCase", "manageObservable"]})
    routes[("GET", "/api/v1/license/current")] = FakeResponse(200, {"type": "community", "valid": True})
    routes[("POST", "/api/v1/query")] = FakeResponse(200, [])


def test_diagnose_ok(hive):
    routes, seen = hive
    _healthy(routes)
    d = th.diagnose()
    assert d["status"] == "ok" and all(s["ok"] for s in d["steps"])
    # the key is sent as a bearer token, and never appears in the report
    assert any(h.get("Authorization") == "Bearer test-key-not-real" for _, _, h in seen)
    assert "test-key-not-real" not in json.dumps(d)


def test_diagnose_unreachable(hive):
    routes, _ = hive
    routes[("GET", "/api/v1/status/public")] = requests.exceptions.ConnectTimeout("timed out")
    d = th.diagnose()
    assert d["status"] == th.UNREACHABLE and "firewall" in d["advice"]


def test_diagnose_bad_key(hive):
    routes, _ = hive
    _healthy(routes)
    routes[("GET", "/api/v1/user/current")] = FakeResponse(401, text="Authentication failure")
    assert th.diagnose()["status"] == th.AUTH


def test_diagnose_expired_licence(hive):
    routes, _ = hive
    _healthy(routes)
    routes[("GET", "/api/v1/license/current")] = FakeResponse(200, {"type": "gold", "valid": False})
    d = th.diagnose()
    assert d["status"] == th.LICENCE


def test_diagnose_licence_refusal_on_case_query(hive):
    routes, _ = hive
    _healthy(routes)
    routes[("POST", "/api/v1/query")] = FakeResponse(403, text="licence expired")
    assert th.diagnose()["status"] == th.LICENCE


def test_diagnose_missing_permission(hive):
    routes, _ = hive
    _healthy(routes)
    routes[("GET", "/api/v1/user/current")] = FakeResponse(200, {"login": "ro", "permissions": ["manageAlert"]})
    assert th.diagnose()["status"] == th.PERMISSION


def test_server_error_is_retryable(hive):
    routes, _ = hive
    routes[("GET", "/api/v1/status/public")] = FakeResponse(500, text="boom Bearer test-key-not-real")
    routes[("GET", "/api/status")] = FakeResponse(500, text="boom")
    with pytest.raises(th.HiveError) as e:
        th._call("GET", "/api/v1/status/public", auth=False)
    assert e.value.retry and e.value.kind == th.SERVER


def test_not_configured(monkeypatch):
    monkeypatch.setattr(th, "URL", "")
    d = th.diagnose()
    assert d["status"] == "not_configured" and not d["configured"]
