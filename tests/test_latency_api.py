"""GET /api/metrics/latency: stage timings of real incidents, MTTR only to
verified state, nothing dropped for being slow; /api/metrics/summary averages
only verified MTTR. Needs TEST_POSTGRES_DSN."""
import uuid
from datetime import datetime, timedelta

import pytest

from test_auth_api import USER_PW, account, app, login  # noqa: F401  (fixtures)


def _incident(sql, severity, stamps, created=None):
    iid = f"inc-lat-{uuid.uuid4().hex[:8]}"
    created = created or datetime.utcnow()
    sql("INSERT INTO incidents (incident_id, severity, status, created_at) VALUES (%s, %s, 'closed', %s)",
        (iid, severity, created))
    for stage, offset in stamps.items():
        sql("INSERT INTO incident_timings (incident_id, stage, ts) VALUES (%s, %s, %s)",
            (iid, stage, created + timedelta(seconds=offset)))
    return iid


def seg(body, key, group=None):
    rows = body["segments"] if group is None else body["by_severity"][group]
    return next(r for r in rows if r["key"] == key)


@pytest.mark.timeout(60)
def test_latency_segments(app, account, sql):  # noqa: F811
    base = {"attack_event": 0, "normalizer_in": 1, "detection_out": 1.5, "orchestrator_received": 1.6,
            "plan_ready": 3, "triage_done": 4, "investigation_done": 5, "response_done": 8}
    _incident(sql, 7, {**base, "verified_ok": 21.5, "closed": 40})
    _incident(sql, 8, {**base, "verified_ok": 601.5})                 # slow: still counted
    _incident(sql, 10, {**base, "approval_requested": 5, "approval_decided": 65})   # never verified
    c = app()
    user = account("analyst")
    assert login(c, user, USER_PW).status_code == 200
    body = c.get("/api/metrics/latency?days=1").json()
    assert body["incidents_with_timings"] >= 3 and body["verified"] >= 2
    mttr = seg(body, "mttr")
    assert mttr["n"] >= 2 and mttr["max"] >= 600                     # the slow run is in
    assert seg(body, "mttd")["n"] >= 3 and seg(body, "pipeline")["max"] >= 0.5
    assert seg(body, "approval_wait", "9-10")["n"] >= 1
    assert seg(body, "mttr", "9-10")["n"] == 0                         # unverified -> no MTTR


@pytest.mark.timeout(60)
def test_summary_mttr_only_verified(app, account, sql):  # noqa: F811
    now = datetime.utcnow()
    for iid, mttr, verified in (("m-ok", 30.0, True), ("m-legacy", 5.0, None), ("m-unver", None, False)):
        iid = f"{iid}-{uuid.uuid4().hex[:6]}"
        sql("INSERT INTO incidents (incident_id, severity, status) VALUES (%s, 7, 'closed')", (iid,))
        sql("INSERT INTO metrics (incident_id, mttd_seconds, mttr_seconds, mttr_verified, closure_seconds, "
            "false_positive, recorded_at) VALUES (%s, 1, %s, %s, 50, false, %s) "
            "ON CONFLICT (incident_id) DO NOTHING", (iid, mttr, verified, now))
    c = app()
    user = account("analyst")
    login(c, user, USER_PW)
    s = c.get("/api/metrics/summary?days=1").json()
    assert s["mttr_verified_count"] >= 1 and s["mttr_legacy_unverified_rows"] >= 1
    assert s["avg_mttr_seconds"] is not None
