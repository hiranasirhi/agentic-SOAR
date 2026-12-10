"""Human-in-the-loop approval records (shared/approvals.py) against a real
PostgreSQL: hash binding, replay, expiry, tampering, concurrency, release."""
import threading
import uuid

import pytest

pytestmark = pytest.mark.db


@pytest.fixture
def approvals(database):
    from shared import approvals
    return approvals


ACTIONS = {"actions": [
    {"task_id": "t-resp", "agent": "response",
     "parameters": {"primitives": ["kill_process"], "target": {"name": "linux-victim"}, "process": {"pid": "4242"}}},
    {"task_id": "t-cont", "agent": "containment",
     "parameters": {"primitives": ["block_ip"], "source_ip": "203.0.113.85", "target": {"name": "linux-victim"}}},
]}


@pytest.fixture
def pending(approvals, sql):
    def make(timeout=600):
        inc = f"inc-test-{uuid.uuid4().hex[:8]}"
        sql("INSERT INTO incidents (incident_id, severity, source_ip) VALUES (%s, 10, '203.0.113.85')", (inc,))
        row, created = approvals.create(inc, f"thread-{inc}", ACTIONS, "severity >= 9", "summary", 10, timeout, {})
        assert created and row["status"] == approvals.PENDING
        return row
    return make


def test_approve_with_shown_hash(approvals, pending, sql):
    row = pending()
    out = approvals.decide(row["approval_id"], approvals.APPROVED, "analyst", "checked", row["action_hash"])
    assert out["status"] == "APPROVED" and out["analyst_id"] == "analyst"
    inc = sql("SELECT approval_status FROM incidents WHERE incident_id = %s", (row["incident_id"],))[0]
    assert inc["approval_status"] == "approved"


def test_reject(approvals, pending):
    row = pending()
    out = approvals.decide(row["approval_id"], approvals.REJECTED, "analyst", "too risky", row["action_hash"])
    assert out["status"] == "REJECTED"


def test_replayed_decision_refused(approvals, pending):
    row = pending()
    approvals.decide(row["approval_id"], approvals.APPROVED, "analyst", "", row["action_hash"])
    for decision in (approvals.APPROVED, approvals.REJECTED):
        with pytest.raises(approvals.ApprovalError) as e:
            approvals.decide(row["approval_id"], decision, "admin", "", row["action_hash"])
        assert e.value.code == 409


def test_wrong_shown_hash_refused(approvals, pending):
    row = pending()
    with pytest.raises(approvals.ApprovalError) as e:
        approvals.decide(row["approval_id"], approvals.APPROVED, "analyst", "", "0" * 64)
    assert e.value.code == 409 and approvals.get(row["approval_id"])["status"] == "PENDING"


def test_modified_stored_action_refused(approvals, pending, sql):
    row = pending()
    sql("""UPDATE approval_requests SET action_parameters = jsonb_set(action_parameters,
           '{actions,1,parameters,source_ip}', '"10.0.0.1"') WHERE approval_id = %s""", (row["approval_id"],))
    with pytest.raises(approvals.ApprovalError) as e:
        approvals.decide(row["approval_id"], approvals.APPROVED, "analyst", "", row["action_hash"])
    assert "checksum" in str(e.value)


def test_expired_request(approvals, pending):
    row = pending(timeout=0)
    with pytest.raises(approvals.ApprovalError) as e:
        approvals.decide(row["approval_id"], approvals.APPROVED, "analyst", "", row["action_hash"])
    assert "expired" in str(e.value)
    assert row["approval_id"] in {str(r["approval_id"]) for r in approvals.expire_due()}
    assert approvals.get(row["approval_id"])["status"] == "EXPIRED"


def test_unknown_and_malformed_ids(approvals):
    for bad in ("not-a-uuid", str(uuid.uuid4()), "'; DROP TABLE approval_requests; --"):
        with pytest.raises(approvals.ApprovalError) as e:
            approvals.decide(bad, approvals.APPROVED, "analyst", "", "x")
        assert e.value.code == 404


def test_invalid_decision_value(approvals, pending):
    row = pending()
    with pytest.raises(ValueError):
        approvals.decide(row["approval_id"], "MAYBE", "analyst", "", row["action_hash"])


def test_second_request_for_same_incident_returns_first(approvals, pending):
    row = pending()
    again, created = approvals.create(row["incident_id"], "other-thread", {"actions": []}, "x", "y", 10, 600, {})
    assert not created and again["approval_id"] == row["approval_id"]


def test_two_analysts_at_once_only_one_wins(approvals, pending):
    row = pending()
    results = []

    def go(who, decision):
        try:
            approvals.decide(row["approval_id"], decision, who, "", row["action_hash"])
            results.append(("ok", who))
        except approvals.ApprovalError as e:
            results.append((e.code, who))
    threads = [threading.Thread(target=go, args=(f"a{i}", approvals.APPROVED if i % 2 else approvals.REJECTED))
               for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert [r for r in results if r[0] == "ok"].__len__() == 1
    assert all(r[0] == 409 for r in results if r[0] != "ok")


def test_permits_only_after_release_and_only_listed_task(approvals, pending, sql):
    row = pending()
    approvals.decide(row["approval_id"], approvals.APPROVED, "analyst", "", row["action_hash"])
    fresh = approvals.get(row["approval_id"])
    assert approvals.permits(fresh, "t-resp", "response") is None          # not released yet
    assert approvals.release(row["approval_id"])
    fresh = approvals.get(row["approval_id"])
    assert approvals.permits(fresh, "t-resp", "response")["task_id"] == "t-resp"
    assert approvals.permits(fresh, "t-resp", "containment") is None       # wrong agent
    assert approvals.permits(fresh, "t-other", "response") is None         # not in the approved plan
    sql("""UPDATE approval_requests SET action_parameters = jsonb_set(action_parameters,
           '{actions,0,parameters,process,pid}', '"1"') WHERE approval_id = %s""", (row["approval_id"],))
    assert approvals.permits(approvals.get(row["approval_id"]), "t-resp", "response") is None  # tampered


def test_rejected_never_permits(approvals, pending):
    row = pending()
    approvals.decide(row["approval_id"], approvals.REJECTED, "analyst", "", row["action_hash"])
    assert not approvals.release(row["approval_id"])
    assert approvals.permits(approvals.get(row["approval_id"]), "t-resp", "response") is None
