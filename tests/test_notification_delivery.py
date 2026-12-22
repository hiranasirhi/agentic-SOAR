"""Outbox delivery: a TheHive outage must not hold back Slack, and old Slack
messages are dropped instead of flooding the channel."""
import pytest

from agents import notification_delivery as nd
from shared import thehive_client as hive


@pytest.fixture
def outbox(monkeypatch):
    calls = {"slack": [], "hive": [], "sql": []}
    backlog = [{"id": i, "slack_status": "sent", "thehive_status": "pending"} for i in range(1, 51)]
    new = {"id": 900, "slack_status": "pending", "thehive_status": "pending"}

    def run(sql, params=(), one=False):
        calls["sql"].append((sql, params))
        if "thehive_status = 'pending' AND thehive_next_at <= NOW()" in sql and sql.startswith("SELECT"):
            return backlog
        if "slack_status = 'pending' AND slack_next_at <= NOW()" in sql and sql.startswith("SELECT"):
            return [new]
        return None

    def down(event_id):
        calls["hive"].append(event_id)
        raise hive.HiveError("cannot reach TheHive", True, kind=hive.UNREACHABLE)

    monkeypatch.setattr(nd, "run", run)
    monkeypatch.setattr(nd, "deliver_hive", down)
    monkeypatch.setattr(nd, "deliver_slack", lambda i: calls["slack"].append(i) or "sent")
    monkeypatch.setattr(nd, "_paused_until", 0.0)
    return calls


def test_slack_is_sent_during_a_thehive_backlog(outbox):
    nd.cycle()
    assert outbox["slack"] == [900]
    assert outbox["hive"] == [1]          # paused after the first refusal
    nd.cycle()
    assert outbox["hive"] == [1]


def test_old_slack_messages_are_dropped(outbox, monkeypatch):
    nd.cycle()
    assert any("too old to send" in sql and p == (nd.SLACK_MAX_AGE_HOURS,) for sql, p in outbox["sql"])
    outbox["sql"].clear()
    monkeypatch.setattr(nd, "SLACK_MAX_AGE_HOURS", 0)
    nd.cycle()
    assert not any("too old to send" in sql for sql, _ in outbox["sql"])
