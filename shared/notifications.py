"""Notification outbox.

Any service calls emit(). The row is the event: the same event_key twice is one
event, so retries never notify twice. The Notification Agent delivers rows to
TheHive and Slack and retries after an outage.
"""

import json

from shared import slack_client
from shared.approvals import run
from shared.redact import redact

OPENS_CASE = ("incident_confirmed", "approval_required")


def emit(event_key: str, event_type: str, title: str, fields=(), text: str = "", incident_id=None,
         slack: bool = True, thehive: bool = True):
    """Store an event. Returns its id, or None if it already existed or could
    not be stored. Never raises: a notification must not break the workflow."""
    payload = {"title": redact(title)[:300], "text": redact(text)[:4000] if text else "",
               "fields": [[str(k), "–" if v in (None, "") else redact(v)[:900]] for k, v in fields]}
    try:
        row = run("""
            INSERT INTO notification_events (event_key, event_type, incident_id, payload,
                                             slack_status, thehive_status)
            VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (event_key) DO NOTHING RETURNING id
        """, (event_key, event_type, incident_id, json.dumps(payload),
              "pending" if slack else "skipped",
              "pending" if thehive and incident_id else "skipped"), one=True)
        return row["id"] if row else None
    except Exception as e:
        print(f"[NOTIFY] could not store {event_type}: {redact(e)}")
        return None


def slack_message(event_type: str, payload: dict, incident_id=None, case_url=None) -> dict:
    links = []
    if event_type == "approval_required":
        links.append(("Review in the dashboard", f"{slack_client.DASHBOARD_URL}/#/analyst"))
    elif incident_id:
        links.append(("Open incident", f"{slack_client.DASHBOARD_URL}/#/incident/{incident_id}"))
    if case_url:
        links.append(("Open TheHive case", case_url))
    return slack_client.build(event_type, payload["title"], payload.get("fields", []),
                              payload.get("text", ""), links)


def deliver_slack(event_id: int) -> str:
    """Claim one row and post it. Only one caller can claim it."""
    ev = run("""UPDATE notification_events SET slack_status = 'sending', slack_attempts = slack_attempts + 1,
                    slack_next_at = NOW() + INTERVAL '2 minutes'
                WHERE id = %s AND slack_status = 'pending' AND slack_next_at <= NOW() RETURNING *""",
             (event_id,), one=True)
    if not ev:
        return "not_due"
    case = run("SELECT case_url FROM thehive_cases WHERE incident_id = %s", (ev["incident_id"],), one=True) or {}
    outcome, detail = slack_client.post(
        slack_message(ev["event_type"], ev["payload"], ev["incident_id"], case.get("case_url")))
    run("""UPDATE notification_events SET
               slack_status = CASE WHEN %(o)s <> 'retry' THEN %(o)s
                                   WHEN created_at < NOW() - INTERVAL '24 hours' THEN 'failed' ELSE 'pending' END,
               slack_next_at = NOW() + LEAST(30 * POWER(2, LEAST(slack_attempts - 1, 6)), 900) * INTERVAL '1 second',
               last_error = CASE WHEN %(d)s = '' THEN last_error ELSE %(d)s END
           WHERE id = %(id)s""", {"o": outcome, "d": f"slack: {detail}"[:500] if detail else "", "id": event_id})
    return outcome


def emit_direct(event_key: str, event_type: str, title: str, fields=(), text: str = "", incident_id=None):
    """For the watchdog when the Notification Agent itself is down: store the
    event and post it now. Works without the database too."""
    try:
        run("SELECT 1 AS ok")
    except Exception:
        slack_client.post(slack_message(event_type, {"title": title, "fields": list(fields), "text": text}, incident_id))
        return
    event_id = emit(event_key, event_type, title, fields, text, incident_id)
    if event_id:
        deliver_slack(event_id)
