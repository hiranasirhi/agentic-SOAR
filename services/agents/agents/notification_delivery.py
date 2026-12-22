"""Delivers the notification outbox: TheHive first (so Slack can link the case),
then Slack. Runs as a thread inside the Notification Agent."""

import json
import threading
import time
import traceback
from datetime import datetime, timezone

from shared import settings, thehive_client as hive
from shared.approvals import connect, run
from shared.notifications import OPENS_CASE, deliver_slack
from shared.redact import redact

POLL_SECONDS = 5
OUTAGE_PAUSE_SECONDS = 60
# auth / licence / permission problems need a person; retry less often
CONFIG_PAUSE_SECONDS = 900
HEALTH_SECONDS = 300
BATCH = 50
# Slack messages that waited longer than this (after an outage) are dropped, so
# the channel is not flooded with old alerts. 0 sends them however old they are.
SLACK_MAX_AGE_HOURS = settings.env_int("SLACK_MAX_AGE_HOURS", default=6)


def _line(label, value):
    return f"- **{label}:** {redact(value)}" if value not in (None, "", [], {}) else None


def _cell(value, limit=300):
    return redact(value if isinstance(value, str) else json.dumps(value, default=str)).replace("```", "'''")[:limit]


def case_title(incident: dict) -> str:
    return f"[PROTEGO {incident['incident_id']}] {redact(incident.get('rule_description') or 'Security incident')}"[:300]


def render_case(incident_id: str) -> tuple:
    """(incident, markdown). Built from PostgreSQL, so every update is complete."""
    inc = run("SELECT * FROM incidents WHERE incident_id = %s", (incident_id,), one=True)
    if not inc:
        return None, ""
    raw = inc.get("raw_event") or {}
    plan = run("SELECT * FROM decision_logs WHERE incident_id = %s ORDER BY created_at DESC LIMIT 1",
               (incident_id,), one=True) or {}
    actions = run("SELECT * FROM agent_actions WHERE incident_id = %s ORDER BY executed_at", (incident_id,))
    approvals = run("SELECT * FROM approval_requests WHERE incident_id = %s ORDER BY created_at", (incident_id,))
    checks = run("SELECT * FROM expected_state WHERE incident_id = %s ORDER BY created_at", (incident_id,))
    metrics = run("SELECT * FROM metrics WHERE incident_id = %s", (incident_id,), one=True) or {}
    events = run("SELECT event_type, payload, created_at FROM notification_events WHERE incident_id = %s ORDER BY id",
                 (incident_id,))
    last = {a["agent_name"]: a.get("output") or {} for a in actions}
    tri, inv = last.get("triage", {}), last.get("investigation", {})
    out = ["## Incident", _line("Incident ID", incident_id), _line("Severity", f"{inc.get('severity')}/10"),
           _line("Status", inc.get("status")), _line("Source IP", inc.get("source_ip")),
           _line("Affected host", inc.get("hostname") or inc.get("destination_ip")),
           _line("User", inc.get("username")), _line("Asset importance", inc.get("asset_criticality")),
           _line("MITRE", " / ".join(filter(None, [inc.get("mitre_technique"), inc.get("mitre_tactic")]))),
           _line("Kill-chain stages", ", ".join(raw.get("kill_chain_stages") or [])),
           _line("Source", inc.get("event_source")), _line("Wazuh rule", inc.get("rule_id")),
           _line("Time to detect (s)", metrics.get("mttd_seconds")),
           _line("Time to respond (s)", metrics.get("mttr_seconds"))]
    if plan:
        out += ["", "## AI analysis", redact(plan.get("reasoning_summary") or "–")]
    if tri:
        out += ["", "## Triage", _line("Confirmed severity", tri.get("confirmed_severity")),
                _line("Decision", tri.get("escalation_decision")), _line("Blast radius", tri.get("blast_radius")),
                _line("Reasoning", tri.get("reasoning"))]
    if inv:
        out += ["", "## Investigation", _line("Threat intel confidence", inv.get("ti_confidence")),
                _line("Verdict", (inv.get("ioc_reputation") or {}).get("overall_verdict")),
                _line("Lateral movement", inv.get("lateral_movement_detected")),
                _line("Affected assets", inv.get("affected_assets")),
                _line("Timeline events found", inv.get("timeline_event_count"))]
    for a in approvals:
        out += ["", "## Human approval", _line("Status", a["status"]), _line("Proposed action", a["proposed_action"]),
                _line("Why approval is needed", a["reason_for_approval"]), _line("Decided by", a["analyst_id"]),
                _line("Decided at", a["decided_at"]), _line("Reason given", a["decision_reason"])]
    if actions:
        out += ["", "## Agent action log"]
        for a in actions:
            out.append(f"- {a['executed_at']:%Y-%m-%d %H:%M:%S} UTC **{a['agent_name']}** {_cell(a['action'])}: "
                       f"{'ok' if a['success'] else 'FAILED ' + _cell(a['error_message'] or '')}")
            if a["agent_name"] in ("response", "containment"):
                out.append(f"  `{_cell(a['output'], 800).replace('`', '')}`")
    if checks:
        out += ["", "## Verification"]
        for c in checks:
            state = {True: "in place", False: "NOT in place", None: "not verified yet"}[c["last_check_ok"]]
            out.append(f"- {c['check_type']} on {_cell(c['target'])}: {state} (checks {c['check_count']}, "
                       f"re-applied {c['reapply_count']}{', ESCALATED' if c['escalated'] else ''})")
    if events:
        out += ["", "## Timeline"] + [f"- {e['created_at']:%Y-%m-%d %H:%M:%S} UTC {_cell(e['payload'].get('title', ''))}"
                                      for e in events]
    report = last.get("notification", {}).get("analyst_report")
    if report:
        out += ["", "## Analyst report", redact(report)[:12000]]
    return inc, "\n".join(x for x in out if x is not None)[:60000]


def observables(inc: dict) -> list:
    found = []
    for field, label, ioc in (("source_ip", "Attack source", True), ("destination_ip", "Destination", False)):
        value = inc.get(field)
        if value and value not in ("unknown", "any"):
            found.append(("ip", value, label, ioc))
    if inc.get("hostname"):
        found.append(("hostname", inc["hostname"], "Affected host", False))
    if inc.get("username"):
        found.append(("other", inc["username"], "User account", False))
    return found


def ensure_case(incident_id: str):
    """Case row for an incident, creating the case once. A PostgreSQL lock per
    incident plus a lookup in TheHive prevents a second case after a lost answer."""
    lock = connect()
    try:
        with lock, lock.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"thehive:{incident_id}",))
            row = run("SELECT * FROM thehive_cases WHERE incident_id = %s", (incident_id,), one=True)
            inc, description = render_case(incident_id)
            if not inc:
                return None
            if not row:
                # No find_case here: nothing was ever sent for this incident.
                row = run("INSERT INTO thehive_cases (incident_id, title) VALUES (%s, %s) RETURNING *",
                          (incident_id, case_title(inc)), one=True)
                case_id = number = None
            elif not row["case_id"]:
                case_id, number = hive.find_case(row["title"])
            if not row["case_id"]:
                if not case_id:
                    tags = ["PROTEGO", f"incident:{incident_id}", f"severity:{inc.get('severity')}"]
                    tags += [str(t) for t in (inc.get("mitre_technique"), inc.get("event_source")) if t]
                    case_id, number = hive.create_case(row["title"], description, inc.get("severity"), tags)
                row = run("""UPDATE thehive_cases SET case_id = %s, case_number = %s, case_url = %s, api_version = %s,
                                 updated_at = NOW() WHERE incident_id = %s RETURNING *""",
                          (case_id, number, hive.case_url(case_id), hive._version["full"], incident_id), one=True)
                run("UPDATE approval_requests SET thehive_case_id = %s WHERE incident_id = %s", (case_id, incident_id))
                print(f"[THEHIVE] case #{number} created for {incident_id}")
            if not row["observables_done"]:
                for kind, value, label, ioc in observables(inc):
                    hive.add_observable(row["case_id"], kind, value, label, ioc)
                if inc.get("mitre_technique"):
                    hive.add_procedure(row["case_id"], inc["mitre_technique"],
                                       int(inc["created_at"].replace(tzinfo=timezone.utc).timestamp() * 1000),
                                       redact(inc.get("rule_description") or ""))
                run("UPDATE thehive_cases SET observables_done = TRUE WHERE incident_id = %s", (incident_id,))
            return row
    finally:
        lock.close()


def deliver_hive(event_id: int):
    ev = run("""UPDATE notification_events SET thehive_status = 'sending', thehive_attempts = thehive_attempts + 1,
                    thehive_next_at = NOW() + INTERVAL '5 minutes'
                WHERE id = %s AND thehive_status = 'pending' AND thehive_next_at <= NOW() RETURNING *""",
             (event_id,), one=True)
    if not ev:
        return
    status, error, outage, last_kind = "sent", "", False, ""
    try:
        incident_id = ev["incident_id"]
        opened = run("SELECT 1 AS ok FROM notification_events WHERE incident_id = %s AND event_type IN %s LIMIT 1",
                     (incident_id, OPENS_CASE), one=True)
        case = ensure_case(incident_id) if opened and hive.configured() else None
        if not case:
            status = "skipped"
        else:
            inc, description = render_case(incident_id)
            hive.update_case(case["case_id"], description, inc.get("severity"))
            p = ev["payload"]
            hive.add_comment(case["case_id"], "\n".join(
                [f"**{p['title']}**", *(f"- {k}: {v}" for k, v in p.get("fields", [])), p.get("text", "")]))
            if ev["event_type"] == "incident_closed":
                executed = run("""SELECT 1 AS ok FROM expected_state WHERE incident_id = %s LIMIT 1""",
                               (incident_id,), one=True)
                verdict = "FalsePositive" if inc["false_positive"] else "TruePositive" if executed else "Indeterminate"
                hive.close_case(case["case_id"], verdict, p.get("text") or p["title"])
            run("UPDATE thehive_cases SET updated_at = NOW() WHERE incident_id = %s", (incident_id,))
    except hive.HiveError as e:
        status, error, outage = ("pending" if e.retry else "failed"), str(e), e.retry
        last_kind = e.kind
    except Exception as e:
        status, error = "pending", f"{type(e).__name__}: {redact(e)}"
        traceback.print_exc()
    run("""UPDATE notification_events SET
               thehive_status = CASE WHEN %(s)s = 'pending' AND created_at < NOW() - INTERVAL '7 days'
                                     THEN 'failed' ELSE %(s)s END,
               thehive_next_at = NOW() + LEAST(30 * POWER(2, LEAST(thehive_attempts - 1, 6)), 900) * INTERVAL '1 second',
               last_error = CASE WHEN %(e)s = '' THEN last_error ELSE %(e)s END
           WHERE id = %(id)s""", {"s": status, "e": f"thehive: {error}"[:500] if error else "", "id": event_id})
    if error:
        print(f"[THEHIVE] event {event_id} ({ev['event_type']}): {error}")
    if outage:
        raise hive.HiveError(error, True, kind=last_kind)


_paused_until = 0.0


def cycle():
    global _paused_until
    # A process that died while sending: Slack may have the message, so it is
    # not repeated. TheHive updates are safe to repeat.
    run("UPDATE notification_events SET slack_status = 'unconfirmed' WHERE slack_status = 'sending' AND slack_next_at < NOW()")
    run("UPDATE notification_events SET thehive_status = 'pending' WHERE thehive_status = 'sending' AND thehive_next_at < NOW()")
    if SLACK_MAX_AGE_HOURS > 0:
        run("""UPDATE notification_events SET slack_status = 'skipped', last_error = 'slack: too old to send'
               WHERE slack_status = 'pending' AND created_at < NOW() - %s * INTERVAL '1 hour'""", (SLACK_MAX_AGE_HOURS,))
    # One batch per channel: a TheHive backlog must not keep Slack messages waiting.
    due = {}
    for channel in ("thehive", "slack"):
        if channel == "thehive" and time.time() < _paused_until:
            continue
        for ev in run(f"""SELECT id, slack_status, thehive_status FROM notification_events
                          WHERE {channel}_status = 'pending' AND {channel}_next_at <= NOW()
                          ORDER BY id LIMIT {BATCH}""") or []:
            due[ev["id"]] = ev
    for _, ev in sorted(due.items()):
        if ev["thehive_status"] == "pending" and time.time() >= _paused_until:
            try:
                deliver_hive(ev["id"])
            except hive.HiveError as e:
                needs_person = e.kind in (hive.AUTH, hive.LICENCE, hive.PERMISSION)
                _paused_until = time.time() + (CONFIG_PAUSE_SECONDS if needs_person else OUTAGE_PAUSE_SECONDS)
                if needs_person:
                    print(f"[THEHIVE] {e.kind} problem, deliveries paused {CONFIG_PAUSE_SECONDS}s: {hive.ADVICE.get(e.kind, '')}")
                    _check_health()
        if ev["slack_status"] == "pending":
            outcome = deliver_slack(ev["id"])
            if outcome not in ("sent", "not_due", "skipped"):
                print(f"[SLACK] event {ev['id']}: {outcome}")


_redis = None


def _check_health():
    """Diagnose TheHive and publish the result for the dashboard."""
    global _redis
    try:
        if _redis is None:
            import redis
            from shared import settings
            _redis = redis.Redis(host=settings.REDIS_HOST, port=settings.REDIS_PORT, decode_responses=True,
                                 socket_connect_timeout=5, socket_timeout=5)
        result = hive.diagnose()
        result["queued_events"] = (run("SELECT COUNT(*) AS n FROM notification_events WHERE thehive_status = 'pending'",
                                       one=True) or {}).get("n")
        result["failed_events"] = (run("SELECT COUNT(*) AS n FROM notification_events WHERE thehive_status = 'failed'",
                                       one=True) or {}).get("n")
        hive.publish_status(_redis, result)
        if result["status"] not in ("ok", "not_configured"):
            print(f"[THEHIVE] health: {result['status']} - {result.get('advice', '')}")
    except Exception as e:
        print(f"[THEHIVE] health check error: {type(e).__name__}: {redact(e)}")


def start():
    def health():
        while True:
            _check_health()
            time.sleep(HEALTH_SECONDS)
    threading.Thread(target=health, daemon=True, name="thehive-health").start()

    def loop():
        while True:
            try:
                cycle()
            except Exception as e:
                print(f"[NOTIFY] delivery error: {redact(e)}")
            time.sleep(POLL_SECONDS)
    threading.Thread(target=loop, daemon=True, name="notification-delivery").start()
