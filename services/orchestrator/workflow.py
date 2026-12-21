"""Human approval: opens requests, pauses and resumes the LangGraph thread,
and serves the /api/v1 approval endpoints.

PostgreSQL decides. LangGraph carries the decision. The dispatcher in main.py
hands a held task out only when approvals.permits() says so.
"""

import json
import os
import re
import threading
import time
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from orchestrator import react_engine
from shared import approvals, session, timing
from shared.constants import (AGENT_CONTAINMENT, AGENT_INVESTIGATION, AGENT_NOTIFICATION, AGENT_RESPONSE,
                              AGENT_TRIAGE, APPROVAL_GATED_AGENTS)
from shared.notifications import emit
from shared.redact import redact
from shared.response_plan import describe, proposed_actions

APPROVAL_TIMEOUT_SECONDS = int(os.getenv("APPROVAL_TIMEOUT_SECONDS", "900"))
DONE = ("completed", "failed")
_lock = threading.RLock()
_paused = set()          # approval ids whose graph pause was confirmed by this process
m = None                 # orchestrator.main, set by install()


def install(main_module):
    global m
    m = main_module
    react_engine.workflow_hooks.update(
        approval_status=lambda aid: (approvals.get(aid) or {}).get("status"),
        release=approvals.release,
        reject=lambda incident_id, status: m._abandon_gated_tasks(
            incident_id, reason=f"approval_{approvals.LEGACY[status]}"),
    )


# ------------------------------------------------------------ plan helpers
def load_plan(incident_id: str):
    raw = m.redis_client.get(f"taskplan:{incident_id}")
    return json.loads(raw) if raw else None


def save_plan(incident_id: str, plan: dict):
    ttl = m.redis_client.ttl(f"taskplan:{incident_id}")
    m.redis_client.setex(f"taskplan:{incident_id}", ttl if ttl and ttl > 0 else 86400, json.dumps(plan, default=str))


def incident_of(incident_id: str) -> dict:
    raw = m.redis_client.get(f"incident:{incident_id}")
    return json.loads(raw) if raw else {"incident_id": incident_id}


def _status(task_id: str):
    return m.redis_client.get(f"task_status:{task_id}")


def permitted(incident_id: str, task_id: str, agent: str, action):
    """Final check before a gated task is handed out: (allowed, plan, entry).
    The plan is read again here, because Triage may have demanded approval since
    the poll started. Any error means not allowed."""
    plan = load_plan(incident_id)
    if not plan:
        return False, None, None
    if not plan.get("approval_required"):
        return True, plan, None
    try:
        entry = approvals.permits(approvals.latest(incident_id), task_id, agent)
    except Exception as e:
        print(f"[APPROVAL] {incident_id}: cannot check approval, holding: {redact(e)}")
        return False, plan, None
    if entry is None or entry.get("action") != action:
        return False, plan, None
    return True, plan, entry


# ------------------------------------------------------------ triage decision
def apply_triage(incident_id: str, output: dict):
    """Runs BEFORE the triage task is marked completed, so nothing that depends
    on triage can start under the old plan."""
    decision = str(output.get("escalation_decision") or "")
    plan = load_plan(incident_id)
    if not plan:
        return
    plan["triage_decision"] = decision
    gated = [a for a in plan["actions"] if a.get("agent") in APPROVAL_GATED_AGENTS]
    if decision == "human_approval_required":
        plan["approval_required"] = True
        if not gated:
            _add_gated_tasks(incident_id, plan)
    save_plan(incident_id, plan)
    if plan.get("approval_required"):
        # Triage may add approval but never remove it (severity 9-10 rule).
        m._pg_execute("UPDATE incidents SET approval_required = TRUE WHERE incident_id = %s", (incident_id,))
    elif decision in ("close_as_noise", "monitor_only") and gated:
        m._abandon_gated_tasks(incident_id, reason=f"triage_{decision}")

    if decision == "close_as_noise":
        return
    incident = incident_of(incident_id)
    emit(f"confirmed:{incident_id}", "incident_confirmed",
         f"New incident: {incident.get('rule_description') or 'Security incident'}",
         [("Incident", incident_id), ("Severity", f"{output.get('confirmed_severity')}/10"),
          ("Host", incident.get("hostname") or incident.get("destination_ip")),
          ("Source IP", incident.get("source_ip")),
          ("MITRE", " / ".join(str(x) for x in (incident.get("mitre_technique"), incident.get("mitre_tactic")) if x)),
          ("Triage decision", decision.replace("_", " ")),
          ("Proposed response", "none" if decision == "monitor_only" else describe(proposed_actions(plan, incident)))],
         text=str(plan.get("reasoning_summary") or "")[:600], incident_id=incident_id)


def _add_gated_tasks(incident_id: str, plan: dict):
    """Triage asks for approval but the plan has no response to approve."""
    needs = [a["task_id"] for a in plan["actions"] if a.get("agent") in (AGENT_TRIAGE, AGENT_INVESTIGATION)]
    for agent, action in ((AGENT_RESPONSE, "endpoint_response"), (AGENT_CONTAINMENT, "block_malicious_ip")):
        tid = str(uuid.uuid4())
        plan["actions"].append({"task_id": tid, "agent": agent, "action": action, "depends_on": list(needs)})
        m.redis_client.setex(f"task_created_at:{tid}", 86400, time.time())
        m.redis_client.setex(f"task_to_incident:{tid}", 86400, incident_id)
        m.redis_client.setex(f"task_status:{tid}", 86400, "pending")
        for a in plan["actions"]:
            if a.get("agent") == AGENT_NOTIFICATION:
                a["depends_on"] = list(a.get("depends_on") or []) + [tid]
    plan["agent_sequence"] = list(dict.fromkeys(
        [x for x in plan["agent_sequence"] if x != AGENT_NOTIFICATION]
        + [AGENT_RESPONSE, AGENT_CONTAINMENT, AGENT_NOTIFICATION]))


# ------------------------------------------------------------ open / resume
def advance(incident_id: str):
    """Open the approval request once triage and investigation are finished, so
    the analyst sees the evidence and the parameters are final."""
    with _lock:
        plan = load_plan(incident_id)
        if not plan:
            return
        before = [a for a in plan["actions"] if a.get("agent") in (AGENT_TRIAGE, AGENT_INVESTIGATION)]
        if not before or any(_status(a["task_id"]) not in DONE for a in before):
            return
        finished = {a["task_id"] for a in plan["actions"] if _status(a["task_id"]) in DONE}
        waiting = [a for a in plan["actions"]
                   if a.get("agent") in APPROVAL_GATED_AGENTS and a["task_id"] not in finished]
        if not plan.get("approval_required"):
            key = f"workflow_routed:{incident_id}"
            if not m.redis_client.exists(key):
                react_engine.route_without_approval(incident_id, plan, "auto" if waiting else "none")
                m.redis_client.setex(key, 86400, "1")
            return
        if not waiting:
            return
        existing = approvals.latest(incident_id)
        if not existing:
            existing = _open(incident_id, plan, finished)
        if existing["status"] == approvals.PENDING:
            hold(existing)


def _open(incident_id: str, plan: dict, finished: set) -> dict:
    incident = incident_of(incident_id)
    m._insert_incident_into_postgres(incident, detected_at=incident.get("detected_at"))
    triage = plan.get("triage_decision") == "human_approval_required"
    severity = incident.get("confirmed_severity") or plan.get("severity")
    reason = (f"Triage decided human approval is required (confirmed severity {severity}/10)." if triage else
              f"The plan requires approval before any response (severity {plan.get('severity')}/10).")
    rep = incident.get("ioc_reputation") or {}
    summary = " ".join(filter(None, [
        str(plan.get("reasoning_summary") or ""),
        f"Blast radius: {incident['blast_radius']}." if incident.get("blast_radius") else "",
        f"Threat intel confidence: {incident['ti_confidence']}." if incident.get("ti_confidence") is not None else "",
        f"Verdict: {rep['overall_verdict']}." if rep.get("overall_verdict") else "",
        "Spread to other systems was detected." if incident.get("lateral_movement_detected") else ""]))
    row, created = approvals.create(
        incident_id, react_engine.thread_id(incident_id), proposed_actions(plan, incident, finished),
        reason, redact(summary), int(float(severity or 0)), APPROVAL_TIMEOUT_SECONDS,
        {"incident": incident, "task_plan": plan,
         "task_status": {a["task_id"]: _status(a["task_id"]) for a in plan["actions"]}})
    if created:
        print(f"[APPROVAL] {incident_id}: request {row['approval_id']} is PENDING")
        timing.record_async(incident_id, "approval_requested",
                            row["created_at"].timestamp() if row.get("created_at") else None,
                            {"approval_id": str(row["approval_id"]), "severity": row.get("severity")})
    return row


def hold(row: dict):
    """Pause the graph, show the request, tell people. Safe to repeat."""
    incident_id, aid = row["incident_id"], str(row["approval_id"])
    with _lock:
        row = approvals.get(aid)
        if row["status"] != approvals.PENDING:
            return
        restore(row)
        mirror(row)
        if aid not in _paused:
            react_engine.pause_for_approval(incident_id, incident_of(incident_id), load_plan(incident_id), aid)
            _paused.add(aid)
    incident = incident_of(incident_id)
    emit(f"approval:{aid}:required", "approval_required",
         f"Approval needed: {incident.get('rule_description') or incident_id}",
         [("Incident", incident_id), ("Severity", f"{row['severity']}/10"),
          ("Why approval is needed", row["reason_for_approval"]), ("Proposed action", row["proposed_action"]),
          ("Decide before", f"{row['expires_at']:%Y-%m-%d %H:%M} UTC")],
         text=row["ai_analysis_summary"] or "", incident_id=incident_id)


def mirror(row: dict):
    """Redis copy for the dashboard read models. Never used to decide anything."""
    incident_id, status = row["incident_id"], approvals.LEGACY[row["status"]]
    m._set_approval_state(incident_id, {
        "approval_id": str(row["approval_id"]), "status": status, "severity": row["severity"],
        "requested_at": row["created_at"].isoformat(), "expires_at": row["expires_at"].timestamp(),
        "decided_by": row["analyst_id"], "comment": row["decision_reason"],
        "decided_at": row["decided_at"].isoformat() if row["decided_at"] else None,
    })
    (m.redis_client.sadd if status == "pending" else m.redis_client.srem)("approvals:pending", incident_id)


def restore(row: dict):
    """Rebuild live state if Redis lost it while the request was waiting."""
    incident_id, saved = row["incident_id"], row["workflow_state"] or {}
    r = m.redis_client
    if not saved.get("task_plan") or row["resumed_at"]:
        return
    if r.exists(f"taskplan:{incident_id}") or r.exists(f"taskplan_archive:{incident_id}"):
        return
    print(f"[APPROVAL] {incident_id}: restoring the plan from PostgreSQL")
    if not r.exists(f"incident:{incident_id}"):
        r.setex(f"incident:{incident_id}", 86400, json.dumps(saved["incident"], default=str))
    for a in saved["task_plan"]["actions"]:
        tid = a["task_id"]
        r.setex(f"task_to_incident:{tid}", 86400, incident_id)
        if not r.exists(f"task_status:{tid}"):
            r.setex(f"task_status:{tid}", 86400, (saved.get("task_status") or {}).get(tid) or "pending")
    r.setex(f"taskplan:{incident_id}", 86400, json.dumps(saved["task_plan"], default=str))
    r.sadd("active_taskplans", incident_id)


def resume(row: dict):
    """Carry a recorded decision through the paused graph. Safe to repeat."""
    incident_id, aid = row["incident_id"], str(row["approval_id"])
    with _lock:
        restore(row)
        mirror(row)
        react_engine.resume_after_decision(incident_id, incident_of(incident_id),
                                           load_plan(incident_id) or row["workflow_state"].get("task_plan"), aid)
        # Both are events a person relies on, so store them before the row
        # counts as handled.
        status = row["status"]
        kind = {"APPROVED": "approval_approved", "REJECTED": "approval_rejected"}.get(status, "approval_expired")
        emit(f"approval:{aid}:decided", kind, f"Approval {status.lower()}: {incident_id}",
             [("Analyst", row["analyst_id"]), ("Decision", status),
              ("Time", f"{row['decided_at']:%Y-%m-%d %H:%M:%S} UTC"), ("Reason", row["decision_reason"]),
              ("Action", row["proposed_action"])], incident_id=incident_id)
        if status == approvals.EXPIRED:
            emit(f"approval:{aid}:escalate", "human_escalation", f"Nobody decided in time: {incident_id}",
                 [("Incident", incident_id), ("Not executed", row["proposed_action"])],
                 text="The response was not executed. A person must handle this incident.", incident_id=incident_id)
        approvals.mark_resumed(aid)
    if row.get("decided_at"):
        timing.record_async(incident_id, "approval_decided", row["decided_at"].timestamp(),
                            {"approval_id": aid, "status": status})
    # a released response/containment task is ready now: hand it to the
    # agent that is already waiting for it
    m._wake_dispatch()
    print(f"[APPROVAL] {incident_id}: {status} by {row['analyst_id']}, workflow resumed")


def sweep():
    """Every recovery interval and after a restart: expire, re-hold, finish."""
    approvals.expire_due()
    for row in approvals.run("""SELECT * FROM approval_requests
                                WHERE status = 'PENDING' OR resumed_at IS NULL ORDER BY created_at"""):
        try:
            (hold if row["status"] == approvals.PENDING else resume)(row)
        except Exception as e:
            print(f"[APPROVAL] {row['incident_id']}: will retry: {type(e).__name__}: {redact(e)}")
    for incident_id in list(m.redis_client.smembers("active_taskplans")):
        try:
            advance(incident_id)
        except Exception as e:
            print(f"[APPROVAL] {incident_id}: {type(e).__name__}: {redact(e)}")


# ------------------------------------------------------------ API
router = APIRouter(prefix="/api/v1", tags=["approvals"])
_ID = re.compile(r"^[\w.:@-]{1,255}$")


def signed_in(request: Request) -> str:
    """The analyst, proven by the dashboard session token. Names in the request
    are never used."""
    if not session.ENABLED:
        raise HTTPException(503, "Analyst sign-in is not set up. Set DASHBOARD_ANALYST_PASSWORD.")
    scheme, _, token = (request.headers.get("authorization") or "").partition(" ")
    user = session.verify(token.strip()) if scheme.lower() == "bearer" else None
    if not user:
        raise HTTPException(401, "Sign in required.", headers={"WWW-Authenticate": "Bearer"})
    return user


def approver(user: str = Depends(signed_in)) -> str:
    if not session.is_approver(user):
        raise HTTPException(403, "You are not allowed to decide on response actions.")
    return user


class Decision(BaseModel):
    # forbid: an action or parameter sent along with a decision is refused
    model_config = ConfigDict(extra="forbid")
    action_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    reason: str = Field(default="", max_length=2000)


class Rejection(Decision):
    reason: str = Field(max_length=2000)
    escalate: bool = False

    @field_validator("reason")
    @classmethod
    def _needed(cls, v):
        if len(v.strip()) < 3:
            raise ValueError("a reason is required to reject")
        return v.strip()


PUBLIC = """a.approval_id, a.incident_id, a.thehive_case_id, a.workflow_thread_id, a.proposed_action,
    a.action_parameters, a.action_hash, a.reason_for_approval, a.ai_analysis_summary, a.severity, a.status,
    a.analyst_id, a.decision_reason, a.created_at, a.expires_at, a.decided_at, a.released_at, a.resumed_at,
    i.rule_description, i.source_ip, i.destination_ip, i.hostname, i.username, i.mitre_technique, i.mitre_tactic,
    i.status AS incident_status, t.case_url, t.case_number"""
JOIN = """FROM approval_requests a JOIN incidents i USING (incident_id)
    LEFT JOIN thehive_cases t USING (incident_id)"""


def _one(approval_id: str) -> dict:
    row = approvals.get(approval_id)
    if not row:
        raise HTTPException(404, "Approval request not found.")
    return approvals.run(f"SELECT {PUBLIC} {JOIN} WHERE a.approval_id = %s", (str(row["approval_id"]),), one=True)


@router.get("/approvals")
def list_approvals(user: str = Depends(signed_in)):
    return {"approvals": approvals.run(
        f"SELECT {PUBLIC} {JOIN} WHERE a.status = 'PENDING' AND a.expires_at > NOW() ORDER BY a.created_at")}


@router.get("/approvals/{approval_id}")
def one_approval(approval_id: str, user: str = Depends(signed_in)):
    row = _one(approval_id)
    row["findings"] = approvals.run("""
        SELECT agent_name, action, success, output, error_message, executed_at FROM agent_actions
        WHERE incident_id = %s ORDER BY executed_at""", (row["incident_id"],))
    row["timeline"] = timeline_of(row["incident_id"])
    return row


def _decide(approval_id, decision, user, body):
    try:
        row = approvals.decide(approval_id, decision, user, body.reason.strip(), body.action_hash)
    except approvals.ApprovalError as e:
        raise HTTPException(e.code, str(e))
    print(f"[AUDIT] approval {approval_id} {decision} by {user}")
    state = "resumed"
    try:
        resume(row)
    except Exception as e:
        # The decision is saved; sweep() finishes it.
        state = "queued"
        print(f"[APPROVAL] {row['incident_id']}: resume will be retried: {type(e).__name__}: {redact(e)}")
    if getattr(body, "escalate", False):
        emit(f"approval:{approval_id}:escalate", "human_escalation",
             f"Analyst asked for escalation: {row['incident_id']}",
             [("Analyst", user), ("Reason", row["decision_reason"])], incident_id=row["incident_id"])
    return {**_one(approval_id), "workflow": state}


@router.post("/approvals/{approval_id}/approve")
def approve(approval_id: str, body: Decision, user: str = Depends(approver)):
    return _decide(approval_id, approvals.APPROVED, user, body)


@router.post("/approvals/{approval_id}/reject")
def reject(approval_id: str, body: Rejection, user: str = Depends(approver)):
    return _decide(approval_id, approvals.REJECTED, user, body)


def timeline_of(incident_id: str) -> list:
    return approvals.run("""
        SELECT at, kind, actor, text, detail FROM (
            SELECT created_at AT TIME ZONE 'UTC' AS at, 'detected' AS kind, event_source::text AS actor,
                   rule_description AS text, 'severity ' || severity AS detail
              FROM incidents WHERE incident_id = %(i)s
            UNION ALL SELECT created_at AT TIME ZONE 'UTC', 'planned', 'orchestrator', reasoning_summary, planner
              FROM decision_logs WHERE incident_id = %(i)s
            UNION ALL SELECT executed_at AT TIME ZONE 'UTC', CASE WHEN success THEN 'agent_ok' ELSE 'agent_failed' END,
                   agent_name, action, error_message FROM agent_actions WHERE incident_id = %(i)s
            UNION ALL SELECT created_at, 'approval_requested', 'orchestrator', proposed_action, reason_for_approval
              FROM approval_requests WHERE incident_id = %(i)s
            UNION ALL SELECT decided_at, 'approval_' || LOWER(status), analyst_id, proposed_action, decision_reason
              FROM approval_requests WHERE incident_id = %(i)s AND decided_at IS NOT NULL
            UNION ALL SELECT resumed_at, 'workflow_resumed', 'orchestrator', 'workflow resumed after the decision', NULL
              FROM approval_requests WHERE incident_id = %(i)s AND resumed_at IS NOT NULL
            UNION ALL SELECT created_at AT TIME ZONE 'UTC', 'analyst_' || kind, analyst, note, NULL
              FROM analyst_notes WHERE incident_id = %(i)s AND kind NOT IN ('approved', 'rejected')
            UNION ALL SELECT verified_at AT TIME ZONE 'UTC',
                   CASE WHEN last_check_ok THEN 'verified' WHEN last_check_ok IS FALSE THEN 'verification_failed'
                        ELSE 'not_verified' END,
                   'verification', check_type || ' on ' || target, last_check_reason
              FROM expected_state WHERE incident_id = %(i)s AND verified_at IS NOT NULL
            UNION ALL SELECT recovered_at AT TIME ZONE 'UTC', 'self_healing', agent_name, event_type, log_summary
              FROM healing_events WHERE POSITION(%(i)s IN COALESCE(log_summary, '')) > 0
            UNION ALL SELECT closed_at AT TIME ZONE 'UTC', 'closed', 'orchestrator', 'incident closed', NULL
              FROM incidents WHERE incident_id = %(i)s AND closed_at IS NOT NULL
        ) e ORDER BY at
    """, {"i": incident_id})


@router.get("/incidents/{incident_id}/timeline")
def timeline(incident_id: str, user: str = Depends(signed_in)):
    if not _ID.match(incident_id):
        raise HTTPException(422, "Invalid incident id.")
    rows = timeline_of(incident_id)
    if not rows:
        raise HTTPException(404, "Incident not found.")
    return {"incident_id": incident_id, "timeline": rows}
