"""Approval records in PostgreSQL: the only authority on whether a held action
may run. Every change is one transaction that checks the current state."""

import json
import uuid
from datetime import datetime, timezone

import psycopg2
import psycopg2.extras

from shared import settings
from shared.response_plan import action_hash, describe

PENDING, APPROVED, REJECTED, EXPIRED = "PENDING", "APPROVED", "REJECTED", "EXPIRED"
# The wording used by incidents.approval_status and the dashboard chips.
LEGACY = {PENDING: "pending", APPROVED: "approved", REJECTED: "rejected", EXPIRED: "timeout"}


class ApprovalError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


def connect():
    return psycopg2.connect(settings.postgres_dsn(), connect_timeout=5)


def run(sql: str, params=(), one: bool = False):
    conn = connect()
    try:
        with conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(sql, params)
            rows = [dict(r) for r in cur.fetchall()] if cur.description else []
    finally:
        conn.close()
    return (rows[0] if rows else None) if one else rows


def create(incident_id: str, thread_id: str, actions: dict, reason: str, summary: str,
           severity, timeout_seconds: int, workflow_state: dict):
    """(row, created). A second request for the same incident returns the first."""
    existing = latest(incident_id)
    if existing:
        return existing, False
    conn = connect()
    try:
        with conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
                INSERT INTO approval_requests (approval_id, incident_id, thehive_case_id,
                    workflow_thread_id, proposed_action, action_parameters, action_hash,
                    reason_for_approval, ai_analysis_summary, severity, workflow_state, expires_at)
                VALUES (%s, %s, (SELECT case_id FROM thehive_cases WHERE incident_id = %s),
                    %s, %s, %s, %s, %s, %s, %s, %s, NOW() + %s * INTERVAL '1 second')
                ON CONFLICT DO NOTHING RETURNING *
            """, (str(uuid.uuid4()), incident_id, incident_id, thread_id, describe(actions),
                  json.dumps(actions), action_hash(actions), reason, summary, severity,
                  json.dumps(workflow_state, default=str), timeout_seconds))
            row = cur.fetchone()
            if row:
                cur.execute("UPDATE incidents SET approval_required = TRUE, approval_status = 'pending' "
                            "WHERE incident_id = %s", (incident_id,))
    finally:
        conn.close()
    return (dict(row), True) if row else (latest(incident_id), False)


def get(approval_id: str):
    try:
        uuid.UUID(str(approval_id))
    except ValueError:
        return None
    return run("SELECT * FROM approval_requests WHERE approval_id = %s", (str(approval_id),), one=True)


def latest(incident_id: str):
    return run("SELECT * FROM approval_requests WHERE incident_id = %s ORDER BY created_at DESC LIMIT 1",
               (incident_id,), one=True)


def intact(row: dict) -> bool:
    return action_hash(row["action_parameters"]) == row["action_hash"]


def decide(approval_id: str, decision: str, analyst: str, reason: str, shown_hash: str) -> dict:
    """Record one decision. The row lock makes two analysts (or a replayed
    request) impossible to both succeed."""
    if decision not in (APPROVED, REJECTED):
        raise ValueError(decision)
    row = get(approval_id)
    if not row:
        raise ApprovalError(404, "Approval request not found.")
    conn = connect()
    try:
        with conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM approval_requests WHERE approval_id = %s FOR UPDATE", (row["approval_id"],))
            row = dict(cur.fetchone())
            if row["status"] != PENDING:
                raise ApprovalError(409, f"This request was already decided ({row['status']}).")
            if datetime.now(timezone.utc) >= row["expires_at"]:
                raise ApprovalError(409, "This request has expired.")
            if not intact(row):
                raise ApprovalError(409, "The stored action no longer matches its checksum. Nothing was approved.")
            if shown_hash != row["action_hash"]:
                raise ApprovalError(409, "The action you were shown is not the stored one. Reload and check again.")
            cur.execute("""UPDATE approval_requests SET status = %s, analyst_id = %s, decision_reason = %s,
                           decided_at = NOW() WHERE approval_id = %s RETURNING *""",
                        (decision, analyst, reason or None, row["approval_id"]))
            row = dict(cur.fetchone())
            cur.execute("UPDATE incidents SET approval_status = %s, approval_decided_at = NOW() "
                        "WHERE incident_id = %s", (LEGACY[decision], row["incident_id"]))
            cur.execute("INSERT INTO analyst_notes (incident_id, analyst, kind, note) VALUES (%s, %s, %s, %s)",
                        (row["incident_id"], analyst, decision.lower(), reason or ""))
    finally:
        conn.close()
    return row


def expire_due() -> list:
    """PENDING requests past their deadline become EXPIRED."""
    conn = connect()
    try:
        with conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""UPDATE approval_requests SET status = 'EXPIRED', analyst_id = 'system',
                           decision_reason = 'no decision before the deadline', decided_at = NOW()
                           WHERE status = 'PENDING' AND expires_at <= NOW() RETURNING *""")
            rows = [dict(r) for r in cur.fetchall()]
            for r in rows:
                cur.execute("UPDATE incidents SET approval_status = 'timeout', approval_decided_at = NOW() "
                            "WHERE incident_id = %s", (r["incident_id"],))
    finally:
        conn.close()
    return rows


def release(approval_id: str) -> bool:
    """Called by the resumed workflow: lets the dispatcher hand the task out."""
    return bool(run("""UPDATE approval_requests SET released_at = COALESCE(released_at, NOW())
                       WHERE approval_id = %s AND status = 'APPROVED' RETURNING 1 AS ok""",
                    (approval_id,), one=True))


def mark_resumed(approval_id: str):
    run("UPDATE approval_requests SET resumed_at = COALESCE(resumed_at, NOW()) WHERE approval_id = %s",
        (approval_id,))


def permits(row, task_id: str, agent: str):
    """The approved entry for this task, or None. Fails closed."""
    if not row or row["status"] != APPROVED or not row["released_at"] or not intact(row):
        return None
    return next((a for a in row["action_parameters"].get("actions", [])
                 if a["task_id"] == task_id and a["agent"] == agent), None)
