"""
PROTEGO Dashboard API  (port 8001)

Read model for the SOC dashboard + thin proxy for analyst actions.
Reads PostgreSQL (durable history) and Redis (live state); analyst actions
(approve / reject / false positive) are forwarded to the orchestrator so
there is exactly one place that changes workflow state.

Panels (proposal §7.5.3):
  incident queue ............ GET  /api/incidents
  incident detail ........... GET  /api/incidents/{id}
  agent health grid ......... GET  /api/health/agents
  LLM reasoning ............. GET  /api/reasoning
  approve / reject .......... GET  /api/approvals
                              POST /api/approvals/{id}/approve | reject
  false positive ............ POST /api/incidents/{id}/false_positive
  healing log ............... GET  /api/healing/events
  MTTD / MTTR / FPR ......... GET  /api/metrics/summary, /api/metrics/mttd_mttr
  platform status ........... GET  /api/status
"""

import hmac
import json
import os
import sys
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from typing import Optional
from urllib.parse import quote

import psycopg2
import psycopg2.extras
import redis
import requests
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

sys.path.insert(0, "/app")

from shared import settings
from shared.notifications import emit
from shared.constants import AGENT_HEARTBEAT_TTL, ALL_AGENTS, APPROVAL_GATED_AGENTS, REDIS_AGENT_HEARTBEAT

import auth
import mfa
import oidc
from shared import session as shared_session
from shared import thehive_client
import gui
import live
import report

ORCHESTRATOR_URL = settings.ORCHESTRATOR_URL
CORS_ORIGINS = [o.strip() for o in settings.env("DASHBOARD_CORS_ORIGINS", default="").split(",") if o.strip()]

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")


@asynccontextmanager
async def lifespan(_app):
    live.start()
    yield


app = FastAPI(title="PROTEGO Dashboard API", version="2.0", lifespan=lifespan)
app.middleware("http")(auth.guard)
# The GUI is served from this same origin. Other origins must be listed explicitly.
if CORS_ORIGINS:
    app.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS,
                       allow_methods=["*"], allow_headers=["*"])

redis_client = redis.Redis(
    host=settings.REDIS_HOST, port=settings.REDIS_PORT, decode_responses=True,
    socket_connect_timeout=5, socket_timeout=5, retry_on_timeout=True,
)


class Note(BaseModel):
    analyst: str = "analyst"
    note: str


class Login(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


class MfaCode(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = Field(default="", max_length=12)
    recovery_code: str = Field(default="", max_length=24)


class MfaDisable(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str = Field(default="", max_length=256)
    code: str = Field(default="", max_length=12)
    recovery_code: str = Field(default="", max_length=24)


class RevokeSessions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    session_id: Optional[str] = Field(default=None, max_length=64)
    all_others: bool = False


class Register(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(max_length=64)
    email: str = Field(max_length=254)
    display_name: str = Field(max_length=120)
    password: str = Field(max_length=256)
    note: str = Field(default="", max_length=500)


class AccountChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Optional[str] = None
    status: Optional[str] = None


class Assign(BaseModel):
    model_config = ConfigDict(extra="forbid")
    assignee: Optional[str] = Field(default=None, max_length=64)


class FalsePositive(BaseModel):
    analyst: str = "analyst"
    reason: str = ""


# ============================================================
# helpers
# ============================================================

def query(sql: str, params=(), one: bool = False):
    conn = psycopg2.connect(settings.postgres_dsn())
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(sql, params)
            rows = [dict(r) for r in cur.fetchall()] if cur.description else []
        conn.commit()
    finally:
        conn.close()
    return (rows[0] if rows else None) if one else rows


def redis_json(key: str):
    raw = redis_client.get(key)
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw


def orchestrator(method: str, path: str, request: Optional[Request] = None, **kwargs):
    """With `request`, the analyst's own session goes along and the orchestrator
    checks it itself."""
    if request is not None:
        kwargs["headers"] = {"Authorization": f"Bearer {request.cookies.get(auth.COOKIE) or ''}"}
    try:
        r = requests.request(method, f"{ORCHESTRATOR_URL}{path}", timeout=30, **kwargs)
    except requests.exceptions.RequestException as e:
        raise HTTPException(status_code=503, detail=f"orchestrator unreachable ({type(e).__name__})")
    if r.status_code >= 400:
        try:
            detail = r.json().get("detail")
        except ValueError:
            detail = r.text[:300]
        if isinstance(detail, list):
            detail = "; ".join(str(d.get("msg", d)) for d in detail)
        raise HTTPException(status_code=r.status_code, detail=detail)
    return r.json()


def _avg(values):
    values = [v for v in values if v is not None]
    return round(sum(values) / len(values), 2) if values else None


# ============================================================
# health / status
# ============================================================

@app.get("/health")
def health_check():
    return {"status": "running"}


@app.get("/api/health/agents")
def get_agent_health():
    results = []
    for agent in ALL_AGENTS:
        ttl = redis_client.ttl(REDIS_AGENT_HEARTBEAT.format(name=agent))
        alive = ttl is not None and ttl > 0
        results.append({
            "agent": agent,
            "alive": alive,
            "ttl_remaining_seconds": ttl if alive else None,
            # the key is re-set every heartbeat with a fixed TTL, so its age is TTL - remaining
            "heartbeat_age_seconds": max(0, AGENT_HEARTBEAT_TTL - ttl) if alive else None,
            "tasks_in_progress": redis_client.llen(f"agent:{agent}:in_progress"),
        })
    return {"agents": results, "checked_at": datetime.utcnow().isoformat()}


@app.get("/api/status")
def platform_status():
    try:
        orch = requests.get(f"{ORCHESTRATOR_URL}/health", timeout=5).json()
    except Exception as e:
        orch = {"status": "down", "error": str(e)}
    return {
        "orchestrator": orch,
        "pipeline": redis_json("pipeline:status"),
        "watchdog_alive": bool(redis_client.get("watchdog:heartbeat")),
        "agents": get_agent_health()["agents"],
        "pending_approvals": redis_client.scard("approvals:pending"),
        "active_plans": redis_client.scard("active_taskplans"),
    }


# ============================================================
# incidents
# ============================================================

ORDERS = {"newest": "i.created_at DESC", "oldest": "i.created_at ASC",
          "severity": "i.severity DESC NULLS LAST, i.created_at DESC"}


@app.get("/api/incidents")
def list_incidents(status: Optional[str] = None, min_severity: int = 0, max_severity: int = 10,
                   hours: int = 0, q: str = "", limit: int = 50, offset: int = 0,
                   sort: str = "newest", assigned: str = ""):
    where, params = ["COALESCE(i.severity, 0) BETWEEN %s AND %s"], [min_severity, max_severity]
    if status == "active":
        where.append("i.status NOT IN ('closed', 'learned')")
    elif status:
        where.append("i.status = %s")
        params.append(status)
    if hours > 0:
        where.append("i.created_at >= %s")
        params.append(gui.since(hours))
    if assigned == "none":
        where.append("i.assigned_to IS NULL")
    elif assigned:
        where.append("i.assigned_to = %s")
        params.append(assigned)
    if q.strip():
        cols = ("incident_id", "source_ip", "destination_ip", "hostname", "username",
                "mitre_technique", "mitre_tactic", "rule_id", "rule_description")
        where.append("(" + " OR ".join(f"POSITION(LOWER(%s) IN LOWER(COALESCE(i.{c}, ''))) > 0" for c in cols) + ")")
        params.extend([q.strip()] * len(cols))
    rows = query(f"""
        SELECT i.incident_id, i.source_ip, i.destination_ip, i.hostname, i.username,
               i.mitre_technique, i.mitre_tactic, i.severity, i.asset_criticality,
               i.rule_id, i.rule_description, i.event_source, i.status, i.false_positive,
               i.approval_required, i.approval_status, i.created_at, i.detected_at,
               i.closed_at, i.learned_at, i.assigned_to, i.assigned_at, m.mttd_seconds, m.mttr_seconds
        FROM incidents i
        LEFT JOIN metrics m ON m.incident_id = i.incident_id
        WHERE {' AND '.join(where)}
        ORDER BY {ORDERS.get(sort, ORDERS["newest"])}
        LIMIT %s OFFSET %s
    """, (*params, max(1, min(limit, 500)), max(0, offset)))
    total = query(f"SELECT COUNT(*) AS n FROM incidents i WHERE {' AND '.join(where)}",
                  tuple(params), one=True)["n"]
    return {"total": total, "incidents": rows}


@app.get("/api/incidents/{incident_id}")
def incident_detail(incident_id: str):
    incident = query("SELECT * FROM incidents WHERE incident_id = %s", (incident_id,), one=True)
    live = redis_json(f"incident:{incident_id}")
    if not incident and not live:
        raise HTTPException(status_code=404, detail="incident not found")

    plan = redis_json(f"taskplan:{incident_id}") or redis_json(f"taskplan_archive:{incident_id}")
    results = {}
    task_status = {}
    for action in (plan or {}).get("actions", []):
        tid = action.get("task_id")
        task_status[tid] = redis_client.get(f"task_status:{tid}") or action.get("final_status")
        results[tid] = redis_json(f"result:{tid}") or action.get("result")

    return {
        "incident": incident,
        "live_context": live,
        "task_plan": plan,
        "task_status": task_status,
        "results": results,
        "approval": query("""
            SELECT approval_id, status, proposed_action, action_hash, action_parameters, reason_for_approval,
                   ai_analysis_summary, severity, analyst_id, decision_reason, created_at, expires_at, decided_at,
                   released_at, resumed_at FROM approval_requests
            WHERE incident_id = %s ORDER BY created_at DESC LIMIT 1""", (incident_id,), one=True),
        "case": query("SELECT case_id, case_number, case_url FROM thehive_cases WHERE incident_id = %s",
                      (incident_id,), one=True),
        "notifications": query("""SELECT event_type, slack_status, thehive_status, last_error, created_at
                                  FROM notification_events WHERE incident_id = %s ORDER BY id""", (incident_id,)),
        "agent_actions": query("SELECT * FROM agent_actions WHERE incident_id = %s ORDER BY executed_at",
                               (incident_id,)),
        "decision_log": query("SELECT * FROM decision_logs WHERE incident_id = %s ORDER BY created_at",
                              (incident_id,)),
        "verification": query("SELECT * FROM expected_state WHERE incident_id = %s ORDER BY created_at",
                              (incident_id,)),
        "metrics": query("SELECT * FROM metrics WHERE incident_id = %s", (incident_id,), one=True),
        "postmortem": (query("SELECT report, created_at FROM postmortems WHERE incident_id = %s",
                             (incident_id,), one=True) or {"report": redis_client.get(f"postmortem:{incident_id}")}),
        "recommendations": redis_json(f"recommendations:{incident_id}"),
        "notes": query("SELECT * FROM analyst_notes WHERE incident_id = %s ORDER BY created_at",
                       (incident_id,)),
        "tasks": [t for t in gui.task_outcomes(query, redis_client, gui.EPOCH)
                  if t["incident_id"] == incident_id],
    }


@app.get("/api/reasoning")
def llm_reasoning(limit: int = 25):
    """Latest TaskPlans with the LLM's reasoning summary (decision log)."""
    return {"decisions": query("""
        SELECT d.incident_id, d.planner, d.severity, d.approval_required,
               d.reasoning_summary, d.task_plan, d.created_at, i.rule_description
        FROM decision_logs d LEFT JOIN incidents i ON i.incident_id = d.incident_id
        ORDER BY d.created_at DESC LIMIT %s
    """, (min(limit, 200),))}


# ============================================================
# analyst actions (proxied to the orchestrator)
# ============================================================

@app.get("/api/approvals")
def pending_approvals(request: Request):
    return orchestrator("GET", "/api/v1/approvals", request)


@app.get("/api/approvals/{approval_id}")
def one_approval(approval_id: uuid.UUID, request: Request):
    return orchestrator("GET", f"/api/v1/approvals/{approval_id}", request)


@app.post("/api/approvals/{approval_id}/approve")
def approve(approval_id: uuid.UUID, request: Request, body: dict):
    return orchestrator("POST", f"/api/v1/approvals/{approval_id}/approve", request, json=body)


@app.post("/api/approvals/{approval_id}/reject")
def reject(approval_id: uuid.UUID, request: Request, body: dict):
    return orchestrator("POST", f"/api/v1/approvals/{approval_id}/reject", request, json=body)


@app.get("/api/incidents/{incident_id}/timeline")
def incident_timeline(incident_id: str, request: Request):
    return orchestrator("GET", f"/api/v1/incidents/{quote(incident_id, safe='')}/timeline", request)


@app.get("/api/incidents/{incident_id}/report.pdf")
def incident_report(incident_id: str, request: Request):
    """PDF report of one incident, built from its stored records only."""
    data = incident_detail(incident_id)
    try:
        timeline = incident_timeline(incident_id, request).get("timeline") or []
    except HTTPException:
        timeline = []  # the report still has everything PostgreSQL holds
    events = query("""SELECT stage, status, detail, created_at FROM learning_events
                      WHERE incident_id = %s ORDER BY id""", (incident_id,))
    try:
        pdf = report.build(data, timeline, events, auth.current_user(request) or "analyst")
    except Exception as e:
        print(f"[report] PDF for {incident_id} failed: {type(e).__name__}: {e}")
        raise HTTPException(status_code=500, detail="The PDF report could not be generated.")
    auth.audit(auth.current_user(request), "report_download", incident_id, ip=auth.client_ip(request))
    name = "".join(c if c.isalnum() or c in "-_" else "_" for c in incident_id)
    return Response(pdf, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="PROTEGO-{name}.pdf"', "Cache-Control": "no-store"})


def _analyst(request: Request, claimed: str) -> str:
    """With login on, the session decides who acted, not the request body."""
    return auth.current_user(request) if auth.ENABLED else ((claimed or "").strip()[:80] or "analyst")


def _audit(incident_id: str, analyst: str, kind: str, note: str = ""):
    query("INSERT INTO analyst_notes (incident_id, analyst, kind, note) VALUES (%s, %s, %s, %s)",
          (incident_id, analyst, kind, (note or "")[:4000]))


@app.post("/api/incidents/{incident_id}/notes")
def add_note(incident_id: str, body: Note, request: Request):
    if not query("SELECT 1 AS x FROM incidents WHERE incident_id = %s", (incident_id,), one=True):
        raise HTTPException(status_code=404, detail="incident not found")
    if not body.note.strip():
        raise HTTPException(status_code=422, detail="The note is empty.")
    who = _analyst(request, body.analyst)
    _audit(incident_id, who, "note", body.note.strip())
    auth.audit(who, "note_added", incident_id, ip=auth.client_ip(request))
    return {"ok": True}


@app.post("/api/incidents/{incident_id}/false_positive")
def mark_false_positive(incident_id: str, request: Request, body: Optional[FalsePositive] = None):
    body = body or FalsePositive()
    analyst = _analyst(request, body.analyst)
    incident = query("SELECT * FROM incidents WHERE incident_id = %s", (incident_id,), one=True)
    if not incident:
        raise HTTPException(status_code=404, detail="incident not found")
    query("UPDATE incidents SET false_positive = TRUE WHERE incident_id = %s", (incident_id,))
    query("UPDATE metrics SET false_positive = TRUE WHERE incident_id = %s", (incident_id,))
    pattern = (f"{incident.get('rule_description') or ''} from "
               f"{incident.get('source_ip') or 'unknown'} targeting "
               f"{incident.get('asset_criticality') or 'unknown'} asset "
               f"({incident.get('mitre_technique') or 'no technique'})")
    memory = orchestrator("POST", "/memory/mark_false_positive", json={
        "incident_id": incident_id, "behavioral_pattern": pattern,
        "reason": body.reason or f"marked by {analyst}",
    })
    _audit(incident_id, analyst, "false_positive", body.reason)
    auth.audit(analyst, "false_positive", incident_id, detail=body.reason, ip=auth.client_ip(request))
    emit(f"fp:{incident_id}", "false_positive", "Marked as a false alarm by an analyst",
         [("Analyst", analyst), ("Reason", body.reason)], incident_id=incident_id, slack=False)
    return {"incident_id": incident_id, "false_positive": True, "memory": memory}


# ============================================================
# self-healing
# ============================================================

@app.get("/api/healing/events")
def healing_events(limit: int = 100):
    return {"events": query("SELECT * FROM healing_events ORDER BY recovered_at DESC LIMIT %s",
                            (min(limit, 1000),))}


@app.get("/api/verification/drift")
def drift(limit: int = 100):
    return {"checks": query("""
        SELECT * FROM expected_state
        WHERE last_check_ok IS FALSE OR COALESCE(reapply_count, 0) > 0 OR escalated
        ORDER BY verified_at DESC NULLS LAST LIMIT %s
    """, (min(limit, 1000),))}


@app.get("/api/failed_events")
def failed_events(limit: int = 50):
    return {"events": query("SELECT * FROM failed_events ORDER BY id DESC LIMIT %s", (min(limit, 500),))}


@app.get("/api/rule_tuning")
def rule_tuning(limit: int = 50):
    return {
        "recommendations": query("SELECT * FROM rule_tuning ORDER BY created_at DESC LIMIT %s", (limit,)),
        "false_positive_patterns": query("SELECT * FROM false_positive_patterns ORDER BY fp_count DESC LIMIT %s",
                                         (limit,)),
    }


# ============================================================
# metrics
# ============================================================

@app.get("/api/metrics/mttd_mttr")
def get_mttd_mttr(days: int = 7):
    rows = query("""
        SELECT m.incident_id, m.recorded_at, m.mttd_seconds,
               CASE WHEN m.mttr_verified THEN m.mttr_seconds END AS mttr_seconds,
               m.false_positive, i.severity, i.mitre_technique
        FROM metrics m
        LEFT JOIN incidents i ON i.incident_id = m.incident_id
        WHERE m.recorded_at >= %s
        ORDER BY m.recorded_at ASC
    """, (datetime.utcnow() - timedelta(days=days),))
    data = [{
        "incident_id": r["incident_id"],
        "timestamp": r["recorded_at"].isoformat() if r["recorded_at"] else None,
        "mttd_seconds": r["mttd_seconds"],
        "mttr_seconds": r["mttr_seconds"],
        "false_positive": r["false_positive"],
        "severity": r["severity"],
        "mitre_technique": r["mitre_technique"],
    } for r in rows]
    return {
        "incidents": data,
        "avg_mttd_seconds": _avg([d["mttd_seconds"] for d in data]) or 0,
        "avg_mttr_seconds": _avg([d["mttr_seconds"] for d in data if d["mttr_seconds"] is not None]) or 0,
    }


@app.get("/api/metrics/summary")
def metrics_summary(days: int = 7):
    since = datetime.utcnow() - timedelta(days=days)
    m = query("""
        SELECT COUNT(*) AS incidents_measured,
               AVG(mttd_seconds) AS avg_mttd_seconds,
               AVG(mttr_seconds) FILTER (WHERE mttr_verified) AS avg_mttr_seconds,
               PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY mttr_seconds)
                   FILTER (WHERE mttr_verified) AS median_mttr_seconds,
               COUNT(*) FILTER (WHERE mttr_verified) AS mttr_verified_count,
               COUNT(*) FILTER (WHERE mttr_verified IS NULL AND mttr_seconds IS NOT NULL) AS mttr_legacy_count,
               AVG(closure_seconds) AS avg_closure_seconds,
               SUM(CASE WHEN false_positive THEN 1 ELSE 0 END) AS false_positives
        FROM metrics WHERE recorded_at >= %s
    """, (since,), one=True) or {}
    counts = query("SELECT status, COUNT(*) AS n FROM incidents WHERE created_at >= %s GROUP BY status",
                   (since,))
    by_technique = query("""
        SELECT COALESCE(mitre_technique, 'unmapped') AS technique, COUNT(*) AS n
        FROM incidents WHERE created_at >= %s GROUP BY 1 ORDER BY 2 DESC
    """, (since,))
    healing = query("""
        SELECT event_type, COUNT(*) AS n, AVG(recovery_time_seconds) AS avg_recovery_seconds
        FROM healing_events WHERE recovered_at >= %s GROUP BY event_type
    """, (since,))
    measured = int(m.get("incidents_measured") or 0)
    fps = int(m.get("false_positives") or 0)
    return {
        "window_days": days,
        "incidents_by_status": {r["status"]: r["n"] for r in counts},
        "incidents_by_technique": by_technique,
        "incidents_measured": measured,
        "avg_mttd_seconds": round(m["avg_mttd_seconds"], 2) if m.get("avg_mttd_seconds") is not None else None,
        "avg_mttr_seconds": round(m["avg_mttr_seconds"], 2) if m.get("avg_mttr_seconds") is not None else None,
        "median_mttr_seconds": m.get("median_mttr_seconds"),
        # MTTR counts only responses the Verification service confirmed in the
        # environment. Rows written before that rule (mttr_verified NULL) may
        # hold an unverified time: counted here, not averaged.
        "mttr_verified_count": int(m.get("mttr_verified_count") or 0),
        "mttr_legacy_unverified_rows": int(m.get("mttr_legacy_count") or 0),
        "avg_closure_seconds": round(m["avg_closure_seconds"], 2) if m.get("avg_closure_seconds") is not None else None,
        "false_positive_rate": round(fps / measured, 4) if measured else None,
        "healing": healing,
    }


# Segments over incident_timings (shared/timing.py). MTTD and MTTR use the
# proposal's definitions: MTTD ends when the incident is published to the
# `incidents` topic (detection_out); MTTR runs from there to the first
# environment check the Verification service confirmed (verified_ok).
LATENCY_SEGMENTS = [
    ("mttd", "Time to detect (MTTD)", "attack_event", "detection_out"),
    ("ingest", "Alert to PROTEGO (Wazuh -> poller)", "attack_event", "poller_fetched"),
    ("pipeline", "Pipeline (normalize + enrich + rules)", "normalizer_in", "detection_out"),
    ("normalizer", "Normalizer", "normalizer_in", "normalizer_out"),
    ("enricher", "Enricher", "enricher_in", "enricher_out"),
    ("detection", "Detection engine", "detection_in", "detection_out"),
    ("to_orchestrator", "Kafka -> orchestrator", "detection_out", "orchestrator_received"),
    ("planning", "Planning (memory + policy/LLM)", "orchestrator_received", "plan_ready"),
    ("rag", "Memory retrieval (RAG)", "plan_started", "rag_done"),
    ("llm", "LLM decision", "rag_done", "llm_done"),
    ("triage", "Triage (from plan)", "plan_ready", "triage_done"),
    ("investigation", "Investigation (from plan)", "plan_ready", "investigation_done"),
    ("approval_wait", "Analyst approval wait", "approval_requested", "approval_decided"),
    ("response", "Response action (from plan)", "plan_ready", "response_done"),
    ("containment", "Containment action (from plan)", "plan_ready", "containment_done"),
    ("mttr", "Time to respond, verified (MTTR)", "detection_out", "verified_ok"),
    ("closure", "Time to close", "detection_out", "closed"),
]


def _pct(values, q):
    if not values:
        return None
    v = sorted(values)
    k = (len(v) - 1) * q
    lo, hi = int(k), min(int(k) + 1, len(v) - 1)
    return round(v[lo] + (v[hi] - v[lo]) * (k - lo), 3)


@app.get("/api/metrics/latency")
def metrics_latency(days: int = 7):
    """Per-stage latency of real incidents (incident_timings): count, mean,
    median, p90, p95, max per segment, overall and by severity band. Only
    incidents with both end points recorded count for a segment; nothing is
    dropped for being slow."""
    since = datetime.utcnow() - timedelta(days=days)
    rows = query("""
        SELECT t.incident_id, t.stage, EXTRACT(EPOCH FROM t.ts) AS ts, i.severity
        FROM incident_timings t
        JOIN incidents i ON i.incident_id = t.incident_id
        WHERE i.created_at >= %s
    """, (since,))
    incidents = {}
    for r in rows:
        inc = incidents.setdefault(r["incident_id"], {"severity": r["severity"], "ts": {}})
        inc["ts"][r["stage"]] = float(r["ts"])

    def stats(vals):
        return {"n": len(vals), "mean": round(sum(vals) / len(vals), 3) if vals else None,
                "median": _pct(vals, 0.5), "p90": _pct(vals, 0.9), "p95": _pct(vals, 0.95),
                "max": round(max(vals), 3) if vals else None}

    def segment_values(selected, a, b):
        return [i["ts"][b] - i["ts"][a] for i in selected
                if a in i["ts"] and b in i["ts"] and i["ts"][b] >= i["ts"][a]]

    groups = {"all": list(incidents.values()),
              "severity_1_8": [i for i in incidents.values() if (i["severity"] or 0) <= 8],
              "severity_9_10": [i for i in incidents.values() if (i["severity"] or 0) >= 9]}
    out = {}
    for gname, sel in groups.items():
        out[gname] = [{"key": k, "label": label, "from": a, "to": b, **stats(segment_values(sel, a, b))}
                      for k, label, a, b in LATENCY_SEGMENTS]
    verified = sum(1 for i in incidents.values() if "verified_ok" in i["ts"])
    responded = sum(1 for i in incidents.values() if "response_done" in i["ts"] or "containment_done" in i["ts"])
    return {
        "window_days": days,
        "incidents_with_timings": len(incidents),
        "responded": responded,
        "verified": verified,
        "targets": {"mttd": 60, "pipeline": 15, "mttr": 480},
        "segments": out["all"],
        "by_severity": {"1-8": out["severity_1_8"], "9-10": out["severity_9_10"]},
    }


# ============================================================
# GUI: session, overview, agents, verification, live data
# ============================================================

def _profile(user, method=None):
    if not user:
        return None
    row = query("SELECT display_name, email, auth_source FROM dashboard_users WHERE username = %s", (user,), one=True) or {}
    source = row.get("auth_source") or "local"
    role = auth.current_role_of(user)
    enrolled = mfa.enabled(user) if auth.ENABLED and source == "local" else False
    return {"name": user, "display_name": row.get("display_name") or user.capitalize(),
            "role": role, "can_approve": shared_session.is_approver(user) if auth.ENABLED else True,
            "builtin": user in auth.USERS or not auth.ENABLED, "auth_source": source,
            "mfa_enabled": enrolled, "session_method": method,
            "mfa_setup_required": method == "setup"}


@app.get("/api/session")
def session(request: Request):
    s = auth.current_session(request)
    user = s["user"] if s else None
    return {"login_required": auth.ENABLED, "user": user, "profile": _profile(user, s["method"] if s else None),
            "signup": shared_session.signup_mode() if auth.ENABLED and auth.LOCAL_ENABLED else "off",
            "local_login": auth.LOCAL_ENABLED or auth.BREAK_GLASS,
            "break_glass": not auth.LOCAL_ENABLED and auth.BREAK_GLASS,
            "oidc": {"enabled": oidc.configured(), "label": oidc.LABEL} if auth.ENABLED else {"enabled": False},
            "mfa_required_roles": sorted(mfa.required_roles())}


def _start_session(request: Request, response: Response, user: str, method: str, id_token: str = ""):
    token = shared_session.issue(user, method, auth.client_ip(request), auth.user_agent(request),
                                 idp_token_enc=mfa.seal(id_token))
    response.set_cookie(auth.COOKIE, token, httponly=True, samesite="strict", max_age=auth.SESSION_SECONDS,
                        secure=auth.secure_cookie(request), path="/")
    response.delete_cookie(auth.MFA_COOKIE, path="/api/mfa")
    return {"user": user, "profile": _profile(user, method)}


@app.post("/api/login")
def login(body: Login, request: Request, response: Response):
    if not auth.ENABLED:
        raise HTTPException(status_code=409, detail="Sign-in is not set up on this server; the dashboard is open.")
    step, user = auth.login(body.username, body.password, auth.client_ip(request))
    if step == "mfa":
        response.set_cookie(auth.MFA_COOKIE, auth.pending_token(user), httponly=True, samesite="strict",
                            max_age=auth.MFA_PENDING_SECONDS, secure=auth.secure_cookie(request), path="/api/mfa")
        return {"mfa_required": True}
    return _start_session(request, response, user, "setup" if step == "setup" else "pwd")


@app.post("/api/mfa/verify")
def mfa_verify(body: MfaCode, request: Request, response: Response):
    user, nonce = auth.pending_user(request.cookies.get(auth.MFA_COOKIE) or "")
    if not user:
        raise HTTPException(status_code=401, detail="Your sign-in has expired. Enter your password again.")
    auth.check_mfa(user, body.code, body.recovery_code, auth.client_ip(request), action="sign_in_mfa")
    auth.use_pending(nonce)
    return _start_session(request, response, user, "mfa")


@app.get("/api/mfa/status")
def mfa_status(request: Request):
    s = auth.current_session(request)
    return {**mfa.status(s["user"]), "required": shared_session.role(s["user"]) in mfa.required_roles(),
            "available": _profile(s["user"])["auth_source"] == "local"}


def _local_only(user):
    if _profile(user)["auth_source"] != "local":
        raise HTTPException(status_code=409, detail="This account signs in with SSO; MFA is managed by your identity provider.")


@app.post("/api/mfa/enroll")
def mfa_enroll(request: Request):
    user = auth.current_session(request)["user"]
    _local_only(user)
    try:
        data = mfa.begin_enrolment(user)
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))
    auth.audit(user, "mfa_enrolment_started", ip=auth.client_ip(request))
    return data


@app.post("/api/mfa/confirm")
def mfa_confirm(body: MfaCode, request: Request, response: Response):
    s = auth.current_session(request)
    _local_only(s["user"])
    try:
        codes = mfa.confirm_enrolment(s["user"], body.code)
    except ValueError as e:
        auth.audit(s["user"], "mfa_enabled", outcome="failed", detail="wrong first code", ip=auth.client_ip(request))
        raise HTTPException(status_code=400, detail=str(e))
    auth.audit(s["user"], "mfa_enabled", ip=auth.client_ip(request))
    # Other sessions were opened without MFA: end them; this one is upgraded.
    shared_session.revoke_user(s["user"], "mfa_enabled")
    out = _start_session(request, response, s["user"], "mfa")
    return {**out, "recovery_codes": codes}


@app.post("/api/mfa/recovery")
def mfa_new_recovery(body: MfaCode, request: Request):
    user = auth.current_user(request)
    auth.check_mfa(user, body.code, "", auth.client_ip(request), action="mfa_recovery_reset")
    return {"recovery_codes": mfa.regenerate_recovery(user)}


@app.post("/api/mfa/disable")
def mfa_disable(body: MfaDisable, request: Request):
    """Needs the password (local accounts) AND a current code or recovery code."""
    user, ip = auth.current_user(request), auth.client_ip(request)
    _local_only(user)
    if shared_session.role(user) in mfa.required_roles():
        raise HTTPException(status_code=409, detail="Your role must use MFA on this server; it cannot be turned off.")
    expected = auth.USERS.get(user)
    row = None if expected is not None else query("SELECT password_hash FROM dashboard_users WHERE username = %s", (user,), one=True)
    ok = (hmac.compare_digest(body.password.encode(), expected.encode()) if expected is not None
          else bool(row) and shared_session.check_password(body.password, row["password_hash"]))
    if not ok:
        auth.audit(user, "mfa_disabled", outcome="failed", detail="wrong password", ip=ip)
        raise HTTPException(status_code=401, detail="Wrong password.")
    auth.check_mfa(user, body.code, body.recovery_code, ip, action="mfa_disable_check")
    mfa.disable(user)
    auth.audit(user, "mfa_disabled", ip=ip)
    return {"ok": True}


@app.get("/api/auth/oidc/start")
def oidc_start(request: Request, next: str = ""):
    if not (auth.ENABLED and oidc.configured()):
        return RedirectResponse("/#/signin?error=sso_off", status_code=302)
    try:
        url, cookie = oidc.start(auth.STATE_KEY, next)
    except oidc.OIDCError as e:
        auth.audit(None, "sso_sign_in", outcome="failed", detail=e.detail, ip=auth.client_ip(request))
        return RedirectResponse(f"/#/signin?error=sso_{e.code}", status_code=302)
    r = RedirectResponse(url, status_code=302)
    # Lax: the provider sends the browser back with a top-level GET.
    r.set_cookie(oidc.COOKIE, cookie, httponly=True, samesite="lax", max_age=oidc.COOKIE_SECONDS,
                 secure=auth.secure_cookie(request), path="/api/auth/oidc")
    return r


@app.get("/api/auth/oidc/callback")
def oidc_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    ip = auth.client_ip(request)

    def fail(code_, detail=""):
        auth.audit(None, "sso_sign_in", outcome="failed", detail=detail or code_, ip=ip)
        r = RedirectResponse(f"/#/signin?error=sso_{code_}", status_code=302)
        r.delete_cookie(oidc.COOKIE, path="/api/auth/oidc")
        return r

    if not (auth.ENABLED and oidc.configured()):
        return fail("off")
    if error:
        return fail("denied", f"provider returned error {error[:60]}")
    try:
        claims = oidc.finish(auth.STATE_KEY, request.cookies.get(oidc.COOKIE) or "", code, state)
    except oidc.OIDCError as e:
        return fail(e.code, e.detail)
    role = oidc.map_role(claims)
    who = claims.get("preferred_username") or claims["sub"]
    if not role:
        return fail("no_role", f"{who}: no PROTEGO group in claim {oidc.ROLE_CLAIM}")
    try:
        user = auth.sso_account(claims, role, ip)
    except HTTPException as e:
        return fail(str(e.detail), f"{who}: {e.detail}")
    auth.audit(user, "sso_sign_in", detail=f"role {role} mapped from {oidc.ROLE_CLAIM}", ip=ip)
    r = RedirectResponse("/" + (claims["_next"] or "#/dashboard"), status_code=302)
    _start_session(request, r, user, "sso", id_token=claims.get("_id_token") or "")
    r.delete_cookie(oidc.COOKIE, path="/api/auth/oidc")
    return r


@app.post("/api/register", status_code=201)
def register(body: Register, request: Request):
    if not auth.ENABLED:
        raise HTTPException(status_code=409, detail="Sign-up needs sign-in to be set up first (DASHBOARD_ADMIN_PASSWORD).")
    return auth.register(body.username, body.email, body.display_name, body.password, body.note,
                         auth.client_ip(request))


@app.post("/api/logout")
def logout(request: Request, response: Response):
    s = auth.current_session(request) if auth.ENABLED else None
    out = {"ok": True}
    if s:
        hint = ""
        if s["method"] == "sso":
            try:
                hint = mfa.unseal(shared_session.idp_token(s["sid"]))
            except Exception as e:
                print(f"[auth] could not read the SSO token: {type(e).__name__}")
        try:
            shared_session.revoke(s["sid"], "signed_out")
        except Exception as e:
            print(f"[auth] could not revoke session: {type(e).__name__}")
        auth.audit(s["user"], "sign_out", ip=auth.client_ip(request))
        if s["method"] == "sso" and oidc.configured():
            out["logout_url"] = oidc.logout_url(hint)
    response.delete_cookie(auth.COOKIE, path="/")
    response.delete_cookie(auth.MFA_COOKIE, path="/api/mfa")
    return out


@app.get("/api/account/sessions")
def my_sessions(request: Request):
    s = auth.current_session(request)
    rows = shared_session.sessions_of(s["user"])
    for r in rows:
        r["current"] = r["session_id"] == s["sid"]
        r["session_id"] = r["session_id"][:12]  # enough to pick one; the full id stays secret
    return {"sessions": rows}


@app.post("/api/account/sessions/revoke")
def revoke_my_sessions(body: RevokeSessions, request: Request):
    s = auth.current_session(request)
    if body.all_others:
        n = shared_session.revoke_user(s["user"], "revoked_by_user", except_sid=s["sid"])
    elif body.session_id:
        row = query("""SELECT session_id FROM user_sessions WHERE username = %s AND revoked_at IS NULL
                       AND LEFT(session_id, 12) = %s""", (s["user"], body.session_id[:12]), one=True)
        if not row:
            raise HTTPException(status_code=404, detail="No such session.")
        shared_session.revoke(row["session_id"], "revoked_by_user")
        n = 1
    else:
        raise HTTPException(status_code=422, detail="Give session_id or all_others.")
    auth.audit(s["user"], "sessions_revoked", detail=f"{n} session(s)", ip=auth.client_ip(request))
    return {"revoked": n}


# ---------------------------------------------------------------- accounts (admin)
@app.get("/api/users")
def list_users():
    builtin = [{"username": u, "display_name": u.capitalize(), "role": auth.session.BUILTIN_ROLES.get(u, "viewer"),
                "status": "active", "builtin": True, "can_approve": u in shared_session.APPROVERS} for u in auth.USERS]
    rows = query("""SELECT d.username, d.email, d.display_name, d.role, d.status, d.requested_note, d.created_at,
                           d.decided_by, d.decided_at, d.last_login_at, d.auth_source,
                           COALESCE(m.enabled, FALSE) AS mfa_enabled
                    FROM dashboard_users d LEFT JOIN user_mfa m ON m.username = d.username
                    ORDER BY (d.status = 'pending') DESC, d.created_at DESC""")
    mfa_builtin = {r["username"]: r["enabled"] for r in query(
        "SELECT username, enabled FROM user_mfa WHERE username = ANY(%s)", (list(auth.USERS),))}
    for b in builtin:
        b.update(auth_source="builtin", mfa_enabled=bool(mfa_builtin.get(b["username"])))
    for r in rows:
        r.update(builtin=False, can_approve=r["status"] == "active" and r["role"] in ("admin", "analyst"))
    return {"users": builtin + rows, "pending": sum(1 for r in rows if r["status"] == "pending")}


@app.post("/api/users/{username}")
def change_user(username: str, body: AccountChange, request: Request):
    me = auth.current_user(request)
    if username in auth.USERS:
        raise HTTPException(status_code=409, detail="Built-in accounts are managed in .env, not here.")
    row = query("SELECT username, role, status, auth_source FROM dashboard_users WHERE username = %s", (username,), one=True)
    if not row:
        raise HTTPException(status_code=404, detail="No such account.")
    if row["auth_source"] == "oidc" and body.role is not None and body.role != row["role"]:
        raise HTTPException(status_code=409, detail="This account's role comes from the identity provider's groups. Change it there.")
    if body.role is not None and body.role not in shared_session.ROLES:
        raise HTTPException(status_code=422, detail="Role must be admin, analyst or viewer.")
    if body.status is not None and body.status not in ("active", "disabled"):
        raise HTTPException(status_code=422, detail="Status must be active or disabled.")
    if username == me and (body.status == "disabled" or (body.role and body.role != "admin")):
        raise HTTPException(status_code=409, detail="You cannot remove your own administrator access.")
    role, status = body.role or row["role"], body.status or row["status"]
    query("""UPDATE dashboard_users SET role = %s, status = %s, decided_by = %s, decided_at = NOW()
             WHERE username = %s""", (role, status, me, username))
    shared_session.forget(username)
    if role != row["role"] or status != row["status"]:
        # A new role or a disabled account must not keep old sessions.
        shared_session.revoke_user(username, "account_changed")
    auth.audit(me, "account_changed", username,
               detail=f"role {row['role']} -> {role}, status {row['status']} -> {status}", ip=auth.client_ip(request))
    return {"username": username, "role": role, "status": status}


@app.post("/api/users/{username}/mfa_reset")
def reset_user_mfa(username: str, request: Request):
    """Admin recovery for a user who lost their authenticator and codes."""
    me = auth.current_user(request)
    if username == me:
        raise HTTPException(status_code=409, detail="Use Account security to change your own MFA.")
    mfa.disable(username)
    n = shared_session.revoke_user(username, "mfa_reset")
    auth.audit(me, "mfa_reset", username, detail=f"MFA removed; {n} session(s) ended", ip=auth.client_ip(request))
    return {"ok": True, "sessions_revoked": n}


@app.post("/api/users/{username}/sessions_revoke")
def revoke_user_sessions(username: str, request: Request):
    me = auth.current_user(request)
    n = shared_session.revoke_user(username, "revoked_by_admin")
    auth.audit(me, "sessions_revoked", username, detail=f"{n} session(s)", ip=auth.client_ip(request))
    return {"revoked": n}


@app.get("/api/integrations")
def integrations():
    """Latest TheHive diagnosis (published by the Notification Agent) and Slack setup. No secrets."""
    hive = redis_json(thehive_client.STATUS_KEY) or {"status": "unknown" if thehive_client.configured() else "not_configured",
                                                    "configured": thehive_client.configured()}
    return {"thehive": hive, "slack": {"configured": bool(settings.env("SLACK_WEBHOOK_URL"))},
            "backup": redis_json("backup:status") or {"ok": None}}


@app.get("/api/audit")
def audit_log(limit: int = 200, action: str = ""):
    return {"events": query("""SELECT id, actor, action, target, outcome, detail, client_ip, created_at
                               FROM audit_log WHERE (%s = '' OR action = %s)
                               ORDER BY id DESC LIMIT %s""", (action, action, max(1, min(limit, 1000))))}


# ---------------------------------------------------------------- ownership
@app.get("/api/assignees")
def assignees():
    """People who can own an incident: anyone allowed to act on it."""
    rows = [{"username": u, "display_name": u.capitalize()} for u in auth.USERS
            if auth.session.BUILTIN_ROLES.get(u) in ("admin", "analyst")]
    rows += query("""SELECT username, display_name FROM dashboard_users
                     WHERE status = 'active' AND role IN ('admin', 'analyst') ORDER BY display_name""")
    return {"assignees": rows}


@app.post("/api/incidents/{incident_id}/assign")
def assign(incident_id: str, body: Assign, request: Request):
    me = auth.current_user(request)
    if not query("SELECT 1 AS x FROM incidents WHERE incident_id = %s", (incident_id,), one=True):
        raise HTTPException(status_code=404, detail="incident not found")
    who = (body.assignee or "").strip() or None
    if who and who not in {a["username"] for a in assignees()["assignees"]}:
        raise HTTPException(status_code=422, detail="That person cannot own incidents.")
    query("UPDATE incidents SET assigned_to = %s, assigned_at = CASE WHEN %s IS NULL THEN NULL ELSE NOW() END "
          "WHERE incident_id = %s", (who, who, incident_id))
    _audit(incident_id, me, "assigned", f"assigned to {who}" if who else "unassigned")
    auth.audit(me, "incident_assigned", incident_id, detail=who or "unassigned", ip=auth.client_ip(request))
    return {"incident_id": incident_id, "assigned_to": who}


# ---------------------------------------------------------------- metric trends
@app.get("/api/metrics/trend")
def metrics_trend(days: int = 30):
    """Daily MTTD / MTTR / false-alarm rate from the metrics table (written when
    incidents are learned), plus incidents opened and resolved per day."""
    since = datetime.utcnow() - timedelta(days=max(1, min(days, 3650)))
    return {
        "days": query("""
            SELECT date_trunc('day', recorded_at) AS t, COUNT(*) AS measured,
                   AVG(mttd_seconds) AS mttd, AVG(mttr_seconds) FILTER (WHERE mttr_verified) AS mttr,
                   AVG(CASE WHEN false_positive THEN 1.0 ELSE 0.0 END) AS fp_rate
            FROM metrics WHERE recorded_at >= %s GROUP BY 1 ORDER BY 1""", (since,)),
        "volume": query("""
            SELECT d AS t,
                   (SELECT COUNT(*) FROM incidents WHERE date_trunc('day', created_at) = d) AS opened,
                   (SELECT COUNT(*) FROM incidents WHERE date_trunc('day', closed_at) = d) AS resolved
            FROM generate_series(date_trunc('day', %s::timestamp), date_trunc('day', NOW()::timestamp), '1 day') d
            ORDER BY d""", (since,)),
    }


@app.get("/api/overview")
def overview(hours: int = 720):
    return gui.overview(query, redis_client, hours)


@app.get("/api/activity")
def activity(limit: int = 100):
    return {"events": gui.activity(query, limit)}


@app.get("/api/learning")
def learning_activity(hours: int = 720):
    """What the Learning Agent and the ChromaDB knowledge base really did."""
    try:
        memory = orchestrator("GET", "/memory/stats")
    except HTTPException as e:
        memory = {"available": False, "error": str(e.detail)[:200]}
    return gui.learning(query, memory, hours)


@app.get("/api/agents/activity")
def agents_activity(hours: int = 720, limit: int = 80):
    return gui.agents(query, redis_client, get_agent_health()["agents"], hours, limit)


@app.get("/api/verification")
def verification(limit: int = 200):
    return {
        "checks": query("""SELECT e.*, i.rule_description FROM expected_state e
                           LEFT JOIN incidents i ON i.incident_id = e.incident_id
                           ORDER BY e.created_at DESC LIMIT %s""", (max(1, min(limit, 1000)),)),
        "actions": [t for t in gui.task_outcomes(query, redis_client, gui.EPOCH)
                    if t["agent"] in APPROVAL_GATED_AGENTS][:60],
    }


@app.get("/api/alerts/live")
def alerts_live(limit: int = 200):
    return live.snapshot(max(1, min(limit, 500)))


@app.get("/api/system")
def system_health():
    try:
        memory = orchestrator("GET", "/memory/stats")
    except HTTPException as e:
        memory = {"available": False, "error": str(e.detail)[:200]}
    try:
        query("SELECT 1 AS ok")
        postgres = {"state": "ok", "detail": "answering queries"}
    except Exception as e:
        postgres = {"state": "down", "detail": str(e)[:200]}
    return {**platform_status(), "memory": memory, "postgres": postgres,
            "pipeline_stages": live.stage_counts(), "dependencies": live.dependencies()}


@app.get("/api/analyst/queue")
def analyst_queue(request: Request):
    pending, problem = [], None
    try:
        pending = orchestrator("GET", "/api/v1/approvals", request)["approvals"]
        for p in pending:
            p.update({k: v for k, v in orchestrator("GET", f"/api/v1/approvals/{p['approval_id']}", request).items()
                      if k in ("findings", "timeline")})
    except HTTPException as e:
        problem = str(e.detail)
    review = query("""
        SELECT i.incident_id, i.rule_description, i.severity, i.status, i.source_ip, i.hostname,
               i.mitre_technique, i.approval_status, i.created_at
        FROM incidents i
        WHERE NOT COALESCE(i.false_positive, FALSE)
          AND COALESCE(i.approval_status, '') <> 'pending'
          AND NOT EXISTS (SELECT 1 FROM analyst_notes n WHERE n.incident_id = i.incident_id)
          AND (i.severity >= 6 OR i.approval_status = 'timeout')
        ORDER BY i.severity DESC, i.created_at DESC LIMIT 50
    """)
    history = query("""
        SELECT n.*, i.rule_description, i.severity FROM analyst_notes n
        LEFT JOIN incidents i ON i.incident_id = n.incident_id ORDER BY n.created_at DESC LIMIT 50
    """)
    return {"pending": pending, "problem": problem, "review": review, "history": history, **rule_tuning(limit=20)}


# ============================================================
# GUI files
# ============================================================

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=settings.env_int("DASHBOARD_API_PORT", default=8001))
