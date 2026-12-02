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
  approve / reject .......... GET  /api/approvals/pending
                              POST /api/incidents/{id}/approve | reject
  false positive ............ POST /api/incidents/{id}/false_positive
  healing log ............... GET  /api/healing/events
  MTTD / MTTR / FPR ......... GET  /api/metrics/summary, /api/metrics/mttd_mttr
  platform status ........... GET  /api/status
"""

import json
import sys
from datetime import datetime, timedelta
from typing import Optional

import psycopg2
import psycopg2.extras
import redis
import requests
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

sys.path.insert(0, "/app")

from shared import settings
from shared.constants import ALL_AGENTS, REDIS_AGENT_HEARTBEAT

ORCHESTRATOR_URL = settings.ORCHESTRATOR_URL
CORS_ORIGINS = [o.strip() for o in settings.env("DASHBOARD_CORS_ORIGINS", default="*").split(",") if o.strip()]

app = FastAPI(title="PROTEGO Dashboard API", version="1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_methods=["*"],
    allow_headers=["*"],
)

redis_client = redis.Redis(
    host=settings.REDIS_HOST, port=settings.REDIS_PORT, decode_responses=True,
    socket_connect_timeout=5, socket_timeout=5, retry_on_timeout=True,
)


class AnalystDecision(BaseModel):
    analyst: str = "analyst"
    comment: str = ""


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


def orchestrator(method: str, path: str, **kwargs):
    try:
        r = requests.request(method, f"{ORCHESTRATOR_URL}{path}", timeout=15, **kwargs)
    except requests.exceptions.RequestException as e:
        raise HTTPException(status_code=503, detail=f"orchestrator unreachable: {e}")
    if r.status_code >= 400:
        raise HTTPException(status_code=r.status_code, detail=r.text)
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

@app.get("/api/incidents")
def list_incidents(status: Optional[str] = None, min_severity: int = 0,
                   limit: int = 50, offset: int = 0):
    where, params = ["COALESCE(i.severity, 0) >= %s"], [min_severity]
    if status:
        where.append("i.status = %s")
        params.append(status)
    rows = query(f"""
        SELECT i.incident_id, i.source_ip, i.destination_ip, i.hostname, i.username,
               i.mitre_technique, i.mitre_tactic, i.severity, i.asset_criticality,
               i.rule_id, i.rule_description, i.event_source, i.status, i.false_positive,
               i.approval_required, i.approval_status, i.created_at, i.detected_at,
               i.closed_at, i.learned_at, m.mttd_seconds, m.mttr_seconds
        FROM incidents i
        LEFT JOIN metrics m ON m.incident_id = i.incident_id
        WHERE {' AND '.join(where)}
        ORDER BY i.created_at DESC
        LIMIT %s OFFSET %s
    """, (*params, min(limit, 500), offset))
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
        "approval": redis_json(f"approval:{incident_id}"),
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

@app.get("/api/approvals/pending")
def pending_approvals():
    return orchestrator("GET", "/approvals/pending")


@app.post("/api/incidents/{incident_id}/approve")
def approve(incident_id: str, decision: Optional[AnalystDecision] = None):
    return orchestrator("POST", f"/incidents/{incident_id}/approve",
                        json=(decision or AnalystDecision()).model_dump())


@app.post("/api/incidents/{incident_id}/reject")
def reject(incident_id: str, decision: Optional[AnalystDecision] = None):
    return orchestrator("POST", f"/incidents/{incident_id}/reject",
                        json=(decision or AnalystDecision()).model_dump())


@app.post("/api/incidents/{incident_id}/false_positive")
def mark_false_positive(incident_id: str, body: Optional[FalsePositive] = None):
    body = body or FalsePositive()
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
        "reason": body.reason or f"marked by {body.analyst}",
    })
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
        SELECT m.incident_id, m.recorded_at, m.mttd_seconds, m.mttr_seconds,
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
        "avg_mttr_seconds": _avg([d["mttr_seconds"] for d in data]) or 0,
    }


@app.get("/api/metrics/summary")
def metrics_summary(days: int = 7):
    since = datetime.utcnow() - timedelta(days=days)
    m = query("""
        SELECT COUNT(*) AS incidents_measured,
               AVG(mttd_seconds) AS avg_mttd_seconds,
               AVG(mttr_seconds) AS avg_mttr_seconds,
               PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY mttr_seconds) AS median_mttr_seconds,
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
        "false_positive_rate": round(fps / measured, 4) if measured else None,
        "healing": healing,
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=settings.env_int("DASHBOARD_API_PORT", default=8001))
