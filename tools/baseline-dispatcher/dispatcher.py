"""
baseline-dispatcher  (evaluation condition 2, proposal §10.1)

Stands in for the LLM Orchestrator during baseline runs: consumes incidents
from Kafka and dispatches ONE fixed rule-based action per MITRE technique
(rules.py) - no ChromaDB retrieval, no ReAct loop, no LLM, no approval gate.

It serves the same HTTP contract the agents already use, and joins the
compose network under the alias `orchestrator`, so agents need no change:

  GET  /agents/{agent}/tasks                 one pending task per poll
  POST /orchestrator/results                 agent results
  GET  /incidents/{id}/context               incident JSON
  GET  /incidents/{id}/results               results so far (Notification)
  GET  /incidents/{id}/approval_status       always not_required
  POST /memory/check_false_positive          never a known FP (no memory)
  POST /memory/store_incident                accepted, not stored
  GET  /health

Incidents, agent_actions and closure are written to Postgres exactly like
the real orchestrator does, so the Learning agent computes MTTD/MTTR for
both conditions the same way.

Only one of orchestrator / baseline-dispatcher runs at a time; see
tools/evaluation/mode_control.py.
"""

import json
import os
import sys
import threading
import uuid
from datetime import datetime, timezone

import psycopg2
import uvicorn
from fastapi import FastAPI, HTTPException
from kafka import KafkaConsumer

from rules import resolve_action

sys.stdout.reconfigure(line_buffering=True)

KAFKA_BROKER = (os.environ.get("KAFKA_BOOTSTRAP_SERVERS") or os.environ.get("KAFKA_BROKER")
                or "kafka:29092")
INCIDENTS_TOPIC = os.environ.get("INCIDENTS_TOPIC", "incidents")
HTTP_PORT = int(os.environ.get("BASELINE_DISPATCHER_PORT", "8000"))
PG_DSN = os.environ.get("POSTGRES_DSN") or (
    f"host={os.environ.get('POSTGRES_HOST', 'postgres')} port={os.environ.get('POSTGRES_PORT', '5432')} "
    f"dbname={os.environ.get('POSTGRES_DB', 'soar_db')} user={os.environ.get('POSTGRES_USER', 'soar_user')} "
    f"password={os.environ.get('POSTGRES_PASSWORD', '')}"
)

_lock = threading.Lock()
_pending = {}          # {agent: [task, ...]}
_tasks = {}            # {task_id: task}
_results = {}          # {task_id: result}
_incidents = {}        # {incident_id: incident}
_remaining = {}        # {incident_id: outstanding task count}


def pg_execute(sql: str, params: tuple):
    try:
        conn = psycopg2.connect(PG_DSN)
        with conn, conn.cursor() as cur:
            cur.execute(sql, params)
        conn.close()
    except Exception as e:
        print(f"[BASELINE] postgres error: {e}")


def dispatch(incident: dict, detected_at: datetime):
    incident.setdefault("incident_id", f"INC-{uuid.uuid4().hex[:8].upper()}")
    incident_id = incident["incident_id"]
    technique = incident.get("mitre_technique") or incident.get("technique")
    rule = resolve_action(technique)

    pg_execute("""
        INSERT INTO incidents (incident_id, source_ip, destination_ip, mitre_technique, mitre_tactic,
            severity, asset_criticality, hostname, username, event_source, status, raw_event,
            detected_at, rule_id, rule_description)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'dispatched', %s::jsonb, %s, %s, %s)
        ON CONFLICT (incident_id) DO NOTHING
    """, (incident_id, incident.get("source_ip"), incident.get("destination_ip"), technique,
          incident.get("mitre_tactic"), incident.get("composite_severity") or incident.get("severity"),
          incident.get("asset_criticality"), incident.get("hostname"), incident.get("username"),
          incident.get("event_source"), json.dumps(incident, default=str), detected_at,
          str(incident.get("rule_id")) if incident.get("rule_id") is not None else None,
          incident.get("rule_description")))

    task = {
        "task_id": str(uuid.uuid4()),
        "incident_id": incident_id,
        "agent": rule["agent"],
        "action": rule["action"],
        "depends_on": [],
        "mode": "baseline",
        "severity": rule["severity_default"],
        "approval_required": False,
        "incident_context": incident,
    }
    with _lock:
        _incidents[incident_id] = incident
        _tasks[task["task_id"]] = task
        _pending.setdefault(rule["agent"], []).append(task)
        _remaining[incident_id] = _remaining.get(incident_id, 0) + 1

    pg_execute("""
        INSERT INTO baseline_dispatch_log (incident_id, technique, agent, action, dispatched_at)
        VALUES (%s, %s, %s, %s, NOW())
    """, (incident_id, technique, rule["agent"], rule["action"]))
    print(f"[BASELINE] {incident_id} technique={technique} -> {rule['agent']}:{rule['action']}")


app = FastAPI(title="PROTEGO baseline dispatcher")


@app.get("/health")
def health():
    return {"status": "running", "mode": "baseline"}


@app.get("/agents/{agent_name}/tasks")
def get_tasks(agent_name: str):
    with _lock:
        queue = _pending.get(agent_name, [])
        task = queue.pop(0) if queue else None
    return {"agent": agent_name, "tasks": [task] if task else []}


@app.post("/orchestrator/results")
def post_result(result: dict):
    task_id = result.get("task_id")
    with _lock:
        _results[task_id] = result
        task = _tasks.get(task_id) or {}
        incident_id = task.get("incident_id") or result.get("incident_id")
        close = False
        if incident_id in _remaining:
            _remaining[incident_id] -= 1
            if _remaining[incident_id] <= 0:
                del _remaining[incident_id]
                close = True

    if incident_id:
        pg_execute("""
            INSERT INTO agent_actions (incident_id, task_id, agent_name, action, success, output,
                                       error_message, executed_at)
            VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s, NOW())
        """, (incident_id, task_id, result.get("agent_name"), task.get("action"),
              bool(result.get("success")), json.dumps(result.get("output") or {}, default=str),
              result.get("error_message")))
    if close:
        pg_execute("UPDATE incidents SET status = 'closed', closed_at = NOW() "
                   "WHERE incident_id = %s AND status IN ('open', 'dispatched')", (incident_id,))
        print(f"[BASELINE] {incident_id} closed")
    return {"message": "Result received", "task_id": task_id, "incident_id": incident_id,
            "status": "completed" if result.get("success") else "failed"}


@app.get("/incidents/{incident_id}/context")
def context(incident_id: str):
    with _lock:
        incident = _incidents.get(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@app.get("/incidents/{incident_id}/results")
def results(incident_id: str):
    with _lock:
        return {tid: r for tid, r in _results.items()
                if _tasks.get(tid, {}).get("incident_id") == incident_id}


@app.get("/incidents/{incident_id}/approval_status")
def approval_status(incident_id: str):
    return {"incident_id": incident_id, "approval_required": False,
            "status": "not_required", "approved": True}


@app.post("/memory/check_false_positive")
def check_fp(body: dict):
    return {"is_false_positive_pattern": False, "similarity": 0.0, "baseline": True}


@app.post("/memory/store_incident")
def store_incident(body: dict):
    return {"success": True, "baseline": True, "stored": False}


def main_loop():
    consumer = KafkaConsumer(
        INCIDENTS_TOPIC,
        bootstrap_servers=KAFKA_BROKER,
        value_deserializer=lambda v: json.loads(v.decode("utf-8")),
        auto_offset_reset="latest",
        enable_auto_commit=True,
        group_id="baseline-dispatcher-group",
    )
    print(f"[BASELINE] listening on {INCIDENTS_TOPIC} @ {KAFKA_BROKER}")
    for message in consumer:
        try:
            detected = (datetime.fromtimestamp(message.timestamp / 1000, tz=timezone.utc).replace(tzinfo=None)
                        if message.timestamp else datetime.utcnow())
            dispatch(dict(message.value), detected)
        except Exception as e:
            print(f"[BASELINE] error dispatching incident: {e}")


if __name__ == "__main__":
    threading.Thread(target=lambda: uvicorn.run(app, host="0.0.0.0", port=HTTP_PORT), daemon=True).start()
    main_loop()
