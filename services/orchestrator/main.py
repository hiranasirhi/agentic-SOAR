# ============================================
# orchestrator/main.py
# PROTEGO Orchestrator Service
# ============================================

import asyncio
import json
import os
import sys
import threading
import time
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import redis
import psycopg2
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel
from kafka import KafkaConsumer
from pydantic import ValidationError

from orchestrator import memory, workflow
from orchestrator.longpoll import Notifier
from orchestrator.react_engine import run_react_loop, resume_checkpoint
from orchestrator.memory import (
    store_incident,
    store_false_positive,
    check_false_positive,
    get_memory_stats,
)
from shared import plan_policy, untrusted
from shared.constants import (
    AGENT_TRIAGE,
    AGENT_INVESTIGATION,
    AGENT_RESPONSE,
    AGENT_CONTAINMENT,
    AGENT_NOTIFICATION,
    APPROVAL_GATED_AGENTS,
    TOPIC_INCIDENTS,
)
from shared.models import TaskPlan, AgentResult
from shared import approvals, settings, timing
from shared.notifications import emit
from shared.redact import redact


class ResumeCheckpointRequest(BaseModel):
    incident_id: str


# ============================================
# LOAD ENVIRONMENT
# ============================================

load_dotenv()

# Verbose per-action dispatch logging (was unconditional before; it
# floods the log because get_agent_tasks() runs on every single agent
# poll for every action in every stored plan). Off by default -
# set ORCHESTRATOR_DEBUG_DISPATCH=1 to re-enable while debugging.
DEBUG_DISPATCH = os.getenv("ORCHESTRATOR_DEBUG_DISPATCH", "0") == "1"

# How many Kafka incidents can be processed concurrently. Processing
# used to run inline in the consumer's for-loop, so one incident that
# was slow (or, pre-fix, hung) stalled ingestion of every message
# behind it. Now each message is handed off to a worker pool instead.
# 12: incidents that need the LLM queue on react_engine.llm_slots (one GPU
# call at a time), so policy/fast-path incidents need free workers to avoid
# waiting behind them (head-of-line blocking measured with 4 workers).
INCIDENT_WORKER_COUNT = int(os.getenv("ORCHESTRATOR_INCIDENT_WORKERS", "12"))

# ============================================
# FASTAPI APPLICATION
# ============================================

app = FastAPI(
    title="PROTEGO Orchestrator",
    description="Autonomous Security Incident Response Orchestrator",
    version="1.0.0",
)
app.include_router(workflow.router)

@app.post("/checkpoints/resume")
def resume_checkpoint_endpoint(request: ResumeCheckpointRequest):
    """
    Called by the Module 3 Watchdog after the orchestrator
    has restarted.
    """

    incident_id = request.incident_id

    try:
        print(
            f"[CHECKPOINT RESUME] "
            f"Watchdog requested resume for {incident_id}"
        )

        return _resume_incident(incident_id)

    except ValueError as e:
        raise HTTPException(
            status_code=404,
            detail=str(e),
        )

    except Exception as e:
        print(
            f"[CHECKPOINT RESUME] Error for {incident_id}: {e}"
        )

        raise HTTPException(
            status_code=500,
            detail=str(e),
        )

@app.post("/incidents/{incident_id}/resume")
def resume_incident(incident_id: str):
    """
    Resume an interrupted incident from its LangGraph checkpoint.
    """

    try:
        print(
            f"[LANGGRAPH RESUME] "
            f"Resume requested for {incident_id}"
        )

        return _resume_incident(incident_id)

    except ValueError as e:
        raise HTTPException(
            status_code=404,
            detail=str(e),
        )

    except Exception as e:
        print(
            f"[LANGGRAPH RESUME] "
            f"Error for {incident_id}: {e}"
        )

        raise HTTPException(
            status_code=500,
            detail=str(e),
        )

# ============================================
# REDIS CONNECTION
# ============================================

redis_client = redis.Redis(
    host=settings.REDIS_HOST,
    port=settings.REDIS_PORT,
    decode_responses=True,

    # Connection timeout:
    # how long Python waits to establish the Redis connection.
    socket_connect_timeout=5,

    # Read timeout:
    # how long Python waits for Redis to answer a command.
    socket_timeout=10,

    # Automatically retry a failed connection when appropriate.
    retry_on_timeout=True,

    # Keep TCP connections alive.
    health_check_interval=30,
)
try:
    redis_client.ping()
    print(
        f"[REDIS] Connected to "
        f"{settings.REDIS_HOST}:{settings.REDIS_PORT}"
    )
except Exception as e:
    print(f"[REDIS] WARNING: Redis connection failed: {e}")
    
# ============================================
# POSTGRESQL CONNECTION
# ============================================

POSTGRES_HOST = settings.POSTGRES_HOST
POSTGRES_PORT = settings.POSTGRES_PORT
POSTGRES_DB = settings.POSTGRES_DB
POSTGRES_USER = settings.POSTGRES_USER
POSTGRES_PASSWORD = settings.POSTGRES_PASSWORD

def _get_postgres_connection():
    """
    Create a PostgreSQL connection.

    PostgreSQL is the durable incident record.
    Failure here must never block Redis/task dispatch.
    """

    try:
        return psycopg2.connect(
            host=POSTGRES_HOST,
            port=POSTGRES_PORT,
            dbname=POSTGRES_DB,
            user=POSTGRES_USER,
            password=POSTGRES_PASSWORD,
            connect_timeout=5,
        )

    except Exception as e:
        print(
            f"[POSTGRES] Connection failed: {e}"
        )
        return None


def _insert_incident_into_postgres(
    incident: dict,
    detected_at=None,
):
    """
    Insert the incident into the durable PostgreSQL
    incidents table.

    Redis remains the operational source of truth.
    PostgreSQL failure must never stop dispatch.
    """

    connection = None

    try:

        connection = _get_postgres_connection()

        if connection is None:
            return False

        raw_event = dict(incident)

        # Internal Kafka metadata should not become
        # part of the original event.
        raw_event.pop(
            "_kafka_detected_at",
            None
        )

        source_ip = incident.get(
            "source_ip",
            incident.get("src_ip")
        )

        destination_ip = incident.get(
            "destination_ip",
            incident.get("dst_ip")
        )

        mitre_technique = incident.get(
            "mitre_technique",
            incident.get(
                "mitre_id",
                incident.get("technique_id")
            )
        )

        mitre_tactic = incident.get(
            "mitre_tactic"
        )

        severity = incident.get(
            "composite_severity",
            incident.get("severity")
        )

        asset_criticality = incident.get(
            "asset_criticality"
        )

        hostname = incident.get(
            "hostname"
        )

        username = incident.get(
            "username"
        )

        event_source = incident.get(
            "event_source",
            incident.get("source")
        )

        connection.autocommit = False

        cursor = connection.cursor()

        cursor.execute(
            """
            INSERT INTO incidents (
                incident_id,
                source_ip,
                destination_ip,
                mitre_technique,
                mitre_tactic,
                severity,
                asset_criticality,
                hostname,
                username,
                event_source,
                status,
                false_positive,
                raw_event,
                detected_at,
                rule_id,
                rule_description
            )
            VALUES (
                %s,
                %s,
                %s,
                %s,
                %s,
                %s,
                %s,
                %s,
                %s,
                %s,
                'open',
                FALSE,
                %s::jsonb,
                %s,
                %s,
                %s
            )
            ON CONFLICT (incident_id)
            DO NOTHING
            """,
            (
                incident["incident_id"],
                source_ip,
                destination_ip,
                mitre_technique,
                mitre_tactic,
                severity,
                asset_criticality,
                hostname,
                username,
                event_source,
                json.dumps(
                    raw_event,
                    default=str
                ),
                detected_at or datetime.now(),
                str(incident.get("rule_id")) if incident.get("rule_id") is not None else None,
                incident.get("rule_description"),
            )
        )

        connection.commit()

        cursor.close()

        print(
            f"[POSTGRES] Incident inserted: "
            f"{incident['incident_id']}"
        )

        return True

    except Exception as e:

        print(
            f"[POSTGRES] Incident insert failed "
            f"for {incident.get('incident_id')}: {e}"
        )

        if connection:
            try:
                connection.rollback()
            except Exception:
                pass

        return False

    finally:

        if connection:
            try:
                connection.close()
            except Exception:
                pass


def _update_incident_status(
    incident_id: str,
    status: str,
):
    """
    Update durable PostgreSQL incident state.

    PostgreSQL failure must never block
    Redis/task dispatch.
    """

    connection = None

    try:

        connection = _get_postgres_connection()

        if connection is None:
            return False

        cursor = connection.cursor()

        if status == "closed":

            cursor.execute(
                """
                UPDATE incidents
                SET
                    status = 'closed',
                    closed_at = NOW()
                WHERE incident_id = %s
                  AND status IN ('open', 'dispatched')
                """,
                (incident_id,)
            )

        else:

            cursor.execute(
                """
                UPDATE incidents
                SET status = %s
                WHERE incident_id = %s
                  AND status = 'open'
                """,
                (
                    status,
                    incident_id
                )
            )

        connection.commit()

        print(
            f"[POSTGRES] Incident {incident_id} "
            f"status -> {status}"
        )

        cursor.close()

        return True

    except Exception as e:

        print(
            f"[POSTGRES] Status update failed "
            f"for {incident_id}: {e}"
        )

        if connection:
            try:
                connection.rollback()
            except Exception:
                pass

        return False

    finally:

        if connection:
            try:
                connection.close()
            except Exception:
                pass

# ============================================
# KAFKA CONSUMER (created lazily, with retry)
# ============================================

KAFKA_RETRY_MIN_SECONDS = int(os.getenv("KAFKA_RETRY_MIN_SECONDS", "2"))
KAFKA_RETRY_MAX_SECONDS = int(os.getenv("KAFKA_RETRY_MAX_SECONDS", "30"))

# Reported by /health. Kafka being down must never make the orchestrator "unhealthy".
kafka_state = {
    "connected": False,
    "last_error": None,
    "last_message_at": None,
    "reconnect_attempts": 0,
}


def _create_consumer() -> KafkaConsumer:
    return KafkaConsumer(
        os.getenv("KAFKA_TOPIC", TOPIC_INCIDENTS),
        bootstrap_servers=settings.KAFKA_BOOTSTRAP_SERVERS,
        value_deserializer=lambda m: json.loads(m.decode("utf-8")),
        auto_offset_reset="latest",
        enable_auto_commit=True,
        group_id="protego-orchestrator",
    )
    
# ============================================
# INCIDENT WORKER POOL
# ============================================

incident_executor = ThreadPoolExecutor(
    max_workers=INCIDENT_WORKER_COUNT,
    thread_name_prefix="incident-worker",
)

# ============================================
# KAFKA LISTENER
# ============================================

def _process_incident_in_thread(incident: dict):
    """
    Runs in a worker thread from incident_executor. Each thread gets
    its own asyncio event loop via asyncio.run(), so incidents can be
    processed concurrently instead of one at a time on the consumer
    thread. A hang or long LLM call in run_react_loop() (see
    react_engine.py's LLM_TIMEOUT_SECONDS) now only ties up one worker
    slot instead of blocking Kafka message consumption entirely.
    """
    incident_id = incident.get("incident_id", "UNKNOWN")
    try:
        asyncio.run(process_incident_logic(incident))
        print(f"Incident processing finished: {incident_id}")
    except Exception:
        print(f"\nERROR processing incident {incident_id}")
        traceback.print_exc()


def kafka_listener():
    """
    Supervisor loop: connect, consume, and on ANY Kafka failure back off
    and reconnect. The thread never exits, and nothing here can take down
    the API, Redis dispatch or in-flight task plans.
    """
    backoff = KAFKA_RETRY_MIN_SECONDS

    while True:
        consumer = None
        try:
            print("===================================")
            print("Connecting to Kafka topic: incidents")
            print("Kafka Broker:", settings.KAFKA_BOOTSTRAP_SERVERS)
            print(f"Incident worker pool size: {INCIDENT_WORKER_COUNT}")
            print("===================================")

            consumer = _create_consumer()

            kafka_state["connected"] = True
            kafka_state["last_error"] = None
            backoff = KAFKA_RETRY_MIN_SECONDS
            print("[KAFKA] Connected - listening for incidents")

            for msg in consumer:
                try:
                    incident = dict(msg.value)

                    # Kafka message timestamp = detection/publication time.
                    if msg.timestamp is not None:
                        incident["_kafka_detected_at"] = datetime.fromtimestamp(
                            msg.timestamp / 1000
                        )

                    kafka_state["last_message_at"] = datetime.now().isoformat()

                    print("\n" + "=" * 60)
                    print("NEW INCIDENT RECEIVED FROM KAFKA")
                    print("=" * 60)
                    print(json.dumps(incident, indent=2, default=str))

                    incident_executor.submit(
                        _process_incident_in_thread, incident
                    )

                except Exception:
                    print("\nERROR reading Kafka incident")
                    traceback.print_exc()

            print("[KAFKA] Consumer stream ended - reconnecting")

        except Exception as e:
            print(f"[KAFKA] Connection problem: {type(e).__name__}: {e}")
            kafka_state["last_error"] = f"{type(e).__name__}: {e}"

        finally:
            kafka_state["connected"] = False
            if consumer is not None:
                try:
                    consumer.close()
                except Exception:
                    pass

        kafka_state["reconnect_attempts"] += 1
        print(
            f"[KAFKA] Retrying in {backoff}s "
            f"(attempt {kafka_state['reconnect_attempts']})"
        )
        time.sleep(backoff)
        backoff = min(backoff * 2, KAFKA_RETRY_MAX_SECONDS)
        

# ============================================
# STARTUP
# ============================================

def stale_task_recovery_loop():
    RECOVERY_INTERVAL = int(
        os.getenv(
            "ORCHESTRATOR_RECOVERY_INTERVAL",
            "30"
        )
    )

    while True:
        try:
            _recover_stale_tasks()
            workflow.sweep()
        except Exception as e:
            print(
                f"[RECOVERY] loop error: {e}"
            )

        time.sleep(RECOVERY_INTERVAL)

def inflight_recovery_on_startup():
    """
    Platform-level self-healing: an incident whose in-flight marker is still
    set when the orchestrator (re)starts was interrupted mid-reasoning.
    Resume it from its LangGraph Redis checkpoint (or replan).
    """
    time.sleep(int(os.getenv("ORCHESTRATOR_RESUME_DELAY_SECONDS", "10")))
    for key in list(redis_client.scan_iter("orchestrator:inflight:*")):
        incident_id = key.split(":", 2)[2]
        try:
            result = _resume_incident(incident_id)
            print(f"[RECOVERY] Startup resume {incident_id}: {result.get('status')}")
        except Exception as e:
            print(f"[RECOVERY] Startup resume failed for {incident_id}: {e}")


@app.on_event("startup")
def startup():
    workflow.install(sys.modules[__name__])
    threading.Thread(target=kafka_listener, daemon=True).start()
    threading.Thread(target=stale_task_recovery_loop, daemon=True).start()
    # Load the embedding model / open ChromaDB off the request path
    threading.Thread(target=memory.warmup, daemon=True).start()
    # Load the LLM into GPU memory before the first incident needs it
    from orchestrator import react_engine as _re
    threading.Thread(target=_re.warmup, daemon=True).start()
    threading.Thread(target=inflight_recovery_on_startup, daemon=True).start()


# ============================================
# HEALTH CHECK
# ============================================

@app.get("/internal/backup/chroma", include_in_schema=False)
def backup_chroma(request: Request):
    """Consistent NDJSON export of ChromaDB for the backup service. Needs the
    shared BACKUP_TOKEN; disabled (404) when no token is configured."""
    import hmac as _hmac
    from fastapi.responses import StreamingResponse
    from orchestrator import chroma_backup
    token = os.getenv("BACKUP_TOKEN", "")
    if not token:
        raise HTTPException(status_code=404, detail="Not found")
    if not _hmac.compare_digest(request.headers.get("x-backup-token", ""), token):
        raise HTTPException(status_code=403, detail="Forbidden")
    try:
        lines = list(chroma_backup.export_lines())   # snapshot taken under the write lock
    except RuntimeError as e:
        raise HTTPException(status_code=503, detail=str(e))
    return StreamingResponse(iter(lines), media_type="application/x-ndjson")


@app.get("/health")
def health_check():
    try:
        redis_client.ping()
        redis_status = "connected"
    except Exception:
        redis_status = "disconnected"

    return {
        "status": "running",
        "service": "PROTEGO Orchestrator",
        "redis": redis_status,
        "kafka": kafka_state,
        "pending_approvals": redis_client.scard("approvals:pending") if redis_status == "connected" else None,
        "active_plans": redis_client.scard("active_taskplans") if redis_status == "connected" else None,
        "timestamp": datetime.now().isoformat(),
    }


# ============================================
# INCIDENT PROCESSING
# ============================================

def _cleanup_old_tasks_for_incident(incident_id: str):
    """
    Remove stale task metadata belonging to previous
    processing attempts for the same incident.
    """
    for key in redis_client.scan_iter("task_to_incident:*"):
        mapped_incident = redis_client.get(key)

        if mapped_incident == incident_id:
            task_id = key.split(":", 1)[1]

            redis_client.delete(f"task_status:{task_id}")
            redis_client.delete(f"task_to_incident:{task_id}")
            redis_client.delete(f"task_created_at:{task_id}")

            print(
                f"[TASK CLEANUP] Removed old task "
                f"{task_id} for incident {incident_id}"
            )
            
async def process_incident_logic(incident: dict):
    """
    Main entry point.

        Detection Engine -> incidents topic -> here
              |
        dedup lock -> in-flight marker -> Redis incident:{id} + Postgres row
              |
        LangGraph (ChromaDB memory + Ollama ReAct)  [checkpointed in Redis]
              |
        TaskPlan -> safety nets -> task registration -> agents poll
    """
    t_process_start = time.monotonic()

    if "incident_id" not in incident:
        incident["incident_id"] = f"INC-{uuid.uuid4().hex[:8].upper()}"
    incident_id = incident["incident_id"]

    # -----------------------------------------
    # Dedup FIRST: a duplicate delivery must not touch the in-flight
    # marker (it used to set it and then return, leaving a marker that
    # nothing ever cleared, so the watchdog reprocessed it forever).
    # -----------------------------------------
    lock_key = f"incident_processing:{incident_id}"
    if not redis_client.set(lock_key, "1", nx=True, ex=300):
        print(f"[DEDUP] Incident {incident_id} is already being processed. Skipping duplicate.")
        return {"message": "duplicate - already processing", "incident_id": incident_id}

    if redis_client.exists(f"taskplan:{incident_id}") or redis_client.exists(f"taskplan_archive:{incident_id}"):
        print(f"[DEDUP] Incident {incident_id} already has a task plan. Skipping.")
        redis_client.delete(lock_key)
        return {"message": "duplicate - already planned", "incident_id": incident_id}

    # Watchdog / startup recovery: incident is in-flight until a plan is stored
    redis_client.set(f"orchestrator:inflight:{incident_id}", datetime.now().isoformat())

    print("\n" + "=" * 50)
    print(f"New Incident: {incident_id}")
    print(f"Type: {incident.get('rule_description', 'Unknown')}")
    print(f"Severity: {incident.get('composite_severity', incident.get('severity', 'Unknown'))}")
    print(f"Source IP: {incident.get('source_ip', 'Unknown')}")
    print("=" * 50)

    detected_at = incident.pop("_kafka_detected_at", None)
    if detected_at is None and incident.get("detected_at"):
        detected_at = incident.get("detected_at")
    incident["detected_at"] = (
        detected_at.isoformat() if isinstance(detected_at, datetime)
        else detected_at or datetime.now().isoformat()
    )

    redis_client.setex(f"incident:{incident_id}", 86400, json.dumps(incident, default=str))
    _insert_incident_into_postgres(incident, detected_at=incident["detected_at"])

    # Stage timings: what the pipeline stamped on the way in, then ours.
    received_at = time.time()
    pipeline_ts = incident.get("pipeline_ts") if isinstance(incident.get("pipeline_ts"), dict) else {}
    threading.Thread(target=timing.record_many, args=(incident_id, pipeline_ts), daemon=True).start()
    timing.record_async(incident_id, "orchestrator_received", received_at)
    timing.record_async(incident_id, "plan_started")

    try:
        try:
            print("Running LangGraph planning (prepare -> policy | LLM ReAct -> validate)...")
            raw_plan = dict(run_react_loop(incident))
            planner = raw_plan.pop("_planner", None) or "langgraph"
            task_plan = TaskPlan(**raw_plan).dict()
            print(f"Planning completed (planner={planner})")
        except Exception as e:
            print(f"ReAct failed: {e}")
            traceback.print_exc()
            print("Using fallback rule-based plan")
            task_plan = create_initial_task_plan(incident)
            planner = "fallback"

        task_plan = _finalize_and_dispatch(incident, task_plan, planner=planner)
        timing.record_async(incident_id, "plan_ready", detail={
            "planner": planner, "ms": round((time.monotonic() - t_process_start) * 1000),
            "agents": [a.get("agent") for a in task_plan.get("actions", [])]})
    finally:
        redis_client.delete(lock_key)

    print(f"[TIMING] incident={incident_id} end_to_end="
          f"{(time.monotonic() - t_process_start) * 1000:.0f}ms")

    return {
        "message": "Incident processed successfully",
        "incident_id": incident_id,
        "task_plan": task_plan,
    }


def _finalize_and_dispatch(incident: dict, task_plan: dict, planner: str = "langgraph") -> dict:
    """
    Shared by fresh processing and checkpoint resume: apply the Python
    safety nets, give every task a unique id, register the tasks, store the
    plan, open the approval gate if needed, and clear the in-flight marker.
    """
    incident_id = incident["incident_id"]
    task_plan["incident_id"] = incident_id

    # Nothing in an LLM plan is trusted: drop unknown agents, bound every
    # string, never lower severity or remove required approval (plan_policy).
    injection_flags = untrusted.scan(incident)
    if injection_flags:
        print(f"[SECURITY] incident={incident_id} possible prompt injection: "
              f"{sorted({f['category'] for f in injection_flags})}")
        redis_client.setex(f"incident:{incident_id}:injection_flags", 86400 * 7,
                           json.dumps(injection_flags[:50]))
    task_plan, policy_notes = plan_policy.enforce(task_plan, incident, injection_flags)
    for note in policy_notes:
        print(f"[POLICY] incident={incident_id} {note}")

    # The LLM sometimes omits mandatory agents; Python guarantees them.
    task_plan = _ensure_investigation_task(task_plan, incident)
    task_plan = _ensure_required_agent_tasks(task_plan, incident)
    # Re-check after the safety net added response/containment tasks.
    if plan_policy.approval_reasons(incident, task_plan):
        task_plan["approval_required"] = True

    # Unique task ids: LLM / fast-path / fallback plans reuse ids such as
    # "fastpath-1", and Redis task keys are keyed only by task id.
    id_remap = {}
    for action in task_plan.get("actions", []):
        new_id = str(uuid.uuid4())
        id_remap[action.get("task_id")] = new_id
        action["task_id"] = new_id
    for action in task_plan.get("actions", []):
        action["depends_on"] = [id_remap.get(d, d) for d in action.get("depends_on", []) or []]

    print("\n" + "=" * 70)
    print(f"FINAL TASK PLAN  incident={incident_id} severity={task_plan.get('severity')} "
          f"approval_required={task_plan.get('approval_required')} planner={planner}")
    for i, a in enumerate(task_plan.get("actions", []), start=1):
        print(f"  [{i}] {a['agent']:<13} {a.get('action')}  task={a['task_id']} "
              f"depends_on={a.get('depends_on', [])}")
    print("=" * 70)

    for action in task_plan.get("actions", []):
        task_id = action["task_id"]
        redis_client.setex(f"task_created_at:{task_id}", 86400, time.time())
        redis_client.setex(f"task_to_incident:{task_id}", 86400, incident_id)
        redis_client.setex(f"task_status:{task_id}", 86400, "pending")

    redis_client.setex(f"taskplan:{incident_id}", 86400, json.dumps(task_plan, default=str))
    redis_client.sadd("active_taskplans", incident_id)

    if task_plan.get("approval_required"):
        # The request itself opens after triage and investigation
        # (workflow.advance). Until then the dispatcher holds the tasks.
        _pg_execute("UPDATE incidents SET approval_required = TRUE WHERE incident_id = %s", (incident_id,))

    _update_incident_status(incident_id, "dispatched")
    _record_decision_log(incident, task_plan, planner)

    redis_client.delete(f"orchestrator:inflight:{incident_id}")
    print(f"[WATCHDOG] Cleared in-flight marker for {incident_id}")
    print(f"Task Plan Ready: {incident_id}")
    _wake_dispatch()
    return task_plan


def _resume_incident(incident_id: str) -> dict:
    """
    Resume an interrupted incident (called by the watchdog, by the
    startup recovery thread, or manually). Order of preference:
      1. plan already stored         -> nothing to do (clear marker)
      2. LangGraph Redis checkpoint  -> resume_checkpoint()
      3. no usable checkpoint        -> fresh run_react_loop()
      4. LLM unavailable             -> fallback rule-based plan
    The resulting plan is registered and dispatched exactly like a fresh one.
    """
    if redis_client.exists(f"taskplan:{incident_id}") or redis_client.exists(f"taskplan_archive:{incident_id}"):
        redis_client.delete(f"orchestrator:inflight:{incident_id}")
        return {"status": "already_dispatched", "incident_id": incident_id}

    raw = redis_client.get(f"incident:{incident_id}")
    if not raw:
        redis_client.delete(f"orchestrator:inflight:{incident_id}")
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found in Redis")
    incident = json.loads(raw)

    lock_key = f"incident_processing:{incident_id}"
    if not redis_client.set(lock_key, "resume", nx=True, ex=300):
        return {"status": "in_progress", "incident_id": incident_id}

    try:
        planner = "langgraph-resume"
        try:
            raw_plan = resume_checkpoint(incident_id)
        except Exception as e:
            print(f"[RESUME] No usable checkpoint for {incident_id} ({e}) - replanning")
            try:
                raw_plan = run_react_loop(incident)
                planner = "langgraph"
            except Exception as e2:
                print(f"[RESUME] ReAct failed for {incident_id} ({e2}) - fallback plan")
                raw_plan = create_initial_task_plan(incident)
                planner = "fallback"
        try:
            task_plan = TaskPlan(**raw_plan).dict()
        except ValidationError:
            task_plan = create_initial_task_plan(incident)
            planner = "fallback"

        task_plan = _finalize_and_dispatch(incident, task_plan, planner=planner)
    finally:
        redis_client.delete(lock_key)

    _record_healing_event("orchestrator", "checkpoint_resume", incident_id,
                          f"Incident resumed via {planner}")
    return {
        "status": "resumed",
        "incident_id": incident_id,
        "planner": planner,
        "task_plan": task_plan,
    }


# ============================================
# HUMAN-IN-THE-LOOP APPROVAL
# ============================================

def _set_approval_state(incident_id: str, state: dict):
    redis_client.setex(f"approval:{incident_id}", 86400 * 7, json.dumps(state, default=str))


def _abandon_gated_tasks(incident_id: str, reason: str):
    """Rejected / timed-out approval: the destructive tasks are marked
    failed (never executed) so the plan can still finish and the
    Notification agent still reports the incident."""
    plan_raw = redis_client.get(f"taskplan:{incident_id}")
    if not plan_raw:
        return
    plan = json.loads(plan_raw)
    for action in plan.get("actions", []):
        if action.get("agent") not in APPROVAL_GATED_AGENTS:
            continue
        tid = action["task_id"]
        if redis_client.get(f"task_status:{tid}") in ("completed", "failed"):
            continue
        redis_client.setex(f"task_status:{tid}", 86400, "failed")
        redis_client.setex(
            f"result:{tid}", 86400,
            json.dumps({
                "task_id": tid,
                "agent_name": action["agent"],
                "success": False,
                "output": {"skipped": True, "reason": reason},
                "error_message": reason,
                "timestamp": datetime.now().isoformat(),
            }),
        )
        print(f"[APPROVAL] {incident_id}: task {tid} ({action['agent']}) abandoned - {reason}")
    _cascade_failures(incident_id)


def _cascade_failures(incident_id: str):
    """A failed (or rejected) task can never satisfy its dependants: fail
    every non-notification task downstream of it right away, so the plan
    finishes and Notification reports, even if the downstream agent is not
    polling (dead/restarting)."""
    plan_raw = redis_client.get(f"taskplan:{incident_id}")
    if not plan_raw:
        return
    actions = json.loads(plan_raw).get("actions", [])
    changed = True
    while changed:
        changed = False
        for action in actions:
            if action.get("agent") == AGENT_NOTIFICATION:
                continue
            tid = action["task_id"]
            if redis_client.get(f"task_status:{tid}") not in (None, "pending"):
                continue
            failed_dep = next((d for d in action.get("depends_on", []) or []
                               if redis_client.get(f"task_status:{d}") == "failed"), None)
            if not failed_dep:
                continue
            redis_client.setex(f"task_status:{tid}", 86400, "failed")
            redis_client.setex(f"result:{tid}", 86400, json.dumps({
                "task_id": tid,
                "agent_name": action.get("agent"),
                "success": False,
                "output": {"skipped": True, "reason": "dependency_failed", "dependency": failed_dep},
                "error_message": f"dependency {failed_dep} failed",
                "timestamp": datetime.now().isoformat(),
            }))
            print(f"[CASCADE] {incident_id}: task {tid} ({action.get('agent')}) cancelled - "
                  f"dependency {failed_dep} failed")
            changed = True


# ============================================
# SMALL HELPERS (Postgres / Slack / audit)
# ============================================

def _pg_execute(sql: str, params: tuple = ()) -> bool:
    connection = _get_postgres_connection()
    if connection is None:
        return False
    try:
        with connection, connection.cursor() as cur:
            cur.execute(sql, params)
        return True
    except Exception as e:
        print(f"[POSTGRES] {e}")
        return False
    finally:
        connection.close()


def _record_decision_log(incident: dict, task_plan: dict, planner: str):
    _pg_execute(
        """
        INSERT INTO decision_logs
            (incident_id, planner, severity, approval_required, reasoning_summary, task_plan)
        VALUES (%s, %s, %s, %s, %s, %s::jsonb)
        """,
        (
            incident["incident_id"],
            planner,
            task_plan.get("severity"),
            bool(task_plan.get("approval_required")),
            task_plan.get("reasoning_summary"),
            json.dumps(task_plan, default=str),
        ),
    )


def _record_healing_event(component: str, action: str, incident_id: str, details: str):
    _pg_execute(
        """
        INSERT INTO healing_events (agent_name, event_type, log_summary)
        VALUES (%s, %s, %s)
        """,
        (component, action, f"{incident_id}: {details}"),
    )


# ============================================
# PROCESS INCIDENT API ENDPOINT
# ============================================

@app.post("/incidents/process")
async def process_incident(incident: dict):
    return await process_incident_logic(incident)    

# ============================================
# ENFORCE INVESTIGATION TASK BY SEVERITY
# ============================================

def _ensure_investigation_task(task_plan: dict, incident: dict) -> dict:
    """
    Safety net: the LLM's ReAct plan sometimes omits an Investigation
    task even when severity warrants one (>= 4, matching the fallback
    plan's own threshold). Rather than trust the LLM's plan shape for
    something this consequential, verify it here and append the task
    ourselves if missing.

    Uses composite_severity (the Detection Engine's scored/correlated
    value) with a fallback to the raw rule-level severity - this must
    match whatever create_initial_task_plan() uses below, or the two
    code paths will disagree on the same incident.
    """
    severity = float(
        incident.get("composite_severity", incident.get("severity", 0))
    )

    if severity < 4:
        return task_plan

    actions = task_plan.get("actions", [])
    has_investigation = any(
        a.get("agent") == AGENT_INVESTIGATION for a in actions
    )

    if has_investigation:
        return task_plan

    # Find the triage task to depend on, if one exists
    triage_action = next(
        (a for a in actions if a.get("agent") == AGENT_TRIAGE), None
    )
    depends_on = [triage_action["task_id"]] if triage_action else []

    print(
        f"[SAFETY NET] severity={severity} but LLM plan had no "
        f"investigation task - appending one"
    )

    actions.append({
        "task_id": str(uuid.uuid4()),
        "agent": AGENT_INVESTIGATION,
        "action": "gather_ioc_timeline",
        "depends_on": depends_on,
    })

    task_plan["actions"] = actions
    return task_plan

def _ensure_required_agent_tasks(task_plan: dict, incident: dict) -> dict:
    """
    Safety net for mandatory SOAR workflow tasks.

    The LLM decides the reasoning, but Python guarantees that
    required agents are present according to severity.

    Workflow:
        1-3  -> Triage + Notification
        4-5  -> Triage + Investigation + Notification
        6-8  -> Triage + Investigation + Response + Containment + Notification
        9-10 -> Triage + Investigation + Response + Containment + Notification
                with approval required
    """

    severity = float(
        incident.get("composite_severity", incident.get("severity", 0))
    )

    actions = task_plan.setdefault("actions", [])

    def find_agent(agent_name):
        return next(
            (a for a in actions if a.get("agent") == agent_name),
            None
        )

    # --------------------------------------------------
    # TRIAGE
    # --------------------------------------------------
    triage = find_agent(AGENT_TRIAGE)

    if not triage:
        triage = {
            "task_id": str(uuid.uuid4()),
            "agent": AGENT_TRIAGE,
            "action": "confirm_severity_blast_radius",
            "depends_on": [],
        }
        actions.insert(0, triage)

    triage_id = triage["task_id"]

    # --------------------------------------------------
    # INVESTIGATION
    # --------------------------------------------------
    if severity >= 4:
        investigation = find_agent(AGENT_INVESTIGATION)

        if not investigation:
            investigation = {
                "task_id": str(uuid.uuid4()),
                "agent": AGENT_INVESTIGATION,
                "action": "gather_ioc_timeline",
                # runs in parallel with triage: it needs none of triage's output
                "depends_on": [],
            }
            actions.append(investigation)

        investigation_id = investigation["task_id"]

    else:
        investigation_id = None

    # --------------------------------------------------
    # RESPONSE
    # --------------------------------------------------
    if severity >= 6:
        response = find_agent(AGENT_RESPONSE)

        if not response:
            response_dependencies = (
                [investigation_id]
                if investigation_id
                else [triage_id]
            )

            response = {
                "task_id": str(uuid.uuid4()),
                "agent": AGENT_RESPONSE,
                "action": "endpoint_response",
                "depends_on": response_dependencies,
            }
            actions.append(response)

    # --------------------------------------------------
    # CONTAINMENT
    # --------------------------------------------------
    if severity >= 6:
        containment = find_agent(AGENT_CONTAINMENT)

        if not containment:
            containment_dependencies = (
                [investigation_id]
                if investigation_id
                else [triage_id]
            )

            containment = {
                "task_id": str(uuid.uuid4()),
                "agent": AGENT_CONTAINMENT,
                "action": "block_malicious_ip",
                "depends_on": containment_dependencies,
            }
            actions.append(containment)

    # Whatever the LLM planned, nothing is changed before triage and
    # investigation have reported (their findings decide if it may run), and
    # those two never wait for anything: they run in parallel (neither needs
    # the other's output), which takes one agent hop off every incident.
    first = [i for i in (triage_id, (find_agent(AGENT_INVESTIGATION) or {}).get("task_id")) if i]
    for a in actions:
        if a.get("agent") in APPROVAL_GATED_AGENTS:
            a["depends_on"] = list(dict.fromkeys(list(a.get("depends_on") or []) + first))
        elif a.get("agent") == AGENT_TRIAGE:
            a["depends_on"] = []
        elif a.get("agent") == AGENT_INVESTIGATION:
            a["depends_on"] = []

    # --------------------------------------------------
    # NOTIFICATION
    # --------------------------------------------------
    notification = find_agent(AGENT_NOTIFICATION)

    if not notification:
        # Notification should happen after the other planned actions.
        dependency_ids = [
            a["task_id"]
            for a in actions
            if a.get("agent") != AGENT_NOTIFICATION
        ]

        notification = {
            "task_id": str(uuid.uuid4()),
            "agent": AGENT_NOTIFICATION,
            "action": "create_case_send_alert",
            "depends_on": dependency_ids,
        }

        actions.append(notification)
    else:
        # The notification may have been planned before the safety net
        # added response/containment: it must report the FINAL outcome,
        # so it always waits for every other task.
        others = [a["task_id"] for a in actions if a.get("agent") != AGENT_NOTIFICATION]
        notification["depends_on"] = list(dict.fromkeys(
            list(notification.get("depends_on") or []) + others
        ))

    # --------------------------------------------------
    # APPROVAL
    # --------------------------------------------------
    if severity >= 9:
        task_plan["approval_required"] = True

    # Never allow the LLM to lower the actual incident severity.
    if severity >= 9:
        task_plan["severity"] = int(severity)

    # Rebuild agent sequence based on actual actions.
    sequence = []

    for agent in [
        AGENT_TRIAGE,
        AGENT_INVESTIGATION,
        AGENT_RESPONSE,
        AGENT_CONTAINMENT,
        AGENT_NOTIFICATION,
    ]:
        if any(a.get("agent") == agent for a in actions):
            sequence.append(agent)

    task_plan["agent_sequence"] = sequence
    task_plan["actions"] = actions

    return task_plan

# ============================================
# FALLBACK TASK PLAN
# ============================================

def create_initial_task_plan(incident: dict):
    severity = int(incident.get("composite_severity", incident.get("severity", 5)))
    incident_id = incident["incident_id"]

    actions = []

    # ----------------------------
    # Triage Task
    # ----------------------------
    triage_id = str(uuid.uuid4())

    actions.append({
        "task_id": triage_id,
        "agent": AGENT_TRIAGE,
        "action": "confirm_severity_blast_radius",
        "depends_on": [],
    })

    # ----------------------------
    # Investigation Task
    # ----------------------------
    if severity >= 4:
        investigation_id = str(uuid.uuid4())

        actions.append({
            "task_id": investigation_id,
            "agent": AGENT_INVESTIGATION,
            "action": "gather_ioc_timeline",
            "depends_on": [triage_id],
        })

    # ----------------------------
    # Notification Task
    # ----------------------------
    notification_id = str(uuid.uuid4())

    actions.append({
        "task_id": notification_id,
        "agent": AGENT_NOTIFICATION,
        "action": "create_case_send_alert",
        "depends_on": [actions[-1]["task_id"]],
    })

    plan = TaskPlan(
        incident_id=incident_id,
        agent_sequence=[AGENT_TRIAGE, AGENT_INVESTIGATION, AGENT_NOTIFICATION],
        actions=actions,
        approval_required=(severity >= 9),
        severity=severity,
        reasoning_summary="Fallback rule-based plan",
    )

    return plan.dict()


# ============================================
# CHECK WHETHER TASK PLAN IS FINISHED
# ============================================

def _plan_is_finished(plan: dict) -> bool:
    """
    Return True only when every task has reached
    a terminal state.

    Terminal states:
        completed
        failed
    """

    actions = plan.get("actions", [])

    if not actions:
        return False

    for action in actions:

        task_id = action.get("task_id")

        if not task_id:
            return False

        status = redis_client.get(
            f"task_status:{task_id}"
        )

        if not status:
            status = action.get(
                "final_status"
            )

        if status not in (
            "completed",
            "failed",
        ):
            return False

    return True

def _cleanup_finished_plan(incident_id: str, plan: dict):
    """
    Move a finished task plan out of the active dispatcher queue.

    IMPORTANT:
    - We DO NOT delete the incident.
    - We DO NOT delete the completed task results.
    - We DO NOT lose the task plan.
    - We archive the complete plan for audit/history.
    - We remove ONLY the active taskplan:<incident_id> key so
      get_agent_tasks() stops scanning completed work.

    Archived plan:
        taskplan_archive:<incident_id>

    Active dispatcher plan:
        taskplan:<incident_id>
    """

    archive_key = f"taskplan_archive:{incident_id}"

    try:
        # --------------------------------------------------
        # 1. Read the latest task statuses and put them
        #    directly into the archived plan.
        # --------------------------------------------------

        archived_plan = json.loads(
            json.dumps(plan, default=str)
        )

        for action in archived_plan.get("actions", []):
            task_id = action.get("task_id")

            if not task_id:
                continue

            status = redis_client.get(
                f"task_status:{task_id}"
            )

            action["final_status"] = status

            result_data = redis_client.get(
                f"result:{task_id}"
            )

            if result_data:
                try:
                    action["result"] = json.loads(result_data)
                except Exception:
                    action["result"] = result_data

        # --------------------------------------------------
        # 2. Mark the plan as archived.
        # --------------------------------------------------

        archived_plan["plan_status"] = "completed"

        archived_plan["archived_at"] = datetime.now().isoformat()

        # --------------------------------------------------
        # 3. Save the complete plan for 7 days.
        # --------------------------------------------------

        redis_client.setex(
            archive_key,
            7 * 86400,
            json.dumps(
                archived_plan,
                default=str
            )
        )
        
                # --------------------------------------------------
        # 4. Mark incident CLOSED in PostgreSQL.
        #
        # PostgreSQL is the durable source of truth for
        # completed incident history.
        #
        # Closed incidents are NOT published to Kafka.
        # The Learning Agent will later read closed
        # incidents from PostgreSQL and store them in
        # ChromaDB.
        #
        # The incident itself is NOT deleted.
        # --------------------------------------------------

        closed_updated = _update_incident_status(
            incident_id,
            "closed"
        )
        timing.record_async(incident_id, "closed")
        outcome = "; ".join(f"{a.get('agent')}: {a.get('final_status')}" for a in archived_plan["actions"])
        emit(f"closed:{incident_id}", "incident_closed", f"Incident closed: {incident_id}",
             text=f"PROTEGO finished this incident. {outcome}", incident_id=incident_id, slack=False)

        if not closed_updated:
            print(
                f"[CLOSE] WARNING: PostgreSQL closure "
                f"failed for incident={incident_id}"
            )
        else:
            print(
                f"[CLOSE] Incident permanently marked "
                f"CLOSED in PostgreSQL: {incident_id}"
            )
                
        # --------------------------------------------------
        # 4. Remove ONLY the active dispatcher key.
        #
        # This is the important distinction:
        #
        # taskplan:<id>
        #       = active queue
        #
        # taskplan_archive:<id>
        #       = historical record
        # --------------------------------------------------

        redis_client.delete(
            f"taskplan:{incident_id}"
        )

        # --------------------------------------------------
        # 5. Remove incident from active task-plan set.
        # --------------------------------------------------

        redis_client.srem(
            "active_taskplans",
            incident_id
        )

        print(
            f"[CLEANUP] Finished plan moved out of active queue "
            f"incident={incident_id} "
            f"archive={archive_key}"
        )

    except Exception as e:
        print(
            f"[CLEANUP] Failed for incident={incident_id}: {e}"
        )


def _recover_stale_tasks():
    """
    Recover tasks that have been stuck in RUNNING state.

    This protects the workflow if an agent crashes,
    disconnects, or receives a task but never submits
    a result.

    Recovery runs in the background and is NOT part
    of the agent polling request.
    """

    STALE_TASK_TIMEOUT = int(
        os.getenv(
            "ORCHESTRATOR_STALE_TASK_TIMEOUT",
            "600"
        )
    )

    now = time.time()

    # --------------------------------------------------
    # 1. Find task status keys
    # --------------------------------------------------

    status_keys = list(
        redis_client.scan_iter(
            match="task_status:*",
            count=500
        )
    )

    if not status_keys:
        return

    # --------------------------------------------------
    # 2. Read all statuses in ONE Redis request
    # --------------------------------------------------

    statuses = redis_client.mget(
        status_keys
    )

    running_task_ids = [
        key.split(
            "task_status:",
            1
        )[1]
        for key, status in zip(
            status_keys,
            statuses
        )
        if status == "running"
    ]

    if not running_task_ids:
        return

    # --------------------------------------------------
    # 3. Read claim timestamps in ONE Redis request
    # --------------------------------------------------

    claimed_keys = [
        f"task_claimed_at:{task_id}"
        for task_id in running_task_ids
    ]

    claimed_values = redis_client.mget(
        claimed_keys
    )

    # --------------------------------------------------
    # 4. Reset genuinely stale tasks
    # --------------------------------------------------

    for task_id, claimed_at_raw in zip(
        running_task_ids,
        claimed_values
    ):

        if not claimed_at_raw:
            continue

        try:
            claimed_at = float(
                claimed_at_raw
            )
        except Exception:
            continue

        age = now - claimed_at

        if age < STALE_TASK_TIMEOUT:
            continue

        redis_client.setex(
            f"task_status:{task_id}",
            86400,
            "pending"
        )

        redis_client.delete(
            f"task_claimed_at:{task_id}"
        )

        print(
            f"[RECOVERY] Reset stale task "
            f"task={task_id} "
            f"age={age:.0f}s "
            f"running->pending"
        )
        _announce_requeue(task_id, f"no result after {age:.0f}s", int(claimed_at))


def _announce_requeue(task_id: str, why: str, marker):
    incident_id, action = _resolve_task(task_id)
    emit(f"requeue:{task_id}:{marker}", "task_requeued", "A task was put back in the queue",
         [("Agent", (action or {}).get("agent")), ("Task", (action or {}).get("action")),
          ("Incident", incident_id), ("Why", why)], incident_id=incident_id)


DISPATCH_DEBUG = os.getenv("DISPATCH_DEBUG", "false").lower() in ("1", "true", "yes")


def _dlog(*args, **kwargs):
    """Per-poll dispatcher chatter (5 agents poll every few seconds)."""
    if DISPATCH_DEBUG:
        print(*args, **kwargs)


# ============================================
# LONG-POLL DISPATCH (orchestrator/longpoll.py)
# ============================================
_dispatch = Notifier(max_wait=float(os.getenv("DISPATCH_LONG_POLL_MAX_SECONDS", "25")))


def _wake_dispatch():
    _dispatch.wake()


@app.get("/agents/{agent_name}/tasks")
def get_agent_tasks(agent_name: str, wait: float = 0):
    """One ready task for this agent. With wait > 0 (seconds, capped at
    DISPATCH_LONG_POLL_MAX_SECONDS) the call waits for one instead of
    returning an empty list at once."""
    return _dispatch.wait_for(lambda: _get_agent_tasks_once(agent_name), wait)


def _get_agent_tasks_once(agent_name: str):
    """
    Return ONE ready task for the requested agent.

    Dispatcher flow:
        1. Read active task plans in batches.
        2. Identify finished plans.
        3. Archive/remove finished plans.
        4. Find tasks belonging to this agent.
        5. Read task statuses in batches using MGET.
        6. Check dependencies in batches using MGET.
        7. Atomically claim ONE pending task.
        8. Return immediately.

    Important:
    - The agent receives at most ONE task per poll.
    - MGET is only used internally by the orchestrator.
    - MGET does NOT send all plans/tasks to the agent.
    """

    request_start = time.monotonic()
    
    _dlog(
        f"[DISPATCH] Poll received "
        f"agent={agent_name}"
    )

    # ============================================================
    # STEP 1 — FIND ACTIVE TASK PLANS
    # ============================================================

    scan_start = time.monotonic()

    try:
        plan_keys = list(
            redis_client.scan_iter(
                match="taskplan:*",
                count=1000
            )
        )

    except Exception as e:

        elapsed = time.monotonic() - request_start

        print(
            f"[DISPATCH] Redis SCAN failed "
            f"agent={agent_name} "
            f"after={elapsed:.3f}s "
            f"error={e}"
        )

        return {
            "agent": agent_name,
            "tasks": []
        }

    scan_elapsed = time.monotonic() - scan_start

    _dlog(
        f"[TIMING] agent={agent_name} "
        f"scan={scan_elapsed:.3f}s "
        f"plans={len(plan_keys)}"
    )

    # Nothing to process.
    if not plan_keys:

        total_elapsed = time.monotonic() - request_start

        _dlog(
            f"[DISPATCH] No task plans "
            f"agent={agent_name} "
            f"total={total_elapsed:.3f}s"
        )

        return {
            "agent": agent_name,
            "tasks": []
        }

    # ============================================================
    # STEP 2 — READ ALL PLANS WITH ONE MGET
    # ============================================================

    plan_read_start = time.monotonic()

    try:

        plan_values = redis_client.mget(plan_keys)

    except Exception as e:

        elapsed = time.monotonic() - request_start

        print(
            f"[DISPATCH] Redis MGET plans failed "
            f"agent={agent_name} "
            f"after={elapsed:.3f}s "
            f"error={e}"
        )

        return {
            "agent": agent_name,
            "tasks": []
        }

    plan_read_elapsed = time.monotonic() - plan_read_start

    _dlog(
        f"[TIMING] agent={agent_name} "
        f"mget_plans={plan_read_elapsed:.3f}s "
        f"count={len(plan_keys)}"
    )

    # ============================================================
    # STEP 3 — PARSE PLANS
    # ============================================================

    parsed_plans = []

    for key, plan_data in zip(
        plan_keys,
        plan_values
    ):

        if not plan_data:
            continue

        try:

            plan = json.loads(plan_data)

        except Exception:

            print(
                f"[DISPATCH] Invalid task plan "
                f"key={key}"
            )

            continue

        incident_id = plan.get("incident_id")

        if not incident_id:
            continue

        actions = plan.get("actions", [])

        if not actions:
            continue

        parsed_plans.append(
            (
                key,
                incident_id,
                plan,
                actions
            )
        )

    _dlog(
        f"[DISPATCH] Parsed "
        f"{len(parsed_plans)} active plans "
        f"for agent={agent_name}"
    )

    # ============================================================
    # STEP 4 — CHECK FINISHED PLANS IN BATCHES
    # ============================================================

    #
    # Instead of calling:
    #
    #     redis_client.get(...)
    #
    # for every action, we collect ALL task-status keys first
    # and read them with MGET.
    #

    all_status_keys = []

    for key, incident_id, plan, actions in parsed_plans:

        for action in actions:

            task_id = action.get("task_id")

            if task_id:

                all_status_keys.append(
                    f"task_status:{task_id}"
                )

    # Remove duplicates while preserving order.
    all_status_keys = list(
        dict.fromkeys(all_status_keys)
    )

    status_map = {}

    if all_status_keys:

        status_start = time.monotonic()

        try:

            all_status_values = redis_client.mget(
                all_status_keys
            )

            status_map = dict(
                zip(
                    all_status_keys,
                    all_status_values
                )
            )

        except Exception as e:

            elapsed = time.monotonic() - request_start

            print(
                f"[DISPATCH] Redis MGET statuses failed "
                f"agent={agent_name} "
                f"after={elapsed:.3f}s "
                f"error={e}"
            )

            return {
                "agent": agent_name,
                "tasks": []
            }

        status_elapsed = time.monotonic() - status_start

        _dlog(
            f"[TIMING] agent={agent_name} "
            f"mget_statuses={status_elapsed:.3f}s "
            f"statuses={len(all_status_keys)}"
        )

        # ============================================================
    # STEP 5 — REMOVE FINISHED PLANS FROM ACTIVE SCAN
    # ============================================================

    active_plans = []
    finished_plans = []

    for key, incident_id, plan, actions in parsed_plans:

        plan_finished = True

        for action in actions:

            task_id = action.get("task_id")

            if not task_id:
                plan_finished = False
                break

            status = status_map.get(
                f"task_status:{task_id}"
            )

            # A plan is still active unless every task
            # has reached a terminal state.
            if status not in (
                "completed",
                "failed"
            ):
                plan_finished = False
                break

        if plan_finished:

            finished_plans.append(
                (
                    key,
                    incident_id,
                    plan
                )
            )

        else:

            active_plans.append(
                (
                    key,
                    incident_id,
                    plan,
                    actions
                )
            )

    # ============================================================
    # STEP 6 — ARCHIVE + CLOSE + REMOVE FINISHED PLANS
    # ============================================================

    #
    # A finished plan goes through ONE cleanup path.
    #
    # _cleanup_finished_plan() performs:
    #
    #   1. Archive the completed plan with task results
    #   2. Mark PostgreSQL incident as CLOSED
    #   3. Remove taskplan:<incident_id>
    #   4. Remove incident from active_taskplans
    #
    # Closed incidents are NOT published to Kafka.
    #
    # The Learning Agent later reads CLOSED incidents
    # from PostgreSQL and stores them in ChromaDB.
    #

    if finished_plans:

        cleanup_start = time.monotonic()

        for (
            key,
            incident_id,
            plan
        ) in finished_plans:

            try:

                _cleanup_finished_plan(
                    incident_id,
                    plan
                )

            except Exception as e:

                print(
                    f"[CLEANUP] Failed for incident="
                    f"{incident_id}: {e}"
                )

        cleanup_elapsed = (
            time.monotonic()
            - cleanup_start
        )

        print(
            f"[CLEANUP] Processed "
            f"{len(finished_plans)} finished plan(s) "
            f"for agent={agent_name} "
            f"time={cleanup_elapsed:.3f}s"
        )

    # ============================================================
    # STEP 7 — FIND CANDIDATE TASKS FOR THIS AGENT
    # ============================================================

    candidate_tasks = []

    for (
        key,
        incident_id,
        plan,
        actions
    ) in active_plans:

        for action in actions:

            if action.get("agent") != agent_name:
                continue

            task_id = action.get("task_id")

            if not task_id:
                continue

            status = status_map.get(
                f"task_status:{task_id}"
            )

            # ----------------------------------------------------
            # Recover abandoned tasks
            #
            # If a running task's Redis lease expires, its
            # task_status key disappears.
            #
            # If there is no result, the task was not completed,
            # so safely requeue it as pending.
            # ----------------------------------------------------

            if status is None:

                existing_result = redis_client.get(
                    f"result:{task_id}"
                )

                if existing_result is None:

                    redis_client.setex(
                        f"task_status:{task_id}",
                        86400,
                        "pending"
                    )

                    status = "pending"

                    print(
                        f"[RECOVERY] Requeued abandoned task "
                        f"task={task_id} "
                        f"incident={incident_id} "
                        f"agent={agent_name}"
                    )
                    _announce_requeue(task_id, "the agent's lease ran out", int(time.time() // 300))

                else:

                    print(
                        f"[DISPATCH] Task has result but no "
                        f"status; skipping "
                        f"task={task_id}"
                    )

                    continue

            if status != "pending":
                continue

            # Human approval gate (checked again right before the claim)
            if agent_name in APPROVAL_GATED_AGENTS and not workflow.permitted(
                    incident_id, task_id, agent_name, action.get("action"))[0]:
                continue

            candidate_tasks.append(
                (
                    key,
                    incident_id,
                    plan,
                    action
                )
            )

    _dlog(
        f"[DISPATCH] Candidate tasks "
        f"agent={agent_name} "
        f"count={len(candidate_tasks)}"
    )

    if not candidate_tasks:

        total_elapsed = (
            time.monotonic()
            - request_start
        )

        _dlog(
            f"[DISPATCH] No pending task "
            f"agent={agent_name} "
            f"total={total_elapsed:.3f}s"
        )

        return {
            "agent": agent_name,
            "tasks": []
        }

    # ============================================================
    # STEP 8 — CHECK CANDIDATE DEPENDENCIES
    # ============================================================

    #
    # We only check dependencies for candidate tasks belonging
    # to this agent.
    #

    dependency_ids = []

    for (
        key,
        incident_id,
        plan,
        action
    ) in candidate_tasks:

        for dep_id in action.get(
            "depends_on",
            []
        ):

            if dep_id:

                dependency_ids.append(dep_id)

    dependency_ids = list(
        dict.fromkeys(dependency_ids)
    )

    dependency_status_map = {}

    if dependency_ids:

        dependency_keys = [
            f"task_status:{dep_id}"
            for dep_id in dependency_ids
        ]

        dependency_start = time.monotonic()

        try:

            dependency_values = redis_client.mget(
                dependency_keys
            )

            dependency_status_map = dict(
                zip(
                    dependency_ids,
                    dependency_values
                )
            )

        except Exception as e:

            elapsed = time.monotonic() - request_start

            print(
                f"[DISPATCH] Dependency MGET failed "
                f"agent={agent_name} "
                f"after={elapsed:.3f}s "
                f"error={e}"
            )

            return {
                "agent": agent_name,
                "tasks": []
            }

        dependency_elapsed = (
            time.monotonic()
            - dependency_start
        )

        _dlog(
            f"[TIMING] agent={agent_name} "
            f"mget_dependencies="
            f"{dependency_elapsed:.3f}s "
            f"count={len(dependency_ids)}"
        )

    # ============================================================
    # STEP 9 — TRY TO CLAIM ONE TASK
    # ============================================================

    #
    # This Lua script performs:
    #
    #     if status == pending
    #         change it to running
    #         return success
    #     otherwise
    #         return failure
    #
    # The important part is that Redis performs this atomically.
    #

    claim_script = """
    if redis.call('GET', KEYS[1]) == 'pending' then
        redis.call('SET', KEYS[1], 'running', 'EX', ARGV[1])
        return 1
    end
    return 0
    """

    for (
        key,
        incident_id,
        plan,
        action
    ) in candidate_tasks:

        task_id = action["task_id"]

        # --------------------------------------------------------
        # Check dependencies
        # --------------------------------------------------------

        dependencies = action.get(
            "depends_on",
            []
        )

        dependencies_ready = True

        for dep_id in dependencies:

            dep_status = dependency_status_map.get(
                dep_id
            )

            # ----------------------------------------------------
            # Dependency policy
            #
            # Normal tasks require dependencies to complete.
            #
            # Notification can run when dependencies are either
            # completed OR failed, because notification needs to
            # report the final outcome of the incident.
            # ----------------------------------------------------

            if agent_name == "notification":

                if dep_status not in (
                    "completed",
                    "failed"
                ):

                    dependencies_ready = False

                    _dlog(
                        f"[DISPATCH] Notification waiting "
                        f"task={task_id} "
                        f"dependency={dep_id} "
                        f"status={dep_status}"
                    )

                    break

            else:

                if dep_status == "failed":
                    # Upstream failed (or was rejected): this task can
                    # never run. Fail it so the plan can finish and the
                    # Notification agent reports the outcome.
                    dependencies_ready = False
                    redis_client.setex(f"task_status:{task_id}", 86400, "failed")
                    redis_client.setex(
                        f"result:{task_id}", 86400,
                        json.dumps({
                            "task_id": task_id,
                            "agent_name": agent_name,
                            "success": False,
                            "output": {"skipped": True, "reason": "dependency_failed",
                                       "dependency": dep_id},
                            "error_message": f"dependency {dep_id} failed",
                            "timestamp": datetime.now().isoformat(),
                        }),
                    )
                    print(f"[DISPATCH] task={task_id} cancelled - dependency {dep_id} failed")
                    break

                if dep_status != "completed":

                    dependencies_ready = False

                    _dlog(
                        f"[DISPATCH] Task not ready "
                        f"task={task_id} "
                        f"dependency={dep_id} "
                        f"status={dep_status}"
                    )

                    break

        # --------------------------------------------------------
        # If dependencies are not ready, try the next action.
        # --------------------------------------------------------

        if not dependencies_ready:
            continue

        approved_entry = None
        if agent_name in APPROVAL_GATED_AGENTS:
            allowed, fresh_plan, approved_entry = workflow.permitted(
                incident_id, task_id, agent_name, action.get("action"))
            if not allowed:
                continue
            plan = fresh_plan

        # --------------------------------------------------------
        # Atomically claim the task
        # --------------------------------------------------------

        try:

            claimed = redis_client.eval(
                claim_script,
                1,
                f"task_status:{task_id}",
                300
            )

        except Exception as e:

            print(
                f"[DISPATCH] Failed to claim "
                f"task={task_id} "
                f"error={e}"
            )

            continue

        if claimed != 1:

            _dlog(
                f"[DISPATCH] Task already claimed "
                f"task={task_id}"
            )

            continue

        # Record when the agent actually received the task.
        redis_client.setex(
            f"task_claimed_at:{task_id}",
            86400,
            time.time()
        )

        # --------------------------------------------------------
        # Build final task
        # --------------------------------------------------------

        task = dict(action)

        task["incident_id"] = incident_id
        task["severity"] = plan.get("severity")
        task["approval_required"] = bool(plan.get("approval_required"))
        task["approval_status"] = "approved" if approved_entry else None
        task["reasoning_summary"] = plan.get("reasoning_summary")

        incident_data = redis_client.get(
            f"incident:{incident_id}"
        )

        if incident_data:
            task["incident_context"] = json.loads(
                incident_data
            )
        else:
            task["incident_context"] = {}

        # --------------------------------------------------------
        # SUCCESS
        # --------------------------------------------------------

        total_elapsed = (
            time.monotonic()
            - request_start
        )

        print(
            f"[DISPATCH] CLAIMED "
            f"agent={agent_name} "
            f"task={task_id} "
            f"incident={incident_id} "
            f"status=pending->running"
        )

        _dlog(
            f"[TIMING] dispatch "
            f"agent={agent_name} "
            f"total={total_elapsed:.3f}s"
        )

        # VERY IMPORTANT:
        #
        # We RETURN immediately.
        #
        # We do NOT continue scanning the remaining
        # task plans.
        #
        return {
            "agent": agent_name,
            "tasks": [task]
        }

    # ============================================================
    # STEP 10 — NOTHING READY
    # ============================================================

    total_elapsed = (
        time.monotonic()
        - request_start
    )

    _dlog(
        f"[DISPATCH] No ready tasks "
        f"agent={agent_name} "
        f"total={total_elapsed:.3f}s"
    )

    return {
        "agent": agent_name,
        "tasks": []
    }


# ============================================
# MEMORY ENDPOINTS
# ============================================

@app.post("/memory/check_false_positive")
def check_fp_endpoint(body: dict):
    """Triage Agent checks previous false positive patterns."""
    query = body.get("query", "")
    result = check_false_positive(query)
    return result


@app.post("/memory/store_incident")
def store_incident_endpoint(body: dict):
    """Learning Agent stores completed incident knowledge."""

    resolution_time = body.get(
        "resolution_time_minutes"
    )

    # JSON null becomes Python None.
    # ChromaDB metadata cannot safely store None,
    # so normalize it to 0.
    if resolution_time is None:
        resolution_time = 0

    result = store_incident(
        incident_id=body.get("incident_id"),
        behavioral_timeline=body.get(
            "behavioral_timeline",
            ""
        ),
        outcome=body.get(
            "outcome",
            "UNKNOWN"
        ),
        resolution_time_minutes=resolution_time,
        false_positive=body.get(
            "false_positive",
            False
        ),
        notes=body.get(
            "notes",
            ""
        ),
    )

    return {
        "success": result
    }

@app.post("/memory/mark_false_positive")
def mark_false_positive_endpoint(body: dict):
    """Analyst marks an incident as false positive."""
    result = store_false_positive(
        incident_id=body.get("incident_id"),
        behavioral_pattern=body.get("behavioral_pattern", ""),
        reason=body.get("reason", ""),
    )
    return {"success": result}


@app.get("/memory/stats")
def memory_stats():
    """Returns ChromaDB statistics."""
    return get_memory_stats()


# Findings later agents depend on. Triage/Investigation results are
# merged into incident:{id} so Response/Containment/Notification receive
# them in task["incident_context"] (e.g. ti_confidence drives IP blocking).
CONTEXT_MERGE_FIELDS = {
    AGENT_TRIAGE: ["confirmed_severity", "false_positive_probability", "blast_radius",
                   "affected_systems_count", "escalation_decision"],
    AGENT_INVESTIGATION: ["ti_confidence", "ioc_reputation", "lateral_movement_detected",
                          "affected_assets", "timeline_event_count"],
}


def _resolve_task(task_id: str):
    """(incident_id, action_dict) for a task id."""
    incident_id = redis_client.get(f"task_to_incident:{task_id}")
    candidates = [incident_id] if incident_id else list(redis_client.smembers("active_taskplans"))
    for inc in candidates:
        for prefix in ("taskplan:", "taskplan_archive:"):
            data = redis_client.get(f"{prefix}{inc}")
            if not data:
                continue
            for action in json.loads(data).get("actions", []):
                if action.get("task_id") == task_id:
                    return inc, action
    return incident_id, None


def _merge_into_incident_context(incident_id: str, agent_name: str, output: dict):
    fields = CONTEXT_MERGE_FIELDS.get(agent_name)
    if not fields or not isinstance(output, dict):
        return
    raw = redis_client.get(f"incident:{incident_id}")
    if not raw:
        return
    incident = json.loads(raw)
    findings = incident.setdefault("agent_findings", {})
    for field in fields:
        if field in output:
            incident[field] = output[field]
            findings.setdefault(agent_name, {})[field] = output[field]
    ttl = redis_client.ttl(f"incident:{incident_id}")
    redis_client.setex(f"incident:{incident_id}", ttl if ttl and ttl > 0 else 86400,
                       json.dumps(incident, default=str))


# ============================================
# AGENT RESULT SUBMISSION
# ============================================

@app.post("/orchestrator/results")
def receive_result(result: dict):
    """
    Agents submit task results here:
      1. validate (shared.models.AgentResult)
      2. result:{task_id} + task_status:{task_id} in Redis
      3. merge Triage/Investigation findings into incident:{id}
      4. persist into PostgreSQL agent_actions
    """
    try:
        validated = AgentResult(**result)
    except ValidationError as e:
        raise HTTPException(status_code=422, detail=f"Invalid result schema: {e}")

    task_status = "completed" if validated.success else "failed"
    incident_id, action = _resolve_task(validated.task_id)
    if action and action.get("agent") != validated.agent_name:
        raise HTTPException(status_code=409, detail="This task belongs to another agent.")
    previous = redis_client.get(f"task_status:{validated.task_id}")
    if action and action.get("agent") in APPROVAL_GATED_AGENTS and previous == "failed":
        # Rejected or abandoned meanwhile: a late result must not revive it.
        raise HTTPException(status_code=409, detail="This task was already stopped.")

    if incident_id and validated.agent_name == AGENT_TRIAGE and validated.success and previous != "completed":
        # Before the task counts as completed, so that nothing depending on
        # triage can start without the approval it may demand.
        _merge_into_incident_context(incident_id, AGENT_TRIAGE, validated.output)
        workflow.apply_triage(incident_id, validated.output)

    redis_client.setex(f"result:{validated.task_id}", 86400, validated.json())
    redis_client.setex(f"task_status:{validated.task_id}", 86400, task_status)
    redis_client.delete(f"task_claimed_at:{validated.task_id}")
    _wake_dispatch()

    incident_id = incident_id or result.get("incident_id")
    action_name = (action or {}).get("action", "unknown")

    print(f"[RESULT] agent={validated.agent_name} task={validated.task_id} "
          f"incident={incident_id} action={action_name} -> {task_status}")

    if incident_id:
        try:
            _merge_into_incident_context(incident_id, validated.agent_name, validated.output)
        except Exception as e:
            print(f"[RESULT] context merge failed for {incident_id}: {e}")
        if not validated.success:
            try:
                _cascade_failures(incident_id)
            except Exception as e:
                print(f"[RESULT] failure cascade error for {incident_id}: {e}")

        _pg_execute(
            """
            INSERT INTO agent_actions
                (incident_id, task_id, agent_name, action, success, output, error_message, executed_at)
            VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s, NOW())
            """,
            (
                incident_id,
                validated.task_id,
                validated.agent_name,
                action_name,
                validated.success,
                json.dumps(validated.output, default=str),
                validated.error_message,
            ),
        )
        timing.record_async(incident_id, f"{validated.agent_name}_done", detail={
            "success": validated.success, "action": action_name,
            "status": (validated.output or {}).get("status") if isinstance(validated.output, dict) else None})
        if validated.agent_name in APPROVAL_GATED_AGENTS:
            _announce_response(incident_id, validated, action_name)
        try:
            workflow.advance(incident_id)
        except Exception as e:
            print(f"[RESULT] workflow step for {incident_id} will be retried: {redact(e)}")
        _wake_dispatch()
    else:
        print(f"[RESULT] WARNING: no incident for task={validated.task_id}; Redis state still stored")

    return {
        "message": "Result received",
        "task_id": validated.task_id,
        "incident_id": incident_id,
        "status": task_status,
    }


def _announce_response(incident_id: str, result: AgentResult, action_name: str):
    out = result.output or {}
    if str(result.error_message or "").startswith("approval_"):
        return
    done = [a for a in out.get("actions_taken") or [] if a.get("success")]
    skipped = out.get("skipped") or (out.get("actions_taken") and not done and result.success)
    title = ("Response skipped by the safety rules" if skipped else
             "Response executed" if result.success else "Response FAILED")
    what = ", ".join(f"{a.get('action')} on {a.get('target_vm') or a.get('username') or '-'}" for a in done)
    why = result.error_message or out.get("reason") or ("; ".join(
        str(a.get("reason")) for a in out.get("actions_taken") or [] if a.get("skipped")) or None)
    emit(f"response:{result.task_id}:{'ok' if result.success else 'failed'}",
         "response_executed" if result.success else "response_failed", f"{title}: {incident_id}",
         [("Incident", incident_id), ("Agent", result.agent_name), ("Action", action_name),
          ("Done", what or (f"{out['vms_contained']} VMs" if out.get("vms_contained") else None)),
          ("Not done because", why)],
         incident_id=incident_id)
    if out.get("escalate"):
        emit(f"response:{result.task_id}:escalate", "human_escalation", f"A person must decide: {incident_id}",
             [("Agent", result.agent_name), ("Action", action_name)],
             text="The agent refused an action because the threat intelligence is too weak.",
             incident_id=incident_id)


# ============================================
# INCIDENT CONTEXT
# ============================================

@app.get("/incidents/{incident_id}/context")
def get_incident_context(incident_id: str):
    """Agents retrieve full incident details (incl. merged agent findings)."""
    data = redis_client.get(f"incident:{incident_id}")
    if not data:
        raise HTTPException(status_code=404, detail="Incident not found")
    return json.loads(data)


# ============================================
# INCIDENT APPROVAL (decisions: orchestrator/workflow.py, /api/v1/approvals)
# ============================================

@app.post("/incidents/{incident_id}/approve")
@app.post("/incidents/{incident_id}/reject")
def decide_old(incident_id: str):
    """Removed: it accepted a decision from anyone."""
    raise HTTPException(status_code=410, detail="Use /api/v1/approvals/{approval_id}/approve or /reject.")


@app.get("/incidents/{incident_id}/approval_status")
def get_approval_status(incident_id: str):
    """Second safety check by Response/Containment, read from PostgreSQL."""
    try:
        row = approvals.latest(incident_id)
    except Exception as e:
        print(f"[APPROVAL] status check failed: {redact(e)}")
        raise HTTPException(status_code=503, detail="approval store unavailable")
    plan_raw = redis_client.get(f"taskplan:{incident_id}") or redis_client.get(f"taskplan_archive:{incident_id}")
    required = bool(row) or (bool(json.loads(plan_raw).get("approval_required")) if plan_raw else True)
    if not row:
        return {"incident_id": incident_id, "approval_required": required, "approved": not required,
                "status": "pending" if required else "not_required"}
    ok = row["status"] == approvals.APPROVED and bool(row["released_at"]) and approvals.intact(row)
    return {"incident_id": incident_id, "approval_required": True, "approved": ok,
            "status": approvals.LEGACY[row["status"]], "approval_id": str(row["approval_id"]),
            "action_hash": row["action_hash"], "action_parameters": row["action_parameters"]}


# ============================================
# TASK PLAN RETRIEVAL
# ============================================


@app.get("/incidents/{incident_id}/plan")
def get_task_plan(incident_id: str):
    """
    Return the task plan for an incident.

    Active incidents:
        taskplan:<incident_id>

    Completed incidents:
        taskplan_archive:<incident_id>

    This allows the dashboard/UI to continue displaying the
    task plan even after the incident leaves the active queue.
    """

    # --------------------------------------------------
    # First check active plan.
    # --------------------------------------------------

    data = redis_client.get(
        f"taskplan:{incident_id}"
    )

    if data:
        plan = json.loads(data)

        plan["plan_status"] = "active"

        return plan

    # --------------------------------------------------
    # If no active plan exists, check archived plan.
    # --------------------------------------------------

    data = redis_client.get(
        f"taskplan_archive:{incident_id}"
    )

    if data:
        plan = json.loads(data)

        plan["plan_status"] = "archived"

        return plan

    # --------------------------------------------------
    # Neither active nor archived.
    # --------------------------------------------------

    raise HTTPException(
        status_code=404,
        detail="Task plan not found"
    )

# ============================================
# INCIDENT RESULTS
# ============================================


@app.get("/incidents/{incident_id}/results")
def get_all_results(incident_id: str):
    """
    Return all agent results for an incident.

    Looks at both:
        taskplan:<incident_id>
        taskplan_archive:<incident_id>
    """

    # --------------------------------------------------
    # Try active plan first.
    # --------------------------------------------------

    plan_data = redis_client.get(
        f"taskplan:{incident_id}"
    )

    # --------------------------------------------------
    # If the active plan is gone, use the archive.
    # --------------------------------------------------

    if not plan_data:
        plan_data = redis_client.get(
            f"taskplan_archive:{incident_id}"
        )

    if not plan_data:
        raise HTTPException(
            status_code=404,
            detail="Task plan not found"
        )

    plan = json.loads(plan_data)

    results = {}

    for action in plan.get("actions", []):
        task_id = action.get("task_id")

        if not task_id:
            continue

        result_data = redis_client.get(
            f"result:{task_id}"
        )

        if result_data:
            try:
                results[task_id] = json.loads(
                    result_data
                )
            except Exception:
                results[task_id] = result_data

        # If result was already incorporated into the
        # archived plan, expose it as well.
        elif action.get("result"):
            results[task_id] = action["result"]

    return results

# ============================================
# SERVER START
# ============================================

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "orchestrator.main:app",
        host=os.getenv("ORCHESTRATOR_HOST", "0.0.0.0"),
        port=int(os.getenv("ORCHESTRATOR_PORT", 8000)),
        reload=False,
    )