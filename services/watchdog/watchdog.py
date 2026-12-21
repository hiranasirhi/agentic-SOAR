"""
Self-Healing Watchdog (Layer 5 - platform-level self-healing)

Single-host deployment: every agent and the orchestrator is a container in
the same docker-compose project, so the watchdog drives the LOCAL Docker
Engine through the mounted /var/run/docker.sock (docker SDK).

Every WATCHDOG_POLL_INTERVAL_SECONDS (default 10 s, = agent heartbeat
interval):

  1. Agent heartbeats  agent:{name}:heartbeat (TTL 30 s). Missing ->
     capture exit code + last 100 log lines -> docker restart -> wait for
     the heartbeat to return -> healing_events row + Slack alert.
  2. Orphaned tasks    agent:{name}:in_progress claims older than the
     orphan threshold whose agent is dead -> task_status reset to pending
     so the orchestrator re-dispatches it.
  3. Orchestrator      GET /health. Down -> docker restart -> then every
     incident still marked orchestrator:inflight:{id} is resumed from its
     LangGraph Redis checkpoint (POST /checkpoints/resume).

Pause switches (used by the evaluation harness for baseline runs):
  watchdog:paused:orchestrator, watchdog:paused:{agent}
"""

import json
import sys
import threading
import time
import traceback
from datetime import datetime, timezone

import psycopg2
import redis
import requests

sys.stdout.reconfigure(line_buffering=True)
sys.path.insert(0, "/app")

from shared import settings
from shared.notifications import emit, emit_direct
from shared.redact import redact
from shared.constants import ALL_AGENTS, AGENT_HEARTBEAT_TTL, REDIS_AGENT_HEARTBEAT

POLL_INTERVAL_SECONDS = settings.env_int("WATCHDOG_POLL_INTERVAL_SECONDS", default=10)
STARTUP_GRACE_SECONDS = settings.env_int("WATCHDOG_STARTUP_GRACE_SECONDS", default=90)
RESTART_COOLDOWN_SECONDS = settings.env_int("WATCHDOG_RESTART_COOLDOWN_SECONDS", default=60)
TASK_ORPHAN_SECONDS = settings.env_int("WATCHDOG_TASK_ORPHAN_SECONDS", default=120)
AGENT_ORPHAN_SECONDS_OVERRIDES = settings.env_json("AGENT_ORPHAN_SECONDS_OVERRIDES",
                                                   default={"investigation": 300, "notification": 300})
RECOVERY_WAIT_SECONDS = settings.env_int("WATCHDOG_RECOVERY_WAIT_SECONDS", default=60)
REPEATED_FAILURE_THRESHOLD = settings.env_int("WATCHDOG_REPEATED_FAILURE_THRESHOLD", default=3)
CONTAINER_PREFIX = settings.env("WATCHDOG_CONTAINER_PREFIX", default="protego-")

# {"triage": "protego-triage", ...}; defaults to <prefix><agent>
AGENT_CONTAINER_MAP = settings.env_json("AGENT_CONTAINER_MAP", default=None) or {
    agent: f"{CONTAINER_PREFIX}{agent}" for agent in ALL_AGENTS
}
ORCHESTRATOR_CONTAINER = settings.env("ORCHESTRATOR_CONTAINER", default=f"{CONTAINER_PREFIX}orchestrator")
ORCHESTRATOR_URL = settings.ORCHESTRATOR_URL

redis_client = redis.Redis(
    host=settings.REDIS_HOST, port=settings.REDIS_PORT, decode_responses=True,
    socket_connect_timeout=5, socket_timeout=5, retry_on_timeout=True, health_check_interval=30,
)

try:
    import docker
    docker_client = docker.from_env()
    docker_client.ping()
    print("[WATCHDOG] Docker Engine reachable via /var/run/docker.sock")
except Exception as e:
    docker_client = None
    print(f"[WATCHDOG] WARNING: Docker Engine NOT reachable ({e}). "
          f"Mount /var/run/docker.sock - restarts are disabled until then.")

STARTED_AT = time.time()
_last_restart = {}
_first_miss_time = {}
_consecutive_failures = {}
_resuming = set()
_resume_lock = threading.Lock()


# ============================================
# HELPERS
# ============================================

def log_healing_event(agent_name, event_type, docker_exit_code=None,
                      log_summary=None, recovery_time_seconds=None):
    try:
        conn = psycopg2.connect(settings.postgres_dsn())
        with conn, conn.cursor() as cur:
            cur.execute("""
                INSERT INTO healing_events
                    (agent_name, event_type, docker_exit_code, log_summary, recovery_time_seconds)
                VALUES (%s, %s, %s, %s, %s)
            """, (agent_name, event_type, docker_exit_code, log_summary, recovery_time_seconds))
        conn.close()
    except Exception as e:
        print(f"[WATCHDOG] Postgres log failed: {e}")


def notify(event_key, event_type, title, fields=(), text="", incident_id=None):
    """Through the outbox; posted right here when the Notification Agent (which
    normally delivers it) is the part that is down. Container logs stay in
    healing_events: they can hold secrets, so they are never sent out."""
    send = emit if _agent_alive("notification") else emit_direct
    try:
        send(event_key, event_type, title, fields, text, incident_id=incident_id)
    except Exception as e:
        print(f"[WATCHDOG] notification failed: {redact(e)}")


def _paused(name: str) -> bool:
    try:
        return bool(redis_client.get(f"watchdog:paused:{name}"))
    except Exception:
        return False


def _in_grace() -> bool:
    return time.time() - STARTED_AT < STARTUP_GRACE_SECONDS


def estimated_recovery_seconds(agent_name: str):
    """Mean of this component's past successful restarts (healing_events),
    for the 'down' alert. None when it never recovered before."""
    try:
        conn = psycopg2.connect(settings.postgres_dsn(), connect_timeout=3)
        try:
            with conn.cursor() as cur:
                cur.execute("""SELECT AVG(recovery_time_seconds), COUNT(*) FROM (
                                   SELECT recovery_time_seconds FROM healing_events
                                   WHERE agent_name = %s AND event_type = 'restart'
                                     AND recovery_time_seconds IS NOT NULL
                                   ORDER BY id DESC LIMIT 20) recent""", (agent_name,))
                avg, n = cur.fetchone()
                return (round(float(avg), 1), int(n)) if avg is not None else None
        finally:
            conn.close()
    except Exception:
        return None


def container_uptime(container_name: str):
    """Seconds since the container last started (None if unknown)."""
    if not docker_client:
        return None
    try:
        c = docker_client.containers.get(container_name)
        c.reload()
        started = (c.attrs.get("State") or {}).get("StartedAt") or ""
        ts = datetime.fromisoformat(started[:26].rstrip("Z") + "+00:00") if started else None
        return (datetime.now(timezone.utc) - ts).total_seconds() if ts else None
    except Exception:
        return None


def container_info(container_name: str):
    """(exit_code, status, last 100 log lines)"""
    if not docker_client:
        return None, "unknown", "docker socket not mounted"
    try:
        c = docker_client.containers.get(container_name)
        c.reload()
        state = c.attrs.get("State", {})
        logs = c.logs(tail=100).decode("utf-8", errors="replace")
        return state.get("ExitCode"), state.get("Status"), logs
    except Exception as e:
        return None, "missing", f"could not inspect {container_name}: {e}"


def restart_container(container_name: str) -> bool:
    if not docker_client:
        return False
    try:
        c = docker_client.containers.get(container_name)
        c.restart(timeout=10)
        return True
    except Exception as e:
        print(f"[WATCHDOG] docker restart {container_name} failed: {e}")
        return False


def _orchestrator_alive() -> bool:
    try:
        r = requests.get(f"{ORCHESTRATOR_URL}/health", timeout=5)
        return r.status_code == 200 and r.json().get("status") == "running"
    except requests.exceptions.RequestException:
        return False


def _agent_alive(agent_name: str) -> bool:
    try:
        return redis_client.get(REDIS_AGENT_HEARTBEAT.format(name=agent_name)) is not None
    except Exception:
        return False


# ============================================
# RESTART + RECOVERY CONFIRMATION
# ============================================

def heal(name: str, container_name: str, alive_check):
    now = time.time()
    if now - _last_restart.get(name, 0) < RESTART_COOLDOWN_SECONDS:
        return

    exit_code, status, logs = container_info(container_name)
    if status in ("created", "restarting", "removing"):
        # docker compose (or Docker's restart policy) is already handling it
        print(f"[WATCHDOG] {name} is {status} - leaving it to Docker")
        return
    uptime = container_uptime(container_name) if status == "running" else None
    if uptime is not None and uptime < STARTUP_GRACE_SECONDS:
        # (re)started moments ago, e.g. by docker compose: still loading,
        # not dead. Restarting it now would only start the load again.
        print(f"[WATCHDOG] {name} not answering yet, but its container started {uptime:.0f}s ago - waiting")
        return
    log_summary = redact((logs or "")[-1500:])
    print(f"[WATCHDOG] {name} DOWN (container={container_name} status={status} exit={exit_code}) "
          f"- restarting")
    _last_restart[name] = now
    episode = f"{name}:{int(_first_miss_time.get(name, now))}"
    attempt = f"{name}:{int(now)}"
    estimate = estimated_recovery_seconds(name)
    notify(f"down:{episode}", "agent_down", f"{name} is down",
           [("Container", container_name), ("State", status), ("Exit code", exit_code),
            ("Estimated recovery", f"about {estimate[0]}s (mean of the last {estimate[1]} restarts)"
             if estimate else "unknown (no earlier restart recorded)")],
           "The watchdog is restarting it.")

    if not restart_container(container_name):
        log_healing_event(name, "restart_failed", exit_code, log_summary)
        notify(f"restartfail:{attempt}", "human_escalation", f"{name} is down and could not be restarted",
               [("Container", container_name), ("State", status)], "A person must fix it.")
        return

    recovered = False
    for _ in range(RECOVERY_WAIT_SECONDS):
        time.sleep(1)
        if alive_check():
            recovered = True
            break

    recovery_time = round(time.time() - _first_miss_time.get(name, now), 2) if recovered else None
    log_healing_event(name, "restart", exit_code, log_summary, recovery_time)
    notify(f"restart:{attempt}", "agent_restarted" if recovered else "agent_down",
           f"{name} was restarted" if recovered else f"{name} was restarted but is not answering",
           [("Container", container_name),
            ("Recovered in", f"{recovery_time}s" if recovered else f"not within {RECOVERY_WAIT_SECONDS}s")])
    if recovered:
        print(f"[WATCHDOG] {name} recovered in {recovery_time}s")
        _first_miss_time.pop(name, None)
        _consecutive_failures[name] = 0
    else:
        _consecutive_failures[name] = _consecutive_failures.get(name, 0) + 1
        if _consecutive_failures[name] >= REPEATED_FAILURE_THRESHOLD:
            notify(f"escalate:{attempt}", "human_escalation", f"{name} keeps failing",
                   [("Failed recoveries", _consecutive_failures[name])], "A person must fix it.")


# ============================================
# 1. AGENT HEARTBEATS
# ============================================

def check_agent_heartbeats():
    for agent_name, container_name in AGENT_CONTAINER_MAP.items():
        if _paused(agent_name):
            continue
        if _agent_alive(agent_name):
            _first_miss_time.pop(agent_name, None)
            continue
        _first_miss_time.setdefault(agent_name, time.time() - AGENT_HEARTBEAT_TTL)
        heal(agent_name, container_name, lambda a=agent_name: _agent_alive(a))


# ============================================
# 2. ORPHANED TASKS
# ============================================

def check_orphan_tasks():
    for agent_name in AGENT_CONTAINER_MAP:
        key = f"agent:{agent_name}:in_progress"
        threshold = int(AGENT_ORPHAN_SECONDS_OVERRIDES.get(agent_name, TASK_ORPHAN_SECONDS))
        try:
            claims = redis_client.lrange(key, 0, -1)
        except Exception as e:
            print(f"[WATCHDOG] Redis error reading {key}: {e}")
            continue

        for claim_json in claims:
            try:
                claim = json.loads(claim_json)
                claimed_at = datetime.fromisoformat(claim["claimed_at"])
                if claimed_at.tzinfo is None:
                    claimed_at = claimed_at.replace(tzinfo=timezone.utc)
                age = (datetime.now(timezone.utc) - claimed_at).total_seconds()
                task_id = claim["task_id"]
            except Exception:
                continue

            if age < threshold or _agent_alive(agent_name):
                continue

            status = redis_client.get(f"task_status:{task_id}")
            redis_client.lrem(key, 1, claim_json)
            if status in ("completed", "failed"):
                continue
            redis_client.setex(f"task_status:{task_id}", 86400, "pending")
            redis_client.delete(f"task_claimed_at:{task_id}")
            print(f"[WATCHDOG] ORPHAN task={task_id} agent={agent_name} age={int(age)}s -> requeued")
            log_healing_event(agent_name, "orphan_requeued",
                              log_summary=f"task {task_id} (incident {claim.get('incident_id')}) "
                                          f"requeued after {int(age)}s")
            notify(f"requeue:{task_id}:{claim['claimed_at']}", "task_requeued", "A task was put back in the queue",
                   [("Agent", agent_name), ("Task", claim.get("action")), ("Incident", claim.get("incident_id")),
                    ("Why", f"the agent died {int(age)}s ago")], incident_id=claim.get("incident_id"))


# ============================================
# 3. ORCHESTRATOR + CHECKPOINT RESUME
# ============================================

def check_orchestrator():
    if _paused("orchestrator"):
        return
    if _orchestrator_alive():
        _first_miss_time.pop("orchestrator", None)
        resume_inflight_incidents()
        return
    _first_miss_time.setdefault("orchestrator", time.time())
    heal("orchestrator", ORCHESTRATOR_CONTAINER, _orchestrator_alive)
    if _orchestrator_alive():
        resume_inflight_incidents(force=True)


def resume_inflight_incidents(force: bool = False):
    """An incident still marked orchestrator:inflight:{id} with no plan was
    interrupted mid-reasoning. The orchestrator also resumes these itself on
    startup; this catches the rest (e.g. a worker thread that died). Markers
    younger than 3 minutes are left alone unless force=True - they are
    probably still being reasoned about."""
    resumed = 0
    for key in redis_client.scan_iter("orchestrator:inflight:*"):
        incident_id = key.split(":", 2)[2]
        if redis_client.exists(f"taskplan:{incident_id}") or redis_client.exists(f"taskplan_archive:{incident_id}"):
            redis_client.delete(key)
            continue
        if redis_client.exists(f"incident_processing:{incident_id}"):
            continue  # a worker holds the processing lock right now
        marked = redis_client.get(key)
        try:
            age = (datetime.now() - datetime.fromisoformat(marked)).total_seconds()
        except Exception:
            age = 10 ** 6
        if not force and age < 180:
            continue
        with _resume_lock:
            if incident_id in _resuming:
                continue
            _resuming.add(incident_id)
        # Resuming may run the LLM; never block the heartbeat loop on it
        threading.Thread(target=_resume_one, args=(incident_id,), daemon=True).start()
        resumed += 1
    if resumed:
        notify(f"resume:{int(time.time())}", "workflow_resumed",
               f"Resuming {resumed} interrupted incident(s) from their checkpoints")


def _resume_one(incident_id: str):
    try:
        r = requests.post(f"{ORCHESTRATOR_URL}/checkpoints/resume",
                          json={"incident_id": incident_id}, timeout=600)
        print(f"[WATCHDOG] resume {incident_id}: HTTP {r.status_code} {r.text[:120]}")
        if r.status_code == 200:
            log_healing_event("orchestrator", "checkpoint_resume",
                              log_summary=f"incident {incident_id}: {r.json().get('status')} "
                                          f"via {r.json().get('planner', '-')}")
    except requests.exceptions.RequestException as e:
        print(f"[WATCHDOG] could not resume {incident_id}: {e}")
    finally:
        with _resume_lock:
            _resuming.discard(incident_id)


# ============================================
# MAIN LOOP
# ============================================

def main():
    print("=" * 60)
    print("PROTEGO Self-Healing Watchdog")
    print(f"agents: {AGENT_CONTAINER_MAP}")
    print(f"orchestrator: {ORCHESTRATOR_CONTAINER} ({ORCHESTRATOR_URL})")
    print(f"poll={POLL_INTERVAL_SECONDS}s grace={STARTUP_GRACE_SECONDS}s cooldown={RESTART_COOLDOWN_SECONDS}s")
    print("=" * 60)

    while True:
        start = time.time()
        try:
            redis_client.setex("watchdog:heartbeat", POLL_INTERVAL_SECONDS * 3, datetime.utcnow().isoformat())
            if not _in_grace():
                check_agent_heartbeats()
                check_orphan_tasks()
                check_orchestrator()
        except Exception:
            traceback.print_exc()
        time.sleep(max(0, POLL_INTERVAL_SECONDS - (time.time() - start)))


if __name__ == "__main__":
    main()
