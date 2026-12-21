"""
shared/timing.py: stage timestamps for the MTTD / MTTR breakdown.

Two halves:

  * Pipeline services stamp the event itself (`pipeline_ts`, epoch seconds,
    UTC wall clock) as it passes, so the incident that reaches the orchestrator
    carries its own history: alert time, poller pick-up, normalizer in/out,
    enricher in/out, detection in/out. One clock domain per container host, so
    the differences between these stamps are exact on one host.

  * After that, the orchestrator, agents and verification service record one
    row per stage in PostgreSQL `incident_timings`, through `record()`. That
    table drives GET /api/metrics/latency and the dashboard breakdown.

Stage names (in order):
  attack_event      the alert's own timestamp (Wazuh / Suricata event time)
  poller_fetched    the poller (or push endpoint) received the alert
  normalizer_in / normalizer_out / enricher_in / enricher_out
  detection_in / detection_out (= published to `incidents`)
  orchestrator_received   plan_started   rag_done   llm_done   plan_ready
  triage_done   investigation_done   approval_requested   approval_decided
  response_done   containment_done   verified_ok   notification_done   closed

Durations inside one process use time.monotonic(); these wall-clock stamps
are only compared across stages. Lab VMs must run NTP (or chrony) against the
host: the `attack_event` stamp comes from the victim's clock.
"""

import time
from datetime import datetime, timezone

PIPELINE_KEY = "pipeline_ts"

STAGES = (
    "attack_event", "poller_fetched", "normalizer_in", "normalizer_out", "enricher_in",
    "enricher_out", "detection_in", "detection_out", "orchestrator_received", "plan_started",
    "rag_done", "llm_done", "plan_ready", "triage_done", "investigation_done",
    "approval_requested", "approval_decided", "response_done", "containment_done",
    "verified_ok", "notification_done", "closed",
)


def stamp(event: dict, stage: str, ts: float = None) -> dict:
    """Add a stage timestamp to an event in flight (first value wins)."""
    if isinstance(event, dict):
        stamps = event.get(PIPELINE_KEY)
        if not isinstance(stamps, dict):
            stamps = {}
            event[PIPELINE_KEY] = stamps
        stamps.setdefault(stage, float(ts if ts is not None else time.time()))
    return event


def parse_event_time(value):
    """Alert timestamp (ISO 8601, with or without zone; naive = UTC) -> epoch."""
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip().replace("Z", "+00:00")
    # Wazuh writes +0000 (no colon), which fromisoformat accepts only on 3.11+
    if len(text) > 5 and text[-5] in "+-" and text[-4:].isdigit() and text[-3] != ":":
        text = text[:-2] + ":" + text[-2:]
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def to_datetime(ts: float) -> datetime:
    """Epoch -> naive UTC datetime (the convention of every TIMESTAMP column here)."""
    return datetime.fromtimestamp(float(ts), timezone.utc).replace(tzinfo=None)


def record(incident_id: str, stage: str, ts: float = None, detail: dict = None, conn=None):
    """One row in incident_timings (first value per stage wins). Never raises:
    timing must not be able to break incident handling."""
    if not incident_id or not stage:
        return False
    try:
        import json
        import psycopg2
        from shared.settings import postgres_dsn
        own = conn is None
        conn = conn or psycopg2.connect(postgres_dsn(), connect_timeout=3)
        try:
            with conn, conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO incident_timings (incident_id, stage, ts, detail) VALUES (%s, %s, %s, %s) "
                    "ON CONFLICT (incident_id, stage) DO NOTHING",
                    (incident_id, stage, to_datetime(ts if ts is not None else time.time()),
                     json.dumps(detail or {})))
        finally:
            if own:
                conn.close()
        return True
    except Exception as e:  # pragma: no cover - logged, never fatal
        print(f"[timing] could not record {stage} for {incident_id}: {e}")
        return False


_executor = None


def record_async(incident_id: str, stage: str, ts: float = None, detail: dict = None):
    """record() off the hot path (the timestamp is taken now, the write later)."""
    global _executor
    ts = ts if ts is not None else time.time()
    try:
        if _executor is None:
            from concurrent.futures import ThreadPoolExecutor
            _executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="timing")
        _executor.submit(record, incident_id, stage, ts, detail)
    except Exception as e:  # pragma: no cover
        print(f"[timing] could not queue {stage} for {incident_id}: {e}")


def record_many(incident_id: str, stamps: dict, conn=None):
    """Write every pipeline stamp an incident carried in (one connection)."""
    if not stamps:
        return
    try:
        import psycopg2
        from shared.settings import postgres_dsn
        own = conn is None
        conn = conn or psycopg2.connect(postgres_dsn(), connect_timeout=3)
        try:
            for stage, ts in stamps.items():
                if stage in STAGES and ts:
                    record(incident_id, stage, ts, conn=conn)
        finally:
            if own:
                conn.close()
    except Exception as e:  # pragma: no cover
        print(f"[timing] could not record pipeline stamps for {incident_id}: {e}")
