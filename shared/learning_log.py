"""Records what the Learning Agent and the ChromaDB memory really did, one row
per step, in the learning_events table. The dashboard reads it.

record() never raises and never blocks for long: losing an activity row must
not stop an incident from being learned."""

import json
import time

import psycopg2

from shared import settings
from shared.redact import redact


def record(stage: str, status: str = "ok", incident_id=None, detail: str = "",
           duration_ms=None, actor: str = "learning", **data):
    try:
        conn = psycopg2.connect(settings.postgres_dsn(), connect_timeout=3)
        try:
            with conn, conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO learning_events
                           (incident_id, stage, status, actor, detail, duration_ms, data)
                       VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                    (incident_id, stage, status, actor, redact(detail)[:1000] if detail else None,
                     None if duration_ms is None else int(duration_ms),
                     json.dumps(data, default=str)))
        finally:
            conn.close()
    except Exception as e:
        print(f"[learning-log] could not record {stage}: {type(e).__name__}")


class timer:
    """with timer() as t: ...  then t.ms"""
    def __enter__(self):
        self._t = time.monotonic()
        self.ms = None
        return self

    def __exit__(self, *exc):
        self.ms = round((time.monotonic() - self._t) * 1000)
        return False
