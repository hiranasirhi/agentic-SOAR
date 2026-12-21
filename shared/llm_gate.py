"""
Priority for the one local GPU (Ollama serves one model, one request at a time).

Incident planning (orchestrator) is on the MTTR path; report writing
(notification analyst report, learning post-mortem) is not. Measured on the
lab host: decisions queued behind long report generations and hit the 120 s
timeout. So:

  urgent()      the orchestrator holds a Redis key while it waits for or runs
                a decision (key with TTL: a crashed holder cannot block forever)
  background()  report writers wait until no urgent key exists, then take a
                single background slot (one report on the GPU at a time)

Nothing is dropped: a background caller waits up to LLM_BACKGROUND_MAX_WAIT
seconds and then runs anyway.
"""
import contextlib
import time
import uuid

from shared import settings

URGENT_PREFIX = "llm:urgent:"
BACKGROUND_LOCK = "llm:background"
URGENT_TTL = settings.env_int("LLM_URGENT_TTL_SECONDS", default=300)
BACKGROUND_MAX_WAIT = settings.env_int("LLM_BACKGROUND_MAX_WAIT", default=900)
BACKGROUND_LOCK_TTL = settings.env_int("LLM_BACKGROUND_LOCK_TTL", default=600)


def _client():
    import redis
    return redis.Redis(host=settings.REDIS_HOST, port=settings.REDIS_PORT, decode_responses=True,
                       socket_connect_timeout=3, socket_timeout=5)


def urgent_pending(r) -> bool:
    for _ in r.scan_iter(match=URGENT_PREFIX + "*", count=100):
        return True
    return False


@contextlib.contextmanager
def urgent(r=None):
    """Mark an incident decision as waiting/running. Never raises on Redis errors."""
    key = URGENT_PREFIX + uuid.uuid4().hex
    try:
        r = r or _client()
        r.setex(key, URGENT_TTL, "1")
    except Exception:
        r = None
    try:
        yield
    finally:
        if r is not None:
            try:
                r.delete(key)
            except Exception:
                pass


@contextlib.contextmanager
def background(r=None, max_wait: float = None, clock=time.monotonic, sleep=time.sleep):
    """Wait for urgent work to clear and for the background slot. Yields the
    seconds waited. If Redis is unavailable the call simply runs."""
    max_wait = BACKGROUND_MAX_WAIT if max_wait is None else max_wait
    token = uuid.uuid4().hex
    start = clock()
    held = False
    try:
        r = r or _client()
        while clock() - start < max_wait:
            if not urgent_pending(r) and r.set(BACKGROUND_LOCK, token, nx=True, ex=BACKGROUND_LOCK_TTL):
                held = True
                break
            sleep(0.5)
    except Exception:
        r = None
    try:
        yield clock() - start
    finally:
        if held and r is not None:
            try:
                if r.get(BACKGROUND_LOCK) == token:
                    r.delete(BACKGROUND_LOCK)
            except Exception:
                pass
