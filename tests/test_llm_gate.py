"""GPU priority between incident planning (urgent) and report writing
(background): reports wait while a decision waits or runs, one report at a
time, and nothing waits forever."""
from fakes import FakeRedis
from shared import llm_gate


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def test_background_waits_for_urgent_work():
    r, clock = FakeRedis(), Clock()
    with llm_gate.urgent(r):
        assert llm_gate.urgent_pending(r)
        r_ = r
        # an urgent key disappears after 3 s (the decision finished)
        orig_sleep = clock.sleep

        def sleep(s):
            orig_sleep(s)
            if clock.t >= 3:
                for k in list(r_.kv):
                    if k.startswith(llm_gate.URGENT_PREFIX):
                        del r_.kv[k]
        with llm_gate.background(r, max_wait=60, clock=clock, sleep=sleep) as waited:
            assert 3 <= waited < 4
            assert r.get(llm_gate.BACKGROUND_LOCK)
    assert not llm_gate.urgent_pending(r) and r.get(llm_gate.BACKGROUND_LOCK) is None


def test_one_background_job_at_a_time_and_no_endless_wait():
    r, clock = FakeRedis(), Clock()
    r.set(llm_gate.BACKGROUND_LOCK, "someone-else")
    with llm_gate.background(r, max_wait=5, clock=clock, sleep=clock.sleep) as waited:
        assert waited >= 5                    # gave up waiting and ran anyway
    assert r.get(llm_gate.BACKGROUND_LOCK) == "someone-else"   # not ours: not released


def test_redis_down_never_blocks():
    class Down:
        def setex(self, *a):
            raise ConnectionError

        def scan_iter(self, *a, **k):
            raise ConnectionError
    with llm_gate.urgent(Down()):
        pass
    with llm_gate.background(Down(), max_wait=5) as waited:
        assert waited < 1
