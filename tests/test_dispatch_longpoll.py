"""Long-poll dispatch: an agent waiting for work gets it as soon as it is
ready, not at its next poll; an idle wait ends on time."""
import threading
import time

from orchestrator.longpoll import Notifier


def test_returns_at_once_when_work_is_ready():
    n = Notifier()
    t = time.monotonic()
    assert n.wait_for(lambda: {"tasks": [1]}, wait=10) == {"tasks": [1]}
    assert time.monotonic() - t < 0.1


def test_no_wait_means_plain_poll():
    calls = []
    n = Notifier()
    assert n.wait_for(lambda: calls.append(1) or {"tasks": []}, wait=0) == {"tasks": []}
    assert len(calls) == 1


def test_wake_delivers_new_work_quickly():
    n = Notifier(recheck=5.0)        # long recheck: only wake() can make it fast
    ready = {"tasks": []}

    def later():
        time.sleep(0.2)
        ready["tasks"] = ["task"]
        n.wake()
    threading.Thread(target=later).start()
    t = time.monotonic()
    out = n.wait_for(lambda: dict(ready), wait=10)
    took = time.monotonic() - t
    assert out == {"tasks": ["task"]} and 0.15 < took < 1.0


def test_recheck_catches_work_without_wake():
    n = Notifier(recheck=0.1)
    start = time.monotonic()
    out = n.wait_for(lambda: {"tasks": ["x"]} if time.monotonic() - start > 0.3 else {"tasks": []}, wait=5)
    assert out == {"tasks": ["x"]} and time.monotonic() - start < 1.0


def test_idle_wait_ends_and_is_capped():
    n = Notifier(max_wait=0.3, recheck=0.1)
    t = time.monotonic()
    assert n.wait_for(lambda: {"tasks": []}, wait=60) == {"tasks": []}
    assert 0.25 < time.monotonic() - t < 1.0


def test_bad_wait_value_is_treated_as_zero():
    n = Notifier()
    assert n.wait_for(lambda: {"tasks": []}, wait="soon") == {"tasks": []}


def test_priority_slots_serve_lower_priority_value_first():
    from orchestrator.longpoll import PrioritySlots
    slots = PrioritySlots(1)
    order = []
    slots.acquire(0)                                   # the GPU is busy
    threads = []
    for name, prio in (("sev10-a", 1), ("sev9-b", 1), ("sev8-c", 0), ("sev7-d", 0)):
        def run(n=name, p=prio):
            with slots.slot(p):
                order.append(n)
        t = threading.Thread(target=run)
        t.start()
        threads.append(t)
        time.sleep(0.05)                               # arrival order: a, b, c, d
    slots.release()
    for t in threads:
        t.join(2)
    assert order == ["sev8-c", "sev7-d", "sev10-a", "sev9-b"]
