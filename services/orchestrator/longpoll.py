"""
Long-poll for agent task dispatch.

Agents used to poll every AGENT_POLL_INTERVAL (5 s), so each hop of a plan
(triage/investigation -> response/containment -> notification) waited up to
5 s for the next poll. Now an agent may ask with ?wait=N: the request is held
until a task for it is ready or N seconds pass. Whatever changes task state (a
plan stored, a result received, an approval released) calls wake(); a 1 s
re-check covers any path that does not.
"""
import threading
import time


class Notifier:
    def __init__(self, max_wait: float = 25.0, recheck: float = 1.0, clock=time.monotonic):
        self.max_wait = max_wait
        self.recheck = recheck
        self.clock = clock
        self._cv = threading.Condition()
        self._version = 0

    def wake(self):
        with self._cv:
            self._version += 1
            self._cv.notify_all()

    def wait_for(self, fetch, wait: float = 0):
        """fetch() -> {"tasks": [...]}. Returns the first non-empty result, or
        the last (empty) one when `wait` (capped at max_wait) runs out."""
        try:
            wait = float(wait or 0)
        except (TypeError, ValueError):
            wait = 0.0
        deadline = self.clock() + max(0.0, min(wait, self.max_wait))
        while True:
            with self._cv:
                seen = self._version
            result = fetch()
            remaining = deadline - self.clock()
            if (result or {}).get("tasks") or remaining <= 0:
                return result
            with self._cv:
                if self._version == seen:
                    self._cv.wait(timeout=min(self.recheck, remaining))


class PrioritySlots:
    """A semaphore whose waiters are served lowest priority value first
    (FIFO within one priority). Used for the GPU: incidents in the
    auto-respond band (severity 1-8, on the MTTR target) are planned before
    severity 9-10 ones, which wait for an analyst's approval anyway."""

    def __init__(self, slots: int = 1):
        import heapq
        import itertools
        self._heapq = heapq
        self._seq = itertools.count()
        self._free = max(1, slots)
        self._waiting = []
        self._cv = threading.Condition()

    def acquire(self, priority: int = 0):
        with self._cv:
            entry = (priority, next(self._seq))
            self._heapq.heappush(self._waiting, entry)
            while not (self._free > 0 and self._waiting[0] == entry):
                self._cv.wait()
            self._heapq.heappop(self._waiting)
            self._free -= 1
            self._cv.notify_all()

    def release(self):
        with self._cv:
            self._free += 1
            self._cv.notify_all()

    def slot(self, priority: int = 0):
        outer = self

        class _Slot:
            def __enter__(self):
                outer.acquire(priority)

            def __exit__(self, *exc):
                outer.release()
                return False
        return _Slot()
