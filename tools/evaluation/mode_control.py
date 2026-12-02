"""
Switches which dispatch path is live (single-host deployment):

  full      -> protego-orchestrator running, baseline-dispatcher stopped
  baseline  -> protego-orchestrator stopped, baseline-dispatcher running

Exactly one may consume `incidents`; both join the compose network as
`orchestrator`, so agents follow whichever one is up. Uses the local Docker
Engine through the mounted /var/run/docker.sock. While in baseline mode the
watchdog is told not to resurrect the orchestrator (watchdog:paused:orchestrator).
"""

import os
import time

import docker
import redis
import requests

ORCHESTRATOR_CONTAINER = os.environ.get("ORCHESTRATOR_CONTAINER", "protego-orchestrator")
BASELINE_CONTAINER = os.environ.get("BASELINE_CONTAINER", "baseline-dispatcher")
ORCHESTRATOR_HEALTH_URL = os.environ.get("ORCHESTRATOR_HEALTH_URL", "http://orchestrator:8000/health")

_docker = docker.from_env()
_r = redis.Redis(host=os.environ.get("REDIS_HOST", "redis"),
                 port=int(os.environ.get("REDIS_PORT", "6379")), decode_responses=True)


def _container(name):
    try:
        return _docker.containers.get(name)
    except docker.errors.NotFound:
        raise RuntimeError(
            f"container '{name}' does not exist. Create it once with: "
            f"docker compose --profile tools up --no-start {name if name != ORCHESTRATOR_CONTAINER else 'orchestrator'}"
        )


def _wait_healthy(timeout=120):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            r = requests.get(ORCHESTRATOR_HEALTH_URL, timeout=3)
            if r.status_code == 200 and r.json().get("status") == "running":
                return r.json()
        except requests.exceptions.RequestException:
            pass
        time.sleep(2)
    raise RuntimeError(f"nothing answered {ORCHESTRATOR_HEALTH_URL} within {timeout}s")


def stop_orchestrator():
    _r.set("watchdog:paused:orchestrator", "1", ex=7200)  # safety-net expiry
    print(f"[MODE] stopping {ORCHESTRATOR_CONTAINER}")
    _container(ORCHESTRATOR_CONTAINER).stop(timeout=15)


def start_orchestrator():
    print(f"[MODE] starting {ORCHESTRATOR_CONTAINER}")
    _container(ORCHESTRATOR_CONTAINER).start()
    health = _wait_healthy()
    if health.get("mode") == "baseline":
        raise RuntimeError("baseline-dispatcher is still answering as `orchestrator`")
    _r.delete("watchdog:paused:orchestrator")
    print("[MODE] orchestrator healthy")


def start_baseline_dispatcher():
    print(f"[MODE] starting {BASELINE_CONTAINER}")
    _container(BASELINE_CONTAINER).start()
    _wait_healthy(60)


def stop_baseline_dispatcher():
    try:
        c = _docker.containers.get(BASELINE_CONTAINER)
        if c.status == "running":
            print(f"[MODE] stopping {BASELINE_CONTAINER}")
            c.stop(timeout=10)
    except docker.errors.NotFound:
        pass


def set_mode(mode: str):
    if mode == "full":
        stop_baseline_dispatcher()
        start_orchestrator()
    elif mode == "baseline":
        stop_orchestrator()
        start_baseline_dispatcher()
    else:
        raise ValueError(f"unknown mode: {mode}")
    print(f"[MODE] now in '{mode}' mode")


if __name__ == "__main__":
    import sys
    set_mode(sys.argv[1] if len(sys.argv) > 1 else "full")
