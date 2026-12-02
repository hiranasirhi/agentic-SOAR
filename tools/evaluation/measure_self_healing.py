"""
Self-Healing Recovery Time measurement — automation only, per your
correction: healing_events already has recovery_time_seconds computed and
written by the Watchdog on every real restart (miss_start -> confirmed
recovery). Nothing needs to change in the Watchdog itself.

This script:
  1. Deliberately kills a specialist agent container (controlled failure
     injection) through the local Docker socket.
  2. Waits for the Watchdog to detect + restart + confirm recovery on its
     own (no polling of the agent directly — that would just re-implement
     the Watchdog's own logic here).
  3. Reads the resulting row back from healing_events and reports
     recovery_time_seconds, exactly as the Watchdog computed it.

Usage:
  docker compose run --rm evaluation python measure_self_healing.py --agent triage
  docker compose run --rm evaluation python measure_self_healing.py --agent all --repeats 3
"""

import argparse
import os
import time
from datetime import datetime

import docker
import psycopg2
import psycopg2.extras

PG_DSN = os.environ.get("POSTGRES_DSN") or (
    f"host={os.environ.get('POSTGRES_HOST', 'postgres')} port={os.environ.get('POSTGRES_PORT', '5432')} "
    f"dbname={os.environ.get('POSTGRES_DB', 'soar_db')} user={os.environ.get('POSTGRES_USER', 'soar_user')} "
    f"password={os.environ.get('POSTGRES_PASSWORD', '')}"
)
CONTAINER_PREFIX = os.environ.get("WATCHDOG_CONTAINER_PREFIX", "protego-")
AGENT_CONTAINERS = {a: f"{CONTAINER_PREFIX}{a}" for a in
                    ["triage", "investigation", "response", "containment", "notification", "learning"]}
AGENT_CONTAINERS["orchestrator"] = f"{CONTAINER_PREFIX}orchestrator"

# heartbeat TTL (30s) + watchdog poll (10s) + restart + recovery wait (60s)
WAIT_FOR_WATCHDOG_SECONDS = int(os.environ.get("WAIT_FOR_WATCHDOG_SECONDS", "180"))
COOLDOWN_BETWEEN_RUNS = int(os.environ.get("SELF_HEAL_COOLDOWN_SECONDS", "75"))

_docker = docker.from_env()


def kill_agent(agent_name: str):
    container = AGENT_CONTAINERS[agent_name]
    print(f"[SELF-HEAL-TEST] docker kill {container} (controlled failure injection)")
    _docker.containers.get(container).kill()


def fetch_latest_healing_event(agent_name: str, after: datetime):
    """Polls healing_events for the row the Watchdog writes once it confirms
    (or fails to confirm) recovery for this agent, created after `after`."""
    deadline = time.time() + WAIT_FOR_WATCHDOG_SECONDS
    conn = psycopg2.connect(PG_DSN)
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            while time.time() < deadline:
                cur.execute(
                    """
                    SELECT * FROM healing_events
                    WHERE agent_name = %s AND recovered_at >= %s
                      AND event_type IN ('restart', 'restart_failed')
                    ORDER BY recovered_at DESC
                    LIMIT 1
                    """,
                    (agent_name, after),
                )
                row = cur.fetchone()
                if row:
                    return row
                time.sleep(5)
    finally:
        conn.close()
    return None


def run_single_test(agent_name: str):
    # healing_events.recovered_at is naive UTC (Postgres NOW() in a UTC container)
    injected_at = datetime.utcnow()
    kill_agent(agent_name)

    event = fetch_latest_healing_event(agent_name, injected_at)
    if event is None:
        print(f"[SELF-HEAL-TEST] {agent_name}: NO healing_events row appeared within "
              f"{WAIT_FOR_WATCHDOG_SECONDS}s — Watchdog may not have detected the kill, "
              f"or is still mid-recovery. Check watchdog logs.")
        return None

    if event["recovery_time_seconds"] is None:
        print(f"[SELF-HEAL-TEST] {agent_name}: Watchdog logged event_type="
              f"'{event['event_type']}' but recovery was NOT confirmed "
              f"(exit_code={event['docker_exit_code']}). Recovery time: n/a")
        return event

    print(f"[SELF-HEAL-TEST] {agent_name}: recovered in "
          f"{event['recovery_time_seconds']:.1f}s (event_type={event['event_type']})")
    return event


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--agent", required=True, choices=list(AGENT_CONTAINERS) + ["all"])
    parser.add_argument("--repeats", type=int, default=1)
    args = parser.parse_args()

    targets = list(AGENT_CONTAINERS) if args.agent == "all" else [args.agent]
    results = []

    for agent_name in targets:
        for i in range(args.repeats):
            print(f"\n[SELF-HEAL-TEST] === {agent_name} run {i+1}/{args.repeats} ===")
            result = run_single_test(agent_name)
            results.append((agent_name, result))
            # cooldown between injections so the Watchdog's own restart cooldown
            # (RESTART_COOLDOWN_SECONDS) doesn't suppress the next kill's restart
            time.sleep(COOLDOWN_BETWEEN_RUNS)  # > WATCHDOG_RESTART_COOLDOWN_SECONDS (60s)
            
    print("\n=== SUMMARY ===")
    for agent_name, event in results:
        if event and event.get("recovery_time_seconds") is not None:
            print(f"  {agent_name:15s}: {event['recovery_time_seconds']:.1f}s")
        else:
            print(f"  {agent_name:15s}: NOT CONFIRMED")

    print("\nFor the full historical picture (not just this run), query directly:")
    print("  SELECT agent_name, recovery_time_seconds, recovered_at FROM healing_events "
          "WHERE event_type = 'restart' ORDER BY recovered_at DESC;")


if __name__ == "__main__":
    main()
