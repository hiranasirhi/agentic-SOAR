"""Diagnose the TheHive integration from inside the container network.

  docker compose exec notification python -m shared.thehive_check
  docker compose exec notification python -m shared.thehive_check --write-probe

--write-probe also creates a clearly named test case and deletes it again.
Prints each step and the advice for the first failing one; never prints the
API key. Exit code 0 only when every step passed.
"""

import json
import sys

from shared import thehive_client as hive


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    result = hive.diagnose(write_probe="--write-probe" in argv)
    if "--json" in argv:
        print(json.dumps(result, indent=2))
    else:
        print(f"TheHive at {result['host']}:{result['port']}  status: {result['status']}")
        for s in result["steps"]:
            print(f"  [{'ok' if s['ok'] else 'FAIL'}] {s['step']}: {s['detail']}")
        if result.get("advice"):
            print(f"\nWhat to do: {result['advice']}")
    return 0 if result["status"] == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
