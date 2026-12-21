#!/usr/bin/env python3
"""
Wazuh -> PROTEGO push integration.

The Wazuh integrator runs this once per alert that matches the <integration>
block in ossec.conf:   custom-protego <alert_file> <api_key> <hook_url>
It POSTs the alert JSON to PROTEGO's ingest endpoint (wazuh-poller, port 8090),
which publishes it to Kafka `raw-alerts` immediately: no indexer refresh delay and
no polling interval. The poller still runs, so an alert lost here (PROTEGO down)
is picked up from the indexer later.

Only the standard library is used (Wazuh's bundled Python has no `requests`).
"""
import json
import sys
import urllib.request

TIMEOUT_SECONDS = 5


def main(argv):
    if len(argv) < 4:
        print("usage: custom-protego <alert_file> <api_key> <hook_url>", file=sys.stderr)
        return 2
    alert_file, api_key, hook_url = argv[1], argv[2], argv[3]
    with open(alert_file, encoding="utf-8", errors="replace") as f:
        alert = json.load(f)
    request = urllib.request.Request(
        hook_url, data=json.dumps(alert).encode("utf-8"), method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            response.read()
        return 0
    except Exception as e:  # the poller is the safety net; never block Wazuh
        print(f"custom-protego: delivery failed: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
