"""
Wazuh ingestion (Layer 1 -> Layer 2): two paths into Kafka `raw-alerts`.

1. PUSH (lowest latency, optional). The Wazuh manager's integrator calls
   deploy/wazuh/custom-protego for every alert, which POSTs it here:
       POST http://<host>:8090/wazuh/alert   Authorization: Bearer <INGEST_TOKEN>
   The alert is in Kafka within milliseconds of Wazuh raising it: no indexer
   refresh, no polling interval. Disabled while INGEST_TOKEN is empty.

2. POLL (always on: catch-up and reconciliation). Every WAZUH_POLL_INTERVAL
   seconds (default 2; the proposal's design used 10) the indexer is queried
   for alerts newer than the last checkpoint MINUS an overlap window, so an
   alert indexed late (indexer refresh, Filebeat batching) with an older
   @timestamp is not skipped. Alerts already sent (by either path) are
   remembered by id and not sent twice; the normalizer deduplicates by id
   as well. A full page is followed immediately by the next page.

The checkpoint lives on the poller-state volume, so a restart resumes where it
stopped instead of losing or replaying alerts.

Suricata EVE alerts reach Wazuh through the Wazuh agent, so they arrive here as
Wazuh alerts too.
"""

import collections
import hmac
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests
import urllib3
from kafka import KafkaProducer
from requests.auth import HTTPBasicAuth

sys.stdout.reconfigure(line_buffering=True)
sys.path.insert(0, "/app")

from shared import timing
from shared.constants import TOPIC_RAW_ALERTS
from shared.settings import KAFKA_BOOTSTRAP_SERVERS, env, env_int

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

WAZUH_INDEXER_URL = env("WAZUH_INDEXER_URL", "ELASTICSEARCH_URL", default="").rstrip("/")
WAZUH_USERNAME = env("WAZUH_INDEXER_USER", "WAZUH_USERNAME", "ELASTICSEARCH_USER", default="admin")
WAZUH_PASSWORD = env("WAZUH_INDEXER_PASS", "WAZUH_PASSWORD", "ELASTICSEARCH_PASS", default="")
WAZUH_INDEX_PATTERN = env("WAZUH_INDEX_PATTERN", default="wazuh-alerts-*")
POLL_BATCH_SIZE = env_int("WAZUH_POLL_BATCH_SIZE", default=500)
POLL_INTERVAL = float(env("WAZUH_POLL_INTERVAL", default="2"))
POLL_OVERLAP_SECONDS = env_int("WAZUH_POLL_OVERLAP_SECONDS", default=30)
REQUEST_TIMEOUT = float(env("WAZUH_POLL_TIMEOUT", default="5"))

INGEST_TOKEN = env("INGEST_TOKEN", default="")
INGEST_PORT = env_int("INGEST_PORT", default=8090)
INGEST_MAX_BYTES = env_int("INGEST_MAX_BYTES", default=2_000_000)

STATE_DIR = env("POLLER_STATE_DIR", default="/data")
LAST_TIMESTAMP_FILE = os.path.join(STATE_DIR, "last_poll_timestamp.txt")

STATS = {"pushed": 0, "polled": 0, "skipped_seen": 0, "push_rejected": 0}


class SeenIds:
    """Bounded memory of alert ids already sent (shared by both paths)."""

    def __init__(self, size=50_000):
        self.size = size
        self.ids = collections.OrderedDict()
        self.lock = threading.Lock()

    def add(self, alert_id) -> bool:
        """True if new (and remember it), False if already sent."""
        if not alert_id:
            return True
        with self.lock:
            if alert_id in self.ids:
                self.ids.move_to_end(alert_id)
                return False
            self.ids[alert_id] = None
            if len(self.ids) > self.size:
                self.ids.popitem(last=False)
            return True


SEEN = SeenIds()


def make_producer():
    while True:
        try:
            producer = KafkaProducer(
                bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
                value_serializer=lambda m: json.dumps(m, default=str).encode("utf-8"),
                acks="all", linger_ms=0, retries=5,
            )
            print(f"[POLLER] Kafka connected: {KAFKA_BOOTSTRAP_SERVERS}")
            return producer
        except Exception as e:
            print(f"[POLLER] Kafka not ready ({e}) - retrying in 5s")
            time.sleep(5)


def publish(producer, alert: dict, path: str) -> bool:
    """Send one alert unless it was already sent. True if sent."""
    if not SEEN.add(alert.get("id")):
        STATS["skipped_seen"] += 1
        return False
    timing.stamp(alert, "poller_fetched")
    alert.setdefault("_ingest", path)
    producer.send(TOPIC_RAW_ALERTS, alert)
    STATS["pushed" if path == "push" else "polled"] += 1
    return True


# ---------------------------------------------------------------- poll path

def get_last_timestamp():
    try:
        with open(LAST_TIMESTAMP_FILE) as f:
            return f.read().strip() or None
    except FileNotFoundError:
        return None


def save_timestamp(value):
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = LAST_TIMESTAMP_FILE + ".tmp"
    with open(tmp, "w") as f:
        f.write(value)
    os.replace(tmp, LAST_TIMESTAMP_FILE)


def build_query(last_timestamp, search_after=None):
    if last_timestamp:
        # overlap: re-read the last POLL_OVERLAP_SECONDS (late-indexed alerts)
        lower = {"gte": last_timestamp + f"||-{POLL_OVERLAP_SECONDS}s"}
    else:
        lower = {"gte": "now-1m"}
    query = {
        "size": POLL_BATCH_SIZE,
        "sort": [{"@timestamp": "asc"}, {"_id": "asc"}],
        "query": {"range": {"@timestamp": lower}},
    }
    if search_after:
        query["search_after"] = search_after
    return query


def poll_once(producer, session=requests) -> int:
    last = get_last_timestamp()
    sent, search_after, newest = 0, None, last
    while True:
        response = session.get(
            f"{WAZUH_INDEXER_URL}/{WAZUH_INDEX_PATTERN}/_search",
            auth=HTTPBasicAuth(WAZUH_USERNAME, WAZUH_PASSWORD),
            json=build_query(last, search_after), verify=False, timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        hits = response.json().get("hits", {}).get("hits", [])
        for hit in hits:
            alert = hit["_source"]
            alert.setdefault("id", hit.get("_id"))
            if publish(producer, alert, "poll"):
                sent += 1
            ts = alert.get("@timestamp")
            if ts and (newest is None or ts > newest):
                newest = ts
        if len(hits) < POLL_BATCH_SIZE:
            break
        search_after = hits[-1].get("sort")      # next page right away
        if not search_after:
            break
    producer.flush()
    if newest and newest != last:
        save_timestamp(newest)
    return sent


def poll_loop(producer):
    if not WAZUH_INDEXER_URL:
        print("[POLLER] WAZUH_INDEXER_URL / ELASTICSEARCH_URL not set - polling disabled "
              "(set it to the Wazuh indexer, e.g. https://192.168.56.10:9200).")
        return
    print(f"[POLLER] polling {WAZUH_INDEXER_URL}/{WAZUH_INDEX_PATTERN} every {POLL_INTERVAL}s "
          f"(overlap {POLL_OVERLAP_SECONDS}s) -> '{TOPIC_RAW_ALERTS}'")
    session = requests.Session()
    errors = 0
    while True:
        started = time.monotonic()
        try:
            sent = poll_once(producer, session)
            if sent:
                print(f"[POLLER] sent {sent} alert(s) (totals {STATS})")
            errors = 0
        except Exception as e:
            errors += 1
            if errors == 1 or errors % 30 == 0:
                print(f"[POLLER] poll error (x{errors}): {e}")
        time.sleep(max(0.0, POLL_INTERVAL - (time.monotonic() - started)))


# ---------------------------------------------------------------- push path

def make_handler(producer):
    class Handler(BaseHTTPRequestHandler):
        server_version = "protego-ingest"

        def log_message(self, *args):   # quiet; errors are printed below
            pass

        def _reply(self, code, body):
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == "/health":
                return self._reply(200, {"status": "ok", "push_enabled": bool(INGEST_TOKEN), **STATS})
            self._reply(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/wazuh/alert":
                return self._reply(404, {"error": "not found"})
            supplied = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            if not INGEST_TOKEN or not hmac.compare_digest(supplied, INGEST_TOKEN):
                STATS["push_rejected"] += 1
                return self._reply(401, {"error": "unauthorized"})
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > INGEST_MAX_BYTES:
                return self._reply(413, {"error": "empty or too large"})
            body = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                alerts = [json.loads(line) for line in body.splitlines() if line.strip()] \
                    if not body.lstrip().startswith("[") else json.loads(body)
            except json.JSONDecodeError:
                return self._reply(400, {"error": "invalid JSON"})
            accepted = 0
            for alert in alerts:
                if isinstance(alert, dict) and alert.get("rule"):
                    if publish(producer, alert, "push"):
                        accepted += 1
            producer.flush(timeout=5)
            self._reply(200, {"accepted": accepted, "received": len(alerts)})

    return Handler


def serve_push(producer):
    server = ThreadingHTTPServer(("0.0.0.0", INGEST_PORT), make_handler(producer))
    state = "enabled" if INGEST_TOKEN else "DISABLED (set INGEST_TOKEN)"
    print(f"[POLLER] push endpoint on :{INGEST_PORT}/wazuh/alert - {state}")
    server.serve_forever()


def main():
    producer = make_producer()
    threading.Thread(target=serve_push, args=(producer,), daemon=True).start()
    poll_loop(producer)
    while True:            # polling disabled: keep the push endpoint alive
        time.sleep(300)


if __name__ == "__main__":
    main()
