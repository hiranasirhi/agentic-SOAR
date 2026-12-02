"""
Wazuh Poller (Layer 1 -> Layer 2)

Queries the Wazuh indexer (wazuh-alerts-*) every KAFKA_POLL_INTERVAL seconds
and publishes each new alert to the Kafka `raw-alerts` topic.

Suricata EVE alerts are shipped to the Wazuh manager by the Wazuh agent, so
they arrive here as Wazuh alerts too - no separate Suricata reader is needed.
"""

import json
import os
import sys
import time

import requests
import urllib3
from kafka import KafkaProducer
from requests.auth import HTTPBasicAuth

sys.stdout.reconfigure(line_buffering=True)
sys.path.insert(0, "/app")

from shared.constants import TOPIC_RAW_ALERTS, KAFKA_POLL_INTERVAL
from shared.settings import KAFKA_BOOTSTRAP_SERVERS, env

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# The Wazuh indexer IS the Elasticsearch/OpenSearch node from the proposal,
# so the same ELASTICSEARCH_* credentials are accepted.
WAZUH_INDEXER_URL = env("WAZUH_INDEXER_URL", "ELASTICSEARCH_URL", default="").rstrip("/")
WAZUH_USERNAME = env("WAZUH_INDEXER_USER", "WAZUH_USERNAME", "ELASTICSEARCH_USER", default="admin")
WAZUH_PASSWORD = env("WAZUH_INDEXER_PASS", "WAZUH_PASSWORD", "ELASTICSEARCH_PASS", default="")
WAZUH_INDEX_PATTERN = env("WAZUH_INDEX_PATTERN", default="wazuh-alerts-*")
POLL_BATCH_SIZE = int(env("WAZUH_POLL_BATCH_SIZE", default="500"))

STATE_DIR = env("POLLER_STATE_DIR", default="/data")
LAST_TIMESTAMP_FILE = os.path.join(STATE_DIR, "last_poll_timestamp.txt")


def make_producer():
    while True:
        try:
            producer = KafkaProducer(
                bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
                value_serializer=lambda m: json.dumps(m, default=str).encode("utf-8"),
            )
            print(f"[POLLER] Kafka connected: {KAFKA_BOOTSTRAP_SERVERS}")
            return producer
        except Exception as e:
            print(f"[POLLER] Kafka not ready ({e}) - retrying in 5s")
            time.sleep(5)


def get_last_timestamp():
    try:
        with open(LAST_TIMESTAMP_FILE, "r") as f:
            value = f.read().strip()
            return value or "now-1m"
    except FileNotFoundError:
        return "now-1m"


def save_timestamp(timestamp):
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(LAST_TIMESTAMP_FILE, "w") as f:
        f.write(timestamp)


def poll_alerts(producer):
    last_timestamp = get_last_timestamp()

    # `gt` (not `gte`) so the last alert of the previous batch is not resent
    # every cycle. The normalizer still deduplicates on the Wazuh alert id.
    range_op = "gte" if last_timestamp.startswith("now") else "gt"
    query = {
        "size": POLL_BATCH_SIZE,
        "sort": [{"@timestamp": "asc"}],
        "query": {"range": {"@timestamp": {range_op: last_timestamp}}},
    }

    response = requests.get(
        f"{WAZUH_INDEXER_URL}/{WAZUH_INDEX_PATTERN}/_search",
        auth=HTTPBasicAuth(WAZUH_USERNAME, WAZUH_PASSWORD),
        json=query,
        verify=False,
        timeout=10,
    )
    response.raise_for_status()

    hits = response.json().get("hits", {}).get("hits", [])
    if not hits:
        return 0

    for hit in hits:
        alert = hit["_source"]
        alert.setdefault("id", hit.get("_id"))
        producer.send(TOPIC_RAW_ALERTS, alert)
    producer.flush()

    save_timestamp(hits[-1]["_source"]["@timestamp"])
    return len(hits)


def main():
    if not WAZUH_INDEXER_URL:
        print("[POLLER] WAZUH_INDEXER_URL / ELASTICSEARCH_URL not set - nothing to poll. "
              "Set it in .env to the Wazuh indexer VM (e.g. https://192.168.56.10:9200). "
              "Idling so the rest of the stack keeps running.")
        while True:
            time.sleep(300)

    producer = make_producer()
    print(f"[POLLER] Polling {WAZUH_INDEXER_URL}/{WAZUH_INDEX_PATTERN} "
          f"every {KAFKA_POLL_INTERVAL}s -> '{TOPIC_RAW_ALERTS}'")

    consecutive_errors = 0
    while True:
        try:
            sent = poll_alerts(producer)
            if sent:
                print(f"[POLLER] Sent {sent} alert(s) to '{TOPIC_RAW_ALERTS}'")
            consecutive_errors = 0
        except Exception as e:
            consecutive_errors += 1
            if consecutive_errors == 1 or consecutive_errors % 30 == 0:
                print(f"[POLLER] Poll error (x{consecutive_errors}): {e}")
        time.sleep(KAFKA_POLL_INTERVAL)


if __name__ == "__main__":
    main()
