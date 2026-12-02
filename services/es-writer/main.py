"""
ES Writer (Layer 2)

enriched-events -> Elasticsearch/OpenSearch index `soar-events`

The Investigation Agent searches this index to rebuild the 24-hour attack
timeline and detect lateral movement. In this lab the "Elasticsearch" node
is the Wazuh indexer (OpenSearch), hence opensearch-py.
"""

import json
import sys
import time

import urllib3
from kafka import KafkaConsumer
from opensearchpy import OpenSearch

sys.stdout.reconfigure(line_buffering=True)
sys.path.insert(0, "/app")

from shared.constants import TOPIC_ENRICHED, PIPELINE_HEARTBEAT_EVENT_TYPE
from shared.settings import KAFKA_BOOTSTRAP_SERVERS, env

urllib3.disable_warnings()

ELASTICSEARCH_URL = env("ELASTICSEARCH_URL", "WAZUH_INDEXER_URL", default="")
ELASTICSEARCH_USER = env("ELASTICSEARCH_USER", "WAZUH_INDEXER_USER", default="admin")
ELASTICSEARCH_PASS = env("ELASTICSEARCH_PASS", "WAZUH_INDEXER_PASS", default="")
INDEX_NAME = env("SOAR_EVENTS_INDEX", default="soar-events")

MAPPING = {
    "mappings": {
        "properties": {
            "timestamp": {"type": "date"},
            "source_ip": {"type": "keyword"},
            "destination_ip": {"type": "keyword"},
            "severity": {"type": "integer"},
            "hostname": {"type": "keyword"},
            "username": {"type": "keyword"},
            "geo_country": {"type": "keyword"},
            "geo_city": {"type": "keyword"},
            "asset_criticality": {"type": "keyword"},
            "mitre_technique": {"type": "keyword"},
            "mitre_tactic": {"type": "keyword"},
            "rule_id": {"type": "keyword"},
            "event_source": {"type": "keyword"},
            # raw Wazuh alerts have hundreds of dynamic fields; store, don't index
            "raw_log": {"type": "object", "enabled": False},
        }
    }
}


def make_client():
    client = OpenSearch(
        hosts=[ELASTICSEARCH_URL],
        http_auth=(ELASTICSEARCH_USER, ELASTICSEARCH_PASS),
        use_ssl=ELASTICSEARCH_URL.startswith("https"),
        verify_certs=False,
        ssl_show_warn=False,
        timeout=10,
    )
    while True:
        try:
            if not client.indices.exists(index=INDEX_NAME):
                client.indices.create(index=INDEX_NAME, body=MAPPING)
                print(f"[ES-WRITER] index {INDEX_NAME} created")
            return client
        except Exception as e:
            print(f"[ES-WRITER] Elasticsearch not reachable at {ELASTICSEARCH_URL} ({e}) - retrying in 10s")
            time.sleep(10)


def make_consumer():
    while True:
        try:
            return KafkaConsumer(
                TOPIC_ENRICHED,
                bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
                group_id="es-writer-group",
                auto_offset_reset="latest",
                value_deserializer=lambda m: json.loads(m.decode("utf-8")) if m else None,
            )
        except Exception as e:
            print(f"[ES-WRITER] Kafka not ready ({e}) - retrying in 5s")
            time.sleep(5)


def main():
    if not ELASTICSEARCH_URL:
        print("[ES-WRITER] ELASTICSEARCH_URL not set - soar-events will not be written "
              "(Investigation timelines will be empty). Idling.")
        while True:
            time.sleep(300)

    client = make_client()
    consumer = make_consumer()
    print(f"[ES-WRITER] started: {TOPIC_ENRICHED} -> {INDEX_NAME}")

    for message in consumer:
        event = message.value
        if not isinstance(event, dict) or event.get("event_type") == PIPELINE_HEARTBEAT_EVENT_TYPE:
            continue
        try:
            doc_id = event.get("event_id")
            client.index(index=INDEX_NAME, body=event, id=doc_id)
            print(f"[ES-WRITER] stored {doc_id}")
        except Exception as e:
            print(f"[ES-WRITER] index error for {event.get('event_id')}: {e}")


if __name__ == "__main__":
    main()
