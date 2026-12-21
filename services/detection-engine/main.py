"""
Detection Engine (Layer 3): enriched-events -> incidents

The detection logic is in detection.py (unit tested). This file wires it to
Kafka, Redis, the Isolation Forest bundle and the false-positive history.
The model and the rule tables are loaded ONCE at start-up.
"""

import json
import os
import sys
import threading
import time

sys.stdout.reconfigure(line_buffering=True)
sys.path.insert(0, "/app")

import joblib
import redis
from kafka import KafkaConsumer, KafkaProducer

from detection import DetectionEngine
from shared import timing
from shared.constants import (PIPELINE_HEARTBEAT_EVENT_TYPE, TOPIC_ENRICHED, TOPIC_FAILED,
                              TOPIC_HEARTBEAT_ACK, TOPIC_INCIDENTS)
from shared.settings import KAFKA_BOOTSTRAP_SERVERS, REDIS_HOST, REDIS_PORT, env_int, postgres_dsn

MODEL_PATH = os.getenv("ISOLATION_FOREST_PATH", "/app/isolation_forest.pkl")
FP_REFRESH_SECONDS = env_int("FP_PATTERN_REFRESH_SECONDS", default=60)


def load_anomaly_bundle():
    """Trained bundle, or the synthetic baseline if it is missing (not in git)."""
    try:
        bundle = joblib.load(MODEL_PATH)
        print(f"[DETECTION] Isolation Forest loaded from {MODEL_PATH} ({len(bundle['features'])} features)")
        return bundle
    except Exception as e:
        print(f"[DETECTION] could not load {MODEL_PATH} ({e}) - training synthetic baseline")
        from train_model import train_bundle
        bundle = train_bundle()
        try:
            joblib.dump(bundle, MODEL_PATH)
        except Exception:
            pass
        return bundle


class FalsePositiveHistory:
    """false_positive_patterns (written by the Learning agent's rule tuning),
    cached in memory and refreshed in the background, so detection never waits
    on PostgreSQL. If the database is down the cache is simply empty."""

    def __init__(self):
        self.patterns = {}
        threading.Thread(target=self._loop, daemon=True).start()

    def __call__(self):
        return self.patterns

    def _loop(self):
        while True:
            try:
                import psycopg2
                conn = psycopg2.connect(postgres_dsn(), connect_timeout=3)
                try:
                    with conn.cursor() as cur:
                        cur.execute("SELECT source_ip, rule_id, mitre_technique, fp_count FROM false_positive_patterns")
                        patterns = {}
                        for src, rule, tech, n in cur.fetchall():
                            n = int(n or 0)
                            patterns[("src", str(rule), src)] = patterns.get(("src", str(rule), src), 0) + n
                            patterns[("rule", str(rule))] = patterns.get(("rule", str(rule)), 0) + n
                            if tech:
                                patterns[("tech", tech)] = patterns.get(("tech", tech), 0) + n
                        self.patterns = patterns
                finally:
                    conn.close()
            except Exception as e:
                print(f"[DETECTION] false-positive history unavailable: {e}")
            time.sleep(FP_REFRESH_SECONDS)


def safe_json(message):
    try:
        return json.loads(message.decode("utf-8")) if message else None
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        print(f"[DETECTION] invalid Kafka message dropped: {e}")
        return None


def connect():
    while True:
        try:
            consumer = KafkaConsumer(
                TOPIC_ENRICHED, bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
                value_deserializer=safe_json, group_id="detection-engine-group",
                auto_offset_reset="earliest", fetch_max_wait_ms=100)
            # acks=all: an incident must not be lost between detection and the
            # orchestrator (it is the MTTD end point).
            producer = KafkaProducer(
                bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS, acks="all", linger_ms=0, retries=5,
                value_serializer=lambda m: json.dumps(m, default=str).encode("utf-8"))
            return consumer, producer
        except Exception as e:
            print(f"[DETECTION] Kafka not ready ({e}) - retrying in 5s")
            time.sleep(5)


def wait_for_redis():
    while True:
        try:
            r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True,
                            socket_timeout=5, socket_connect_timeout=5)
            r.ping()
            return r
        except Exception as e:
            print(f"[DETECTION] Redis not ready ({e}) - retrying in 5s")
            time.sleep(5)


def main():
    with open("/app/mitre_rules.json") as f:
        rules = json.load(f)
    r = wait_for_redis()
    engine = DetectionEngine(r, rules, load_anomaly_bundle(), FalsePositiveHistory())
    consumer, producer = connect()
    print("[DETECTION] started - listening on enriched-events")

    for message in consumer:
        event = message.value
        if not isinstance(event, dict):
            continue
        if event.get("event_type") == PIPELINE_HEARTBEAT_EVENT_TYPE:
            producer.send(TOPIC_HEARTBEAT_ACK, event)   # last hop: ack, never an incident
            continue
        try:
            timing.stamp(event, "detection_in")
            incident, outcome = engine.process(event)
            print(f"[DETECTION] {event.get('event_id')} rule={event.get('rule_id')}: {outcome}")
            if incident is None:
                continue
            timing.stamp(incident, "detection_out")
            try:
                producer.send(TOPIC_INCIDENTS, incident).get(timeout=10)
            except Exception:
                # do not leave a group behind that would swallow the retry
                key = engine.group_key(event, {"technique": incident.get("mitre_technique")})
                if key:
                    r.delete(key)
                raise
        except Exception as e:
            print(f"[DETECTION] error: {e}")
            try:
                producer.send(TOPIC_FAILED, {"stage": "detection", "reason": str(e)[:300], "event": event})
            except Exception:
                pass


if __name__ == "__main__":
    main()
