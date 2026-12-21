"""
Normalizer (Layer 2): raw-alerts -> normalized-events

  1. pipeline heartbeat markers are forwarded untouched
  2. known noise is dropped
  3. the source is detected and parsed (Wazuh / Suricata EVE / UFW syslog)
  4. the result is validated against shared.models.IncidentEvent (Pydantic v2);
     anything that fails goes to failed-events
  5. dedup: the alert's own id (a re-polled alert, 1 h) and a SHA-256 content
     fingerprint over a 60 s window (a flood of identical alerts)
  6. stage timestamps (shared/timing.py) are added, then the event is sent on

The parsing rules live in normalize.py so they can be unit tested.
"""

import json
import sys
import time

sys.stdout.reconfigure(line_buffering=True)
sys.path.insert(0, "/app")

import redis
from kafka import KafkaConsumer, KafkaProducer
from pydantic import ValidationError

from normalize import (FINGERPRINT_WINDOW, fingerprint, fingerprint_exempt, is_noise_event,
                       normalize, validate)
from shared import timing
from shared.constants import (PIPELINE_HEARTBEAT_EVENT_TYPE, TOPIC_FAILED, TOPIC_NORMALIZED,
                              TOPIC_RAW_ALERTS)
from shared.settings import KAFKA_BOOTSTRAP_SERVERS, REDIS_HOST, REDIS_PORT, env_int

ID_DEDUP_WINDOW = env_int("NORMALIZER_DEDUP_WINDOW", default=3600)


def safe_json(message):
    try:
        return json.loads(message.decode("utf-8")) if message else None
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        print(f"[NORMALIZER] invalid Kafka message dropped: {e}")
        return None


def connect():
    while True:
        try:
            consumer = KafkaConsumer(
                TOPIC_RAW_ALERTS,
                bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
                value_deserializer=safe_json,
                group_id="normalizer-group",
                auto_offset_reset="earliest",
                enable_auto_commit=True,
                fetch_max_wait_ms=100,
            )
            producer = KafkaProducer(
                bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
                value_serializer=lambda m: json.dumps(m, default=str).encode("utf-8"),
                linger_ms=0, acks=1, retries=5,
            )
            return consumer, producer
        except Exception as e:
            print(f"[NORMALIZER] Kafka not ready ({e}) - retrying in 5s")
            time.sleep(5)


def wait_for_redis():
    while True:
        try:
            r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True,
                            socket_timeout=5, socket_connect_timeout=5)
            r.ping()
            return r
        except Exception as e:
            print(f"[NORMALIZER] Redis not ready ({e}) - retrying in 5s")
            time.sleep(5)


def is_duplicate(r, event: dict) -> str:
    """'' if new, else why it is a duplicate. Fails open: if Redis is down the
    event goes on (a duplicate incident is better than a lost one)."""
    try:
        if r.set(f"seen_event:{event['event_id']}", "1", ex=ID_DEDUP_WINDOW, nx=True) is None:
            return "same alert id"
        if not fingerprint_exempt(event):
            if r.set(f"fingerprint:{fingerprint(event)}", event["event_id"],
                     ex=FINGERPRINT_WINDOW, nx=True) is None:
                return f"same content within {FINGERPRINT_WINDOW}s"
    except Exception as e:
        print(f"[NORMALIZER] dedup unavailable ({e}) - passing event on")
    return ""


def handle(raw, producer, r):
    if raw.get("event_type") == PIPELINE_HEARTBEAT_EVENT_TYPE:
        producer.send(TOPIC_NORMALIZED, raw)
        return "heartbeat"
    received = time.time()
    if is_noise_event(raw):
        return "noise"

    event = normalize(raw)
    if event is None:
        producer.send(TOPIC_FAILED, {"stage": "normalizer", "reason": "unknown format", "event": raw})
        return "unknown_format"

    # carry the poller's stamps (it adds them to the raw alert) and add ours
    stamps = raw.get(timing.PIPELINE_KEY) if isinstance(raw.get(timing.PIPELINE_KEY), dict) else {}
    event[timing.PIPELINE_KEY] = dict(stamps)
    attack_ts = timing.parse_event_time(event.get("timestamp"))
    if attack_ts:
        timing.stamp(event, "attack_event", attack_ts)
    timing.stamp(event, "normalizer_in", received)

    try:
        event = validate(event)
    except ValidationError as e:
        producer.send(TOPIC_FAILED, {"stage": "normalizer", "reason": "schema",
                                     "errors": json.loads(e.json())[:5], "event": raw})
        return "invalid"

    why = is_duplicate(r, event)
    if why:
        return f"duplicate ({why})"

    timing.stamp(event, "normalizer_out")
    producer.send(TOPIC_NORMALIZED, event)
    print(f"[NORMALIZER] {event['event_id']} rule={event['rule_id']} sev={event['severity']} "
          f"src={event.get('source_ip')} host={event.get('hostname')}")
    return "sent"


def main():
    r = wait_for_redis()
    consumer, producer = connect()
    print("[NORMALIZER] started - listening on raw-alerts")
    for message in consumer:
        raw = message.value
        if not isinstance(raw, dict):
            continue
        try:
            outcome = handle(raw, producer, r)
            if outcome.startswith("duplicate") or outcome in ("noise", "unknown_format", "invalid"):
                rule = (raw.get("rule") or {})
                print(f"[NORMALIZER] {outcome}: id={raw.get('id')} rule={rule.get('id')}")
        except Exception as e:
            print(f"[NORMALIZER] error: {e}")
            try:
                producer.send(TOPIC_FAILED, {"stage": "normalizer", "reason": str(e)[:300], "event": raw})
            except Exception:
                pass


if __name__ == "__main__":
    main()
