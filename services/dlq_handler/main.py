"""
Dead-letter queue handler (Layer 2)

failed-events -> PostgreSQL `failed_events`

Events land on failed-events when the normalizer cannot parse them (unknown
format / non-alert Suricata records) or when enrichment/detection raises.
They are stored for inspection; they are NOT incidents, so they no longer go
into the `incidents` table the dashboard's incident queue reads.
"""

import json
import sys
import time

import psycopg2
from kafka import KafkaConsumer

sys.stdout.reconfigure(line_buffering=True)
sys.path.insert(0, "/app")

from shared.constants import TOPIC_FAILED
from shared.settings import KAFKA_BOOTSTRAP_SERVERS, postgres_dsn


def safe_json(message):
    if not message:
        return None
    try:
        return json.loads(message.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        # keep the raw bytes visible rather than dropping them
        return {"undecodable_payload": message.decode("utf-8", errors="replace")[:5000]}


def make_consumer():
    while True:
        try:
            return KafkaConsumer(
                TOPIC_FAILED,
                bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
                value_deserializer=safe_json,
                group_id="dlq-handler-group",
                auto_offset_reset="earliest",
            )
        except Exception as e:
            print(f"[DLQ] Kafka not ready ({e}) - retrying in 5s")
            time.sleep(5)


def store(message):
    conn = psycopg2.connect(postgres_dsn())
    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO failed_events (kafka_topic, kafka_partition, kafka_offset, payload)
                VALUES (%s, %s, %s, %s::jsonb)
                ON CONFLICT (kafka_topic, kafka_partition, kafka_offset) DO NOTHING
                """,
                (message.topic, message.partition, message.offset,
                 json.dumps(message.value, default=str)),
            )
    finally:
        conn.close()


def main():
    consumer = make_consumer()
    print(f"[DLQ] listening on {TOPIC_FAILED}")
    for message in consumer:
        print(f"[DLQ] failed event p{message.partition}@{message.offset}: "
              f"{json.dumps(message.value, default=str)[:200]}")
        for attempt in range(3):
            try:
                store(message)
                break
            except Exception as e:
                print(f"[DLQ] DB error (attempt {attempt + 1}/3): {e}")
                time.sleep(2)


if __name__ == "__main__":
    main()
