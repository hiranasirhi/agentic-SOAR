"""Live views that nothing else stores: the alert stream (tailed from Kafka,
read-only, no consumer group) and reachability of external dependencies."""

import json
import socket
import threading
import time
from collections import deque
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
from kafka import KafkaConsumer, TopicPartition

from shared import settings
from shared.constants import (
    TOPIC_RAW_ALERTS, TOPIC_NORMALIZED, TOPIC_ENRICHED, TOPIC_INCIDENTS, TOPIC_FAILED,
    PIPELINE_HEARTBEAT_EVENT_TYPE,
)

TOPICS = [TOPIC_RAW_ALERTS, TOPIC_NORMALIZED, TOPIC_ENRICHED, TOPIC_INCIDENTS, TOPIC_FAILED]
BACKLOG = 5000

_lock = threading.Lock()
alerts = deque(maxlen=500)          # newest last
_alert_ids = set()
incident_of_event = {}              # event_id -> incident_id
counts = {t: 0 for t in TOPICS}     # messages seen, heartbeat markers excluded
seen_at = {t: None for t in TOPICS}
stream = {"connected": False, "error": None}


def _is_heartbeat(value):
    if not isinstance(value, dict):
        return False
    raw = value.get("raw_log")
    return (value.get("event_type") == PIPELINE_HEARTBEAT_EVENT_TYPE
            or (isinstance(raw, dict) and raw.get("event_type") == PIPELINE_HEARTBEAT_EVENT_TYPE))


def _ingest(topic, value, ts_ms):
    if _is_heartbeat(value):
        return
    with _lock:
        counts[topic] += 1
        seen_at[topic] = datetime.fromtimestamp(ts_ms / 1000, timezone.utc).isoformat()
        if not isinstance(value, dict):
            return
        if topic == TOPIC_INCIDENTS:
            for eid in (value.get("correlated_event_ids") or []) + [value.get("event_id")]:
                if eid:
                    incident_of_event[eid] = value.get("incident_id")
            while len(incident_of_event) > 5000:
                incident_of_event.pop(next(iter(incident_of_event)))
        elif topic == TOPIC_ENRICHED:
            eid = value.get("event_id")
            if eid and eid in _alert_ids:
                return
            if len(alerts) == alerts.maxlen:
                _alert_ids.discard(alerts[0].get("event_id"))
            _alert_ids.add(eid)
            alerts.append({k: value.get(k) for k in (
                "event_id", "timestamp", "source_ip", "destination_ip", "hostname", "username",
                "rule_id", "rule_description", "severity", "asset_criticality", "event_source",
                "mitre_technique", "mitre_tactic", "geo_country", "tags")})


def _tail():
    while True:
        consumer = None
        try:
            consumer = KafkaConsumer(
                bootstrap_servers=settings.KAFKA_BOOTSTRAP_SERVERS,
                enable_auto_commit=False, group_id=None, request_timeout_ms=15000)
            parts = [TopicPartition(t, p) for t in TOPICS
                     for p in (consumer.partitions_for_topic(t) or [])]
            if len({tp.topic for tp in parts}) < len(TOPICS):
                raise RuntimeError("Kafka topics are not created yet")
            consumer.assign(parts)
            begin, end = consumer.beginning_offsets(parts), consumer.end_offsets(parts)
            for tp in parts:
                consumer.seek(tp, max(begin[tp], end[tp] - BACKLOG))
            with _lock:
                for t in TOPICS:
                    counts[t] = 0
                stream.update(connected=True, error=None)
            while True:
                for tp, records in consumer.poll(timeout_ms=1000).items():
                    for rec in records:
                        try:
                            value = json.loads(rec.value)
                        except (ValueError, TypeError):
                            value = None
                        try:
                            _ingest(tp.topic, value, rec.timestamp)
                        except Exception as e:
                            print(f"[live] skipped bad message on {tp.topic}: {e}")
        except Exception as e:
            stream.update(connected=False, error=str(e)[:200])
            time.sleep(5)
        finally:
            if consumer is not None:
                consumer.close()


def snapshot(limit=200):
    with _lock:
        rows = [dict(a, incident_id=incident_of_event.get(a["event_id"])) for a in list(alerts)[-limit:]]
        return {"alerts": rows[::-1], "stream": dict(stream)}


def stage_counts():
    with _lock:
        return {"counts": dict(counts), "last_seen": dict(seen_at), "stream": dict(stream)}


# ------------------------------------------------------------------
# dependencies
# ------------------------------------------------------------------

_deps = {"checked_at": None, "items": []}


DEPENDENCY_TIMEOUT = settings.env_int("DEPENDENCY_TIMEOUT_SECONDS", default=4)


def _tcp(url, default_port):
    if not url:
        return {"state": "not_configured", "detail": "not set in .env"}
    u = urlparse(url if "://" in url else f"//{url}")
    try:
        port = u.port or default_port
        start = time.time()
        with socket.create_connection((u.hostname, port), timeout=DEPENDENCY_TIMEOUT):
            return {"state": "ok", "detail": f"{u.hostname}:{port} reachable",
                    "ms": round((time.time() - start) * 1000)}
    except Exception as e:
        return {"state": "down", "detail": f"{u.hostname}: {e}"}


def _ollama():
    try:
        tags = requests.get(f"{settings.OLLAMA_URL}/api/tags", timeout=5).json()
        names = [m["name"] for m in tags.get("models", [])]
    except Exception as e:
        return {"state": "down", "detail": f"Ollama not reachable: {e}"[:200]}
    if settings.OLLAMA_MODEL in names:
        return {"state": "ok", "detail": f"{settings.OLLAMA_MODEL} installed"}
    return {"state": "degraded",
            "detail": f"{settings.OLLAMA_MODEL} is not installed, so plans are rule-based"}


def _key_set(*names):
    if settings.env(*names):
        return {"state": "configured", "detail": "key set (not contacted by this check)"}
    return {"state": "not_configured", "detail": "not set in .env"}


def _check_all():
    def web_port(url):
        return 443 if (url or "").startswith("https") else 80

    e = settings.env
    indexer, wazuh = e("WAZUH_INDEXER_URL"), e("WAZUH_API_URL")
    misp, hive, ad = e("MISP_URL"), e("THEHIVE_URL"), e("AD_SERVER")
    checks = [
        ("Ollama LLM", "Plans each incident", _ollama),
        ("Wazuh indexer", "Source of alerts", lambda: _tcp(indexer, 9200)),
        ("Wazuh manager API", "Isolates hosts", lambda: _tcp(wazuh, 55000)),
        ("MISP", "Threat intelligence", lambda: _tcp(misp, web_port(misp))),
        ("TheHive", "Case management", lambda: _tcp(hive, web_port(hive))),
        ("Active Directory", "Disables accounts",
         lambda: _tcp(ad, 636 if (ad or "").startswith("ldaps") else 389)),
        ("VirusTotal", "IP reputation", lambda: _key_set("VIRUSTOTAL_API_KEY", "VT_API_KEY")),
        ("Slack", "Alerts the team", lambda: _key_set("SLACK_WEBHOOK_URL")),
    ]
    for vm in (settings.env_json("VM_INVENTORY", default=[]) or []):
        if not isinstance(vm, dict) or not vm.get("host"):
            continue
        windows = "win" in str(vm.get("os") or vm.get("name") or "").lower()
        # SSH on both systems: it is what the response agent and verification use.
        # RDP (3389) is never used and is often closed in the guest's firewall.
        checks.append((f"VM {vm.get('name')}", f"{'Windows' if windows else 'Linux'} lab VM (SSH)",
                       lambda h=vm["host"], p=int(vm.get("ssh_port") or 22): _tcp(f"tcp://{h}", p)))
    items = []
    for name, role, fn in checks:
        try:
            result = fn()
        except Exception as ex:
            result = {"state": "down", "detail": str(ex)[:200]}
        items.append({"name": name, "role": role, **result})
    return items


def _check_loop():
    while True:
        try:
            _deps.update(items=_check_all(), checked_at=datetime.now(timezone.utc).isoformat())
        except Exception as e:
            print(f"[live] dependency check failed: {e}")
        time.sleep(30)


def dependencies():
    return dict(_deps)


def start():
    threading.Thread(target=_tail, daemon=True, name="kafka-tail").start()
    threading.Thread(target=_check_loop, daemon=True, name="dep-check").start()
