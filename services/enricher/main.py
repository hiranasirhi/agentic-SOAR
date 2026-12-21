"""
Context Enricher (Layer 2)

normalized-events -> enriched-events

Adds the four enrichment categories from the proposal (§7.2.2):
  1. GeoIP           - MaxMind GeoLite2 City (offline) if GEOIP_DB_PATH exists,
                       otherwise ip-api.com for public IPs (optional). Private
                       IPs are never sent to an online service.
  2. Asset context   - assets.json (criticality / hostname / department)
  3. User identity   - Samba AD department via LDAP, cached in Redis for 5 min
                       (only when AD_SERVER is configured)
  4. MITRE hint      - mitre_map.json keyword match (the Detection Engine
                       re-derives the authoritative technique from rule_id)
"""

import ipaddress
import json
import os
import sys
import time

import redis
import requests
from kafka import KafkaConsumer, KafkaProducer

sys.stdout.reconfigure(line_buffering=True)
sys.path.insert(0, "/app")

from shared import timing
from shared.constants import (
    TOPIC_NORMALIZED, TOPIC_ENRICHED, PIPELINE_HEARTBEAT_EVENT_TYPE,
)
from shared.registry import GEO_CACHE_TTL, LDAP_CACHE_TTL
from shared.settings import (
    KAFKA_BOOTSTRAP_SERVERS, REDIS_HOST, REDIS_PORT, env, env_bool,
)

GEOIP_DB_PATH = env("GEOIP_DB_PATH", default="/app/geoip/GeoLite2-City.mmdb")
ENABLE_ONLINE_GEOIP = env_bool("ENABLE_ONLINE_GEOIP", default=False)

AD_SERVER = env("AD_SERVER", default="")
AD_BIND_USER = env("AD_BIND_USER", default="")
AD_BIND_PASS = env("AD_BIND_PASS", default="")
AD_BASE_DN = env("AD_BASE_DN", default="dc=lab,dc=local")


def safe_json(message):
    try:
        return json.loads(message.decode("utf-8")) if message else None
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        print(f"[ENRICHER] Invalid Kafka message dropped: {e}")
        return None


def connect():
    while True:
        try:
            consumer = KafkaConsumer(
                TOPIC_NORMALIZED,
                bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
                value_deserializer=safe_json,
                group_id="enricher-group",
                auto_offset_reset="earliest",
                fetch_max_wait_ms=100,
            )
            producer = KafkaProducer(
                bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
                value_serializer=lambda m: json.dumps(m, default=str).encode("utf-8"),
                linger_ms=0, acks=1, retries=5,
            )
            return consumer, producer
        except Exception as e:
            print(f"[ENRICHER] Kafka not ready ({e}) - retrying in 5s")
            time.sleep(5)


r = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, decode_responses=True)

with open("/app/mitre_map.json") as f:
    MITRE_KEYWORD_MAP = {k.lower(): v for k, v in json.load(f).items()}

with open("/app/assets.json") as f:
    ASSETS = json.load(f)  # {"192.168.56.20": {"criticality", "hostname", "department"}}

ASSETS_BY_HOSTNAME = {
    str(info.get("hostname", "")).lower(): info
    for info in ASSETS.values() if info.get("hostname")
}

MITRE_TACTICS = {
    "T1110": "Credential Access",
    "T1046": "Discovery",
    "T1068": "Privilege Escalation",
    "T1059": "Execution",
    "T1059.001": "Execution",
    "T1021": "Lateral Movement",
    "T1041": "Exfiltration",
    "T1003": "Credential Access",
    "T1565": "Impact",
    "T1053": "Persistence",
    "T1547": "Persistence",
}

# ---------------------------------------------------------------- GeoIP

_geo_reader = None
if GEOIP_DB_PATH and os.path.exists(GEOIP_DB_PATH):
    try:
        import maxminddb
        _geo_reader = maxminddb.open_database(GEOIP_DB_PATH)
        print(f"[ENRICHER] GeoIP: MaxMind offline database {GEOIP_DB_PATH}")
    except Exception as e:
        print(f"[ENRICHER] GeoIP: could not open {GEOIP_DB_PATH}: {e}")
if _geo_reader is None:
    print(f"[ENRICHER] GeoIP: no offline DB; online lookups "
          f"{'enabled' if ENABLE_ONLINE_GEOIP else 'disabled'}")


def _is_public(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return not (addr.is_private or addr.is_loopback or addr.is_link_local
                    or addr.is_multicast or addr.is_reserved)
    except ValueError:
        return False


def get_geo(ip: str) -> dict:
    if not ip or not _is_public(ip):
        return {"geo_country": "Internal" if ip else None, "geo_city": None}

    cache_key = f"geo:{ip}"
    cached = r.get(cache_key)
    if cached:
        return json.loads(cached)

    result = {}
    try:
        if _geo_reader is not None:
            rec = _geo_reader.get(ip) or {}
            result = {
                "geo_country": rec.get("country", {}).get("names", {}).get("en"),
                "geo_city": rec.get("city", {}).get("names", {}).get("en"),
            }
        elif ENABLE_ONLINE_GEOIP:
            data = requests.get(f"http://ip-api.com/json/{ip}", timeout=3).json()
            result = {"geo_country": data.get("country"), "geo_city": data.get("city")}
    except Exception as e:
        print(f"[ENRICHER] GeoIP lookup failed for {ip}: {e}")

    if result:
        r.setex(cache_key, GEO_CACHE_TTL, json.dumps(result))
    return result


# ---------------------------------------------------------------- Assets

def get_asset_info(event: dict) -> dict:
    """The asset is the VICTIM: destination IP, then the reporting Wazuh
    agent, then hostname, then (host-based events) the source IP."""
    raw_agent = (event.get("raw_log") or {}).get("agent", {}) or {}
    for ip in (event.get("destination_ip"), raw_agent.get("ip"), event.get("source_ip")):
        if ip and ip in ASSETS:
            return ASSETS[ip]
    hostname = str(event.get("hostname") or raw_agent.get("name") or "").lower()
    return ASSETS_BY_HOSTNAME.get(hostname, {})


# ---------------------------------------------------------------- AD user

# While AD is unreachable, skip lookups for AD_BACKOFF_SECONDS instead of
# paying the LDAP connect timeout for every new user name (a burst of alerts
# with different users would otherwise stall the whole pipeline).
AD_BACKOFF_SECONDS = int(env("AD_BACKOFF_SECONDS", default="60"))
_ad_down_until = 0.0


def get_user_department(username: str):
    global _ad_down_until
    if not AD_SERVER or not username:
        return None

    cache_key = f"ldap:{username}"
    cached = r.get(cache_key)
    if cached is not None:
        return cached or None
    if time.time() < _ad_down_until:
        return None

    department = ""
    try:
        from ldap3 import Server, Connection, ALL
        from ldap3.utils.conv import escape_filter_chars
        conn = Connection(Server(AD_SERVER, get_info=ALL, connect_timeout=3),
                          user=AD_BIND_USER, password=AD_BIND_PASS,
                          auto_bind=True, receive_timeout=3)
        conn.search(AD_BASE_DN, f"(sAMAccountName={escape_filter_chars(username)})", attributes=["department"])
        if conn.entries and "department" in conn.entries[0]:
            department = str(conn.entries[0].department.value or "")
        conn.unbind()
    except Exception as e:
        print(f"[ENRICHER] AD lookup failed for {username}: {e} - "
              f"skipping AD for {AD_BACKOFF_SECONDS}s")
        _ad_down_until = time.time() + AD_BACKOFF_SECONDS
        return None

    # Cache misses too, so a burst of events does not hammer LDAP
    r.setex(cache_key, LDAP_CACHE_TTL, department)
    return department or None


# ---------------------------------------------------------------- MITRE

def get_mitre_mapping(rule_description: str) -> dict:
    desc_lower = (rule_description or "").lower()
    for keyword, technique in MITRE_KEYWORD_MAP.items():
        if keyword in desc_lower and technique in MITRE_TACTICS:
            return {"technique": technique, "tactic": MITRE_TACTICS.get(technique)}
    return {}


def enrich(event: dict) -> dict:
    mitre = get_mitre_mapping(event.get("rule_description", ""))
    event["mitre_technique"] = mitre.get("technique")
    event["mitre_tactic"] = mitre.get("tactic")

    asset = get_asset_info(event)
    if asset.get("criticality"):
        event["asset_criticality"] = asset["criticality"]
    if not event.get("hostname"):
        event["hostname"] = asset.get("hostname")

    department = get_user_department(event.get("username"))
    event["user_department"] = event.get("user_department") or department or asset.get("department")

    geo = get_geo(event.get("source_ip", ""))
    event["geo_country"] = geo.get("geo_country")
    event["geo_city"] = geo.get("geo_city")
    return event


def main():
    consumer, producer = connect()
    print("[ENRICHER] started - listening on normalized-events")

    for message in consumer:
        event = message.value
        if not isinstance(event, dict):
            continue
        try:
            if event.get("event_type") == PIPELINE_HEARTBEAT_EVENT_TYPE:
                producer.send(TOPIC_ENRICHED, event)
                continue

            timing.stamp(event, "enricher_in")
            event = enrich(event)
            timing.stamp(event, "enricher_out")
            producer.send(TOPIC_ENRICHED, event)
            print(f"[ENRICHER] rule={event.get('rule_id')} "
                  f"desc={event.get('rule_description')} "
                  f"mitre={event.get('mitre_technique')} "
                  f"asset={event.get('asset_criticality')}")
        except Exception as e:
            print(f"[ENRICHER] Enrichment error: {e}")
            try:
                producer.send("failed-events", event)
            except Exception:
                pass


if __name__ == "__main__":
    main()
