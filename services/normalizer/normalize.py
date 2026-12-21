"""
Normalizer logic (no Kafka / Redis at import time, so it can be tested).

raw alert --detect_source--> parser --validate (IncidentEvent)--> normalized dict

Sources (proposal §7.2.2):
  wazuh     Wazuh alert JSON (Suricata EVE alerts arrive this way too, through
            the Wazuh agent, and are tagged `suricata`)
  suricata  raw Suricata EVE JSON
  ufw       UFW kernel log line ("[UFW BLOCK] IN=... SRC=... DST=..."), either
            on its own ({"message": ...}) or inside a Wazuh alert's full_log
"""

import hashlib
import re
import time
from datetime import datetime, timezone

from shared.models import IncidentEvent
from shared.severity import scale_wazuh_level

# Rules where ONE hit is routine and only repeats are suspicious. The
# detection engine counts them, so content-fingerprint dedup must never drop
# their repeats (shared with services/detection-engine).
from shared.pipeline_rules import THRESHOLD_RULES

FINGERPRINT_WINDOW = 60  # seconds (proposal §7.2.2)

UFW_RE = re.compile(r"\[UFW (?P<verdict>BLOCK|ALLOW|AUDIT|LIMIT BLOCK)\]")
KV_RE = re.compile(r"\b(IN|OUT|SRC|DST|PROTO|SPT|DPT)=(\S*)")


# ------------------------------------------------------------------ source

def _ufw_line(raw: dict):
    for key in ("message", "full_log", "log"):
        text = raw.get(key)
        if isinstance(text, str) and UFW_RE.search(text):
            return text
    return None


def detect_source(raw: dict) -> str:
    if "rule" in raw and "agent" in raw:
        return "wazuh"
    if "event_type" in raw:
        return "suricata"
    if _ufw_line(raw):
        return "ufw"
    return "unknown"


def event_timestamp(raw: dict) -> str:
    """The alert's own time (needed for a correct MTTD), naive UTC ISO; the
    ingestion time only if the alert has none."""
    for key in ("timestamp", "@timestamp"):
        value = raw.get(key)
        if not value:
            continue
        text = str(value).replace("Z", "+00:00")
        if len(text) > 5 and text[-5] in "+-" and text[-4:].isdigit():
            text = text[:-2] + ":" + text[-2:]
        try:
            ts = datetime.fromisoformat(text)
        except ValueError:
            continue
        if ts.tzinfo is not None:
            ts = ts.astimezone(timezone.utc).replace(tzinfo=None)
        return ts.isoformat()
    return datetime.now(timezone.utc).replace(tzinfo=None).isoformat()


def wazuh_event_source(raw: dict) -> str:
    """Suricata EVE alerts reach us through the Wazuh agent; tag them as
    suricata so the detection engine treats them as network events."""
    groups = (raw.get("rule") or {}).get("groups") or []
    data = raw.get("data") or {}
    if "suricata" in groups or "ids" in groups:
        return "suricata"
    if (raw.get("decoder") or {}).get("name") == "json" and data.get("event_type") == "alert":
        return "suricata"
    if _ufw_line(raw):
        return "ufw"
    return "wazuh"


def _to_int(value):
    try:
        return int(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------------ parsers

def parse_wazuh(raw: dict) -> dict:
    data = raw.get("data") or {}
    agent = raw.get("agent") or {}
    rule = raw.get("rule") or {}
    win = ((data.get("win") or {}).get("eventdata")) or {}

    # Network events carry src/dst. Windows events carry ipAddress (4625) or
    # destinationIp (Sysmon 3). Host-only events fall back to the agent IP.
    source_ip = (data.get("srcip") or data.get("src_ip") or win.get("ipAddress")
                 or win.get("sourceIp") or agent.get("ip"))
    if source_ip in ("-", "::1", "127.0.0.1") and agent.get("ip"):
        source_ip = agent.get("ip")
    destination_ip = data.get("dstip") or data.get("dest_ip") or win.get("destinationIp")
    username = (data.get("srcuser") or data.get("dstuser") or data.get("user")
                or win.get("targetUserName") or win.get("user") or win.get("subjectUserName"))
    level = rule.get("level", 1)

    event = {
        "event_id": str(raw.get("id") or f"evt-{time.time()}"),
        "timestamp": event_timestamp(raw),
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": _to_int(data.get("src_port") or data.get("srcport")),
        "destination_port": _to_int(data.get("dest_port") or data.get("dstport")
                                    or win.get("destinationPort")),
        "protocol": data.get("proto") or data.get("protocol"),
        "rule_id": str(rule.get("id", "")),
        "rule_description": rule.get("description", "") or "",
        "rule_level": _to_int(level),
        "severity": scale_wazuh_level(level),
        "hostname": agent.get("name"),
        "username": username,
        "event_source": wazuh_event_source(raw),
        "asset_criticality": "medium",
        "tags": list(rule.get("groups") or []),
        "raw_log": raw,
    }
    if event["event_source"] == "ufw":
        ufw = parse_ufw_line(_ufw_line(raw))
        for k in ("source_ip", "destination_ip", "source_port", "destination_port", "protocol"):
            event[k] = event[k] or ufw.get(k)
    return event


SURICATA_SEVERITY = {1: 8, 2: 5, 3: 2}   # EVE: 1 = high ... 3 = low


def parse_suricata(raw: dict):
    alert = raw.get("alert")
    if not alert:
        return None   # flow/stats/dns/...: not an alert -> failed-events
    return {
        "event_id": str(raw.get("flow_id") or f"evt-{time.time()}"),
        "timestamp": event_timestamp(raw),
        "source_ip": raw.get("src_ip"),
        "destination_ip": raw.get("dest_ip"),
        "source_port": _to_int(raw.get("src_port")),
        "destination_port": _to_int(raw.get("dest_port")),
        "protocol": raw.get("proto"),
        "rule_id": str(alert.get("signature_id", "")),
        "rule_description": alert.get("signature", "") or "",
        "rule_level": None,
        "severity": SURICATA_SEVERITY.get(_to_int(alert.get("severity")), 3),
        "hostname": raw.get("host"),
        "event_source": "suricata",
        "asset_criticality": "medium",
        "tags": [alert.get("category")] if alert.get("category") else [],
        "raw_log": raw,
    }


def parse_ufw_line(line: str) -> dict:
    fields = dict(KV_RE.findall(line or ""))
    return {"source_ip": fields.get("SRC") or None, "destination_ip": fields.get("DST") or None,
            "source_port": _to_int(fields.get("SPT")), "destination_port": _to_int(fields.get("DPT")),
            "protocol": fields.get("PROTO") or None}


def parse_ufw(raw: dict) -> dict:
    line = _ufw_line(raw)
    verdict = UFW_RE.search(line).group("verdict")
    f = parse_ufw_line(line)
    host = raw.get("host") or raw.get("hostname")
    digest = hashlib.sha256(line.encode()).hexdigest()[:16]
    return {
        "event_id": str(raw.get("id") or f"ufw-{digest}"),
        "timestamp": event_timestamp(raw),
        **f,
        "rule_id": f"ufw-{verdict.lower().replace(' ', '-')}",
        "rule_description": f"UFW {verdict}: {f.get('protocol') or 'IP'} "
                            f"{f.get('source_ip')} -> {f.get('destination_ip')}:{f.get('destination_port')}",
        "rule_level": None,
        "severity": 4 if "BLOCK" in verdict else 2,
        "hostname": host,
        "event_source": "ufw",
        "asset_criticality": "medium",
        "tags": ["ufw", "firewall"],
        "raw_log": raw,
    }


def normalize(raw: dict):
    source = detect_source(raw)
    if source == "wazuh":
        return parse_wazuh(raw)
    if source == "suricata":
        return parse_suricata(raw)
    if source == "ufw":
        return parse_ufw(raw)
    return None


# ------------------------------------------------------------------ checks

def validate(event: dict) -> dict:
    """Validate against the shared IncidentEvent schema (Pydantic v2) and return
    the event with the extra pipeline keys kept. Raises ValidationError."""
    candidate = dict(event)
    if not candidate.get("source_ip"):
        # Host-only events with no IP at all: the agent IP is the best key the
        # correlator has. 'unknown' keeps the schema (source_ip: str) honest.
        candidate["source_ip"] = "unknown"
    model = IncidentEvent.model_validate(candidate)
    out = model.model_dump(mode="json")
    for extra in ("rule_level", "pipeline_ts"):
        if extra in event:
            out[extra] = event[extra]
    return out


IGNORED_WAZUH_RULE_IDS = {"5501", "5502", "52002", "40704", "503"}
IGNORED_WAZUH_DESCRIPTIONS = {
    "PAM: Login session opened.",
    "PAM: Login session closed.",
    "Apparmor DENIED",
    "Wazuh agent started.",
    "Systemd: Service exited due to a failure.",
}


def is_noise_event(raw: dict) -> bool:
    """Known low-value Wazuh events that never enter the pipeline.
    PAM 5503 ("User login failed") is NOT noise: it is one of the signals of
    a brute force and the detection engine needs to see it."""
    if detect_source(raw) != "wazuh":
        return False
    rule = raw.get("rule") or {}
    return str(rule.get("id", "")) in IGNORED_WAZUH_RULE_IDS or \
        str(rule.get("description", "")) in IGNORED_WAZUH_DESCRIPTIONS


def fingerprint(event: dict) -> str:
    """Content fingerprint for the 60 s flood dedup (proposal §7.2.2): the same
    rule, from the same source, against the same host / user / port."""
    parts = [event.get("event_source"), event.get("rule_id"), event.get("source_ip"),
             event.get("destination_ip"), event.get("destination_port"), event.get("hostname"),
             event.get("username")]
    return hashlib.sha256("|".join("" if p is None else str(p) for p in parts).encode()).hexdigest()


def fingerprint_exempt(event: dict) -> bool:
    return str(event.get("rule_id", "")) in THRESHOLD_RULES
