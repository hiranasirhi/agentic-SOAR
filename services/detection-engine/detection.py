"""
Detection logic (proposal §7.2.3 / §8.3), free of Kafka so it can be tested.

For each enriched event:
  1. MITRE ATT&CK mapping: rule id first, then keywords (mitre_rules.json);
     file-integrity alerts by path
  2. Isolation Forest anomaly score when no rule maps (network events only)
  3. incident-worthiness: is this an attack signal or routine noise?
  4. kill-chain correlation per source IP over 15 minutes
  5. grouping: the same source + technique within 60 s is ONE incident
  6. composite severity (shared/severity.py), including the false-positive
     history that the Learning agent wrote to false_positive_patterns
"""

import hashlib
import json
import time

import numpy as np

from shared.models import Incident
from shared.pipeline_rules import (KEYWORD_INCIDENT_MIN_LEVEL, NON_THREAT_RULE_GROUPS,
                                   THRESHOLD_RULES)
from shared.severity import FP_DISCOUNT, components, composite_severity

CORRELATION_WINDOW = 900        # 15 min kill-chain window
INCIDENT_GROUP_WINDOW = 60      # same source + technique -> same incident
ANOMALY_SCORE_THRESHOLD = 0.35

FIM_RULE_IDS = {"550", "553", "554"}
SENSITIVE_PATH_PATTERNS = [
    "/etc/sudoers", "/etc/passwd", "/etc/shadow", "/etc/crontab",
    "/etc/cron.d/", "/etc/cron.daily/", "/etc/ssh/", "/root/.ssh/",
    "/home/", "/etc/pam.d/", "/etc/audit/", "/var/ossec/etc/",
    "/etc/systemd/system/", "/etc/security/",
    "c:\\windows\\system32\\drivers\\etc\\hosts", "c:\\windows\\system32\\config\\",
]
TRUSTED_RULE_GROUPS = {"atomic", "attack"}


def is_custom_rule(rule_id: str) -> bool:
    """Wazuh reserves 100000+ for local rules (deploy/wazuh/local_rules.xml)."""
    return rule_id.isdigit() and int(rule_id) >= 100000


def rule_groups(event: dict) -> list:
    raw_rule = ((event.get("raw_log") or {}).get("rule") or {})
    return list(raw_rule.get("groups") or event.get("tags") or [])


def rule_level(event: dict):
    level = event.get("rule_level")
    if level is None:
        level = ((event.get("raw_log") or {}).get("rule") or {}).get("level")
    try:
        return int(level)
    except (TypeError, ValueError):
        return None


def fim_path(event: dict) -> str:
    raw = event.get("raw_log") or {}
    return str((raw.get("syscheck") or {}).get("path") or "")


def is_sensitive_fim_path(event: dict) -> bool:
    path = fim_path(event).lower()
    return any(p in path for p in SENSITIVE_PATH_PATTERNS)


class DetectionEngine:
    def __init__(self, redis_client, mitre_rules: dict, anomaly_bundle: dict = None,
                 fp_patterns=None, clock=time.time):
        self.r = redis_client
        self.rules = mitre_rules
        self.bundle = anomaly_bundle
        self.fp_patterns = fp_patterns or (lambda: {})
        self.clock = clock

    # ---------------------------------------------------------- mapping
    def map_to_mitre(self, event: dict) -> dict:
        rule_id = str(event.get("rule_id", ""))
        if rule_id in FIM_RULE_IDS:
            if is_sensitive_fim_path(event):
                return {"technique": "T1565", "tactic": "Impact", "mapped_by": "fim_path"}
            return {"technique": None, "tactic": None, "mapped_by": None}

        technique, mapped_by = None, None
        if rule_id in self.rules.get("by_rule_id", {}):
            technique, mapped_by = self.rules["by_rule_id"][rule_id], "rule_id"
        else:
            desc = str(event.get("rule_description", "")).lower()
            # longest keyword first: "rdp brute" beats "brute", "lsass access" beats "lsass"
            for keyword, tech in sorted(self.rules.get("by_keyword", {}).items(),
                                        key=lambda kv: -len(kv[0])):
                if keyword in desc:
                    technique, mapped_by = tech, "keyword"
                    break
        if not technique:
            return {"technique": None, "tactic": None, "mapped_by": None}
        return {"technique": technique, "tactic": self.rules.get("tactics", {}).get(technique),
                "mapped_by": mapped_by}

    # ---------------------------------------------------------- anomaly
    @staticmethod
    def is_network_event(event: dict) -> bool:
        return event.get("event_source") == "suricata" or event.get("destination_port") is not None

    def flow_features(self, event: dict) -> list:
        source_ip = event["source_ip"]
        count = self.r.incr(f"flow:{source_ip}:count")
        self.r.expire(f"flow:{source_ip}:count", 60)
        port_key = f"flow:{source_ip}:ports"
        if event.get("destination_port"):
            self.r.sadd(port_key, event["destination_port"])
            self.r.expire(port_key, 60)
        distinct_ports = self.r.scard(port_key)
        sev = float(event.get("severity", 1))
        fmap = {
            "Flow Duration": 1000.0, "Total Fwd Packets": float(count),
            "Total Backward Packets": float(distinct_ports),
            "Total Length of Fwd Packets": sev * 100, "Total Length of Bwd Packets": 0.0,
            "Flow Bytes/s": float(count) * 10, "Flow Packets/s": float(count),
            "Fwd Packet Length Mean": sev * 50, "Bwd Packet Length Mean": 0.0,
            "Flow IAT Mean": 500.0, "Fwd IAT Mean": 500.0, "Bwd IAT Mean": 500.0,
            "Packet Length Mean": sev * 40, "Average Packet Size": sev * 40,
        }
        return [fmap.get(f, 0.0) for f in self.bundle["features"]]

    def score_anomaly(self, event: dict) -> dict:
        if not self.bundle:
            return {"is_anomaly": False, "anomaly_score": None}
        X = self.bundle["scaler"].transform([self.flow_features(event)])
        raw_score = self.bundle["model"].decision_function(X)[0]
        score = float(np.clip(0.5 - raw_score, 0, 1))
        return {"is_anomaly": score > ANOMALY_SCORE_THRESHOLD, "anomaly_score": score}

    # ---------------------------------------------------------- worthiness
    def threshold_met(self, event: dict) -> bool:
        rule_id = str(event.get("rule_id", ""))
        limit, window = THRESHOLD_RULES[rule_id]
        key = f"threshold:{rule_id}:{event.get('source_ip')}:{event.get('username')}"
        n = self.r.incr(key)
        if n == 1:
            self.r.expire(key, window)
        return n >= limit

    def incident_worthy(self, event: dict, mitre: dict, anomaly: dict) -> tuple:
        """(worthy, reason). The reason is logged and kept on the incident."""
        rule_id = str(event.get("rule_id", ""))
        groups = set(rule_groups(event))
        level = rule_level(event)

        if rule_id in FIM_RULE_IDS:
            return (is_sensitive_fim_path(event), f"file integrity on {fim_path(event) or 'unknown path'}")
        if groups & NON_THREAT_RULE_GROUPS and not is_custom_rule(rule_id):
            return False, f"compliance/inventory group {sorted(groups & NON_THREAT_RULE_GROUPS)}"
        if event.get("event_source") == "suricata":
            if mitre.get("technique"):
                return True, "IDS signature mapped to ATT&CK"
            if anomaly.get("is_anomaly"):
                return True, "network anomaly (Isolation Forest)"
            return (int(event.get("severity", 1)) >= 6, "high-severity IDS alert")
        if event.get("event_source") == "ufw":
            return (bool(anomaly.get("is_anomaly")) or bool(mitre.get("technique")),
                    "firewall drops (anomalous volume)" if anomaly.get("is_anomaly") else "firewall log")
        if rule_id in THRESHOLD_RULES:
            return self.threshold_met(event), f"threshold rule {THRESHOLD_RULES[rule_id]}"
        if is_custom_rule(rule_id) or groups & TRUSTED_RULE_GROUPS:
            return True, "PROTEGO detection rule"
        if rule_id in self.rules.get("by_rule_id", {}):
            return True, "rule id mapped to ATT&CK"
        # Built-in Wazuh rules that only map by keyword: an attack signal when
        # Wazuh itself rates them at least "bad word" level (7).
        if mitre.get("mapped_by") == "keyword" and level is not None and level >= KEYWORD_INCIDENT_MIN_LEVEL:
            return True, f"keyword-mapped rule at Wazuh level {level}"
        if anomaly.get("is_anomaly"):
            return True, "anomaly (Isolation Forest)"
        return False, "routine event"

    # ---------------------------------------------------------- correlation
    def correlate(self, event: dict, technique, tactic) -> tuple:
        if not technique:
            return None, []
        key = f"correlation:{event['source_ip']}"
        self.r.rpush(key, json.dumps({"technique": technique, "tactic": tactic,
                                      "event_id": event.get("event_id"),
                                      "ts": str(event.get("timestamp"))}))
        self.r.expire(key, CORRELATION_WINDOW)
        entries = [json.loads(e) for e in self.r.lrange(key, 0, -1)]
        techniques = list(dict.fromkeys(e["technique"] for e in entries))
        tactics = list(dict.fromkeys(e["tactic"] for e in entries if e.get("tactic")))
        if len(techniques) >= 2:
            return f"corr-{event['source_ip']}-{entries[0]['ts']}", tactics
        return None, tactics

    @staticmethod
    def group_key(event: dict, mitre: dict):
        source_ip, technique, rule_id = event.get("source_ip"), mitre.get("technique"), event.get("rule_id")
        if not source_ip:
            return None
        if technique:
            return f"incident-group:{source_ip}:{technique}"
        if rule_id:
            return f"incident-group:{source_ip}:rule:{rule_id}"
        return None

    def join_group(self, key: str, event_id: str):
        """Atomically: the existing group (and add this event), or None."""
        data = self.r.get(key)
        if not data:
            return None
        try:
            group = json.loads(data)
        except ValueError:
            return None
        if event_id not in group["event_ids"]:
            group["event_ids"].append(event_id)
        self.r.setex(key, INCIDENT_GROUP_WINDOW, json.dumps(group))
        return group

    def open_group(self, key: str, incident_id: str, event_id: str):
        self.r.setex(key, INCIDENT_GROUP_WINDOW, json.dumps(
            {"incident_id": incident_id, "event_ids": [event_id], "created_at": self.clock()}))

    # ---------------------------------------------------------- FP history
    def fp_discount(self, event: dict, technique) -> int:
        """-2 when analysts closed this rule (from this source, or this rule /
        technique repeatedly) as a false alarm before (proposal §10.5)."""
        try:
            patterns = self.fp_patterns() or {}
        except Exception:
            return 0
        rule_id, src = str(event.get("rule_id", "")), event.get("source_ip")
        if patterns.get(("src", rule_id, src), 0) >= 1:
            return FP_DISCOUNT
        if patterns.get(("rule", rule_id), 0) >= 3 or (technique and patterns.get(("tech", technique), 0) >= 3):
            return FP_DISCOUNT
        return 0

    # ---------------------------------------------------------- main step
    def process(self, event: dict):
        """Returns (incident_dict | None, outcome_text)."""
        source_ip = event.get("source_ip") or ((event.get("raw_log") or {}).get("agent") or {}).get("ip")
        event["source_ip"] = str(source_ip or "unknown")

        mitre = self.map_to_mitre(event)
        anomaly = {"is_anomaly": False, "anomaly_score": None}
        if not mitre.get("technique") and self.is_network_event(event):
            anomaly = self.score_anomaly(event)

        worthy, why = self.incident_worthy(event, mitre, anomaly)
        if not worthy:
            return None, f"not incident-worthy: {why}"

        correlation_id, stages = self.correlate(event, mitre.get("technique"), mitre.get("tactic"))
        key = self.group_key(event, mitre)
        if key:
            group = self.join_group(key, event["event_id"])
            if group:
                return None, f"grouped into {group['incident_id']} ({len(group['event_ids'])} events)"

        incident_id = "inc-" + hashlib.sha256(
            (event["event_id"] + str(self.clock())).encode()).hexdigest()[:12]
        fp = self.fp_discount(event, mitre.get("technique"))
        sev_parts = components(event.get("severity", 1), event.get("asset_criticality"),
                               event.get("username"), stages, anomaly["is_anomaly"], fp)
        composite = composite_severity(event.get("severity", 1), event.get("asset_criticality"),
                                       event.get("username"), stages, anomaly["is_anomaly"], fp)

        incident = Incident(
            event_id=event["event_id"], timestamp=event["timestamp"], source_ip=event["source_ip"],
            destination_ip=event.get("destination_ip"), source_port=event.get("source_port"),
            destination_port=event.get("destination_port"), protocol=event.get("protocol"),
            rule_id=str(event.get("rule_id", "")), rule_description=event.get("rule_description", ""),
            mitre_technique=mitre.get("technique"), mitre_tactic=mitre.get("tactic"),
            severity=int(event.get("severity", 1)), asset_criticality=event.get("asset_criticality") or "low",
            hostname=event.get("hostname"), username=event.get("username"),
            user_department=event.get("user_department"), geo_country=event.get("geo_country"),
            geo_city=event.get("geo_city"), event_source=event.get("event_source") or "wazuh",
            raw_log=event.get("raw_log") or {}, tags=event.get("tags") or [],
            incident_id=incident_id, correlation_id=correlation_id, kill_chain_stages=stages,
            anomaly_score=anomaly["anomaly_score"], is_anomaly=anomaly["is_anomaly"],
            composite_severity=composite, correlated_event_ids=[event["event_id"]],
            fp_discount_applied=fp,
        )
        payload = json.loads(incident.model_dump_json())
        payload["rule_level"] = rule_level(event)
        payload["severity_components"] = sev_parts
        payload["detection_reason"] = why
        payload["is_multi_stage"] = len(set(stages)) >= 2
        if isinstance(event.get("pipeline_ts"), dict):
            payload["pipeline_ts"] = dict(event["pipeline_ts"])
        if key:
            self.open_group(key, incident_id, event["event_id"])
        return payload, f"incident {incident_id} sev={composite} technique={mitre.get('technique')} ({why})"
