"""Detection pipeline: normalization, severity, MITRE mapping, incident
worthiness, grouping and false-positive history. Redis is an in-memory fake;
nothing here needs Kafka."""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

from fakes import Clock, FakeRedis
from shared import severity, timing

ROOT = Path(__file__).resolve().parents[1]


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


normalize = _load("protego_normalize", "services/normalizer/normalize.py")
detection = _load("protego_detection", "services/detection-engine/detection.py")
RULES = json.loads((ROOT / "services/detection-engine/mitre_rules.json").read_text(encoding="utf-8"))


def wazuh(rule_id, level, desc, groups=(), srcip="198.18.1.1", agent="linux-victim", agent_ip="192.168.56.20",
          **data):
    return {"id": f"a-{rule_id}-{srcip}-{len(data)}", "timestamp": "2026-12-20T10:00:00.000+0000",
            "rule": {"id": rule_id, "level": level, "description": desc, "groups": list(groups)},
            "agent": {"name": agent, "ip": agent_ip}, "data": {"srcip": srcip, **data},
            "manager": {"name": "wazuh"}, "decoder": {"name": "sshd"}}


def enriched(raw, criticality="high"):
    ev = normalize.validate(normalize.normalize(raw))
    ev["asset_criticality"] = criticality
    return ev


@pytest.fixture
def engine():
    return detection.DetectionEngine(FakeRedis(), RULES, anomaly_bundle=None, clock=Clock(1_800_000_000))


# ------------------------------------------------------------------ severity
@pytest.mark.parametrize("level,expected", [(1, 2), (3, 2), (5, 4), (7, 6), (10, 7), (12, 8), (15, 9)])
def test_wazuh_level_scale(level, expected):
    assert severity.scale_wazuh_level(level) == expected


def test_composite_is_not_inflated():
    # Wazuh level 10 brute force on a high-value host: auto-respond band, not approval
    s = severity.composite_severity(severity.scale_wazuh_level(10), "high", "alice", ["Credential Access"])
    assert s == 8 and severity.band(s) == "auto_respond"
    # privileged account and a multi-stage chain do push it into approval
    assert severity.composite_severity(7, "high", "administrator", ["Discovery", "Credential Access"]) == 10
    assert severity.composite_severity(6, "high", "alice", [], fp_discount=2) == 5
    assert severity.composite_severity(1, None, None, []) >= 1


@pytest.mark.parametrize("name,priv", [("root", True), ("Administrator", True), ("svc_admin", True),
                                       ("alice", False), (None, False)])
def test_privileged_names(name, priv):
    assert severity.is_privileged(name) is priv


# ------------------------------------------------------------------ normalizer
def test_parse_wazuh_keeps_level_and_windows_fields():
    raw = wazuh("60204", 10, "Multiple Windows logon failures", agent="win-victim", agent_ip="192.168.56.30",
                srcip=None)
    raw["data"] = {"win": {"eventdata": {"ipAddress": "198.18.3.3", "targetUserName": "bob"}}}
    ev = normalize.parse_wazuh(raw)
    assert ev["source_ip"] == "198.18.3.3" and ev["username"] == "bob"
    assert ev["rule_level"] == 10 and ev["severity"] == 7


def test_validate_rejects_garbage_and_keeps_pipeline_stamps():
    ev = normalize.parse_wazuh(wazuh("5763", 10, "sshd: brute force"))
    timing.stamp(ev, "normalizer_in")
    out = normalize.validate(ev)
    assert "normalizer_in" in out["pipeline_ts"] and out["rule_level"] == 10
    with pytest.raises(Exception):
        normalize.validate({"event_id": "x"})


def test_failed_logins_are_not_noise():
    assert not normalize.is_noise_event(wazuh("5503", 5, "PAM: User login failed."))
    assert normalize.is_noise_event(wazuh("5501", 3, "PAM: Login session opened."))


def test_fingerprint_same_content_same_print():
    a = normalize.parse_wazuh(wazuh("5763", 10, "brute"))
    b = dict(a, event_id="other")
    c = dict(a, source_ip="198.18.9.9")
    assert normalize.fingerprint(a) == normalize.fingerprint(b) != normalize.fingerprint(c)
    assert normalize.fingerprint_exempt({"rule_id": "5401"})


def test_unknown_source_is_not_normalized():
    assert normalize.normalize({"hello": "world"}) is None


# ------------------------------------------------------------------ detection
def test_rule_id_mapping_beats_keywords(engine):
    ev = enriched(wazuh("5763", 10, "sshd: brute force trying to get access to the system"))
    m = engine.map_to_mitre(ev)
    assert m["technique"] == "T1110" and m["mapped_by"] == "rule_id"


def test_brute_force_becomes_incident_with_components(engine):
    ev = enriched(wazuh("5763", 10, "sshd: brute force trying to get access to the system"))
    timing.stamp(ev, "detection_in")
    inc, outcome = engine.process(ev)
    assert inc, outcome
    assert inc["mitre_technique"] == "T1110"
    assert inc["composite_severity"] == 8          # 7 (level 10) + 1 (high asset)
    assert inc["severity_components"]["asset_bonus"] == 1
    assert "detection_in" in inc["pipeline_ts"] and inc["detection_reason"]


def test_same_source_and_technique_is_grouped(engine):
    first = enriched(wazuh("5763", 10, "sshd: brute force"))
    second = dict(first, event_id="second-event")
    inc, _ = engine.process(first)
    again, outcome = engine.process(second)
    assert inc and again is None and inc["incident_id"] in outcome


def test_threshold_rule_needs_repeats(engine):
    ev = enriched(wazuh("5401", 7, "Three failed attempts to run sudo"))
    results = [engine.incident_worthy(dict(ev, event_id=f"e{i}"), {"technique": None}, {"is_anomaly": False})[0]
               for i in range(3)]
    assert results == [False, False, True]


def test_compliance_groups_are_not_incidents(engine):
    ev = enriched(wazuh("19007", 7, "CIS benchmark check failed", groups=["sca"]))
    assert engine.process(ev)[0] is None


def test_fim_sensitive_path_only(engine):
    hot = enriched(dict(wazuh("550", 7, "Integrity checksum changed."), syscheck={"path": "/etc/passwd"}))
    cold = enriched(dict(wazuh("550", 7, "Integrity checksum changed."), syscheck={"path": "/tmp/x"}))
    assert engine.incident_worthy(hot, {}, {"is_anomaly": False})[0]
    assert not engine.incident_worthy(cold, {}, {"is_anomaly": False})[0]


def test_keyword_only_needs_wazuh_level_7(engine):
    hi = enriched(wazuh("5402", 9, "Successful sudo to ROOT executed - lateral movement"))
    lo = dict(hi, raw_log=dict(hi["raw_log"], rule=dict(hi["raw_log"]["rule"], level=3)), rule_level=3)
    m = engine.map_to_mitre(hi)
    if m.get("mapped_by") != "keyword":
        pytest.skip("rule maps by id in this rule set")
    assert engine.incident_worthy(hi, m, {"is_anomaly": False})[0]
    assert not engine.incident_worthy(lo, m, {"is_anomaly": False})[0]


def test_false_positive_history_discounts(engine):
    ev = enriched(wazuh("5763", 10, "sshd: brute force"))
    engine.fp_patterns = lambda: {("src", "5763", ev["source_ip"]): 1}
    inc, _ = engine.process(ev)
    assert inc["fp_discount_applied"] == 2 and inc["composite_severity"] == 6


def test_benign_routine_event_is_dropped(engine):
    ev = enriched(wazuh("5715", 3, "sshd: authentication success."))
    assert engine.process(ev)[0] is None


# ------------------------------------------------------------------ normalizer service step
@pytest.fixture
def norm_main(monkeypatch):
    sys.path.insert(0, str(ROOT / "services" / "normalizer"))
    sys.modules.setdefault("normalize", normalize)
    mod = _load("protego_normalizer_main", "services/normalizer/main.py")
    return mod


class Producer:
    def __init__(self):
        self.sent = []

    def send(self, topic, value):
        self.sent.append((topic, value))


def test_unknown_format_goes_to_dead_letter_queue(norm_main):
    p = Producer()
    assert norm_main.handle({"hello": "world"}, p, FakeRedis()) == "unknown_format"
    topic, msg = p.sent[0]
    assert topic == "failed-events" and msg["reason"] == "unknown format"


def test_invalid_event_goes_to_dead_letter_queue(norm_main, monkeypatch):
    p = Producer()
    monkeypatch.setattr(norm_main, "normalize", lambda raw: {"event_id": "x", "severity": "not-a-number"})
    assert norm_main.handle({"rule": {}}, p, FakeRedis()) == "invalid"
    assert p.sent[0][0] == "failed-events" and p.sent[0][1]["reason"] == "schema"


def test_valid_event_is_stamped_and_deduplicated(norm_main):
    p, r = Producer(), FakeRedis()
    raw = wazuh("5763", 10, "sshd: brute force")
    assert norm_main.handle(raw, p, r) == "sent"
    topic, ev = p.sent[0]
    assert topic == "normalized-events"
    assert {"attack_event", "normalizer_in", "normalizer_out"} <= set(ev["pipeline_ts"])
    assert norm_main.handle(raw, p, r).startswith("duplicate")                    # same id
    assert norm_main.handle(dict(raw, id="other-id"), p, r).startswith("duplicate")  # same content, 60 s
    assert len(p.sent) == 1
