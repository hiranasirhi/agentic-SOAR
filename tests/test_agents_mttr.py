"""Agent changes made for response time, checked for safety: Triage scores
severity once (no double counting) from real evidence, Investigation runs its
lookups in parallel and reports unknown confidence as NULL, the Learning agent
counts MTTR only from verified environment state, and Verification checks
that a firewall block is enforced."""
import time
from datetime import datetime, timedelta

import pytest

from fakes import FakeRedis


# ------------------------------------------------------------------ triage
@pytest.fixture
def triage():
    from agents.triage_agent import TriageAgent
    t = object.__new__(TriageAgent)
    t.orchestrator_url = "http://orchestrator.invalid"
    return t


def inc(**kw):
    base = {"incident_id": "inc-1", "severity": 7, "composite_severity": 8, "asset_criticality": "high",
            "username": "alice", "kill_chain_stages": ["Credential Access"], "is_anomaly": False,
            "fp_discount_applied": 0,
            "severity_components": {"rule_severity": 7, "asset_bonus": 1, "privilege_bonus": 0,
                                    "stage_bonus": 0, "anomaly_bonus": 0, "fp_discount": 0, "composite": 8}}
    base.update(kw)
    return base


def test_triage_does_not_add_asset_and_privilege_twice(triage):
    assert triage.confirm_severity(inc(), {"is_false_positive_pattern": False}) == 8.0
    assert triage.make_escalation_decision(8) == "auto_respond"


def test_triage_applies_memory_fp_discount_once(triage):
    fp = {"is_false_positive_pattern": True, "similarity": 0.91}
    assert triage.confirm_severity(inc(), fp) == 6.0
    # already discounted by the detection engine: not again
    upstream = inc(fp_discount_applied=2, composite_severity=6,
                   severity_components=dict(inc()["severity_components"], fp_discount=2, composite=6))
    assert triage.confirm_severity(upstream, fp) == 6.0


def test_triage_without_components_uses_composite(triage):
    i = inc()
    i.pop("severity_components")
    assert triage.confirm_severity(i, {"is_false_positive_pattern": False}) == 8.0


def test_fp_probability_comes_from_evidence(triage):
    from agents.triage_agent import TriageAgent
    p = TriageAgent.false_positive_probability
    assert p(inc(), {"is_false_positive_pattern": True, "similarity": 0.92}) == 0.92
    assert p(inc(), {"is_false_positive_pattern": False, "closest_similarity": 0.6}) == 0.3
    assert p(inc(), {"is_false_positive_pattern": False, "unavailable": True}) is None
    assert p(inc(fp_discount_applied=2), {"is_false_positive_pattern": False}) == 0.5


def test_triage_checks_memory_once(triage, monkeypatch):
    calls = []
    monkeypatch.setattr(triage, "_check_false_positive",
                        lambda i: calls.append(1) or {"is_false_positive_pattern": False})
    out = triage.execute_task({"task_id": "t1", "incident_id": "inc-1"}, inc())
    assert len(calls) == 1 and out["output"]["confirmed_severity"] == 8.0


# ------------------------------------------------------------------ investigation
@pytest.fixture
def inv():
    from agents.investigation_agent import InvestigationAgent
    a = object.__new__(InvestigationAgent)
    a.redis_client = FakeRedis()
    a.vt_api_key, a.vt_last_call, a.vt_min_interval, a.vt_cache_ttl = "k", 0, 15, 86400
    a.lookup_timeout = 5
    a.misp_url = a.misp_api_key = ""
    return a


def test_lookups_run_in_parallel(inv, monkeypatch):
    slow = lambda result: (lambda *_: time.sleep(0.4) or result)  # noqa: E731
    monkeypatch.setattr(inv, "query_virustotal", slow({"source": "virustotal", "detection_ratio": 0.5}))
    monkeypatch.setattr(inv, "query_misp", slow({"source": "misp", "threat_level_numeric": 3}))
    monkeypatch.setattr(inv, "build_attack_timeline", slow([]))
    t = time.monotonic()
    out = inv.execute_task({"task_id": "t", "incident_id": "i"}, {"source_ip": "8.8.8.8"})["output"]
    assert time.monotonic() - t < 1.0                      # 3 x 0.4 s sequential would be 1.2 s
    assert out["ti_confidence"] == round(0.5 * 0.6 + 0.4, 3)
    assert out["ti_sources_answered"] == ["virustotal", "misp"]


def test_no_answering_source_means_null_confidence(inv):
    vt_skipped = {"source": "virustotal", "skipped": "private", "detection_ratio": 0}
    misp_down = {"source": "misp", "error": "MISP not configured"}
    assert inv.calculate_ti_confidence(vt_skipped, misp_down) is None
    assert inv.calculate_ti_confidence({"detection_ratio": 0}, misp_down) == 0


def test_virustotal_cached(inv, monkeypatch):
    calls = []
    monkeypatch.setattr(inv, "_query_virustotal",
                        lambda ip: calls.append(ip) or {"source": "virustotal", "detection_ratio": 0.2})
    inv.query_virustotal("203.0.113.7")
    again = inv.query_virustotal("203.0.113.7")
    assert calls == ["203.0.113.7"] and again["cached"] is True
    monkeypatch.setattr(inv, "_query_virustotal", lambda ip: {"error": "HTTP 429"})
    inv.query_virustotal("203.0.113.8")
    assert "vt_cache:ip:203.0.113.8" not in inv.redis_client.kv     # errors are not cached


# ------------------------------------------------------------------ learning: MTTR definition
@pytest.fixture
def learner(monkeypatch):
    import agents.learning_agent as la
    agent = object.__new__(la.LearningAgent)
    rows = []

    class Cur:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def execute(self, sql, params=()):
            if "INSERT INTO metrics" in sql:
                rows.append(params)

    class Conn:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def cursor(self, *a, **k):
            return Cur()

        def close(self):
            pass

    monkeypatch.setattr(agent, "_pg_connect", lambda: Conn(), raising=False)
    monkeypatch.setattr(agent, "_archived_plan", lambda i: {}, raising=False)
    monkeypatch.setattr(agent, "_planner_and_approval_wait", lambda i: ("policy", None), raising=False)
    monkeypatch.setattr(la, "emit", lambda *a, **k: None)
    monkeypatch.setattr(la, "log_learning", lambda *a, **k: None)
    return agent, rows


T0 = datetime(2026, 12, 20, 10, 0, 0)


def test_mttr_ends_at_verification(learner):
    agent, rows = learner
    incident = {"incident_id": "i", "detected_at": T0, "closed_at": T0 + timedelta(seconds=200), "severity": 8}
    actions = [{"agent_name": "response", "executed_at": T0 + timedelta(seconds=30)}]
    agent._record_metrics(incident, {"timestamp": (T0 - timedelta(seconds=5)).isoformat()}, actions,
                          T0 + timedelta(seconds=42), False)
    p = rows[-1]
    assert p[5] == 5.0 and p[6] == 42.0          # MTTD, MTTR
    assert p[10] is True and p[11] == 200.0      # verified, closure separate


def test_unverified_response_has_no_mttr(learner):
    agent, rows = learner
    incident = {"incident_id": "i", "detected_at": T0, "closed_at": T0 + timedelta(seconds=90)}
    actions = [{"agent_name": "response", "executed_at": T0 + timedelta(seconds=30)}]
    agent._record_metrics(incident, {}, actions, None, False)
    p = rows[-1]
    assert p[6] is None and p[10] is False and p[11] == 90.0
    assert p[4] is None                          # no response_complete_time without verification


# ------------------------------------------------------------------ verification: enforced block
@pytest.fixture
def ver(monkeypatch):
    import verification as v
    return v


VM = {"name": "linux-victim", "host": "192.0.2.20", "os": "linux"}


def test_kernel_rule_checked_exactly(ver, monkeypatch):
    out = {"sudo -n iptables -S ufw-user-input":
           (True, "-A ufw-user-input -s 203.0.113.15/32 -j DROP\n-A ufw-user-input -p tcp --dport 22 -j ACCEPT")}
    monkeypatch.setattr(ver, "ssh_exec", lambda vm, cmd: out.get(cmd, (False, "")))
    assert ver.check_ufw_rule(VM, "203.0.113.15")["ok"] is True
    assert ver.check_ufw_rule(VM, "203.0.113.1")["ok"] is False     # prefix of .15 must not match


def test_falls_back_to_ufw_status(ver, monkeypatch):
    def ssh(vm, cmd):
        if "iptables" in cmd:
            return False, "sudo: a password is required"
        return True, "Status: active\nAnywhere                   DENY        203.0.113.9\n"
    monkeypatch.setattr(ver, "ssh_exec", ssh)
    r = ver.check_ufw_rule(VM, "203.0.113.9")
    assert r["ok"] is True and "ufw status" in r["reason"]


def test_attacker_probe_overrides_configured_rule(ver, monkeypatch):
    attacker = {"name": "kali", "host": "192.0.2.99", "os": "linux"}
    monkeypatch.setattr(ver, "INVENTORY", [VM, attacker])
    monkeypatch.setattr(ver, "ATTACKER_VM_NAME", "kali")

    def ssh(vm, cmd):
        if vm["name"] == "kali":
            return True, "OPEN"
        return True, "-A ufw-user-input -s 192.0.2.99/32 -j DROP"
    monkeypatch.setattr(ver, "ssh_exec", ssh)
    r = ver.check_ufw_rule(VM, "192.0.2.99")
    assert r["ok"] is False and "not enforced" in r["reason"]


def test_invalid_ip_cannot_be_verified(ver):
    assert ver.check_ufw_rule(VM, "not-an-ip")["ok"] is None


# ------------------------------------------------------------------ verification: unreachable is unknown
WIN = {"name": "win-victim", "host": "192.0.2.30", "os": "windows"}


@pytest.mark.parametrize("vm", [VM, WIN])
def test_unreachable_vm_never_verifies_process_killed(ver, monkeypatch, vm):
    # Found in the baseline run: the SSH error text has no process name in it,
    # so an unreachable VM used to read as "process not running" -> verified.
    monkeypatch.setattr(ver, "ssh_exec", lambda v, cmd: (False, "timed out"))
    r = ver.check_process_killed(vm, None, "powershell.exe")
    assert r["ok"] is None and "cannot check" in r["reason"]


def test_process_killed_on_reachable_vm(ver, monkeypatch):
    # pgrep finds nothing: exit 1, empty output, but the sentinel proves it ran
    monkeypatch.setattr(ver, "ssh_exec", lambda v, cmd: (True, ver._RAN + "\n"))
    assert ver.check_process_killed(VM, None, "lab-miner")["ok"] is True
    monkeypatch.setattr(ver, "ssh_exec", lambda v, cmd: (True, "4242\n" + ver._RAN + "\n"))
    assert ver.check_process_killed(VM, None, "lab-miner")["ok"] is False
    win_out = "INFO: No tasks are running which match the specified criteria.\r\n" + ver._RAN
    monkeypatch.setattr(ver, "ssh_exec", lambda v, cmd: (True, win_out))
    assert ver.check_process_killed(WIN, None, "schtasks.exe")["ok"] is True


def test_unreachable_vm_never_verifies_local_lock(ver, monkeypatch):
    monkeypatch.setattr(ver, "INVENTORY", [VM])
    monkeypatch.setattr(ver, "ssh_exec", lambda v, cmd: (False, "timed out"))
    r = ver.check_account_disabled("alice", {"scope": "local", "target_vm": "linux-victim"})
    assert r["ok"] is None


# ------------------------------------------------------------------ exact IP matching, fast unreachable
def test_ufw_denies_exact_ip():
    from shared.lab import ufw_denies
    status = "Anywhere                   DENY        10.0.0.12\n22/tcp  ALLOW  Anywhere"
    assert ufw_denies("10.0.0.12", status) and not ufw_denies("10.0.0.1", status)
    assert not ufw_denies("10.0.0.12", "Anywhere   ALLOW   10.0.0.12")


def test_unreachable_host_fails_fast_and_is_remembered(monkeypatch):
    from shared import lab
    calls = []

    def refuse(addr, timeout):
        calls.append(addr)
        raise OSError("timed out")
    monkeypatch.setattr("socket.create_connection", refuse)
    lab._down_until.clear()
    vm = {"name": "down", "host": "192.0.2.50"}
    assert lab.ssh_reachable(vm) is False and lab.ssh_reachable(vm) is False
    assert len(calls) == 1                     # second answer came from memory
    lab._down_until.clear()


def test_containment_reports_unreachable_vm(monkeypatch):
    from agents import containment_agent as ca
    agent = object.__new__(ca.ContainmentAgent)
    up, down = {"name": "up", "host": "192.0.2.1"}, {"name": "down", "host": "192.0.2.2"}
    agent.lab_vms = [up, down]
    monkeypatch.setattr(ca, "ssh_reachable", lambda vm: vm["name"] == "up")
    monkeypatch.setattr(ca, "ssh_exec", lambda vm, cmd: (True, "Anywhere DENY 198.18.0.9"))
    out = agent.block_ip_all_vms("198.18.0.9")
    by = {r["vm"]: r for r in out["vm_results"]}
    assert by["up"]["success"] and not by["down"]["success"] and by["down"]["unreachable"]
    assert out["success"] is False and out["vms_blocked"] == 1


def test_inventory_host_names_protect_their_addresses(monkeypatch):
    """A victim listed by host name (lab-sim) must never be blocked by its IP."""
    import socket
    from shared import lab
    monkeypatch.setattr(lab, "ALLOW_PRIVATE_IP_BLOCKING", True)
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port: [(2, 1, 6, "", ("172.18.0.27", 0))])
    inventory = [{"name": "linux-sim", "host": "linux-sim"}]
    ok, why = lab.block_policy("172.18.0.27", inventory)
    assert not ok and "protected" in why
    assert lab.block_policy("172.18.0.99", inventory)[0]
