"""Self-healing: response verification (drift -> re-apply once -> escalate)
and the watchdog's restart/recovery logic. SSH, Docker, Redis and the
database are replaced by recorders; nothing touches a real machine."""
import pytest


# ------------------------------------------------------------------ verification
@pytest.fixture
def ver(monkeypatch):
    import verification as v
    log = {"ssh": [], "emit": [], "healing": [], "escalate": [], "result": []}
    monkeypatch.setattr(v, "ssh_exec", lambda vm, cmd: log["ssh"].append((vm["name"], cmd)) or (True, ""))
    monkeypatch.setattr(v, "emit", lambda *a, **k: log["emit"].append(a[1]))
    monkeypatch.setattr(v, "record_healing", lambda row, kind, text: log["healing"].append(kind))
    monkeypatch.setattr(v, "escalate", lambda row, reason: log["escalate"].append(reason))
    monkeypatch.setattr(v, "record_result", lambda *a, **k: log["result"].append(a))
    monkeypatch.setattr(v, "AUTO_REAPPLY", True)
    return v, log


LINUX = {"name": "linux-victim", "host": "192.0.2.20", "os": "linux"}
WIN = {"name": "win-victim", "host": "192.0.2.30", "os": "windows"}


def _row(check_type, target="linux-victim", reapply_count=0, **expected):
    return {"id": 1, "incident_id": "inc-1", "check_type": check_type, "target": target, "check_count": 0,
            "reapply_count": reapply_count, "expected_value": expected, "last_check_ok": None}


def test_check_dispatch(ver, monkeypatch):
    v, _ = ver
    monkeypatch.setattr(v, "resolve_vm", lambda t, e: LINUX)
    monkeypatch.setattr(v, "check_ufw_rule", lambda vm, ip: {"ok": True, "reason": f"ufw {vm['name']} {ip}"})
    assert v.run_check(_row("ufw_rule"), {"malicious_ip": "203.0.113.9"})["reason"] == "ufw linux-victim 203.0.113.9"
    assert v.run_check(_row("teleport"), {})["ok"] is None


def test_first_drift_reapplies_once(ver, monkeypatch):
    v, log = ver
    monkeypatch.setattr(v, "fetch_due_rows", lambda: [_row("ufw_rule", malicious_ip="203.0.113.9")])
    monkeypatch.setattr(v, "run_check", lambda row, exp: {"ok": False, "reason": "rule missing"})
    monkeypatch.setattr(v, "resolve_vm", lambda t, e: LINUX)
    v.run_cycle()
    assert log["ssh"] == [("linux-victim", "sudo -n ufw insert 1 deny from 203.0.113.9 to any")]
    assert log["healing"] == ["drift_reapplied"] and log["escalate"] == []
    assert log["result"][0][3] is True                      # reapplied flag recorded


def test_second_drift_escalates_without_touching_the_host(ver, monkeypatch):
    v, log = ver
    monkeypatch.setattr(v, "fetch_due_rows", lambda: [_row("ufw_rule", reapply_count=1, malicious_ip="203.0.113.9")])
    monkeypatch.setattr(v, "run_check", lambda row, exp: {"ok": False, "reason": "rule missing again"})
    v.run_cycle()
    assert log["ssh"] == [] and log["healing"] == ["drift_escalated"] and len(log["escalate"]) == 1


def test_auto_reapply_off_escalates_immediately(ver, monkeypatch):
    v, log = ver
    monkeypatch.setattr(v, "AUTO_REAPPLY", False)
    monkeypatch.setattr(v, "fetch_due_rows", lambda: [_row("ufw_rule", malicious_ip="203.0.113.9")])
    monkeypatch.setattr(v, "run_check", lambda row, exp: {"ok": False, "reason": "rule missing"})
    v.run_cycle()
    assert log["ssh"] == [] and log["escalate"]


def test_unverifiable_is_neither_success_nor_drift(ver, monkeypatch):
    v, log = ver
    monkeypatch.setattr(v, "fetch_due_rows", lambda: [_row("ufw_rule")])
    monkeypatch.setattr(v, "run_check", lambda row, exp: (_ for _ in ()).throw(TimeoutError("ssh timeout")))
    v.run_cycle()
    assert log["ssh"] == [] and log["escalate"] == [] and log["result"][0][1] is None


def test_reapply_quotes_the_ip(ver, monkeypatch):
    v, log = ver
    monkeypatch.setattr(v, "resolve_vm", lambda t, e: LINUX)
    v.reapply(_row("ufw_rule"), {"malicious_ip": "1.2.3.4; rm -rf /"})
    assert log["ssh"][0][1] == "sudo -n ufw insert 1 deny from '1.2.3.4; rm -rf /' to any"


@pytest.mark.parametrize("vm,expected,cmd", [
    (LINUX, {"pid": "4242"}, "sudo -n kill -9 4242"),
    (LINUX, {"process_name": "xmrig"}, "sudo -n pkill -9 -x xmrig"),
    (WIN, {"process_name": "miner.exe"}, "taskkill /F /IM miner.exe"),
])
def test_reapply_kill(ver, monkeypatch, vm, expected, cmd):
    v, log = ver
    monkeypatch.setattr(v, "resolve_vm", lambda t, e: vm)
    v.reapply(_row("process_killed"), expected)
    assert log["ssh"] == [(vm["name"], cmd)]


@pytest.mark.parametrize("expected", [{"process_name": 'x.exe" & del /q C:\\*'}, {"process_name": "lsass.exe"},
                                      {"pid": "4"}, {}])
def test_reapply_refuses_unsafe_stored_process(ver, monkeypatch, expected):
    """A tampered expected_state row never reaches cmd.exe or a shell."""
    v, log = ver
    monkeypatch.setattr(v, "resolve_vm", lambda t, e: WIN)
    note = v.reapply(_row("process_killed"), expected)
    assert log["ssh"] == [] and "escalation only" in note


# ------------------------------------------------------------------ watchdog
@pytest.fixture
def wd(monkeypatch):
    import watchdog as w
    log = {"restart": [], "healing": [], "notify": []}
    monkeypatch.setattr(w, "container_info", lambda c: (137, "exited", "OOM killed"))
    monkeypatch.setattr(w, "restart_container", lambda c: log["restart"].append(c) or True)
    monkeypatch.setattr(w, "log_healing_event", lambda name, kind, *a, **k: log["healing"].append((kind, a[-1] if a else None)))
    monkeypatch.setattr(w, "notify", lambda key, kind, *a, **k: log["notify"].append(kind))
    monkeypatch.setattr(w.time, "sleep", lambda s: None)
    monkeypatch.setattr(w, "RECOVERY_WAIT_SECONDS", 3)
    monkeypatch.setattr(w, "estimated_recovery_seconds", lambda name: (12.5, 4))
    monkeypatch.setattr(w, "container_uptime", lambda c: None)
    for d in (w._last_restart, w._first_miss_time, w._consecutive_failures):
        d.clear()
    return w, log


def test_container_still_starting_is_not_restarted(wd, monkeypatch):
    w, log = wd
    monkeypatch.setattr(w, "container_info", lambda c: (0, "running", ""))
    monkeypatch.setattr(w, "container_uptime", lambda c: 5.0)
    w.heal("orchestrator", "protego-orchestrator", lambda: True)
    assert log["restart"] == [] and log["notify"] == []
    monkeypatch.setattr(w, "container_uptime", lambda c: w.STARTUP_GRACE_SECONDS + 1)
    w.heal("orchestrator", "protego-orchestrator", lambda: True)
    assert log["restart"] == ["protego-orchestrator"]


@pytest.mark.parametrize("state", ["created", "restarting", "removing"])
def test_container_in_transition_is_left_to_docker(wd, monkeypatch, state):
    w, log = wd
    monkeypatch.setattr(w, "container_info", lambda c: (0, state, ""))
    w.heal("orchestrator", "protego-orchestrator", lambda: True)
    assert log["restart"] == []


def test_down_alert_carries_recovery_estimate(wd, monkeypatch):
    w, log = wd
    fields = []
    monkeypatch.setattr(w, "notify", lambda key, kind, title, f=(), *a, **k: fields.append((kind, dict(f))))
    w.heal("triage", "protego-triage", lambda: True)
    down = dict(fields)["agent_down"]
    assert "12.5s" in down["Estimated recovery"]


def test_restart_and_recovery_time(wd):
    w, log = wd
    w.heal("triage", "protego-triage", lambda: True)
    assert log["restart"] == ["protego-triage"]
    kind, recovery = log["healing"][0]
    assert kind == "restart" and isinstance(recovery, float)
    assert log["notify"] == ["agent_down", "agent_restarted"]


def test_cooldown_prevents_restart_loops(wd):
    w, log = wd
    w.heal("triage", "protego-triage", lambda: True)
    w.heal("triage", "protego-triage", lambda: True)
    assert log["restart"] == ["protego-triage"]


def test_failed_restart_escalates(wd, monkeypatch):
    w, log = wd
    monkeypatch.setattr(w, "restart_container", lambda c: False)
    w.heal("response", "protego-response", lambda: True)
    assert log["healing"][0][0] == "restart_failed" and "human_escalation" in log["notify"]


def test_repeated_failures_escalate(wd, monkeypatch):
    w, log = wd
    monkeypatch.setattr(w, "REPEATED_FAILURE_THRESHOLD", 2)
    monkeypatch.setattr(w, "RESTART_COOLDOWN_SECONDS", 0)
    for _ in range(2):
        w.heal("learning", "protego-learning", lambda: False)
    assert log["notify"].count("human_escalation") == 1
    assert all(k == "restart" and r is None for k, r in log["healing"])   # no recovery time when not recovered
