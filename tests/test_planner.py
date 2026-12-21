"""Planning: the policy fast path's eligibility rules, the expansion of an LLM
Decision into a TaskPlan (parallel triage + investigation), and the ReAct
observation (rule violations fed back to the model)."""
import pytest

from orchestrator import planner
from shared.constants import (AGENT_CONTAINMENT, AGENT_INVESTIGATION, AGENT_NOTIFICATION,
                              AGENT_RESPONSE, AGENT_TRIAGE)
from shared.models import TaskPlan


def incident(**kw):
    base = {"incident_id": "inc-1", "mitre_technique": "T1110", "composite_severity": 8,
            "kill_chain_stages": ["Credential Access"], "is_anomaly": False, "asset_criticality": "high",
            "username": "alice", "detection_reason": "rule id mapped to ATT&CK", "source_ip": "198.18.1.1"}
    base.update(kw)
    return base


def by_agent(plan):
    return {a["agent"]: a for a in plan["actions"]}


@pytest.fixture(autouse=True)
def policy_on(monkeypatch):
    monkeypatch.setattr(planner, "POLICY_FAST_PATH", True)


# ------------------------------------------------------------------ policy path
def test_well_understood_incident_is_eligible():
    ok, reasons = planner.policy_eligibility(incident())
    assert ok, reasons


@pytest.mark.parametrize("change,why", [
    ({"composite_severity": 9}, "severity 9"),
    ({"composite_severity": 3}, "severity 3"),
    ({"mitre_technique": "T9999"}, "no validated playbook"),
    ({"mitre_technique": None}, "no validated playbook"),
    ({"kill_chain_stages": ["Discovery", "Credential Access"]}, "multi-stage"),
    ({"is_anomaly": True}, "anomaly"),
    ({"asset_criticality": "critical"}, "critical asset"),
    ({"username": "root"}, "privileged"),
    ({"detection_reason": "keyword-mapped rule at Wazuh level 9"}, "keyword"),
])
def test_contextual_incidents_go_to_the_llm(change, why):
    ok, reasons = planner.policy_eligibility(incident(**change))
    assert not ok and any(why in r for r in reasons), reasons


def test_fp_injection_and_dead_agents_go_to_the_llm():
    assert not planner.policy_eligibility(incident(), fp_match=True)[0]
    assert not planner.policy_eligibility(incident(), injection_flags=["ignore previous"])[0]
    assert not planner.policy_eligibility(incident(), dead_agents=[AGENT_RESPONSE])[0]


def test_switch_turns_policy_path_off(monkeypatch):
    monkeypatch.setattr(planner, "POLICY_FAST_PATH", False)
    assert not planner.policy_eligibility(incident())[0]


def test_policy_plan_never_disables_accounts_or_skips_approval_rules():
    plan = planner.policy_plan(incident(), ["validated playbook"])
    TaskPlan(**plan)                                      # schema-valid
    agents = by_agent(plan)
    assert set(agents) == {AGENT_TRIAGE, AGENT_INVESTIGATION, AGENT_RESPONSE, AGENT_CONTAINMENT,
                           AGENT_NOTIFICATION}
    assert "disable_account" not in agents[AGENT_RESPONSE]["action"]
    assert agents[AGENT_RESPONSE]["action"] == "block_ip"
    assert plan["approval_required"] is False and plan["severity"] == 8


def test_policy_monitor_band_investigates_only():
    plan = planner.policy_plan(incident(composite_severity=5), [])
    assert set(by_agent(plan)) == {AGENT_TRIAGE, AGENT_INVESTIGATION, AGENT_NOTIFICATION}


# ------------------------------------------------------------------ expansion
def decision(**kw):
    base = dict(severity=8, approval_required=False, investigate=True, respond=True, contain=True,
                block_ip=True, isolate_host=False, disable_account=False, kill_process=False,
                reasoning="brute force; block the source")
    base.update(kw)
    return planner.Decision(**base)


def test_triage_and_investigation_run_in_parallel():
    plan = planner.expand_decision(decision(), incident())
    a = by_agent(plan)
    assert a[AGENT_TRIAGE]["depends_on"] == [] and a[AGENT_INVESTIGATION]["depends_on"] == []
    for gated in (AGENT_RESPONSE, AGENT_CONTAINMENT):
        assert set(a[gated]["depends_on"]) == {a[AGENT_TRIAGE]["task_id"], a[AGENT_INVESTIGATION]["task_id"]}
    assert set(a[AGENT_NOTIFICATION]["depends_on"]) == {x["task_id"] for x in plan["actions"][:-1]}
    TaskPlan(**plan)


def test_severity_9_always_needs_approval():
    plan = planner.expand_decision(decision(severity=9, approval_required=False), incident())
    assert plan["approval_required"] is True


def test_respond_without_primitive_uses_the_playbook():
    # T1110 playbook: block_ip + disable_account; the account change only with approval
    plan = planner.expand_decision(decision(block_ip=False), incident())
    assert by_agent(plan)[AGENT_RESPONSE]["action"] == "block_ip"
    plan = planner.expand_decision(decision(block_ip=False, approval_required=True), incident())
    assert by_agent(plan)[AGENT_RESPONSE]["action"] == "block_ip disable_account"
    plan = planner.expand_decision(decision(block_ip=False), incident(mitre_technique="T9999"))
    assert by_agent(plan)[AGENT_RESPONSE]["action"] == "block_ip"      # no playbook: safe default
    assert planner.violations(decision(block_ip=False), incident()) == []


def test_primitives_map_back_to_actions():
    from shared.response_plan import map_action
    plan = planner.expand_decision(decision(kill_process=True, isolate_host=True), incident(mitre_technique="T1059"))
    action = by_agent(plan)[AGENT_RESPONSE]["action"]
    assert set(map_action(action, "T1059")) >= {"block_ip", "kill_process", "isolate_host"}


# ------------------------------------------------------------------ ReAct observation
def test_violations_are_reported():
    inc = incident(composite_severity=10, username="administrator")
    problems = planner.violations(decision(severity=7, approval_required=False, disable_account=True), inc,
                                  dead_agents=[AGENT_CONTAINMENT])
    text = " ".join(problems)
    assert "lowers" in text and "disable_account" in text and "privileged" in text and "dead" in text


def test_clean_decision_has_no_violations():
    assert planner.violations(decision(), incident()) == []


def test_dead_agents_parsed_from_status_block():
    block = "- triage: ALIVE\n- response: DEAD (no heartbeat)\n- containment: ALIVE"
    assert planner.dead_agents_from_status(block) == ["response"]


def test_decision_prompt_carries_injection_rules():
    from shared import untrusted
    assert "DATA HANDLING RULES" in planner.DECISION_SYSTEM_PROMPT
    assert untrusted.SYSTEM_RULES.splitlines()[1] in planner.DECISION_SYSTEM_PROMPT
    assert "say so in reasoning " in planner.DECISION_SYSTEM_PROMPT
