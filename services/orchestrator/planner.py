"""
orchestrator/planner.py: how a TaskPlan is decided.

Three planners, chosen per incident by the LangGraph `prepare` node:

  fast_path  severity 1-3, single stage: triage + notification, no LLM.
  policy     a well-understood pattern that meets every condition in
             POLICY_CONDITIONS: a validated playbook, no LLM. Every action is an
             existing primitive, and the same Python policy checks
             (plan_policy, required agents, approval rules) run afterwards as for an
             LLM plan. Set POLICY_FAST_PATH=false to send these to the LLM too.
  llm        everything else: contextual or ambiguous incidents (multi-stage,
             anomaly-only, keyword-only mapping, critical asset, known
             false-positive pattern, privileged account, severity 9-10).

The LLM returns a compact Decision (severity, approval, which agents, which
response primitives, short reasoning), not a full TaskPlan. Python expands it
into the task graph. On the lab host's 8 GB GPU, Qwen 2.5 14B is partly
offloaded to the CPU: a full TaskPlan took about 52 s per call, the Decision
takes about 10 s. Output tokens dominate the time, and the task ids and
dependencies the model used to write are deterministic anyway.

ReAct, bounded: when the Decision breaks a rule (lowers a 9-10 severity, skips
required approval, uses a dead agent), the violations go back to the model as an
Observation for ONE revision turn. Whatever comes back, plan_policy and the
required-agent safety net still enforce the rules afterwards.
"""

import os
import uuid
from typing import List, Optional

from pydantic import BaseModel, Field

from shared import untrusted
from shared.constants import (AGENT_CONTAINMENT, AGENT_INVESTIGATION, AGENT_NOTIFICATION,
                              AGENT_RESPONSE, AGENT_TRIAGE)
from shared.response_plan import TECHNIQUE_PLAYBOOKS
from shared.severity import is_privileged

PRIMITIVES = ("block_ip", "isolate_host", "disable_account", "kill_process")

POLICY_FAST_PATH = os.getenv("POLICY_FAST_PATH", "true").strip().lower() in ("1", "true", "yes", "on")
POLICY_MAX_SEVERITY = int(os.getenv("POLICY_MAX_SEVERITY", "8"))
POLICY_MIN_SEVERITY = int(os.getenv("POLICY_MIN_SEVERITY", "4"))
MAX_REVISIONS = int(os.getenv("LLM_MAX_REVISIONS", "1"))


class Decision(BaseModel):
    """What the LLM decides. Booleans, not lists: lists made the 14B model
    repeat items until the token limit."""
    severity: int = Field(ge=1, le=10)
    approval_required: bool
    investigate: bool
    respond: bool
    contain: bool
    block_ip: bool
    isolate_host: bool
    disable_account: bool
    kill_process: bool
    reasoning: str = Field(max_length=600)


DECISION_SYSTEM_PROMPT = """You are PROTEGO, the incident-response planner of a security operations platform.
For ONE incident you decide how the specialist agents respond. Triage always runs first and
notification always runs last; you choose the rest.

Agents you can switch on:
- investigate: threat intelligence (MISP, VirusTotal), 24 h attack timeline, lateral movement.
- respond: endpoint actions on the victim. Pick the primitives:
  block_ip (UFW deny of the attacker), isolate_host (Wazuh isolation), disable_account,
  kill_process.
- contain: block the attacker's IP on every lab firewall.

Severity bands: 1-3 noise (no response); 4-5 monitor (investigate only);
6-8 respond automatically (investigate + respond + contain); 9-10 the same, but
approval_required MUST be true.

Hard rules:
1. Keep the given composite_severity unless the incident itself proves it wrong. Never lower a
   severity of 9 or 10. Asset criticality and history are already inside composite_severity.
2. Admin or root accounts, or disable_account, need approval_required=true.
3. Never use an agent listed as dead.
4. If MEMORY shows the same pattern was a false positive, say so and lower severity by 2.
5. Choose the smallest set of primitives that stops this technique.

Reply with ONE JSON object and nothing else:
{"severity": int, "approval_required": bool, "investigate": bool, "respond": bool, "contain": bool,
 "block_ip": bool, "isolate_host": bool, "disable_account": bool, "kill_process": bool,
 "reasoning": "two sentences at most; cite similar past incidents if they influenced you"}

Example. Incident: sshd brute force from 198.18.4.2 against linux-victim (high criticality),
T1110, composite_severity 8, single stage. Memory: two past SSH brute-force incidents, both
contained by blocking the source. Reply:
{"severity": 8, "approval_required": false, "investigate": true, "respond": true, "contain": true,
 "block_ip": true, "isolate_host": false, "disable_account": false, "kill_process": false,
 "reasoning": "Repeated SSH authentication failures from one external source (T1110), as in two past cases resolved by blocking the source; block it on the victim and all firewalls."}

""" + untrusted.SYSTEM_RULES.replace("reasoning_summary", "reasoning")


# ------------------------------------------------------------------ expand

def _severity(incident: dict) -> int:
    try:
        return int(float(incident.get("composite_severity", incident.get("severity", 5))))
    except (TypeError, ValueError):
        return 5


def build_plan(incident: dict, severity: int, approval: bool, investigate: bool, respond: bool,
               contain: bool, primitives: List[str], reasoning: str) -> dict:
    """The TaskPlan graph. Triage and investigation run IN PARALLEL (neither
    needs the other's output); response and containment wait for both;
    notification waits for everything."""
    actions = [{"task_id": f"t-{uuid.uuid4().hex[:8]}", "agent": AGENT_TRIAGE,
                "action": "confirm_severity_blast_radius", "depends_on": []}]
    triage_id = actions[0]["task_id"]
    before_response = [triage_id]
    if investigate:
        inv = {"task_id": f"t-{uuid.uuid4().hex[:8]}", "agent": AGENT_INVESTIGATION,
               "action": "gather_ioc_timeline", "depends_on": []}
        actions.append(inv)
        before_response.append(inv["task_id"])
    if respond:
        prims = [p for p in PRIMITIVES if p in primitives] or ["block_ip"]
        actions.append({"task_id": f"t-{uuid.uuid4().hex[:8]}", "agent": AGENT_RESPONSE,
                        "action": " ".join(prims), "depends_on": list(before_response)})
    if contain:
        actions.append({"task_id": f"t-{uuid.uuid4().hex[:8]}", "agent": AGENT_CONTAINMENT,
                        "action": "block_malicious_ip", "depends_on": list(before_response)})
    actions.append({"task_id": f"t-{uuid.uuid4().hex[:8]}", "agent": AGENT_NOTIFICATION,
                    "action": "create_case_send_alert",
                    "depends_on": [a["task_id"] for a in actions]})
    return {
        "incident_id": incident.get("incident_id", "UNKNOWN"),
        "agent_sequence": list(dict.fromkeys(a["agent"] for a in actions)),
        "actions": actions,
        "approval_required": bool(approval or severity >= 9),
        "severity": int(severity),
        "reasoning_summary": str(reasoning or "")[:1000],
    }


def playbook_for(incident: dict) -> List[str]:
    technique = str(incident.get("mitre_technique") or "").upper()
    return list(TECHNIQUE_PLAYBOOKS.get(technique) or TECHNIQUE_PLAYBOOKS.get(technique.split(".")[0]) or [])


def expand_decision(decision: Decision, incident: dict) -> dict:
    prims = [p for p in PRIMITIVES if getattr(decision, p)]
    if decision.respond and not prims:
        # the model chose to respond but named no primitive: the technique's
        # validated playbook (account changes only with approval)
        prims = [p for p in playbook_for(incident)
                 if p != "disable_account" or decision.approval_required or decision.severity >= 9]
    return build_plan(incident, decision.severity, decision.approval_required,
                      decision.investigate or decision.respond or decision.contain,
                      decision.respond, decision.contain, prims, decision.reasoning)


# ------------------------------------------------------------------ validate (ReAct observation)

def violations(decision: Decision, incident: dict, dead_agents=()) -> List[str]:
    """Rule breaks the model is told about in its revision turn."""
    problems = []
    composite = _severity(incident)
    if composite >= 9 and decision.severity < 9:
        problems.append(f"severity {decision.severity} lowers a composite severity of {composite}; "
                        f"9-10 may not be lowered")
    if decision.severity >= 9 and not decision.approval_required:
        problems.append(f"severity {decision.severity} needs approval_required=true")
    if decision.disable_account and not decision.approval_required:
        problems.append("disable_account needs approval_required=true")
    if is_privileged(incident.get("username")) and (decision.respond or decision.contain) \
            and not decision.approval_required:
        problems.append(f"account '{incident.get('username')}' is privileged: approval_required must be true")
    for agent, used in ((AGENT_INVESTIGATION, decision.investigate), (AGENT_RESPONSE, decision.respond),
                        (AGENT_CONTAINMENT, decision.contain)):
        if used and agent in dead_agents:
            problems.append(f"agent '{agent}' is dead and must not be used")
    if decision.severity >= 6 and not (decision.respond or decision.contain) and composite >= 6:
        problems.append(f"severity {decision.severity} is in the respond band (6-10) but no response was chosen")
    return problems


# ------------------------------------------------------------------ policy fast path

def policy_eligibility(incident: dict, fp_match: bool = False, injection_flags=(),
                       dead_agents=()) -> tuple:
    """(eligible, reasons). Reasons explain either why the playbook applies or
    which condition sent the incident to the LLM."""
    sev = _severity(incident)
    technique = str(incident.get("mitre_technique") or "")
    checks = [
        (POLICY_FAST_PATH, "policy fast path disabled (POLICY_FAST_PATH=false)"),
        (bool(technique) and (technique in TECHNIQUE_PLAYBOOKS or technique.split(".")[0] in TECHNIQUE_PLAYBOOKS),
         f"technique {technique or 'none'} has no validated playbook"),
        (POLICY_MIN_SEVERITY <= sev <= POLICY_MAX_SEVERITY,
         f"severity {sev} outside the policy band {POLICY_MIN_SEVERITY}-{POLICY_MAX_SEVERITY}"),
        (len(set(incident.get("kill_chain_stages") or [])) <= 1 and not incident.get("is_multi_stage"),
         "multi-stage attack: needs contextual reasoning"),
        (not incident.get("is_anomaly"), "anomaly-based detection: needs contextual reasoning"),
        (str(incident.get("asset_criticality") or "").lower() != "critical", "critical asset"),
        (not fp_match, "matches a known false-positive pattern"),
        (not injection_flags, "possible prompt injection in the alert"),
        (not is_privileged(incident.get("username")), "privileged account involved"),
        (not ({AGENT_TRIAGE, AGENT_INVESTIGATION, AGENT_RESPONSE, AGENT_CONTAINMENT,
               AGENT_NOTIFICATION} & set(dead_agents)), "a required agent is dead"),
        (str(incident.get("detection_reason") or "").find("keyword") < 0,
         "mapped by keyword only: needs contextual reasoning"),
    ]
    failed = [why for ok, why in checks if not ok]
    if failed:
        return False, failed
    return True, [f"validated playbook for {technique}", f"severity {sev}", "single stage",
                  "non-critical asset", "no false-positive match", "no privileged account"]


def policy_plan(incident: dict, reasons: List[str]) -> dict:
    sev = _severity(incident)
    technique = str(incident.get("mitre_technique") or "").upper()
    playbook = playbook_for(incident)
    respond = sev >= 6
    # disable_account always needs an analyst: leave it to the approval path
    prims = [p for p in playbook if p != "disable_account"] or (["block_ip"] if respond else [])
    contain = respond and "block_ip" in prims
    respond = respond and bool(prims)
    summary = (f"Policy plan ({technique}, severity {sev}): {', '.join(reasons)}. "
               + (f"Response: {', '.join(prims)}" + (" + containment on all firewalls" if contain else "")
                  if respond else "Monitor only (investigation, no response).")
               + " Planned without the LLM: a validated playbook covers this pattern.")
    return build_plan(incident, sev, False, True, respond, contain, prims, summary)


def dead_agents_from_status(status_block: Optional[str]) -> List[str]:
    out = []
    for line in (status_block or "").splitlines():
        line = line.strip("- ").strip()
        if ":" in line and "DEAD" in line:
            out.append(line.split(":", 1)[0].strip())
    return out
