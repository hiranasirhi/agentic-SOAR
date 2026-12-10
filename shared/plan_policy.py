"""Independent validation of a TaskPlan before anything is dispatched.

The plan may come from the LLM, which reads attacker-controlled data, so the
orchestrator trusts none of it until this has run:
  * only the five planning agents may receive tasks; anything else is dropped
  * task ids, actions and dependencies are reduced to bounded plain strings
  * severity can be raised by the plan but never lowered below what detection
    measured
  * approval can be added by the plan but never removed where policy demands
    it: severity >= 9, or a privileged account / protected asset involved
  * the reasoning text is bounded and any injection flags are appended
Targets (IPs, hosts, accounts, processes) are never taken from the plan:
shared/response_plan.py derives them from the incident record, and the
agents re-check them with shared/action_policy.py and shared/lab.py.
"""

import re
import uuid

from shared.action_policy import privileged_account
from shared.constants import APPROVAL_GATED_AGENTS, PLAN_AGENTS
from shared.untrusted import summary

APPROVAL_SEVERITY = 9
_TEXT = re.compile(r"[^A-Za-z0-9 _.:/,()+-]")


def detection_severity(incident: dict) -> int:
    try:
        return max(1, min(10, int(float(incident.get("composite_severity", incident.get("severity", 5)) or 5))))
    except (TypeError, ValueError):
        return 5


def _clean(text, limit: int) -> str:
    return _TEXT.sub("", str(text or ""))[:limit].strip()


def approval_reasons(incident: dict, plan: dict) -> list:
    """Why policy (not the model) requires an analyst for this plan."""
    reasons = []
    if detection_severity(incident) >= APPROVAL_SEVERITY or int(plan.get("severity") or 0) >= APPROVAL_SEVERITY:
        reasons.append(f"severity >= {APPROVAL_SEVERITY}")
    gated = any(a.get("agent") in APPROVAL_GATED_AGENTS for a in plan.get("actions", []))
    if gated and privileged_account(incident.get("username")):
        reasons.append("a privileged account is involved")
    return reasons


def enforce(plan: dict, incident: dict, flags=None) -> tuple:
    """(plan, notes). Never raises on malformed input: it repairs or drops."""
    notes = []
    plan = dict(plan or {})
    actions = []
    for a in plan.get("actions") or []:
        if not isinstance(a, dict):
            notes.append("dropped a non-object action")
            continue
        agent = str(a.get("agent", "")).strip().lower()
        if agent not in PLAN_AGENTS:
            notes.append(f"dropped action for unknown agent {_clean(agent, 40)!r}")
            continue
        deps = a.get("depends_on") or []
        actions.append({
            "task_id": _clean(a.get("task_id"), 64) or str(uuid.uuid4()),
            "agent": agent,
            "action": _clean(a.get("action"), 120) or "default",
            "depends_on": [_clean(d, 64) for d in deps if isinstance(d, (str, int))][:20]
            if isinstance(deps, list) else [],
        })
    plan["actions"] = actions

    measured = detection_severity(incident)
    try:
        proposed = int(plan.get("severity"))
    except (TypeError, ValueError):
        proposed = measured
    if proposed < measured:
        notes.append(f"plan severity {proposed} raised to detected severity {measured}")
    plan["severity"] = max(measured, min(10, proposed))

    reasons = approval_reasons(incident, plan)
    if reasons and not plan.get("approval_required"):
        notes.append("approval required by policy (" + "; ".join(reasons) + ")")
    plan["approval_required"] = bool(plan.get("approval_required")) or bool(reasons)

    text = str(plan.get("reasoning_summary") or "")[:4000]
    extra = summary(flags or [])
    if notes:
        extra = (extra + " " if extra else "") + "[policy] " + "; ".join(notes) + "."
    plan["reasoning_summary"] = (text + ("\n" + extra if extra else "")).strip()
    plan["agent_sequence"] = [a for a in PLAN_AGENTS if any(x["agent"] == a for x in actions)]
    return plan, notes
