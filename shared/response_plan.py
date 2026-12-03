"""What a response or containment task will do, worked out before it runs.

The orchestrator uses this to show an analyst the exact action and parameters;
the agents use the same code (or the approved copy) to act, so both agree.
"""

import hashlib
import json
import os
import re
from typing import Optional

from shared.constants import AGENT_RESPONSE, APPROVAL_GATED_AGENTS
from shared.lab import find_vm, load_inventory

# Technique -> default playbook for generic actions ("endpoint_response")
TECHNIQUE_PLAYBOOKS = {
    "T1110": ["block_ip", "disable_account"],          # brute force
    "T1021": ["block_ip", "disable_account"],          # lateral movement
    "T1046": ["block_ip"],                             # network scanning
    "T1059": ["kill_process", "block_ip"],             # execution
    "T1059.001": ["kill_process", "block_ip"],         # PowerShell
    "T1003": ["isolate_host", "disable_account"],      # credential dumping
    "T1068": ["kill_process", "disable_account"],      # privilege escalation
    "T1041": ["block_ip", "isolate_host"],             # exfiltration
    "T1053": ["kill_process"],                         # scheduled task
    "T1547": ["kill_process"],                         # autostart persistence
    "T1565": ["isolate_host"],                         # data manipulation
}
DEFAULT_PLAYBOOK = ["block_ip"]


def map_action(action: str, technique: Optional[str]) -> list:
    """Map a free-text TaskPlan action to concrete primitive actions."""
    # word-prefix matching on a normalised string ("block" must not match "lock")
    text = " " + re.sub(r"[^a-z0-9]+", " ", (action or "").lower()) + " "

    def has(*prefixes):
        return any(f" {p}" in text for p in prefixes)

    primitives = []
    if has("block", "deny", "firewall", "ban"):
        primitives.append("block_ip")
    if has("isolat", "quarantin"):
        primitives.append("isolate_host")
    if has("disabl", "account", "lock", "credential", "suspend"):
        primitives.append("disable_account")
    if has("kill", "terminat", "process", "persistence"):
        primitives.append("kill_process")
    if primitives:
        return list(dict.fromkeys(primitives))

    technique = (technique or "").upper()
    return list(TECHNIQUE_PLAYBOOKS.get(technique)
                or TECHNIQUE_PLAYBOOKS.get(technique.split(".")[0])
                or DEFAULT_PLAYBOOK)


def resolve_victim(incident: dict, inventory: list) -> dict:
    """The host the attack landed on. Host-based Wazuh alerts carry
    the reporting agent in raw_log.agent; network alerts carry the
    victim as destination_ip."""
    raw_agent = (incident.get("raw_log") or {}).get("agent") or {}
    vm = (find_vm(inventory, name=incident.get("hostname"))
          or find_vm(inventory, name=raw_agent.get("name"))
          or find_vm(inventory, agent_id=raw_agent.get("id"))
          or find_vm(inventory, host=raw_agent.get("ip"))
          or find_vm(inventory, host=incident.get("destination_ip")))
    if vm:
        return dict(vm)

    host = raw_agent.get("ip") or incident.get("destination_ip")
    if host and host != "any":
        return {"name": incident.get("hostname") or raw_agent.get("name") or host,
                "host": host,
                "agent_id": raw_agent.get("id"),
                "os": "windows" if "win" in str(incident.get("event_source", "")).lower() else "linux",
                "firewall": True,
                "in_inventory": False}
    return {}


def extract_process(incident: dict) -> dict:
    raw = incident.get("raw_log") or {}
    if isinstance(raw.get("malicious_process"), dict):
        return raw["malicious_process"]
    data = raw.get("data") or {}
    win = ((data.get("win") or {}).get("eventdata")) or {}
    if win.get("processId") or win.get("image"):
        return {"pid": win.get("processId"),
                "process_name": os.path.basename(str(win.get("image") or "").replace("\\", "/"))}
    audit = data.get("audit") or {}
    if audit.get("pid") or audit.get("exe"):
        return {"pid": audit.get("pid"), "process_name": os.path.basename(str(audit.get("exe") or ""))}
    if data.get("process") or data.get("pid"):
        return {"pid": data.get("pid"), "process_name": data.get("process")}
    return {}


def task_parameters(action: dict, incident: dict, inventory: list) -> dict:
    """Every value a gated agent needs in order to act."""
    if action.get("agent") == AGENT_RESPONSE:
        victim = resolve_victim(incident, inventory)
        return {
            "primitives": map_action(action.get("action", ""), incident.get("mitre_technique")),
            "target": {k: victim.get(k) for k in ("name", "host", "agent_id", "os")} if victim else None,
            "source_ip": incident.get("source_ip"),
            "username": incident.get("username"),
            "ti_confidence": incident.get("ti_confidence"),
            "process": {k: None if v is None else str(v) for k, v in extract_process(incident).items()
                        if k in ("pid", "process_name")},
        }
    return {
        "primitives": ["block_ip_all_vms"],
        "source_ip": incident.get("source_ip"),
        "targets": [{"name": vm["name"], "host": vm["host"]} for vm in inventory
                    if vm.get("firewall") and vm.get("os", "linux") == "linux"],
    }


def proposed_actions(plan: dict, incident: dict, skip_task_ids=()) -> dict:
    inventory = load_inventory()
    return {"actions": [
        {"task_id": a["task_id"], "agent": a["agent"], "action": a.get("action"),
         "parameters": task_parameters(a, incident, inventory)}
        for a in plan.get("actions", [])
        if a.get("agent") in APPROVAL_GATED_AGENTS and a["task_id"] not in skip_task_ids]}


def action_hash(action_parameters: dict) -> str:
    """Stable across JSON round trips (PostgreSQL JSONB reorders keys)."""
    text = json.dumps(action_parameters, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode()).hexdigest()


def describe(action_parameters: dict) -> str:
    parts = []
    for a in action_parameters.get("actions", []):
        p = a["parameters"]
        where = (p.get("target") or {}).get("name") or ", ".join(t["name"] for t in p.get("targets") or []) or "no known host"
        for prim in p["primitives"]:
            what = {"block_ip": f"block {p.get('source_ip')} on {where}",
                    "block_ip_all_vms": f"block {p.get('source_ip')} on: {where}",
                    "isolate_host": f"isolate host {where}",
                    "disable_account": f"disable account {p.get('username')}",
                    "kill_process": f"stop process {(p.get('process') or {}).get('process_name') or (p.get('process') or {}).get('pid') or 'unknown'} on {where}",
                    }.get(prim, prim)
            parts.append(f"{a['agent']}: {what}")
    return "; ".join(parts) or "no response action"
