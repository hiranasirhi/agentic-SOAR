# agents/containment_agent.py
"""
Containment Agent (Layer 4)

Network-level containment: pushes a UFW deny rule for the attacker's IP to
EVERY lab VM marked `"firewall": true` in VM_INVENTORY, verifies each rule,
and re-applies once on drift.

The rule the Verification service later re-checks is written to
expected_state per VM by BaseAgent (`containment_results[].vm_results[]`).

Safety: shared.lab.block_policy() - never block PROTECTED_IPS or any VM in
the inventory; private ranges only when ALLOW_PRIVATE_IP_BLOCKING=true (lab).
Severity 9-10 plans are approval-gated by the orchestrator; this agent
re-confirms before acting.
"""

import shlex
import time
from concurrent.futures import ThreadPoolExecutor

import requests
from dotenv import load_dotenv

from agents.base_agent import BaseAgent
from shared import settings
from shared.constants import AGENT_CONTAINMENT
from shared.lab import block_policy, load_inventory, ssh_exec

load_dotenv()


class ContainmentAgent(BaseAgent):

    def __init__(self):
        super().__init__(AGENT_CONTAINMENT)
        self.inventory = load_inventory()
        self.lab_vms = [vm for vm in self.inventory
                        if vm.get("firewall") and vm.get("os", "linux") == "linux"]
        self.approval_wait_seconds = settings.env_int("CONTAINMENT_APPROVAL_WAIT_SECONDS", default=60)

        if self.lab_vms:
            targets = ["%s(%s)" % (vm["name"], vm["host"]) for vm in self.lab_vms]
            print(f"[{AGENT_CONTAINMENT}] Firewall targets: {targets}")
        else:
            print(f"[{AGENT_CONTAINMENT}] WARNING: no VM with \"firewall\": true in VM_INVENTORY - "
                  f"containment tasks will be reported as skipped")

    # ============================================================
    # APPROVAL (second check - orchestrator gates dispatch first)
    # ============================================================

    def check_approval(self, task: dict) -> tuple:
        if not task.get("approval_required"):
            return True, "not_required"
        if task.get("approval_status") == "approved":
            return True, "approved"
        incident_id = task.get("incident_id")
        deadline = time.time() + self.approval_wait_seconds
        status = "pending"
        while time.time() < deadline:
            try:
                r = requests.get(f"{self.orchestrator_url}/incidents/{incident_id}/approval_status",
                                 timeout=10)
                if r.status_code == 200:
                    status = r.json().get("status", "pending")
                    if status in ("approved", "not_required"):
                        return True, status
                    if status in ("rejected", "timeout"):
                        return False, status
            except Exception as e:
                print(f"[{AGENT_CONTAINMENT}] approval check error: {e}")
            time.sleep(5)
        return False, status

    # ============================================================
    # UFW
    # ============================================================

    def _block_on_vm(self, vm: dict, malicious_ip: str) -> dict:
        ip = shlex.quote(malicious_ip)
        ok, out = ssh_exec(vm, f"sudo -n ufw insert 1 deny from {ip} to any")
        _, status = ssh_exec(vm, "sudo -n ufw status")
        present = malicious_ip in status
        result = {"vm": vm["name"], "vm_ip": vm["host"], "success": present}
        if not present:
            result["error"] = (out or status).strip()[:300]
        print(f"[{AGENT_CONTAINMENT}]   {vm['name']}: {'blocked' if present else 'FAILED ' + result['error']}")
        return result

    def block_ip_all_vms(self, malicious_ip: str, vms=None) -> dict:
        vms = vms if vms is not None else self.lab_vms
        with ThreadPoolExecutor(max_workers=max(1, min(8, len(vms)))) as pool:
            vm_results = list(pool.map(lambda vm: self._block_on_vm(vm, malicious_ip), vms))
        ok = sum(1 for r in vm_results if r["success"])
        return {
            "action": "block_ip_all_vms",
            "success": ok == len(vm_results),
            "malicious_ip": malicious_ip,
            "vms_blocked": ok,
            "vms_total": len(vm_results),
            "vm_results": vm_results,
        }

    def verify_containment(self, malicious_ip: str) -> dict:
        results = []
        for vm in self.lab_vms:
            _, status = ssh_exec(vm, "sudo -n ufw status")
            results.append({"vm": vm["name"], "vm_ip": vm["host"], "rule_present": malicious_ip in status})
        return {
            "action": "verify_containment",
            "success": all(r["rule_present"] for r in results),
            "all_verified": all(r["rule_present"] for r in results),
            "malicious_ip": malicious_ip,
            "vm_verifications": results,
        }

    # ============================================================
    # EXECUTE TASK
    # ============================================================

    def execute_task(self, task: dict, incident_context: dict) -> dict:
        task_id = task.get("task_id")
        incident = incident_context or task.get("incident_context") or {}
        incident_id = task.get("incident_id") or incident.get("incident_id")
        source_ip = incident.get("source_ip")

        print(f"\n[{AGENT_CONTAINMENT}] incident={incident_id} attacker={source_ip} "
              f"action='{task.get('action')}'")

        approved, approval = self.check_approval(task)
        if not approved:
            return {"task_id": task_id, "success": False,
                    "output": {"incident_id": incident_id, "skipped": True, "reason": f"approval {approval}"},
                    "error_message": f"approval_{approval}"}

        allowed, reason = block_policy(source_ip, self.inventory)
        if not allowed or not self.lab_vms:
            reason = reason if not allowed else "no firewall-managed VMs in VM_INVENTORY"
            print(f"[{AGENT_CONTAINMENT}] SKIPPED - {reason}")
            return {"task_id": task_id, "success": True,
                    "output": {"incident_id": incident_id, "source_ip": source_ip,
                               "skipped": True, "reason": reason, "containment_results": []}}

        results = [self.block_ip_all_vms(source_ip)]
        verify = self.verify_containment(source_ip)
        results.append(verify)
        if not verify["all_verified"]:
            drifted = [vm for vm in self.lab_vms
                       if not any(v["vm"] == vm["name"] and v["rule_present"]
                                  for v in verify["vm_verifications"])]
            print(f"[{AGENT_CONTAINMENT}] drift on {[vm['name'] for vm in drifted]} - re-applying")
            results.append(self.block_ip_all_vms(source_ip, drifted))
            verify = self.verify_containment(source_ip)
            results.append(verify)

        success = verify["all_verified"]
        return {
            "task_id": task_id,
            "success": success,
            "output": {
                "incident_id": incident_id,
                "source_ip": source_ip,
                "approval": approval,
                "containment_results": results,
                "vms_contained": sum(1 for v in verify["vm_verifications"] if v["rule_present"]),
                "vms_total": len(self.lab_vms),
            },
            "error_message": None if success else "UFW rule missing on one or more VMs after re-apply",
        }


if __name__ == "__main__":
    agent = ContainmentAgent()
    agent.run()
