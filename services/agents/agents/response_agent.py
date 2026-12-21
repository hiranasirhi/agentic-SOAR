# agents/response_agent.py
"""
Response Agent (Layer 4)

Executes endpoint-level response actions on the VICTIM host of an incident:

    block_ip         UFW deny rule on the victim (Linux)           -> SSH
    isolate_host     Wazuh Active Response on the victim's agent   -> Wazuh API
    disable_account  Samba AD account disable (LDAP), or local
                     Linux account lock when the user is not in AD
    kill_process     kill the malicious process (Linux / Windows)  -> SSH

The orchestrator hands over ONE task with an `action` string. That string
comes from the LLM, the fast path or the Python safety net, so it is mapped
by keyword ("block ...", "isolate ...", "disable account ...", "kill ...").
Generic actions such as `endpoint_response` expand into a playbook chosen by
MITRE technique.

Safety rules (proposal §7.3 hard rules):
  * never block a private IP unless ALLOW_PRIVATE_IP_BLOCKING=true (lab),
    never block PROTECTED_IPS or any VM in VM_INVENTORY  (shared.lab)
  * never disable an account when TI confidence is NULL or < 0.5
  * severity 9-10 plans only run after a human approved them (the
    orchestrator holds the task; this agent re-checks, and acts only on the
    approved parameters)

An action that is refused by policy or does not apply to the incident is
reported as `skipped`, not as a failure: the task still completes and the
Notification agent reports what was (not) done.

Every successful action is written to `expected_state` by BaseAgent so the
Verification service can re-check it at T+0 / T+5 / T+15 minutes.
"""

import shlex

import requests
import urllib3
from dotenv import load_dotenv

from agents.base_agent import BaseAgent
from shared import settings
from shared.action_policy import account_policy, process_policy
from shared.constants import AGENT_RESPONSE
from shared.lab import block_policy, find_vm, load_inventory, ssh_exec, ssh_reachable, ufw_denies
from shared.response_plan import task_parameters

load_dotenv()
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def _skipped(action: str, reason: str, **extra) -> dict:
    return {"action": action, "success": False, "skipped": True, "reason": reason, **extra}


class ResponseAgent(BaseAgent):

    def __init__(self):
        super().__init__(AGENT_RESPONSE)

        self.inventory = load_inventory()

        # Wazuh manager REST API (port 55000)
        self.wazuh_url = settings.env("WAZUH_API_URL", "WAZUH_URL", default="").rstrip("/")
        self.wazuh_user = settings.env("WAZUH_API_USER", default="wazuh-wui")
        self.wazuh_pass = settings.env("WAZUH_API_PASS", default="")
        self.wazuh_isolation_command = settings.env("WAZUH_ISOLATION_COMMAND", default="isolation")
        self.wazuh_isolation_custom = settings.env_bool("WAZUH_ISOLATION_CUSTOM", default=False)

        # Samba AD
        self.ad_server = settings.env("AD_SERVER", default="")
        self.ad_user = settings.env("AD_BIND_USER", "AD_USER", default="")
        self.ad_pass = settings.env("AD_BIND_PASS", "AD_PASS", default="")
        self.ad_base_dn = settings.env("AD_BASE_DN", default="dc=lab,dc=local")
        self.ad_use_ssl = settings.env_bool("AD_USE_SSL", default=False)

        print(f"[{AGENT_RESPONSE}] VM inventory: {[vm['name'] for vm in self.inventory] or 'EMPTY'}")
        print(f"[{AGENT_RESPONSE}] Wazuh API: {self.wazuh_url or 'NOT configured'}")
        print(f"[{AGENT_RESPONSE}] AD server: {self.ad_server or 'NOT configured'}")

    # ============================================================
    # INCIDENT HELPERS
    # ============================================================

    def _target_vm(self, target) -> dict:
        """The inventory entry for a target, or {} if its address changed."""
        if not target:
            return {}
        vm = find_vm(self.inventory, name=target.get("name"))
        if vm:
            return dict(vm) if vm["host"] == target["host"] else {}
        return {**target, "firewall": True, "in_inventory": False}

    # ============================================================
    # ACTION: BLOCK IP (UFW on the victim)
    # ============================================================

    def block_ip(self, victim: dict, malicious_ip: str) -> dict:
        allowed, reason = block_policy(malicious_ip, self.inventory)
        if not allowed:
            return _skipped("block_ip", reason, malicious_ip=malicious_ip)
        if not victim:
            return _skipped("block_ip", "victim host could not be determined", malicious_ip=malicious_ip)
        if victim.get("os", "linux") != "linux":
            return _skipped("block_ip", f"{victim['name']} is not a Linux/UFW host "
                                        f"(Containment agent blocks network-wide)",
                            malicious_ip=malicious_ip, target_vm=victim["name"])

        if not ssh_reachable(victim):
            return {"action": "block_ip", "success": False, "verified": False, "malicious_ip": malicious_ip,
                    "target_vm": victim["name"], "target_ip": victim["host"],
                    "error": f"{victim['name']} unreachable (SSH port did not answer)"}
        ip = shlex.quote(malicious_ip)
        print(f"[{AGENT_RESPONSE}] Blocking {malicious_ip} on {victim['name']} ({victim['host']})")
        ok, out = ssh_exec(victim, f"sudo -n ufw insert 1 deny from {ip} to any")
        _, status = ssh_exec(victim, "sudo -n ufw status")
        verified = ufw_denies(malicious_ip, status)
        return {
            "action": "block_ip",
            "success": verified,
            "verified": verified,
            "malicious_ip": malicious_ip,
            "target_vm": victim["name"],
            "target_ip": victim["host"],
            "ufw_output": out.strip()[:500],
            **({} if verified else {"error": f"UFW rule not present after command: {out.strip()[:300]}"}),
        }

    # ============================================================
    # ACTION: ISOLATE HOST (Wazuh Active Response)
    # ============================================================

    def _wazuh_token(self) -> str:
        r = requests.post(f"{self.wazuh_url}/security/user/authenticate",
                          auth=(self.wazuh_user, self.wazuh_pass), verify=False, timeout=10)
        r.raise_for_status()
        token = r.json().get("data", {}).get("token")
        if not token:
            raise RuntimeError("Wazuh authentication returned no token")
        return token

    def isolate_host(self, victim: dict, incident_id: str) -> dict:
        agent_id = (victim or {}).get("agent_id")
        if not agent_id:
            return _skipped("isolate_host", "no Wazuh agent id for the victim host")
        if not self.wazuh_url:
            return _skipped("isolate_host", "WAZUH_API_URL not configured", agent_id=agent_id)

        print(f"[{AGENT_RESPONSE}] Isolating {victim.get('name')} via Wazuh agent {agent_id}")
        try:
            headers = {"Authorization": f"Bearer {self._wazuh_token()}"}
            r = requests.put(
                f"{self.wazuh_url}/active-response",
                headers=headers,
                params={"agents_list": agent_id},
                json={
                    "command": self.wazuh_isolation_command,
                    "custom": self.wazuh_isolation_custom,
                    "arguments": [incident_id],
                    "alert": {"data": {"srcip": "isolation_triggered_by_protego"}},
                },
                verify=False, timeout=15,
            )
            body = r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text
            failed = isinstance(body, dict) and body.get("data", {}).get("total_failed_items", 0) > 0
            ok = r.status_code in (200, 201) and not failed
            return {
                "action": "isolate_host",
                "success": ok,
                "agent_id": agent_id,
                "target_vm": victim.get("name"),
                "wazuh_response": body,
                **({} if ok else {"error": f"Active Response failed: HTTP {r.status_code}"}),
            }
        except Exception as e:
            return {"action": "isolate_host", "success": False, "agent_id": agent_id, "error": str(e)}

    # ============================================================
    # ACTION: DISABLE ACCOUNT
    # ============================================================

    def disable_account(self, username: str, ti_confidence, victim: dict) -> dict:
        if not username:
            return _skipped("disable_account", "incident has no username")
        allowed, reason = account_policy(username)
        if not allowed:
            return _skipped("disable_account", reason, username=str(username)[:64], escalate=True)
        if ti_confidence is None:
            return _skipped("disable_account",
                            "TI confidence is NULL - hard rule: escalate to a human instead",
                            username=username, escalate=True)
        if float(ti_confidence) < 0.5:
            return _skipped("disable_account",
                            f"TI confidence {ti_confidence} below 0.5 threshold", username=username)

        if self.ad_server:
            result = self._disable_ad_account(username)
            if result.get("success") or "not found" not in str(result.get("error", "")):
                return result
        # Not an AD user: lock the local account on a Linux victim
        if victim and victim.get("os", "linux") == "linux":
            return self._lock_local_account(username, victim)
        return _skipped("disable_account", "AD not configured and victim is not a Linux host",
                        username=username)

    def _disable_ad_account(self, username: str) -> dict:
        from ldap3 import ALL, MODIFY_REPLACE, Connection, Server
        from ldap3.utils.conv import escape_filter_chars

        conn = None
        try:
            server = Server(self.ad_server, use_ssl=self.ad_use_ssl, get_info=ALL, connect_timeout=5)
            conn = Connection(server, user=self.ad_user, password=self.ad_pass,
                              auto_bind=True, receive_timeout=10)
            flt = f"(sAMAccountName={escape_filter_chars(username)})"
            conn.search(self.ad_base_dn, flt, attributes=["userAccountControl", "distinguishedName"])
            if not conn.entries:
                return {"action": "disable_account", "success": False, "username": username,
                        "error": f"user {username} not found in AD"}
            user_dn = conn.entries[0].distinguishedName.value
            new_uac = int(conn.entries[0].userAccountControl.value) | 0x0002
            conn.modify(user_dn, {"userAccountControl": [(MODIFY_REPLACE, [new_uac])]})
            if conn.result.get("result") != 0:
                return {"action": "disable_account", "success": False, "username": username,
                        "error": f"LDAP modify failed: {conn.result.get('description')}"}
            conn.search(self.ad_base_dn, flt, attributes=["userAccountControl"])
            disabled = bool(int(conn.entries[0].userAccountControl.value) & 0x0002)
            return {"action": "disable_account", "success": disabled, "username": username,
                    "scope": "ad", "user_dn": user_dn, "verified_disabled": disabled}
        except Exception as e:
            return {"action": "disable_account", "success": False, "username": username, "error": str(e)}
        finally:
            if conn:
                try:
                    conn.unbind()
                except Exception:
                    pass

    def _lock_local_account(self, username: str, victim: dict) -> dict:
        user = shlex.quote(username)
        ok, out = ssh_exec(victim, f"sudo -n usermod -L {user} && sudo -n chage -E 0 {user}")
        _, status = ssh_exec(victim, f"sudo -n passwd -S {user}")
        locked = " L " in f" {status} " or " LK " in f" {status} "
        return {
            "action": "disable_account",
            "success": locked,
            "username": username,
            "scope": "local",
            "target_vm": victim["name"],
            "target_ip": victim["host"],
            "verified_disabled": locked,
            **({} if locked else {"error": out.strip()[:300] or status.strip()[:300]}),
        }

    # ============================================================
    # ACTION: KILL PROCESS
    # ============================================================

    def kill_process(self, victim: dict, process: dict) -> dict:
        if not victim:
            return _skipped("kill_process", "victim host could not be determined")
        # Process names come from alert fields: validated before any shell or
        # cmd.exe sees them, and system/security processes are never killed.
        allowed, reason, clean = process_policy(process or {})
        if not allowed:
            return _skipped("kill_process", reason, target_vm=victim.get("name"))
        pid, name = clean.get("pid") or "", clean.get("process_name") or ""

        windows = victim.get("os") == "windows"
        if windows:
            kill = f"taskkill /F /PID {pid}" if pid else f"taskkill /F /IM {shlex.quote(name)}"
            check = f'tasklist /FI "PID eq {pid}"' if pid else f'tasklist /FI "IMAGENAME eq {name}"'
        else:
            kill = f"sudo -n kill -9 {pid}" if pid else f"sudo -n pkill -9 -x {shlex.quote(name)}"
            check = f"ps -p {pid} -o pid=" if pid else f"pgrep -x {shlex.quote(name)}"

        print(f"[{AGENT_RESPONSE}] Killing pid={pid or '-'} name={name or '-'} on {victim['name']}")
        _, out = ssh_exec(victim, kill)
        _, remaining = ssh_exec(victim, check)
        if windows:
            killed = (pid and pid not in remaining) or (not pid and name.lower() not in remaining.lower())
        else:
            # ps/pgrep print nothing once the process is gone; an SSH
            # error leaves text in `remaining`, so it counts as not killed
            killed = remaining.strip() == ""
        return {
            "action": "kill_process",
            "success": bool(killed),
            "pid": pid or None,
            "process_name": name,
            "target_vm": victim["name"],
            "target_ip": victim["host"],
            "verified_killed": bool(killed),
            **({} if killed else {"error": out.strip()[:300]}),
        }

    # ============================================================
    # EXECUTE TASK
    # ============================================================

    def execute_task(self, task: dict, incident_context: dict) -> dict:
        task_id = task.get("task_id")
        incident = incident_context or task.get("incident_context") or {}
        incident_id = task.get("incident_id") or incident.get("incident_id")

        approved, approval, params = self.confirm_approval(task)
        if not approved:
            return {
                "task_id": task_id,
                "success": False,
                "output": {"incident_id": incident_id, "skipped": True,
                           "reason": f"approval {approval}"},
                "error_message": f"approval_{approval}",
            }

        # An approved task acts on the values the analyst saw, nothing newer.
        if params is None:
            params = task_parameters({**task, "agent": AGENT_RESPONSE}, incident, self.inventory)
        primitives = params["primitives"]
        victim = self._target_vm(params.get("target"))
        source_ip = params.get("source_ip")
        username = params.get("username")
        ti_confidence = params.get("ti_confidence")

        print(f"\n[{AGENT_RESPONSE}] incident={incident_id} action='{task.get('action')}' "
              f"-> {primitives} victim={victim.get('name') if victim else None} "
              f"attacker={source_ip} user={username} ti={ti_confidence}")

        actions_taken = []
        for primitive in primitives:
            if primitive == "block_ip":
                result = self.block_ip(victim, source_ip)
            elif primitive == "isolate_host":
                result = self.isolate_host(victim, incident_id)
            elif primitive == "disable_account":
                result = self.disable_account(username, ti_confidence, victim)
            elif primitive == "kill_process":
                result = self.kill_process(victim, params.get("process") or {})
            else:
                result = _skipped(primitive, "unsupported action")
            print(f"[{AGENT_RESPONSE}]   {primitive}: "
                  f"{'SKIPPED - ' + result['reason'] if result.get('skipped') else ('OK' if result.get('success') else 'FAILED - ' + str(result.get('error')))}")
            actions_taken.append(result)

        failures = [a for a in actions_taken if not a.get("success") and not a.get("skipped")]
        executed = [a for a in actions_taken if a.get("success")]
        return {
            "task_id": task_id,
            "success": not failures,
            "output": {
                "incident_id": incident_id,
                "requested_action": task.get("action"),
                "approval": approval,
                "target_vm": victim.get("name") if victim else None,
                "actions_taken": actions_taken,
                "actions_count": len(executed),
                "skipped_count": sum(1 for a in actions_taken if a.get("skipped")),
                "escalate": any(a.get("escalate") for a in actions_taken),
            },
            "error_message": "; ".join(f"{a['action']}: {a.get('error')}" for a in failures) or None,
        }


if __name__ == "__main__":
    agent = ResponseAgent()
    agent.run()
