"""What a response action may touch, enforced in code before it runs.

User names and process names reach the Response Agent from alert fields, and
alert fields can be attacker-controlled. Whatever an LLM concluded, these
checks decide:
  * account_policy  - never disable a protected/privileged account, and only
                      well-formed names are passed to LDAP or a shell
  * process_policy  - never kill a protected system or security process, and
                      only well-formed names/pids reach a shell or cmd.exe
  * privileged_account - targets that always need an analyst's approval
IP blocking has its own policy in shared.lab.block_policy.
"""

import re

from shared.settings import env

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._$-]{0,63}$")
# No quotes, spaces, slashes or shell/cmd metacharacters: safe for pkill -x,
# pgrep -x, taskkill /IM and tasklist filters.
PROCESS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")

DEFAULT_PROTECTED_ACCOUNTS = {
    "root", "administrator", "admin", "krbtgt", "guest", "system", "localsystem",
    "networkservice", "localservice", "domain admins", "wazuh", "ossec", "daemon",
}
DEFAULT_PROTECTED_PROCESSES = {
    # Linux
    "init", "systemd", "systemd-journald", "systemd-logind", "sshd", "dbus-daemon", "kthreadd",
    "ufw", "iptables", "nft", "auditd", "rsyslogd", "cron", "wazuh-agentd", "wazuh-execd",
    "wazuh-modulesd", "wazuh-logcollector", "wazuh-syscheckd", "ossec-agentd",
    # Windows
    "system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
    "svchost.exe", "lsm.exe", "dwm.exe", "explorer.exe", "wazuh-agent.exe", "ossec-agent.exe",
    "msmpeng.exe",
}


def _csv(name: str) -> set:
    return {x.strip().lower() for x in (env(name, default="") or "").split(",") if x.strip()}


def protected_accounts() -> set:
    names = DEFAULT_PROTECTED_ACCOUNTS | _csv("PROTECTED_ACCOUNTS")
    for var in ("VM_SSH_USER", "ATOMIC_SSH_USER"):
        if env(var):
            names.add(env(var).strip().lower())
    bind = (env("AD_BIND_USER", default="") or "").strip().lower()
    if bind:
        names.add(bind.split("@")[0].split("\\")[-1])
    return names


def protected_processes() -> set:
    return DEFAULT_PROTECTED_PROCESSES | _csv("PROTECTED_PROCESSES")


def _bare(username: str) -> str:
    return str(username or "").strip().split("@")[0].split("\\")[-1].lower()


def privileged_account(username) -> bool:
    """Accounts whose involvement always needs an analyst (hard rule #3)."""
    u = _bare(username)
    return bool(u) and (u in protected_accounts() or "admin" in u or u.endswith("$"))


def account_policy(username):
    """(allowed, reason)."""
    raw = str(username or "").strip()
    if not raw:
        return False, "no user name"
    if not USERNAME_RE.match(_bare(raw)) or len(raw) > 128:
        return False, "user name is not a plain account name (refused for safety)"
    if _bare(raw) in protected_accounts() or _bare(raw).endswith("$"):
        return False, f"'{_bare(raw)}' is a protected or service account and is never disabled automatically"
    return True, "allowed"


def process_policy(process: dict):
    """(allowed, reason, cleaned {pid, process_name})."""
    pid = str((process or {}).get("pid") or "").strip()
    name = str((process or {}).get("process_name") or "").strip()
    if pid and (not pid.isdigit() or int(pid) <= 4):
        # 0/1 are init/idle, 4 is the Windows System process
        return False, f"pid {pid!r} is not a killable user process", {}
    if name and not PROCESS_RE.match(name):
        return False, "process name contains characters that are not allowed (refused for safety)", {}
    if name and name.lower() in protected_processes():
        return False, f"'{name}' is a protected system or security process", {}
    if not pid and not name:
        return False, "no process information in the alert", {}
    return True, "allowed", {"pid": pid or None, "process_name": name or None}
