"""
shared/lab.py

Lab environment helpers shared by the Response agent, the Containment agent
and the Verification service, so all three agree on:

  1. Which VMs exist (VM_INVENTORY) and how to reach them over SSH.
  2. Which IPs may be blocked (the "never block private IPs" hard rule
     from the proposal, with an explicit lab override).

VM_INVENTORY (JSON list), one entry per lab VM that the platform can act on:

    [
      {"name": "linux-victim", "host": "192.168.56.20", "agent_id": "001",
       "ssh_user": "soar", "os": "linux", "firewall": true},
      {"name": "win-victim",   "host": "192.168.56.30", "agent_id": "002",
       "ssh_user": "soar", "os": "windows", "firewall": false},
      {"name": "monitor",      "host": "192.168.56.10", "ssh_user": "soar",
       "os": "linux", "firewall": false}
    ]

  name      - must match the Wazuh agent name (incident `hostname`)
  host      - IP the SOAR containers use to SSH into the VM
  agent_id  - Wazuh agent ID (used for host isolation + its verification)
  firewall  - true if the Containment agent should push UFW rules to it
  ssh_key_path (optional) - defaults to VM_SSH_KEY_PATH
"""

import ipaddress
import os

from shared.settings import env, env_bool, env_int, env_json

VM_SSH_USER = env("VM_SSH_USER", default="ubuntu")
VM_SSH_KEY_PATH = env("VM_SSH_KEY_PATH", default="/app/ssh/id_ed25519")
VM_SSH_PASSWORD = env("VM_SSH_PASSWORD", default="")
SSH_CHECK_TIMEOUT = env_int("SSH_CHECK_TIMEOUT_SECONDS", default=2)


def load_inventory() -> list:
    inventory = env_json("VM_INVENTORY", default=None)
    # VM_INVENTORY_EXTRA: hosts added without editing the main inventory,
    # e.g. the lab-sim Linux victim (deploy/labsim)
    extra = env_json("VM_INVENTORY_EXTRA", default=None) or []
    if inventory or extra:
        return [_normalise(vm) for vm in list(inventory or []) + list(extra)
                if isinstance(vm, dict) and vm.get("host")]

    # Legacy: LAB_VM_IPS=10.0.0.5,10.0.0.6 (containment agent's old format)
    legacy = env("LAB_VM_IPS", default="")
    return [
        _normalise({"name": ip.strip(), "host": ip.strip(), "firewall": True})
        for ip in legacy.split(",") if ip.strip()
    ]


def _normalise(vm: dict) -> dict:
    vm = dict(vm)
    vm.setdefault("name", vm["host"])
    vm.setdefault("ssh_user", VM_SSH_USER)
    vm.setdefault("ssh_key_path", VM_SSH_KEY_PATH)
    vm.setdefault("os", "linux")
    vm.setdefault("firewall", vm.get("os", "linux") == "linux")
    vm["agent_id"] = str(vm["agent_id"]) if vm.get("agent_id") is not None else None
    return vm


def find_vm(inventory: list, *, name=None, host=None, agent_id=None):
    """Look a VM up by any identifier. Name matching is case-insensitive."""
    for vm in inventory:
        if name and str(vm.get("name", "")).lower() == str(name).lower():
            return vm
        if host and vm.get("host") == host:
            return vm
        if agent_id is not None and vm.get("agent_id") == str(agent_id):
            return vm
    return None


def find_vm_for_target(inventory: list, target: str):
    """`target` as stored in expected_state.target: VM name, IP or agent id."""
    return find_vm(inventory, name=target) or find_vm(inventory, host=target) or \
        find_vm(inventory, agent_id=target)


def ssh_connect(vm_or_host, username=None, timeout=10):
    """Open an SSH session using the key if it exists, else the password."""
    import paramiko  # only the images that open SSH sessions install it
    if isinstance(vm_or_host, dict):
        host = vm_or_host["host"]
        username = username or vm_or_host.get("ssh_user") or VM_SSH_USER
        key_path = vm_or_host.get("ssh_key_path") or VM_SSH_KEY_PATH
    else:
        host = vm_or_host
        username = username or VM_SSH_USER
        key_path = VM_SSH_KEY_PATH

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    key_path = os.path.expanduser(key_path or "")
    if key_path and os.path.exists(key_path):
        client.connect(host, username=username, key_filename=key_path,
                       timeout=timeout, allow_agent=False, look_for_keys=False)
    else:
        client.connect(host, username=username, password=VM_SSH_PASSWORD,
                       timeout=timeout, allow_agent=False, look_for_keys=False)
    return client


def ssh_exec(vm_or_host, command: str, timeout: int = 15):
    """Run one command. Returns (ok, combined_output)."""
    client = None
    try:
        client = ssh_connect(vm_or_host, timeout=timeout)
        _, stdout, stderr = client.exec_command(command, timeout=timeout)
        exit_status = stdout.channel.recv_exit_status()
        output = stdout.read().decode(errors="replace") + stderr.read().decode(errors="replace")
        return exit_status == 0, output
    except Exception as e:
        return False, str(e)
    finally:
        if client:
            client.close()


def ip_in_text(ip: str, text: str) -> bool:
    """The exact address (optionally /32) in command output: 10.0.0.1 must
    not match 10.0.0.12."""
    import re
    if not ip:
        return False
    return re.search(r"(?<![\d.])" + re.escape(ip) + r"(?:/32)?(?![\d.])", text or "") is not None


def ufw_denies(ip: str, ufw_status: str) -> bool:
    """`ufw status` lists a DENY/REJECT rule for exactly this source."""
    return any(ip_in_text(ip, line) and ("DENY" in line.upper() or "REJECT" in line.upper())
               for line in (ufw_status or "").splitlines())


_down_until = {}


def ssh_reachable(vm: dict, timeout: float = SSH_CHECK_TIMEOUT, remember: float = 30.0) -> bool:
    """Quick TCP check of the SSH port. A host that failed is remembered as
    down for `remember` seconds, so a batch of actions does not wait for the
    SSH timeout on it again and again."""
    import socket
    import time
    host, port = vm.get("host"), int(vm.get("ssh_port") or 22)
    if _down_until.get(host, 0) > time.time():
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout):
            _down_until.pop(host, None)
            return True
    except OSError:
        _down_until[host] = time.time() + remember
        return False


# ---------------------------------------------------------------------------
# IP blocking policy
# ---------------------------------------------------------------------------

# Proposal hard rule #1: never block private ranges. In the lab every host -
# including the attacker - lives on a private network, so that rule would
# make containment impossible to demonstrate. ALLOW_PRIVATE_IP_BLOCKING=true
# lifts it for the lab, while PROTECTED_IPS (+ every VM in the inventory)
# stays unblockable so the platform can never lock itself out.
ALLOW_PRIVATE_IP_BLOCKING = env_bool("ALLOW_PRIVATE_IP_BLOCKING", default=False)


def _resolve(host: str) -> set:
    """A host given by name (e.g. linux-sim on the compose network) protects
    the addresses it resolves to, not only the name."""
    import socket
    try:
        ipaddress.ip_address(host)
        return {host}
    except ValueError:
        pass
    try:
        return {host} | {info[4][0] for info in socket.getaddrinfo(host, None)}
    except OSError:
        return {host}


def protected_ips(inventory=None) -> set:
    ips = {ip.strip() for ip in env("PROTECTED_IPS", default="").split(",") if ip.strip()}
    for vm in inventory or []:
        if vm.get("host"):
            ips |= _resolve(vm["host"])
    return ips


def block_policy(ip: str, inventory=None):
    """Return (allowed, reason)."""
    if not ip or ip == "unknown":
        return False, "no source IP to block"
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False, f"'{ip}' is not a valid IP address"

    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local:
        return False, f"{ip} is a loopback/link-local/reserved address"
    if ip in protected_ips(inventory):
        return False, f"{ip} is a protected platform/lab asset (PROTECTED_IPS / VM_INVENTORY)"
    if addr.is_private and not ALLOW_PRIVATE_IP_BLOCKING:
        return False, (
            f"{ip} is in a private range (hard rule #1). "
            f"Set ALLOW_PRIVATE_IP_BLOCKING=true for the isolated lab network."
        )
    return True, "allowed"
