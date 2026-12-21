"""
Verification service (Layer 5 - environment-level self-healing)

The Response and Containment agents write one `expected_state` row per change
they make to the lab (UFW rule, host isolation, disabled account, killed
process). This service re-checks every row against the real environment:

    check 1 -> T+0      check 2 -> T+5 min      check 3 -> T+15 min
    then every VERIFY_RECHECK_SECONDS while the incident is active

On drift:
    1st failure  -> re-apply the change automatically (reapply_count += 1)
    2nd failure  -> escalate: Slack alert + Redis `alerts:drift_detected`
                    + healing_events row; expected_state.escalated = TRUE

first_verified_at / first_ok_at are what the Learning agent uses for MTTR.
"""

import ipaddress
import json
import shlex
import socket
import sys
import time
import traceback
from datetime import datetime

import psycopg2
import psycopg2.extras
import redis

sys.stdout.reconfigure(line_buffering=True)
sys.path.insert(0, "/app")

from shared import settings, timing
from shared.notifications import emit
from shared.action_policy import process_policy
from shared.lab import find_vm, find_vm_for_target, ip_in_text, load_inventory, ssh_exec

VERIFY_INTERVAL_SECONDS = settings.env_int("VERIFY_INTERVAL_SECONDS", default=10)
VERIFY_GRACE_SECONDS = settings.env_int("VERIFY_GRACE_SECONDS", default=1200)
VERIFY_RECHECK_SECONDS = settings.env_int("VERIFY_RECHECK_SECONDS", default=300)
VERIFY_LDAP = settings.env_bool("VERIFY_LDAP", default=bool(settings.env("AD_SERVER")))
AUTO_REAPPLY = settings.env_bool("VERIFY_AUTO_REAPPLY", default=True)
MONITOR_VM_NAME = settings.env("MONITOR_VM_NAME", default="")
# Optional: a lab VM that is the attacker (e.g. kali). When the blocked IP is
# that VM's own address, the check also proves the block from the outside: a
# TCP connection from the attacker to the victim must fail.
ATTACKER_VM_NAME = settings.env("ATTACKER_VM_NAME", default="")
PROBE_PORT = settings.env_int("VERIFY_PROBE_PORT", default=22)
WAKE_KEY = "verification:wake"

AD_SERVER = settings.env("AD_SERVER", default="")
AD_BIND_USER = settings.env("AD_BIND_USER", "AD_USER", default="")
AD_BIND_PASS = settings.env("AD_BIND_PASS", "AD_PASS", default="")
AD_BASE_DN = settings.env("AD_BASE_DN", default="dc=lab,dc=local")
AD_USE_SSL = settings.env_bool("AD_USE_SSL", default=False)

DRIFT_ALERT_CHANNEL = "alerts:drift_detected"
INVENTORY = load_inventory()

redis_client = redis.Redis(
    host=settings.REDIS_HOST, port=settings.REDIS_PORT, decode_responses=True,
    socket_connect_timeout=5, socket_timeout=5, retry_on_timeout=True,
)


# BLPOP blocks for up to VERIFY_INTERVAL_SECONDS: a client whose socket
# timeout is longer than that
wake_client = redis.Redis(
    host=settings.REDIS_HOST, port=settings.REDIS_PORT, decode_responses=True,
    socket_connect_timeout=5, socket_timeout=VERIFY_INTERVAL_SECONDS + 10,
)


def pg():
    return psycopg2.connect(settings.postgres_dsn())


def resolve_vm(target: str, expected: dict):
    return (find_vm_for_target(INVENTORY, target)
            or find_vm(INVENTORY, name=expected.get("target_vm"))
            or find_vm(INVENTORY, host=expected.get("vm_ip") or expected.get("target_ip"))
            or ({"name": target, "host": expected.get("vm_ip") or expected.get("target_ip")}
                if (expected.get("vm_ip") or expected.get("target_ip")) else None))


# ====================================================================
# CHECKS  -> {"ok": True | False | None, "reason": str}
# ====================================================================

def check_ufw_rule(vm, malicious_ip: str) -> dict:
    """The deny must be in force, not just configured:
       1. the kernel rule (iptables ufw-user-input chain, DROP/REJECT for the IP);
          `ufw status` as the fallback when sudo allows only ufw;
       2. when the attacker is a lab VM, a TCP connect from it must now fail."""
    if not vm:
        return {"ok": None, "reason": "VM not in VM_INVENTORY - cannot verify"}
    try:
        ipaddress.ip_address(malicious_ip)
    except ValueError:
        return {"ok": None, "reason": f"no valid IP to verify ({malicious_ip!r})"}
    ok, output = ssh_exec(vm, "sudo -n iptables -S ufw-user-input")
    source = "kernel rule (iptables)"
    if ok:
        present = any(ip_in_text(malicious_ip, line) and ("DROP" in line or "REJECT" in line)
                      for line in output.splitlines())
    else:
        ok, output = ssh_exec(vm, "sudo -n ufw status")
        source = "ufw status"
        if not ok:
            return {"ok": None, "reason": f"SSH/ufw failed: {output.strip()[:200]}"}
        present = any(ip_in_text(malicious_ip, line) and "DENY" in line.upper() for line in output.splitlines())
    if not present:
        return {"ok": False, "reason": f"UFW deny for {malicious_ip} MISSING ({source}) - drift"}
    reason = f"deny for {malicious_ip} in force ({source})"
    attacker = find_vm(INVENTORY, name=ATTACKER_VM_NAME) if ATTACKER_VM_NAME else None
    if attacker and attacker.get("host") == malicious_ip and vm.get("host"):
        probe = (f"timeout 4 bash -c 'echo > /dev/tcp/{shlex.quote(vm['host'])}/{int(PROBE_PORT)}' "
                 f"&& echo OPEN || echo BLOCKED")
        pok, pout = ssh_exec(attacker, probe)
        if pok and "OPEN" in pout:
            return {"ok": False, "reason": f"{reason}, but {malicious_ip} can still connect to "
                                           f"{vm['host']}:{PROBE_PORT} - not enforced"}
        if pok and "BLOCKED" in pout:
            reason += f"; connection from the attacker to {vm['host']}:{PROBE_PORT} fails"
    return {"ok": True, "reason": reason}


def _reachable(host: str, port: int = 22, timeout: float = 3) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def check_host_isolation(agent_id: str, expected: dict) -> dict:
    vm = find_vm(INVENTORY, agent_id=agent_id) or find_vm(INVENTORY, name=expected.get("target_vm"))
    if not vm:
        return {"ok": None, "reason": f"agent_id '{agent_id}' not in VM_INVENTORY - no IP to probe"}
    monitor = find_vm(INVENTORY, name=MONITOR_VM_NAME) if MONITOR_VM_NAME else None
    if monitor:
        reachable, _ = ssh_exec(monitor, f"ping -c 2 -W 3 {shlex.quote(vm['host'])}")
    else:
        # No monitor VM configured: probe SSH from this container
        reachable = _reachable(vm["host"])
    return {"ok": not reachable,
            "reason": "host unreachable - isolation holds" if not reachable else
                      "host STILL REACHABLE - isolation drift"}


_RAN = "PROTEGO_CHECK_RAN"


def check_process_killed(vm, pid, process_name: str) -> dict:
    if not vm:
        return {"ok": None, "reason": "VM not in VM_INVENTORY - cannot verify"}
    # The listing command exits non-zero when nothing matches, so the exit
    # status cannot tell "not running" from "could not reach the VM". A
    # sentinel echoed after it proves the command ran on the VM; without it
    # the result is unknown, never "process not running".
    if vm.get("os") == "windows":
        cmd = f'tasklist /FI "PID eq {pid}"' if pid else f'tasklist /FI "IMAGENAME eq {process_name}"'
        _, out = ssh_exec(vm, f"{cmd} & echo {_RAN}")
    else:
        cmd = f"ps -p {int(pid)} -o pid=" if pid and str(pid).isdigit() else f"pgrep -x {shlex.quote(process_name)}"
        _, out = ssh_exec(vm, f"{cmd}; echo {_RAN}")
    if _RAN not in (out or ""):
        return {"ok": None, "reason": f"cannot check processes on {vm.get('name') or vm.get('host')}: "
                                      f"{(out or '').strip()[:160]}"}
    out = out.replace(_RAN, "")
    if vm.get("os") == "windows":
        running = (str(pid) in out) if pid else (process_name.lower() in out.lower())
    else:
        running = out.strip() != ""
    return {"ok": not running,
            "reason": "process not running" if not running else "process STILL RUNNING - drift"}


def check_account_disabled(username: str, expected: dict) -> dict:
    if expected.get("scope") == "local":
        vm = resolve_vm(expected.get("target_vm") or "", expected)
        if not vm:
            return {"ok": None, "reason": "local account VM unknown"}
        ran, out = ssh_exec(vm, f"sudo -n passwd -S {shlex.quote(username)}")
        if not ran:
            return {"ok": None, "reason": f"cannot read account state: {out.strip()[:160]}"}
        locked = " L " in f" {out} " or " LK " in f" {out} "
        return {"ok": locked, "reason": "local account locked" if locked else "local account UNLOCKED - drift"}

    if not (VERIFY_LDAP and AD_SERVER):
        return {"ok": None, "reason": "LDAP verification disabled (set AD_SERVER / VERIFY_LDAP)"}
    try:
        from ldap3 import ALL, Connection, Server
        from ldap3.utils.conv import escape_filter_chars
        conn = Connection(Server(AD_SERVER, use_ssl=AD_USE_SSL, get_info=ALL, connect_timeout=5),
                          user=AD_BIND_USER, password=AD_BIND_PASS, auto_bind=True, receive_timeout=10)
        conn.search(AD_BASE_DN, f"(sAMAccountName={escape_filter_chars(username)})",
                    attributes=["userAccountControl"])
        if not conn.entries:
            conn.unbind()
            return {"ok": None, "reason": f"user {username} not found in AD"}
        disabled = bool(int(conn.entries[0].userAccountControl.value) & 0x0002)
        conn.unbind()
        return {"ok": disabled, "reason": "AD account disabled" if disabled else "AD account ENABLED - drift"}
    except Exception as e:
        return {"ok": None, "reason": f"LDAP query failed: {e}"}


def run_check(row: dict, expected: dict) -> dict:
    check_type, target = row["check_type"], row["target"]
    if check_type == "ufw_rule":
        return check_ufw_rule(resolve_vm(target, expected), expected.get("malicious_ip", ""))
    if check_type == "host_isolation":
        return check_host_isolation(target, expected)
    if check_type == "account_disabled":
        return check_account_disabled(target, expected)
    if check_type == "process_killed":
        return check_process_killed(resolve_vm(target, expected), expected.get("pid"),
                                    expected.get("process_name", ""))
    return {"ok": None, "reason": f"unknown check_type '{check_type}'"}


# ====================================================================
# RE-APPLY (first drift)
# ====================================================================

def reapply(row: dict, expected: dict) -> str:
    check_type, target = row["check_type"], row["target"]
    if check_type == "ufw_rule":
        vm = resolve_vm(target, expected)
        ip = expected.get("malicious_ip")
        if vm and ip:
            ok, out = ssh_exec(vm, f"sudo -n ufw insert 1 deny from {shlex.quote(ip)} to any")
            return f"ufw rule re-applied on {vm['name']}: {'ok' if ok else out.strip()[:120]}"
    elif check_type == "process_killed":
        vm = resolve_vm(target, expected)
        # expected_state is data from the database: validate it again before a shell sees it
        allowed, why, clean = process_policy({"pid": expected.get("pid"), "process_name": expected.get("process_name")})
        if not allowed:
            return f"process kill not re-applied ({why}) - escalation only"
        pid, name = clean.get("pid"), clean.get("process_name")
        if vm:
            if vm.get("os") == "windows":
                cmd = f"taskkill /F /PID {pid}" if pid else f"taskkill /F /IM {name}"
            else:
                cmd = (f"sudo -n kill -9 {int(pid)}" if pid and str(pid).isdigit()
                       else f"sudo -n pkill -9 -x {shlex.quote(name or '')}")
            ok, out = ssh_exec(vm, cmd)
            return f"process kill re-applied on {vm['name']}: {'ok' if ok else out.strip()[:120]}"
    elif check_type == "account_disabled":
        if expected.get("scope") == "local":
            vm = resolve_vm(expected.get("target_vm") or "", expected)
            if vm:
                u = shlex.quote(target)
                ok, out = ssh_exec(vm, f"sudo -n usermod -L {u} && sudo -n chage -E 0 {u}")
                return f"local account re-locked on {vm['name']}: {'ok' if ok else out.strip()[:120]}"
        elif AD_SERVER:
            try:
                from ldap3 import ALL, MODIFY_REPLACE, Connection, Server
                from ldap3.utils.conv import escape_filter_chars
                conn = Connection(Server(AD_SERVER, use_ssl=AD_USE_SSL, get_info=ALL, connect_timeout=5),
                                  user=AD_BIND_USER, password=AD_BIND_PASS, auto_bind=True)
                conn.search(AD_BASE_DN, f"(sAMAccountName={escape_filter_chars(target)})",
                            attributes=["userAccountControl", "distinguishedName"])
                if conn.entries:
                    e = conn.entries[0]
                    conn.modify(e.distinguishedName.value, {"userAccountControl": [
                        (MODIFY_REPLACE, [int(e.userAccountControl.value) | 0x0002])]})
                    result = conn.result.get("description")
                    conn.unbind()
                    return f"AD account re-disabled: {result}"
                conn.unbind()
            except Exception as ex:
                return f"AD re-disable failed: {ex}"
    return f"no automatic re-apply for {check_type} - escalation only"


def escalate(row: dict, reason: str):
    print(f"[VERIFICATION] ESCALATE {row['incident_id']} {row['check_type']} {row['target']}")
    try:
        redis_client.publish(DRIFT_ALERT_CHANNEL, json.dumps({
            "incident_id": row["incident_id"], "check_type": row["check_type"],
            "target": row["target"], "reason": reason, "escalated": True,
            "detected_at": datetime.utcnow().isoformat(),
        }))
    except Exception as e:
        print(f"[VERIFICATION] Redis publish failed: {e}")
    emit(f"verify:{row['id']}:retry_limit", "retry_limit", f"Response did not stay in place: {row['incident_id']}",
         [("Incident", row["incident_id"]), ("Check", row["check_type"]), ("Target", row["target"]),
          ("Retries used", row.get("reapply_count") or 0), ("Problem", reason)],
         "The automatic retry limit is reached. A person must handle it.", incident_id=row["incident_id"])


def record_healing(row: dict, event_type: str, summary: str):
    try:
        conn = pg()
        with conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO healing_events (agent_name, event_type, log_summary) VALUES (%s, %s, %s)",
                ("verification", event_type, f"{row['incident_id']}: {summary}"[:2000]),
            )
        conn.close()
    except Exception as e:
        print(f"[VERIFICATION] healing_events insert failed: {e}")


# ====================================================================
# DB
# ====================================================================

def fetch_due_rows() -> list:
    """Rows due for a check, for incidents still active (not closed, or
    closed less than VERIFY_GRACE_SECONDS ago - must exceed 15 min so
    the T+15 check still runs when the plan finishes early)."""
    conn = pg()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
                SELECT es.*, i.status AS incident_status
                FROM expected_state es
                JOIN incidents i ON i.incident_id = es.incident_id
                WHERE (i.closed_at IS NULL
                       OR i.closed_at > NOW() - (%(grace)s * INTERVAL '1 second'))
                  AND NOT COALESCE(es.escalated, FALSE)
                  AND NOW() >= CASE
                        WHEN COALESCE(es.check_count, 0) = 0 THEN es.created_at
                        WHEN es.check_count = 1 THEN es.created_at + INTERVAL '5 minutes'
                        WHEN es.check_count = 2 THEN es.created_at + INTERVAL '15 minutes'
                        ELSE COALESCE(es.verified_at, es.created_at)
                             + (%(recheck)s * INTERVAL '1 second')
                      END
                ORDER BY es.created_at
            """, {"grace": VERIFY_GRACE_SECONDS, "recheck": VERIFY_RECHECK_SECONDS})
            return [dict(r) for r in cur.fetchall()]
    finally:
        conn.close()


def record_result(row_id: int, ok, reason: str, reapplied: bool = False, escalated: bool = False):
    conn = pg()
    try:
        with conn, conn.cursor() as cur:
            cur.execute("""
                UPDATE expected_state
                SET verified_at       = NOW(),
                    last_check_ok     = %(ok)s,
                    last_check_reason = %(reason)s,
                    check_count       = COALESCE(check_count, 0) + 1,
                    first_verified_at = CASE WHEN %(ok)s IS NOT NULL
                                             THEN COALESCE(first_verified_at, NOW())
                                             ELSE first_verified_at END,
                    first_ok_at       = CASE WHEN %(ok)s IS TRUE
                                             THEN COALESCE(first_ok_at, NOW())
                                             ELSE first_ok_at END,
                    reapply_count     = COALESCE(reapply_count, 0) + %(re)s,
                    escalated         = COALESCE(escalated, FALSE) OR %(esc)s
                WHERE id = %(id)s
            """, {"ok": ok, "reason": reason[:2000], "re": 1 if reapplied else 0,
                  "esc": escalated, "id": row_id})
    finally:
        conn.close()


# ====================================================================
# LOOP
# ====================================================================

def run_cycle():
    try:
        rows = fetch_due_rows()
    except Exception as e:
        print(f"[VERIFICATION] Could not fetch expected_state rows: {e}")
        return

    for row in rows:
        ev = row["expected_value"]
        expected = json.loads(ev) if isinstance(ev, str) else (ev or {})
        check_no = (row.get("check_count") or 0) + 1
        try:
            result = run_check(row, expected)
        except Exception as e:
            result = {"ok": None, "reason": f"check raised: {e}"}

        reapplied = escalated = False
        reason = result["reason"]
        if result["ok"] is False:
            if AUTO_REAPPLY and (row.get("reapply_count") or 0) == 0:
                note = reapply(row, expected)
                reapplied = True
                reason = f"{reason}; {note}"
                emit(f"verify:{row['id']}:drift", "verification_failed", f"Verification failed: {row['incident_id']}",
                     [("Incident", row["incident_id"]), ("Check", row["check_type"]), ("Target", row["target"]),
                      ("Problem", result["reason"]), ("Action", note)], incident_id=row["incident_id"])
                record_healing(row, "drift_reapplied", f"{row['check_type']} {row['target']}: {note}")
                print(f"[VERIFICATION] DRIFT (check #{check_no}) {row['incident_id']} "
                      f"{row['check_type']} {row['target']} -> {note}")
            else:
                escalated = True
                escalate(row, reason)
                record_healing(row, "drift_escalated", f"{row['check_type']} {row['target']}: {reason}")
        elif result["ok"] is None:
            print(f"[VERIFICATION] NOT VERIFIED (check #{check_no}) {row['incident_id']} "
                  f"{row['check_type']} {row['target']}: {reason}")
        else:
            print(f"[VERIFICATION] OK (check #{check_no}) {row['incident_id']} "
                  f"{row['check_type']} {row['target']}")

        try:
            record_result(row["id"], result["ok"], reason, reapplied, escalated)
            if result["ok"] is True and not row.get("first_ok_at"):
                # MTTR end point (proposal: verified in the environment)
                timing.record(row["incident_id"], "verified_ok", detail={
                    "check_type": row["check_type"], "target": row["target"],
                    "check_no": check_no, "reason": reason[:300]})
            # The scheduled checks, and any change of outcome, go on the case.
            if check_no <= 3 or result["ok"] != row.get("last_check_ok"):
                outcome = {True: "in place", False: "NOT in place", None: "could not be verified"}[result["ok"]]
                emit(f"verify:{row['id']}:check:{check_no}", "verification_result",
                     f"Verification {check_no}: {row['check_type']} on {row['target']} {outcome}",
                     [("Detail", reason)], incident_id=row["incident_id"], slack=False)
        except Exception as e:
            print(f"[VERIFICATION] Could not record result for row {row['id']}: {e}")


def main():
    print(f"[VERIFICATION] starting poll={VERIFY_INTERVAL_SECONDS}s grace={VERIFY_GRACE_SECONDS}s "
          f"VMs={[vm['name'] for vm in INVENTORY]} ldap={'on' if VERIFY_LDAP and AD_SERVER else 'off'}")
    if not INVENTORY:
        print("[VERIFICATION] WARNING: VM_INVENTORY is empty - UFW/process checks cannot run")
    while True:
        start = time.time()
        try:
            run_cycle()
        except Exception:
            traceback.print_exc()
        wait_for_wake(max(0, VERIFY_INTERVAL_SECONDS - (time.time() - start)))


def wait_for_wake(seconds: float):
    """Sleep until the next poll, or until an agent records a new expected
    state (Redis list verification:wake): the T+0 check then runs at once
    instead of up to VERIFY_INTERVAL_SECONDS later."""
    if seconds <= 0:
        return
    try:
        got = wake_client.blpop(WAKE_KEY, timeout=max(1, int(seconds)))
        if got:
            # several agents may have pushed: one cycle covers them all
            redis_client.delete(WAKE_KEY)
    except Exception:
        time.sleep(seconds)


if __name__ == "__main__":
    main()
