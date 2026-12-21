"""
shared/severity.py: the one composite-severity formula (proposal §7.2.3).

    composite = rule severity            (Wazuh level 0-15 scaled to 1-10)
              + asset importance         (high +1, critical +2)
              + user privilege           (+1 for root / admin / administrator)
              + attack stages            (+1 for 2 kill-chain tactics, +2 for 3+)
              + anomaly                  (+1 when the Isolation Forest flags it)
              - false-positive history   (-2 when the pattern was a false alarm)
    clamped to 1..10

Before this module, the detection engine clamped the Wazuh level to 10 (so a
level-10 sshd brute force already scored 10) and the Triage agent added asset
and privilege terms a second time on top of that composite. Almost every alert
therefore landed in the 9-10 approval band. Detection and Triage now share this
function: Triage re-evaluates it with what it learned (the ChromaDB FP match),
it does not add to an already-composed number.

Severity bands (unchanged, enforced by shared/plan_policy.py and the
orchestrator): 1-3 noise, 4-5 monitor, 6-8 auto-respond, 9-10 approval.
"""

PRIVILEGED_NAMES = ("root", "admin", "administrator", "domain admins", "enterprise admins", "system")

# Wazuh rule levels (0-15) -> 1-10. Wazuh's own guidance: 7 = "bad word"
# match, 10 = multiple failures, 12 = high-importance event, 15 = severe attack.
_WAZUH_LEVEL_MAP = [
    (3, 2),    # 0-3   ignored / low
    (6, 4),    # 4-6   low relevance
    (9, 6),    # 7-9   suspicious
    (11, 7),   # 10-11 repeated failures / attack attempt
    (13, 8),   # 12-13 high importance
    (15, 9),   # 14-15 severe
]

ASSET_BONUS = {"low": 0, "medium": 0, "high": 1, "critical": 2}
FP_DISCOUNT = 2


def scale_wazuh_level(level) -> int:
    try:
        level = int(level)
    except (TypeError, ValueError):
        return 4
    for upper, score in _WAZUH_LEVEL_MAP:
        if level <= upper:
            return score
    return 10


def is_privileged(username) -> bool:
    name = str(username or "").lower()
    if not name:
        return False
    name = name.split("\\")[-1].split("@")[0]
    return name in PRIVILEGED_NAMES or name.startswith("admin") or name.endswith("admin")


def stage_bonus(kill_chain_stages) -> int:
    n = len(set(kill_chain_stages or []))
    if n >= 3:
        return 2
    if n == 2:
        return 1
    return 0


def composite_severity(rule_severity, asset_criticality=None, username=None,
                       kill_chain_stages=None, is_anomaly=False, fp_discount=0) -> int:
    try:
        base = int(round(float(rule_severity)))
    except (TypeError, ValueError):
        base = 4
    score = (base
             + ASSET_BONUS.get(str(asset_criticality or "").lower(), 0)
             + (1 if is_privileged(username) else 0)
             + stage_bonus(kill_chain_stages)
             + (1 if is_anomaly else 0)
             - int(fp_discount or 0))
    return max(1, min(10, int(score)))


def components(rule_severity, asset_criticality=None, username=None,
               kill_chain_stages=None, is_anomaly=False, fp_discount=0) -> dict:
    """The same calculation, itemised (for logs, the dashboard and Triage output)."""
    return {
        "rule_severity": rule_severity,
        "asset_bonus": ASSET_BONUS.get(str(asset_criticality or "").lower(), 0),
        "privilege_bonus": 1 if is_privileged(username) else 0,
        "stage_bonus": stage_bonus(kill_chain_stages),
        "anomaly_bonus": 1 if is_anomaly else 0,
        "fp_discount": int(fp_discount or 0),
        "composite": composite_severity(rule_severity, asset_criticality, username,
                                        kill_chain_stages, is_anomaly, fp_discount),
    }


def band(severity) -> str:
    s = float(severity or 0)
    if s <= 3:
        return "close_as_noise"
    if s <= 5:
        return "monitor_only"
    if s <= 8:
        return "auto_respond"
    return "human_approval_required"
