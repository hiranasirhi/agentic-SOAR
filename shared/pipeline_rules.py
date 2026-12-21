"""Rule tables shared by the normalizer and the detection engine."""

# Rules where ONE occurrence is routine; only repeats are suspicious.
# rule_id: (count, window_seconds). The detection engine counts them; the
# normalizer must not fingerprint-dedup their repeats away.
THRESHOLD_RULES = {
    "5401": (3, 120),   # sudo: incorrect password attempts
}

# Wazuh rule groups that are compliance / inventory output, never attacks.
NON_THREAT_RULE_GROUPS = {"sca", "config_changed", "rootcheck", "vulnerability-detector",
                          "syscollector", "ciscat", "oscap"}

# Wazuh level from which a keyword-mapped built-in rule is treated as an
# attack signal (Wazuh: 7 = "bad word" match, 10 = repeated failures,
# 12 = high importance).
KEYWORD_INCIDENT_MIN_LEVEL = 7
