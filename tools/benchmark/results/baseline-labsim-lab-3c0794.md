# Replay benchmark: baseline-labsim

- fixtures: `lab` x 2, started 2026-12-21T06:15:14.406101+00:00
- precision 1.00, recall 1.00, F1 1.00, technique accuracy 1.00
- counts: {'malicious': 24, 'benign': 12, 'tp': 24, 'fn': 0, 'fp': 0}
- planners: {None: 24}
- verified responses: 10

| measure (s) | n | mean | median | p90 | max |
|---|---|---|---|---|---|
| pipeline_s | 24 | 0.37 | 0.02 | 1.16 | 3.22 |
| plan_s | 0 | - | - | - | - |
| triage_s | 0 | - | - | - | - |
| investigation_s | 0 | - | - | - | - |
| response_s | 14 | 30.96 | 30.73 | 72.35 | 75.23 |
| containment_s | 8 | 2.38 | 2.30 | 3.35 | 3.80 |
| notification_s | 2 | 490.26 | 490.26 | 600.32 | 627.84 |
| closed_s | 24 | 59.72 | 3.50 | 75.05 | 627.84 |
| mttr_verified_s_all | 10 | 27.38 | 3.82 | 81.65 | 82.56 |
| mttr_verified_s_sev_1_8 | 4 | 3.44 | 3.41 | 3.88 | 3.96 |

| pipeline hop | n | mean | median | p90 | max |
|---|---|---|---|---|---|
| injected->normalizer_in | 24 | 0.01 | 0.00 | 0.01 | 0.02 |
| normalizer_in->normalizer_out | 24 | 0.01 | 0.00 | 0.02 | 0.05 |
| normalizer_out->enricher_in | 24 | 0.09 | 0.00 | 0.01 | 1.15 |
| enricher_in->enricher_out | 24 | 0.25 | 0.00 | 0.00 | 3.07 |
| enricher_out->detection_in | 24 | 0.01 | 0.00 | 0.01 | 0.06 |
| detection_in->detection_out | 24 | 0.01 | 0.00 | 0.01 | 0.04 |

| scenario | env | detected | technique | sev | pipeline | plan | planner | triage | invest. | response | contain. | closed | verified MTTR | status |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| linux_ssh_bruteforce | linux-sim | True | T1110/T1110 | 8 | 3.22 | - | None | - | - | -  | 3.80 failed | 3.81 | 3.96 | closed |
| linux_port_scan | linux-sim | True | T1046/T1046 | 5 | 1.22 | - | None | - | - | -  | -  | 627.84 | not verified | closed |
| linux_sudo_privesc | linux-sim | True | T1068/T1068 | 10 | 0.03 | - | None | - | - | 0.62 ok | -  | 0.64 | not verified | closed |
| linux_reverse_shell | linux-sim | True | T1059/T1059 | 9 | 0.02 | - | None | - | - | 3.68 ok | -  | 3.69 | not verified | closed |
| linux_file_tampering | linux-sim | True | T1565/T1565 | 8 | 0.04 | - | None | - | - | 1.70 ok | -  | 1.71 | not verified | closed |
| linux_lateral_movement | linux-sim | True | T1021/T1021 | 8 | 0.02 | - | None | - | - | -  | 3.16 failed | 3.17 | 3.68 | closed |
| windows_rdp_bruteforce | windows | True | T1110/T1110 | 9 | 0.02 | - | None | - | - | -  | 2.28 failed | 2.30 | 2.46 | closed |
| windows_powershell_abuse | windows | True | T1059.001/T1059.001 | 10 | 0.02 | - | None | - | - | 31.03 ok | -  | 31.04 | 46.44 | closed |
| windows_privesc | windows | True | T1068/T1068 | 10 | 0.02 | - | None | - | - | 39.09 failed | -  | 39.12 | not verified | closed |
| windows_persistence | windows | True | T1053/T1053 | 10 | 0.01 | - | None | - | - | 67.19 ok | -  | 67.20 | 82.56 | closed |
| windows_credential_dumping | windows | True | T1003/T1003 | 10 | 0.02 | - | None | - | - | 75.23 failed | -  | 75.26 | not verified | closed |
| windows_data_exfil | windows | True | T1041/T1041 | 10 | 0.02 | - | None | - | - | -  | 2.31 ok | 2.32 | not verified | closed |
| benign_ssh_login | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_sudo_once | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_fim_tmp | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_package | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_win_logon | windows | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_sca | windows | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| linux_ssh_bruteforce | linux-sim | True | T1110/T1110 | 8 | 3.02 | - | None | - | - | -  | 2.92 failed | 2.94 | 3.13 | closed |
| linux_port_scan | linux-sim | True | T1046/T1046 | 5 | 1.02 | - | None | - | - | -  | -  | 352.69 | not verified | closed |
| linux_sudo_privesc | linux-sim | True | T1068/T1068 | 10 | 0.01 | - | None | - | - | 0.25 ok | -  | 0.26 | not verified | closed |
| linux_reverse_shell | linux-sim | True | T1059/T1059 | 9 | 0.02 | - | None | - | - | 3.31 ok | -  | 3.32 | not verified | closed |
| linux_file_tampering | linux-sim | True | T1565/T1565 | 8 | 0.02 | - | None | - | - | 1.34 ok | -  | 1.35 | not verified | closed |
| linux_lateral_movement | linux-sim | True | T1021/T1021 | 8 | 0.01 | - | None | - | - | -  | 2.15 failed | 2.16 | 3.00 | closed |
| windows_rdp_bruteforce | windows | True | T1110/T1110 | 9 | 0.02 | - | None | - | - | -  | 1.21 failed | 1.22 | 1.37 | closed |
| windows_powershell_abuse | windows | True | T1059.001/T1059.001 | 10 | 0.02 | - | None | - | - | 30.43 ok | -  | 30.44 | 45.62 | closed |
| windows_privesc | windows | True | T1068/T1068 | 10 | 0.03 | - | None | - | - | 38.46 failed | -  | 38.47 | not verified | closed |
| windows_persistence | windows | True | T1053/T1053 | 10 | 0.03 | - | None | - | - | 66.52 ok | -  | 66.53 | 81.55 | closed |
| windows_credential_dumping | windows | True | T1003/T1003 | 10 | 0.01 | - | None | - | - | 74.57 failed | -  | 74.58 | not verified | closed |
| windows_data_exfil | windows | True | T1041/T1041 | 10 | 0.01 | - | None | - | - | -  | 1.25 ok | 1.25 | not verified | closed |
| benign_ssh_login | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_sudo_once | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_fim_tmp | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_package | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_win_logon | windows | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_sca | windows | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |

## Correction (added after the run; the raw numbers above are left as recorded)

Four "verified" values above are **not valid**: windows_powershell_abuse (46.44 s, 45.62 s) and
windows_persistence (82.56 s, 81.55 s). They are `process_killed` checks against win-victim
(192.168.56.30), which was unreachable for the whole run. The check ignored the SSH failure, and
the error text contains no process name, so the result read "process not running". Fixed in
`services/verification/verification.py` (a sentinel proves the listing ran on the VM; otherwise
the result is unknown), with regression tests in `tests/test_agents_mttr.py`.

The two windows_rdp_bruteforce values (2.46 s, 1.37 s) are real kernel-rule checks, but on
linux-sim (the containment blocks the source on every lab VM), not on the Windows host the alert
came from. They are kept but must not be read as Windows results.

Valid verified MTTR in this run, all severities: n=6 (2.46, 3.96, 3.68, 1.37, 3.13, 3.00),
mean 2.93 s. The severity 1–8 row (n=4, mean 3.44 s, all linux-sim ufw rules) is unaffected.
