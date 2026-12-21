# Replay benchmark: before

- fixtures: `legacy` x 1, started 2026-12-21T03:53:29.910017+00:00
- precision 1.00, recall 0.67, F1 0.80, technique accuracy 0.88
- counts: {'malicious': 12, 'benign': 0, 'tp': 8, 'fn': 4, 'fp': 0}
- planners: {'langgraph': 8}
- verified responses: 0

| measure (s) | n | mean | median | p90 | max |
|---|---|---|---|---|---|
| pipeline_s | 8 | 0.01 | 0.01 | 0.03 | 0.05 |
| plan_s | 8 | 245.17 | 243.69 | 374.50 | 414.09 |
| triage_s | 8 | 249.22 | 248.82 | 378.37 | 419.10 |
| investigation_s | 6 | 302.97 | 303.18 | 431.11 | 464.72 |
| response_s | 0 | - | - | - | - |
| containment_s | 0 | - | - | - | - |
| notification_s | 0 | - | - | - | - |
| closed_s | 0 | - | - | - | - |
| mttr_verified_s_all | 0 | - | - | - | - |
| mttr_verified_s_sev_1_8 | 0 | - | - | - | - |

| scenario | env | detected | technique | sev | pipeline | plan | planner | triage | invest. | response | contain. | closed | verified MTTR | status |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| linux_ssh_bruteforce | linux | True | T1110/T1110 | 10 | 0.05 | 135.39 | langgraph | 143.68 | 208.81 | -  | -  | - | not verified | dispatched |
| linux_port_scan | linux | True | T1046/T1046 | 8 | 0.02 | 247.12 | langgraph | 248.25 | 338.32 | -  | -  | - | not verified | dispatched |
| linux_sudo_privesc | linux | False | None/T1068 | None | - | - | None | - | - | -  | -  | - | not verified | None |
| linux_reverse_shell | linux | True | T1059/T1059 | 10 | 0.01 | 71.36 | langgraph | 71.88 | 140.43 | -  | -  | - | not verified | dispatched |
| linux_file_tampering | linux | False | None/T1565 | None | - | - | None | - | - | -  | -  | - | not verified | None |
| linux_lateral_movement | linux | True | T1021/T1021 | 10 | 0.01 | 240.26 | langgraph | 249.39 | 464.72 | -  | -  | - | not verified | dispatched |
| windows_rdp_bruteforce | windows | True | T1110/T1110 | 10 | 0.01 | 194.37 | langgraph | 197.95 | 268.04 | -  | -  | - | not verified | dispatched |
| windows_powershell_abuse | windows | True | T1059.001/T1059.001 | 10 | 0.01 | 301.27 | langgraph | 302.61 | 397.49 | -  | -  | - | not verified | dispatched |
| windows_privesc | windows | False | None/T1068 | None | - | - | None | - | - | -  | -  | - | not verified | None |
| windows_persistence | windows | True | T1053/T1053 | 9 | 0.01 | 357.53 | langgraph | 360.92 | - | -  | -  | - | not verified | dispatched |
| windows_credential_dumping | windows | False | None/T1003 | None | - | - | None | - | - | -  | -  | - | not verified | None |
| windows_data_exfil | windows | True | T1548.003/T1041 | 10 | 0.01 | 414.09 | langgraph | 419.10 | - | -  | -  | - | not verified | dispatched |
