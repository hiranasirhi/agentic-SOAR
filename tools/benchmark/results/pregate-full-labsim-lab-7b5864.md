# Replay benchmark: full-labsim

- fixtures: `lab` x 2, started 2026-12-21T05:10:07.051981+00:00
- precision 1.00, recall 1.00, F1 1.00, technique accuracy 1.00
- counts: {'malicious': 24, 'benign': 12, 'tp': 24, 'fn': 0, 'fp': 0}
- planners: {'llm': 2, 'fallback': 1, None: 18, 'policy': 3}
- verified responses: 2

| measure (s) | n | mean | median | p90 | max |
|---|---|---|---|---|---|
| pipeline_s | 24 | 0.43 | 0.02 | 1.22 | 3.23 |
| plan_s | 6 | 140.35 | 90.13 | 330.70 | 453.02 |
| triage_s | 6 | 140.56 | 90.40 | 330.89 | 453.25 |
| investigation_s | 6 | 146.86 | 97.77 | 335.85 | 458.29 |
| response_s | 2 | 10.35 | 10.35 | 11.20 | 11.41 |
| containment_s | 2 | 11.30 | 11.30 | 12.70 | 13.05 |
| notification_s | 3 | 368.07 | 324.72 | 532.97 | 585.03 |
| closed_s | 3 | 368.10 | 324.74 | 533.00 | 585.06 |
| mttr_verified_s_all | 2 | 10.53 | 10.53 | 11.40 | 11.62 |
| mttr_verified_s_sev_1_8 | 2 | 10.53 | 10.53 | 11.40 | 11.62 |

| pipeline hop | n | mean | median | p90 | max |
|---|---|---|---|---|---|
| injected->normalizer_in | 24 | 0.01 | 0.00 | 0.01 | 0.02 |
| normalizer_in->normalizer_out | 24 | 0.01 | 0.00 | 0.01 | 0.08 |
| normalizer_out->enricher_in | 24 | 0.10 | 0.00 | 0.01 | 1.16 |
| enricher_in->enricher_out | 24 | 0.26 | 0.00 | 0.00 | 3.07 |
| enricher_out->detection_in | 24 | 0.06 | 0.00 | 0.03 | 1.16 |
| detection_in->detection_out | 24 | 0.01 | 0.00 | 0.01 | 0.06 |

| scenario | env | detected | technique | sev | pipeline | plan | planner | triage | invest. | response | contain. | closed | verified MTTR | status |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| linux_ssh_bruteforce | linux-sim | True | T1110/T1110 | 8 | 3.12 | 0.25 | policy | 0.59 | 10.45 | 11.41 ok | 13.05 failed | 324.74 | 11.62 | learned |
| linux_port_scan | linux-sim | True | T1046/T1046 | 5 | 1.12 | 0.24 | policy | 0.42 | 5.33 | -  | -  | 194.49 | not verified | learned |
| linux_sudo_privesc | linux-sim | True | T1068/T1068 | 10 | 0.01 | 180.00 | fallback | 180.21 | 185.09 | -  | -  | - | not verified | dispatched |
| linux_reverse_shell | linux-sim | True | T1059/T1059 | 9 | 0.01 | 208.37 | llm | 208.53 | 213.42 | -  | -  | - | not verified | dispatched |
| linux_file_tampering | linux-sim | True | T1565/T1565 | 8 | 0.02 | - | None | - | - | -  | -  | - | not verified | open |
| linux_lateral_movement | linux-sim | True | T1021/T1021 | 8 | 0.01 | 0.20 | policy | 0.34 | 8.60 | 9.30 ok | 9.54 failed | 585.06 | 9.44 | closed |
| windows_rdp_bruteforce | windows | True | T1110/T1110 | 9 | 0.01 | 453.02 | llm | 453.25 | 458.29 | -  | -  | - | not verified | dispatched |
| windows_powershell_abuse | windows | True | T1059.001/T1059.001 | 10 | 0.03 | - | None | - | - | -  | -  | - | not verified | open |
| windows_privesc | windows | True | T1068/T1068 | 10 | 0.01 | - | None | - | - | -  | -  | - | not verified | open |
| windows_persistence | windows | True | T1053/T1053 | 10 | 0.01 | - | None | - | - | -  | -  | - | not verified | open |
| windows_credential_dumping | windows | True | T1003/T1003 | 10 | 0.01 | - | None | - | - | -  | -  | - | not verified | None |
| windows_data_exfil | windows | True | T1041/T1041 | 10 | 0.03 | - | None | - | - | -  | -  | - | not verified | None |
| benign_ssh_login | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_sudo_once | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_fim_tmp | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_package | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_win_logon | windows | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_sca | windows | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| linux_ssh_bruteforce | linux-sim | True | T1110/T1110 | 8 | 3.23 | - | None | - | - | -  | -  | - | not verified | None |
| linux_port_scan | linux-sim | True | T1046/T1046 | 5 | 1.24 | - | None | - | - | -  | -  | - | not verified | None |
| linux_sudo_privesc | linux-sim | True | T1068/T1068 | 10 | 0.02 | - | None | - | - | -  | -  | - | not verified | None |
| linux_reverse_shell | linux-sim | True | T1059/T1059 | 9 | 1.17 | - | None | - | - | -  | -  | - | not verified | None |
| linux_file_tampering | linux-sim | True | T1565/T1565 | 8 | 0.01 | - | None | - | - | -  | -  | - | not verified | None |
| linux_lateral_movement | linux-sim | True | T1021/T1021 | 8 | 0.04 | - | None | - | - | -  | -  | - | not verified | None |
| windows_rdp_bruteforce | windows | True | T1110/T1110 | 9 | 0.01 | - | None | - | - | -  | -  | - | not verified | None |
| windows_powershell_abuse | windows | True | T1059.001/T1059.001 | 10 | 0.01 | - | None | - | - | -  | -  | - | not verified | None |
| windows_privesc | windows | True | T1068/T1068 | 10 | 0.01 | - | None | - | - | -  | -  | - | not verified | None |
| windows_persistence | windows | True | T1053/T1053 | 10 | 0.02 | - | None | - | - | -  | -  | - | not verified | None |
| windows_credential_dumping | windows | True | T1003/T1003 | 10 | 0.04 | - | None | - | - | -  | -  | - | not verified | None |
| windows_data_exfil | windows | True | T1041/T1041 | 10 | 0.02 | - | None | - | - | -  | -  | - | not verified | None |
| benign_ssh_login | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_sudo_once | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_fim_tmp | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_package | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_win_logon | windows | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_sca | windows | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
