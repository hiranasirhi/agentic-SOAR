# Replay benchmark: full-labsim

- fixtures: `lab` x 2, started 2026-12-21T05:49:55.017597+00:00
- precision 1.00, recall 1.00, F1 1.00, technique accuracy 1.00
- counts: {'malicious': 24, 'benign': 12, 'tp': 24, 'fn': 0, 'fp': 0}
- planners: {'policy': 6, 'llm': 18}
- verified responses: 4

| measure (s) | n | mean | median | p90 | max |
|---|---|---|---|---|---|
| pipeline_s | 24 | 0.39 | 0.02 | 1.29 | 3.30 |
| plan_s | 24 | 89.98 | 100.65 | 160.52 | 182.65 |
| triage_s | 24 | 90.14 | 100.79 | 160.64 | 182.78 |
| investigation_s | 24 | 95.76 | 105.71 | 165.58 | 187.71 |
| response_s | 4 | 9.63 | 9.53 | 11.24 | 11.93 |
| containment_s | 4 | 10.49 | 10.20 | 12.49 | 13.43 |
| notification_s | 2 | 478.80 | 478.80 | 512.26 | 520.63 |
| closed_s | 2 | 478.83 | 478.83 | 512.29 | 520.66 |
| mttr_verified_s_all | 4 | 9.80 | 9.70 | 11.41 | 12.11 |
| mttr_verified_s_sev_1_8 | 4 | 9.80 | 9.70 | 11.41 | 12.11 |

| pipeline hop | n | mean | median | p90 | max |
|---|---|---|---|---|---|
| injected->normalizer_in | 24 | 0.01 | 0.00 | 0.02 | 0.03 |
| normalizer_in->normalizer_out | 24 | 0.01 | 0.00 | 0.01 | 0.09 |
| normalizer_out->enricher_in | 24 | 0.10 | 0.00 | 0.01 | 1.20 |
| enricher_in->enricher_out | 24 | 0.26 | 0.00 | 0.00 | 3.10 |
| enricher_out->detection_in | 24 | 0.01 | 0.00 | 0.01 | 0.09 |
| detection_in->detection_out | 24 | 0.01 | 0.00 | 0.01 | 0.08 |

| scenario | env | detected | technique | sev | pipeline | plan | planner | triage | invest. | response | contain. | closed | verified MTTR | status |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| linux_ssh_bruteforce | linux-sim | True | T1110/T1110 | 8 | 3.25 | 0.26 | policy | 0.42 | 5.33 | 7.53 ok | 8.12 failed | 520.66 | 7.71 | closed |
| linux_port_scan | linux-sim | True | T1046/T1046 | 5 | 1.26 | 0.24 | policy | 0.57 | 10.39 | -  | -  | - | not verified | dispatched |
| linux_sudo_privesc | linux-sim | True | T1068/T1068 | 9 | 0.02 | 58.38 | llm | 58.50 | 63.44 | -  | -  | - | not verified | dispatched |
| linux_reverse_shell | linux-sim | True | T1059/T1059 | 9 | 0.01 | 69.14 | llm | 69.28 | 74.19 | -  | -  | - | not verified | dispatched |
| linux_file_tampering | linux-sim | True | T1565/T1565 | 8 | 0.02 | 83.78 | llm | 83.91 | 88.84 | -  | -  | - | not verified | dispatched |
| linux_lateral_movement | linux-sim | True | T1021/T1021 | 8 | 0.02 | 0.19 | policy | 0.31 | 8.70 | 9.43 ok | 10.08 failed | - | 9.60 | dispatched |
| windows_rdp_bruteforce | windows | True | T1110/T1110 | 9 | 0.01 | 94.05 | llm | 94.19 | 99.12 | -  | -  | - | not verified | dispatched |
| windows_powershell_abuse | windows | True | T1059.001/T1059.001 | 9 | 0.02 | 107.31 | llm | 107.44 | 112.37 | -  | -  | - | not verified | dispatched |
| windows_privesc | windows | True | T1068/T1068 | 10 | 0.02 | 121.56 | llm | 121.68 | 126.61 | -  | -  | - | not verified | dispatched |
| windows_persistence | windows | True | T1053/T1053 | 10 | 0.03 | 136.43 | llm | 136.57 | 141.49 | -  | -  | - | not verified | dispatched |
| windows_credential_dumping | windows | True | T1003/T1003 | 10 | 0.01 | 148.83 | llm | 148.96 | 153.87 | -  | -  | - | not verified | dispatched |
| windows_data_exfil | windows | True | T1041/T1041 | 10 | 0.01 | 162.32 | llm | 162.44 | 167.38 | -  | -  | - | not verified | dispatched |
| benign_ssh_login | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_sudo_once | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_fim_tmp | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_package | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_win_logon | windows | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_sca | windows | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| linux_ssh_bruteforce | linux-sim | True | T1110/T1110 | 8 | 3.30 | 0.37 | policy | 0.69 | 10.53 | 11.93 ok | 13.43 failed | - | 12.11 | dispatched |
| linux_port_scan | linux-sim | True | T1046/T1046 | 5 | 1.30 | 0.35 | policy | 0.52 | 5.44 | -  | -  | - | not verified | dispatched |
| linux_sudo_privesc | linux-sim | True | T1068/T1068 | 10 | 0.02 | 79.50 | llm | 79.63 | 84.56 | -  | -  | - | not verified | dispatched |
| linux_reverse_shell | linux-sim | True | T1059/T1059 | 9 | 0.02 | 90.34 | llm | 90.49 | 95.39 | -  | -  | - | not verified | dispatched |
| linux_file_tampering | linux-sim | True | T1565/T1565 | 8 | 0.02 | 107.25 | llm | 107.38 | 112.31 | -  | -  | - | not verified | dispatched |
| linux_lateral_movement | linux-sim | True | T1021/T1021 | 8 | 0.02 | 0.21 | policy | 0.34 | 8.86 | 9.63 ok | 10.31 failed | 437.01 | 9.80 | closed |
| windows_rdp_bruteforce | windows | True | T1110/T1110 | 9 | 0.01 | 117.42 | llm | 117.56 | 122.48 | -  | -  | - | not verified | dispatched |
| windows_powershell_abuse | windows | True | T1059.001/T1059.001 | 10 | 0.02 | 129.86 | llm | 130.00 | 134.94 | -  | -  | - | not verified | dispatched |
| windows_privesc | windows | True | T1068/T1068 | 10 | 0.01 | 143.48 | llm | 143.63 | 148.53 | -  | -  | - | not verified | dispatched |
| windows_persistence | windows | True | T1053/T1053 | 10 | 0.01 | 156.33 | llm | 156.46 | 161.38 | -  | -  | - | not verified | dispatched |
| windows_credential_dumping | windows | True | T1003/T1003 | 10 | 0.02 | 169.35 | llm | 169.51 | 174.41 | -  | -  | - | not verified | dispatched |
| windows_data_exfil | windows | True | T1041/T1041 | 10 | 0.02 | 182.65 | llm | 182.78 | 187.71 | -  | -  | - | not verified | dispatched |
| benign_ssh_login | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_sudo_once | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_fim_tmp | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_package | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_win_logon | windows | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_sca | windows | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
