# Replay benchmark: final-full-labsim

- fixtures: `lab` x 1, started 2026-12-21T06:48:40.892381+00:00
- precision 1.00, recall 1.00, F1 1.00, technique accuracy 1.00
- counts: {'malicious': 12, 'benign': 6, 'tp': 12, 'fn': 0, 'fp': 0}
- planners: {'llm': 9, 'policy': 3}
- verified responses: 2

| measure (s) | n | mean | median | p90 | max |
|---|---|---|---|---|---|
| pipeline_s | 12 | 0.38 | 0.02 | 1.06 | 3.18 |
| plan_s | 12 | 50.36 | 48.86 | 103.04 | 116.95 |
| triage_s | 12 | 50.48 | 48.98 | 103.18 | 117.08 |
| investigation_s | 12 | 56.10 | 53.91 | 108.09 | 122.00 |
| response_s | 3 | 18.54 | 11.82 | 29.87 | 34.38 |
| containment_s | 3 | 19.09 | 12.93 | 30.03 | 34.30 |
| notification_s | 0 | - | - | - | - |
| closed_s | 0 | - | - | - | - |
| mttr_verified_s_all | 2 | 10.81 | 10.81 | 11.76 | 11.99 |
| mttr_verified_s_sev_1_8 | 2 | 10.81 | 10.81 | 11.76 | 11.99 |

| pipeline hop | n | mean | median | p90 | max |
|---|---|---|---|---|---|
| injected->normalizer_in | 12 | 0.00 | 0.00 | 0.01 | 0.01 |
| normalizer_in->normalizer_out | 12 | 0.01 | 0.00 | 0.02 | 0.07 |
| normalizer_out->enricher_in | 12 | 0.10 | 0.00 | 0.01 | 1.12 |
| enricher_in->enricher_out | 12 | 0.26 | 0.00 | 0.00 | 3.05 |
| enricher_out->detection_in | 12 | 0.01 | 0.00 | 0.01 | 0.05 |
| detection_in->detection_out | 12 | 0.01 | 0.00 | 0.01 | 0.04 |

| scenario | env | detected | technique | sev | pipeline | plan | planner | triage | invest. | response | contain. | closed | verified MTTR | status |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| linux_ssh_bruteforce | linux-sim | True | T1110/T1110 | 8 | 3.18 | 0.13 | policy | 0.24 | 10.26 | 11.82 ok | 12.93 failed | - | 11.99 | dispatched |
| linux_port_scan | linux-sim | True | T1046/T1046 | 5 | 1.18 | 0.12 | policy | 0.19 | 5.17 | -  | -  | - | not verified | dispatched |
| linux_sudo_privesc | linux-sim | True | T1068/T1068 | 9 | 0.01 | 17.16 | llm | 17.27 | 22.19 | -  | -  | - | not verified | dispatched |
| linux_reverse_shell | linux-sim | True | T1059/T1059 | 9 | 0.02 | 45.19 | llm | 45.35 | 50.28 | -  | -  | - | not verified | dispatched |
| linux_file_tampering | linux-sim | True | T1565/T1565 | 8 | 0.02 | 28.88 | llm | 29.00 | 33.96 | 34.38 ok | 34.30 ok | - | not verified | dispatched |
| linux_lateral_movement | linux-sim | True | T1021/T1021 | 8 | 0.02 | 0.17 | policy | 0.30 | 8.48 | 9.41 ok | 10.05 failed | - | 9.62 | dispatched |
| windows_rdp_bruteforce | windows | True | T1110/T1110 | 9 | 0.03 | 52.53 | llm | 52.62 | 57.55 | -  | -  | - | not verified | dispatched |
| windows_powershell_abuse | windows | True | T1059.001/T1059.001 | 9 | 0.02 | 67.34 | llm | 67.49 | 72.39 | -  | -  | - | not verified | dispatched |
| windows_privesc | windows | True | T1068/T1068 | 10 | 0.01 | 79.95 | llm | 80.09 | 85.01 | -  | -  | - | not verified | dispatched |
| windows_persistence | windows | True | T1053/T1053 | 10 | 0.01 | 91.55 | llm | 91.69 | 96.60 | -  | -  | - | not verified | dispatched |
| windows_credential_dumping | windows | True | T1003/T1003 | 10 | 0.02 | 104.31 | llm | 104.46 | 109.37 | -  | -  | - | not verified | dispatched |
| windows_data_exfil | windows | True | T1041/T1041 | 10 | 0.01 | 116.95 | llm | 117.08 | 122.00 | -  | -  | - | not verified | dispatched |
| benign_ssh_login | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_sudo_once | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_fim_tmp | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_package | linux-sim | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_win_logon | windows | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
| benign_sca | windows | False | None/None | None | - | - | None | - | - | -  | -  | - | not verified | None |
