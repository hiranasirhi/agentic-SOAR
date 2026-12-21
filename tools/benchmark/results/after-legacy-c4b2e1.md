# Replay benchmark: after

- fixtures: `legacy` x 1, started 2026-12-21T04:42:06.147764+00:00
- precision 1.00, recall 0.83, F1 0.91, technique accuracy 0.90
- counts: {'malicious': 12, 'benign': 0, 'tp': 10, 'fn': 2, 'fp': 0}
- planners: {'llm': 2, 'llm_revised': 1, 'policy': 7}
- verified responses: 0

| measure (s) | n | mean | median | p90 | max |
|---|---|---|---|---|---|
| pipeline_s | 10 | 0.02 | 0.01 | 0.03 | 0.07 |
| plan_s | 10 | 18.03 | 0.07 | 36.74 | 140.56 |
| triage_s | 10 | 18.10 | 0.12 | 36.85 | 140.69 |
| investigation_s | 10 | 32.58 | 20.95 | 54.99 | 145.62 |
| response_s | 6 | 55.60 | 58.19 | 76.72 | 92.89 |
| containment_s | 6 | 315.93 | 313.93 | 496.84 | 543.45 |
| notification_s | 4 | 343.88 | 328.98 | 522.54 | 582.28 |
| closed_s | 4 | 343.90 | 329.00 | 522.56 | 582.30 |
| mttr_verified_s_all | 0 | - | - | - | - |
| mttr_verified_s_sev_1_8 | 0 | - | - | - | - |

| pipeline hop | n | mean | median | p90 | max |
|---|---|---|---|---|---|
| injected->normalizer_in | 10 | 0.00 | 0.00 | 0.01 | 0.01 |
| normalizer_in->normalizer_out | 10 | 0.00 | 0.00 | 0.01 | 0.03 |
| normalizer_out->enricher_in | 10 | 0.00 | 0.00 | 0.00 | 0.00 |
| enricher_in->enricher_out | 10 | 0.00 | 0.00 | 0.00 | 0.00 |
| enricher_out->detection_in | 10 | 0.00 | 0.00 | 0.00 | 0.00 |
| detection_in->detection_out | 10 | 0.01 | 0.00 | 0.02 | 0.03 |

| scenario | env | detected | technique | sev | pipeline | plan | planner | triage | invest. | response | contain. | closed | verified MTTR | status |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| linux_ssh_bruteforce | linux | True | T1110/T1110 | 7 | 0.07 | 0.09 | policy | 0.13 | 5.12 | 35.33 failed | 95.40 failed | 274.84 | not verified | learned |
| linux_port_scan | linux | True | T1046/T1046 | 5 | 0.02 | 0.06 | policy | 0.10 | 44.93 | -  | -  | 135.31 | not verified | learned |
| linux_sudo_privesc | linux | False | None/T1068 | None | - | - | None | - | - | -  | -  | - | not verified | None |
| linux_reverse_shell | linux | True | T1059/T1059 | 8 | 0.01 | 0.05 | policy | 0.09 | 32.68 | 92.89 failed | 543.45 failed | - | not verified | dispatched |
| linux_file_tampering | linux | False | None/T1565 | None | - | - | None | - | - | -  | -  | - | not verified | None |
| linux_lateral_movement | linux | True | T1021/T1021 | 7 | 0.01 | 0.06 | policy | 0.10 | 5.21 | 60.56 failed | 270.84 failed | 582.30 | not verified | closed |
| windows_rdp_bruteforce | windows | True | T1110/T1110 | 7 | 0.01 | 0.06 | policy | 0.09 | 19.42 | 59.73 ok | 450.23 failed | - | not verified | dispatched |
| windows_powershell_abuse | windows | True | T1059.001/T1059.001 | 7 | 0.01 | 0.06 | policy | 0.09 | 8.27 | 28.44 ok | 178.62 failed | 383.15 | not verified | learned |
| windows_privesc | windows | True | T1068/T1068 | 7 | 0.01 | 14.06 | llm | 14.17 | 22.49 | -  | -  | - | not verified | dispatched |
| windows_persistence | windows | True | T1053/T1053 | 7 | 0.01 | 0.13 | policy | 0.23 | 11.32 | 56.64 ok | 357.02 failed | - | not verified | dispatched |
| windows_credential_dumping | windows | True | T1003/T1003 | 7 | 0.01 | 25.20 | llm | 25.31 | 30.72 | -  | -  | - | not verified | dispatched |
| windows_data_exfil | windows | True | T1548.003/T1041 | 7 | 0.02 | 140.56 | llm_revised | 140.69 | 145.62 | -  | -  | - | not verified | dispatched |
