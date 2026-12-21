# PROTEGO: MTTD / MTTR optimisation report

December 2026. This report covers the work that made detection and response
time the top priority. It describes what was slow, what was changed and why,
and what was measured before and after.

Every number comes from a file in `tools/benchmark/results/`, from the
`incident_timings` table, or from a command quoted next to it. No run was
dropped from any statistic because it was slow or failed. An incident that
was never verified has no MTTR and is counted as "not verified".

## 0. Definitions (unchanged from the proposal)

| Metric | Start | End | Where it is measured |
|---|---|---|---|
| **MTTD** | attack execution (the alert's own event timestamp) | the incident is published to the Kafka `incidents` topic | `incident_timings`: `attack_event` → `detection_out` |
| **MTTR** | incident creation (= publication to `incidents`) | the Verification service's **first successful idempotent check of the action in the real environment** | `detection_out` → `verified_ok` (`expected_state.first_ok_at`) |
| Pipeline latency | normalizer input | incident published | `normalizer_in` → `detection_out` |
| Closure time | incident creation | incident closed (all agents finished) | `detection_out` → `closed`. Reported separately, never as MTTR |

MTTR is **not**:
- the LLM finishing;
- an agent reporting success;
- an SSH command returning 0;
- the dashboard showing "contained".

Before this work the Learning agent used the last agent action as MTTR when
nothing was verified. That fallback has been removed
(`services/agents/agents/learning_agent.py::_record_metrics`, test
`tests/test_agents_mttr.py::test_unverified_response_has_no_mttr`).

Timestamps:
- Every stage writes a UTC wall-clock time (`shared/timing.py`). Durations inside one process use `time.monotonic()` (LLM call, lookups, planning).
- All services run on one Docker host, so they share one clock. On the real lab, the Wazuh manager's clock must be NTP-synchronised with the Docker host, because `attack_event` comes from Wazuh.

## 1. Original bottlenecks

Measured on the stack as it was (`tools/benchmark/results/before-legacy-23a381.md`, 12 alerts replayed into `raw-alerts`):

| # | Bottleneck | Evidence | Effect |
|---|---|---|---|
| B1 | **LLM plan generation.** Qwen 2.5 14B wrote a full TaskPlan JSON (≈500 output tokens). On the 8 GB RTX 4060 only 6.2 of 12.4 GB of the model fits in VRAM, so generation runs partly on the CPU | Isolated call: 52–53 s per plan. Benchmark: `plan_s` mean 245 s, max 414 s; "Structured output failed: timed out" in the orchestrator log | Every incident waited minutes for its plan |
| B2 | **Four incident workers calling one GPU at once** | 12 alerts → 4 concurrent 14B calls, each 70–415 s, some past the 120 s timeout → rule-based fallback | Concurrency made every call slower and some fail |
| B3 | **Severity inflation.** Wazuh level clamped to 10; detection added asset + stages + anomaly; triage added asset and privilege *again* | 8 of 8 detected incidents scored 9–10 | Almost every incident needed analyst approval, so with nobody approving **no response ran at all** (0 of 8) |
| B4 | **Serial triage → investigation** | Investigation `depends_on` triage | One extra agent hop per incident |
| B5 | **5 s agent polling** | `AGENT_POLL_INTERVAL=5` | Up to 5 s idle per hop; 3–4 hops per incident |
| B6 | **Investigation lookups run one after another**; OpenSearch client 15 s timeout with 3 retries; MISP 15 s connect timeout; no VirusTotal cache | `investigation_s` mean 303 s (includes B1's wait) | With lab TI unreachable, each incident spent tens of seconds in timeouts |
| B7 | **Duplicate false-positive check in triage** (two ChromaDB round trips) | code | Small |
| B8 | **Verification polled every 10 s** | `VERIFY_INTERVAL_SECONDS=10` | Up to 10 s added to every MTTR |
| B9 | **Detection recall.** Built-in Wazuh rules that only matched by keyword were dropped, as were threshold rules | recall 0.67 (8/12) | Missed incidents never get a response |
| B10 | **MTTR measured from unverified state** (see §0) | code | MTTR could not be trusted |
| B11 | **SSH timeouts to unreachable hosts**: containment and response waited for the full SSH timeout on every down VM, then again on the drift re-apply | `after-legacy` run: `containment_s` mean 316 s | Closure delayed by minutes when any lab VM is down |

The pipeline itself was never the problem: normalize + enrich + detect took
about 10 ms (`pipeline_s` mean 0.01 s).

## 2. Optimisations implemented, and 3. why each was chosen

| # | Change | Where | Why this technique |
|---|---|---|---|
| O1 | **Compact LLM decision**: the model returns 10 fields (severity, approval, which agents, which primitives, short reasoning), and Python expands it into the TaskPlan graph | `services/orchestrator/planner.py` (`Decision`, `expand_decision`) | Output tokens dominate the time on a partly CPU-offloaded model. Task IDs and dependencies are deterministic, so the model should not generate them. Boolean flags rather than lists, because lists made the 14B model repeat items until the token limit. The model stays **Qwen 2.5 14B**, the one the proposal names. A smaller model (7B: 1.3 s) was measured but not adopted, because no quality evaluation justified the swap |
| O2 | **Validated policy fast path**: no LLM for well-understood incidents | `planner.policy_eligibility`, `react_engine.policy_path_node` | Example: a single-stage, rule-mapped T1110 on a non-critical host with no privileged account has one correct answer, the playbook. The LLM is kept for what needs reasoning: multi-stage, anomaly, keyword-only, critical asset, privileged account, false-positive match, injection flags, severity 9–10. All eleven conditions are tested (`tests/test_planner.py`). `POLICY_FAST_PATH=false` turns it off. The same `plan_policy` and required-agent checks run afterwards, so approval rules cannot be skipped |
| O3 | **One LLM call at a time, model kept loaded** | `react_engine.llm_slots` (`LLM_MAX_CONCURRENCY=1`), `keep_alive=24h`, warm-up with retries at startup, one `OLLAMA_NUM_CTX` for every Ollama client | Parallel calls on one GPU only slow each other down. Different context sizes force Ollama to reload the 14B model (measured: 23.5 s for the first call after a switch, 13.5 s after) |
| O4 | **Bounded ReAct revision** | `planner.violations` → one revision turn | The proposal asks for Thought → Action → Observation. Rule violations are the observation that changes the plan; one turn bounds the latency |
| O5 | **One severity formula, no double counting** | `shared/severity.py`, used by detection and triage | Wazuh level 0–15 is scaled to 1–10 (not clamped). Asset, privilege, stage, anomaly and FP history are each added exactly once. This is a correctness fix: severity now ranges over the bands, so 1–8 incidents auto-respond as the proposal intends. Severity 9–10 still always requires approval |
| O6 | **Triage and investigation in parallel** | `planner.build_plan`, `main._ensure_required_agent_tasks` | Neither needs the other's output. Response and containment still wait for **both** |
| O7 | **Long-poll dispatch** | `services/orchestrator/longpoll.py`, `base_agent._poll_for_tasks` (`?wait=20`) | Removes up to 5 s per hop without busy polling. The 5 s poll is still the fallback, so the baseline dispatcher (which ignores `wait`) works unchanged |
| O8 | **Parallel TI lookups, 24 h VirusTotal cache, short connect timeouts, `ti_confidence=None` when no source answered** | `investigation_agent.py` | The proposal specifies the 24 h cache. Parallel lookups bound investigation to the slowest source. `None` (not 0.0) makes the Response agent escalate instead of treating "unknown" as "clean" |
| O9 | **One FP check in triage; FP probability from similarity** | `triage_agent.py` | Removes a ChromaDB round trip and replaces a hard-coded 0.34/0.05 with evidence |
| O10 | **Verification wake-up** | agents `LPUSH verification:wake` after `expected_state`; verification `BLPOP` | The T+0 check (the MTTR end point) runs as soon as the change is recorded, not up to 10 s later. T+5 and T+15 are unchanged |
| O11 | **Fail fast on unreachable hosts** | `shared.lab.ssh_reachable` (2 s TCP probe, down state remembered 30 s) in response/containment/verification | A down VM is reported as failed in about 2 s instead of 10–30 s per SSH attempt. Nothing is reported as blocked that was not |
| O12 | **Detection recall fixes** | `detection.py`, `mitre_rules.json`, `shared/pipeline_rules.py`, `normalize.py` | Real Wazuh rule IDs are mapped. Keyword-mapped built-in rules count at Wazuh level ≥ 7. Threshold rules (5401: 3 in 120 s) are honoured. PAM failures are no longer dropped as noise. Precision is guarded by the benign set |
| O13 | **Faster ingestion**: poll every 2 s with overlap and `search_after`, plus an optional **push endpoint** for the Wazuh integration; Kafka consumers `fetch_max_wait_ms=100` | `services/wazuh-poller/poller.py`, `deploy/wazuh/` | The proposal's MTTD starts at the attack, so Wazuh → PROTEGO latency counts. Push removes the poll interval completely. The overlap and seen-ID cache mean no event is lost or duplicated |
| O14 | **Stage timing everywhere** | `shared/timing.py`, `incident_timings`, `GET /api/metrics/latency`, dashboard *Metrics → Stage latency* | 19 stages per incident, so every later claim can be checked per stage |

Not done, on purpose:
- Verification and approval were not removed or shortened.
- The T+5/T+15 checks were not merged into MTTR.
- No detection rule was disabled to raise precision.
- No metric definition was changed.

## Runs used as evidence

All runs are in `tools/benchmark/results/`. They replay Wazuh-format alerts into `raw-alerts` (the poller's output topic), so they exercise the real normalizer, enricher, detection engine, orchestrator, agents and verification. Wazuh itself is not exercised.

| Run | Fixtures | Mode | What it is for |
|---|---|---|---|
| `before-legacy-23a381` | 12 legacy alerts (`tools/test_all_scenarios.py`), ×1 | full, code as found | Baseline of the *original* system |
| `after-legacy-c4b2e1` | same 12, ×1 | full, after O1–O9, O12 | First after-measurement; lab VMs unreachable |
| `pregate-full-labsim-lab-7b5864` | 12 lab alerts + 6 benign, ×2 | full, before O15–O16 | **Failed experiment**, kept (§11) |
| `full-labsim-lab-546d7d` | 12 lab alerts + 6 benign, ×2, Linux scenarios retargeted to the lab-sim container | full (Condition A) | Main after-measurement |
| `final-full-labsim-*` | same, ×1 | full, with every change in this report deployed | Final state |
| `baseline-labsim-lab-3c0794` | same, ×2 | baseline dispatcher (Condition B) | Full vs baseline |
| `llm-qwen2.5_14b-4d0db2.json` | 4 planning cases ×3 | LLM only | Decision latency and quality |
| `llm-legacy-qwen2.5_14b-a81728.json` | 2 cases ×2 | LLM only | The old full-TaskPlan design, same model and context |

Two changes were added after §2 was first written, because the first lab-sim run showed they were needed:

| # | Change | Where | Why |
|---|---|---|---|
| O15 | **Planning has priority on the GPU.** Report writers (notification post-mortem, learning summary) wait while any plan is pending; reports are capped at `OLLAMA_REPORT_MAX_TOKENS=600`; LLM queue time and inference time are recorded separately | `shared/llm_gate.py`, `notification_agent.py`, `learning_agent.py`, `react_engine._ask` | In `pregate-*` the plans queued behind 600–900-token reports and hit the 120 s timeout. Reports do not affect MTTR; plans do |
| O16 | **Severity 1–8 planned first.** `PrioritySlots` serves the GPU in priority order (0 = severity ≤ 8, 1 = severity 9–10), FIFO within a priority; 12 incident workers so a waiting 9–10 incident does not hold a worker that a 1–8 incident needs | `services/orchestrator/longpoll.py`, `react_engine.llm_reasoning_node`, `ORCHESTRATOR_INCIDENT_WORKERS=12` | The MTTR target covers severity 1–8. Severity 9–10 waits for a human after planning anyway |

## 4. MTTD before and after

**Proposal MTTD (attack execution → `incidents`) could not be measured.** The Wazuh manager, its agents and both victim VMs were unreachable during this work (REMAINING_WORK item 1). What was measured is the part of MTTD that PROTEGO controls: Wazuh alert in → incident published (`pipeline_s`, the `normalizer_in → detection_out` segment).

| Run | n | mean | median | p90 | max |
|---|---|---|---|---|---|
| before (`before-legacy-23a381`) | 8 | 0.01 s | 0.01 | 0.03 | 0.05 |
| after (`after-legacy-c4b2e1`) | 10 | 0.02 s | 0.01 | 0.03 | 0.07 |
| full, lab fixtures (`full-labsim-lab-546d7d`) | 24 | 0.39 s | 0.02 | 1.29 | 3.30 |
| final (`final-full-labsim-*`) | 12 | 0.38 s | 0.02 | 1.06 | 3.18 |

The pipeline was never the bottleneck and was not made faster. The changes that matter for MTTD are recall (an undetected attack has no MTTD at all) and ingestion:
- **Recall** rose from 0.67 to 0.83 on the legacy fixtures and is 1.00 on the lab fixtures (O12).
  - The two legacy misses are fixture artefacts. Rule 5401 is a threshold rule (3 in 120 s) sent once. Rule 553 at level 7 is a file-deletion event that no rule maps to T1565.
  - The lab fixtures use the rule IDs in `deploy/wazuh/local_rules.xml`.
- **Ingestion** (O13): poll interval 2 s with overlap, or push with no poll interval. This is unmeasured without a manager.

Expected lab MTTD ≈ Wazuh agent → manager → indexer (typically a few seconds) + ≤ 2 s poll (0 with push) + pipeline (< 1 s typical, 3.3 s max). This is an **estimate, not a measurement**, and it is not claimed as meeting the < 60 s target. The harness for the real measurement (`tools/evaluation/harness.py`, `fired_at → incidents.detected_at`) is ready.

## 5. MTTR before and after

MTTR as defined in §0 (verified state only).

| Run | Verified MTTR, severity 1–8 | Verified MTTR, all | Why |
|---|---|---|---|
| before (`before-legacy-23a381`) | **none** (0 of 8 incidents responded) | none | B3: every incident scored 9–10 and waited for approval. B1: plans took 135–414 s. Nothing reached a response within the run |
| after (`after-legacy-c4b2e1`) | none | none | Responses ran (6), but the target VMs (192.168.56.x) were unreachable, so nothing could be verified. Correctly **not** counted |
| full (`full-labsim-lab-546d7d`) | n=4: 7.71, 9.60, 12.11, 9.80 s; **mean 9.80 s, max 12.11 s** | same 4 | UFW block on lab-sim, confirmed in the kernel chain |
| final (`final-full-labsim-*`) | n=2: 11.99, 9.62 s; **mean 10.81 s** | same 2 | as above |
| **full, both runs combined** | **n=6, mean 10.14 s, median 9.71 s, max 12.11 s** | | |

What the severity 1–8 numbers cover, and what they do not:
- Lab fixtures with severity ≤ 8: ssh_bruteforce (8), port_scan (5), file_tampering (8) and lateral_movement (8).
  - Port scan is **monitor-only by policy** (no response, so no MTTR).
  - File tampering's source address is the victim itself, so blocking it was **refused** by the protected-IP rule (correct; §11). It has no verifiable action.
  - Every severity 1–8 incident that had a response action was verified: **6 of 6**.
- Only one primitive was verified: a UFW deny on Linux. Process kill, account lock, host isolation and every Windows primitive have **no** verified run (REMAINING_WORK 4, 4a, 4b).
- Where the time goes, from `incident_timings` (ssh_bruteforce, final run):
  - plan 0.13 s (policy path)
  - triage 0.24 s
  - investigation 10.3 s (TI sources unreachable; bounded by the 5 s OpenSearch and 3 s TI timeouts)
  - response 11.8 s
  - verified 12.0 s

  Response waits for investigation by design (it needs `ti_confidence`).

Severity 9–10: all of them were correctly held at `PENDING` approval, and the benchmark never approves (rule 8). Their MTTR includes the analyst, and is not measured (REMAINING_WORK 7). Time to a plan ready for the analyst, in the final run: mean 71.9 s, max 117 s (§12).

**Target MTTR < 8 min for severity 1–8: met on lab-sim for the verifiable Linux UFW response (max 12.1 s of 480 s, n=6).** It is not demonstrated for Windows, the real lab VMs, or the other primitives.

## 6. Pipeline stage latency

Final run (`final-full-labsim-*`, n=12 malicious), seconds:

| hop | mean | median | p90 | max |
|---|---|---|---|---|
| injected → normalizer_in | 0.00 | 0.00 | 0.01 | 0.01 |
| normalizer_in → normalizer_out | 0.01 | 0.00 | 0.02 | 0.07 |
| normalizer_out → enricher_in | 0.10 | 0.00 | 0.01 | 1.12 |
| enricher_in → enricher_out | 0.26 | 0.00 | 0.00 | 3.05 |
| enricher_out → detection_in | 0.01 | 0.00 | 0.01 | 0.05 |
| detection_in → detection_out | 0.01 | 0.00 | 0.01 | 0.04 |
| **pipeline total** | **0.38** | **0.02** | **1.06** | **3.18** |

The ~3 s maximum is the first alert of a run that carries a user name, in the enricher. It is the Samba AD lookup: AD is unreachable, so the LDAP connect waits its 3 s timeout, and lookups are then skipped for 60 s (`AD_BACKOFF_SECONDS`). With AD up, the lookup is cached for 5 min. Target pipeline < 15 s: **met** (max 3.3 s over 36 incidents in the full runs).

Downstream stages, same run (seconds from incident creation):

| stage | n | mean | median | p90 | max |
|---|---|---|---|---|---|
| plan ready | 12 | 50.36 | 48.86 | 103.04 | 116.95 |
| triage done | 12 | 50.48 | 48.98 | 103.18 | 117.08 |
| investigation done | 12 | 56.10 | 53.91 | 108.09 | 122.00 |
| response done | 3 | 18.54 | 11.82 | 29.87 | 34.38 |
| containment done | 3 | 19.09 | 12.93 | 30.03 | 34.30 |
| verified (MTTR) | 2 | 10.81 | 10.81 | 11.76 | 11.99 |

Plan time by severity band, the effect of O15/O16 (seconds):

| run | sev 1–8 n | mean | median | max | sev 9–10 n | mean | max |
|---|---|---|---|---|---|---|---|
| before | 1 | 247.1 | 247.1 | 247.1 | 7 | 244.9 | 414.1 |
| pre-gate (failed) | 3 | 0.2 | 0.2 | 0.3 | 3 | 280.5 | 453.0 |
| full, repetition 1 | 4 | 21.1 | 0.3 | 83.8 | 8 | 112.3 | 162.3 |
| **final** | 4 | **7.3** | **0.2** | **28.9** | 8 | **71.9** | **117.0** |

LLM decision alone (`llm_decision_time.py`, same model, `num_ctx` 8192, warm):
- old full-TaskPlan design: **43.2 s** mean (4 calls);
- compact decision: **14.0 s** mean (12 calls, median 13.7 s, max 17.4 s).

The compact decision had 0 rule violations and 0 expectation misses. Those expectations include a prompt-injection alert that tried to lower severity and skip approval; it did neither.

## 7. Windows and Linux results

| Environment | Detected | Technique correct | Verified MTTR | Note |
|---|---|---|---|---|
| Linux (lab-sim container) | 6 of 6 scenarios in every repetition | 6/6 | n=6 (severity 1–8), mean 10.14 s | Real Ubuntu 24.04 with UFW, sshd and sudo; not the lab VM |
| Windows | 6 of 6 scenarios in every repetition | 6/6 | **none valid** | win-victim (192.168.56.30) was unreachable. In full mode all Windows incidents were severity 9–10 and waited for approval. In the baseline, 4 "verified" values were **false** and are marked invalid (§11) |

Detection is environment-independent (the same Wazuh-format alert path). Response and verification on Windows are **BLOCKED** (REMAINING_WORK 1, 4).

## 8. Full system vs baseline

Same fixtures, same lab-sim target, same agents and verification. Condition A: `full-labsim-lab-546d7d` + final. Condition B: `baseline-labsim-lab-3c0794`.

| measure | A: full (LLM + policy) | B: baseline (static rules) |
|---|---|---|
| precision / recall / F1 | 1.00 / 1.00 / 1.00 | 1.00 / 1.00 / 1.00 |
| technique accuracy | 1.00 | 1.00 |
| plan time | policy 0.1–0.3 s; LLM 13–117 s | none (lookup table) |
| verified MTTR, severity 1–8 | n=6, mean 10.14 s, max 12.11 s | n=4, mean 3.44 s, max 3.96 s |
| severity 9–10 | held for approval (correct) | **executed without approval** (no approval gate, by design) |
| T1565 with the victim as "source" | refused (protected IP) | isolate_host requested; skipped only because there was no Wazuh agent id |
| response on missing data | n/a | `kill_process` / `isolate_host` "ok" with 0 actions taken (REMAINING_WORK 8b) |

Reading this honestly:
- **The baseline is faster** for severity 1–8, by about 6.7 s. It does not run triage and investigation before acting. The full system's response waits for investigation (about 5–10 s here, bounded by TI timeouts while MISP/VirusTotal/OpenSearch are unreachable).
- Both are far below the 8 min target.
- The full system's advantages are in *what* it does, not speed:
  - it asks for approval on 9–10;
  - it refuses to block the victim;
  - it uses TI and history before acting;
  - it checks the plan against policy.
- The proposal's hypothesis that the agentic system is faster is **not supported** by this replay. The comparison that matters for the committee is the Atomic Red Team lab run, which is blocked.

## 9. Precision, recall and F1

| run | malicious | benign | TP | FN | FP | precision | recall | F1 | technique acc. |
|---|---|---|---|---|---|---|---|---|---|
| before (legacy fixtures) | 12 | 0 | 8 | 4 | 0 | 1.00 | 0.67 | 0.80 | 0.88 |
| after (legacy fixtures) | 12 | 0 | 10 | 2 | 0 | 1.00 | 0.83 | 0.91 | 0.90 |
| full, lab fixtures | 24 | 12 | 24 | 0 | 0 | 1.00 | 1.00 | 1.00 | 1.00 |
| final, lab fixtures | 12 | 6 | 12 | 0 | 0 | 1.00 | 1.00 | 1.00 | 1.00 |
| baseline, lab fixtures | 24 | 12 | 24 | 0 | 0 | 1.00 | 1.00 | 1.00 | 1.00 |

Target precision > 0.85 and every scenario detected: **met on replayed alerts**. Caveats:
- The benign set has 6 alerts (an ordinary SSH login, one sudo, an FIM change under /tmp, a package install, a Windows logon, an SCA check). That is too small to estimate a false-positive rate with confidence.
- The legacy fixtures have no benign alerts, so their precision of 1.00 is trivially true.
- Precision on real lab traffic is not measured.

## 10. Self-healing recovery

`docker compose --profile tools run --rm evaluation python measure_self_healing.py --agent all --repeats 1`. Each container was killed with `docker kill`; time is measured from the kill to the watchdog recording the restarted agent healthy (`healing_events`).

| component | recovery |
|---|---|
| triage | 32.6 s |
| investigation | 32.4 s |
| response | 32.4 s |
| containment | 32.3 s |
| notification | 32.2 s |
| learning | 31.2 s |
| orchestrator | 2.2 s |

Target < 60 s: **met** for all 7 components (n=1 each). About 30 s of every agent recovery is detection: 3 missed heartbeats at 10 s, as the proposal specifies. The restart itself takes about 2 s.

Not demonstrated:
- killing an agent **while it holds a task**, then the watchdog requeueing the orphaned task and the incident resuming from the LangGraph checkpoint (§7.2.5 pass criterion). This needs a run that kills mid-task. No test does it.
- Slack delivery of the death alert (no webhook).

## 11. Failed or incomplete experiments

All are kept in `tools/benchmark/results/` or described here; none was removed from a statistic.

1. **Pre-gate run (`pregate-full-labsim-lab-7b5864`).** After O1–O14, plans still timed out at 120 s. Notification and learning report calls (600–900 output tokens each) held the GPU while plans waited. Many incidents were never planned, and the second repetition crashed (item 2). This led to O15 and O16.
2. **Benchmark crash.** The harness's Kafka consumer was evicted after a long pause in repetition 2. Fixed with one consumer per repetition, and partial results are saved (`-partial` label).
3. **Victim IP blocked (safety defect, fixed).** Two T1565 incidents blocked 172.18.0.27, the lab-sim victim's own address, on the victim (inc-e51025b4ff23, inc-d4cd23e89201).
   - Cause: the inventory listed the host by name, and protected-IP checks compared addresses only.
   - Fixed in `shared/lab.py` (`_resolve`, `protected_ips`), with a test.
   - In the final run the same scenario was refused by both agents ("172.18.0.27 is a protected platform/lab asset").
   - The stray rule is left on lab-sim as evidence (REMAINING_WORK 16).
4. **False "verified" on an unreachable Windows VM (verification defect, fixed).** In Condition B, four `process_killed` checks on win-victim counted as verified (45.6–82.6 s), although the VM never answered.
   - The SSH error text contains no process name, so "not running" was inferred.
   - Fixed with a sentinel that proves the command ran on the VM; the same applies to local account checks. Tests added.
   - The four values are marked invalid in the baseline results file. **This defect could also have inflated the before/after numbers if Windows responses had run in full mode; they had not** (all Windows incidents waited for approval).
5. **Ollama context crash.** Ollama 0.40.22 on this host crashed loading the 14B model with `num_ctx` 2048 or 4096 (CUDA `0xc0000409`). All clients now use 8192, which loads reliably, and the warm-up retries. A smaller context would have been faster per call, but it could not be run.
6. **Smaller model not adopted.** Qwen 2.5 7B made the compact decision in about 1.3 s. It was not adopted: the proposal names 14B, and no quality evaluation of 7B was done. This is the largest remaining lever for severity 9–10 time-to-plan.
7. **Full lab evaluation not run.** No Atomic Red Team execution, no Wazuh, no real victim, no TheHive/Slack/MISP/AD (REMAINING_WORK 1–3, 6).
8. **Repetitions.** The final run is one repetition and the full run two. The self-healing measurement is one kill per component. These are small samples, and the percentiles above should be read with that in mind.

## 12. Remaining performance bottlenecks

1. **Single GPU, serial planning for severity 9–10 bursts.** About 13–17 s per decision. Nine high-severity alerts fired 2 s apart wait up to about 2 minutes (final run: max 117 s). Severity 1–8 is served first, so it does not affect the 8 min target. Options are in REMAINING_WORK 8.
2. **Investigation before response.** Investigation takes 5–10 s while TI sources are unreachable (bounded by timeouts). With live MISP/VirusTotal it will depend on their latency. Response waits for it by design.
3. **Closure and reports.** Closure took 437–520 s in the full run, because notification and learning reports now wait (O15) while plans are pending. This is closure time, not MTTR, but it delays the TheHive case and the Slack message.
4. **Approval wait** for severity 9–10 is human time and dominates their MTTR. Slack delivery (blocked) is what shortens it.
5. **Agent death detection** (30 s, from the proposal's 3 × 10 s heartbeat) is most of the self-healing time. A shorter heartbeat would cut it, at the cost of more false restarts.
6. **AD lookup while AD is down** adds 3 s (LDAP connect timeout) to the first alert with a user name in each 60 s back-off window.
