# PROTEGO: proposal compliance audit

Source of truth: *A Self-healing Agentic SOAR Platform for Automated Threat
Response*, FYP-I proposal, NCSA Air University, 13 May 2026 (sections 5 to 11).
Audited against the repository at commit `60b0e47` (21 Dec 2026), then updated
after the gap-closure work.

## How to read this

Status values:

| Status | Meaning |
|---|---|
| IMPLEMENTED AND VERIFIED | Code exists **and** a test or a measured run in this repository shows it working. |
| IMPLEMENTED BUT NOT VERIFIED | Code exists and is wired in, but nothing here has exercised it end to end (usually because it needs the lab VMs). |
| PARTIALLY IMPLEMENTED | Some of the requirement is there; the gap column says what is not. |
| MISSING | Nothing implements it. |
| BLOCKED BY EXTERNAL DEPENDENCY | The code side is done; proving it needs something outside this repository (lab VM, licence, credential). |

`Initial` is the status found at `60b0e47`. `Final` is the status after this
work. Evidence for every `Final` status is in the *Verification* column. Test
files are under `tests/`, and benchmark output is under `tools/benchmark/results/`.

What could be run during this work: the full Docker stack on one Windows host
(RTX 4060 8 GB, Ollama on the host). What could not: the VirtualBox lab
(Wazuh manager/indexer at 192.168.56.10, MISP, TheHive, Samba AD, both victim
VMs). Their addresses in `.env` are placeholders and do not answer. Every
statement below that needs those machines is marked as blocked, never as
verified.

---

## §7.2.1 Phase 1: infrastructure

| Ref | Requirement | Existing implementation | Gap | Required work | Verification | Initial | Final |
|---|---|---|---|---|---|---|---|
| 7.2.1 | VirtualBox lab: attacker, victims, Suricata on separate VMs | Outside the repo. `.env.example` documents 192.168.56.0/24 | Not reproducible from the repo | None in code | Lab | BLOCKED | BLOCKED BY EXTERNAL DEPENDENCY |
| 7.2.1 | Wazuh manager + Elasticsearch/indexer + Suricata (ET Open) with EVE JSON shipped by the Wazuh agent | Poller reads the indexer; normalizer tags Suricata-via-Wazuh alerts | The custom detection rules for the scenarios (100xxx IDs referenced by the detection engine) were **not in the repository** | Ship `deploy/wazuh/local_rules.xml` + integration config | Lab | PARTIALLY | PARTIALLY IMPLEMENTED (rules + push integration shipped, lab install blocked) |
| 7.2.1 | MISP on its own VM with 5 feeds, 6 h sync | Investigation agent queries MISP REST | MISP itself is lab-side | None | Lab | BLOCKED | BLOCKED BY EXTERNAL DEPENDENCY |
| 7.2.1 | Samba AD DC, lab.local, test users | Enricher (department), response agent (disable), verification (UAC bit) use LDAP | Lab-side | None | Lab | BLOCKED | BLOCKED BY EXTERNAL DEPENDENCY |
| 7.2.1 | wazuh-alerts retention 2-3 days (ILM) | `tools/elasticsearch/ilm-policies.sh` (3 days) | Not applied automatically | Run `es-init` once against the indexer | Lab | IMPLEMENTED BUT NOT VERIFIED | IMPLEMENTED BUT NOT VERIFIED |
| 7.2.1 | Pass: T1110 produces Wazuh endpoint alert **and** Suricata network alert in Elasticsearch | none | Lab | none | Lab | BLOCKED | BLOCKED BY EXTERNAL DEPENDENCY |

## §7.2.2 Phase 2: data pipeline

| Ref | Requirement | Existing implementation | Gap | Required work | Verification | Initial | Final |
|---|---|---|---|---|---|---|---|
| 7.2.2 | Five Kafka topics: raw-alerts, normalized-events, enriched-events, incidents, failed-events | `kafka-init` creates them (+ heartbeat ack topic) | none | none | `kafka-topics --list` on the running stack | VERIFIED | IMPLEMENTED AND VERIFIED |
| 7.2.2 | failed-events dead-letter queue | normalizer / enricher / detection send failures there; `dlq-handler` stores them in `failed_events` | none | none | `tests/test_pipeline.py::test_unknown_format_goes_to_dead_letter_queue`, `::test_invalid_event_goes_to_dead_letter_queue` | NOT VERIFIED | IMPLEMENTED AND VERIFIED |
| 7.2.2 | Consumer-lag monitor every 60 s, Slack alert when lag > 100 | `pipeline-monitor` | Slack delivery needs a webhook | none | Running stack: `pipeline:status` in Redis; Slack blocked (no webhook) | PARTIALLY | IMPLEMENTED BUT NOT VERIFIED (Slack) |
| 7.2.2 | Heartbeat every 60 s must cross the whole pipeline in 30 s, else Slack | `pipeline-monitor` + hop-by-hop forwarding | none | none | Running stack: `pipeline:status.heartbeat` | VERIFIED | IMPLEMENTED AND VERIFIED |
| 7.2.2 | Normalizer detects Wazuh JSON, Suricata EVE **and UFW syslog** | Wazuh + Suricata parsers | **No UFW syslog parser** | Add UFW parser | `tests/test_pipeline.py` | PARTIALLY | IMPLEMENTED AND VERIFIED |
| 7.2.2 | Validate against the shared `IncidentEvent` Pydantic v2 schema | `shared/models.py` defines it | **Normalizer never validated against it** | Validate; invalid goes to failed-events | `tests/test_pipeline.py` | MISSING | IMPLEMENTED AND VERIFIED |
| 7.2.2 | SHA-256 fingerprint dedup in Redis, 60 s window (port-scan floods) | Dedup on the Wazuh alert id only (1 h) | **No content fingerprint**: re-polls were caught, floods were not | Add 60 s SHA-256 fingerprint dedup (threshold rules exempt so their counts survive) | `tests/test_pipeline.py` | PARTIALLY | IMPLEMENTED AND VERIFIED |
| 7.2.2 | Enricher: GeoIP (offline GeoLite2), assets.json criticality, Samba AD department with 5 min Redis cache, MITRE map | All four in `services/enricher/main.py` | `assets.json` used 192.168.1.x addresses that match no lab VM; `win-victim` missing | Fix asset inventory to the lab addresses | `tests/test_pipeline.py` (asset lookup); AD lookup blocked | PARTIALLY | IMPLEMENTED AND VERIFIED (AD part blocked) |
| 7.2.2 | ES writer to `soar-events`, 7-day retention | `es-writer` + ILM script | Indexer unreachable here | none | Lab | NOT VERIFIED | BLOCKED BY EXTERNAL DEPENDENCY |
| 7.2.2 | Pass: T1110 gives enriched event with mitre_technique=T1110, asset_criticality, user_department | Enricher | department needs AD | none | Replay benchmark shows T1110 + criticality; department blocked | PARTIALLY | PARTIALLY IMPLEMENTED (department needs AD) |

## §7.2.3 / §8.3 Phase 3: detection engine and LLM orchestrator

| Ref | Requirement | Existing implementation | Gap | Required work | Verification | Initial | Final |
|---|---|---|---|---|---|---|---|
| 7.2.3 | Rule-based MITRE ATT&CK mapping | `mitre_rules.json` by rule id, then keyword | Built-in Wazuh rules mapped only by keyword were **always dropped** (only custom 100xxx or listed ids were "incident-worthy"), so 4 of the team's own 12 scenario alerts never became incidents | Map the real Wazuh rule ids; keyword-mapped alerts at Wazuh level ≥ 7 are incidents; drop SCA/rootcheck groups explicitly | Replay benchmark recall; `tests/test_pipeline.py` (mapping, threshold, keyword level, FIM path, compliance groups) | PARTIALLY | IMPLEMENTED AND VERIFIED |
| 7.2.3 | Alert correlation (same source / sequence) | 60 s incident grouping per source+technique | none | none | `tests/test_pipeline.py::test_same_source_and_technique_is_grouped` | NOT VERIFIED | IMPLEMENTED AND VERIFIED |
| 7.2.3 | Composite severity from rule severity, asset importance, **user privileges**, attack stages, **past false positives** | `compute_severity`: rule + asset + stages + anomaly | No user-privilege term, no FP-history term (`fp_discount_applied` was always 0). Wazuh levels 0-15 were clamped to 10, so most alerts scored 10. Triage then added asset and privilege a second time, which pushed almost everything into the approval band | One shared formula (`shared/severity.py`) used by detection and triage; Wazuh level scaled to 1-10; FP history from `false_positive_patterns` | `tests/test_pipeline.py` (severity scale, composite, privilege, FP discount) | PARTIALLY | IMPLEMENTED AND VERIFIED |
| 7.2.3 | MITRE kill-chain correlation across tactics (15 min) | `correlate()` per source IP | none | none | Code path runs for every incident in the benchmark; no dedicated multi-stage test | NOT VERIFIED | IMPLEMENTED BUT NOT VERIFIED |
| 7.2.3 | Isolation Forest when no rule matches | Network events without a technique | none | none | No test loads the trained model (`anomaly_model.joblib`); the benchmark alerts all map by rule | NOT VERIFIED | IMPLEMENTED BUT NOT VERIFIED |
| 7.2.3 | FastAPI orchestrator, LangGraph, Ollama Qwen 2.5 14B | Present | 14B on the 8 GB GPU took 52 s per plan, and 70 to 415 s under load | Compact decision schema (see performance report) | `tools/benchmark/llm_decision_time.py`: same model and context, full TaskPlan 43.2 s mean (4 calls) vs compact decision 14.0 s mean (12 calls, 0 rule violations, 0 expectation misses incl. a prompt-injection case) | IMPLEMENTED | IMPLEMENTED AND VERIFIED |
| (new) | Not in the proposal: validated policy fast path for single-stage, rule-mapped, non-critical incidents | none | Every incident waited for a 14B call | `planner.policy_eligibility` (11 conditions) + `policy_plan`; same `plan_policy` checks run after it; `POLICY_FAST_PATH=false` disables it | `tests/test_planner.py` (every condition); lab-sim runs: policy plans in 0.2–0.3 s | n/a | IMPLEMENTED AND VERIFIED |
| (new) | Not in the proposal: GPU scheduling so planning is never queued behind report writing | none | Notification and learning reports held the GPU; plans timed out at 120 s (`pregate-full-labsim-lab-7b5864`) | `shared/llm_gate.py` (urgent/background), `longpoll.PrioritySlots` (severity 1–8 first), report token cap | `tests/test_llm_gate.py`, `tests/test_dispatch_longpoll.py`; `full-labsim-lab-546d7d` vs the pre-gate run | n/a | IMPLEMENTED AND VERIFIED |
| 7.2.3 / 3.4 | ReAct reasoning loop (Thought, Action, Observation) | LangGraph: prepare (retrieval, FP check, registry) then one structured LLM call, then validate | The model does not choose its own tool calls. The previous tool-calling loop was removed on purpose (each tool call was a full 14B pass). No observation is ever fed back to the model | Bounded ReAct revision: when validation rejects the model's decision, the rejection is fed back as an observation for one revision turn | `tests/test_planner.py::test_violations_are_reported`; the benchmark logged `llm_revised` plans | PARTIALLY | PARTIALLY IMPLEMENTED (retrieval is precomputed, not model-chosen; one bounded revision loop) |
| 7.2.3 | No fine-tuning; role, hard constraints, few-shot, strict output format | System prompt with role, hard rules and a strict format | No few-shot example | Add a worked example to the compact prompt | `tests/test_planner.py` | PARTIALLY | IMPLEMENTED AND VERIFIED |
| 8.3 | Validated TaskPlan JSON with agent sequence, actions, approval | Pydantic `TaskPlan` + `plan_policy.enforce` + required-agent safety net | none | none | `tests/test_planner.py`, `tests/test_guardrails.py` | VERIFIED | IMPLEMENTED AND VERIFIED |
| 8.3 | Agent registry: heartbeat every 10 s, 30 s TTL, checked before dispatch | `agent:{name}:heartbeat`; prompt lists dead agents | none | none | `tests/test_self_healing.py` | VERIFIED | IMPLEMENTED AND VERIFIED |
| 8.3 | Memory: Redis incident context, ChromaDB similarity retrieval injected into the LLM | Present | none | none | Replay benchmark: `rag_done` timing recorded for every incident (retrieval runs); relevance not measured | NOT VERIFIED | IMPLEMENTED BUT NOT VERIFIED (relevance) |
| 7.2.3 | Pass: confirmed incident, then ReAct cycle, then valid TaskPlan dispatched to Triage | Present | none | none | Replay benchmark: every detected incident gets a plan and a triage result | VERIFIED | IMPLEMENTED AND VERIFIED |

## §7.2.4 / §8.4 Phase 4: specialist agents (Table 7.1)

| Ref | Requirement | Existing implementation | Gap | Required work | Verification | Initial | Final |
|---|---|---|---|---|---|---|---|
| 7.2.4 | Shared BaseAgent: 5 s polling, 10 s heartbeat (30 s TTL), result submission; agents never talk directly | `base_agent.py` | Fixed 5 s polling adds up to 5 s per hop, about 20 s per incident | Long-poll: the orchestrator answers as soon as a task is ready (5 s poll kept as the fallback) | `tests/test_dispatch_longpoll.py`, benchmark | IMPLEMENTED | IMPLEMENTED AND VERIFIED |
| T7.1 | Triage: scoring formula, ChromaDB false_positives, decision close/monitor/auto-respond/approval, FP probability | Present | Called the FP check **twice** (each a ChromaDB embedding round trip). FP probability was a constant (0.34 / 0.05). Severity double-counted | One FP check; probability from the match similarity; shared severity formula | `tests/test_agents_mttr.py` (triage tests) | PARTIALLY | IMPLEMENTED AND VERIFIED |
| T7.1 | Investigation: VirusTotal with **24 h Redis cache**, MISP, `soar-events` 24 h history, confidence score | VT / MISP / OpenSearch queries | **No VT cache**. Sources were queried one after another. OpenSearch client retried 3x with 15 s timeouts (≈60 s when the indexer is down). A missing source counted as "clean" (0.0) instead of "unknown" | 24 h VT cache; parallel lookups with bounded timeouts; `ti_confidence=None` when no source answered | `tests/test_agents_mttr.py` (investigation tests) | PARTIALLY | IMPLEMENTED AND VERIFIED (live TI blocked) |
| T7.1 | Response: Wazuh Active Response isolation + process kill; Samba via ldap3 for account disable | `response_agent.py` | Lab-side | none | lab-sim runs: kill/isolate correctly *skipped* when the alert has no process info or Wazuh agent id (`baseline-labsim-lab-3c0794`); fast unreachable-host failure tested | NOT VERIFIED | IMPLEMENTED BUT NOT VERIFIED: no process kill, account lock or isolation reached a verified state in any run (replayed alerts carry no process data; Windows VM, Wazuh AR and AD unreachable) |
| T7.1 | Containment: paramiko SSH, UFW deny, validated by active connectivity test | `containment_agent.py` + verification `check_ufw_rule` | Verification only looked for the rule in `ufw status`; **no connectivity test** | Add kernel-rule check and a TCP probe from an attacker-side host when one is configured | lab-sim benchmarks: UFW deny confirmed in the kernel chain, verified MTTR sev 1–8 mean 9.80 s (full) / 3.44 s (baseline); attacker-side TCP probe not run (no attacker VM) | PARTIALLY | IMPLEMENTED AND VERIFIED on the lab-sim target (kernel rule); connectivity probe BLOCKED (needs an attacker VM) |
| T7.1 | Notification: TheHive case, LLM report via Ollama, Slack | `notification_agent.py`, outbox | Needs TheHive + webhook | none | Outbox rows created in the benchmark; delivery blocked | NOT VERIFIED | BLOCKED BY EXTERNAL DEPENDENCY (TheHive, Slack) |
| 7.2.4 | Pass: every scenario gives a complete agent chain, TheHive case and Slack message | none | none | none | Agent chain verified in the benchmark; TheHive/Slack blocked | NOT VERIFIED | PARTIALLY VERIFIED |

## §7.2.5 / §8.5 Phase 5: self-healing, learning, dashboard

| Ref | Requirement | Existing implementation | Gap | Required work | Verification | Initial | Final |
|---|---|---|---|---|---|---|---|
| 7.2.5 | Watchdog every 10 s; dead after 3 misses (30 s); exit code + last 20 log lines; restart; requeue orphans; resume LangGraph from Redis checkpoint; Slack death alert with estimated recovery time | `watchdog.py` | Slack alert had no recovery estimate | Add estimate | `measure_self_healing.py --agent all` (triage 32.6 s, investigation 32.4, response 32.4, containment 32.3, notification 32.2, learning 31.2, orchestrator 2.2), `tests/test_self_healing.py` | IMPLEMENTED | IMPLEMENTED AND VERIFIED (Slack delivery blocked) |
| 7.2.5 | Idempotent verification: UFW rule **+ TCP connect attempt**; LDAP ACCOUNTDISABLE bit; host isolation by inter-VM ping; T+0 / T+5 / T+15; second failure escalates EXHAUSTED | `verification.py` | UFW check had no connectivity test. Checks started on a 10 s poll | Kernel + TCP checks; wake verification immediately when a change is recorded | lab-sim benchmarks; `tests/test_agents_mttr.py` (kernel rule, exact IP, attacker probe, unreachable VM never verifies); `tests/test_self_healing.py` (re-apply, EXHAUSTED escalation). **Defect found and fixed during Condition B:** unreachable Windows VM read as "process not running" (4 invalid values, marked in the results file) | PARTIALLY | IMPLEMENTED AND VERIFIED for UFW on lab-sim; process/local-account checks unit-tested only; LDAP and isolation BLOCKED; isolation check cannot tell a powered-off VM from an isolated one (REMAINING_WORK 4b) |
| 7.2.5 | Learning agent: MTTD/MTTR in Postgres, ChromaDB embedding, FP records, post-mortem, rule tuning | `learning_agent.py` | **MTTR fell back to the last agent action time when nothing was verified**, which is agent-reported success. The proposal forbids this | MTTR only from verified state; closure time stored separately and labelled | `tests/test_agents_mttr.py::test_mttr_ends_at_verification`, `::test_unverified_response_has_no_mttr` | PARTIALLY | IMPLEMENTED AND VERIFIED |
| 7.2.5 | Dashboard: 10 s incident queue, agent health grid, LLM reasoning, approval panel, healing log, MTTD/MTTR/FPR | React dashboard, all pages | No stage-latency breakdown | Add latency breakdown panel + API | `test/latency.test.jsx` (Vitest), `tests/test_latency_api.py` | IMPLEMENTED | IMPLEMENTED AND VERIFIED |
| 7.2.5 | Pass: agent dies mid-incident, restarted, checkpoint continues, verifications pass | Watchdog + checkpoint resume | none | none | `measure_self_healing.py --agent all`: all 7 components restarted in 2.2–32.6 s (< 60 s). Orphan requeue and checkpoint resume of an in-flight incident were **not** exercised by a test or a run | NOT VERIFIED | PARTIALLY VERIFIED: restart measured; mid-incident resume not demonstrated |

## §7.2.6 / §10 Evaluation

| Ref | Requirement | Existing implementation | Gap | Required work | Verification | Initial | Final |
|---|---|---|---|---|---|---|---|
| 10.2 | 12 Atomic Red Team scenarios (Table 10.1), Linux + Windows | `tools/evaluation/scenarios.py` + harness over SSH | Test numbers are placeholders; needs the victim VMs | none in code | Lab | BLOCKED | BLOCKED BY EXTERNAL DEPENDENCY |
| 10.1 | Two conditions: full system vs rule-based baseline dispatcher | `baseline-dispatcher` + `mode_control.py` | Harness MTTR read `metrics.response_complete_time`, which was unverified (see learning) | Use verified MTTR; record stage timings | `full-labsim-lab-546d7d`, `final-full-labsim-*`, `baseline-labsim-lab-3c0794` (same fixtures, 24 malicious + 12 benign, P/R/F1 1.00 in both). Baseline has no approval gate by design, so the conditions are compared on severity 1–8 | PARTIALLY | IMPLEMENTED AND VERIFIED on replayed alerts against lab-sim; Atomic Red Team lab run BLOCKED |
| 10.3 | MTTD = attack execution to incident on Kafka `incidents` | Harness: `fired_at` to `incidents.detected_at` (Kafka timestamp) | none | none | Lab | IMPLEMENTED | BLOCKED BY EXTERNAL DEPENDENCY (needs attacks on VMs) |
| 10.3 | MTTR = incident creation to verified primary action | learning agent | see learning row | fixed | lab-sim benchmarks (verified sev 1–8: full n=4 mean 9.80 s, max 12.11 s) | PARTIALLY | IMPLEMENTED AND VERIFIED (lab-sim, Linux UFW); Windows BLOCKED |
| 10.3 | Precision, recall, F1; self-healing recovery; TI confidence routing | `compute_metrics.py`, `measure_self_healing.py` | none | none | Replay benchmark (P/R/F1 on synthetic alerts), self-healing run | NOT VERIFIED | IMPLEMENTED AND VERIFIED (synthetic alerts); lab-ground-truth blocked |
| 10.5 | Retrieval relevance; FP suppression (-2); reasoning chain references retrieved cases | ChromaDB + decision_logs | none | none | FP discount: `tests/test_pipeline.py::test_false_positive_history_discounts`, `tests/test_agents_mttr.py::test_triage_applies_memory_fp_discount_once`; retrieval relevance not measured | NOT VERIFIED | PARTIALLY IMPLEMENTED (relevance metric missing) |
| 7.2.6 | ChromaDB pre-seeded with synthetic incidents | `scripts/orchestrator/seed_chromadb.py`, `start.ps1 -Seed` | none | none | Seed run | IMPLEMENTED | IMPLEMENTED AND VERIFIED |

## §7.3 / §11 Integration and tools

| Ref | Requirement | Status | Notes |
|---|---|---|---|
| 7.3 | One repo, shared contracts, Docker Compose, credentials only in `.env` | IMPLEMENTED AND VERIFIED | `.env` is git-ignored; CI has a tracked-secrets check. |
| 11 | Wazuh, Elasticsearch, Suricata, MISP, TheHive | BLOCKED BY EXTERNAL DEPENDENCY | Lab-side services. |
| 11 | Ollama + Qwen 2.5 14B, ChromaDB, FastAPI, Kafka, Redis, PostgreSQL, Docker, scikit-learn, paramiko | IMPLEMENTED AND VERIFIED | All run in the stack; Qwen 2.5 14B is the default model. |
| 11 | Atomic Red Team | BLOCKED BY EXTERNAL DEPENDENCY | Must be installed on the victim VMs. |

## Summary of what this audit changed

The full list with evidence is in
[PERFORMANCE_OPTIMIZATION_REPORT.md](PERFORMANCE_OPTIMIZATION_REPORT.md) and
[REMAINING_WORK.md](REMAINING_WORK.md).

### Targets against measured evidence

| Target | Result | Evidence |
|---|---|---|
| MTTD < 60 s (attack execution → `incidents`) | **NOT MEASURED** (blocked by the lab). The PROTEGO part (alert in → incident out) is 0.38 s mean, 3.3 s max | Performance report §4 |
| MTTR < 8 min, severity 1–8 (verified state) | **MET on lab-sim for the Linux UFW response**: n=6, mean 10.1 s, max 12.1 s. Not demonstrated for Windows, the real VMs, or kill/lock/isolate | §5 |
| Pipeline < 15 s | **MET**: max 3.3 s over 36 incidents | §6 |
| Precision > 0.85, every scenario detected | **MET on replayed alerts**: P/R/F1 1.00 (benign set small) | §9 |
| Self-healing < 60 s | **MET** for all 7 components (2.2–32.6 s, n=1 each); mid-incident resume not demonstrated | §10 |

### Defects found while gathering evidence (all fixed, with tests)
- An inventory host given by name did not protect its IP, so the lab-sim victim blocked itself. Fixed; the final run shows the block refused.
- An unreachable Windows VM was verified as "process not running". Fixed; the four affected baseline values are marked invalid.
- The enricher built its LDAP filter from the alert's user name without escaping it. Fixed with `escape_filter_chars`, as verification already did.

Tests at the end of this work: backend 253 passed, 1 skipped (needs `chromadb`), against a throw-away PostgreSQL; frontend 35 passed; prompt-injection suite 18/18 defended.
