# PROTEGO: remaining work

What is still open after the proposal-compliance and MTTD/MTTR work (December 2026).
Each item gives the reason it is open, what has to happen, and who can do it.
Evidence for what *is* done is in [PROPOSAL_COMPLIANCE_AUDIT.md](PROPOSAL_COMPLIANCE_AUDIT.md)
and [PERFORMANCE_OPTIMIZATION_REPORT.md](PERFORMANCE_OPTIMIZATION_REPORT.md).

Priority levels:

- **BLOCKING**: the proposal's evaluation (§10) cannot be completed without it.
- **HIGH PRIORITY**: needed for the final demonstration or for a claimed target.
- **MEDIUM PRIORITY**: improves the result or the evidence; nothing depends on it.
- **LOW PRIORITY**: tidy-up.

## BLOCKING

### 1. Bring the VirtualBox lab back online and point `.env` at it
- **Why open:** none of 192.168.56.10/.11/.13/.20/.30 answered from the Docker host during this work. Without the lab there is no Wazuh indexer to poll, no attacks to execute, and no real victim to verify against.
- **To do:**
  1. Start the Wazuh manager/indexer, MISP, TheHive, Samba AD, linux-victim and win-victim.
  2. Check the host-only network from the Docker host (`docker exec verification python -c "import socket; socket.create_connection(('192.168.56.20', 22), 3)"`).
  3. Put the platform's public key in `~soar/.ssh/authorized_keys` on both victims (`secrets/id_ed25519.pub`).
- **Who:** team (manual).

### 2. Install the PROTEGO Wazuh rules and push integration on the manager
- **Why open:** the custom rules the detection engine maps (`100200`–`100750`) were not in the repository. They are now in `deploy/wazuh/local_rules.xml`, but they have not been loaded into a real manager. Push ingestion (`custom-protego`) is also untested against a real manager.
- **To do:** follow `deploy/wazuh/README.md`:
  1. Copy the rules and the integration script.
  2. Set `INGEST_TOKEN` in `.env` and in `ossec.conf`.
  3. Restart the manager.
  4. Run `wazuh-logtest` with one log line per scenario.
- **Who:** team (manual, needs manager root).

### 3. Run the 12 Atomic Red Team scenarios, Condition A vs Condition B
- **Why open:** depends on 1 and 2. MTTD in the proposal starts at *attack execution*. The replay benchmark starts at alert generation and cannot measure Wazuh's own delay (agent → manager → indexer).
- **To do:** with the lab up:
  1. `.\tools\run-tools.ps1 -Task evaluate-full`, then `-Task evaluate-baseline`, then `-Task metrics -Compare "<full> <baseline>"`. Use at least three repetitions per scenario.
  2. Also run `.github/workflows/lab-benchmark.yml` on a self-hosted runner in the lab.
- **Who:** team (manual).

## HIGH PRIORITY

### 4. Measure MTTR on the real victims (Linux and Windows)
- **Why open:**
  - Verified MTTR was measured only on the lab-sim Linux container (`deploy/labsim`), and only for **UFW blocks**. That host is real Linux with real UFW, but it is not the lab VM.
  - Process kill and local account lock were **not exercised** on lab-sim: the replayed lab alerts carry no process name or PID (the Response agent correctly skipped the kill: "no process information in the alert"), and no planned incident chose `disable_account` without approval.
  - Windows primitives (process kill over OpenSSH, isolation through Wazuh Active Response) and AD account disable have no verified run at all.
- **To do:**
  1. After items 1 and 3, run `bench --fixtures lab --benign --repeat 3` without `--linux-host`, and read `mttr_verified_s` by environment.
  2. Fire the Atomic tests that leave a running process (T1059 reverse shell) so the Wazuh alert carries `data.process`.
- **Who:** team.

### 4a. Unreachable hosts were reported as "process not running" (fixed; needs a lab re-check)
- **What happened:** in the Condition B run, four Windows `process_killed` checks were marked verified while win-victim was unreachable. The SSH error text contains no process name, so the old check read "not running". The four values are listed as invalid in `tools/benchmark/results/baseline-labsim-lab-3c0794.md`.
- **Fixed:** `check_process_killed` now requires a sentinel printed on the VM; without it the result is unknown. `check_account_disabled` (local) does the same. Tests are in `tests/test_agents_mttr.py`.
- **Still open:** the fix is unit-tested and deployed, but it has not been run against a real reachable Windows VM (the `tasklist ... & echo` form needs the cmd shell, which is the OpenSSH default on Windows).
- **Who:** team, with item 1.

### 4b. Host isolation cannot tell "isolated" from "powered off"
- **Why open:** `check_host_isolation` counts an unreachable host as isolated. If `MONITOR_VM_NAME` is not set, the probe comes from the verification container, so a crashed or powered-off VM also passes.
- **To do:**
  1. Set `MONITOR_VM_NAME` in the lab.
  2. Better: also require that the Wazuh manager still reports the agent as `active` (isolation keeps the manager channel open), and return "unknown" when it does not.
- **Who:** developer, then team to verify.

### 5. Connectivity proof for UFW blocks
- **Why open:** `verification.check_ufw_rule` now checks the kernel rule. It also tries a TCP connect *from the attacker VM*, but only when `ATTACKER_VM_NAME` is set and the blocked IP is that VM's address. In the replay benchmark the attacker addresses are synthetic, so only the kernel-rule check ran.
- **To do:** set `ATTACKER_VM_NAME=kali` (or whichever lab VM fires the attacks) and add it to `VM_INVENTORY` with SSH access.
- **Who:** team.

### 6. TheHive and Slack delivery
- **Why open:** no TheHive instance and no Slack webhook were reachable. Outbox rows are written, but delivery is unproven.
- **To do:** set `THEHIVE_URL`, `THEHIVE_API_KEY` and `SLACK_WEBHOOK_URL`, then run `python -m shared.thehive_check`.
- **Who:** team (credentials).

### 7. Analyst approval time is part of MTTR for severity 9–10
- **Why open:** MTTR for approval-gated incidents includes the human decision. The benchmark never approves anything, by design. The < 8 min target applies to severity 1–8.
- **To do:**
  1. Measure approval-gated MTTR in a live session with an analyst approving through the dashboard.
  2. Report the approval wait separately (`metrics.approval_wait_seconds`, `/api/metrics/latency` segment `approval_wait`).
  3. Slack delivery (item 6) is what makes this time short in practice.
- **Who:** team.

## MEDIUM PRIORITY

### 8. Severity 9–10 bursts queue on the single GPU
- **Why open:**
  - All severity 9–10 incidents go to the LLM, because they need reasoning and approval.
  - The GPU serves one call at a time, about 13–17 s each with Qwen 2.5 14B. A burst of 9 such incidents (the lab fixture fires them 2 s apart) therefore waits up to about 3 minutes for its plan (`full-labsim-lab-546d7d`: plan_s max 183 s).
  - Severity 1–8 incidents are now served first (`PrioritySlots`), so the < 8 min target is not affected. Approval-gated incidents then wait for a human anyway.
- **To do (options, none adopted without evidence):**
  1. A second GPU or an Ollama host with more VRAM.
  2. A smaller model for severity 9–10 *proposals*. The approval gate stays, but a quality evaluation like `tools/benchmark/llm_decision_time.py` must pass first.
  3. Correlate a burst from one source into one incident before planning.

### 8a. Containment on unreachable firewalls (mostly fixed)
- Per-VM blocks now probe reachability first (`shared.lab.ssh_reachable`, 2 s, down state remembered for 30 s), and verification runs in parallel. Containment on lab-sim took 2–13 s.
- **Still open:** the result is "failed" when any firewall VM is unreachable, even though the block on the reachable VM is verified. The benchmark shows this as `failed` next to a verified MTTR. A "partial" status would read better.

### 8b. Response agent reports success when every action was skipped
- In the baseline run, `isolate_host` (no Wazuh agent id) and `kill_process` (no process info) were skipped, and the task still returned `success: true` with `actions_count: 0`.
- This does not affect MTTR, which comes only from verification. It does make the agent log and the bench table say "ok" for a no-op.
- **To do:** return a distinct `skipped` status, and check how the orchestrator treats it before changing `success`.

### 9. Ollama on Windows: CUDA load failures at small context sizes
- **Why open:**
  - Ollama 0.40.22 on this host crashed (`0xc0000409`, CUDA "shared object initialization failed") when loading `qwen2.5:14b` with `num_ctx` 2048 or 4096.
  - It loaded reliably with 8192 and with the default.
  - All clients now share `OLLAMA_NUM_CTX=8192` (so the model is never reloaded), and the warm-up retries.
- **To do:** if decision latency matters more, test a newer Ollama build, or a quantisation that fits fully in 8 GB of VRAM. Any model change needs the quality evaluation in the performance report.

### 10. Proposal-faithful ReAct: tools the model chooses itself
- **Why open:**
  - Retrieval (similar incidents, false-positive check, agent registry) is done before the LLM call, not chosen by the model.
  - The only observation fed back to the model is a rule violation, with one revision turn.
  - This was chosen for latency: each extra 14B turn costs about 13 s.
- **To do:** if the committee requires it, add an optional `get_more_context` action that is allowed at most once per incident, and measure its effect on plan quality and MTTR.

### 11. Memory and retrieval quality evaluation (§10.5)
- **Why open:**
  - Retrieval runs on every LLM-planned incident (`rag_done` timing).
  - Nothing measures relevance, for example precision@2 of retrieved cases against analyst labels.
- **To do:** label 20 historical incidents with their "right" similar cases and compute precision@2 from `decision_logs`.

### 12. ILM / retention policies on the indexer
- **Why open:** `tools/elasticsearch/ilm-policies.sh` exists but was not applied (indexer down).
- **To do:** `docker compose --profile tools run --rm es-init` once the indexer is reachable.

## LOW PRIORITY

### 13. Deprecation warnings
- redis-py `retry_on_timeout`, `datetime.utcnow()`, `authlib.jose`. None affects behaviour.

### 14. kafka-python 2.0.6 advisory
- Already tracked in `docs/TESTING.md`. Upgrading needs a pipeline-wide regression run.

### 15. Old metrics rows
- `metrics` rows written before this change have `mttr_verified = NULL`, and some of them hold an unverified MTTR.
- The dashboard and API now average only verified rows and report the old ones as a separate count. If the team wants a clean table, they can be recomputed from `expected_state.first_ok_at`. Nothing was deleted.

### 16. Stray UFW rule on the lab-sim container
- `ufw status` on `linux-sim` lists `DENY IN 172.18.0.27` (the container's own address). Two T1565 incidents created it before the protected-IP fix in `shared/lab.py` (hostnames are now resolved before the protection check, with a test).
- It is harmless: the container's traffic to itself goes over loopback, which UFW allows by default, and the benchmark only uses 198.18.x addresses. It is left as evidence. `docker compose --profile labsim up -d --force-recreate linux-sim` resets it.

### 17. Baseline dispatcher has no approval gate
- By design (proposal §10.1 contrast case, unchanged), `tools/baseline-dispatcher` executes severity 9–10 actions without approval.
- Run it only in the lab. Compare the two conditions only on severity 1–8, where both auto-respond.
