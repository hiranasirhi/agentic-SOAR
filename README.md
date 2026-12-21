# PROTEGO: Agentic SOAR Platform

An autonomous Security Orchestration, Automation and Response platform:
a Kafka detection pipeline feeds an LLM orchestrator (LangGraph + Qwen2.5
via Ollama + ChromaDB memory), which plans work for six specialist agents.
The platform heals itself at two levels (watchdog + verification).

Earlier, the code ran split across three laptops over Tailscale (pipeline /
agents / orchestrator + VMs). It now runs on **one host** from a single
`docker-compose.yml`.

## Architecture

```
 Lab VMs (VirtualBox, host-only network)                     Host (Docker)
 ┌──────────────────────────────┐
 │ Wazuh manager + indexer      │──alerts──▶ wazuh-poller ─▶ raw-alerts
 │ Suricata (via Wazuh agent)   │                              │
 │ MISP · TheHive · Samba AD    │                          normalizer ─▶ normalized-events
 │ Linux victim · Windows victim│                              │
 └──────────────▲───────────────┘                          enricher ─▶ enriched-events ─▶ es-writer ─▶ soar-events (indexer)
                │ SSH / Wazuh API / LDAP                       │
                │                                       detection-engine ─▶ incidents
 ┌──────────────┴───────────────┐                              │
 │ response · containment       │◀──HTTP poll── orchestrator (FastAPI :8000)
 │ triage · investigation       │               LangGraph ─ Ollama qwen2.5:14b (host GPU)
 │ notification · learning      │               ChromaDB memory · Redis checkpoints
 └──────────────────────────────┘                              │
   watchdog (docker.sock) · verification (T+0/5/15) · dashboard-api (:8001)
   Postgres (durable record) · Redis (live state) · dlq-handler · pipeline-monitor
```

| Layer | Services |
|---|---|
| 1 Telemetry | Wazuh, Suricata, MISP, VirusTotal, Samba AD, victim VMs (outside Docker) |
| 2 Pipeline | `wazuh-poller`, `normalizer`, `enricher`, `detection-engine`, `es-writer`, `dlq-handler`, `pipeline-monitor` |
| 3 Brain | `orchestrator` |
| 4 Agents | `triage`, `investigation`, `response`, `containment`, `notification`, `learning` |
| 5 Self-healing | `watchdog`, `verification`; `dashboard-api` serves the dashboard |

## Quick start

1. **Prerequisites**
   - Docker Desktop.
   - [Ollama](https://ollama.com) on the host, then `ollama pull qwen2.5:14b`.
   - The lab VMs booted on a VirtualBox host-only network.
2. **Configure**
   ```powershell
   copy .env.example .env      # then fill every line marked  <-- SET
   mkdir secrets
   # private key whose public half is in authorized_keys on the lab VMs:
   copy C:\path\to\id_ed25519 secrets\id_ed25519
   ```
   - `VM_INVENTORY` lists the VMs the platform may act on. `name` must equal the Wazuh agent name.
   - On each VM, `VM_SSH_USER` needs passwordless `sudo` for `ufw`, `kill`, `pkill`, `usermod`, `chage` and `passwd`.
3. **Start**
   ```powershell
   .\start.ps1 -Seed          # first run: builds images, seeds ChromaDB
   .\start.ps1                # later runs
   .\stop.ps1                 # stop (data kept) | .\stop.ps1 -Wipe for a clean slate
   ```
4. **Check**
   - **Dashboard: https://localhost** (Caddy, HTTPS; see [docs/TLS_DEPLOYMENT.md](docs/TLS_DEPLOYMENT.md)). Direct, local only: http://localhost:8001 (API docs at `/docs`).
   - Orchestrator: http://localhost:8000/docs
   - Status of everything: `GET http://localhost:8001/api/status`
5. **Smoke test without the VMs**
   - With `pip install kafka-python`, run `python tools\mock_producer.py`. It publishes alerts to `raw-alerts` through `localhost:9092`.
   - Watch the result with `docker compose logs -f detection-engine orchestrator triage`.

## How an incident flows

1. **Detection.**
   - `detection-engine` maps the rule to MITRE ATT&CK and scores anomalies with an Isolation Forest.
   - It correlates kill-chain stages per source IP over 15 minutes and computes `composite_severity`.
   - It then publishes the incident to `incidents`.
2. **Planning.**
   - The orchestrator takes a dedup lock and sets `orchestrator:inflight:{id}`.
   - It stores `incident:{id}` in Redis and inserts the incident into Postgres.
   - It runs the LangGraph flow (prepare → fast path | validated policy | LLM reasoning → validate). The flow is checkpointed in Redis, so a crash resumes mid-reasoning.
     - **Fast path** (severity 1-3): triage + notification, no LLM.
     - **Validated policy** (`services/orchestrator/planner.py`): a known technique with a playbook, severity 4-8, single stage, no anomaly, no critical asset, no privileged account, no false-positive match, no injection flags. No LLM. Turn off with `POLICY_FAST_PATH=false`.
     - **LLM** (everything else): `qwen2.5:14b` returns a compact decision (severity, approval, agents, primitives, reasoning) that Python expands into the plan. Rule violations go back to the model as an observation for one revision turn.
   - If Ollama is unavailable, it falls back to a rule-based plan.
3. **Safety nets.** Python enforces the required agents for each severity band:
   - 1-3: triage + notification
   - 4-5: + investigation
   - 6-8: + response + containment
   - 9-10: the same, with approval required
   Notification always runs last, so it can report the final outcome.
4. **Dispatch.**
   - Agents long-poll `GET /agents/{name}/tasks?wait=20` and receive one task at a time, once its dependencies have finished. The request returns as soon as a task is ready (`AGENT_LONG_POLL_SECONDS`, `0` = plain polling).
   - Triage and investigation run in parallel. Response and containment wait for both.
   - A failed task immediately cancels the tasks that depend on it (cascade).
   - Triage and investigation findings (`confirmed_severity`, `ti_confidence`, lateral movement) are merged into the incident, so later agents receive them.
5. **Human in the loop.**
   - Triage decides: close, monitor, auto-respond, or require human approval. Severity 9-10 always needs approval.
   - Response and containment never start before triage and investigation have reported.
   - When approval is needed, the orchestrator stores one row in `approval_requests` with the exact action, its parameters and a checksum. LangGraph stops at an interrupt before the response (thread = incident ID, saved in Redis).
   - The analyst decides in the dashboard. The orchestrator checks the analyst's signed session itself; the decision covers only the stored action.
   - Approve: LangGraph resumes from its checkpoint and the stored action is released. Reject, or no decision within `APPROVAL_TIMEOUT_SECONDS`: the actions are dropped and the incident is still reported.
   - Waiting requests survive a restart: they live in PostgreSQL and are re-attached on startup.
6. **Action.**
   - `response` acts on the victim: UFW block, Wazuh isolation, account disable (AD, or local Linux lock), process kill.
   - `containment` blocks the attacker on every VM marked `"firewall": true`.
   - Both write `expected_state` rows.
7. **Verification.**
   - `verification` re-checks every change at T+0, T+5 and T+15 minutes. An agent that records a change wakes it, so the T+0 check runs at once. A UFW block counts only when the kernel rule is present; when the attacker is a lab VM (`ATTACKER_VM_NAME`), it must also fail to connect.
   - On the first drift it re-applies the change. On the second it escalates (Slack, `alerts:drift_detected`, `healing_events`).
8. **Close and learn.**
   - When every task is finished, the plan is archived and the incident is closed.
   - `learning` then writes the `metrics` row and stores the incident in ChromaDB. MTTR runs from incident creation to the first check Verification confirmed in the environment. An incident with nothing verified has no MTTR (`mttr_verified = false`); its time to close is stored separately (`closure_seconds`).
   - Every stage is timed in `incident_timings` (from the alert's own timestamp to `closed`). See `GET /api/metrics/latency` and the dashboard's Metrics page.
   - It also writes a post-mortem and rule-tuning recommendations, and marks the incident `learned`.

## Safety rules

| Proposal rule | Implementation |
|---|---|
| Never block private IPs | `shared/lab.py: block_policy()`. Private ranges are refused unless `ALLOW_PRIVATE_IP_BLOCKING=true`, which is needed in the lab because the attacker VM is private. `PROTECTED_IPS` and every VM in `VM_INVENTORY` are **never** blockable. |
| Never disable an account with null TI | Response skips and flags `escalate` when `ti_confidence` is null or < 0.5. |
| Human approval | PostgreSQL approval record, checked by the dispatcher and again by the agent, which runs only the approved parameters. |
| Approval for severity ≥ 9 or a privileged account | `shared/plan_policy.py`, applied by the orchestrator to every plan whatever the model wrote. The model can also not lower the severity or add unknown agents. |
| Never disable protected accounts or kill system processes | `shared/action_policy.py`: built-in list plus `PROTECTED_ACCOUNTS` / `PROTECTED_PROCESSES`; names are validated before any shell, cmd.exe or LDAP sees them. |
| Alert data is data, not instructions | `shared/untrusted.py` fences incident data in every LLM prompt and flags injection attempts; see [docs/PROMPT_INJECTION_SECURITY.md](docs/PROMPT_INJECTION_SECURITY.md). |

An action refused by policy, or one that doesn't apply (for example UFW on a Windows host), is reported as **skipped**, not failed.

## Self-healing

- **Watchdog**
  - Every 10 s it checks agent heartbeats (`agent:{name}:heartbeat`, 30 s TTL).
  - A dead container is restarted through the Docker socket and the recovery time is logged to `healing_events`.
  - Orphaned tasks are requeued.
  - If the orchestrator goes down, it is restarted and interrupted incidents are resumed from their LangGraph checkpoint (`POST /checkpoints/resume`). The orchestrator also resumes in-flight incidents on startup.
- **Stale tasks.** The orchestrator itself returns `running` tasks that exceed their lease to `pending`.
- **Pipeline monitor.** It reports consumer lag and a heartbeat marker's round trip (raw-alerts → … → `pipeline-heartbeat-ack`) to Redis `pipeline:status`.

## Dashboard (port 8001)

Open http://localhost:8001. The dashboard is a React app (source in
`services/dashboard_api/frontend`, built bundle in `services/dashboard_api/static/dist`)
served by the FastAPI `dashboard-api` container, so Docker needs no Node.js.

- **Public website** (`#/`): what PROTEGO is and how it works. No login needed.
- **Sign in / Request an account** (`#/signin`, `#/signup`). Sign-up creates a *pending, read-only* account
  that an administrator activates on the Users page. Set `DASHBOARD_SIGNUP=off` to close sign-up.
- **Dashboard pages** (sign-in required): Overview, Incidents (queue + live alerts), Approvals,
  Metrics, Agent Health, Learning Agent, Verification, Self-Healing & System, and for administrators Users and Audit Log.
  Every page reads live data from PostgreSQL, Redis, Kafka and ChromaDB and refreshes every 10 seconds.
- **Roles:** administrator (everything), analyst (approve/reject, notes, ownership, false alarms), viewer (read-only).
  The built-in `admin` and `analyst` users come from `DASHBOARD_ADMIN_PASSWORD` / `DASHBOARD_ANALYST_PASSWORD`;
  with both empty there is no login, and nobody can approve or reject.
- **Sessions** are stored in PostgreSQL and signed with `DASHBOARD_SESSION_SECRET` (set a long random value): they expire (`SESSION_MAX_HOURS`, `SESSION_IDLE_MINUTES`) and can be revoked. Passwords of sign-up accounts are stored as scrypt hashes.
- **Two-step verification (TOTP) and single sign-on (OpenID Connect)**: see [docs/SSO_AND_MFA.md](docs/SSO_AND_MFA.md). Each user manages MFA and sessions on *Account security* (shield icon in the sidebar).
  Sign-in and sign-up are rate-limited per client and globally; sign-ins, account changes, decisions and report downloads go to `audit_log`.
- **Other machines:** reach it through the HTTPS proxy (`PROXY_BIND`, `PROTEGO_HOSTNAME`, `CADDY_TLS`). Keep `DASHBOARD_BIND=127.0.0.1`.
- **Scripts:** POST requests to `/api/...` need the header `X-Protego: 1`.
- **Changing the UI:** `cd services/dashboard_api/frontend && npm install && npm run build`, then rebuild `dashboard-api`.

## Dashboard API

| Panel | Endpoint |
|---|---|
| Incident queue | `GET /api/incidents?status=&min_severity=&max_severity=&q=&sort=newest\|oldest\|severity&assigned=&limit=&offset=` |
| Incident detail (plan, results, actions, decision log, verification, post-mortem) | `GET /api/incidents/{id}` |
| Agent health grid | `GET /api/health/agents` |
| LLM reasoning log | `GET /api/reasoning` |
| Approvals | `GET /api/approvals`, `GET /api/approvals/{id}`, `POST /api/approvals/{id}/approve`, `POST /api/approvals/{id}/reject` |
| Timeline | `GET /api/incidents/{id}/timeline` |
| Mark false positive | `POST /api/incidents/{id}/false_positive` |
| Healing log / drift | `GET /api/healing/events`, `GET /api/verification/drift` |
| Metrics | `GET /api/metrics/summary`, `GET /api/metrics/mttd_mttr` |
| Platform status | `GET /api/status` |
| DLQ / rule tuning | `GET /api/failed_events`, `GET /api/rule_tuning` |
| Overview, activity, learning | `GET /api/overview`, `GET /api/activity`, `GET /api/learning`, `GET /api/agents/activity` |
| Metric trends | `GET /api/metrics/trend?days=` |
| PDF report | `GET /api/incidents/{id}/report.pdf` |
| Ownership | `GET /api/assignees`, `POST /api/incidents/{id}/assign` |
| Accounts | `GET /api/session`, `POST /api/login`, `POST /api/register`, `POST /api/logout`, `GET /api/users`, `POST /api/users/{username}` (admin) |
| MFA | `POST /api/mfa/verify`, `GET /api/mfa/status`, `POST /api/mfa/enroll`, `POST /api/mfa/confirm`, `POST /api/mfa/recovery`, `POST /api/mfa/disable`, `POST /api/users/{username}/mfa_reset` (admin) |
| Sessions | `GET /api/account/sessions`, `POST /api/account/sessions/revoke`, `POST /api/users/{username}/sessions_revoke` (admin) |
| Single sign-on | `GET /api/auth/oidc/start?next=`, `GET /api/auth/oidc/callback` |
| Integrations and backups | `GET /api/integrations` (TheHive health, Slack, last backup) |
| Audit log | `GET /api/audit` (admin) |

## TheHive and Slack

Set `THEHIVE_URL`, `THEHIVE_API_KEY` and `SLACK_WEBHOOK_URL` in `.env` (never in code). Check TheHive with `docker compose exec notification python -m shared.thehive_check`; errors are classified (unreachable, authentication, licence, permission, …) and shown on the System page. See [docs/THEHIVE_INTEGRATION.md](docs/THEHIVE_INTEGRATION.md).

- Every service writes events to the `notification_events` table. The notification agent delivers them and retries after an outage, so an outage never blocks an incident. The same event is never stored twice.
- **TheHive:** one case per confirmed incident (`thehive_cases`), updated at every step. The version is detected first (5 or 4) and the matching case format is used.
- **Slack:** new incident, approval needed, decision, response result, self-healing and escalation. Slack only informs; decisions are made in the dashboard.

Orchestrator endpoints (all need `Authorization: Bearer <dashboard session>`): `GET /api/v1/approvals`, `GET /api/v1/approvals/{id}`, `POST /api/v1/approvals/{id}/approve`, `POST /api/v1/approvals/{id}/reject`, `GET /api/v1/incidents/{id}/timeline`.

## Evaluation (proposal §10)

```powershell
.\tools\run-tools.ps1 -Task build
.\tools\run-tools.ps1 -Task evaluate-full                 # 12 Atomic Red Team scenarios, LLM orchestrator
.\tools\run-tools.ps1 -Task evaluate-baseline             # same scenarios, rule-based baseline-dispatcher
.\tools\run-tools.ps1 -Task metrics -Compare "full-xxxx baseline-yyyy"
.\tools\run-tools.ps1 -Task self-healing -Agent all       # kill each agent, measure watchdog recovery
```

**Replay benchmark** (`tools/benchmark`). This replays the 12 scenarios as Wazuh-shaped alerts into `raw-alerts`, then follows every incident to verification and close. It reports precision, recall and F1, MTTD/MTTR percentiles and the per-stage breakdown, split by environment. Slow and failed runs are included.

```bash
docker compose --profile tools run --rm bench --fixtures lab --benign --repeat 3 --label full
docker compose --profile tools run --rm bench --fixtures lab --linux-host linux-sim   # lab-sim victim, see deploy/labsim
```

Results go to `tools/benchmark/results/`. The lab benchmark also runs as a manual or scheduled workflow on a self-hosted lab runner (`.github/workflows/lab-benchmark.yml`). Push ingestion from Wazuh, as an alternative to polling, is in `deploy/wazuh/`.

The harness switches modes itself:
- It stops the orchestrator and starts `baseline-dispatcher`, which answers under the same `orchestrator` hostname.
- It pauses the watchdog's orchestrator check while in baseline mode.

## Security and operations

| Topic | Document |
|---|---|
| Tests and CI (pytest, Vitest, GitHub Actions) | [docs/TESTING.md](docs/TESTING.md) |
| HTTPS reverse proxy, headers, service boundaries | [docs/TLS_DEPLOYMENT.md](docs/TLS_DEPLOYMENT.md) |
| Sessions, MFA, single sign-on, break-glass access | [docs/SSO_AND_MFA.md](docs/SSO_AND_MFA.md) |
| Prompt-injection threat model, guardrails and test results | [docs/PROMPT_INJECTION_SECURITY.md](docs/PROMPT_INJECTION_SECURITY.md) |
| PostgreSQL and ChromaDB backups, restore | [docs/BACKUP_AND_RESTORE.md](docs/BACKUP_AND_RESTORE.md) |
| TheHive connection, licence, health check | [docs/THEHIVE_INTEGRATION.md](docs/THEHIVE_INTEGRATION.md) |
| Logo files | [docs/LOGO_ASSETS.md](docs/LOGO_ASSETS.md) |
| Proposal compliance audit | [docs/PROPOSAL_COMPLIANCE_AUDIT.md](docs/PROPOSAL_COMPLIANCE_AUDIT.md) |
| MTTD/MTTR optimisation, measurements | [docs/PERFORMANCE_OPTIMIZATION_REPORT.md](docs/PERFORMANCE_OPTIMIZATION_REPORT.md) |
| Remaining work | [docs/REMAINING_WORK.md](docs/REMAINING_WORK.md) |

## Testing

```bash
python -m pytest                                   # backend (set TEST_POSTGRES_DSN for the database tests)
cd services/dashboard_api/frontend && npm test     # frontend
python -m security.prompt_injection.run            # prompt-injection suite (mock adversary)
```

GitHub Actions (`.github/workflows/ci.yml`) runs all three, plus lint, a Compose check, a tracked-secrets check and a dependency audit. Details: [docs/TESTING.md](docs/TESTING.md).

## Repository layout

```
docker-compose.yml        the whole platform
.env.example              every setting, documented
database/init.sql         idempotent schema (re-applied by db-migrate on every start)
shared/                   settings (env), constants, models, lab inventory + IP policy,
                          sessions, prompt-injection guardrails (untrusted, plan_policy, action_policy)
services/<service>/       one folder per container; all images build from the repo root
services/backup/          scheduled PostgreSQL + ChromaDB backups, restore tool
deploy/                   Caddy (HTTPS) config, certificate folder, Keycloak realm script
security/prompt_injection/  attack scenarios and the evaluation harness
tests/                    backend test suite (pytest)
scripts/                  ChromaDB seeding + diagnostics
tools/                    mock producers, evaluation harness, baseline dispatcher
```

## Troubleshooting

| Symptom | Check |
|---|---|
| Orchestrator always uses the "fallback" planner | Ollama isn't reachable. Run `curl http://localhost:11434/api/tags` on the host; `OLLAMA_URL` must be `http://host.docker.internal:11434`. |
| No incidents | `docker compose logs wazuh-poller`: `WAZUH_INDEXER_URL` and credentials. Then check the normalizer and detection-engine logs. |
| Response/containment always "skipped" | `VM_INVENTORY` names/IPs, `ALLOW_PRIVATE_IP_BLOCKING`, `secrets/id_ed25519`, sudo rights on the VM. |
| Verification shows "not verified" | SSH from the container to the VM; `AD_SERVER` for account checks. |
| Watchdog never restarts anything | Docker Desktop must expose `/var/run/docker.sock` (default on Docker Desktop with WSL2). |
| Existing database is missing new columns | `docker compose up db-migrate` (it runs automatically on `up`). |
| `db-migrate` exits 2: `password authentication failed` | The `postgres-data` volume was created with another password. Reset it in place: `docker compose exec postgres sh -c 'psql -U "$POSTGRES_USER" -d postgres -c "ALTER USER \"$POSTGRES_USER\" WITH PASSWORD '"'"'$POSTGRES_PASSWORD'"'"'"'` |
| Orchestrator logs `model '...' not found` | `ollama pull <OLLAMA_MODEL>`. Until then plans come from the rule-based fallback and Notification writes a template report. |
| ChromaDB `Nothing found on disk` after seeding | `docker compose restart orchestrator` (`start.ps1 -Seed` does this). |
| `docker compose up -d --build <service>` fails with "container is running" or "name already in use" | The watchdog restarted the container while Compose was replacing it. Pause it for the redeploy: `docker compose exec redis redis-cli set watchdog:paused:orchestrator 1 EX 600` (use the agent's name for an agent), redeploy, then `... del watchdog:paused:orchestrator`. If a container was left named `<id>_<name>`, remove it with `docker rm -f`. |
| Ollama `0xc0000409` / "CUDA error: shared object initialization failed" | On some Windows/Ollama builds, `qwen2.5:14b` fails to load with small contexts (2048, 4096). Keep `OLLAMA_NUM_CTX=8192` (the default); the orchestrator's warm-up retries. |
| LLM plans time out while reports are being written | Incident planning has priority on the GPU (`shared/llm_gate.py`). Check that notification and learning are on the current build, and look at `OLLAMA_REPORT_MAX_TOKENS`. |
