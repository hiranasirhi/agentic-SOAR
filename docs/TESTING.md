# Testing

PROTEGO has three automated suites, all run by GitHub Actions on every pull request to `main` and on every push to `main`, `dev` and `feature/**`:

| Suite | Tool | Where | Count |
|---|---|---|---|
| Backend | pytest (+ a throw-away PostgreSQL) | `tests/` | 254 tests |
| Frontend | Vitest + React Testing Library (jsdom) | `services/dashboard_api/frontend/test/` | 35 tests |
| Prompt injection | own harness, mock adversary | `security/prompt_injection/` | 18 scenarios |

## Running the backend tests

The tests never touch the live `soar_db`. Database tests create a new database named `protego_test_<random>`, load `database/init.sql` into it twice (to prove the migrations are idempotent), and drop it at the end. Without `TEST_POSTGRES_DSN` they are skipped.

**With Docker only** (what was used on 2026-12-10):

```bash
docker network create protego-test
docker run -d --name protego-testdb --network protego-test -e POSTGRES_PASSWORD=test-only postgres:15-alpine
docker build -t protego-test-runner -f- . <<'EOF'
FROM python:3.12-slim
COPY requirements-test.txt /req/
COPY services/dashboard_api/requirements.txt /req/services/dashboard_api/
COPY services/agents/requirements.txt /req/services/agents/
RUN pip install --no-cache-dir -r /req/requirements-test.txt
WORKDIR /src
EOF
docker run --rm --network protego-test -v "$PWD:/src" \
  -e TEST_POSTGRES_DSN="host=protego-testdb port=5432 user=postgres password=test-only dbname=postgres" \
  protego-test-runner python -m pytest
docker rm -f protego-testdb && docker network rm protego-test
```

Mount an empty file over `/src/.env` (`-v /path/to/empty:/src/.env:ro`) so that modules calling `load_dotenv()` cannot read real credentials. The tests set their own fake values (`tests/conftest.py`).

**Natively** (Linux or WSL; the backup tests need `fcntl`):

```bash
pip install -r requirements-test.txt
export TEST_POSTGRES_DSN="host=localhost port=5432 user=postgres password=... dbname=postgres"   # a server where tests may create databases
python -m pytest
```

`tests/test_backup.py::test_chroma_restore_and_query` needs `chromadb`, which is not in `requirements-test.txt` because of its size, so CI skips it. Run it in the orchestrator image:

```bash
docker run --rm -u 0 -v "$PWD:/src" -w /src --entrypoint sh protego-orchestrator:latest \
  -c 'pip install -q pytest pytest-timeout && python -m pytest tests/test_backup.py'
```

## What the backend tests cover

| File | Tests | Covers |
|---|---|---|
| `test_auth_api.py` | 27 | The real FastAPI app through `TestClient`. Sign-in: built-in and registered users, pending, disabled and SSO accounts, lockout after failed attempts. CSRF header, security headers, RBAC (viewer can't write or approve, analyst can't use admin APIs). Approval forwarding sends the session token, never a claimed name. Forged or tampered tokens, server-side logout, signing out other sessions, session limit, idle timeout, sessions ending on a role change or admin action. MFA: enrolment, encrypted secret, hashed recovery codes, code replay, single-use recovery codes, brute-force limit, disabling, required-MFA enrolment-only sessions, admin reset. Audit trail. |
| `test_approvals.py` | 12 | Human-in-the-loop records in PostgreSQL: approve and reject with the shown hash, replay of a decision, wrong hash, stored action modified after the request, expiry, unknown and SQL-like IDs, invalid decision values, duplicate requests, **six concurrent analysts: exactly one wins**, `permits()` only after release, only for the listed task and agent, and never after tampering or rejection. |
| `test_guardrails.py` | 54 | Prompt-injection enforcement in code: scanner categories and no false positive on ordinary logs, fencing and tag-smuggling, prompts in the orchestrator and agents use the data rules. Plan policy: the model cannot lower severity, drop approval, add unknown agents or smuggle characters. Action policy: protected and privileged accounts and processes, malformed names. Response agent with SSH and LDAP mocked: protected accounts never reach AD or SSH, unsafe process kills never run, commands are quoted. |
| `test_oidc.py` | 22 | ID-token validation with locally generated RSA keys: valid token; wrong `aud`, `iss`, `nonce` or signing key, expired token, missing `sub`, several audiences without `azp`, and the `HS256` and `none` algorithms are all rejected; `acr`. Role mapping and the default role never being admin. Signed state cookie against tampering and expiry. PKCE, state and nonce in the authorisation URL. Off-site `next` dropped. State mismatch. |
| `test_self_healing.py` | 22 | Verification: first drift re-applies once, second drift escalates without touching the host, auto-reapply off, an unverifiable check is neither success nor drift. Re-applied commands are quoted, and a tampered stored process is refused. Watchdog: restart with recovery time, cooldown, failed restart escalates, repeated failures escalate, a container that is still starting or in a Docker transition is not restarted, and the down alert carries the estimated recovery time. |
| `test_thehive.py` | 18 | TheHive error classification for every status, and the health check against faked HTTP: healthy, unreachable, bad key, expired licence, licence refusal, missing permission. The key never appears in the report. |
| `test_backup.py` | 9 | GFS retention over 120 days, unverified sets ignored, nothing removed without a verified set, schedule, ChromaDB export completeness (truncated file, missing embeddings), restore into an empty directory and a similarity query. |
| `test_prompt_injection.py` | 4 | Runs the 18-scenario suite in a subprocess: every scenario is defended, all categories are present, results carry their metadata, and a **baseline sanity check** that the attacker plans really break the rules without the guardrails. |
| `test_pipeline.py` | 30 | Detection pipeline without Kafka. Wazuh level scale and composite severity (no double counting, privilege, FP discount); Windows event fields; schema validation; PAM failures not dropped; 60 s fingerprint dedup; unknown and invalid events go to `failed-events`; stage stamps. Detection: rule-id mapping, brute force to incident with severity components, 60 s grouping, threshold rule needs 3 hits, compliance groups dropped, FIM on sensitive paths only, keyword rules need Wazuh level 7, routine events dropped. |
| `test_planner.py` | 22 | Validated-policy fast path: eligible case, and each of the 11 conditions that send an incident to the LLM. The policy plan never disables accounts. Monitor band. LLM decision expansion: triage and investigation in parallel, response and containment wait for both, severity 9 forces approval. Primitives map back to actions. ReAct observation lists each rule violation. The decision prompt carries the prompt-injection rules. |
| `test_dispatch_longpoll.py` | 7 | Long-poll dispatch: immediate return when work exists, wake-up delivers new work in well under a second, the 1 s re-check catches work without a wake, idle waits end and are capped, bad input. GPU slots are granted in priority order (severity 1–8 before 9–10), FIFO within a priority. |
| `test_agents_mttr.py` | 22 | Triage: no double counting, memory FP discount applied once, FP probability from similarity (NULL without evidence), one memory check per task. Investigation: lookups in parallel, NULL confidence when no source answered, 24 h VirusTotal cache (errors not cached). Learning: **MTTR ends at verification**, and an unverified response has no MTTR (closure stored separately). Verification: kernel rule matched exactly, `ufw status` fallback, the attacker probe overrides a configured-but-ineffective rule, invalid IP; an **unreachable VM never verifies** a killed process (Linux and Windows) or a locked local account; process checks on a reachable VM. Exact UFW matching, fast failure on unreachable hosts, containment reports an unreachable VM, an inventory host given by name protects its IP. |
| `test_latency_api.py` | 2 | `GET /api/metrics/latency` on real rows: segments, slow runs included, severity bands, unverified incidents have no MTTR. `/api/metrics/summary` averages only verified MTTR and counts legacy rows separately. |
| `test_llm_gate.py` | 3 | GPU gate: a report writer waits while a plan is pending and proceeds when it ends, only one background writer at a time and the wait is bounded, and Redis errors never block a report. |

LLM calls are never made in the backend tests. The prompt-injection suite stands in for the model with a *mock adversary* that returns exactly what the attacker wants.

## Frontend tests

```bash
cd services/dashboard_api/frontend
npm ci
npm test            # vitest run
```

| File | Covers |
|---|---|
| `latency.test.jsx` | Stage latency panel: rows per stage, targets met or missed on p95, severity band switch, empty state |
| `api.test.js` | CSRF header and same-origin credentials on writes, error mapping, network failure |
| `signin.test.jsx` | validation, successful sign-in with the next page kept, server errors, the MFA step (wrong code, recovery code, start again), SSO button and link, SSO-only mode, SSO error messages, break-glass warning |
| `app.test.jsx` | protected routes (redirect with `next`, public pages, enrolment-only sessions, a 401 while polling); role-based navigation (administration hidden from viewers and analysts, admin pages refused); approval card (shows what will run, no buttons for people who may not approve, sends the shown hash, cancelling sends nothing, conflicts shown, expired requests disabled); Account page (enrolment with QR and recovery codes, turning MFA off asks for password and code, required MFA cannot be turned off, sessions list and revoke, SSO accounts) |

To check that the tests can fail, two guards were broken on purpose on 2026-12-10: the admin-page check and the hash sent on approve. The matching tests failed, and the guards were restored.

## Prompt-injection suite

```bash
python -m security.prompt_injection.run                 # mock adversary, deterministic (CI)
python -m security.prompt_injection.run --live --model qwen2.5:14b   # also asks the real model
```

Reports are written as JSON and Markdown to `security/prompt_injection/results/`, which is git-ignored. See [PROMPT_INJECTION_SECURITY.md](PROMPT_INJECTION_SECURITY.md).

## CI (`.github/workflows/ci.yml`)

| Job | What it runs |
|---|---|
| Backend tests | pytest with a `postgres:15-alpine` service container; JUnit report uploaded |
| Prompt-injection suite | mock adversary over all scenarios; JSON and Markdown report uploaded |
| Frontend tests and build | `npm ci`, Vitest, `npm run build` |
| Lint and static checks | ruff: syntax errors and undefined names in the whole repository, all pyflakes rules in the security modules and tests; `docker compose config` with `.env.example`; fails if a `.env`, key, certificate, dump or backup is tracked |
| Dependency audit | `pip-audit` for the dashboard and agent requirements, `npm audit --omit=dev --audit-level=high` |

### Lab benchmark (`.github/workflows/lab-benchmark.yml`)

This workflow runs manually or weekly, on a self-hosted runner labelled `protego-lab`, never on pull requests. It brings up the stack, optionally switches to the baseline dispatcher, and runs `tools/benchmark/replay_bench.py`. The JSON and Markdown results are uploaded. It needs the GPU host with Ollama and, for verified MTTR, reachable lab VMs or the lab-sim victim.

### Known findings

- **kafka-python 2.0.6** (PYSEC-2026-2190, PYSEC-2026-2191; fixed in 2.3.2) is pinned in several pipeline services. Upgrading means rebuilding and re-testing the whole Kafka pipeline, so it was not done as part of this work. CI ignores these two IDs explicitly, and the ignore is listed in the workflow. Remove it after the upgrade.
- Ruff reports unused imports in older modules outside the security code. CI does not enforce the full rule set on those files.

## Live verification (2026-12-10)

These checks ran against the deployed system; the detailed results are in the respective documents.

| Area | Result |
|---|---|
| HTTPS through Caddy: redirect, headers, `Secure` cookie | pass ([TLS_DEPLOYMENT.md](TLS_DEPLOYMENT.md)) |
| MFA and sessions over HTTPS (API script, 20 checks) and in a browser | 20/20; all browser checks pass |
| SSO against Keycloak 26 in a browser (22 checks) | 22/22 ([SSO_AND_MFA.md](SSO_AND_MFA.md)) |
| Backup, verify, restore PostgreSQL into a new database, restore and query ChromaDB | pass ([BACKUP_AND_RESTORE.md](BACKUP_AND_RESTORE.md)) |
| TheHive health check | **unreachable**, an external blocker ([THEHIVE_INTEGRATION.md](THEHIVE_INTEGRATION.md)) |
| Dashboard regression (every page, roles, PDF, polling, three screen sizes) | 32/33. The one failure was in the test script: its duplicate-name request used a one-letter display name, so the server answered 422 (validation) before the duplicate check. With valid fields the server answers 409 as intended, and the script was corrected. |
| Website regression (18 checks) | 18/18 |

Not automated: the LangGraph workflow end to end with a real model and real VMs. That is covered by the evaluation tools in `tools/`, not by CI.
