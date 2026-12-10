# TheHive integration

PROTEGO opens one TheHive case for each confirmed incident and updates it at every step: plan, agent results, approval, verification and report. This document covers configuration, the health check, how failures are classified and retried, and the state of the integration on 2026-12-10.

## Current status (2026-12-10)

**Blocked by an external dependency. The integration code is in place and tested; the TheHive server is not.**

| Check | Result |
|---|---|
| `THEHIVE_URL` / `THEHIVE_API_KEY` set | yes (in `.env`) |
| ICMP ping to the TheHive host (Tailscale peer) | answers |
| TCP connection to the TheHive port, from the Docker host and from the containers | **times out** |
| `python -m shared.thehive_check` | `status: unreachable` (`ConnectTimeout`) |

The TheHive service is either not running on that machine or its port is blocked by the host firewall. The 403 licence error seen earlier could not be reproduced, because no request reaches TheHive now. Licence state is therefore **unknown**, not confirmed broken or fixed. PROTEGO keeps every case update queued (`notification_events`) and delivers them once TheHive answers.

**Manual steps for whoever runs the TheHive machine:**

1. Start TheHive and check it locally: `curl http://localhost:9000/api/v1/status/public`.
2. Allow inbound TCP on its port from the PROTEGO host (Windows Defender Firewall or `ufw`, depending on the OS). Over Tailscale, also check any Tailscale ACLs.
3. On the PROTEGO host, run `docker compose exec notification python -m shared.thehive_check`.
4. If it now reports `licence`, follow [Licence](#licence) below.

## Configuration (`.env`)

| Variable | Default | Meaning |
|---|---|---|
| `THEHIVE_URL` | (none) | e.g. `http://thehive-host:9000`, with no trailing path |
| `THEHIVE_API_KEY` | (none) | API key of a dedicated PROTEGO user in TheHive |
| `THEHIVE_CONNECT_TIMEOUT` | `5` | seconds to open the TCP connection |
| `THEHIVE_READ_TIMEOUT` | `20` | seconds to wait for an answer |
| `THEHIVE_CA_BUNDLE` | (empty) | path inside the containers to a CA file, if TheHive uses a private certificate |

The PROTEGO user in TheHive needs an analyst-type profile in the target organisation, with `manageCase`, `manageObservable` and `manageProcedure`. Keys are only read from the environment. They are sent as a Bearer header and are redacted from every log line and error message (`shared/redact.py`).

## Health check

```bash
docker compose exec notification python -m shared.thehive_check              # read-only
docker compose exec notification python -m shared.thehive_check --json
docker compose exec notification python -m shared.thehive_check --write-probe # also creates and deletes a test case
```

The check runs these steps in order, and each step names its own failure class:

1. **Reachable and version.** `GET /api/v1/status/public` (falls back to `/api/status`). TheHive 4 and 5 are supported.
2. **Authentication.** `GET /api/v1/user/current`, plus the permissions above.
3. **Licence** (TheHive 5). `GET /api/v1/license/current`. A missing endpoint is not a failure.
4. **Read cases.** A one-row case query.
5. Optionally, **create and delete** a test case.

The notification agent runs the same check every 5 minutes, and immediately after an authentication, licence or permission error. It publishes the result, with the number of queued and failed updates, to Redis key `integration:thehive`. The dashboard shows it under **System → Integrations and backups** (`GET /api/integrations`).

## Error classification (`shared/thehive_client.py: classify`)

| Class | When | Retried? | What a person must do |
|---|---|---|---|
| `unreachable` | connection refused or timed out, DNS failure | yes, with backoff | start TheHive or open the firewall |
| `authentication` | HTTP 401 | yes, every 15 min | create a new API key |
| `licence` | HTTP 402; or HTTP 403 whose body mentions licence, subscription, plan or expiry | yes, every 15 min | renew or install the licence |
| `permission` | HTTP 403 without licence wording, or missing `manageCase`/`manageObservable` | yes, every 15 min | fix the user's profile |
| `incompatible_api` | HTTP 404, 405 or 501 on a known endpoint | no | check the TheHive version |
| `server_error` | HTTP 5xx | yes, with backoff | check the TheHive logs |
| `rate_limited` | HTTP 429 | yes, with backoff | none |
| `bad_request` | other 4xx | no | see the error text |

Licence errors are told apart from permission errors by the status code and the wording of the answer. When the wording is ambiguous, PROTEGO reports `permission` and the health check's licence step settles it.

## Delivery, retries and duplicates

- **Outbox.** Every service writes events to `notification_events`. `event_key` is unique (`ON CONFLICT DO NOTHING`), so the same event is never stored or sent twice.
- **One case per incident.** `thehive_cases` holds the case ID for each incident. A retry updates the existing case and never opens a second one.
- **Backoff.** The next attempt is at `30 s × 2^(attempts−1)`, capped at 15 minutes.
  - After an outage, deliveries pause for 60 s.
  - After authentication, licence or permission errors they pause for 15 minutes, because only a person can fix those.
  - Updates still pending after 7 days are marked `failed` and remain visible in the dashboard.
- **No blocking.** TheHive problems never block an incident. Response, containment and approvals run without it.

## Licence

TheHive 5 is licensed by StrangeBee. Without a valid licence, TheHive answers some calls with 402 or 403 and a licence message, and PROTEGO reports these as `licence`.

PROTEGO does not and cannot activate, bypass or emulate a licence. To fix a licence problem, a TheHive administrator must:

1. Sign in to TheHive as an administrator and open the licence page, under platform management. Menu names differ between versions.
2. Check the licence type, expiry date and user count. Request or renew a licence from StrangeBee if needed, then install it there.
3. Run `python -m shared.thehive_check` again. The licence step must show `ok`.

Queued updates are delivered automatically afterwards; nothing needs to be replayed by hand.

## Tests

`tests/test_thehive.py` covers classification for every status code, and the health check against faked HTTP answers: healthy, unreachable, bad key, expired licence, licence refusal on a query, and missing permission. It also checks that the API key never appears in the health report. See [TESTING.md](TESTING.md).
