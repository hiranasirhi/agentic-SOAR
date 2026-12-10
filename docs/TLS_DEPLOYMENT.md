# HTTPS / TLS deployment

The dashboard is served over HTTPS by a Caddy 2 reverse proxy (`proxy` service, `deploy/caddy/Caddyfile`). Caddy terminates TLS, redirects HTTP to HTTPS, and forwards requests to `dashboard-api` on the internal Docker network.

```
browser ──HTTPS:443──▶ proxy (Caddy) ──HTTP, Docker network──▶ dashboard-api:8001 ──▶ orchestrator, PostgreSQL, Redis ...
        ──HTTP:80───▶ 308 redirect to https://
```

## Choosing a certificate (`.env`)

| Situation | Settings |
|---|---|
| Lab, LAN, or a Tailscale IP (default) | `PROTEGO_HOSTNAME=localhost` (or the IP or name users type), `CADDY_TLS=internal`. Caddy runs its own private CA. Browsers warn until that CA is trusted (see below). |
| Public DNS name, ports 80 and 443 reachable from the internet | `PROTEGO_HOSTNAME=protego.example.org`, `CADDY_TLS=you@example.org`. Caddy obtains and renews a Let's Encrypt certificate. |
| Certificate from your organisation's CA | put `cert.pem` and `key.pem` in `deploy/certs/`, then set `CADDY_TLS=/certs/cert.pem /certs/key.pem` |
| Tailscale HTTPS name (`*.ts.net`) | use `tailscale cert` on the host to get the files, then treat them as your own certificate (row above) |

Other settings:

- `PROXY_BIND` (default `127.0.0.1`). Set it to the host's LAN or Tailscale address, or `0.0.0.0`, to accept other machines.
- `PROXY_HTTP_PORT` / `PROXY_HTTPS_PORT` (default `80` / `443`).

Apply changes with `docker compose up -d proxy`.

**Trusting the internal CA** (`CADDY_TLS=internal`). Export Caddy's root certificate and import it into each client's trusted root store. On Windows that is *Trusted Root Certification Authorities*.

```powershell
docker compose cp proxy:/data/caddy/pki/authorities/local/root.crt .\protego-local-ca.crt
```

Never commit that file. `*.crt`, `*.pem`, `*.key`, `*.p12` and `deploy/certs/*` are git-ignored, and CI fails if any of them is tracked. Caddy keeps its CA and certificates in the `caddy-data` volume.

## Security headers

| Header | Set by | Value |
|---|---|---|
| `Strict-Transport-Security` | Caddy | `max-age=${HSTS_MAX_AGE}` (default **0**, so off) |
| `Content-Security-Policy` | dashboard | `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'` |
| `X-Frame-Options` | dashboard | `DENY` |
| `X-Content-Type-Options` | both | `nosniff` |
| `Referrer-Policy` | both | `same-origin` |
| `Permissions-Policy` | dashboard | camera, microphone, geolocation and payment disabled |
| `Cross-Origin-Opener-Policy` | dashboard | `same-origin` |
| `Cache-Control` | dashboard | `no-store` on `/api/*` |
| `Server` | Caddy | removed |

**HSTS is off by default on purpose.** With the internal CA or a self-signed certificate, HSTS would lock browsers out with no way to click through a warning. Set `HSTS_MAX_AGE=31536000` only when every client trusts the certificate, for example with Let's Encrypt or your organisation's CA.

## Cookies and the client address

- **Cookie flags.** The session cookie is `HttpOnly`, `SameSite=Strict` and `Path=/`.
  - `COOKIE_SECURE=auto` (the default) adds `Secure` whenever the request arrived over HTTPS, as reported by the proxy's `X-Forwarded-Proto`.
  - Set `COOKIE_SECURE=true` to force it.
- **SSO flow cookie.** It is short-lived and uses `SameSite=Lax`, because the identity provider redirects back cross-site. Its path is limited to `/api/auth/oidc`.
- **Client address.** uvicorn trusts `X-Forwarded-For` and `X-Forwarded-Proto` only from `FORWARDED_ALLOW_IPS`. The default is the private Docker ranges: `172.16.0.0/12,192.168.0.0/16,10.0.0.0/8`. Rate limits and the audit log use that address.

## Service communication boundaries

| Path | Protection |
|---|---|
| Browser → proxy | **TLS** (443). Port 80 only redirects. |
| Proxy → dashboard-api, dashboard → orchestrator, services → PostgreSQL, Redis, Kafka, ChromaDB | plain TCP on the internal Docker bridge network, not reachable from outside the host |
| Dashboard → orchestrator approval calls | the analyst's own session token goes along, and the orchestrator verifies it itself |
| Backup → orchestrator ChromaDB export | shared `BACKUP_TOKEN`; the endpoint returns 404 if no token is configured |
| PROTEGO → TheHive | HTTPS if `THEHIVE_URL` is `https://`; private CA through `THEHIVE_CA_BUNDLE` |
| PROTEGO → identity provider (OIDC) | HTTPS in production; private CA through `OIDC_CA_BUNDLE`. The lab Keycloak uses HTTP on localhost. |
| PROTEGO → lab VMs | SSH (key in `secrets/`), LDAP(S) to AD (`AD_USE_SSL`) |

Ports published on the host. Only the proxy is meant to be reached from other machines.

| Port | Service | Bound to (default) |
|---|---|---|
| 443, 80 | proxy | `PROXY_BIND` = 127.0.0.1 |
| 8001 | dashboard-api (direct, for local scripts) | `DASHBOARD_BIND` = 127.0.0.1. Keep it local when the proxy is used. |
| 8000 | orchestrator | `ORCHESTRATOR_BIND` = 127.0.0.1 |
| 5432, 6379 | PostgreSQL, Redis | 127.0.0.1 |
| 9092 | Kafka (host tools) | `KAFKA_BIND` = 127.0.0.1 |
| 8180 | Keycloak (`--profile sso` only) | `KEYCLOAK_BIND` = 127.0.0.1 |
| 11434 | Ollama container (`--profile ollama` only) | `OLLAMA_BIND` = 127.0.0.1 |

Kafka and Ollama were previously published on all interfaces. Their localhost default takes effect the next time those containers are recreated (`stop.ps1` / `start.ps1`).

**Not encrypted, and why that is accepted.** Traffic inside the Docker network is not encrypted. It never leaves the host, and every service there is reachable only from other containers or from 127.0.0.1. Moving PostgreSQL, Redis or Kafka to another machine would need TLS on those connections, which PROTEGO does not configure.

## Verified on 2026-12-10 (`CADDY_TLS=internal`, `PROTEGO_HOSTNAME=localhost`)

- `http://localhost/` → `308` to `https://localhost/`.
- `https://localhost/` serves the dashboard with every header above, and HSTS is `max-age=0`.
- A sign-in over HTTPS sets the session cookie with `Secure; HttpOnly; SameSite=Strict`.
- The full MFA and session test suite passed over the proxy (see [TESTING.md](TESTING.md)).
- The `proxy` container's health check is healthy, and Caddy issued the certificate from its internal CA.

Not verified here: Let's Encrypt, which needs a public DNS name and open ports, and a certificate from an organisational CA.
