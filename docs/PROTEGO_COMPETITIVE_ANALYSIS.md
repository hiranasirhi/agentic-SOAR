# PROTEGO Competitive Analysis and Capability Audit

*Prepared December 2026 for the PROTEGO final-year project team and supervisors.*

**How to read this document.** Every statement is tagged with where it comes from:

| Tag | Meaning |
|---|---|
| **[Repo]** | Verified in this repository or the running deployment, with the file or table named. |
| **[Ext]** | From public vendor documentation or press (see [References](#11-references)). Vendor claims were not tested by us. |
| **[Rec]** | Our recommendation. |
| **[Assume]** | An assumption that we could not verify. |

---

## 1. Executive summary

PROTEGO is a single-host, open-source-stack SOAR prototype. A Wazuh → Kafka pipeline feeds six specialised agents (triage, investigation, response, containment, notification and learning) under a LangGraph orchestrator that runs a local Ollama model. Risky actions stop for human approval, and a watchdog repairs the platform itself **[Repo]**.

Compared with commercial SOAR platforms (Cortex XSOAR, Splunk SOAR, IBM QRadar SOAR, Microsoft Sentinel automation, Tines) and open-source ones (Shuffle, with TheHive for case management), PROTEGO's strengths are:

- **An agentic, explainable decision loop.** Each plan has a stored reasoning summary, and the decision log can be audited.
- **Approval bound to the exact action.** An approval only releases the action whose hash was shown to the analyst.
- **Post-action verification.** Every change is re-checked immediately, at T+5 min and at T+15 min, and re-applied if it was undone.
- **Visible continuous learning.** Embeddings, ChromaDB retrieval, post-mortems and rule-tuning suggestions all appear in the dashboard.
- **Self-healing of its own components.**

Most commercial platforms do not offer these as one integrated, inspectable loop. PROTEGO's verification and self-healing are uncommon even among them **[Ext]**.

PROTEGO's largest gaps are breadth and production hardening:

- About 10 fixed integrations, against hundreds to thousands in the competitors' marketplaces.
- No visual playbook editor or playbook versioning.
- Thin case management. It relies on TheHive, whose licence has expired in the lab.
- No single sign-on (SSO) or multi-factor authentication (MFA).
- No high availability and no multi-tenancy.
- Little automated testing and no continuous integration.

This change closed several gaps that were cheap to fix:

- Role-based access control with three roles.
- Self-service sign-up that needs administrator approval.
- User administration.
- An audit log.
- Incident ownership.
- Per-client rate limiting.
- Charts of metric trends.
- A React dashboard with a public website.

**Overall maturity:** a strong research prototype, roughly TRL 5–6 (validated in a lab environment, demonstrated end to end). It is not a production SOAR. See [Section 10](#10-maturity-assessment).

---

## 2. Scope of the comparison

The platforms differ in scope, so feature-by-feature comparisons need care **[Ext]**:

| Platform | What it is | Deployment | Licence |
|---|---|---|---|
| **Cortex XSOAR** (Palo Alto Networks) | Full SOAR: playbooks, War Room, incident management, threat-intel management, marketplace | SaaS or on-prem | Commercial |
| **Splunk SOAR** (formerly Phantom) | SOAR built around apps, assets, containers, cases, workbooks and playbooks | On-prem or cloud | Commercial |
| **IBM QRadar SOAR** (formerly Resilient) | Case-management-centred SOAR with dynamic playbooks and privacy-breach response | On-prem or SaaS | Commercial |
| **Microsoft Sentinel automation** | Automation rules and Logic Apps playbooks inside a cloud SIEM | Azure only | Consumption-based |
| **Tines** | General security workflow automation (Storyboard), Cases and AI Agents | SaaS or self-hosted | Commercial, with a free tier |
| **Shuffle** | Open-source SOAR with OpenAPI-based apps and a workflow editor | Docker Compose, self-hosted or cloud | AGPLv3 core |
| **TheHive** (StrangeBee) | Case management and incident-response platform (cases, observables, tasks, Cortex analysers and responders). Not a full SOAR on its own | Self-hosted | Community and commercial licences |
| **PROTEGO** | Agentic SOAR prototype: detection pipeline, LLM orchestrator, specialised agents, human approval, verification, learning and self-healing | Single host, Docker Compose | Academic project |

PROTEGO also includes **detection** (a detection engine with MITRE mapping, Isolation Forest anomaly scoring and correlation) **[Repo]**. That normally belongs to a SIEM, not a SOAR. Sentinel is the only other entry that bundles the SIEM.

---

## 3. Feature comparison matrix

Ratings: ● strong or native · ◐ partial or basic · ○ absent · ? not verified. Competitor ratings summarise public documentation **[Ext]** and are indicative, not benchmarked.

| # | Capability | PROTEGO | Cortex XSOAR | Splunk SOAR | IBM QRadar SOAR | Tines | Shuffle |
|---|---|:-:|:-:|:-:|:-:|:-:|:-:|
| 1 | Alert ingestion from multiple sources | ◐ Wazuh only | ● | ● | ● | ● | ● |
| 2 | Normalisation and de-duplication | ● | ● | ● | ● | ◐ | ◐ |
| 3 | Enrichment (GeoIP, asset, identity) | ● | ● | ● | ● | ● | ● |
| 4 | Threat-intel lookups | ◐ VT and MISP | ● (TIM) | ● | ● | ● | ● |
| 5 | Detection and correlation | ● built in | ◐ | ◐ | ◐ (via QRadar) | ○ | ○ |
| 6 | Visual playbook editor | ○ | ● | ● | ● | ● | ● |
| 7 | Playbook versioning and testing | ○ | ● | ● | ● | ● | ◐ |
| 8 | Integration marketplace | ○ (~10 fixed) | ● 850+ | ● | ● | ● | ● 2,500+ via OpenAPI |
| 9 | Automated response actions | ◐ 4 primitives | ● | ● | ● | ● | ● |
| 10 | Human approval (HITL) | ● hash-bound, expiring | ● | ● | ● | ● | ◐ |
| 11 | Case management | ◐ notes, owner, timeline; TheHive | ● | ● | ● | ● (Cases) | ◐ |
| 12 | AI/LLM-driven investigation | ● local LLM + agents | ◐ | ◐ | ◐ | ● (Agents) | ◐ |
| 13 | Explainable decisions | ● stored reasoning, decision log | ◐ | ◐ | ◐ | ◐ | ○ |
| 14 | Verification that actions held | ● T+0/5/15 + re-apply | ○ | ○ | ○ | ○ | ○ |
| 15 | Learning from closed incidents | ● embeddings, retrieval, rule tuning | ◐ | ◐ | ◐ | ◐ | ○ |
| 16 | Self-healing of platform components | ● watchdog, DLQ | ? | ? | ? | ? (SaaS) | ○ |
| 17 | Metrics (MTTD, MTTR, FPR) and reporting | ● + PDF | ● | ● | ● | ◐ | ◐ |
| 18 | RBAC, SSO, MFA | ◐ 3 roles, no SSO/MFA | ● | ● | ● | ● | ◐ |
| 19 | Audit trail | ● (new) | ● | ● | ● | ● | ◐ |
| 20 | High availability and scale-out | ○ | ● | ● | ● | ● | ◐ |
| 21 | Multi-tenancy | ○ | ● | ◐ | ● | ● | ● |
| 22 | Collaboration (war room, chat) | ◐ Slack + notes | ● War Room | ● | ● | ● | ◐ |
| 23 | Compliance and breach notification | ○ | ◐ | ◐ | ● 200+ regulations | ○ | ○ |
| 24 | Open source and self-hostable | ● | ○ | ○ | ○ | ◐ | ● |

TheHive is left out of the matrix because it covers only rows 4, 11, 19 and 22. As a case-management tool it is ● for row 11, and it reaches response actions through Cortex responders and MISP.

---

## 4. PROTEGO capability audit (repository evidence)

| Capability | Status | Evidence **[Repo]** |
|---|---|---|
| Wazuh alert ingestion | Implemented | `services/wazuh-poller`, Kafka topic `raw-alerts` |
| Normalisation and de-duplication | Implemented | `services/normalizer` (`deduplicate()` with a Redis window) |
| Enrichment | Implemented | `services/enricher` (GeoIP, `assets.json`, Samba AD LDAP, MITRE hint) |
| Detection, MITRE mapping, anomaly scoring, correlation | Implemented | `services/detection-engine` (`train_isolation_forest.py`, correlation) |
| LLM orchestration with fallback | Implemented | `services/orchestrator` (LangGraph, Ollama `qwen2.5:14b`, fallback rule planner), `decision_logs` table |
| Triage (severity, blast radius, false-positive probability) | Implemented | `services/agents/agents/triage_agent.py` |
| Investigation (VirusTotal, MISP, timeline, lateral movement) | Partially implemented | `investigation_agent.py`. MISP was unreachable in recent runs and VirusTotal needs a key **[Repo: incident data]** |
| Response (block IP, isolate host, disable account, kill process) | Implemented | `response_agent.py`, `containment_agent.py` |
| Human approval: expiry, escalation, replay protection, action hash | Implemented | `services/orchestrator/workflow.py` (`APPROVAL_TIMEOUT_SECONDS` = 900, hash check) |
| Verification T+0/5/15 with re-apply | Implemented | `services/verification`, `expected_state` table |
| Self-healing and DLQ | Implemented | `services/watchdog`, `services/dlq_handler`, tables `healing_events` and `failed_events` |
| Learning (metrics, post-mortem, rule tuning, ChromaDB memory) | Implemented | `learning_agent.py`, `orchestrator/memory.py`, `learning_events` table |
| Learning visibility | Implemented | `/api/learning`, Learning page |
| TheHive case creation | Partially implemented | Integration exists; returns 403 because the lab licence has expired |
| Slack notifications | Implemented | `notification_delivery.py`, outbox table `notification_events` |
| Dashboard (React) and public website | Implemented in this change | `services/dashboard_api/frontend` |
| Authentication, RBAC (admin/analyst/viewer), sign-up with approval | Implemented in this change | `shared/session.py`, `services/dashboard_api/auth.py`, `dashboard_users` table |
| Audit log | Implemented in this change | `audit_log` table, `/api/audit` |
| Incident ownership | Implemented in this change | `incidents.assigned_to`, `/api/incidents/{id}/assign` |
| MTTD/MTTR/FPR trends | Implemented in this change | `/api/metrics/trend`, Metrics page |
| PDF incident reports | Implemented | `services/dashboard_api/report.py` |
| SSO and MFA | Missing | No identity-provider support |
| Visual playbooks and versioning | Missing | The plan is produced per incident; the agent sequence is fixed in code |
| Integration framework or marketplace | Missing | Integrations are hand-coded per service |
| Multi-source ingestion (EDR, cloud, email) | Missing | Wazuh only |
| High availability and multi-tenancy | Missing | Single-host Compose; single tenant |
| Automated test suite and CI | Partially implemented | `services/agents/tests/test_rule_tuning.py` and scenario scripts in `tools/`; no `.github/workflows` |
| Secrets management | Partially implemented | `.env` (git-ignored) with `.env.example` placeholders; no vault |
| Robustness to prompt injection in alert fields | Unverified | Not tested. The LLM sees attacker-controlled strings, but actions are constrained to stored primitives and approvals |
| ChromaDB persistence across resets | Unverified | 3 of 8 learned incidents were missing from ChromaDB, which suggests the store was reset at some point |

---

## 5. Gap analysis

### A. Integrations and data sources
PROTEGO ingests only Wazuh, and every integration is written by hand. Competitors offer hundreds of connectors, and Shuffle can generate apps from OpenAPI specifications **[Ext]**.
**[Rec]** Define one small connector interface (enrich / act / verify) and add a generic HTTP/OpenAPI connector before adding more products.

### B. Playbooks and automation authoring
The orchestrator decides each plan dynamically, which is flexible but cannot be edited, versioned or dry-run by an analyst. XSOAR, Splunk SOAR, QRadar SOAR, Tines and Shuffle all let analysts author and test playbooks **[Ext]**.
**[Rec]** Store policies as versioned YAML: allowed primitives per severity and asset class, and which actions need approval. Show them read-only in the dashboard. Let the LLM choose only within the policy.

### C. Case management and collaboration
PROTEGO has notes, ownership, a timeline, false-alarm marking and PDF reports. It lacks tasks, observables management, SLAs and a war room. TheHive covers these but needs a valid licence **[Repo][Ext]**.
**[Rec]** Renew or replace the TheHive licence (the Community edition is enough for the lab), and add per-severity SLA timers to the incident queue.

### D. Identity, access and governance
Roles, sign-up approval, audit and rate limiting now exist. SSO (OIDC/SAML), MFA, password reset, session revocation lists and separation of duties (two-person approval for the most dangerous actions) are still missing.
**[Rec]** Use OIDC through an identity provider such as Keycloak rather than building MFA in-house.

### E. Reliability and scale
Everything runs on a single host with no HA for Kafka, Postgres, Redis, Ollama or ChromaDB. The watchdog restarts containers, but it cannot protect against loss of the host.
**[Rec]** Document backup and restore (Postgres dump, ChromaDB volume) first. Clustering is out of scope for the project.

### F. Testing and assurance
There are few unit tests and no CI. The approval, verification and authentication paths are safety-critical and deserve regression tests.
**[Rec]** Add pytest coverage for `shared/session.py`, `auth.py` and `workflow.py`, plus a CI job that runs them and the frontend build.

### G. AI safety and evaluation
The model's output is constrained (fixed primitives, approval gate, action hash, rule fallback) **[Repo]**, but there is no evaluation set or prompt-injection test.
**[Rec]** Build a small labelled set of replayed alerts, measure plan accuracy and false-positive handling, and add injection-style alert strings (for example, a username containing instructions) to the scenario tests.

---

## 6. Security and production readiness

| Area | State |
|---|---|
| Credentials | From environment variables only; `.env` is git-ignored; `.env.example` holds placeholders **[Repo]** |
| Dashboard sessions | HMAC-signed, HttpOnly, SameSite=Strict cookies. Keys for sign-up accounts are bound to the password hash, so a password change invalidates their sessions **[Repo]** |
| Password storage | scrypt with a per-user salt; minimum 12 characters with letters and a digit **[Repo]** |
| CSRF | All POSTs need the `X-Protego` header and same-site cookies **[Repo]** |
| Brute force | Per-client and global limits on sign-in and sign-up; timing is equalised for unknown users **[Repo]** |
| Authorisation | Viewers are read-only. Users and Audit are admin-only. The orchestrator re-checks approver rights itself and never trusts an analyst name sent by the client **[Repo]** |
| Approval integrity | Action hash, expiry, no second decision, escalation **[Repo]** |
| Headers | CSP `default-src 'self'`, frame denial, no-referrer policy **[Repo]** |
| Transport | Plain HTTP bound to 127.0.0.1 by default. **[Rec]** Use TLS through a reverse proxy before exposing it beyond the host |
| Logging | Audit rows contain no secrets; passwords and tokens are never recorded **[Repo]** |

---

## 7. PROTEGO's advantages and positioning

1. **Closed-loop assurance.** Detect → decide → act → *verify* → learn. Verification with automatic re-apply is rare in SOAR products **[Ext: not described in the reviewed vendor docs]**.
2. **Explainable agentic decisions.** Every plan stores its reasoning and the agent sequence. The dashboard presents the reasoning for critical incidents in plain language, built from recorded outputs, without claiming to show the model's internal thoughts.
3. **Safe autonomy.** High-impact actions need a person, and an approval covers only the exact action that was shown.
4. **Self-healing platform.** The SOAR monitors and repairs its own containers and pipeline.
5. **Local and private AI.** Runs on Ollama with no cloud LLM, so no alert data leaves the host.
6. **Low cost and transparent.** Open-source components and a single `docker compose up`.

**Positioning statement [Rec]:** *"PROTEGO is an open, explainable, self-verifying agentic SOAR for small SOCs, labs and teaching environments. It shows how LLM agents can act quickly while people keep control of risky decisions."* It should not be positioned as a replacement for XSOAR or Splunk SOAR in enterprises.

---

## 8. Prioritised roadmap

| Priority | Item | Why | Effort |
|---|---|---|---|
| **P1** | Regression tests (auth, approval, verification) and a CI pipeline | These paths are safety-critical and currently have no tests | M |
| **P1** | Renew or replace the TheHive licence | Case creation currently fails | S |
| **P1** | TLS reverse proxy and secret rotation guide | Required before any exposure beyond localhost | S |
| **P1** | Backup and restore for Postgres and ChromaDB | Learned knowledge was lost once **[Repo]** | S |
| **P2** | Versioned response policy (YAML) shown read-only in the UI | Gives auditable, editable automation without a full editor | M |
| **P2** | SLA timers and escalation per severity | A basic SOC expectation | S |
| **P2** | OIDC SSO (e.g. Keycloak) and MFA | Identity hardening | M |
| **P2** | LLM evaluation set and prompt-injection tests | Evidence for AI-safety claims | M |
| **P2** | Generic HTTP/OpenAPI connector | Broadens integrations cheaply | M |
| **P3** | Visual playbook editor | Parity with competitors, but costly | L |
| **P3** | Additional sources (EDR, cloud audit logs, email) | Coverage | L |
| **P3** | Two-person approval for the most destructive actions | Separation of duties | S |
| **P3** | HA deployment (Kafka/Postgres replicas) | Production scale | L |

Effort: S = days, M = 1–2 weeks, L = a month or more **[Assume]**.

---

## 9. Architecture recommendations

- **Keep the agent boundaries.** One job per agent, communicating over Kafka, makes reasoning and failures easy to attribute.
- **Make policy data, not code.** Move the "which actions for which severity, and which need approval" rules into a versioned policy file that both the orchestrator and the dashboard read.
- **Single source of identity.** `shared/session.py` is now used by both the dashboard and the orchestrator. Keep all authorisation decisions there, and add OIDC behind the same interface.
- **Event-sourced timeline.** The timeline, audit log and learning events are already append-only tables. Keep them so, and export them to the Wazuh indexer for long-term search.
- **Frontend.** React is bundled with esbuild into one static file served by FastAPI, so the image needs no Node runtime. Add component tests (e.g. Vitest) when CI is introduced.

---

## 10. Maturity assessment

| Dimension | Level (1–5) | Note |
|---|:-:|---|
| Detection and pipeline | 3 | Working end to end with Wazuh; single source |
| Automation and response | 3 | Four primitives with verification and approval |
| AI and agents | 3 | Working agentic loop with fallback; not yet evaluated quantitatively |
| Human-in-the-loop | 4 | Strong integrity controls |
| Case management | 2 | Basic; depends on TheHive |
| Identity and governance | 3 | Roles, audit, approval-gated sign-up; no SSO or MFA |
| Reliability | 2 | Self-healing on a single host; no HA |
| Testing and assurance | 1–2 | Scenario scripts; few unit tests; no CI |
| Usability and reporting | 4 | React dashboard, live updates, PDF reports, learning view |

---

## 11. References

External sources, consulted December 2026:

1. Palo Alto Networks, *Cortex XSOAR 8 Administrator Guide: Concepts.* https://docs-cortex.paloaltonetworks.com/r/Cortex-XSOAR/8/Cortex-XSOAR-Administrator-Guide/Concepts
2. Palo Alto Networks, *Cortex XSOAR Marketplace.* https://www.paloaltonetworks.com/cortex/cortex-xsoar/marketplace
3. Splunk, *Splunk SOAR (On-premises) User Guide: Introduction.* https://docs.splunk.com/Documentation/SOARonprem/latest/User/Intro
4. Splunk, *Case overview.* https://docs.splunk.com/Documentation/SOARonprem/latest/User/CaseOverview
5. Splunk, *Playbook overview.* https://docs.splunk.com/Documentation/SOARonprem/latest/Playbook/Overview
6. IBM, *QRadar SOAR features.* https://www.ibm.com/products/qradar-soar/features
7. IBM, *QRadar SOAR documentation.* https://www.ibm.com/docs/SSL2BV/docs/soar_uax/QRadar_plus_SOAR.html
8. Microsoft, *Automation in Microsoft Sentinel.* https://learn.microsoft.com/azure/sentinel/automation
9. Tines, *Platform.* https://www.tines.com/platforms
10. Tines, *Agentic automation in Tines.* https://www.tines.com/blog/agentic-automation-tines/
11. Help Net Security, *Tines introduces AI agents* (June 2025). https://www.helpnetsecurity.com/2025/06/25/tines-agents/
12. Shuffle, *README.* https://github.com/Shuffle/Shuffle/blob/main/README.md
13. StrangeBee, *TheHive overview.* https://docs.strangebee.com/thehive/overview/
14. StrangeBee, *TheHive 5.0 is now available.* https://strangebee.com/blog/thehive-5-0-is-now-available/

Repository evidence: the file paths and database tables cited in Section 4. Deployment observations come from the running lab stack (incident data, TheHive 403 responses, ChromaDB counts).
