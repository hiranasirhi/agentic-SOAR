-- ============================================================
-- PROTEGO Agentic SOAR - PostgreSQL schema
--
-- This file is IDEMPOTENT. It runs:
--   * automatically on first start (docker-entrypoint-initdb.d), and
--   * on every `docker compose up` via the one-shot `db-migrate` service,
--     so databases created by older versions get the new columns too.
-- Only use CREATE ... IF NOT EXISTS / ADD COLUMN IF NOT EXISTS here.
-- ============================================================

-- ------------------------------------------------------------
-- Incidents (written by the Orchestrator, closed by it, marked
-- 'learned' by the Learning Agent)
-- status: open -> dispatched -> closed -> learned
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS incidents (
    id SERIAL PRIMARY KEY,
    incident_id VARCHAR(255) UNIQUE NOT NULL,
    source_ip VARCHAR(50),
    destination_ip VARCHAR(50),
    mitre_technique VARCHAR(50),
    mitre_tactic VARCHAR(100),
    severity INTEGER,
    asset_criticality VARCHAR(50),
    hostname VARCHAR(255),
    username VARCHAR(255),
    event_source VARCHAR(50),
    status VARCHAR(50) DEFAULT 'open',
    false_positive BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT NOW(),
    closed_at TIMESTAMP,
    raw_event JSONB
);

ALTER TABLE incidents ADD COLUMN IF NOT EXISTS rule_id VARCHAR(50);
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS rule_description TEXT;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS detected_at TIMESTAMP;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS learned_at TIMESTAMP;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS approval_required BOOLEAN DEFAULT FALSE;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS approval_status VARCHAR(20);
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS approval_decided_at TIMESTAMP;

CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status);
CREATE INDEX IF NOT EXISTS idx_incidents_created_at ON incidents (created_at);

-- ------------------------------------------------------------
-- Metrics for MTTD / MTTR (written by the Learning Agent)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS metrics (
    id SERIAL PRIMARY KEY,
    incident_id VARCHAR(255) REFERENCES incidents(incident_id),
    attack_start_time TIMESTAMP,
    detection_time TIMESTAMP,
    response_start_time TIMESTAMP,
    response_complete_time TIMESTAMP,
    mttd_seconds FLOAT,
    mttr_seconds FLOAT,
    false_positive BOOLEAN DEFAULT FALSE,
    agent_sequence TEXT[],
    llm_reasoning TEXT,
    recorded_at TIMESTAMP DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_metrics_incident ON metrics (incident_id);

-- ------------------------------------------------------------
-- Agent actions (one row per AgentResult, written by the Orchestrator)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent_actions (
    id SERIAL PRIMARY KEY,
    incident_id VARCHAR(255),
    agent_name VARCHAR(100),
    action VARCHAR(255),
    success BOOLEAN,
    output JSONB,
    error_message TEXT,
    executed_at TIMESTAMP DEFAULT NOW()
);

ALTER TABLE agent_actions ADD COLUMN IF NOT EXISTS task_id VARCHAR(255);
CREATE INDEX IF NOT EXISTS idx_agent_actions_incident ON agent_actions (incident_id);

-- ------------------------------------------------------------
-- LLM decision log / reasoning chains (written by the Orchestrator)
-- Used for the "LLM vs baseline" qualitative comparison and the
-- dashboard's reasoning panel.
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS decision_logs (
    id SERIAL PRIMARY KEY,
    incident_id VARCHAR(255) NOT NULL,
    planner VARCHAR(50),                 -- llm | fast_path | fallback | resume
    severity INTEGER,
    approval_required BOOLEAN,
    reasoning_summary TEXT,
    task_plan JSONB,
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_decision_logs_incident ON decision_logs (incident_id);

-- ------------------------------------------------------------
-- False positive patterns + rule tuning (Learning Agent)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS false_positive_patterns (
    id SERIAL PRIMARY KEY,
    source_ip VARCHAR(50),
    rule_id VARCHAR(50),
    mitre_technique VARCHAR(50),
    fp_count INTEGER DEFAULT 1,
    last_seen TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS rule_tuning (
    id SERIAL PRIMARY KEY,
    rule_id VARCHAR(50),
    recommendation TEXT,
    incident_count INTEGER,
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS postmortems (
    id SERIAL PRIMARY KEY,
    incident_id TEXT UNIQUE NOT NULL,
    report TEXT,
    created_at TIMESTAMP DEFAULT NOW()
);

-- ------------------------------------------------------------
-- Self-healing: platform level (Watchdog)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS healing_events (
    id SERIAL PRIMARY KEY,
    agent_name VARCHAR(100),
    event_type VARCHAR(100),
    docker_exit_code INTEGER,
    log_summary TEXT,
    recovery_time_seconds FLOAT,
    recovered_at TIMESTAMP DEFAULT NOW()
);

-- ------------------------------------------------------------
-- Self-healing: environment level (Response/Containment agents write,
-- Verification service checks at T+0, T+5min, T+15min)
-- check_type: ufw_rule | host_isolation | account_disabled | process_killed
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS expected_state (
    id SERIAL PRIMARY KEY,
    incident_id TEXT NOT NULL,
    check_type TEXT NOT NULL,
    target TEXT NOT NULL,
    expected_value JSONB NOT NULL,
    created_at TIMESTAMP DEFAULT NOW(),
    verified_at TIMESTAMP,
    last_check_ok BOOLEAN,
    last_check_reason TEXT
);

ALTER TABLE expected_state ADD COLUMN IF NOT EXISTS check_count INTEGER DEFAULT 0;
ALTER TABLE expected_state ADD COLUMN IF NOT EXISTS first_verified_at TIMESTAMP;
ALTER TABLE expected_state ADD COLUMN IF NOT EXISTS first_ok_at TIMESTAMP;
ALTER TABLE expected_state ADD COLUMN IF NOT EXISTS reapply_count INTEGER DEFAULT 0;
ALTER TABLE expected_state ADD COLUMN IF NOT EXISTS escalated BOOLEAN DEFAULT FALSE;
UPDATE expected_state SET check_count = 0 WHERE check_count IS NULL;

CREATE INDEX IF NOT EXISTS idx_expected_state_incident ON expected_state (incident_id);

-- ------------------------------------------------------------
-- Dead-letter queue (DLQ handler). Previously these were written
-- into `incidents` with status='failed', which polluted the incident
-- queue the dashboard reads.
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS failed_events (
    id SERIAL PRIMARY KEY,
    kafka_topic TEXT,
    kafka_partition INTEGER,
    kafka_offset BIGINT,
    payload JSONB,
    received_at TIMESTAMP DEFAULT NOW(),
    UNIQUE (kafka_topic, kafka_partition, kafka_offset)
);

-- ------------------------------------------------------------
-- Evaluation (tools/evaluation, tools/baseline-dispatcher)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS evaluation_runs (
    id SERIAL PRIMARY KEY,
    run_batch_id TEXT NOT NULL,          -- groups one full pass (all scenarios, one mode)
    mode TEXT NOT NULL,                  -- 'full' | 'baseline'
    scenario_id TEXT NOT NULL,           -- matches scenarios.py SCENARIOS[].id
    environment TEXT NOT NULL,           -- 'linux' | 'windows'
    expected_technique TEXT,             -- ground truth, e.g. 'T1110' (NULL for benign runs)
    attack_fired_at TIMESTAMP NOT NULL,
    incident_id TEXT,
    incident_detected_at TIMESTAMP,
    detected_technique TEXT,
    mttd_seconds FLOAT,
    response_completed_at TIMESTAMP,
    mttr_seconds FLOAT,
    outcome TEXT NOT NULL,               -- 'detected' | 'missed' | 'wrong_technique' | 'false_positive' | 'error'
    raw_result JSONB,
    created_at TIMESTAMP DEFAULT NOW()
);

ALTER TABLE evaluation_runs ALTER COLUMN expected_technique DROP NOT NULL;
CREATE INDEX IF NOT EXISTS idx_eval_runs_batch ON evaluation_runs (run_batch_id);
CREATE INDEX IF NOT EXISTS idx_eval_runs_mode ON evaluation_runs (mode);

CREATE TABLE IF NOT EXISTS baseline_dispatch_log (
    id SERIAL PRIMARY KEY,
    incident_id TEXT NOT NULL,
    technique TEXT,
    agent TEXT NOT NULL,
    action TEXT NOT NULL,
    dispatched_at TIMESTAMP DEFAULT NOW()
);

-- ------------------------------------------------------------
-- Analyst console: notes plus an audit trail of analyst decisions
-- kind: note | approved | rejected | false_positive
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS analyst_notes (
    id SERIAL PRIMARY KEY,
    incident_id VARCHAR(255) NOT NULL,
    analyst VARCHAR(100) NOT NULL,
    kind VARCHAR(30) NOT NULL DEFAULT 'note',
    note TEXT,
    created_at TIMESTAMP DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_analyst_notes_incident ON analyst_notes (incident_id);

-- ------------------------------------------------------------
-- Human-in-the-loop approvals (written by the Orchestrator only).
-- action_parameters holds exactly what the analyst saw; action_hash is its
-- SHA-256. Agents refuse to act when the two no longer match.
-- released_at: the LangGraph workflow resumed and the action may be dispatched.
-- resumed_at : the decision (either way) has been carried through the graph.
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS approval_requests (
    approval_id UUID PRIMARY KEY,
    incident_id VARCHAR(255) NOT NULL REFERENCES incidents(incident_id),
    thehive_case_id TEXT,
    workflow_thread_id TEXT NOT NULL,
    proposed_action TEXT NOT NULL,
    action_parameters JSONB NOT NULL,
    action_hash CHAR(64) NOT NULL,
    reason_for_approval TEXT NOT NULL,
    ai_analysis_summary TEXT,
    severity INTEGER,
    workflow_state JSONB NOT NULL DEFAULT '{}'::jsonb,
    status VARCHAR(10) NOT NULL DEFAULT 'PENDING'
        CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED')),
    analyst_id VARCHAR(100),
    decision_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ,
    released_at TIMESTAMPTZ,
    resumed_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_approval_pending_incident
    ON approval_requests (incident_id) WHERE status = 'PENDING';
CREATE UNIQUE INDEX IF NOT EXISTS uq_approval_action
    ON approval_requests (incident_id, action_hash);
CREATE INDEX IF NOT EXISTS idx_approval_status ON approval_requests (status);

-- ------------------------------------------------------------
-- TheHive: one case per incident
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS thehive_cases (
    incident_id VARCHAR(255) PRIMARY KEY,
    case_id TEXT,
    case_number TEXT,
    case_url TEXT,
    title TEXT NOT NULL,
    api_version TEXT,
    observables_done BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ
);

-- ------------------------------------------------------------
-- Notification outbox. Any service adds a row; the Notification Agent delivers
-- it to TheHive and Slack. event_key makes a retried event a no-op.
-- *_status: pending | sending | sent | skipped | unconfirmed | failed
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS notification_events (
    id BIGSERIAL PRIMARY KEY,
    event_key TEXT UNIQUE NOT NULL,
    event_type VARCHAR(40) NOT NULL,
    incident_id VARCHAR(255),
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    slack_status VARCHAR(12) NOT NULL DEFAULT 'pending',
    slack_attempts INTEGER NOT NULL DEFAULT 0,
    slack_next_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    thehive_status VARCHAR(12) NOT NULL DEFAULT 'pending',
    thehive_attempts INTEGER NOT NULL DEFAULT 0,
    thehive_next_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_notification_open ON notification_events (id)
    WHERE slack_status IN ('pending', 'sending') OR thehive_status IN ('pending', 'sending');
CREATE INDEX IF NOT EXISTS idx_notification_incident ON notification_events (incident_id);

-- ------------------------------------------------------------
-- Learning and knowledge-base activity, one row per real step.
-- Written by the Learning Agent (shared/learning_log.py) and by the
-- orchestrator's ChromaDB memory (embedding, indexing, retrieval).
-- stage:  ingested | features_extracted | rule_tuning | verification_wait |
--         metrics_recorded | embedding_generated | embedding_indexed |
--         retrieval | fp_pattern_stored | postmortem_generated |
--         recommendations | learned | failed
-- status: ok | failed | skipped
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS learning_events (
    id BIGSERIAL PRIMARY KEY,
    incident_id VARCHAR(255),
    stage VARCHAR(40) NOT NULL,
    status VARCHAR(10) NOT NULL DEFAULT 'ok',
    actor VARCHAR(40) NOT NULL DEFAULT 'learning',
    detail TEXT,
    duration_ms INTEGER,
    data JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_learning_events_time ON learning_events (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_learning_events_stage ON learning_events (stage, status);
CREATE INDEX IF NOT EXISTS idx_learning_events_incident ON learning_events (incident_id);

-- ------------------------------------------------------------
-- Registered dashboard accounts (sign-up). Built-in accounts from .env are
-- not stored here. status: pending -> active | disabled (an admin decides).
-- role: admin | analyst | viewer. password_hash: scrypt (shared/session.py).
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dashboard_users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(32) UNIQUE NOT NULL,
    email VARCHAR(254) UNIQUE NOT NULL,
    display_name VARCHAR(80) NOT NULL,
    password_hash TEXT NOT NULL,
    role VARCHAR(10) NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin', 'analyst', 'viewer')),
    status VARCHAR(10) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'disabled')),
    requested_note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_by VARCHAR(32),
    decided_at TIMESTAMPTZ,
    last_login_at TIMESTAMPTZ
);

-- ------------------------------------------------------------
-- Audit log of people's actions in the dashboard (sign-in, sign-up, account
-- changes, notes, false alarms, assignment, report downloads). Approval
-- decisions are also kept in approval_requests.
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_log (
    id BIGSERIAL PRIMARY KEY,
    actor VARCHAR(64),
    action VARCHAR(40) NOT NULL,
    target VARCHAR(255),
    outcome VARCHAR(10) NOT NULL DEFAULT 'ok',
    detail TEXT,
    client_ip VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_log_time ON audit_log (created_at DESC);

-- Incident ownership
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS assigned_to VARCHAR(64);
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS assigned_at TIMESTAMP;

-- ------------------------------------------------------------
-- Sign-in security (2026-12): SSO identities, MFA, revocable sessions.
-- Additive and idempotent. Rollback (loses MFA enrolments and SSO links):
--   DROP TABLE IF EXISTS user_sessions, user_mfa;
--   ALTER TABLE dashboard_users DROP COLUMN IF EXISTS auth_source,
--     DROP COLUMN IF EXISTS oidc_issuer, DROP COLUMN IF EXISTS oidc_subject;
-- ------------------------------------------------------------
ALTER TABLE dashboard_users ADD COLUMN IF NOT EXISTS auth_source VARCHAR(10) NOT NULL DEFAULT 'local';
ALTER TABLE dashboard_users ADD COLUMN IF NOT EXISTS oidc_issuer TEXT;
ALTER TABLE dashboard_users ADD COLUMN IF NOT EXISTS oidc_subject TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_dashboard_users_oidc ON dashboard_users (oidc_issuer, oidc_subject)
    WHERE oidc_subject IS NOT NULL;

-- TOTP for local accounts (built-in and registered). The secret is encrypted
-- (Fernet, MFA_ENCRYPTION_KEY); recovery codes are stored as keyed hashes and
-- each works once. last_step stops a code from being used twice.
CREATE TABLE IF NOT EXISTS user_mfa (
    username VARCHAR(64) PRIMARY KEY,
    secret_enc TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    recovery_hashes JSONB NOT NULL DEFAULT '[]'::jsonb,
    last_step BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    enabled_at TIMESTAMPTZ
);

-- Every dashboard session; a token is only valid while its row is live.
CREATE TABLE IF NOT EXISTS user_sessions (
    session_id VARCHAR(64) PRIMARY KEY,
    username VARCHAR(64) NOT NULL,
    auth_method VARCHAR(10) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revoked_reason VARCHAR(40),
    client_ip VARCHAR(64),
    user_agent VARCHAR(200)
);
CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions (username) WHERE revoked_at IS NULL;
-- SSO sessions keep the IdP's ID token (encrypted) so sign-out can end the IdP
-- session too (id_token_hint). Rollback: ALTER TABLE user_sessions DROP COLUMN IF EXISTS idp_token_enc;
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS idp_token_enc TEXT;

-- ------------------------------------------------------------
-- Stage timestamps for the MTTD / MTTR breakdown (2026-12, additive).
-- One row per incident and stage, first value wins (shared/timing.py).
-- Rollback: DROP TABLE IF EXISTS incident_timings;
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS incident_timings (
    incident_id VARCHAR(255) NOT NULL,
    stage VARCHAR(40) NOT NULL,
    ts TIMESTAMP NOT NULL,
    detail JSONB NOT NULL DEFAULT '{}'::jsonb,
    recorded_at TIMESTAMP NOT NULL DEFAULT NOW(),
    PRIMARY KEY (incident_id, stage)
);
CREATE INDEX IF NOT EXISTS idx_incident_timings_stage ON incident_timings (stage, ts DESC);

-- MTTR follows the proposal (§10.3): it is only set when a response action was
-- verified in the target environment. closure_seconds (detection -> incident
-- closed) is kept separately and is never reported as MTTR.
ALTER TABLE metrics ADD COLUMN IF NOT EXISTS mttr_verified BOOLEAN;
ALTER TABLE metrics ADD COLUMN IF NOT EXISTS closure_seconds FLOAT;
ALTER TABLE metrics ADD COLUMN IF NOT EXISTS severity INTEGER;
ALTER TABLE metrics ADD COLUMN IF NOT EXISTS planner VARCHAR(30);
ALTER TABLE metrics ADD COLUMN IF NOT EXISTS approval_wait_seconds FLOAT;

-- Evaluation runs: what the response verification found, and stage timings.
ALTER TABLE evaluation_runs ADD COLUMN IF NOT EXISTS mttr_verified BOOLEAN;
ALTER TABLE evaluation_runs ADD COLUMN IF NOT EXISTS severity INTEGER;
ALTER TABLE evaluation_runs ADD COLUMN IF NOT EXISTS stage_timings JSONB;
