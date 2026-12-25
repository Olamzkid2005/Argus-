-- Migration 076: durable execution-result ledger and observation retry queue
--
-- Additive and idempotent. The ledger uses (engagement_id, execution_id) as its
-- unique key so result claiming and replay protection are atomic across workers.
-- The retry queue stores failed hypothesis writes so the observation cursor is
-- never allowed to skip them permanently. SQLite local mode bootstraps the same
-- tables from database/investigation_repository.py.

CREATE TABLE IF NOT EXISTS investigation_execution_results (
    engagement_id TEXT NOT NULL,
    execution_id TEXT NOT NULL,
    objective_id TEXT NOT NULL DEFAULT '',
    strategy_id TEXT NOT NULL DEFAULT '',
    step_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'processing',
    phases TEXT NOT NULL DEFAULT '{}',
    phase_data TEXT NOT NULL DEFAULT '{}',
    owner_id TEXT NOT NULL DEFAULT '',
    claim_token TEXT NOT NULL DEFAULT '',
    lease_expires_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 1,
    result_summary TEXT NOT NULL DEFAULT '{}',
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, execution_id)
);

CREATE INDEX IF NOT EXISTS idx_exec_results_status
    ON investigation_execution_results(engagement_id, status);

CREATE TABLE IF NOT EXISTS investigation_observation_retries (
    engagement_id TEXT NOT NULL,
    cursor_name TEXT NOT NULL,
    observation_id TEXT NOT NULL,
    observed_at TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 1,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, cursor_name, observation_id)
);
