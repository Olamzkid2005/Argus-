-- Migration 068: durable WP2 attempts, replan requests and objective states
-- Additive and idempotent. The migration runner owns the transaction.

ALTER TABLE work_item_attempts
    ADD COLUMN IF NOT EXISTS replan_request_id TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS work_replan_requests (
    request_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT '',
    engagement_id TEXT NOT NULL,
    objective_id TEXT NOT NULL,
    work_item_id TEXT NOT NULL DEFAULT '',
    attempt_id TEXT NOT NULL DEFAULT '',
    attempt_number INTEGER NOT NULL DEFAULT 0,
    failure_class TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    failed_hypothesis TEXT NOT NULL DEFAULT '',
    failed_fingerprint TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    decision TEXT NOT NULL DEFAULT '',
    next_work_item_id TEXT NOT NULL DEFAULT '',
    alternative_fingerprint TEXT NOT NULL DEFAULT '',
    blocker_id TEXT NOT NULL DEFAULT '',
    resolution_note TEXT NOT NULL DEFAULT '',
    contract_version TEXT NOT NULL DEFAULT '1.0',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_work_replan_requests_objective
    ON work_replan_requests(engagement_id, objective_id, status);
CREATE INDEX IF NOT EXISTS idx_work_replan_requests_work
    ON work_replan_requests(engagement_id, work_item_id, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_work_replan_requests_attempt
    ON work_replan_requests(engagement_id, objective_id, attempt_id);

COMMENT ON TABLE work_replan_requests IS
    'One durable replan request per failed/inconclusive attempt, keyed by objective.';
