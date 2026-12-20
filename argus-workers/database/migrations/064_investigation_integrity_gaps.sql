-- Migration 064: investigation integrity gap closures
--
-- * explicit CTF flag format on the objective row
-- * durable per-run tool outcome rows
-- * durable subagent status and final answer rows
-- Additive and idempotent. The migration runner owns the transaction.

ALTER TABLE ctf_objectives
    ADD COLUMN IF NOT EXISTS flag_format TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS tool_run_outcomes (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    tool TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    outcome_class TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    evidence_file TEXT NOT NULL DEFAULT '',
    finding_count INTEGER NOT NULL DEFAULT 0,
    hypotheses_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT,
    updated_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_tool_run_outcomes_engagement
    ON tool_run_outcomes(engagement_id);

CREATE TABLE IF NOT EXISTS subagent_results (
    engagement_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    parent_session_id TEXT NOT NULL DEFAULT '',
    agent TEXT NOT NULL DEFAULT '',
    objective TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '',
    output TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    created_at TEXT,
    updated_at TEXT,
    PRIMARY KEY (engagement_id, task_id)
);

CREATE INDEX IF NOT EXISTS idx_subagent_results_engagement
    ON subagent_results(engagement_id);

COMMENT ON TABLE tool_run_outcomes IS
    'Per-run tool result-to-coverage outcome class and evidence link.';
COMMENT ON TABLE subagent_results IS
    'Persisted subagent status and final answer for the owning engagement.';
