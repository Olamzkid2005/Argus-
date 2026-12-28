-- Migration 079: durable free-flow investigation tasks
--
-- Additive and idempotent. The free-flow coordinator keeps its adaptive TODO
-- list in engagement storage so tasks survive session restarts and are visible
-- to supervision/replanning. The in-session Todo list remains the model-facing
-- view; this table is the engagement-scoped record.

CREATE TABLE IF NOT EXISTS freeflow_tasks (
    task_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    session_id TEXT NOT NULL DEFAULT '',
    dedupe_key TEXT NOT NULL,
    content TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    priority TEXT NOT NULL DEFAULT 'medium',
    source TEXT NOT NULL DEFAULT 'brief',
    metadata TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_freeflow_tasks_dedupe
    ON freeflow_tasks(engagement_id, dedupe_key);
CREATE INDEX IF NOT EXISTS idx_freeflow_tasks_engagement
    ON freeflow_tasks(engagement_id, status, updated_at);
CREATE INDEX IF NOT EXISTS idx_freeflow_tasks_session
    ON freeflow_tasks(session_id, updated_at);
