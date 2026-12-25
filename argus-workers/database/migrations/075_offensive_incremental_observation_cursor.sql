-- Migration 075: incremental observation processing cursor
--
-- Additive and idempotent. The offensive investigation engine stores one
-- keyset cursor per engagement so observation-driven hypothesis generation
-- processes each new observation once instead of re-reading only the oldest
-- page. SQLite local mode bootstraps the same table from
-- database/investigation_repository.py.

CREATE TABLE IF NOT EXISTS investigation_observation_cursors (
    engagement_id TEXT NOT NULL,
    cursor_name TEXT NOT NULL,
    observed_at TEXT NOT NULL DEFAULT '',
    observation_id TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, cursor_name)
);
