-- Migration 056: persistent metric counters (P0.3)
--
-- Restores the storage for metrics.increment_counter. One row per counter
-- identity (name + canonical JSON tags); the increment is an atomic upsert so
-- concurrent workers cannot lose updates.
--
-- Additive and idempotent: no existing object is altered, and re-running the
-- migration runner is safe.
--
-- NOTE: no explicit BEGIN/COMMIT here. The migration runner wraps each file in
-- its own transaction; an embedded COMMIT would let a later failing statement
-- leave a half-applied migration behind.

CREATE TABLE IF NOT EXISTS metric_counters (
    name TEXT NOT NULL,
    tags TEXT NOT NULL DEFAULT '',
    value BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (name, tags)
);

CREATE INDEX IF NOT EXISTS idx_metric_counters_updated_at
    ON metric_counters(updated_at);
