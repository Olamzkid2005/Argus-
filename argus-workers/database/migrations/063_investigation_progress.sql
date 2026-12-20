-- Migration 063: durable investigation progress snapshots
--
-- The brief records a fingerprint of findings, flag states, assets and
-- hypotheses. Repeated identical fingerprints over time are a stagnation
-- signal that survives process restarts and can be shown in the next brief.
-- Additive and idempotent. The migration runner owns the transaction.

CREATE TABLE IF NOT EXISTS investigation_progress_snapshots (
    engagement_id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    checks INTEGER NOT NULL DEFAULT 1,
    stable_since DOUBLE PRECISION NOT NULL,
    last_checked DOUBLE PRECISION NOT NULL,
    stagnation_announced INTEGER NOT NULL DEFAULT 0
);

COMMENT ON TABLE investigation_progress_snapshots IS
    'Per-engagement progress fingerprint for stagnation detection in the free-form brief.';
