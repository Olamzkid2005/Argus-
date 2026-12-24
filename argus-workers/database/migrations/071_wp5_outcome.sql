-- Migration 071: WP5 stored calculated engagement outcomes
-- Additive and idempotent. The migration runner owns the transaction.

CREATE TABLE IF NOT EXISTS engagement_outcome_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    input_digest TEXT NOT NULL DEFAULT '',
    unresolved_outcome_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
    facts JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_engagement_outcome_snapshots_engagement
    ON engagement_outcome_snapshots(engagement_id, created_at);

COMMENT ON TABLE engagement_outcome_snapshots IS
    'WP5: calculated engagement outcome snapshots with policy version and input digest.';
