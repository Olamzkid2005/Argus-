-- Migration 077: recoverable canonical graph reconciliation and retry lifecycle
--
-- Additive and idempotent. The graph-sync table records which persisted
-- investigation entities have reached the canonical graph, their attempts and
-- last error, so interrupted synchronisation is visible and can be replayed.
-- The observation retry queue gains a durable lifecycle: pending/processing/
-- failed status, bounded backoff eligibility time and processing lease fields
-- so expired leases can be recovered after a crash.

CREATE TABLE IF NOT EXISTS investigation_graph_sync (
    engagement_id TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, entity_type, entity_id)
);

CREATE INDEX IF NOT EXISTS idx_graph_sync_status
    ON investigation_graph_sync(engagement_id, status);

ALTER TABLE investigation_observation_retries
    ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'pending';
ALTER TABLE investigation_observation_retries
    ADD COLUMN IF NOT EXISTS next_retry_at TEXT;
ALTER TABLE investigation_observation_retries
    ADD COLUMN IF NOT EXISTS lease_owner TEXT NOT NULL DEFAULT '';
ALTER TABLE investigation_observation_retries
    ADD COLUMN IF NOT EXISTS lease_expires_at TEXT;
