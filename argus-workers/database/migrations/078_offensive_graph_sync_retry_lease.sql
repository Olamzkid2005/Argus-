-- Migration 078: graph-sync retry schedule and processing lease
--
-- Additive and idempotent. Failed canonical graph writes are retried by the
-- independent graph-sync worker with bounded backoff. The lease fields let a
-- worker claim an entity without another worker applying it at the same time,
-- and let an expired claim be recovered after a crash.

ALTER TABLE investigation_graph_sync
    ADD COLUMN IF NOT EXISTS next_retry_at TEXT;
ALTER TABLE investigation_graph_sync
    ADD COLUMN IF NOT EXISTS lease_owner TEXT NOT NULL DEFAULT '';
ALTER TABLE investigation_graph_sync
    ADD COLUMN IF NOT EXISTS lease_expires_at TEXT;
