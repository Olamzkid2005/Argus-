-- Migration 045: continuity memory snapshots and idempotent appends.
--
-- Stage 2 reconstructs working memory from the journal (042). Two things have
-- to be durable for that to be safe:
--
--   1. The same logical event must not be journaled twice. A worker can insert
--      a row and lose the response (timeout, dropped connection); a retry with
--      the same idempotency_key then returns the row that already exists
--      instead of appending a duplicate the reconstructor would count twice.
--      The unique index is partial so the ordinary append path (no key) is
--      unaffected.
--
--   2. The reconstructed memory and the sequence it covers must be committed
--      together. They live in one row, written in one statement, so a crash can
--      never leave a cursor that points past a memory snapshot that was not
--      stored. A cursor may never move backwards either: the store's upsert
--      only applies when the stored sequence is <= the new one.
--
-- NOTE: no explicit BEGIN/COMMIT; the migration runner owns the transaction.

ALTER TABLE agent_continuity_events
    ADD COLUMN IF NOT EXISTS idempotency_key TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_continuity_events_idempotency
    ON agent_continuity_events(engagement_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

COMMENT ON COLUMN agent_continuity_events.idempotency_key IS
    'Optional caller-supplied retry key. NULL means no retry protection, which is what ordinary first-attempt appends use.';

CREATE TABLE IF NOT EXISTS agent_continuity_memory (
    engagement_id TEXT PRIMARY KEY,
    covered_through_sequence BIGINT NOT NULL DEFAULT 0,
    snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE agent_continuity_memory IS
    'Reconstructed ReAct working memory per engagement. snapshot and covered_through_sequence are written together in one row so the cursor can never run ahead of the memory it describes.';

COMMENT ON COLUMN agent_continuity_memory.covered_through_sequence IS
    'Highest journal sequence actually incorporated into snapshot. Never advanced by a fetch, only by a successful reduction.';
