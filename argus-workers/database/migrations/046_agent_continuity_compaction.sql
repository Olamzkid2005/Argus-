-- Migration 046: versioned continuity compaction snapshots.
--
-- Stage 2.5 keeps the interaction recoverable after the journal gets long. The
-- journal (042) stays append-only; this table holds the projections compaction
-- produces, so what the agent reads next is small while the full history stays
-- intact.
--
-- Why snapshots have their own table instead of living in
-- agent_continuity_memory (045):
--
--   * agent_continuity_memory is the *live* cursor: one row per engagement,
--     advanced by reconstruction passes and guarded against ever moving
--     backwards.
--   * A compaction snapshot covers a specific older sequence. Storing it in the
--     live row would either drag the live cursor back (rejected by 045's guard)
--     or overwrite state that newer events already produced. Keeping the two
--     separate is what lets a writer append event 21 while a snapshot of 20 is
--     being built, without either side losing its position.
--
-- The primary key is (engagement, covered sequence, schema version), which makes
-- compaction idempotent: retrying the same pass inserts nothing new, and a
-- newer snapshot layout can coexist with an old one instead of overwriting a
-- snapshot a running worker still relies on.
--
-- NOTE: no explicit BEGIN/COMMIT; the migration runner owns the transaction.

CREATE TABLE IF NOT EXISTS agent_continuity_compactions (
    engagement_id TEXT NOT NULL,
    covered_through_sequence BIGINT NOT NULL,
    schema_version INTEGER NOT NULL,
    snapshot JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (engagement_id, covered_through_sequence, schema_version)
);

CREATE INDEX IF NOT EXISTS idx_agent_continuity_compactions_latest
    ON agent_continuity_compactions(engagement_id, covered_through_sequence DESC);

COMMENT ON TABLE agent_continuity_compactions IS
    'Versioned projections of ReAct continuity. Restoring one plus replaying the journal after its covered_through_sequence must equal replaying the full journal.';

COMMENT ON COLUMN agent_continuity_compactions.covered_through_sequence IS
    'Last journal sequence included in this snapshot. Events after it are replayed, never absorbed into a snapshot that claims to cover them.';

COMMENT ON COLUMN agent_continuity_compactions.snapshot IS
    'Versioned snapshot: reduced memory, per-action experiment outcomes, authorization reference and an untrusted narrative. Never credentials.';
