-- Migration 050: memory invalidation decisions and retention records (Phase 3)
--
-- Phase 3 makes "recorded" stop meaning "still true". Two append-only tables
-- hold the reasoning that gets it there:
--
--   * agent_memory_invalidations: one row per verdict on one memory entry,
--     naming the entry, the state (valid / invalidated / superseded /
--     unverifiable), the reason (expired / authorization_changed / disproved /
--     superseded / evidence_missing / unverifiable), the evidence the verdict
--     rested on and the policy that produced it.
--   * agent_memory_retention: one row per retention decision, written *before*
--     any superseded compaction snapshot is removed.
--
-- Both tables refuse UPDATE and DELETE. A verdict therefore cannot be rewritten
-- after the fact, and the record of "we deleted these projections, under this
-- policy, at this time" cannot be adjusted to match what happened later. That
-- property is the point: invalidation is only auditable if its own history is
-- immutable.
--
-- The primary key of agent_memory_invalidations is (engagement_id, digest),
-- where digest is a canonical hash of the verdict. Re-running the same
-- evaluation over the same memory therefore inserts nothing (idempotent),
-- while a *changed* verdict for the same entry is a new row that sits beside
-- the old one instead of overwriting it — which is what makes a later
-- re-validation traceable.
--
-- Nothing here deletes journal events, verification results or memory entries.
-- Invalidation is an interpretation of the record, not a rewrite of it.
--
-- Additive only. Every statement is idempotent, so re-running the runner is safe.
--
-- NOTE: no explicit BEGIN/COMMIT; the migration runner owns the transaction.

CREATE TABLE IF NOT EXISTS agent_memory_invalidations (
    engagement_id TEXT NOT NULL,
    digest TEXT NOT NULL,
    entry_kind TEXT NOT NULL,
    entry_key TEXT NOT NULL,
    state TEXT NOT NULL
        CHECK (state IN ('valid', 'invalidated', 'superseded', 'unverifiable')),
    reason TEXT NOT NULL DEFAULT ''
        CHECK (reason IN (
            '', 'expired', 'authorization_changed', 'disproved', 'superseded',
            'evidence_missing', 'unverifiable'
        )),
    detail TEXT NOT NULL DEFAULT '',
    sequence BIGINT NOT NULL DEFAULT 0,
    finding_id TEXT NOT NULL DEFAULT '',
    evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    superseded_by TEXT NOT NULL DEFAULT '',
    recorded_at TEXT NOT NULL DEFAULT '',
    policy_fingerprint TEXT NOT NULL DEFAULT '',
    decided_by TEXT NOT NULL DEFAULT '',
    decided_at TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (engagement_id, digest),
    CONSTRAINT agent_memory_invalidations_state_reason CHECK (
        (state = 'valid' AND reason = '')
        OR (state <> 'valid' AND reason <> '')
    )
);

COMMENT ON TABLE agent_memory_invalidations IS
    'Append-only verdicts on whether recorded memory is still valid (Phase 3).';
COMMENT ON COLUMN agent_memory_invalidations.digest IS
    'Canonical hash of the verdict; makes re-evaluation idempotent and a changed verdict a new row.';
COMMENT ON COLUMN agent_memory_invalidations.detail IS
    'Human-readable justification. Never a credential; the same class of data the journal already stores.';
COMMENT ON COLUMN agent_memory_invalidations.decided_at IS
    'Evaluation instant supplied by the caller (ISO-8601 text), not a server clock guess.';

CREATE INDEX IF NOT EXISTS idx_agent_memory_invalidations_entry
    ON agent_memory_invalidations(engagement_id, entry_kind, entry_key, decided_at DESC);

CREATE INDEX IF NOT EXISTS idx_agent_memory_invalidations_state
    ON agent_memory_invalidations(engagement_id, state);

CREATE TABLE IF NOT EXISTS agent_memory_retention (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('plan', 'prune')),
    deleted INTEGER NOT NULL DEFAULT 0 CHECK (deleted >= 0),
    kept_sequences JSONB NOT NULL DEFAULT '[]'::jsonb,
    pruned_sequences JSONB NOT NULL DEFAULT '[]'::jsonb,
    reason TEXT NOT NULL DEFAULT '',
    decided_by TEXT NOT NULL DEFAULT '',
    decided_at TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE agent_memory_retention IS
    'Append-only record of bounded snapshot retention. Written before any projection is removed.';
COMMENT ON COLUMN agent_memory_retention.pruned_sequences IS
    'Covered-through sequences of the compaction snapshots removed by this decision. Journal events are never listed here: they are never deleted.';

CREATE INDEX IF NOT EXISTS idx_agent_memory_retention_engagement
    ON agent_memory_retention(engagement_id, decided_at DESC);

-- Append-only enforcement.
CREATE OR REPLACE FUNCTION memory_invalidation_records_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION '% is append-only: % denied', TG_TABLE_NAME, TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS agent_memory_invalidations_append_only ON agent_memory_invalidations;
CREATE TRIGGER agent_memory_invalidations_append_only
    BEFORE UPDATE OR DELETE ON agent_memory_invalidations
    FOR EACH ROW EXECUTE FUNCTION memory_invalidation_records_append_only();

DROP TRIGGER IF EXISTS agent_memory_retention_append_only ON agent_memory_retention;
CREATE TRIGGER agent_memory_retention_append_only
    BEFORE UPDATE OR DELETE ON agent_memory_retention
    FOR EACH ROW EXECUTE FUNCTION memory_invalidation_records_append_only();
