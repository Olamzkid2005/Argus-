-- Migration 047: Shared engagement intelligence — submission ledger + attempts
--
-- P4 keeps the canonical graph (graph_assets, graph_asset_observations,
-- graph_nodes, findings, hypotheses) as the only authoritative shared knowledge.
-- This migration adds exactly two pieces of *execution history*, never facts:
--
--  1. engagement_intelligence_submissions — the idempotency/recovery ledger for
--     a specialist submission. (engagement_id, submission_key) identifies one
--     logical submission; payload_digest distinguishes a replay from a
--     conflicting re-use of the same key. A lease (fencing token + database
--     time) lets a crashed owner's submission be reclaimed without letting a
--     stale owner commit a receipt.
--  2. engagement_intelligence_directions — what was already attempted and how
--     it ended. These are attempts, not proof: an absence_claim column exists
--     so the database itself records that no row here concludes anything is
--     absent, and it is constrained to false.
--
-- Additive only: no table, column, constraint or index that existed before is
-- altered. Every statement is idempotent, so re-running the runner is safe.
--
-- NOTE: no explicit BEGIN/COMMIT here. The migration runner wraps each file in
-- its own transaction; an embedded COMMIT would let a later failing statement
-- leave a half-applied migration behind.

CREATE TABLE IF NOT EXISTS engagement_intelligence_submissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id UUID NOT NULL,
    submission_key TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    specialist TEXT,
    action_id TEXT,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'committed', 'rejected')),
    attempts INTEGER NOT NULL DEFAULT 1,
    lease_token TEXT,
    lease_expires_at TIMESTAMPTZ,
    outcome TEXT,
    receipt JSONB NOT NULL DEFAULT '{}'::jsonb,
    error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT engagement_intelligence_submissions_unique
        UNIQUE (engagement_id, submission_key)
);

COMMENT ON TABLE engagement_intelligence_submissions IS
    'Idempotency + lease ledger for specialist intelligence submissions (P4).';
COMMENT ON COLUMN engagement_intelligence_submissions.submission_key IS
    'Stable per-logical-submission key (control-plane task + intent).';
COMMENT ON COLUMN engagement_intelligence_submissions.payload_digest IS
    'Digest of the normalised payload: same key + same digest replays, a different digest conflicts.';
COMMENT ON COLUMN engagement_intelligence_submissions.lease_token IS
    'Fencing token of the current owner; only the holder may commit the receipt.';
COMMENT ON COLUMN engagement_intelligence_submissions.lease_expires_at IS
    'Database-time lease expiry; a pending row may only be reclaimed after it passes.';

CREATE INDEX IF NOT EXISTS idx_intelligence_submissions_status
    ON engagement_intelligence_submissions(engagement_id, status);

CREATE TABLE IF NOT EXISTS engagement_intelligence_directions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id UUID NOT NULL,
    direction_key TEXT NOT NULL,
    objective TEXT NOT NULL,
    tool TEXT,
    outcome TEXT NOT NULL
        CHECK (outcome IN (
            'completed_with_results',
            'completed_no_results',
            'failed',
            'blocked',
            'timed_out',
            'cancelled',
            'partial'
        )),
    reason TEXT,
    source_specialist TEXT,
    subtask_id TEXT,
    evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    absence_claim BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT engagement_intelligence_directions_unique
        UNIQUE (engagement_id, direction_key),
    -- A recorded attempt never asserts absence, and no value of outcome can
    -- make it do so (a failed or empty run is not evidence the bug is absent).
    CONSTRAINT engagement_intelligence_directions_no_absence
        CHECK (absence_claim = FALSE)
);

COMMENT ON TABLE engagement_intelligence_directions IS
    'Investigation directions already attempted, with their execution outcome (P4).';
COMMENT ON COLUMN engagement_intelligence_directions.outcome IS
    'Execution outcome, never a proof status; completed_no_results is not absence.';
COMMENT ON COLUMN engagement_intelligence_directions.absence_claim IS
    'Constrained to false: this ledger can never record proof of absence.';

CREATE INDEX IF NOT EXISTS idx_intelligence_directions_engagement
    ON engagement_intelligence_directions(engagement_id, created_at DESC);

-- Conclusion-created planner todos need a stable identity: a crash after the
-- todo insert but before the task is finished must not create a second logical
-- todo on retry. Ordinary planner todo creation passes NULL and is unchanged
-- (it is not constrained by this index).
ALTER TABLE planner_todos
    ADD COLUMN IF NOT EXISTS dedupe_key TEXT;

COMMENT ON COLUMN planner_todos.dedupe_key IS
    'Stable idempotency identity for a dispatcher-generated todo (NULL for ordinary planner work).';

CREATE UNIQUE INDEX IF NOT EXISTS idx_planner_todos_dedupe
    ON planner_todos(engagement_id, dedupe_key)
    WHERE dedupe_key IS NOT NULL;
