-- Migration 049: durable engagement closeout records.
--
-- Phase 7 asks for one explicit teardown step when an assessment stops, whose
-- results are recorded so a failed cleanup is visible and a successful one is
-- not repeated forever. This table is that record.
--
-- Conventions that matter:
--
--   * engagement_id is TEXT, not a UUID FK: local engagements ("ENG-…") have no
--     PostgreSQL row, and a closeout still has to be recorded for them.
--   * (engagement_id, run_key) is unique. The default run key is 'final', so a
--     retried closeout updates one row instead of appending a duplicate audit
--     trail; a separate sweep ("abandoned-run") gets its own key.
--   * status is the *cleanup* status only (in_progress/completed/partial/
--     failed). It never says the assessment succeeded. outcome carries the
--     execution outcome the caller reported, so a cancelled run stays cancelled
--     in the record instead of reading as a completion.
--   * steps/problems are JSONB lists of identifiers, counts and reasons. No
--     secrets, no prompt contents, no evidence payloads: the artifact and
--     workspace stores remain the systems that hold evidence.
--
-- Additive only; every statement is idempotent.
--
-- NOTE: no explicit BEGIN/COMMIT here. The migration runner wraps each file in
-- its own transaction.

CREATE TABLE IF NOT EXISTS engagement_closeouts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id TEXT NOT NULL,
    run_key TEXT NOT NULL DEFAULT 'final',
    outcome TEXT NOT NULL DEFAULT 'unknown',
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'in_progress'
        CHECK (status IN ('in_progress', 'completed', 'partial', 'failed')),
    steps JSONB NOT NULL DEFAULT '[]'::jsonb,
    problems JSONB NOT NULL DEFAULT '[]'::jsonb,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ,
    error TEXT NOT NULL DEFAULT '',
    CONSTRAINT engagement_closeouts_run_unique UNIQUE (engagement_id, run_key)
);

CREATE INDEX IF NOT EXISTS idx_engagement_closeouts_engagement
    ON engagement_closeouts(engagement_id, started_at DESC);

COMMENT ON TABLE engagement_closeouts IS
    'One row per engagement closeout attempt: teardown steps, failures and the execution outcome that triggered it.';

COMMENT ON COLUMN engagement_closeouts.status IS
    'Cleanup status only. completed means teardown finished, never that the assessment succeeded.';

COMMENT ON COLUMN engagement_closeouts.outcome IS
    'Execution outcome reported by the caller (completed/failed/cancelled/interrupted/unknown).';
