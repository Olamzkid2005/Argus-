-- Migration 049: explicit security coverage annotations
--
-- Phase 9 derives coverage from evidence that already exists:
--
--   * tool_metrics        — did a mapped tool run, and did it succeed?
--   * findings            — was an attributed finding persisted with evidence?
--   * verification_results— was a reproduction attempt recorded with artifacts?
--
-- One fact cannot be derived from those tables: an operator's explicit
-- declaration that an objective was planned, blocked, not applicable or
-- inconclusive. This table stores only that declaration. It is NOT a coverage
-- ledger: no derived coverage row is written here, so a stored annotation can
-- never disagree with the evidence that produces the report.
--
-- Guards that matter:
--
--   * `state` is a CHECK list of explanation states. `executed` and `verified`
--     are absent by design: a declaration must not be able to manufacture
--     coverage, and the application rejects those values as well.
--   * `reason` must be non-empty. "not applicable" without a reason is
--     indistinguishable from "we forgot", which is the confusion Phase 9
--     exists to remove.
--   * the unique key is (engagement_id, run_id, objective_id,
--     taxonomy_version), so re-recording a declaration is an idempotent UPSERT
--     and two contradictory states for the same objective cannot coexist.
--   * `taxonomy_version` keeps a historical record readable after the taxonomy
--     changes; an annotation from another version is not silently applied.
--
-- Additive only, and every statement is idempotent. No explicit
-- BEGIN/COMMIT: the migration runner wraps each file in one transaction.

CREATE TABLE IF NOT EXISTS coverage_objective_states (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id TEXT NOT NULL,
    run_id TEXT NOT NULL DEFAULT '',
    objective_id TEXT NOT NULL
        CHECK (objective_id ~ '^[A-Z][A-Z0-9_]*(\.[A-Z][A-Z0-9_]*){2}$'),
    taxonomy_version TEXT NOT NULL
        CHECK (length(btrim(taxonomy_version)) > 0),
    state TEXT NOT NULL
        CHECK (state IN ('planned', 'blocked', 'not_applicable', 'inconclusive')),
    reason TEXT NOT NULL
        CHECK (length(btrim(reason)) > 0),
    evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(evidence_refs) = 'array'),
    recorded_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT coverage_objective_states_unique
        UNIQUE (engagement_id, run_id, objective_id, taxonomy_version)
);

COMMENT ON TABLE coverage_objective_states IS
    'Explicit operator declarations about coverage objectives (Phase 9). '
    'Explanations only; derived coverage is never stored.';
COMMENT ON COLUMN coverage_objective_states.state IS
    'planned | blocked | not_applicable | inconclusive. executed/verified are '
    'rejected because a declaration cannot establish coverage.';
COMMENT ON COLUMN coverage_objective_states.reason IS
    'Why the objective is in this state; required so "not applicable" is '
    'distinguishable from "not assessed".';
COMMENT ON COLUMN coverage_objective_states.taxonomy_version IS
    'Taxonomy release the objective id belongs to; stale annotations are not applied.';

CREATE INDEX IF NOT EXISTS idx_coverage_objective_states_engagement
    ON coverage_objective_states(engagement_id, run_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_coverage_objective_states_objective
    ON coverage_objective_states(objective_id, taxonomy_version);
