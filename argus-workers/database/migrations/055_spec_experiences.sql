-- Migration 055: SPEC experience catalogue
--
-- SPEC (Security Procedure & Experience Cache) is cross-engagement procedural
-- knowledge: verified technical procedures from authorized engagements, plus a
-- separate diagnostic history of failed attempts. This migration adds exactly
-- one table. It does not touch, replace or duplicate the existing memory
-- systems:
--
--   * agent_continuity_memory (045) remains the per-engagement working memory;
--   * verification_results (048) remains the authority on what one
--     verification established;
--   * graph_* (033) remains the exploration graph.
--
-- A SPEC row is not proof by itself. Only a row whose independently_verified
-- flag is true, whose state is verified/revalidated, and whose record cites a
-- catalogued contract and verifier can be recalled as a baseline. The learner
-- is the only writer and it refuses anything less (see spec/learner.py).
--
-- Idempotency: submission_key identifies one logical learning submission
-- (engagement + action + procedure digest). The partial unique index makes a
-- replay an update of the same row rather than a duplicate, while diagnostics
-- with no submission key are not constrained.
--
-- Additive and idempotent: no existing object is altered, and re-running the
-- migration runner is safe.
--
-- NOTE: no explicit BEGIN/COMMIT here. The migration runner wraps each file in
-- its own transaction; an embedded COMMIT would let a later failing statement
-- leave a half-applied migration behind.

CREATE TABLE IF NOT EXISTS spec_experiences (
    experience_id UUID PRIMARY KEY,
    record_kind TEXT NOT NULL DEFAULT 'experience'
        CHECK (record_kind IN ('experience', 'diagnostic')),
    category TEXT NOT NULL DEFAULT '',
    objective TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'observed'
        CHECK (state IN (
            'observed', 'attempted', 'verified', 'revalidated', 'stale', 'invalidated'
        )),
    outcome TEXT NOT NULL DEFAULT 'attempted',
    source_engagement_id TEXT NOT NULL DEFAULT '',
    evidence_engagement_id TEXT NOT NULL DEFAULT '',
    procedure_digest TEXT NOT NULL DEFAULT '',
    environment_identity TEXT NOT NULL DEFAULT '',
    submission_key TEXT NOT NULL DEFAULT '',
    variant_of UUID,
    superseded_by UUID,
    independently_verified BOOLEAN NOT NULL DEFAULT FALSE,
    verified_environment_count INTEGER NOT NULL DEFAULT 0,
    success_count INTEGER NOT NULL DEFAULT 0,
    failure_count INTEGER NOT NULL DEFAULT 0,
    record JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE spec_experiences IS
    'SPEC cross-engagement procedure experience and diagnostic history; never an authorization source.';
COMMENT ON COLUMN spec_experiences.record_kind IS
    'experience = a procedure; diagnostic = a failed or ruled-out attempt, never a reusable baseline.';
COMMENT ON COLUMN spec_experiences.state IS
    'Lifecycle: observed, attempted, verified, revalidated, stale, invalidated.';
COMMENT ON COLUMN spec_experiences.submission_key IS
    'Idempotency identity of one logical submission (engagement + action + procedure digest).';
COMMENT ON COLUMN spec_experiences.variant_of IS
    'The experience this one is an instance or improvement of; lineage is never overwritten.';
COMMENT ON COLUMN spec_experiences.independently_verified IS
    'True only when a verifier reproduced the procedure; the learner never trusts a caller flag alone.';
COMMENT ON COLUMN spec_experiences.record IS
    'The complete sanitized experience record (no secrets, no target-specific values).';

CREATE UNIQUE INDEX IF NOT EXISTS idx_spec_experiences_submission
    ON spec_experiences(submission_key)
    WHERE submission_key <> '';

CREATE INDEX IF NOT EXISTS idx_spec_experiences_objective
    ON spec_experiences(objective);

CREATE INDEX IF NOT EXISTS idx_spec_experiences_kind_state
    ON spec_experiences(record_kind, state);

CREATE INDEX IF NOT EXISTS idx_spec_experiences_digest
    ON spec_experiences(procedure_digest);

CREATE INDEX IF NOT EXISTS idx_spec_experiences_variant
    ON spec_experiences(variant_of)
    WHERE variant_of IS NOT NULL;
