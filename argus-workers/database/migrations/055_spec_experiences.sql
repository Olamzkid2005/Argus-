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
    -- Owning tenant. Always the org_id of the authoritative engagement, never
    -- a caller-supplied value. NULL means "no tenant could be attributed":
    -- such a row is never returned to another tenant, and cross-engagement
    -- recall fails closed rather than reading it globally.
    org_id UUID,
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

-- Tenant isolation -----------------------------------------------------------
--
-- Every read is scoped by org_id, so it is indexed with the two most common
-- filters. A legacy row with no attributable tenant keeps org_id NULL and is
-- simply never visible cross-engagement; it is not deleted.
CREATE INDEX IF NOT EXISTS idx_spec_experiences_org
    ON spec_experiences(org_id);
CREATE INDEX IF NOT EXISTS idx_spec_experiences_org_state
    ON spec_experiences(org_id, record_kind, state);

-- Backfill: the engagement that produced the experience is authoritative for
-- its ownership. Only rows with no tenant are touched, so re-running is safe
-- and a resolved row is never re-owned.
UPDATE spec_experiences AS s
SET org_id = e.org_id
FROM engagements AS e
WHERE s.org_id IS NULL
  AND e.org_id IS NOT NULL
  AND e.id::text IN (s.source_engagement_id, s.evidence_engagement_id);

-- A tenant may not be changed once written, and a row may not claim an
-- engagement of another tenant. Enforced by the writer via db_cursor(org_id=
-- ...) row-level security plus this consistency check on read-back:
CREATE OR REPLACE FUNCTION spec_experience_tenant_consistent()
RETURNS TRIGGER AS $$
BEGIN
    -- Every engagement reference associated with an experience must be owned by
    -- the row's tenant. A NULL org_id no longer satisfies the comparison: an
    -- engagement with no owning tenant cannot authorize a cross-engagement
    -- experience. The source and evidence engagements are both checked, and a
    -- row that names an engagement but has no tenant is refused outright
    -- rather than guessed at.
    IF NEW.org_id IS NULL THEN
        IF COALESCE(NEW.source_engagement_id, '') <> ''
           OR COALESCE(NEW.evidence_engagement_id, '') <> '' THEN
            RAISE EXCEPTION
                'SPEC experience % names an engagement but has no owning tenant',
                NEW.experience_id;
        END IF;
    ELSE
        IF COALESCE(NEW.source_engagement_id, '') <> ''
           AND NOT EXISTS (
                SELECT 1 FROM engagements
                WHERE id::text = NEW.source_engagement_id
                  AND org_id = NEW.org_id
           ) THEN
            RAISE EXCEPTION
                'SPEC experience % claims source engagement % of another tenant',
                NEW.experience_id, NEW.source_engagement_id;
        END IF;
        IF COALESCE(NEW.evidence_engagement_id, '') <> ''
           AND NOT EXISTS (
                SELECT 1 FROM engagements
                WHERE id::text = NEW.evidence_engagement_id
                  AND org_id = NEW.org_id
           ) THEN
            RAISE EXCEPTION
                'SPEC experience % claims evidence engagement % of another tenant',
                NEW.experience_id, NEW.evidence_engagement_id;
        END IF;
    END IF;
    IF TG_OP = 'UPDATE' AND OLD.org_id IS DISTINCT FROM NEW.org_id THEN
        RAISE EXCEPTION 'SPEC experience % cannot change tenant', NEW.experience_id;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS spec_experience_tenant_guard ON spec_experiences;
CREATE TRIGGER spec_experience_tenant_guard
    BEFORE INSERT OR UPDATE ON spec_experiences
    FOR EACH ROW EXECUTE FUNCTION spec_experience_tenant_consistent();
