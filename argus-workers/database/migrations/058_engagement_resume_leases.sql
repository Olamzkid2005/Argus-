-- Migration 058: exclusive PostgreSQL resume ownership (lease + generation).
--
-- A row lock serializes two resumes but does not stop the second waiter from
-- seeing `running` and starting the same engagement again. Every successful
-- resume now claims the next execution generation and a time-bounded lease.
-- A running engagement with an active lease refuses another resume; a stale
-- running engagement whose lease has expired can be reclaimed.
--
-- NOTE: no explicit BEGIN/COMMIT; the migration runner owns the transaction.

ALTER TABLE engagements
    ADD COLUMN IF NOT EXISTS execution_generation BIGINT NOT NULL DEFAULT 0;

ALTER TABLE engagements
    ADD COLUMN IF NOT EXISTS resume_lease_owner TEXT;

ALTER TABLE engagements
    ADD COLUMN IF NOT EXISTS resume_lease_expires_at TIMESTAMPTZ;

COMMENT ON COLUMN engagements.execution_generation IS
    'Monotonic resume/execution claim generation; incremented by each successful resume.';
COMMENT ON COLUMN engagements.resume_lease_owner IS
    'Opaque owner token for the active resume lease; replaced on each claimed generation.';
COMMENT ON COLUMN engagements.resume_lease_expires_at IS
    'Expiry of the active resume lease; a running engagement may be reclaimed after this time.';

CREATE INDEX IF NOT EXISTS idx_engagements_resume_lease_expiry
    ON engagements(resume_lease_expires_at)
    WHERE resume_lease_expires_at IS NOT NULL;
