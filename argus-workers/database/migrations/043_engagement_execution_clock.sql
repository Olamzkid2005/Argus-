-- Migration 043: separate engagement lifecycle from execution lifecycle.
--
-- `engagements.created_at` records when the engagement record was created, and
-- `started_at` (migration 001) records when execution first began. The
-- orchestrator's hard timeout read `created_at`, so every engagement older than
-- the timeout was terminated on its first phase — including a resumed run and a
-- scheduled engagement created earlier. This migration adds `resumed_at`, the
-- timestamp an explicit resume restarts the execution clock from, so the
-- timeout measures execution time rather than the age of the record.
--
-- `created_at` is never rewritten: it is the audit fact. The execution clock is
-- `GREATEST(COALESCE(resumed_at, started_at), started_at)`.
--
-- NOTE: no explicit BEGIN/COMMIT; the migration runner owns the transaction.

ALTER TABLE engagements
    ADD COLUMN IF NOT EXISTS resumed_at TIMESTAMPTZ;

COMMENT ON COLUMN engagements.started_at IS
    'When execution of this engagement first started (set once by the first phase, preserved across phases).';

COMMENT ON COLUMN engagements.resumed_at IS
    'When execution was explicitly resumed; resets the hard-timeout reference. NULL when never resumed.';

-- An engagement that already started keeps its existing started_at. Rows that
-- never started stay NULL so the first phase claims the clock instead of
-- inheriting the record's age.
UPDATE engagements
   SET started_at = updated_at
 WHERE started_at IS NULL
   AND status NOT IN ('created', 'paused');
