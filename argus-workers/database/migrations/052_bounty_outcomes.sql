-- Migration 052: explicit bug-bounty submission and outcome records.
--
-- A finding is never paid because it exists or because a local report was
-- generated. `paid` requires both an external submission reference and an
-- external outcome reference; unsubmitted findings remain unsubmitted.

CREATE TABLE IF NOT EXISTS bounty_outcomes (
    engagement_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    platform TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL
        CHECK (status IN (
            'unsubmitted', 'submitted', 'triaged', 'duplicate',
            'rejected', 'informative', 'paid'
        )),
    submission_ref TEXT NOT NULL DEFAULT '',
    outcome_ref TEXT NOT NULL DEFAULT '',
    recorded_by TEXT NOT NULL DEFAULT '',
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    note TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (engagement_id, finding_id),
    CHECK (status <> 'paid' OR (submission_ref <> '' AND outcome_ref <> '')),
    CHECK (status NOT IN ('submitted', 'triaged') OR submission_ref <> '')
);

CREATE INDEX IF NOT EXISTS idx_bounty_outcomes_engagement
    ON bounty_outcomes(engagement_id, recorded_at DESC);

COMMENT ON TABLE bounty_outcomes IS
    'Explicit bounty submission/outcome records; discovery alone is never a paid result.';
