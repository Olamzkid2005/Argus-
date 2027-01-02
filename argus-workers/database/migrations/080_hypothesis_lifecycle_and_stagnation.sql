-- Migration 080: hypothesis lifecycle, structured fields and canonical evidence
--
-- Additive and idempotent. The migration runner owns the transaction.
--  * hypotheses gains a human-readable hypothesis_ref plus structured fields
--    for observation-driven hypotheses and mission/session association.
--  * the status CHECK constraint is widened to the full hypothesis lifecycle
--    while keeping the legacy UNVERIFIED/CONFIRMED/REJECTED states readable.
--  * hypothesis_history preserves lifecycle transitions across retests and
--    supersession.
--  * hypothesis_evidence stores canonical supporting/contradicting evidence
--    references for an engagement (not copied prose).

ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS hypothesis_ref TEXT NOT NULL DEFAULT '';
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS statement TEXT NOT NULL DEFAULT '';
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS security_question TEXT NOT NULL DEFAULT '';
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS suspected_behavior TEXT NOT NULL DEFAULT '';
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS explanation TEXT NOT NULL DEFAULT '';
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS target_entities JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS source_observation_ids JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS supporting_observation_ids JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS refuting_observation_ids JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS supporting_evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS refuting_evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS supporting_criteria JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS disconfirming_criteria JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS uncertainty TEXT NOT NULL DEFAULT '';
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS objective_ids JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS created_by TEXT NOT NULL DEFAULT '';
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS family TEXT NOT NULL DEFAULT '';
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS mission_id TEXT NOT NULL DEFAULT '';
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS session_id TEXT NOT NULL DEFAULT '';

-- Widen the lifecycle status constraint. Legacy rows stay valid.
ALTER TABLE hypotheses DROP CONSTRAINT IF EXISTS hypotheses_status_check;
ALTER TABLE hypotheses
    ADD CONSTRAINT hypotheses_status_check
    CHECK (status IN (
        'PROPOSED', 'UNVERIFIED', 'ACTIVE', 'TESTING', 'SUPPORTED',
        'CONFIRMED', 'REFUTED', 'REJECTED', 'INCONCLUSIVE', 'SUPERSEDED'
    ));

CREATE INDEX IF NOT EXISTS idx_hypotheses_ref
    ON hypotheses(engagement_id, hypothesis_ref);

ALTER TABLE investigation_hypotheses
    ADD COLUMN IF NOT EXISTS hypothesis_ref TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_inv_hypotheses_ref
    ON investigation_hypotheses(engagement_id, hypothesis_ref);

CREATE TABLE IF NOT EXISTS hypothesis_history (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    hypothesis_id TEXT NOT NULL,
    from_status TEXT NOT NULL DEFAULT '',
    to_status TEXT NOT NULL DEFAULT '',
    rationale TEXT NOT NULL DEFAULT '',
    evidence_ref TEXT NOT NULL DEFAULT '',
    task_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hypothesis_history_hypothesis
    ON hypothesis_history(engagement_id, hypothesis_id, created_at);

CREATE TABLE IF NOT EXISTS hypothesis_evidence (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    hypothesis_id TEXT NOT NULL,
    direction TEXT NOT NULL,
    evidence_ref TEXT NOT NULL,
    observation_id TEXT NOT NULL DEFAULT '',
    source_tool TEXT NOT NULL DEFAULT '',
    endpoint TEXT NOT NULL DEFAULT '',
    fingerprint TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hypothesis_evidence_hypothesis
    ON hypothesis_evidence(engagement_id, hypothesis_id, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_hypothesis_evidence_unique
    ON hypothesis_evidence(engagement_id, hypothesis_id, direction, evidence_ref);

COMMENT ON COLUMN hypotheses.hypothesis_ref IS
    'Human-readable hypothesis reference kept separate from the UUID primary key.';
COMMENT ON TABLE hypothesis_history IS
    'Append-only lifecycle transitions for a hypothesis across retests and supersession.';
COMMENT ON TABLE hypothesis_evidence IS
    'Canonical supporting/contradicting evidence links for hypotheses in one engagement.';
