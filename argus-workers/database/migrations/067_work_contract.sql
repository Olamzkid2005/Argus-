-- Migration 067: versioned work contract and outcome provenance (WP0/WP1)
--
-- Additive and idempotent. The migration runner owns the transaction.
-- * contract/schema columns on coordination work items and submissions
-- * objective identity and acceptance contract on goals/objectives and delegation
-- * producer/verifier provenance on findings and verification results
-- * durable work item attempts, blockers and outcome snapshots
--
-- Legacy rows keep defaulted legacy.v0 markers and are never treated as proof.
-- No existing table is dropped or rewritten.

ALTER TABLE coord_tasks
    ADD COLUMN IF NOT EXISTS contract_version TEXT NOT NULL DEFAULT 'legacy.v0';
ALTER TABLE coord_tasks
    ADD COLUMN IF NOT EXISTS result_schema TEXT NOT NULL DEFAULT 'legacy.v0';
ALTER TABLE coord_tasks
    ADD COLUMN IF NOT EXISTS work_kind TEXT NOT NULL DEFAULT 'generic';
ALTER TABLE coord_tasks
    ADD COLUMN IF NOT EXISTS required_outcomes JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE coord_landed
    ADD COLUMN IF NOT EXISTS contract_version TEXT NOT NULL DEFAULT 'legacy.v0';
ALTER TABLE coord_landed
    ADD COLUMN IF NOT EXISTS result_schema TEXT NOT NULL DEFAULT 'legacy.v0';
ALTER TABLE coord_landed
    ADD COLUMN IF NOT EXISTS result_status TEXT NOT NULL DEFAULT '';
ALTER TABLE coord_landed
    ADD COLUMN IF NOT EXISTS result_validated BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE coord_landed
    ADD COLUMN IF NOT EXISTS validation_errors JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE engagement_goals
    ADD COLUMN IF NOT EXISTS schema_version TEXT NOT NULL DEFAULT 'legacy.v0';
ALTER TABLE engagement_goals
    ADD COLUMN IF NOT EXISTS contract_version TEXT NOT NULL DEFAULT 'legacy.v0';

ALTER TABLE investigation_objectives
    ADD COLUMN IF NOT EXISTS acceptance_mode TEXT NOT NULL DEFAULT 'coverage';
ALTER TABLE investigation_objectives
    ADD COLUMN IF NOT EXISTS contract_version TEXT NOT NULL DEFAULT 'legacy.v0';
ALTER TABLE investigation_objectives
    ADD COLUMN IF NOT EXISTS required_outcomes JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE investigation_objectives
    ADD COLUMN IF NOT EXISTS expected_result_schema TEXT NOT NULL DEFAULT 'legacy.v0';
ALTER TABLE investigation_objectives
    ADD COLUMN IF NOT EXISTS owner_agent_id TEXT NOT NULL DEFAULT '';

ALTER TABLE delegation_tasks
    ADD COLUMN IF NOT EXISTS objective_id TEXT NOT NULL DEFAULT '';
ALTER TABLE delegation_tasks
    ADD COLUMN IF NOT EXISTS contract_version TEXT NOT NULL DEFAULT '1.0';
ALTER TABLE delegation_tasks
    ADD COLUMN IF NOT EXISTS result_schema TEXT NOT NULL DEFAULT 'argus.specialist_result.v1';
ALTER TABLE delegation_tasks
    ADD COLUMN IF NOT EXISTS acceptance_mode TEXT NOT NULL DEFAULT 'coverage';
ALTER TABLE delegation_tasks
    ADD COLUMN IF NOT EXISTS required_outcomes JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE delegation_tasks
    ADD COLUMN IF NOT EXISTS owner_agent_id TEXT NOT NULL DEFAULT '';

ALTER TABLE delegation_subtasks
    ADD COLUMN IF NOT EXISTS objective_id TEXT NOT NULL DEFAULT '';
ALTER TABLE delegation_subtasks
    ADD COLUMN IF NOT EXISTS contract_version TEXT NOT NULL DEFAULT '1.0';
ALTER TABLE delegation_subtasks
    ADD COLUMN IF NOT EXISTS result_schema TEXT NOT NULL DEFAULT 'argus.specialist_result.v1';
ALTER TABLE delegation_subtasks
    ADD COLUMN IF NOT EXISTS work_kind TEXT NOT NULL DEFAULT 'specialist';
ALTER TABLE delegation_subtasks
    ADD COLUMN IF NOT EXISTS acceptance_conditions JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE delegation_subtasks
    ADD COLUMN IF NOT EXISTS required_outcomes JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE delegation_subtasks
    ADD COLUMN IF NOT EXISTS owner_agent_id TEXT NOT NULL DEFAULT '';

ALTER TABLE findings
    ADD COLUMN IF NOT EXISTS producer_work_item_id TEXT NOT NULL DEFAULT '';
ALTER TABLE findings
    ADD COLUMN IF NOT EXISTS verifier_work_item_id TEXT NOT NULL DEFAULT '';
ALTER TABLE findings
    ADD COLUMN IF NOT EXISTS producer_agent_id TEXT NOT NULL DEFAULT '';
ALTER TABLE findings
    ADD COLUMN IF NOT EXISTS verifier_agent_id TEXT NOT NULL DEFAULT '';

ALTER TABLE verification_results
    ADD COLUMN IF NOT EXISTS objective_id TEXT NOT NULL DEFAULT '';
ALTER TABLE verification_results
    ADD COLUMN IF NOT EXISTS work_item_id TEXT NOT NULL DEFAULT '';
ALTER TABLE verification_results
    ADD COLUMN IF NOT EXISTS producer_agent_id TEXT NOT NULL DEFAULT '';
ALTER TABLE verification_results
    ADD COLUMN IF NOT EXISTS verifier_agent_id TEXT NOT NULL DEFAULT '';
ALTER TABLE verification_results
    ADD COLUMN IF NOT EXISTS proof_state TEXT NOT NULL DEFAULT 'unverified';
ALTER TABLE verification_results
    ADD COLUMN IF NOT EXISTS work_contract_version TEXT NOT NULL DEFAULT 'legacy.v0';
ALTER TABLE verification_results
    ADD COLUMN IF NOT EXISTS proof_reference JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS idx_coord_tasks_objective
    ON coord_tasks(engagement_id, objective_id);
CREATE INDEX IF NOT EXISTS idx_investigation_objectives_owner
    ON investigation_objectives(engagement_id, owner_agent_id);
CREATE INDEX IF NOT EXISTS idx_findings_producer_work_item
    ON findings(engagement_id, producer_work_item_id);

CREATE TABLE IF NOT EXISTS work_item_attempts (
    attempt_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT '',
    engagement_id TEXT NOT NULL,
    objective_id TEXT NOT NULL,
    work_item_id TEXT NOT NULL,
    agent_id TEXT NOT NULL DEFAULT '',
    attempt_number INTEGER NOT NULL DEFAULT 0,
    outcome TEXT NOT NULL,
    technique_fingerprint JSONB NOT NULL DEFAULT '{}'::jsonb,
    hypothesis TEXT NOT NULL DEFAULT '',
    expected_signal TEXT NOT NULL DEFAULT '',
    observed_result TEXT NOT NULL DEFAULT '',
    failure_class TEXT NOT NULL DEFAULT '',
    evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    next_work_item_id TEXT NOT NULL DEFAULT '',
    blocker_id TEXT NOT NULL DEFAULT '',
    contract_version TEXT NOT NULL DEFAULT '1.0',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_work_item_attempts_work
    ON work_item_attempts(engagement_id, work_item_id, created_at);
CREATE INDEX IF NOT EXISTS idx_work_item_attempts_objective
    ON work_item_attempts(engagement_id, objective_id, created_at);

CREATE TABLE IF NOT EXISTS work_item_blockers (
    blocker_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT '',
    engagement_id TEXT NOT NULL,
    objective_id TEXT NOT NULL DEFAULT '',
    work_item_id TEXT NOT NULL DEFAULT '',
    agent_id TEXT NOT NULL DEFAULT '',
    code TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    observed_evidence TEXT NOT NULL DEFAULT '',
    evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    unblock_condition TEXT NOT NULL DEFAULT '',
    attempted_actions JSONB NOT NULL DEFAULT '[]'::jsonb,
    status TEXT NOT NULL DEFAULT 'open',
    resolved_by TEXT NOT NULL DEFAULT '',
    contract_version TEXT NOT NULL DEFAULT '1.0',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_work_item_blockers_work
    ON work_item_blockers(engagement_id, work_item_id, created_at);
CREATE INDEX IF NOT EXISTS idx_work_item_blockers_objective
    ON work_item_blockers(engagement_id, objective_id, status);

CREATE TABLE IF NOT EXISTS work_outcome_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    objective_id TEXT NOT NULL DEFAULT '',
    work_item_id TEXT NOT NULL DEFAULT '',
    result_schema TEXT NOT NULL DEFAULT 'legacy.v0',
    contract_version TEXT NOT NULL DEFAULT 'legacy.v0',
    result_status TEXT NOT NULL DEFAULT '',
    result_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    proof_state TEXT NOT NULL DEFAULT 'unverified',
    verification_record_id TEXT NOT NULL DEFAULT '',
    producer_work_item_id TEXT NOT NULL DEFAULT '',
    producer_agent_id TEXT NOT NULL DEFAULT '',
    verifier_work_item_id TEXT NOT NULL DEFAULT '',
    verifier_agent_id TEXT NOT NULL DEFAULT '',
    legacy BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_work_outcome_snapshots_engagement
    ON work_outcome_snapshots(engagement_id, created_at);
CREATE INDEX IF NOT EXISTS idx_work_outcome_snapshots_work
    ON work_outcome_snapshots(engagement_id, work_item_id, created_at);

COMMENT ON COLUMN coord_tasks.contract_version IS
    'Work contract version; legacy.v0 rows are readable but never proof-bearing.';
COMMENT ON COLUMN coord_landed.result_validated IS
    'True only when the shared contract validator accepted the structured result.';
COMMENT ON TABLE work_item_attempts IS
    'Durable attempted-action memory: technique, hypothesis, observed result and next action.';
COMMENT ON TABLE work_item_blockers IS
    'Structured real blockers with observed evidence, unblock condition and attempted actions.';
COMMENT ON TABLE work_outcome_snapshots IS
    'Outcome snapshots with producer/verifier provenance; proof state is never inferred from a summary.';
