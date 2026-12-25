-- Migration 074: offensive investigation & strategy engine
--
-- Additive and idempotent. Extends the existing investigation objective table
-- with first-class security-question fields and adds portable storage for
-- structured observations, observation-driven hypotheses, attack strategies,
-- strategy steps, strategy revision history and intelligence metric events.
-- SQLite local mode bootstraps the same schema from
-- database/investigation_repository.py. The migration runner owns the
-- transaction.

ALTER TABLE investigation_intel_objectives
    ADD COLUMN IF NOT EXISTS statement TEXT NOT NULL DEFAULT '';
ALTER TABLE investigation_intel_objectives
    ADD COLUMN IF NOT EXISTS security_question TEXT NOT NULL DEFAULT '';
ALTER TABLE investigation_intel_objectives
    ADD COLUMN IF NOT EXISTS rationale TEXT NOT NULL DEFAULT '';
ALTER TABLE investigation_intel_objectives
    ADD COLUMN IF NOT EXISTS source_observation_ids TEXT NOT NULL DEFAULT '[]';
ALTER TABLE investigation_intel_objectives
    ADD COLUMN IF NOT EXISTS source_hypothesis_ids TEXT NOT NULL DEFAULT '[]';
ALTER TABLE investigation_intel_objectives
    ADD COLUMN IF NOT EXISTS supporting_evidence_refs TEXT NOT NULL DEFAULT '[]';
ALTER TABLE investigation_intel_objectives
    ADD COLUMN IF NOT EXISTS related_objective_ids TEXT NOT NULL DEFAULT '[]';
ALTER TABLE investigation_intel_objectives
    ADD COLUMN IF NOT EXISTS success_criteria TEXT NOT NULL DEFAULT '[]';
ALTER TABLE investigation_intel_objectives
    ADD COLUMN IF NOT EXISTS disconfirming_criteria TEXT NOT NULL DEFAULT '[]';
ALTER TABLE investigation_intel_objectives
    ADD COLUMN IF NOT EXISTS created_by TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS investigation_observations (
    observation_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    subject TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    source_tool TEXT NOT NULL DEFAULT '',
    action_id TEXT NOT NULL DEFAULT '',
    status_code INTEGER,
    facts TEXT NOT NULL DEFAULT '{}',
    evidence_ref TEXT NOT NULL DEFAULT '',
    observed_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, observation_id)
);
CREATE INDEX IF NOT EXISTS idx_inv_observations_engagement
    ON investigation_observations(engagement_id, observed_at);
CREATE INDEX IF NOT EXISTS idx_inv_observations_kind
    ON investigation_observations(engagement_id, kind);

CREATE TABLE IF NOT EXISTS investigation_hypotheses (
    hypothesis_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    statement TEXT NOT NULL,
    suspected_behavior TEXT NOT NULL DEFAULT '',
    explanation TEXT NOT NULL DEFAULT '',
    security_question TEXT NOT NULL DEFAULT '',
    target_entities TEXT NOT NULL DEFAULT '[]',
    source_observation_ids TEXT NOT NULL DEFAULT '[]',
    supporting_observation_ids TEXT NOT NULL DEFAULT '[]',
    refuting_observation_ids TEXT NOT NULL DEFAULT '[]',
    supporting_evidence_refs TEXT NOT NULL DEFAULT '[]',
    refuting_evidence_refs TEXT NOT NULL DEFAULT '[]',
    supporting_criteria TEXT NOT NULL DEFAULT '[]',
    disconfirming_criteria TEXT NOT NULL DEFAULT '[]',
    uncertainty TEXT NOT NULL DEFAULT '',
    objective_ids TEXT NOT NULL DEFAULT '[]',
    confidence REAL NOT NULL DEFAULT 0.5,
    status TEXT NOT NULL DEFAULT 'PROPOSED',
    canonical_key TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'deterministic',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, hypothesis_id)
);
CREATE INDEX IF NOT EXISTS idx_inv_hypotheses_status
    ON investigation_hypotheses(engagement_id, status);
CREATE INDEX IF NOT EXISTS idx_inv_hypotheses_canonical
    ON investigation_hypotheses(engagement_id, canonical_key);

CREATE TABLE IF NOT EXISTS attack_strategies (
    strategy_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    objective_id TEXT NOT NULL,
    hypothesis_ids TEXT NOT NULL DEFAULT '[]',
    rationale TEXT NOT NULL DEFAULT '',
    target_entities TEXT NOT NULL DEFAULT '[]',
    required_identities TEXT NOT NULL DEFAULT '[]',
    preconditions TEXT NOT NULL DEFAULT '[]',
    expected_observations TEXT NOT NULL DEFAULT '[]',
    disconfirming_observations TEXT NOT NULL DEFAULT '[]',
    completion_criteria TEXT NOT NULL DEFAULT '[]',
    risk_assessment TEXT NOT NULL DEFAULT '{}',
    confidence REAL NOT NULL DEFAULT 0.5,
    priority REAL NOT NULL DEFAULT 0.5,
    revision INTEGER NOT NULL DEFAULT 1,
    parent_strategy_id TEXT,
    status TEXT NOT NULL DEFAULT 'PROPOSED',
    revision_trigger TEXT NOT NULL DEFAULT '',
    revision_reason TEXT NOT NULL DEFAULT '',
    revision_kind TEXT NOT NULL DEFAULT '',
    reasoning_mode TEXT NOT NULL DEFAULT 'deterministic',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, strategy_id)
);
CREATE INDEX IF NOT EXISTS idx_inv_strategies_objective
    ON attack_strategies(engagement_id, objective_id, revision);
CREATE INDEX IF NOT EXISTS idx_inv_strategies_status
    ON attack_strategies(engagement_id, status);
CREATE INDEX IF NOT EXISTS idx_inv_strategies_parent
    ON attack_strategies(engagement_id, parent_strategy_id);

CREATE TABLE IF NOT EXISTS strategy_steps (
    step_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    strategy_id TEXT NOT NULL,
    step_order INTEGER NOT NULL DEFAULT 0,
    intent TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    target_entities TEXT NOT NULL DEFAULT '[]',
    prerequisites TEXT NOT NULL DEFAULT '[]',
    required_capabilities TEXT NOT NULL DEFAULT '[]',
    expected_observation TEXT NOT NULL DEFAULT '',
    disconfirming_observation TEXT NOT NULL DEFAULT '',
    completion_condition TEXT NOT NULL DEFAULT '',
    identity TEXT NOT NULL DEFAULT '',
    expected_identity_behavior TEXT NOT NULL DEFAULT '',
    mapped_tool TEXT NOT NULL DEFAULT '',
    mapped_arguments TEXT NOT NULL DEFAULT '{}',
    capability_resolution TEXT NOT NULL DEFAULT '{}',
    execution_status TEXT NOT NULL DEFAULT 'PENDING',
    result_refs TEXT NOT NULL DEFAULT '[]',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, step_id)
);
CREATE INDEX IF NOT EXISTS idx_inv_strategy_steps
    ON strategy_steps(engagement_id, strategy_id, step_order);

CREATE TABLE IF NOT EXISTS strategy_revisions (
    revision_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    objective_id TEXT NOT NULL,
    strategy_id TEXT NOT NULL,
    previous_strategy_id TEXT NOT NULL DEFAULT '',
    revision_number INTEGER NOT NULL DEFAULT 1,
    revision_kind TEXT NOT NULL DEFAULT '',
    trigger TEXT NOT NULL DEFAULT '',
    triggering_observation_ids TEXT NOT NULL DEFAULT '[]',
    reason TEXT NOT NULL DEFAULT '',
    changed_steps TEXT NOT NULL DEFAULT '[]',
    retained_steps TEXT NOT NULL DEFAULT '[]',
    abandoned_steps TEXT NOT NULL DEFAULT '[]',
    new_prerequisites TEXT NOT NULL DEFAULT '[]',
    expected_outcomes TEXT NOT NULL DEFAULT '[]',
    supporting_evidence_refs TEXT NOT NULL DEFAULT '[]',
    previous_snapshot TEXT NOT NULL DEFAULT '{}',
    new_snapshot TEXT NOT NULL DEFAULT '{}',
    meaningful INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inv_revisions_strategy
    ON strategy_revisions(engagement_id, strategy_id, revision_number);
CREATE INDEX IF NOT EXISTS idx_inv_revisions_objective
    ON strategy_revisions(engagement_id, objective_id, created_at);

CREATE TABLE IF NOT EXISTS investigation_metric_events (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    metric TEXT NOT NULL,
    value REAL NOT NULL DEFAULT 0,
    tags TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inv_metric_events
    ON investigation_metric_events(engagement_id, metric, created_at);
