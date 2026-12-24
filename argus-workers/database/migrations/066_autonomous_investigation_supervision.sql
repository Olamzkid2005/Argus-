-- Migration 065: autonomous investigation supervision and objective ledger
--
-- Additive and idempotent. The migration runner owns the transaction.
-- * live subagent progress, checkpoints, lifecycle and supervision events
-- * investigation activity and hypothesis-attempt provenance
-- * generic objective ledger and canonical engagement goal
-- * replanning decisions, skill and tool invocation receipts
--
-- Existing tables are preserved. `hypotheses` only gains defaulted columns.

ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS canonical_key TEXT NOT NULL DEFAULT '';
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS methodology TEXT NOT NULL DEFAULT '';
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS prerequisites TEXT NOT NULL DEFAULT '[]';
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS rejection_rationale TEXT NOT NULL DEFAULT '';
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS reconsideration_conditions TEXT NOT NULL DEFAULT '';
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS rejected_evidence_fingerprint TEXT NOT NULL DEFAULT '';
ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS last_tested_at TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_hypotheses_canonical
    ON hypotheses(engagement_id, canonical_key);

CREATE TABLE IF NOT EXISTS investigation_activity (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    task_id TEXT NOT NULL DEFAULT '',
    agent_id TEXT NOT NULL DEFAULT '',
    parent_agent_id TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL,
    tool TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    endpoint TEXT NOT NULL DEFAULT '',
    hypothesis_id TEXT NOT NULL DEFAULT '',
    outcome_class TEXT NOT NULL DEFAULT '',
    response_class TEXT NOT NULL DEFAULT '',
    status_code INTEGER,
    evidence_ref TEXT NOT NULL DEFAULT '',
    signature TEXT NOT NULL DEFAULT '',
    material INTEGER NOT NULL DEFAULT 0,
    payload TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_investigation_activity_engagement
    ON investigation_activity(engagement_id, created_at);
CREATE INDEX IF NOT EXISTS idx_investigation_activity_task
    ON investigation_activity(engagement_id, task_id, created_at);
CREATE INDEX IF NOT EXISTS idx_investigation_activity_signature
    ON investigation_activity(engagement_id, kind, signature);

CREATE TABLE IF NOT EXISTS subagent_progress (
    engagement_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    parent_agent_id TEXT NOT NULL DEFAULT '',
    child_agent_id TEXT NOT NULL DEFAULT '',
    child_session_id TEXT NOT NULL DEFAULT '',
    assigned_task TEXT NOT NULL DEFAULT '',
    expected_outcome TEXT NOT NULL DEFAULT '',
    current_objective TEXT NOT NULL DEFAULT '',
    current_hypothesis TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'running',
    tools_invoked TEXT NOT NULL DEFAULT '[]',
    endpoints_examined TEXT NOT NULL DEFAULT '[]',
    new_evidence TEXT NOT NULL DEFAULT '[]',
    findings TEXT NOT NULL DEFAULT '[]',
    hypotheses_rejected TEXT NOT NULL DEFAULT '[]',
    current_blocker TEXT NOT NULL DEFAULT '',
    last_meaningful_progress_at TEXT NOT NULL DEFAULT '',
    runtime_seconds REAL NOT NULL DEFAULT 0,
    remaining_budget_seconds REAL NOT NULL DEFAULT 0,
    next_proposed_action TEXT NOT NULL DEFAULT '',
    revision INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, task_id)
);
CREATE INDEX IF NOT EXISTS idx_subagent_progress_engagement
    ON subagent_progress(engagement_id, updated_at);

CREATE TABLE IF NOT EXISTS subagent_progress_history (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    snapshot TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_subagent_progress_history_task
    ON subagent_progress_history(engagement_id, task_id, revision);

CREATE TABLE IF NOT EXISTS subagent_checkpoints (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    parent_agent_id TEXT NOT NULL DEFAULT '',
    child_agent_id TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'saved',
    snapshot TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_subagent_checkpoints_task
    ON subagent_checkpoints(engagement_id, task_id, created_at);

CREATE TABLE IF NOT EXISTS supervision_events (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    task_id TEXT NOT NULL DEFAULT '',
    agent_id TEXT NOT NULL DEFAULT '',
    parent_agent_id TEXT NOT NULL DEFAULT '',
    payload TEXT NOT NULL DEFAULT '{}',
    evidence_ref TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_supervision_events_engagement
    ON supervision_events(engagement_id, created_at);
CREATE INDEX IF NOT EXISTS idx_supervision_events_task
    ON supervision_events(engagement_id, task_id, created_at);

CREATE TABLE IF NOT EXISTS subagent_lifecycle (
    engagement_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    parent_agent_id TEXT NOT NULL DEFAULT '',
    child_agent_id TEXT NOT NULL DEFAULT '',
    child_session_id TEXT NOT NULL DEFAULT '',
    agent TEXT NOT NULL DEFAULT '',
    objective TEXT NOT NULL DEFAULT '',
    expected_outcome TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'running',
    termination_reason TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    ended_at TEXT NOT NULL DEFAULT '',
    runtime_seconds REAL NOT NULL DEFAULT 0,
    budget_seconds REAL NOT NULL DEFAULT 0,
    replacement_of TEXT NOT NULL DEFAULT '',
    replaced_by TEXT NOT NULL DEFAULT '',
    metadata TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, task_id)
);
CREATE INDEX IF NOT EXISTS idx_subagent_lifecycle_engagement
    ON subagent_lifecycle(engagement_id, status);

CREATE TABLE IF NOT EXISTS engagement_goals (
    engagement_id TEXT PRIMARY KEY,
    original_objective TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    scope TEXT NOT NULL DEFAULT '[]',
    policy TEXT NOT NULL DEFAULT '{}',
    required_outcomes TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL DEFAULT '',
    change_reason TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS investigation_objectives (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'generic',
    description TEXT NOT NULL DEFAULT '',
    required_outcome TEXT NOT NULL DEFAULT '',
    evidence_requirements TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'pending',
    assigned_agent TEXT NOT NULL DEFAULT '',
    dependencies TEXT NOT NULL DEFAULT '[]',
    verification_refs TEXT NOT NULL DEFAULT '[]',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    flag_id TEXT NOT NULL DEFAULT '',
    flag_value TEXT NOT NULL DEFAULT '',
    original INTEGER NOT NULL DEFAULT 0,
    change_reason TEXT NOT NULL DEFAULT '',
    metadata TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_investigation_objectives_engagement
    ON investigation_objectives(engagement_id, status);
-- The canonical investigation_objectives table is owned by migration
-- 065_investigation_intelligence.sql. Add the supervision-only flag column
-- when absent so this migration remains additive and idempotent.
ALTER TABLE investigation_objectives
    ADD COLUMN IF NOT EXISTS flag_id TEXT NOT NULL DEFAULT '';
ALTER TABLE investigation_objectives
    ADD COLUMN IF NOT EXISTS flag_value TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX IF NOT EXISTS idx_investigation_objectives_flag
    ON investigation_objectives(engagement_id, flag_id) WHERE flag_id <> '';

CREATE TABLE IF NOT EXISTS replan_decisions (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    task_id TEXT NOT NULL DEFAULT '',
    trigger_reason TEXT NOT NULL DEFAULT '',
    failed_strategy TEXT NOT NULL DEFAULT '{}',
    alternatives TEXT NOT NULL DEFAULT '[]',
    selected_strategy TEXT NOT NULL DEFAULT '{}',
    outcome TEXT NOT NULL DEFAULT '',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_replan_decisions_engagement
    ON replan_decisions(engagement_id, created_at);

CREATE TABLE IF NOT EXISTS strategy_state (
    engagement_id TEXT PRIMARY KEY,
    current_strategy TEXT NOT NULL DEFAULT '',
    strategy_key TEXT NOT NULL DEFAULT '',
    consecutive_replans INTEGER NOT NULL DEFAULT 0,
    total_replans INTEGER NOT NULL DEFAULT 0,
    last_replan_at TEXT NOT NULL DEFAULT '',
    cooldown_until TEXT NOT NULL DEFAULT '',
    last_hypothesis TEXT NOT NULL DEFAULT '',
    decision_id TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS skill_invocations (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    task_id TEXT NOT NULL DEFAULT '',
    skill_id TEXT NOT NULL,
    skill_name TEXT NOT NULL DEFAULT '',
    library_version TEXT NOT NULL DEFAULT '',
    content_hash TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    phase TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL DEFAULT '',
    prerequisites TEXT NOT NULL DEFAULT '[]',
    mapped_tools TEXT NOT NULL DEFAULT '[]',
    missing_dependencies TEXT NOT NULL DEFAULT '[]',
    loaded INTEGER NOT NULL DEFAULT 0,
    executed INTEGER NOT NULL DEFAULT 0,
    tool TEXT NOT NULL DEFAULT '',
    objective_id TEXT NOT NULL DEFAULT '',
    hypothesis_id TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL DEFAULT '',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    instructions_excerpt TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_skill_invocations_engagement
    ON skill_invocations(engagement_id, created_at);

CREATE TABLE IF NOT EXISTS tool_invocations (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    task_id TEXT NOT NULL DEFAULT '',
    tool TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    objective_id TEXT NOT NULL DEFAULT '',
    hypothesis_id TEXT NOT NULL DEFAULT '',
    prerequisites TEXT NOT NULL DEFAULT '[]',
    missing_dependencies TEXT NOT NULL DEFAULT '[]',
    selected INTEGER NOT NULL DEFAULT 0,
    permitted INTEGER NOT NULL DEFAULT 1,
    started INTEGER NOT NULL DEFAULT 0,
    outcome TEXT NOT NULL DEFAULT '',
    outcome_class TEXT NOT NULL DEFAULT '',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    result_influenced INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tool_invocations_engagement
    ON tool_invocations(engagement_id, created_at);

CREATE TABLE IF NOT EXISTS negative_results (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    hypothesis_id TEXT NOT NULL DEFAULT '',
    test_performed TEXT NOT NULL DEFAULT '',
    endpoint TEXT NOT NULL DEFAULT '',
    auth_state TEXT NOT NULL DEFAULT '',
    tool TEXT NOT NULL DEFAULT '',
    methodology TEXT NOT NULL DEFAULT '',
    response_summary TEXT NOT NULL DEFAULT '',
    evidence_ref TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    reconsideration_conditions TEXT NOT NULL DEFAULT '',
    evidence_fingerprint TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_negative_results_engagement
    ON negative_results(engagement_id, created_at);
CREATE INDEX IF NOT EXISTS idx_negative_results_hypothesis
    ON negative_results(engagement_id, hypothesis_id, created_at);

CREATE TABLE IF NOT EXISTS hypothesis_attempts (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    hypothesis_id TEXT NOT NULL,
    tool TEXT NOT NULL DEFAULT '',
    endpoint TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL DEFAULT '',
    response_class TEXT NOT NULL DEFAULT '',
    evidence_ref TEXT NOT NULL DEFAULT '',
    evidence_fingerprint TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hypothesis_attempts_hypothesis
    ON hypothesis_attempts(engagement_id, hypothesis_id, created_at);

COMMENT ON TABLE subagent_progress IS
    'Latest structured progress snapshot for a running or finished subagent.';
COMMENT ON TABLE subagent_checkpoints IS
    'Durable operational checkpoint used before termination or agent replacement.';
COMMENT ON TABLE supervision_events IS
    'Auditable supervision, replanning, activation and objective events.';
COMMENT ON TABLE investigation_objectives IS
    'Durable objective ledger; CTF flags require exact value and proof.';
COMMENT ON TABLE negative_results IS
    'Rejected test provenance; never overwrites a verified SPEC experience.';
