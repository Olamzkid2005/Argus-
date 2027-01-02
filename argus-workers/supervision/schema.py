"""Additive storage schema for autonomous investigation supervision.

The same logical tables exist in local SQLite mode (created lazily by
``ensure_sqlite_schema``) and PostgreSQL (migration 065). No existing table is
replaced; ``hypotheses`` gains nullable/defaulted planning columns only.
"""

from __future__ import annotations

import sqlite3

TABLES_SQL = """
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
    schema_version TEXT NOT NULL DEFAULT 'legacy.v0',
    contract_version TEXT NOT NULL DEFAULT 'legacy.v0',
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
    acceptance_mode TEXT NOT NULL DEFAULT 'coverage',
    contract_version TEXT NOT NULL DEFAULT 'legacy.v0',
    required_outcomes TEXT NOT NULL DEFAULT '[]',
    expected_result_schema TEXT NOT NULL DEFAULT 'legacy.v0',
    owner_agent_id TEXT NOT NULL DEFAULT '',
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

CREATE TABLE IF NOT EXISTS discovery_plan_decisions (
    decision_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    objective_id TEXT NOT NULL DEFAULT '',
    discovery_id TEXT NOT NULL DEFAULT '',
    graph_item_id TEXT NOT NULL DEFAULT '',
    graph_item_type TEXT NOT NULL DEFAULT '',
    decision TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    work_item_id TEXT NOT NULL DEFAULT '',
    priority INTEGER NOT NULL DEFAULT 0,
    payload TEXT NOT NULL DEFAULT '{}',
    contract_version TEXT NOT NULL DEFAULT '1.0',
    consumed_at TEXT NOT NULL DEFAULT '',
    consumed_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_discovery_plan_decisions_engagement
    ON discovery_plan_decisions(engagement_id, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_discovery_plan_decisions_discovery
    ON discovery_plan_decisions(engagement_id, discovery_id);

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

CREATE TABLE IF NOT EXISTS work_item_attempts (
    attempt_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT '',
    engagement_id TEXT NOT NULL,
    objective_id TEXT NOT NULL,
    work_item_id TEXT NOT NULL,
    agent_id TEXT NOT NULL DEFAULT '',
    attempt_number INTEGER NOT NULL DEFAULT 0,
    outcome TEXT NOT NULL,
    technique_fingerprint TEXT NOT NULL DEFAULT '{}',
    hypothesis TEXT NOT NULL DEFAULT '',
    expected_signal TEXT NOT NULL DEFAULT '',
    observed_result TEXT NOT NULL DEFAULT '',
    failure_class TEXT NOT NULL DEFAULT '',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    next_work_item_id TEXT NOT NULL DEFAULT '',
    blocker_id TEXT NOT NULL DEFAULT '',
    replan_request_id TEXT NOT NULL DEFAULT '',
    contract_version TEXT NOT NULL DEFAULT '1.0',
    created_at TEXT NOT NULL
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
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    unblock_condition TEXT NOT NULL DEFAULT '',
    attempted_actions TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'open',
    resolved_by TEXT NOT NULL DEFAULT '',
    contract_version TEXT NOT NULL DEFAULT '1.0',
    created_at TEXT NOT NULL,
    resolved_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_work_item_blockers_work
    ON work_item_blockers(engagement_id, work_item_id, created_at);
CREATE INDEX IF NOT EXISTS idx_work_item_blockers_objective
    ON work_item_blockers(engagement_id, objective_id, status);

CREATE TABLE IF NOT EXISTS work_replan_requests (
    request_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT '',
    engagement_id TEXT NOT NULL,
    objective_id TEXT NOT NULL,
    work_item_id TEXT NOT NULL DEFAULT '',
    attempt_id TEXT NOT NULL DEFAULT '',
    attempt_number INTEGER NOT NULL DEFAULT 0,
    failure_class TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    failed_hypothesis TEXT NOT NULL DEFAULT '',
    failed_fingerprint TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    decision TEXT NOT NULL DEFAULT '',
    next_work_item_id TEXT NOT NULL DEFAULT '',
    alternative_fingerprint TEXT NOT NULL DEFAULT '',
    blocker_id TEXT NOT NULL DEFAULT '',
    resolution_note TEXT NOT NULL DEFAULT '',
    contract_version TEXT NOT NULL DEFAULT '1.0',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    resolved_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_work_replan_requests_objective
    ON work_replan_requests(engagement_id, objective_id, status);
CREATE INDEX IF NOT EXISTS idx_work_replan_requests_work
    ON work_replan_requests(engagement_id, work_item_id, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_work_replan_requests_attempt
    ON work_replan_requests(engagement_id, objective_id, attempt_id);

CREATE TABLE IF NOT EXISTS work_outcome_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    objective_id TEXT NOT NULL DEFAULT '',
    work_item_id TEXT NOT NULL DEFAULT '',
    result_schema TEXT NOT NULL DEFAULT 'legacy.v0',
    contract_version TEXT NOT NULL DEFAULT 'legacy.v0',
    result_status TEXT NOT NULL DEFAULT '',
    result_payload TEXT NOT NULL DEFAULT '{}',
    proof_state TEXT NOT NULL DEFAULT 'unverified',
    verification_record_id TEXT NOT NULL DEFAULT '',
    producer_work_item_id TEXT NOT NULL DEFAULT '',
    producer_agent_id TEXT NOT NULL DEFAULT '',
    verifier_work_item_id TEXT NOT NULL DEFAULT '',
    verifier_agent_id TEXT NOT NULL DEFAULT '',
    legacy INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_work_outcome_snapshots_engagement
    ON work_outcome_snapshots(engagement_id, created_at);
CREATE INDEX IF NOT EXISTS idx_work_outcome_snapshots_work
    ON work_outcome_snapshots(engagement_id, work_item_id, created_at);

CREATE TABLE IF NOT EXISTS verification_receipts (
    receipt_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    finding_id TEXT NOT NULL DEFAULT '',
    objective_id TEXT NOT NULL DEFAULT '',
    verification_result_id TEXT NOT NULL DEFAULT '',
    contract_id TEXT NOT NULL DEFAULT '',
    contract_version TEXT NOT NULL DEFAULT '',
    verifier_id TEXT NOT NULL DEFAULT '',
    verifier_version TEXT NOT NULL DEFAULT '',
    producer_work_item_id TEXT NOT NULL DEFAULT '',
    verifier_work_item_id TEXT NOT NULL DEFAULT '',
    producer_agent_id TEXT NOT NULL DEFAULT '',
    verifier_agent_id TEXT NOT NULL DEFAULT '',
    proof_status TEXT NOT NULL DEFAULT 'unverified',
    target TEXT NOT NULL DEFAULT '',
    auth_context TEXT NOT NULL DEFAULT '{}',
    observed_result TEXT NOT NULL DEFAULT '',
    control_result TEXT NOT NULL DEFAULT '',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    artifact_hashes TEXT NOT NULL DEFAULT '{}',
    replay_steps TEXT NOT NULL DEFAULT '[]',
    expires_at TEXT NOT NULL DEFAULT '',
    contract_version_policy TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_verification_receipts_engagement
    ON verification_receipts(engagement_id, created_at);
CREATE INDEX IF NOT EXISTS idx_verification_receipts_finding
    ON verification_receipts(engagement_id, finding_id, created_at);
CREATE INDEX IF NOT EXISTS idx_verification_receipts_result
    ON verification_receipts(engagement_id, verification_result_id, created_at);

CREATE TABLE IF NOT EXISTS engagement_outcome_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    input_digest TEXT NOT NULL DEFAULT '',
    unresolved_outcome_ids TEXT NOT NULL DEFAULT '[]',
    reasons TEXT NOT NULL DEFAULT '[]',
    facts TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_engagement_outcome_snapshots_engagement
    ON engagement_outcome_snapshots(engagement_id, created_at);

CREATE TABLE IF NOT EXISTS freeflow_tasks (
    task_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    session_id TEXT NOT NULL DEFAULT '',
    dedupe_key TEXT NOT NULL,
    content TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    priority TEXT NOT NULL DEFAULT 'medium',
    source TEXT NOT NULL DEFAULT 'brief',
    metadata TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_freeflow_tasks_dedupe
    ON freeflow_tasks(engagement_id, dedupe_key);
CREATE INDEX IF NOT EXISTS idx_freeflow_tasks_engagement
    ON freeflow_tasks(engagement_id, status, updated_at);
CREATE INDEX IF NOT EXISTS idx_freeflow_tasks_session
    ON freeflow_tasks(session_id, updated_at);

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
"""

#: Additive hypothesis columns. Each entry is (name, SQLite/Postgres column type).
HYPOTHESIS_COLUMNS: tuple[tuple[str, str], ...] = (
    ("canonical_key", "TEXT NOT NULL DEFAULT ''"),
    ("methodology", "TEXT NOT NULL DEFAULT ''"),
    ("prerequisites", "TEXT NOT NULL DEFAULT '[]'"),
    ("attempts", "INTEGER NOT NULL DEFAULT 0"),
    ("rejection_rationale", "TEXT NOT NULL DEFAULT ''"),
    ("reconsideration_conditions", "TEXT NOT NULL DEFAULT ''"),
    ("rejected_evidence_fingerprint", "TEXT NOT NULL DEFAULT ''"),
    ("last_tested_at", "TEXT NOT NULL DEFAULT ''"),
    ("hypothesis_ref", "TEXT NOT NULL DEFAULT ''"),
    ("statement", "TEXT NOT NULL DEFAULT ''"),
    ("security_question", "TEXT NOT NULL DEFAULT ''"),
    ("suspected_behavior", "TEXT NOT NULL DEFAULT ''"),
    ("explanation", "TEXT NOT NULL DEFAULT ''"),
    ("target_entities", "TEXT NOT NULL DEFAULT '[]'"),
    ("source_observation_ids", "TEXT NOT NULL DEFAULT '[]'"),
    ("supporting_observation_ids", "TEXT NOT NULL DEFAULT '[]'"),
    ("refuting_observation_ids", "TEXT NOT NULL DEFAULT '[]'"),
    ("supporting_evidence_refs", "TEXT NOT NULL DEFAULT '[]'"),
    ("refuting_evidence_refs", "TEXT NOT NULL DEFAULT '[]'"),
    ("supporting_criteria", "TEXT NOT NULL DEFAULT '[]'"),
    ("disconfirming_criteria", "TEXT NOT NULL DEFAULT '[]'"),
    ("uncertainty", "TEXT NOT NULL DEFAULT ''"),
    ("objective_ids", "TEXT NOT NULL DEFAULT '[]'"),
    ("created_by", "TEXT NOT NULL DEFAULT ''"),
    ("family", "TEXT NOT NULL DEFAULT ''"),
    ("mission_id", "TEXT NOT NULL DEFAULT ''"),
    ("session_id", "TEXT NOT NULL DEFAULT ''"),
)


GOAL_COLUMNS: tuple[tuple[str, str], ...] = (
    ("schema_version", "TEXT NOT NULL DEFAULT 'legacy.v0'"),
    ("contract_version", "TEXT NOT NULL DEFAULT 'legacy.v0'"),
)

ATTEMPT_WP2_COLUMNS: tuple[tuple[str, str], ...] = (
    ("replan_request_id", "TEXT NOT NULL DEFAULT ''"),
)

OBJECTIVE_COLUMNS: tuple[tuple[str, str], ...] = (
    ("acceptance_mode", "TEXT NOT NULL DEFAULT 'coverage'"),
    ("contract_version", "TEXT NOT NULL DEFAULT 'legacy.v0'"),
    ("required_outcomes", "TEXT NOT NULL DEFAULT '[]'"),
    ("expected_result_schema", "TEXT NOT NULL DEFAULT 'legacy.v0'"),
    ("owner_agent_id", "TEXT NOT NULL DEFAULT ''"),
)

FINDING_PROVENANCE_COLUMNS: tuple[tuple[str, str], ...] = (
    ("producer_work_item_id", "TEXT NOT NULL DEFAULT ''"),
    ("verifier_work_item_id", "TEXT NOT NULL DEFAULT ''"),
    ("producer_agent_id", "TEXT NOT NULL DEFAULT ''"),
    ("verifier_agent_id", "TEXT NOT NULL DEFAULT ''"),
)


def _add_columns(
    conn: sqlite3.Connection,
    table: str,
    columns: tuple[tuple[str, str], ...],
) -> None:
    existing = {
        row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
    }
    if not existing:
        return
    for name, ddl in columns:
        if name not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")


def ensure_sqlite_schema(conn: sqlite3.Connection) -> None:
    """Create/upgrade the supervision tables on a local SQLite connection."""
    conn.executescript(TABLES_SQL)
    _add_columns(conn, "hypotheses", HYPOTHESIS_COLUMNS)
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_hypotheses_canonical "
        "ON hypotheses(engagement_id, canonical_key)"
    )
    _add_columns(conn, "work_item_attempts", ATTEMPT_WP2_COLUMNS)
    _add_columns(conn, "engagement_goals", GOAL_COLUMNS)
    _add_columns(conn, "investigation_objectives", OBJECTIVE_COLUMNS)
    _add_columns(conn, "findings", FINDING_PROVENANCE_COLUMNS)
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_negative_results_hypothesis "
        "ON negative_results(engagement_id, hypothesis_id, created_at)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_hypotheses_ref "
        "ON hypotheses(engagement_id, hypothesis_ref)"
    )
