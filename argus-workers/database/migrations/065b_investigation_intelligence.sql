-- Migration 065: autonomous investigation planning and attack-path intelligence
--
-- Adds first-class investigation objectives, versioned execution plans,
-- append-only attempts and evidence links, typed infrastructure relationships
-- with provenance/history, candidate attack-path snapshots with conditions,
-- commander decision audit rows and a durable investigation event outbox.
--
-- Postgres is not the only backend: SQLite local mode bootstraps the same
-- tables from database/investigation_repository.py. Columns therefore use
-- portable TEXT/REAL/INTEGER types (following migration 064), and every
-- statement is additive and idempotent. The migration runner owns the
-- transaction.

CREATE TABLE IF NOT EXISTS investigation_plans (
    plan_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    parent_plan_id TEXT,
    status TEXT NOT NULL DEFAULT 'committed',
    trigger_event TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    added_objectives TEXT NOT NULL DEFAULT '[]',
    removed_objectives TEXT NOT NULL DEFAULT '[]',
    modified_dependencies TEXT NOT NULL DEFAULT '[]',
    retained_completed TEXT NOT NULL DEFAULT '[]',
    superseded_objectives TEXT NOT NULL DEFAULT '[]',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_inv_plans_engagement
    ON investigation_plans(engagement_id, revision);

CREATE TABLE IF NOT EXISTS investigation_intel_objectives (
    objective_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    plan_id TEXT NOT NULL,
    parent_objective_id TEXT,
    canonical_key TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    objective_type TEXT NOT NULL,
    target_refs TEXT NOT NULL DEFAULT '[]',
    hypothesis_refs TEXT NOT NULL DEFAULT '[]',
    dependencies TEXT NOT NULL DEFAULT '[]',
    prerequisites TEXT NOT NULL DEFAULT '{}',
    owner_agent_id TEXT NOT NULL DEFAULT '',
    assigned_agent_id TEXT NOT NULL DEFAULT '',
    required_capabilities TEXT NOT NULL DEFAULT '[]',
    policy_requirements TEXT NOT NULL DEFAULT '{}',
    completion_contract TEXT NOT NULL DEFAULT '{}',
    evidence_requirements TEXT NOT NULL DEFAULT '[]',
    priority REAL NOT NULL DEFAULT 0,
    confidence REAL NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'PROPOSED',
    retry_policy TEXT NOT NULL DEFAULT '{}',
    version INTEGER NOT NULL DEFAULT 1,
    blocking_reasons TEXT NOT NULL DEFAULT '[]',
    superseded_by TEXT,
    supersedes TEXT,
    provenance TEXT NOT NULL DEFAULT '{}',
    candidate_path_refs TEXT NOT NULL DEFAULT '[]',
    claim_token TEXT,
    lease_expires_at TEXT,
    last_heartbeat_at TEXT,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_inv_objectives_engagement
    ON investigation_intel_objectives(engagement_id, status);
CREATE INDEX IF NOT EXISTS idx_inv_objectives_plan
    ON investigation_intel_objectives(engagement_id, plan_id);
CREATE INDEX IF NOT EXISTS idx_inv_objectives_canonical
    ON investigation_intel_objectives(engagement_id, canonical_key);
CREATE INDEX IF NOT EXISTS idx_inv_objectives_claim
    ON investigation_intel_objectives(engagement_id, claim_token);

CREATE TABLE IF NOT EXISTS objective_dependencies (
    engagement_id TEXT NOT NULL,
    objective_id TEXT NOT NULL,
    depends_on_objective_id TEXT NOT NULL,
    dependency_type TEXT NOT NULL DEFAULT 'objective',
    condition TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    PRIMARY KEY (objective_id, depends_on_objective_id, dependency_type),
    CHECK (objective_id <> depends_on_objective_id)
);

CREATE INDEX IF NOT EXISTS idx_obj_deps_engagement
    ON objective_dependencies(engagement_id, objective_id);
CREATE INDEX IF NOT EXISTS idx_obj_deps_depends_on
    ON objective_dependencies(engagement_id, depends_on_objective_id);

CREATE TABLE IF NOT EXISTS objective_attempts (
    attempt_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    objective_id TEXT NOT NULL,
    attempt_number INTEGER NOT NULL,
    agent_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '',
    result_classification TEXT NOT NULL DEFAULT '',
    input_state_digest TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    completed_at TEXT,
    tool_executions TEXT NOT NULL DEFAULT '[]',
    evidence_generated TEXT NOT NULL DEFAULT '[]',
    errors TEXT NOT NULL DEFAULT '[]',
    policy_decisions TEXT NOT NULL DEFAULT '[]',
    recovery_action TEXT NOT NULL DEFAULT '',
    verification_result TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    UNIQUE (objective_id, attempt_number)
);

CREATE INDEX IF NOT EXISTS idx_obj_attempts_engagement
    ON objective_attempts(engagement_id, objective_id, attempt_number);

CREATE TABLE IF NOT EXISTS objective_evidence (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    objective_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL DEFAULT '',
    evidence_id TEXT NOT NULL,
    evidence_type TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    target_ref TEXT NOT NULL DEFAULT '',
    observed_at TEXT NOT NULL DEFAULT '',
    original_artifact_ref TEXT NOT NULL DEFAULT '',
    content_digest TEXT NOT NULL DEFAULT '',
    provenance TEXT NOT NULL DEFAULT '{}',
    verification_status TEXT NOT NULL DEFAULT 'unverified',
    policy_decision TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    UNIQUE (engagement_id, objective_id, attempt_id, evidence_id)
);

CREATE INDEX IF NOT EXISTS idx_obj_evidence_objective
    ON objective_evidence(engagement_id, objective_id);
CREATE INDEX IF NOT EXISTS idx_obj_evidence_attempt
    ON objective_evidence(engagement_id, attempt_id);

CREATE TABLE IF NOT EXISTS infrastructure_nodes (
    node_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    node_type TEXT NOT NULL,
    canonical_key TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    metadata TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, node_id)
);

CREATE INDEX IF NOT EXISTS idx_infra_nodes_engagement
    ON infrastructure_nodes(engagement_id, node_type);

CREATE TABLE IF NOT EXISTS infrastructure_relationships (
    relationship_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    source_node TEXT NOT NULL,
    target_node TEXT NOT NULL,
    relationship_type TEXT NOT NULL,
    origin TEXT NOT NULL DEFAULT '',
    confidence REAL NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'INFERRED',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    verification TEXT NOT NULL DEFAULT '{}',
    first_observed_at TEXT NOT NULL,
    last_observed_at TEXT NOT NULL,
    freshness_ttl_seconds INTEGER,
    contradiction_refs TEXT NOT NULL DEFAULT '[]',
    invalidation_reason TEXT NOT NULL DEFAULT '',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, relationship_id)
);

CREATE INDEX IF NOT EXISTS idx_infra_rel_engagement
    ON infrastructure_relationships(engagement_id, relationship_type);
CREATE INDEX IF NOT EXISTS idx_infra_rel_source
    ON infrastructure_relationships(engagement_id, source_node);
CREATE INDEX IF NOT EXISTS idx_infra_rel_target
    ON infrastructure_relationships(engagement_id, target_node);

CREATE TABLE IF NOT EXISTS infrastructure_relationship_history (
    history_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    relationship_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    state TEXT NOT NULL,
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    contradiction_refs TEXT NOT NULL DEFAULT '[]',
    details TEXT NOT NULL DEFAULT '{}',
    recorded_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_infra_rel_history_rel
    ON infrastructure_relationship_history(engagement_id, relationship_id, recorded_at);

CREATE TABLE IF NOT EXISTS attack_path_candidates (
    path_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    source_node TEXT NOT NULL,
    target_node TEXT NOT NULL,
    node_sequence TEXT NOT NULL DEFAULT '[]',
    edge_sequence TEXT NOT NULL DEFAULT '[]',
    required_conditions TEXT NOT NULL DEFAULT '[]',
    confirmed_conditions TEXT NOT NULL DEFAULT '[]',
    unknown_conditions TEXT NOT NULL DEFAULT '[]',
    contradicted_conditions TEXT NOT NULL DEFAULT '[]',
    blocked_conditions TEXT NOT NULL DEFAULT '[]',
    condition_details TEXT NOT NULL DEFAULT '[]',
    feasibility_state TEXT NOT NULL DEFAULT 'CANDIDATE',
    confidence REAL NOT NULL DEFAULT 0,
    impact REAL NOT NULL DEFAULT 0,
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    blocked_reasons TEXT NOT NULL DEFAULT '[]',
    path_meta TEXT NOT NULL DEFAULT '{}',
    path_version INTEGER NOT NULL DEFAULT 1,
    last_recalculated_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, path_id)
);

CREATE INDEX IF NOT EXISTS idx_attack_path_state
    ON attack_path_candidates(engagement_id, feasibility_state);

CREATE TABLE IF NOT EXISTS attack_path_conditions (
    condition_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    path_id TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'UNKNOWN',
    required INTEGER NOT NULL DEFAULT 1,
    edge_id TEXT NOT NULL DEFAULT '',
    node_id TEXT NOT NULL DEFAULT '',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    details TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, path_id, condition_id)
);

CREATE INDEX IF NOT EXISTS idx_attack_path_cond_path
    ON attack_path_conditions(engagement_id, path_id);

CREATE TABLE IF NOT EXISTS attack_path_objectives (
    engagement_id TEXT NOT NULL,
    path_id TEXT NOT NULL,
    objective_id TEXT NOT NULL,
    condition_id TEXT NOT NULL DEFAULT '',
    node_id TEXT NOT NULL DEFAULT '',
    edge_id TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, path_id, objective_id, condition_id)
);

CREATE INDEX IF NOT EXISTS idx_attack_path_objectives_obj
    ON attack_path_objectives(engagement_id, objective_id);

CREATE TABLE IF NOT EXISTS investigation_decisions (
    decision_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    trigger_event TEXT NOT NULL DEFAULT '',
    state_digest TEXT NOT NULL DEFAULT '',
    candidates TEXT NOT NULL DEFAULT '[]',
    selected TEXT NOT NULL DEFAULT '{}',
    rejected TEXT NOT NULL DEFAULT '[]',
    priority_calculation TEXT NOT NULL DEFAULT '{}',
    plan_id TEXT NOT NULL DEFAULT '',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    policy_decisions TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_inv_decisions_engagement
    ON investigation_decisions(engagement_id, created_at);

CREATE TABLE IF NOT EXISTS investigation_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    entity_id TEXT NOT NULL DEFAULT '',
    sequence INTEGER NOT NULL DEFAULT 0,
    timestamp TEXT NOT NULL,
    correlation_id TEXT NOT NULL DEFAULT '',
    causation_id TEXT NOT NULL DEFAULT '',
    payload_schema_version INTEGER NOT NULL DEFAULT 1,
    provenance TEXT NOT NULL DEFAULT '{}',
    idempotency_key TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'queued',
    processed_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE (engagement_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_inv_events_queue
    ON investigation_events(engagement_id, status, sequence);

COMMENT ON TABLE investigation_intel_objectives IS
    'First-class investigation objectives with contracts, lifecycle and claim fencing.';
COMMENT ON TABLE objective_attempts IS
    'Append-only execution attempt history; retries create new rows.';
COMMENT ON TABLE objective_evidence IS
    'Links objective/attempt provenance to existing immutable evidence references.';
COMMENT ON TABLE infrastructure_relationships IS
    'Typed, evidence-backed infrastructure relationships with freshness and contradiction state.';
COMMENT ON TABLE attack_path_candidates IS
    'Candidate attack-path snapshots with feasibility and missing-evidence analysis.';
COMMENT ON TABLE investigation_decisions IS
    'Explainable commander decisions and rejected alternatives.';
COMMENT ON TABLE investigation_events IS
    'Durable transactional event outbox with idempotent delivery keys.';
