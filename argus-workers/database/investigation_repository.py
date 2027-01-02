"""Persistence for the autonomous investigation intelligence layer.

One implementation supports both SQLite (local mode, no Docker) and PostgreSQL
(production). Columns use portable TEXT/REAL/INTEGER types; the PostgreSQL
schema is migration 065 and SQLite bootstraps the same statements below.

Guarantees:

* every read and write is engagement-scoped;
* plan revisions and their objectives are committed atomically;
* objective updates are optimistic-concurrency checked (``version``);
* objective claims use a lease + fencing token, and a stale token cannot
  heartbeat or complete;
* attempt history is append-only;
* evidence rows link objective/attempt provenance to existing evidence IDs;
* event appends are idempotent on ``(engagement_id, idempotency_key)``.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import uuid
from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from investigation_intelligence.contracts import (
    ExecutionAttempt,
    ObjectiveContract,
    ObjectiveStatus,
    stable_digest,
)

logger = logging.getLogger(__name__)

# Same table/index statements as migration 065 (no COMMENT ON, which SQLite
# does not support). Keep these two definitions in sync.
SCHEMA_SQL = """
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
CREATE INDEX IF NOT EXISTS idx_inv_plans_engagement ON investigation_plans(engagement_id, revision);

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
    statement TEXT NOT NULL DEFAULT '',
    security_question TEXT NOT NULL DEFAULT '',
    rationale TEXT NOT NULL DEFAULT '',
    source_observation_ids TEXT NOT NULL DEFAULT '[]',
    source_hypothesis_ids TEXT NOT NULL DEFAULT '[]',
    supporting_evidence_refs TEXT NOT NULL DEFAULT '[]',
    related_objective_ids TEXT NOT NULL DEFAULT '[]',
    success_criteria TEXT NOT NULL DEFAULT '[]',
    disconfirming_criteria TEXT NOT NULL DEFAULT '[]',
    created_by TEXT NOT NULL DEFAULT '',
    claim_token TEXT,
    lease_expires_at TEXT,
    last_heartbeat_at TEXT,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inv_objectives_engagement ON investigation_intel_objectives(engagement_id, status);
CREATE INDEX IF NOT EXISTS idx_inv_objectives_plan ON investigation_intel_objectives(engagement_id, plan_id);
CREATE INDEX IF NOT EXISTS idx_inv_objectives_canonical ON investigation_intel_objectives(engagement_id, canonical_key);
CREATE INDEX IF NOT EXISTS idx_inv_objectives_claim ON investigation_intel_objectives(engagement_id, claim_token);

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
CREATE INDEX IF NOT EXISTS idx_obj_deps_engagement ON objective_dependencies(engagement_id, objective_id);
CREATE INDEX IF NOT EXISTS idx_obj_deps_depends_on ON objective_dependencies(engagement_id, depends_on_objective_id);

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
CREATE INDEX IF NOT EXISTS idx_obj_attempts_engagement ON objective_attempts(engagement_id, objective_id, attempt_number);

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
CREATE INDEX IF NOT EXISTS idx_obj_evidence_objective ON objective_evidence(engagement_id, objective_id);
CREATE INDEX IF NOT EXISTS idx_obj_evidence_attempt ON objective_evidence(engagement_id, attempt_id);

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
CREATE INDEX IF NOT EXISTS idx_infra_nodes_engagement ON infrastructure_nodes(engagement_id, node_type);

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
CREATE INDEX IF NOT EXISTS idx_infra_rel_engagement ON infrastructure_relationships(engagement_id, relationship_type);
CREATE INDEX IF NOT EXISTS idx_infra_rel_source ON infrastructure_relationships(engagement_id, source_node);
CREATE INDEX IF NOT EXISTS idx_infra_rel_target ON infrastructure_relationships(engagement_id, target_node);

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
CREATE INDEX IF NOT EXISTS idx_infra_rel_history_rel ON infrastructure_relationship_history(engagement_id, relationship_id, recorded_at);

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
CREATE INDEX IF NOT EXISTS idx_attack_path_state ON attack_path_candidates(engagement_id, feasibility_state);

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
CREATE INDEX IF NOT EXISTS idx_attack_path_cond_path ON attack_path_conditions(engagement_id, path_id);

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
CREATE INDEX IF NOT EXISTS idx_attack_path_objectives_obj ON attack_path_objectives(engagement_id, objective_id);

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
CREATE INDEX IF NOT EXISTS idx_inv_decisions_engagement ON investigation_decisions(engagement_id, created_at);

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
CREATE INDEX IF NOT EXISTS idx_inv_events_queue ON investigation_events(engagement_id, status, sequence);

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
CREATE INDEX IF NOT EXISTS idx_inv_observations_engagement ON investigation_observations(engagement_id, observed_at);
CREATE INDEX IF NOT EXISTS idx_inv_observations_kind ON investigation_observations(engagement_id, kind);

CREATE TABLE IF NOT EXISTS investigation_hypotheses (
    hypothesis_id TEXT NOT NULL,
    hypothesis_ref TEXT NOT NULL DEFAULT '',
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
CREATE INDEX IF NOT EXISTS idx_inv_hypotheses_status ON investigation_hypotheses(engagement_id, status);
CREATE INDEX IF NOT EXISTS idx_inv_hypotheses_canonical ON investigation_hypotheses(engagement_id, canonical_key);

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
CREATE INDEX IF NOT EXISTS idx_inv_strategies_objective ON attack_strategies(engagement_id, objective_id, revision);
CREATE INDEX IF NOT EXISTS idx_inv_strategies_status ON attack_strategies(engagement_id, status);
CREATE INDEX IF NOT EXISTS idx_inv_strategies_parent ON attack_strategies(engagement_id, parent_strategy_id);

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
CREATE INDEX IF NOT EXISTS idx_inv_strategy_steps ON strategy_steps(engagement_id, strategy_id, step_order);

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
CREATE INDEX IF NOT EXISTS idx_inv_revisions_strategy ON strategy_revisions(engagement_id, strategy_id, revision_number);
CREATE INDEX IF NOT EXISTS idx_inv_revisions_objective ON strategy_revisions(engagement_id, objective_id, created_at);

CREATE TABLE IF NOT EXISTS investigation_metric_events (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    metric TEXT NOT NULL,
    value REAL NOT NULL DEFAULT 0,
    tags TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inv_metric_events ON investigation_metric_events(engagement_id, metric, created_at);

CREATE TABLE IF NOT EXISTS investigation_observation_cursors (
    engagement_id TEXT NOT NULL,
    cursor_name TEXT NOT NULL,
    observed_at TEXT NOT NULL DEFAULT '',
    observation_id TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, cursor_name)
);

CREATE TABLE IF NOT EXISTS investigation_execution_results (
    engagement_id TEXT NOT NULL,
    execution_id TEXT NOT NULL,
    objective_id TEXT NOT NULL DEFAULT '',
    strategy_id TEXT NOT NULL DEFAULT '',
    step_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'processing',
    phases TEXT NOT NULL DEFAULT '{}',
    phase_data TEXT NOT NULL DEFAULT '{}',
    owner_id TEXT NOT NULL DEFAULT '',
    claim_token TEXT NOT NULL DEFAULT '',
    lease_expires_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 1,
    result_summary TEXT NOT NULL DEFAULT '{}',
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, execution_id)
);
CREATE INDEX IF NOT EXISTS idx_exec_results_status ON investigation_execution_results(engagement_id, status);

CREATE TABLE IF NOT EXISTS investigation_observation_retries (
    engagement_id TEXT NOT NULL,
    cursor_name TEXT NOT NULL,
    observation_id TEXT NOT NULL,
    observed_at TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending',
    next_retry_at TEXT,
    lease_owner TEXT NOT NULL DEFAULT '',
    lease_expires_at TEXT,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, cursor_name, observation_id)
);

CREATE TABLE IF NOT EXISTS investigation_graph_sync (
    engagement_id TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    next_retry_at TEXT,
    lease_owner TEXT NOT NULL DEFAULT '',
    lease_expires_at TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, entity_type, entity_id)
);
"""


# ── Errors ──────────────────────────────────────────────────────────────────


class InvestigationRepositoryError(RuntimeError):
    """Base repository error."""


class NotFoundError(InvestigationRepositoryError):
    """The requested row does not exist in this engagement."""


class OptimisticConcurrencyError(InvestigationRepositoryError):
    """The caller's version is stale; reload and retry."""


class ClaimLostError(InvestigationRepositoryError):
    """The claim token is stale, the lease expired, or another worker took over."""


class TenantIsolationError(InvestigationRepositoryError):
    """A write or read crossed an engagement boundary."""


class RepositoryValidationError(InvestigationRepositoryError):
    """The supplied row violates a repository invariant."""


# ── JSON field maps ─────────────────────────────────────────────────────────

_PLAN_JSON = {
    "added_objectives": [],
    "removed_objectives": [],
    "modified_dependencies": [],
    "retained_completed": [],
    "superseded_objectives": [],
    "evidence_refs": [],
}
_OBJECTIVE_JSON = {
    "target_refs": [],
    "hypothesis_refs": [],
    "dependencies": [],
    "prerequisites": {},
    "required_capabilities": [],
    "policy_requirements": {},
    "completion_contract": {},
    "evidence_requirements": [],
    "retry_policy": {},
    "blocking_reasons": [],
    "provenance": {},
    "candidate_path_refs": [],
    "source_observation_ids": [],
    "source_hypothesis_ids": [],
    "supporting_evidence_refs": [],
    "related_objective_ids": [],
    "success_criteria": [],
    "disconfirming_criteria": [],
}
_OBSERVATION_JSON = {"facts": {}}
_HYPOTHESIS_JSON = {
    "target_entities": [],
    "source_observation_ids": [],
    "supporting_observation_ids": [],
    "refuting_observation_ids": [],
    "supporting_evidence_refs": [],
    "refuting_evidence_refs": [],
    "supporting_criteria": [],
    "disconfirming_criteria": [],
    "objective_ids": [],
}
_STRATEGY_JSON = {
    "hypothesis_ids": [],
    "target_entities": [],
    "required_identities": [],
    "preconditions": [],
    "expected_observations": [],
    "disconfirming_observations": [],
    "completion_criteria": [],
    "risk_assessment": {},
}
_STEP_JSON = {
    "target_entities": [],
    "prerequisites": [],
    "required_capabilities": [],
    "mapped_arguments": {},
    "capability_resolution": {},
    "result_refs": [],
    "evidence_refs": [],
}
_REVISION_JSON = {
    "triggering_observation_ids": [],
    "changed_steps": [],
    "retained_steps": [],
    "abandoned_steps": [],
    "new_prerequisites": [],
    "expected_outcomes": [],
    "supporting_evidence_refs": [],
    "previous_snapshot": {},
    "new_snapshot": {},
}
_METRIC_JSON = {"tags": {}}
_ATTEMPT_JSON = {
    "tool_executions": [],
    "evidence_generated": [],
    "errors": [],
    "policy_decisions": [],
    "verification_result": {},
}
_EVIDENCE_JSON = {"provenance": {}, "policy_decision": {}}
_NODE_JSON = {"metadata": {}}
_REL_JSON = {
    "evidence_refs": [],
    "verification": {},
    "contradiction_refs": [],
}
_HISTORY_JSON = {
    "evidence_refs": [],
    "contradiction_refs": [],
    "details": {},
}
_PATH_JSON = {
    "node_sequence": [],
    "edge_sequence": [],
    "required_conditions": [],
    "confirmed_conditions": [],
    "unknown_conditions": [],
    "contradicted_conditions": [],
    "blocked_conditions": [],
    "condition_details": [],
    "evidence_refs": [],
    "blocked_reasons": [],
    "path_meta": {},
}
_CONDITION_JSON = {"evidence_refs": [], "details": {}}
_DECISION_JSON = {
    "candidates": [],
    "selected": {},
    "rejected": [],
    "priority_calculation": {},
    "evidence_refs": [],
    "policy_decisions": [],
}
_EVENT_JSON = {"provenance": {}, "payload": {}}

_OBJECTIVE_UPDATE_FIELDS = frozenset(
    {
        "plan_id",
        "parent_objective_id",
        "canonical_key",
        "title",
        "description",
        "objective_type",
        "target_refs",
        "hypothesis_refs",
        "dependencies",
        "prerequisites",
        "owner_agent_id",
        "assigned_agent_id",
        "required_capabilities",
        "policy_requirements",
        "completion_contract",
        "evidence_requirements",
        "priority",
        "confidence",
        "status",
        "retry_policy",
        "blocking_reasons",
        "superseded_by",
        "supersedes",
        "provenance",
        "candidate_path_refs",
        "statement",
        "security_question",
        "rationale",
        "source_observation_ids",
        "source_hypothesis_ids",
        "supporting_evidence_refs",
        "related_objective_ids",
        "success_criteria",
        "disconfirming_criteria",
        "created_by",
    }
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def to_iso(value: Any = None) -> str:
    """Normalise a clock value (None/datetime/epoch/ISO string) to UTC ISO."""
    if value is None:
        return _utc_now().isoformat()
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=UTC)
        return dt.astimezone(UTC).isoformat()
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return datetime.fromtimestamp(float(value), UTC).isoformat()
    text = str(value)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC).isoformat()
    except ValueError:
        return text


def add_seconds(iso_value: str, seconds: int | float) -> str:
    parsed = datetime.fromisoformat(to_iso(iso_value))
    return (parsed + timedelta(seconds=float(seconds))).astimezone(UTC).isoformat()


def _dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _parse_row(row: Any, json_fields: Mapping[str, Any]) -> dict[str, Any] | None:
    if row is None:
        return None
    data = dict(row)
    for field, default in json_fields.items():
        if field in data and isinstance(data[field], str):
            raw = data[field]
            if raw == "":
                data[field] = default
            else:
                try:
                    data[field] = json.loads(raw)
                except (TypeError, ValueError):
                    data[field] = default
    return data


def _row_value(row: Any, key: str, default: Any = None) -> Any:
    if row is None:
        return default
    if isinstance(row, Mapping):
        return row.get(key, default)
    return getattr(row, key, default)


def _default_local_db_path() -> str:
    from utils.argus_paths import argus_data_dir

    path = argus_data_dir() / "investigation.db"
    path.parent.mkdir(parents=True, exist_ok=True)
    return str(path)


class InvestigationRepository:
    """Engagement-scoped persistence for investigation intelligence."""

    def __init__(
        self,
        db_path: str | os.PathLike[str] | None = None,
        *,
        connection_string: str | None = None,
        connection: Any | None = None,
        ensure_schema: bool = True,
    ) -> None:
        self._lock = threading.RLock()
        self._tx_depth = 0
        self._tx_failed = False
        self._owns_connection = False
        self._conn: Any = None
        self._dialect = "sqlite"
        self.connection_string = connection_string

        if connection is not None:
            self._conn = connection
            self._dialect = "sqlite" if isinstance(connection, sqlite3.Connection) else "postgres"
            if self._dialect == "sqlite":
                try:
                    connection.isolation_level = None
                except Exception:
                    pass
        elif connection_string:
            import psycopg2

            self._conn = psycopg2.connect(connection_string)
            self._conn.autocommit = True
            self._dialect = "postgres"
            self._owns_connection = True
        else:
            resolved_path = db_path
            if resolved_path is None:
                resolved_path = os.getenv("ARGUS_INVESTIGATION_DB")
            if resolved_path is None:
                if os.getenv("ARGUS_LOCAL_MODE", "").lower() in ("1", "true"):
                    resolved_path = _default_local_db_path()
                elif os.getenv("DATABASE_URL"):
                    import psycopg2

                    self._conn = psycopg2.connect(os.environ["DATABASE_URL"])
                    self._conn.autocommit = True
                    self._dialect = "postgres"
                    self._owns_connection = True
                    self.connection_string = os.environ["DATABASE_URL"]
                else:
                    resolved_path = _default_local_db_path()
            if self._conn is None:
                path_text = str(resolved_path)
                if path_text != ":memory:":
                    Path(path_text).parent.mkdir(parents=True, exist_ok=True)
                self._conn = sqlite3.connect(
                    path_text,
                    check_same_thread=False,
                    isolation_level=None,
                )
                self._conn.row_factory = sqlite3.Row
                self._dialect = "sqlite"
                self._owns_connection = True
                self.db_path = path_text

        if ensure_schema:
            self.ensure_schema()

    # ── connection / transaction helpers ────────────────────────────────

    @property
    def dialect(self) -> str:
        return self._dialect

    def _adapt(self, sql: str) -> str:
        return sql.replace("?", "%s") if self._dialect == "postgres" else sql

    def _cursor(self, dict_rows: bool = True):
        if self._dialect == "postgres":
            if dict_rows:
                from psycopg2.extras import RealDictCursor

                return self._conn.cursor(cursor_factory=RealDictCursor)
            return self._conn.cursor()
        return self._conn.cursor()

    def ensure_schema(self) -> None:
        with self._lock:
            cur = self._cursor(False)
            try:
                if self._dialect == "sqlite":
                    self._conn.executescript(SCHEMA_SQL)
                    # Tables created by an older local database do not gain
                    # columns from CREATE TABLE IF NOT EXISTS. Additive ALTERs
                    # keep existing SQLite databases compatible.
                    existing = {
                        str(row[1])
                        for row in self._conn.execute(
                            "PRAGMA table_info(investigation_intel_objectives)"
                        ).fetchall()
                    }
                    additions = {
                        "statement": "TEXT NOT NULL DEFAULT ''",
                        "security_question": "TEXT NOT NULL DEFAULT ''",
                        "rationale": "TEXT NOT NULL DEFAULT ''",
                        "source_observation_ids": "TEXT NOT NULL DEFAULT '[]'",
                        "source_hypothesis_ids": "TEXT NOT NULL DEFAULT '[]'",
                        "supporting_evidence_refs": "TEXT NOT NULL DEFAULT '[]'",
                        "related_objective_ids": "TEXT NOT NULL DEFAULT '[]'",
                        "success_criteria": "TEXT NOT NULL DEFAULT '[]'",
                        "disconfirming_criteria": "TEXT NOT NULL DEFAULT '[]'",
                        "created_by": "TEXT NOT NULL DEFAULT ''",
                    }
                    for column, ddl in additions.items():
                        if column not in existing:
                            self._conn.execute(
                                f"ALTER TABLE investigation_intel_objectives ADD COLUMN {column} {ddl}"
                            )
                    # Same additive guarantee for the strategy and recovery tables.
                    for table, table_additions in (
                        (
                            "attack_strategies",
                            {
                                "reasoning_mode": "TEXT NOT NULL DEFAULT 'deterministic'"
                            },
                        ),
                        (
                            "strategy_steps",
                            {
                                "identity": "TEXT NOT NULL DEFAULT ''",
                                "expected_identity_behavior": "TEXT NOT NULL DEFAULT ''",
                            },
                        ),
                        (
                            "investigation_observation_retries",
                            {
                                "status": "TEXT NOT NULL DEFAULT 'pending'",
                                "next_retry_at": "TEXT",
                                "lease_owner": "TEXT NOT NULL DEFAULT ''",
                                "lease_expires_at": "TEXT",
                            },
                        ),
                        (
                            "investigation_graph_sync",
                            {
                                "next_retry_at": "TEXT",
                                "lease_owner": "TEXT NOT NULL DEFAULT ''",
                                "lease_expires_at": "TEXT",
                            },
                        ),
                        (
                            "investigation_hypotheses",
                            {
                                "hypothesis_ref": "TEXT NOT NULL DEFAULT ''",
                            },
                        ),
                    ):
                        columns = {
                            str(row[1])
                            for row in self._conn.execute(
                                f"PRAGMA table_info({table})"
                            ).fetchall()
                        }
                        for column, ddl in table_additions.items():
                            if column not in columns:
                                self._conn.execute(
                                    f"ALTER TABLE {table} ADD COLUMN {column} {ddl}"
                                )
                else:
                    cur.execute(SCHEMA_SQL)
            finally:
                cur.close()

    @contextmanager
    def transaction(self):
        """Explicit transaction, safe for nesting and shared SQLite connections."""
        with self._lock:
            outer = self._tx_depth == 0
            if outer:
                cur = self._cursor(False)
                try:
                    cur.execute("BEGIN")
                finally:
                    cur.close()
                self._tx_failed = False
            self._tx_depth += 1
            try:
                yield self
            except BaseException:
                self._tx_failed = True
                self._tx_depth -= 1
                if outer:
                    try:
                        cur = self._cursor(False)
                        try:
                            cur.execute("ROLLBACK")
                        finally:
                            cur.close()
                    finally:
                        self._tx_failed = False
                raise
            else:
                self._tx_depth -= 1
                if outer:
                    try:
                        cur = self._cursor(False)
                        try:
                            cur.execute("ROLLBACK" if self._tx_failed else "COMMIT")
                        finally:
                            cur.close()
                    finally:
                        self._tx_failed = False

    def _fetchall(self, sql: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
        with self._lock:
            cur = self._cursor(True)
            try:
                cur.execute(self._adapt(sql), tuple(params))
                return [dict(row) for row in cur.fetchall()]
            finally:
                cur.close()

    def _fetchone(self, sql: str, params: Iterable[Any] = ()) -> dict[str, Any] | None:
        with self._lock:
            cur = self._cursor(True)
            try:
                cur.execute(self._adapt(sql), tuple(params))
                row = cur.fetchone()
                return dict(row) if row is not None else None
            finally:
                cur.close()

    def _execute(self, sql: str, params: Iterable[Any] = ()) -> int:
        with self._lock:
            with self.transaction():
                cur = self._cursor(False)
                try:
                    cur.execute(self._adapt(sql), tuple(params))
                    return int(cur.rowcount or 0)
                finally:
                    cur.close()

    def close(self) -> None:
        with self._lock:
            if self._conn is not None and self._owns_connection:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None

    # ── Plans ───────────────────────────────────────────────────────────

    def _plan_row(self, row: Any) -> dict[str, Any] | None:
        return _parse_row(row, _PLAN_JSON)

    def get_plan(self, engagement_id: str, plan_id: str) -> dict[str, Any] | None:
        row = self._fetchone(
            "SELECT * FROM investigation_plans WHERE engagement_id = ? AND plan_id = ?",
            (engagement_id, plan_id),
        )
        return self._plan_row(row)

    def list_plans(self, engagement_id: str) -> list[dict[str, Any]]:
        rows = self._fetchall(
            "SELECT * FROM investigation_plans WHERE engagement_id = ? "
            "ORDER BY revision ASC, created_at ASC, plan_id ASC",
            (engagement_id,),
        )
        return [self._plan_row(row) for row in rows if row is not None]  # type: ignore[misc]

    def latest_plan(self, engagement_id: str) -> dict[str, Any] | None:
        row = self._fetchone(
            "SELECT * FROM investigation_plans WHERE engagement_id = ? "
            "ORDER BY revision DESC, created_at DESC, plan_id DESC LIMIT 1",
            (engagement_id,),
        )
        return self._plan_row(row)

    def _next_plan_revision(self, engagement_id: str) -> int:
        row = self._fetchone(
            "SELECT COALESCE(MAX(revision), 0) AS max_revision FROM investigation_plans "
            "WHERE engagement_id = ?",
            (engagement_id,),
        )
        return int(_row_value(row, "max_revision", 0) or 0) + 1

    def save_plan_revision(
        self,
        engagement_id: str,
        *,
        plan_id: str,
        revision: int | None = None,
        parent_plan_id: str | None = None,
        status: str = "committed",
        trigger_event: str = "",
        reason: str = "",
        added_objectives: Iterable[str] = (),
        removed_objectives: Iterable[str] = (),
        modified_dependencies: Iterable[Any] = (),
        retained_completed: Iterable[str] = (),
        superseded_objectives: Iterable[str] = (),
        evidence_refs: Iterable[str] = (),
        objectives: Iterable[ObjectiveContract | Mapping[str, Any]] = (),
        supersede_objective_ids: Iterable[str] = (),
        expected_previous_plan_id: str | None = None,
        now: Any = None,
        event: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not engagement_id or not plan_id:
            raise RepositoryValidationError("engagement_id and plan_id are required")
        created_iso = to_iso(now)
        coerced: list[ObjectiveContract] = []
        for item in objectives:
            contract = (
                item
                if isinstance(item, ObjectiveContract)
                else ObjectiveContract.from_dict(dict(item))
            )
            if not contract.plan_id:
                contract.plan_id = plan_id
            if contract.plan_id != plan_id:
                raise RepositoryValidationError(
                    f"objective {contract.objective_id!r} plan_id {contract.plan_id!r} "
                    f"does not match plan {plan_id!r}"
                )
            if contract.engagement_id != engagement_id:
                raise TenantIsolationError(
                    f"objective {contract.objective_id!r} belongs to engagement "
                    f"{contract.engagement_id!r}, expected {engagement_id!r}"
                )
            contract.validate_or_raise()
            coerced.append(contract)

        with self.transaction():
            existing_plan = self.get_plan(engagement_id, plan_id)
            if existing_plan is not None:
                raise RepositoryValidationError(f"plan {plan_id!r} already exists")
            latest = self.latest_plan(engagement_id)
            latest_id = latest["plan_id"] if latest else None
            if expected_previous_plan_id is not None and latest_id != expected_previous_plan_id:
                raise OptimisticConcurrencyError(
                    f"latest plan is {latest_id!r}, expected {expected_previous_plan_id!r}"
                )
            if revision is None:
                revision = self._next_plan_revision(engagement_id)
            if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
                raise RepositoryValidationError("revision must be a positive integer")

            superseded_list: list[str] = list(superseded_objectives or ())
            for objective_id in supersede_objective_ids:
                obj = self._get_objective_row(engagement_id, objective_id)
                if obj is None:
                    raise NotFoundError(
                        f"objective {objective_id!r} not found in engagement {engagement_id!r}"
                    )
                if obj["status"] == ObjectiveStatus.COMPLETED.value:
                    raise RepositoryValidationError(
                        f"completed objective {objective_id!r} cannot be superseded"
                    )
                self._supersede_objective_row(
                    engagement_id,
                    objective_id,
                    superseded_by=plan_id,
                    reason=reason or "superseded by replanning",
                    now_iso=created_iso,
                )
                if objective_id not in superseded_list:
                    superseded_list.append(objective_id)

            for contract in coerced:
                if self._get_objective_row(engagement_id, contract.objective_id) is not None:
                    raise RepositoryValidationError(
                        f"objective {contract.objective_id!r} already exists in engagement"
                    )

            cols = (
                "plan_id", "engagement_id", "revision", "parent_plan_id", "status",
                "trigger_event", "reason", "added_objectives", "removed_objectives",
                "modified_dependencies", "retained_completed", "superseded_objectives",
                "evidence_refs", "created_at",
            )
            values = (
                plan_id,
                engagement_id,
                revision,
                parent_plan_id,
                status,
                trigger_event,
                reason,
                _dumps(list(added_objectives or ())),
                _dumps(list(removed_objectives or ())),
                _dumps(list(modified_dependencies or ())),
                _dumps(list(retained_completed or ())),
                _dumps(superseded_list),
                _dumps(list(evidence_refs or ())),
                created_iso,
            )
            placeholders = ", ".join("?" for _ in cols)
            self._execute(
                f"INSERT INTO investigation_plans ({', '.join(cols)}) VALUES ({placeholders})",
                values,
            )
            for contract in coerced:
                self._insert_objective_row(contract, created_iso)
            if event is not None:
                event_payload = dict(event)
                event_payload.setdefault("engagement_id", engagement_id)
                event_payload.setdefault("entity_id", plan_id)
                self.append_event(event_payload, now=now)
        result = self.get_plan(engagement_id, plan_id)
        assert result is not None
        return result

    # ── Objectives ──────────────────────────────────────────────────────

    _OBJECTIVE_COLUMNS = (
        "objective_id",
        "engagement_id",
        "plan_id",
        "parent_objective_id",
        "canonical_key",
        "title",
        "description",
        "objective_type",
        "target_refs",
        "hypothesis_refs",
        "dependencies",
        "prerequisites",
        "owner_agent_id",
        "assigned_agent_id",
        "required_capabilities",
        "policy_requirements",
        "completion_contract",
        "evidence_requirements",
        "priority",
        "confidence",
        "status",
        "retry_policy",
        "version",
        "blocking_reasons",
        "superseded_by",
        "supersedes",
        "provenance",
        "candidate_path_refs",
        "statement",
        "security_question",
        "rationale",
        "source_observation_ids",
        "source_hypothesis_ids",
        "supporting_evidence_refs",
        "related_objective_ids",
        "success_criteria",
        "disconfirming_criteria",
        "created_by",
        "claim_token",
        "lease_expires_at",
        "last_heartbeat_at",
        "attempt_count",
        "created_at",
        "updated_at",
    )

    def _objective_row(self, row: Any) -> dict[str, Any] | None:
        return _parse_row(row, _OBJECTIVE_JSON)

    def _get_objective_row(self, engagement_id: str, objective_id: str) -> dict[str, Any] | None:
        row = self._fetchone(
            "SELECT * FROM investigation_intel_objectives WHERE engagement_id = ? AND objective_id = ?",
            (engagement_id, objective_id),
        )
        return self._objective_row(row)

    def _insert_objective_row(self, contract: ObjectiveContract, now_iso: str) -> None:
        data = contract.to_dict()
        data["assigned_agent_id"] = ""
        data["claim_token"] = None
        data["lease_expires_at"] = None
        data["last_heartbeat_at"] = None
        data["attempt_count"] = 0
        data["updated_at"] = now_iso
        data["created_at"] = now_iso
        values: list[Any] = []
        for column in self._OBJECTIVE_COLUMNS:
            value = data.get(column)
            if column in _OBJECTIVE_JSON:
                value = _dumps(value if value is not None else _OBJECTIVE_JSON[column])
            values.append(value)
        placeholders = ", ".join("?" for _ in self._OBJECTIVE_COLUMNS)
        self._execute(
            f"INSERT INTO investigation_intel_objectives ({', '.join(self._OBJECTIVE_COLUMNS)}) "
            f"VALUES ({placeholders})",
            values,
        )
        self._sync_dependencies(contract.engagement_id, contract.objective_id, contract.dependencies, now_iso)

    def _sync_dependencies(
        self,
        engagement_id: str,
        objective_id: str,
        dependencies: Iterable[str],
        now_iso: str,
    ) -> None:
        self._execute(
            "DELETE FROM objective_dependencies WHERE engagement_id = ? AND objective_id = ?",
            (engagement_id, objective_id),
        )
        for dependency in dependencies:
            self._execute(
                "INSERT INTO objective_dependencies "
                "(engagement_id, objective_id, depends_on_objective_id, dependency_type, condition, created_at) "
                "VALUES (?, ?, ?, 'objective', '{}', ?) ON CONFLICT DO NOTHING",
                (engagement_id, objective_id, dependency, now_iso),
            )

    def _supersede_objective_row(
        self,
        engagement_id: str,
        objective_id: str,
        *,
        superseded_by: str | None,
        reason: str,
        now_iso: str,
    ) -> None:
        row = self._get_objective_row(engagement_id, objective_id)
        if row is None:
            return
        reasons = list(row.get("blocking_reasons") or [])
        if reason and reason not in reasons:
            reasons.append(reason)
        self._execute(
            "UPDATE investigation_intel_objectives SET status = ?, superseded_by = ?, "
            "blocking_reasons = ?, claim_token = NULL, lease_expires_at = NULL, "
            "last_heartbeat_at = NULL, version = version + 1, updated_at = ? "
            "WHERE engagement_id = ? AND objective_id = ?",
            (
                ObjectiveStatus.SUPERSEDED.value,
                superseded_by,
                _dumps(reasons),
                now_iso,
                engagement_id,
                objective_id,
            ),
        )

    def insert_objective(
        self,
        objective: ObjectiveContract | Mapping[str, Any],
        *,
        now: Any = None,
    ) -> dict[str, Any]:
        contract = (
            objective
            if isinstance(objective, ObjectiveContract)
            else ObjectiveContract.from_dict(dict(objective))
        )
        contract.validate_or_raise()
        now_iso = to_iso(now)
        with self.transaction():
            if self._get_objective_row(contract.engagement_id, contract.objective_id) is not None:
                raise RepositoryValidationError(
                    f"objective {contract.objective_id!r} already exists"
                )
            self._insert_objective_row(contract, now_iso)
        result = self.get_objective(contract.engagement_id, contract.objective_id)
        assert result is not None
        return result

    def get_objective(self, engagement_id: str, objective_id: str) -> dict[str, Any] | None:
        return self._get_objective_row(engagement_id, objective_id)

    def get_objective_contract(self, engagement_id: str, objective_id: str) -> ObjectiveContract | None:
        row = self._get_objective_row(engagement_id, objective_id)
        return ObjectiveContract.from_dict(row) if row else None

    def list_objectives(
        self,
        engagement_id: str,
        *,
        status: str | Iterable[str] | None = None,
        plan_id: str | None = None,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM investigation_intel_objectives WHERE engagement_id = ?"
        params: list[Any] = [engagement_id]
        if status is not None:
            statuses = [status] if isinstance(status, str) else list(status)
            if statuses:
                sql += " AND status IN (" + ", ".join("?" for _ in statuses) + ")"
                params.extend(str(item) for item in statuses)
        if plan_id is not None:
            sql += " AND plan_id = ?"
            params.append(plan_id)
        sql += " ORDER BY created_at ASC, objective_id ASC"
        return [
            self._objective_row(row)
            for row in self._fetchall(sql, params)
            if row is not None
        ]  # type: ignore[misc]

    def find_objectives_by_canonical_key(
        self, engagement_id: str, canonical_key: str
    ) -> list[dict[str, Any]]:
        rows = self._fetchall(
            "SELECT * FROM investigation_intel_objectives WHERE engagement_id = ? AND canonical_key = ? "
            "ORDER BY created_at ASC, objective_id ASC",
            (engagement_id, canonical_key),
        )
        return [self._objective_row(row) for row in rows if row is not None]  # type: ignore[misc]

    def update_objective(
        self,
        engagement_id: str,
        objective_id: str,
        updates: Mapping[str, Any],
        *,
        expected_version: int | None = None,
        now: Any = None,
    ) -> dict[str, Any]:
        unknown = sorted(set(updates) - _OBJECTIVE_UPDATE_FIELDS)
        if unknown:
            raise RepositoryValidationError(f"unsupported objective update field(s): {unknown}")
        now_iso = to_iso(now)
        with self.transaction():
            current = self._get_objective_row(engagement_id, objective_id)
            if current is None:
                raise NotFoundError(
                    f"objective {objective_id!r} not found in engagement {engagement_id!r}"
                )
            if expected_version is not None and int(current["version"]) != int(expected_version):
                raise OptimisticConcurrencyError(
                    f"objective {objective_id!r} is at version {current['version']}, "
                    f"expected {expected_version}"
                )
            if not updates:
                return current
            set_parts: list[str] = []
            params: list[Any] = []
            for field, value in updates.items():
                if field in _OBJECTIVE_JSON:
                    value = _dumps(value if value is not None else _OBJECTIVE_JSON[field])
                set_parts.append(f"{field} = ?")
                params.append(value)
            set_parts.extend(["version = version + 1", "updated_at = ?"])
            params.extend([now_iso, engagement_id, objective_id, int(current["version"])])
            changed = self._execute(
                f"UPDATE investigation_intel_objectives SET {', '.join(set_parts)} "
                "WHERE engagement_id = ? AND objective_id = ? AND version = ?",
                params,
            )
            if changed == 0:
                raise OptimisticConcurrencyError(
                    f"objective {objective_id!r} was modified concurrently"
                )
            if "dependencies" in updates:
                deps = updates.get("dependencies") or []
                if isinstance(deps, str):
                    deps = [deps]
                self._sync_dependencies(engagement_id, objective_id, deps, now_iso)
        result = self._get_objective_row(engagement_id, objective_id)
        assert result is not None
        return result

    def transition_status(
        self,
        engagement_id: str,
        objective_id: str,
        new_status: str | ObjectiveStatus,
        *,
        expected_version: int | None = None,
        updates: Mapping[str, Any] | None = None,
        now: Any = None,
    ) -> dict[str, Any]:
        status_value = str(getattr(new_status, "value", new_status))
        try:
            ObjectiveStatus(status_value)
        except ValueError as exc:
            raise RepositoryValidationError(f"unknown objective status {status_value!r}") from exc
        merged = dict(updates or {})
        merged["status"] = status_value
        with self.transaction():
            row = self.update_objective(
                engagement_id,
                objective_id,
                merged,
                expected_version=expected_version,
                now=now,
            )
            if status_value not in {
                ObjectiveStatus.ASSIGNED.value,
                ObjectiveStatus.RUNNING.value,
            } and (
                row.get("claim_token") is not None
                or row.get("lease_expires_at") is not None
            ):
                self._execute(
                    "UPDATE investigation_intel_objectives SET claim_token = NULL, "
                    "lease_expires_at = NULL, last_heartbeat_at = NULL "
                    "WHERE engagement_id = ? AND objective_id = ?",
                    (engagement_id, objective_id),
                )
                row = self._get_objective_row(engagement_id, objective_id)
                assert row is not None
        return row

    # ── Claims / leases / fencing ───────────────────────────────────────

    def claim_objective(
        self,
        engagement_id: str,
        objective_id: str,
        owner_agent_id: str,
        *,
        lease_seconds: int = 300,
        now: Any = None,
    ) -> dict[str, Any] | None:
        if not owner_agent_id:
            raise RepositoryValidationError("owner_agent_id is required")
        if isinstance(lease_seconds, bool) or int(lease_seconds) < 1:
            raise RepositoryValidationError("lease_seconds must be positive")
        now_iso = to_iso(now)
        lease_iso = add_seconds(now_iso, lease_seconds)
        with self.transaction():
            current = self._get_objective_row(engagement_id, objective_id)
            if current is None:
                return None
            status = current["status"]
            lease_expires = current.get("lease_expires_at")
            expired = bool(lease_expires and to_iso(lease_expires) <= now_iso)
            if status == ObjectiveStatus.READY.value:
                new_status = ObjectiveStatus.ASSIGNED.value
            elif status in {ObjectiveStatus.ASSIGNED.value, ObjectiveStatus.RUNNING.value} and (
                not lease_expires or expired
            ):
                # Reclaim a crashed/expired owner; the new token fences the old worker.
                new_status = ObjectiveStatus.RUNNING.value
            else:
                return None
            token = uuid.uuid4().hex
            changed = self._execute(
                "UPDATE investigation_intel_objectives SET status = ?, assigned_agent_id = ?, "
                "claim_token = ?, lease_expires_at = ?, "
                "last_heartbeat_at = ?, version = version + 1, updated_at = ? "
                "WHERE engagement_id = ? AND objective_id = ? AND version = ? AND status = ?",
                (
                    new_status,
                    owner_agent_id,
                    token,
                    lease_iso,
                    now_iso,
                    now_iso,
                    engagement_id,
                    objective_id,
                    int(current["version"]),
                    status,
                ),
            )
            if changed == 0:
                return None
        return self._get_objective_row(engagement_id, objective_id)

    def heartbeat_objective(
        self,
        engagement_id: str,
        objective_id: str,
        *,
        claim_token: str,
        lease_seconds: int = 300,
        now: Any = None,
    ) -> dict[str, Any]:
        if isinstance(lease_seconds, bool) or int(lease_seconds) < 1:
            raise RepositoryValidationError("lease_seconds must be positive")
        now_iso = to_iso(now)
        lease_iso = add_seconds(now_iso, lease_seconds)
        with self.transaction():
            current = self._get_objective_row(engagement_id, objective_id)
            if current is None:
                raise NotFoundError(
                    f"objective {objective_id!r} not found in engagement {engagement_id!r}"
                )
            changed = self._execute(
                "UPDATE investigation_intel_objectives SET lease_expires_at = ?, "
                "last_heartbeat_at = ?, version = version + 1, updated_at = ? "
                "WHERE engagement_id = ? AND objective_id = ? AND claim_token = ? "
                "AND status IN (?, ?) AND lease_expires_at IS NOT NULL AND lease_expires_at > ?",
                (
                    lease_iso,
                    now_iso,
                    now_iso,
                    engagement_id,
                    objective_id,
                    str(claim_token),
                    ObjectiveStatus.ASSIGNED.value,
                    ObjectiveStatus.RUNNING.value,
                    now_iso,
                ),
            )
            if changed == 0:
                raise ClaimLostError(
                    f"claim for objective {objective_id!r} is stale or its lease expired"
                )
        result = self._get_objective_row(engagement_id, objective_id)
        assert result is not None
        return result

    def update_claimed_objective(
        self,
        engagement_id: str,
        objective_id: str,
        *,
        claim_token: str,
        new_status: str | ObjectiveStatus,
        updates: Mapping[str, Any] | None = None,
        clear_claim: bool = True,
        now: Any = None,
    ) -> dict[str, Any]:
        """Complete a live claim's transition; a stale token is refused."""
        status_value = str(getattr(new_status, "value", new_status))
        try:
            ObjectiveStatus(status_value)
        except ValueError as exc:
            raise RepositoryValidationError(f"unknown objective status {status_value!r}") from exc
        now_iso = to_iso(now)
        merged = dict(updates or {})
        unknown = sorted(set(merged) - _OBJECTIVE_UPDATE_FIELDS)
        if unknown:
            raise RepositoryValidationError(f"unsupported objective update field(s): {unknown}")
        with self.transaction():
            current = self._get_objective_row(engagement_id, objective_id)
            if current is None:
                raise NotFoundError(
                    f"objective {objective_id!r} not found in engagement {engagement_id!r}"
                )
            stored_token = current.get("claim_token")
            lease = current.get("lease_expires_at")
            if (
                not stored_token
                or str(stored_token) != str(claim_token)
                or not lease
                or to_iso(lease) <= now_iso
                or current["status"] not in {ObjectiveStatus.ASSIGNED.value, ObjectiveStatus.RUNNING.value}
            ):
                raise ClaimLostError(
                    f"claim for objective {objective_id!r} is stale or its lease expired"
                )
            set_parts = ["status = ?", "version = version + 1", "updated_at = ?"]
            params: list[Any] = [status_value, now_iso]
            for field, value in merged.items():
                if field in _OBJECTIVE_JSON:
                    value = _dumps(value if value is not None else _OBJECTIVE_JSON[field])
                set_parts.append(f"{field} = ?")
                params.append(value)
            if clear_claim:
                set_parts.extend(
                    [
                        "claim_token = NULL",
                        "lease_expires_at = NULL",
                        "last_heartbeat_at = NULL",
                    ]
                )
            params.extend(
                [engagement_id, objective_id, int(current["version"]), str(claim_token)]
            )
            changed = self._execute(
                f"UPDATE investigation_intel_objectives SET {', '.join(set_parts)} "
                "WHERE engagement_id = ? AND objective_id = ? AND version = ? AND claim_token = ?",
                params,
            )
            if changed == 0:
                raise ClaimLostError(
                    f"claim for objective {objective_id!r} was taken over by another worker"
                )
            if "dependencies" in merged:
                deps = merged.get("dependencies") or []
                if isinstance(deps, str):
                    deps = [deps]
                self._sync_dependencies(engagement_id, objective_id, deps, now_iso)
        result = self._get_objective_row(engagement_id, objective_id)
        assert result is not None
        return result

    def release_objective_claim(
        self,
        engagement_id: str,
        objective_id: str,
        *,
        claim_token: str,
        new_status: str | ObjectiveStatus = ObjectiveStatus.READY,
        reason: str = "",
        now: Any = None,
    ) -> dict[str, Any]:
        updates: dict[str, Any] = {}
        if reason:
            current = self._get_objective_row(engagement_id, objective_id)
            if current is not None:
                reasons = list(current.get("blocking_reasons") or [])
                if reason not in reasons:
                    reasons.append(reason)
                updates["blocking_reasons"] = reasons
        return self.update_claimed_objective(
            engagement_id,
            objective_id,
            claim_token=claim_token,
            new_status=new_status,
            updates=updates,
            clear_claim=True,
            now=now,
        )

    # ── Attempts (append-only) ──────────────────────────────────────────

    def _attempt_row(self, row: Any) -> dict[str, Any] | None:
        return _parse_row(row, _ATTEMPT_JSON)

    def record_attempt(
        self,
        engagement_id: str,
        attempt: ExecutionAttempt | Mapping[str, Any],
        *,
        now: Any = None,
    ) -> dict[str, Any]:
        raw = attempt.to_dict() if isinstance(attempt, ExecutionAttempt) else dict(attempt)
        if raw.get("engagement_id") and str(raw["engagement_id"]) != engagement_id:
            raise TenantIsolationError(
                f"attempt engagement {raw['engagement_id']!r} does not match {engagement_id!r}"
            )
        raw["engagement_id"] = engagement_id
        objective_id = str(raw.get("objective_id") or "")
        if not objective_id:
            raise RepositoryValidationError("attempt objective_id is required")
        if not str(raw.get("attempt_id") or ""):
            raw["attempt_id"] = uuid.uuid4().hex
        created_iso = to_iso(now)
        if isinstance(attempt, ExecutionAttempt):
            errors = ExecutionAttempt(**{**raw, "tool_executions": tuple(raw.get("tool_executions") or ()), "evidence_generated": tuple(raw.get("evidence_generated") or ()), "errors": tuple(raw.get("errors") or ()), "policy_decisions": tuple(raw.get("policy_decisions") or ())}).validate()
            if errors:
                raise RepositoryValidationError("; ".join(errors))
        with self.transaction():
            objective = self._get_objective_row(engagement_id, objective_id)
            if objective is None:
                raise NotFoundError(
                    f"objective {objective_id!r} not found in engagement {engagement_id!r}"
                )
            explicit_number = raw.get("attempt_number")
            if explicit_number in (None, 0):
                row = self._fetchone(
                    "SELECT COALESCE(MAX(attempt_number), 0) AS max_attempt FROM objective_attempts "
                    "WHERE engagement_id = ? AND objective_id = ?",
                    (engagement_id, objective_id),
                )
                attempt_number = int(_row_value(row, "max_attempt", 0) or 0) + 1
            else:
                attempt_number = int(explicit_number)
            if attempt_number < 1:
                raise RepositoryValidationError("attempt_number must be positive")
            started_at = to_iso(raw.get("started_at") or created_iso)
            completed_at = raw.get("completed_at")
            if completed_at:
                completed_at = to_iso(completed_at)
            values = (
                str(raw["attempt_id"]),
                engagement_id,
                objective_id,
                attempt_number,
                str(raw.get("agent_id") or ""),
                str(raw.get("status") or raw.get("result_classification") or "recorded"),
                str(raw.get("result_classification") or ""),
                str(raw.get("input_state_digest") or ""),
                started_at,
                completed_at,
                _dumps(list(raw.get("tool_executions") or [])),
                _dumps(list(raw.get("evidence_generated") or [])),
                _dumps(list(raw.get("errors") or [])),
                _dumps(list(raw.get("policy_decisions") or [])),
                str(raw.get("recovery_action") or ""),
                _dumps(dict(raw.get("verification_result") or {})),
                created_iso,
            )
            try:
                self._execute(
                    "INSERT INTO objective_attempts ("
                    "attempt_id, engagement_id, objective_id, attempt_number, agent_id, status, "
                    "result_classification, input_state_digest, started_at, completed_at, "
                    "tool_executions, evidence_generated, errors, policy_decisions, "
                    "recovery_action, verification_result, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    values,
                )
            except Exception as exc:
                if "UNIQUE" in str(exc).upper() or "duplicate key" in str(exc).lower():
                    raise RepositoryValidationError(
                        f"attempt {attempt_number} for objective {objective_id!r} already exists"
                    ) from exc
                raise
            self._execute(
                "UPDATE investigation_intel_objectives SET attempt_count = CASE "
                "WHEN attempt_count < ? THEN ? ELSE attempt_count END "
                "WHERE engagement_id = ? AND objective_id = ?",
                (attempt_number, attempt_number, engagement_id, objective_id),
            )
        row = self._fetchone(
            "SELECT * FROM objective_attempts WHERE engagement_id = ? AND attempt_id = ?",
            (engagement_id, str(raw["attempt_id"])),
        )
        parsed = self._attempt_row(row)
        assert parsed is not None
        return parsed

    def list_attempts(self, engagement_id: str, objective_id: str) -> list[dict[str, Any]]:
        rows = self._fetchall(
            "SELECT * FROM objective_attempts WHERE engagement_id = ? AND objective_id = ? "
            "ORDER BY attempt_number ASC",
            (engagement_id, objective_id),
        )
        return [self._attempt_row(row) for row in rows if row is not None]  # type: ignore[misc]

    def get_attempt(self, engagement_id: str, attempt_id: str) -> dict[str, Any] | None:
        row = self._fetchone(
            "SELECT * FROM objective_attempts WHERE engagement_id = ? AND attempt_id = ?",
            (engagement_id, attempt_id),
        )
        return self._attempt_row(row)

    # ── Evidence links (not a second evidence repository) ───────────────

    def record_evidence_link(
        self,
        engagement_id: str,
        *,
        objective_id: str,
        attempt_id: str = "",
        evidence_id: str,
        evidence_type: str,
        source: str = "",
        target_ref: str = "",
        observed_at: Any = None,
        original_artifact_ref: str = "",
        content_digest: str = "",
        provenance: Mapping[str, Any] | None = None,
        verification_status: str = "unverified",
        policy_decision: Mapping[str, Any] | None = None,
        now: Any = None,
    ) -> dict[str, Any]:
        if not str(evidence_id or "").strip():
            raise RepositoryValidationError("evidence_id is required")
        if not str(evidence_type or "").strip():
            raise RepositoryValidationError("evidence_type is required")
        created_iso = to_iso(now)
        observed_iso = to_iso(observed_at) if observed_at is not None else created_iso
        with self.transaction():
            objective = self._get_objective_row(engagement_id, objective_id)
            if objective is None:
                raise NotFoundError(
                    f"objective {objective_id!r} not found in engagement {engagement_id!r}"
                )
            if attempt_id:
                attempt = self._fetchone(
                    "SELECT attempt_id FROM objective_attempts "
                    "WHERE engagement_id = ? AND attempt_id = ? AND objective_id = ?",
                    (engagement_id, attempt_id, objective_id),
                )
                if attempt is None:
                    raise TenantIsolationError(
                        f"attempt {attempt_id!r} does not belong to objective {objective_id!r} "
                        f"in engagement {engagement_id!r}"
                    )
            existing = self._fetchone(
                "SELECT * FROM objective_evidence WHERE engagement_id = ? AND objective_id = ? "
                "AND attempt_id = ? AND evidence_id = ?",
                (engagement_id, objective_id, attempt_id, str(evidence_id)),
            )
            if existing is None:
                self._execute(
                    "INSERT INTO objective_evidence ("
                    "id, engagement_id, objective_id, attempt_id, evidence_id, evidence_type, "
                    "source, target_ref, observed_at, original_artifact_ref, content_digest, "
                    "provenance, verification_status, policy_decision, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT (engagement_id, objective_id, attempt_id, evidence_id) DO NOTHING",
                    (
                        uuid.uuid4().hex,
                        engagement_id,
                        objective_id,
                        attempt_id,
                        str(evidence_id),
                        str(evidence_type),
                        source,
                        target_ref,
                        observed_iso,
                        original_artifact_ref,
                        content_digest,
                        _dumps(dict(provenance or {})),
                        verification_status,
                        _dumps(dict(policy_decision or {})),
                        created_iso,
                    ),
                )
                existing = self._fetchone(
                    "SELECT * FROM objective_evidence WHERE engagement_id = ? AND objective_id = ? "
                    "AND attempt_id = ? AND evidence_id = ?",
                    (engagement_id, objective_id, attempt_id, str(evidence_id)),
                )
        parsed = _parse_row(existing, _EVIDENCE_JSON)
        assert parsed is not None
        return parsed

    def list_evidence(
        self,
        engagement_id: str,
        *,
        objective_id: str | None = None,
        attempt_id: str | None = None,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM objective_evidence WHERE engagement_id = ?"
        params: list[Any] = [engagement_id]
        if objective_id is not None:
            sql += " AND objective_id = ?"
            params.append(objective_id)
        if attempt_id is not None:
            sql += " AND attempt_id = ?"
            params.append(attempt_id)
        sql += " ORDER BY created_at ASC, id ASC"
        return [
            _parse_row(row, _EVIDENCE_JSON)
            for row in self._fetchall(sql, params)
            if row is not None
        ]  # type: ignore[misc]

    # ── Typed infrastructure nodes / relationships ──────────────────────

    def upsert_node(
        self,
        engagement_id: str,
        node: Mapping[str, Any],
        *,
        now: Any = None,
    ) -> dict[str, Any]:
        node_id = str(node.get("node_id") or "")
        node_type = str(node.get("node_type") or "").upper()
        canonical_key = str(node.get("canonical_key") or node_id)
        if not node_id or not node_type:
            raise RepositoryValidationError("node_id and node_type are required")
        now_iso = to_iso(now)
        with self.transaction():
            existing = self._fetchone(
                "SELECT created_at FROM infrastructure_nodes WHERE engagement_id = ? AND node_id = ?",
                (engagement_id, node_id),
            )
            created_iso = existing["created_at"] if existing else now_iso
            self._execute(
                "INSERT INTO infrastructure_nodes "
                "(node_id, engagement_id, node_type, canonical_key, label, metadata, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (engagement_id, node_id) DO UPDATE SET "
                "node_type = excluded.node_type, canonical_key = excluded.canonical_key, "
                "label = excluded.label, metadata = excluded.metadata, updated_at = excluded.updated_at",
                (
                    node_id,
                    engagement_id,
                    node_type,
                    canonical_key,
                    str(node.get("label") or ""),
                    _dumps(dict(node.get("metadata") or {})),
                    created_iso,
                    now_iso,
                ),
            )
        row = self._fetchone(
            "SELECT * FROM infrastructure_nodes WHERE engagement_id = ? AND node_id = ?",
            (engagement_id, node_id),
        )
        parsed = _parse_row(row, _NODE_JSON)
        assert parsed is not None
        return parsed

    def list_nodes(self, engagement_id: str) -> list[dict[str, Any]]:
        rows = self._fetchall(
            "SELECT * FROM infrastructure_nodes WHERE engagement_id = ? ORDER BY node_id ASC",
            (engagement_id,),
        )
        return [_parse_row(row, _NODE_JSON) for row in rows if row is not None]  # type: ignore[misc]

    def get_node(self, engagement_id: str, node_id: str) -> dict[str, Any] | None:
        row = self._fetchone(
            "SELECT * FROM infrastructure_nodes WHERE engagement_id = ? AND node_id = ?",
            (engagement_id, node_id),
        )
        return _parse_row(row, _NODE_JSON)

    def _relationship_row(self, row: Any) -> dict[str, Any] | None:
        return _parse_row(row, _REL_JSON)

    def upsert_relationship(
        self,
        engagement_id: str,
        relationship: Mapping[str, Any],
        *,
        history_event: str = "",
        history_details: Mapping[str, Any] | None = None,
        now: Any = None,
    ) -> dict[str, Any]:
        relationship_id = str(relationship.get("relationship_id") or "")
        source_node = str(relationship.get("source_node") or "")
        target_node = str(relationship.get("target_node") or "")
        relationship_type = str(relationship.get("relationship_type") or "").upper()
        if not relationship_id or not source_node or not target_node or not relationship_type:
            raise RepositoryValidationError(
                "relationship_id, source_node, target_node and relationship_type are required"
            )
        if source_node == target_node:
            raise RepositoryValidationError("a relationship cannot connect a node to itself")
        now_iso = to_iso(now)
        first_iso = to_iso(relationship.get("first_observed_at") or now_iso)
        last_iso = to_iso(relationship.get("last_observed_at") or now_iso)
        state = str(relationship.get("state") or "INFERRED").upper()
        ttl_raw = relationship.get("freshness_ttl_seconds")
        ttl = int(ttl_raw) if ttl_raw is not None else None
        with self.transaction():
            existing = self._fetchone(
                "SELECT created_at, first_observed_at, version FROM infrastructure_relationships "
                "WHERE engagement_id = ? AND relationship_id = ?",
                (engagement_id, relationship_id),
            )
            created_iso = existing["created_at"] if existing else now_iso
            if existing and existing.get("first_observed_at"):
                first_iso = min(to_iso(existing["first_observed_at"]), first_iso)
            self._execute(
                "INSERT INTO infrastructure_relationships ("
                "relationship_id, engagement_id, source_node, target_node, relationship_type, "
                "origin, confidence, state, evidence_refs, verification, first_observed_at, "
                "last_observed_at, freshness_ttl_seconds, contradiction_refs, "
                "invalidation_reason, version, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?) "
                "ON CONFLICT (engagement_id, relationship_id) DO UPDATE SET "
                "source_node = excluded.source_node, target_node = excluded.target_node, "
                "relationship_type = excluded.relationship_type, origin = excluded.origin, "
                "confidence = excluded.confidence, state = excluded.state, "
                "evidence_refs = excluded.evidence_refs, verification = excluded.verification, "
                "first_observed_at = excluded.first_observed_at, "
                "last_observed_at = excluded.last_observed_at, "
                "freshness_ttl_seconds = excluded.freshness_ttl_seconds, "
                "contradiction_refs = excluded.contradiction_refs, "
                "invalidation_reason = excluded.invalidation_reason, "
                "version = infrastructure_relationships.version + 1, "
                "updated_at = excluded.updated_at",
                (
                    relationship_id,
                    engagement_id,
                    source_node,
                    target_node,
                    relationship_type,
                    str(relationship.get("origin") or ""),
                    float(relationship.get("confidence", 0.0) or 0.0),
                    state,
                    _dumps(list(relationship.get("evidence_refs") or [])),
                    _dumps(dict(relationship.get("verification") or {})),
                    first_iso,
                    last_iso,
                    ttl,
                    _dumps(list(relationship.get("contradiction_refs") or [])),
                    str(relationship.get("invalidation_reason") or ""),
                    created_iso,
                    now_iso,
                ),
            )
            if history_event:
                self.append_relationship_history(
                    engagement_id,
                    relationship_id,
                    event_type=history_event,
                    state=state,
                    evidence_refs=list(relationship.get("evidence_refs") or []),
                    contradiction_refs=list(relationship.get("contradiction_refs") or []),
                    details=dict(history_details or {}),
                    now=now,
                )
        return self.get_relationship(engagement_id, relationship_id)  # type: ignore[return-value]

    def get_relationship(self, engagement_id: str, relationship_id: str) -> dict[str, Any] | None:
        row = self._fetchone(
            "SELECT * FROM infrastructure_relationships "
            "WHERE engagement_id = ? AND relationship_id = ?",
            (engagement_id, relationship_id),
        )
        return self._relationship_row(row)

    def list_relationships(self, engagement_id: str) -> list[dict[str, Any]]:
        rows = self._fetchall(
            "SELECT * FROM infrastructure_relationships WHERE engagement_id = ? "
            "ORDER BY relationship_id ASC",
            (engagement_id,),
        )
        return [self._relationship_row(row) for row in rows if row is not None]  # type: ignore[misc]

    def append_relationship_history(
        self,
        engagement_id: str,
        relationship_id: str,
        *,
        event_type: str,
        state: str,
        evidence_refs: Iterable[str] = (),
        contradiction_refs: Iterable[str] = (),
        details: Mapping[str, Any] | None = None,
        now: Any = None,
    ) -> dict[str, Any]:
        if not relationship_id or not event_type:
            raise RepositoryValidationError("relationship_id and event_type are required")
        history_id = uuid.uuid4().hex
        recorded_iso = to_iso(now)
        self._execute(
            "INSERT INTO infrastructure_relationship_history ("
            "history_id, engagement_id, relationship_id, event_type, state, "
            "evidence_refs, contradiction_refs, details, recorded_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                history_id,
                engagement_id,
                relationship_id,
                event_type,
                str(state).upper(),
                _dumps(list(evidence_refs)),
                _dumps(list(contradiction_refs)),
                _dumps(dict(details or {})),
                recorded_iso,
            ),
        )
        row = self._fetchone(
            "SELECT * FROM infrastructure_relationship_history "
            "WHERE engagement_id = ? AND history_id = ?",
            (engagement_id, history_id),
        )
        parsed = _parse_row(row, _HISTORY_JSON)
        assert parsed is not None
        return parsed

    def list_relationship_history(
        self,
        engagement_id: str,
        relationship_id: str | None = None,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM infrastructure_relationship_history WHERE engagement_id = ?"
        params: list[Any] = [engagement_id]
        if relationship_id is not None:
            sql += " AND relationship_id = ?"
            params.append(relationship_id)
        sql += " ORDER BY recorded_at ASC, history_id ASC"
        return [
            _parse_row(row, _HISTORY_JSON)
            for row in self._fetchall(sql, params)
            if row is not None
        ]  # type: ignore[misc]

    # ── Attack-path candidates and conditions ───────────────────────────

    def _path_row(self, row: Any) -> dict[str, Any] | None:
        parsed = _parse_row(row, _PATH_JSON)
        if parsed is None:
            return None
        conditions = self._fetchall(
            "SELECT * FROM attack_path_conditions WHERE engagement_id = ? AND path_id = ? "
            "ORDER BY condition_id ASC",
            (parsed["engagement_id"], parsed["path_id"]),
        )
        parsed["conditions"] = [
            _parse_row(item, _CONDITION_JSON) for item in conditions if item is not None
        ]
        return parsed

    def save_attack_path(
        self,
        engagement_id: str,
        path: Mapping[str, Any],
        *,
        now: Any = None,
    ) -> dict[str, Any]:
        path_id = str(path.get("path_id") or "")
        source_node = str(path.get("source_node") or "")
        target_node = str(path.get("target_node") or "")
        if not path_id or not source_node or not target_node:
            raise RepositoryValidationError("path_id, source_node and target_node are required")
        now_iso = to_iso(now)
        json_values = {
            field: _dumps(path.get(field, default))
            for field, default in _PATH_JSON.items()
        }
        with self.transaction():
            existing = self._fetchone(
                "SELECT created_at FROM attack_path_candidates "
                "WHERE engagement_id = ? AND path_id = ?",
                (engagement_id, path_id),
            )
            created_iso = existing["created_at"] if existing else now_iso
            self._execute(
                "INSERT INTO attack_path_candidates ("
                "path_id, engagement_id, source_node, target_node, node_sequence, edge_sequence, "
                "required_conditions, confirmed_conditions, unknown_conditions, "
                "contradicted_conditions, blocked_conditions, condition_details, "
                "feasibility_state, confidence, "
                "impact, evidence_refs, blocked_reasons, path_meta, path_version, "
                "last_recalculated_at, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?) "
                "ON CONFLICT (engagement_id, path_id) DO UPDATE SET "
                "source_node = excluded.source_node, target_node = excluded.target_node, "
                "node_sequence = excluded.node_sequence, edge_sequence = excluded.edge_sequence, "
                "required_conditions = excluded.required_conditions, "
                "confirmed_conditions = excluded.confirmed_conditions, "
                "unknown_conditions = excluded.unknown_conditions, "
                "contradicted_conditions = excluded.contradicted_conditions, "
                "blocked_conditions = excluded.blocked_conditions, "
                "condition_details = excluded.condition_details, "
                "feasibility_state = excluded.feasibility_state, "
                "confidence = excluded.confidence, impact = excluded.impact, "
                "evidence_refs = excluded.evidence_refs, "
                "blocked_reasons = excluded.blocked_reasons, path_meta = excluded.path_meta, "
                "path_version = attack_path_candidates.path_version + 1, "
                "last_recalculated_at = excluded.last_recalculated_at, "
                "updated_at = excluded.updated_at",
                (
                    path_id,
                    engagement_id,
                    source_node,
                    target_node,
                    json_values["node_sequence"],
                    json_values["edge_sequence"],
                    json_values["required_conditions"],
                    json_values["confirmed_conditions"],
                    json_values["unknown_conditions"],
                    json_values["contradicted_conditions"],
                    json_values["blocked_conditions"],
                    json_values["condition_details"],
                    str(path.get("feasibility_state") or "CANDIDATE").upper(),
                    float(path.get("confidence", 0.0) or 0.0),
                    float(path.get("impact", 0.0) or 0.0),
                    json_values["evidence_refs"],
                    json_values["blocked_reasons"],
                    json_values["path_meta"],
                    now_iso,
                    created_iso,
                    now_iso,
                ),
            )
            conditions = list(path.get("conditions") or path.get("condition_details") or [])
            existing_conditions = {
                str(row["condition_id"]): row["created_at"]
                for row in self._fetchall(
                    "SELECT condition_id, created_at FROM attack_path_conditions "
                    "WHERE engagement_id = ? AND path_id = ?",
                    (engagement_id, path_id),
                )
            }
            self._execute(
                "DELETE FROM attack_path_conditions WHERE engagement_id = ? AND path_id = ?",
                (engagement_id, path_id),
            )
            for condition in conditions:
                if not isinstance(condition, Mapping):
                    continue
                condition_id = str(
                    condition.get("condition_id")
                    or stable_digest(
                        {
                            "path_id": path_id,
                            "kind": condition.get("kind"),
                            "description": condition.get("description"),
                            "edge_id": condition.get("edge_id"),
                            "node_id": condition.get("node_id"),
                        }
                    )[:24]
                )
                self._execute(
                    "INSERT INTO attack_path_conditions ("
                    "condition_id, engagement_id, path_id, kind, description, status, required, "
                    "edge_id, node_id, evidence_refs, details, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT (engagement_id, path_id, condition_id) DO UPDATE SET "
                    "kind = excluded.kind, description = excluded.description, "
                    "status = excluded.status, required = excluded.required, "
                    "edge_id = excluded.edge_id, node_id = excluded.node_id, "
                    "evidence_refs = excluded.evidence_refs, details = excluded.details, "
                    "updated_at = excluded.updated_at",
                    (
                        condition_id,
                        engagement_id,
                        path_id,
                        str(condition.get("kind") or ""),
                        str(condition.get("description") or ""),
                        str(condition.get("status") or "UNKNOWN").upper(),
                        1 if condition.get("required", True) else 0,
                        str(condition.get("edge_id") or ""),
                        str(condition.get("node_id") or ""),
                        _dumps(list(condition.get("evidence_refs") or [])),
                        _dumps(dict(condition.get("details") or {})),
                        existing_conditions.get(condition_id, now_iso),
                        now_iso,
                    ),
                )
        result = self.get_attack_path(engagement_id, path_id)
        assert result is not None
        return result

    def get_attack_path(self, engagement_id: str, path_id: str) -> dict[str, Any] | None:
        row = self._fetchone(
            "SELECT * FROM attack_path_candidates WHERE engagement_id = ? AND path_id = ?",
            (engagement_id, path_id),
        )
        return self._path_row(row)

    def list_attack_paths(
        self,
        engagement_id: str,
        *,
        feasibility_state: str | None = None,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM attack_path_candidates WHERE engagement_id = ?"
        params: list[Any] = [engagement_id]
        if feasibility_state:
            sql += " AND feasibility_state = ?"
            params.append(feasibility_state.upper())
        sql += " ORDER BY path_id ASC"
        rows = self._fetchall(sql, params)
        return [self._path_row(row) for row in rows if row is not None]  # type: ignore[misc]

    def link_path_objective(
        self,
        engagement_id: str,
        path_id: str,
        objective_id: str,
        *,
        condition_id: str = "",
        node_id: str = "",
        edge_id: str = "",
        reason: str = "",
        now: Any = None,
    ) -> dict[str, Any]:
        if not path_id or not objective_id:
            raise RepositoryValidationError("path_id and objective_id are required")
        now_iso = to_iso(now)
        self._execute(
            "INSERT INTO attack_path_objectives ("
            "engagement_id, path_id, objective_id, condition_id, node_id, edge_id, reason, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (engagement_id, path_id, objective_id, condition_id) DO NOTHING",
            (
                engagement_id,
                path_id,
                objective_id,
                condition_id,
                node_id,
                edge_id,
                reason,
                now_iso,
            ),
        )
        row = self._fetchone(
            "SELECT * FROM attack_path_objectives WHERE engagement_id = ? AND path_id = ? "
            "AND objective_id = ? AND condition_id = ?",
            (engagement_id, path_id, objective_id, condition_id),
        )
        assert row is not None
        return row

    def paths_for_objective(self, engagement_id: str, objective_id: str) -> list[dict[str, Any]]:
        return self._fetchall(
            "SELECT * FROM attack_path_objectives WHERE engagement_id = ? AND objective_id = ? "
            "ORDER BY created_at ASC, path_id ASC",
            (engagement_id, objective_id),
        )

    def objectives_for_path(self, engagement_id: str, path_id: str) -> list[dict[str, Any]]:
        return self._fetchall(
            "SELECT * FROM attack_path_objectives WHERE engagement_id = ? AND path_id = ? "
            "ORDER BY created_at ASC, objective_id ASC",
            (engagement_id, path_id),
        )

    # ── Commander decisions ─────────────────────────────────────────────

    def _decision_row(self, row: Any) -> dict[str, Any] | None:
        return _parse_row(row, _DECISION_JSON)

    def record_decision(
        self,
        engagement_id: str,
        decision: Mapping[str, Any],
        *,
        now: Any = None,
    ) -> dict[str, Any]:
        created_iso = to_iso(now)
        decision_id = str(decision.get("decision_id") or uuid.uuid4().hex)
        payload = dict(decision)
        payload["engagement_id"] = engagement_id
        self._execute(
            "INSERT INTO investigation_decisions ("
            "decision_id, engagement_id, trigger_event, state_digest, candidates, selected, "
            "rejected, priority_calculation, plan_id, evidence_refs, policy_decisions, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                decision_id,
                engagement_id,
                str(decision.get("trigger_event") or ""),
                str(decision.get("state_digest") or ""),
                _dumps(list(decision.get("candidates") or [])),
                _dumps(dict(decision.get("selected") or {})),
                _dumps(list(decision.get("rejected") or [])),
                _dumps(dict(decision.get("priority_calculation") or {})),
                str(decision.get("plan_id") or ""),
                _dumps(list(decision.get("evidence_refs") or [])),
                _dumps(list(decision.get("policy_decisions") or [])),
                created_iso,
            ),
        )
        row = self._fetchone(
            "SELECT * FROM investigation_decisions WHERE engagement_id = ? AND decision_id = ?",
            (engagement_id, decision_id),
        )
        parsed = self._decision_row(row)
        assert parsed is not None
        return parsed

    def list_decisions(self, engagement_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        rows = self._fetchall(
            "SELECT * FROM investigation_decisions WHERE engagement_id = ? "
            "ORDER BY created_at DESC, decision_id DESC LIMIT ?",
            (engagement_id, int(limit)),
        )
        return [self._decision_row(row) for row in rows if row is not None]  # type: ignore[misc]

    # ── Durable events (transactional outbox) ───────────────────────────

    def _event_row(self, row: Any) -> dict[str, Any] | None:
        return _parse_row(row, _EVENT_JSON)

    def append_event(
        self,
        event: Mapping[str, Any],
        *,
        now: Any = None,
    ) -> dict[str, Any]:
        engagement_id = str(event.get("engagement_id") or "")
        event_type = str(event.get("event_type") or "")
        idempotency_key = str(event.get("idempotency_key") or "")
        if not engagement_id or not event_type:
            raise RepositoryValidationError("event engagement_id and event_type are required")
        if not idempotency_key:
            raise RepositoryValidationError("event idempotency_key is required")
        event_id = str(event.get("event_id") or uuid.uuid4().hex)
        timestamp_iso = to_iso(event.get("timestamp") or now)
        with self.transaction():
            existing = self._fetchone(
                "SELECT * FROM investigation_events WHERE engagement_id = ? AND idempotency_key = ?",
                (engagement_id, idempotency_key),
            )
            if existing is not None:
                parsed = self._event_row(existing)
                assert parsed is not None
                parsed["created"] = False
                return parsed
            row = self._fetchone(
                "SELECT COALESCE(MAX(sequence), 0) AS max_sequence FROM investigation_events "
                "WHERE engagement_id = ?",
                (engagement_id,),
            )
            sequence = int(_row_value(row, "max_sequence", 0) or 0) + 1
            self._execute(
                "INSERT INTO investigation_events ("
                "event_id, event_type, engagement_id, entity_id, sequence, timestamp, "
                "correlation_id, causation_id, payload_schema_version, provenance, "
                "idempotency_key, payload, status, processed_at, attempts, last_error, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', NULL, 0, '', ?)",
                (
                    event_id,
                    event_type,
                    engagement_id,
                    str(event.get("entity_id") or ""),
                    int(event.get("sequence") or sequence),
                    timestamp_iso,
                    str(event.get("correlation_id") or ""),
                    str(event.get("causation_id") or ""),
                    int(event.get("payload_schema_version") or 1),
                    _dumps(dict(event.get("provenance") or {})),
                    idempotency_key,
                    _dumps(dict(event.get("payload") or {})),
                    to_iso(now),
                ),
            )
        row = self._fetchone(
            "SELECT * FROM investigation_events WHERE engagement_id = ? AND event_id = ?",
            (engagement_id, event_id),
        )
        parsed = self._event_row(row)
        assert parsed is not None
        parsed["created"] = True
        return parsed

    def list_events(
        self,
        engagement_id: str,
        *,
        status: str | None = None,
        event_type: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM investigation_events WHERE engagement_id = ?"
        params: list[Any] = [engagement_id]
        if status is not None:
            sql += " AND status = ?"
            params.append(status)
        if event_type is not None:
            sql += " AND event_type = ?"
            params.append(event_type)
        sql += " ORDER BY sequence ASC, created_at ASC LIMIT ?"
        params.append(int(limit))
        return [
            self._event_row(row)
            for row in self._fetchall(sql, params)
            if row is not None
        ]  # type: ignore[misc]

    def mark_event_processed(
        self,
        engagement_id: str,
        event_id: str,
        *,
        now: Any = None,
    ) -> dict[str, Any]:
        processed_iso = to_iso(now)
        with self.transaction():
            current = self._fetchone(
                "SELECT * FROM investigation_events WHERE engagement_id = ? AND event_id = ?",
                (engagement_id, event_id),
            )
            if current is None:
                raise NotFoundError(
                    f"event {event_id!r} not found in engagement {engagement_id!r}"
                )
            if current["status"] != "processed":
                self._execute(
                    "UPDATE investigation_events SET status = 'processed', processed_at = ?, "
                    "attempts = attempts + 1, last_error = '' "
                    "WHERE engagement_id = ? AND event_id = ? AND status = 'queued'",
                    (processed_iso, engagement_id, event_id),
                )
            row = self._fetchone(
                "SELECT * FROM investigation_events WHERE engagement_id = ? AND event_id = ?",
                (engagement_id, event_id),
            )
        parsed = self._event_row(row)
        assert parsed is not None
        return parsed

    def mark_event_failed(
        self,
        engagement_id: str,
        event_id: str,
        *,
        error: str,
        now: Any = None,
    ) -> dict[str, Any]:
        _ = to_iso(now)
        with self.transaction():
            current = self._fetchone(
                "SELECT * FROM investigation_events WHERE engagement_id = ? AND event_id = ?",
                (engagement_id, event_id),
            )
            if current is None:
                raise NotFoundError(
                    f"event {event_id!r} not found in engagement {engagement_id!r}"
                )
            self._execute(
                "UPDATE investigation_events SET attempts = attempts + 1, last_error = ?, "
                "status = CASE WHEN status = 'processed' THEN status ELSE 'queued' END "
                "WHERE engagement_id = ? AND event_id = ?",
                (str(error)[:500], engagement_id, event_id),
            )
            row = self._fetchone(
                "SELECT * FROM investigation_events WHERE engagement_id = ? AND event_id = ?",
                (engagement_id, event_id),
            )
        parsed = self._event_row(row)
        assert parsed is not None
        return parsed

    def count_queued_events(self, engagement_id: str) -> int:
        row = self._fetchone(
            "SELECT COUNT(*) AS count FROM investigation_events "
            "WHERE engagement_id = ? AND status = 'queued'",
            (engagement_id,),
        )
        return int(_row_value(row, "count", 0) or 0)

    # ── Offensive observation records ────────────────────────────────────

    def _observation_row(self, row: Any) -> dict[str, Any] | None:
        return _parse_row(row, _OBSERVATION_JSON)

    def upsert_observation(
        self,
        engagement_id: str,
        observation: Mapping[str, Any],
        *,
        now: Any = None,
    ) -> dict[str, Any]:
        observation_id = str(observation.get("observation_id") or "")
        kind = str(observation.get("kind") or "")
        if not engagement_id or not observation_id or not kind:
            raise RepositoryValidationError(
                "engagement_id, observation_id and kind are required"
            )
        now_iso = to_iso(now)
        observed_iso = to_iso(observation.get("observed_at") or now_iso)
        facts = observation.get("facts") or {}
        if not isinstance(facts, Mapping):
            facts = {}
        with self.transaction():
            existing = self._fetchone(
                "SELECT created_at FROM investigation_observations "
                "WHERE engagement_id = ? AND observation_id = ?",
                (engagement_id, observation_id),
            )
            created_iso = existing["created_at"] if existing else now_iso
            self._execute(
                "INSERT INTO investigation_observations ("
                "observation_id, engagement_id, kind, subject, target, source_tool, "
                "action_id, status_code, facts, evidence_ref, observed_at, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (engagement_id, observation_id) DO UPDATE SET "
                "subject = excluded.subject, target = excluded.target, "
                "source_tool = excluded.source_tool, action_id = excluded.action_id, "
                "status_code = excluded.status_code, facts = excluded.facts, "
                "evidence_ref = excluded.evidence_ref, observed_at = excluded.observed_at",
                (
                    observation_id,
                    engagement_id,
                    kind,
                    str(observation.get("subject") or ""),
                    str(observation.get("target") or ""),
                    str(observation.get("source_tool") or ""),
                    str(observation.get("action_id") or ""),
                    observation.get("status_code"),
                    _dumps(dict(facts)),
                    str(observation.get("evidence_ref") or ""),
                    observed_iso,
                    created_iso,
                ),
            )
        row = self._fetchone(
            "SELECT * FROM investigation_observations "
            "WHERE engagement_id = ? AND observation_id = ?",
            (engagement_id, observation_id),
        )
        return self._observation_row(row)  # type: ignore[return-value]

    def get_observation(
        self, engagement_id: str, observation_id: str
    ) -> dict[str, Any] | None:
        row = self._fetchone(
            "SELECT * FROM investigation_observations "
            "WHERE engagement_id = ? AND observation_id = ?",
            (engagement_id, observation_id),
        )
        return self._observation_row(row)

    def list_observations(
        self,
        engagement_id: str,
        *,
        kind: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM investigation_observations WHERE engagement_id = ?"
        params: list[Any] = [engagement_id]
        if kind:
            sql += " AND kind = ?"
            params.append(kind)
        sql += " ORDER BY observed_at ASC, observation_id ASC LIMIT ? OFFSET ?"
        params.extend([max(1, min(int(limit), 1000)), max(0, int(offset))])
        return [
            self._observation_row(row)
            for row in self._fetchall(sql, params)
            if row is not None
        ]  # type: ignore[misc]

    def list_observations_after(
        self,
        engagement_id: str,
        *,
        kind: str | None = None,
        observed_at: str = "",
        observation_id: str = "",
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        """Keyset page of observations strictly after one cursor position."""
        sql = "SELECT * FROM investigation_observations WHERE engagement_id = ?"
        params: list[Any] = [engagement_id]
        if kind:
            sql += " AND kind = ?"
            params.append(kind)
        if observed_at or observation_id:
            sql += " AND (observed_at > ? OR (observed_at = ? AND observation_id > ?))"
            params.extend([observed_at, observed_at, observation_id])
        sql += " ORDER BY observed_at ASC, observation_id ASC LIMIT ?"
        params.append(max(1, min(int(limit), 1000)))
        return [
            self._observation_row(row)
            for row in self._fetchall(sql, params)
            if row is not None
        ]  # type: ignore[misc]

    def get_observation_cursor(
        self, engagement_id: str, cursor_name: str = "hypothesis_generation"
    ) -> dict[str, str]:
        row = self._fetchone(
            "SELECT * FROM investigation_observation_cursors "
            "WHERE engagement_id = ? AND cursor_name = ?",
            (engagement_id, cursor_name),
        )
        if row is None:
            return {"observed_at": "", "observation_id": ""}
        return {
            "observed_at": str(row.get("observed_at") or ""),
            "observation_id": str(row.get("observation_id") or ""),
        }

    def set_observation_cursor(
        self,
        engagement_id: str,
        cursor_name: str,
        *,
        observed_at: str,
        observation_id: str,
        now: Any = None,
    ) -> None:
        now_iso = to_iso(now)
        with self.transaction():
            existing = self._fetchone(
                "SELECT 1 FROM investigation_observation_cursors "
                "WHERE engagement_id = ? AND cursor_name = ?",
                (engagement_id, cursor_name),
            )
            if existing is None:
                self._execute(
                    "INSERT INTO investigation_observation_cursors "
                    "(engagement_id, cursor_name, observed_at, observation_id, updated_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (engagement_id, cursor_name, observed_at, observation_id, now_iso),
                )
            else:
                self._execute(
                    "UPDATE investigation_observation_cursors SET observed_at = ?, "
                    "observation_id = ?, updated_at = ? "
                    "WHERE engagement_id = ? AND cursor_name = ?",
                    (observed_at, observation_id, now_iso, engagement_id, cursor_name),
                )

    # ── Execution-result ledger ──────────────────────────────────────────

    @staticmethod
    def _execution_result_row(row: Any) -> dict[str, Any] | None:
        if row is None:
            return None
        data = dict(row)
        for key, default in (
            ("phases", {}),
            ("phase_data", {}),
            ("result_summary", {}),
        ):
            raw = data.get(key)
            if isinstance(raw, str) and raw.strip():
                try:
                    data[key] = json.loads(raw)
                except ValueError:
                    data[key] = default
            elif not isinstance(raw, dict):
                data[key] = default
        return data

    def claim_execution_result(
        self,
        engagement_id: str,
        execution_id: str,
        *,
        objective_id: str = "",
        strategy_id: str = "",
        step_id: str = "",
        owner_id: str = "",
        lease_seconds: int = 120,
        now: Any = None,
    ) -> dict[str, Any] | None:
        """Atomically claim one execution result for processing.

        A completed row is returned with ``acquired=False`` and
        ``status='completed'``. A live processing row held by another owner is
        returned with ``acquired=False``. An expired processing row can be
        taken over to resume only the phases that were not completed.
        """
        if not engagement_id or not execution_id:
            raise RepositoryValidationError(
                "engagement_id and execution_id are required"
            )
        if not owner_id:
            raise RepositoryValidationError("owner_id is required")
        if isinstance(lease_seconds, bool) or int(lease_seconds) < 1:
            raise RepositoryValidationError("lease_seconds must be positive")
        now_iso = to_iso(now)
        lease_iso = add_seconds(now_iso, lease_seconds)
        with self.transaction():
            current = self._fetchone(
                "SELECT * FROM investigation_execution_results "
                "WHERE engagement_id = ? AND execution_id = ?",
                (engagement_id, execution_id),
            )
            if current is None:
                token = uuid.uuid4().hex
                inserted = self._execute(
                    "INSERT INTO investigation_execution_results "
                    "(engagement_id, execution_id, objective_id, strategy_id, "
                    "step_id, status, phases, phase_data, owner_id, claim_token, "
                    "lease_expires_at, attempts, result_summary, last_error, "
                    "created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, 'processing', '{}', '{}', ?, ?, ?, 1, '{}', '', ?, ?) "
                    "ON CONFLICT (engagement_id, execution_id) DO NOTHING",
                    (
                        engagement_id,
                        execution_id,
                        objective_id,
                        strategy_id,
                        step_id,
                        owner_id,
                        token,
                        lease_iso,
                        now_iso,
                        now_iso,
                    ),
                )
                if inserted:
                    row = self._execution_result_row(
                        self._fetchone(
                            "SELECT * FROM investigation_execution_results "
                            "WHERE engagement_id = ? AND execution_id = ?",
                            (engagement_id, execution_id),
                        )
                    )
                    assert row is not None
                    row["acquired"] = True
                    return row
                current = self._fetchone(
                    "SELECT * FROM investigation_execution_results "
                    "WHERE engagement_id = ? AND execution_id = ?",
                    (engagement_id, execution_id),
                )
                if current is None:
                    return None
            if str(current.get("status") or "") == "completed":
                row = self._execution_result_row(current)
                assert row is not None
                row["acquired"] = False
                return row
            lease = current.get("lease_expires_at")
            expired = not lease or to_iso(lease) <= now_iso
            if expired:
                token = uuid.uuid4().hex
                changed = self._execute(
                    "UPDATE investigation_execution_results SET owner_id = ?, "
                    "claim_token = ?, lease_expires_at = ?, attempts = attempts + 1, "
                    "last_error = '', updated_at = ? "
                    "WHERE engagement_id = ? AND execution_id = ? "
                    "AND status = 'processing' AND claim_token = ?",
                    (
                        owner_id,
                        token,
                        lease_iso,
                        now_iso,
                        engagement_id,
                        execution_id,
                        str(current.get("claim_token") or ""),
                    ),
                )
                row = self._execution_result_row(
                    self._fetchone(
                        "SELECT * FROM investigation_execution_results "
                        "WHERE engagement_id = ? AND execution_id = ?",
                        (engagement_id, execution_id),
                    )
                )
                assert row is not None
                row["acquired"] = bool(changed)
                return row
            row = self._execution_result_row(current)
            assert row is not None
            row["acquired"] = False
            return row

    def update_execution_result_phase(
        self,
        engagement_id: str,
        execution_id: str,
        *,
        claim_token: str,
        phase: str,
        data: Mapping[str, Any] | None = None,
        now: Any = None,
    ) -> dict[str, Any]:
        """Durably mark one phase complete for the current ledger holder."""
        now_iso = to_iso(now)
        with self.transaction():
            current = self._fetchone(
                "SELECT * FROM investigation_execution_results "
                "WHERE engagement_id = ? AND execution_id = ?",
                (engagement_id, execution_id),
            )
            if current is None:
                raise NotFoundError(
                    f"execution result {execution_id!r} not found in engagement {engagement_id!r}"
                )
            if (
                str(current.get("status") or "") != "processing"
                or str(current.get("claim_token") or "") != str(claim_token)
            ):
                raise ClaimLostError(
                    f"execution result claim for {execution_id!r} is stale"
                )
            phases = current.get("phases")
            if isinstance(phases, str):
                try:
                    phases = json.loads(phases or "{}")
                except ValueError:
                    phases = {}
            phases = dict(phases) if isinstance(phases, dict) else {}
            phases[str(phase)] = True
            phase_data = current.get("phase_data")
            if isinstance(phase_data, str):
                try:
                    phase_data = json.loads(phase_data or "{}")
                except ValueError:
                    phase_data = {}
            phase_data = dict(phase_data) if isinstance(phase_data, dict) else {}
            if isinstance(data, Mapping):
                phase_data.update(dict(data))
            changed = self._execute(
                "UPDATE investigation_execution_results SET phases = ?, "
                "phase_data = ?, updated_at = ? WHERE engagement_id = ? "
                "AND execution_id = ? AND status = 'processing' AND claim_token = ?",
                (
                    _dumps(phases),
                    _dumps(phase_data),
                    now_iso,
                    engagement_id,
                    execution_id,
                    str(claim_token),
                ),
            )
            if changed == 0:
                raise ClaimLostError(
                    f"execution result claim for {execution_id!r} was lost"
                )
            row = self._execution_result_row(
                self._fetchone(
                    "SELECT * FROM investigation_execution_results "
                    "WHERE engagement_id = ? AND execution_id = ?",
                    (engagement_id, execution_id),
                )
            )
            assert row is not None
            return row

    def complete_execution_result(
        self,
        engagement_id: str,
        execution_id: str,
        *,
        claim_token: str,
        summary: Mapping[str, Any] | None = None,
        now: Any = None,
    ) -> dict[str, Any]:
        now_iso = to_iso(now)
        with self.transaction():
            changed = self._execute(
                "UPDATE investigation_execution_results SET status = 'completed', "
                "result_summary = ?, lease_expires_at = NULL, last_error = '', "
                "updated_at = ? WHERE engagement_id = ? AND execution_id = ? "
                "AND status = 'processing' AND claim_token = ?",
                (
                    _dumps(dict(summary or {})),
                    now_iso,
                    engagement_id,
                    execution_id,
                    str(claim_token),
                ),
            )
            if changed == 0:
                raise ClaimLostError(
                    f"execution result claim for {execution_id!r} is stale"
                )
            row = self._execution_result_row(
                self._fetchone(
                    "SELECT * FROM investigation_execution_results "
                    "WHERE engagement_id = ? AND execution_id = ?",
                    (engagement_id, execution_id),
                )
            )
            assert row is not None
            return row

    def fail_execution_result(
        self,
        engagement_id: str,
        execution_id: str,
        *,
        claim_token: str,
        error: str = "",
        now: Any = None,
    ) -> None:
        """Release the lease so a later retry can resume unfinished phases."""
        now_iso = to_iso(now)
        self._execute(
            "UPDATE investigation_execution_results SET last_error = ?, "
            "lease_expires_at = ?, updated_at = ? WHERE engagement_id = ? "
            "AND execution_id = ? AND status = 'processing' AND claim_token = ?",
            (
                str(error)[:1000],
                now_iso,
                now_iso,
                engagement_id,
                execution_id,
                str(claim_token),
            ),
        )

    def list_observation_retries(
        self,
        engagement_id: str,
        cursor_name: str = "hypothesis_generation",
        *,
        status: str | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        sql = (
            "SELECT * FROM investigation_observation_retries "
            "WHERE engagement_id = ? AND cursor_name = ?"
        )
        params: list[Any] = [engagement_id, cursor_name]
        if status is not None:
            sql += " AND status = ?"
            params.append(str(status))
        sql += " ORDER BY observed_at ASC, observation_id ASC LIMIT ?"
        params.append(max(1, min(int(limit), 1000)))
        rows = self._fetchall(sql, params)
        return [dict(row) for row in rows]

    def get_observation_retry(
        self,
        engagement_id: str,
        cursor_name: str,
        observation_id: str,
    ) -> dict[str, Any] | None:
        row = self._fetchone(
            "SELECT * FROM investigation_observation_retries "
            "WHERE engagement_id = ? AND cursor_name = ? AND observation_id = ?",
            (engagement_id, cursor_name, observation_id),
        )
        return dict(row) if row is not None else None

    def enqueue_observation_retry(
        self,
        engagement_id: str,
        cursor_name: str,
        observation_id: str,
        *,
        observed_at: str = "",
        error: str = "",
        next_retry_at: str | None = None,
        now: Any = None,
    ) -> None:
        if not engagement_id or not observation_id:
            raise RepositoryValidationError(
                "engagement_id and observation_id are required"
            )
        now_iso = to_iso(now)
        retry_at = to_iso(next_retry_at) if next_retry_at else now_iso
        self._execute(
            "INSERT INTO investigation_observation_retries "
            "(engagement_id, cursor_name, observation_id, observed_at, attempts, "
            "status, next_retry_at, lease_owner, lease_expires_at, last_error, "
            "created_at, updated_at) "
            "VALUES (?, ?, ?, ?, 0, 'pending', ?, '', NULL, ?, ?, ?) "
            "ON CONFLICT (engagement_id, cursor_name, observation_id) DO UPDATE SET "
            "observed_at = excluded.observed_at, status = 'pending', "
            "next_retry_at = excluded.next_retry_at, lease_owner = '', "
            "lease_expires_at = NULL, last_error = excluded.last_error, "
            "updated_at = excluded.updated_at",
            (
                engagement_id,
                cursor_name,
                observation_id,
                observed_at,
                retry_at,
                str(error)[:1000],
                now_iso,
                now_iso,
            ),
        )

    def claim_due_observation_retries(
        self,
        engagement_id: str,
        cursor_name: str = "hypothesis_generation",
        *,
        now: Any = None,
        lease_owner: str = "worker",
        lease_seconds: float = 60.0,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Atomically claim retries that are due or whose lease expired.

        A compare-and-swap update guards every claim so two workers cannot
        process the same observation retry at the same time.
        """
        now_iso = to_iso(now)
        lease_iso = add_seconds(now_iso, lease_seconds)
        claimed: list[dict[str, Any]] = []
        with self.transaction():
            rows = self._fetchall(
                "SELECT * FROM investigation_observation_retries "
                "WHERE engagement_id = ? AND cursor_name = ? AND ("
                "(status = 'pending' AND (next_retry_at IS NULL OR "
                "next_retry_at = '' OR next_retry_at <= ?)) OR "
                "(status = 'processing' AND (lease_expires_at IS NULL OR "
                "lease_expires_at = '' OR lease_expires_at <= ?))) "
                "ORDER BY observed_at ASC, observation_id ASC LIMIT ?",
                (
                    engagement_id,
                    cursor_name,
                    now_iso,
                    now_iso,
                    max(1, min(int(limit), 1000)),
                ),
            )
            for row in rows:
                observation_id = str(row.get("observation_id") or "")
                if not observation_id:
                    continue
                token = f"{str(lease_owner or 'worker')}:{uuid.uuid4().hex}"
                if str(row.get("status") or "") == "processing":
                    changed = self._execute(
                        "UPDATE investigation_observation_retries SET "
                        "status = 'processing', lease_owner = ?, "
                        "lease_expires_at = ?, attempts = attempts + 1, "
                        "updated_at = ? WHERE engagement_id = ? AND "
                        "cursor_name = ? AND observation_id = ? AND "
                        "status = 'processing' AND lease_owner = ? AND "
                        "(lease_expires_at IS NULL OR lease_expires_at = '' "
                        "OR lease_expires_at <= ?)",
                        (
                            token,
                            lease_iso,
                            now_iso,
                            engagement_id,
                            cursor_name,
                            observation_id,
                            str(row.get("lease_owner") or ""),
                            now_iso,
                        ),
                    )
                else:
                    changed = self._execute(
                        "UPDATE investigation_observation_retries SET "
                        "status = 'processing', lease_owner = ?, "
                        "lease_expires_at = ?, attempts = attempts + 1, "
                        "updated_at = ? WHERE engagement_id = ? AND "
                        "cursor_name = ? AND observation_id = ? AND "
                        "status = 'pending' AND (next_retry_at IS NULL OR "
                        "next_retry_at = '' OR next_retry_at <= ?)",
                        (
                            token,
                            lease_iso,
                            now_iso,
                            engagement_id,
                            cursor_name,
                            observation_id,
                            now_iso,
                        ),
                    )
                if changed == 0:
                    continue
                updated = self._fetchone(
                    "SELECT * FROM investigation_observation_retries "
                    "WHERE engagement_id = ? AND cursor_name = ? AND observation_id = ?",
                    (engagement_id, cursor_name, observation_id),
                )
                if updated is not None:
                    claimed.append(dict(updated))
        return claimed

    def complete_observation_retry(
        self,
        engagement_id: str,
        cursor_name: str,
        observation_id: str,
        *,
        lease_owner: str,
        now: Any = None,
    ) -> bool:
        if not lease_owner:
            return False
        now_iso = to_iso(now)
        changed = self._execute(
            "DELETE FROM investigation_observation_retries "
            "WHERE engagement_id = ? AND cursor_name = ? AND observation_id = ? "
            "AND status = 'processing' AND lease_owner = ? "
            "AND (lease_expires_at IS NULL OR lease_expires_at = '' "
            "OR lease_expires_at > ?)",
            (
                engagement_id,
                cursor_name,
                observation_id,
                str(lease_owner),
                now_iso,
            ),
        )
        return changed > 0

    def fail_observation_retry(
        self,
        engagement_id: str,
        cursor_name: str,
        observation_id: str,
        *,
        lease_owner: str,
        error: str = "",
        next_retry_at: str | None = None,
        terminal: bool = False,
        now: Any = None,
    ) -> bool:
        if not lease_owner:
            return False
        now_iso = to_iso(now)
        if terminal:
            changed = self._execute(
                "UPDATE investigation_observation_retries SET status = 'failed', "
                "last_error = ?, next_retry_at = NULL, lease_owner = '', "
                "lease_expires_at = NULL, updated_at = ? WHERE engagement_id = ? "
                "AND cursor_name = ? AND observation_id = ? AND "
                "status = 'processing' AND lease_owner = ? "
                "AND (lease_expires_at IS NULL OR lease_expires_at = '' "
                "OR lease_expires_at > ?)",
                (
                    str(error)[:1000],
                    now_iso,
                    engagement_id,
                    cursor_name,
                    observation_id,
                    str(lease_owner),
                    now_iso,
                ),
            )
        else:
            retry_at = (
                to_iso(next_retry_at) if next_retry_at else now_iso
            )
            changed = self._execute(
                "UPDATE investigation_observation_retries SET status = 'pending', "
                "last_error = ?, next_retry_at = ?, lease_owner = '', "
                "lease_expires_at = NULL, updated_at = ? WHERE engagement_id = ? "
                "AND cursor_name = ? AND observation_id = ? AND "
                "status = 'processing' AND lease_owner = ? "
                "AND (lease_expires_at IS NULL OR lease_expires_at = '' "
                "OR lease_expires_at > ?)",
                (
                    str(error)[:1000],
                    retry_at,
                    now_iso,
                    engagement_id,
                    cursor_name,
                    observation_id,
                    str(lease_owner),
                    now_iso,
                ),
            )
        return changed > 0

    def renew_observation_retry_lease(
        self,
        engagement_id: str,
        cursor_name: str,
        observation_id: str,
        *,
        lease_owner: str,
        lease_seconds: float = 60.0,
        now: Any = None,
    ) -> bool:
        """Extend a processing lease only while the caller still owns it."""
        if not lease_owner:
            return False
        now_iso = to_iso(now)
        lease_iso = add_seconds(now_iso, lease_seconds)
        changed = self._execute(
            "UPDATE investigation_observation_retries SET lease_expires_at = ?, "
            "updated_at = ? WHERE engagement_id = ? AND cursor_name = ? "
            "AND observation_id = ? AND status = 'processing' "
            "AND lease_owner = ? "
            "AND (lease_expires_at IS NULL OR lease_expires_at = '' "
            "OR lease_expires_at > ?)",
            (
                lease_iso,
                now_iso,
                engagement_id,
                cursor_name,
                observation_id,
                str(lease_owner),
                now_iso,
            ),
        )
        return changed > 0

    def clear_observation_retry(
        self,
        engagement_id: str,
        cursor_name: str,
        observation_id: str,
    ) -> None:
        self._execute(
            "DELETE FROM investigation_observation_retries "
            "WHERE engagement_id = ? AND cursor_name = ? AND observation_id = ?",
            (engagement_id, cursor_name, observation_id),
        )

    # ── Canonical graph reconciliation state ─────────────────────────────

    def get_graph_sync(
        self,
        engagement_id: str,
        entity_type: str,
        entity_id: str,
    ) -> dict[str, Any] | None:
        row = self._fetchone(
            "SELECT * FROM investigation_graph_sync "
            "WHERE engagement_id = ? AND entity_type = ? AND entity_id = ?",
            (engagement_id, entity_type, entity_id),
        )
        return dict(row) if row is not None else None

    def list_graph_sync(
        self,
        engagement_id: str,
        *,
        status: str | None = None,
        entity_type: str | None = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM investigation_graph_sync WHERE engagement_id = ?"
        params: list[Any] = [engagement_id]
        if status is not None:
            sql += " AND status = ?"
            params.append(str(status))
        if entity_type is not None:
            sql += " AND entity_type = ?"
            params.append(str(entity_type))
        sql += " ORDER BY entity_type ASC, entity_id ASC LIMIT ?"
        params.append(max(1, min(int(limit), 5000)))
        return [dict(row) for row in self._fetchall(sql, params)]

    def mark_graph_sync_pending(
        self,
        engagement_id: str,
        entity_type: str,
        entity_id: str,
        *,
        fingerprint: str = "",
        now: Any = None,
    ) -> None:
        now_iso = to_iso(now)
        self._execute(
            "INSERT INTO investigation_graph_sync "
            "(engagement_id, entity_type, entity_id, fingerprint, status, "
            "attempts, last_error, next_retry_at, lease_owner, "
            "lease_expires_at, updated_at) "
            "VALUES (?, ?, ?, ?, 'pending', 0, '', NULL, '', NULL, ?) "
            "ON CONFLICT (engagement_id, entity_type, entity_id) DO UPDATE SET "
            "fingerprint = excluded.fingerprint, status = 'pending', "
            "attempts = 0, last_error = '', next_retry_at = NULL, "
            "lease_owner = '', lease_expires_at = NULL, "
            "updated_at = excluded.updated_at",
            (engagement_id, entity_type, entity_id, fingerprint, now_iso),
        )

    def mark_graph_sync_synced(
        self,
        engagement_id: str,
        entity_type: str,
        entity_id: str,
        *,
        fingerprint: str = "",
        lease_owner: str | None = None,
        now: Any = None,
    ) -> bool:
        now_iso = to_iso(now)
        if lease_owner:
            changed = self._execute(
                "UPDATE investigation_graph_sync SET status = 'synced', "
                "fingerprint = ?, last_error = '', next_retry_at = NULL, "
                "lease_owner = '', lease_expires_at = NULL, updated_at = ? "
                "WHERE engagement_id = ? AND entity_type = ? AND entity_id = ? "
                "AND status = 'processing' AND lease_owner = ?",
                (
                    fingerprint,
                    now_iso,
                    engagement_id,
                    entity_type,
                    entity_id,
                    str(lease_owner),
                ),
            )
            return changed > 0
        self._execute(
            "INSERT INTO investigation_graph_sync "
            "(engagement_id, entity_type, entity_id, fingerprint, status, "
            "attempts, last_error, next_retry_at, lease_owner, "
            "lease_expires_at, updated_at) "
            "VALUES (?, ?, ?, ?, 'synced', 1, '', NULL, '', NULL, ?) "
            "ON CONFLICT (engagement_id, entity_type, entity_id) DO UPDATE SET "
            "fingerprint = excluded.fingerprint, status = 'synced', "
            "attempts = investigation_graph_sync.attempts + 1, "
            "last_error = '', next_retry_at = NULL, "
            "lease_owner = '', lease_expires_at = NULL, "
            "updated_at = excluded.updated_at",
            (engagement_id, entity_type, entity_id, fingerprint, now_iso),
        )
        return True

    def mark_graph_sync_failed(
        self,
        engagement_id: str,
        entity_type: str,
        entity_id: str,
        *,
        fingerprint: str = "",
        error: str = "",
        next_retry_at: Any = None,
        terminal: bool = False,
        lease_owner: str | None = None,
        now: Any = None,
    ) -> bool:
        now_iso = to_iso(now)
        if lease_owner:
            retry_at = (
                None
                if terminal
                else (to_iso(next_retry_at) if next_retry_at else now_iso)
            )
            changed = self._execute(
                "UPDATE investigation_graph_sync SET status = 'failed', "
                "fingerprint = ?, last_error = ?, next_retry_at = ?, "
                "lease_owner = '', lease_expires_at = NULL, updated_at = ? "
                "WHERE engagement_id = ? AND entity_type = ? AND entity_id = ? "
                "AND status = 'processing' AND lease_owner = ?",
                (
                    fingerprint,
                    str(error)[:1000],
                    retry_at,
                    now_iso,
                    engagement_id,
                    entity_type,
                    entity_id,
                    str(lease_owner),
                ),
            )
            return changed > 0
        if terminal:
            retry_value: str | None = None
        else:
            retry_value = (
                to_iso(next_retry_at) if next_retry_at else now_iso
            )
        self._execute(
            "INSERT INTO investigation_graph_sync "
            "(engagement_id, entity_type, entity_id, fingerprint, status, "
            "attempts, last_error, next_retry_at, lease_owner, "
            "lease_expires_at, updated_at) "
            "VALUES (?, ?, ?, ?, 'failed', 1, ?, ?, '', NULL, ?) "
            "ON CONFLICT (engagement_id, entity_type, entity_id) DO UPDATE SET "
            "fingerprint = excluded.fingerprint, status = 'failed', "
            "attempts = investigation_graph_sync.attempts + 1, "
            "last_error = excluded.last_error, "
            "next_retry_at = excluded.next_retry_at, lease_owner = '', "
            "lease_expires_at = NULL, updated_at = excluded.updated_at",
            (
                engagement_id,
                entity_type,
                entity_id,
                fingerprint,
                str(error)[:1000],
                retry_value,
                now_iso,
            ),
        )
        return True

    def claim_due_graph_sync(
        self,
        engagement_id: str,
        *,
        now: Any = None,
        lease_owner: str = "worker",
        lease_seconds: float = 60.0,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Atomically claim pending/failed graph-sync rows that are due."""
        now_iso = to_iso(now)
        lease_iso = add_seconds(now_iso, lease_seconds)
        claimed: list[dict[str, Any]] = []
        with self.transaction():
            rows = self._fetchall(
                "SELECT * FROM investigation_graph_sync WHERE engagement_id = ? AND ("
                "(status = 'pending' AND (next_retry_at IS NULL OR "
                "next_retry_at = '' OR next_retry_at <= ?)) OR "
                "(status = 'failed' AND next_retry_at IS NOT NULL AND "
                "next_retry_at != '' AND next_retry_at <= ?) OR "
                "(status = 'processing' AND (lease_expires_at IS NULL OR "
                "lease_expires_at = '' OR lease_expires_at <= ?))) "
                "ORDER BY entity_type ASC, entity_id ASC LIMIT ?",
                (
                    engagement_id,
                    now_iso,
                    now_iso,
                    now_iso,
                    max(1, min(int(limit), 1000)),
                ),
            )
            for row in rows:
                entity_type = str(row.get("entity_type") or "")
                entity_id = str(row.get("entity_id") or "")
                if not entity_type or not entity_id:
                    continue
                token = f"{str(lease_owner or 'worker')}:{uuid.uuid4().hex}"
                if str(row.get("status") or "") == "processing":
                    changed = self._execute(
                        "UPDATE investigation_graph_sync SET status = 'processing', "
                        "lease_owner = ?, lease_expires_at = ?, "
                        "attempts = attempts + 1, updated_at = ? "
                        "WHERE engagement_id = ? AND entity_type = ? AND "
                        "entity_id = ? AND status = 'processing' AND "
                        "lease_owner = ? AND (lease_expires_at IS NULL OR "
                        "lease_expires_at = '' OR lease_expires_at <= ?)",
                        (
                            token,
                            lease_iso,
                            now_iso,
                            engagement_id,
                            entity_type,
                            entity_id,
                            str(row.get("lease_owner") or ""),
                            now_iso,
                        ),
                    )
                else:
                    changed = self._execute(
                        "UPDATE investigation_graph_sync SET status = 'processing', "
                        "lease_owner = ?, lease_expires_at = ?, "
                        "attempts = attempts + 1, updated_at = ? "
                        "WHERE engagement_id = ? AND entity_type = ? AND "
                        "entity_id = ? AND status = ? AND "
                        "(next_retry_at IS NULL OR next_retry_at = '' OR "
                        "next_retry_at <= ?)",
                        (
                            token,
                            lease_iso,
                            now_iso,
                            engagement_id,
                            entity_type,
                            entity_id,
                            str(row.get("status") or ""),
                            now_iso,
                        ),
                    )
                if changed == 0:
                    continue
                updated = self._fetchone(
                    "SELECT * FROM investigation_graph_sync WHERE engagement_id = ? "
                    "AND entity_type = ? AND entity_id = ?",
                    (engagement_id, entity_type, entity_id),
                )
                if updated is not None:
                    claimed.append(dict(updated))
        return claimed

    # ── Observation-driven hypotheses ────────────────────────────────────

    def _hypothesis_row(self, row: Any) -> dict[str, Any] | None:
        return _parse_row(row, _HYPOTHESIS_JSON)

    def save_hypothesis(
        self,
        engagement_id: str,
        hypothesis: Mapping[str, Any],
        *,
        now: Any = None,
    ) -> dict[str, Any]:
        hypothesis_id = str(hypothesis.get("hypothesis_id") or "")
        statement = str(hypothesis.get("statement") or "")
        if not engagement_id or not hypothesis_id or not statement:
            raise RepositoryValidationError(
                "engagement_id, hypothesis_id and statement are required"
            )
        now_iso = to_iso(now)
        columns = (
            "hypothesis_id",
            "hypothesis_ref",
            "engagement_id",
            "statement",
            "suspected_behavior",
            "explanation",
            "security_question",
            "target_entities",
            "source_observation_ids",
            "supporting_observation_ids",
            "refuting_observation_ids",
            "supporting_evidence_refs",
            "refuting_evidence_refs",
            "supporting_criteria",
            "disconfirming_criteria",
            "uncertainty",
            "objective_ids",
            "confidence",
            "status",
            "canonical_key",
            "created_by",
            "created_at",
            "updated_at",
        )
        values = [
            hypothesis_id,
            str(hypothesis.get("hypothesis_ref") or ""),
            engagement_id,
            statement,
            str(hypothesis.get("suspected_behavior") or ""),
            str(hypothesis.get("explanation") or ""),
            str(hypothesis.get("security_question") or ""),
            _dumps(list(hypothesis.get("target_entities") or [])),
            _dumps(list(hypothesis.get("source_observation_ids") or [])),
            _dumps(list(hypothesis.get("supporting_observation_ids") or [])),
            _dumps(list(hypothesis.get("refuting_observation_ids") or [])),
            _dumps(list(hypothesis.get("supporting_evidence_refs") or [])),
            _dumps(list(hypothesis.get("refuting_evidence_refs") or [])),
            _dumps(list(hypothesis.get("supporting_criteria") or [])),
            _dumps(list(hypothesis.get("disconfirming_criteria") or [])),
            str(hypothesis.get("uncertainty") or ""),
            _dumps(list(hypothesis.get("objective_ids") or [])),
            float(hypothesis.get("confidence", 0.5) or 0.0),
            str(hypothesis.get("status") or "PROPOSED"),
            str(hypothesis.get("canonical_key") or ""),
            str(hypothesis.get("created_by") or "deterministic"),
            now_iso,
            now_iso,
        ]
        update_fields = columns[3:-2]
        with self.transaction():
            existing = self._fetchone(
                "SELECT created_at FROM investigation_hypotheses "
                "WHERE engagement_id = ? AND hypothesis_id = ?",
                (engagement_id, hypothesis_id),
            )
            if existing is not None:
                values[-2] = existing["created_at"]
            placeholders = ", ".join("?" for _ in columns)
            updates = ", ".join(
                f"{column} = excluded.{column}" for column in update_fields
            )
            self._execute(
                f"INSERT INTO investigation_hypotheses ({', '.join(columns)}) "
                f"VALUES ({placeholders}) "
                f"ON CONFLICT (engagement_id, hypothesis_id) DO UPDATE SET {updates}",
                values,
            )
        row = self._fetchone(
            "SELECT * FROM investigation_hypotheses "
            "WHERE engagement_id = ? AND hypothesis_id = ?",
            (engagement_id, hypothesis_id),
        )
        return self._hypothesis_row(row)  # type: ignore[return-value]

    def get_hypothesis(
        self, engagement_id: str, hypothesis_id: str
    ) -> dict[str, Any] | None:
        row = self._fetchone(
            "SELECT * FROM investigation_hypotheses "
            "WHERE engagement_id = ? AND hypothesis_id = ?",
            (engagement_id, hypothesis_id),
        )
        return self._hypothesis_row(row)

    def list_hypotheses(
        self,
        engagement_id: str,
        *,
        status: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM investigation_hypotheses WHERE engagement_id = ?"
        params: list[Any] = [engagement_id]
        if status:
            sql += " AND status = ?"
            params.append(status)
        sql += " ORDER BY created_at ASC, hypothesis_id ASC LIMIT ? OFFSET ?"
        params.extend([max(1, min(int(limit), 1000)), max(0, int(offset))])
        return [
            self._hypothesis_row(row)
            for row in self._fetchall(sql, params)
            if row is not None
        ]  # type: ignore[misc]

    def find_hypothesis_by_canonical_key(
        self, engagement_id: str, canonical_key: str
    ) -> dict[str, Any] | None:
        if not canonical_key:
            return None
        row = self._fetchone(
            "SELECT * FROM investigation_hypotheses "
            "WHERE engagement_id = ? AND canonical_key = ? "
            "ORDER BY created_at ASC LIMIT 1",
            (engagement_id, canonical_key),
        )
        return self._hypothesis_row(row)

    # ── Attack strategies and steps ──────────────────────────────────────

    def _strategy_row(self, row: Any) -> dict[str, Any] | None:
        return _parse_row(row, _STRATEGY_JSON)

    def _step_row(self, row: Any) -> dict[str, Any] | None:
        return _parse_row(row, _STEP_JSON)

    _STRATEGY_COLUMNS = (
        "strategy_id",
        "engagement_id",
        "objective_id",
        "hypothesis_ids",
        "rationale",
        "target_entities",
        "required_identities",
        "preconditions",
        "expected_observations",
        "disconfirming_observations",
        "completion_criteria",
        "risk_assessment",
        "confidence",
        "priority",
        "revision",
        "parent_strategy_id",
        "status",
        "revision_trigger",
        "revision_reason",
        "revision_kind",
        "reasoning_mode",
        "created_by",
        "created_at",
        "updated_at",
    )
    _STEP_COLUMNS = (
        "step_id",
        "engagement_id",
        "strategy_id",
        "step_order",
        "intent",
        "description",
        "target_entities",
        "prerequisites",
        "required_capabilities",
        "expected_observation",
        "disconfirming_observation",
        "completion_condition",
        "identity",
        "expected_identity_behavior",
        "mapped_tool",
        "mapped_arguments",
        "capability_resolution",
        "execution_status",
        "result_refs",
        "evidence_refs",
        "created_at",
        "updated_at",
    )

    def save_strategy(
        self,
        engagement_id: str,
        strategy: Mapping[str, Any],
        steps: Iterable[Mapping[str, Any]] = (),
        *,
        now: Any = None,
    ) -> dict[str, Any]:
        strategy_id = str(strategy.get("strategy_id") or "")
        objective_id = str(strategy.get("objective_id") or "")
        if not engagement_id or not strategy_id or not objective_id:
            raise RepositoryValidationError(
                "engagement_id, strategy_id and objective_id are required"
            )
        now_iso = to_iso(now)
        step_rows = list(steps)
        with self.transaction():
            existing = self._fetchone(
                "SELECT created_at FROM attack_strategies "
                "WHERE engagement_id = ? AND strategy_id = ?",
                (engagement_id, strategy_id),
            )
            created_iso = existing["created_at"] if existing else now_iso
            data = dict(strategy)
            data.setdefault("created_at", created_iso)
            data["updated_at"] = now_iso
            values: list[Any] = []
            for column in self._STRATEGY_COLUMNS:
                if column == "engagement_id":
                    value = engagement_id
                elif column == "strategy_id":
                    value = strategy_id
                elif column == "objective_id":
                    value = objective_id
                elif column == "created_at":
                    value = created_iso
                elif column == "updated_at":
                    value = now_iso
                elif column in _STRATEGY_JSON:
                    value = _dumps(data.get(column, _STRATEGY_JSON[column]) or _STRATEGY_JSON[column])
                else:
                    value = data.get(column, "")
                values.append(value)
            placeholders = ", ".join("?" for _ in self._STRATEGY_COLUMNS)
            updates = ", ".join(
                f"{column} = excluded.{column}"
                for column in self._STRATEGY_COLUMNS
                if column not in ("strategy_id", "engagement_id", "created_at")
            )
            self._execute(
                f"INSERT INTO attack_strategies ({', '.join(self._STRATEGY_COLUMNS)}) "
                f"VALUES ({placeholders}) "
                f"ON CONFLICT (engagement_id, strategy_id) DO UPDATE SET {updates}",
                values,
            )
            for step in step_rows:
                step_id = str(step.get("step_id") or "")
                if not step_id:
                    continue
                step_existing = self._fetchone(
                    "SELECT created_at FROM strategy_steps "
                    "WHERE engagement_id = ? AND step_id = ?",
                    (engagement_id, step_id),
                )
                step_created = (
                    step_existing["created_at"] if step_existing else now_iso
                )
                step_data = dict(step)
                step_values: list[Any] = []
                for column in self._STEP_COLUMNS:
                    if column == "engagement_id":
                        value = engagement_id
                    elif column == "step_id":
                        value = step_id
                    elif column == "strategy_id":
                        value = strategy_id
                    elif column == "created_at":
                        value = step_created
                    elif column == "updated_at":
                        value = now_iso
                    elif column in _STEP_JSON:
                        value = _dumps(
                            step_data.get(column, _STEP_JSON[column])
                            if step_data.get(column) is not None
                            else _STEP_JSON[column]
                        )
                    else:
                        value = step_data.get(column, "")
                    step_values.append(value)
                step_placeholders = ", ".join("?" for _ in self._STEP_COLUMNS)
                step_updates = ", ".join(
                    f"{column} = excluded.{column}"
                    for column in self._STEP_COLUMNS
                    if column not in ("step_id", "engagement_id", "created_at")
                )
                self._execute(
                    f"INSERT INTO strategy_steps ({', '.join(self._STEP_COLUMNS)}) "
                    f"VALUES ({step_placeholders}) "
                    f"ON CONFLICT (engagement_id, step_id) DO UPDATE SET {step_updates}",
                    step_values,
                )
        return self.get_strategy(engagement_id, strategy_id) or {}

    def get_strategy(
        self, engagement_id: str, strategy_id: str
    ) -> dict[str, Any] | None:
        row = self._fetchone(
            "SELECT * FROM attack_strategies "
            "WHERE engagement_id = ? AND strategy_id = ?",
            (engagement_id, strategy_id),
        )
        parsed = self._strategy_row(row)
        if parsed is None:
            return None
        parsed["steps"] = self.list_strategy_steps(engagement_id, strategy_id)
        return parsed

    def list_strategy_steps(
        self, engagement_id: str, strategy_id: str
    ) -> list[dict[str, Any]]:
        rows = self._fetchall(
            "SELECT * FROM strategy_steps "
            "WHERE engagement_id = ? AND strategy_id = ? "
            "ORDER BY step_order ASC, step_id ASC",
            (engagement_id, strategy_id),
        )
        return [
            self._step_row(row) for row in rows if row is not None
        ]  # type: ignore[misc]

    def update_strategy(
        self,
        engagement_id: str,
        strategy_id: str,
        updates: Mapping[str, Any],
        *,
        now: Any = None,
    ) -> dict[str, Any]:
        allowed = set(self._STRATEGY_COLUMNS) - {
            "strategy_id",
            "engagement_id",
            "objective_id",
            "created_at",
        }
        unknown = sorted(set(updates) - allowed)
        if unknown:
            raise RepositoryValidationError(
                f"unknown strategy fields: {', '.join(unknown)}"
            )
        if not updates:
            return self.get_strategy(engagement_id, strategy_id) or {}
        set_parts: list[str] = []
        params: list[Any] = []
        for field, value in updates.items():
            if field in _STRATEGY_JSON:
                value = _dumps(value if value is not None else _STRATEGY_JSON[field])
            set_parts.append(f"{field} = ?")
            params.append(value)
        set_parts.append("updated_at = ?")
        params.extend([to_iso(now), engagement_id, strategy_id])
        with self.transaction():
            changed = self._execute(
                f"UPDATE attack_strategies SET {', '.join(set_parts)} "
                "WHERE engagement_id = ? AND strategy_id = ?",
                params,
            )
            if changed == 0:
                raise NotFoundError(
                    f"strategy {strategy_id!r} not found in engagement {engagement_id!r}"
                )
        return self.get_strategy(engagement_id, strategy_id) or {}

    def update_strategy_step(
        self,
        engagement_id: str,
        step_id: str,
        updates: Mapping[str, Any],
        *,
        now: Any = None,
    ) -> dict[str, Any]:
        allowed = set(self._STEP_COLUMNS) - {
            "step_id",
            "engagement_id",
            "strategy_id",
            "created_at",
        }
        unknown = sorted(set(updates) - allowed)
        if unknown:
            raise RepositoryValidationError(
                f"unknown strategy step fields: {', '.join(unknown)}"
            )
        with self.transaction():
            if not updates:
                row = self._fetchone(
                    "SELECT * FROM strategy_steps "
                    "WHERE engagement_id = ? AND step_id = ?",
                    (engagement_id, step_id),
                )
                if row is None:
                    raise NotFoundError(
                        f"strategy step {step_id!r} not found in engagement {engagement_id!r}"
                    )
                return self._step_row(row) or {}
            set_parts: list[str] = []
            params: list[Any] = []
            for field, value in updates.items():
                if field in _STEP_JSON:
                    value = _dumps(value if value is not None else _STEP_JSON[field])
                set_parts.append(f"{field} = ?")
                params.append(value)
            set_parts.append("updated_at = ?")
            params.extend([to_iso(now), engagement_id, step_id])
            changed = self._execute(
                f"UPDATE strategy_steps SET {', '.join(set_parts)} "
                "WHERE engagement_id = ? AND step_id = ?",
                params,
            )
            if changed == 0:
                raise NotFoundError(
                    f"strategy step {step_id!r} not found in engagement {engagement_id!r}"
                )
        row = self._fetchone(
            "SELECT * FROM strategy_steps WHERE engagement_id = ? AND step_id = ?",
            (engagement_id, step_id),
        )
        return self._step_row(row) or {}

    def list_strategies(
        self,
        engagement_id: str,
        *,
        objective_id: str | None = None,
        status: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM attack_strategies WHERE engagement_id = ?"
        params: list[Any] = [engagement_id]
        if objective_id:
            sql += " AND objective_id = ?"
            params.append(objective_id)
        if status:
            sql += " AND status = ?"
            params.append(status)
        sql += " ORDER BY revision DESC, created_at DESC, strategy_id ASC LIMIT ? OFFSET ?"
        params.extend([max(1, min(int(limit), 500)), max(0, int(offset))])
        rows = self._fetchall(sql, params)
        return [
            self._strategy_row(row) for row in rows if row is not None
        ]  # type: ignore[misc]

    def latest_strategy(
        self, engagement_id: str, objective_id: str
    ) -> dict[str, Any] | None:
        row = self._fetchone(
            "SELECT strategy_id FROM attack_strategies "
            "WHERE engagement_id = ? AND objective_id = ? "
            "ORDER BY revision DESC, created_at DESC LIMIT 1",
            (engagement_id, objective_id),
        )
        if row is None:
            return None
        return self.get_strategy(engagement_id, str(row["strategy_id"]))

    def record_strategy_revision(
        self,
        engagement_id: str,
        revision: Mapping[str, Any],
        *,
        now: Any = None,
    ) -> dict[str, Any]:
        revision_id = str(revision.get("revision_id") or uuid.uuid4().hex)
        now_iso = to_iso(now)
        columns = (
            "revision_id",
            "engagement_id",
            "objective_id",
            "strategy_id",
            "previous_strategy_id",
            "revision_number",
            "revision_kind",
            "trigger",
            "triggering_observation_ids",
            "reason",
            "changed_steps",
            "retained_steps",
            "abandoned_steps",
            "new_prerequisites",
            "expected_outcomes",
            "supporting_evidence_refs",
            "previous_snapshot",
            "new_snapshot",
            "meaningful",
            "created_at",
        )
        data = dict(revision)
        data.setdefault("revision_id", revision_id)
        data.setdefault("engagement_id", engagement_id)
        data.setdefault("created_at", now_iso)
        values: list[Any] = []
        for column in columns:
            value = data.get(column)
            if column in _REVISION_JSON:
                value = _dumps(
                    value if value is not None else _REVISION_JSON[column]
                )
            elif column == "meaningful":
                value = 1 if value else 0
            elif value is None:
                value = ""
            values.append(value)
        with self.transaction():
            existing = self._fetchone(
                "SELECT * FROM strategy_revisions WHERE revision_id = ?",
                (revision_id,),
            )
            if existing is None:
                placeholders = ", ".join("?" for _ in columns)
                self._execute(
                    f"INSERT INTO strategy_revisions ({', '.join(columns)}) "
                    f"VALUES ({placeholders})",
                    values,
                )
        row = self._fetchone(
            "SELECT * FROM strategy_revisions WHERE revision_id = ?",
            (revision_id,),
        )
        parsed = _parse_row(row, _REVISION_JSON)
        if parsed is not None:
            parsed["meaningful"] = bool(parsed.get("meaningful"))
        return parsed or {}

    def list_strategy_revisions(
        self,
        engagement_id: str,
        *,
        strategy_id: str | None = None,
        objective_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM strategy_revisions WHERE engagement_id = ?"
        params: list[Any] = [engagement_id]
        if strategy_id:
            sql += " AND strategy_id = ?"
            params.append(strategy_id)
        if objective_id:
            sql += " AND objective_id = ?"
            params.append(objective_id)
        sql += " ORDER BY created_at ASC, revision_number ASC LIMIT ? OFFSET ?"
        params.extend([max(1, min(int(limit), 500)), max(0, int(offset))])
        parsed_rows: list[dict[str, Any]] = []
        for row in self._fetchall(sql, params):
            parsed = _parse_row(row, _REVISION_JSON)
            if parsed is not None:
                parsed["meaningful"] = bool(parsed.get("meaningful"))
                parsed_rows.append(parsed)
        return parsed_rows

    # ── Investigation metric events ──────────────────────────────────────

    def record_metric_event(
        self,
        engagement_id: str,
        metric: str,
        value: float = 1.0,
        *,
        tags: Mapping[str, Any] | None = None,
        now: Any = None,
    ) -> dict[str, Any]:
        if not engagement_id or not metric:
            raise RepositoryValidationError("engagement_id and metric are required")
        event_id = uuid.uuid4().hex
        now_iso = to_iso(now)
        self._execute(
            "INSERT INTO investigation_metric_events "
            "(id, engagement_id, metric, value, tags, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                event_id,
                engagement_id,
                metric,
                float(value),
                _dumps(dict(tags or {})),
                now_iso,
            ),
        )
        return {
            "id": event_id,
            "engagement_id": engagement_id,
            "metric": metric,
            "value": float(value),
            "tags": dict(tags or {}),
            "created_at": now_iso,
        }

    def list_metric_events(
        self,
        engagement_id: str,
        *,
        metric: str | None = None,
        limit: int = 1000,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM investigation_metric_events WHERE engagement_id = ?"
        params: list[Any] = [engagement_id]
        if metric:
            sql += " AND metric = ?"
            params.append(metric)
        sql += " ORDER BY created_at ASC, id ASC LIMIT ? OFFSET ?"
        params.extend([max(1, min(int(limit), 5000)), max(0, int(offset))])
        parsed: list[dict[str, Any]] = []
        for row in self._fetchall(sql, params):
            item = _parse_row(row, _METRIC_JSON)
            if item is not None:
                parsed.append(item)
        return parsed


__all__ = [
    "ClaimLostError",
    "InvestigationRepository",
    "InvestigationRepositoryError",
    "NotFoundError",
    "OptimisticConcurrencyError",
    "RepositoryValidationError",
    "SCHEMA_SQL",
    "TenantIsolationError",
    "add_seconds",
    "to_iso",
]
