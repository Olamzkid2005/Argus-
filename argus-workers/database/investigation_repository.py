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
}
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
    path = Path.home() / ".argus" / "investigation.db"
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
