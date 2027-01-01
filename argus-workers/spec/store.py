"""Durable SPEC storage with the same dual backend as the continuity journal.

* **PostgreSQL** when the process is attached to a database engagement. Rows
  live in ``spec_experiences`` (migration 055).
* **SQLite** in local mode, so a standalone run keeps its experience too. The
  schema is created on first open, mirroring ``agent/continuity_memory.py``.

The stored row is one record: identity and counters are columns (they are
queried), and the whole sanitized record is a JSON document. That keeps the
schema additive and lets the record evolve without a migration per field.

Concurrency:

* one logical submission is identified by ``submission_key`` and enforced by a
  unique index, so a replay is an update of the same row, never a duplicate;
* a variant insert is a plain insert of a *new* id, so it can never overwrite
  its parent;
* the SQLite backend serialises writes with one connection lock and immediate
  transactions, the Postgres backend relies on row uniqueness.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
from typing import Any

logger = logging.getLogger(__name__)

TABLE = "spec_experiences"

_SQLITE_SCHEMA = f"""
    CREATE TABLE IF NOT EXISTS {TABLE} (
        experience_id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL DEFAULT '',
        record_kind TEXT NOT NULL DEFAULT 'experience',
        category TEXT NOT NULL DEFAULT '',
        objective TEXT NOT NULL DEFAULT '',
        state TEXT NOT NULL DEFAULT 'observed',
        outcome TEXT NOT NULL DEFAULT 'attempted',
        source_engagement_id TEXT NOT NULL DEFAULT '',
        evidence_engagement_id TEXT NOT NULL DEFAULT '',
        procedure_digest TEXT NOT NULL DEFAULT '',
        environment_identity TEXT NOT NULL DEFAULT '',
        submission_key TEXT NOT NULL DEFAULT '',
        variant_of TEXT NOT NULL DEFAULT '',
        superseded_by TEXT NOT NULL DEFAULT '',
        independently_verified INTEGER NOT NULL DEFAULT 0,
        verified_environment_count INTEGER NOT NULL DEFAULT 0,
        success_count INTEGER NOT NULL DEFAULT 0,
        failure_count INTEGER NOT NULL DEFAULT 0,
        record TEXT NOT NULL DEFAULT '{{}}',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE UNIQUE INDEX IF NOT EXISTS idx_{TABLE}_submission
        ON {TABLE}(submission_key) WHERE submission_key <> '';
    CREATE INDEX IF NOT EXISTS idx_{TABLE}_objective
        ON {TABLE}(objective);
    CREATE INDEX IF NOT EXISTS idx_{TABLE}_kind_state
        ON {TABLE}(record_kind, state);
    CREATE INDEX IF NOT EXISTS idx_{TABLE}_digest
        ON {TABLE}(procedure_digest);
    CREATE INDEX IF NOT EXISTS idx_{TABLE}_org
        ON {TABLE}(org_id);
    CREATE INDEX IF NOT EXISTS idx_{TABLE}_org_source
        ON {TABLE}(org_id, source_engagement_id);
    CREATE INDEX IF NOT EXISTS idx_{TABLE}_org_evidence
        ON {TABLE}(org_id, evidence_engagement_id);
    CREATE INDEX IF NOT EXISTS idx_{TABLE}_org_created
        ON {TABLE}(org_id, created_at DESC, experience_id);
"""


def _ensure_sqlite_tenant_column(conn: sqlite3.Connection) -> None:
    """Add ``org_id`` to a pre-existing local table (idempotent).

    Local SQLite files created before tenant isolation have no ``org_id``. The
    column is added in place rather than recreating the table, so existing
    experience is preserved; rows keep an empty tenant until an engagement
    relationship can attribute them.
    """
    columns = {
        row[1] for row in conn.execute(f"PRAGMA table_info({TABLE})").fetchall()
    }
    if "org_id" not in columns:
        conn.execute(
            f"ALTER TABLE {TABLE} ADD COLUMN org_id TEXT NOT NULL DEFAULT ''"
        )
        conn.execute(f"CREATE INDEX IF NOT EXISTS idx_{TABLE}_org ON {TABLE}(org_id)")


_SQLITE_TENANT_TRIGGER = f"""
CREATE TRIGGER IF NOT EXISTS {TABLE}_tenant_guard_insert
BEFORE INSERT ON {TABLE}
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'SPEC experience names an engagement but has no owning tenant')
    WHERE COALESCE(NEW.org_id, '') = ''
      AND (COALESCE(NEW.source_engagement_id, '') <> ''
           OR COALESCE(NEW.evidence_engagement_id, '') <> '');
    SELECT RAISE(ABORT, 'SPEC source engagement is not owned by the row tenant')
    WHERE COALESCE(NEW.source_engagement_id, '') <> ''
      AND EXISTS (
          SELECT 1 FROM engagements
          WHERE CAST(id AS TEXT) = NEW.source_engagement_id
      )
      AND NOT EXISTS (
          SELECT 1 FROM engagements
          WHERE CAST(id AS TEXT) = NEW.source_engagement_id
            AND org_id = NEW.org_id
      );
    SELECT RAISE(ABORT, 'SPEC evidence engagement is not owned by the row tenant')
    WHERE COALESCE(NEW.evidence_engagement_id, '') <> ''
      AND EXISTS (
          SELECT 1 FROM engagements
          WHERE CAST(id AS TEXT) = NEW.evidence_engagement_id
      )
      AND NOT EXISTS (
          SELECT 1 FROM engagements
          WHERE CAST(id AS TEXT) = NEW.evidence_engagement_id
            AND org_id = NEW.org_id
      );
END;
"""


def _ensure_sqlite_tenant_triggers(conn: sqlite3.Connection) -> None:
    """Install the tenant guard when the engagements table is present.

    The discipline mirrors the PostgreSQL trigger: every engagement reference
    on an experience must be owned by the row's tenant, and a row that names
    an engagement without a tenant is refused. The trigger is skipped until the
    local engagement store exists, so a SPEC-only database (or a unit test that
    seeds records directly) is not forced to create an unrelated schema.
    """
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='engagements'"
    ).fetchone()
    if row is None:
        return
    conn.executescript(_SQLITE_TENANT_TRIGGER)


class SpecStoreUnavailable(RuntimeError):
    """The experience store cannot be read or written."""


def _local_db_path() -> str:
    explicit = os.getenv("ARGUS_SPEC_DB") or os.getenv("ARGUS_CONTINUITY_DB") or os.getenv(
        "ARGUS_LOCAL_DB"
    )
    if explicit:
        return explicit
    try:
        from utils.argus_paths import argus_data_dir

        directory = argus_data_dir() / "assessments"
        directory.mkdir(parents=True, exist_ok=True)
        return str(directory / "assessments.db")
    except OSError:
        return ":memory:"


def postgres_available() -> bool:
    """Whether this process should use the PostgreSQL backend."""
    from database.connection import local_mode_active

    if local_mode_active():
        return False
    return bool(os.getenv("DATABASE_URL"))


def _now() -> str:
    from datetime import UTC, datetime

    return datetime.now(UTC).isoformat()


class SpecStore:
    """Abstract experience store.

    Every read is tenant-scoped by construction: ``tenant_id`` is a required
    argument, so no caller can perform a global read by forgetting it. An empty
    tenant is not "all tenants" — the backends return nothing for it (fail
    closed). Writes carry the tenant on the record itself, which the learner
    resolves from the authoritative engagement before saving.
    """

    backend = "abstract"

    def save(self, record: Any) -> Any:
        raise NotImplementedError

    def get(self, tenant_id: str, experience_id: str) -> Any:
        raise NotImplementedError

    def find_by_submission(self, tenant_id: str, submission_key: str) -> Any:
        raise NotImplementedError

    def find_by_verification_result(
        self,
        tenant_id: str,
        verification_result_id: str,
        *,
        engagement_id: str = "",
    ) -> Any:
        """Find the verified row that cited a persisted verification result.

        Used to recognise pre-existing rows whose ``submission_key`` predates
        the verification-result identity and to backfill that key on touch.
        The lookup is scoped to the submitting engagement so one engagement's
        proof is never returned as another engagement's learned row.
        """
        raise NotImplementedError

    def query(
        self,
        tenant_id: str,
        *,
        category: str = "",
        objective: str = "",
        record_kind: str = "",
        states: tuple[str, ...] = (),
        procedure_digest: str = "",
        source_engagement_id: str = "",
        limit: int = 50,
        after_created_at: Any = None,
        after_experience_id: str = "",
        include_inconsistent: bool = False,
    ) -> list[Any]:
        raise NotImplementedError

    def query_page(
        self,
        tenant_id: str,
        *,
        category: str = "",
        objective: str = "",
        record_kind: str = "",
        states: tuple[str, ...] = (),
        procedure_digest: str = "",
        source_engagement_id: str = "",
        limit: int = 50,
        after_created_at: Any = None,
        after_experience_id: str = "",
        include_inconsistent: bool = False,
    ) -> tuple[list[Any], tuple[Any, str] | None]:
        """Return one keyset page and the cursor for the next page."""
        raise NotImplementedError

    def list_all(
        self, tenant_id: str, *, limit: int = 100, offset: int = 0
    ) -> list[Any]:
        raise NotImplementedError

    def known_tenants(self) -> set[str]:
        """Distinct tenants present in this store.

        Only used to let an operator command resolve an unambiguous tenant when
        they did not name an engagement. It returns identifiers, never records,
        and is not a read of any tenant's experience.
        """
        raise NotImplementedError

    def update(self, record: Any) -> Any:
        raise NotImplementedError

    def claim_submission(self, record: Any) -> tuple[Any, bool]:
        """Atomically claim ``record.submission_key``.

        Returns ``(stored_record, created)``. Exactly one concurrent caller for
        a given key creates the row; every other caller receives that row with
        ``created=False``. The decision is made by the database's unique index,
        not by a lookup the caller did earlier, so a race cannot produce two
        rows or an uncaught constraint error.
        """
        raise NotImplementedError

    def set_superseded_by_if_empty(
        self, tenant_id: str, parent_id: str, variant_id: str
    ) -> bool:
        """Set the forward lineage pointer only when it is still unset.

        Returns whether *this* caller won the write. A competing variant that
        lost must keep the winner's pointer: lineage is append-only knowledge,
        and a stale in-memory parent record must never clobber it.
        """
        raise NotImplementedError

    def bump_counters(
        self,
        tenant_id: str,
        experience_id: str,
        *,
        success: int = 0,
        failure: int = 0,
        add_environment: str = "",
        last_verified_at: str = "",
        applicability_delta: float = 0.0,
        state: str = "",
        failure_condition: str = "",
    ) -> Any:
        """Atomically update an experience's aggregate counters.

        A read-modify-write in the caller loses updates when two workers update
        the same parent, so the increments are applied in one UPDATE. Returns
        the updated record, or None when it does not exist for this tenant.
        """
        raise NotImplementedError

    def close(self) -> None:  # pragma: no cover - only the SQLite backend holds a handle
        return None


def _row_values(record: Any) -> tuple:
    from spec.models import RECORD_KIND_EXPERIENCE

    return (
        record.experience_id,
        record.tenant_id,
        record.record_kind or RECORD_KIND_EXPERIENCE,
        record.category,
        record.objective,
        record.state,
        record.outcome,
        record.source_engagement_id,
        record.evidence_engagement_id,
        record.procedure_digest(),
        record.environment_identity(),
        record.submission_key,
        record.variant_of,
        record.superseded_by,
        # A real bool, not 1/0: SQLite stores it as an integer, PostgreSQL
        # rejects an integer for a BOOLEAN column.
        bool(record.independently_verified),
        int(record.verified_environment_count),
        int(record.success_count),
        int(record.failure_count),
        json.dumps(record.to_dict(), sort_keys=True),
        record.created_at or _now(),
        _now(),
    )


def _apply_counter_changes(
    record: Any,
    *,
    success: int = 0,
    failure: int = 0,
    add_environment: str = "",
    last_verified_at: str = "",
    applicability_delta: float = 0.0,
    state: str = "",
    failure_condition: str = "",
) -> Any:
    """Mirror an atomic counter UPDATE onto the in-memory record document.

    The SQL statement is the authority for the counters; this only keeps the
    JSON document consistent with it inside the same transaction.
    """
    record.success_count = int(record.success_count) + int(success)
    record.failure_count = int(record.failure_count) + int(failure)
    if add_environment:
        environments = list(record.verified_environments)
        if add_environment not in environments:
            environments.append(add_environment)
        record.verified_environments = environments
        record.verified_environment_count = len(environments)
    if last_verified_at:
        record.reusability.last_verified_at = last_verified_at
    if applicability_delta:
        record.reusability.applicability_confidence = max(
            0.1,
            min(0.99, float(record.reusability.applicability_confidence) + applicability_delta),
        )
    if state:
        record.state = state
    if failure_condition:
        record.reusability.known_failure_conditions = list(
            dict.fromkeys([*record.reusability.known_failure_conditions, failure_condition])
        )[:10]
    return record


_COLUMNS = (
    "experience_id, org_id, record_kind, category, objective, state, outcome, "
    "source_engagement_id, evidence_engagement_id, procedure_digest, "
    "environment_identity, submission_key, variant_of, superseded_by, "
    "independently_verified, verified_environment_count, success_count, "
    "failure_count, record, created_at, updated_at"
)

#: Position (1-based) of the JSON document in ``_COLUMNS``, the one parameter
#: the Postgres backend casts to jsonb.
_RECORD_POSITION = _COLUMNS.split(",").index(" record") + 1


def _record_from_row(row: Any) -> Any:
    from spec.models import ExperienceRecord

    payload = row[1]
    if isinstance(payload, str):
        payload = json.loads(payload)
    record = ExperienceRecord.from_dict(payload or {})
    # The columns are authoritative for identity and counters: a record body
    # written by an older version must not be able to claim a different id.
    record.experience_id = str(row[0]) or record.experience_id
    return record


class _SQLiteSpecStore(SpecStore):
    backend = "sqlite"

    def __init__(self, db_path: str | None = None) -> None:
        self.db_path = db_path or _local_db_path()
        self._lock = threading.Lock()
        self._trigger_checked = False
        try:
            self._conn = sqlite3.connect(
                self.db_path, check_same_thread=False, isolation_level=None
            )
            self._conn.row_factory = sqlite3.Row
            self._conn.executescript(_SQLITE_SCHEMA)
            _ensure_sqlite_tenant_column(self._conn)
            _ensure_sqlite_tenant_triggers(self._conn)
        except sqlite3.Error as exc:
            raise SpecStoreUnavailable(
                f"could not open the SPEC store at {self.db_path}: {exc}"
            ) from exc

    def _execute(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            try:
                return self._conn.execute(sql, params).fetchall()
            except sqlite3.Error as exc:
                raise SpecStoreUnavailable(
                    f"could not access the SPEC store at {self.db_path}: {exc}"
                ) from exc

    def save(self, record: Any) -> Any:
        values = _row_values(record)
        placeholders = ", ".join("?" for _ in values)
        with self._lock:
            try:
                # executescript commits any open transaction, so install the
                # guard before BEGIN, never inside one.
                _ensure_sqlite_tenant_triggers(self._conn)
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    f"INSERT INTO {TABLE} ({_COLUMNS}) VALUES ({placeholders}) "
                    "ON CONFLICT(experience_id) DO UPDATE SET "
                    "record=excluded.record, updated_at=excluded.updated_at, "
                    "state=excluded.state, outcome=excluded.outcome, "
                    "source_engagement_id=excluded.source_engagement_id, "
                    "evidence_engagement_id=excluded.evidence_engagement_id, "
                    "submission_key=excluded.submission_key, "
                    "independently_verified=excluded.independently_verified, "
                    "verified_environment_count=excluded.verified_environment_count, "
                    "success_count=excluded.success_count, "
                    "failure_count=excluded.failure_count, "
                    "superseded_by=excluded.superseded_by",
                    values,
                )
                self._conn.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                # A *submission key* collision is a concurrent duplicate of
                # the same logical experience: return the stored one. A tenant
                # guard violation is a real refusal and must not be reported as
                # (or swallowed as) an idempotent duplicate.
                if "UNIQUE" not in str(exc).upper():
                    raise SpecStoreUnavailable(
                        f"the SPEC store refused this record: {exc}"
                    ) from exc
                existing = self.find_by_submission(
                    record.tenant_id, record.submission_key
                )
                if existing is not None:
                    return existing
                raise SpecStoreUnavailable(
                    f"the SPEC store rejected a duplicate submission for "
                    f"{record.submission_key!r}"
                )
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise SpecStoreUnavailable(
                    f"could not write the SPEC store at {self.db_path}: {exc}"
                ) from exc
        return record

    def update(self, record: Any) -> Any:
        return self.save(record)

    def claim_submission(self, record: Any) -> tuple[Any, bool]:
        values = _row_values(record)
        placeholders = ", ".join("?" for _ in values)
        with self._lock:
            try:
                _ensure_sqlite_tenant_triggers(self._conn)
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    f"INSERT INTO {TABLE} ({_COLUMNS}) VALUES ({placeholders}) "
                    "ON CONFLICT DO NOTHING",
                    values,
                )
                self._conn.execute("COMMIT")
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise SpecStoreUnavailable(
                    f"could not claim a submission in {self.db_path}: {exc}"
                ) from exc
        stored = (
            self.find_by_submission(record.tenant_id, record.submission_key)
            if record.submission_key
            else self.get(record.tenant_id, record.experience_id)
        )
        created = stored is not None and stored.experience_id == record.experience_id
        return (stored or record), created

    def set_superseded_by_if_empty(
        self, tenant_id: str, parent_id: str, variant_id: str
    ) -> bool:
        if not tenant_id or not parent_id or not variant_id:
            return False
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                rows = self._conn.execute(
                    f"SELECT experience_id, record FROM {TABLE} "
                    "WHERE org_id = ? AND experience_id = ?",
                    (tenant_id, parent_id),
                ).fetchall()
                if not rows:
                    self._conn.execute("ROLLBACK")
                    return False
                record = _record_from_row(rows[0])
                if record.superseded_by:
                    # Another variant already won; do not overwrite lineage.
                    self._conn.execute("ROLLBACK")
                    return False
                record.superseded_by = variant_id
                self._conn.execute(
                    f"UPDATE {TABLE} SET superseded_by = ?, record = ?, "
                    "updated_at = ? WHERE org_id = ? AND experience_id = ?",
                    (
                        variant_id,
                        json.dumps(record.to_dict(), sort_keys=True),
                        _now(),
                        tenant_id,
                        parent_id,
                    ),
                )
                self._conn.execute("COMMIT")
                return True
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise SpecStoreUnavailable(
                    f"could not update lineage in {self.db_path}: {exc}"
                ) from exc

    def bump_counters(
        self,
        tenant_id: str,
        experience_id: str,
        *,
        success: int = 0,
        failure: int = 0,
        add_environment: str = "",
        last_verified_at: str = "",
        applicability_delta: float = 0.0,
        state: str = "",
        failure_condition: str = "",
    ) -> Any:
        if not tenant_id:
            return None
        # The increments and the document rewrite happen inside one immediate
        # transaction: no other writer can interleave a read-modify-write, so
        # no increment is lost.
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                rows = self._conn.execute(
                    f"SELECT experience_id, record FROM {TABLE} "
                    "WHERE org_id = ? AND experience_id = ?",
                    (tenant_id, experience_id),
                ).fetchall()
                if not rows:
                    self._conn.execute("ROLLBACK")
                    return None
                record = _record_from_row(rows[0])
                # The append happens on the locked row, never on the caller's
                # possibly-stale copy.
                environments = list(record.verified_environments)
                if add_environment and add_environment not in environments:
                    environments.append(add_environment)
                if add_environment:
                    self._conn.execute(
                        f"UPDATE {TABLE} SET "
                        "success_count = success_count + ?, "
                        "verified_environment_count = ?, updated_at = ? "
                        "WHERE org_id = ? AND experience_id = ?",
                        (
                            success,
                            len(environments),
                            _now(),
                            tenant_id,
                            experience_id,
                        ),
                    )
                else:
                    self._conn.execute(
                        f"UPDATE {TABLE} SET "
                        "success_count = success_count + ?, "
                        "failure_count = failure_count + ?, updated_at = ? "
                        "WHERE org_id = ? AND experience_id = ?",
                        (success, failure, _now(), tenant_id, experience_id),
                    )
                updated = _apply_counter_changes(
                    record,
                    success=success,
                    failure=failure,
                    add_environment=add_environment,
                    last_verified_at=last_verified_at,
                    applicability_delta=applicability_delta,
                    state=state,
                    failure_condition=failure_condition,
                )
                self._conn.execute(
                    f"UPDATE {TABLE} SET record = ?, updated_at = ? "
                    "WHERE org_id = ? AND experience_id = ?",
                    (
                        json.dumps(updated.to_dict(), sort_keys=True),
                        _now(),
                        tenant_id,
                        experience_id,
                    ),
                )
                self._conn.execute("COMMIT")
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise SpecStoreUnavailable(
                    f"could not update counters in {self.db_path}: {exc}"
                ) from exc
        return updated

    def get(self, tenant_id: str, experience_id: str) -> Any:
        if not tenant_id:
            return None
        rows = self._execute(
            f"SELECT experience_id, record FROM {TABLE} "
            "WHERE org_id = ? AND experience_id = ?",
            (tenant_id, experience_id),
        )
        return _record_from_row(rows[0]) if rows else None

    def find_by_submission(self, tenant_id: str, submission_key: str) -> Any:
        if not submission_key or not tenant_id:
            return None
        rows = self._execute(
            f"SELECT experience_id, record FROM {TABLE} "
            "WHERE org_id = ? AND submission_key = ?",
            (tenant_id, submission_key),
        )
        return _record_from_row(rows[0]) if rows else None

    def find_by_verification_result(
        self,
        tenant_id: str,
        verification_result_id: str,
        *,
        engagement_id: str = "",
    ) -> Any:
        engagement_id = str(engagement_id or "").strip()
        if not verification_result_id or not tenant_id or not engagement_id:
            return None
        rows = self._execute(
            f"SELECT experience_id, record FROM {TABLE} "
            "WHERE org_id = ? AND json_extract(record, '$.verification_result_id') = ? "
            "AND json_extract(record, '$.source_engagement_id') = ? "
            "AND COALESCE(json_extract(record, '$.evidence_engagement_id'), '') IN ('', ?) "
            "LIMIT 1",
            (tenant_id, verification_result_id, engagement_id, engagement_id),
        )
        return _record_from_row(rows[0]) if rows else None

    def query(
        self,
        tenant_id: str,
        *,
        category: str = "",
        objective: str = "",
        record_kind: str = "",
        states: tuple[str, ...] = (),
        procedure_digest: str = "",
        source_engagement_id: str = "",
        limit: int = 50,
        after_created_at: Any = None,
        after_experience_id: str = "",
        include_inconsistent: bool = False,
    ) -> list[Any]:
        records, _cursor = self.query_page(
            tenant_id,
            category=category,
            objective=objective,
            record_kind=record_kind,
            states=states,
            procedure_digest=procedure_digest,
            source_engagement_id=source_engagement_id,
            limit=limit,
            after_created_at=after_created_at,
            after_experience_id=after_experience_id,
            include_inconsistent=include_inconsistent,
        )
        return records

    def query_page(
        self,
        tenant_id: str,
        *,
        category: str = "",
        objective: str = "",
        record_kind: str = "",
        states: tuple[str, ...] = (),
        procedure_digest: str = "",
        source_engagement_id: str = "",
        limit: int = 50,
        after_created_at: Any = None,
        after_experience_id: str = "",
        include_inconsistent: bool = False,
    ) -> tuple[list[Any], tuple[Any, str] | None]:
        if not tenant_id:
            return [], None
        clauses: list[str] = ["org_id = ?"]
        params: list[Any] = [tenant_id]
        if category:
            clauses.append("category = ?")
            params.append(category)
        if objective:
            clauses.append("objective = ?")
            params.append(objective)
        if record_kind:
            clauses.append("record_kind = ?")
            params.append(record_kind)
        if states:
            clauses.append(f"state IN ({', '.join('?' for _ in states)})")
            params.extend(states)
        if procedure_digest:
            clauses.append("procedure_digest = ?")
            params.append(procedure_digest)
        if source_engagement_id:
            # Exact source engagement boundary. SPEC experiences and intents
            # belong to the engagement that learned them; cross-engagement
            # reuse belongs to Incremental Intelligence. The evidence
            # engagement must be empty (legacy rows) or equal the source
            # engagement, so a mismatched row never consumes a query slot.
            # Read provenance from the JSON document, the same values that
            # ExperienceRecord.has_consistent_provenance() checks. Projected
            # columns can be stale on rows written by older releases.
            clauses.append(
                "TRIM(COALESCE(json_extract(record, '$.source_engagement_id'), '')) = ?"
            )
            params.append(source_engagement_id)
            if not include_inconsistent:
                clauses.append(
                    "TRIM(COALESCE(json_extract(record, '$.evidence_engagement_id'), '')) "
                    "IN ('', ?)"
                )
                params.append(source_engagement_id)
        if after_created_at is not None and after_experience_id:
            clauses.append(
                "(created_at < ? OR (created_at = ? AND experience_id > ?))"
            )
            params.extend([
                after_created_at,
                after_created_at,
                after_experience_id,
            ])
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, int(limit)))
        rows = self._execute(
            f"SELECT experience_id, record, created_at FROM {TABLE}{where} "
            "ORDER BY created_at DESC, experience_id ASC LIMIT ?",
            tuple(params),
        )
        records: list[Any] = []
        cursor: tuple[Any, str] | None = None
        for row in rows:
            records.append(_record_from_row(row))
            cursor = (row[2], str(row[0]))
        return records, cursor

    def list_all(
        self, tenant_id: str, *, limit: int = 100, offset: int = 0
    ) -> list[Any]:
        if not tenant_id:
            return []
        rows = self._execute(
            f"SELECT experience_id, record FROM {TABLE} WHERE org_id = ? "
            "ORDER BY updated_at DESC LIMIT ? OFFSET ?",
            (tenant_id, max(1, int(limit)), max(0, int(offset))),
        )
        return [_record_from_row(row) for row in rows]

    def known_tenants(self) -> set[str]:
        rows = self._execute(
            f"SELECT DISTINCT org_id FROM {TABLE} WHERE org_id <> ''"
        )
        return {str(row[0]) for row in rows}

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class _PostgresSpecStore(SpecStore):
    backend = "postgres"

    def _cursor(self):
        from database.connection import db_cursor

        return db_cursor()

    def save(self, record: Any) -> Any:
        values = list(_row_values(record))
        columns = [column.strip() for column in _COLUMNS.split(",")]
        # variant_of and superseded_by are nullable UUID columns: an unset
        # lineage is NULL, not an empty string (which PostgreSQL would reject).
        for name in ("variant_of", "superseded_by"):
            index = columns.index(name)
            if not values[index]:
                values[index] = None
        # Positional columns: the JSON document is passed as a string and cast.
        placeholders = []
        for index, _ in enumerate(values, start=1):
            placeholders.append(
                "%s::jsonb" if index == _RECORD_POSITION else "%s"
            )
        with self._cursor() as cursor:
            cursor.execute(
                f"INSERT INTO {TABLE} ({_COLUMNS}) VALUES ({', '.join(placeholders)}) "
                "ON CONFLICT (experience_id) DO UPDATE SET "
                "record=EXCLUDED.record, updated_at=EXCLUDED.updated_at, "
                "state=EXCLUDED.state, outcome=EXCLUDED.outcome, "
                "source_engagement_id=EXCLUDED.source_engagement_id, "
                "evidence_engagement_id=EXCLUDED.evidence_engagement_id, "
                "submission_key=EXCLUDED.submission_key, "
                "independently_verified=EXCLUDED.independently_verified, "
                "verified_environment_count=EXCLUDED.verified_environment_count, "
                "success_count=EXCLUDED.success_count, "
                "failure_count=EXCLUDED.failure_count, "
                "superseded_by=EXCLUDED.superseded_by",
                tuple(values),
            )
        return record

    def update(self, record: Any) -> Any:
        return self.save(record)

    def claim_submission(self, record: Any) -> tuple[Any, bool]:
        values = list(_row_values(record))
        columns = [column.strip() for column in _COLUMNS.split(",")]
        for name in ("variant_of", "superseded_by"):
            index = columns.index(name)
            if not values[index]:
                values[index] = None
        placeholders = [
            "%s::jsonb" if index == _RECORD_POSITION else "%s"
            for index in range(1, len(values) + 1)
        ]
        # The unique partial index on submission_key decides the winner. The
        # returning clause is empty for a loser, which is then handed the row
        # the winner wrote -- one statement, no lookup-then-insert race.
        with self._cursor() as cursor:
            cursor.execute(
                f"INSERT INTO {TABLE} ({_COLUMNS}) VALUES ({', '.join(placeholders)}) "
                "ON CONFLICT (submission_key) WHERE submission_key <> '' DO NOTHING "
                "RETURNING experience_id",
                tuple(values),
            )
            inserted = cursor.fetchone()
        if inserted is not None:
            return record, True
        stored = self.find_by_submission(record.tenant_id, record.submission_key)
        return (stored or record), False

    def set_superseded_by_if_empty(
        self, tenant_id: str, parent_id: str, variant_id: str
    ) -> bool:
        if not tenant_id or not parent_id or not variant_id:
            return False
        # Lock the parent row, then write both representations in the same
        # transaction. The conditional check runs against the locked row, so a
        # competing variant serializes behind us and then observes our pointer.
        with self._cursor() as cursor:
            cursor.execute(
                f"SELECT experience_id, record, superseded_by FROM {TABLE} "
                "WHERE org_id = %s AND experience_id = %s FOR UPDATE",
                (tenant_id, parent_id),
            )
            row = cursor.fetchone()
            if row is None:
                return False
            existing = row[2] if len(row) > 2 else None
            if existing:
                return False
            record = _record_from_row(row)
            record.superseded_by = variant_id
            cursor.execute(
                f"UPDATE {TABLE} SET superseded_by = %s, record = %s::jsonb, "
                "updated_at = NOW() WHERE org_id = %s AND experience_id = %s",
                (
                    variant_id,
                    json.dumps(record.to_dict(), sort_keys=True),
                    tenant_id,
                    parent_id,
                ),
            )
        return True

    def bump_counters(
        self,
        tenant_id: str,
        experience_id: str,
        *,
        success: int = 0,
        failure: int = 0,
        add_environment: str = "",
        last_verified_at: str = "",
        applicability_delta: float = 0.0,
        state: str = "",
        failure_condition: str = "",
    ) -> Any:
        if not tenant_id:
            return None
        # Lock the row, apply the increments in SQL, then rewrite the document
        # from the locked row: concurrent workers serialize instead of lost
        # updating.
        with self._cursor() as cursor:
            cursor.execute(
                f"SELECT experience_id, record FROM {TABLE} "
                "WHERE org_id = %s AND experience_id = %s FOR UPDATE",
                (tenant_id, experience_id),
            )
            row = cursor.fetchone()
            if row is None:
                return None
            record = _record_from_row(row)
            environments = list(record.verified_environments)
            if add_environment and add_environment not in environments:
                environments.append(add_environment)
            if add_environment:
                cursor.execute(
                    f"UPDATE {TABLE} SET success_count = success_count + %s, "
                    "verified_environment_count = %s, updated_at = NOW() "
                    "WHERE org_id = %s AND experience_id = %s",
                    (success, len(environments), tenant_id, experience_id),
                )
            else:
                cursor.execute(
                    f"UPDATE {TABLE} SET success_count = success_count + %s, "
                    "failure_count = failure_count + %s, updated_at = NOW() "
                    "WHERE org_id = %s AND experience_id = %s",
                    (success, failure, tenant_id, experience_id),
                )
            updated = _apply_counter_changes(
                record,
                success=success,
                failure=failure,
                add_environment=add_environment,
                last_verified_at=last_verified_at,
                applicability_delta=applicability_delta,
                state=state,
                failure_condition=failure_condition,
            )
            cursor.execute(
                f"UPDATE {TABLE} SET record = %s::jsonb, updated_at = NOW() "
                "WHERE org_id = %s AND experience_id = %s",
                (json.dumps(updated.to_dict(), sort_keys=True), tenant_id, experience_id),
            )
        return updated

    def get(self, tenant_id: str, experience_id: str) -> Any:
        if not tenant_id:
            return None
        with self._cursor() as cursor:
            cursor.execute(
                f"SELECT experience_id, record FROM {TABLE} "
                "WHERE org_id = %s AND experience_id = %s",
                (tenant_id, experience_id),
            )
            row = cursor.fetchone()
        return _record_from_row(row) if row else None

    def find_by_submission(self, tenant_id: str, submission_key: str) -> Any:
        if not submission_key or not tenant_id:
            return None
        with self._cursor() as cursor:
            cursor.execute(
                f"SELECT experience_id, record FROM {TABLE} "
                "WHERE org_id = %s AND submission_key = %s",
                (tenant_id, submission_key),
            )
            row = cursor.fetchone()
        return _record_from_row(row) if row else None

    def find_by_verification_result(
        self,
        tenant_id: str,
        verification_result_id: str,
        *,
        engagement_id: str = "",
    ) -> Any:
        engagement_id = str(engagement_id or "").strip()
        if not verification_result_id or not tenant_id or not engagement_id:
            return None
        with self._cursor() as cursor:
            cursor.execute(
                f"SELECT experience_id, record FROM {TABLE} "
                "WHERE org_id = %s AND record->>'verification_result_id' = %s "
                "AND record->>'source_engagement_id' = %s "
                "AND COALESCE(record->>'evidence_engagement_id', '') IN ('', %s) "
                "LIMIT 1",
                (tenant_id, verification_result_id, engagement_id, engagement_id),
            )
            row = cursor.fetchone()
        return _record_from_row(row) if row else None

    def query(
        self,
        tenant_id: str,
        *,
        category: str = "",
        objective: str = "",
        record_kind: str = "",
        states: tuple[str, ...] = (),
        procedure_digest: str = "",
        source_engagement_id: str = "",
        limit: int = 50,
        after_created_at: Any = None,
        after_experience_id: str = "",
        include_inconsistent: bool = False,
    ) -> list[Any]:
        records, _cursor = self.query_page(
            tenant_id,
            category=category,
            objective=objective,
            record_kind=record_kind,
            states=states,
            procedure_digest=procedure_digest,
            source_engagement_id=source_engagement_id,
            limit=limit,
            after_created_at=after_created_at,
            after_experience_id=after_experience_id,
            include_inconsistent=include_inconsistent,
        )
        return records

    def query_page(
        self,
        tenant_id: str,
        *,
        category: str = "",
        objective: str = "",
        record_kind: str = "",
        states: tuple[str, ...] = (),
        procedure_digest: str = "",
        source_engagement_id: str = "",
        limit: int = 50,
        after_created_at: Any = None,
        after_experience_id: str = "",
        include_inconsistent: bool = False,
    ) -> tuple[list[Any], tuple[Any, str] | None]:
        if not tenant_id:
            return [], None
        clauses: list[str] = ["org_id = %s"]
        params: list[Any] = [tenant_id]
        if category:
            clauses.append("category = %s")
            params.append(category)
        if objective:
            clauses.append("objective = %s")
            params.append(objective)
        if record_kind:
            clauses.append("record_kind = %s")
            params.append(record_kind)
        if states:
            clauses.append(f"state IN ({', '.join('%s' for _ in states)})")
            params.extend(states)
        if procedure_digest:
            clauses.append("procedure_digest = %s")
            params.append(procedure_digest)
        if source_engagement_id:
            # Exact source engagement boundary. SPEC experiences and intents
            # belong to the engagement that learned them; cross-engagement
            # reuse belongs to Incremental Intelligence. The evidence
            # engagement must be empty (legacy rows) or equal the source
            # engagement, so a mismatched row never consumes a query slot.
            # Read provenance from the JSON document, the same values that
            # ExperienceRecord.has_consistent_provenance() checks. Projected
            # columns can be stale on rows written by older releases.
            clauses.append(
                "BTRIM(COALESCE(record->>'source_engagement_id', '')) = %s"
            )
            params.append(source_engagement_id)
            if not include_inconsistent:
                clauses.append(
                    "BTRIM(COALESCE(record->>'evidence_engagement_id', '')) "
                    "IN ('', %s)"
                )
                params.append(source_engagement_id)
        if after_created_at is not None and after_experience_id:
            clauses.append(
                "(created_at < %s OR (created_at = %s AND experience_id > %s))"
            )
            params.extend([
                after_created_at,
                after_created_at,
                after_experience_id,
            ])
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, int(limit)))
        with self._cursor() as cursor:
            cursor.execute(
                f"SELECT experience_id, record, created_at FROM {TABLE}{where} "
                "ORDER BY created_at DESC, experience_id ASC LIMIT %s",
                tuple(params),
            )
            rows = cursor.fetchall()
        records: list[Any] = []
        next_cursor: tuple[Any, str] | None = None
        for row in rows:
            records.append(_record_from_row(row))
            next_cursor = (row[2], str(row[0]))
        return records, next_cursor

    def list_all(
        self, tenant_id: str, *, limit: int = 100, offset: int = 0
    ) -> list[Any]:
        if not tenant_id:
            return []
        with self._cursor() as cursor:
            cursor.execute(
                f"SELECT experience_id, record FROM {TABLE} WHERE org_id = %s "
                "ORDER BY updated_at DESC LIMIT %s OFFSET %s",
                (tenant_id, max(1, int(limit)), max(0, int(offset))),
            )
            rows = cursor.fetchall()
        return [_record_from_row(row) for row in rows]

    def known_tenants(self) -> set[str]:
        with self._cursor() as cursor:
            cursor.execute(
                f"SELECT DISTINCT org_id FROM {TABLE} WHERE org_id IS NOT NULL"
            )
            return {str(row[0]) for row in cursor.fetchall() if row[0]}


def is_postgres_tenant(tenant_id: str) -> bool:
    """Whether *tenant_id* can be stored in the PostgreSQL catalogue.

    ``spec_experiences.org_id`` is a UUID column. A local SQLite engagement
    carries the placeholder tenant ``local`` (or any other non-UUID value),
    which PostgreSQL rejects as an invalid UUID literal. Such a tenant's
    experiences live in the local SQLite catalogue, so reads and writes for it
    must be routed there rather than querying the UUID column.
    """
    import uuid

    try:
        uuid.UUID(str(tenant_id))
    except (ValueError, TypeError, AttributeError):
        return False
    return True


class TenantRoutingSpecStore(SpecStore):
    """Route each tenant to the backend that can hold its records.

    The process-wide backend is chosen for the attached PostgreSQL database,
    but a local (SQLite) engagement whose tenant is the non-UUID placeholder
    ``local`` still has its experiences in the local SQLite catalogue. Without
    routing, recall for that engagement tried to compare a UUID column against
    ``local`` and failed with ``invalid input syntax for type uuid``.

    A UUID tenant goes to the primary (PostgreSQL) store; a non-UUID tenant
    goes to the local SQLite store. Every read/write method is tenant-scoped,
    so the tenant itself decides the backend.
    """

    backend = "postgres"

    def __init__(self, primary: SpecStore, local: SpecStore | None = None) -> None:
        self._primary = primary
        self._local = local if local is not None else get_local_spec_store()

    def _for(self, tenant_id: str) -> SpecStore:
        return self._primary if is_postgres_tenant(tenant_id) else self._local

    def save(self, record: Any) -> Any:
        return self._for(record.tenant_id).save(record)

    def get(self, tenant_id: str, experience_id: str) -> Any:
        return self._for(tenant_id).get(tenant_id, experience_id)

    def find_by_submission(self, tenant_id: str, submission_key: str) -> Any:
        return self._for(tenant_id).find_by_submission(tenant_id, submission_key)

    def find_by_verification_result(
        self,
        tenant_id: str,
        verification_result_id: str,
        *,
        engagement_id: str = "",
    ) -> Any:
        return self._for(tenant_id).find_by_verification_result(
            tenant_id, verification_result_id, engagement_id=engagement_id
        )

    def query(self, tenant_id: str, **kwargs: Any) -> list[Any]:
        return self._for(tenant_id).query(tenant_id, **kwargs)

    def query_page(self, tenant_id: str, **kwargs: Any) -> tuple[list[Any], Any]:
        return self._for(tenant_id).query_page(tenant_id, **kwargs)

    def list_all(self, tenant_id: str, **kwargs: Any) -> list[Any]:
        return self._for(tenant_id).list_all(tenant_id, **kwargs)

    def known_tenants(self) -> set[str]:
        return set(self._primary.known_tenants()) | set(self._local.known_tenants())

    def update(self, record: Any) -> Any:
        return self._for(record.tenant_id).update(record)

    def claim_submission(self, record: Any) -> tuple[Any, bool]:
        return self._for(record.tenant_id).claim_submission(record)

    def set_superseded_by_if_empty(
        self, tenant_id: str, parent_id: str, variant_id: str
    ) -> bool:
        return self._for(tenant_id).set_superseded_by_if_empty(
            tenant_id, parent_id, variant_id
        )

    def bump_counters(
        self, tenant_id: str, experience_id: str, **kwargs: Any
    ) -> Any:
        return self._for(tenant_id).bump_counters(
            tenant_id, experience_id, **kwargs
        )

    def backend_for(self, tenant_id: str) -> str:
        """The backend that will actually serve *tenant_id* (for reporting)."""
        return getattr(self._for(tenant_id), "backend", self.backend)

    def close(self) -> None:
        # The primary is a shared process-wide singleton; only the local
        # store is owned here and closed on shutdown.
        try:
            self._local.close()
        except Exception:  # pragma: no cover - best-effort cleanup
            pass


_store: SpecStore | None = None
_local_store: SpecStore | None = None
# Re-entrant: get_spec_store() constructs the routing store while holding the
# lock, and that constructor lazily builds the local SQLite store.
_store_lock = threading.RLock()


def get_local_spec_store(db_path: str | None = None) -> SpecStore:
    """Return the process-wide SQLite store for local (non-UUID) tenants."""
    if db_path is not None:
        return _SQLiteSpecStore(db_path)
    global _local_store
    with _store_lock:
        if _local_store is None:
            _local_store = _SQLiteSpecStore()
        return _local_store


def get_spec_store(
    db_path: str | None = None, *, force_backend: str | None = None
) -> SpecStore:
    """Return the process-wide store, choosing this process's backend.

    An explicit ``db_path`` asks for that SQLite catalogue, even when a
    PostgreSQL database is configured process-wide; the two are distinct
    stores.
    """
    if force_backend is not None:
        backend = force_backend
    elif db_path is not None:
        backend = "sqlite"
    else:
        backend = "postgres" if postgres_available() else "sqlite"
    if db_path is not None or force_backend is not None:
        if backend == "postgres":
            return _PostgresSpecStore()
        return _SQLiteSpecStore(db_path)
    global _store
    with _store_lock:
        if _store is None:
            if backend == "postgres":
                _store = TenantRoutingSpecStore(_PostgresSpecStore())
            else:
                _store = _SQLiteSpecStore()
        return _store


def reset_spec_store() -> None:
    """Drop the process-wide store (tests, or switching backend)."""
    global _store, _local_store
    with _store_lock:
        if _store is not None and _store.backend == "sqlite":
            try:
                _store.close()
            except Exception:  # pragma: no cover - best-effort cleanup
                pass
        _store = None
        if _local_store is not None:
            try:
                _local_store.close()
            except Exception:  # pragma: no cover - best-effort cleanup
                pass
        _local_store = None
