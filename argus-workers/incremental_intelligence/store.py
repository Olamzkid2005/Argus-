"""Durable append-only store for Incremental Intelligence (SQLite + Postgres).

The same dual-backend model as SPEC and the continuity journal:

* PostgreSQL in a database-attached process (migration ``059``), using
  ``incremental_intelligence`` for the current head and
  ``incremental_intelligence_versions`` for the append-only version history;
* SQLite in local mode, creating the same schema on first open.

Every read requires an explicit tenant (``org_id``); an empty tenant is never a
global read. Every mutation is tenant-scoped. Version rows are protected from
UPDATE/DELETE by triggers in both backends, and the head table can only move
forward one version at a time. Concurrent writers serialize on the head row.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
from typing import Any

from incremental_intelligence.models import (
    IntelligenceRecord,
    utc_now_iso,
)

logger = logging.getLogger(__name__)

HEAD_TABLE = "incremental_intelligence"
VERSIONS_TABLE = "incremental_intelligence_versions"
LINKS_TABLE = "incremental_intelligence_links"
USAGE_TABLE = "incremental_intelligence_usage"

_SQLITE_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS {HEAD_TABLE} (
    intelligence_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    intelligence_key TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    kind TEXT NOT NULL DEFAULT 'verified_angle',
    state TEXT NOT NULL DEFAULT 'current',
    verification_status TEXT NOT NULL DEFAULT 'verified',
    source_engagement_id TEXT NOT NULL DEFAULT '',
    source_experience_id TEXT NOT NULL DEFAULT '',
    record TEXT NOT NULL DEFAULT '{{}}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (org_id, intelligence_key)
);
CREATE INDEX IF NOT EXISTS idx_incremental_intelligence_org_state
    ON {HEAD_TABLE}(org_id, state);
CREATE INDEX IF NOT EXISTS idx_incremental_intelligence_org_kind
    ON {HEAD_TABLE}(org_id, kind, state);
CREATE INDEX IF NOT EXISTS idx_incremental_intelligence_source
    ON {HEAD_TABLE}(org_id, source_engagement_id);
CREATE INDEX IF NOT EXISTS idx_incremental_intelligence_org_created
    ON {HEAD_TABLE}(org_id, created_at DESC, intelligence_id);

CREATE TABLE IF NOT EXISTS {VERSIONS_TABLE} (
    org_id TEXT NOT NULL,
    intelligence_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    intelligence_key TEXT NOT NULL,
    kind TEXT NOT NULL,
    state TEXT NOT NULL,
    verification_status TEXT NOT NULL,
    source_engagement_id TEXT NOT NULL DEFAULT '',
    source_experience_id TEXT NOT NULL DEFAULT '',
    record TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (org_id, intelligence_id, version)
);
CREATE INDEX IF NOT EXISTS idx_incremental_intelligence_versions_key
    ON {VERSIONS_TABLE}(org_id, intelligence_key, version);

CREATE TABLE IF NOT EXISTS {LINKS_TABLE} (
    org_id TEXT NOT NULL,
    from_intelligence_id TEXT NOT NULL,
    to_intelligence_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    PRIMARY KEY (org_id, from_intelligence_id, to_intelligence_id, relation)
);
CREATE INDEX IF NOT EXISTS idx_incremental_intelligence_links_to
    ON {LINKS_TABLE}(org_id, to_intelligence_id);

CREATE TABLE IF NOT EXISTS {USAGE_TABLE} (
    usage_id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL,
    intelligence_id TEXT NOT NULL,
    intelligence_version INTEGER NOT NULL DEFAULT 0,
    engagement_id TEXT NOT NULL DEFAULT '',
    purpose TEXT NOT NULL DEFAULT 'retrieval',
    decision TEXT NOT NULL DEFAULT 'retrieved',
    objective TEXT NOT NULL DEFAULT '',
    context_digest TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '{{}}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incremental_intelligence_usage_engagement
    ON {USAGE_TABLE}(org_id, engagement_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_incremental_intelligence_usage_record
    ON {USAGE_TABLE}(org_id, intelligence_id, created_at DESC);
"""

_SQLITE_VERSION_APPEND_ONLY = f"""
CREATE TRIGGER IF NOT EXISTS incremental_intelligence_versions_no_update
BEFORE UPDATE ON {VERSIONS_TABLE}
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'incremental intelligence version history is append-only');
END;
CREATE TRIGGER IF NOT EXISTS incremental_intelligence_versions_no_delete
BEFORE DELETE ON {VERSIONS_TABLE}
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'incremental intelligence version history is append-only');
END;
CREATE TRIGGER IF NOT EXISTS incremental_intelligence_versions_guard
BEFORE INSERT ON {VERSIONS_TABLE}
FOR EACH ROW
WHEN NOT EXISTS (
    SELECT 1 FROM {HEAD_TABLE}
    WHERE org_id = NEW.org_id
      AND intelligence_id = NEW.intelligence_id
      AND version = NEW.version
)
BEGIN
    SELECT RAISE(ABORT, 'intelligence version requires the matching head of the same tenant');
END;
CREATE TRIGGER IF NOT EXISTS incremental_intelligence_head_no_delete
BEFORE DELETE ON {HEAD_TABLE}
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'incremental intelligence records cannot be deleted; invalidate them');
END;
CREATE TRIGGER IF NOT EXISTS incremental_intelligence_head_forward_only
BEFORE UPDATE ON {HEAD_TABLE}
FOR EACH ROW
WHEN NEW.intelligence_id IS NOT OLD.intelligence_id
  OR NEW.org_id IS NOT OLD.org_id
  OR NEW.intelligence_key IS NOT OLD.intelligence_key
  OR NEW.version <= OLD.version
BEGIN
    SELECT RAISE(ABORT, 'incremental intelligence head moves forward only and cannot change identity');
END;
CREATE TRIGGER IF NOT EXISTS incremental_intelligence_link_guard
BEFORE INSERT ON {LINKS_TABLE}
FOR EACH ROW
WHEN COALESCE(NEW.org_id, '') = ''
  OR NOT EXISTS (
      SELECT 1 FROM {HEAD_TABLE}
      WHERE org_id = NEW.org_id AND intelligence_id = NEW.from_intelligence_id
  )
  OR NOT EXISTS (
      SELECT 1 FROM {HEAD_TABLE}
      WHERE org_id = NEW.org_id AND intelligence_id = NEW.to_intelligence_id
  )
BEGIN
    SELECT RAISE(ABORT, 'intelligence link requires two records of the same tenant');
END;
CREATE TRIGGER IF NOT EXISTS incremental_intelligence_usage_guard
BEFORE INSERT ON {USAGE_TABLE}
FOR EACH ROW
WHEN COALESCE(NEW.org_id, '') = ''
  OR NOT EXISTS (
      SELECT 1 FROM {HEAD_TABLE}
      WHERE org_id = NEW.org_id AND intelligence_id = NEW.intelligence_id
  )
BEGIN
    SELECT RAISE(ABORT, 'intelligence usage requires a record of the same tenant');
END;
CREATE TRIGGER IF NOT EXISTS incremental_intelligence_links_no_update
BEFORE UPDATE ON {LINKS_TABLE}
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'intelligence links are append-only');
END;
CREATE TRIGGER IF NOT EXISTS incremental_intelligence_links_no_delete
BEFORE DELETE ON {LINKS_TABLE}
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'intelligence links are append-only');
END;
CREATE TRIGGER IF NOT EXISTS incremental_intelligence_usage_no_update
BEFORE UPDATE ON {USAGE_TABLE}
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'intelligence usage history is append-only');
END;
CREATE TRIGGER IF NOT EXISTS incremental_intelligence_usage_no_delete
BEFORE DELETE ON {USAGE_TABLE}
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'intelligence usage history is append-only');
END;
"""

_SQLITE_ENGAGEMENT_GUARDS = f"""
CREATE TRIGGER IF NOT EXISTS incremental_intelligence_tenant_guard_insert
BEFORE INSERT ON {HEAD_TABLE}
FOR EACH ROW
WHEN COALESCE(NEW.org_id, '') = ''
  OR COALESCE(NEW.source_engagement_id, '') = ''
  OR NOT EXISTS (
      SELECT 1 FROM engagements
      WHERE CAST(id AS TEXT) = NEW.source_engagement_id
        AND org_id = NEW.org_id
  )
BEGIN
    SELECT RAISE(ABORT, 'intelligence requires a source engagement owned by the row tenant');
END;
CREATE TRIGGER IF NOT EXISTS incremental_intelligence_tenant_guard_update
BEFORE UPDATE ON {HEAD_TABLE}
FOR EACH ROW
WHEN COALESCE(NEW.org_id, '') = ''
  OR COALESCE(NEW.source_engagement_id, '') = ''
  OR NOT EXISTS (
      SELECT 1 FROM engagements
      WHERE CAST(id AS TEXT) = NEW.source_engagement_id
        AND org_id = NEW.org_id
  )
BEGIN
    SELECT RAISE(ABORT, 'intelligence requires a source engagement owned by the row tenant');
END;
CREATE TRIGGER IF NOT EXISTS incremental_intelligence_usage_engagement_guard
BEFORE INSERT ON {USAGE_TABLE}
FOR EACH ROW
WHEN COALESCE(NEW.engagement_id, '') = ''
  OR NOT EXISTS (
      SELECT 1 FROM engagements
      WHERE CAST(id AS TEXT) = NEW.engagement_id
        AND org_id = NEW.org_id
  )
BEGIN
    SELECT RAISE(ABORT, 'intelligence usage requires an engagement owned by the row tenant');
END;
"""

_HEAD_COLUMNS = (
    "intelligence_id, org_id, intelligence_key, version, kind, state, "
    "verification_status, source_engagement_id, source_experience_id, record, "
    "created_at, updated_at"
)
_VERSION_COLUMNS = (
    "org_id, intelligence_id, version, intelligence_key, kind, state, "
    "verification_status, source_engagement_id, source_experience_id, record, "
    "created_at"
)
_LINK_COLUMNS = (
    "org_id, from_intelligence_id, to_intelligence_id, relation, detail, created_at"
)
_USAGE_COLUMNS = (
    "org_id, intelligence_id, intelligence_version, engagement_id, purpose, "
    "decision, objective, context_digest, detail, created_at"
)
#: 1-based parameter positions of the JSONB `record` column.
_HEAD_RECORD_POSITION = 10
_VERSION_RECORD_POSITION = 10


class IncrementalIntelligenceStoreUnavailable(RuntimeError):
    """The intelligence store cannot be read or written."""


class MalformedIntelligenceRecord(RuntimeError):
    """A stored row cannot be decoded into a valid intelligence record."""


class IncrementalIntelligenceStore:
    backend = "abstract"

    def get_head(self, tenant_id: str, intelligence_id: str) -> IntelligenceRecord | None:
        raise NotImplementedError

    def find_by_key(self, tenant_id: str, intelligence_key: str) -> IntelligenceRecord | None:
        raise NotImplementedError

    def get_history(self, tenant_id: str, intelligence_id: str) -> list[IntelligenceRecord]:
        raise NotImplementedError

    def query_heads_reporting(
        self,
        tenant_id: str,
        *,
        states: tuple[str, ...] = (),
        kinds: tuple[str, ...] = (),
        limit: int = 500,
        after_created_at: Any = None,
        after_intelligence_id: str = "",
    ) -> tuple[list[IntelligenceRecord], list[str]]:
        raise NotImplementedError

    def query_heads_reporting_page(
        self,
        tenant_id: str,
        *,
        states: tuple[str, ...] = (),
        kinds: tuple[str, ...] = (),
        limit: int = 500,
        after_created_at: Any = None,
        after_intelligence_id: str = "",
    ) -> tuple[list[IntelligenceRecord], list[str], tuple[Any, str] | None]:
        """Return one keyset page and the cursor for the next page."""
        raise NotImplementedError

    def create_head(
        self, record: IntelligenceRecord
    ) -> tuple[IntelligenceRecord | None, bool]:
        raise NotImplementedError

    def append_version(
        self, record: IntelligenceRecord, expected_version: int
    ) -> tuple[IntelligenceRecord | None, bool]:
        raise NotImplementedError

    def append_link(
        self,
        tenant_id: str,
        from_intelligence_id: str,
        to_intelligence_id: str,
        relation: str,
        detail: str = "",
    ) -> bool:
        raise NotImplementedError

    def links_for(
        self, tenant_id: str, intelligence_id: str
    ) -> list[dict[str, Any]]:
        raise NotImplementedError

    def record_usage(self, tenant_id: str, event: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def usage_for(
        self,
        tenant_id: str,
        *,
        engagement_id: str = "",
        intelligence_id: str = "",
        limit: int = 100,
        after_created_at: Any = None,
        after_usage_id: Any = "",
    ) -> list[dict[str, Any]]:
        raise NotImplementedError

    def close(self) -> None:  # pragma: no cover - only SQLite holds a handle
        return None


def _local_db_path() -> str:
    # One local database with the engagements, SPEC and continuity memory; no
    # separate intelligence database is introduced.
    explicit = (
        os.getenv("ARGUS_SPEC_DB")
        or os.getenv("ARGUS_CONTINUITY_DB")
        or os.getenv("ARGUS_LOCAL_DB")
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
    from spec.store import postgres_available as spec_postgres_available

    return spec_postgres_available()


def _dump_record(record: IntelligenceRecord) -> str:
    return json.dumps(record.to_dict(), sort_keys=True, default=str)


def _head_values(record: IntelligenceRecord) -> tuple:
    return (
        record.intelligence_id,
        record.tenant_id,
        record.intelligence_key,
        int(record.version),
        record.kind,
        record.state,
        record.verification_status,
        record.source_engagement_id,
        record.source_experience_id,
        _dump_record(record),
        record.created_at or utc_now_iso(),
        record.updated_at or utc_now_iso(),
    )


def _version_values(record: IntelligenceRecord) -> tuple:
    return (
        record.tenant_id,
        record.intelligence_id,
        int(record.version),
        record.intelligence_key,
        record.kind,
        record.state,
        record.verification_status,
        record.source_engagement_id,
        record.source_experience_id,
        _dump_record(record),
        record.updated_at or utc_now_iso(),
    )


def _decode_record(
    payload: Any, *, tenant_id: str, intelligence_id: str, version: int
) -> IntelligenceRecord:
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except ValueError as exc:
            raise MalformedIntelligenceRecord(
                f"stored record is not valid JSON: {exc}"
            ) from exc
    if not isinstance(payload, dict):
        raise MalformedIntelligenceRecord("stored record is not a mapping")
    try:
        record = IntelligenceRecord.from_dict(payload)
    except Exception as exc:  # noqa: BLE001 - malformed row is reported, not used
        raise MalformedIntelligenceRecord(str(exc)) from exc
    # The columns are authoritative for identity and tenant.
    record.intelligence_id = str(intelligence_id or record.intelligence_id)
    record.tenant_id = str(tenant_id)
    record.version = int(version)
    return record


def _usage_from_row(row: Any, columns: list[str]) -> dict[str, Any]:
    data = dict(zip(columns, row, strict=False))
    detail = data.get("detail")
    if isinstance(detail, str):
        try:
            data["detail"] = json.loads(detail) if detail else {}
        except ValueError:
            data["detail"] = {"raw": detail}
    return data


class _SQLiteIncrementalIntelligenceStore(IncrementalIntelligenceStore):
    backend = "sqlite"

    def __init__(self, db_path: str | None = None) -> None:
        self.db_path = db_path or _local_db_path()
        self._lock = threading.Lock()
        try:
            self._conn = sqlite3.connect(
                self.db_path, check_same_thread=False, isolation_level=None
            )
            self._conn.row_factory = sqlite3.Row
            self._conn.executescript(_SQLITE_SCHEMA)
            self._conn.executescript(_SQLITE_VERSION_APPEND_ONLY)
            self._ensure_engagement_guards()
        except sqlite3.Error as exc:
            raise IncrementalIntelligenceStoreUnavailable(
                f"could not open the intelligence store at {self.db_path}: {exc}"
            ) from exc

    def _ensure_engagement_guards(self) -> None:
        row = self._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='engagements'"
        ).fetchone()
        if row is None:
            return
        self._conn.executescript(_SQLITE_ENGAGEMENT_GUARDS)

    def _execute(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            try:
                return self._conn.execute(sql, params).fetchall()
            except sqlite3.Error as exc:
                raise IncrementalIntelligenceStoreUnavailable(
                    f"could not access the intelligence store at {self.db_path}: {exc}"
                ) from exc

    @staticmethod
    def _require_tenant(tenant_id: str) -> str:
        tenant = str(tenant_id or "").strip()
        if not tenant:
            raise ValueError("an owning tenant is required to write intelligence")
        return tenant

    def get_head(self, tenant_id: str, intelligence_id: str) -> IntelligenceRecord | None:
        if not tenant_id or not intelligence_id:
            return None
        rows = self._execute(
            f"SELECT intelligence_id, version, record FROM {HEAD_TABLE} "
            "WHERE org_id = ? AND intelligence_id = ?",
            (tenant_id, intelligence_id),
        )
        if not rows:
            return None
        row = rows[0]
        return _decode_record(
            row[2],
            tenant_id=tenant_id,
            intelligence_id=str(row[0]),
            version=int(row[1]),
        )

    def find_by_key(self, tenant_id: str, intelligence_key: str) -> IntelligenceRecord | None:
        if not tenant_id or not intelligence_key:
            return None
        rows = self._execute(
            f"SELECT intelligence_id, version, record FROM {HEAD_TABLE} "
            "WHERE org_id = ? AND intelligence_key = ?",
            (tenant_id, intelligence_key),
        )
        if not rows:
            return None
        row = rows[0]
        return _decode_record(
            row[2],
            tenant_id=tenant_id,
            intelligence_id=str(row[0]),
            version=int(row[1]),
        )

    def get_history(self, tenant_id: str, intelligence_id: str) -> list[IntelligenceRecord]:
        if not tenant_id or not intelligence_id:
            return []
        rows = self._execute(
            f"SELECT version, record FROM {VERSIONS_TABLE} "
            "WHERE org_id = ? AND intelligence_id = ? ORDER BY version ASC",
            (tenant_id, intelligence_id),
        )
        history: list[IntelligenceRecord] = []
        for row in rows:
            history.append(
                _decode_record(
                    row[1],
                    tenant_id=tenant_id,
                    intelligence_id=intelligence_id,
                    version=int(row[0]),
                )
            )
        return history

    def query_heads_reporting(
        self,
        tenant_id: str,
        *,
        states: tuple[str, ...] = (),
        kinds: tuple[str, ...] = (),
        limit: int = 500,
        after_created_at: Any = None,
        after_intelligence_id: str = "",
    ) -> tuple[list[IntelligenceRecord], list[str]]:
        records, errors, _cursor = self.query_heads_reporting_page(
            tenant_id,
            states=states,
            kinds=kinds,
            limit=limit,
            after_created_at=after_created_at,
            after_intelligence_id=after_intelligence_id,
        )
        return records, errors

    def query_heads_reporting_page(
        self,
        tenant_id: str,
        *,
        states: tuple[str, ...] = (),
        kinds: tuple[str, ...] = (),
        limit: int = 500,
        after_created_at: Any = None,
        after_intelligence_id: str = "",
    ) -> tuple[list[IntelligenceRecord], list[str], tuple[Any, str] | None]:
        if not tenant_id:
            return [], [], None
        clauses = ["org_id = ?"]
        params: list[Any] = [tenant_id]
        if states:
            clauses.append(f"state IN ({', '.join('?' for _ in states)})")
            params.extend(states)
        if kinds:
            clauses.append(f"kind IN ({', '.join('?' for _ in kinds)})")
            params.extend(kinds)
        if after_created_at is not None and after_intelligence_id:
            clauses.append(
                "(created_at < ? OR (created_at = ? AND intelligence_id > ?))"
            )
            params.extend([
                after_created_at,
                after_created_at,
                after_intelligence_id,
            ])
        params.append(max(1, int(limit)))
        rows = self._execute(
            f"SELECT intelligence_id, version, record, created_at FROM {HEAD_TABLE} "
            f"WHERE {' AND '.join(clauses)} "
            "ORDER BY created_at DESC, intelligence_id ASC LIMIT ?",
            tuple(params),
        )
        records: list[IntelligenceRecord] = []
        errors: list[str] = []
        cursor: tuple[Any, str] | None = None
        for row in rows:
            created_at = row[3] if len(row) > 3 else ""
            try:
                record = _decode_record(
                    row[2],
                    tenant_id=tenant_id,
                    intelligence_id=str(row[0]),
                    version=int(row[1]),
                )
                records.append(record)
                if len(row) <= 3:
                    created_at = record.created_at
            except MalformedIntelligenceRecord as exc:
                errors.append(
                    f"intelligence row {row[0]!r} v{row[1]} is malformed: {exc}"
                )
            cursor = (created_at, str(row[0]))
        return records, errors, cursor

    def create_head(
        self, record: IntelligenceRecord
    ) -> tuple[IntelligenceRecord | None, bool]:
        tenant = self._require_tenant(record.tenant_id)
        record.tenant_id = tenant
        now = utc_now_iso()
        record.version = 1
        record.created_at = record.created_at or now
        record.updated_at = now
        values = _head_values(record)
        version_values = _version_values(record)
        head_ph = ", ".join("?" for _ in values)
        ver_ph = ", ".join("?" for _ in version_values)
        with self._lock:
            try:
                self._ensure_engagement_guards()
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    f"INSERT INTO {HEAD_TABLE} ({_HEAD_COLUMNS}) VALUES ({head_ph})",
                    values,
                )
                self._conn.execute(
                    f"INSERT INTO {VERSIONS_TABLE} ({_VERSION_COLUMNS}) "
                    f"VALUES ({ver_ph})",
                    version_values,
                )
                self._conn.execute("COMMIT")
            except sqlite3.IntegrityError:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                return None, False
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise IncrementalIntelligenceStoreUnavailable(
                    f"could not create intelligence in {self.db_path}: {exc}"
                ) from exc
        return record, True

    def append_version(
        self, record: IntelligenceRecord, expected_version: int
    ) -> tuple[IntelligenceRecord | None, bool]:
        tenant = self._require_tenant(record.tenant_id)
        record.tenant_id = tenant
        new_version = int(expected_version) + 1
        record.version = new_version
        record.updated_at = utc_now_iso()
        version_values = _version_values(record)
        ver_ph = ", ".join("?" for _ in version_values)
        with self._lock:
            try:
                self._ensure_engagement_guards()
                self._conn.execute("BEGIN IMMEDIATE")
                row = self._conn.execute(
                    f"SELECT version, intelligence_key FROM {HEAD_TABLE} "
                    "WHERE org_id = ? AND intelligence_id = ?",
                    (tenant, record.intelligence_id),
                ).fetchone()
                if row is None or int(row[0]) != int(expected_version):
                    self._conn.execute("ROLLBACK")
                    return None, False
                if str(row[1]) != record.intelligence_key:
                    self._conn.execute("ROLLBACK")
                    return None, False
                cursor = self._conn.execute(
                    f"UPDATE {HEAD_TABLE} SET version = ?, kind = ?, state = ?, "
                    "verification_status = ?, source_engagement_id = ?, "
                    "source_experience_id = ?, record = ?, updated_at = ? "
                    "WHERE org_id = ? AND intelligence_id = ? AND version = ?",
                    (
                        new_version,
                        record.kind,
                        record.state,
                        record.verification_status,
                        record.source_engagement_id,
                        record.source_experience_id,
                        _dump_record(record),
                        record.updated_at,
                        tenant,
                        record.intelligence_id,
                        int(expected_version),
                    ),
                )
                if cursor.rowcount != 1:
                    self._conn.execute("ROLLBACK")
                    return None, False
                self._conn.execute(
                    f"INSERT INTO {VERSIONS_TABLE} ({_VERSION_COLUMNS}) "
                    f"VALUES ({ver_ph})",
                    version_values,
                )
                self._conn.execute("COMMIT")
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise IncrementalIntelligenceStoreUnavailable(
                    f"could not append intelligence version in {self.db_path}: {exc}"
                ) from exc
        return record, True

    def append_link(
        self,
        tenant_id: str,
        from_intelligence_id: str,
        to_intelligence_id: str,
        relation: str,
        detail: str = "",
    ) -> bool:
        tenant = self._require_tenant(tenant_id)
        if not from_intelligence_id or not to_intelligence_id or not relation:
            return False
        if from_intelligence_id == to_intelligence_id:
            return False
        with self._lock:
            try:
                self._ensure_engagement_guards()
                self._conn.execute(
                    f"INSERT OR IGNORE INTO {LINKS_TABLE} ({_LINK_COLUMNS}) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        tenant,
                        from_intelligence_id,
                        to_intelligence_id,
                        relation,
                        str(detail or "")[:1000],
                        utc_now_iso(),
                    ),
                )
            except sqlite3.Error as exc:
                logger.debug("Could not store intelligence link: %s", exc)
                return False
        return True

    def links_for(
        self, tenant_id: str, intelligence_id: str
    ) -> list[dict[str, Any]]:
        if not tenant_id or not intelligence_id:
            return []
        rows = self._execute(
            f"SELECT from_intelligence_id, to_intelligence_id, relation, detail, "
            f"created_at FROM {LINKS_TABLE} "
            "WHERE org_id = ? AND (from_intelligence_id = ? OR to_intelligence_id = ?) "
            "ORDER BY created_at ASC",
            (tenant_id, intelligence_id, intelligence_id),
        )
        return [
            {
                "from_intelligence_id": str(row[0]),
                "to_intelligence_id": str(row[1]),
                "relation": str(row[2]),
                "detail": str(row[3] or ""),
                "created_at": str(row[4] or ""),
            }
            for row in rows
        ]

    def record_usage(self, tenant_id: str, event: dict[str, Any]) -> dict[str, Any]:
        tenant = self._require_tenant(tenant_id)
        intelligence_id = str(event.get("intelligence_id") or "").strip()
        if not intelligence_id:
            raise ValueError("usage event requires an intelligence id")
        values = (
            tenant,
            intelligence_id,
            int(event.get("intelligence_version") or 0),
            str(event.get("engagement_id") or ""),
            str(event.get("purpose") or "retrieval"),
            str(event.get("decision") or "retrieved"),
            str(event.get("objective") or "")[:500],
            str(event.get("context_digest") or ""),
            json.dumps(event.get("detail") or {}, sort_keys=True, default=str),
            utc_now_iso(),
        )
        ph = ", ".join("?" for _ in values)
        with self._lock:
            try:
                self._ensure_engagement_guards()
                cursor = self._conn.execute(
                    f"INSERT INTO {USAGE_TABLE} ({_USAGE_COLUMNS}) VALUES ({ph})",
                    values,
                )
                usage_id = cursor.lastrowid
            except sqlite3.Error as exc:
                raise IncrementalIntelligenceStoreUnavailable(
                    f"could not record intelligence usage in {self.db_path}: {exc}"
                ) from exc
        result = {
            "usage_id": usage_id,
            "org_id": tenant,
            "intelligence_id": intelligence_id,
            "intelligence_version": values[2],
            "engagement_id": values[3],
            "purpose": values[4],
            "decision": values[5],
            "objective": values[6],
            "context_digest": values[7],
            "detail": event.get("detail") or {},
            "created_at": values[9],
        }
        return result

    def usage_for(
        self,
        tenant_id: str,
        *,
        engagement_id: str = "",
        intelligence_id: str = "",
        limit: int = 100,
        after_created_at: Any = None,
        after_usage_id: Any = "",
    ) -> list[dict[str, Any]]:
        if not tenant_id:
            return []
        clauses = ["org_id = ?"]
        params: list[Any] = [tenant_id]
        if engagement_id:
            clauses.append("engagement_id = ?")
            params.append(engagement_id)
        if intelligence_id:
            clauses.append("intelligence_id = ?")
            params.append(intelligence_id)
        if after_created_at is not None and after_usage_id not in (None, ""):
            clauses.append(
                "(created_at < ? OR (created_at = ? AND usage_id < ?))"
            )
            params.extend([after_created_at, after_created_at, after_usage_id])
        params.append(max(1, int(limit)))
        rows = self._execute(
            f"SELECT usage_id, org_id, intelligence_id, intelligence_version, "
            "engagement_id, purpose, decision, objective, context_digest, detail, "
            f"created_at FROM {USAGE_TABLE} WHERE {' AND '.join(clauses)} "
            "ORDER BY created_at DESC, usage_id DESC LIMIT ?",
            tuple(params),
        )
        columns = [
            "usage_id",
            "org_id",
            "intelligence_id",
            "intelligence_version",
            "engagement_id",
            "purpose",
            "decision",
            "objective",
            "context_digest",
            "detail",
            "created_at",
        ]
        return [_usage_from_row(tuple(row), columns) for row in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class _PostgresIncrementalIntelligenceStore(IncrementalIntelligenceStore):
    backend = "postgres"

    def _cursor(self):
        from database.connection import db_cursor

        return db_cursor()

    def get_head(self, tenant_id: str, intelligence_id: str) -> IntelligenceRecord | None:
        if not tenant_id or not intelligence_id:
            return None
        with self._cursor() as cursor:
            cursor.execute(
                f"SELECT intelligence_id, version, record FROM {HEAD_TABLE} "
                "WHERE org_id = %s AND intelligence_id = %s",
                (tenant_id, intelligence_id),
            )
            row = cursor.fetchone()
        if not row:
            return None
        return _decode_record(
            row[2],
            tenant_id=tenant_id,
            intelligence_id=str(row[0]),
            version=int(row[1]),
        )

    def find_by_key(self, tenant_id: str, intelligence_key: str) -> IntelligenceRecord | None:
        if not tenant_id or not intelligence_key:
            return None
        with self._cursor() as cursor:
            cursor.execute(
                f"SELECT intelligence_id, version, record FROM {HEAD_TABLE} "
                "WHERE org_id = %s AND intelligence_key = %s",
                (tenant_id, intelligence_key),
            )
            row = cursor.fetchone()
        if not row:
            return None
        return _decode_record(
            row[2],
            tenant_id=tenant_id,
            intelligence_id=str(row[0]),
            version=int(row[1]),
        )

    def get_history(self, tenant_id: str, intelligence_id: str) -> list[IntelligenceRecord]:
        if not tenant_id or not intelligence_id:
            return []
        with self._cursor() as cursor:
            cursor.execute(
                f"SELECT version, record FROM {VERSIONS_TABLE} "
                "WHERE org_id = %s AND intelligence_id = %s ORDER BY version ASC",
                (tenant_id, intelligence_id),
            )
            rows = cursor.fetchall()
        return [
            _decode_record(
                row[1],
                tenant_id=tenant_id,
                intelligence_id=intelligence_id,
                version=int(row[0]),
            )
            for row in rows
        ]

    def query_heads_reporting(
        self,
        tenant_id: str,
        *,
        states: tuple[str, ...] = (),
        kinds: tuple[str, ...] = (),
        limit: int = 500,
        after_created_at: Any = None,
        after_intelligence_id: str = "",
    ) -> tuple[list[IntelligenceRecord], list[str]]:
        records, errors, _cursor = self.query_heads_reporting_page(
            tenant_id,
            states=states,
            kinds=kinds,
            limit=limit,
            after_created_at=after_created_at,
            after_intelligence_id=after_intelligence_id,
        )
        return records, errors

    def query_heads_reporting_page(
        self,
        tenant_id: str,
        *,
        states: tuple[str, ...] = (),
        kinds: tuple[str, ...] = (),
        limit: int = 500,
        after_created_at: Any = None,
        after_intelligence_id: str = "",
    ) -> tuple[list[IntelligenceRecord], list[str], tuple[Any, str] | None]:
        if not tenant_id:
            return [], [], None
        clauses = ["org_id = %s"]
        params: list[Any] = [tenant_id]
        if states:
            clauses.append(f"state IN ({', '.join('%s' for _ in states)})")
            params.extend(states)
        if kinds:
            clauses.append(f"kind IN ({', '.join('%s' for _ in kinds)})")
            params.extend(kinds)
        if after_created_at is not None and after_intelligence_id:
            clauses.append(
                "(created_at < %s OR (created_at = %s AND intelligence_id > %s))"
            )
            params.extend([
                after_created_at,
                after_created_at,
                after_intelligence_id,
            ])
        params.append(max(1, int(limit)))
        with self._cursor() as cursor:
            cursor.execute(
                f"SELECT intelligence_id, version, record, created_at FROM {HEAD_TABLE} "
                f"WHERE {' AND '.join(clauses)} "
                "ORDER BY created_at DESC, intelligence_id ASC LIMIT %s",
                tuple(params),
            )
            rows = cursor.fetchall()
        records: list[IntelligenceRecord] = []
        errors: list[str] = []
        next_cursor: tuple[Any, str] | None = None
        for row in rows:
            created_at = row[3] if len(row) > 3 else ""
            try:
                record = _decode_record(
                    row[2],
                    tenant_id=tenant_id,
                    intelligence_id=str(row[0]),
                    version=int(row[1]),
                )
                records.append(record)
                if len(row) <= 3:
                    created_at = record.created_at
            except MalformedIntelligenceRecord as exc:
                errors.append(
                    f"intelligence row {row[0]!r} v{row[1]} is malformed: {exc}"
                )
            next_cursor = (created_at, str(row[0]))
        return records, errors, next_cursor

    def create_head(
        self, record: IntelligenceRecord
    ) -> tuple[IntelligenceRecord | None, bool]:
        tenant = str(record.tenant_id or "").strip()
        if not tenant:
            raise ValueError("an owning tenant is required to write intelligence")
        now = utc_now_iso()
        record.version = 1
        record.created_at = record.created_at or now
        record.updated_at = now
        head_values = list(_head_values(record))
        version_values = list(_version_values(record))
        head_ph = ", ".join(
            "%s::jsonb" if index == _HEAD_RECORD_POSITION else "%s"
            for index in range(1, len(head_values) + 1)
        )
        ver_ph = ", ".join(
            "%s::jsonb" if index == _VERSION_RECORD_POSITION else "%s"
            for index in range(1, len(version_values) + 1)
        )
        with self._cursor() as cursor:
            try:
                cursor.execute(
                    f"INSERT INTO {HEAD_TABLE} ({_HEAD_COLUMNS}) VALUES ({head_ph}) "
                    "ON CONFLICT (org_id, intelligence_key) DO NOTHING "
                    "RETURNING intelligence_id",
                    tuple(head_values),
                )
                inserted = cursor.fetchone()
                if inserted is None:
                    return None, False
                cursor.execute(
                    f"INSERT INTO {VERSIONS_TABLE} ({_VERSION_COLUMNS}) "
                    f"VALUES ({ver_ph})",
                    tuple(version_values),
                )
            except Exception as exc:  # noqa: BLE001 - surfaced as unavailable
                if getattr(exc, "pgcode", "") == "23505":
                    return None, False
                raise IncrementalIntelligenceStoreUnavailable(
                    f"could not create intelligence record: {exc}"
                ) from exc
        return record, True

    def append_version(
        self, record: IntelligenceRecord, expected_version: int
    ) -> tuple[IntelligenceRecord | None, bool]:
        tenant = str(record.tenant_id or "").strip()
        if not tenant:
            raise ValueError("an owning tenant is required to write intelligence")
        new_version = int(expected_version) + 1
        record.tenant_id = tenant
        record.version = new_version
        record.updated_at = utc_now_iso()
        version_values = list(_version_values(record))
        ver_ph = ", ".join(
            "%s::jsonb" if index == _VERSION_RECORD_POSITION else "%s"
            for index in range(1, len(version_values) + 1)
        )
        with self._cursor() as cursor:
            try:
                cursor.execute(
                    f"SELECT version, intelligence_key FROM {HEAD_TABLE} "
                    "WHERE org_id = %s AND intelligence_id = %s FOR UPDATE",
                    (tenant, record.intelligence_id),
                )
                row = cursor.fetchone()
                if row is None or int(row[0]) != int(expected_version):
                    return None, False
                if str(row[1]) != record.intelligence_key:
                    return None, False
                cursor.execute(
                    f"UPDATE {HEAD_TABLE} SET version = %s, kind = %s, state = %s, "
                    "verification_status = %s, source_engagement_id = %s, "
                    "source_experience_id = %s, record = %s::jsonb, updated_at = %s "
                    "WHERE org_id = %s AND intelligence_id = %s AND version = %s",
                    (
                        new_version,
                        record.kind,
                        record.state,
                        record.verification_status,
                        record.source_engagement_id,
                        record.source_experience_id,
                        _dump_record(record),
                        record.updated_at,
                        tenant,
                        record.intelligence_id,
                        int(expected_version),
                    ),
                )
                if cursor.rowcount != 1:
                    return None, False
                cursor.execute(
                    f"INSERT INTO {VERSIONS_TABLE} ({_VERSION_COLUMNS}) "
                    f"VALUES ({ver_ph})",
                    tuple(version_values),
                )
            except Exception as exc:  # noqa: BLE001 - surfaced as unavailable
                if getattr(exc, "pgcode", "") == "23505":
                    return None, False
                raise IncrementalIntelligenceStoreUnavailable(
                    f"could not append intelligence version: {exc}"
                ) from exc
        return record, True

    def append_link(
        self,
        tenant_id: str,
        from_intelligence_id: str,
        to_intelligence_id: str,
        relation: str,
        detail: str = "",
    ) -> bool:
        tenant = str(tenant_id or "").strip()
        if not tenant:
            raise ValueError("an owning tenant is required to write intelligence")
        if not from_intelligence_id or not to_intelligence_id or not relation:
            return False
        if from_intelligence_id == to_intelligence_id:
            return False
        try:
            with self._cursor() as cursor:
                cursor.execute(
                    f"INSERT INTO {LINKS_TABLE} ({_LINK_COLUMNS}) "
                    "VALUES (%s, %s, %s, %s, %s, %s) "
                    "ON CONFLICT (org_id, from_intelligence_id, to_intelligence_id, relation) "
                    "DO NOTHING",
                    (
                        tenant,
                        from_intelligence_id,
                        to_intelligence_id,
                        relation,
                        str(detail or "")[:1000],
                        utc_now_iso(),
                    ),
                )
        except Exception as exc:  # noqa: BLE001 - link is non-critical provenance
            logger.debug("Could not store intelligence link: %s", exc)
            return False
        return True

    def links_for(
        self, tenant_id: str, intelligence_id: str
    ) -> list[dict[str, Any]]:
        if not tenant_id or not intelligence_id:
            return []
        with self._cursor() as cursor:
            cursor.execute(
                f"SELECT from_intelligence_id, to_intelligence_id, relation, detail, "
                f"created_at FROM {LINKS_TABLE} "
                "WHERE org_id = %s AND (from_intelligence_id = %s OR to_intelligence_id = %s) "
                "ORDER BY created_at ASC",
                (tenant_id, intelligence_id, intelligence_id),
            )
            rows = cursor.fetchall()
        return [
            {
                "from_intelligence_id": str(row[0]),
                "to_intelligence_id": str(row[1]),
                "relation": str(row[2]),
                "detail": str(row[3] or ""),
                "created_at": str(row[4] or ""),
            }
            for row in rows
        ]

    def record_usage(self, tenant_id: str, event: dict[str, Any]) -> dict[str, Any]:
        tenant = str(tenant_id or "").strip()
        if not tenant:
            raise ValueError("an owning tenant is required to write intelligence")
        intelligence_id = str(event.get("intelligence_id") or "").strip()
        if not intelligence_id:
            raise ValueError("usage event requires an intelligence id")
        detail = json.dumps(event.get("detail") or {}, sort_keys=True, default=str)
        with self._cursor() as cursor:
            try:
                cursor.execute(
                    f"INSERT INTO {USAGE_TABLE} ({_USAGE_COLUMNS}) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s) "
                    "RETURNING usage_id",
                    (
                        tenant,
                        intelligence_id,
                        int(event.get("intelligence_version") or 0),
                        str(event.get("engagement_id") or ""),
                        str(event.get("purpose") or "retrieval"),
                        str(event.get("decision") or "retrieved"),
                        str(event.get("objective") or "")[:500],
                        str(event.get("context_digest") or ""),
                        detail,
                        utc_now_iso(),
                    ),
                )
                row = cursor.fetchone()
                usage_id = str(row[0]) if row else ""
            except Exception as exc:  # noqa: BLE001 - surfaced as unavailable
                raise IncrementalIntelligenceStoreUnavailable(
                    f"could not record intelligence usage: {exc}"
                ) from exc
        return {
            "usage_id": usage_id,
            "org_id": tenant,
            "intelligence_id": intelligence_id,
            "intelligence_version": int(event.get("intelligence_version") or 0),
            "engagement_id": str(event.get("engagement_id") or ""),
            "purpose": str(event.get("purpose") or "retrieval"),
            "decision": str(event.get("decision") or "retrieved"),
            "objective": str(event.get("objective") or "")[:500],
            "context_digest": str(event.get("context_digest") or ""),
            "detail": event.get("detail") or {},
            "created_at": utc_now_iso(),
        }

    def usage_for(
        self,
        tenant_id: str,
        *,
        engagement_id: str = "",
        intelligence_id: str = "",
        limit: int = 100,
        after_created_at: Any = None,
        after_usage_id: Any = "",
    ) -> list[dict[str, Any]]:
        if not tenant_id:
            return []
        clauses = ["org_id = %s"]
        params: list[Any] = [tenant_id]
        if engagement_id:
            clauses.append("engagement_id = %s")
            params.append(engagement_id)
        if intelligence_id:
            clauses.append("intelligence_id = %s")
            params.append(intelligence_id)
        if after_created_at is not None and after_usage_id not in (None, ""):
            clauses.append(
                "(created_at < %s OR (created_at = %s AND usage_id < %s))"
            )
            params.extend([after_created_at, after_created_at, after_usage_id])
        params.append(max(1, int(limit)))
        with self._cursor() as cursor:
            cursor.execute(
                "SELECT usage_id, org_id, intelligence_id, intelligence_version, "
                "engagement_id, purpose, decision, objective, context_digest, detail, "
                f"created_at FROM {USAGE_TABLE} WHERE {' AND '.join(clauses)} "
                "ORDER BY created_at DESC, usage_id DESC LIMIT %s",
                tuple(params),
            )
            rows = cursor.fetchall()
        columns = [
            "usage_id",
            "org_id",
            "intelligence_id",
            "intelligence_version",
            "engagement_id",
            "purpose",
            "decision",
            "objective",
            "context_digest",
            "detail",
            "created_at",
        ]
        return [_usage_from_row(tuple(row), columns) for row in rows]


_store: IncrementalIntelligenceStore | None = None
class _TenantRoutingIncrementalIntelligenceStore(IncrementalIntelligenceStore):
    """Route each tenant to the backend that can hold its records.

    Mirrors ``TenantRoutingSpecStore``: a PostgreSQL server is configured
    process-wide, but a local (free-form SQLite) engagement carries the
    non-UUID placeholder tenant ``local``. Without routing, retrieval tried to
    compare the UUID ``org_id`` column against ``local`` and failed with
    ``invalid input syntax for type uuid``. A UUID tenant goes to PostgreSQL;
    any other tenant goes to the local SQLite store.
    """

    backend = "postgres"

    def __init__(
        self,
        primary: IncrementalIntelligenceStore,
        local: IncrementalIntelligenceStore | None = None,
    ) -> None:
        self._primary = primary
        self._local = (
            local
            if local is not None
            else _SQLiteIncrementalIntelligenceStore(_local_db_path())
        )

    def _for(self, tenant_id: str) -> IncrementalIntelligenceStore:
        from spec.store import is_postgres_tenant

        return self._primary if is_postgres_tenant(tenant_id) else self._local

    def get_head(self, tenant_id: str, intelligence_id: str):
        return self._for(tenant_id).get_head(tenant_id, intelligence_id)

    def find_by_key(self, tenant_id: str, intelligence_key: str):
        return self._for(tenant_id).find_by_key(tenant_id, intelligence_key)

    def get_history(self, tenant_id: str, intelligence_id: str):
        return self._for(tenant_id).get_history(tenant_id, intelligence_id)

    def query_heads_reporting(self, tenant_id: str, **kwargs: Any):
        return self._for(tenant_id).query_heads_reporting(tenant_id, **kwargs)

    def query_heads_reporting_page(self, tenant_id: str, **kwargs: Any):
        return self._for(tenant_id).query_heads_reporting_page(tenant_id, **kwargs)

    def create_head(self, record: IntelligenceRecord):
        return self._for(record.tenant_id).create_head(record)

    def append_version(self, record: IntelligenceRecord, expected_version: int):
        return self._for(record.tenant_id).append_version(record, expected_version)

    def append_link(
        self,
        tenant_id: str,
        from_intelligence_id: str,
        to_intelligence_id: str,
        relation: str,
        detail: str = "",
    ) -> bool:
        return self._for(tenant_id).append_link(
            tenant_id,
            from_intelligence_id,
            to_intelligence_id,
            relation,
            detail,
        )

    def links_for(self, tenant_id: str, intelligence_id: str):
        return self._for(tenant_id).links_for(tenant_id, intelligence_id)

    def record_usage(self, tenant_id: str, event: dict[str, Any]):
        return self._for(tenant_id).record_usage(tenant_id, event)

    def usage_for(self, tenant_id: str, **kwargs: Any):
        return self._for(tenant_id).usage_for(tenant_id, **kwargs)

    def close(self) -> None:
        try:
            self._primary.close()
        finally:
            self._local.close()


_store_lock = threading.Lock()


def get_incremental_store(
    db_path: str | None = None, *, force_backend: str | None = None
) -> IncrementalIntelligenceStore:
    backend = force_backend or ("postgres" if postgres_available() else "sqlite")
    if db_path is not None or force_backend is not None:
        if backend == "postgres":
            return _PostgresIncrementalIntelligenceStore()
        return _SQLiteIncrementalIntelligenceStore(db_path)
    global _store
    with _store_lock:
        if _store is None:
            _store = (
                _TenantRoutingIncrementalIntelligenceStore(
                    _PostgresIncrementalIntelligenceStore()
                )
                if backend == "postgres"
                else _SQLiteIncrementalIntelligenceStore()
            )
        return _store


def reset_incremental_store() -> None:
    global _store
    with _store_lock:
        if _store is not None:
            try:
                _store.close()
            except Exception:  # pragma: no cover - best-effort cleanup
                pass
        _store = None


__all__ = [
    "HEAD_TABLE",
    "IncrementalIntelligenceStore",
    "IncrementalIntelligenceStoreUnavailable",
    "LINKS_TABLE",
    "MalformedIntelligenceRecord",
    "USAGE_TABLE",
    "VERSIONS_TABLE",
    "get_incremental_store",
    "postgres_available",
    "reset_incremental_store",
]
