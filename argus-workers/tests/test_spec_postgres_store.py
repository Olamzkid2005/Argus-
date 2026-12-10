"""The PostgreSQL SPEC backend's statements, against a recording fake.

The real database is exercised by the ``requires_db`` suites; this test pins
the parts that must be right regardless: the column/placeholder alignment
(21 columns, the JSON document cast to jsonb), NULL lineage instead of an empty
string for the UUID columns, and idempotent upserts keyed by experience_id.
"""

from __future__ import annotations

from contextlib import contextmanager

import pytest

from spec.models import ExperienceRecord, ReusabilityProfile
from spec.store import _COLUMNS, _RECORD_POSITION, _PostgresSpecStore


class _RecordingCursor:
    def __init__(self) -> None:
        self.executions: list[tuple[str, tuple]] = []
        self._row = None

    def execute(self, sql: str, params: tuple = ()) -> None:
        self.executions.append((sql, params))
        if "SELECT" in sql:
            self._row = None

    def fetchone(self):
        return self._row

    def fetchall(self):
        return []


class _RecordingConnection:
    def __init__(self, cursor: _RecordingCursor) -> None:
        self._cursor = cursor

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> bool:
        return False

    def cursor(self):
        return self._cursor


@pytest.fixture()
def store_with_cursor(monkeypatch):
    cursor = _RecordingCursor()

    @contextmanager
    def fake_cursor():
        yield cursor

    store = _PostgresSpecStore()
    monkeypatch.setattr(store, "_cursor", fake_cursor)
    return store, cursor


def test_save_aligns_columns_placeholders_and_json_cast(store_with_cursor):
    store, cursor = store_with_cursor
    record = ExperienceRecord(
        category="privilege-escalation",
        objective="sudo misconfiguration",
        source_engagement_id="ENG-A",
    )
    store.save(record)

    sql, params = cursor.executions[0]
    assert len(params) == len(_COLUMNS.split(","))
    # Exactly the record column is cast to jsonb.
    assert sql.count("%s::jsonb") == 1
    columns = [c.strip() for c in _COLUMNS.split(",")]
    assert columns[_RECORD_POSITION - 1] == "record"
    # Idempotent on the experience id, never a blind insert.
    assert "ON CONFLICT (experience_id) DO UPDATE" in sql


def test_save_writes_null_lineage_not_empty_uuid(store_with_cursor):
    store, cursor = store_with_cursor
    record = ExperienceRecord(objective="no lineage yet")
    assert record.variant_of == "" and record.superseded_by == ""
    store.save(record)
    _sql, params = cursor.executions[0]
    columns = [c.strip() for c in _COLUMNS.split(",")]
    assert params[columns.index("variant_of")] is None
    assert params[columns.index("superseded_by")] is None


def test_save_preserves_real_lineage(store_with_cursor):
    store, cursor = store_with_cursor
    record = ExperienceRecord(objective="variant", variant_of="parent-1")
    store.save(record)
    _sql, params = cursor.executions[0]
    columns = [c.strip() for c in _COLUMNS.split(",")]
    assert params[columns.index("variant_of")] == "parent-1"


def test_get_returns_none_when_no_row(store_with_cursor):
    store, _cursor = store_with_cursor
    assert store.get("00000000-0000-0000-0000-000000000001", "missing") is None


def test_get_without_tenant_never_queries(store_with_cursor):
    store, cursor = store_with_cursor
    assert store.get("", "any-id") is None
    assert store.query("") == []
    assert store.list_all("") == []
    assert cursor.executions == []


def test_update_upserts_the_same_row(store_with_cursor):
    store, cursor = store_with_cursor
    record = ExperienceRecord(
        objective="parent",
        state="verified",
        independently_verified=True,
        reusability=ReusabilityProfile(applicability_confidence=0.8),
    )
    store.update(record)
    sql, _params = cursor.executions[0]
    assert "ON CONFLICT (experience_id) DO UPDATE" in sql
