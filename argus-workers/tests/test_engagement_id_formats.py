"""Supported engagement-id formats must persist consistently (Milestone 1, AC1.7).

The TypeScript TUI mints ``ENG-<base36>-<base36>`` local ids while the Python
server mints UUIDs. Structured logging previously validated the id as a UUID
and silently dropped every ``ENG-*`` record. These tests pin the shared format
gate, the log persistence path, and local policy/scope lookup behaviour.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

WORKERS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WORKERS))

from utils.validation import (  # noqa: E402
    is_supported_engagement_id,
    is_uuid,
    validate_engagement_id,
)

UUID_ID = "550e8400-e29b-41d4-a716-446655440000"
ENG_ID = "ENG-mx4emgog-27"


def test_supported_engagement_ids_accept_uuid_and_eng_forms():
    assert is_supported_engagement_id(UUID_ID)
    assert is_supported_engagement_id(UUID_ID.upper())
    assert is_supported_engagement_id(ENG_ID)
    assert is_supported_engagement_id("ENG-abc123-x9")
    assert not is_supported_engagement_id("not-an-id")
    assert not is_supported_engagement_id("ENG-onlyone")
    assert not is_supported_engagement_id("")
    assert not is_supported_engagement_id(None)


def test_validate_engagement_id_canonicalizes_uuid_and_keeps_eng():
    assert validate_engagement_id(UUID_ID.upper()) == UUID_ID
    assert validate_engagement_id(ENG_ID) == ENG_ID
    with pytest.raises(ValueError):
        validate_engagement_id("not-an-id")


def test_is_uuid_remains_postgres_strict():
    # A local ENG-* id has no PostgreSQL uuid row; the PostgreSQL-only gate
    # must keep rejecting it so callers do not send it to a uuid column.
    assert is_uuid(UUID_ID)
    assert not is_uuid(ENG_ID)


class _FakeCursor:
    def __init__(self, captured: list[tuple[str, tuple]]):
        self.captured = captured
        self.closed = False

    def execute(self, sql, params):
        self.captured.append((sql, params))

    def close(self):
        self.closed = True


class _FakeConnection:
    def __init__(self, captured: list[tuple[str, tuple]]):
        self.captured = captured

    def cursor(self):
        return _FakeCursor(self.captured)

    def commit(self):
        pass

    def rollback(self):
        pass


class _FakeDB:
    def __init__(self, captured: list[tuple[str, tuple]]):
        self.captured = captured
        self.released = 0

    def get_connection(self):
        return _FakeConnection(self.captured)

    def release_connection(self, conn):
        self.released += 1


def test_structured_logger_persists_eng_style_engagement_id(monkeypatch):
    from tracing import StructuredLogger

    captured: list[tuple[str, tuple]] = []
    fake = _FakeDB(captured)
    monkeypatch.setattr("database.connection.get_db", lambda: fake)

    logger = StructuredLogger(connection_string="postgresql://test")
    logger._store_log(
        {
            "trace_id": "trace-1",
            "engagement_id": ENG_ID,
            "event_type": "tool_executed",
            "message": "ran a tool",
            "metadata": {"k": "v"},
            "created_at": "2026-01-01T00:00:00+00:00",
        }
    )

    assert captured, "ENG-* engagement id must not be dropped before storage"
    sql, params = captured[0]
    assert "execution_logs" in sql
    assert params[0] == ENG_ID
    assert fake.released == 1


def test_structured_logger_still_rejects_garbage_engagement_id(monkeypatch):
    from tracing import StructuredLogger

    captured: list[tuple[str, tuple]] = []
    fake = _FakeDB(captured)
    monkeypatch.setattr("database.connection.get_db", lambda: fake)

    logger = StructuredLogger(connection_string="postgresql://test")
    logger._store_log(
        {
            "trace_id": "trace-1",
            "engagement_id": "not-an-id",
            "event_type": "tool_executed",
            "message": "ran a tool",
            "metadata": {},
            "created_at": "2026-01-01T00:00:00+00:00",
        }
    )

    assert not captured


def test_local_policy_read_treats_eng_id_as_known_local_absence(monkeypatch):
    from runtime import engagement_policy

    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    # A local ENG-* engagement has no PostgreSQL policy document; that is a
    # normal local absence, not a read failure that would grant a wider policy.
    assert engagement_policy._read_policy_document(ENG_ID) is None
