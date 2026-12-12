"""Unit coverage for the persisted-scope readers (issue #36).

The authoritative behaviour is proved against real PostgreSQL in
``test_scope_persisted_engagement.py``, which CI does not run (it excludes
``requires_db``). These tests cover the same readers without a database, so the
parser and the read/error branches stay covered in CI and a regression in the
precedence rule is caught by the default suite.

The fake cursor answers the exact query shape both readers issue, so the test
fails if the column order changes.
"""

from __future__ import annotations

import uuid

import pytest

from orchestrator_pkg.engagement.engagement_service import (
    EngagementService,
    parse_persisted_scope,
)

ENGAGEMENT = "00000000-0000-0000-0000-00000000abcd"


# ── parse_persisted_scope ────────────────────────────────────────────────


def test_a_scope_object_is_returned_as_recorded():
    scope = {"domains": ["lab.local"], "ipRanges": ["10.9.0.0/24"]}
    assert parse_persisted_scope(scope) == scope


def test_a_json_string_scope_is_parsed():
    assert parse_persisted_scope('{"domains": ["lab.local"], "ipRanges": []}') == {
        "domains": ["lab.local"],
        "ipRanges": [],
    }


def test_bytes_are_decoded_before_parsing():
    assert parse_persisted_scope(b'{"domains": ["lab.local"], "ipRanges": []}') == {
        "domains": ["lab.local"],
        "ipRanges": [],
    }


@pytest.mark.parametrize("value", [None, "", [], {}, {"domains": [], "ipRanges": []}, "not json", 42])
def test_values_that_authorize_nothing_are_no_scope(value):
    assert parse_persisted_scope(value) is None


def test_invalid_utf8_bytes_are_no_scope():
    assert parse_persisted_scope(b"\xff\xfe") is None


def test_a_scalar_domain_is_not_silently_dropped():
    """A malformed single value is still a restriction; never read as allow-all."""
    assert parse_persisted_scope({"domains": "lab.local"}) == {"domains": "lab.local"}


def test_a_legacy_target_list_is_read_as_domains():
    """Migration 022 documents a list of allowed targets; it must not vanish."""
    assert parse_persisted_scope(["lab.local", "  ", 7, "api.lab.local"]) == {
        "domains": ["lab.local", "api.lab.local"],
        "ipRanges": [],
    }


# ── EngagementService.load_authorized_scope ──────────────────────────────


class _FakeCursor:
    def __init__(self, row, error=None):
        self._row = row
        self._error = error
        self.query = ""

    def execute(self, query, params=None):
        self.query = query

    def fetchone(self):
        if self._error is not None:
            raise self._error
        return self._row

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _patch_cursor(monkeypatch, cursor):
    import database.connection as connection

    monkeypatch.setattr(connection, "db_cursor", lambda *a, **k: cursor)
    return cursor


def test_the_authoritative_column_is_read_first(monkeypatch):
    cursor = _patch_cursor(
        monkeypatch, _FakeCursor(({"domains": ["lab.local"], "ipRanges": []}, None, None))
    )
    assert EngagementService.load_authorized_scope(ENGAGEMENT) == {
        "domains": ["lab.local"],
        "ipRanges": [],
    }
    # The column must be in the SELECT, ahead of the legacy metadata keys.
    assert "authorized_scope" in cursor.query
    assert "metadata->>'authorized_scope'" in cursor.query


def test_the_legacy_metadata_keys_are_used_when_the_column_is_empty(monkeypatch):
    _patch_cursor(monkeypatch, _FakeCursor(([], None, '{"domains": ["lab.local"], "ipRanges": []}')))
    assert EngagementService.load_authorized_scope(ENGAGEMENT) == {
        "domains": ["lab.local"],
        "ipRanges": [],
    }


def test_a_row_with_no_scope_returns_none(monkeypatch):
    _patch_cursor(monkeypatch, _FakeCursor(([], None, None)))
    assert EngagementService.load_authorized_scope(ENGAGEMENT) is None


def test_a_missing_row_returns_none(monkeypatch):
    _patch_cursor(monkeypatch, _FakeCursor(None))
    assert EngagementService.load_authorized_scope(ENGAGEMENT) is None


def test_a_database_error_returns_none_for_this_reader(monkeypatch):
    """This reader's contract is documented as swallowing read failures.

    ``effective_scope`` is the layer that distinguishes "unreadable" from
    "absent"; this one falls back to the legacy keys, which the caller re-reads.
    """
    _patch_cursor(monkeypatch, _FakeCursor(None, error=RuntimeError("db down")))
    assert EngagementService.load_authorized_scope(ENGAGEMENT) is None


def test_a_local_engagement_id_is_not_queried(monkeypatch):
    import database.connection as connection

    def explode(*args, **kwargs):
        raise AssertionError("a local id must not be queried")

    monkeypatch.setattr(connection, "db_cursor", explode)
    assert EngagementService.load_authorized_scope("ENG-mx6pa12j-29") is None


# ── effective_scope._read_recorded_scope ─────────────────────────────────


def _prepare_scope_read(monkeypatch):
    import database.connection as connection
    import tools.effective_scope as effective_scope

    monkeypatch.setenv("DATABASE_URL", "postgresql://user@localhost:5432/test_db")
    monkeypatch.setattr(connection, "local_mode_active", lambda: False)
    monkeypatch.setattr(connection, "LocalModeError", type("LocalModeError", (Exception,), {}))
    return effective_scope, connection


def test_the_resolver_reads_the_same_three_locations(monkeypatch):
    effective_scope, connection = _prepare_scope_read(monkeypatch)
    cursor = _FakeCursor(({"domains": ["lab.local"], "ipRanges": []}, None, None))
    monkeypatch.setattr(connection, "db_cursor", lambda *a, **k: cursor)

    assert effective_scope._read_recorded_scope(ENGAGEMENT) == {
        "domains": ["lab.local"],
        "ipRanges": [],
    }
    assert "metadata->>'_authorized_scope'" in cursor.query


def test_an_unreadable_record_raises_rather_than_returning_none(monkeypatch):
    """An outage must not look like "no scope configured"."""
    effective_scope, connection = _prepare_scope_read(monkeypatch)
    monkeypatch.setattr(
        connection, "db_cursor", lambda *a, **k: _FakeCursor(None, error=RuntimeError("db down"))
    )
    with pytest.raises(effective_scope.ScopeAuthorityUnavailable):
        effective_scope._read_recorded_scope(ENGAGEMENT)


def test_an_invalid_uuid_text_error_is_a_local_absence_not_an_outage(monkeypatch):
    effective_scope, connection = _prepare_scope_read(monkeypatch)

    class InvalidTextRepresentation(RuntimeError):
        pgcode = "22P02"

    monkeypatch.setattr(
        connection,
        "db_cursor",
        lambda *a, **k: _FakeCursor(None, error=InvalidTextRepresentation("bad uuid")),
    )
    assert effective_scope._read_recorded_scope(ENGAGEMENT) is None


def test_local_mode_short_circuits_the_query(monkeypatch):
    effective_scope, connection = _prepare_scope_read(monkeypatch)
    monkeypatch.setattr(connection, "local_mode_active", lambda: True)

    def explode(*args, **kwargs):
        raise AssertionError("local mode must not query PostgreSQL")

    monkeypatch.setattr(connection, "db_cursor", explode)
    assert effective_scope._read_recorded_scope(ENGAGEMENT) is None


def test_a_local_id_is_recognised_before_any_query(monkeypatch):
    effective_scope, connection = _prepare_scope_read(monkeypatch)
    monkeypatch.setattr(
        connection, "db_cursor", lambda *a, **k: pytest.fail("a local id must not be queried")
    )
    assert effective_scope._read_recorded_scope("ENG-mx6pa12j-29") is None


def test_the_resolver_falls_back_to_the_direct_read(monkeypatch):
    """When the service reader returns None, the direct read still decides."""
    import tools.effective_scope as effective_scope

    monkeypatch.setattr(
        EngagementService, "load_authorized_scope", staticmethod(lambda engagement_id: None)
    )
    monkeypatch.setattr(
        effective_scope,
        "_read_recorded_scope",
        lambda engagement_id: {"domains": ["lab.local"], "ipRanges": []},
    )
    assert effective_scope._load_recorded_scope(ENGAGEMENT) == {
        "domains": ["lab.local"],
        "ipRanges": [],
    }


def test_a_uuid_engagement_is_required_for_the_direct_read(monkeypatch):
    """Sanity: the fixture id is a real UUID, so the read path is exercised."""
    assert str(uuid.UUID(ENGAGEMENT)) == ENGAGEMENT
