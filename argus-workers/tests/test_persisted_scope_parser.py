"""Unit coverage for the persisted-scope authority model (issue #36).

The authoritative end-to-end behaviour is proved against real PostgreSQL in
``test_scope_persisted_engagement.py``, which CI does not run in every job.
These tests cover the same readers without a database, so the parser and every
read/error branch stay covered in CI.

The central rule: ``missing`` (no restriction recorded) and ``invalid``
(corruption) are different answers. Only ``missing`` may fall through to another
authorization source; corruption must deny, and ``ARGUS_ALLOW_UNSCOPED`` must
never reopen it.
"""

from __future__ import annotations

import uuid

import pytest

from orchestrator_pkg.engagement.engagement_service import (
    EngagementService,
    PersistedScope,
    parse_persisted_scope,
)
from tools.scope_config import (
    SCOPE_INVALID,
    SCOPE_MISSING,
    SCOPE_UNAVAILABLE,
    SCOPE_VALID,
)

ENGAGEMENT = "00000000-0000-0000-0000-00000000abcd"


# ── parse_persisted_scope: valid ─────────────────────────────────────────


def test_a_scope_object_is_returned_as_recorded():
    scope = {"domains": ["lab.local"], "ipRanges": ["10.9.0.0/24"]}
    record = parse_persisted_scope(scope)
    assert record.status == SCOPE_VALID
    assert record.scope == scope
    assert record.as_scope() == scope


def test_a_json_string_scope_is_parsed():
    record = parse_persisted_scope('{"domains": ["lab.local"], "ipRanges": []}')
    assert record.valid
    assert record.scope == {"domains": ["lab.local"], "ipRanges": []}


def test_bytes_are_decoded_before_parsing():
    record = parse_persisted_scope(b'{"domains": ["lab.local"], "ipRanges": []}')
    assert record.valid
    assert record.scope == {"domains": ["lab.local"], "ipRanges": []}


def test_a_legacy_target_list_is_read_as_domains():
    """Migration 022 documents a list of allowed targets; it must not vanish."""
    record = parse_persisted_scope(["lab.local", "  ", "api.lab.local"])
    assert record.valid
    assert record.scope == {"domains": ["lab.local", "api.lab.local"], "ipRanges": []}


# ── parse_persisted_scope: missing ───────────────────────────────────────


@pytest.mark.parametrize(
    "value",
    [None, "", [], {}, {"domains": [], "ipRanges": []}, {"domains": None, "ipRanges": None}],
)
def test_a_value_that_authorizes_nothing_is_missing(value):
    record = parse_persisted_scope(value)
    assert record.status == SCOPE_MISSING
    assert not record.denies
    assert record.as_scope() is None


# ── parse_persisted_scope: invalid (corruption) ──────────────────────────


@pytest.mark.parametrize(
    "value, why",
    [
        ("not json", "not valid JSON"),
        (b"\xff\xfe", "not valid UTF-8"),
        (42, "unsupported type"),
        (True, "unsupported type"),
        ('"corrupt-scope"', "unsupported type"),
        ({"unexpected": "shape"}, "no domains/ipRanges key"),
        ({"domains": "lab.local", "ipRanges": []}, "not a list"),
        ({"domains": [], "ipRanges": 7}, "not a list"),
        ([123, ""], "no usable target"),
        ("[]", "missing"),
    ],
)
def test_a_non_empty_but_unusable_value_is_invalid(value, why):
    record = parse_persisted_scope(value)
    if why == "missing":
        # ``"[]"`` is the encoded form of "no scope recorded".
        assert record.status == SCOPE_MISSING
        return
    assert record.status == SCOPE_INVALID, f"expected invalid for {value!r} ({why})"
    assert record.denies
    assert record.error, "an invalid record must explain why"
    assert record.as_scope() is None


def test_invalid_never_returns_a_scope_for_a_permissive_caller():
    record = parse_persisted_scope('"corrupt"')
    assert record.as_scope() is None
    assert record.denies is True


# ── EngagementService.load_authorized_scope_record ───────────────────────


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

    # The reader treats "no PostgreSQL configured" as a known absence before it
    # opens a connection, so a job without DATABASE_URL never reaches the query.
    # These tests are about what the reader does with a configured database, so
    # give it one and then hand back the fake cursor.
    monkeypatch.setenv("DATABASE_URL", "postgresql://test@localhost:5432/argus_test")
    monkeypatch.setattr(connection, "local_mode_active", lambda: False)
    monkeypatch.setattr(connection, "db_cursor", lambda *a, **k: cursor)
    return cursor


def test_the_authoritative_column_is_read_first(monkeypatch):
    cursor = _patch_cursor(
        monkeypatch, _FakeCursor(({"domains": ["lab.local"], "ipRanges": []}, None, None))
    )
    record = EngagementService.load_authorized_scope_record(ENGAGEMENT)
    assert record.valid
    assert record.scope == {"domains": ["lab.local"], "ipRanges": []}
    assert "authorized_scope" in cursor.query
    assert "metadata->>'authorized_scope'" in cursor.query


def test_the_legacy_metadata_keys_are_used_when_the_column_is_empty(monkeypatch):
    _patch_cursor(
        monkeypatch, _FakeCursor(([], None, '{"domains": ["lab.local"], "ipRanges": []}'))
    )
    record = EngagementService.load_authorized_scope_record(ENGAGEMENT)
    assert record.valid
    assert record.scope == {"domains": ["lab.local"], "ipRanges": []}


def test_corruption_in_the_authoritative_column_does_not_fall_through(monkeypatch):
    """A broken newer record must not be replaced by an older legacy one."""
    _patch_cursor(
        monkeypatch,
        _FakeCursor(("corrupt", None, '{"domains": ["stale.example"], "ipRanges": []}')),
    )
    record = EngagementService.load_authorized_scope_record(ENGAGEMENT)
    assert record.invalid
    assert "stale.example" not in str(record.scope)


def test_corruption_in_a_legacy_metadata_key_is_invalid(monkeypatch):
    _patch_cursor(monkeypatch, _FakeCursor(([], "not-json-at-all", None)))
    record = EngagementService.load_authorized_scope_record(ENGAGEMENT)
    assert record.invalid


def test_a_row_with_no_scope_is_missing(monkeypatch):
    _patch_cursor(monkeypatch, _FakeCursor(([], None, None)))
    assert EngagementService.load_authorized_scope_record(ENGAGEMENT).missing


def test_a_missing_row_is_missing(monkeypatch):
    _patch_cursor(monkeypatch, _FakeCursor(None))
    assert EngagementService.load_authorized_scope_record(ENGAGEMENT).missing


def test_a_read_failure_is_unavailable_not_missing(monkeypatch):
    _patch_cursor(monkeypatch, _FakeCursor(None, error=RuntimeError("db down")))
    record = EngagementService.load_authorized_scope_record(ENGAGEMENT)
    assert record.status == SCOPE_UNAVAILABLE
    assert record.denies
    assert "db down" in record.error


def test_a_local_engagement_id_is_missing_and_not_queried(monkeypatch):
    import database.connection as connection

    def explode(*args, **kwargs):
        raise AssertionError("a local id must not be queried")

    monkeypatch.setattr(connection, "db_cursor", explode)
    record = EngagementService.load_authorized_scope_record("ENG-mx6pa12j-29")
    assert record.missing


def test_the_compatibility_reader_never_returns_a_corrupt_scope(monkeypatch):
    _patch_cursor(monkeypatch, _FakeCursor(("corrupt", None, None)))
    assert EngagementService.load_authorized_scope(ENGAGEMENT) is None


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

    record = effective_scope._read_recorded_scope(ENGAGEMENT)
    assert record.valid
    assert record.scope == {"domains": ["lab.local"], "ipRanges": []}
    assert "metadata->>'_authorized_scope'" in cursor.query


def test_the_resolver_reports_corruption_as_invalid(monkeypatch):
    effective_scope, connection = _prepare_scope_read(monkeypatch)
    monkeypatch.setattr(
        connection, "db_cursor", lambda *a, **k: _FakeCursor(("corrupt", None, None))
    )
    assert effective_scope._read_recorded_scope(ENGAGEMENT).invalid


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
    assert effective_scope._read_recorded_scope(ENGAGEMENT).missing


def test_local_mode_short_circuits_the_query(monkeypatch):
    effective_scope, connection = _prepare_scope_read(monkeypatch)
    monkeypatch.setattr(connection, "local_mode_active", lambda: True)

    def explode(*args, **kwargs):
        raise AssertionError("local mode must not query PostgreSQL")

    monkeypatch.setattr(connection, "db_cursor", explode)
    assert effective_scope._read_recorded_scope(ENGAGEMENT).missing


def test_a_local_id_is_recognised_before_any_query(monkeypatch):
    effective_scope, connection = _prepare_scope_read(monkeypatch)
    monkeypatch.setattr(
        connection, "db_cursor", lambda *a, **k: pytest.fail("a local id must not be queried")
    )
    assert effective_scope._read_recorded_scope("ENG-mx6pa12j-29").missing


def test_the_resolver_falls_back_to_the_direct_read(monkeypatch):
    """When the service reader reports an outage, the direct read decides."""
    import tools.effective_scope as effective_scope
    from tools.scope_config import PersistedScope

    monkeypatch.setattr(
        EngagementService,
        "load_authorized_scope_record",
        staticmethod(
            lambda engagement_id: PersistedScope(SCOPE_UNAVAILABLE, error="db down")
        ),
    )
    with pytest.raises(effective_scope.ScopeAuthorityUnavailable):
        effective_scope._load_recorded_scope(ENGAGEMENT)


def test_a_transient_record_is_returned_typed(monkeypatch):
    import tools.effective_scope as effective_scope

    monkeypatch.setattr(
        EngagementService,
        "load_authorized_scope_record",
        staticmethod(
            lambda engagement_id: PersistedScope(
                SCOPE_VALID, {"domains": ["lab.local"], "ipRanges": []}
            )
        ),
    )
    record = effective_scope._load_recorded_scope(ENGAGEMENT)
    assert record.valid
    assert record.scope == {"domains": ["lab.local"], "ipRanges": []}


def test_a_uuid_engagement_is_required_for_the_direct_read(monkeypatch):
    """Sanity: the fixture id is a real UUID, so the read path is exercised."""
    assert str(uuid.UUID(ENGAGEMENT)) == ENGAGEMENT


def test_persisted_scope_is_a_frozen_value():
    record = PersistedScope(SCOPE_INVALID, error="bad")
    with pytest.raises(Exception):
        record.status = SCOPE_VALID  # type: ignore[misc]
