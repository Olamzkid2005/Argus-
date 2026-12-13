"""Authorization from the engagement's *persisted* scope (issue #36).

The other scope tests prove the parser and prove that a *mocked* repository
answer is enforced. Neither proves the worker honours the scope that is actually
stored on the engagement, and the Workflow A integration test worked around that
by setting ``ARGUS_ALLOW_UNSCOPED=1`` — so it passed without the persisted scope
having any effect.

These tests do the opposite. A real engagement row is written to PostgreSQL with
its ``authorized_scope`` set, every environment source is removed, and the real
``ToolRunner`` scope gate is asked to authorize a real target:

* in scope → allowed;
* out of scope → denied by the persisted record;
* no persisted scope → fail closed;
* ``ARGUS_ALLOW_UNSCOPED=1`` present alongside a persisted scope → the persisted
  restriction still wins, so the override cannot bypass an existing denial;
* deleting the stored scope → the previously-allowed target now fails.

The engagement's authorization is never read from the environment: each test
asserts the environment sources are absent before it makes a decision.
"""

from __future__ import annotations

import json
import os
import uuid

import pytest

pytestmark = pytest.mark.requires_db


def _db_available() -> bool:
    url = os.getenv("DATABASE_URL", os.getenv("TEST_DATABASE_URL"))
    if not url:
        return False
    try:
        import psycopg2

        psycopg2.connect(url, connect_timeout=3)
        return True
    except Exception:
        return False


if not _db_available():  # pragma: no cover - environment gate
    pytest.skip("DATABASE_URL not reachable", allow_module_level=True)

IN_SCOPE = "http://lab.local"
OUT_OF_SCOPE = "http://evil.example"

#: Every source other than the persisted record, so a pass cannot come from the
#: developer's shell.
_ENV_AUTHORIZATION_SOURCES = (
    "ARGUS_ALLOW_UNSCOPED",
    "ARGUS_SCOPE_MODE",
    "ARGUS_ALLOWED_TARGETS",
    "ARGUS_BLOCKED_TARGETS",
)


@pytest.fixture
def no_environment_authorization(monkeypatch):
    """Heremetically remove every environment authorization source."""
    for name in _ENV_AUTHORIZATION_SOURCES:
        monkeypatch.delenv(name, raising=False)
    yield
    for name in _ENV_AUTHORIZATION_SOURCES:
        monkeypatch.delenv(name, raising=False)


def _create_engagement(scope) -> str:
    from database.connection import db_cursor

    engagement_id = str(uuid.uuid4())
    with db_cursor() as cursor:
        cursor.execute(
            "INSERT INTO engagements (id, target, target_url, status, authorized_scope) "
            "VALUES (%s, %s, %s, 'running', %s)",
            (
                engagement_id,
                IN_SCOPE,
                IN_SCOPE,
                None if scope is None else json.dumps(scope),
            ),
        )
    return engagement_id


def _set_scope(engagement_id: str, scope) -> None:
    from database.connection import db_cursor

    with db_cursor() as cursor:
        cursor.execute(
            "UPDATE engagements SET authorized_scope = %s WHERE id = %s",
            (None if scope is None else json.dumps(scope), engagement_id),
        )


def _delete_engagement(engagement_id: str) -> None:
    from database.connection import db_cursor

    with db_cursor() as cursor:
        for table in ("findings", "agent_decisions", "agent_decision_log"):
            cursor.execute(
                f"DELETE FROM {table} WHERE engagement_id = %s", (engagement_id,)
            )
        cursor.execute("DELETE FROM engagements WHERE id = %s", (engagement_id,))


@pytest.fixture
def scoped_engagement():
    """A real engagement whose only authorization is the stored scope."""
    engagement_id = _create_engagement(
        {"domains": ["lab.local"], "ipRanges": []}
    )
    try:
        yield engagement_id
    finally:
        _delete_engagement(engagement_id)


def _runner(engagement_id: str):
    from tools.tool_runner import ToolRunner

    return ToolRunner(
        connection_string=os.getenv("DATABASE_URL") or os.getenv("TEST_DATABASE_URL"),
        engagement_id=engagement_id,
    )


def _assert_no_env_authorization() -> None:
    for name in _ENV_AUTHORIZATION_SOURCES:
        assert not os.environ.get(name), (
            f"{name} is set; this test's authorization must come from the "
            "engagement record, not from the environment"
        )


# ── the five acceptance criteria ─────────────────────────────────────────


def test_in_scope_action_succeeds_from_the_persisted_scope(
    scoped_engagement, no_environment_authorization
):
    _assert_no_env_authorization()
    block = _runner(scoped_engagement)._scope_block_reason(f"{IN_SCOPE}/account/1")
    assert block is None, f"an in-scope target was blocked: {block}"


def test_out_of_scope_action_is_denied_by_the_persisted_scope(
    scoped_engagement, no_environment_authorization
):
    _assert_no_env_authorization()
    block = _runner(scoped_engagement)._scope_block_reason(f"{OUT_OF_SCOPE}/account/1")
    assert block, "a target outside the persisted scope was allowed"
    # The denial names the persisted scope, not a missing environment value.
    assert "scope" in block.lower()


def test_missing_persisted_scope_fails_closed(no_environment_authorization):
    engagement_id = _create_engagement(None)
    try:
        _assert_no_env_authorization()
        block = _runner(engagement_id)._scope_block_reason(f"{IN_SCOPE}/account/1")
        assert block, "an engagement with no scope authorized a target"
    finally:
        _delete_engagement(engagement_id)


def test_allow_unscoped_cannot_bypass_a_persisted_denial(
    scoped_engagement, no_environment_authorization, monkeypatch
):
    """The override documents a *missing* scope, never a narrower one."""
    monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")

    block = _runner(scoped_engagement)._scope_block_reason(f"{OUT_OF_SCOPE}/account/1")
    assert block, (
        "ARGUS_ALLOW_UNSCOPED=1 authorized a target the engagement's persisted "
        "scope denies"
    )

    from tools.effective_scope import resolve_effective_scope

    resolved = resolve_effective_scope(scoped_engagement)
    assert resolved.source == "postgres_authorized_scope", (
        f"scope resolved from {resolved.source!r} while a persisted record exists"
    )
    assert resolved.policy == "allowlist"


def test_removing_the_stored_scope_makes_the_in_scope_action_fail(
    scoped_engagement, no_environment_authorization
):
    _assert_no_env_authorization()
    runner = _runner(scoped_engagement)
    assert runner._scope_block_reason(f"{IN_SCOPE}/account/1") is None

    _set_scope(scoped_engagement, None)

    # A fresh runner, so no cached repository read can mask the deletion.
    block = _runner(scoped_engagement)._scope_block_reason(f"{IN_SCOPE}/account/1")
    assert block, "the in-scope target was still allowed after its scope was removed"


# ── the resolver and the gate agree on one source ────────────────────────


def test_scope_reader_agrees_between_the_service_and_the_resolver(scoped_engagement):
    """One authority, one answer: the column wins for every reader."""
    from orchestrator_pkg.engagement.engagement_service import EngagementService
    from tools.effective_scope import resolve_effective_scope

    service_scope = EngagementService.load_authorized_scope(scoped_engagement)
    assert service_scope == {"domains": ["lab.local"], "ipRanges": []}

    resolved = resolve_effective_scope(scoped_engagement)
    assert resolved.source == "postgres_authorized_scope"
    assert resolved.scope == {"domains": ["lab.local"], "ipRanges": []}


def test_a_metadata_only_scope_is_still_honoured_and_cannot_be_overridden(monkeypatch):
    """The legacy metadata location stays readable, and stays decisive."""
    from database.connection import db_cursor

    engagement_id = _create_engagement(None)
    try:
        with db_cursor() as cursor:
            cursor.execute(
                "UPDATE engagements SET metadata = %s WHERE id = %s",
                (
                    json.dumps(
                        {"authorized_scope": {"domains": ["lab.local"], "ipRanges": []}}
                    ),
                    engagement_id,
                ),
            )
        monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
        block = _runner(engagement_id)._scope_block_reason(f"{OUT_OF_SCOPE}/x")
        assert block, "a legacy metadata scope was bypassed by ARGUS_ALLOW_UNSCOPED"
    finally:
        _delete_engagement(engagement_id)


# ── the shared parser (no database needed) ───────────────────────────────


@pytest.mark.parametrize(
    "value, status",
    [
        ({"domains": ["lab.local"], "ipRanges": []}, "valid"),
        ('{"domains": ["lab.local"], "ipRanges": []}', "valid"),
        ([], "missing"),
        (None, "missing"),
        ("", "missing"),
        ({"domains": [], "ipRanges": []}, "missing"),
        # Corruption: non-empty but unusable. Must never read as "absent".
        ("not json", "invalid"),
        ('"corrupt-scope"', "invalid"),
        ({"unexpected": "shape"}, "invalid"),
        ({"domains": "lab.local", "ipRanges": []}, "invalid"),
    ],
)
def test_persisted_scope_parser(value, status):
    from orchestrator_pkg.engagement.engagement_service import parse_persisted_scope

    assert parse_persisted_scope(value).status == status


def test_persisted_scope_parser_reads_a_legacy_target_list_as_domains():
    """Migration 022 documents a list of allowed targets; it must not vanish."""
    from orchestrator_pkg.engagement.engagement_service import parse_persisted_scope

    assert parse_persisted_scope(["lab.local", "  ", "api.lab.local"]).scope == {
        "domains": ["lab.local", "api.lab.local"],
        "ipRanges": [],
    }


# ── corruption fails closed (real PostgreSQL) ────────────────────────────


def _set_raw_scope(engagement_id: str, raw_json: str) -> None:
    """Write a raw JSONB value, including ones no parser would produce."""
    from database.connection import db_cursor

    with db_cursor() as cursor:
        cursor.execute(
            "UPDATE engagements SET authorized_scope = %s::jsonb WHERE id = %s",
            (raw_json, engagement_id),
        )


@pytest.mark.parametrize(
    "raw, reason",
    [
        ('"corrupt-scope"', "unsupported type"),
        ("42", "unsupported type"),
        ('{"unexpected": "shape"}', "no domains/ipRanges key"),
    ],
)
def test_a_malformed_persisted_scope_denies_execution(
    scoped_engagement, no_environment_authorization, monkeypatch, raw, reason
):
    """A non-empty record that cannot be read is corruption, not absence."""
    # The override is present for the whole test: it must not help.
    monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
    _set_raw_scope(scoped_engagement, raw)

    from tools.effective_scope import resolve_effective_scope

    resolved = resolve_effective_scope(scoped_engagement)
    assert resolved.denied, f"a corrupt record authorized a run ({raw})"
    assert resolved.source == "authorization_unavailable"
    assert resolved.fingerprint

    block = _runner(scoped_engagement)._scope_block_reason(f"{IN_SCOPE}/account/1")
    assert block, "the in-scope target was allowed under a corrupt authorization record"
    assert "unusable" in block or "could not be read" in block


def test_malformed_text_in_the_legacy_metadata_key_denies(
    scoped_engagement, no_environment_authorization, monkeypatch
):
    """The metadata keys are text, so unparseable JSON can live there."""
    from database.connection import db_cursor

    monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
    with db_cursor() as cursor:
        cursor.execute(
            "UPDATE engagements SET authorized_scope = '[]'::jsonb, "
            "metadata = %s::jsonb WHERE id = %s",
            (json.dumps({"authorized_scope": "not-json-at-all"}), scoped_engagement),
        )

    from orchestrator_pkg.engagement.engagement_service import EngagementService
    from tools.effective_scope import resolve_effective_scope

    record = EngagementService.load_authorized_scope_record(scoped_engagement)
    assert record.invalid, "unparseable metadata text was treated as no scope"
    assert resolve_effective_scope(scoped_engagement).denied
    assert _runner(scoped_engagement)._scope_block_reason(f"{IN_SCOPE}/x")


def test_allow_unscoped_cannot_reopen_a_corrupt_record(
    scoped_engagement, no_environment_authorization, monkeypatch
):
    monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
    _set_raw_scope(scoped_engagement, '"corrupt-scope"')

    from tools.effective_scope import resolve_effective_scope

    resolved = resolve_effective_scope(scoped_engagement)
    assert resolved.source == "authorization_unavailable"
    assert not resolved.authorized
    # Even the target the corrupt record used to allow is refused.
    assert _runner(scoped_engagement)._scope_block_reason(f"{IN_SCOPE}/x")


def test_a_read_failure_denies_and_does_not_fall_back(
    scoped_engagement, no_environment_authorization, monkeypatch
):
    """A database outage must not become the environment allowlist."""
    monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
    import tools.effective_scope as effective_scope

    def broken_loader(_engagement_id):
        raise effective_scope.ScopeAuthorityUnavailable("connection refused")

    from tools.scope_config import PersistedScope

    monkeypatch.setattr(
        "orchestrator_pkg.engagement.engagement_service.EngagementService.load_authorized_scope_record",
        staticmethod(
            lambda engagement_id: PersistedScope(
                "unavailable", error="connection refused"
            )
        ),
    )

    resolved = effective_scope.resolve_effective_scope(scoped_engagement)
    assert resolved.source == "authorization_unavailable"
    assert not resolved.authorized

    # The tool gate reads the record through the engagement repository, so break
    # that read too; the gate must deny, not fall back to the run scope.
    import database.repositories.engagement_repository as engagement_repository

    def broken_read(*_args, **_kwargs):
        raise RuntimeError("connection refused")

    monkeypatch.setattr(
        engagement_repository.EngagementRepository, "find_by_id", broken_read
    )
    block = _runner(scoped_engagement)._scope_block_reason(f"{IN_SCOPE}/x")
    assert block, "a read failure allowed a target"
    assert "could not be read" in block


def test_all_readers_reach_the_same_authorization_decision(
    scoped_engagement, no_environment_authorization, monkeypatch
):
    """Service, resolver and tool gate answer with one voice, valid and corrupt."""
    from orchestrator_pkg.engagement.engagement_service import EngagementService
    from tools.effective_scope import resolve_effective_scope

    # Valid: everyone says "the persisted scope is the authority".
    record = EngagementService.load_authorized_scope_record(scoped_engagement)
    resolved = resolve_effective_scope(scoped_engagement)
    runner = _runner(scoped_engagement)
    assert record.valid and resolved.source == "postgres_authorized_scope"
    assert runner._scope_authority().valid
    assert runner._scope_block_reason(f"{IN_SCOPE}/x") is None
    assert runner._scope_block_reason(f"{OUT_OF_SCOPE}/x")

    # Corrupt: everyone denies, even with the unscoped override set.
    monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
    _set_raw_scope(scoped_engagement, '"corrupt-scope"')
    record = EngagementService.load_authorized_scope_record(scoped_engagement)
    resolved = resolve_effective_scope(scoped_engagement)
    fresh = _runner(scoped_engagement)
    assert record.invalid and record.denies
    assert resolved.denied
    assert fresh._scope_authority().invalid
    assert fresh._scope_block_reason(f"{IN_SCOPE}/x")


def test_missing_scope_still_honours_the_documented_development_override(
    no_environment_authorization, monkeypatch
):
    """Requirement 2: an *absent* scope may use the explicit dev behaviour."""
    engagement_id = _create_engagement(None)
    try:
        monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
        from tools.effective_scope import resolve_effective_scope

        resolved = resolve_effective_scope(engagement_id)
        assert resolved.source == "explicit_unscoped_override"
        assert resolved.authorized
    finally:
        _delete_engagement(engagement_id)
