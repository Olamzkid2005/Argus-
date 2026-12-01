"""Independent review of ec1bfc29: can authorization fail OPEN anywhere?

The invariant under test: when the authorization authority cannot be read, the
resolver must answer "unavailable" and nothing must widen that answer — not the
environment allowlist, not ARGUS_ALLOW_UNSCOPED, not a validator constructed by
a caller.

Run from argus-workers with DATABASE_URL set/cleared as noted.
"""


import pytest

from tools.effective_scope import (
    POLICY_UNSCOPED,
    SOURCE_ENVIRONMENT,
    SOURCE_UNAVAILABLE,
    SOURCE_UNSCOPED,
    ScopeAuthorityUnavailable,
    resolve_effective_scope,
)
from tools.scope_validator import ScopeValidator


@pytest.fixture()
def env(monkeypatch):
    def apply(**values):
        for key in ("ARGUS_SCOPE_MODE", "ARGUS_ALLOWED_TARGETS", "ARGUS_ALLOW_UNSCOPED"):
            monkeypatch.delenv(key, raising=False)
        for key, value in values.items():
            monkeypatch.setenv(key, value)

    return apply


def denies(validator, target="https://api.test/login") -> bool:
    from exceptions import ScopeViolationError

    try:
        validator.validate_target(target)
    except ScopeViolationError:
        return True
    return False


def test_readable_allowlist_is_the_baseline(env):
    """Control: the machinery does allow a declared, readable scope."""
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="api.test")
    effective = resolve_effective_scope("ENG-local", loader=lambda _id: None)
    assert effective.source == SOURCE_ENVIRONMENT
    validator = ScopeValidator(
        "ENG-local", effective.scope, scope_resolved=True, policy=effective.policy
    )
    assert denies(validator) is False


def test_unavailable_authority_is_not_widened_by_the_environment(env):
    """The fail-open case: DB down, allowlist present, opt-in set."""
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="api.test", ARGUS_ALLOW_UNSCOPED="1")

    def broken(_id):
        raise ScopeAuthorityUnavailable("connection refused")

    effective = resolve_effective_scope("eng-1", loader=broken)

    assert effective.source == SOURCE_UNAVAILABLE
    assert effective.denied is True
    validator = ScopeValidator(
        "eng-1", effective.scope, scope_resolved=True, policy=effective.policy
    )
    assert denies(validator) is True


def test_an_unexpected_loader_error_also_fails_closed(env):
    """A loader bug must not read as 'no scope configured'."""
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="api.test", ARGUS_ALLOW_UNSCOPED="1")

    def broken(_id):
        raise RuntimeError("unexpected")

    effective = resolve_effective_scope("eng-1", loader=broken)

    assert effective.source == SOURCE_UNAVAILABLE
    assert denies(
        ScopeValidator("eng-1", effective.scope, scope_resolved=True, policy=effective.policy)
    )


def test_a_real_database_outage_raises_instead_of_returning_none(monkeypatch):
    """The regression: the old loader swallowed the error and returned None."""
    import uuid

    import database.connection as connection
    import tools.effective_scope as effective_scope

    class Boom(Exception):
        pgcode = "08006"  # connection_failure

    def failing_cursor(*_a, **_k):
        raise Boom("connection refused")

    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@127.0.0.1:1/db")
    monkeypatch.setattr(connection, "db_cursor", failing_cursor)
    monkeypatch.setattr(connection, "local_mode_active", lambda: False)

    engagement = str(uuid.uuid4())
    with pytest.raises(ScopeAuthorityUnavailable):
        effective_scope._load_recorded_scope(engagement)


def test_an_outage_never_falls_back_to_an_allowlist(env, monkeypatch):
    """End to end through the resolver with the database unreachable."""
    import uuid

    import database.connection as connection

    class Boom(Exception):
        pgcode = "08006"

    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@127.0.0.1:1/db")
    monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "api.test")
    monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
    monkeypatch.setattr(connection, "db_cursor", lambda *_a, **_k: (_ for _ in ()).throw(Boom("refused")))
    monkeypatch.setattr(connection, "local_mode_active", lambda: False)

    effective = resolve_effective_scope(str(uuid.uuid4()))

    assert effective.source == SOURCE_UNAVAILABLE
    assert effective.scope == {"domains": [], "ipRanges": []}
    assert effective.denied is True


def test_a_local_engagement_id_is_not_an_outage(env):
    """Local ids are not UUIDs: absence is known, so the allowlist may apply."""
    env(ARGUS_SCOPE_MODE="allowlist", ARGUS_ALLOWED_TARGETS="api.test")
    effective = resolve_effective_scope("ENG-muofqp0u-1m")
    assert effective.source == SOURCE_ENVIRONMENT


def test_a_resolved_deny_all_is_not_reopened_by_the_opt_in(env):
    env(ARGUS_ALLOW_UNSCOPED="1")
    validator = ScopeValidator("ENG-local", {}, scope_resolved=True, policy="deny_all")
    assert denies(validator) is True


def test_a_resolved_unscoped_override_still_allows(env):
    """The opt-in is legitimate only as its own resolved source."""
    env(ARGUS_ALLOW_UNSCOPED="1")
    effective = resolve_effective_scope("ENG-local", loader=lambda _id: None)
    assert effective.source == SOURCE_UNSCOPED
    validator = ScopeValidator(
        "ENG-local", effective.scope, scope_resolved=True, policy=POLICY_UNSCOPED
    )
    assert denies(validator) is False


def test_scope_resolved_without_a_policy_fails_closed(env):
    """A caller that forgets the policy must not get the environment flag."""
    env(ARGUS_ALLOW_UNSCOPED="1")
    validator = ScopeValidator("ENG-local", {}, scope_resolved=True)
    assert denies(validator) is True
