"""The effective-scope resolver: one authority, five distinguishable answers.

Recovery depends on telling these apart, so each is tested: a recorded scope, a
declared environment allowlist, an explicit unscoped override, deny-all, and an
authorization authority that cannot be read. The last one must never masquerade
as any of the others — least of all as a fallback to the environment allowlist.
"""

from __future__ import annotations

import pytest

from tools.effective_scope import (
    POLICY_ALLOWLIST,
    POLICY_DENY_ALL,
    POLICY_UNSCOPED,
    REFERENCE_SCHEMA_VERSION,
    SOURCE_DENY_ALL,
    SOURCE_ENVIRONMENT,
    SOURCE_POSTGRES,
    SOURCE_UNAVAILABLE,
    SOURCE_UNSCOPED,
    ScopeAuthorityUnavailable,
    compare_scope_reference,
    normalize_scope,
    parse_environment_allowlist,
    resolve_effective_scope,
    scope_fingerprint,
)


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    for name in (
        "ARGUS_SCOPE_MODE",
        "ARGUS_ALLOWED_TARGETS",
        "ARGUS_ALLOW_UNSCOPED",
        "ARGUS_LOCAL_MODE",
        "DATABASE_URL",
    ):
        monkeypatch.delenv(name, raising=False)


def test_postgres_scope_wins_over_the_environment(monkeypatch):
    monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "env.test")

    effective = resolve_effective_scope(
        "eng-1", loader=lambda _id: {"domains": ["API.test"], "ipRanges": []}
    )

    assert effective.source == SOURCE_POSTGRES
    assert effective.policy == POLICY_ALLOWLIST
    assert effective.scope["domains"] == ["api.test"]
    assert effective.authorized is True
    assert effective.reference() == {
        "schema_version": REFERENCE_SCHEMA_VERSION,
        "engagement_id": "eng-1",
        "source": SOURCE_POSTGRES,
        "policy": POLICY_ALLOWLIST,
        "fingerprint": scope_fingerprint(POLICY_ALLOWLIST, effective.scope),
    }


def test_environment_allowlist_is_used_when_no_scope_is_recorded(monkeypatch):
    monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "api.test, 10.0.0.0/24")

    effective = resolve_effective_scope("ENG-local-1", loader=lambda _id: None)

    assert effective.source == SOURCE_ENVIRONMENT
    assert effective.scope == {"domains": ["api.test"], "ipRanges": ["10.0.0.0/24"]}
    assert effective.authorized is True


def test_environment_allowlist_requires_an_allowlist_mode(monkeypatch):
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "api.test")

    effective = resolve_effective_scope("ENG-local-1", loader=lambda _id: None)

    assert effective.source == SOURCE_DENY_ALL
    assert effective.authorized is False
    assert effective.scope == {"domains": [], "ipRanges": []}


def test_unscoped_override_is_its_own_source(monkeypatch):
    monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")

    effective = resolve_effective_scope("ENG-local-1", loader=lambda _id: None)

    assert effective.source == SOURCE_UNSCOPED
    assert effective.policy == POLICY_UNSCOPED
    assert effective.authorized is True
    # An empty allowlist must not fingerprint like the override.
    assert effective.fingerprint != scope_fingerprint(POLICY_ALLOWLIST, effective.scope)


def test_explicit_deny_all_when_nothing_is_configured():
    effective = resolve_effective_scope("ENG-local-1", loader=lambda _id: None)

    assert effective.source == SOURCE_DENY_ALL
    assert effective.policy == POLICY_DENY_ALL
    assert effective.authorized is False


def test_an_unreadable_authority_is_not_a_missing_scope(monkeypatch):
    monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "would-be-a-wider-scope.test")

    def broken(_engagement_id):
        raise ScopeAuthorityUnavailable("connection refused")

    effective = resolve_effective_scope("eng-1", loader=broken)

    assert effective.source == SOURCE_UNAVAILABLE
    assert effective.authorized is False
    assert "connection refused" in effective.error
    # Critically, the environment allowlist is NOT substituted.
    assert effective.scope == {"domains": [], "ipRanges": []}
    assert "would-be-a-wider-scope.test" not in str(effective.reference())


def test_an_unexpected_loader_error_still_fails_closed():
    def broken(_engagement_id):
        raise RuntimeError("pool exhausted")

    effective = resolve_effective_scope("eng-1", loader=broken)

    assert effective.source == SOURCE_UNAVAILABLE
    assert effective.authorized is False


def test_scope_normalization_is_canonical():
    a = normalize_scope({"domains": ["API.Test", "api.test"], "ipRanges": ["10.0.0.1/24"]})
    b = normalize_scope('{"ipRanges": ["10.0.0.0/24"], "domains": ["api.test"]}')
    c = normalize_scope({"domains": ["api.test "], "ipRanges": []})

    assert a == b == {"domains": ["api.test"], "ipRanges": ["10.0.0.0/24"]}
    assert c["domains"] == ["api.test"]
    assert scope_fingerprint(POLICY_ALLOWLIST, a) == scope_fingerprint(
        POLICY_ALLOWLIST, b
    )


def test_environment_parser_handles_urls_cidrs_and_ips(monkeypatch):
    monkeypatch.setenv("ARGUS_SCOPE_MODE", "enforce")
    monkeypatch.setenv(
        "ARGUS_ALLOWED_TARGETS",
        "https://one.test, two.test:8443 192.168.1.0/24, *.wild.test, 10.1.2.3",
    )

    scope = parse_environment_allowlist()

    assert scope["domains"] == ["*.wild.test", "one.test", "two.test"]
    assert scope["ipRanges"] == ["10.1.2.3/32", "192.168.1.0/24"]


def test_compare_accepts_an_unchanged_reference():
    current = resolve_effective_scope(
        "eng-1", loader=lambda _id: {"domains": ["api.test"], "ipRanges": []}
    )

    same, reason = compare_scope_reference(current.reference(), current)

    assert same is True
    assert "unchanged" in reason


@pytest.mark.parametrize(
    "saved",
    [
        None,
        {},
        {"schema_version": REFERENCE_SCHEMA_VERSION},
        {"schema_version": 99, "fingerprint": "sha256:x", "source": SOURCE_POSTGRES},
    ],
)
def test_compare_refuses_an_unverifiable_reference(saved):
    current = resolve_effective_scope(
        "eng-1", loader=lambda _id: {"domains": ["api.test"], "ipRanges": []}
    )

    same, reason = compare_scope_reference(saved, current)

    assert same is False
    assert reason


def test_compare_refuses_a_changed_scope(monkeypatch):
    first = resolve_effective_scope(
        "eng-1", loader=lambda _id: {"domains": ["api.test"], "ipRanges": []}
    )
    second = resolve_effective_scope(
        "eng-1",
        loader=lambda _id: {"domains": ["api.test", "more.test"], "ipRanges": []},
    )

    same, reason = compare_scope_reference(first.reference(), second)

    assert same is False
    assert "authorization changed" in reason


def test_compare_refuses_when_the_authority_disappears():
    saved = resolve_effective_scope(
        "eng-1", loader=lambda _id: {"domains": ["api.test"], "ipRanges": []}
    ).reference()

    def broken(_engagement_id):
        raise ScopeAuthorityUnavailable("connection refused")

    current = resolve_effective_scope("eng-1", loader=broken)
    same, reason = compare_scope_reference(saved, current)

    assert same is False
    assert "authority unavailable" in reason


def test_unscoped_override_does_not_open_an_unavailable_authority(monkeypatch):
    """The reviewer's case: ARGUS_ALLOW_UNSCOPED=1 must not widen a deny-all."""
    from exceptions import ScopeViolationError
    from tools.effective_scope import POLICY_DENY_ALL
    from tools.scope_validator import ScopeValidator

    monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")

    def broken(_engagement_id):
        raise ScopeAuthorityUnavailable("connection refused")

    effective = resolve_effective_scope("eng-1", loader=broken)
    assert effective.source == SOURCE_UNAVAILABLE

    validator = ScopeValidator(
        "eng-1", effective.scope, scope_resolved=True, policy=effective.policy
    )
    with pytest.raises(ScopeViolationError):
        validator.validate_target("https://api.test/login")
    # With nothing recorded, the flag is exactly what it says: an explicit
    # override. It allows by design -- but only as its own resolved source.
    override = resolve_effective_scope("ENG-local", loader=lambda _id: None)
    assert override.source == SOURCE_UNSCOPED
    assert override.authorized is True
    # A deny-all resolution (flag off) stays closed even when the environment
    # would otherwise accept anything.
    monkeypatch.delenv("ARGUS_ALLOW_UNSCOPED", raising=False)
    deny_all = resolve_effective_scope("ENG-local", loader=lambda _id: None)
    assert deny_all.policy == POLICY_DENY_ALL
    with pytest.raises(ScopeViolationError):
        ScopeValidator(
            "ENG-local", deny_all.scope, scope_resolved=True, policy=deny_all.policy
        ).validate_target("https://api.test/login")


def test_authorization_entry_point_refuses_without_a_scope(monkeypatch):
    """scope_validator_for_engagement must not run tools unscoped."""
    from exceptions import ScopeViolationError
    from mcp_server import scope_validator_for_engagement

    monkeypatch.delenv("ARGUS_ALLOWED_TARGETS", raising=False)
    monkeypatch.delenv("ARGUS_ALLOW_UNSCOPED", raising=False)

    validator = scope_validator_for_engagement("ENG-unscoped")
    with pytest.raises(ScopeViolationError):
        validator.validate_target("https://api.test/login")


def test_scope_validator_shares_the_environment_parser(monkeypatch):
    from tools.scope_validator import ScopeValidator

    monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "api.test")

    assert ScopeValidator._scope_from_environment() == parse_environment_allowlist()


def test_a_resolved_validator_does_not_re_resolve_itself(monkeypatch):
    from exceptions import ScopeViolationError
    from tools.scope_validator import ScopeValidator

    # The environment would allow api.test, but a caller that already resolved
    # deny-all must stay deny-all rather than picking a different source.
    monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "api.test")

    validator = ScopeValidator("eng-1", {}, scope_resolved=True)

    with pytest.raises(ScopeViolationError):
        validator.validate_target("https://api.test/login")
