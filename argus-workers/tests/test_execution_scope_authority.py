"""One resolved scope authority for AEE, covering every authorization source.

These tests exercise the validator itself: explicit scope, the engagement's
recorded/environment authority, the published run scope, deny-all, an
unreadable authority, and isolation between scopes. The orchestrator tests in
``test_orchestrator_deterministic_boundary.py`` prove the same validator is the
one the real deterministic paths reach their tools behind.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from exceptions import ScopeViolationError
from tools.effective_scope import (
    POLICY_DENY_ALL,
    SOURCE_UNAVAILABLE,
    EffectiveScope,
    scope_fingerprint,
)
from tools.scope_validator import build_execution_scope_validator

ENGAGEMENT = "scope-authority-local"


@pytest.fixture(autouse=True)
def _clean_scope_env(monkeypatch):
    for name in (
        "ARGUS_ALLOW_UNSCOPED",
        "ARGUS_SCOPE_MODE",
        "ARGUS_ALLOWED_TARGETS",
        "ARGUS_BLOCKED_TARGETS",
    ):
        monkeypatch.delenv(name, raising=False)


def _denies(validator, target: str) -> bool:
    with pytest.raises(ScopeViolationError):
        validator.validate_target(target)
    return True


class TestExplicitScope:
    def test_explicit_authorized_scope_allows_only_its_domains(self):
        validator = build_execution_scope_validator(
            ENGAGEMENT, authorized_scope={"domains": ["example.com"], "ipRanges": []}
        )

        assert validator.validate_target("https://example.com") is True
        assert validator.source == "explicit_authorized_scope"
        assert _denies(validator, "https://evil.test")

    def test_empty_explicit_scope_fails_closed(self):
        validator = build_execution_scope_validator(
            ENGAGEMENT, authorized_scope={"domains": [], "ipRanges": []}
        )

        assert _denies(validator, "https://example.com")


class TestRunScope:
    def test_run_scope_authorizes_when_no_recorded_scope_exists(self):
        validator = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "allowlist",
                "allowed_targets": ["example.com"],
                "blocked_targets": [],
            },
        )

        assert validator.validate_target("https://example.com") is True
        assert _denies(validator, "https://evil.test")

    def test_blocked_target_wins_over_allowed_target(self):
        validator = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "allowlist",
                "allowed_targets": ["example.com"],
                "blocked_targets": ["admin.example.com"],
            },
        )

        assert validator.validate_target("https://example.com") is True
        assert _denies(validator, "https://admin.example.com")

    def test_run_scope_cache_key_changes_with_the_scope(self):
        first = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "allowlist",
                "allowed_targets": ["example.com"],
                "blocked_targets": [],
            },
        )
        second = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "allowlist",
                "allowed_targets": ["other.test"],
                "blocked_targets": [],
            },
        )

        assert first.cache_key != second.cache_key


class TestExplicitEmptyScope:
    """An explicit ``{}`` authorizes nothing and is never replaced.

    ``None`` (no scope supplied) and ``{}`` (a scope that authorizes nothing)
    are different statements; the empty one must not fall through to the
    environment allowlist, ``ARGUS_ALLOW_UNSCOPED``, or the run scope.
    """

    def test_empty_explicit_scope_ignores_the_environment_allowlist(self, monkeypatch):
        monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
        # This allowlist would authorize the target on its own.
        monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "example.com")

        validator = build_execution_scope_validator(ENGAGEMENT, authorized_scope={})

        assert validator.source == "explicit_authorized_scope"
        assert _denies(validator, "https://example.com")

    def test_empty_explicit_scope_ignores_the_unscoped_override(self, monkeypatch):
        monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")

        validator = build_execution_scope_validator(ENGAGEMENT, authorized_scope={})

        assert _denies(validator, "https://example.com")

    def test_empty_explicit_scope_is_not_reopened_by_an_open_run_scope(self):
        validator = build_execution_scope_validator(
            ENGAGEMENT,
            authorized_scope={},
            run_scope={"mode": "open", "allowed_targets": [], "blocked_targets": []},
        )

        assert _denies(validator, "https://example.com")

    def test_empty_explicit_scope_is_enforced_by_validate_safe_target(self):
        validator = build_execution_scope_validator(ENGAGEMENT, authorized_scope={})

        with pytest.raises(ScopeViolationError):
            validator.validate_safe_target("https://example.com")

    def test_empty_explicit_scope_and_no_scope_supplied_differ(self, monkeypatch):
        monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")

        omitted = build_execution_scope_validator(ENGAGEMENT)
        explicit_empty = build_execution_scope_validator(ENGAGEMENT, authorized_scope={})

        assert omitted.validate_target("https://example.com") is True
        assert _denies(explicit_empty, "https://example.com")
        assert omitted.cache_key != explicit_empty.cache_key


class TestEmptyRunAllowlist:
    """A supplied run scope stays authoritative even with empty lists."""

    def test_empty_run_allowlist_denies_despite_the_unscoped_override(self, monkeypatch):
        monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")

        validator = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "allowlist",
                "allowed_targets": [],
                "blocked_targets": [],
            },
        )

        assert _denies(validator, "https://example.com")

    def test_empty_run_allowlist_denies_despite_the_environment_allowlist(
        self, monkeypatch
    ):
        monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
        monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "example.com")

        validator = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "allowlist",
                "allowed_targets": [],
                "blocked_targets": [],
            },
        )

        assert _denies(validator, "https://example.com")

    def test_non_empty_run_allowlist_still_authorizes_its_targets(self, monkeypatch):
        monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")

        validator = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "allowlist",
                "allowed_targets": ["example.com"],
                "blocked_targets": [],
            },
        )

        assert validator.validate_target("https://example.com") is True
        assert _denies(validator, "https://evil.test")

    def test_legacy_open_run_scope_denies_unscoped_target(self):
        validator = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={"mode": "open", "allowed_targets": [], "blocked_targets": []},
        )

        assert _denies(validator, "https://anything.test")

    def test_legacy_warn_run_scope_denies_unscoped_target(self):
        validator = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={"mode": "warn", "allowed_targets": [], "blocked_targets": []},
        )

        assert _denies(validator, "https://anything.test")

    def test_legacy_warn_run_scope_enforces_allowlist_and_blocked_targets(self):
        validator = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "warn",
                "allowed_targets": ["example.com"],
                "blocked_targets": ["*admin.example.com*"],
            },
        )

        assert validator.validate_target("https://example.com") is True
        assert _denies(validator, "https://evil.example.com")
        assert _denies(validator, "https://admin.example.com")

    def test_empty_run_allowlist_changes_the_cache_key(self):
        omitted = build_execution_scope_validator(ENGAGEMENT)
        empty = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "allowlist",
                "allowed_targets": [],
                "blocked_targets": [],
            },
        )

        assert omitted.cache_key != empty.cache_key


class TestRunScopeModes:
    """A run scope's mode is canonicalized, and an unknown mode fails closed.

    ``enforce`` is one of the repository's allowlist modes
    (``tools.scope_config.ALLOWLIST_MODES``). Forwarding it raw let the
    shared helper read it as warn-and-allow, which is the opposite of what a
    strict mode declares.
    """

    def test_enforce_mode_authorizes_its_allowlisted_target(self):
        validator = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "enforce",
                "allowed_targets": ["example.com"],
                "blocked_targets": [],
            },
        )

        assert validator.validate_target("https://example.com") is True

    def test_enforce_mode_rejects_an_unauthorized_target(self):
        validator = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "enforce",
                "allowed_targets": ["example.com"],
                "blocked_targets": [],
            },
        )

        assert _denies(validator, "https://evil.test")

    def test_enforce_mode_with_an_empty_allowlist_rejects_every_target(
        self, monkeypatch
    ):
        monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
        monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
        monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "example.com")

        validator = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "enforce",
                "allowed_targets": [],
                "blocked_targets": [],
            },
        )

        assert _denies(validator, "https://example.com")

    def test_enforce_mode_still_enforces_blocked_targets(self):
        validator = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "enforce",
                "allowed_targets": ["example.com"],
                "blocked_targets": ["*admin.example.com*"],
            },
        )

        assert validator.validate_target("https://example.com") is True
        assert _denies(validator, "https://admin.example.com")

    def test_warn_mode_denies_an_unlisted_target(self):
        validator = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "warn",
                "allowed_targets": ["example.com"],
                "blocked_targets": [],
            },
        )

        assert _denies(validator, "https://evil.test")

    def test_open_mode_denies_unscoped_targets(self):
        validator = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={"mode": "open", "allowed_targets": [], "blocked_targets": []},
        )

        assert _denies(validator, "https://anything.test")

    def test_unsupported_mode_fails_closed(self):
        validator = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "audit",
                "allowed_targets": ["example.com"],
                "blocked_targets": [],
            },
        )

        # The allowlist would permit it, but the mode cannot be read.
        with pytest.raises(ScopeViolationError, match="not a supported enforcement mode"):
            validator.validate_target("https://example.com")

    def test_enforce_and_allowlist_modes_share_one_cache_key(self):
        enforce = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "enforce",
                "allowed_targets": ["example.com"],
                "blocked_targets": [],
            },
        )
        allowlist = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "allowlist",
                "allowed_targets": ["example.com"],
                "blocked_targets": [],
            },
        )

        # One authority, one cache key: ``enforce`` is the canonical allowlist.
        assert enforce.cache_key == allowlist.cache_key
        assert "enforce" not in enforce.cache_key

    def test_unsupported_mode_changes_the_cache_key(self):
        unsupported = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "audit",
                "allowed_targets": ["example.com"],
                "blocked_targets": [],
            },
        )
        allowlist = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "allowlist",
                "allowed_targets": ["example.com"],
                "blocked_targets": [],
            },
        )

        assert unsupported.cache_key != allowlist.cache_key


class TestFailClosed:
    def test_no_authority_at_all_denies_every_target(self):
        validator = build_execution_scope_validator(ENGAGEMENT)

        assert _denies(validator, "https://example.com")

    def test_unreadable_authority_does_not_fall_back_to_the_run_scope(self):
        unavailable = EffectiveScope(
            engagement_id=ENGAGEMENT,
            policy=POLICY_DENY_ALL,
            source=SOURCE_UNAVAILABLE,
            scope={"domains": [], "ipRanges": []},
            fingerprint=scope_fingerprint(
                POLICY_DENY_ALL, {"domains": [], "ipRanges": []}
            ),
            error="database unavailable",
        )
        with patch(
            "tools.effective_scope.resolve_effective_scope",
            return_value=unavailable,
        ):
            validator = build_execution_scope_validator(
                ENGAGEMENT,
                run_scope={
                    "mode": "allowlist",
                    "allowed_targets": ["example.com"],
                    "blocked_targets": [],
                },
            )

        # The run scope would allow it, but an outage must stay fail-closed.
        assert _denies(validator, "https://example.com")


class TestEnvironmentAuthority:
    def test_environment_allowlist_is_used_when_no_recorded_scope_exists(self, monkeypatch):
        monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
        monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "example.com")

        validator = build_execution_scope_validator(ENGAGEMENT)

        assert validator.validate_target("https://example.com") is True
        assert _denies(validator, "https://evil.test")

    def test_explicit_unscoped_override_allows_scanning(self, monkeypatch):
        monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")

        validator = build_execution_scope_validator(ENGAGEMENT)

        assert validator.validate_target("https://anything.test") is True


class TestIsolation:
    def test_one_engagements_scope_cannot_authorize_another(self):
        first = build_execution_scope_validator(
            "engagement-one", authorized_scope={"domains": ["one.test"], "ipRanges": []}
        )
        second = build_execution_scope_validator(
            "engagement-two", authorized_scope={"domains": ["two.test"], "ipRanges": []}
        )

        assert first.validate_target("https://one.test") is True
        assert second.validate_target("https://two.test") is True
        assert _denies(first, "https://two.test")
        assert _denies(second, "https://one.test")

    def test_sequential_scope_changes_do_not_reuse_the_old_authority(self):
        old = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "allowlist",
                "allowed_targets": ["old.test"],
                "blocked_targets": [],
            },
        )
        new = build_execution_scope_validator(
            ENGAGEMENT,
            run_scope={
                "mode": "allowlist",
                "allowed_targets": ["new.test"],
                "blocked_targets": [],
            },
        )

        assert old.validate_target("https://old.test") is True
        assert _denies(new, "https://old.test")
        assert new.validate_target("https://new.test") is True
        assert _denies(old, "https://new.test")
