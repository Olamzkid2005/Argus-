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
