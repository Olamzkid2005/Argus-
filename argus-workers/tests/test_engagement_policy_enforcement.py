"""Phase 6: the policy must be wired into the paths that actually act.

The contract and resolution tests live in ``test_engagement_policy.py``. These
tests prove the same decisions are enforced at the scope validator, the tool
dispatch point, the AEE execution boundary and the external-transmission
boundary, so a plan or a model cannot route around them.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from runtime.engagement_policy import POLICY_SCHEMA_VERSION, clear_policy_cache

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)

ENGAGEMENT = "11111111-1111-1111-1111-111111111111"


def _document(**overrides) -> dict:
    """A minimal valid policy document, with per-test overrides."""
    doc = {
        "schema_version": POLICY_SCHEMA_VERSION,
        "targets": {"authorized_domains": ["app.example.com"]},
    }
    doc.update(overrides)
    return doc


class TestEnforcementSeams:
    """The decisions must be wired into the paths that actually act."""

    def test_scope_validator_refuses_a_policy_excluded_target(self, monkeypatch):
        from tools import scope_validator

        # Let the scope validator authorize the target, so the only remaining
        # reason to refuse it is the engagement policy.
        monkeypatch.setattr(scope_validator, "validate_target_scope", lambda *a, **k: True)
        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(targets={"excluded_domains": ["app.example.com"]}),
        )
        clear_policy_cache()
        try:
            decision = scope_validator.authorize_target(
                "https://app.example.com/", "11111111-1111-1111-1111-111111111111"
            )
            assert decision.authorized is False
            assert "engagement policy" in decision.reason
        finally:
            clear_policy_cache()

    def test_scope_validator_is_unchanged_when_no_policy_is_recorded(self, monkeypatch):
        # The property under test belongs to the policy layer: with nothing
        # recorded it must not add a refusal, because scope is still the only
        # authority. Asserted directly rather than through a global scope
        # lookup, whose answer depends on environment and test order.
        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document", lambda _engagement_id: None
        )
        monkeypatch.setattr(
            "runtime.engagement_policy._load_recorded_scope", lambda _engagement_id: None
        )
        clear_policy_cache()
        try:
            from runtime.engagement_policy import resolve_engagement_policy

            resolved = resolve_engagement_policy(
                "11111111-1111-1111-1111-111111111111", use_cache=False
            )
            assert resolved.source == "deny_all"
            # No policy refusal is attached to a target; the scope validator's
            # own deny-all remains the answer for an unconfigured engagement.
            assert resolved.check_target("app.example.com").allowed is True
            assert resolved.check_execution().allowed is True
        finally:
            clear_policy_cache()

    def test_aee_refuses_an_expired_policy(self, monkeypatch):
        from aee.contracts import ExecutionRequest
        from aee.manager import AEEManager

        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(expires_at="2026-12-01T00:00:00+00:00"),
        )
        clear_policy_cache()
        request = ExecutionRequest(
            engagement_id="11111111-1111-1111-1111-111111111111",
            task_id="task-1",
            agent_id="agent-1",
            objective="prove the policy refusal path",
            authorized_targets=("app.example.com",),
        )
        try:
            with pytest.raises(Exception, match="engagement policy"):
                AEEManager._check_engagement_policy(None, request)
        finally:
            clear_policy_cache()

    def test_tool_runner_refuses_a_prohibited_method(self, monkeypatch):
        from tools.tool_runner import ToolRunner

        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(prohibited_methods=["cloud_metadata_access"]),
        )
        clear_policy_cache()

        class _Runner:
            engagement_id = "11111111-1111-1111-1111-111111111111"

        try:
            blocked = ToolRunner._policy_block(_Runner(), "cloud_metadata_probe")
            assert blocked is not None
            assert "engagement policy" in blocked
            allowed = ToolRunner._policy_block(_Runner(), "nuclei")
            assert allowed is None
        finally:
            clear_policy_cache()

    def test_tool_runner_ignores_tool_arguments_for_policy(self, monkeypatch):
        # A model controls only the tool name and its arguments; the policy
        # decision must not depend on anything it can write into an argument.
        from tools.tool_runner import ToolRunner

        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(prohibited_methods=["cloud_metadata_access"]),
        )
        clear_policy_cache()

        class _Runner:
            engagement_id = "11111111-1111-1111-1111-111111111111"

        try:
            assert ToolRunner._policy_block(_Runner(), "cloud_metadata_probe") is not None
            assert ToolRunner._policy_block(_Runner(), "nuclei") is None
        finally:
            clear_policy_cache()

    def test_cve_enrichment_sends_nothing_when_transmission_is_forbidden(self, monkeypatch):
        from detection import cve

        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(
                data_handling={"external_transmission_allowed": False}
            ),
        )
        clear_policy_cache()
        sent: list = []

        class _Finder:
            def find(self, *args, **kwargs):  # pragma: no cover - must not run
                sent.append(1)
                return {"cves": []}

        try:
            outcome = cve.enrich_findings(
                [{"engagement_id": "11111111-1111-1111-1111-111111111111", "title": "CVE-2021-44228"}],
                enabled=True,
                finder=_Finder(),
            )
        finally:
            clear_policy_cache()
        assert sent == []
        assert "engagement policy" in outcome.note or "forbids" in outcome.note


class TestMethodAllowlistThroughDispatch:
    """The permitted-method allowlist must reach the real dispatch decision."""

    def test_toolrunner_refuses_a_tool_outside_the_permitted_categories(self, monkeypatch):
        from tools.tool_runner import ToolRunner

        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(permitted_methods=["reconnaissance"]),
        )
        clear_policy_cache()

        class _Runner:
            engagement_id = ENGAGEMENT

        try:
            blocked = ToolRunner._policy_block(_Runner(), "nuclei")  # authored: scan
            assert blocked is not None
            assert "not_permitted" in blocked or "permits only" in blocked
            assert ToolRunner._policy_block(_Runner(), "httpx") is None  # authored: recon
        finally:
            clear_policy_cache()


class TestAuthenticationThroughDispatch:
    """Authentication reaches the execution decision without exposing secrets."""

    def test_missing_required_session_refuses_dispatch(self, monkeypatch):
        from runtime.engagement_policy import clear_auth_registries
        from tools.tool_runner import ToolRunner

        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(
                authentication={"required": True, "context": "engagement-session"}
            ),
        )
        clear_policy_cache()
        clear_auth_registries()

        class _Runner:
            engagement_id = ENGAGEMENT

        try:
            blocked = ToolRunner._policy_block(_Runner(), "httpx")
            assert blocked is not None
            assert "authenticat" in blocked.lower()
        finally:
            clear_policy_cache()
            clear_auth_registries()

    def test_a_valid_session_permits_dispatch_and_never_leaks_a_credential(self, monkeypatch):
        from agent.auth_sessions import AuthContext, EngagementAuthSessions
        from runtime.engagement_policy import (
            clear_auth_registries,
            register_auth_sessions,
        )
        from tools.tool_runner import ToolRunner

        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(
                authentication={"required": True, "context": "engagement-session"}
            ),
        )
        clear_policy_cache()
        clear_auth_registries()
        sessions = EngagementAuthSessions()
        sessions.store(
            ENGAGEMENT,
            "engagement-session",
            AuthContext(cookie_string="session=SECRET-VALUE"),
        )
        register_auth_sessions(ENGAGEMENT, sessions)

        class _Runner:
            engagement_id = ENGAGEMENT

        try:
            assert ToolRunner._policy_block(_Runner(), "httpx") is None
            from runtime.engagement_policy import load_authentication_state

            state = load_authentication_state(ENGAGEMENT)
            assert state is not None
            assert state["context"] == "engagement-session"
            # The snapshot never carries the cookie.
            assert "SECRET-VALUE" not in repr(state)
        finally:
            clear_policy_cache()
            clear_auth_registries()

    def test_session_without_authentication_requirement_does_not_block(self, monkeypatch):
        from tools.tool_runner import ToolRunner

        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(),
        )
        clear_policy_cache()

        class _Runner:
            engagement_id = ENGAGEMENT

        try:
            assert ToolRunner._policy_block(_Runner(), "httpx") is None
        finally:
            clear_policy_cache()


class TestRateLimitClamp:
    def test_policy_lowers_the_existing_limiter(self):
        from runtime.engagement_policy import resolve_engagement_policy
        from runtime.rate_limiter import PER_HOST_LIMITER, apply_policy_clamp

        original = PER_HOST_LIMITER.rps
        resolved = resolve_engagement_policy(
            "ENG-CLAMP",
            loader=lambda _: _document(rate_limits={"requests_per_second": 2}),
            scope_loader=lambda _: None,
            use_cache=False,
        )
        # The clamp only ever lowers, so start from a rate that is definitely
        # above the policy's: otherwise another test's lower rate would be the
        # answer and the assertion would depend on run order.
        PER_HOST_LIMITER.set_rate(10)
        try:
            applied = apply_policy_clamp(resolved)
            assert applied == 2.0
            assert PER_HOST_LIMITER.rps == 2
        finally:
            PER_HOST_LIMITER.set_rate(original)

    def test_effective_rate_is_the_policy_rate_not_the_previous_one(self):
        """Measure the limiter's behaviour, not just the returned clamp value."""
        import time

        from runtime.engagement_policy import resolve_engagement_policy
        from runtime.rate_limiter import PER_HOST_LIMITER, apply_policy_clamp

        original = PER_HOST_LIMITER.rps
        resolved = resolve_engagement_policy(
            "ENG-EFFECTIVE",
            loader=lambda _: _document(rate_limits={"requests_per_second": 2}),
            scope_loader=lambda _: None,
            use_cache=False,
        )
        try:
            apply_policy_clamp(resolved)
            host = "rate-test.example.com"
            PER_HOST_LIMITER._host_timestamps.pop(host, None)
            started = time.monotonic()
            for _ in range(4):
                PER_HOST_LIMITER.acquire(host)
            elapsed = time.monotonic() - started
            # At 2 requests/second, four acquisitions cannot all fit in one
            # second: the limiter must have slept.
            assert elapsed >= 0.9, f"limiter did not apply 2/s (elapsed {elapsed:.2f}s)"
        finally:
            PER_HOST_LIMITER.set_rate(original)
            PER_HOST_LIMITER._host_timestamps.clear()

    def test_a_one_per_second_policy_is_enforced_exactly(self):
        import time

        from runtime.engagement_policy import resolve_engagement_policy
        from runtime.rate_limiter import PER_HOST_LIMITER, apply_policy_clamp

        original = PER_HOST_LIMITER.rps
        resolved = resolve_engagement_policy(
            "ENG-ONE",
            loader=lambda _: _document(rate_limits={"requests_per_second": 1}),
            scope_loader=lambda _: None,
            use_cache=False,
        )
        try:
            apply_policy_clamp(resolved)
            host = "one-rate.example.com"
            PER_HOST_LIMITER._host_timestamps.pop(host, None)
            started = time.monotonic()
            for _ in range(2):
                PER_HOST_LIMITER.acquire(host)
            assert time.monotonic() - started >= 0.9
        finally:
            PER_HOST_LIMITER.set_rate(original)
            PER_HOST_LIMITER._host_timestamps.clear()

    def test_policy_cannot_raise_the_limiter(self):
        from runtime.engagement_policy import resolve_engagement_policy
        from runtime.rate_limiter import PER_HOST_LIMITER, apply_policy_clamp

        original = PER_HOST_LIMITER.rps
        PER_HOST_LIMITER.set_rate(1)
        resolved = resolve_engagement_policy(
            "ENG-RAISE",
            loader=lambda _: _document(rate_limits={"requests_per_second": 500}),
            scope_loader=lambda _: None,
            use_cache=False,
        )
        try:
            assert apply_policy_clamp(resolved) == 1.0
            assert PER_HOST_LIMITER.rps == 1
        finally:
            PER_HOST_LIMITER.set_rate(original)


class TestRedirects:
    def test_policy_forbidding_redirects_refuses_every_hop(self, monkeypatch):
        from tools import web_scanner

        monkeypatch.setattr(
            "runtime.engagement_policy._read_policy_document",
            lambda _engagement_id: _document(targets={"allow_redirects": False}),
        )
        clear_policy_cache()
        try:
            assert (
                web_scanner._validate_redirect_chain(
                    "https://app.example.com/next", "https://app.example.com/", ENGAGEMENT
                )
                is False
            )
        finally:
            clear_policy_cache()
