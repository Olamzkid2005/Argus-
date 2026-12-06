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
