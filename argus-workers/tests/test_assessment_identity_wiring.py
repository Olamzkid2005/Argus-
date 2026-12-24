"""Regression tests for identity wiring in the normal orchestrator path.

Coverage strategies must see the engagement's configured identities and its
authenticated sessions, not only the CLI-only ``_assessment_identities``
attribute. Expired sessions are omitted so a strategy blocks instead of using
stale credentials.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from orchestrator_pkg.orchestrator import Orchestrator


class _EngagementRepo:
    def __init__(self, metadata):
        self.metadata = metadata

    def find_by_id(self, engagement_id):
        return {"id": engagement_id, "metadata": self.metadata}


@pytest.fixture(autouse=True)
def _clean_sessions():
    from agent import auth_env
    from agent.auth_sessions import clear_engagement_sessions

    auth_env.clear()
    clear_engagement_sessions()
    yield
    auth_env.clear()
    clear_engagement_sessions()


def _orch(engagement_id="eng-id"):
    orch = Orchestrator.__new__(Orchestrator)
    orch.engagement_id = engagement_id
    return orch


def test_orchestrator_reads_identity_config_from_engagement_metadata():
    orch = _orch()
    orch.engagement_repo = _EngagementRepo(
        {
            "assessment_identities": {
                "alice": {"headers": {"X-User": "alice"}},
                "bob": {"headers": {"X-User": "bob"}},
            }
        }
    )
    resolved = orch.assessment_identity_headers()
    assert set(resolved) == {"alice", "bob"}
    assert resolved["alice"]["headers"]["X-User"] == "alice"


def test_explicit_identity_config_wins_over_engagement_metadata():
    orch = _orch()
    orch.engagement_repo = _EngagementRepo(
        {"assessment_identities": {"alice": {"headers": {"X-User": "stale"}}}}
    )
    orch._assessment_identities = {
        "alice": {"headers": {"X-User": "fresh"}}
    }
    assert orch.assessment_identity_headers()["alice"]["headers"]["X-User"] == "fresh"


def test_orchestrator_uses_authenticated_sessions_for_coverage_identities():
    from agent.auth_context import AuthContext
    from agent.auth_sessions import persist_auth_context

    engagement = "eng-session-wiring"
    for name in ("alice", "bob"):
        persist_auth_context(
            engagement,
            AuthContext(
                session=object(),
                cookie_string=f"sid={name}",
                email=f"{name}@example.test",
            ),
            identity=name,
        )
    orch = _orch(engagement)
    resolved = orch.assessment_identity_headers()
    assert resolved["alice"]["headers"]["Cookie"] == "sid=alice"
    assert resolved["bob"]["headers"]["Cookie"] == "sid=bob"


def test_expired_session_is_not_offered_as_an_identity():
    from agent.auth_context import AuthContext
    from agent.auth_sessions import (
        get_engagement_sessions,
        persist_auth_context,
    )

    engagement = "eng-expired-wiring"
    persist_auth_context(
        engagement,
        AuthContext(
            session=object(),
            cookie_string="sid=stale",
            email="alice@example.test",
        ),
        identity="alice",
    )
    get_engagement_sessions(engagement).invalidate(engagement, "alice")
    orch = _orch(engagement)
    assert "alice" not in orch.assessment_identity_headers()


def test_coverage_investigation_receives_engagement_identity_config(monkeypatch):
    orch = _orch()
    orch.engagement_repo = _EngagementRepo(
        {
            "assessment_identities": {
                "alice": {"headers": {"X-User": "alice"}},
                "bob": {"headers": {"X-User": "bob"}},
            }
        }
    )
    orch._lab_operator = "lab-operator"
    orch.tool_runner = SimpleNamespace()
    orch._engagement_telemetry = lambda _phase: None
    orch._application_scope_guard = lambda: object()

    captured = {}

    def fake_coverage(**kwargs):
        captured.update(kwargs)
        return {"strategies": [], "findings": []}

    def fake_flows(**_kwargs):
        return {"flows": [], "findings": []}

    monkeypatch.setattr(
        "orchestrator_pkg.planning.business_flow_planning.investigate_business_flows",
        fake_flows,
    )
    monkeypatch.setattr(
        "orchestrator_pkg.planning.coverage_planning.investigate_coverage_strategies",
        fake_coverage,
    )
    recon = SimpleNamespace(target_url="https://app.example.test")
    result = orch._run_business_flow_investigation(recon, [])
    assert result == []
    assert set(captured["identity_headers"]) == {"alice", "bob"}
    assert captured["identity_headers"]["alice"]["headers"]["X-User"] == "alice"
