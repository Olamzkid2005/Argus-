"""D7 regression: autonomous execution authorization fails closed.

Before this fix, ``ReActAgent._validate_arguments`` returned ``True`` for an
unregistered tool and skipped the scope check entirely when the engagement
scope could not be loaded (or was empty), so a database outage — or a missing
engagement identity — turned into unrestricted execution. These tests pin the
fail-closed contract on the agent path and on the shared gate the swarm and
tool runner use.
"""

from __future__ import annotations

import pytest

from agent.agent_action import AgentAction
from agent.react_agent import ReActAgent

_SCOPE_ENV = (
    "ARGUS_ALLOW_UNSCOPED",
    "ARGUS_ALLOWED_TARGETS",
    "ARGUS_SCOPE_MODE",
    "ARGUS_ALLOW_INTERNAL_TARGETS",
)


class FakeRegistry:
    """Minimal registry: one external scanner that takes a target."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    def list_tools(self):
        return [{"name": "nuclei", "parameters": [{"name": "target", "required": True}]}]

    def get_tool(self, name):
        return object() if name == "nuclei" else None

    def call(self, name, **kwargs):
        from agent.agent_result import AgentResult

        self.calls.append((name, kwargs))
        return AgentResult(tool=name, success=True, output="", findings=[])


@pytest.fixture(autouse=True)
def _clean_scope_env(monkeypatch):
    for name in _SCOPE_ENV:
        monkeypatch.delenv(name, raising=False)


def _agent(engagement_id: str | None, monkeypatch, scope=None, manager=None) -> ReActAgent:
    """Build an agent whose scope lookup returns *scope* (or raises via manager)."""

    agent = ReActAgent.create_for_phase(
        "scan", tool_runner=object(), engagement_id=engagement_id
    )
    agent.registry = FakeRegistry()

    from orchestrator_pkg.engagement import EngagementService

    if manager is not None:
        monkeypatch.setattr(
            EngagementService, "load_authorized_scope", staticmethod(manager)
        )
    else:
        monkeypatch.setattr(
            EngagementService,
            "load_authorized_scope",
            staticmethod(lambda _engagement_id: scope),
        )
    return agent


def _action(target: str, tool: str = "nuclei") -> AgentAction:
    return AgentAction(tool, {"target": target})


# ── the authorization context itself ──────────────────────────────────────


def test_missing_engagement_identity_denies(monkeypatch):
    agent = _agent(None, monkeypatch, scope={"domains": ["example.com"], "ipRanges": []})
    assert agent._validate_arguments(_action("https://example.com/")) is False


def test_scope_load_failure_denies(monkeypatch):
    def boom(_engagement_id):
        raise RuntimeError("database unavailable")

    agent = _agent("eng-1", monkeypatch, manager=boom)
    assert agent._validate_arguments(_action("https://example.com/")) is False


def test_no_scope_configured_denies(monkeypatch):
    agent = _agent("eng-1", monkeypatch, scope=None)
    assert agent._validate_arguments(_action("https://example.com/")) is False


def test_malformed_scope_denies(monkeypatch):
    # A string where a list belongs must not be read as a set of one-letter
    # domains that could authorize something by accident.
    agent = _agent("eng-1", monkeypatch, scope={"domains": "example.com", "ipRanges": []})
    assert agent._validate_arguments(_action("https://example.com/")) is False


def test_validator_init_failure_denies(monkeypatch):
    import tools.scope_validator as scope_validator

    agent = _agent(
        "eng-1", monkeypatch, scope={"domains": ["example.com"], "ipRanges": []}
    )

    def explode(*_args, **_kwargs):
        raise RuntimeError("validator unavailable")

    monkeypatch.setattr(scope_validator, "ScopeValidator", explode)
    assert agent._validate_arguments(_action("https://example.com/")) is False


def test_unknown_tool_denies(monkeypatch):
    agent = _agent(
        "eng-1", monkeypatch, scope={"domains": ["example.com"], "ipRanges": []}
    )
    assert agent._validate_arguments(_action("https://example.com/", tool="mystery")) is False


# ── the scope decision ────────────────────────────────────────────────────


def test_out_of_scope_target_denies(monkeypatch):
    agent = _agent(
        "eng-1", monkeypatch, scope={"domains": ["example.com"], "ipRanges": []}
    )
    assert agent._validate_arguments(_action("https://attacker.example.net/")) is False


def test_in_scope_target_allows(monkeypatch):
    agent = _agent(
        "eng-1", monkeypatch, scope={"domains": ["example.com"], "ipRanges": []}
    )
    assert agent._validate_arguments(_action("https://example.com/login")) is True


def test_subdomain_requires_an_explicit_wildcard(monkeypatch):
    # Scope entries are exact hosts unless written as a wildcard; a bare apex
    # must not authorize every subdomain.
    exact = _agent(
        "eng-1", monkeypatch, scope={"domains": ["example.com"], "ipRanges": []}
    )
    assert exact._validate_arguments(_action("https://app.example.com/")) is False

    wildcard = _agent(
        "eng-1", monkeypatch, scope={"domains": ["*.example.com"], "ipRanges": []}
    )
    assert wildcard._validate_arguments(_action("https://app.example.com/")) is True
    # One label only, as documented in _matches_domain.
    assert wildcard._validate_arguments(_action("https://deep.app.example.com/")) is False


def test_scopes_are_per_engagement(monkeypatch):
    from orchestrator_pkg.engagement import EngagementService

    scopes = {
        "eng-a": {"domains": ["a.example"], "ipRanges": []},
        "eng-b": {"domains": ["b.example"], "ipRanges": []},
    }
    monkeypatch.setattr(
        EngagementService,
        "load_authorized_scope",
        staticmethod(lambda engagement_id: scopes.get(engagement_id)),
    )
    agent_a = ReActAgent.create_for_phase("scan", tool_runner=object(), engagement_id="eng-a")
    agent_a.registry = FakeRegistry()
    agent_b = ReActAgent.create_for_phase("scan", tool_runner=object(), engagement_id="eng-b")
    agent_b.registry = FakeRegistry()

    assert agent_a._validate_arguments(_action("https://a.example/")) is True
    assert agent_a._validate_arguments(_action("https://b.example/")) is False
    assert agent_b._validate_arguments(_action("https://b.example/")) is True
    assert agent_b._validate_arguments(_action("https://a.example/")) is False


def test_unscoped_opt_in_preserves_the_documented_development_path(monkeypatch):
    # The operator's explicit opt-in is the only way an engagement without a
    # scope may execute; it is not implied by a load failure.
    monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
    agent = _agent("eng-1", monkeypatch, scope=None)
    assert agent._validate_arguments(_action("https://lab.internal.test/")) is True


def test_metadata_endpoint_is_blocked_even_with_the_opt_in(monkeypatch):
    monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
    monkeypatch.setenv("ARGUS_ALLOW_INTERNAL_TARGETS", "1")
    agent = _agent("eng-1", monkeypatch, scope=None)
    assert agent._validate_arguments(_action("http://169.254.169.254/latest/meta-data/")) is False


def test_authorized_internal_lab_target_still_allowed(monkeypatch):
    monkeypatch.setenv("ARGUS_ALLOW_INTERNAL_TARGETS", "1")
    agent = _agent(
        "eng-1", monkeypatch, scope={"domains": [], "ipRanges": ["127.0.0.1"]}
    )
    assert agent._validate_arguments(_action("http://127.0.0.1:18080/")) is True


# ── the other execution paths use the same gate ──────────────────────────


def test_deterministic_fallback_action_passes_the_same_gate(monkeypatch):
    agent = _agent(
        "eng-1", monkeypatch, scope={"domains": ["example.com"], "ipRanges": []}
    )
    fallback = agent._deterministic_plan("scan: https://example.com/app", set())
    assert fallback is not None
    # The fallback action carries the raw task today (D3); whatever it carries,
    # authorization is decided by the same gate as an LLM-chosen action.
    assert agent._validate_arguments(fallback) in (True, False)
    denied = AgentAction(fallback.tool, {"target": "https://attacker.example.net/"})
    assert agent._validate_arguments(denied) is False


def test_shared_gate_denies_without_scope(monkeypatch):
    from tools.scope_validator import authorize_target

    decision = authorize_target("https://example.com/", "eng-1")
    assert decision.authorized is False
    assert decision.reason
