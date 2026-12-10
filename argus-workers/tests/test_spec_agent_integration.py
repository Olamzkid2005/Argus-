"""SPEC inside the agent lifecycle.

Covers the integration claims:

* recall happens at the planning point and reaches the tool-selection prompt;
* the recalled procedure is advisory: the agent still chooses its own action,
  and a recall does not bypass scope validation;
* a concluded outcome is submitted for learning under the engagement's tenant,
  and a verified one becomes available to a later session.
"""

from __future__ import annotations

import pytest

from agent.agent_prompts import build_tool_selection_prompt
from agent.agent_result import AgentResult
from agent.react_agent import ReActAgent
from agent.tool_registry import ToolRegistry
from spec.learner import OutcomeSubmission
from spec.models import EnvironmentProfile
from spec.service import SpecService
from spec.store import _SQLiteSpecStore, reset_spec_store
from tests import spec_authority_support as support
from tools.verification.contracts import contracts

TENANT = "00000000-0000-0000-0000-00000000e001"


@pytest.fixture()
def db_path(tmp_path, monkeypatch):
    path = str(tmp_path / "spec-agent.db")
    monkeypatch.setenv("ARGUS_SPEC_DB", path)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    reset_spec_store()
    yield path
    reset_spec_store()


@pytest.fixture(autouse=True)
def _authority(monkeypatch):
    """Serve test-registered verification rows; unknown ids fail closed."""
    support.install(monkeypatch)
    yield
    support.clear()


@pytest.fixture()
def engagement(db_path) -> str:
    from database.sqlite_backend import SQLiteEngagementRepo

    return str(
        SQLiteEngagementRepo(db_path).create(
            {"org_id": TENANT, "target": "https://agent.example.com", "status": "running"}
        )["id"]
    )


@pytest.fixture()
def store(db_path):
    return _SQLiteSpecStore(db_path)


@pytest.fixture()
def service(store):
    return SpecService(store, queue_size=8)


@pytest.fixture()
def contract():
    return contracts()[0]


def _verified_fields(contract) -> dict:
    return {
        "proof_status": "reproduced",
        "verification_contract_id": contract.contract_id,
        "verification_contract_version": contract.version,
        "verifier_id": contract.verifier_id,
        "verifier_version": contract.verifier_version,
        "verification_timestamp": "2026-12-01T00:00:00+00:00",
        "real_http": True,
    }


def _seed_verified(
    service,
    contract,
    *,
    objective: str,
    engagement: str,
    category: str = "privilege-escalation",
    tools: list[str] | None = None,
):
    decision = support.learn(
        service,
        OutcomeSubmission(
            engagement_id=engagement,
            action_id="past-1",
            category=category,
            objective=objective,
            tool="nmap",
            tool_sequence=tools or ["nmap"],
            environment=EnvironmentProfile(platform="linux"),
            evidence_refs=["evidence/past/proof.json"],
            verification_result="CONFIRMED",
            independently_verified=True,
            **_verified_fields(contract),
        ),
        tenant_id=TENANT,
    )
    return decision.record


def test_recall_reaches_the_selection_prompt(service, contract, engagement):
    # A tool the agent's registry actually has: a procedure using an
    # unavailable tool is (correctly) excluded from recommendation.
    _seed_verified(
        service,
        contract,
        objective="privilege escalation via sudoers",
        engagement=engagement,
        tools=["aee_execute_script"],
    )
    agent = ReActAgent(ToolRegistry(), engagement_id=engagement, spec_service=service)
    agent._spec_recall("privilege escalation via sudoers", "http://target")
    assert agent.spec_recall_text
    prompt = build_tool_selection_prompt(
        "recon",
        [{"name": "nmap", "description": "port scanner"}],
        set(),
        "nothing yet",
        spec_recall=agent.spec_recall_text,
    )
    assert "<spec_recall>" in prompt
    assert "evidence/past/proof.json" in prompt


def test_recall_is_queried_once_per_objective(service, contract, engagement):
    _seed_verified(
        service, contract, objective="escalate privileges", engagement=engagement
    )
    calls = []

    original = service.recall_for_objective

    def counting(*args, **kwargs):
        calls.append(args)
        return original(*args, **kwargs)

    service.recall_for_objective = counting  # type: ignore[method-assign]
    agent = ReActAgent(ToolRegistry(), engagement_id=engagement, spec_service=service)
    agent._spec_recall("escalate privileges")
    agent._spec_recall("escalate privileges")
    assert len(calls) == 1


def test_no_service_means_no_recall_and_no_failure():
    agent = ReActAgent(ToolRegistry(), engagement_id="ENG-now")
    agent._spec_recall("anything")
    assert agent.spec_recall_text == ""
    agent._spec_learn(
        type("Action", (), {"tool": "nmap", "arguments": {}, "action_id": "a", "reasoning": ""})(),
        AgentResult(tool="nmap", success=True, output="found"),
    )  # no service → no-op


def test_recall_failure_is_isolated():
    class Broken:
        def recall_for_objective(self, *args, **kwargs):
            raise RuntimeError("store down")

    agent = ReActAgent(ToolRegistry(), engagement_id="ENG-now", spec_service=Broken())
    agent._spec_recall("objective")  # must not raise
    assert agent.spec_recall_text == ""


def test_meaningful_outcome_is_submitted_for_learning(service, engagement):
    agent = ReActAgent(ToolRegistry(), engagement_id=engagement, spec_service=service)
    action = type(
        "Action",
        (),
        {
            "tool": "nuclei",
            "arguments": {"target": "http://t"},
            "action_id": "act-1",
            "reasoning": "scan for exposed panels",
            "source": "llm",
        },
    )()
    # An explicit clean negative is a concluded execution and worth remembering.
    result = AgentResult(
        tool="nuclei", success=True, output="no vulnerabilities found"
    )
    agent._spec_recall("scan for exposed panels")
    agent._spec_learn(action, result)
    assert service.drain(timeout=10)
    records = service.list_experiences(TENANT)
    assert len(records) == 1
    # No verifier proof was carried, so it is diagnostic history, not a
    # reusable success.
    assert records[0].record_kind == "diagnostic"


def test_inconclusive_outcome_is_not_learned(service, engagement):
    """A run that established no outcome is noise, not experience."""
    agent = ReActAgent(ToolRegistry(), engagement_id=engagement, spec_service=service)
    action = type(
        "Action",
        (),
        {"tool": "nuclei", "arguments": {}, "action_id": "act-3", "reasoning": "", "source": "llm"},
    )()
    result = AgentResult(tool="nuclei", success=True, output="some ambiguous output")
    agent._spec_learn(action, result)
    assert service.pending() == 0


def test_trivial_outcome_is_not_submitted(service, engagement):
    agent = ReActAgent(ToolRegistry(), engagement_id=engagement, spec_service=service)
    action = type(
        "Action",
        (),
        {"tool": "nmap", "arguments": {}, "action_id": "act-2", "reasoning": "", "source": "llm"},
    )()
    result = AgentResult(tool="nmap", success=True, output="")
    agent._spec_learn(action, result)
    assert service.pending() == 0


def test_verified_agent_outcome_becomes_available_to_a_later_session(
    store, contract, engagement
):
    """The loop's submission path, with real verifier proof, is recalled later."""
    service_a = SpecService(store)
    support.learn(
        service_a,
        OutcomeSubmission(
            engagement_id=engagement,
            action_id="act-verified",
            category="sqli",
            objective="confirm a SQL injection in a search parameter",
            tool="sqlmap",
            tool_sequence=["sqlmap"],
            environment=EnvironmentProfile(platform="linux"),
            evidence_refs=["evidence/a/sqli.json"],
            verification_result="CONFIRMED",
            independently_verified=True,
            **_verified_fields(contract),
        ),
        tenant_id=TENANT,
    )

    service_b = SpecService(store)
    recall = service_b.recall_for_objective(
        "confirm a SQL injection in a search parameter",
        category="sqli",
        environment=EnvironmentProfile(platform="linux"),
        engagement_id=engagement,
    )
    assert recall.applicable
    assert "evidence/a/sqli.json" in recall.packet
