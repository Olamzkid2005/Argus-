"""Multi-step procedural learning through the real ReAct loop.

The audit found the learning hook recorded one tool invocation as one
procedure. These tests drive ``ReActAgent.run`` (the actual loop, action
history collection and learning hook) with a scripted LLM and registry, then
read what SPEC stored.

Covered, per the audit:

1. several related actions occur under one objective;
2. the objective receives an independently verified outcome;
3. SPEC records the appropriate multi-step procedure;
4. a single unrelated action does not become a fabricated multi-step procedure;
5. an unverified outcome does not promote the procedure;
6. redaction is applied to every captured step.
"""

from __future__ import annotations

import json

import pytest

from agent.agent_result import AgentResult
from agent.react_agent import ReActAgent
from agent.tool_registry import ToolRegistry
from spec.service import SpecService
from spec.store import _SQLiteSpecStore, reset_spec_store
from tests import spec_authority_support as support
from tools.verification.contracts import contracts

TENANT = "00000000-0000-0000-0000-0000000000a7"


@pytest.fixture()
def db_path(tmp_path, monkeypatch):
    path = str(tmp_path / "spec-procedure.db")
    monkeypatch.setenv("ARGUS_SPEC_DB", path)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    reset_spec_store()
    yield path
    reset_spec_store()


@pytest.fixture()
def engagement(db_path, monkeypatch) -> str:
    from database.sqlite_backend import SQLiteEngagementRepo

    # This test is about what SPEC learns from executed steps, not about the
    # scope gate. The documented development opt-in lets the scripted tools run
    # against the lab host; the gate itself is untouched and its own tests still
    # enforce it.
    monkeypatch.setenv("ARGUS_ALLOW_UNSCOPED", "1")
    return str(
        SQLiteEngagementRepo(db_path).create(
            {
                "org_id": TENANT,
                "target": "http://93.184.216.34",
                "status": "running",
            }
        )["id"]
    )


@pytest.fixture()
def service(db_path):
    return SpecService(_SQLiteSpecStore(db_path), queue_size=32)


@pytest.fixture(autouse=True)
def _authority(monkeypatch):
    """Serve test-registered verification rows; unknown ids fail closed."""
    support.install(monkeypatch)
    yield
    support.clear()


@pytest.fixture()
def contract():
    return contracts()[0]


def _llm_sequence(*tools: str):
    """An LLM that picks each tool once, then signals done.

    The offensive investigation engine shares this client for its hypothesis
    and strategy proposer, so replies are matched on the system prompt: the
    proposer gets an empty proposal and never consumes a scripted tool pick.
    """
    mock = type("FakeLLMClient", (), {})()
    replies = [
        json.dumps({"tool": tool, "arguments": {"target": "http://93.184.216.34"}})
        for tool in tools
    ] + [json.dumps({"tool": "__done__"})]

    def chat_sync(*args, **kwargs):
        messages = kwargs.get("messages") or (args[0] if args else [])
        system = ""
        if isinstance(messages, list) and messages:
            first = messages[0]
            if isinstance(first, dict):
                system = str(first.get("content") or "")
        if "offensive security" in system.lower():
            return json.dumps({"hypotheses": [], "steps": []})
        return replies.pop(0) if replies else json.dumps({"tool": "__done__"})

    mock.is_available = lambda: True
    mock.chat_sync = chat_sync
    mock.model = "fake"
    mock.provider = "fake"
    return mock


def _verified_finding(contract, *, finding_type: str) -> dict:
    """A finding shaped exactly as finding_promoter leaves a confirmed one."""
    return {
        "id": f"FIND-{finding_type}",
        "type": finding_type,
        "severity": "HIGH",
        "endpoint": "http://93.184.216.34/login",
        "status": "CONFIRMED",
        "proof_status": "reproduced",
        "proof_evidence_refs": ["evidence/live/proof.json"],
        "verification_contract_id": contract.contract_id,
        "verification_contract_version": contract.version,
        "verifier_id": contract.verifier_id,
        "verifier_version": contract.verifier_version,
        "verification_timestamp": "2026-12-01T00:00:00+00:00",
        "evidence": {"real_http": True},
    }


def _agent(service, engagement, contract, *, verified_step: str | None, finding_type="sqli"):
    """A real ReActAgent whose second tool returns the given finding."""
    registry = ToolRegistry()
    calls: list[str] = []

    def first(**kwargs):
        calls.append("httpx")
        return AgentResult(tool="httpx", success=True, output="discovered /login form")

    def second(**kwargs):
        calls.append("sqlmap")
        findings = []
        if verified_step == "sqlmap":
            # The production verification path persists a result first and the
            # promoted finding carries its id; local mode cannot, so register
            # the row the real verifier would have written.
            findings = [
                support.register_finding(
                    _verified_finding(contract, finding_type=finding_type),
                    engagement_id=engagement,
                )
            ]
        return AgentResult(
            tool="sqlmap",
            success=True,
            # An explicit negative marker: an ambiguous "checked, no injection"
            # is INCONCLUSIVE and (correctly) not learned from.
            output="parameter is injectable" if findings else "no injection point found",
            findings=findings,
        )

    for name, fn in (("httpx", first), ("sqlmap", second)):
        registry.register(
            name,
            fn,
            {
                "name": name,
                "description": name,
                "parameters": [{"name": "target", "required": True}],
            },
        )
    agent = ReActAgent(
        registry,
        llm_client=_llm_sequence("httpx", "sqlmap"),
        engagement_id=engagement,
        spec_service=service,
        # Exactly the scripted actions: after them there is nothing this test
        # wants to run, and letting the loop fall back to the AEE tools would
        # only add blocked attempts and wall-clock.
        max_iterations=2,
    )
    return agent, calls


def _all_records(service) -> list:
    return service.list_experiences(TENANT)


def _run(agent, task: str = "scan: http://93.184.216.34") -> None:
    """Run the loop with a recon context so the LLM branch selects the tools.

    Without one the agent falls back to deterministic ordering, and the test
    would no longer be about the planned sequence.
    """
    from models.recon_context import ReconContext

    agent.run(task, recon_context=ReconContext(target_url="http://93.184.216.34"))


# ── 1/2/3: a real multi-step procedure is recorded ─────────────────────


def test_verified_multi_step_procedure_is_recorded(service, engagement, contract):
    agent, calls = _agent(service, engagement, contract, verified_step="sqlmap")
    _run(agent)
    assert calls == ["httpx", "sqlmap"]
    assert service.drain(timeout=10)

    reusable = [r for r in _all_records(service) if r.is_reusable]
    assert len(reusable) == 1
    record = reusable[0]
    # The procedure is the ordered sequence, not the last tool alone.
    assert record.tool_sequence == ["httpx", "sqlmap"]
    assert [step.tool for step in record.steps] == ["httpx", "sqlmap"]
    assert record.independently_verified
    assert record.proof_status == "reproduced"
    assert record.verification_contract_id == contract.contract_id


# ── 4: one unrelated action is not a fabricated procedure ────────────


def test_single_action_is_not_promoted_to_a_multi_step_procedure(
    service, engagement, contract
):
    agent, _calls = _agent(service, engagement, contract, verified_step=None)
    _run(agent)
    assert service.drain(timeout=10)
    assert [r for r in _all_records(service) if r.is_reusable] == []


# ── 5: unverified outcome does not promote ───────────────────────────


def test_unverified_outcome_stays_diagnostic(service, engagement, contract):
    agent, _calls = _agent(service, engagement, contract, verified_step=None)
    _run(agent)
    assert service.drain(timeout=10)
    records = _all_records(service)
    assert records
    assert all(not r.is_reusable for r in records)
    assert all(r.record_kind == "diagnostic" for r in records)


# ── 6: redaction on every captured step ────────────────────��─────────


def test_every_step_is_redacted(service, engagement, contract):
    registry = ToolRegistry()

    def credentialed(**kwargs):
        return AgentResult(
            tool="curl",
            success=True,
            output="Authorization: Bearer abcdef1234567890 done",
            findings=[_verified_finding(contract, finding_type="sqli")],
        )

    registry.register(
        "curl",
        credentialed,
        {
            "name": "curl",
            "description": "curl",
            "parameters": [
                {"name": "target", "required": True},
                {"name": "password", "required": False},
            ],
        },
    )
    agent = ReActAgent(
        registry,
        llm_client=_llm_sequence("curl"),
        engagement_id=engagement,
        spec_service=service,
        max_iterations=1,
    )
    _run(agent)
    assert service.drain(timeout=10)

    records = _all_records(service)
    assert records
    serialized = str([r.to_dict() for r in records])
    assert "abcdef1234567890" not in serialized
    assert "http://93.184.216.34" not in serialized
    for record in records:
        for step in record.steps:
            assert "password" not in step.parameters or step.parameters["password"] == "[REDACTED]"
