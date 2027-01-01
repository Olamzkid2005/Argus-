"""Workstreams 6-7 — Blitz uses the shared SPEC and Incremental Intelligence path.

Blitz phases must recall within-engagement SPEC experience and authorized
Incremental Intelligence hypotheses into planning and agent context, submit
independently verified outcomes through the configured SPEC service, and
record how recalled historical hypotheses were used. Neither source widens
scope or grants tool permission.
"""

from __future__ import annotations

import re
from types import SimpleNamespace

import pytest

from agent.blitz.models import BlitzLimits
from agent.blitz.service import _attach_blitz_experience_services
from agent.blitz.supervisor import PhaseSupervisor


class HandlerLLM:
    def __init__(self, handler):
        self.handler = handler
        self.calls: list[tuple[str, str]] = []

    def is_available(self) -> bool:
        return True

    def chat_json(self, system_prompt, user_prompt, max_tokens=500, **kwargs):
        self.calls.append((system_prompt, user_prompt))
        return self.handler(system_prompt, user_prompt)


class FakeScope:
    def validate_safe_target(self, value: str) -> None:
        if "target.test" not in value:
            raise ValueError(f"out of scope: {value}")


class FakeState:
    def __init__(self):
        self.records = []

    def record_tool_execution(self, record):
        self.records.append(record)


def tool_result(name, findings=None, success=True, stdout="ok"):
    return SimpleNamespace(
        tool_name=name,
        success=success,
        findings=findings or [],
        stdout=stdout,
        stderr="" if success else "boom",
        status="success" if success else "failed",
        error_message="" if success else "boom",
    )


def plan_payload(phase, agents, delegate=True, reasoning="because"):
    return {"phase": phase, "delegate": delegate, "reasoning": reasoning, "agents": agents}


def agent_payload(agent_id, role="Specialist", objective="Investigate", tools=("httpx",)):
    return {
        "id": agent_id,
        "role": role,
        "objective": objective,
        "instructions": f"Instructions for {agent_id}: investigate {objective}.",
        "context": [f"fact for {agent_id}"],
        "deliverables": ["evidence"],
        "tools": list(tools),
        "depends_on": [],
        "priority": 1,
    }


def decision(action=None, findings=None, complete=False, summary="done"):
    return {
        "reasoning": "next step",
        "action": action,
        "findings": findings or [],
        "unresolved": [],
        "complete": complete,
        "summary": summary,
    }


def _is_agent_prompt(system: str) -> bool:
    return "one of several agents working in parallel" in system


def _is_initial_plan(system: str) -> bool:
    return (
        "You are the phase supervisor of Argus Blitz" in system
        and "One execution wave has finished" not in system
        and "One subagent stopped making meaningful" not in system
    )


def _is_review(system: str) -> bool:
    return "One execution wave has finished" in system


def _execution_id_from_prompt(user_prompt: str) -> str:
    match = re.search(r'"execution_id": "([^"]+)"', user_prompt)
    return match.group(1) if match else ""


class FakeSpecService:
    def __init__(self, packet="SPEC PACKET: prefer differential verification"):
        self.packet = packet
        self.recall_calls: list[dict] = []
        self.submitted: list[tuple[object, str]] = []

    def recall_for_objective(self, objective, *, available_tools=None, engagement_id="", tenant_id="", limit=3):
        self.recall_calls.append(
            {
                "objective": objective,
                "available_tools": list(available_tools or []),
                "engagement_id": engagement_id,
                "tenant_id": tenant_id,
            }
        )
        record = SimpleNamespace(experience_id="exp-blitz-1")
        applicable = [SimpleNamespace(record=record)] if self.packet else []
        return SimpleNamespace(packet=self.packet, applicable=applicable, reason="")

    def submit_outcome(self, submission, *, tenant_id="", **kwargs):
        self.submitted.append((submission, tenant_id))
        return True


class FakeIncrementalIntelligence:
    def __init__(self, packet="II PACKET: historical lead on /api/export"):
        self.packet = packet
        self.retrieve_calls: list[dict] = []
        self.usage: list[tuple[str, str, dict]] = []

    def retrieve(self, engagement_id, **kwargs):
        self.retrieve_calls.append({"engagement_id": engagement_id, **kwargs})
        record = SimpleNamespace(
            intelligence_id="ii-blitz-1",
            tool_sequence=["httpx"],
            lead_id="lead-blitz-1",
        )
        evaluation = SimpleNamespace(record=record, score=0.9, role="recommended")
        return SimpleNamespace(
            packet=self.packet,
            recommendations=[evaluation] if self.packet else [],
            avoid=[],
            authorized=True,
            reason="",
            context_digest="digest-blitz-1",
        )

    def record_usage(self, engagement_id, intelligence_id, **kwargs):
        self.usage.append((engagement_id, intelligence_id, kwargs))
        return True


def _supervisor(llm, executed, *, spec=None, intelligence=None, objective="Find XSS on target"):
    def execute(name, arguments, timeout):
        executed.append({"tool": name, "arguments": dict(arguments)})
        return tool_result(name)

    return PhaseSupervisor(
        engagement_id="ENG-EXP",
        phase="scan",
        target="https://target.test",
        llm_service=llm,
        tool_executor=execute,
        tool_catalogue=tuple(
            {
                "name": name,
                "description": f"{name} tool",
                "parameters": [{"name": "target", "type": "string", "required": True}],
            }
            for name in ("httpx", "nuclei", "nmap")
        ),
        scope_validator=FakeScope(),
        engagement_state=FakeState(),
        limits=BlitzLimits(
            max_concurrent_agents=1,
            tool_budget_per_agent=4,
            max_waves_per_phase=1,
        ),
        spec_service=spec,
        incremental_intelligence=intelligence,
        phase_objective=objective,
    )


def _agent_llm(calls, *, failing_tool=False):
    def handler(system, user):
        if _is_initial_plan(system):
            return plan_payload("scan", [agent_payload("a1")])
        if _is_review(system):
            return plan_payload("scan", [], delegate=False)
        if _is_agent_prompt(system):
            calls["agent"] += 1
            if calls["agent"] == 1:
                return decision(action={"tool": "httpx", "arguments": {"target": "https://target.test/api"}})
            return decision(complete=True)
        raise AssertionError("unexpected prompt")

    return HandlerLLM(handler)


def test_blitz_recalls_spec_into_planner_and_agent_context():
    spec = FakeSpecService()
    llm = _agent_llm({"agent": 0})
    supervisor = _supervisor(llm, [], spec=spec)
    result = supervisor.run()

    assert result.activated is True
    assert len(spec.recall_calls) == 1
    recall = spec.recall_calls[0]
    assert recall["engagement_id"] == "ENG-EXP"
    assert recall["objective"] == "Find XSS on target"
    assert "httpx" in recall["available_tools"]
    assert "SPEC PACKET" in llm.calls[0][1]
    agent_prompts = [user for system, user in llm.calls if _is_agent_prompt(system)]
    assert agent_prompts and all("SPEC PACKET" in user for user in agent_prompts)
    assert result.governor["spec_recall"]["available"] is True
    assert result.governor["spec_recall"]["experience_ids"] == ["exp-blitz-1"]


def test_blitz_recalls_incremental_intelligence_and_records_usage():
    spec = FakeSpecService(packet="")
    intelligence = FakeIncrementalIntelligence()
    llm = _agent_llm({"agent": 0})
    supervisor = _supervisor(llm, [], spec=spec, intelligence=intelligence)
    result = supervisor.run()

    assert len(intelligence.retrieve_calls) == 1
    retrieve = intelligence.retrieve_calls[0]
    assert retrieve["engagement_id"] == "ENG-EXP"
    assert retrieve["objective"] == "Find XSS on target"
    assert retrieve["purpose"] == "phase_planning"
    assert "II PACKET" in llm.calls[0][1]
    agent_prompts = [user for system, user in llm.calls if _is_agent_prompt(system)]
    assert agent_prompts and all("II PACKET" in user for user in agent_prompts)
    # The agent ran httpx, which matches the recalled historical procedure.
    assert len(intelligence.usage) == 1
    engagement_id, intelligence_id, kwargs = intelligence.usage[0]
    assert engagement_id == "ENG-EXP"
    assert intelligence_id == "ii-blitz-1"
    assert kwargs["decision"] == "applied"
    assert kwargs["purpose"] == "phase"
    assert kwargs["detail"]["phase"] == "scan"
    assert "httpx" in kwargs["detail"]["tools"]
    governor = result.governor["incremental_intelligence"]
    assert governor["available"] is True
    assert governor["intelligence_ids"] == ["ii-blitz-1"]
    assert governor["usage"] == [{"intelligence_id": "ii-blitz-1", "decision": "applied"}]


def test_blitz_submits_verified_finding_through_configured_spec_service(monkeypatch):
    monkeypatch.setattr(
        "spec.tenancy.resolve_engagement_tenant",
        lambda engagement_id, require=True: "tenant-blitz",
    )
    spec = FakeSpecService(packet="")
    calls = {"agent": 0}

    def handler(system, user):
        if _is_initial_plan(system):
            return plan_payload("scan", [agent_payload("a1")])
        if _is_review(system):
            return plan_payload("scan", [], delegate=False)
        if _is_agent_prompt(system):
            calls["agent"] += 1
            if calls["agent"] == 1:
                return decision(
                    action={
                        "tool": "httpx",
                        "arguments": {"target": "https://target.test/api/auth/login"},
                    }
                )
            execution_id = _execution_id_from_prompt(user)
            return decision(
                findings=[
                    {
                        "title": "JWT key confusion",
                        "type": "JWT_KEY_CONFUSION",
                        "endpoint": "https://target.test/api/auth/login",
                        "severity": "HIGH",
                        "evidence_refs": [execution_id] if execution_id else [],
                    }
                ],
                complete=True,
            )
        raise AssertionError("unexpected prompt")

    def verifier(finding, engagement_id):
        return {
            "id": finding.get("id"),
            "verification": {
                "proof_status": "reproduced",
                "verification_result_id": "vr-blitz-1",
                "verification_contract_id": "jwt-asymmetric-to-hmac-key-confusion-http",
                "verification_contract_version": "1.0.0",
                "verifier_id": "finding_verifier.jwt_key_confusion",
                "verifier_version": "1.0.0",
                "verification_timestamp": "2026-12-20T00:00:00+00:00",
                "real_http": True,
                "evidence_refs": ["/tmp/proof.json"],
                "control_refs": ["control:invalid-key-hs256-token"],
            },
        }

    supervisor = _supervisor(HandlerLLM(handler), [], spec=spec)
    supervisor.finding_verifier = verifier
    result = supervisor.run()

    assert result.findings and result.findings[0]["proof_status"] == "reproduced"
    assert len(spec.submitted) == 1
    submission, tenant_id = spec.submitted[0]
    assert tenant_id == "tenant-blitz"
    assert submission.verification_result_id == "vr-blitz-1"
    assert submission.verification_contract_id == "jwt-asymmetric-to-hmac-key-confusion-http"
    assert result.governor["spec_learning"]["submitted"] == 1


def test_blitz_spec_disabled_never_submits_or_constructs_fallback(monkeypatch):
    monkeypatch.setattr(
        "spec.tenancy.resolve_engagement_tenant",
        lambda engagement_id, require=True: "tenant-blitz",
    )
    calls = {"agent": 0}

    def handler(system, user):
        if _is_initial_plan(system):
            return plan_payload("scan", [agent_payload("a1")])
        if _is_review(system):
            return plan_payload("scan", [], delegate=False)
        if _is_agent_prompt(system):
            calls["agent"] += 1
            if calls["agent"] == 1:
                return decision(
                    action={
                        "tool": "httpx",
                        "arguments": {"target": "https://target.test/api/auth/login"},
                    }
                )
            execution_id = _execution_id_from_prompt(user)
            return decision(
                findings=[
                    {
                        "title": "JWT key confusion",
                        "type": "JWT_KEY_CONFUSION",
                        "endpoint": "https://target.test/api/auth/login",
                        "severity": "HIGH",
                        "evidence_refs": [execution_id] if execution_id else [],
                    }
                ],
                complete=True,
            )
        raise AssertionError("unexpected prompt")

    def verifier(finding, engagement_id):
        return {
            "verification": {
                "proof_status": "reproduced",
                "verification_result_id": "vr-disabled-1",
                "verification_contract_id": "jwt-asymmetric-to-hmac-key-confusion-http",
                "verification_contract_version": "1.0.0",
                "verifier_id": "finding_verifier.jwt_key_confusion",
                "verifier_version": "1.0.0",
                "verification_timestamp": "2026-12-20T00:00:00+00:00",
                "real_http": True,
                "evidence_refs": ["/tmp/proof.json"],
                "control_refs": ["control:invalid-key-hs256-token"],
            }
        }

    def forbidden_submit(*args, **kwargs):  # pragma: no cover - must not run
        raise AssertionError("SPEC submission must be disabled when SPEC is off")

    monkeypatch.setattr("agent.blitz.supervisor.submit_verified_experiences", forbidden_submit)
    supervisor = _supervisor(HandlerLLM(handler), [], spec=None)
    supervisor.finding_verifier = verifier
    supervisor.spec_learning_enabled = False
    result = supervisor.run()
    assert result.governor["spec_learning"] == {"reviewed": 0, "submitted": 0, "skipped": []}
    assert result.governor["spec_recall"]["available"] is False


def test_attach_helper_uses_shared_gate_and_disables_submission_without_spec(monkeypatch):
    spec = FakeSpecService(packet="")
    intelligence = FakeIncrementalIntelligence(packet="")

    def fake_attach(agent):
        agent.spec_service = spec
        agent.incremental_intelligence = intelligence
        return agent

    monkeypatch.setattr("spec.service.attach_spec", fake_attach)
    supervisor = _supervisor(_agent_llm({"agent": 0}), [], spec=None, intelligence=None)
    _attach_blitz_experience_services(supervisor)
    assert supervisor.spec_service is spec
    assert supervisor.incremental_intelligence is intelligence
    assert supervisor.spec_learning_enabled is True

    def no_attach(agent):
        return agent

    monkeypatch.setattr("spec.service.attach_spec", no_attach)
    disabled = _supervisor(_agent_llm({"agent": 0}), [], spec=None, intelligence=None)
    _attach_blitz_experience_services(disabled)
    assert disabled.spec_service is None
    assert disabled.spec_learning_enabled is False


def test_real_verifier_payload_is_accepted_by_blitz_proof_gate():
    """The production verifier payload must satisfy the Blitz acceptance gate.

    Regression: the verifier published ``contract_id`` while
    ``apply_verification_result`` required ``verification_contract_id``, so every
    real reproduction was rejected and Blitz never submitted to SPEC. The old
    test injected a fake verifier with the other spelling, hiding the mismatch.
    """
    from agent.blitz import objectives
    from tools.finding_verifier import _verification_payload

    payload = _verification_payload(
        {
            "reproduced": True,
            "completed": True,
            "supported": True,
            "contract_id": "sql-injection-differential-response",
            "contract_version": "1.0.0",
            "verifier_id": "SQLiVerifier",
            "verifier_version": "1.0.0",
            "evidence_refs": ["artifact://verification/http-1"],
            "control_refs": ["control://baseline-200"],
            "evidence": {"real_http": True},
        },
        endpoint="https://target.test/item?id=1",
    )
    payload["verification_result_id"] = "vr-blitz-1"
    payload["persisted"] = True

    finding = {"title": "SQL injection in item lookup", "type": "sqli"}
    assert objectives.apply_verification_result(finding, payload) is True
    assert finding["proof_status"] == "reproduced"
    assert finding["verification_result_id"] == "vr-blitz-1"
    assert finding["verification_contract_id"] == "sql-injection-differential-response"
    assert finding["verification_status"] == "confirmed"


if __name__ == "__main__":
    pytest.main([__file__, "-q"])
