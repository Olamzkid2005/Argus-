"""WP1: direct dispatch paths must use the shared contract validator."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from agent.blitz.agent_runner import BlitzSubAgent
from agent.blitz.models import BlitzAgentSpec, BlitzLimits, BlitzPlanError, parse_plan
from agent.blitz.supervisor import PhaseSupervisor
from agent.swarm import SpecialistAgent, SwarmOrchestrator

ROOT = Path(__file__).resolve().parent.parent


# ── contract conformance gate ────────────────────────────────────────────


DISPATCH_MODULES: dict[str, tuple[str, ...]] = {
    "coordination/api.py": ("validate_work_item",),
    "coordination/store.py": ("validate_new_work_item",),
    "coordination/acceptance.py": ("normalize_result_for_task",),
    "coordination/worker_loop.py": ("validate_work_item",),
    "agent/delegation/generator.py": ("validate_new_work_item",),
    "agent/delegation/primary.py": ("validate_work_item", "validate_result"),
    "agent/delegation/store.py": ("validate_work_item", "validate_result"),
    "agent/delegation/worker.py": ("validate_work_item", "validate_result"),
    "agent/delegation/reporter.py": ("validate_result",),
    "agent/delegation/tool_executor.py": ("validate_result",),
    "agent/blitz/models.py": ("validate_required_outcomes",),
    "agent/blitz/planner.py": ("validate_required_outcomes",),
    "agent/blitz/supervisor.py": ("validate_work_item",),
    "agent/blitz/agent_runner.py": ("validate_result",),
    "agent/swarm.py": ("validate_result",),
    "supervision/objectives.py": ("validate_required_outcomes",),
}

#: Files that construct a supervisor/runner but delegate validation to the
#: module above. A new direct dispatch path must not be added here to bypass
#: the contract; it must import and call the validator itself.
DELEGATING_WIRING = {
    "agent/blitz/service.py": (
        "constructs PhaseSupervisor, which validates every spec before dispatch"
    ),
}


def test_every_known_dispatch_surface_uses_the_shared_contract_validator():
    for relative, functions in DISPATCH_MODULES.items():
        source = (ROOT / relative).read_text(encoding="utf-8")
        assert "from supervision import contract" in source, relative
        for function in functions:
            assert f"work_contract.{function}(" in source, (relative, function)


def test_new_direct_specialist_dispatch_path_must_use_the_contract_validator():
    dispatch_tokens = (
        "PrimaryAgent(",
        "ToolCallSpecialistRunner(",
        "SwarmOrchestrator(",
        "PhaseSupervisor(",
        "BlitzSubAgent(",
        "default_specialist_registry(",
    )
    validator_calls = (
        "work_contract.validate_work_item(",
        "work_contract.validate_new_work_item(",
        "work_contract.validate_result(",
        "work_contract.normalize_result_for_task(",
    )
    offenders: list[str] = []
    for path in sorted((ROOT / "agent").rglob("*.py")):
        relative = path.relative_to(ROOT).as_posix()
        source = path.read_text(encoding="utf-8", errors="replace")
        if not any(token in source for token in dispatch_tokens):
            continue
        if relative in DELEGATING_WIRING:
            continue
        if "from supervision import contract" not in source:
            offenders.append(f"{relative}: missing supervision.contract import")
            continue
        if not any(call in source for call in validator_calls):
            offenders.append(f"{relative}: no shared contract validator call")
    assert not offenders, (
        "direct specialist dispatch paths must use the shared work contract "
        "validator: " + "; ".join(offenders)
    )


def test_runtime_wiring_supplies_canonical_objective_to_the_specialist_executor():
    """The Python orchestrator has one specialist executor: the swarm.

    Blitz execution moved to the TS WorkflowRunner -> MCP blitz_phase ->
    agent.blitz.supervisor path, so an orchestrator-level Blitz wiring would be
    a second executor. The swarm must still receive the canonical objective.
    """
    source = (ROOT / "orchestrator_pkg" / "orchestrator.py").read_text(
        encoding="utf-8"
    )
    assert source.count("ensure_primary_objective(") >= 1
    assert source.count("objective_id=objective_id,") >= 1


def test_planner_passes_objective_and_acceptance_context_to_parse_plan():
    source = (ROOT / "agent" / "blitz" / "planner.py").read_text(encoding="utf-8")
    assert source.count("objective_id=context.objective_id") >= 3
    assert source.count("acceptance_conditions=context.acceptance_conditions") >= 3


# ── Blitz parsing and dispatch ───────────────────────────────────────────


def _agent_payload(agent_id: str = "web-1", **extra: Any) -> dict[str, Any]:
    return {
        "id": agent_id,
        "role": "Web Specialist",
        "objective": "Check the login endpoint",
        "instructions": "Send a request to the login endpoint and report the status.",
        "deliverables": ["evidence"],
        "tools": ["httpx"],
        **extra,
    }


def _plan(agents: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "phase": "recon",
        "delegate": bool(agents),
        "reasoning": "contract test",
        "agents": agents,
    }


def test_blitz_parse_plan_defaults_contract_and_rejects_explicit_root_or_empty():
    plan = parse_plan(
        _plan([_agent_payload()]),
        phase="recon",
        objective_id="obj-1",
        acceptance_conditions=({"type": "contract_result_valid"},),
    )
    spec = plan.agents[0]
    assert spec.objective_id == "obj-1"
    assert spec.acceptance_conditions == ({"type": "contract_result_valid"},)
    assert spec.contract_version == "1.0"
    assert spec.result_schema == "argus.specialist_result.v1"

    with pytest.raises(BlitzPlanError):
        parse_plan(
            _plan([_agent_payload(objective_id="root")]),
            phase="recon",
            objective_id="obj-1",
        )
    with pytest.raises(BlitzPlanError):
        parse_plan(
            _plan([_agent_payload(objective_id="")]),
            phase="recon",
            objective_id="obj-1",
        )
    with pytest.raises(BlitzPlanError):
        parse_plan(
            _plan([_agent_payload(acceptance_conditions=[])]),
            phase="recon",
            objective_id="obj-1",
        )
    for bad_default in ("", "root"):
        with pytest.raises(BlitzPlanError):
            parse_plan(
                _plan([_agent_payload()]), phase="recon", objective_id=bad_default
            )
    with pytest.raises(BlitzPlanError):
        parse_plan(
            _plan([_agent_payload()]),
            phase="recon",
            objective_id="obj-1",
            acceptance_conditions=(),
        )


def test_blitz_supervisor_resolves_defaults_and_refuses_root_or_no_acceptance():
    spec = BlitzAgentSpec(
        id="web-1",
        role="Web Specialist",
        objective="Check the login endpoint",
        instructions="Send a request to the login endpoint.",
        tools=("httpx",),
    )
    supervisor = PhaseSupervisor(
        engagement_id="eng-1",
        phase="recon",
        target="https://target.test",
        llm_service=None,
        tool_executor=lambda name, arguments, timeout: None,
        objective_id="obj-1",
    )
    resolved = supervisor._resolve_spec_contract(spec)
    assert resolved.objective_id == "obj-1"
    assert resolved.owner_agent_id == "blitz:recon:web-1"
    assert resolved.acceptance_conditions == ({"type": "contract_result_valid"},)

    with pytest.raises(BlitzPlanError):
        supervisor._resolve_spec_contract(replace(spec, objective_id="root"))
    with pytest.raises(BlitzPlanError):
        supervisor._resolve_spec_contract(replace(spec, objective_id=""))
    with pytest.raises(BlitzPlanError):
        supervisor._resolve_spec_contract(replace(spec, acceptance_conditions=()))


class _FakeLLM:
    def __init__(self, responses: list[dict[str, Any]]):
        self.responses = list(responses)

    def is_available(self) -> bool:
        return True

    def chat_json(self, system_prompt, user_prompt, max_tokens=500, **kwargs):
        if self.responses:
            return self.responses.pop(0)
        return {"reasoning": "", "action": None, "complete": True, "summary": "done"}


class _ToolOutcome:
    def __init__(self, success: bool = True):
        self.success = success
        self.findings: list[dict[str, Any]] = []
        self.status = "success" if success else "failed"
        self.stdout = "HTTP/1.1 200 OK" if success else ""
        self.stderr = "" if success else "connection failed"
        self.error_message = "" if success else "connection failed"
        self.execution_id = "exec-blitz-1"


class _FakeEngine:
    def __init__(self, outcome: _ToolOutcome):
        self.outcome = outcome
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def execute(self, tool, args=None, timeout=None, **kwargs):
        self.calls.append((tool, dict(kwargs)))
        return self.outcome


def _blitz_spec() -> BlitzAgentSpec:
    return BlitzAgentSpec(
        id="web-1",
        role="Web Specialist",
        objective="Check the login endpoint",
        instructions="Send a request to the login endpoint.",
        tools=("httpx",),
        objective_id="obj-1",
        acceptance_conditions=({"type": "contract_result_valid"},),
        owner_agent_id="blitz:recon:web-1",
    )


def _decision(action=None, complete=False, summary="done") -> dict[str, Any]:
    return {
        "reasoning": "next step",
        "action": action,
        "findings": [],
        "unresolved": [],
        "complete": complete,
        "summary": summary,
    }


def test_blitz_agent_empty_completed_run_is_not_accepted():
    agent = BlitzSubAgent(
        spec=_blitz_spec(),
        phase="recon",
        engagement_id="eng-1",
        target="https://target.test",
        llm_service=_FakeLLM([_decision(complete=True, summary="I think it is fine")]),
        engine=_FakeEngine(_ToolOutcome(True)),
        tool_catalogue={"httpx": {"name": "httpx", "description": "http"}},
        limits=BlitzLimits(
            max_concurrent_agents=1,
            max_agents_per_wave=1,
            max_agents_per_phase=1,
            tool_budget_per_agent=2,
        ),
    )
    report = agent.run()
    assert report.contract_valid is False
    assert report.succeeded is False
    assert report.contract_errors
    assert "action evidence" in " ".join(report.contract_errors)


def test_blitz_agent_with_real_tool_execution_has_valid_contract_result():
    agent = BlitzSubAgent(
        spec=_blitz_spec(),
        phase="recon",
        engagement_id="eng-1",
        target="https://target.test",
        llm_service=_FakeLLM(
            [
                _decision(
                    action={
                        "tool": "httpx",
                        "arguments": {"target": "https://target.test/login"},
                    }
                ),
                _decision(complete=True, summary="login returned 200"),
            ]
        ),
        engine=_FakeEngine(_ToolOutcome(True)),
        tool_catalogue={"httpx": {"name": "httpx", "description": "http"}},
        limits=BlitzLimits(
            max_concurrent_agents=1,
            max_agents_per_wave=1,
            max_agents_per_phase=1,
            tool_budget_per_agent=2,
        ),
    )
    report = agent.run()
    assert report.contract_valid is True, report.contract_errors
    assert report.succeeded is True
    assert report.objective_id == "obj-1"
    assert report.owner_agent_id == "blitz:recon:web-1"
    assert report.contract_result["actions"][0]["tool"] == "httpx"
    assert report.contract_result["actions"][0]["evidence_refs"] == ["exec-blitz-1"]


# ── Swarm dispatch ───────────────────────────────────────────────────────


class _FakeExecutingSpecialist(SpecialistAgent):
    DOMAIN = "executing"

    def should_activate(self) -> bool:
        return True

    def run(self) -> list[dict]:
        self.tools_attempted.add("httpx")
        self.tools_executed.add("httpx")
        return [
            {
                "title": "Observed login response",
                "type": "INFO",
                "severity": "INFO",
                "endpoint": "https://target.test/login",
                "evidence_refs": ["swarm:executing:httpx"],
            }
        ]


class _FakeEmptySpecialist(SpecialistAgent):
    DOMAIN = "empty"

    def should_activate(self) -> bool:
        return True

    def run(self) -> list[dict]:
        # Claims a finding without any attempted or executed tool.
        return [
            {
                "title": "Unsupported claim",
                "type": "XSS",
                "severity": "HIGH",
                "endpoint": "https://target.test",
            }
        ]


def test_swarm_rejects_empty_specialist_results_and_keeps_only_valid_findings(
    monkeypatch,
):
    from agent import swarm as swarm_module

    monkeypatch.setattr(swarm_module, "emit_swarm_agent_started", lambda *a, **k: None)
    monkeypatch.setattr(swarm_module, "emit_swarm_agent_complete", lambda *a, **k: None)
    monkeypatch.setattr(swarm_module, "emit_swarm_merge_complete", lambda *a, **k: None)
    monkeypatch.setattr(swarm_module, "emit_swarm_metrics", lambda *a, **k: None)
    monkeypatch.setattr(
        SwarmOrchestrator,
        "SPECIALIST_CLASSES",
        [_FakeExecutingSpecialist, _FakeEmptySpecialist],
    )

    orchestrator = SwarmOrchestrator(
        llm_service=None,
        tool_runner=None,
        recon_context={"target_url": "https://target.test"},
        engagement_id="eng-1",
        objective_id="obj-1",
    )
    findings, tools = orchestrator.run(timeout=10)
    assert isinstance(findings, list)
    assert isinstance(tools, set)
    assert [finding["title"] for finding in findings] == ["Observed login response"]
    assert tools == {"httpx"}
    assert orchestrator.contract_results["executing"]["status"] == "completed"
    assert "empty" not in orchestrator.contract_results
    assert orchestrator.rejected_specialists
    assert orchestrator.rejected_specialists[0]["domain"] == "empty"
    assert "action evidence" in " ".join(
        orchestrator.rejected_specialists[0]["errors"]
    )

    with pytest.raises(ValueError):
        SwarmOrchestrator(
            llm_service=None,
            tool_runner=None,
            recon_context={},
            engagement_id="eng-1",
            objective_id="root",
        )
    with pytest.raises(ValueError):
        SwarmOrchestrator(
            llm_service=None,
            tool_runner=None,
            recon_context={},
            engagement_id="eng-1",
            objective_id="",
        )
