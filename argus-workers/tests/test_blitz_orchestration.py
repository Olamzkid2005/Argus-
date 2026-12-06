"""Focused tests for the Blitz adaptive orchestration.

All plans and agent decisions are mocked: the point is the orchestration
contract (plan validation, fan-out, isolation, evidence provenance, synthesis,
degradation), not the model's judgement.
"""

from __future__ import annotations

import pytest

from agent.blitz.agent_runner import BlitzSubAgent
from agent.blitz.models import (
    BlitzAgentReport,
    BlitzAgentSpec,
    BlitzLimits,
    BlitzPlanError,
    parse_plan,
)
from agent.blitz.supervisor import PhaseSupervisor
from agent.blitz.synthesis import synthesize

# ── fakes ────────────────────────────────────────────────────────────────


class FakeLLM:
    """Scripted LLMService: returns queued payloads and records prompts."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls: list[tuple[str, str]] = []

    def is_available(self) -> bool:
        return True

    def chat_json(self, system_prompt, user_prompt, max_tokens=500, **kwargs):
        self.calls.append((system_prompt, user_prompt))
        if not self.responses:
            return {"_fallback": True, "_reason": "script exhausted"}
        return self.responses.pop(0)


class FakeState:
    def __init__(self):
        self.records = []

    def record_tool_execution(self, record):
        self.records.append(record)


class FakeScope:
    """Minimal ScopeValidator: only the allowlisted host is authorized."""

    def __init__(self, allowed_host="target.test"):
        self.allowed_host = allowed_host
        self.checked: list[str] = []

    def validate_safe_target(self, value: str) -> None:
        self.checked.append(value)
        if self.allowed_host not in value:
            raise ValueError(f"out of scope: {value}")


def tool_result(name, findings=None, success=True, stdout="ok"):
    class Result:
        pass

    result = Result()
    result.tool_name = name
    result.success = success
    result.findings = findings or []
    result.stdout = stdout
    result.stderr = "" if success else "boom"
    result.status = "success" if success else "failed"
    result.error_message = "" if success else "boom"
    return result


def plan_payload(phase, agents, delegate=True, reasoning="because"):
    return {
        "phase": phase,
        "delegate": delegate,
        "reasoning": reasoning,
        "agents": agents,
    }


def agent_payload(agent_id, role="Specialist", objective="Investigate", tools=("httpx",), **extra):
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
        **extra,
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


def make_supervisor(llm, executed, *, phase="recon", findings=None, limits=None,
                    should_cancel=None, checkpoint=None, allowed_target="target.test"):
    state = FakeState()
    scope = FakeScope(allowed_target)

    def _execute(name, arguments, timeout):
        executed.append({"tool": name, "arguments": dict(arguments)})
        return tool_result(name, findings=findings or [{"title": "Observed thing"}])

    return PhaseSupervisor(
        engagement_id="ENG-TEST",
        phase=phase,
        target=f"https://{allowed_target}",
        llm_service=llm,
        tool_executor=_execute,
        tool_catalogue=tuple(
            {
                "name": name,
                "description": f"{name} tool",
                "parameters": [{"name": "target", "type": "string", "required": True}],
            }
            for name in ("httpx", "nuclei", "nmap", "katana", "jwt_tool")
        ),
        scope_validator=scope,
        engagement_state=state,
        limits=limits or BlitzLimits(max_concurrent_agents=2, tool_budget_per_agent=2),
        should_cancel=should_cancel,
        checkpoint_manager=checkpoint,
    ), state


# ── planning and fan-out ─────────────────────────────────────────────────


def test_llm_can_choose_zero_agents():
    llm = FakeLLM([plan_payload("recon", [], delegate=False, reasoning="nothing to split")])
    executed = []
    supervisor, state = make_supervisor(llm, executed)
    result = supervisor.run()

    assert result.activated is True
    assert result.degraded is False
    assert result.reports == []
    assert result.findings == []
    assert result.decision.delegate is False
    assert executed == []
    assert result.synthesis["decision"] == "no_delegation"
    assert state.records == []


def test_llm_can_choose_one_agent():
    spec = agent_payload("recon-single")
    llm = FakeLLM([
        plan_payload("recon", [spec]),
        decision(action={"tool": "httpx", "arguments": {"target": "https://target.test"}}),
        decision(complete=True, summary="settled"),
        plan_payload("recon", [], delegate=False, reasoning="enough"),
    ])
    executed = []
    supervisor, _ = make_supervisor(llm, executed)
    result = supervisor.run()

    assert len(result.reports) == 1
    assert result.reports[0].agent_id == "recon-single"
    assert executed == [{"tool": "httpx", "arguments": {"target": "https://target.test"}}]
    assert len(result.waves) >= 1


def test_llm_can_choose_many_agents_and_they_run_independently():
    specs = [agent_payload(f"recon-{i}", role=f"Role {i}") for i in range(5)]
    llm = FakeLLM([
        plan_payload("recon", specs),
        *[decision(complete=True) for _ in range(5)],
        plan_payload("recon", [], delegate=False),
    ])
    executed = []
    supervisor, _ = make_supervisor(llm, executed)
    result = supervisor.run()

    assert {report.agent_id for report in result.reports} == {f"recon-{i}" for i in range(5)}
    assert len(result.decision.agents) == 5


def test_different_phases_get_different_agent_counts():
    phase_a = "recon"
    phase_b = "api_discovery"
    llm_a = FakeLLM([
        plan_payload(phase_a, [agent_payload("a-1"), agent_payload("a-2")]),
        decision(complete=True),
        decision(complete=True),
        plan_payload(phase_a, [], delegate=False),
    ])
    llm_b = FakeLLM([
        plan_payload(phase_b, [agent_payload("b-1", role="GraphQL Cost Analyst")]),
        decision(complete=True),
        plan_payload(phase_b, [], delegate=False),
    ])
    executed = []
    supervisor_a, _ = make_supervisor(llm_a, executed, phase=phase_a)
    supervisor_b, _ = make_supervisor(llm_b, executed, phase=phase_b)

    result_a = supervisor_a.run()
    result_b = supervisor_b.run()

    assert len(result_a.reports) == 2
    assert len(result_b.reports) == 1
    assert result_b.reports[0].role == "GraphQL Cost Analyst"


def test_dynamic_specialist_roles_are_not_limited_to_a_catalogue():
    spec = agent_payload(
        "graphql-depth",
        role="GraphQL Query-Depth Auditor",
        objective="Find unbounded traversal in the GraphQL schema",
        tools=("httpx",),
    )
    llm = FakeLLM([plan_payload("api_discovery", [spec]), decision(complete=True),
                   plan_payload("api_discovery", [], delegate=False)])
    executed = []
    supervisor, _ = make_supervisor(llm, executed, phase="api_discovery")
    result = supervisor.run()

    assert result.reports[0].role == "GraphQL Query-Depth Auditor"
    assert "GraphQL" in result.synthesis["provenance"][0]["objective"]


def test_plan_validation_rejects_unknown_tools_and_bad_dependencies():
    with pytest.raises(BlitzPlanError, match="outside the permitted set"):
        parse_plan(
            plan_payload("recon", [agent_payload("a", tools=("metasploit",))]),
            phase="recon",
            allowed_tools=frozenset({"httpx"}),
        )
    with pytest.raises(BlitzPlanError, match="unknown agent"):
        parse_plan(
            plan_payload("recon", [agent_payload("a", depends_on=["ghost"])]),
            phase="recon",
            allowed_tools=frozenset({"httpx"}),
        )
    with pytest.raises(BlitzPlanError, match="cycle"):
        parse_plan(
            plan_payload(
                "recon",
                [
                    agent_payload("a", depends_on=["b"]),
                    agent_payload("b", depends_on=["a"]),
                ],
            ),
            phase="recon",
            allowed_tools=frozenset({"httpx"}),
        )
    with pytest.raises(BlitzPlanError, match="phase"):
        parse_plan(plan_payload("scanning", []), phase="recon")
    with pytest.raises(BlitzPlanError, match="delegation is unnecessary"):
        parse_plan(
            plan_payload("recon", [agent_payload("a")], delegate=False),
            phase="recon",
            allowed_tools=frozenset({"httpx"}),
        )


def test_multiple_execution_waves():
    wave_one = agent_payload("wave1-service")
    wave_two = [agent_payload("wave2-route"), agent_payload("wave2-auth")]
    llm = FakeLLM([
        plan_payload("recon", [wave_one]),
        decision(complete=True),
        plan_payload("recon", wave_two, reasoning="new routes discovered"),
        decision(complete=True),
        decision(complete=True),
        plan_payload("recon", [], delegate=False, reasoning="gaps closed"),
    ])
    executed = []
    supervisor, _ = make_supervisor(llm, executed)
    result = supervisor.run()

    assert len(result.waves) == 2
    assert {report.agent_id for report in result.reports} == {
        "wave1-service",
        "wave2-route",
        "wave2-auth",
    }
    # The second wave's agents were requested only after reviewing wave one.
    review_prompts = [user for _, user in llm.calls if "wave 0" in user]
    assert review_prompts, "the wave review prompt must carry the first wave's reports"
    assert "never performed" not in review_prompts[0]


def test_agents_receive_isolated_instructions_and_context():
    specs = [
        agent_payload("iso-a", role="Services Analyst", objective="Map services"),
        agent_payload("iso-b", role="Auth Analyst", objective="Map login flows"),
    ]
    llm = FakeLLM([
        plan_payload("recon", specs),
        decision(complete=True),
        decision(complete=True),
        plan_payload("recon", [], delegate=False),
    ])
    executed = []
    supervisor, _ = make_supervisor(llm, executed)
    supervisor.run()

    systems = [system for system, _ in llm.calls]
    agent_prompts = [system for system in systems if "one of several agents working in parallel" in system]
    assert len(agent_prompts) == 2
    assert any("Map services" in prompt and "Map login flows" not in prompt for prompt in agent_prompts)
    assert any("Map login flows" in prompt and "Map services" not in prompt for prompt in agent_prompts)
    users = [user for system, user in llm.calls if "one of several agents working in parallel" in system]
    assert all("fact for iso-a" not in user or "fact for iso-b" not in user for user in users)


# ── evidence provenance ──────────────────────────────────────────────────


def test_findings_require_real_execution_evidence():
    spec = agent_payload("evidence-agent")
    fabricated = {
        "title": "SQL injection in /login",
        "type": "SQLI",
        "severity": "CRITICAL",
        "endpoint": "https://target.test/login",
        "evidence_refs": ["not-a-real-execution"],
    }
    llm = FakeLLM([
        plan_payload("recon", [spec]),
        decision(
            action={"tool": "httpx", "arguments": {"target": "https://target.test"}},
            findings=[fabricated],
        ),
        decision(complete=True),
        plan_payload("recon", [], delegate=False),
    ])
    executed = []
    supervisor, _ = make_supervisor(llm, executed)
    result = supervisor.run()

    report = result.reports[0]
    assert report.findings == []
    assert report.rejected_findings[0]["reason"].startswith("references execution")
    assert result.findings == []


def test_evidence_provenance_reaches_synthesis():
    spec = agent_payload("prov-agent", role="Route Analyst")
    llm = FakeLLM([
        plan_payload("recon", [spec]),
        # First decision only executes the tool: the agent cannot know the id yet.
        decision(action={"tool": "httpx", "arguments": {"target": "https://target.test"}}),
        decision(complete=True),
        plan_payload("recon", [], delegate=False),
    ])
    executed = []
    supervisor, _ = make_supervisor(llm, executed)
    result = supervisor.run()

    report = result.reports[0]
    assert report.tool_executions[0].execution_id
    assert report.evidence_refs == []  # no finding claimed, so no accepted refs

    # Now a finding that cites the execution the platform recorded.
    captured = {}

    def _execute(name, arguments, timeout):
        executed.append({"tool": name})
        return tool_result(name, findings=[{"title": "Open redirect"}])

    class IdLLM(FakeLLM):
        def chat_json(self, system_prompt, user_prompt, max_tokens=500, **kwargs):
            if "one of several agents working in parallel" not in system_prompt:
                return super().chat_json(system_prompt, user_prompt, max_tokens)
            import re

            match = re.search(r'"execution_id": "([^"]+)"', user_prompt)
            if match:
                captured["id"] = match.group(1)
                return decision(
                    findings=[
                        {
                            "title": "Open redirect",
                            "type": "OPEN_REDIRECT",
                            "severity": "MEDIUM",
                            "endpoint": "https://target.test/next",
                            "confidence": 0.8,
                            "evidence_refs": [match.group(1)],
                        }
                    ],
                    complete=True,
                    summary="redirect confirmed by execution",
                )
            return decision(action={"tool": "httpx", "arguments": {"target": "https://target.test"}})

    llm = IdLLM([
        plan_payload("recon", [spec]),
        plan_payload("recon", [], delegate=False),
    ])
    supervisor = PhaseSupervisor(
        engagement_id="ENG-TEST",
        phase="recon",
        target="https://target.test",
        llm_service=llm,
        tool_executor=_execute,
        tool_catalogue=({"name": "httpx", "description": "http"},),
        scope_validator=FakeScope(),
        engagement_state=FakeState(),
        limits=BlitzLimits(max_concurrent_agents=1, tool_budget_per_agent=3),
    )
    result = supervisor.run()
    finding = result.findings[0]
    assert finding["source_agent"] == "prov-agent"
    assert finding["evidence"]["execution_ids"] == [captured["id"]]
    assert captured["id"] in finding["evidence_refs"]
    assert result.synthesis["provenance"][0]["agent_id"] == "prov-agent"


# ── failures, safety, limits ─────────────────────────────────────────────


def test_one_agent_failure_does_not_destroy_the_phase():
    specs = [agent_payload("good-agent"), agent_payload("bad-agent")]

    class ExplodingEngine:
        def execute(self, name, args=None, timeout=None, **kwargs):
            raise RuntimeError("tool crashed hard")

    class RoleAwareLLM(FakeLLM):
        """Each agent gets its own decision, independent of thread scheduling."""

        def chat_json(self, system_prompt, user_prompt, max_tokens=500, **kwargs):
            if "one of several agents working in parallel" in system_prompt:
                if "good-agent" in system_prompt:
                    return decision(complete=True, summary="nothing to run")
                return decision(
                    action={"tool": "httpx", "arguments": {"target": "https://target.test"}}
                )
            return super().chat_json(system_prompt, user_prompt, max_tokens)

    llm = RoleAwareLLM([
        plan_payload("recon", specs),
        plan_payload("recon", [], delegate=False),
    ])
    supervisor = PhaseSupervisor(
        engagement_id="ENG-TEST",
        phase="recon",
        target="https://target.test",
        llm_service=llm,
        tool_executor=lambda name, args, timeout: (_ for _ in ()).throw(RuntimeError("crashed")),
        tool_catalogue=({"name": "httpx", "description": "http"},),
        scope_validator=FakeScope(),
        engagement_state=FakeState(),
        limits=BlitzLimits(max_concurrent_agents=1, tool_budget_per_agent=2),
    )
    result = supervisor.run()

    assert result.activated is True
    assert len(result.reports) == 2
    statuses = {report.agent_id: report.status for report in result.reports}
    assert statuses["good-agent"] == "completed"
    assert statuses["bad-agent"] in ("failed", "partial")
    assert any("bad-agent" in error for error in result.errors)


def test_scope_enforcement_blocks_out_of_scope_agent_actions():
    spec = agent_payload("scope-agent")
    llm = FakeLLM([
        plan_payload("recon", [spec]),
        decision(action={"tool": "httpx", "arguments": {"target": "https://evil.test"}}),
        decision(complete=True),
        plan_payload("recon", [], delegate=False),
    ])
    executed = []

    def _execute(name, arguments, timeout):  # pragma: no cover - must not run
        executed.append(name)
        return tool_result(name)

    supervisor = PhaseSupervisor(
        engagement_id="ENG-TEST",
        phase="recon",
        target="https://target.test",
        llm_service=llm,
        tool_executor=_execute,
        tool_catalogue=({"name": "httpx", "description": "http"},),
        scope_validator=FakeScope("target.test"),
        engagement_state=FakeState(),
        limits=BlitzLimits(max_concurrent_agents=1, tool_budget_per_agent=2),
    )
    result = supervisor.run()

    assert executed == [], "an out-of-scope action must never reach the tool"
    report = result.reports[0]
    assert report.tool_executions[0].success is False
    assert "scope" in (report.tool_executions[0].error or "").lower()


def _citing_llm(*, verification_status=None):
    """Fake LLM that executes one tool, then cites the id the prompt reports."""

    import re

    class CitingLLM(FakeLLM):
        def chat_json(self, system_prompt, user_prompt, max_tokens=500, **kwargs):
            if "one of several agents working in parallel" not in system_prompt:
                return super().chat_json(system_prompt, user_prompt, max_tokens)
            match = re.search(r'"execution_id": "([^"]+)"', user_prompt)
            if match:
                entry = {
                    "title": "Evidence-backed finding",
                    "type": "SQLi",
                    "endpoint": "https://target.test",
                    "severity": "HIGH",
                    "confidence": 0.8,
                    "evidence_refs": [match.group(1)],
                }
                if verification_status:
                    entry["verification_status"] = verification_status
                return decision(findings=[entry], complete=True)
            return decision(
                action={
                    "tool": "httpx",
                    "arguments": {"target": "https://target.test"},
                }
            )

    return CitingLLM


def test_every_execution_is_recorded_on_the_aee_boundary():
    spec = agent_payload("aee-agent")
    llm = _citing_llm()([
        plan_payload("recon", [spec]),
        plan_payload("recon", [], delegate=False),
    ])
    executed = []
    supervisor, state = make_supervisor(llm, executed)
    result = supervisor.run()

    assert len(state.records) == 1
    assert state.records[0].tool == "httpx"
    assert state.records[0].execution_id
    # The evidence id in the agent report must be the *actual* AEE execution
    # record id, not a synthetic label: it has to resolve to a persisted record.
    report = result.reports[0]
    assert report.tool_executions[0].execution_id == state.records[0].execution_id
    persisted_ids = {record.execution_id for record in state.records}
    finding = result.findings[0]
    assert finding["evidence_refs"]
    assert set(finding["evidence_refs"]) <= persisted_ids
    assert finding["evidence"]["execution_ids"] == [state.records[0].execution_id]


def test_unsupported_confirmation_claim_stays_suspected():
    spec = agent_payload("claiming-agent")
    llm = _citing_llm(verification_status="confirmed")([
        plan_payload("recon", [spec]),
        plan_payload("recon", [], delegate=False),
    ])
    supervisor, _ = make_supervisor(llm, [])
    result = supervisor.run()

    finding = result.findings[0]
    # A successful tool run is evidence, not verification. The agent's own
    # "confirmed" claim must not survive the verification boundary.
    assert finding["verification_status"] == "suspected"
    assert finding.get("claimed_verification_status") == "confirmed"
    assert result.synthesis["confirmed"] == 0
    assert result.synthesis["suspected"] >= 1


def test_cancellation_during_llm_call_prevents_tool_dispatch():
    """A stop that arrives while the LLM request is in flight must not lead to
    a new tool execution when the response comes back."""

    flag = {"value": False}
    executed: list[str] = []

    class Engine:
        def execute(self, name, args=None, timeout=None, **kwargs):
            executed.append(name)
            return tool_result(name)

    class CancelDuringCallLLM(FakeLLM):
        def chat_json(self, system_prompt, user_prompt, max_tokens=500, **kwargs):
            # The operator cancels while this request is in flight; the response
            # still returns an actionable tool.
            flag["value"] = True
            return decision(
                action={
                    "tool": "httpx",
                    "arguments": {"target": "https://target.test"},
                }
            )

    agent = BlitzSubAgent(
        spec=BlitzAgentSpec(
            id="midflight-agent",
            role="Specialist",
            objective="Investigate",
            instructions="Probe the target.",
            tools=("httpx",),
        ),
        phase="recon",
        engagement_id="ENG-TEST",
        target="https://target.test",
        llm_service=CancelDuringCallLLM([]),
        engine=Engine(),
        tool_catalogue={"httpx": {"name": "httpx", "description": "http"}},
        limits=BlitzLimits(max_concurrent_agents=1, tool_budget_per_agent=2),
        should_cancel=lambda: flag["value"],
    )
    report = agent.run()

    assert executed == [], "no tool may start after cancellation"
    assert report.status == "cancelled"
    assert report.tool_executions == []
    assert any("no new tool was dispatched" in error for error in report.errors)


def test_many_agents_are_allowed_and_cancellation_stops_dispatch():
    # There is no per-phase agent ceiling: the LLM may create as many agents as
    # the phase needs. (The shared token allowance, not an agent count, is the
    # usage limit.)
    many = [agent_payload(f"a-{i}") for i in range(4)]
    llm = FakeLLM([
        plan_payload("recon", many),
        *[decision(complete=True) for _ in many],
        plan_payload("recon", [], delegate=False),
    ])
    executed = []
    supervisor, _ = make_supervisor(llm, executed, limits=BlitzLimits())
    result = supervisor.run()
    assert result.degraded is False
    assert len(result.reports) == 4

    spec = agent_payload("cancel-agent")
    llm2 = FakeLLM([
        plan_payload("recon", [spec]),
        decision(action={"tool": "httpx", "arguments": {"target": "https://target.test"}}),
        decision(complete=True),
        plan_payload("recon", [], delegate=False),
    ])
    supervisor2, _ = make_supervisor(llm2, [], should_cancel=lambda: True)
    result2 = supervisor2.run()
    assert result2.cancelled is True
    assert result2.reports == []


def test_shared_token_allowance_stops_new_investigation_visibly():
    from agent.blitz.models import UsageMeter

    spec = agent_payload("token-agent")
    llm = FakeLLM([
        plan_payload("recon", [spec]),
        decision(action={"tool": "httpx", "arguments": {"target": "https://target.test"}}),
        decision(complete=True),
        plan_payload("recon", [], delegate=False),
    ])
    meter = UsageMeter(max_total_tokens=5)
    supervisor, _ = make_supervisor(llm, [])
    supervisor.usage = meter
    # The planner call already spends the allowance, so the phase must stop
    # after planning and report why, rather than silently looking finished.
    meter.record(10, 10)
    result = supervisor.run()

    assert result.early_stop
    assert "token allowance" in result.early_stop.lower()
    assert result.usage["exhausted"] is True
    assert result.usage["tokens_used"] == 20


def test_planning_failure_degrades_visibly():
    class DeadLLM:
        def is_available(self):
            return False

        def chat_json(self, *args, **kwargs):  # pragma: no cover - never called
            raise AssertionError("dead LLM must not be called")

    supervisor, state = make_supervisor(DeadLLM(), [])
    result = supervisor.run()

    assert result.activated is False
    assert result.degraded is True
    assert "LLM unavailable" in result.degraded_reason
    assert result.findings == []
    assert state.records == []


def test_missing_scope_validator_refuses_to_dispatch():
    llm = FakeLLM([plan_payload("recon", [agent_payload("x")])])
    supervisor = PhaseSupervisor(
        engagement_id="ENG-TEST",
        phase="recon",
        target="https://target.test",
        llm_service=llm,
        tool_executor=lambda *a, **k: tool_result("httpx"),
        tool_catalogue=({"name": "httpx"},),
        scope_validator=None,
    )
    result = supervisor.run()
    assert result.degraded is True
    assert "authorization" in result.degraded_reason
    assert result.reports == []


def test_checkpoint_recovery_skips_completed_agents():
    class Checkpoint:
        def __init__(self):
            self.saved = []

        def save_checkpoint(self, engagement_id, phase, data):
            self.saved.append((phase, data))
            self.data = data
            return "cp-1"

        def load_checkpoint(self, engagement_id):
            return {"data": self.data} if hasattr(self, "data") else None

    checkpoint = Checkpoint()
    spec = agent_payload("resume-agent")
    first_llm = FakeLLM([
        plan_payload("recon", [spec]),
        decision(action={"tool": "httpx", "arguments": {"target": "https://target.test"}}),
        decision(complete=True),
        plan_payload("recon", [], delegate=False),
    ])
    executed: list[dict] = []
    supervisor, _ = make_supervisor(first_llm, executed, checkpoint=checkpoint)
    first = supervisor.run()
    assert len(checkpoint.saved) >= 1
    assert first.reports
    # Simulate an interruption: a checkpoint written mid-run is not complete.
    checkpoint.data["completed"] = False

    # A restart replans the same agent; its persisted report is reused instead
    # of running the agent (and its tools) a second time.
    second_llm = FakeLLM([
        plan_payload("recon", [spec]),
        plan_payload("recon", [], delegate=False),
    ])
    supervisor2, _ = make_supervisor(second_llm, executed, checkpoint=checkpoint)
    second = supervisor2.run()
    assert len(second.reports) == 1
    assert "resumed from checkpoint" in second.reports[0].summary
    assert not any(
        "one of several agents working in parallel" in system
        for system, _ in second_llm.calls
    )


def test_completed_phase_checkpoint_is_not_replayed():
    """Re-running a finished phase must dispatch its own agents.

    Regression: the checkpoint is keyed by engagement/phase/target only, so
    without the `completed` flag a fresh attempt of the same phase replayed the
    previous run's reports and silently skipped every agent.
    """

    class Checkpoint:
        def __init__(self):
            self.data = None

        def save_checkpoint(self, engagement_id, phase, data):
            self.data = data

        def load_checkpoint(self, engagement_id):
            return {"data": self.data} if self.data else None

    checkpoint = Checkpoint()
    spec = agent_payload("fresh-agent")
    executed: list[dict] = []
    first = make_supervisor(
        FakeLLM([
            plan_payload("recon", [spec]),
            decision(action={"tool": "httpx", "arguments": {"target": "https://target.test"}}),
            decision(complete=True),
            plan_payload("recon", [], delegate=False),
        ]),
        executed,
        checkpoint=checkpoint,
    )[0]
    first.run()
    assert checkpoint.data["completed"] is True

    # Same agent id, fresh run: it must execute again, not resume.
    executed_again: list[dict] = []
    second_llm = FakeLLM([
        plan_payload("recon", [spec]),
        decision(action={"tool": "httpx", "arguments": {"target": "https://target.test"}}),
        decision(complete=True),
        plan_payload("recon", [], delegate=False),
    ])
    second = make_supervisor(second_llm, executed_again, checkpoint=checkpoint)[0].run()
    assert second.reports[0].tool_executions, "the agent must run its own tools"
    assert executed_again, "a completed phase must not replay persisted reports"



# ── synthesis ────────────────────────────────────────────────────────────


def test_synthesis_deduplicates_and_keeps_provenance():
    spec_one = agent_payload("dup-a")
    spec_two = agent_payload("dup-b", role="Second opinion")
    finding = {
        "title": "Reflected XSS",
        "type": "XSS",
        "severity": "HIGH",
        "endpoint": "https://target.test/search",
        "confidence": 0.9,
        "evidence_refs": [],
        "verification_status": "suspected",
    }

    class ScriptedLLM(FakeLLM):
        def chat_json(self, system_prompt, user_prompt, max_tokens=500, **kwargs):
            if "one of several agents working in parallel" not in system_prompt:
                return super().chat_json(system_prompt, user_prompt, max_tokens)
            import re

            match = re.search(r'"execution_id": "([^"]+)"', user_prompt)
            if match:
                return decision(findings=[{**finding, "evidence_refs": [match.group(1)]}], complete=True)
            return decision(action={"tool": "httpx", "arguments": {"target": "https://target.test"}})

    llm = ScriptedLLM([
        plan_payload("recon", [spec_one, spec_two]),
        plan_payload("recon", [], delegate=False),
    ])
    executed = []
    supervisor, _ = make_supervisor(llm, executed)
    result = supervisor.run()

    assert len(result.findings) == 1
    merged = result.findings[0]
    assert merged["source_agent"] in ("dup-a", "dup-b")
    assert {source["agent_id"] for source in merged["sources"]} == {"dup-a", "dup-b"}
    assert result.synthesis["duplicates_removed"] == 1


def test_synthesis_surfaces_conflicting_findings_and_never_confirms_them():

    def report(agent_id, severity, status):
        return BlitzAgentReport(
            agent_id=agent_id,
            role=agent_id,
            phase="recon",
            objective="o",
            findings=[
                {
                    "type": "AUTH_BYPASS",
                    "endpoint": "https://target.test/admin",
                    "severity": severity,
                    "confidence": 0.6,
                    "evidence_refs": [f"{agent_id}-exec"],
                    "verification_status": status,
                }
            ],
            evidence_refs=[f"{agent_id}-exec"],
        )

    synthesis = synthesize([report("a", "CRITICAL", "confirmed"), report("b", "LOW", "suspected")])

    assert len(synthesis["conflicts"]) == 1
    assert synthesis["conflicts"][0]["resolution"] == "requires_verification"
    assert synthesis["findings"][0]["verification_status"] == "suspected"
    assert synthesis["confirmed"] == 0


def test_agent_runner_rejects_findings_without_evidence():
    spec = BlitzAgentSpec(
        id="unit",
        role="Analyst",
        objective="Check redirects",
        instructions="Look at /next",
        tools=("httpx",),
    )

    class Engine:
        def execute(self, name, args=None, timeout=None, **kwargs):
            return tool_result(name)

    llm = FakeLLM([
        decision(
            findings=[
                {
                    "title": "Invented",
                    "type": "XSS",
                    "evidence_refs": ["fake"],
                }
            ],
            complete=True,
        )
    ])
    agent = BlitzSubAgent(
        spec=spec,
        phase="recon",
        engagement_id="ENG",
        target="https://target.test",
        llm_service=llm,
        engine=Engine(),
        tool_catalogue={"httpx": {"name": "httpx"}},
        limits=BlitzLimits(tool_budget_per_agent=1),
    )
    report = agent.run()
    assert report.findings == []
    assert report.rejected_findings


def test_usage_meter_records_provider_tokens_and_uncapped_disables_only_the_cap():
    from agent.blitz.models import UsageMeter

    class Svc:
        def chat_json(self, system_prompt, user_prompt, max_tokens=500, on_usage=None):
            if on_usage is not None:
                on_usage(100, 50)
            return {"ok": True}

    capped = UsageMeter(max_total_tokens=100)
    capped.call(Svc(), system_prompt="s", user_prompt="u", max_tokens=10)
    assert capped.tokens_used == 150
    assert capped.exhausted() is True
    assert capped.remaining() == 0
    assert capped.as_dict()["exhausted"] is True

    uncapped = UsageMeter(max_total_tokens=0)
    uncapped.call(Svc(), system_prompt="s", user_prompt="u", max_tokens=10)
    assert uncapped.tokens_used == 150
    assert uncapped.exhausted() is False
    assert uncapped.remaining() == -1
    assert uncapped.as_dict()["uncapped"] is True
