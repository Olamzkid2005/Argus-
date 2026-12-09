"""Phase 7 services reach their intended consumers (P7-1..P7-3)."""

from __future__ import annotations

from types import SimpleNamespace

from agent.react_agent import ReActAgent
from orchestrator_pkg.planning.adaptive_planner import (
    AdaptiveWorkflowPlanner,
    TestingPhase,
    WorkflowPlan,
)
from orchestrator_pkg.planning.phases._types import ToolTask
from runtime.pre_gate import (
    DuplicateDecision,
    PriorWorkItem,
    ProposedStep,
    ReadOnlyPreGate,
)


def _scope_resolver(_engagement_id):
    return SimpleNamespace(
        authorized=True,
        error="",
        source="environment_allowlist",
        reference=lambda: {
            "schema_version": 1,
            "engagement_id": "ENG-1",
            "source": "environment_allowlist",
            "policy": "test",
            "fingerprint": "fp",
        },
    )


def test_pre_gate_reads_observation_history_as_unverified_work():
    observation = {
        "tool": "httpx",
        "payload": {"kind": "endpoint", "value": "https://api.test/admin"},
        "recorded_at": "2026-12-08T10:00:00+00:00",
    }
    gate = ReadOnlyPreGate(
        findings_reader=lambda _id: [],
        verifications_reader=lambda _id: [],
        actions_reader=lambda _id: [],
        observations_reader=lambda _id: [observation],
        scope_resolver=_scope_resolver,
    )
    report = gate.run(
        "ENG-1",
        target="https://api.test",
        proposed_steps=[
            {"tool": "httpx", "target": "https://api.test", "endpoint": "/admin"}
        ],
    )
    assert any(item.kind == "observation" for item in report.prior_work)
    observed = next(item for item in report.prior_work if item.kind == "observation")
    assert observed.completed is False
    assert observed.verified is False
    assert report.decisions[0].duplicate is False
    assert report.decisions[0].history_complete is True


def test_planner_annotates_duplicate_without_dropping_it():
    plan = WorkflowPlan(
        target_url="https://api.test",
        phases=[
            TestingPhase(
                name="scanning",
                tools=[ToolTask(tool_name="nuclei", args_template=["-u", "{target}"])],
            )
        ],
    )
    decision = DuplicateDecision(
        step=ProposedStep(tool="nuclei", target="https://api.test", index=0),
        duplicate=True,
        reason="equivalent work already completed by findings",
        existing=PriorWorkItem(
            key="k",
            kind="finding",
            source="findings",
            target="https://api.test",
            completed=True,
            verified=True,
        ),
    )
    AdaptiveWorkflowPlanner.apply_duplicate_decisions(plan, [decision])
    task = plan.phases[0].tools[0]
    assert task.admitted is False
    assert task.duplicate_of == "findings"
    assert "DUPLICATE WORK" in AdaptiveWorkflowPlanner().format_plan_for_agent(plan)


def test_react_agent_injects_the_filtered_continuity_packet():
    class FakeLLM:
        def __init__(self):
            self.user_prompt = ""

        def is_available(self):
            return True

        def chat_json(self, **kwargs):
            self.user_prompt = kwargs.get("user_prompt", "")
            return {"_fallback": True, "_reason": "test"}

    fake = FakeLLM()
    agent = ReActAgent(
        registry=SimpleNamespace(
            list_tools=lambda: [],
            get_tool=lambda _name: None,
        ),
        llm_client=fake,
        phase="recon",
        continuity_context="OBJECTIVE: assess the API\nCONFIRMED FINDINGS:\n- one",
    )
    agent._call_llm_for_action("task", "", set(), None, llm_service=fake)
    assert "EVIDENCE-GATED CONTINUITY MEMORY" in fake.user_prompt
    assert "OBJECTIVE: assess the API" in fake.user_prompt
