"""Planner, replanning, executor, agent, closeout, reporting and memory integration."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from agent.continuity_repository import (
    HYPOTHESIS_RECORDED,
    OBSERVATION_RECORDED,
    SQLiteContinuityJournal,
)
from agent.react_agent import ReActAgent
from agent.tool_registry import ToolRegistry
from incremental_intelligence.memory import (
    journal_accumulation,
    record_retrieved_hypotheses,
)
from incremental_intelligence.planner import (
    apply_to_plan,
    planning_brief,
    rank_alternatives,
)
from incremental_intelligence.service import (
    IncrementalIntelligenceService,
    reset_incremental_service,
)
from incremental_intelligence.store import (
    _SQLiteIncrementalIntelligenceStore,
    reset_incremental_store,
)
from orchestrator_pkg.planning.adaptive_executor import AdaptivePlanExecutor
from orchestrator_pkg.planning.adaptive_planner import (
    AdaptiveWorkflowPlanner,
    TestingPhase,
    ToolTask,
    WorkflowPlan,
)
from orchestrator_pkg.planning.engagement_intelligence import (
    EngagementIntelligenceRuntime,
)
from orchestrator_pkg.planning.verification_replanning import (
    VerificationReplanController,
)
from orchestrator_pkg.reporting.report_generation_service import (
    ReportGenerationService,
)
from runtime.closeout import (
    STEP_COMPLETED,
    STEP_SKIPPED,
    _step_incremental_intelligence,
)
from spec.learner import OutcomeSubmission
from spec.service import SpecService
from spec.store import _SQLiteSpecStore, reset_spec_store
from tests import incremental_support as helper
from tests import spec_authority_support as support
from tools.verification.contracts import contracts

TENANT = "00000000-0000-0000-0000-0000000e0001"
OBJECTIVE = "bypass a login form using default administrative credentials"
CATEGORY = "authentication-weakness"


@pytest.fixture()
def db_path(tmp_path, monkeypatch):
    path = str(tmp_path / "incremental-integration.db")
    monkeypatch.setenv("ARGUS_SPEC_DB", path)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    reset_spec_store()
    reset_incremental_store()
    reset_incremental_service()
    yield path
    reset_incremental_service()
    reset_spec_store()


@pytest.fixture(autouse=True)
def _authority(monkeypatch):
    support.install(monkeypatch)
    yield
    support.clear()


@pytest.fixture()
def spec_store(db_path):
    return _SQLiteSpecStore(db_path)


@pytest.fixture()
def spec(spec_store):
    service = SpecService(spec_store)
    yield service
    service.stop()


@pytest.fixture()
def contract():
    return contracts()[0]


@pytest.fixture()
def intelligence(db_path, spec_store):
    store = _SQLiteIncrementalIntelligenceStore(db_path)
    service = IncrementalIntelligenceService(store=store, spec_store=spec_store)
    yield service
    store.close()


def _engagement(db_path, extra=None, tenant=TENANT) -> str:
    return helper.new_engagement(
        db_path,
        org_id=tenant,
        metadata=helper.login_context_metadata(extra=extra),
    )


def _task(
    name: str, priority: int = 0, *, depends_on: list[str] | None = None
) -> ToolTask:
    return ToolTask(
        tool_name=name,
        description=name,
        priority=priority,
        timeout=10,
        args_template=["{target}"],
        depends_on=list(depends_on or []),
    )


def _plan(*task_specs) -> WorkflowPlan:
    tasks = [_task(name, priority) for name, priority in task_specs]
    return WorkflowPlan(
        phases=[
            TestingPhase(
                name="one",
                description="one",
                activation_reason="test",
                order=10,
                tools=tasks,
            )
        ],
        target_url="https://app.example.com",
        total_phases=1,
        activated_phases=1,
        summary="test",
    )


class _Runner:
    def __init__(self):
        self.calls: list[str] = []

    def run(self, tool_name, args, timeout=180):
        self.calls.append(tool_name)
        return {
            "status": "success",
            "stdout": f"{tool_name} ok",
            "stderr": "",
            "exit_code": 0,
        }


class _Activator:
    def __init__(self):
        self.hypotheses: list[dict] = []

    def record_hypothesis(self, hypothesis_id, description, **kwargs):
        self.hypotheses.append(
            {"hypothesis_id": hypothesis_id, "description": description}
        )
        return {"id": hypothesis_id}

    def prioritize_plan(self, plan, graph_ctx):
        return plan

    def query_for_planner(self):
        return {
            "available": True,
            "assets": [],
            "asset_relationships": [],
            "suggested_objective_ids": [],
        }


def _seed_verified(intelligence, spec, contract, engagement_id, **kwargs):
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=engagement_id,
        contract=contract,
        action_id=kwargs.pop("action_id", "int-a"),
        **kwargs,
    )
    return intelligence.accumulate_for_engagement(engagement_id)


def test_planner_prioritizes_recommended_and_demotes_ineffective_without_removing(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    acc = _seed_verified(intelligence, spec, contract, eng_a)
    assert acc.created == 1

    # A genuinely failed diagnostic attempt with a different tool.
    failed = OutcomeSubmission(
        engagement_id=eng_a,
        action_id="failed-sqlmap",
        category=CATEGORY,
        objective=OBJECTIVE,
        tool="sqlmap",
        tool_sequence=["sqlmap"],
        environment=helper.default_environment(),
        error="sqlmap could not identify an injectable parameter on the login form",
        failed=True,
    )
    support.persist(failed)
    spec.learn_now(tenant_id=TENANT, submission=failed)
    acc_diag = intelligence.accumulate_for_engagement(eng_a)
    assert acc_diag.created == 1

    engine_result = intelligence.retrieve(
        eng_b, objective=OBJECTIVE, category=CATEGORY, limit=5
    )
    assert engine_result.recommended_ids()
    assert [item.record.tool_sequence for item in engine_result.avoid] == [
        ["sqlmap"]
    ]
    brief = planning_brief(engine_result)
    assert brief["available"] is True
    assert brief["recommended_tools"] == ["httpx", "hydra"]
    assert brief["ineffective_tools"] == ["sqlmap"]
    assert brief["authorization"]["grants_execution"] is False
    assert all(
        item["status"] == "historical_hypothesis"
        and item["requires_independent_verification"] is True
        and item["is_current_verified_finding"] is False
        and item["authorization"]["grants_execution"] is False
        for item in brief["hypotheses"]
    )
    assert all(
        item["status"] == "unverified_diagnostic" for item in brief["avoid"]
    )

    plan = _plan(("sqlmap", 0), ("nmap", 1), ("httpx", 10))
    first = apply_to_plan(plan, engine_result)
    tools = [task.tool_name for task in plan.phases[0].tools]
    # Recommended first, neutral preserved, ineffective last, nothing removed.
    assert tools == ["httpx", "nmap", "sqlmap"]
    assert [task.priority for task in plan.phases[0].tools] == [0, 1, 2]
    assert "[prioritized by historical hypothesis]" in (
        plan.phases[0].tools[0].description
    )
    assert len(plan.phases[0].tools) == 3
    # Applying twice is idempotent (same order, priorities, single marker).
    second = apply_to_plan(plan, engine_result)
    assert first == second
    assert [task.tool_name for task in plan.phases[0].tools] == tools
    assert [task.priority for task in plan.phases[0].tools] == [0, 1, 2]
    assert plan.phases[0].tools[0].description.count(
        "[prioritized by historical hypothesis]"
    ) == 1
    assert plan.intelligence_hypotheses == brief["hypotheses"]
    assert plan.intelligence_brief == brief


def test_planner_preserves_dependencies_for_recommended_tasks(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    _seed_verified(intelligence, spec, contract, eng_a)
    engine_result = intelligence.retrieve(
        eng_b, objective=OBJECTIVE, category=CATEGORY, limit=5
    )
    assert engine_result.recommended_tools() == ["httpx", "hydra"]

    # Recommended httpx depends on neutral nmap; recommended hydra depends on
    # recommended httpx. Historical prioritization must not invert either.
    plan = WorkflowPlan(
        phases=[
            TestingPhase(
                name="one",
                description="one",
                activation_reason="test",
                order=10,
                tools=[
                    _task("httpx", 0, depends_on=["nmap"]),
                    _task("hydra", 1, depends_on=["httpx"]),
                    _task("nmap", 10),
                ],
            )
        ],
        target_url="https://app.example.com",
        total_phases=1,
        activated_phases=1,
        summary="test",
    )
    first = apply_to_plan(plan, engine_result)
    tools = [task.tool_name for task in plan.phases[0].tools]
    assert tools == ["nmap", "httpx", "hydra"]
    assert [task.priority for task in plan.phases[0].tools] == [0, 1, 2]
    second = apply_to_plan(plan, engine_result)
    assert first == second
    assert [task.tool_name for task in plan.phases[0].tools] == tools
    assert [task.priority for task in plan.phases[0].tools] == [0, 1, 2]
    assert len(plan.phases[0].tools) == 3
    assert "[prioritized by historical hypothesis]" in (
        plan.phases[0].tools[1].description
    )
    assert "[prioritized by historical hypothesis]" in (
        plan.phases[0].tools[2].description
    )


def test_planner_keeps_ineffective_prerequisite_before_dependent(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    _seed_verified(intelligence, spec, contract, eng_a)
    failed = OutcomeSubmission(
        engagement_id=eng_a,
        action_id="dep-sqlmap",
        category=CATEGORY,
        objective=OBJECTIVE,
        tool="sqlmap",
        tool_sequence=["sqlmap"],
        environment=helper.default_environment(),
        error="sqlmap could not find an injectable parameter",
        failed=True,
    )
    support.persist(failed)
    spec.learn_now(tenant_id=TENANT, submission=failed)
    assert intelligence.accumulate_for_engagement(eng_a).created == 1
    engine_result = intelligence.retrieve(
        eng_b, objective=OBJECTIVE, category=CATEGORY, limit=5
    )
    assert engine_result.ineffective_tools() == ["sqlmap"]

    plan = WorkflowPlan(
        phases=[
            TestingPhase(
                name="one",
                description="one",
                activation_reason="test",
                order=10,
                tools=[
                    _task("nmap", 0, depends_on=["sqlmap"]),
                    _task("httpx", 1),
                    _task("sqlmap", 2),
                ],
            )
        ],
        target_url="https://app.example.com",
        total_phases=1,
        activated_phases=1,
        summary="test",
    )
    apply_to_plan(plan, engine_result)
    tools = [task.tool_name for task in plan.phases[0].tools]
    # sqlmap is demoted, but nmap depends on it, so sqlmap must run first.
    assert tools == ["httpx", "sqlmap", "nmap"]
    assert tools.index("sqlmap") < tools.index("nmap")


def test_verification_replanning_preserves_task_dependencies(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    _seed_verified(intelligence, spec, contract, eng_a)
    catalog = {
        "one": [
            _task("primary_tool"),
            _task("nmap"),
            _task("hydra"),
            _task("httpx", depends_on=["nmap"]),
        ]
    }
    controller = VerificationReplanController(
        AdaptiveWorkflowPlanner([]),
        _plan(("primary_tool", 0)),
        engagement_id=eng_b,
        target="https://app.example.com",
        tool_catalog=catalog,
        objectives=[{"id": "obj-1", "status": "pending"}],
        policy_gate=lambda tool, target, eng: True,
        scope_check=lambda target: True,
        intelligence_service=intelligence,
        intelligence_objective=OBJECTIVE,
    )
    decision = controller.process(
        {
            "status": "FAILED",
            "finding_id": "f-1",
            "failed_assumption": "default credentials are rejected",
        },
        phase_name="one",
        task=_task("primary_tool"),
    )
    assert decision.action == "replan"
    assert decision.revised_plan is not None
    planned = [task.tool_name for task in decision.revised_plan.phases[0].tools]
    assert set(planned) == {"httpx", "hydra", "nmap"}
    assert planned.index("nmap") < planned.index("httpx")
    runner = _Runner()
    execution = controller.execute_revised_plan(
        decision,
        runner,
        policy_gate=lambda tool, target, eng: True,
        scope_check=lambda target: True,
    )
    assert execution is not None
    assert execution.status == "completed", execution.to_dict()
    assert runner.calls == planned
    assert all(outcome.status == "completed" for outcome in execution.outcomes)


def test_executor_preserves_dependencies_when_priorities_are_inverted(
    db_path,
):
    eng = _engagement(db_path)
    plan = WorkflowPlan(
        phases=[
            TestingPhase(
                name="one",
                description="one",
                activation_reason="test",
                order=10,
                tools=[
                    _task("dependent", 0, depends_on=["bootstrap"]),
                    _task("bootstrap", 10),
                ],
            )
        ],
        target_url="https://app.example.com",
        total_phases=1,
        activated_phases=1,
        summary="test",
    )
    runner = _Runner()
    executor = AdaptivePlanExecutor(
        AdaptiveWorkflowPlanner([]),
        runner,
        engagement_id=eng,
        target="https://app.example.com",
        policy_gate=lambda tool, target, eng: True,
        scope_check=lambda target: True,
    )
    execution = executor.run(plan)
    assert execution.status == "completed", execution.to_dict()
    assert runner.calls == ["bootstrap", "dependent"]
    assert all(outcome.status == "completed" for outcome in execution.outcomes)


def test_rank_alternatives_orders_but_never_shortens(db_path, spec, contract, intelligence):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    _seed_verified(intelligence, spec, contract, eng_a)
    result = intelligence.retrieve(
        eng_b, objective=OBJECTIVE, category=CATEGORY
    )
    alternatives = [_task("nmap", 0), _task("hydra", 1), _task("httpx", 2)]
    ranked = rank_alternatives(alternatives, result)
    assert [task.tool_name for task in ranked] == ["httpx", "hydra", "nmap"]
    assert len(ranked) == len(alternatives)
    # Refused/empty results leave the order untouched.
    assert [
        task.tool_name
        for task in rank_alternatives(alternatives, None)
    ] == ["nmap", "hydra", "httpx"]


def test_verification_replanning_uses_intelligence_and_records_hypotheses(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    _seed_verified(intelligence, spec, contract, eng_a)
    catalog = {
        "one": [
            _task("primary_tool"),
            _task("nmap"),
            _task("hydra"),
            _task("httpx"),
        ]
    }
    controller = VerificationReplanController(
        AdaptiveWorkflowPlanner([]),
        _plan(("primary_tool", 0)),
        engagement_id=eng_b,
        target="https://app.example.com",
        tool_catalog=catalog,
        objectives=[{"id": "obj-1", "status": "pending"}],
        policy_gate=lambda tool, target, eng: True,
        scope_check=lambda target: True,
        intelligence_service=intelligence,
        intelligence_objective=OBJECTIVE,
    )
    decision = controller.process(
        {
            "status": "FAILED",
            "finding_id": "f-1",
            "failed_assumption": "default credentials are rejected",
        },
        phase_name="one",
        task=_task("primary_tool"),
    )
    assert decision.action == "replan"
    assert decision.revised_plan is not None
    planned = [task.tool_name for task in decision.revised_plan.phases[0].tools]
    # All alternatives remain; recommended tools are ranked ahead of neutral.
    assert planned == ["httpx", "hydra", "nmap"]
    assert set(planned) == {"httpx", "hydra", "nmap"}
    assert decision.intelligence_hypotheses
    assert decision.to_dict()["intelligence_hypotheses"] == decision.intelligence_hypotheses
    assert all(
        item["status"] == "historical_hypothesis"
        and item["authorization"]["grants_execution"] is False
        for item in decision.intelligence_hypotheses
    )
    # Usage history records that planning proposed the recommendation; only the
    # executor records "applied" after the task is actually authorized/attempted.
    events = intelligence.usage_history(eng_b)
    assert any(
        event["purpose"] == "replanning" and event["decision"] == "proposed"
        for event in events
    )


def test_executor_applies_intelligence_but_policy_and_scope_gates_still_deny(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    _seed_verified(intelligence, spec, contract, eng_a)

    # Normal path: recommendation rises to the front and usage is recorded.
    runner = _Runner()
    executor = AdaptivePlanExecutor(
        AdaptiveWorkflowPlanner([]),
        runner,
        engagement_id=eng_b,
        target="https://app.example.com",
        policy_gate=lambda tool, target, eng: True,
        scope_check=lambda target: True,
        intelligence_service=intelligence,
        intelligence_objective=OBJECTIVE,
    )
    execution = executor.run(_plan(("nmap", 0), ("httpx", 10)))
    assert execution.status == "completed"
    assert runner.calls[0] == "httpx"
    assert runner.calls == ["httpx", "nmap"]
    events = intelligence.usage_history(eng_b)
    assert any(
        event["purpose"] == "execution" and event["decision"] == "applied"
        for event in events
    )

    # Policy gate denial: the recommended tool must still be refused and the
    # runner must never be called for it.
    denied_runner = _Runner()
    denied_executor = AdaptivePlanExecutor(
        AdaptiveWorkflowPlanner([]),
        denied_runner,
        engagement_id=eng_b,
        target="https://app.example.com",
        policy_gate=lambda tool, target, eng: False,
        scope_check=lambda target: True,
        intelligence_service=intelligence,
        intelligence_objective=OBJECTIVE,
    )
    denied = denied_executor.run(_plan(("httpx", 0)))
    assert denied.status != "completed"
    assert denied.outcomes[0].status == "unauthorized"
    assert denied_runner.calls == []
    # No execution-applied usage event for the denied attempt.
    applied_execution = [
        event
        for event in intelligence.usage_history(eng_b)
        if event["purpose"] == "execution"
        and event["decision"] == "applied"
        and event["detail"].get("status") == "unauthorized"
    ]
    assert applied_execution == []

    # Scope gate denial also fails closed even when policy allows.
    scope_runner = _Runner()
    scope_executor = AdaptivePlanExecutor(
        AdaptiveWorkflowPlanner([]),
        scope_runner,
        engagement_id=eng_b,
        target="https://outside.example.net",
        policy_gate=lambda tool, target, eng: True,
        scope_check=lambda target: False,
        intelligence_service=intelligence,
        intelligence_objective=OBJECTIVE,
    )
    out_of_scope = scope_executor.run(_plan(("httpx", 0)))
    assert out_of_scope.outcomes[0].status == "unauthorized"
    assert scope_runner.calls == []
    # Intelligence never changed the outcome/authorization payload.
    assert denied.outcomes[0].status == "unauthorized"


def test_executor_survives_unavailable_intelligence_store(
    db_path, contract, intelligence
):
    eng_b = _engagement(db_path)

    class BrokenStore:
        backend = "fake"

        def query_heads_reporting(self, *args, **kwargs):
            raise RuntimeError("intelligence database offline")

        def record_usage(self, *args, **kwargs):
            raise RuntimeError("intelligence database offline")

        def links_for(self, *args, **kwargs):
            return []

    broken = IncrementalIntelligenceService(store=BrokenStore())
    runner = _Runner()
    executor = AdaptivePlanExecutor(
        AdaptiveWorkflowPlanner([]),
        runner,
        engagement_id=eng_b,
        target="https://app.example.com",
        policy_gate=lambda tool, target, eng: True,
        scope_check=lambda target: True,
        intelligence_service=broken,
        intelligence_objective=OBJECTIVE,
    )
    execution = executor.run(_plan(("nmap", 0), ("httpx", 10)))
    assert execution.status == "completed"
    assert set(runner.calls) == {"nmap", "httpx"}


def test_reporting_snapshot_exposes_refusal_and_retrieval_completeness(
    db_path, spec, contract, intelligence
):
    eng = _engagement(db_path, extra={"intelligence_access": False})
    runtime = EngagementIntelligenceRuntime(
        eng, AdaptiveWorkflowPlanner([]), intelligence_service=intelligence
    )
    block = runtime.reporting_snapshot(target="https://app.example.com")[
        "incremental_intelligence"
    ]
    assert block["available"] is False
    assert block["authorized"] is False
    assert block["reason"]
    # Completeness fields from planning_brief must be surfaced, never dropped.
    for key in ("complete", "incomplete_count", "malformed_count", "brief_reason"):
        assert key in block
    assert block["complete"] is False


def test_engagement_runtime_planner_and_reporting_snapshot_and_journal(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    _seed_verified(intelligence, spec, contract, eng_a)
    # B independently verifies its own discovery; reporting accumulation will
    # merge it into the shared record.
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_b,
        contract=contract,
        action_id="int-b",
        evidence_refs=[f"evidence/{eng_b}/login-proof.json"],
    )
    journal = SQLiteContinuityJournal(str(db_path) + ".journal.db")
    activator = _Activator()
    runtime = EngagementIntelligenceRuntime(
        eng_b,
        AdaptiveWorkflowPlanner([]),
        activator=activator,
        intelligence_service=intelligence,
    )
    # Attach the persistent investigation journal for hypothesis recording.
    runtime.continuity_journal = journal
    plan = _plan(("nmap", 0), ("httpx", 10))
    prepared = runtime.prepare_plan(
        plan, target="https://app.example.com", recon_context={}
    )
    assert prepared.phases[0].tools[0].tool_name == "httpx"
    assert prepared.intelligence_hypotheses
    assert runtime.last_plan_context["incremental_intelligence"]["hypotheses"]
    assert activator.hypotheses
    events = journal.events(eng_b, event_types=[HYPOTHESIS_RECORDED])
    assert events
    hypothesis_payload = events[0].payload
    if isinstance(hypothesis_payload, str):
        import json

        hypothesis_payload = json.loads(hypothesis_payload)
    assert hypothesis_payload["historical"] is True
    assert hypothesis_payload["status"] == "active"
    assert hypothesis_payload["is_current_verified_finding"] is False
    assert hypothesis_payload["grants_execution"] is False
    assert "authorization" not in hypothesis_payload

    snapshot = runtime.reporting_snapshot(target="https://app.example.com")
    assert "incremental_intelligence" in snapshot
    block = snapshot["incremental_intelligence"]
    assert block["available"] is True
    assert block["authorization"]["grants_execution"] is False
    assert block["summary"]["available"] is True
    assert block["summary"]["totals"]["current_verified"] >= 1
    assert block["hypotheses"]
    assert block["accumulation"]["updated"] == 1
    assert all(
        item["status"] == "historical_hypothesis" for item in block["hypotheses"]
    )
    merged = ReportGenerationService._merge_intelligence(
        {"goal_status": {}}, snapshot
    )
    assert merged["incremental_intelligence"] == block
    journal.close()


def test_agent_recalls_and_records_historical_hypothesis_usage(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    _seed_verified(intelligence, spec, contract, eng_a)
    agent = ReActAgent(
        ToolRegistry(),
        engagement_id=eng_b,
        spec_service=spec,
    )
    agent.incremental_intelligence = intelligence
    agent._spec_recall(OBJECTIVE, "https://app.example.com")
    assert agent.incremental_intelligence_text
    assert "<incremental_intelligence>" in agent.incremental_intelligence_text
    assert "HISTORICAL HYPOTHESES" in agent.incremental_intelligence_text
    assert "NOT verified findings" in agent.incremental_intelligence_text
    assert agent.incremental_intelligence_text in agent.spec_recall_text

    # Recall is queried once per objective.
    before = len(intelligence.usage_history(eng_b))
    agent._spec_recall(OBJECTIVE, "https://app.example.com")
    assert len(intelligence.usage_history(eng_b)) == before

    # A tool action matching a recalled angle records usage only.
    agent._note_incremental_intelligence(
        SimpleNamespace(tool="httpx", action_id="act-1", arguments={}),
        SimpleNamespace(success=True),
        "HIT",
    )
    events = intelligence.usage_history(eng_b)
    assert any(
        event["purpose"] == "agent"
        and event["decision"] == "applied"
        and event["detail"].get("tool") == "httpx"
        for event in events
    )
    # Another objective gets a fresh recall (and does not reuse the old
    # packet when there is no relevant intelligence).
    agent._spec_recall("enumerate DNS subdomains", "https://app.example.com")
    assert "<incremental_intelligence>" not in (
        agent.incremental_intelligence_text or ""
    )


def test_agent_without_spec_service_still_recalls_incremental_intelligence(
    db_path, spec, contract, intelligence
):
    eng_a = _engagement(db_path)
    eng_b = _engagement(db_path)
    _seed_verified(intelligence, spec, contract, eng_a)
    agent = ReActAgent(ToolRegistry(), engagement_id=eng_b, spec_service=None)
    agent.incremental_intelligence = intelligence
    agent._spec_recall(OBJECTIVE, "https://app.example.com")
    assert "<incremental_intelligence>" in agent.spec_recall_text
    # Changing objective with no SPEC service clears the previous packet.
    agent._spec_recall("enumerate DNS subdomains", "https://app.example.com")
    assert "<incremental_intelligence>" not in agent.spec_recall_text


def test_closeout_accumulates_and_journals_in_persistent_memory(
    db_path, spec, contract, intelligence, monkeypatch
):
    eng_a = _engagement(db_path)
    # Learn through SPEC only; closeout's own accumulator must create the
    # intelligence record (not a pre-accumulated local copy).
    helper.learn_verified(
        spec,
        tenant_id=TENANT,
        engagement_id=eng_a,
        contract=contract,
        action_id="closeout-a",
    )
    journal = SQLiteContinuityJournal(str(db_path) + ".closeout-journal.db")
    try:
        step = _step_incremental_intelligence(eng_a, journal=journal)
        assert step.name == "incremental_intelligence"
        assert step.status == STEP_COMPLETED, step.to_dict()
        assert step.detail["created"] == 1
        events = journal.events(
            eng_a, event_types=[OBSERVATION_RECORDED]
        )
        assert events
        payload = events[-1].payload
        if isinstance(payload, str):
            import json

            payload = json.loads(payload)
        assert payload["kind"] == "incremental_intelligence_accumulation"
        assert payload["counts"]["created"] == 1
        assert payload["historical_notice"]
        # Running accumulation again is idempotent, not a second creation.
        second = _step_incremental_intelligence(eng_a, journal=journal)
        assert second.status == STEP_COMPLETED
        assert second.detail["created"] == 0
        assert second.detail["duplicate"] == 1
        # Unknown engagement is skipped, never a false success.
        missing = _step_incremental_intelligence("missing-engagement")
        assert missing.status == STEP_SKIPPED
    finally:
        journal.close()

    # Feature flag off disables the lifecycle hook.
    import feature_flags

    monkeypatch.setattr(feature_flags, "is_enabled", lambda *a, **k: False)
    disabled = _step_incremental_intelligence(eng_a)
    assert disabled.status == STEP_SKIPPED
    assert "disabled" in disabled.detail["reason"]


def test_memory_helpers_are_non_fatal_on_bad_journal(db_path, spec, contract):
    class BadJournal:
        def append(self, *args, **kwargs):
            raise RuntimeError("journal unavailable")

    assert record_retrieved_hypotheses(BadJournal(), "eng", None) == 0
    acc = SimpleNamespace(
        available=True, authorized=True, created=1, updated=0, duplicate=0,
        conflicted=0, stale=0, invalidated=0, skipped=0, records=[],
    )
    assert journal_accumulation(BadJournal(), "eng", acc) is False
    assert journal_accumulation(None, "eng", acc) is False
    # A refused/unavailable accumulation is never journaled.
    refused = SimpleNamespace(
        available=True, authorized=False, created=0, updated=0, duplicate=0,
        conflicted=0, stale=0, invalidated=0, skipped=0, records=[],
    )
    assert journal_accumulation(BadJournal(), "eng", refused) is False


def test_attach_spec_attaches_incremental_intelligence_when_spec_flag_is_off(
    monkeypatch,
):
    import spec.service as spec_service
    from incremental_intelligence import service as intelligence_service

    sentinel = object()
    monkeypatch.setattr(spec_service, "spec_enabled", lambda: False)
    monkeypatch.setattr(
        intelligence_service, "incremental_intelligence_enabled", lambda: True
    )
    monkeypatch.setattr(
        intelligence_service, "get_incremental_service", lambda: sentinel
    )
    agent = SimpleNamespace(spec_service=None, incremental_intelligence=None)

    result = spec_service.attach_spec(agent)

    assert result is agent
    assert agent.spec_service is None
    assert agent.incremental_intelligence is sentinel


def test_attach_spec_attaches_incremental_intelligence_when_spec_service_is_set(
    monkeypatch,
):
    import spec.service as spec_service
    from incremental_intelligence import service as intelligence_service

    sentinel = object()
    existing = object()
    monkeypatch.setattr(
        intelligence_service, "incremental_intelligence_enabled", lambda: True
    )
    monkeypatch.setattr(
        intelligence_service, "get_incremental_service", lambda: sentinel
    )
    agent = SimpleNamespace(spec_service=existing, incremental_intelligence=None)

    spec_service.attach_spec(agent)

    assert agent.spec_service is existing
    assert agent.incremental_intelligence is sentinel


def test_create_for_phase_attaches_services(monkeypatch):
    import spec.service as spec_service

    attached: list[object] = []

    def _record(agent):
        attached.append(agent)
        return agent

    monkeypatch.setattr(spec_service, "attach_spec", _record)

    agent = ReActAgent.create_for_phase("scan")

    assert attached == [agent]


def test_step_incremental_intelligence_opens_default_journal(monkeypatch):
    from agent import continuity_repository
    from incremental_intelligence import memory as intelligence_memory
    from incremental_intelligence import service as intelligence_service
    from runtime import closeout

    class _Journal:
        def __init__(self):
            self.closed = False

        def close(self):
            self.closed = True

    journal = _Journal()
    recorded: list[tuple] = []
    accumulation = SimpleNamespace(
        available=True,
        authorized=True,
        created=1,
        updated=0,
        duplicate=0,
        conflicted=0,
        stale=0,
        invalidated=0,
        skipped=0,
        reason="",
        to_dict=lambda: {"errors": []},
    )
    service = SimpleNamespace(
        accumulate_for_engagement=lambda engagement_id: accumulation
    )
    monkeypatch.setattr(
        intelligence_service, "incremental_intelligence_enabled", lambda: True
    )
    monkeypatch.setattr(
        intelligence_service, "get_incremental_service", lambda: service
    )
    monkeypatch.setattr(
        continuity_repository, "open_continuity_journal", lambda: journal
    )
    monkeypatch.setattr(
        intelligence_memory,
        "journal_accumulation",
        lambda passed_journal, engagement_id, result: recorded.append(
            (passed_journal, engagement_id, result)
        )
        or True,
    )

    step = closeout._step_incremental_intelligence("eng-1")

    assert step.status == STEP_COMPLETED
    assert recorded == [(journal, "eng-1", accumulation)]
    assert journal.closed is True


def test_step_incremental_intelligence_keeps_supplied_journal_open(monkeypatch):
    from agent import continuity_repository
    from incremental_intelligence import memory as intelligence_memory
    from incremental_intelligence import service as intelligence_service
    from runtime import closeout

    class _Journal:
        def __init__(self):
            self.closed = False

        def close(self):
            self.closed = True

    journal = _Journal()
    recorded: list[tuple] = []
    accumulation = SimpleNamespace(
        available=True,
        authorized=True,
        created=0,
        updated=0,
        duplicate=1,
        conflicted=0,
        stale=0,
        invalidated=0,
        skipped=0,
        reason="",
        to_dict=lambda: {"errors": []},
    )
    service = SimpleNamespace(
        accumulate_for_engagement=lambda engagement_id: accumulation
    )

    def _fail_open():
        raise AssertionError("supplied journal must be used")

    monkeypatch.setattr(
        intelligence_service, "incremental_intelligence_enabled", lambda: True
    )
    monkeypatch.setattr(
        intelligence_service, "get_incremental_service", lambda: service
    )
    monkeypatch.setattr(
        continuity_repository, "open_continuity_journal", _fail_open
    )
    monkeypatch.setattr(
        intelligence_memory,
        "journal_accumulation",
        lambda passed_journal, engagement_id, result: recorded.append(
            (passed_journal, engagement_id, result)
        )
        or True,
    )

    step = closeout._step_incremental_intelligence("eng-1", journal=journal)

    assert step.status == STEP_COMPLETED
    assert recorded == [(journal, "eng-1", accumulation)]
    assert journal.closed is False
