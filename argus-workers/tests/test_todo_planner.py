"""M4 LLM planner, strict parsing, retry feedback and replan integration tests."""

from __future__ import annotations

import copy
import json
from types import SimpleNamespace
from typing import Any

import pytest

from orchestrator_pkg.planning.adaptive_planner import (
    AdaptiveWorkflowPlanner,
    TestingPhase,
    ToolTask,
    WorkflowPlan,
)
from orchestrator_pkg.planning.verification_replanning import (
    VerificationReplanController,
)
from orchestrator_pkg.todo_orchestration.gate import TodoStageGate
from orchestrator_pkg.todo_orchestration.planner import (
    StagePlanPlanner,
    build_planning_input,
    parse_plan_json,
    planning_prompt_digest,
    ready_plan_items,
    request_scan_finding_replan,
    triggered_phase_names,
    workflow_plan_from_snapshot,
)
from orchestrator_pkg.todo_orchestration.service import StagePlanError
from tests.test_todo_stage_gate import (
    FakeTodoGraph,
    _item,
    _plan,
)


def _valid_item(item_key: str = "probe-login-sqli", **overrides: Any) -> dict[str, Any]:
    return _item(item_key, **overrides)


def _snapshot(**overrides: Any) -> dict[str, Any]:
    snapshot: dict[str, Any] = {
        "engagement_id": "eng-1",
        "stage": "scan",
        "phase": None,
        "plan": None,
        "items": [],
        "open_todos": [],
        "completed": [],
        "authorized_scope": {
            "domains": ["example.com"],
            "ipRanges": ["10.0.0.0/24"],
        },
        "allowed_targets": ["https://example.com/login"],
        "allowed_tools": None,
        "budget_remaining": {"tool_calls": 5, "seconds": 120},
        "snapshot_digest": "a" * 64,
        "completed_item_keys": [],
        "completed_objectives": [],
        "dedupe_keys": [],
    }
    snapshot.update(overrides)
    return snapshot


class FakeLLM:
    model = "fake-planner-model"

    def __init__(self, *responses: Any, available: bool = True) -> None:
        self.responses = list(responses)
        self.available = available
        self.messages: list[list[dict[str, str]]] = []
        self.calls: list[dict[str, Any]] = []

    def is_available(self) -> bool:
        return self.available

    def chat_sync(self, messages, **kwargs):
        self.messages.append(copy.deepcopy(messages))
        self.calls.append(dict(kwargs))
        if not self.responses:
            raise AssertionError("LLM was called more times than scripted")
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return SimpleNamespace(text=response)


def test_build_planning_input_contains_catalog_rules_scope_and_bounded_context():
    snapshot = _snapshot(
        plan={
            "id": "plan-1",
            "stage": "scan",
            "phase": "input_validation",
            "revision": 2,
            "status": "committed",
            "plan_digest": "d" * 64,
            "plan_summary": "Probe login input",
            "replan_reason": "prior probe failed",
        },
        items=[
            _valid_item(
                phase="input_validation",
                tools=["nuclei"],
                depends_on=[],
            ),
            _valid_item(
                "probe-register-xss",
                phase="input_validation",
                objective="Probe /register for XSS via the display name field",
                intent=(
                    "To test whether the registration form reflects unescaped input "
                    "on the profile page because stored script execution feeds the "
                    "XSS reporting goal."
                ),
                targets=["https://example.com/register"],
                acceptance=["stored execution evidence captured"],
                depends_on=["probe-login-sqli"],
            ),
        ],
        open_todos=[{"id": "t-1", "item_key": "probe-login-sqli", "status": "open"}],
        completed=[
            {"id": "t-0", "item_key": "old-probe", "status": "done", "outcome": "done"}
        ],
        completed_item_keys=["old-probe"],
        planning_context={
            "findings": [
                {"id": f"f-{index}", "summary": "x" * 3000} for index in range(80)
            ],
            "tools": ["nuclei"],
            "activation_reason": "login form found",
        },
    )

    planning_input = build_planning_input(
        "scan",
        "input_validation",
        snapshot,
        planning_context={"failed_assumption": "login is injectable"},
        replan_reason="verification failed",
    )

    assert planning_input["stage"] == "scan"
    assert planning_input["phase"] == "input_validation"
    assert planning_input["allowed_phases"] == ["input_validation"]
    assert planning_input["previous_plan_id"] == "plan-1"
    assert planning_input["previous_plan_revision"] == 2
    assert planning_input["replan_reason"] == "verification failed"
    assert planning_input["ready_item_keys"] == ["probe-login-sqli"]

    catalog = {entry["name"]: entry for entry in planning_input["phase_catalog"]}
    assert "input_validation" in catalog
    assert "nuclei" in catalog["input_validation"]["tools"]
    assert catalog["input_validation"]["description"]
    assert "probed" in catalog["input_validation"]["required_intent"].lower()
    assert "validation failure" in catalog["input_validation"]["required_intent"].lower()
    assert "PHASE_DEFINITIONS" in planning_input["phase_catalog_source"]

    contract = planning_input["contract"]
    assert contract["intent"]["min_words"] == 12
    assert contract["intent"]["purpose_connective_required"] is True
    assert contract["acceptance"]["min_criteria"] == 1
    assert contract["targets"]["must_resolve_in_authorized_scope"] is True
    assert contract["phase_rules"]["phase_must_match_plan_phase"] == "input_validation"
    assert "https://example.com/login" in contract["targets"]["allowed_targets"]
    assert contract["duplicate_suppression"]["completed_item_keys"] == ["old-probe"]

    assert planning_input["planning_context"]["failed_assumption"] == (
        "login is injectable"
    )
    assert planning_input["planning_context"]["tools"] == ["nuclei"]
    assert planning_input["snapshot"]["plan"]["id"] == "plan-1"
    # Long findings histories stay bounded.
    assert len(planning_input["planning_context"]["findings"]) <= 40
    assert len(json.dumps(planning_input)) < 60_000


def test_build_planning_input_top_level_non_scan_has_no_allowed_phases():
    planning_input = build_planning_input("verification", None, _snapshot())
    assert planning_input["allowed_phases"] == []
    assert planning_input["phase_catalog"]
    assert planning_input["contract"]["phase_rules"]["phase_must_be_null_for_top_level"] is True


def test_parse_plan_json_accepts_only_one_strict_json_object():
    valid = {"plan_summary": "Probe login", "items": []}
    assert parse_plan_json(json.dumps(valid)) == valid
    assert parse_plan_json(SimpleNamespace(text=json.dumps(valid))) == valid

    for bad in (
        "Here is the plan: " + json.dumps(valid),
        json.dumps(valid) + " thanks",
        "```json\n" + json.dumps(valid) + "\n```",
        json.dumps([valid]),
        "",
        '{"plan_summary": "x", "items": [], "plan_summary": "y"}',
        '{"plan_summary": "x", "items": [], "priority": NaN}',
    ):
        with pytest.raises(ValueError):
            parse_plan_json(bad)


def test_draft_plan_uses_llmclient_strict_json_and_prompt_digest():
    valid = _plan(_valid_item())
    llm = FakeLLM(json.dumps(valid))
    planner = StagePlanPlanner(llm, model="fake-planner-model", max_retries=2)

    result = planner.draft_plan(
        {
            "engagement_id": "eng-1",
            "stage": "scan",
            "phase": None,
            "snapshot": _snapshot(),
            "planning_context": {"activation_reason": "login form found"},
        }
    )

    assert result == valid
    assert planner.calls == 1
    assert len(llm.messages) == 1
    messages = llm.messages[0]
    assert messages[0]["role"] == "system"
    assert "strict JSON" in messages[0]["content"]
    assert messages[1]["role"] == "user"
    user_payload = json.loads(messages[1]["content"])
    assert user_payload["validation_errors"] == []
    sent = user_payload["planning_input"]
    # Minimal gate inputs are enriched with the full phase catalog/contract.
    assert "phase_catalog" in sent
    assert "intent" in sent["contract"]
    assert sent["planning_context"]["activation_reason"] == "login form found"
    assert llm.calls[0]["response_format"] == {"type": "json_object"}
    assert planner.last_prompt_digest
    assert planner.last_prompt_digest == planning_prompt_digest(
        planner.system_prompt, sent, []
    )


def test_plan_with_retries_sends_exact_validator_errors_to_next_attempt():
    invalid = _plan(
        _valid_item(
            item_key="probe-login-sqli",
            objective="auth login",
            intent="login check",
        )
    )
    valid = _plan(_valid_item())
    llm = FakeLLM(json.dumps(invalid), json.dumps(valid))
    planner = StagePlanPlanner(llm, max_retries=2)
    rejected: list[tuple[int, list[dict[str, Any]]]] = []

    result = planner.plan_with_retries(
        "scan",
        None,
        _snapshot(),
        on_rejected=lambda attempt, errors: rejected.append((attempt, errors)),
    )

    assert result.attempts == 2
    assert result.plan.items[0].item_key == "probe-login-sqli"
    assert result.plan.plan_summary
    assert result.prompt_digest
    assert planner.calls == 2
    assert rejected and rejected[0][0] == 1
    first_codes = {error["code"] for error in rejected[0][1]}
    assert "generic_objective" in first_codes
    assert "intent_too_few_words" in first_codes
    second_payload = json.loads(llm.messages[1][1]["content"])
    assert {error["code"] for error in second_payload["validation_errors"]} == first_codes
    assert second_payload["validation_errors"] == rejected[0][1]


def test_plan_with_retries_fails_closed_after_bounded_attempts_without_fallback():
    invalid = _plan(_valid_item(objective="test api", intent="short intent"))
    llm = FakeLLM(
        json.dumps(invalid),
        json.dumps(invalid),
        json.dumps(invalid),
    )
    planner = StagePlanPlanner(llm, max_retries=2)
    rejected: list[int] = []

    with pytest.raises(StagePlanError) as excinfo:
        planner.plan_with_retries(
            "scan",
            None,
            _snapshot(),
            on_rejected=lambda attempt, _errors: rejected.append(attempt),
        )

    assert excinfo.value.reason == "plan_invalid"
    assert excinfo.value.attempts == 3
    assert excinfo.value.errors
    assert planner.calls == 3
    assert rejected == [1, 2, 3]


def test_unavailable_llm_fails_closed_immediately():
    llm = FakeLLM(available=False)
    planner = StagePlanPlanner(llm, max_retries=2)
    with pytest.raises(StagePlanError) as excinfo:
        planner.plan_with_retries("scan", None, _snapshot())
    assert excinfo.value.reason == "planner_unavailable"
    assert planner.calls == 0


def test_ready_set_and_workflow_plan_come_from_committed_revision_items():
    plan = {
        "id": "rev-2",
        "stage": "scan",
        "phase": None,
        "revision": 2,
        "status": "committed",
        "plan_summary": "Rebuild scan work after first probe",
        "replan_reason": "verification failed",
    }
    items = [
        _valid_item(tools=["dnsx"], priority=10, depends_on=[]),
        _valid_item(
            "probe-search-sqli",
            objective="Probe /search for SQLi via the q query parameter",
            intent=(
                "To test whether the search endpoint reflects database errors on a "
                "quote payload because this confirms injectable input feeds the goal."
            ),
            targets=["https://example.com/search"],
            acceptance=["search differential evidence captured"],
            tools=["nuclei"],
            priority=90,
            depends_on=["probe-login-sqli"],
        ),
    ]
    snapshot = {
        "plan": plan,
        "items": items,
        "completed_item_keys": [],
        "completed": [],
    }

    ready = ready_plan_items(items, snapshot=snapshot)
    assert [item["item_key"] for item in ready] == ["probe-login-sqli"]

    workflow = workflow_plan_from_snapshot(snapshot, stage="scan", target="https://example.com")
    assert isinstance(workflow, WorkflowPlan)
    assert len(workflow.phases) == 1
    assert workflow.phases[0].name == "scan_replan_1"
    assert [task.tool_name for task in workflow.phases[0].tools] == ["dnsx"]
    assert workflow.target_url == "https://example.com"

    unblocked_snapshot = {
        **snapshot,
        "completed_item_keys": ["probe-login-sqli"],
    }
    ready_after = ready_plan_items(items, snapshot=unblocked_snapshot)
    assert [item["item_key"] for item in ready_after] == [
        "probe-search-sqli",
        "probe-login-sqli",
    ]


class FakeVerificationGate:
    def __init__(self, session_result: Any = None, error: Exception | None = None) -> None:
        self.session_result = session_result
        self.error = error
        self.requests: list[dict[str, Any]] = []
        self.begin_calls: list[tuple[str, Any, dict[str, Any]]] = []

    def request_replan(self, stage, phase=None, **kwargs):
        self.requests.append({"stage": stage, "phase": phase, **kwargs})
        if self.error is not None:
            raise self.error
        return {"allowed": True, "plan_id": "rev-1", "replans_used": 0, "max_replans": 3}

    def begin_stage(self, stage, phase=None, context=None):
        self.begin_calls.append((stage, phase, dict(context or {})))
        return self.session_result


def _revision_session() -> dict[str, Any]:
    plan = {
        "id": "rev-2",
        "stage": "verification",
        "phase": None,
        "revision": 2,
        "status": "committed",
        "plan_summary": "Replan verification after failed assumption",
        "replan_reason": "verification failed: assumption was wrong",
    }
    items = [
        {
            "id": "todo-ready",
            "item_key": "verify-login",
            "status": "open",
            "stage": "verification",
            "phase": None,
            "objective": "Verify login SQLi with a time-based differential",
            "tools": ["sqlmap"],
            "priority": 10,
            "depends_on": [],
            "acceptance": ["time-based differential evidence captured"],
        },
        {
            "id": "todo-dependent",
            "item_key": "verify-report",
            "status": "open",
            "stage": "verification",
            "phase": None,
            "objective": "Verify report conclusion depends on login evidence",
            "tools": ["nuclei"],
            "priority": 5,
            "depends_on": ["verify-login"],
            "acceptance": ["report evidence captured"],
        },
    ]
    return {
        "plan": plan,
        "items": items,
        "plan_id": "rev-2",
        "snapshot": {
            "plan": plan,
            "items": items,
            "snapshot_digest": "b" * 64,
        },
    }


def _verification_controller(**kwargs: Any) -> VerificationReplanController:
    planner = AdaptiveWorkflowPlanner([])
    plan = WorkflowPlan(
        phases=[
            TestingPhase(
                name="one",
                description="one",
                activation_reason="test",
                order=10,
                tools=[ToolTask(tool_name="primary_tool", args_template=["{target}"])],
            )
        ],
        target_url="https://example.com",
        summary="test",
    )
    return VerificationReplanController(
        planner,
        plan,
        engagement_id="eng-1",
        target="https://example.com",
        max_replans=3,
        max_verification_failures=5,
        **kwargs,
    )


def test_verification_trigger_calls_request_replan_and_uses_committed_ready_set():
    gate = FakeVerificationGate(_revision_session())
    controller = _verification_controller(todo_gate=gate)
    notified: list[WorkflowPlan | None] = []
    controller.planner_notifier = lambda event, plan: notified.append(plan)

    decision = controller.process(
        {
            "status": "FAILED",
            "finding_id": "f-1",
            "failed_assumption": "quote payload reveals SQLi",
            "evidence_refs": ["evidence:req-1"],
        },
        phase_name="one",
        task=ToolTask(tool_name="primary_tool", args_template=["{target}"]),
    )

    assert decision.action == "replan"
    assert gate.requests and gate.requests[0]["stage"] == "verification"
    request = gate.requests[0]
    assert request["trigger_kind"] == "verification_failed"
    assert request["trigger_todo_id"] == "f-1"
    assert request["evidence_refs"] == ["evidence:req-1"]
    assert "assumption" in request["reason"] or "verification failed" in request["reason"]

    assert gate.begin_calls and gate.begin_calls[0][0] == "verification"
    planning_context = gate.begin_calls[0][2]["planning_context"]
    assert planning_context["failed_assumption"] == "quote payload reveals SQLi"
    assert planning_context["verification_result"]["status"] == "FAILED"
    assert planning_context["evidence_refs"] == ["evidence:req-1"]

    # Only the ready item is represented; the dependent item is not executed.
    assert decision.ready_item_keys == ["verify-login"]
    assert decision.committed_plan_id == "rev-2"
    assert decision.snapshot_digest == "b" * 64
    assert decision.replan_request["allowed"] is True
    assert decision.revised_plan is not None
    tools = [
        task.tool_name
        for phase in decision.revised_plan.phases
        for task in phase.tools
    ]
    assert tools == ["sqlmap"]
    assert decision.revised_plan.phases[0].name == "verification_replan_1"
    assert notified == [decision.revised_plan]
    assert controller.replan_count == 1


def test_verification_trigger_gate_exhaustion_returns_blocked_decision():
    gate = FakeVerificationGate(error=StagePlanError(
        "replan limit reached",
        stage="verification",
        reason="replan_exhausted",
    ))
    controller = _verification_controller(todo_gate=gate)

    decision = controller.process(
        {"status": "INCONCLUSIVE", "finding_id": "f-2"},
        phase_name="one",
        task=ToolTask(tool_name="primary_tool", args_template=["{target}"]),
    )

    assert decision.action == "blocked"
    assert decision.revised_plan is None
    assert "todo replan failed" in decision.blocker
    assert controller.stopped is True
    assert controller.replan_count == 0
    assert gate.requests[0]["trigger_kind"] == "verification_inconclusive"


def test_triggered_phase_names_uses_deterministic_registry_rules():
    finding = [{"id": "f-1", "type": "xss"}]
    assert triggered_phase_names("scan", finding, existing_phases=[]) == [
        "auth_testing",
        "api_scan",
        "input_validation",
    ]
    assert triggered_phase_names(
        "scan", finding, existing_phases=["auth_testing", "api_scan"]
    ) == ["input_validation"]
    assert triggered_phase_names("scan", [], existing_phases=[]) == []


def test_scan_finding_replan_helper_requests_replan_and_reads_ready_set():
    gate = FakeVerificationGate(
        {
            "plan": {
                "id": "scan-rev-2",
                "stage": "scan",
                "phase": None,
                "revision": 2,
                "status": "committed",
                "plan_summary": "Follow up auth and input findings",
            },
            "items": [
                {
                    "id": "todo-1",
                    "item_key": "followup-auth",
                    "status": "open",
                    "stage": "scan",
                    "phase": None,
                    "objective": "Probe login form for SQLi via username field",
                    "tools": ["nuclei"],
                    "depends_on": [],
                }
            ],
            "snapshot": {
                "plan": {
                    "id": "scan-rev-2",
                    "stage": "scan",
                    "phase": None,
                    "revision": 2,
                },
                "items": [
                    {
                        "id": "todo-1",
                        "item_key": "followup-auth",
                        "status": "open",
                        "stage": "scan",
                        "phase": None,
                        "objective": "Probe login form for SQLi via username field",
                        "tools": ["nuclei"],
                        "depends_on": [],
                    }
                ],
                "snapshot_digest": "c" * 64,
            },
        }
    )

    result = request_scan_finding_replan(
        gate,
        completed_phase="scan",
        triggered_phases=["auth_testing"],
        findings=[{"id": "f-1", "evidence_refs": ["evidence:1"]}],
        stage="scan",
        phase=None,
        target="https://example.com",
    )

    assert result is not None
    assert gate.requests[0]["stage"] == "scan"
    assert gate.requests[0]["trigger_kind"] == "finding_trigger"
    assert gate.requests[0]["evidence_refs"] == ["f-1", "evidence:1"]
    assert "auth_testing" in gate.requests[0]["reason"]
    begin_context = gate.begin_calls[0][2]["planning_context"]
    assert begin_context["completed_phase"] == "scan"
    assert begin_context["triggered_phases"] == ["auth_testing"]
    assert begin_context["finding_ids"] == ["f-1"]
    assert result["plan_id"] == "scan-rev-2"
    assert result["ready_item_keys"] == ["followup-auth"]
    assert result["ready_items"][0]["tools"] == ["nuclei"]
    assert result["workflow_plan"].phases[0].tools[0].tool_name == "nuclei"
    assert request_scan_finding_replan(
        gate,
        completed_phase="scan",
        triggered_phases=[],
        findings=[],
    ) is None


class _RecordingPlanner:
    def __init__(self) -> None:
        self.calls: list[tuple[dict[str, Any], Any]] = []

    def draft_plan(self, planning_input, errors):
        self.calls.append((copy.deepcopy(planning_input), copy.deepcopy(errors)))
        return _plan(_valid_item())


class _FakeGraphLLM(FakeLLM):
    pass


def test_gate_service_uses_m4_planning_input_and_planner_with_llmclient():
    graph = FakeTodoGraph()
    recording = _RecordingPlanner()
    service = TodoStageGate("eng-1", graph=graph, planner=recording).service
    snapshot = service.fetch_snapshot("scan")
    planned = service.ensure_stage_plan("scan", None, snapshot=snapshot)
    assert planned["plan_digest"]
    planning_input = recording.calls[0][0]
    assert "phase_catalog" in planning_input
    assert planning_input["contract"]["intent"]["purpose_connectives"]
    assert "PHASE_DEFINITIONS" in planning_input["phase_catalog_source"]

    # Default planner path through LLMClient uses the M4 prompt and records the
    # prompt digest on the committed plan.
    llm = _FakeGraphLLM(json.dumps(_plan(_valid_item())))
    gate = TodoStageGate("eng-1", graph=FakeTodoGraph(), llm_client=llm)
    session = gate.begin_stage("scan")
    assert session.plan is not None
    assert session.plan["prompt_digest"]
    assert session.plan["model"] == "fake-planner-model"
    user_payload = json.loads(llm.messages[0][1]["content"])
    assert "phase_catalog" in user_payload["planning_input"]
    assert user_payload["planning_input"]["stage"] == "scan"
