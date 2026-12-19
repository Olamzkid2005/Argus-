"""M3/M4 replanning protocol tests (§6) with a fake graph and fake planner."""

from __future__ import annotations

import pytest

from orchestrator_pkg.todo_orchestration.gate import TodoStageGate
from orchestrator_pkg.todo_orchestration.service import StagePlanError
from tests.test_todo_stage_gate import (
    ACCEPTANCE,
    FakeTodoGraph,
    SequencePlanner,
    _item,
    _plan,
    _xss_item,
)

SEARCH_ITEM = _item(
    item_key="probe-search-sqli",
    objective="Probe /search for SQLi via the q query parameter",
    intent=(
        "To test whether the search endpoint reflects database errors on a quote "
        "payload because this confirms injectable input feeds the reporting goal."
    ),
    targets=["https://example.com/search"],
    acceptance=["search endpoint differential evidence captured"],
)


def _gate(graph: FakeTodoGraph, planner, *, max_replans: int = 3, **kwargs) -> TodoStageGate:
    return TodoStageGate(
        "eng-1", graph=graph, planner=planner, max_replans=max_replans, **kwargs
    )


def _complete(graph: FakeTodoGraph, service, item_key: str, *, stage="scan"):
    claim = service.claim_item(item_key=item_key, stage=stage)
    return service.complete_item(
        claim["id"],
        claim_token=claim["claim_token"],
        outcome="done",
        evidence_refs=list(ACCEPTANCE),
        stage=stage,
    )


def test_request_replan_commits_revision_two_and_supersedes_open_items():
    graph = FakeTodoGraph()
    planner = SequencePlanner(
        _plan(_item(), _xss_item(depends_on=["probe-login-sqli"])),
        _plan(SEARCH_ITEM, summary="Rebuild open scan work after the failed probe."),
    )
    gate = _gate(graph, planner)
    first = gate.begin_stage("scan")
    plan_one_id = first.plan_id
    done_id = next(
        item["id"] for item in first.items if item["item_key"] == "probe-login-sqli"
    )
    open_id = next(
        item["id"] for item in first.items if item["item_key"] == "probe-register-xss"
    )

    service = gate.service
    _complete(graph, service, "probe-login-sqli")

    decision = gate.request_replan(
        "scan",
        trigger_kind="verification_failed",
        trigger_todo_id=done_id,
        evidence_refs=["verify-ref-1"],
        reason="assumption failed",
    )
    assert decision["allowed"] is True
    assert decision["replans_used"] == 0
    assert decision["max_replans"] == 3
    assert decision["plan_id"] == plan_one_id
    assert decision["replan_reason"] == "assumption failed"

    second = gate.begin_stage("scan")

    assert second.plan_id != plan_one_id
    assert second.plan["revision"] == 2
    assert second.plan["parent_plan_id"] == plan_one_id
    assert second.plan["replan_reason"] == "assumption failed"
    assert [item["item_key"] for item in second.items] == ["probe-search-sqli"]

    # The planner received the replan context and previous plan id.
    replan_input, replan_errors = planner.calls[1]
    assert replan_errors is None
    assert replan_input["replan_reason"] == "assumption failed"
    assert replan_input["previous_plan_id"] == plan_one_id

    plan_one = next(plan for plan in graph.plans if plan["id"] == plan_one_id)
    assert plan_one["status"] == "superseded"
    assert graph.todos[done_id]["status"] == "done"
    assert graph.todos[open_id]["status"] == "superseded"
    assert graph.todos[open_id]["superseded_by"] == second.plan_id
    new_id = second.items[0]["id"]
    assert graph.todos[new_id]["status"] == "open"

    kinds = [event["kind"] for event in graph.events]
    assert "replan_requested" in kinds
    assert kinds.count("plan_committed") == 2
    replan_event = next(
        event for event in graph.events if event["kind"] == "replan_requested"
    )
    assert replan_event["detail"]["trigger_kind"] == "verification_failed"
    assert replan_event["detail"]["evidence_refs"] == ["verify-ref-1"]
    committed_event = [
        event for event in graph.events if event["kind"] == "plan_committed"
    ][-1]
    assert committed_event["detail"]["replan_reason"] == "assumption failed"
    assert committed_event["detail"]["parent_plan_id"] == plan_one_id
    assert committed_event["plan_id"] == second.plan_id


def test_request_replan_exhaustion_blocks_open_items_and_stage():
    graph = FakeTodoGraph()
    planner = SequencePlanner(
        _plan(_item()),
        _plan(SEARCH_ITEM, summary="Rebuild open scan work after the failed probe."),
    )
    gate = _gate(graph, planner, max_replans=1)
    first = gate.begin_stage("scan")
    service = gate.service
    _complete(graph, service, "probe-login-sqli")
    first_done_id = first.items[0]["id"]

    allowed = gate.request_replan(
        "scan", trigger_kind="todo_failed", reason="first replan"
    )
    assert allowed["allowed"] is True

    second = gate.begin_stage("scan")
    assert second.plan["revision"] == 2
    open_id = second.items[0]["id"]
    assert graph.todos[open_id]["status"] == "open"

    with pytest.raises(StagePlanError) as excinfo:
        gate.request_replan(
            "scan",
            trigger_kind="verification_failed",
            trigger_todo_id=first_done_id,
            reason="second replan",
        )

    assert excinfo.value.reason == "replan_exhausted"
    assert excinfo.value.stage == "scan"
    assert graph.todos[open_id]["status"] == "blocked"
    assert graph.todos[first_done_id]["status"] == "done"
    blocked_event = graph.events[-1]
    assert blocked_event["kind"] == "stage_blocked"
    assert blocked_event["detail"]["reason"] == "replan_exhausted"
    assert blocked_event["detail"]["replans_used"] == 1
    assert blocked_event["detail"]["max_replans"] == 1
    assert blocked_event["detail"]["blocked_items"] == 1


def test_replan_plan_failure_keeps_original_plan_and_recorded_evidence():
    graph = FakeTodoGraph()
    invalid = _plan(_item(objective="auth login", intent="login check"))
    planner = SequencePlanner(_plan(_item()), invalid, invalid)
    gate = _gate(graph, planner, max_plan_retries=1)
    first = gate.begin_stage("scan")
    service = gate.service
    _complete(graph, service, "probe-login-sqli")
    done_id = first.items[0]["id"]

    gate.request_replan(
        "scan", trigger_kind="verification_failed", reason="assumption failed"
    )
    with pytest.raises(StagePlanError) as excinfo:
        gate.begin_stage("scan")

    assert excinfo.value.reason == "plan_invalid"
    assert len(graph.plans) == 1
    plan_one = next(plan for plan in graph.plans if plan["id"] == first.plan_id)
    assert plan_one["status"] == "committed"
    assert graph.todos[done_id]["status"] == "done"
    assert graph.todos[done_id]["evidence_refs"] == ACCEPTANCE
    snapshot_event = [
        event for event in graph.events if event["kind"] == "snapshot"
    ][-1]
    assert snapshot_event["plan_id"] == first.plan_id
    assert any(event["kind"] == "gate_failed" for event in graph.events)
    blocked_events = [
        event for event in graph.events if event["kind"] == "stage_blocked"
    ]
    assert blocked_events
    assert blocked_events[-1]["detail"]["reason"] == "replan_plan_invalid"
    assert blocked_events[-1]["plan_id"] == first.plan_id


def test_replan_with_identical_plan_digest_reuses_committed_plan():
    graph = FakeTodoGraph()
    planner = SequencePlanner(_plan(_item()), _plan(_item()))
    gate = _gate(graph, planner)
    first = gate.begin_stage("scan")

    second = gate.begin_stage("scan", context={"force_replan": True})

    assert second.reused is True
    assert second.plan_id == first.plan_id
    assert len(graph.plans) == 1
    assert len(planner.calls) == 2
    kinds = [event["kind"] for event in graph.events]
    assert kinds.count("plan_committed") == 1
