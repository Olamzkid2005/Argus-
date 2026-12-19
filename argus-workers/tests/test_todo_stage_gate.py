"""M3 stage gate and gate service tests (pure: fake graph + fake planner).

Covers docs/todo-driven-orchestration-plan.md §5 stage-gate protocol, the
``TodoStageGate`` boundary, orchestrator flag wiring and the adaptive phase
hook. No database or network is used; the fake graph implements the M2
dispatcher-graph surface the service expects.
"""

from __future__ import annotations

import copy
import hashlib
import json
from typing import Any

import pytest

from orchestrator_pkg.orchestrator import (
    Orchestrator,
    _extract_stage_evidence_refs,
    _settle_stage_items,
    _todo_stage_gate,
)
from orchestrator_pkg.planning.adaptive_executor import AdaptivePlanExecutor
from orchestrator_pkg.planning.adaptive_planner import (
    AdaptiveWorkflowPlanner,
    TestingPhase,
    WorkflowPlan,
)
from orchestrator_pkg.planning.phases._types import ToolTask
from orchestrator_pkg.todo_orchestration.contracts import StagePlanItem, item_dedupe_key
from orchestrator_pkg.todo_orchestration.gate import (
    AdaptivePhaseGate,
    CommittedPlanGate,
    TodoStageGate,
)
from orchestrator_pkg.todo_orchestration.service import (
    EvidenceRequiredError,
    StagePlanError,
    TodoNotReadyError,
    claim_item,
    complete_item,
    ensure_stage_plan,
    evidence_gaps,
    fetch_snapshot,
    heartbeat_item,
    request_replan,
    stage_gate_events,
)

SCOPE = {"domains": ["example.com", "*.example.org"], "ipRanges": ["10.0.0.0/24"]}
OBJECTIVE = "Probe /login for SQLi via the username field"
INTENT = (
    "To test whether the single login form recon found "
    "(POST /login, username field) reflects database errors on a quote "
    "payload; this establishes input-validation failure and feeds the "
    "auth-bypass goal with a reproducible differential response."
)
ACCEPTANCE = [
    "error-based differential captured in evidence refs",
    "observation ingested on asset /login",
]


def _item(item_key: str = "probe-login-sqli", **overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "item_key": item_key,
        "todo_type": "scan",
        "stage": "scan",
        "phase": None,
        "objective": OBJECTIVE,
        "intent": INTENT,
        "targets": ["https://example.com/login"],
        "depends_on": [],
        "acceptance": list(ACCEPTANCE),
        "evidence_expected": ["request/response pair"],
        "priority": 10,
        "estimated_cost": {"tool_calls": 1, "seconds": 30},
    }
    data.update(overrides)
    return data


def _xss_item(item_key: str = "probe-register-xss", **overrides: Any) -> dict[str, Any]:
    data = _item(
        item_key,
        objective="Probe /register for XSS via the display name field",
        intent=(
            "To test whether the registration form reflects unescaped input on the "
            "profile page because stored script execution feeds the XSS reporting goal."
        ),
        targets=["https://example.com/register"],
        acceptance=["stored script execution evidence captured for /register"],
    )
    data.update(overrides)
    return data


def _plan(*items: dict[str, Any], summary: str = "Confirm login input validation with differential evidence."):
    return {"plan_summary": summary, "items": list(items)}


class SequencePlanner:
    """Fake stage planner that returns scripted responses and records calls."""

    def __init__(self, *responses: Any) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[dict[str, Any], list[dict[str, Any]] | None]] = []

    def __call__(self, planning_input, errors):
        self.calls.append((copy.deepcopy(planning_input), copy.deepcopy(errors)))
        if not self.responses:
            raise AssertionError("planner was called more times than scripted")
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return copy.deepcopy(response)


class FakeTodoGraph:
    """In-memory implementation of the M2 graph protocol used by M3."""

    def __init__(self, *, scope: dict[str, Any] | None = None, allowed_targets: tuple[str, ...] = ()):
        self.scope = copy.deepcopy(scope) if scope is not None else copy.deepcopy(SCOPE)
        self.allowed_targets = list(allowed_targets)
        self.plans: list[dict[str, Any]] = []
        self.todos: dict[str, dict[str, Any]] = {}
        self.events: list[dict[str, Any]] = []
        self.snapshots_fetched = 0
        self._seq = 0

    def _next(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}-{self._seq}"

    def _committed_plan(self, engagement_id: str, stage: str, phase: str | None):
        matches = [
            plan
            for plan in self.plans
            if plan["engagement_id"] == engagement_id
            and plan["stage"] == stage
            and plan["phase"] == phase
            and plan["status"] == "committed"
        ]
        return matches[-1] if matches else None

    def _todo_view(self, todo: dict[str, Any]) -> dict[str, Any]:
        view = copy.deepcopy(todo)
        payload = view.get("payload")
        if isinstance(payload, dict):
            for key in (
                "objective",
                "intent",
                "targets",
                "acceptance",
                "evidence_expected",
                "priority",
                "cost",
                "depends_on",
            ):
                if key in payload and view.get(key) in (None, "", [], {}):
                    view[key] = copy.deepcopy(payload[key])
        return view

    def fetch_todo_snapshot(self, engagement_id, stage, phase=None, **kwargs):
        self.snapshots_fetched += 1
        plan = self._committed_plan(engagement_id, stage, phase)
        items = []
        if plan is not None:
            items = [
                self._todo_view(todo)
                for todo in self.todos.values()
                if todo.get("plan_id") == plan["id"]
            ]
        current_ids = {item["id"] for item in items}
        open_todos = [
            self._todo_view(todo)
            for todo in self.todos.values()
            if todo["engagement_id"] == engagement_id
            and todo["id"] not in current_ids
            and todo.get("status") in ("open", "in_progress", "blocked")
        ]
        completed = [
            self._todo_view(todo)
            for todo in self.todos.values()
            if todo["engagement_id"] == engagement_id
            and todo.get("status") == "done"
        ]
        return {
            "plan": copy.deepcopy(plan) if plan else None,
            "items": items,
            "open_todos": open_todos,
            "completed": completed,
            "authorized_scope": copy.deepcopy(self.scope),
            "allowed_targets": list(self.allowed_targets),
        }

    def record_stage_gate_event(
        self,
        engagement_id,
        *,
        stage,
        phase=None,
        kind,
        plan_id=None,
        snapshot_digest=None,
        detail=None,
    ):
        event = {
            "id": len(self.events) + 1,
            "engagement_id": engagement_id,
            "stage": stage,
            "phase": phase,
            "kind": kind,
            "plan_id": plan_id,
            "snapshot_digest": snapshot_digest,
            "detail": copy.deepcopy(detail or {}),
        }
        self.events.append(event)
        return copy.deepcopy(event)

    def find_stage_gate_events(
        self, engagement_id, *, stage=None, kind=None, limit=500
    ):
        result = []
        for event in self.events:
            if event["engagement_id"] != engagement_id:
                continue
            if stage is not None and event["stage"] != stage:
                continue
            if kind is not None and event["kind"] != kind:
                continue
            result.append(copy.deepcopy(event))
        return result[:limit]

    def begin_stage_plan(
        self,
        engagement_id,
        stage,
        phase=None,
        *,
        author="llm",
        model=None,
        prompt_digest=None,
        parent_plan_id=None,
        replan_reason=None,
        plan_summary="",
        validation_errors=None,
    ):
        revisions = [
            plan["revision"]
            for plan in self.plans
            if plan["engagement_id"] == engagement_id
            and plan["stage"] == stage
            and plan["phase"] == phase
        ]
        plan = {
            "id": self._next("plan"),
            "engagement_id": engagement_id,
            "stage": stage,
            "phase": phase,
            "revision": max(revisions, default=0) + 1,
            "status": "draft",
            "plan_digest": "",
            "plan_summary": plan_summary,
            "author": author,
            "model": model,
            "prompt_digest": prompt_digest,
            "parent_plan_id": parent_plan_id,
            "replan_reason": replan_reason,
        }
        self.plans.append(plan)
        return copy.deepcopy(plan)

    def commit_stage_plan(
        self,
        engagement_id=None,
        stage=None,
        items=None,
        *,
        plan_id=None,
        phase=None,
        plan_digest=None,
        plan_summary="",
        author="llm",
        model=None,
        prompt_digest=None,
        parent_plan_id=None,
        replan_reason=None,
        validation_errors=None,
        snapshot_digest=None,
    ):
        if plan_id is None and engagement_id is not None and stage is None:
            plan_id = engagement_id
            engagement_id = None
        row = next(p for p in self.plans if p["id"] == plan_id)
        engagement_id = engagement_id or row["engagement_id"]
        existing = None
        for other in self.plans:
            if (
                other["id"] != plan_id
                and other["engagement_id"] == engagement_id
                and other["stage"] == row["stage"]
                and other["phase"] == row["phase"]
                and other["status"] == "committed"
            ):
                other["status"] = "superseded"
                existing = other
        if existing is not None:
            for todo in self.todos.values():
                if (
                    todo.get("plan_id") == existing["id"]
                    and todo.get("status") in ("open", "in_progress")
                ):
                    todo["status"] = "superseded"
                    todo["superseded_by"] = plan_id
        row.update(
            status="committed",
            plan_digest=plan_digest or "",
            plan_summary=plan_summary or row.get("plan_summary", ""),
            parent_plan_id=parent_plan_id or row.get("parent_plan_id"),
            replan_reason=replan_reason or row.get("replan_reason"),
            committed_at="now",
        )
        created = []
        for item in items or ():
            todo_id = self._next("todo")
            dedupe_key = hashlib.sha256(
                json.dumps(
                    item,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                ).encode("utf-8")
            ).hexdigest()
            todo = {
                "id": todo_id,
                "engagement_id": engagement_id,
                "plan_id": plan_id,
                "status": "open",
                "attempts": 0,
                "claim_token": None,
                "evidence_refs": [],
                "outcome": None,
                "outcome_reason": None,
                "dedupe_key": dedupe_key,
                **copy.deepcopy(item),
            }
            self.todos[todo_id] = todo
            created.append(copy.deepcopy(todo))
        self.record_stage_gate_event(
            engagement_id,
            stage=row["stage"],
            phase=row["phase"],
            kind="plan_committed",
            plan_id=plan_id,
            snapshot_digest=snapshot_digest,
            detail={
                "plan_id": plan_id,
                "revision": row.get("revision"),
                "plan_digest": row.get("plan_digest"),
                "item_count": len(created),
                "parent_plan_id": row.get("parent_plan_id"),
                "replan_reason": row.get("replan_reason"),
            },
        )
        return {"plan": copy.deepcopy(row), "items": created}

    def create_todo(
        self, engagement_id, *, todo_type="plan", payload=None, dedupe_key=None
    ):
        todo_id = self._next("todo")
        todo = {
            "id": todo_id,
            "engagement_id": engagement_id,
            "todo_type": todo_type,
            "status": "open",
            "plan_id": None,
            "payload": copy.deepcopy(payload or {}),
            "dedupe_key": dedupe_key,
            "evidence_refs": [],
        }
        self.todos[todo_id] = todo
        return copy.deepcopy(todo)

    def update_todo_status(self, todo_id, status, *, owner=None):
        todo = self.todos[todo_id]
        todo["status"] = status
        if owner is not None:
            todo["owner"] = owner
        return copy.deepcopy(todo)

    def claim_todo(
        self,
        engagement_id,
        todo_id=None,
        owner=None,
        *,
        item_key=None,
        stage=None,
        phase=None,
        plan_id=None,
        lease_seconds=300,
        snapshot_digest=None,
    ):
        if todo_id is None:
            match = next(
                (
                    todo
                    for todo in self.todos.values()
                    if todo["engagement_id"] == engagement_id
                    and todo.get("item_key") == item_key
                ),
                None,
            )
            if match is None:
                raise RuntimeError(f"todo item_key {item_key!r} was not found")
            todo_id = match["id"]
        todo = self.todos[todo_id]
        if todo["status"] != "open":
            raise RuntimeError(f"todo {todo_id} is {todo['status']}, not open")
        token = self._next("token")
        todo.update(
            status="in_progress",
            owner=owner,
            claim_token=token,
            lease_seconds=lease_seconds,
            attempts=int(todo.get("attempts") or 0) + 1,
        )
        self.record_stage_gate_event(
            engagement_id,
            stage=todo.get("stage") or stage,
            phase=todo.get("phase") if todo.get("phase") is not None else phase,
            kind="item_claimed",
            plan_id=todo.get("plan_id") or plan_id,
            snapshot_digest=snapshot_digest,
            detail={
                "todo_id": todo_id,
                "item_key": todo.get("item_key"),
                "owner": owner,
                "attempt": todo["attempts"],
            },
        )
        return copy.deepcopy(todo)

    def complete_todo(
        self,
        engagement_id,
        todo_id=None,
        *,
        claim_token=None,
        outcome="done",
        evidence_refs=(),
        item_key=None,
        stage=None,
        phase=None,
        plan_id=None,
        snapshot_digest=None,
        reason=None,
    ):
        if todo_id is None:
            match = next(
                (
                    todo
                    for todo in self.todos.values()
                    if todo["engagement_id"] == engagement_id
                    and todo.get("item_key") == item_key
                ),
                None,
            )
            if match is None:
                raise RuntimeError(f"todo item_key {item_key!r} was not found")
            todo_id = match["id"]
        todo = self.todos[todo_id]
        if todo.get("claim_token") != claim_token:
            raise RuntimeError("stale claim token")
        todo.update(
            status="done" if outcome == "done" else "blocked",
            outcome=outcome,
            outcome_reason=reason,
            evidence_refs=list(evidence_refs or ()),
            claim_token=None,
        )
        self.record_stage_gate_event(
            engagement_id,
            stage=todo.get("stage") or stage,
            phase=todo.get("phase") if todo.get("phase") is not None else phase,
            kind="item_completed",
            plan_id=todo.get("plan_id") or plan_id,
            snapshot_digest=snapshot_digest,
            detail={
                "todo_id": todo_id,
                "item_key": todo.get("item_key"),
                "outcome": outcome,
                "evidence_refs": list(evidence_refs or ()),
                "reason": reason,
                "attempt": todo.get("attempts"),
            },
        )
        return copy.deepcopy(todo)

    def heartbeat_todo(
        self, engagement_id, todo_id, *, claim_token, lease_seconds=300
    ):
        todo = self.todos[todo_id]
        if todo.get("claim_token") != claim_token:
            raise RuntimeError("CLAIM_LOST: stale claim token")
        todo["lease_seconds"] = lease_seconds
        todo["heartbeat_at"] = "now"
        return copy.deepcopy(todo)

    def supersede_open_todos(self, engagement_id, *, old_plan_id, new_plan_id):
        changed = []
        for todo in self.todos.values():
            if (
                todo["engagement_id"] == engagement_id
                and todo.get("plan_id") == old_plan_id
                and todo.get("status") in ("open", "in_progress")
            ):
                todo["status"] = "superseded"
                todo["superseded_by"] = new_plan_id
                changed.append(copy.deepcopy(todo))
        return changed


@pytest.fixture(autouse=True)
def _todo_orchestration_on(monkeypatch):
    monkeypatch.setenv("ARGUS_TODO_ORCHESTRATION", "on")


def _gate(graph: FakeTodoGraph, planner, **kwargs) -> TodoStageGate:
    return TodoStageGate("eng-1", graph=graph, planner=planner, **kwargs)


# ---------------------------------------------------------------------------
# Stage gate: snapshot, plan commit, reuse, retries and fail-closed
# ---------------------------------------------------------------------------


def test_begin_stage_fetches_snapshot_and_commits_plan():
    graph = FakeTodoGraph()
    planner = SequencePlanner(_plan(_item()))
    gate = _gate(graph, planner, max_plan_retries=1)

    session = gate.begin_stage("scan")

    assert graph.snapshots_fetched == 1
    assert session.stage == "scan"
    assert session.phase is None
    assert session.reused is False
    assert session.attempts == 1
    assert session.plan_id == graph.plans[-1]["id"]
    assert session.plan["revision"] == 1
    assert session.plan["status"] == "committed"
    assert len(session.snapshot_digest) == 64
    assert session.snapshot_digest == session.snapshot["snapshot_digest"]
    assert len(session.items) == 1
    item = session.items[0]
    assert item["item_key"] == "probe-login-sqli"
    assert item["acceptance"] == ACCEPTANCE
    assert item["plan_id"] == session.plan_id
    assert len(item["dedupe_key"]) == 64
    assert item["dedupe_key"] == item_dedupe_key(StagePlanItem.validated(_item()))

    assert [event["kind"] for event in graph.events] == [
        "snapshot",
        "plan_committed",
        "stage_started",
    ]
    snapshot_event, committed_event, started_event = graph.events
    assert snapshot_event["snapshot_digest"] == session.snapshot_digest
    assert snapshot_event["detail"]["item_count"] == 0
    assert committed_event["plan_id"] == session.plan_id
    assert committed_event["detail"]["item_count"] == 1
    assert committed_event["detail"]["replan_reason"] is None
    assert started_event["detail"]["reused_plan"] is False
    assert planner.calls[0][0]["stage"] == "scan"
    assert planner.calls[0][0]["phase"] is None
    assert planner.calls[0][1] is None


def test_begin_stage_reuses_committed_plan_without_calling_planner():
    graph = FakeTodoGraph()
    first = _gate(graph, SequencePlanner(_plan(_item())))
    first.begin_stage("scan")

    never_called = SequencePlanner()
    second = _gate(graph, never_called)
    session = second.begin_stage("scan")

    assert session.reused is True
    assert session.plan_id == graph.plans[-1]["id"]
    assert len(session.items) == 1
    assert never_called.calls == []
    assert len(graph.plans) == 1
    assert [event["kind"] for event in graph.events][-2:] == [
        "snapshot",
        "stage_started",
    ]
    assert graph.events[-1]["detail"]["reused_plan"] is True


def test_plan_retry_receives_validator_feedback_and_then_commits():
    graph = FakeTodoGraph()
    invalid = _plan(_item(objective="auth login", intent="login check"))
    planner = SequencePlanner(invalid, _plan(_item()))
    gate = _gate(graph, planner, max_plan_retries=2)

    session = gate.begin_stage("scan")

    assert session.attempts == 2
    assert len(planner.calls) == 2
    assert planner.calls[0][1] is None
    feedback = planner.calls[1][1]
    assert feedback and any(
        error["code"] == "generic_objective" for error in feedback
    )
    kinds = [event["kind"] for event in graph.events]
    assert kinds == ["snapshot", "plan_rejected", "plan_committed", "stage_started"]
    rejected = graph.events[1]
    assert rejected["detail"]["attempt"] == 1
    assert any(
        error["code"] == "generic_objective"
        for error in rejected["detail"]["errors"]
    )
    assert graph.events[2]["kind"] == "plan_committed"
    assert graph.events[2]["detail"]["item_count"] == 1


def test_invalid_plan_fails_closed_after_bounded_retries():
    graph = FakeTodoGraph()
    invalid = _plan(_item(objective="auth login", intent="login check"))
    planner = SequencePlanner(invalid, invalid, invalid)
    gate = _gate(graph, planner, max_plan_retries=2)

    with pytest.raises(StagePlanError) as excinfo:
        gate.begin_stage("scan")

    error = excinfo.value
    assert error.reason == "plan_invalid"
    assert error.attempts == 3
    assert error.stage == "scan"
    assert error.errors
    assert len(planner.calls) == 3
    assert all(call[1] for call in planner.calls[1:])
    assert graph.plans == []
    assert graph.snapshots_fetched == 1
    kinds = [event["kind"] for event in graph.events]
    assert kinds.count("plan_rejected") == 3
    assert "gate_failed" in kinds
    assert "plan_committed" not in kinds
    blocked = [todo for todo in graph.todos.values() if todo.get("status") == "blocked"]
    assert len(blocked) == 1
    assert blocked[0]["payload"]["kind"] == "stage_blocked"
    assert blocked[0]["payload"]["stage"] == "scan"


def test_planner_exception_is_retried_and_then_fails_closed():
    graph = FakeTodoGraph()
    planner = SequencePlanner(RuntimeError("bad json"), RuntimeError("bad json"))
    gate = _gate(graph, planner, max_plan_retries=1)

    with pytest.raises(StagePlanError):
        gate.begin_stage("scan")

    assert len(planner.calls) == 2
    rejected = [e for e in graph.events if e["kind"] == "plan_rejected"]
    assert len(rejected) == 2
    assert rejected[0]["detail"]["errors"][0]["code"] == "planner_error"
    assert any(event["kind"] == "gate_failed" for event in graph.events)


def test_empty_valid_plan_is_committed_and_allows_stage_completion():
    graph = FakeTodoGraph()
    blank = _plan(summary="No remaining open work: all scan checks are confirmed.")
    gate = _gate(graph, SequencePlanner(blank))

    session = gate.begin_stage("scan")
    assert session.items == []
    assert session.plan["status"] == "committed"
    result = gate.finish_stage("scan", session=session)
    assert result["status"] == "completed"
    assert result["items_done"] == 0


# ---------------------------------------------------------------------------
# Claim / complete with evidence and dependency readiness
# ---------------------------------------------------------------------------


def test_claim_requires_open_status_and_done_dependencies():
    graph = FakeTodoGraph()
    planner = SequencePlanner(
        _plan(_item(), _xss_item(depends_on=["probe-login-sqli"]))
    )
    gate = _gate(graph, planner)
    gate.begin_stage("scan")
    service = gate.service

    with pytest.raises(TodoNotReadyError) as excinfo:
        service.claim_item(item_key="probe-register-xss", stage="scan", owner="w1")
    assert "unmet dependencies" in str(excinfo.value)

    claim = service.claim_item(
        item_key="probe-login-sqli", stage="scan", owner="w1"
    )
    token = claim["claim_token"]
    assert token
    assert claim["status"] == "in_progress"
    assert graph.todos[claim["id"]]["attempts"] == 1

    # Work-item boundaries fetch a fresh snapshot before deciding (AC-X-1).
    fetched = graph.snapshots_fetched
    with pytest.raises(TodoNotReadyError):
        service.claim_item(
            item_key="probe-login-sqli", stage="scan", owner="w2"
        )
    assert graph.snapshots_fetched == fetched + 1

    fetched = graph.snapshots_fetched
    completed = service.complete_item(
        claim["id"],
        claim_token=token,
        outcome="done",
        evidence_refs=list(ACCEPTANCE),
        stage="scan",
    )
    assert graph.snapshots_fetched == fetched + 1
    assert [event["kind"] for event in graph.events[-2:]] == [
        "snapshot",
        "item_completed",
    ]
    assert completed["status"] == "done"
    assert completed["outcome"] == "done"
    assert completed["evidence_refs"] == ACCEPTANCE

    second = service.claim_item(
        item_key="probe-register-xss", stage="scan", owner="w1"
    )
    assert second["status"] == "in_progress"
    claimed_events = [
        event for event in graph.events if event["kind"] == "item_claimed"
    ]
    assert [event["detail"]["item_key"] for event in claimed_events] == [
        "probe-login-sqli",
        "probe-register-xss",
    ]
    assert [event["kind"] for event in graph.events[-2:]] == [
        "snapshot",
        "item_claimed",
    ]
    claim_event = graph.events[-1]
    assert claim_event["snapshot_digest"] == graph.events[-2]["snapshot_digest"]


def test_heartbeat_item_renews_live_claim_and_rejects_stale_token():
    graph = FakeTodoGraph()
    gate = _gate(graph, SequencePlanner(_plan(_item())))
    gate.begin_stage("scan")
    service = gate.service
    claim = service.claim_item(item_key="probe-login-sqli", stage="scan")
    token = claim["claim_token"]

    renewed = service.heartbeat_item(
        claim["id"], claim_token=token, lease_seconds=900
    )
    assert renewed["id"] == claim["id"]
    assert graph.todos[claim["id"]]["lease_seconds"] == 900

    with pytest.raises(RuntimeError, match="CLAIM_LOST"):
        gate.heartbeat_item(claim["id"], claim_token="stale-token")
    assert heartbeat_item(
        "eng-1",
        claim["id"],
        claim_token=token,
        lease_seconds=600,
        graph=graph,
    )["id"] == claim["id"]


def test_complete_done_requires_evidence_per_acceptance_criterion():
    two_criteria = [
        "error-based differential captured in evidence refs",
        "observation ingested on asset /login",
    ]
    graph = FakeTodoGraph()
    planner = SequencePlanner(_plan(_item(acceptance=two_criteria)))
    gate = _gate(graph, planner)
    gate.begin_stage("scan")
    service = gate.service
    claim = service.claim_item(item_key="probe-login-sqli", stage="scan")
    todo_id = claim["id"]
    token = claim["claim_token"]

    with pytest.raises(EvidenceRequiredError) as excinfo:
        service.complete_item(
            todo_id, claim_token=token, outcome="done", evidence_refs=[], stage="scan"
        )
    assert excinfo.value.gaps == tuple(two_criteria)
    assert graph.todos[todo_id]["status"] == "in_progress"
    refusal = graph.events[-1]
    assert refusal["kind"] == "item_completed"
    assert refusal["detail"]["accepted"] is False
    assert refusal["detail"]["evidence_gaps"] == two_criteria

    with pytest.raises(EvidenceRequiredError) as excinfo:
        service.complete_item(
            todo_id,
            claim_token=token,
            outcome="done",
            evidence_refs=["only-one-ref"],
            stage="scan",
        )
    assert excinfo.value.gaps == (two_criteria[1],)
    assert graph.todos[todo_id]["status"] == "in_progress"

    completed = service.complete_item(
        todo_id,
        claim_token=token,
        outcome="done",
        evidence_refs=["evidence-a", "evidence-b"],
        stage="scan",
    )
    assert completed["status"] == "done"
    acceptance_event = graph.events[-1]
    assert acceptance_event["detail"]["outcome"] == "done"
    assert acceptance_event["detail"]["evidence_refs"] == [
        "evidence-a",
        "evidence-b",
    ]
    assert "evidence_gaps" not in acceptance_event["detail"]


def test_evidence_gaps_supports_explicit_and_text_criterion_refs():
    criteria = ["error differential captured", "observation ingested on /login"]
    assert evidence_gaps(criteria, ["error differential captured", "observation ingested on /login"]) == []
    assert evidence_gaps(criteria, ["some-ref"]) == [criteria[1]]
    # One mapping ref cannot cover two criteria: the persisted M2 rule counts
    # distinct refs against the acceptance count.
    assert evidence_gaps(
        criteria,
        [{"ref": "raw-capture", "criterion_indexes": [0, 1]}],
    ) == [criteria[1]]
    assert (
        evidence_gaps(
            criteria,
            [
                {"ref": "raw-capture", "criterion_indexes": [0]},
                {"ref": "obs-capture", "criterion_indexes": [1]},
            ],
        )
        == []
    )
    assert (
        evidence_gaps(
            criteria,
            [
                {"ref": "obs", "criterion": "observation ingested on /login"},
                "error differential captured",
            ],
        )
        == []
    )
    assert evidence_gaps(criteria, []) == criteria


def test_complete_failed_outcome_marks_item_blocked_and_keeps_reason():
    graph = FakeTodoGraph()
    gate = _gate(graph, SequencePlanner(_plan(_item())))
    gate.begin_stage("scan")
    service = gate.service
    claim = service.claim_item(item_key="probe-login-sqli", stage="scan")

    completed = service.complete_item(
        claim["id"],
        claim_token=claim["claim_token"],
        outcome="failed",
        evidence_refs=["error-log-ref"],
        reason="timeout during probe",
        stage="scan",
    )
    assert completed["status"] == "blocked"
    assert completed["outcome"] == "failed"
    assert completed["outcome_reason"] == "timeout during probe"
    event = graph.events[-1]
    assert event["detail"]["outcome"] == "failed"
    assert event["detail"]["reason"] == "timeout during probe"


# ---------------------------------------------------------------------------
# Stage finish
# ---------------------------------------------------------------------------


def test_finish_stage_blocks_until_all_committed_items_are_done():
    graph = FakeTodoGraph()
    gate = _gate(graph, SequencePlanner(_plan(_item())))
    session = gate.begin_stage("scan")

    with pytest.raises(StagePlanError) as excinfo:
        gate.finish_stage("scan", session=session)
    assert excinfo.value.reason == "stage_blocked"
    blocked_event = graph.events[-1]
    assert blocked_event["kind"] == "stage_blocked"
    assert blocked_event["detail"]["unresolved"] == ["probe-login-sqli"]

    service = gate.service
    claim = service.claim_item(item_key="probe-login-sqli", stage="scan")
    service.complete_item(
        claim["id"],
        claim_token=claim["claim_token"],
        outcome="done",
        evidence_refs=list(ACCEPTANCE),
        stage="scan",
    )
    result = gate.finish_stage("scan")
    assert result["status"] == "completed"
    assert result["plan_id"] == session.plan_id
    assert result["items_done"] == 1
    assert graph.events[-1]["kind"] == "stage_completed"


def test_finish_stage_fails_closed_without_a_committed_plan():
    graph = FakeTodoGraph()
    gate = _gate(graph, SequencePlanner())

    with pytest.raises(StagePlanError) as excinfo:
        gate.finish_stage("scan")

    assert excinfo.value.reason == "no_committed_plan"
    failed = graph.events[-1]
    assert failed["kind"] == "gate_failed"
    assert failed["detail"]["reason"] == "no_committed_plan"


def test_finish_stage_blocks_empty_plan_without_rationale():
    graph = FakeTodoGraph()
    draft = graph.begin_stage_plan("eng-1", "scan")
    graph.commit_stage_plan(
        "eng-1",
        "scan",
        [],
        plan_id=draft["id"],
        plan_digest="digest-1",
        plan_summary="",
    )
    gate = _gate(graph, SequencePlanner())

    with pytest.raises(StagePlanError) as excinfo:
        gate.finish_stage("scan")

    assert excinfo.value.reason == "stage_blocked"
    blocked = graph.events[-1]
    assert blocked["kind"] == "stage_blocked"
    assert blocked["detail"]["reason"] == "empty_plan_without_rationale"


def test_finish_stage_fails_closed_on_failed_stage_outcome():
    graph = FakeTodoGraph()
    gate = _gate(graph, SequencePlanner(_plan(_item())))
    session = gate.begin_stage("scan")
    service = gate.service
    claim = service.claim_item(item_key="probe-login-sqli", stage="scan")
    service.complete_item(
        claim["id"],
        claim_token=claim["claim_token"],
        outcome="done",
        evidence_refs=list(ACCEPTANCE),
        stage="scan",
    )

    with pytest.raises(StagePlanError) as excinfo:
        gate.finish_stage("scan", session=session, outcome="failed")
    assert excinfo.value.reason == "stage_blocked"
    assert graph.events[-1]["kind"] == "stage_blocked"


# ---------------------------------------------------------------------------
# Module-level API (Section 7 shared read/plan API)
# ---------------------------------------------------------------------------


def test_module_level_api_snapshot_plan_claim_complete_and_events():
    graph = FakeTodoGraph()
    snapshot = fetch_snapshot("eng-1", "scan", graph=graph)
    assert len(snapshot["snapshot_digest"]) == 64
    assert snapshot["plan"] is None

    planned = ensure_stage_plan(
        "eng-1",
        "scan",
        snapshot=snapshot,
        planner=SequencePlanner(_plan(_item())),
        graph=graph,
    )
    assert planned["reused"] is False
    todo_id = planned["items"][0]["id"]

    claim = claim_item("eng-1", todo_id, owner="w1", stage="scan", graph=graph)
    completed = complete_item(
        "eng-1",
        todo_id,
        claim_token=claim["claim_token"],
        outcome="done",
        evidence_refs=list(ACCEPTANCE),
        stage="scan",
        graph=graph,
    )
    assert completed["status"] == "done"
    events = stage_gate_events("eng-1", graph=graph)
    kinds = [event["kind"] for event in events]
    assert kinds == [
        "snapshot",
        "plan_committed",
        "snapshot",
        "item_claimed",
        "snapshot",
        "item_completed",
    ]
    assert stage_gate_events("eng-1", kinds=["item_completed"], graph=graph)[0][
        "detail"
    ]["todo_id"] == todo_id


# ---------------------------------------------------------------------------
# Orchestrator flag wiring and adaptive phase hook
# ---------------------------------------------------------------------------


class RecordingGate:
    def __init__(self, begin_error: Exception | None = None):
        self.begin_calls: list[tuple[Any, Any, Any]] = []
        self.finish_calls: list[tuple[Any, Any, Any]] = []
        self.begin_error = begin_error

    def begin_stage(self, stage, phase=None, context=None):
        self.begin_calls.append((stage, phase, context))
        if self.begin_error is not None:
            raise self.begin_error
        return {"session": stage}

    def finish_stage(self, stage, phase=None, session=None, outcome=None):
        self.finish_calls.append((stage, phase, outcome))
        return {"status": "completed"}


class _StagedDummy:
    engagement_id = "eng-1"

    def __init__(self, gate):
        self.gate = gate
        self.calls = 0

    def _new_todo_stage_gate(self, job=None):
        return self.gate

    @_todo_stage_gate("recon")
    def run(self, job):
        self.calls += 1
        if job.get("explode"):
            raise RuntimeError("stage body failed")
        return {"phase": "recon", "status": job.get("result_status", "completed")}


def test_stage_decorator_is_noop_when_flag_is_off(monkeypatch):
    monkeypatch.delenv("ARGUS_TODO_ORCHESTRATION", raising=False)
    gate = RecordingGate()
    dummy = _StagedDummy(gate)

    result = dummy.run({"target": "https://example.com"})

    assert result == {"phase": "recon", "status": "completed"}
    assert dummy.calls == 1
    assert gate.begin_calls == []
    assert gate.finish_calls == []


def test_stage_decorator_begins_and_finishes_when_flag_is_on():
    gate = RecordingGate()
    dummy = _StagedDummy(gate)
    job = {"target": "https://example.com"}

    result = dummy.run(job)

    assert result == {"phase": "recon", "status": "completed"}
    assert dummy.calls == 1
    assert gate.begin_calls == [("recon", None, {"job": job})]
    assert gate.finish_calls == [("recon", None, None)]


def test_stage_decorator_marks_failed_outcome_and_propagates_body_errors():
    gate = RecordingGate()
    dummy = _StagedDummy(gate)

    result = dummy.run({"target": "https://example.com", "result_status": "failed"})
    assert result["status"] == "failed"
    assert gate.finish_calls[-1] == ("recon", None, "failed")

    with pytest.raises(RuntimeError, match="stage body failed"):
        dummy.run({"target": "https://example.com", "explode": True})
    assert gate.finish_calls[-1] == ("recon", None, "failed")


def test_stage_decorator_fails_closed_before_body_when_begin_fails():
    gate = RecordingGate(begin_error=StagePlanError("invalid plan", stage="recon"))
    dummy = _StagedDummy(gate)

    with pytest.raises(StagePlanError):
        dummy.run({"target": "https://example.com"})
    assert dummy.calls == 0
    assert gate.finish_calls == []


def test_every_orchestrator_stage_method_is_wrapped_by_the_todo_gate():
    for name in (
        "run_recon",
        "run_scan",
        "run_analysis",
        "run_verification",
        "run_reporting",
        "run_post_exploitation",
    ):
        method = getattr(Orchestrator, name)
        assert hasattr(method, "__wrapped__"), name
        assert method.__wrapped__.__name__ == name


def test_adaptive_plan_executor_calls_phase_gate_at_phase_entry_and_exit():
    class Hook:
        def __init__(self):
            self.begun: list[str] = []
            self.finished: list[tuple[str, Any]] = []

        def begin_phase(self, phase):
            self.begun.append(phase.name)
            return {"phase": phase.name}

        def finish_phase(self, phase, *, session=None, outcome=None):
            self.finished.append((phase.name, outcome))
            return {"status": "completed"}

    class Runner:
        def run(self, tool_name, args, timeout=None):
            return {"status": "success", "stdout": "", "evidence_refs": ["ref-1"]}

    plan = WorkflowPlan(
        phases=[
            TestingPhase(
                name="auth_testing",
                description="Authentication checks",
                tools=[ToolTask(tool_name="nuclei", args_template=["{target}"])],
            )
        ],
        target_url="https://example.com",
    )
    hook = Hook()
    executor = AdaptivePlanExecutor(
        AdaptiveWorkflowPlanner(),
        Runner(),
        engagement_id="eng-1",
        target="https://example.com",
        policy_gate=lambda tool, target, engagement: True,
        scope_check=lambda target: True,
        stage_gate=hook,
    )

    result = executor.run(plan)

    assert result.status == "completed"
    assert hook.begun == ["auth_testing"]
    assert hook.finished == [("auth_testing", None)]


def test_adaptive_phase_gate_plans_and_completes_scan_substage():
    graph = FakeTodoGraph()
    phase = TestingPhase(
        name="input_validation",
        description="Input validation probes",
        activation_reason="login form found",
        tools=[ToolTask(tool_name="nuclei", args_template=["{target}"])],
    )
    planner = SequencePlanner(
        _plan(
            _item(
                item_key="probe-login-input",
                phase="input_validation",
                tools=["nuclei"],
            )
        )
    )
    gate = _gate(graph, planner)
    hook = AdaptivePhaseGate(gate)

    session = hook.begin_phase(phase)

    assert session.stage == "scan"
    assert session.phase == "input_validation"
    assert session.plan["phase"] == "input_validation"
    planning_input = planner.calls[0][0]
    assert planning_input["phase"] == "input_validation"
    assert planning_input["allowed_phases"] == ["input_validation"]
    assert planning_input["planning_context"]["tools"] == ["nuclei"]
    assert planning_input["planning_context"]["activation_reason"] == "login form found"
    assert graph.events[0]["stage"] == "scan"
    assert graph.events[0]["phase"] == "input_validation"

    service = gate.service
    todo_id = session.items[0]["id"]
    claim = service.claim_item(
        todo_id, stage="scan", phase="input_validation", owner="phase-worker"
    )
    service.complete_item(
        todo_id,
        claim_token=claim["claim_token"],
        outcome="done",
        evidence_refs=list(ACCEPTANCE),
        stage="scan",
        phase="input_validation",
    )
    result = hook.finish_phase(phase, session=session)
    assert result["status"] == "completed"
    assert result["phase"] == "input_validation"


def test_adaptive_phase_gate_rejects_item_outside_active_phase():
    graph = FakeTodoGraph()
    phase = TestingPhase(name="input_validation", tools=[])
    invalid = _plan(
        _item(
            item_key="probe-login-auth",
            phase="auth_testing",
            tools=["nuclei"],
        )
    )
    gate = _gate(graph, SequencePlanner(invalid), max_plan_retries=0)
    hook = AdaptivePhaseGate(gate)

    with pytest.raises(StagePlanError) as excinfo:
        hook.begin_phase(phase)

    assert excinfo.value.attempts == 1
    codes = {error["code"] for error in excinfo.value.errors}
    assert {"invalid_phase", "phase_mismatch"} <= codes
    rejected = [e for e in graph.events if e["kind"] == "plan_rejected"]
    assert rejected and rejected[-1]["detail"]["errors"][0]["code"] == "invalid_phase"


def test_adaptive_phase_gate_fails_closed_when_phase_items_unfinished():
    graph = FakeTodoGraph()
    phase = TestingPhase(name="input_validation", tools=[])
    gate = _gate(
        graph,
        SequencePlanner(
            _plan(_item(item_key="probe-login-input", phase="input_validation"))
        ),
    )
    hook = AdaptivePhaseGate(gate)
    session = hook.begin_phase(phase)

    with pytest.raises(StagePlanError) as excinfo:
        hook.finish_phase(phase, session=session)
    assert excinfo.value.reason == "stage_blocked"
    assert excinfo.value.phase == "input_validation"


def test_request_replan_module_function_records_request():
    graph = FakeTodoGraph()
    gate = _gate(graph, SequencePlanner(_plan(_item())))
    gate.begin_stage("scan")
    fresh = fetch_snapshot("eng-1", "scan", graph=graph)
    result = request_replan(
        "eng-1",
        "scan",
        trigger_kind="todo_failed",
        trigger_todo_id=fresh["items"][0]["id"],
        evidence_refs=["error-log-ref"],
        reason="probe failed",
        graph=graph,
    )
    assert result["allowed"] is True
    assert result["replans_used"] == 0
    assert result["max_replans"] == 3
    event = stage_gate_events("eng-1", kinds=["replan_requested"], graph=graph)[0]
    assert event["detail"]["trigger_kind"] == "todo_failed"
    assert event["detail"]["reason"] == "probe failed"


def test_trace_id_is_not_an_evidence_ref():
    assert _extract_stage_evidence_refs({"trace_id": "trace-123"}) == []
    assert _extract_stage_evidence_refs(
        {"trace_id": "trace-123", "evidence_refs": ["artifact:real"]}
    ) == ["artifact:real"]


def test_clean_stage_negative_observation_is_stable_across_trace_ids():
    class Service:
        def __init__(self):
            self.refs = []
            self.tokens = {}

        def claim_item(self, todo_id, **kwargs):
            token = f"token-{todo_id}"
            self.tokens[todo_id] = token
            return {"id": todo_id, "claim_token": token}

        def complete_item(self, todo_id, *, claim_token, evidence_refs, **kwargs):
            assert claim_token == self.tokens[todo_id]
            self.refs.append(list(evidence_refs))
            return {"status": "done"}

    class Gate:
        service = Service()
        owner = "orchestrator"

    def run(trace_id):
        gate = Gate()
        session = type(
            "Session",
            (),
            {
                "snapshot_digest": "snapshot-abc",
                "items": [
                    {
                        "id": "todo-1",
                        "item_key": "clean-stage",
                        "status": "open",
                        "acceptance": ["explicit negative observation recorded"],
                    }
                ],
            },
        )()
        _settle_stage_items(
            gate,
            session,
            "scan",
            {
                "phase": "scan",
                "status": "completed",
                "findings_count": 0,
                "trace_id": trace_id,
            },
            {},
            outcome="done",
        )
        return gate.service.refs

    first = run("trace-a")
    second = run("trace-b")
    assert first == second
    assert first
    ref = first[0][0]["ref"]
    assert ref == "stage-observation:scan:snapshot-abc"


def test_committed_plan_gate_finish_phase_treats_partial_as_failure():
    graph = FakeTodoGraph()
    gate = _gate(graph, SequencePlanner(_plan(_item())))
    session = gate.begin_stage("scan")
    item = session.items[0]
    service = gate.service
    claim = service.claim_item(item["id"], stage="scan", owner="worker")
    service.complete_item(
        item["id"],
        claim_token=claim["claim_token"],
        outcome="done",
        evidence_refs=list(ACCEPTANCE),
        stage="scan",
    )
    hook = CommittedPlanGate(gate, stage="scan", phase=None)
    phase = TestingPhase(name="scan", tools=[])
    with pytest.raises(StagePlanError) as excinfo:
        hook.finish_phase(phase, session=session, outcome="partial")
    assert excinfo.value.reason == "stage_blocked"


def test_committed_plan_gate_requires_committed_items_done_and_keeps_plan_id():
    graph = FakeTodoGraph()
    gate = _gate(graph, SequencePlanner(_plan(_item())))
    session = gate.begin_stage("scan")
    hook = CommittedPlanGate(gate, stage="scan", phase=None)
    phase = TestingPhase(name="scan", tools=[])
    with pytest.raises(StagePlanError) as excinfo:
        hook.finish_phase(phase, session=session)
    assert excinfo.value.reason == "stage_blocked"
    assert session.plan_id
    blocked_events = [
        event for event in graph.events if event["kind"] == "stage_blocked"
    ]
    assert blocked_events[-1]["plan_id"] == session.plan_id

    item = session.items[0]
    service = gate.service
    claim = service.claim_item(item["id"], stage="scan", owner="worker")
    service.complete_item(
        item["id"],
        claim_token=claim["claim_token"],
        outcome="done",
        evidence_refs=list(ACCEPTANCE),
        stage="scan",
    )
    result = hook.finish_phase(phase, session=session)
    assert result["status"] == "completed"
    assert result["plan_id"] == session.plan_id


def test_complete_phase_item_rolls_back_refused_done_for_retry():
    graph = FakeTodoGraph()
    item = _item(
        item_key="probe-login-sqli",
        phase="input_validation",
        tools=["nuclei"],
    )
    gate = _gate(graph, SequencePlanner(_plan(item)))
    phase = TestingPhase(
        name="input_validation",
        description="Input validation probes",
        activation_reason="login form found",
        tools=[ToolTask(tool_name="nuclei", args_template=["{target}"])],
    )
    hook = AdaptivePhaseGate(gate)
    session = hook.begin_phase(phase)
    task = phase.tools[0]
    claim = hook.claim_phase_item(phase, task)
    assert claim is not None
    with pytest.raises(EvidenceRequiredError):
        hook.complete_phase_item(
            phase, task, claim, outcome="done", evidence_refs=[]
        )
    entry = hook._claims["input_validation"][claim["item_key"]]
    assert entry["results"] == []
    assert entry["finished"] is False
    todo_id = session.items[0]["id"]
    assert graph.todos[todo_id]["status"] == "in_progress"
    result = hook.complete_phase_item(
        phase, task, claim, outcome="done", evidence_refs=list(ACCEPTANCE)
    )
    assert result["status"] == "done"
    assert graph.todos[todo_id]["status"] == "done"


def test_adaptive_executor_stop_path_closes_phase_gate():
    class Hook:
        def __init__(self):
            self.finished: list[tuple[str, Any]] = []

        def begin_phase(self, phase):
            return {"phase": phase.name}

        def finish_phase(self, phase, *, session=None, outcome=None):
            self.finished.append((phase.name, outcome))

    class Runner:
        def run(self, tool_name, args, timeout=None):
            raise AssertionError("unauthorized task must not run")

    hook = Hook()
    plan = WorkflowPlan(
        phases=[
            TestingPhase(
                name="auth_testing",
                description="Authentication checks",
                tools=[ToolTask(tool_name="nuclei", args_template=["{target}"])],
            )
        ],
        target_url="https://example.com",
    )
    executor = AdaptivePlanExecutor(
        AdaptiveWorkflowPlanner(),
        Runner(),
        engagement_id="eng-1",
        target="https://example.com",
        policy_gate=lambda tool, target, engagement: False,
        scope_check=lambda target: True,
        stage_gate=hook,
    )
    result = executor.run(plan)
    assert result.status == "unauthorized"
    assert hook.finished == [("auth_testing", "failed")]
