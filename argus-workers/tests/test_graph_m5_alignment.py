"""M5 graph/control-plane alignment tests (pure unit tests, no DB)."""

from __future__ import annotations

import json

import pytest

from control_plane.contracts import (
    ExploreTodo,
    TodoContractProtocolError,
    parse_explore_result,
)
from control_plane.store import PostgresControlPlaneStore
from database.graph_repository import _coverage_gap_contract_item
from orchestrator_pkg.planning.exploration_planner import ExplorationPlanner
from orchestrator_pkg.todo_orchestration.contracts import StagePlanValidator
from tasks.graph_planner import _has_scheduled_work


class FakeTodoGraph:
    def __init__(self):
        self.todos = {}
        self.rejections = []
        self.dependencies = []
        self.created = []
        self.next_id = 0

    def add_existing(
        self,
        todo_id,
        *,
        status="in_progress",
        acceptance=None,
        payload=None,
        claim_token=None,
    ):
        payload = dict(payload or {})
        if acceptance is not None:
            payload["acceptance"] = list(acceptance)
        self.todos[todo_id] = {
            "id": todo_id,
            "engagement_id": "eng-1",
            "status": status,
            "acceptance": list(acceptance or []),
            "payload": payload,
            "claim_token": claim_token,
        }
        return self.todos[todo_id]

    def get_todo(self, engagement_id, todo_id):
        todo = self.todos.get(todo_id)
        if todo is None or todo.get("engagement_id") != engagement_id:
            return None
        return dict(todo)

    def find_todos_for_engagement(self, engagement_id, **_kwargs):
        return [
            dict(todo)
            for todo in self.todos.values()
            if todo.get("engagement_id") == engagement_id
        ]

    def complete_todo(
        self,
        engagement_id,
        todo_id,
        *,
        claim_token=None,
        outcome="done",
        evidence_refs=None,
        reason=None,
    ):
        todo = self.todos[todo_id]
        refs = list(evidence_refs or [])
        distinct = {
            json.dumps(ref, sort_keys=True) if isinstance(ref, dict) else ref
            for ref in refs
        }
        acceptance = todo.get("acceptance") or []
        if outcome == "done" and len(distinct) < max(len(acceptance), 1):
            raise RuntimeError("evidence_refs required")
        stored_token = todo.get("claim_token")
        if stored_token is not None and claim_token != stored_token:
            raise RuntimeError("CLAIM_LOST")
        todo.update(
            status="done" if outcome == "done" else "blocked",
            evidence_refs=refs,
            outcome_reason=reason,
            claim_token=None,
        )
        return dict(todo)

    def update_todo_status(self, todo_id, status, *, owner=None):
        todo = self.todos.get(todo_id)
        if todo is None:
            return None
        todo["status"] = status
        return dict(todo)

    def create_todo(
        self,
        engagement_id,
        *,
        todo_type="plan",
        payload=None,
        dedupe_key=None,
        **_kwargs,
    ):
        self.next_id += 1
        todo_id = f"todo-{self.next_id}"
        todo = {
            "id": todo_id,
            "engagement_id": engagement_id,
            "todo_type": todo_type,
            "payload": dict(payload or {}),
            "acceptance": list((payload or {}).get("acceptance") or []),
            "dedupe_key": dedupe_key,
            "status": "open",
            "claim_token": None,
        }
        self.todos[todo_id] = todo
        self.created.append(dict(todo))
        return dict(todo)

    def add_todo_dependency(self, engagement_id, todo_id, depends_on_todo_id):
        self.dependencies.append((engagement_id, todo_id, depends_on_todo_id))
        return {
            "todo_id": todo_id,
            "depends_on_todo_id": depends_on_todo_id,
        }

    def record_write_rejection(self, engagement_id, operation, reason, *, detail=None):
        entry = {
            "engagement_id": engagement_id,
            "operation": operation,
            "reason": reason,
            "detail": detail,
        }
        self.rejections.append(entry)
        return entry


def _store(graph, **scope_overrides):
    store = PostgresControlPlaneStore(graph=graph)
    scope_snapshot = {
        "authorized_scope": {"domains": ["shop.example.com"], "ipRanges": []},
        "allowed_targets": (),
    }
    scope_snapshot.update(scope_overrides)
    store._engagement_todo_scope = lambda _engagement_id: scope_snapshot
    return store


def _explore_item(item_key, objective, intent, depends_on=None):
    return {
        "item_key": item_key,
        "todo_type": "plan",
        "stage": "explore",
        "objective": objective,
        "intent": intent,
        "targets": ["https://shop.example.com/api/orders"],
        "acceptance": ["order API response evidence ingested for review"],
        "depends_on": list(depends_on or []),
    }


def _explore_variant(label, depends_on=None):
    return _explore_item(
        item_key=f"verify-{label}",
        objective=f"Verify the order API {label} response handling on the target",
        intent=(
            f"To confirm whether the order API {label} flow leaks another merchant's "
            "data because the conclusion note needs follow-up proof before reporting."
        ),
        depends_on=depends_on,
    )


def test_complete_delta_without_evidence_is_refused_and_leaves_todo_in_progress(
    monkeypatch,
):
    monkeypatch.setenv("ARGUS_TODO_ORCHESTRATION", "on")
    graph = FakeTodoGraph()
    graph.add_existing(
        "todo-1",
        status="in_progress",
        acceptance=["criterion one", "criterion two"],
        claim_token="token-1",
    )
    store = _store(graph)
    warnings: list[str] = []
    applied = store._persist_conclusion_todos(
        "eng-1",
        [
            ExploreTodo(
                action="complete",
                todo_id="todo-1",
                payload={"evidence_refs": ["only-one-ref"]},
            )
        ],
        warnings,
        task_id="task-1",
    )
    assert applied == []
    assert graph.todos["todo-1"]["status"] == "in_progress"
    assert len(graph.rejections) == 1
    rejection = graph.rejections[0]
    assert rejection["operation"] == "complete_todo"
    assert any(
        error["code"] == "evidence_required"
        for error in rejection["detail"]["errors"]
    )
    assert warnings

    # A complete delta with no evidence fails in the parser when enforced.
    with pytest.raises(TodoContractProtocolError):
        parse_explore_result(
            {
                "accepted": True,
                "data": {
                    "description": "done",
                    "todos": [{"action": "complete", "todo_id": "todo-1"}],
                },
            }
        )


def test_complete_delta_with_covering_evidence_completes_todo(monkeypatch):
    monkeypatch.setenv("ARGUS_TODO_ORCHESTRATION", "on")
    graph = FakeTodoGraph()
    graph.add_existing(
        "todo-1",
        status="in_progress",
        acceptance=["criterion one", "criterion two"],
        claim_token="token-1",
    )
    store = _store(graph)
    warnings: list[str] = []
    delta = parse_explore_result(
        {
            "accepted": True,
            "data": {
                "description": "done",
                "todos": [
                    {
                        "action": "complete",
                        "todo_id": "todo-1",
                        "payload": {
                            "evidence_refs": ["fact:1", "fact:2"],
                            "reason": "both criteria evidenced",
                        },
                    }
                ],
            },
        }
    ).todos[0]
    applied = store._persist_conclusion_todos(
        "eng-1", [delta], warnings, task_id="task-2"
    )
    assert len(applied) == 1
    assert graph.todos["todo-1"]["status"] == "done"
    assert graph.todos["todo-1"]["evidence_refs"] == ["fact:1", "fact:2"]
    assert graph.todos["todo-1"]["outcome_reason"] == "both criteria evidenced"
    assert graph.rejections == []
    assert warnings == []


def test_complete_delta_legacy_flag_off_keeps_old_status_update(monkeypatch):
    monkeypatch.delenv("ARGUS_TODO_ORCHESTRATION", raising=False)
    graph = FakeTodoGraph()
    graph.add_existing(
        "todo-1",
        status="in_progress",
        acceptance=["criterion one"],
        claim_token=None,
    )
    store = _store(graph)
    warnings: list[str] = []
    applied = store._persist_conclusion_todos(
        "eng-1",
        [ExploreTodo(action="complete", todo_id="todo-1")],
        warnings,
        task_id="task-legacy",
    )
    assert len(applied) == 1
    assert graph.todos["todo-1"]["status"] == "done"
    assert graph.rejections == []


def test_conclusion_create_persists_dependency_edges(monkeypatch):
    monkeypatch.setenv("ARGUS_TODO_ORCHESTRATION", "on")
    graph = FakeTodoGraph()
    store = _store(graph)
    warnings: list[str] = []
    applied = store._persist_conclusion_todos(
        "eng-1",
        [
            ExploreTodo(
                action="create",
                todo_type="plan",
                payload=_explore_variant("alpha"),
            ),
            ExploreTodo(
                action="create",
                todo_type="plan",
                payload=_explore_variant("beta", depends_on=["verify-alpha"]),
            ),
        ],
        warnings,
        task_id="task-deps",
    )
    assert len(applied) == 2
    assert graph.dependencies == [
        ("eng-1", graph.todos["todo-2"]["id"], graph.todos["todo-1"]["id"])
    ]
    assert warnings == []


def test_explore_snapshot_is_worker_safe_and_in_job(monkeypatch):
    graph = FakeTodoGraph()

    def fetch_todo_snapshot(engagement_id, stage, phase=None):
        return {
            "stage": stage,
            "phase": phase,
            "plan": None,
            "items": [{"id": "item-1", "obj": "x", "claim_token": "todo-secret"}],
            "open_todos": [{"id": "item-1", "lease_token": "lease-secret"}],
            "completed": [],
            "snapshot_digest": "digest-1",
        }

    graph.fetch_todo_snapshot = fetch_todo_snapshot
    store = _store(graph)
    snapshot = store._fetch_explore_todo_snapshot("eng-1", "explore", None)
    assert snapshot["snapshot_digest"] == "digest-1"
    assert snapshot["items"][0]["id"] == "item-1"
    assert "claim_token" not in json.dumps(snapshot)
    assert "todo-secret" not in json.dumps(snapshot)
    job = store.explore_job(
        {
            "id": "task-1",
            "engagement_id": "eng-1",
            "request": {"todo_snapshot": snapshot},
        }
    )
    assert job["todo_snapshot_digest"] == "digest-1"
    assert job["todo_items"] == snapshot["items"]
    assert job["todo_snapshot"] == snapshot


def test_claim_explore_attaches_snapshot_before_dispatch(monkeypatch):
    import control_plane.store as store_module

    class _Graph:
        def claim_intent_node(self, engagement_id, worker_id, *, lease_seconds=90):
            return {
                "id": "intent-1",
                "payload": {"objective": "explore target", "stage": "explore"},
                "claim_token": "intent-secret",
            }

        def worker_intent_package(self, engagement_id, intent_id):
            return {"assets": [], "prerequisite_facts": []}

        def fetch_todo_snapshot(self, engagement_id, stage, phase=None):
            assert stage == "explore"
            return {
                "stage": stage,
                "phase": phase,
                "plan": None,
                "items": [{"id": "item-1", "claim_token": "todo-secret"}],
                "open_todos": [],
                "completed": [],
                "snapshot_digest": "digest-1",
            }

    class _Packet:
        def as_dict(self):
            return {"facts": []}

    class _Reader:
        def __init__(self, engagement_id):
            self.engagement_id = engagement_id

        def packet_for_intent(self, intent_id):
            return _Packet()

    monkeypatch.setattr(store_module, "SharedIntelligenceReader", _Reader)
    store = PostgresControlPlaneStore(graph=_Graph())
    store.reason_snapshot = lambda _engagement_id: {"hints": []}
    captured = {}

    def start_task(engagement_id, task_type, worker_id, **kwargs):
        captured.update(kwargs)
        return {
            "id": "task-1",
            "engagement_id": engagement_id,
            "request": kwargs["request"],
        }

    store.start_task = start_task
    claim = store.claim_explore("eng-1", "worker-1")
    assert claim is not None
    assert captured["request"]["todo_snapshot"]["snapshot_digest"] == "digest-1"
    assert claim["job"]["todo_snapshot_digest"] == "digest-1"
    assert claim["job"]["todo_items"][0]["id"] == "item-1"
    serialized = json.dumps(claim["job"])
    assert "claim_token" not in serialized
    assert "lease_token" not in serialized
    assert "todo-secret" not in serialized
    assert "intent-secret" not in serialized


def _planner_overview(asset, **extra):
    overview = {
        "goals": [{"id": "goal-1", "state": "open"}],
        "open_intents": [],
        "untested_assets": [asset],
        "open_gap_keys": [],
    }
    overview.update(extra)
    return overview


def test_exploration_planner_skips_committed_and_open_todo_targets():
    asset = {
        "id": "asset-1",
        "asset_type": "endpoint",
        "canonical_key": "https://api.example.com/v1",
        "display": "https://api.example.com/v1",
    }
    planner = ExplorationPlanner()
    baseline = planner.plan(_planner_overview(asset))
    assert len(baseline) == 1

    committed = _planner_overview(
        asset,
        committed_plan_items=[
            {
                "id": "plan-todo-1",
                "status": "open",
                "targets": ["https://api.example.com/v1"],
                "payload": {"objective": "test endpoint"},
            }
        ],
    )
    assert planner.plan(committed) == []

    committed_text_only = _planner_overview(
        asset,
        committed_plan_items=[
            {
                "id": "plan-todo-1",
                "status": "open",
                "payload": {"objective": "test endpoint https://api.example.com/v1"},
            }
        ],
    )
    assert planner.plan(committed_text_only) == []

    open_todo = _planner_overview(
        asset,
        open_todos=[
            {
                "id": "todo-1",
                "status": "in_progress",
                "payload": {"targets": ["asset-1"]},
            }
        ],
    )
    assert planner.plan(open_todo) == []

    done_item = _planner_overview(
        asset,
        committed_plan_items=[
            {
                "id": "plan-todo-1",
                "status": "done",
                "targets": ["https://api.example.com/v1"],
            }
        ],
    )
    assert len(planner.plan(done_item)) == 1


def test_hard_floor_counts_committed_plan_items_and_open_todos():
    assert _has_scheduled_work({"open_todo_count": 0}) is False
    assert _has_scheduled_work({"open_todo_count": 1}) is True
    assert _has_scheduled_work(
        {
            "open_todo_count": 0,
            "committed_plan_items": [{"id": "t1", "status": "open"}],
        }
    ) is True
    assert _has_scheduled_work(
        {
            "open_todo_count": 0,
            "committed_plan_items": [{"id": "t1", "status": "done"}],
        }
    ) is False
    assert _has_scheduled_work(
        {
            "open_todo_count": 0,
            "open_todos": [{"id": "t1", "status": "in_progress"}],
        }
    ) is True
    assert _has_scheduled_work({"open_intents": [{"id": "i1"}]}) is True


def test_coverage_gap_contract_item_validates_under_recon_stage():
    validator = StagePlanValidator(stage="recon")
    approved = {
        "gap_key": "undiscovered_scope_entry:domain:missing.example.com",
        "gap_type": "approved_but_undiscovered",
        "todo_type": "expand",
        "objective": "recon approved domain missing.example.com",
        "details": {
            "entry_kind": "domain",
            "entry_value": "missing.example.com",
        },
    }
    targets = ["https://missing.example.com"]
    approved_item = _coverage_gap_contract_item(approved, targets, priority=10)
    validated = validator.validate_item(
        approved_item,
        snapshot={
            "authorized_scope": {
                "domains": ["missing.example.com"],
                "ipRanges": [],
            },
            "allowed_targets": targets,
        },
    )
    assert tuple(validated.targets) == tuple(targets)
    assert len(validated.intent.split()) >= 12
    assert validated.acceptance

    untested = {
        "gap_key": "untested_asset_class:endpoint",
        "gap_type": "untested_asset_class",
        "todo_type": "verify",
        "objective": "test discovered endpoint assets",
        "details": {"asset_type": "endpoint"},
    }
    targets = ["https://api.example.com/v1"]
    untested_item = _coverage_gap_contract_item(untested, targets, priority=10)
    validated = validator.validate_item(
        untested_item,
        snapshot={
            "authorized_scope": {
                "domains": ["api.example.com"],
                "ipRanges": [],
            },
            "allowed_targets": targets,
        },
    )
    assert validated.todo_type == "verify"
    assert tuple(validated.targets) == tuple(targets)
