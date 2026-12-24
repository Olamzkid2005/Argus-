"""Execution-DAG, dependency and task-lifecycle tests (SQLite)."""

from __future__ import annotations

from typing import Any

import pytest

from coordination.api import CoordinationAPI
from coordination.errors import (
    ClaimLostError,
    CoordinationValidationError,
    DependencyCycleError,
)
from coordination.models import TaskStatus
from coordination.store import CoordinationStore
from tests.coordination_support import (
    assign_standard_team,
    make_harness,
    standard_team,
)


@pytest.fixture()
def stack(tmp_path):
    harness = make_harness(tmp_path)
    team = standard_team(harness)
    assign_standard_team(harness, team)
    try:
        yield harness, team
    finally:
        harness.close()


def _task(
    harness,
    team,
    *,
    title: str,
    actor: Any | None = None,
    **kwargs: Any,
) -> tuple[dict[str, Any], bool]:
    actor = actor or team["commander"]
    return harness.api.create_subtask(actor, title=title, **kwargs)


def _accept(harness, team, task_id: str, *, actor: Any | None = None) -> dict[str, Any]:
    actor = actor or team["commander"]
    claimed = harness.api.claim_subtask(actor, task_id=task_id)
    assert claimed is not None, f"task {task_id} was not claimable"
    result = harness.api.submit_landed_work(
        actor,
        task_id,
        claimed["claim_token"],
        deliverable_summary="work completed",
        structured_output={
            "status": "completed",
            "conclusion": "no_finding",
            "summary": "work completed",
            "actions": [
                {
                    "action_id": "dag-action-1",
                    "tool": "test-tool",
                    "outcome": "completed",
                    "evidence_refs": ["tool:test-tool:dag-action-1"],
                }
            ],
            "findings": [],
        },
    )
    assert result["accepted"] is True, result
    assert result["task"]["status"] == TaskStatus.ACCEPTED.value
    return result


def test_parent_child_nested_tree_depth_children_and_root_objectives(stack):
    harness, team = stack
    api = harness.api

    root, created = _task(
        harness, team, title="Root objective task", objective_id="obj-tree"
    )
    assert created is True
    child, _ = _task(
        harness,
        team,
        title="Child task",
        parent_task_id=root["task_id"],
    )
    grandchild, _ = _task(
        harness,
        team,
        title="Grandchild task",
        parent_task_id=child["task_id"],
    )

    assert root["parent_task_id"] is None
    assert root["depth"] == 0
    assert root["objective_id"] == "obj-tree"

    assert child["parent_task_id"] == root["task_id"]
    assert child["depth"] == 1
    assert child["objective_id"] == "obj-tree"

    assert grandchild["parent_task_id"] == child["task_id"]
    assert grandchild["depth"] == 2
    assert grandchild["objective_id"] == "obj-tree"

    root_details = api.get_task_details(team["commander"], root["task_id"])
    assert [row["task_id"] for row in root_details["children"]] == [child["task_id"]]
    child_details = api.get_task_details(team["commander"], child["task_id"])
    assert [row["task_id"] for row in child_details["children"]] == [
        grandchild["task_id"]
    ]

    # A root created without an explicit objective still receives a non-empty one.
    second_root, _ = _task(harness, team, title="Second root task")
    assert second_root["parent_task_id"] is None
    assert second_root["depth"] == 0
    assert second_root["objective_id"]

    roots = [
        row
        for row in harness.store.list_tasks(harness.engagement_id)
        if row["parent_task_id"] is None
    ]
    assert len(roots) >= 2
    assert all(row["objective_id"] for row in roots)


def test_dependencies_block_claim_and_find_available_until_accept_unlocks(stack):
    harness, team = stack
    api = harness.api

    prerequisite, _ = _task(
        harness,
        team,
        title="Prerequisite investigation",
        objective_id="obj-deps",
        required_capabilities=["recon"],
    )
    dependent, _ = _task(
        harness,
        team,
        title="Dependent web work",
        objective_id="obj-deps",
        required_capabilities=["web"],
        dependencies=[prerequisite["task_id"]],
    )

    assert dependent["status"] == TaskStatus.BLOCKED.value
    assert dependent["blocked_reason"] == "waiting_dependencies"

    # A blocked dependent cannot be claimed explicitly or discovered as available.
    assert api.claim_subtask(team["web"], task_id=dependent["task_id"]) is None
    web_available = api.find_available_subtasks(team["web"], limit=100)
    assert dependent["task_id"] not in {row["task_id"] for row in web_available}
    recon_available = api.find_available_subtasks(team["recon"], limit=100)
    assert prerequisite["task_id"] in {row["task_id"] for row in recon_available}

    _accept(harness, team, prerequisite["task_id"], actor=team["recon"])

    unlocked = harness.store.get_task(
        dependent["task_id"], engagement_id=harness.engagement_id
    )
    assert unlocked is not None
    assert unlocked["status"] == TaskStatus.READY.value
    assert unlocked["blocked_reason"] is None

    unblocked_events = harness.store.read_events(
        harness.engagement_id, event_types=["task.unblocked"]
    )
    assert any(
        event["task_id"] == dependent["task_id"]
        and event["payload"].get("reason") == "dependencies_accepted"
        for event in unblocked_events
    )

    web_available_after = api.find_available_subtasks(team["web"], limit=100)
    assert dependent["task_id"] in {row["task_id"] for row in web_available_after}
    claimed = api.claim_subtask(team["web"], task_id=dependent["task_id"])
    assert claimed is not None
    assert claimed["owner_agent_id"] == "web-agent"


def test_cancelled_prerequisite_fails_dependent_and_transitive_descendants(stack):
    harness, team = stack
    api = harness.api

    prerequisite, _ = _task(
        harness, team, title="Prerequisite to cancel", objective_id="obj-cancel-dep"
    )
    child, _ = _task(
        harness,
        team,
        title="Direct dependent",
        objective_id="obj-cancel-dep",
        dependencies=[prerequisite["task_id"]],
    )
    grandchild, _ = _task(
        harness,
        team,
        title="Transitive dependent",
        objective_id="obj-cancel-dep",
        dependencies=[child["task_id"]],
    )
    assert child["status"] == TaskStatus.BLOCKED.value
    assert grandchild["status"] == TaskStatus.BLOCKED.value

    cancelled = api.cancel_task(
        team["commander"], prerequisite["task_id"], reason="prerequisite obsolete"
    )
    assert cancelled["status"] == TaskStatus.CANCELLED.value

    child_now = harness.store.get_task(child["task_id"], engagement_id=harness.engagement_id)
    assert child_now is not None
    assert child_now["status"] == TaskStatus.FAILED.value
    assert child_now["failure_reason"].startswith("dependency_failed:")
    assert prerequisite["task_id"] in child_now["failure_reason"]

    grandchild_now = harness.store.get_task(
        grandchild["task_id"], engagement_id=harness.engagement_id
    )
    assert grandchild_now is not None
    assert grandchild_now["status"] == TaskStatus.FAILED.value
    assert grandchild_now["failure_reason"].startswith("dependency_failed:")
    assert child["task_id"] in grandchild_now["failure_reason"]

    # Failed dependents are not silently left claimable/blocked forever.
    assert api.claim_subtask(team["web"], task_id=child["task_id"]) is None
    assert api.claim_subtask(team["web"], task_id=grandchild["task_id"]) is None


def test_failed_prerequisite_fails_dependent_and_transitive_descendants(stack):
    harness, team = stack
    api = harness.api

    prerequisite, _ = _task(
        harness,
        team,
        title="Prerequisite to fail",
        objective_id="obj-fail-dep",
        max_retries=0,
    )
    child, _ = _task(
        harness,
        team,
        title="Dependent on failed task",
        objective_id="obj-fail-dep",
        dependencies=[prerequisite["task_id"]],
    )
    grandchild, _ = _task(
        harness,
        team,
        title="Transitive dependent on failed task",
        objective_id="obj-fail-dep",
        dependencies=[child["task_id"]],
    )

    claimed = api.claim_subtask(team["web"], task_id=prerequisite["task_id"])
    assert claimed is not None
    failed = harness.store.force_recover_task(
        task_id=prerequisite["task_id"],
        org_id=harness.org_id,
        engagement_id=harness.engagement_id,
        reason="agent_failed",
        allow_retry=False,
        now=harness.clock.now,
    )
    assert failed["status"] == TaskStatus.FAILED.value

    child_now = harness.store.get_task(child["task_id"], engagement_id=harness.engagement_id)
    assert child_now is not None
    assert child_now["status"] == TaskStatus.FAILED.value
    assert child_now["failure_reason"].startswith("dependency_failed:")
    assert prerequisite["task_id"] in child_now["failure_reason"]

    grandchild_now = harness.store.get_task(
        grandchild["task_id"], engagement_id=harness.engagement_id
    )
    assert grandchild_now is not None
    assert grandchild_now["status"] == TaskStatus.FAILED.value
    assert grandchild_now["failure_reason"].startswith("dependency_failed:")
    assert child["task_id"] in grandchild_now["failure_reason"]


def test_dependency_cycle_and_self_dependency_rejected_without_persisting(stack):
    harness, team = stack
    api = harness.api

    task_a, _ = _task(harness, team, title="Cycle task A", objective_id="obj-cycle")
    task_b, _ = _task(
        harness,
        team,
        title="Cycle task B",
        objective_id="obj-cycle",
        dependencies=[task_a["task_id"]],
    )
    assert task_b["status"] == TaskStatus.BLOCKED.value

    with pytest.raises(DependencyCycleError):
        harness.store.add_dependency(
            org_id=harness.org_id,
            engagement_id=harness.engagement_id,
            task_id=task_a["task_id"],
            depends_on_task_id=task_b["task_id"],
            actor_id=team["commander"].agent_id,
            now=harness.clock.now,
        )

    with pytest.raises(DependencyCycleError):
        harness.store.add_dependency(
            org_id=harness.org_id,
            engagement_id=harness.engagement_id,
            task_id=task_a["task_id"],
            depends_on_task_id=task_a["task_id"],
            actor_id=team["commander"].agent_id,
            now=harness.clock.now,
        )

    # The API layer surfaces the same typed error.
    with pytest.raises(DependencyCycleError):
        api.add_task_dependency(
            team["commander"], task_a["task_id"], task_b["task_id"]
        )

    edges = harness.store.list_dependencies(harness.engagement_id)
    assert {
        (row["task_id"], row["depends_on_task_id"]) for row in edges
    } == {(task_b["task_id"], task_a["task_id"])}

    task_a_now = harness.store.get_task(task_a["task_id"], engagement_id=harness.engagement_id)
    assert task_a_now is not None
    assert task_a_now["status"] == TaskStatus.READY.value


def test_dedupe_creation_and_explicit_empty_dedupe_key_allows_duplicates(stack):
    harness, team = stack

    first, created_first = _task(
        harness,
        team,
        title="Deduped task",
        objective_id="obj-dedupe",
        dedupe_key="dedupe-one",
    )
    second, created_second = _task(
        harness,
        team,
        title="Deduped task",
        objective_id="obj-dedupe",
        dedupe_key="dedupe-one",
    )
    assert created_first is True
    assert created_second is False
    assert second["task_id"] == first["task_id"]

    # Default content-based dedupe is idempotent too.
    default_one, created_default_one = _task(
        harness, team, title="Default dedupe task", objective_id="obj-dedupe"
    )
    default_two, created_default_two = _task(
        harness, team, title="Default dedupe task", objective_id="obj-dedupe"
    )
    assert created_default_one is True
    assert created_default_two is False
    assert default_two["task_id"] == default_one["task_id"]

    # Explicit empty dedupe_key opts out of dedupe and allows duplicates.
    dup_one, created_dup_one = _task(
        harness,
        team,
        title="Unkeyed duplicate task",
        objective_id="obj-dedupe",
        dedupe_key="",
    )
    dup_two, created_dup_two = _task(
        harness,
        team,
        title="Unkeyed duplicate task",
        objective_id="obj-dedupe",
        dedupe_key="",
    )
    assert created_dup_one is True
    assert created_dup_two is True
    assert dup_one["task_id"] != dup_two["task_id"]
    assert dup_one["dedupe_key"] is None
    assert dup_two["dedupe_key"] is None


def test_agent_created_derived_task_with_dependency_and_traceable_origin(stack):
    harness, team = stack
    api = harness.api

    prerequisite, _ = _task(
        harness,
        team,
        title="Prerequisite for derived work",
        objective_id="obj-derived",
    )
    note = api.publish_note(
        team["recon"],
        note_type="DISCOVERY",
        knowledge_type="ENDPOINT",
        title="Endpoint observed before derived task",
        content="GET /derived is exposed and needs follow-up testing",
        target="https://app.example.com/derived",
        confidence=0.8,
        relevance=0.9,
    )

    derived, created = _task(
        harness,
        team,
        title="Derived conditional follow-up",
        actor=team["web"],
        objective_id="obj-derived",
        required_capabilities=["web"],
        dependencies=[prerequisite["task_id"]],
        origin_note_id=note["note_id"],
        completion_conditions=[
            {"type": "field_required", "field": "deliverable_summary"}
        ],
        required_deliverables=["deliverable_summary"],
    )
    assert created is True
    assert derived["status"] == TaskStatus.BLOCKED.value
    assert derived["created_by_agent_id"] == "web-agent"
    assert derived["origin_note_id"] == note["note_id"]
    assert derived["origin_event"] == "agent:web-agent"
    assert derived["objective_id"] == "obj-derived"
    assert derived["completion_conditions"] == [
        {"type": "field_required", "field": "deliverable_summary"}
    ]
    assert derived["required_deliverables"] == ["deliverable_summary"]

    dependencies = harness.store.task_dependencies(derived["task_id"])
    assert [row["depends_on_task_id"] for row in dependencies] == [
        prerequisite["task_id"]
    ]
    assert dependencies[0]["status"] == TaskStatus.READY.value

    created_events = [
        event
        for event in harness.store.read_events(
            harness.engagement_id, event_types=["task.created"]
        )
        if event["task_id"] == derived["task_id"]
    ]
    assert len(created_events) == 1
    payload = created_events[0]["payload"]
    assert payload["origin_note_id"] == note["note_id"]
    assert payload["origin_event"] == "agent:web-agent"
    assert payload["dependencies"] == [prerequisite["task_id"]]


def test_priority_change_changes_claim_order_emits_event_and_preserves_note(stack):
    harness, team = stack
    api = harness.api

    low, _ = _task(
        harness,
        team,
        title="Low priority evidence-backed task",
        objective_id="obj-priority",
        required_capabilities=["recon"],
        priority=1,
    )
    high, _ = _task(
        harness,
        team,
        title="High priority task",
        objective_id="obj-priority",
        required_capabilities=["recon"],
        priority=10,
    )
    note = api.publish_note(
        team["recon"],
        note_type="OBSERVATION",
        knowledge_type="OBSERVATION",
        title="Evidence attached to low priority task",
        content="Evidence that must survive reprioritisation",
        source_task_id=low["task_id"],
        target="https://app.example.com/priority",
    )

    before = api.find_available_subtasks(team["recon"], limit=100)
    before_ids = [row["task_id"] for row in before]
    assert before_ids.index(high["task_id"]) < before_ids.index(low["task_id"])

    updated = api.set_task_priority(
        team["commander"],
        low["task_id"],
        priority=50,
        reason="escalate evidence-backed task",
    )
    assert updated["priority"] == 50
    assert updated["title"] == low["title"]
    assert updated["status"] == TaskStatus.READY.value

    events = harness.store.read_events(
        harness.engagement_id, event_types=["task.priority_changed"]
    )
    assert len(events) == 1
    assert events[0]["task_id"] == low["task_id"]
    assert events[0]["payload"]["from"] == 1
    assert events[0]["payload"]["to"] == 50
    assert events[0]["payload"]["reason"] == "escalate evidence-backed task"

    # The attached note/evidence survives the priority change.
    stored_note = harness.store.get_note(note["note_id"], engagement_id=harness.engagement_id)
    assert stored_note is not None
    assert stored_note["content"] == "Evidence that must survive reprioritisation"
    task_notes = harness.store.list_notes(
        harness.engagement_id, source_task_id=low["task_id"]
    )
    assert [row["note_id"] for row in task_notes] == [note["note_id"]]

    after = api.find_available_subtasks(team["recon"], limit=100)
    after_ids = [row["task_id"] for row in after]
    assert after_ids.index(low["task_id"]) < after_ids.index(high["task_id"])

    claimed = api.claim_subtask(team["recon"])
    assert claimed is not None
    assert claimed["task_id"] == low["task_id"]


def test_cancellation_blocks_claim_records_reason_and_accepted_cancel_rejected(stack):
    harness, team = stack
    api = harness.api

    obsolete, _ = _task(
        harness, team, title="Obsolete branch", objective_id="obj-cancel"
    )
    replacement, _ = _task(
        harness, team, title="Replacement branch", objective_id="obj-cancel"
    )

    cancelled = api.cancel_task(
        team["commander"],
        obsolete["task_id"],
        reason="superseded by replacement",
    )
    assert cancelled["status"] == TaskStatus.CANCELLED.value
    assert cancelled["cancellation_reason"] == "superseded by replacement"
    assert replacement["status"] == TaskStatus.READY.value

    assert api.claim_subtask(team["web"], task_id=obsolete["task_id"]) is None
    available = api.find_available_subtasks(team["web"], limit=100)
    assert obsolete["task_id"] not in {row["task_id"] for row in available}

    cancel_events = harness.store.read_events(
        harness.engagement_id, event_types=["task.cancelled"]
    )
    assert any(
        event["task_id"] == obsolete["task_id"]
        and event["payload"].get("reason") == "superseded by replacement"
        for event in cancel_events
    )

    accepted_task, _ = _task(
        harness, team, title="Accepted task cannot cancel", objective_id="obj-cancel"
    )
    _accept(harness, team, accepted_task["task_id"], actor=team["recon"])

    with pytest.raises(CoordinationValidationError):
        api.cancel_task(
            team["commander"],
            accepted_task["task_id"],
            reason="too late",
        )
    stored = harness.store.get_task(
        accepted_task["task_id"], engagement_id=harness.engagement_id
    )
    assert stored is not None
    assert stored["status"] == TaskStatus.ACCEPTED.value


def test_dag_state_survives_store_and_api_restart(stack):
    harness, team = stack
    api = harness.api

    root, _ = _task(
        harness,
        team,
        title="Persisted root task",
        objective_id="obj-restart",
        required_capabilities=["recon"],
    )
    dependent, _ = _task(
        harness,
        team,
        title="Persisted dependent task",
        objective_id="obj-restart",
        required_capabilities=["web"],
        dependencies=[root["task_id"]],
    )
    claimed = api.claim_subtask(team["recon"], task_id=root["task_id"])
    assert claimed is not None
    note = api.publish_note(
        team["recon"],
        note_type="DISCOVERY",
        knowledge_type="ENDPOINT",
        title="Persisted investigation note",
        content="Durable finding for restart verification",
        source_task_id=root["task_id"],
        target="https://app.example.com/restart",
    )

    before_root = harness.store.get_task(
        root["task_id"], engagement_id=harness.engagement_id
    )
    before_dep = harness.store.get_task(
        dependent["task_id"], engagement_id=harness.engagement_id
    )
    before_notes = harness.store.list_notes(harness.engagement_id)
    before_events = harness.store.read_events(harness.engagement_id, limit=1000)
    before_edges = harness.store.list_dependencies(harness.engagement_id)
    assert before_root is not None and before_dep is not None

    harness.store.close()

    reopened_store = CoordinationStore(
        sqlite_path=harness.db_path, clock=harness.clock
    )
    reopened_api = CoordinationAPI(reopened_store)
    try:
        root_after = reopened_store.get_task(
            root["task_id"], engagement_id=harness.engagement_id
        )
        assert root_after is not None
        assert root_after["status"] == TaskStatus.RUNNING.value
        assert root_after["owner_agent_id"] == "recon-agent"
        assert root_after["claim_token"] == claimed["claim_token"]
        assert root_after["parent_task_id"] is None
        assert root_after["objective_id"] == "obj-restart"
        assert root_after["depth"] == 0

        dep_after = reopened_store.get_task(
            dependent["task_id"], engagement_id=harness.engagement_id
        )
        assert dep_after is not None
        assert dep_after["status"] == TaskStatus.BLOCKED.value
        assert dep_after["parent_task_id"] is None
        assert dep_after["objective_id"] == "obj-restart"

        assert reopened_store.list_dependencies(harness.engagement_id) == before_edges
        assert [
            row["depends_on_task_id"]
            for row in reopened_store.task_dependencies(dependent["task_id"])
        ] == [root["task_id"]]

        notes_after = reopened_store.list_notes(harness.engagement_id)
        assert [row["note_id"] for row in notes_after] == [
            row["note_id"] for row in before_notes
        ]
        assert notes_after[0]["content"] == "Durable finding for restart verification"
        assert notes_after[0]["note_id"] == note["note_id"]

        events_after = reopened_store.read_events(harness.engagement_id, limit=1000)
        assert [event["event_id"] for event in events_after] == [
            event["event_id"] for event in before_events
        ]
        assert [event["event_type"] for event in events_after] == [
            event["event_type"] for event in before_events
        ]

        details = reopened_api.get_task_details(team["commander"], root["task_id"])
        assert details["task"]["task_id"] == root["task_id"]
        assert [row["task_id"] for row in details["children"]] == []
        assert details["dependencies"] == []
        assert [row["note_id"] for row in details["notes"]] == [note["note_id"]]

        api_notes = reopened_api.read_notes(team["recon"])
        assert note["note_id"] in {row["note_id"] for row in api_notes}
        api_events = reopened_api.read_events(team["commander"], limit=1000)
        assert len(api_events) == len(before_events)

        renewed = reopened_store.renew_lease(
            org_id=harness.org_id,
            engagement_id=harness.engagement_id,
            task_id=root["task_id"],
            agent_id="recon-agent",
            claim_token=claimed["claim_token"],
            lease_seconds=120,
            now=harness.clock.now,
        )
        assert renewed["claim_token"] == claimed["claim_token"]
    finally:
        reopened_store.close()


def test_readiness_helpers_match_dependency_satisfaction_through_diamond_dag(stack):
    harness, team = stack
    api = harness.api

    root, _ = _task(harness, team, title="Diamond root", objective_id="obj-ready")
    branch_b, _ = _task(
        harness,
        team,
        title="Diamond branch B",
        objective_id="obj-ready",
        dependencies=[root["task_id"]],
    )
    branch_c, _ = _task(
        harness,
        team,
        title="Diamond branch C",
        objective_id="obj-ready",
        dependencies=[root["task_id"]],
    )
    join, _ = _task(
        harness,
        team,
        title="Diamond join D",
        objective_id="obj-ready",
        dependencies=[branch_b["task_id"], branch_c["task_id"]],
    )
    independent, _ = _task(
        harness, team, title="Independent E", objective_id="obj-ready"
    )

    def status_of(task_id: str) -> str:
        row = harness.store.get_task(task_id, engagement_id=harness.engagement_id)
        assert row is not None
        return str(row["status"])

    def readiness_from_state() -> set[str]:
        ready_states = {
            TaskStatus.READY.value,
            TaskStatus.PENDING.value,
            TaskStatus.RETRYING.value,
        }
        computed: set[str] = set()
        for row in harness.store.list_tasks(harness.engagement_id):
            if str(row["status"]) not in ready_states:
                continue
            dependencies = harness.store.task_dependencies(row["task_id"])
            if all(
                dep["status"] == TaskStatus.ACCEPTED.value
                or str(dep.get("dependency_kind") or "REQUIRED") == "OPTIONAL"
                for dep in dependencies
            ):
                computed.add(row["task_id"])
        return computed

    def discoverable() -> set[str]:
        return {
            row["task_id"]
            for row in api.find_available_subtasks(team["commander"], limit=100)
        }

    assert status_of(root["task_id"]) == TaskStatus.READY.value
    assert status_of(independent["task_id"]) == TaskStatus.READY.value
    assert status_of(branch_b["task_id"]) == TaskStatus.BLOCKED.value
    assert status_of(branch_c["task_id"]) == TaskStatus.BLOCKED.value
    assert status_of(join["task_id"]) == TaskStatus.BLOCKED.value
    assert readiness_from_state() == {root["task_id"], independent["task_id"]}
    assert discoverable() == readiness_from_state()

    _accept(harness, team, root["task_id"])
    assert readiness_from_state() == {
        branch_b["task_id"],
        branch_c["task_id"],
        independent["task_id"],
    }
    assert discoverable() == readiness_from_state()

    _accept(harness, team, branch_b["task_id"])
    assert status_of(join["task_id"]) == TaskStatus.BLOCKED.value
    assert readiness_from_state() == {
        branch_c["task_id"],
        independent["task_id"],
    }
    assert discoverable() == readiness_from_state()

    _accept(harness, team, branch_c["task_id"])
    assert status_of(join["task_id"]) == TaskStatus.READY.value
    assert readiness_from_state() == {join["task_id"], independent["task_id"]}
    assert discoverable() == readiness_from_state()

    _accept(harness, team, join["task_id"])
    assert readiness_from_state() == {independent["task_id"]}
    assert discoverable() == readiness_from_state()


def test_post_creation_dependency_recompute_blocks_and_fails_correctly(stack):
    harness, team = stack
    api = harness.api
    commander = team["commander"]
    recon = team["recon"]

    prereq, _ = _task(harness, team, title="Prerequisite")
    later, _ = _task(harness, team, title="Added-later dependent")
    dependent = api.add_task_dependency(recon, later["task_id"], prereq["task_id"], now=harness.clock.now)
    assert dependent["status"] == TaskStatus.BLOCKED.value
    assert api.claim_subtask(recon, task_id=later["task_id"]) is None

    _accept(harness, team, prereq["task_id"])
    unlocked = harness.store.get_task(later["task_id"], engagement_id=harness.engagement_id)
    assert unlocked["status"] == TaskStatus.READY.value
    assert api.claim_subtask(recon, task_id=later["task_id"]) is not None

    failing_prereq, _ = _task(harness, team, title="Failing prerequisite")
    dependent_two, _ = _task(harness, team, title="Dependent two")
    blocked = api.add_task_dependency(
        recon, dependent_two["task_id"], failing_prereq["task_id"]
    )
    assert blocked["status"] == TaskStatus.BLOCKED.value
    api.cancel_task(commander, failing_prereq["task_id"], reason="obsolete")
    failed = harness.store.get_task(
        dependent_two["task_id"], engagement_id=harness.engagement_id
    )
    assert failed["status"] == TaskStatus.FAILED.value
    assert failed["failure_reason"].startswith("dependency_failed:")

    spare, _ = _task(harness, team, title="Spare")
    with pytest.raises(CoordinationValidationError):
        api.add_task_dependency(
            recon, spare["task_id"], prereq["task_id"], dependency_kind="BOGUS"
        )
    with pytest.raises(CoordinationValidationError):
        api.add_task_dependency(
            recon, prereq["task_id"], spare["task_id"]
        )


def test_collaborative_task_allows_explicit_authorized_multiple_owners(stack):
    harness, team = stack
    api = harness.api
    recon = team["recon"]
    web = team["web"]

    task, created = _task(
        harness,
        team,
        title="Collaborative analysis",
        collaborative=True,
    )
    assert created is True
    assert task["collaborative"] is True

    primary = api.claim_subtask(recon, task_id=task["task_id"], lease_seconds=120)
    assert primary is not None
    assert primary["owner_agent_id"] == recon.agent_id
    assert primary.get("claim_kind") != "collaborator"

    # A second assigned agent discovers the collaborative task as joinable work.
    available = api.find_available_subtasks(web, limit=50)
    assert any(row["task_id"] == task["task_id"] for row in available)

    participant = api.claim_subtask(web, task_id=task["task_id"], lease_seconds=120)
    assert participant is not None
    assert participant["claim_kind"] == "collaborator"
    assert participant["collaborator_agent_id"] == web.agent_id
    assert participant["owner_agent_id"] == recon.agent_id
    assert participant["claim_token"] != primary["claim_token"]

    # Re-joining is idempotent for the same live collaborator.
    again = api.claim_subtask(web, task_id=task["task_id"], lease_seconds=120)
    assert again is not None and again["claim_token"] == participant["claim_token"]

    # Both owners retain their own fenced token and progress/lease rights.
    api.update_task_progress(
        recon,
        task["task_id"],
        primary["claim_token"],
        progress={"owner": True},
        note="primary progress",
    )
    progressed = api.update_task_progress(
        web,
        task["task_id"],
        participant["claim_token"],
        progress={"collaborator": True},
        note="collaborator progress",
    )
    assert progressed["progress"] == {"owner": True, "collaborator": True}
    renewed_primary = api.renew_task_lease(
        recon, task["task_id"], primary["claim_token"], lease_seconds=120
    )
    renewed_collab = api.renew_task_lease(
        web, task["task_id"], participant["claim_token"], lease_seconds=120
    )
    assert renewed_primary["lease_expires_at"] > harness.clock.now
    assert renewed_collab["lease_expires_at"] > harness.clock.now

    details = api.get_task_details(recon, task["task_id"])
    active_participants = [
        row for row in details["participants"] if row["status"] == "ACTIVE"
    ]
    assert {row["agent_id"] for row in active_participants} == {
        web.agent_id,
    }

    # A collaborator release removes only its participation.
    released = api.release_task(
        web, task["task_id"], participant["claim_token"], reason="done contributing"
    )
    assert released["status"] == TaskStatus.RUNNING.value
    assert released["owner_agent_id"] == recon.agent_id
    with pytest.raises(ClaimLostError):
        api.update_task_progress(
            web, task["task_id"], participant["claim_token"], note="after release"
        )

    # Re-joining is allowed, and acceptance releases every participant token.
    participant2 = api.claim_subtask(web, task_id=task["task_id"], lease_seconds=120)
    assert participant2 is not None
    assert participant2["claim_token"] != participant["claim_token"]
    result = api.submit_landed_work(
        recon,
        task["task_id"],
        primary["claim_token"],
        deliverable_summary="collaborative finished",
        structured_output={
            "deliverable_summary": "collaborative finished",
            "status": "completed",
            "conclusion": "no_finding",
            "summary": "collaborative finished",
            "actions": [
                {
                    "action_id": "collab-action-1",
                    "tool": "test-tool",
                    "outcome": "completed",
                    "evidence_refs": ["tool:test-tool:collab-action-1"],
                }
            ],
            "findings": [],
        },
    )
    assert result["accepted"] is True
    assert result["task"]["status"] == TaskStatus.ACCEPTED.value
    with pytest.raises(ClaimLostError):
        api.update_task_progress(
            web, task["task_id"], participant2["claim_token"], note="after acceptance"
        )

    # Exclusive tasks still reject a second claimant while the lease is live.
    exclusive, _ = _task(harness, team, title="Exclusive work")
    first = api.claim_subtask(recon, task_id=exclusive["task_id"], lease_seconds=120)
    assert first is not None
    assert api.claim_subtask(web, task_id=exclusive["task_id"], lease_seconds=120) is None
