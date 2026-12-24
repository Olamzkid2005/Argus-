"""Central resource-limit enforcement and backpressure contracts."""

from __future__ import annotations

import pytest

from coordination.errors import CoordinationValidationError, ResourceLimitError
from coordination.models import ResourceLimits, TaskStatus
from tests.coordination_support import (
    assign_standard_team,
    make_harness,
    standard_team,
)


@pytest.fixture()
def build(tmp_path):
    harnesses = []

    def _build(**limit_overrides):
        limits = ResourceLimits(**limit_overrides)
        harness = make_harness(tmp_path, limits=limits)
        harnesses.append(harness)
        team = standard_team(harness)
        assign_standard_team(harness, team)
        return harness, team

    yield _build
    for harness in harnesses:
        harness.close()


def test_max_concurrent_tasks_backpressure(build):
    harness, team = build(max_concurrent_tasks=1)
    api = harness.api
    first, _ = api.create_subtask(
        team["commander"], title="First task", required_capabilities=["recon"]
    )
    second, _ = api.create_subtask(
        team["commander"], title="Second task", required_capabilities=["api"]
    )

    assert api.claim_subtask(team["recon"], task_id=first["task_id"]) is not None
    with pytest.raises(ResourceLimitError) as excinfo:
        api.claim_subtask(team["api"], task_id=second["task_id"])
    assert excinfo.value.limit == "max_concurrent_tasks"
    assert harness.store.get_task(second["task_id"])["status"] == TaskStatus.READY.value


def test_max_concurrent_agents_blocks_third_agent_claim(build):
    harness, team = build(max_concurrent_agents=2, max_concurrent_tasks=10)
    api = harness.api
    tasks = []
    for index, capability in enumerate(("recon", "web", "api")):
        task, _ = api.create_subtask(
            team["commander"],
            title=f"Agent task {index}",
            required_capabilities=[capability],
        )
        tasks.append(task)

    assert api.claim_subtask(team["recon"], task_id=tasks[0]["task_id"]) is not None
    assert api.claim_subtask(team["web"], task_id=tasks[1]["task_id"]) is not None
    with pytest.raises(ResourceLimitError) as excinfo:
        api.claim_subtask(team["api"], task_id=tasks[2]["task_id"])
    assert excinfo.value.limit == "max_concurrent_agents"
    assert harness.store.get_task(tasks[2]["task_id"])["status"] == TaskStatus.READY.value


def test_max_task_depth_rejects_deep_child(build):
    harness, team = build(max_task_depth=1)
    api = harness.api
    commander = team["commander"]

    root, _ = api.create_subtask(commander, title="Root objective")
    child, _ = api.create_subtask(
        commander, title="Allowed child", parent_task_id=root["task_id"]
    )
    assert child["depth"] == 1

    with pytest.raises(ResourceLimitError) as excinfo:
        api.create_subtask(
            commander, title="Too deep", parent_task_id=child["task_id"]
        )
    assert excinfo.value.limit == "max_task_depth"
    assert harness.store.count_tasks(harness.engagement_id) == 2


def test_max_children_per_task_rejects_overflow(build):
    harness, team = build(max_children_per_task=2)
    api = harness.api
    commander = team["commander"]

    parent, _ = api.create_subtask(commander, title="Parent")
    for index in range(2):
        child, _ = api.create_subtask(
            commander,
            title=f"Child {index}",
            parent_task_id=parent["task_id"],
        )
        assert child["parent_task_id"] == parent["task_id"]

    with pytest.raises(ResourceLimitError) as excinfo:
        api.create_subtask(
            commander, title="Overflow child", parent_task_id=parent["task_id"]
        )
    assert excinfo.value.limit == "max_children_per_task"
    assert harness.store.count_tasks(harness.engagement_id) == 3


def test_max_tasks_per_engagement_rejects_new_task(build):
    harness, team = build(max_tasks_per_engagement=2)
    api = harness.api
    commander = team["commander"]

    api.create_subtask(commander, title="Task 1")
    api.create_subtask(commander, title="Task 2")
    with pytest.raises(ResourceLimitError) as excinfo:
        api.create_subtask(commander, title="Task 3")
    assert excinfo.value.limit == "max_tasks_per_engagement"
    assert harness.store.count_tasks(harness.engagement_id) == 2


def test_max_task_creation_per_window_recovers_after_window(build):
    harness, team = build(
        max_task_creation_per_window=2,
        task_creation_window_seconds=60.0,
        max_tasks_per_engagement=100,
    )
    api = harness.api
    commander = team["commander"]

    api.create_subtask(commander, title="Window 1")
    api.create_subtask(commander, title="Window 2")
    with pytest.raises(ResourceLimitError) as excinfo:
        api.create_subtask(commander, title="Window overflow")
    assert excinfo.value.limit == "max_task_creation_per_window"
    assert harness.store.count_tasks(harness.engagement_id) == 2

    harness.advance(61.0)
    created, is_new = api.create_subtask(commander, title="Next window")
    assert is_new
    assert created["status"] == TaskStatus.READY.value
    assert harness.store.count_tasks(harness.engagement_id) == 3


def test_max_queue_size_rejects_when_queue_full(build):
    harness, team = build(max_queue_size=2)
    api = harness.api
    commander = team["commander"]

    api.create_subtask(commander, title="Queued 1")
    api.create_subtask(commander, title="Queued 2")
    with pytest.raises(ResourceLimitError) as excinfo:
        api.create_subtask(commander, title="Queued 3")
    assert excinfo.value.limit == "max_queue_size"
    assert harness.store.count_tasks(harness.engagement_id) == 2


def test_queue_saturation_backpressure_preserves_state_and_recovers(build):
    harness, team = build(max_queue_size=1, max_tasks_per_engagement=10)
    api = harness.api
    commander = team["commander"]

    first, _ = api.create_subtask(
        commander, title="First queued", required_capabilities=["recon"]
    )
    with pytest.raises(ResourceLimitError) as excinfo:
        api.create_subtask(commander, title="Blocked while full")
    assert excinfo.value.limit == "max_queue_size"

    # The failed mutation did not insert a task or alter the queued task.
    assert harness.store.count_tasks(harness.engagement_id) == 1
    assert harness.store.get_task(first["task_id"])["status"] == TaskStatus.READY.value

    # Store remains fully usable; claiming frees a queue slot.
    claim = api.claim_subtask(team["recon"], task_id=first["task_id"])
    assert claim is not None
    second, created = api.create_subtask(commander, title="Fits after claim")
    assert created
    assert second["status"] == TaskStatus.READY.value
    assert harness.store.count_tasks(harness.engagement_id) == 2


def test_max_retries_and_retry_exhaustion(build):
    harness, team = build(
        max_retries=2, min_lease_seconds=2, max_lease_seconds=60
    )
    api = harness.api
    agent = team["recon"]

    task, _ = api.create_subtask(
        agent, title="Bounded retries", max_retries=99
    )
    assert task["max_retries"] == harness.store.limits.max_retries == 2
    assert isinstance(task["retry_policy"], dict)

    # retry_policy is opaque metadata: it cannot raise the central cap.
    policy_task, created = harness.store.create_task(
        org_id=harness.org_id,
        engagement_id=harness.engagement_id,
        title="Retry policy cannot exceed cap",
        created_by_agent_id=agent.agent_id,
        retry_policy={
            "max_retries": 999,
            "max_attempts": 999,
            "backoff_seconds": 999999,
        },
        objective_id=task["objective_id"],
        contract_version="1.0",
        result_schema="argus.work_result.v1",
        work_kind="generic",
        required_outcomes=[],
        completion_conditions=[
            {"type": "contract_result_valid"},
            {"type": "field_required", "field": "deliverable_summary"},
        ],
        now=harness.clock.now,
    )
    assert created
    assert policy_task["max_retries"] == harness.store.limits.max_retries == 2

    for bounded_task in (task, policy_task):
        attempts = []
        for attempt_number in (1, 2, 3):
            claimed = api.claim_subtask(
                agent, task_id=bounded_task["task_id"], lease_seconds=10
            )
            assert claimed is not None
            attempts.append(claimed["attempt_count"])
            assert claimed["attempt_count"] == attempt_number

            harness.advance(11)
            recovered = harness.store.recover_expired_leases(
                harness.engagement_id, now=harness.clock.now
            )
            assert len(recovered) == 1
            if attempt_number < 3:
                assert recovered[0]["status"] == TaskStatus.READY.value
            else:
                assert recovered[0]["status"] == TaskStatus.FAILED.value
                assert "retries_exhausted" in str(recovered[0]["failure_reason"])

        assert attempts == [1, 2, 3]
        terminal = harness.store.get_task(bounded_task["task_id"])
        assert terminal["status"] == TaskStatus.FAILED.value
        assert (
            api.claim_subtask(
                agent, task_id=bounded_task["task_id"], lease_seconds=10
            )
            is None
        )


def test_lease_seconds_limits_validate_claim(build):
    harness, team = build(min_lease_seconds=5, max_lease_seconds=30)
    api = harness.api
    task, _ = api.create_subtask(
        team["commander"], title="Lease bounds", required_capabilities=["recon"]
    )

    with pytest.raises(CoordinationValidationError):
        api.claim_subtask(
            team["recon"], task_id=task["task_id"], lease_seconds=4
        )
    with pytest.raises(CoordinationValidationError):
        api.claim_subtask(
            team["recon"], task_id=task["task_id"], lease_seconds=31
        )
    assert harness.store.get_task(task["task_id"])["status"] == TaskStatus.READY.value

    claimed = api.claim_subtask(
        team["recon"], task_id=task["task_id"], lease_seconds=10
    )
    assert claimed is not None
    assert claimed["lease_expires_at"] == pytest.approx(
        harness.clock.now + 10, abs=0.01
    )


def test_context_retrieval_is_bounded_by_limits(build):
    harness, team = build(max_context_notes=2, max_poll_batch=3)
    api = harness.api
    agent = team["recon"]

    for index in range(5):
        api.publish_note(
            agent,
            note_type="OBSERVATION",
            knowledge_type="OBSERVATION",
            title=f"Bounded note {index}",
            content=f"observation body {index}",
        )

    notes = api.read_notes(agent, limit=100)
    assert len(notes) == harness.store.limits.max_context_notes == 2
    assert len(notes) <= harness.store.limits.max_context_notes

    events = harness.store.read_events(harness.engagement_id, limit=1000)
    assert len(events) == harness.store.limits.max_poll_batch == 3
    assert len(events) <= harness.store.limits.max_poll_batch


def test_max_evidence_refs_per_submission_rejected(build):
    harness, team = build(max_evidence_refs_per_submission=2)
    api = harness.api
    task, _ = api.create_subtask(
        team["commander"], title="Evidence cap", required_capabilities=["recon"]
    )
    claim = api.claim_subtask(team["recon"], task_id=task["task_id"])
    assert claim is not None

    with pytest.raises(ResourceLimitError) as excinfo:
        api.submit_landed_work(
            team["recon"],
            task["task_id"],
            claim["claim_token"],
            deliverable_summary="too many evidence refs",
            evidence_refs=["ref-1", "ref-2", "ref-3"],
        )
    assert excinfo.value.limit == "max_evidence_refs_per_submission"
    assert (
        harness.store.list_submissions(
            harness.engagement_id, task_id=task["task_id"]
        )
        == []
    )
    assert harness.store.get_task(task["task_id"])["status"] == TaskStatus.RUNNING.value


def test_negative_limits_are_clamped_to_bounded_reads(tmp_path):
    limits = ResourceLimits(max_context_notes=2, max_tasks_per_engagement=50)
    h = make_harness(tmp_path, limits=limits)
    try:
        team = standard_team(h)
        assign_standard_team(h, team)
        for index in range(5):
            h.api.publish_note(
                team["recon"],
                note_type="OBSERVATION",
                title=f"note {index}",
                content=f"body {index}",
            )
        for index in range(3):
            h.api.create_subtask(team["commander"], title=f"task {index}")

        # Negative/zero limits never become SQLite's "no limit" (-1).
        assert len(h.api.read_notes(team["recon"], limit=-1)) <= limits.max_context_notes
        assert len(h.store.list_notes(h.engagement_id, limit=-1)) <= limits.max_context_notes
        assert len(h.store.list_tasks(h.engagement_id, limit=-1)) <= limits.max_tasks_per_engagement
        assert len(h.api.read_submissions(team["commander"], limit=-5)) <= 200
        assert len(h.api.find_available_subtasks(team["recon"], limit=-1)) <= 1
        assert h.api.recover_expired_leases(team["commander"], limit=-5) == []
    finally:
        h.close()


def test_add_task_dependency_enforces_max_dependency_edges(build):
    harness, team = build(max_dependency_edges=1)
    api = harness.api
    owner, _ = api.create_subtask(team["commander"], title="Owner")
    dep_one, _ = api.create_subtask(team["commander"], title="Dep one")
    dep_two, _ = api.create_subtask(team["commander"], title="Dep two")
    api.add_task_dependency(team["commander"], owner["task_id"], dep_one["task_id"])
    with pytest.raises(ResourceLimitError) as excinfo:
        api.add_task_dependency(
            team["commander"], owner["task_id"], dep_two["task_id"]
        )
    assert excinfo.value.limit == "max_dependency_edges"


def test_optional_dependency_does_not_block_release(build):
    harness, team = build()
    api = harness.api
    prereq, _ = api.create_subtask(team["commander"], title="Optional prerequisite")
    work, _ = api.create_subtask(team["commander"], title="Optional dependent")
    api.add_task_dependency(
        team["commander"],
        work["task_id"],
        prereq["task_id"],
        dependency_kind="OPTIONAL",
    )
    claim = api.claim_subtask(team["web"], task_id=work["task_id"])
    assert claim is not None
    released = api.release_task(team["web"], work["task_id"], claim["claim_token"])
    assert released["status"] == TaskStatus.READY.value
    assert released.get("blocked_reason") in (None, "")
