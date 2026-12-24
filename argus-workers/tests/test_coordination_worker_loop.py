"""Tests for the autonomous shared-state worker loop."""

from __future__ import annotations

import pytest

from coordination.models import ResourceLimits, TaskStatus
from coordination.worker_loop import AutonomousAgent
from coordination.worker_loop import ExecutorResult as _ExecutorResult


def ExecutorResult(*args, **kwargs):  # noqa: N802
    """Test helper: attach a contract-valid structured result to submissions."""
    if (
        "structured_output" not in kwargs
        and not kwargs.get("blocker")
        and not kwargs.get("releases")
        and not kwargs.get("assistance")
    ):
        summary = str(kwargs.get("deliverable_summary") or "work complete")
        kwargs.setdefault(
            "structured_output",
            {
                "status": "completed",
                "conclusion": "no_finding",
                "summary": summary,
                "actions": [
                    {
                        "action_id": "test-action-1",
                        "tool": "test-tool",
                        "outcome": "completed",
                        "evidence_refs": ["tool:test-tool:test-action-1"],
                    }
                ],
                "findings": [],
                "evidence_refs": ["tool:test-tool:test-action-1"],
            },
        )
    return _ExecutorResult(*args, **kwargs)
from tests.coordination_support import (
    assign_standard_team,
    make_harness,
    standard_team,
)


@pytest.fixture
def stack(tmp_path):
    harnesses = []

    def _build(limits=None):
        harness = make_harness(tmp_path, limits=limits)
        harnesses.append(harness)
        team = standard_team(harness)
        assign_standard_team(harness, team)
        return harness, team

    yield _build
    for harness in harnesses:
        harness.close()


def _accepting(summary: str = "work complete"):
    def executor(ctx, task):
        return ExecutorResult(deliverable_summary=summary)

    return executor


def test_independent_task_discovery_and_claim_without_commander_instruction(stack):
    harness, team = stack()
    task, created = harness.api.create_subtask(
        team["recon"],
        title="Enumerate subdomains",
        description="Passive recon of the authorized target",
        required_capabilities=["recon"],
        completion_conditions=[{"type": "field_required", "field": "deliverable_summary"}],
    )
    assert created

    calls = []

    def executor(ctx, claimed):
        calls.append(claimed["task_id"])
        return ExecutorResult(deliverable_summary="subdomains enumerated")

    agent = AutonomousAgent(harness.api, team["recon"], executor)
    available = agent.discover_work()
    assert [item["task_id"] for item in available] == [task["task_id"]]

    result = agent.run_once()
    assert result["outcome"] == "accepted"
    assert calls == [task["task_id"]]

    stored = harness.store.get_task(task["task_id"])
    assert stored["status"] == TaskStatus.ACCEPTED.value
    assert stored["owner_agent_id"] == "recon-agent"
    assert harness.store.get_agent(harness.engagement_id, "recon-agent")[
        "heartbeat_sequence"
    ] >= 1


def test_autonomy_during_commander_absence(stack):
    harness, team = stack()
    web_task, _ = harness.api.create_subtask(
        team["web"],
        title="Assess web surface",
        required_capabilities=["web"],
    )
    api_task, _ = harness.api.create_subtask(
        team["api"],
        title="Assess API surface",
        required_capabilities=["api"],
    )

    # The commander is never consulted again; agents run on shared state.
    harness.clock.advance(3600)
    web_results = AutonomousAgent(
        harness.api, team["web"], _accepting("web assessed")
    ).run()
    harness.clock.advance(3600)
    api_results = AutonomousAgent(
        harness.api, team["api"], _accepting("api assessed")
    ).run()

    assert [item["outcome"] for item in web_results] == ["accepted"]
    assert [item["outcome"] for item in api_results] == ["accepted"]
    assert harness.store.get_task(web_task["task_id"])["status"] == TaskStatus.ACCEPTED.value
    assert harness.store.get_task(api_task["task_id"])["status"] == TaskStatus.ACCEPTED.value


def test_agent_consumes_peer_discovery_note_and_builds_dependent_subtask(stack):
    harness, team = stack()
    api = harness.api
    recon_task, _ = api.create_subtask(
        team["recon"],
        title="Discover authentication surface",
        required_capabilities=["recon"],
    )

    def recon_executor(ctx, claimed):
        return ExecutorResult(
            deliverable_summary="found login endpoint",
            notes=[
                {
                    "note_type": "DISCOVERY",
                    "knowledge_type": "ENDPOINT",
                    "title": "Login endpoint discovered",
                    "content": "Found /api/login on app.example.com",
                    "target": "https://app.example.com/api/login",
                    "confidence": 0.8,
                    "relevance": 0.9,
                }
            ],
        )

    recon_result = AutonomousAgent(api, team["recon"], recon_executor).run_once()
    assert recon_result["outcome"] == "accepted"
    note_id = recon_result["notes"][0]["note_id"]

    web_task, _ = api.create_subtask(
        team["web"],
        title="Follow up on web discovery",
        required_capabilities=["web"],
    )

    def web_executor(ctx, claimed):
        return ExecutorResult(
            deliverable_summary="created follow-up",
            subtasks=[
                {
                    "title": "Probe login endpoint",
                    "description": "Follow up on the discovered login endpoint",
                    "required_capabilities": ["web"],
                    "dependencies": [recon_task["task_id"]],
                    "origin_note_id": note_id,
                }
            ],
        )

    web_agent = AutonomousAgent(api, team["web"], web_executor)
    context = web_agent.read_context()
    assert any(note["note_id"] == note_id for note in context["notes"])

    web_result = web_agent.run_once()
    assert web_result["outcome"] == "accepted"
    assert len(web_result["subtasks"]) == 1
    child = web_result["subtasks"][0]
    assert child["origin_note_id"] == note_id
    assert child["parent_task_id"] == web_task["task_id"]
    assert child["status"] == TaskStatus.READY.value

    deps = harness.store.task_dependencies(child["task_id"])
    assert len(deps) == 1
    assert deps[0]["depends_on_task_id"] == recon_task["task_id"]
    assert deps[0]["status"] == TaskStatus.ACCEPTED.value

    details = api.get_task_details(team["web"], child["task_id"])
    assert details["task"]["origin_note_id"] == note_id
    assert details["dependencies"][0]["depends_on_task_id"] == recon_task["task_id"]


def test_agent_creates_justified_follow_up_subtasks_for_other_agents(stack):
    harness, team = stack()
    api = harness.api
    recon_task, _ = api.create_subtask(
        team["recon"],
        title="Seed recon task",
        required_capabilities=["recon"],
    )

    def recon_executor(ctx, claimed):
        return ExecutorResult(
            deliverable_summary="seed complete",
            subtasks=[
                {
                    "title": "Probe web login form",
                    "description": "Justified by recon finding",
                    "required_capabilities": ["web"],
                    "priority": 7,
                }
            ],
        )

    recon_result = AutonomousAgent(api, team["recon"], recon_executor).run_once()
    assert recon_result["outcome"] == "accepted"
    assert len(recon_result["subtasks"]) == 1
    child = recon_result["subtasks"][0]
    assert child["parent_task_id"] == recon_task["task_id"]
    assert child["created_by_agent_id"] == "recon-agent"
    assert child["status"] == TaskStatus.READY.value

    web_agent = AutonomousAgent(api, team["web"], _accepting("probe complete"))
    assert any(task["task_id"] == child["task_id"] for task in web_agent.discover_work())
    web_result = web_agent.run_once()
    assert web_result["outcome"] == "accepted"
    assert web_result["task_id"] == child["task_id"]
    stored_child = harness.store.get_task(child["task_id"])
    assert stored_child["status"] == TaskStatus.ACCEPTED.value
    assert stored_child["owner_agent_id"] == "web-agent"
    assert stored_child["parent_task_id"] == recon_task["task_id"]


def test_assistance_request_creates_claimable_specialist_task(stack):
    harness, team = stack()
    api = harness.api
    task, _ = api.create_subtask(
        team["web"],
        title="Web authentication assessment",
        required_capabilities=["web"],
    )

    def web_executor(ctx, claimed):
        return ExecutorResult(
            assistance={
                "required_capability": "auth",
                "description": "Analyze the authentication token flow",
                "expected_deliverable": "auth analysis",
            }
        )

    web_result = AutonomousAgent(api, team["web"], web_executor).run_once()
    assert web_result["outcome"] == "assistance"
    assistance = web_result["assistance"]
    request = assistance["request"]
    follow_up = assistance["follow_up_task"]
    assert request["status"] == "OPEN"
    assert follow_up["task_type"] == "assistance"
    assert follow_up["required_capabilities"] == ["auth"]
    original = harness.store.get_task(task["task_id"])
    assert original["status"] == TaskStatus.WAITING.value
    assert original["owner_agent_id"] == "web-agent"

    infra_agent = AutonomousAgent(
        api, team["infra"], _accepting("auth analysis complete")
    )
    context = infra_agent.read_context()
    assert any(
        item["request_id"] == request["request_id"]
        for item in context["assistance_requests"]
    )
    assert any(
        item["task_id"] == follow_up["task_id"]
        for item in infra_agent.discover_work()
    )

    infra_result = infra_agent.run_once()
    assert infra_result["outcome"] == "accepted"
    assert infra_result["task_id"] == follow_up["task_id"]

    claimed_request = harness.store.get_assistance_request(
        request["request_id"], engagement_id=harness.engagement_id
    )
    assert claimed_request["status"] == "CLAIMED"
    assert claimed_request["claimed_by"] == "infra-agent"

    original_after = harness.store.get_task(task["task_id"])
    assert original_after["status"] == TaskStatus.WAITING.value
    assert original_after["owner_agent_id"] == "web-agent"
    follow_after = harness.store.get_task(follow_up["task_id"])
    assert follow_after["status"] == TaskStatus.ACCEPTED.value
    assert follow_after["owner_agent_id"] == "infra-agent"
    submissions = api.read_submissions(team["infra"], task_id=follow_up["task_id"])
    assert len(submissions) == 1
    assert submissions[0]["agent_id"] == "infra-agent"


def test_blocker_publishes_note_and_blocks_task(stack):
    harness, team = stack()
    api = harness.api
    task, _ = api.create_subtask(
        team["recon"],
        title="Blocked reconnaissance",
        required_capabilities=["recon"],
    )
    reason = "Target WAF blocks all scanner requests"

    def blocker_executor(ctx, claimed):
        return ExecutorResult(blocker=reason)

    result = AutonomousAgent(api, team["recon"], blocker_executor).run_once()
    assert result["outcome"] == "blocked"
    assert result["blocker"] == reason
    stored = harness.store.get_task(task["task_id"])
    assert stored["status"] == TaskStatus.BLOCKED.value

    notes = api.read_notes(team["web"], note_types=["BLOCKER"])
    matching = [note for note in notes if note["source_task_id"] == task["task_id"]]
    assert len(matching) == 1
    assert matching[0]["note_type"] == "BLOCKER"
    assert reason in matching[0]["content"]

    web_context = AutonomousAgent(api, team["web"], _accepting()).read_context()
    assert any(
        note["note_type"] == "BLOCKER" and note["source_task_id"] == task["task_id"]
        for note in web_context["notes"]
    )


def test_handoff_release_returns_task_to_ready_for_another_agent(stack):
    harness, team = stack()
    api = harness.api
    task, _ = api.create_subtask(
        team["recon"],
        title="Handoff task",
        required_capabilities=[],
    )

    def releasing_executor(ctx, claimed):
        return ExecutorResult(releases=True)

    recon_result = AutonomousAgent(api, team["recon"], releasing_executor).run_once()
    assert recon_result["outcome"] == "released"
    released = harness.store.get_task(task["task_id"])
    assert released["status"] == TaskStatus.READY.value
    assert released["owner_agent_id"] is None

    web_result = AutonomousAgent(
        api, team["web"], _accepting("picked up handoff")
    ).run_once()
    assert web_result["outcome"] == "accepted"
    assert web_result["task_id"] == task["task_id"]
    assert harness.store.get_task(task["task_id"])["owner_agent_id"] == "web-agent"


def test_rejection_then_revision_with_valid_evidence_is_accepted(stack):
    from coordination.models import AcceptanceStatus

    harness, team = stack()
    api = harness.api
    finding_id = harness.add_finding(endpoint="https://app.example.com/api/login")
    task, _ = api.create_subtask(
        team["web"],
        title="Evidence-gated finding",
        required_capabilities=["web"],
        required_evidence=1,
    )

    class RevisingExecutor:
        def __init__(self):
            self.calls = 0
            self.revise_calls = 0
            self.reasons_seen = []

        def __call__(self, ctx, claimed):
            self.calls += 1
            return ExecutorResult(
                deliverable_summary="initial submission without evidence",
                evidence_refs=[],
            )

        def revise(self, task, result_dict, rejection_reasons):
            self.revise_calls += 1
            self.reasons_seen.append(list(rejection_reasons))
            assert "deliverable_summary" in result_dict
            assert "submission" in result_dict
            harness.clock.advance(1)
            return ExecutorResult(
                deliverable_summary="corrected submission with finding evidence",
                evidence_refs=[finding_id],
                finding_ids=[finding_id],
            )

    executor = RevisingExecutor()
    result = AutonomousAgent(api, team["web"], executor).run_once()
    assert result["outcome"] == "accepted"
    assert result["reasons"] == []
    assert executor.calls == 1
    assert executor.revise_calls == 1
    assert executor.reasons_seen and executor.reasons_seen[0]

    submissions = api.read_submissions(team["web"], task_id=task["task_id"])
    assert len(submissions) == 2
    assert submissions[0]["acceptance_status"] == AcceptanceStatus.REJECTED.value
    assert submissions[0]["rejection_reason"]
    assert submissions[1]["acceptance_status"] == AcceptanceStatus.ACCEPTED.value
    assert submissions[1]["evidence_refs"] == [finding_id]
    assert harness.store.get_task(task["task_id"])["status"] == TaskStatus.ACCEPTED.value


def test_duplicate_avoidance_after_acceptance(stack):
    harness, team = stack()
    api = harness.api
    task, _ = api.create_subtask(
        team["recon"],
        title="Run exactly once",
        required_capabilities=["recon"],
    )
    calls = []

    def executor(ctx, claimed):
        calls.append(claimed["task_id"])
        return ExecutorResult(deliverable_summary="done once")

    agent = AutonomousAgent(api, team["recon"], executor)
    first = agent.run()
    assert len(first) == 1
    assert first[0]["outcome"] == "accepted"

    second = agent.run()
    assert second == []
    assert calls == [task["task_id"]]
    assert agent.discover_work() == []
    assert len(api.read_submissions(team["recon"], task_id=task["task_id"])) == 1
    assert harness.store.get_task(task["task_id"])["status"] == TaskStatus.ACCEPTED.value


def test_max_tasks_bounds_loop(stack):
    harness, team = stack()
    api = harness.api
    for index in range(3):
        api.create_subtask(
            team["recon"],
            title=f"Batch recon task {index}",
            required_capabilities=["recon"],
        )
    calls = []

    def executor(ctx, claimed):
        calls.append(claimed["task_id"])
        return ExecutorResult(deliverable_summary="done")

    first_agent = AutonomousAgent(api, team["recon"], executor, max_tasks=2)
    first_results = first_agent.run()
    assert len(first_results) == 2
    assert [item["outcome"] for item in first_results] == ["accepted", "accepted"]
    assert len(calls) == 2
    remaining = harness.store.list_tasks(
        harness.engagement_id,
        statuses=[TaskStatus.READY.value, TaskStatus.PENDING.value, TaskStatus.RETRYING.value],
    )
    assert len(remaining) == 1

    second_agent = AutonomousAgent(api, team["recon"], executor, max_tasks=2)
    second_results = second_agent.run()
    assert len(second_results) == 1
    assert second_results[0]["outcome"] == "accepted"
    assert len(calls) == 3


def test_max_concurrent_tasks_backpressure_stops_gracefully(stack):
    harness, team = stack(limits=ResourceLimits(max_concurrent_tasks=1))
    api = harness.api
    api.create_subtask(
        team["web"],
        title="Task that requests assistance",
        required_capabilities=["web"],
    )
    task_b, _ = api.create_subtask(
        team["api"],
        title="Queued API task",
        required_capabilities=["api"],
    )

    def assistance_executor(ctx, claimed):
        return ExecutorResult(
            assistance={
                "required_capability": "auth",
                "description": "Need auth specialist to inspect session",
            }
        )

    web_agent = AutonomousAgent(api, team["web"], assistance_executor)
    first = web_agent.run_once()
    assert first["outcome"] == "assistance"

    api_agent = AutonomousAgent(api, team["api"], _accepting("should not run"))
    results = api_agent.run()
    assert len(results) == 1
    assert results[0]["outcome"] == "backpressure"
    assert "max_concurrent_tasks" in results[0].get("error", "")
    assert harness.store.get_task(task_b["task_id"])["status"] == TaskStatus.READY.value

    again = api_agent.run_once()
    assert again["outcome"] == "backpressure"
