"""Commander strategic-loop tests over the shared-state coordination runtime."""

from __future__ import annotations

from typing import Any

import pytest

from coordination.commander import CommanderService
from coordination.errors import CoordinationValidationError, GovernanceViolation
from coordination.governance import GovernanceDecision, GovernanceGate
from tests.coordination_support import (
    Clock,
    make_harness,
    standard_team,
)


@pytest.fixture
def harness(tmp_path: Any):
    h = make_harness(tmp_path, clock=Clock())
    try:
        yield h
    finally:
        h.close()


def _objective(objective_id: str, title: str, **overrides: Any) -> dict[str, Any]:
    objective: dict[str, Any] = {
        "objective_id": objective_id,
        "title": title,
        "description": f"{title} against app.example.com",
        "task_type": "investigation",
        "required_capabilities": [],
        "priority": 5,
        "targets": ["app.example.com"],
        "completion_conditions": [{"type": "always"}],
        "required_deliverables": [],
        "required_evidence": 0,
        "max_retries": 2,
    }
    objective.update(overrides)
    return objective


def _missions_by_objective(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {entry["objective_id"]: entry["task"] for entry in result["objectives"]}


def _contract_output(summary: str, *, ref: str = "tool:test-tool:action-1") -> dict[str, Any]:
    return {
        "status": "completed",
        "conclusion": "no_finding",
        "summary": summary,
        "actions": [
            {
                "action_id": "action-1",
                "tool": "test-tool",
                "outcome": "completed",
                "evidence_refs": [ref],
            }
        ],
        "findings": [],
        "evidence_refs": [ref],
    }


def test_establish_mission_publishes_directive_objectives_assignments_and_is_idempotent(
    harness,
):
    team = standard_team(harness)
    commander = team["commander"]
    service = CommanderService(harness.api, commander)

    objectives = [
        _objective(
            "obj-recon",
            "Reconnaissance",
            required_capabilities=["recon", "discovery"],
            priority=9,
        ),
        _objective(
            "obj-web",
            "Web assessment",
            required_capabilities=["web"],
            priority=8,
        ),
    ]
    assignments = [
        {
            "agent_id": team["recon"].agent_id,
            "role": "recon",
            "responsibility": "Map the attack surface",
            "objective_id": "obj-recon",
            "priority": 9,
        },
        {
            "agent_id": team["web"].agent_id,
            "role": "web",
            "responsibility": "Assess the web application",
            "objective_id": "obj-web",
            "priority": 8,
        },
    ]
    result = service.establish_mission(
        directive="Assess app.example.com end to end.",
        objectives=objectives,
        assignments=assignments,
    )

    announcement = result["announcement"]
    assert announcement["announcement_type"] == "ENGAGEMENT_DIRECTIVE"
    assert announcement["priority"] == 10
    assert announcement["requires_ack"] is True
    assert "app.example.com" in announcement["content"]

    assert [entry["objective_id"] for entry in result["objectives"]] == [
        "obj-recon",
        "obj-web",
    ]
    for entry in result["objectives"]:
        task = entry["task"]
        assert task["parent_task_id"] is None
        assert task["objective_id"] == entry["objective_id"]
        assert entry["objective_id"] in task["dedupe_key"]
        assert task["status"] == "READY"
    assert len(result["assignments"]) == 2

    # Agents can see the directive, objective announcements and assignments.
    recon_announcements = harness.api.read_announcements(team["recon"])
    announcement_types = {
        item["announcement_type"] for item in recon_announcements
    }
    assert "ENGAGEMENT_DIRECTIVE" in announcement_types
    assert "OBJECTIVE_CREATED" in announcement_types
    recon_assignments = harness.api.read_assignments(team["recon"])
    assert [a["objective_id"] for a in recon_assignments] == ["obj-recon"]

    # The commander mission event is recorded.
    mission_events = harness.store.read_events(
        harness.engagement_id, event_types=["commander.mission_established"]
    )
    assert len(mission_events) == 1

    # Re-running establish_mission with the same objectives reuses root tasks.
    second = service.establish_mission(
        directive="Assess app.example.com end to end.",
        objectives=objectives,
        assignments=[],
    )
    first_tasks = _missions_by_objective(result)
    second_tasks = _missions_by_objective(second)
    assert {k: v["task_id"] for k, v in first_tasks.items()} == {
        k: v["task_id"] for k, v in second_tasks.items()
    }
    assert len(harness.store.list_tasks(harness.engagement_id)) == 2


def test_observe_reflects_authoritative_state(harness):
    team = standard_team(harness)
    commander = team["commander"]
    service = CommanderService(harness.api, commander)

    mission = service.establish_mission(
        directive="Assess app.example.com.",
        objectives=[
            _objective(
                "obj-web",
                "Web assessment",
                required_capabilities=["web"],
                priority=8,
            ),
            _objective(
                "obj-api",
                "API assessment",
                required_capabilities=["api"],
                priority=6,
            ),
        ],
        assignments=[
            {
                "agent_id": team["web"].agent_id,
                "responsibility": "Assess web",
                "objective_id": "obj-web",
            },
            {
                "agent_id": team["api"].agent_id,
                "responsibility": "Assess API",
                "objective_id": "obj-api",
            },
        ],
    )
    tasks_by_objective = _missions_by_objective(mission)
    web_task_id = tasks_by_objective["obj-web"]["task_id"]
    api_task_id = tasks_by_objective["obj-api"]["task_id"]

    # Web completes its objective task.
    claimed = harness.api.claim_subtask(team["web"], task_id=web_task_id)
    assert claimed is not None
    harness.api.publish_note(
        team["web"],
        note_type="OBSERVATION",
        title="Observed login form",
        content="Login form at /login",
        source_task_id=web_task_id,
        target="app.example.com",
    )
    submission = harness.api.submit_landed_work(
        team["web"],
        web_task_id,
        claimed["claim_token"],
        deliverable_summary="Web assessment complete",
        structured_output=_contract_output("Web assessment complete"),
    )
    assert submission["accepted"] is True

    # Add a blocked follow-up dependent on the still-open API task.
    replanned = service.replan(
        reason="break work into a dependent follow-up",
        create_tasks=[
            {
                "title": "API follow-up",
                "objective_id": "obj-api",
                "parent_task_id": api_task_id,
                "targets": ["app.example.com"],
                "completion_conditions": [{"type": "always"}],
                "dependencies": [api_task_id],
                "dedupe_key": "api-follow-up",
            }
        ],
    )
    blocked_id = replanned["created"][0]["task_id"]
    assert harness.store.get_task(blocked_id)["status"] == "BLOCKED"

    # A note after the replan shows up in recent_events without moving the cursor.
    harness.api.publish_note(
        team["web"],
        note_type="DISCOVERY",
        title="Discovered API route",
        content="Found /api/v1/users",
        knowledge_type="ENDPOINT",
        target="app.example.com",
    )
    cursor_before = harness.store.get_cursor(harness.engagement_id, "commander")
    observation = service.observe()
    assert harness.store.get_cursor(harness.engagement_id, "commander") == cursor_before
    assert service.observe()["cursor"] == cursor_before

    assert {entry["objective_id"] for entry in observation["objectives"]} == {
        "obj-web",
        "obj-api",
    }
    classifications = {
        entry["objective_id"]: entry["classification"]
        for entry in observation["objectives"]
    }
    assert classifications["obj-web"] == "accepted"
    assert classifications["obj-api"] == "in_progress"

    assert observation["task_counts"]["ACCEPTED"] >= 1
    assert observation["task_counts"]["READY"] >= 1
    assert observation["task_counts"]["BLOCKED"] >= 1
    assert any(t["task_id"] == blocked_id for t in observation["blocked_tasks"])
    assert any(
        t["task_id"] == api_task_id for t in observation["available_tasks"]
    )
    assert observation["available_tasks"] == observation["ready_tasks"]

    agent_ids = {agent["agent_id"] for agent in observation["agents"]}
    assert team["web"].agent_id in agent_ids
    assert all(agent["lifecycle"] for agent in observation["agents"])
    web_agent = next(
        agent
        for agent in observation["agents"]
        if agent["agent_id"] == team["web"].agent_id
    )
    assert web_agent["lifecycle_state"] == "RUNNING"

    assert observation["note_counts"]["OBSERVATION"] == 1
    assert observation["note_counts"]["DISCOVERY"] == 1
    assert observation["submissions"]["accepted"] == 1
    assert observation["submissions"]["rejected"] == 0
    assert observation["submissions_accepted"] == 1
    assert observation["submissions_rejected"] == 0
    assert any(
        event["event_type"] == "note.published"
        and event["payload"].get("note_type") == "DISCOVERY"
        for event in observation["recent_events"]
    )


def test_agents_continue_independent_work_without_commander(harness):
    team = standard_team(harness)
    service = CommanderService(harness.api, team["commander"])
    mission = service.establish_mission(
        directive="Find issues on app.example.com.",
        objectives=[
            _objective(
                "obj-web",
                "Web assessment",
                required_capabilities=["web"],
                priority=8,
            )
        ],
        assignments=[
            {
                "agent_id": team["web"].agent_id,
                "responsibility": "Assess the web app",
                "objective_id": "obj-web",
            }
        ],
    )
    task_id = mission["objectives"][0]["task"]["task_id"]

    # From here on the commander is never invoked again.
    available = harness.api.find_available_subtasks(team["web"])
    assert any(task["task_id"] == task_id for task in available)

    claimed = harness.api.claim_subtask(team["web"], task_id=task_id)
    assert claimed is not None
    harness.api.publish_note(
        team["web"],
        note_type="OBSERVATION",
        title="Reviewed login flow",
        content="No issues on the login flow",
        source_task_id=task_id,
    )
    submitted = harness.api.submit_landed_work(
        team["web"],
        task_id,
        claimed["claim_token"],
        deliverable_summary="Web assessment complete",
        structured_output=_contract_output("Web assessment complete"),
    )
    assert submitted["accepted"] is True
    assert harness.store.get_task(task_id)["status"] == "ACCEPTED"


def test_heartbeats_and_bare_progress_are_not_meaningful_and_never_replan(harness):
    team = standard_team(harness)
    service = CommanderService(harness.api, team["commander"])
    mission = service.establish_mission(
        directive="Recon app.example.com.",
        objectives=[
            _objective(
                "obj-recon",
                "Reconnaissance",
                required_capabilities=["recon"],
            )
        ],
        assignments=[
            {
                "agent_id": team["recon"].agent_id,
                "responsibility": "Recon",
                "objective_id": "obj-recon",
            }
        ],
    )
    task_id = mission["objectives"][0]["task"]["task_id"]

    initial = service.evaluate_events(advance=True)
    assert initial["meaningful"] is True
    assert initial["signals"]["new_tasks"] == 1

    harness.advance(120)  # well inside the 600s stagnation window
    claimed = harness.api.claim_subtask(
        team["recon"], task_id=task_id, now=harness.clock.now
    )
    assert claimed is not None
    for index in range(6):
        harness.advance(10)
        for ctx in team.values():
            harness.api.publish_agent_heartbeat(
                ctx, current_task_id=task_id, now=harness.clock.now
            )
        harness.api.update_task_progress(
            team["recon"],
            task_id,
            claimed["claim_token"],
            progress={"step": index},
            note=f"still working {index}",
            now=harness.clock.now,
        )
        harness.store.record_agent_progress(
            harness.engagement_id,
            team["recon"].agent_id,
            note=f"bare progress {index}",
            evidence=False,
            now=harness.clock.now,
        )

    cursor_before = harness.store.get_cursor(harness.engagement_id, "commander")
    evaluation = service.evaluate_events(advance=False)
    assert harness.store.get_cursor(harness.engagement_id, "commander") == cursor_before
    assert evaluation["events"]
    assert evaluation["meaningful"] is False
    assert evaluation["signals"] == {
        "new_notes": 0,
        "accepted_tasks": 0,
        "new_tasks": 0,
        "new_findings_or_assets": 0,
    }
    assert evaluation["stagnant"] is False

    tick = service.tick()
    assert tick["triggers"] == []
    assert tick["replanned"] is False
    assert tick["result"] is None
    announcement_types = {
        item["announcement_type"]
        for item in harness.api.read_announcements(team["commander"])
    }
    assert "INVESTIGATION_REPLANNED" not in announcement_types


def test_new_note_and_accepted_task_are_meaningful_progress(harness):
    team = standard_team(harness)
    service = CommanderService(harness.api, team["commander"])
    mission = service.establish_mission(
        directive="Assess app.example.com.",
        objectives=[
            _objective(
                "obj-web",
                "Web assessment",
                required_capabilities=["web"],
            ),
            _objective(
                "obj-api",
                "API assessment",
                required_capabilities=["api"],
            ),
        ],
        assignments=[
            {
                "agent_id": team["web"].agent_id,
                "responsibility": "Assess web",
                "objective_id": "obj-web",
            },
            {
                "agent_id": team["api"].agent_id,
                "responsibility": "Assess API",
                "objective_id": "obj-api",
            },
        ],
    )
    tasks = _missions_by_objective(mission)
    service.evaluate_events(advance=True)

    harness.api.publish_note(
        team["web"],
        note_type="OBSERVATION",
        title="Login page found",
        content="Login page at /login",
        knowledge_type="ENDPOINT",
        target="app.example.com",
    )
    note_eval = service.evaluate_events(advance=True)
    assert note_eval["meaningful"] is True
    assert note_eval["signals"]["new_notes"] == 1
    assert note_eval["signals"]["new_findings_or_assets"] >= 1
    assert note_eval["stagnant"] is False

    task_id = tasks["obj-web"]["task_id"]
    claimed = harness.api.claim_subtask(team["web"], task_id=task_id)
    assert claimed is not None
    submitted = harness.api.submit_landed_work(
        team["web"],
        task_id,
        claimed["claim_token"],
        deliverable_summary="Web assessment complete",
        structured_output=_contract_output("Web assessment complete"),
    )
    assert submitted["accepted"] is True
    accepted_eval = service.evaluate_events(advance=True)
    assert accepted_eval["meaningful"] is True
    assert accepted_eval["signals"]["accepted_tasks"] == 1
    assert accepted_eval["stagnant"] is False


def test_stagnation_after_window_triggers_tick_replan_and_announcement(harness):
    team = standard_team(harness)
    service = CommanderService(
        harness.api,
        team["commander"],
        stagnation_window_seconds=600.0,
    )
    service.establish_mission(
        directive="Assess app.example.com.",
        objectives=[
            _objective(
                "obj-web",
                "Web assessment",
                required_capabilities=["web"],
            )
        ],
        assignments=[
            {
                "agent_id": team["web"].agent_id,
                "responsibility": "Assess web",
                "objective_id": "obj-web",
            }
        ],
    )
    service.evaluate_events(advance=True)

    # A heartbeat after the window must not count as progress.
    harness.advance(601)
    harness.api.publish_agent_heartbeat(team["web"], now=harness.clock.now)

    tick = service.tick()
    assert "stagnation" in tick["triggers"]
    assert tick["replanned"] is True
    result = tick["result"]
    assert result is not None
    assert result["announcement"]["announcement_type"] == "INVESTIGATION_REPLANNED"
    assert "stagnation" in result["reason"]

    announcements = harness.api.read_announcements(team["web"])
    assert any(
        item["announcement_type"] == "INVESTIGATION_REPLANNED"
        for item in announcements
    )
    replanned_events = harness.store.read_events(
        harness.engagement_id, event_types=["commander.replanned"]
    )
    assert len(replanned_events) == 1

    status = service.investigation_status()
    assert status["objectives_total"] == 1
    assert status["objectives_accepted"] == 0
    assert status["open_tasks"] >= 1
    assert status["ready_tasks"] >= 1
    assert status["complete"] is False

    # The replan itself is meaningful progress: an immediate second tick is quiet.
    quiet_tick = service.tick()
    assert quiet_tick["triggers"] == []
    assert quiet_tick["replanned"] is False


def test_replan_reprioritizes_preserves_evidence_and_cancels_safely(harness):
    team = standard_team(harness)
    service = CommanderService(harness.api, team["commander"])
    mission = service.establish_mission(
        directive="Assess app.example.com.",
        objectives=[
            _objective(
                "obj-evidence",
                "Evidence objective",
                required_capabilities=["web"],
                priority=9,
            ),
            _objective(
                "obj-ops",
                "Operations objective",
                required_capabilities=["web"],
                priority=5,
            ),
        ],
        assignments=[
            {
                "agent_id": team["web"].agent_id,
                "responsibility": "Assess web",
                "objective_id": "obj-evidence",
            }
        ],
    )
    tasks_by_objective = _missions_by_objective(mission)
    evidence_task_id = tasks_by_objective["obj-evidence"]["task_id"]

    finding_id = harness.add_finding(
        endpoint="https://app.example.com/api/users"
    )
    claimed = harness.api.claim_subtask(team["web"], task_id=evidence_task_id)
    assert claimed is not None
    note = harness.api.publish_note(
        team["web"],
        note_type="OBSERVATION",
        title="API users endpoint observed",
        content="Observed /api/users behavior",
        knowledge_type="ENDPOINT",
        source_task_id=evidence_task_id,
        evidence_refs=[finding_id],
        target="app.example.com",
    )
    note_id = note["note_id"]
    submitted = harness.api.submit_landed_work(
        team["web"],
        evidence_task_id,
        claimed["claim_token"],
        deliverable_summary="Proof captured",
        structured_output=_contract_output("Proof captured", ref=finding_id),
        evidence_refs=[finding_id],
    )
    assert submitted["accepted"] is True
    submission_id = submitted["submission"]["submission_id"]

    created = service.replan(
        reason="break down the operations objective",
        create_tasks=[
            {
                "title": "Obsolete branch",
                "objective_id": "obj-ops",
                "targets": ["app.example.com"],
                "completion_conditions": [{"type": "always"}],
                "priority": 10,
                "dedupe_key": "obsolete-branch",
            }
        ],
    )
    obsolete_id = created["created"][0]["task_id"]
    assert created["created"][0]["status"] == "READY"

    dependents = service.replan(
        reason="add dependent and priority branches",
        create_tasks=[
            {
                "title": "Dependent branch",
                "objective_id": "obj-ops",
                "targets": ["app.example.com"],
                "completion_conditions": [{"type": "always"}],
                "priority": 10,
                "dependencies": [obsolete_id],
                "dedupe_key": "dependent-branch",
            },
            {
                "title": "Priority branch",
                "objective_id": "obj-ops",
                "targets": ["app.example.com"],
                "completion_conditions": [{"type": "always"}],
                "priority": 4,
                "dedupe_key": "priority-branch",
            },
        ],
    )
    by_title = {task["title"]: task for task in dependents["created"]}
    dependent_id = by_title["Dependent branch"]["task_id"]
    priority_id = by_title["Priority branch"]["task_id"]
    assert harness.store.get_task(dependent_id)["status"] == "BLOCKED"

    replanned = service.replan(
        reason="prune obsolete branch and focus priority branch",
        reprioritize={priority_id: 42},
        cancel_tasks={obsolete_id: "obsolete branch"},
        summary="preserve evidence while cancelling obsolete work",
    )
    assert replanned["reprioritized"][priority_id]["priority"] == 42
    assert harness.store.get_task(priority_id)["priority"] == 42

    assert len(replanned["cancelled"]) == 1
    cancelled_task = harness.store.get_task(obsolete_id)
    assert cancelled_task["status"] == "CANCELLED"
    assert cancelled_task["cancellation_reason"] == "obsolete branch"

    # The dependent task is explicitly marked FAILED by dependency propagation.
    dependent = harness.store.get_task(dependent_id)
    assert dependent["status"] == "FAILED"
    assert "dependency_failed" in (dependent.get("failure_reason") or "")

    # Evidence (note + landed submission) is never deleted by replanning.
    stored_note = harness.store.get_note(note_id, engagement_id=harness.engagement_id)
    assert stored_note is not None
    assert stored_note["content"] == "Observed /api/users behavior"
    assert finding_id in stored_note["evidence_refs"]
    stored_submission = harness.store.get_submission(
        submission_id, engagement_id=harness.engagement_id
    )
    assert stored_submission is not None
    assert stored_submission["acceptance_status"] == "ACCEPTED"
    assert finding_id in stored_submission["evidence_refs"]

    # Cancelling an accepted task is refused explicitly.
    with pytest.raises(CoordinationValidationError):
        service.replan(
            reason="illegal cancellation",
            cancel_tasks={evidence_task_id: "must fail"},
        )
    assert harness.store.get_task(evidence_task_id)["status"] == "ACCEPTED"
    assert (
        harness.store.get_note(note_id, engagement_id=harness.engagement_id)
        is not None
    )
    assert (
        harness.store.get_submission(
            submission_id, engagement_id=harness.engagement_id
        )
        is not None
    )


def test_commander_cannot_create_out_of_scope_tasks(harness):
    team = standard_team(harness)
    service = CommanderService(harness.api, team["commander"])
    service.establish_mission(
        directive="Stay within app.example.com.",
        objectives=[_objective("obj-web", "Web assessment")],
        assignments=[],
    )
    before = len(harness.store.list_tasks(harness.engagement_id))

    with pytest.raises(GovernanceViolation):
        service.replan(
            reason="expand to an out-of-scope host",
            create_tasks=[
                {
                    "title": "Out of scope task",
                    "objective_id": "obj-web",
                    "targets": ["https://evil.example.org"],
                    "completion_conditions": [{"type": "always"}],
                }
            ],
        )
    with pytest.raises(GovernanceViolation):
        harness.api.create_subtask(
            team["commander"],
            title="Direct out of scope task",
            objective_id="obj-web",
            targets=["https://evil.example.org"],
        )
    assert len(harness.store.list_tasks(harness.engagement_id)) == before


class _DenyPolicyGate(GovernanceGate):
    def check_policy(self, engagement_id: str, *, tool: str | None = None):
        return GovernanceDecision(False, "execution denied by test policy", "policy.denied")


def test_commander_claim_is_refused_by_denying_governance_gate(tmp_path):
    harness = make_harness(tmp_path, governance=_DenyPolicyGate())
    try:
        team = standard_team(harness)
        service = CommanderService(harness.api, team["commander"])
        mission = service.establish_mission(
            directive="Assess app.example.com.",
            objectives=[_objective("obj-web", "Web assessment")],
            assignments=[],
        )
        task_id = mission["objectives"][0]["task"]["task_id"]

        with pytest.raises(GovernanceViolation):
            harness.api.claim_subtask(
                team["commander"], task_id=task_id
            )
        task = harness.store.get_task(task_id)
        assert task["status"] == "READY"
        assert task.get("owner_agent_id") is None
    finally:
        harness.close()


def test_commander_recovery_restores_cursor_observation_and_pending_events(harness):
    team = standard_team(harness)
    service = CommanderService(harness.api, team["commander"])
    service.establish_mission(
        directive="Assess app.example.com.",
        objectives=[
            _objective(
                "obj-web",
                "Web assessment",
                required_capabilities=["web"],
            )
        ],
        assignments=[
            {
                "agent_id": team["web"].agent_id,
                "responsibility": "Assess web",
                "objective_id": "obj-web",
            }
        ],
    )
    harness.api.publish_note(
        team["web"],
        note_type="OBSERVATION",
        title="Initial observation",
        content="Initial page fingerprint",
        target="app.example.com",
    )
    cursor_before = harness.store.get_cursor(harness.engagement_id, "commander")
    assert cursor_before == 0

    restarted = CommanderService(harness.api, team["commander"])
    recovered = restarted.recover()

    assert recovered["cursor"] == cursor_before
    assert harness.store.get_cursor(harness.engagement_id, "commander") == cursor_before
    observation = recovered["observation"]
    assert len(observation["objectives"]) == 1
    assert observation["objectives"][0]["objective_id"] == "obj-web"
    assert observation["task_counts"]["READY"] == 1
    assert observation["note_counts"]["OBSERVATION"] == 1
    assert recovered["pending_events"] > 0

    # Recovering did not consume the pending events; a normal evaluation does.
    evaluation = restarted.evaluate_events(advance=True)
    assert len(evaluation["events"]) == recovered["pending_events"]
    assert evaluation["meaningful"] is True
    cursor_after = harness.store.get_cursor(harness.engagement_id, "commander")
    assert cursor_after > cursor_before

    restarted_again = CommanderService(harness.api, team["commander"])
    recovered_again = restarted_again.recover()
    assert recovered_again["cursor"] == cursor_after
    assert recovered_again["pending_events"] == 0

    # New events after recovery remain visible to the next recovered instance.
    harness.api.publish_note(
        team["web"],
        note_type="DISCOVERY",
        title="Post-recovery discovery",
        content="New endpoint found",
        knowledge_type="ENDPOINT",
        target="app.example.com",
    )
    restarted_third = CommanderService(harness.api, team["commander"])
    recovered_third = restarted_third.recover()
    assert recovered_third["cursor"] == cursor_after
    assert recovered_third["pending_events"] >= 1
    next_eval = restarted_third.evaluate_events(advance=True)
    assert any(
        event["event_type"] == "note.published" for event in next_eval["events"]
    )
    assert next_eval["meaningful"] is True


def test_repeated_establish_mission_deduplicates_announcements_and_assignments(harness):
    team = standard_team(harness)
    service = CommanderService(harness.api, team["commander"])
    objectives = [
        _objective("obj-recon", "Recon", required_capabilities=["recon"], priority=9)
    ]
    assignments = [
        {
            "agent_id": team["recon"].agent_id,
            "role": "recon",
            "responsibility": "Map the attack surface",
            "objective_id": "obj-recon",
            "priority": 9,
        }
    ]
    first = service.establish_mission(
        directive="Assess app.example.com end to end.",
        objectives=objectives,
        assignments=assignments,
    )
    announcements_before = harness.store.list_announcements(
        harness.engagement_id, active_only=False, include_superseded=True
    )
    assignments_before = harness.store.list_assignments(
        harness.engagement_id, active_only=False
    )
    assignments_without_role = [
        {key: value for key, value in item.items() if key != "role"}
        for item in assignments
    ]
    second = service.establish_mission(
        directive="Assess app.example.com end to end.",
        objectives=objectives,
        assignments=assignments_without_role,
    )
    announcements_after = harness.store.list_announcements(
        harness.engagement_id, active_only=False, include_superseded=True
    )
    assignments_after = harness.store.list_assignments(
        harness.engagement_id, active_only=False
    )
    assert second["announcement"]["announcement_id"] == first["announcement"]["announcement_id"]
    assert len(announcements_after) == len(announcements_before)
    assert len(assignments_after) == len(assignments_before)
    assert second["assignments"][0]["assignment_id"] == first["assignments"][0]["assignment_id"]
    assert len(harness.store.list_tasks(harness.engagement_id)) == 1


def test_observe_and_recover_never_expose_claim_tokens(harness):
    import json

    team = standard_team(harness)
    service = CommanderService(harness.api, team["commander"])
    service.establish_mission(
        directive="Assess app.example.com.",
        objectives=[_objective("obj-recon", "Recon", required_capabilities=["recon"])],
        assignments=[
            {
                "agent_id": team["recon"].agent_id,
                "role": "recon",
                "responsibility": "Map the surface",
                "objective_id": "obj-recon",
            }
        ],
    )
    task = harness.store.list_tasks(harness.engagement_id)[0]
    claim = harness.api.claim_subtask(
        team["recon"], task_id=task["task_id"], lease_seconds=120
    )
    assert claim is not None
    token = claim["claim_token"]
    observed = service.observe()
    assert token not in json.dumps(observed, default=str)
    recovered = service.recover()
    assert token not in json.dumps(recovered, default=str)
    # The owner still holds a valid claim after observation/recovery.
    progress = harness.api.update_task_progress(
        team["recon"], task["task_id"], token, note="still working"
    )
    assert progress["status"] == "RUNNING"
