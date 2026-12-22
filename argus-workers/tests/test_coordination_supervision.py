"""Tests for agent supervision: liveness, stagnation, failure and lease recovery."""

from __future__ import annotations

from coordination.models import AgentLifecycle, TaskStatus
from coordination.supervision import (
    AgentSupervisor,
    SupervisionPolicy,
    build_supervisor,
)
from tests.coordination_support import (
    assign_standard_team,
    make_harness,
    standard_team,
)


def _setup(tmp_path):
    harness = make_harness(tmp_path)
    team = standard_team(harness)
    assign_standard_team(harness, team)
    return harness, team


def _heartbeat_others(harness, supervisor, team, *, exclude=()):
    for ctx in team.values():
        if ctx.is_commander or ctx.agent_id in exclude:
            continue
        supervisor.heartbeat(harness.engagement_id, ctx.agent_id)


def _create_task(harness, team, *, title="Investigation task", required_capabilities=None, **kwargs):
    task, _ = harness.api.create_subtask(
        team["commander"],
        title=title,
        required_capabilities=required_capabilities,
        **kwargs,
    )
    return task


def test_heartbeat_alone_does_not_reset_stagnation(tmp_path):
    harness, team = _setup(tmp_path)
    try:
        task = _create_task(harness, team, required_capabilities=["web"])
        claimed = harness.api.claim_subtask(team["web"], task_id=task["task_id"])
        assert claimed is not None
        progress_at = harness.store.get_agent(
            harness.engagement_id, "web-agent"
        )["last_progress_at"]

        supervisor = build_supervisor(harness.store)
        for _ in range(3):
            harness.advance(20)
            supervisor.heartbeat(harness.engagement_id, "web-agent")

        # Exactly at the grace boundary the agent is not yet stagnant.
        at_grace = supervisor.evaluate(harness.engagement_id)
        assert "web-agent" not in at_grace.stagnant_agents

        harness.advance(1)
        beat = supervisor.heartbeat(harness.engagement_id, "web-agent")
        assert beat["heartbeat_sequence"] >= 1
        assert beat["last_progress_at"] == progress_at

        report = supervisor.evaluate(harness.engagement_id)
        assert "web-agent" in report.stagnant_agents
        agent = harness.store.get_agent(harness.engagement_id, "web-agent")
        assert agent["lifecycle_state"] == AgentLifecycle.STAGNANT.value
        assert agent["last_progress_at"] == progress_at

        # First observation advertises stagnation but leaves the task leased.
        task_now = harness.store.get_task(task["task_id"], engagement_id=harness.engagement_id)
        assert task_now["status"] == TaskStatus.RUNNING.value
        assert task_now["owner_agent_id"] == "web-agent"
        assert task_now["claim_token"] == claimed["claim_token"]
    finally:
        harness.close()


def test_grace_period_respected(tmp_path):
    harness, team = _setup(tmp_path)
    try:
        task = _create_task(harness, team, required_capabilities=["web"])
        assert harness.api.claim_subtask(team["web"], task_id=task["task_id"]) is not None

        supervisor = AgentSupervisor(
            harness.store,
            policy=SupervisionPolicy(stagnation_grace_seconds=60.0),
        )
        harness.advance(60)
        before = supervisor.evaluate(harness.engagement_id)
        assert before.stagnant_agents == []
        agent = harness.store.get_agent(harness.engagement_id, "web-agent")
        assert agent["lifecycle_state"] == AgentLifecycle.RUNNING.value

        harness.advance(1)
        after = supervisor.evaluate(harness.engagement_id)
        assert after.stagnant_agents == ["web-agent"]
        agent = harness.store.get_agent(harness.engagement_id, "web-agent")
        assert agent["lifecycle_state"] == AgentLifecycle.STAGNANT.value
    finally:
        harness.close()


def test_only_affected_worker_interrupted(tmp_path):
    harness, team = _setup(tmp_path)
    try:
        web_task = _create_task(harness, team, title="Web task", required_capabilities=["web"])
        api_task = _create_task(harness, team, title="API task", required_capabilities=["api"])
        web_claim = harness.api.claim_subtask(team["web"], task_id=web_task["task_id"])
        api_claim = harness.api.claim_subtask(team["api"], task_id=api_task["task_id"])
        assert web_claim is not None and api_claim is not None

        interrupts: list[tuple[str, str]] = []

        def interrupt(agent_id: str, reason: str) -> bool:
            interrupts.append((agent_id, reason))
            return True

        supervisor = build_supervisor(harness.store, interrupt_agent=interrupt)

        harness.advance(30)
        harness.api.update_task_progress(
            team["api"],
            api_task["task_id"],
            api_claim["claim_token"],
            progress={"step": 1, "note": "real progress"},
            note="still working",
        )
        _heartbeat_others(harness, supervisor, team)

        harness.advance(31)  # web progress age 61, api progress age 31
        first = supervisor.evaluate(harness.engagement_id)
        assert first.stagnant_agents == ["web-agent"]
        assert first.interrupted == []
        assert interrupts == []
        assert first.pending_interruptions == []

        second = supervisor.evaluate(harness.engagement_id)
        assert interrupts == [("web-agent", "stagnation")]
        assert second.interrupted == ["web-agent"]
        assert second.terminated == ["web-agent"]

        # The unaffected worker keeps its lifecycle, claim and progress.
        api_agent = harness.store.get_agent(harness.engagement_id, "api-agent")
        assert api_agent["lifecycle_state"] == AgentLifecycle.RUNNING.value
        api_task_now = harness.store.get_task(
            api_task["task_id"], engagement_id=harness.engagement_id
        )
        assert api_task_now["status"] == TaskStatus.RUNNING.value
        assert api_task_now["owner_agent_id"] == "api-agent"
        assert api_task_now["claim_token"] == api_claim["claim_token"]
        assert api_task_now["progress"] == {"step": 1, "note": "real progress"}

        # The stagnant worker's task is recovered for a replacement.
        web_agent = harness.store.get_agent(harness.engagement_id, "web-agent")
        assert web_agent["lifecycle_state"] == AgentLifecycle.TERMINATED.value
        web_task_now = harness.store.get_task(
            web_task["task_id"], engagement_id=harness.engagement_id
        )
        assert web_task_now["status"] == TaskStatus.READY.value
        assert web_task_now["owner_agent_id"] is None
    finally:
        harness.close()


def test_staleness_detection_after_heartbeat_stops(tmp_path):
    harness, team = _setup(tmp_path)
    try:
        task = _create_task(harness, team, required_capabilities=["web"])
        assert harness.api.claim_subtask(team["web"], task_id=task["task_id"]) is not None

        supervisor = build_supervisor(
            harness.store,
            policy=SupervisionPolicy(
                stagnation_grace_seconds=60.0,
                failure_timeout_seconds=120.0,
            ),
        )
        harness.advance(20)
        supervisor.heartbeat(harness.engagement_id, "web-agent")

        harness.advance(121)  # web heartbeat age 121 > 120
        _heartbeat_others(harness, supervisor, team, exclude={"web-agent"})
        report = supervisor.evaluate(harness.engagement_id)

        assert "web-agent" in report.failed_agents
        agent = harness.store.get_agent(harness.engagement_id, "web-agent")
        assert agent["lifecycle_state"] == AgentLifecycle.FAILED.value
        assert agent["failure_count"] == 1

        recovered = harness.store.get_task(
            task["task_id"], engagement_id=harness.engagement_id
        )
        assert recovered["status"] == TaskStatus.READY.value
        assert recovered["owner_agent_id"] is None
        assert any(
            entry["task_id"] == task["task_id"] for entry in report.recovered_tasks
        )
    finally:
        harness.close()


def test_failure_recovery_returns_task_to_ready_and_another_agent_claims(tmp_path):
    harness, team = _setup(tmp_path)
    try:
        task = _create_task(harness, team, title="Shared work")
        claimed = harness.api.claim_subtask(team["web"], task_id=task["task_id"])
        assert claimed is not None

        supervisor = build_supervisor(harness.store)
        harness.advance(121)
        _heartbeat_others(harness, supervisor, team, exclude={"web-agent"})
        report = supervisor.evaluate(harness.engagement_id)

        assert report.failed_agents == ["web-agent"]
        recovered = harness.store.get_task(
            task["task_id"], engagement_id=harness.engagement_id
        )
        assert recovered["status"] == TaskStatus.READY.value
        assert recovered["owner_agent_id"] is None
        assert recovered["claim_token"] is None

        replacement = harness.api.claim_subtask(team["api"], task_id=task["task_id"])
        assert replacement is not None
        assert replacement["owner_agent_id"] == "api-agent"
        assert replacement["status"] == TaskStatus.RUNNING.value
        assert replacement["attempt_count"] == 2
        assert replacement["fencing_version"] > claimed["fencing_version"]
    finally:
        harness.close()


def test_lease_expiry_recovery_independent_of_liveness(tmp_path):
    harness, team = _setup(tmp_path)
    try:
        task = _create_task(harness, team, required_capabilities=["web"])
        claimed = harness.api.claim_subtask(
            team["web"], task_id=task["task_id"], lease_seconds=30
        )
        assert claimed is not None

        supervisor = build_supervisor(
            harness.store,
            policy=SupervisionPolicy(stagnation_grace_seconds=10.0),
        )
        harness.advance(20)
        # Every agent is still live when the task lease expires.
        for ctx in team.values():
            if not ctx.is_commander:
                supervisor.heartbeat(harness.engagement_id, ctx.agent_id)

        harness.advance(11)  # lease expired at +30, heartbeats are only 11s old
        report = supervisor.evaluate(harness.engagement_id)

        assert report.stagnant_agents == []
        assert report.failed_agents == []
        assert [t["task_id"] for t in report.lease_recovered] == [task["task_id"]]
        assert any(t["task_id"] == task["task_id"] for t in report.recovered_tasks)

        recovered = harness.store.get_task(
            task["task_id"], engagement_id=harness.engagement_id
        )
        assert recovered["status"] == TaskStatus.READY.value
        assert recovered["owner_agent_id"] is None
        web_agent = harness.store.get_agent(harness.engagement_id, "web-agent")
        assert web_agent["lifecycle_state"] == AgentLifecycle.RUNNING.value
    finally:
        harness.close()


def test_supervisor_restart_continues_state(tmp_path):
    harness, team = _setup(tmp_path)
    try:
        task = _create_task(harness, team, required_capabilities=["web"])
        assert harness.api.claim_subtask(team["web"], task_id=task["task_id"]) is not None

        policy = SupervisionPolicy(stagnation_grace_seconds=60.0)
        first_supervisor = build_supervisor(harness.store, policy=policy)
        harness.advance(61)
        first = first_supervisor.evaluate(harness.engagement_id)
        assert first.stagnant_agents == ["web-agent"]
        assert first.terminated == []

        # A new supervisor instance on the same store continues from persisted state.
        calls: list[tuple[str, str]] = []

        def interrupt(agent_id: str, reason: str) -> bool:
            calls.append((agent_id, reason))
            return True

        restarted = build_supervisor(
            harness.store, policy=policy, interrupt_agent=interrupt
        )
        second = restarted.evaluate(harness.engagement_id)
        assert calls == [("web-agent", "stagnation")]
        assert second.interrupted == ["web-agent"]
        assert second.terminated == ["web-agent"]
        payload = second.to_dict()
        assert payload["terminated"] == ["web-agent"]
        assert payload["pending_interruptions"] == []

        agent = harness.store.get_agent(harness.engagement_id, "web-agent")
        assert agent["lifecycle_state"] == AgentLifecycle.TERMINATED.value
        assert agent["cancellation_state"] == "terminated"
        assert agent["retry_count"] == 1
        recovered = harness.store.get_task(
            task["task_id"], engagement_id=harness.engagement_id
        )
        assert recovered["status"] == TaskStatus.READY.value
    finally:
        harness.close()


def test_heartbeat_sequence_increments(tmp_path):
    harness, team = _setup(tmp_path)
    try:
        supervisor = build_supervisor(harness.store)
        progress_before = harness.store.get_agent(
            harness.engagement_id, "web-agent"
        )["last_progress_at"]

        harness.advance(5)
        first = supervisor.heartbeat(harness.engagement_id, "web-agent")
        assert first["heartbeat_sequence"] == 1

        harness.advance(10)
        second = supervisor.heartbeat(harness.engagement_id, "web-agent")
        assert second["heartbeat_sequence"] == 2
        assert second["last_heartbeat_at"] == harness.clock.now
        assert second["last_progress_at"] == progress_before

        stored = harness.store.get_agent(harness.engagement_id, "web-agent")
        assert stored["heartbeat_sequence"] == 2
    finally:
        harness.close()


def test_failure_count_increments(tmp_path):
    harness, team = _setup(tmp_path)
    try:
        task = _create_task(harness, team, title="Retryable work")
        assert harness.api.claim_subtask(team["web"], task_id=task["task_id"]) is not None

        supervisor = build_supervisor(
            harness.store,
            policy=SupervisionPolicy(
                stagnation_grace_seconds=60.0,
                failure_timeout_seconds=120.0,
            ),
        )
        harness.advance(121)
        _heartbeat_others(harness, supervisor, team, exclude={"web-agent"})
        first = supervisor.evaluate(harness.engagement_id)
        assert first.failed_agents == ["web-agent"]
        assert harness.store.get_agent(
            harness.engagement_id, "web-agent"
        )["failure_count"] == 1

        # Bring the same agent back to active service, heartbeat it, and let it
        # fail a second time.
        supervisor.heartbeat(harness.engagement_id, "web-agent")
        harness.store.set_agent_lifecycle(
            harness.engagement_id, "web-agent", AgentLifecycle.RECOVERING.value,
            reason="test_reset", now=harness.clock.now,
        )
        harness.store.set_agent_lifecycle(
            harness.engagement_id, "web-agent", AgentLifecycle.RUNNING.value,
            reason="test_reset", now=harness.clock.now,
        )
        reclaimed = harness.api.claim_subtask(team["web"], task_id=task["task_id"])
        assert reclaimed is not None

        harness.advance(121)
        _heartbeat_others(harness, supervisor, team, exclude={"web-agent"})
        second = supervisor.evaluate(harness.engagement_id)
        assert second.failed_agents == ["web-agent"]
        assert harness.store.get_agent(
            harness.engagement_id, "web-agent"
        )["failure_count"] == 2
    finally:
        harness.close()


def test_idle_agent_without_task_is_not_failed_by_heartbeat_timeout(tmp_path):
    harness, team = _setup(tmp_path)
    try:
        supervisor = build_supervisor(
            harness.store,
            policy=SupervisionPolicy(
                stagnation_grace_seconds=60.0,
                failure_timeout_seconds=120.0,
            ),
        )
        harness.advance(500)
        _heartbeat_others(harness, supervisor, team, exclude=set(team))
        report = supervisor.evaluate(harness.engagement_id)
        assert report.failed_agents == []
        for name in ("recon", "web", "api", "infra"):
            agent = harness.store.get_agent(harness.engagement_id, team[name].agent_id)
            assert agent["lifecycle_state"] != AgentLifecycle.FAILED.value
        # The idle agent can still claim work later without manual intervention.
        task = _create_task(harness, team, required_capabilities=["web"])
        claimed = harness.api.claim_subtask(team["web"], task_id=task["task_id"])
        assert claimed is not None
    finally:
        harness.close()
