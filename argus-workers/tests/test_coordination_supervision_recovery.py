"""Recovery contracts for supervision: no overlap, fencing and retries."""

from __future__ import annotations

import pytest

from coordination.errors import (
    ClaimLostError,
    CoordinationError,
    LeaseExpiredError,
)
from coordination.models import AgentLifecycle, TaskStatus
from coordination.supervision import (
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


def test_replace_cannot_overlap_until_interrupt_confirmed(tmp_path):
    harness, team = _setup(tmp_path)
    try:
        task = _create_task(harness, team, title="Web exploit")
        task_id = task["task_id"]
        claimed = harness.api.claim_subtask(team["web"], task_id=task_id)
        assert claimed is not None
        old_token = claimed["claim_token"]
        old_fencing = claimed["fencing_version"]

        # Interrupt cannot be confirmed: task must stay leased, no overlap.
        pending_supervisor = build_supervisor(
            harness.store, interrupt_agent=lambda agent_id, reason: False
        )
        harness.advance(61)
        first = pending_supervisor.evaluate(harness.engagement_id)
        assert first.stagnant_agents == ["web-agent"]

        pending = pending_supervisor.evaluate(harness.engagement_id)
        assert pending.pending_interruptions == ["web-agent"]
        assert pending.interrupted == []
        assert pending.terminated == []
        assert pending.recovered_tasks == []

        leased = harness.store.get_task(task_id, engagement_id=harness.engagement_id)
        assert leased["status"] == TaskStatus.RUNNING.value
        assert leased["owner_agent_id"] == "web-agent"
        assert leased["claim_token"] == old_token
        web_agent = harness.store.get_agent(harness.engagement_id, "web-agent")
        assert web_agent["lifecycle_state"] == AgentLifecycle.STAGNANT.value
        assert web_agent["cancellation_state"] == ""

        # Another agent cannot claim while the old claim is still leased.
        assert harness.api.claim_subtask(team["api"], task_id=task_id) is None

        # A second supervisor confirms termination and finalises recovery.
        calls: list[tuple[str, str]] = []

        def confirm(agent_id: str, reason: str) -> bool:
            calls.append((agent_id, reason))
            return True

        confirming_supervisor = build_supervisor(
            harness.store, interrupt_agent=confirm
        )
        finalised = confirming_supervisor.evaluate(harness.engagement_id)
        assert calls == [("web-agent", "stagnation")]
        assert finalised.interrupted == ["web-agent"]
        assert finalised.terminated == ["web-agent"]
        assert finalised.pending_interruptions == []
        assert any(entry["task_id"] == task_id for entry in finalised.recovered_tasks)

        web_agent = harness.store.get_agent(harness.engagement_id, "web-agent")
        assert web_agent["lifecycle_state"] == AgentLifecycle.TERMINATED.value
        assert web_agent["cancellation_state"] == "terminated"

        recovered = harness.store.get_task(task_id, engagement_id=harness.engagement_id)
        assert recovered["status"] == TaskStatus.READY.value
        assert recovered["owner_agent_id"] is None
        assert recovered["claim_token"] is None

        replacement = harness.api.claim_subtask(team["api"], task_id=task_id)
        assert replacement is not None
        assert replacement["owner_agent_id"] == "api-agent"
        assert replacement["attempt_count"] == 2
        assert replacement["fencing_version"] > old_fencing

        # The old token is fenced out of every mutating operation.
        now = harness.clock.now
        with pytest.raises((ClaimLostError, LeaseExpiredError)):
            harness.store.renew_lease(
                org_id=harness.org_id,
                engagement_id=harness.engagement_id,
                task_id=task_id,
                agent_id="web-agent",
                claim_token=old_token,
                now=now,
            )
        with pytest.raises((ClaimLostError, LeaseExpiredError)):
            harness.store.progress_task(
                org_id=harness.org_id,
                engagement_id=harness.engagement_id,
                task_id=task_id,
                agent_id="web-agent",
                claim_token=old_token,
                note="stale progress",
                now=now,
            )
        with pytest.raises((ClaimLostError, LeaseExpiredError)):
            harness.store.submit_landed(
                org_id=harness.org_id,
                engagement_id=harness.engagement_id,
                task_id=task_id,
                agent_id="web-agent",
                claim_token=old_token,
                deliverable_summary="stale submission",
                now=now,
            )

        # Through the typed API, the terminated worker is refused outright.
        with pytest.raises(CoordinationError):
            harness.api.renew_task_lease(team["web"], task_id, old_token)
        with pytest.raises(CoordinationError):
            harness.api.update_task_progress(
                team["web"], task_id, old_token, note="stale progress"
            )
        with pytest.raises(CoordinationError):
            harness.api.submit_landed_work(
                team["web"], task_id, old_token, deliverable_summary="stale"
            )

        # No stale mutation altered the replacement's ownership.
        after = harness.store.get_task(task_id, engagement_id=harness.engagement_id)
        assert after["owner_agent_id"] == "api-agent"
        assert after["claim_token"] == replacement["claim_token"]
        assert harness.store.list_submissions(harness.engagement_id, task_id=task_id) == []
    finally:
        harness.close()


def test_staleness_termination_only_interrupts_affected_worker(tmp_path):
    harness, team = _setup(tmp_path)
    try:
        web_task = _create_task(harness, team, title="Web task", required_capabilities=["web"])
        api_task = _create_task(harness, team, title="API task", required_capabilities=["api"])
        web_claim = harness.api.claim_subtask(team["web"], task_id=web_task["task_id"])
        api_claim = harness.api.claim_subtask(team["api"], task_id=api_task["task_id"])
        assert web_claim is not None and api_claim is not None

        calls: list[tuple[str, str]] = []

        def interrupt(agent_id: str, reason: str) -> bool:
            calls.append((agent_id, reason))
            return True

        supervisor = build_supervisor(harness.store, interrupt_agent=interrupt)

        harness.advance(30)
        harness.api.update_task_progress(
            team["api"],
            api_task["task_id"],
            api_claim["claim_token"],
            progress={"step": "api-stage-2"},
            note="api is making progress",
        )
        _heartbeat_others(harness, supervisor, team)

        harness.advance(31)
        first = supervisor.evaluate(harness.engagement_id)
        assert first.stagnant_agents == ["web-agent"]
        assert calls == []

        second = supervisor.evaluate(harness.engagement_id)
        assert calls == [("web-agent", "stagnation")]
        assert second.interrupted == ["web-agent"]
        assert second.terminated == ["web-agent"]

        # Unaffected worker is untouched: still live, still owns its task.
        api_agent = harness.store.get_agent(harness.engagement_id, "api-agent")
        assert api_agent["lifecycle_state"] == AgentLifecycle.RUNNING.value
        assert api_agent["cancellation_state"] == ""
        api_now = harness.store.get_task(
            api_task["task_id"], engagement_id=harness.engagement_id
        )
        assert api_now["status"] == TaskStatus.RUNNING.value
        assert api_now["owner_agent_id"] == "api-agent"
        assert api_now["claim_token"] == api_claim["claim_token"]
        assert api_now["progress"] == {"step": "api-stage-2"}

        # Only the affected worker's task is recovered.
        web_now = harness.store.get_task(
            web_task["task_id"], engagement_id=harness.engagement_id
        )
        assert web_now["status"] == TaskStatus.READY.value
        assert web_now["owner_agent_id"] is None
        assert [entry["task_id"] for entry in second.recovered_tasks] == [web_task["task_id"]]
    finally:
        harness.close()


def test_partial_evidence_survives_stagnation(tmp_path):
    harness, team = _setup(tmp_path)
    try:
        task = _create_task(
            harness, team, title="Evidence producing task", required_capabilities=["web"]
        )
        task_id = task["task_id"]
        claimed = harness.api.claim_subtask(team["web"], task_id=task_id)
        assert claimed is not None
        token = claimed["claim_token"]

        harness.advance(5)
        note = harness.api.publish_note(
            team["web"],
            note_type="DISCOVERY",
            title="Endpoint found",
            content="GET /api/users exposes user records",
            knowledge_type="ASSET",
            source_task_id=task_id,
        )

        harness.advance(5)
        # A rejected submission (missing deliverable) records submission history
        # while leaving the worker able to continue under its live claim.
        rejected = harness.api.submit_landed_work(
            team["web"],
            task_id,
            token,
            deliverable_summary="",
            structured_output={},
        )
        assert rejected["accepted"] is False
        submission_id = rejected["submission"]["submission_id"]

        # The rejected task still carries its claim history; recover it to READY
        # (as a trusted supervisor would) and let the worker resume it.
        harness.advance(3)
        reset = harness.store.force_recover_task(
            task_id=task_id,
            org_id=harness.org_id,
            engagement_id=harness.engagement_id,
            reason="rejected_submission_retry",
            actor_id="test",
            now=harness.clock.now,
        )
        assert reset["status"] == TaskStatus.READY.value
        reclaimed = harness.api.claim_subtask(team["web"], task_id=task_id)
        assert reclaimed is not None
        token = reclaimed["claim_token"]

        harness.advance(12)
        progressed = harness.api.update_task_progress(
            team["web"],
            task_id,
            token,
            progress={"phase": "continued", "artifacts": ["a"]},
            note="resuming after rejected submission",
            status="RUNNING",
        )
        assert progressed["progress"] == {"phase": "continued", "artifacts": ["a"]}

        supervisor = build_supervisor(harness.store)
        harness.advance(61)
        first = supervisor.evaluate(harness.engagement_id)
        assert first.stagnant_agents == ["web-agent"]

        second = supervisor.evaluate(harness.engagement_id)
        assert second.terminated == ["web-agent"]

        recovered = harness.store.get_task(task_id, engagement_id=harness.engagement_id)
        assert recovered["status"] == TaskStatus.READY.value
        assert recovered["owner_agent_id"] is None
        # Progress survives recovery.
        assert recovered["progress"] == {"phase": "continued", "artifacts": ["a"]}

        # Note published before stagnation survives.
        notes = harness.store.list_notes(
            harness.engagement_id, source_task_id=task_id, include_superseded=True
        )
        assert [entry["note_id"] for entry in notes] == [note["note_id"]]
        assert notes[0]["title"] == "Endpoint found"

        # Submission history survives recovery.
        submissions = harness.store.list_submissions(
            harness.engagement_id, task_id=task_id
        )
        assert [entry["submission_id"] for entry in submissions] == [submission_id]
        assert submissions[0]["acceptance_status"] == "REJECTED"
    finally:
        harness.close()


def test_recovered_task_preserves_attempt_history_and_counters(tmp_path):
    harness, team = _setup(tmp_path)
    try:
        task = _create_task(harness, team, title="Attempt history")
        task_id = task["task_id"]
        first_claim = harness.api.claim_subtask(team["web"], task_id=task_id)
        assert first_claim is not None
        assert first_claim["attempt_count"] == 1
        first_fencing = first_claim["fencing_version"]
        first_token = first_claim["claim_token"]

        supervisor = build_supervisor(harness.store)
        harness.advance(121)
        _heartbeat_others(harness, supervisor, team, exclude={"web-agent"})
        report = supervisor.evaluate(harness.engagement_id)
        assert report.failed_agents == ["web-agent"]

        recovered_entry = next(
            entry for entry in report.recovered_tasks if entry["task_id"] == task_id
        )
        assert recovered_entry["attempt_count"] == 1
        assert recovered_entry["fencing_version"] == first_fencing + 1

        recovered = harness.store.get_task(task_id, engagement_id=harness.engagement_id)
        assert recovered["status"] == TaskStatus.READY.value
        assert recovered["attempt_count"] == 1
        assert recovered["fencing_version"] == first_fencing + 1
        assert recovered["owner_agent_id"] is None

        second_claim = harness.api.claim_subtask(team["api"], task_id=task_id)
        assert second_claim is not None
        assert second_claim["attempt_count"] == 2
        assert second_claim["fencing_version"] == first_fencing + 2
        assert second_claim["claim_token"] != first_token

        claims = harness.store.read_events(
            harness.engagement_id, event_types=["task.claimed"]
        )
        attempts = [entry["payload"].get("attempt") for entry in claims]
        assert attempts == [1, 2]
    finally:
        harness.close()


def test_stale_worker_cannot_submit_after_ownership_transfer(tmp_path):
    harness, team = _setup(tmp_path)
    try:
        task = _create_task(harness, team, title="Lease transfer")
        task_id = task["task_id"]
        first_claim = harness.api.claim_subtask(
            team["web"], task_id=task_id, lease_seconds=30
        )
        assert first_claim is not None
        old_token = first_claim["claim_token"]

        supervisor = build_supervisor(harness.store)
        harness.advance(20)
        for ctx in team.values():
            if not ctx.is_commander:
                supervisor.heartbeat(harness.engagement_id, ctx.agent_id)

        harness.advance(11)  # lease expired at +30; all agents are live
        report = supervisor.evaluate(harness.engagement_id)
        assert [entry["task_id"] for entry in report.lease_recovered] == [task_id]
        web_agent = harness.store.get_agent(harness.engagement_id, "web-agent")
        assert web_agent["lifecycle_state"] == AgentLifecycle.RUNNING.value

        replacement = harness.api.claim_subtask(team["api"], task_id=task_id)
        assert replacement is not None
        assert replacement["owner_agent_id"] == "api-agent"
        assert replacement["attempt_count"] == 2

        # The old worker is still a live registered agent (not terminated), so
        # the fencing token itself must reject every stale mutation.
        with pytest.raises((ClaimLostError, LeaseExpiredError)):
            harness.api.renew_task_lease(team["web"], task_id, old_token)
        with pytest.raises((ClaimLostError, LeaseExpiredError)):
            harness.api.update_task_progress(
                team["web"], task_id, old_token, note="stale progress"
            )
        with pytest.raises((ClaimLostError, LeaseExpiredError)):
            harness.api.submit_landed_work(
                team["web"], task_id, old_token, deliverable_summary="stale work"
            )

        after = harness.store.get_task(task_id, engagement_id=harness.engagement_id)
        assert after["status"] == TaskStatus.RUNNING.value
        assert after["owner_agent_id"] == "api-agent"
        assert after["claim_token"] == replacement["claim_token"]
        assert after["attempt_count"] == 2
        assert harness.store.list_submissions(harness.engagement_id, task_id=task_id) == []
    finally:
        harness.close()


def test_force_recovery_exhausted_retries_fails_and_dependents_propagate(tmp_path):
    harness, team = _setup(tmp_path)
    try:
        upstream = _create_task(
            harness, team, title="Upstream work", max_retries=0
        )
        dependent = _create_task(
            harness,
            team,
            title="Dependent work",
            dependencies=[upstream["task_id"]],
        )
        assert dependent["status"] == TaskStatus.BLOCKED.value

        claimed = harness.api.claim_subtask(team["web"], task_id=upstream["task_id"])
        assert claimed is not None

        supervisor = build_supervisor(
            harness.store,
            policy=SupervisionPolicy(
                stagnation_grace_seconds=60.0,
                failure_timeout_seconds=120.0,
                # Known store gap: recover_expired_leases currently treats an
                # ownerless BLOCKED task with no lease as expired. Disable the
                # lease batch so this test isolates dependency propagation after
                # force-recovery exhausts retries.
                lease_recovery_batch=0,
            ),
        )
        harness.advance(121)
        _heartbeat_others(harness, supervisor, team, exclude={"web-agent"})
        report = supervisor.evaluate(harness.engagement_id)

        assert report.failed_agents == ["web-agent"]
        recovered_entry = next(
            entry
            for entry in report.recovered_tasks
            if entry["task_id"] == upstream["task_id"]
        )
        assert recovered_entry["status"] == TaskStatus.FAILED.value
        assert recovered_entry["failure_reason"] == "agent_failed: retries_exhausted"

        upstream_now = harness.store.get_task(
            upstream["task_id"], engagement_id=harness.engagement_id
        )
        assert upstream_now["status"] == TaskStatus.FAILED.value
        assert upstream_now["owner_agent_id"] is None
        assert upstream_now["claim_token"] is None
        assert upstream_now["attempt_count"] == 1
        assert upstream_now["failure_reason"] == "agent_failed: retries_exhausted"

        dependent_now = harness.store.get_task(
            dependent["task_id"], engagement_id=harness.engagement_id
        )
        assert dependent_now["status"] == TaskStatus.FAILED.value
        assert dependent_now["owner_agent_id"] is None
        assert dependent_now["failure_reason"] == (
            f"dependency_failed:{upstream['task_id']}"
        )
    finally:
        harness.close()


def test_rejected_submission_grace_lease_expiry_is_recovered(tmp_path):
    harness, team = _setup(tmp_path)
    try:
        task = _create_task(
            harness,
            team,
            title="Evidence task",
            required_evidence=1,
            completion_conditions=[{"type": "min_evidence", "count": 1}],
            required_deliverables=["deliverable_summary"],
        )
        claim = harness.api.claim_subtask(
            team["recon"], task_id=task["task_id"], lease_seconds=60
        )
        assert claim is not None
        rejected = harness.api.submit_landed_work(
            team["recon"],
            task["task_id"],
            claim["claim_token"],
            deliverable_summary="incomplete",
        )
        assert rejected["accepted"] is False
        assert rejected["task"]["status"] == TaskStatus.REJECTED.value

        # Advance past the correction grace window granted on rejection.
        harness.advance(400)
        supervisor = build_supervisor(
            harness.store,
            policy=SupervisionPolicy(
                failure_timeout_seconds=100000.0,
                stagnation_grace_seconds=100000.0,
            ),
        )
        report = supervisor.evaluate(harness.engagement_id, now=harness.clock.now)
        recovered_ids = {row["task_id"] for row in report.recovered_tasks}
        assert task["task_id"] in recovered_ids

        reloaded = harness.store.get_task(
            task["task_id"], engagement_id=harness.engagement_id
        )
        assert reloaded["status"] == TaskStatus.READY.value
        assert reloaded["owner_agent_id"] is None

        replacement = harness.api.claim_subtask(
            team["web"], task_id=task["task_id"], lease_seconds=60
        )
        assert replacement is not None
        assert replacement["owner_agent_id"] == team["web"].agent_id

        with pytest.raises((ClaimLostError, LeaseExpiredError, CoordinationError)):
            harness.api.submit_landed_work(
                team["recon"],
                task["task_id"],
                claim["claim_token"],
                deliverable_summary="late",
            )
    finally:
        harness.close()


def test_failure_timeout_recovery_waits_for_interrupt_confirmation(tmp_path):
    harness, team = _setup(tmp_path)
    try:
        task = _create_task(harness, team, title="Web failure timeout")
        claimed = harness.api.claim_subtask(
            team["web"], task_id=task["task_id"], lease_seconds=600
        )
        assert claimed is not None
        policy = SupervisionPolicy(
            stagnation_grace_seconds=60.0, failure_timeout_seconds=120.0
        )
        unconfirmed = build_supervisor(
            harness.store, policy=policy, interrupt_agent=lambda agent_id, reason: False
        )
        harness.advance(121)
        _heartbeat_others(harness, unconfirmed, team, exclude={"web-agent"})
        first = unconfirmed.evaluate(harness.engagement_id)
        assert first.pending_interruptions == ["web-agent"]
        assert first.failed_agents == []
        leased = harness.store.get_task(task["task_id"], engagement_id=harness.engagement_id)
        assert leased["status"] == TaskStatus.RUNNING.value
        assert leased["owner_agent_id"] == "web-agent"
        assert harness.api.claim_subtask(team["api"], task_id=task["task_id"]) is None

        calls: list[tuple[str, str]] = []

        def confirm(agent_id: str, reason: str) -> bool:
            calls.append((agent_id, reason))
            return True

        confirming = build_supervisor(harness.store, policy=policy, interrupt_agent=confirm)
        second = confirming.evaluate(harness.engagement_id)
        assert calls == [("web-agent", "failure")]
        assert second.failed_agents == ["web-agent"]
        recovered = harness.store.get_task(task["task_id"], engagement_id=harness.engagement_id)
        assert recovered["status"] == TaskStatus.READY.value
        assert recovered["owner_agent_id"] is None
    finally:
        harness.close()
