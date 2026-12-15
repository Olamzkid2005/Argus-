"""Fencing for PostgreSQL resumed executions (P1: resume lease generation).

Unit coverage for the ``ResumeLeaseGuard`` contract and the phase-loop fencing
points. The real PostgreSQL behaviour (renewal, generation reclaim, clean
release) is covered by ``test_postgres_engagement_resume.py``.
"""

from __future__ import annotations

import pytest

TARGET = "https://app.example.test"


class _FakeLeaseService:
    """In-memory stand-in for the resume service's lease SQL."""

    def __init__(self, *, owner: str = "owner-1", generation: int = 1) -> None:
        self.owner = owner
        self.generation = generation
        self.lease_active = True
        self.renew_calls = 0
        self.release_calls = 0

    def lease_duration_seconds(self) -> int:
        return 60

    def check_ownership(self, *, engagement_id, owner, generation) -> bool:
        return (
            self.lease_active
            and owner == self.owner
            and int(generation) == self.generation
        )

    def renew_lease(self, *, engagement_id, owner, generation, lease_seconds=None) -> bool:
        self.renew_calls += 1
        return (
            self.lease_active
            and owner == self.owner
            and int(generation) == self.generation
        )

    def release_lease(self, *, engagement_id, owner, generation) -> bool:
        self.release_calls += 1
        if self.lease_active and owner == self.owner and int(generation) == self.generation:
            self.lease_active = False
            return True
        return False


def test_guard_requires_owner_and_engagement():
    from runtime.engagement_resume import ResumeLeaseGuard

    service = _FakeLeaseService()
    with pytest.raises(ValueError):
        ResumeLeaseGuard(service, engagement_id="eng", owner="", generation=1)
    with pytest.raises(ValueError):
        ResumeLeaseGuard(service, engagement_id="", owner="owner-1", generation=1)


def test_guard_check_fences_when_generation_is_superseded():
    from runtime.engagement_resume import ResumeLeaseGuard, ResumeLeaseLost

    service = _FakeLeaseService(owner="owner-1", generation=1)
    guard = ResumeLeaseGuard(service, engagement_id="eng", owner="owner-1", generation=1)
    guard.check()  # still owns generation 1

    # A newer worker claims generation 2.
    service.owner = "owner-2"
    service.generation = 2

    with pytest.raises(ResumeLeaseLost) as lost:
        guard.check()
    assert lost.value.code == "resume_lease_lost"
    assert lost.value.owner == "owner-1"
    assert lost.value.generation == 1
    assert guard.lost is True
    # A lost guard cannot renew or release the new owner's lease.
    assert service.renew_lease(
        engagement_id="eng", owner="owner-1", generation=1
    ) is False
    assert guard.release() is False
    assert service.release_calls == 0


def test_guard_heartbeat_only_renews_while_owning_current_generation():
    import time

    from runtime.engagement_resume import ResumeLeaseGuard, ResumeLeaseLost

    service = _FakeLeaseService(owner="owner-1", generation=1)
    guard = ResumeLeaseGuard(
        service,
        engagement_id="eng",
        owner="owner-1",
        generation=1,
        renew_interval=0.05,
    )
    guard.start()
    try:
        deadline = time.time() + 3
        while service.renew_calls < 2 and time.time() < deadline:
            time.sleep(0.02)
        assert service.renew_calls >= 2, "heartbeat did not renew the lease"
        guard.check()
    finally:
        guard.stop()

    # Ownership moving to generation 2 must stop a running heartbeat.
    service.owner = "owner-2"
    service.generation = 2
    guard2 = ResumeLeaseGuard(
        service,
        engagement_id="eng",
        owner="owner-1",
        generation=1,
        renew_interval=0.05,
    )
    # start() verifies ownership first and refuses a superseded generation.
    with pytest.raises(ResumeLeaseLost):
        guard2.start()
    assert service.renew_calls >= 2

    # A guard that is already running notices the loss on its next heartbeat.
    service.owner = "owner-1"
    service.generation = 1
    guard3 = ResumeLeaseGuard(
        service,
        engagement_id="eng",
        owner="owner-1",
        generation=1,
        renew_interval=0.05,
    )
    guard3.start()
    try:
        service.owner = "owner-2"
        service.generation = 2
        deadline = time.time() + 3
        while not guard3.lost and time.time() < deadline:
            time.sleep(0.02)
        assert guard3.lost, "guard did not notice ownership loss"
        calls_after_loss = service.renew_calls
        time.sleep(0.2)
        assert service.renew_calls == calls_after_loss, (
            "heartbeat kept renewing after ownership was lost"
        )
    finally:
        guard3.stop()


def test_guard_release_clears_lease_only_once():
    from runtime.engagement_resume import ResumeLeaseGuard

    service = _FakeLeaseService(owner="owner-1", generation=1)
    guard = ResumeLeaseGuard(service, engagement_id="eng", owner="owner-1", generation=1)
    guard.start()
    assert guard.release() is True
    assert service.lease_active is False
    assert service.release_calls == 1
    assert guard.release() is False
    assert service.release_calls == 1


def test_run_phases_stops_before_next_phase_when_lease_is_lost(monkeypatch):
    from cli import _local_mode as local_mode
    from runtime.engagement_resume import ResumeLeaseLost

    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "app.example.test")
    monkeypatch.setenv("ARGUS_ALLOW_INTERNAL_TARGETS", "1")

    class _Orch:
        def __init__(self):
            self.jobs: list[str] = []

        def run(self, job):
            self.jobs.append(job["type"])
            # Ownership is lost while the first phase is executing.
            guard.lease_lost = True
            return {"status": "completed", "findings_count": 1}

    class _Guard:
        def __init__(self):
            self.calls = 0
            self.lease_lost = False

        def check(self):
            self.calls += 1
            if self.lease_lost:
                raise ResumeLeaseLost(
                    "resume lease lost: newer execution generation",
                    owner="owner-1",
                    generation=1,
                )

    class _Checkpoints:
        def __init__(self):
            self.saved: list[str] = []

        def save_checkpoint(self, engagement_id, phase, data):
            self.saved.append(phase)
            return f"cp-{len(self.saved)}"

    orch = _Orch()
    guard = _Guard()
    checkpoints = _Checkpoints()
    with pytest.raises(ResumeLeaseLost):
        local_mode._run_phases(
            orch,
            TARGET,
            engagement_id="ENG-FENCE",
            finding_repo=None,
            aggressiveness="moderate",
            output_format="json",
            phases=("recon", "scan"),
            cp_mgr=checkpoints,
            resume_lease_guard=guard,
        )

    # The first phase ran; the second phase never started and its result was
    # never checkpointed by the worker that lost ownership.
    assert orch.jobs == ["recon"]
    assert checkpoints.saved == []


def test_fenced_tool_runner_refuses_launch_when_lease_is_lost():
    from orchestrator_pkg.orchestrator import Orchestrator, _FencedToolRunner
    from runtime.engagement_resume import ResumeLeaseLost

    class _FakeGuard:
        def __init__(self):
            self.lost = False
            self.checks = 0

        def check(self):
            self.checks += 1
            if self.lost:
                raise ResumeLeaseLost("lost", owner="owner-1", generation=1)

    class _FakeRunner:
        def __init__(self):
            self.calls = []

        def run(self, tool, args, timeout=10, **kwargs):
            self.calls.append(("run", tool))
            return {"status": "success"}

        def run_streaming(self, tool, args, timeout, on_line, **kwargs):
            self.calls.append(("run_streaming", tool))
            return {"status": "success"}

    guard = _FakeGuard()
    base = _FakeRunner()
    base.sandbox_dir = "/tmp/argus-sandbox"
    orch = Orchestrator.__new__(Orchestrator)
    orch.tool_runner = base
    orch.resume_lease_guard = None
    orch.attach_resume_lease_guard(guard)
    assert isinstance(orch.tool_runner, _FencedToolRunner)
    assert orch.tool_runner.run("nuclei", ["-u", TARGET]) == {"status": "success"}
    assert base.calls == [("run", "nuclei")]

    # Ownership lost mid-phase: no process may be launched, streaming or not.
    guard.lost = True
    with pytest.raises(ResumeLeaseLost):
        orch.tool_runner.run("nuclei", ["-u", TARGET])
    with pytest.raises(ResumeLeaseLost):
        orch.tool_runner.run_streaming("nuclei", ["-u", TARGET], 10, lambda _l: None)
    assert base.calls == [("run", "nuclei")], "a fenced tool invocation was launched"
    # Attribute delegation still reaches the wrapped runner.
    assert orch.tool_runner.sandbox_dir == "/tmp/argus-sandbox"


def test_adaptive_executor_fences_between_tasks_mid_phase():
    from orchestrator_pkg.planning.adaptive_executor import AdaptivePlanExecutor
    from orchestrator_pkg.planning.adaptive_planner import (
        AdaptiveWorkflowPlanner,
        TestingPhase,
        ToolTask,
        WorkflowPlan,
    )
    from runtime.engagement_resume import ResumeLeaseLost

    calls: list[str] = []
    lost = {"flag": False}

    def runner(tool_name, args, timeout=10):
        calls.append(tool_name)
        # Ownership is reclaimed by a newer generation while the first task runs.
        lost["flag"] = True
        return {"status": "success", "stdout": "", "exit_code": 0}

    def fence():
        if lost["flag"]:
            raise ResumeLeaseLost("lost", owner="owner-1", generation=1)

    def _task(tool, priority):
        return ToolTask(
            tool_name=tool,
            description=tool,
            priority=priority,
            timeout=5,
            args_template=["{target}"],
        )

    plan = WorkflowPlan(
        phases=[
            TestingPhase(
                name="scan",
                description="scan",
                activation_reason="test",
                order=1,
                tools=[_task("first_tool", 1), _task("second_tool", 2)],
            )
        ],
        target_url=TARGET,
        total_phases=1,
        activated_phases=1,
        summary="fence",
    )
    executor = AdaptivePlanExecutor(
        AdaptiveWorkflowPlanner([]),
        runner,
        engagement_id="ENG-FENCE",
        target=TARGET,
        policy_gate=lambda tool, target, eng: True,
        scope_check=lambda target: True,
        fencing_check=fence,
    )
    with pytest.raises(ResumeLeaseLost):
        executor.run(plan)
    # The second task was never launched and the first task's result was not
    # recorded as the new generation's outcome.
    assert calls == ["first_tool"]
