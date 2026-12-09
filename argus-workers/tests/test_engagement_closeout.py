"""Phase 7: engagement closeout, cancellation safety and recovery.

The properties under test are the ones a reviewer should be able to rely on:

* teardown runs for every worker session of the engagement, and one failing
  session does not stop the others (cleanup is complete, not first-error);
* a workspace with no session record is reported and **not** deleted, and the
  artifacts step never deletes anything;
* cancellation is recorded as cancellation and can never move an engagement to
  ``complete``; a terminal state is never overwritten;
* an unknown outcome implies no state transition at all;
* closeout is idempotent and re-running a partial closeout completes it;
* an unpersistable record is reported as failed cleanup rather than silently
  dropped;
* unresolved actions are reported, never re-executed;
* secrets in step detail never reach the durable record;
* ``closeout_context`` runs on the normal and the exceptional path, and a
  cleanup failure never masks the body's exception.
"""

from __future__ import annotations

import json
import os
from types import SimpleNamespace

import pytest

from aee.contracts import (
    EnvironmentSession,
    ExecutionProfile,
    PersistenceStatus,
    SessionState,
)
from agent.auth_sessions import AuthContext, EngagementAuthSessions
from agent.continuity_repository import SQLiteContinuityJournal
from agent.continuity_session import ContinuitySession, resolve_identity
from runtime.closeout import (
    DEFAULT_STALE_AFTER_SECONDS,
    STEP_COMPLETED,
    STEP_FAILED,
    STEP_RECORDED,
    STEP_SKIPPED,
    TERMINAL_STATES,
    EngagementCloseout,
    _redact,
    closeout_context,
    closeout_engagement,
    detect_stale_executions,
)
from runtime.closeout_store import (
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_PARTIAL,
    CloseoutRecord,
    CloseoutUnavailable,
    SQLiteCloseoutStore,
)

ENGAGEMENT = "ENG-closeout"
OTHER_ENGAGEMENT = "ENG-other"


# ── fakes ───────────────────────────────────────────────────────────────


class FakeWorkspaces:
    def __init__(self, dirs=()):
        self._dirs = list(dirs)

    def session_dirs(self):
        return list(self._dirs)


class FakeAEE:
    """Minimal AEE manager: finalizes sessions and never touches evidence."""

    def __init__(self, sessions=(), *, failing=(), quarantine_for=()):
        self._sessions = {session.session_id: session for session in sessions}
        self.workspace_manager = FakeWorkspaces()
        self.calls: list[str] = []
        self._failing = set(failing)
        self._quarantine = set(quarantine_for)

    def finalize_task(self, session_id):
        self.calls.append(session_id)
        if session_id in self._failing:
            raise RuntimeError("backend terminate failed")
        self._sessions[session_id]
        return SimpleNamespace(
            session_id=session_id,
            task_state=SessionState.COMPLETED,
            persistence_outcome=PersistenceStatus.PERSISTED,
            artifact_refs=[{"kind": "execution", "path": "artifacts/run.json"}],
            failure_details=[],
            quarantine_status="q-1" if session_id in self._quarantine else "",
        )


class FakeJournal:
    def __init__(self, events=()):
        self._events = list(events)
        self.appended: list = []

    def events(self, engagement_id, event_types=None):  # noqa: ARG002
        return [
            event
            for event in self._events
            if event.engagement_id == engagement_id
            and (event_types is None or event.event_type in event_types)
        ]

    def append(self, *args, **kwargs):  # pragma: no cover - must never be called
        self.appended.append((args, kwargs))
        raise AssertionError("closeout must not write to the continuity journal")


class FakeStateMachine:
    TRANSITIONS = {
        "created": ["recon", "failed", "paused"],
        "scanning": ["analyzing", "failed", "paused"],
        "reporting": ["complete", "failed", "paused"],
        "complete": [],
        "failed": [],
    }

    def __init__(self, current):
        self.current_state = current
        self.moves: list[tuple[str, str]] = []

    def safe_transition(self, target, reason=""):
        if target not in self.TRANSITIONS.get(self.current_state, []):
            return False
        self.moves.append((target, reason))
        self.current_state = target
        return True


def make_session(session_id, engagement_id=ENGAGEMENT, task_id="task-1"):
    return EnvironmentSession(
        session_id=session_id,
        engagement_id=engagement_id,
        task_id=task_id,
        agent_id="agent-1",
        profile=ExecutionProfile(profile_id="std", runtime="python3"),
        backend_type="restricted_subprocess",
        workspace_path=f"/tmp/{session_id}",
        created_at=1.0,
    )


def journal_event(event_type, action_id, engagement_id=ENGAGEMENT, payload=None):
    return SimpleNamespace(
        engagement_id=engagement_id,
        event_type=event_type,
        action_id=action_id,
        payload=payload or {},
    )


@pytest.fixture()
def store(tmp_path):
    store = SQLiteCloseoutStore(str(tmp_path / "closeout.db"))
    yield store
    store.close()


def build_closeout(
    store,
    *,
    aee=None,
    journal=None,
    auth_sessions=None,
    state_machine=None,
    state_machine_factory=None,
):
    factory = state_machine_factory
    if factory is None:
        factory = (lambda _engagement_id: state_machine) if state_machine else None
    return EngagementCloseout(
        store=store,
        aee_manager=aee if aee is not None else FakeAEE(),
        journal=journal if journal is not None else FakeJournal(),
        auth_sessions=auth_sessions,
        state_machine_factory=factory,
    )


# ── store ───────────────────────────────────────────────────────────────


def test_store_records_one_row_per_run_key(store):
    first = store.begin(CloseoutRecord(engagement_id=ENGAGEMENT, run_key="final"))
    second = store.begin(CloseoutRecord(engagement_id=ENGAGEMENT, run_key="final"))
    assert first.id == second.id
    assert store.history(ENGAGEMENT) == [first]


def test_store_rejects_unknown_status_and_outcome(store):
    with pytest.raises(ValueError):
        store.begin(CloseoutRecord(engagement_id=ENGAGEMENT, status="succeeded"))
    with pytest.raises(ValueError):
        store.begin(CloseoutRecord(engagement_id=ENGAGEMENT, outcome="maybe"))


def test_store_requires_an_engagement(store):
    with pytest.raises(ValueError):
        store.begin(CloseoutRecord(engagement_id=""))


def test_store_finish_persists_steps_and_problems(store):
    record = store.begin(CloseoutRecord(engagement_id=ENGAGEMENT, outcome="failed"))
    record.status = STATUS_PARTIAL
    record.steps = [{"name": "workers", "status": STEP_FAILED}]
    record.problems = ["session x failed"]
    store.finish(record)
    stored = store.get(ENGAGEMENT, record.run_key)
    assert stored.status == STATUS_PARTIAL
    assert stored.steps[0]["name"] == "workers"
    assert stored.problems == ["session x failed"]


def test_store_separates_engagements(store):
    store.begin(CloseoutRecord(engagement_id=ENGAGEMENT))
    store.begin(CloseoutRecord(engagement_id=OTHER_ENGAGEMENT))
    assert store.latest(ENGAGEMENT).engagement_id == ENGAGEMENT
    assert store.latest(OTHER_ENGAGEMENT).engagement_id == OTHER_ENGAGEMENT


# ── teardown ────────────────────────────────────────────────────────────


def test_closeout_finalizes_every_session_of_the_engagement(store):
    aee = FakeAEE(
        [
            make_session("sess-a"),
            make_session("sess-b"),
            make_session("sess-other", engagement_id=OTHER_ENGAGEMENT),
        ]
    )
    result = build_closeout(store, aee=aee).run(ENGAGEMENT, outcome="completed")

    assert sorted(aee.calls) == ["sess-a", "sess-b"]
    workers = next(step for step in result.record.steps if step["name"] == "workers")
    assert workers["status"] == STEP_COMPLETED
    assert workers["detail"]["session_count"] == 2
    assert result.status == STATUS_COMPLETED


def test_one_failing_session_does_not_stop_the_others(store):
    aee = FakeAEE([make_session("sess-a"), make_session("sess-b")], failing={"sess-a"})
    result = build_closeout(store, aee=aee).run(ENGAGEMENT, outcome="failed")

    assert sorted(aee.calls) == ["sess-a", "sess-b"]
    workers = next(step for step in result.record.steps if step["name"] == "workers")
    assert workers["status"] == STEP_FAILED
    assert result.status == STATUS_PARTIAL
    assert any("sess-a" in problem for problem in result.problems)


def test_orphaned_workspace_is_reported_and_never_deleted(store, tmp_path):
    orphan = tmp_path / "engagements" / ENGAGEMENT / "tasks" / "t1" / "s1"
    orphan.mkdir(parents=True)
    (orphan / "script.py").write_text("print('evidence')\n", encoding="utf-8")

    aee = FakeAEE()
    aee.workspace_manager = FakeWorkspaces([orphan])
    result = build_closeout(store, aee=aee).run(ENGAGEMENT, outcome="failed")

    workspaces = next(
        step for step in result.record.steps if step["name"] == "workspaces"
    )
    assert workspaces["status"] == STEP_RECORDED
    assert str(orphan) in workspaces["detail"]["orphaned"]
    assert orphan.is_dir(), "an unproven workspace must not be deleted"
    assert (orphan / "script.py").is_file()


def test_artifacts_step_never_deletes_evidence(store):
    aee = FakeAEE([make_session("sess-a")], quarantine_for={"sess-a"})
    result = build_closeout(store, aee=aee).run(ENGAGEMENT, outcome="completed")
    artifacts = next(
        step for step in result.record.steps if step["name"] == "artifacts"
    )
    assert artifacts["detail"]["deleted"] == 0
    assert artifacts["detail"]["durable_refs"] == 1
    assert artifacts["detail"]["quarantined_sessions"] == ["sess-a"]


def test_auth_sessions_are_released_only_for_this_engagement():
    sessions = EngagementAuthSessions()
    sessions.store(
        ENGAGEMENT,
        "operator",
        AuthContext(authorization="Bearer token"),
    )
    sessions.store(
        OTHER_ENGAGEMENT,
        "operator",
        AuthContext(authorization="Bearer other"),
    )
    released = sessions.release(ENGAGEMENT)
    assert released == 1
    assert sessions.identities(ENGAGEMENT) == []
    assert sessions.identities(OTHER_ENGAGEMENT) == ["operator"]
    assert sessions.release(ENGAGEMENT) == 0  # idempotent


def test_closeout_releases_auth_sessions_when_attached(store):
    sessions = EngagementAuthSessions()
    sessions.store(
        ENGAGEMENT,
        "operator",
        AuthContext(authorization="Bearer token"),
    )
    result = build_closeout(store, auth_sessions=sessions).run(
        ENGAGEMENT, outcome="completed"
    )
    step = next(
        s for s in result.record.steps if s["name"] == "auth_sessions"
    )
    assert step["status"] == STEP_COMPLETED
    assert step["detail"]["released"] == 1


# ── cancellation and terminal states ───────────────────────────────────


def test_cancellation_is_recorded_as_cancellation_not_completion(store):
    machine = FakeStateMachine("reporting")
    result = build_closeout(store, state_machine=machine).run(
        ENGAGEMENT, outcome="cancelled", reason="operator stopped the run"
    )
    assert result.record.outcome == "cancelled"
    step = next(
        s for s in result.record.steps if s["name"] == "engagement_state"
    )
    assert step["status"] == STEP_COMPLETED
    assert step["detail"]["to"] == "failed"
    assert machine.current_state == "failed"


def test_a_terminal_state_is_never_overwritten(store):
    machine = FakeStateMachine("complete")
    result = build_closeout(store, state_machine=machine).run(
        ENGAGEMENT, outcome="completed"
    )
    step = next(
        s for s in result.record.steps if s["name"] == "engagement_state"
    )
    assert step["status"] == STEP_SKIPPED
    assert "not overwritten" in step["detail"]["reason"]
    assert machine.moves == []


def test_unknown_outcome_implies_no_state_transition(store):
    machine = FakeStateMachine("scanning")
    result = build_closeout(store, state_machine=machine).run(
        ENGAGEMENT, outcome="unknown"
    )
    step = next(
        s for s in result.record.steps if s["name"] == "engagement_state"
    )
    assert step["status"] == STEP_SKIPPED
    assert machine.moves == []


def test_invalid_transition_is_skipped_not_forced(store):
    machine = FakeStateMachine("created")
    result = build_closeout(store, state_machine=machine).run(
        ENGAGEMENT, outcome="completed"
    )
    step = next(
        s for s in result.record.steps if s["name"] == "engagement_state"
    )
    assert step["status"] == STEP_SKIPPED
    assert "no valid transition" in step["detail"]["reason"]
    assert machine.moves == []


def test_terminal_states_match_the_real_state_machine():
    from state_machine import EngagementStateMachine

    for state in TERMINAL_STATES:
        assert EngagementStateMachine.TRANSITIONS[state] == [], (
            f"{state} must have no outgoing transitions to be terminal"
        )


# ── idempotency and recovery ───────────────────────────────────────────


def test_second_closeout_does_not_repeat_teardown(store):
    aee = FakeAEE([make_session("sess-a")])
    closeout = build_closeout(store, aee=aee)
    first = closeout.run(ENGAGEMENT, outcome="completed")
    second = closeout.run(ENGAGEMENT, outcome="completed")

    assert first.status == STATUS_COMPLETED
    assert second.already_closed is True
    assert aee.calls == ["sess-a"], "teardown must not run twice"


def test_partial_closeout_is_retried_and_can_complete(store):
    aee = FakeAEE([make_session("sess-a")], failing={"sess-a"})
    closeout = build_closeout(store, aee=aee)
    first = closeout.run(ENGAGEMENT, outcome="failed")
    assert first.status == STATUS_PARTIAL

    aee._failing.clear()
    second = closeout.run(ENGAGEMENT, outcome="failed")
    assert second.already_closed is False
    assert second.status == STATUS_COMPLETED
    assert aee.calls == ["sess-a", "sess-a"]


def test_separate_run_keys_are_separate_attempts(store):
    aee = FakeAEE([make_session("sess-a")])
    closeout = build_closeout(store, aee=aee)
    closeout.run(ENGAGEMENT, outcome="completed", run_key="final")
    closeout.run(ENGAGEMENT, outcome="completed", run_key="sweep")
    assert aee.calls == ["sess-a", "sess-a"]
    assert len(store.history(ENGAGEMENT)) == 2


def test_separate_run_keys_record_separate_end_events(store, tmp_path):
    journal = SQLiteContinuityJournal(str(tmp_path / "continuity.db"))
    continuity = ContinuitySession(
        resolve_identity(ENGAGEMENT, "RUN-closeout"), journal
    )
    continuity.record_start(
        objective="assess",
        phase="recon",
        target="https://api.test",
        session_id="worker-1",
    )
    closeout = build_closeout(store, journal=journal)

    closeout.run(ENGAGEMENT, outcome="completed", run_key="final")
    closeout.run(ENGAGEMENT, outcome="failed", run_key="sweep")

    ends = journal.events(ENGAGEMENT, event_types=["agent_completed"])
    assert [event.payload["outcome"] for event in ends] == ["completed", "failed"]
    journal.close()


def test_unpersistable_record_still_runs_teardown_and_says_so():
    class BrokenStore(SQLiteCloseoutStore):
        def begin(self, record):
            raise CloseoutUnavailable("disk full")

    aee = FakeAEE([make_session("sess-a")])
    closeout = EngagementCloseout(
        store=BrokenStore.__new__(BrokenStore),  # never opened
        aee_manager=aee,
        journal=FakeJournal(),
    )
    result = closeout.run(ENGAGEMENT, outcome="completed")
    assert aee.calls == ["sess-a"], "teardown still runs without a record"
    assert result.status == STATUS_FAILED
    assert "could not be persisted" in result.record.error


def test_status_view_reports_pending_teardown(store):
    closeout = build_closeout(store)
    pending = closeout.status(ENGAGEMENT)
    assert pending["closed"] is False
    assert pending["pending_teardown"] is True
    assert pending["evidence_deleted"] == 0

    closeout.run(ENGAGEMENT, outcome="completed")
    closed = closeout.status(ENGAGEMENT)
    assert closed["closed"] is True
    assert closed["pending_teardown"] is False
    assert closed["latest"]["outcome"] == "completed"


# ── unresolved actions ─────────────────────────────────────────────────


def test_unresolved_actions_are_reported_and_never_reexecuted(store):
    journal = FakeJournal(
        [
            journal_event("tool_started", "a-1"),
            journal_event("tool_started", "a-2"),
            journal_event("tool_completed", "a-2"),
        ]
    )
    result = build_closeout(store, journal=journal).run(
        ENGAGEMENT, outcome="interrupted"
    )
    step = next(s for s in result.record.steps if s["name"] == "continuity")
    assert step["status"] == STEP_RECORDED
    assert step["detail"]["unresolved_actions"] == ["a-1"]
    assert journal.appended == [], "closeout must not append to the journal"
    assert any("reconcile before resuming" in p for p in result.problems)


def test_another_engagements_actions_are_not_counted(store):
    journal = FakeJournal([journal_event("tool_started", "a-9", OTHER_ENGAGEMENT)])
    result = build_closeout(store, journal=journal).run(
        ENGAGEMENT, outcome="completed"
    )
    step = next(s for s in result.record.steps if s["name"] == "continuity")
    assert step["detail"]["unresolved_count"] == 0


# ── exceptional path ───────────────────────────────────────────────────


def test_closeout_context_runs_on_the_normal_path(store):
    closeout = build_closeout(store)
    with closeout_context(ENGAGEMENT, reason="reporting done", closeout=closeout):
        pass
    record = store.latest(ENGAGEMENT)
    assert record.status == STATUS_COMPLETED
    assert record.outcome == "completed"
    assert record.reason == "reporting done"


def test_closeout_context_runs_on_the_exceptional_path(store):
    closeout = build_closeout(store)
    with pytest.raises(RuntimeError):
        with closeout_context(ENGAGEMENT, reason="reporting", closeout=closeout):
            raise RuntimeError("report failed")
    record = store.latest(ENGAGEMENT)
    assert record.outcome == "failed"
    assert record.status == STATUS_COMPLETED
    assert "RuntimeError" in record.reason


def test_a_cancellation_exception_is_recorded_as_cancelled(store):
    class OperatorCanceled(Exception):
        pass

    closeout = build_closeout(store)
    with pytest.raises(OperatorCanceled):
        with closeout_context(ENGAGEMENT, closeout=closeout):
            raise OperatorCanceled("stopped")
    assert store.latest(ENGAGEMENT).outcome == "cancelled"


def test_closeout_failure_never_masks_the_body_exception(store):
    class FailingCloseout(EngagementCloseout):
        def run(self, *args, **kwargs):  # noqa: ARG002
            raise RuntimeError("cleanup exploded")

    with pytest.raises(ValueError):
        with closeout_context(ENGAGEMENT, closeout=FailingCloseout(store=store)):
            raise ValueError("original cause")


# ── secrets and logging ────────────────────────────────────────────────


def test_secret_values_are_redacted_in_step_details():
    redacted = _redact(
        {
            "password": "hunter2",
            "Authorization": "Bearer abc",
            "nested": {"api_key": "k", "safe": "kept"},
            "list": [{"token": "t"}],
        }
    )
    assert redacted["password"] == "[redacted]"
    assert redacted["Authorization"] == "[redacted]"
    assert redacted["nested"]["api_key"] == "[redacted]"
    assert redacted["nested"]["safe"] == "kept"
    assert redacted["list"][0]["token"] == "[redacted]"


def test_closeout_record_contains_no_credential_text(store):
    journal = FakeJournal(
        [
            journal_event(
                "tool_started",
                "a-1",
                payload={"password": "hunter2", "Authorization": "Bearer abc"},
            )
        ]
    )
    result = build_closeout(store, journal=journal).run(ENGAGEMENT, outcome="completed")
    serialized = json.dumps(result.to_dict())
    assert "hunter2" not in serialized
    assert "Bearer abc" not in serialized


# ── stale execution detection ──────────────────────────────────────────


def _write_session(directory, session, *, mtime=None):
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "session.json"
    path.write_text(json.dumps(session.to_dict()), encoding="utf-8")
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


def test_stale_detection_reports_old_non_terminal_sessions(tmp_path):
    base = tmp_path / "engagements" / ENGAGEMENT / "tasks" / "t1"
    old = make_session("s-old")
    _write_session(base / "s-old", old, mtime=1000.0)

    manager = SimpleNamespace(workspace_manager=FakeWorkspaces([base / "s-old"]))
    # Windows may reject timestamps before the epoch; compare ages instead.
    stale = detect_stale_executions(
        manager=manager, stale_after_seconds=DEFAULT_STALE_AFTER_SECONDS, now=1000.0 + 10
    )
    assert stale == []
    future = detect_stale_executions(
        manager=manager,
        stale_after_seconds=DEFAULT_STALE_AFTER_SECONDS,
        now=1000.0 + DEFAULT_STALE_AFTER_SECONDS + 1,
    )
    assert [entry.identifier for entry in future] == ["s-old"]
    assert future[0].engagement_id == ENGAGEMENT
    assert (base / "s-old" / "session.json").is_file(), "detection never deletes"


def test_terminal_sessions_are_not_stale(tmp_path):
    base = tmp_path / "engagements" / ENGAGEMENT / "tasks" / "t1"
    done = make_session("s-done")
    done.state = SessionState.COMPLETED
    _write_session(base / "s-done", done, mtime=1000.0)

    manager = SimpleNamespace(workspace_manager=FakeWorkspaces([base / "s-done"]))
    stale = detect_stale_executions(
        manager=manager, stale_after_seconds=60, now=1_000_000
    )
    assert stale == []


# ── module-level wrapper ───────────────────────────────────────────────


def test_module_level_wrapper_uses_the_supplied_closeout(store):
    aee = FakeAEE([make_session("sess-a")])
    result = closeout_engagement(
        ENGAGEMENT, outcome="completed", closeout=build_closeout(store, aee=aee)
    )
    assert result.status == STATUS_COMPLETED
    assert aee.calls == ["sess-a"]


def test_unknown_outcome_is_rejected_before_any_teardown(store):
    aee = FakeAEE([make_session("sess-a")])
    with pytest.raises(ValueError):
        build_closeout(store, aee=aee).run(ENGAGEMENT, outcome="finished")
    assert aee.calls == []
