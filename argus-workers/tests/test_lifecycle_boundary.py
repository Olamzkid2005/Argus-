"""Phase 7: engagement closeout at the lifecycle boundary, not the report phase.

The guarantee under test: teardown is driven by the *engagement* reaching a
terminal state, on every path that can get it there — success, failure,
planning failure, failure before reporting, timeout, cancellation — and never by
an individual task finishing while the engagement continues. Combined with the
idempotency tests in ``test_engagement_closeout.py``, this is what makes the
closeout a lifecycle guarantee rather than a reporting-phase side effect.
"""

from __future__ import annotations

import pytest

from runtime import closeout as closeout_module
from runtime.closeout import (
    TERMINAL_OUTCOMES,
    EngagementCloseout,
    closeout_on_terminal_state,
)
from runtime.closeout_store import (
    STATUS_COMPLETED,
    SQLiteCloseoutStore,
)

ENGAGEMENT = "8f14e45f-ceea-467a-9b0b-1d3a3f7a2c11"


@pytest.fixture()
def store(tmp_path):
    store = SQLiteCloseoutStore(str(tmp_path / "closeout.db"))
    yield store
    store.close()


# ── the terminal-state helper ──────────────────────────────────────────


def test_non_terminal_state_does_not_close_anything(store):
    closeout = EngagementCloseout(store=store, aee_manager=object())
    assert closeout_on_terminal_state(ENGAGEMENT, "scanning", closeout=closeout) is None
    assert store.latest(ENGAGEMENT) is None


@pytest.mark.parametrize("state,outcome", sorted(TERMINAL_OUTCOMES.items()))
def test_terminal_states_close_out_with_the_matching_outcome(store, state, outcome):
    # Pin the state machine: without it the step resolves the ambient database,
    # so a suite that happens to have an engine open transitions a synthetic
    # engagement and fails the closeout as partial.
    machine = DeferredStateMachine(resolved="reporting")
    closeout = EngagementCloseout(
        store=store,
        aee_manager=object(),
        journal=None,
        state_machine_factory=lambda _engagement_id: machine,
    )
    result = closeout_on_terminal_state(
        ENGAGEMENT, state, reason="phase finished", closeout=closeout
    )
    assert result is not None
    assert result.record.outcome == outcome
    assert result.record.reason == "phase finished"
    assert result.status == STATUS_COMPLETED
    assert machine.current_state in ("complete", "failed")


def test_failed_terminal_state_is_never_recorded_as_completion(store):
    closeout = EngagementCloseout(store=store, aee_manager=object(), journal=None)
    result = closeout_on_terminal_state(
        ENGAGEMENT,
        "failed",
        reason="Cancelled by operator",
        closeout=closeout,
    )
    assert result.record.outcome == "failed"
    assert "Cancelled by operator" in result.record.reason


def test_repeated_terminal_closeout_is_idempotent(store):
    closeout = EngagementCloseout(store=store, aee_manager=object(), journal=None)
    first = closeout_on_terminal_state(ENGAGEMENT, "complete", closeout=closeout)
    second = closeout_on_terminal_state(ENGAGEMENT, "complete", closeout=closeout)
    assert first.record.id == second.record.id
    assert second.already_closed is True
    assert len(store.history(ENGAGEMENT)) == 1


def test_terminal_closeout_never_raises(store, monkeypatch):
    class Exploding(EngagementCloseout):
        def run(self, *args, **kwargs):  # noqa: ARG002
            raise RuntimeError("cleanup exploded")

    assert (
        closeout_on_terminal_state(
            ENGAGEMENT, "failed", closeout=Exploding(store=store)
        )
        is None
    )


def test_unknown_state_name_closes_nothing(store):
    closeout = EngagementCloseout(store=store, aee_manager=object())
    assert closeout_on_terminal_state(ENGAGEMENT, "", closeout=closeout) is None
    assert closeout_on_terminal_state(ENGAGEMENT, "cancelling", closeout=closeout) is None


# ── state-machine hook (no database needed) ────────────────────────────


@pytest.fixture()
def machine(monkeypatch):
    """A state machine whose persistence and event emission are stubbed out."""
    import streaming
    from state_machine import EngagementStateMachine

    monkeypatch.setattr(streaming, "emit_state_change", lambda *a, **k: None)
    monkeypatch.setattr(
        EngagementStateMachine,
        "_persist_state_and_budget",
        lambda self, **kwargs: None,
    )
    return EngagementStateMachine(ENGAGEMENT, current_state="reporting")


def test_terminal_transition_triggers_closeout(machine, monkeypatch):
    calls = []
    monkeypatch.setattr(
        closeout_module,
        "closeout_on_terminal_state",
        lambda engagement_id, state, **kwargs: calls.append(
            (engagement_id, state, kwargs.get("reason"))
        ),
    )
    machine.transition("complete", "Report generated")
    assert calls == [(ENGAGEMENT, "complete", "Report generated")]


def test_non_terminal_transition_does_not_trigger_closeout(machine, monkeypatch):
    calls = []
    monkeypatch.setattr(
        closeout_module,
        "closeout_on_terminal_state",
        lambda *a, **k: calls.append(a),
    )
    machine.transition("paused", "operator pause")
    assert calls == []
    assert machine.current_state == "paused"


def test_transition_survives_a_closeout_failure(machine, monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("closeout unavailable")

    monkeypatch.setattr(closeout_module, "closeout_on_terminal_state", boom)
    machine.transition("complete", "Report generated")
    assert machine.current_state == "complete"


def test_failed_transition_from_a_non_reporting_phase_closes_out(monkeypatch):
    from state_machine import EngagementStateMachine

    monkeypatch.setattr(
        EngagementStateMachine,
        "_persist_state_and_budget",
        lambda self, **kwargs: None,
    )
    import streaming

    monkeypatch.setattr(streaming, "emit_state_change", lambda *a, **k: None)
    calls = []
    monkeypatch.setattr(
        closeout_module,
        "closeout_on_terminal_state",
        lambda engagement_id, state, **kwargs: calls.append((state, kwargs.get("reason"))),
    )
    recon_failure = EngagementStateMachine(ENGAGEMENT, current_state="recon")
    recon_failure.transition("failed", "recon failed: target unreachable")
    assert calls == [("failed", "recon failed: target unreachable")]


# ── engagement state resolution ────────────────────────────────────────


class DeferredStateMachine:
    """Resolves its state lazily, like the real machine does."""

    TRANSITIONS = {
        "reporting": ["complete", "failed", "paused"],
        "complete": [],
        "failed": [],
    }

    def __init__(self, resolved=None, error=None):
        self.current_state = None
        self._resolved = resolved
        self._error = error
        self.moves = []

    def _resolve_state_if_needed(self):
        if self._error is not None:
            raise RuntimeError(self._error)
        self.current_state = self._resolved

    def safe_transition(self, target, reason=""):
        if target not in self.TRANSITIONS.get(self.current_state, []):
            return False
        self.moves.append((target, reason))
        self.current_state = target
        return True


def test_unreadable_state_is_reported_not_guessed(store):
    machine = DeferredStateMachine(error="DATABASE_URL is not set")
    result = EngagementCloseout(
        store=store, aee_manager=object(), state_machine_factory=lambda _e: machine
    ).run(ENGAGEMENT, outcome="failed")
    step = next(s for s in result.record.steps if s["name"] == "engagement_state")
    assert step["status"] == "skipped"
    assert "unavailable" in step["detail"]["reason"]
    assert machine.moves == []


def test_resolved_non_terminal_state_is_transitioned(store):
    machine = DeferredStateMachine(resolved="reporting")
    result = EngagementCloseout(
        store=store, aee_manager=object(), state_machine_factory=lambda _e: machine
    ).run(ENGAGEMENT, outcome="completed")
    step = next(s for s in result.record.steps if s["name"] == "engagement_state")
    assert step["status"] == "completed"
    assert step["detail"]["to"] == "complete"


def test_resolved_terminal_state_is_not_overwritten(store):
    machine = DeferredStateMachine(resolved="complete")
    result = EngagementCloseout(
        store=store, aee_manager=object(), state_machine_factory=lambda _e: machine
    ).run(ENGAGEMENT, outcome="completed")
    step = next(s for s in result.record.steps if s["name"] == "engagement_state")
    assert step["status"] == "skipped"
    assert "already terminal" in step["detail"]["reason"]
    assert machine.moves == []


# ── task scaffolding hook ──────────────────────────────────────────────


class FakeState:
    def __init__(self, current):
        self.current_state = current


def test_task_hook_closes_out_when_the_engagement_is_terminal(store, monkeypatch):
    from tasks.base import _closeout_after_phase

    seen = []

    def fake_closeout(engagement_id, *, outcome, reason, run_key="final"):
        seen.append((engagement_id, outcome, reason))
        return EngagementCloseout(store=store).run(
            engagement_id, outcome=outcome, reason=reason, run_key=run_key
        )

    monkeypatch.setattr(closeout_module, "closeout_engagement", fake_closeout)

    _closeout_after_phase("recon", ENGAGEMENT, FakeState("failed"), interrupted=False)
    assert seen == [(ENGAGEMENT, "failed", "recon phase ended in state failed")]
    assert store.latest(ENGAGEMENT).outcome == "failed"


def test_a_task_that_ends_while_the_engagement_continues_is_not_closed(monkeypatch):
    from tasks.base import _closeout_after_phase

    calls = []
    monkeypatch.setattr(
        closeout_module, "closeout_engagement", lambda *a, **k: calls.append(a)
    )
    for state in ("scanning", "analyzing", "reporting", "paused"):
        _closeout_after_phase("scan", ENGAGEMENT, FakeState(state))
    assert calls == []


def test_a_cancelled_task_is_not_reported_as_success(store, monkeypatch):
    from tasks.base import _closeout_after_phase

    monkeypatch.setattr(
        closeout_module,
        "closeout_engagement",
        lambda engagement_id, *, outcome, reason, run_key="final": (
            EngagementCloseout(store=store).run(
                engagement_id, outcome=outcome, reason=reason, run_key=run_key
            )
        ),
    )
    _closeout_after_phase("recon", ENGAGEMENT, FakeState("failed"), interrupted=True)
    record = store.latest(ENGAGEMENT)
    assert record.outcome == "failed"
    assert "interrupted" in record.reason


def test_task_hook_never_raises_and_never_masks_the_task_result(monkeypatch):
    from tasks.base import _closeout_after_phase

    def boom(*_a, **_k):
        raise RuntimeError("closeout store down")

    monkeypatch.setattr(closeout_module, "closeout_engagement", boom)
    _closeout_after_phase("report", ENGAGEMENT, FakeState("complete"))


def test_task_hook_without_state_does_nothing(monkeypatch):
    from tasks.base import _closeout_after_phase

    calls = []
    monkeypatch.setattr(
        closeout_module, "closeout_engagement", lambda *a, **k: calls.append(a)
    )
    _closeout_after_phase("report", ENGAGEMENT, None)
    assert calls == []


# ── read-only journal access has no process-wide side effect ───────────


def test_closeout_read_does_not_take_ownership_of_the_process_journal(tmp_path, monkeypatch):
    """A teardown read must not change the journal a running worker resolves.

    Regression: closeout used the process-wide factory, which cached an instance
    pointed at the first path it saw. A later, unrelated reader then resolved
    that cached journal instead of its own configuration.
    """
    from agent import continuity_repository as repository

    monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(tmp_path / "journal.db"))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
    repository.reset_continuity_journal()

    store = SQLiteCloseoutStore(str(tmp_path / "closeout.db"))
    EngagementCloseout(store=store, aee_manager=object(), journal=None).run(
        ENGAGEMENT, outcome="failed"
    )
    store.close()

    monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(tmp_path / "fallback.db"))
    journal = repository.get_continuity_journal()
    try:
        assert journal.db_path == str(tmp_path / "fallback.db")
    finally:
        repository.reset_continuity_journal()


def test_pre_gate_actions_reader_does_not_take_ownership(tmp_path, monkeypatch):
    from agent import continuity_repository as repository
    from runtime import pre_gate

    monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(tmp_path / "journal.db"))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
    repository.reset_continuity_journal()

    assert pre_gate.default_actions_reader(ENGAGEMENT) == []

    monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(tmp_path / "other.db"))
    journal = repository.get_continuity_journal()
    try:
        assert journal.db_path == str(tmp_path / "other.db")
    finally:
        repository.reset_continuity_journal()


# ── terminal outcome mapping ───────────────────────────────────────────


def test_only_complete_maps_to_completed():
    assert TERMINAL_OUTCOMES == {"complete": "completed", "failed": "failed"}
    assert set(TERMINAL_OUTCOMES.values()) == {"completed", "failed"}
