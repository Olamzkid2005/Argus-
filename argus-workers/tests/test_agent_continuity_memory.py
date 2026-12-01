"""Tests for reconstructed ReAct continuity memory (stage 2).

The properties under test are the ones a resumed engagement depends on: the
cursor advances only over events that were actually reduced, a pass never
chases a moving journal tail, interrupted work resumes from its own saved
cursor, replay cannot duplicate state, and a snapshot is never stored apart
from the sequence it covers.

Most cases run on SQLite (fast, isolated). The backend-specific ones run
against the real PostgreSQL server from `pg_dsn`, because the upsert that
refuses a backwards cursor and the JSONB snapshot storage are database
behaviour, not Python behaviour.
"""

from __future__ import annotations

import json
import sqlite3
from uuid import uuid4

import pytest

from agent.continuity_context import ContextReconstructor
from agent.continuity_memory import (
    ContinuityMemory,
    ContinuityMemoryError,
    EngagementMemory,
    apply_event,
    get_memory_store,
    reset_memory_store,
)
from agent.continuity_repository import (
    AGENT_PAUSED,
    AGENT_STARTED,
    CONTEXT_COMPACTED,
    CONTEXT_SUBMITTED,
    HYPOTHESIS_RECORDED,
    LLM_DECISION,
    OBSERVATION_RECORDED,
    TOOL_COMPLETED,
    TOOL_STARTED,
    ContinuityEvent,
    ContinuityUnavailable,
    SQLiteContinuityJournal,
)
from tests.continuity_support import (
    CONTINUITY_EMPTY_SCHEMA,
    TEST_ENGAGEMENT_PREFIX,
    active_dsn,
    with_options,
)

ENGAGEMENT = "ENG-1"


@pytest.fixture()
def journal(tmp_path):
    store = SQLiteContinuityJournal(str(tmp_path / "continuity.db"))
    yield store
    store.close()


@pytest.fixture()
def memory_store(tmp_path):
    store = get_memory_store(str(tmp_path / "memory.db"), force_backend="sqlite")
    yield store
    reset_memory_store()


@pytest.fixture()
def memory(journal, memory_store):
    return ContinuityMemory(journal, memory_store)


def seed_engagement(journal, engagement_id: str = ENGAGEMENT) -> None:
    """Journal one realistic engagement: recon done, access control in flight."""
    journal.append(
        engagement_id,
        AGENT_STARTED,
        phase="recon",
        session_id="s-1",
        payload={"objective": "assess the API"},
    )
    journal.append(engagement_id, CONTEXT_SUBMITTED, phase="recon", payload={"iteration": 1})
    journal.append(
        engagement_id,
        LLM_DECISION,
        phase="recon",
        action_id="a-1",
        tool="endpoint_discovery",
        payload={"reasoning": "map the surface", "arguments": {"target": "https://api.test"}},
    )
    journal.append(
        engagement_id,
        TOOL_STARTED,
        phase="recon",
        action_id="a-1",
        tool="endpoint_discovery",
        payload={"arguments": {"target": "https://api.test"}},
    )
    journal.append(
        engagement_id,
        TOOL_COMPLETED,
        phase="recon",
        action_id="a-1",
        tool="endpoint_discovery",
        payload={"success": True, "summary": "found 2 endpoints", "finding_count": 0},
    )
    journal.append(
        engagement_id,
        OBSERVATION_RECORDED, action_id="a-111",
        phase="recon",
        payload={
            "kind": "endpoint",
            "value": "https://api.test/api/users",
            "source_tool": "endpoint_discovery",
        },
    )
    journal.append(
        engagement_id,
        OBSERVATION_RECORDED, action_id="a-121",
        phase="recon",
        payload={
            "kind": "endpoint",
            "value": "https://api.test/api/accounts/{id}",
            "source_tool": "endpoint_discovery",
        },
    )
    journal.append(
        engagement_id,
        OBSERVATION_RECORDED, action_id="a-131",
        phase="recon",
        payload={"kind": "finding", "value": "Missing rate limit on login", "source_tool": "nuclei"},
    )
    journal.append(
        engagement_id,
        HYPOTHESIS_RECORDED,
        phase="recon",
        payload={
            "hypothesis": "BOLA on /api/accounts/{id}",
            "status": "active",
            "confidence": 0.6,
            "evidence": ["account ids are sequential"],
        },
    )
    journal.append(
        engagement_id,
        LLM_DECISION,
        phase="api_testing",
        action_id="a-2",
        tool="browser_security_operator",
        payload={"reasoning": "verify access control"},
    )
    journal.append(
        engagement_id,
        TOOL_STARTED,
        phase="api_testing",
        action_id="a-2",
        tool="browser_security_operator",
        payload={"arguments": {"target": "https://api.test/api/accounts/1"}},
    )
    journal.append(
        engagement_id,
        AGENT_PAUSED,
        phase="api_testing",
        action_id="a-2",
        tool="browser_security_operator",
        payload={"reason": "worker lost"},
    )


# --- Full reconstruction ----------------------------------------------------


def test_reconstructs_the_whole_engagement(memory, journal):
    seed_engagement(journal)

    result = memory.reconstruct(ENGAGEMENT)
    state = result.memory

    assert result.incomplete is False
    assert state.objective == "assess the API"
    assert state.current_phase == "api_testing"
    assert state.executed_tools == ["endpoint_discovery", "browser_security_operator"]
    assert [action["action_id"] for action in state.completed_actions] == ["a-1"]
    assert [action["action_id"] for action in state.incomplete_actions] == ["a-2"]
    assert state.discovered_endpoints == [
        "https://api.test/api/users",
        "https://api.test/api/accounts/{id}",
    ]
    assert state.active_hypotheses[0]["hypothesis"] == "BOLA on /api/accounts/{id}"
    assert state.paused["reason"] == "worker lost"
    assert state.last_decision["tool"] == "browser_security_operator"
    assert state.next_intended_action["action_id"] == "a-2"
    # An observation is a report, not a proof.
    assert state.unverified_findings and not state.confirmed_findings


def test_cursor_covers_every_applied_event(memory, journal):
    seed_engagement(journal)
    total = journal.last_sequence(ENGAGEMENT)

    result = memory.reconstruct(ENGAGEMENT)

    assert result.from_sequence == 0
    assert result.high_water_mark == total
    assert result.events_applied == total
    assert result.covered_through_sequence == total
    assert result.memory.last_event_sequence == total


def test_incremental_reconstruction_only_applies_new_events(memory, journal):
    seed_engagement(journal)
    first = memory.reconstruct(ENGAGEMENT)
    before = journal.last_sequence(ENGAGEMENT)

    journal.append(
        ENGAGEMENT,
        TOOL_COMPLETED,
        phase="api_testing",
        action_id="a-2",
        tool="browser_security_operator",
        payload={"success": True, "summary": "200 for another user's account"},
    )
    journal.append(
        ENGAGEMENT,
        OBSERVATION_RECORDED, action_id="a-227",
        phase="api_testing",
        payload={"kind": "finding", "value": "Broken object level authorization", "verification_status": "CONFIRMED", "proof_status": "REPRODUCED", "verifier": "finding_verifier"},
    )

    second = memory.reconstruct(ENGAGEMENT)

    assert second.from_sequence == before
    assert second.events_applied == 2
    assert second.covered_through_sequence == before + 2
    # The paused action is now resolved and the finding is recorded as verified.
    assert second.memory.incomplete_actions == []
    assert second.memory.confirmed_findings[0]["title"] == "Broken object level authorization"
    assert second.memory.objective == first.memory.objective


def test_repeated_reconstruction_produces_no_duplicate_state(memory_store, tmp_path):
    journal = SQLiteContinuityJournal(str(tmp_path / "c2.db"))
    seed_engagement(journal)
    memory = ContinuityMemory(journal, memory_store)

    first = memory.reconstruct(ENGAGEMENT)
    second = memory.reconstruct(ENGAGEMENT)
    # And a brand-new process, reading only the journal, must agree.
    fresh = ContinuityMemory(journal, None).reconstruct(ENGAGEMENT)

    assert second.events_applied == 0
    assert first.memory.to_dict() == second.memory.to_dict() == fresh.memory.to_dict()
    assert len(second.memory.completed_actions) == 1
    assert len(second.memory.incomplete_actions) == 1
    assert len(second.memory.discovered_endpoints) == 2
    journal.close()


# --- High-water mark --------------------------------------------------------


class _LateWriter:
    """A journal that appends an event while reconstruction is reading.

    This is the race the high-water mark exists for: a worker keeps writing
    while a recovery pass is in progress. The pass must stop at the boundary it
    captured and leave the new event to the next pass, rather than chasing it.
    """

    def __init__(self, journal, late_event: ContinuityEvent):
        self._journal = journal
        self._late_event = late_event
        self.appended = False

    def last_sequence(self, engagement_id: str) -> int:
        return self._journal.last_sequence(engagement_id)

    def events(self, engagement_id: str, **kwargs):
        if not self.appended:
            self.appended = True
            self._journal.append(
                engagement_id,
                OBSERVATION_RECORDED, action_id="a-285",
                payload={"kind": "failure", "value": "late write during reconstruction"},
            )
            self._late_event = self._journal.events(engagement_id)[-1]
        return self._journal.events(engagement_id, **kwargs)


def test_a_pass_stops_at_the_high_water_mark_it_captured(journal, memory_store):
    seed_engagement(journal)
    hwm = journal.last_sequence(ENGAGEMENT)
    late_writer = _LateWriter(journal, ContinuityEvent("", 0, ""))
    memory = ContinuityMemory(late_writer, memory_store)

    first = memory.reconstruct(ENGAGEMENT)

    assert first.high_water_mark == hwm
    assert first.covered_through_sequence == hwm
    assert first.events_applied == hwm
    assert all(
        item["sequence"] <= hwm
        for item in first.memory.observations
    )
    assert all(item["sequence"] <= hwm for item in first.memory.failed_approaches)
    assert journal.last_sequence(ENGAGEMENT) == hwm + 1

    second = memory.reconstruct(ENGAGEMENT)
    assert second.events_applied == 1
    assert second.covered_through_sequence == hwm + 1
    assert any("late write" in item["reason"] for item in second.memory.failed_approaches)


# --- Interruption and corrupt events ---------------------------------------


def test_interrupted_reconstruction_resumes_from_its_saved_cursor(journal, memory_store):
    seed_engagement(journal)
    total = journal.last_sequence(ENGAGEMENT)

    first = ContinuityMemory(journal, memory_store, max_events_per_pass=3).reconstruct(ENGAGEMENT)

    assert first.events_applied == 3
    assert first.covered_through_sequence == 3
    assert first.incomplete is True
    assert "pass limit" in first.problems[0]
    assert memory_store.load(ENGAGEMENT).covered_through_sequence == 3

    resumed = ContinuityMemory(journal, memory_store).reconstruct(ENGAGEMENT)

    assert resumed.from_sequence == 3
    assert resumed.events_applied == total - 3
    assert resumed.covered_through_sequence == total
    assert resumed.incomplete is False
    assert resumed.memory.paused["reason"] == "worker lost"


def _insert_raw_event(db_path: str, engagement_id: str, sequence: int, event_type: str) -> None:
    """Write a journal row the repository would have rejected.

    This is how a corrupt row or an event from a newer writer reaches an older
    reconstructor: it is in the table, but its shape is unknown here.
    """
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "INSERT INTO agent_continuity_events (engagement_id, sequence, event_type,"
            " phase, session_id, action_id, tool, payload, recorded_at)"
            " VALUES (?, ?, ?, '', '', '', '', '{}', '2026-01-01T00:00:00+00:00')",
            (engagement_id, sequence, event_type),
        )


def test_events_are_never_skipped_when_one_cannot_be_reduced(tmp_path):
    db_path = str(tmp_path / "corrupt.db")
    journal = SQLiteContinuityJournal(db_path)
    memory_store = get_memory_store(str(tmp_path / "corrupt-memory.db"), force_backend="sqlite")
    try:
        journal.append(ENGAGEMENT, AGENT_STARTED, payload={"objective": "assess"})
        journal.append(ENGAGEMENT, TOOL_STARTED, action_id="a-361", tool="nuclei")
        journal.append(ENGAGEMENT, TOOL_COMPLETED, action_id="a-362", tool="nuclei", payload={"success": True})
        _insert_raw_event(db_path, ENGAGEMENT, 4, "quantum_decision")
        journal.append(ENGAGEMENT, TOOL_STARTED, action_id="a-364", tool="zap")

        strict = ContinuityMemory(journal, memory_store).reconstruct(ENGAGEMENT)

        # The cursor stops before the event it could not reduce, so the next
        # pass sees it again instead of skipping past it.
        assert strict.covered_through_sequence == 3
        assert strict.incomplete is True
        assert "unrecognised event type 'quantum_decision'" in strict.problems[0]
        assert memory_store.load(ENGAGEMENT).covered_through_sequence == 3

        # An operator can opt into moving past unknown events explicitly, and
        # the gap stays recorded in the memory's problem list.
        forward = ContinuityMemory(
            journal, memory_store, allow_unknown_events=True
        ).reconstruct(ENGAGEMENT)
        assert forward.covered_through_sequence == 5
        assert forward.memory.executed_tools == ["nuclei", "zap"]
    finally:
        journal.close()
        reset_memory_store()


def test_compaction_keeps_unfinished_work_and_never_deletes_history(journal, memory_store):
    seed_engagement(journal)
    total = journal.last_sequence(ENGAGEMENT)
    journal.append(
        ENGAGEMENT,
        CONTEXT_COMPACTED,
        payload={
            "summary": "recon complete; access-control testing interrupted",
            "covered_through_sequence": total,
        },
    )

    result = ContinuityMemory(journal, memory_store).reconstruct(ENGAGEMENT)

    assert result.memory.compaction_summaries[0]["covered_through_sequence"] == total
    assert [action["action_id"] for action in result.memory.incomplete_actions] == ["a-2"]
    assert result.memory.paused["reason"] == "worker lost"
    # Compaction adds a summary event; it never removes the events it covers.
    assert len(journal.events(ENGAGEMENT)) == total + 1


def test_missing_journal_data_is_reported_as_incomplete(memory, memory_store):
    result = memory.reconstruct("ENG-never-existed")

    assert result.incomplete is True
    assert result.events_applied == 0
    assert result.high_water_mark == 0
    assert "no journal events" in result.problems[0]
    assert memory_store.load("ENG-never-existed") is None


def test_secrets_do_not_reappear_in_reconstructed_context(journal, memory_store):
    token = "s3cr3t-session-token"
    seed_engagement(journal)
    journal.append(
        ENGAGEMENT,
        TOOL_STARTED,
        phase="api_testing",
        action_id="a-3",
        tool="browser_security_operator",
        payload={
            "arguments": {"password": "hunter2", "headers": {"Authorization": "Bearer abc"}},
            "note": f"cookie {token}",
        },
        secrets=[token],
    )

    result = ContinuityMemory(journal, memory_store).reconstruct(ENGAGEMENT)
    packet = ContextReconstructor().render(result)

    for secret in ("hunter2", "abc", token):
        assert secret not in json.dumps(result.memory.to_dict())
        assert secret not in packet


# --- Snapshot persistence ---------------------------------------------------


def test_snapshot_and_cursor_are_stored_together(memory_store, tmp_path):
    snapshot = EngagementMemory(
        engagement_id=ENGAGEMENT, objective="assess", covered_through_sequence=7
    )
    memory_store.save(snapshot)

    loaded = memory_store.load(ENGAGEMENT)

    assert loaded is not None
    assert loaded.covered_through_sequence == 7
    with sqlite3.connect(str(tmp_path / "memory.db")) as conn:
        row = conn.execute(
            "SELECT covered_through_sequence, snapshot FROM agent_continuity_memory"
            " WHERE engagement_id = ?",
            (ENGAGEMENT,),
        ).fetchone()
    assert row[0] == 7
    assert json.loads(row[1])["covered_through_sequence"] == 7


def test_store_refuses_to_move_the_cursor_backwards(memory_store):
    memory_store.save(
        EngagementMemory(engagement_id=ENGAGEMENT, objective="assess", covered_through_sequence=5)
    )

    with pytest.raises(ContinuityMemoryError, match="backwards"):
        memory_store.save(
            EngagementMemory(engagement_id=ENGAGEMENT, objective="assess", covered_through_sequence=3)
        )

    assert memory_store.load(ENGAGEMENT).covered_through_sequence == 5


def test_apply_event_reports_reduction_problems():
    memory = EngagementMemory(engagement_id=ENGAGEMENT)

    assert apply_event(memory, ContinuityEvent(ENGAGEMENT, 1, "from_the_future")) is not None
    assert apply_event(memory, ContinuityEvent(ENGAGEMENT, 2, AGENT_STARTED, payload={})) is None
    # Memory is untouched by a failed reduction.
    assert memory.covered_through_sequence == 0


# --- Idempotent appends -----------------------------------------------------


def test_idempotency_key_makes_retries_one_logical_event(journal):
    first = journal.append(
        ENGAGEMENT, TOOL_STARTED, action_id="a-492", tool="nuclei", idempotency_key="attempt-1"
    )
    retry = journal.append(
        ENGAGEMENT, TOOL_STARTED, action_id="a-495", tool="nuclei", idempotency_key="attempt-1"
    )
    other = journal.append(
        ENGAGEMENT, TOOL_STARTED, action_id="a-498", tool="zap", idempotency_key="attempt-2"
    )

    assert retry.sequence == first.sequence == 1
    assert other.sequence == 2
    assert journal.count(ENGAGEMENT) == 2


def test_idempotency_key_does_not_apply_across_engagements(journal):
    journal.append("ENG-A", TOOL_STARTED, action_id="a-507", tool="nuclei", idempotency_key="shared")
    journal.append("ENG-B", TOOL_STARTED, action_id="a-508", tool="nuclei", idempotency_key="shared")

    assert journal.count("ENG-A") == 1
    assert journal.count("ENG-B") == 1


# --- Real PostgreSQL --------------------------------------------------------


@pytest.fixture()
def pg_memory(pg_dsn):
    with active_dsn(pg_dsn):
        from agent.continuity_repository import PostgresContinuityJournal

        journal = PostgresContinuityJournal()
        store = get_memory_store(force_backend="postgres")
        yield journal, store


def test_postgres_reconstruction_matches_the_journal(pg_memory):
    journal, store = pg_memory
    engagement_id = f"{TEST_ENGAGEMENT_PREFIX}{uuid4().hex}"
    seed_engagement(journal, engagement_id)

    result = ContinuityMemory(journal, store).reconstruct(engagement_id)

    assert result.incomplete is False
    assert result.covered_through_sequence == journal.last_sequence(engagement_id)
    assert result.memory.objective == "assess the API"
    assert [action["action_id"] for action in result.memory.incomplete_actions] == ["a-2"]
    assert result.memory.discovered_endpoints[0] == "https://api.test/api/users"
    # The snapshot came back through JSONB, not from the in-memory object.
    reloaded = store.load(engagement_id)
    assert reloaded.to_dict() == result.memory.to_dict()


def test_postgres_incremental_reconstruction_and_replay(pg_dsn, pg_memory):
    journal, store = pg_memory
    engagement_id = f"{TEST_ENGAGEMENT_PREFIX}{uuid4().hex}"
    seed_engagement(journal, engagement_id)
    memory = ContinuityMemory(journal, store)
    first = memory.reconstruct(engagement_id)

    journal.append(
        engagement_id,
        TOOL_COMPLETED,
        action_id="a-2",
        tool="browser_security_operator",
        payload={"success": True, "summary": "200 for another account", "verification": {"proved": False}},
    )
    second = memory.reconstruct(engagement_id)

    assert second.from_sequence == first.covered_through_sequence
    assert second.events_applied == 1
    assert second.memory.incomplete_actions == []
    assert second.memory.verification_results[0]["proved"] is False

    replay = memory.reconstruct(engagement_id)
    assert replay.events_applied == 0
    assert replay.memory.to_dict() == second.memory.to_dict()


def test_postgres_store_refuses_a_backwards_cursor(pg_dsn, pg_memory):
    _, store = pg_memory
    engagement_id = f"{TEST_ENGAGEMENT_PREFIX}{uuid4().hex}"
    store.save(EngagementMemory(engagement_id=engagement_id, covered_through_sequence=9))

    with pytest.raises(ContinuityMemoryError, match="backwards"):
        store.save(EngagementMemory(engagement_id=engagement_id, covered_through_sequence=2))

    assert store.load(engagement_id).covered_through_sequence == 9


def test_postgres_idempotency_key_survives_a_lost_response(pg_dsn, pg_memory):
    journal, _ = pg_memory
    engagement_id = f"{TEST_ENGAGEMENT_PREFIX}{uuid4().hex}"

    committed = journal.append(
        engagement_id, TOOL_STARTED, action_id="a-586", tool="nuclei", idempotency_key="retry-me"
    )
    retried = journal.append(
        engagement_id, TOOL_STARTED, action_id="a-589", tool="nuclei", idempotency_key="retry-me"
    )

    assert retried.sequence == committed.sequence
    assert journal.count(engagement_id) == 1


def test_postgres_missing_memory_table_fails_clearly(pg_dsn):
    empty_dsn = with_options(pg_dsn, f"-csearch_path%3D{CONTINUITY_EMPTY_SCHEMA}")
    with active_dsn(empty_dsn):
        store = get_memory_store(force_backend="postgres")
        with pytest.raises(ContinuityUnavailable) as error:
            store.save(EngagementMemory(engagement_id="ENG-x", covered_through_sequence=1))
        assert "045_agent_continuity_memory.sql" in str(error.value)
        with pytest.raises(ContinuityUnavailable):
            store.load("ENG-x")
