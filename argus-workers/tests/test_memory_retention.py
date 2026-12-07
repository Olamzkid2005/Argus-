"""Tests for Phase 3 memory retention (the only deletion Phase 3 allows).

The property that matters is not "pruning works" but "pruning cannot destroy
something that cannot be rebuilt". So these tests check the guards as hard as the
happy path: a dry run deletes nothing, an unconfirmed apply refuses, a journal
that cannot be read blocks deletion, the newest snapshot is never removed, and
the journal is byte-for-byte untouched afterwards.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from agent.continuity_compactor import (
    SNAPSHOT_SCHEMA_VERSION,
    CompactionSnapshot,
    ContinuityCompactor,
    get_snapshot_store,
)
from agent.continuity_memory import ContinuityUnavailable
from agent.continuity_repository import (
    AGENT_STARTED,
    OBSERVATION_RECORDED,
    SQLiteContinuityJournal,
)
from agent.memory_invalidation import InvalidationError
from agent.memory_invalidation_store import (
    get_invalidation_store,
)
from agent.memory_retention import MemoryRetention
from tests.test_memory_cold_reader import (
    ENGAGEMENT,
    scope_reference,
)

EVENTS = 6


@pytest.fixture()
def db_path(tmp_path):
    return str(tmp_path / "continuity.db")


def seed_snapshots(path: str, count: int = EVENTS) -> list[int]:
    """Append events and compact after each one, producing distinct snapshots."""
    journal = SQLiteContinuityJournal(path)
    snapshot_store = get_snapshot_store(path, force_backend="sqlite")
    sequences: list[int] = []
    try:
        journal.append(
            ENGAGEMENT,
            AGENT_STARTED,
            payload={
                "objective": "Assess example.com",
                "continuity_id": "RUN-1",
                "scope_reference": scope_reference(),
            },
        )
        compactor = ContinuityCompactor(journal, snapshot_store)
        for index in range(count):
            journal.append(
                ENGAGEMENT,
                OBSERVATION_RECORDED,
                action_id=f"act-seed-{index}",
                payload={"kind": "endpoint", "value": f"https://example.com/{index}"},
            )
            result = compactor.compact(
                ENGAGEMENT, scope_reference=scope_reference(), force=True
            )
            sequences.append(result.snapshot.covered_through_sequence)
    finally:
        snapshot_store.close()
        journal.close()
    return sequences


def add_older_schema_version(path: str, sequence: int) -> None:
    """Store a second schema version of one sequence, as an upgrade would."""
    store = get_snapshot_store(path, force_backend="sqlite")
    try:
        original = store.get(ENGAGEMENT, sequence, SNAPSHOT_SCHEMA_VERSION)
        assert original is not None
        store.save(
            CompactionSnapshot(
                engagement_id=original.engagement_id,
                covered_through_sequence=original.covered_through_sequence,
                schema_version=SNAPSHOT_SCHEMA_VERSION - 1,
                memory=dict(original.memory),
                experiments=list(original.experiments),
                authorization=dict(original.authorization),
                covered_event_count=original.covered_event_count,
            )
        )
    finally:
        store.close()


def retention(path: str, *, keep: int = 3) -> MemoryRetention:
    return MemoryRetention(
        keep=keep,
        journal_factory=lambda: SQLiteContinuityJournal(path),
        snapshot_store=get_snapshot_store(path, force_backend="sqlite"),
        store=get_invalidation_store(path, force_backend="sqlite"),
    )


def snapshots_in(path: str) -> list[tuple[int, int]]:
    store = get_snapshot_store(path, force_backend="sqlite")
    try:
        return store.sequences(ENGAGEMENT)
    finally:
        store.close()


def journal_events(path: str) -> int:
    journal = SQLiteContinuityJournal(path)
    try:
        return journal.last_sequence(ENGAGEMENT)
    finally:
        journal.close()


def test_plan_is_read_only_and_reports_nothing_to_prune_inside_the_window(db_path):
    seed_snapshots(db_path, count=3)
    before = snapshots_in(db_path)

    plan = retention(db_path, keep=3).plan(ENGAGEMENT)

    assert not plan.blocked
    assert not plan.prunable
    assert plan.prune_sequences == ()
    assert plan.deletes_journal is False
    assert plan.deletes_memory_entries is False
    assert snapshots_in(db_path) == before


def test_plan_names_the_superseded_sequences(db_path):
    seed_snapshots(db_path, count=5)
    stored = snapshots_in(db_path)
    plan = retention(db_path, keep=2).plan(ENGAGEMENT)

    assert plan.prunable
    assert len(plan.keep_sequences) == 2
    assert plan.prune_sequences
    assert set(plan.prune_sequences) == {
        seq for seq, _ in stored[2:]
    }


def test_apply_without_confirm_deletes_nothing(db_path):
    seed_snapshots(db_path, count=5)
    before = snapshots_in(db_path)

    result = retention(db_path, keep=2).apply(ENGAGEMENT)

    assert not result.applied
    assert result.deleted == ()
    assert any("confirm=True" in problem for problem in result.problems)
    assert snapshots_in(db_path) == before


def test_apply_prunes_only_superseded_snapshots_and_keeps_the_newest(db_path):
    seed_snapshots(db_path, count=5)
    before = snapshots_in(db_path)
    keep = 2

    result = retention(db_path, keep=keep).apply(ENGAGEMENT, confirm=True)

    assert result.applied
    after = snapshots_in(db_path)
    assert len(after) == keep
    # The newest snapshot survives and is still the one a resume would restore.
    assert after[0] == before[0]
    assert set(after) == set(before[:keep])
    assert set(result.deleted) == set(before[keep:])


def test_pruning_never_touches_the_journal(db_path):
    seed_snapshots(db_path, count=5)
    events_before = journal_events(db_path)

    retention(db_path, keep=1).apply(ENGAGEMENT, confirm=True)

    assert journal_events(db_path) == events_before


def test_a_prune_records_the_plan_and_the_completed_deletion_separately(db_path):
    seed_snapshots(db_path, count=5)
    r = retention(db_path, keep=2)
    result = r.apply(ENGAGEMENT, confirm=True)

    history = r.history(ENGAGEMENT)
    assert result.plan_record_id and result.completion_record_id
    assert result.plan_record_id != result.completion_record_id

    plan = next(item for item in history if item["id"] == result.plan_record_id)
    assert plan["action"] == "plan"
    assert plan["deleted"] == 0, "nothing had been removed when the plan was written"
    assert sorted(json.loads(plan["pruned_sequences"])) == sorted(
        result.plan.prune_sequences
    )

    completion = next(
        item for item in history if item["id"] == result.completion_record_id
    )
    assert completion["action"] == "prune"
    assert completion["deleted"] == len(result.deleted)
    assert sorted(json.loads(completion["pruned_sequences"])) == sorted(
        seq for seq, _ in result.deleted
    )


def test_a_worker_that_loses_the_race_reports_no_prune(db_path):
    """Another worker removing the rows first must not be reported as applied."""
    seed_snapshots(db_path, count=5)

    class LosingStore:
        backend = "sqlite"

        def __init__(self, inner):
            self.inner = inner

        def sequences(self, engagement_id):
            return self.inner.sequences(engagement_id)

        def latest(self, engagement_id):
            return self.inner.latest(engagement_id)

        def delete_sequences(self, engagement_id, sequences):
            # Worker B prunes the same generations first, then our attempt
            # removes nothing.
            self.inner.delete_sequences(engagement_id, sequences)
            return self.inner.delete_sequences(engagement_id, sequences)

        def close(self):
            self.inner.close()

    r = MemoryRetention(
        keep=2,
        journal_factory=lambda: SQLiteContinuityJournal(db_path),
        snapshot_store=LosingStore(
            get_snapshot_store(db_path, force_backend="sqlite")
        ),
        store=get_invalidation_store(db_path, force_backend="sqlite"),
    )

    result = r.apply(ENGAGEMENT, confirm=True)

    assert not result.applied
    assert result.deleted == ()
    assert result.completion_record_id == "", "no prune happened, so none is recorded"
    assert any("removed nothing" in problem for problem in result.problems)

    history = r.history(ENGAGEMENT)
    assert [item["action"] for item in history] == ["plan"]
    assert history[0]["deleted"] == 0


def test_a_completion_record_failure_does_not_hide_the_deletion(db_path):
    """The prune happened; the report must say so and name the missing record."""
    from agent.memory_invalidation_store import InvalidationStoreUnavailable

    seed_snapshots(db_path, count=5)

    class RecordingStore:
        backend = "sqlite"

        def __init__(self):
            self.real = get_invalidation_store(db_path, force_backend="sqlite")
            self.actions = []

        def record_retention(self, *args, **kwargs):
            self.actions.append(kwargs["action"])
            if kwargs["action"] == "prune":
                raise InvalidationStoreUnavailable("disk full")
            return self.real.record_retention(*args, **kwargs)

        def retention_history(self, engagement_id, *, limit=100):
            return self.real.retention_history(engagement_id, limit=limit)

        def close(self):
            self.real.close()

    store = RecordingStore()
    r = MemoryRetention(
        keep=2,
        journal_factory=lambda: SQLiteContinuityJournal(db_path),
        snapshot_store=get_snapshot_store(db_path, force_backend="sqlite"),
        store=store,
    )

    result = r.apply(ENGAGEMENT, confirm=True)

    assert result.applied, "the rows were removed, so the pass applied a prune"
    assert result.deleted
    assert result.completion_record_id == ""
    assert any("completion record could not be written" in p for p in result.problems)
    assert store.actions == ["plan", "prune"]


def test_an_unreadable_journal_blocks_deletion_entirely(db_path):
    seed_snapshots(db_path, count=5)
    before = snapshots_in(db_path)

    class BrokenJournal:
        backend = "broken"

        def last_sequence(self, engagement_id):
            raise ContinuityUnavailable("journal schema is missing")

        def close(self):
            return None

    from agent.memory_invalidation_store import get_invalidation_store as store_for

    r = MemoryRetention(
        keep=2,
        journal_factory=lambda: BrokenJournal(),
        snapshot_store=get_snapshot_store(db_path, force_backend="sqlite"),
        store=store_for(db_path, force_backend="sqlite"),
    )
    result = r.apply(ENGAGEMENT, confirm=True)

    assert not result.applied
    assert result.deleted == ()
    assert any("cannot be read" in problem for problem in result.problems)
    assert snapshots_in(db_path) == before


def test_an_empty_journal_blocks_deletion_because_nothing_could_be_rebuilt(db_path):
    seed_snapshots(db_path, count=2)
    # Seed snapshots for a different engagement whose journal stays empty.
    plan = retention(db_path, keep=1).plan("ENG-no-journal")
    assert plan.blocked
    assert "no events" in plan.blocked_reason

    result = retention(db_path, keep=1).apply("ENG-no-journal", confirm=True)
    assert not result.applied


def test_a_failed_audit_write_prevents_deletion(db_path):
    from agent.memory_invalidation_store import InvalidationStoreUnavailable

    seed_snapshots(db_path, count=5)
    before = snapshots_in(db_path)

    class BrokenStore:
        backend = "broken"

        def record_retention(self, *args, **kwargs):
            raise InvalidationStoreUnavailable("disk full")

    r = MemoryRetention(
        keep=2,
        journal_factory=lambda: SQLiteContinuityJournal(db_path),
        snapshot_store=get_snapshot_store(db_path, force_backend="sqlite"),
        store=BrokenStore(),
    )
    result = r.apply(ENGAGEMENT, confirm=True)

    assert not result.applied
    assert result.deleted == ()
    assert any("nothing was deleted" in problem for problem in result.problems)
    assert snapshots_in(db_path) == before


def test_retention_requires_a_positive_keep():
    with pytest.raises(InvalidationError):
        MemoryRetention(keep=0)
    with pytest.raises(ValueError):
        MemoryRetention(keep=2).plan("")


def test_pruning_with_nothing_outside_the_window_reports_it(db_path):
    seed_snapshots(db_path, count=2)
    result = retention(db_path, keep=3).apply(ENGAGEMENT, confirm=True)
    assert not result.applied
    assert any("nothing to prune" in problem for problem in result.problems)


def test_retention_counts_generations_not_schema_version_rows(db_path):
    """Two rows of one sequence are one snapshot generation, not two."""
    seed_snapshots(db_path, count=3)
    stored = snapshots_in(db_path)
    middle = stored[1][0]
    add_older_schema_version(db_path, middle)

    plan = retention(db_path, keep=3).plan(ENGAGEMENT)

    assert plan.keep_sequences == (stored[0][0], middle, stored[2][0])
    assert plan.prune_sequences == ()
    result = retention(db_path, keep=3).apply(ENGAGEMENT, confirm=True)
    assert not result.applied
    assert len(snapshots_in(db_path)) == len(stored) + 1


def test_delete_superseded_keeps_every_schema_version_of_a_retained_sequence(db_path):
    seed_snapshots(db_path, count=3)
    stored = snapshots_in(db_path)
    oldest = stored[-1][0]
    add_older_schema_version(db_path, oldest)

    store = get_snapshot_store(db_path, force_backend="sqlite")
    try:
        deleted = store.delete_superseded(ENGAGEMENT, keep=3)
    finally:
        store.close()

    assert deleted == []
    assert len(snapshots_in(db_path)) == len(stored) + 1


def test_a_journal_with_gaps_blocks_deletion(db_path):
    seed_snapshots(db_path, count=3)
    before = snapshots_in(db_path)

    class GappedJournal:
        backend = "broken"

        def last_sequence(self, engagement_id):
            return 10

        def events(self, engagement_id):
            return [SimpleNamespace(sequence=sequence) for sequence in (1, 2, 5)]

        def close(self):
            return None

    r = MemoryRetention(
        keep=1,
        journal_factory=lambda: GappedJournal(),
        snapshot_store=get_snapshot_store(db_path, force_backend="sqlite"),
        store=get_invalidation_store(db_path, force_backend="sqlite"),
    )
    plan = r.plan(ENGAGEMENT)
    result = r.apply(ENGAGEMENT, confirm=True)

    assert plan.blocked
    assert "continuous sequence" in plan.blocked_reason
    assert not result.applied
    assert snapshots_in(db_path) == before


def test_a_journal_that_cannot_be_replayed_blocks_deletion(db_path):
    """A nonzero last sequence is not proof that replay succeeds."""
    seed_snapshots(db_path, count=3)
    before = snapshots_in(db_path)

    def event(sequence, event_type="observation_recorded"):
        return SimpleNamespace(
            sequence=sequence,
            event_type=event_type,
            phase="",
            session_id="",
            action_id="",
            tool="",
            payload={},
            recorded_at="2026-12-07T12:00:00+00:00",
        )

    class UnreadableStateJournal:
        backend = "broken"

        def last_sequence(self, engagement_id):
            return 3

        def events(self, engagement_id):
            return [event(1, AGENT_STARTED), event(2, "mystery_event"), event(3)]

        def close(self):
            return None

    r = MemoryRetention(
        keep=1,
        journal_factory=lambda: UnreadableStateJournal(),
        snapshot_store=get_snapshot_store(db_path, force_backend="sqlite"),
        store=get_invalidation_store(db_path, force_backend="sqlite"),
    )
    plan = r.plan(ENGAGEMENT)
    result = r.apply(ENGAGEMENT, confirm=True)

    assert plan.blocked
    assert "cannot be replayed to the present" in plan.blocked_reason
    assert not result.applied
    assert snapshots_in(db_path) == before
