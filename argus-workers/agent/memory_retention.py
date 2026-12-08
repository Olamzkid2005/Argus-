"""Bounded retention for continuity memory (Phase 3).

The roadmap gives Phase 3 the memory lifecycle and Phase 4's ``memory-gc`` only
an inspection surface. This module is the part that can delete, and it is
deliberately the smallest deletion that is provably safe.

What may be deleted, and why nothing else may:

* **Superseded compaction snapshots** (``agent_continuity_compactions`` rows
  below the newest ``keep`` sequences). They are *projections*: replaying the
  journal reproduces them, so dropping one costs a replay, never a fact.
* **Never** journal events. They are the record; deleting them would make the
  remaining snapshots unverifiable and would break the recovery guarantee that
  makes continuity worth having.
* **Never** ``verification_results`` rows. They are the evidence the
  invalidation model reads; removing them would silently convert
  ``evidence_missing`` into ``valid``.
* **Never** invalidation or retention records. They are the audit trail.
* **Never** memory *entries*. An invalidated entry stays in the snapshot and in
  the journal; it is filtered out of the usable view instead. "Invalidated" and
  "deleted" are different answers and must not be confused.

Three guards make the destructive path hard to reach by accident:

1. ``plan()`` is the default and writes nothing.
2. ``apply()`` requires ``confirm=True``; without it, it refuses rather than
   assuming intent.
3. Deletion refuses when the journal cannot be read, because a projection you
   cannot rebuild is not a cache. The *plan* is recorded before the rows are
   removed; if that write fails, nothing is deleted. What was actually removed
   is recorded separately afterwards, so "planned" and "completed" are never
   the same row and a pass that lost the race cannot report a prune.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from agent.continuity_compactor import CompactionSnapshotStore, get_snapshot_store
from agent.continuity_memory import (
    ContinuityMemory,
    ContinuityUnavailable,
    EngagementMemory,
    ReconstructionResult,
)
from agent.continuity_repository import ContinuityJournal, open_continuity_journal
from agent.memory_invalidation import InvalidationError
from agent.memory_invalidation_store import (
    InvalidationStoreUnavailable,
    MemoryInvalidationStore,
    get_invalidation_store,
)

logger = logging.getLogger(__name__)

__all__ = [
    "DEFAULT_KEEP_SNAPSHOTS",
    "MemoryRetention",
    "RetentionPlan",
    "RetentionResult",
]

#: How many of the newest snapshots are kept by default. One is enough to
#: restore; three keeps a recent recovery path if the newest snapshot turns out
#: to be the one that is wrong.
DEFAULT_KEEP_SNAPSHOTS = 3


@dataclass(frozen=True)
class RetentionPlan:
    """What a retention pass would do, decided before anything is deleted."""

    engagement_id: str
    keep: int
    stored: tuple[tuple[int, int], ...] = ()
    keep_sequences: tuple[int, ...] = ()
    prune_sequences: tuple[int, ...] = ()
    blocked_reason: str = ""
    journal_sequence: int = 0

    @property
    def blocked(self) -> bool:
        return bool(self.blocked_reason)

    @property
    def prunable(self) -> bool:
        return not self.blocked and bool(self.prune_sequences)

    @property
    def deletes_journal(self) -> bool:
        """Never. Journal events are the record, not a cached projection."""
        return False

    @property
    def deletes_memory_entries(self) -> bool:
        """Never. Invalidated entries are filtered from the view, not removed."""
        return False

    def to_dict(self) -> dict:
        return {
            "engagement_id": self.engagement_id,
            "keep": self.keep,
            "blocked": self.blocked,
            "blocked_reason": self.blocked_reason,
            "prunable": self.prunable,
            "journal_sequence": self.journal_sequence,
            "stored_snapshots": [
                {"covered_through_sequence": seq, "schema_version": version}
                for seq, version in self.stored
            ],
            "keep_sequences": list(self.keep_sequences),
            "prune_sequences": list(self.prune_sequences),
            "deletes_journal": False,
            "deletes_memory_entries": False,
        }


@dataclass
class RetentionResult:
    """What a retention pass actually did (or refused to do)."""

    plan: RetentionPlan
    #: True only when at least one snapshot row was actually removed.
    applied: bool = False
    deleted: tuple[tuple[int, int], ...] = ()
    #: Audit row written before deletion: what this pass intended to remove.
    plan_record_id: str = ""
    #: Audit row written after deletion: what it actually removed. Empty when
    #: nothing was removed (no completion record is written for a no-op).
    completion_record_id: str = ""
    problems: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            **self.plan.to_dict(),
            "applied": self.applied,
            "deleted": [
                {"covered_through_sequence": seq, "schema_version": version}
                for seq, version in self.deleted
            ],
            "plan_record_id": self.plan_record_id,
            "completion_record_id": self.completion_record_id,
            "problems": list(self.problems),
        }


class MemoryRetention:
    """Computes and applies the bounded snapshot retention policy."""

    def __init__(
        self,
        *,
        keep: int = DEFAULT_KEEP_SNAPSHOTS,
        journal_factory: Callable[[], ContinuityJournal] = open_continuity_journal,
        snapshot_store: CompactionSnapshotStore | None = None,
        store: MemoryInvalidationStore | None = None,
    ) -> None:
        if keep < 1:
            raise InvalidationError("retention must keep at least one snapshot")
        self.keep = int(keep)
        self.journal_factory = journal_factory
        self._snapshot_store = snapshot_store
        self._store = store

    # -- lazily resolved collaborators -------------------------------------

    @property
    def snapshot_store(self) -> CompactionSnapshotStore:
        return self._snapshot_store if self._snapshot_store is not None else get_snapshot_store()

    @property
    def store(self) -> MemoryInvalidationStore:
        return self._store if self._store is not None else get_invalidation_store()

    # -- public API --------------------------------------------------------

    def plan(self, engagement_id: str) -> RetentionPlan:
        """Decide what could be pruned. Read-only, and the default entry point."""
        engagement_id = str(engagement_id or "").strip()
        if not engagement_id:
            raise ValueError("retention needs an engagement id")

        journal = None
        try:
            journal = self.journal_factory()
            try:
                journal_sequence = int(journal.last_sequence(engagement_id) or 0)
            except ContinuityUnavailable as exc:
                return RetentionPlan(
                    engagement_id=engagement_id,
                    keep=self.keep,
                    blocked_reason=(
                        "the journal cannot be read, so no snapshot could be rebuilt: "
                        f"{exc}"
                    ),
                )
            except Exception as exc:  # noqa: BLE001 - reported, never swallowed
                return RetentionPlan(
                    engagement_id=engagement_id,
                    keep=self.keep,
                    blocked_reason=f"the journal cannot be read: {exc}",
                )

            if journal_sequence == 0:
                return RetentionPlan(
                    engagement_id=engagement_id,
                    keep=self.keep,
                    blocked_reason=(
                        "the journal holds no events for this engagement; there is "
                        "nothing to rebuild a deleted projection from"
                    ),
                )

            try:
                stored = tuple(
                    (int(seq), int(version))
                    for seq, version in self.snapshot_store.sequences(engagement_id)
                )
            except ContinuityUnavailable as exc:
                return RetentionPlan(
                    engagement_id=engagement_id,
                    keep=self.keep,
                    journal_sequence=journal_sequence,
                    blocked_reason=f"the stored snapshots cannot be read: {exc}",
                )
            except Exception as exc:  # noqa: BLE001
                return RetentionPlan(
                    engagement_id=engagement_id,
                    keep=self.keep,
                    journal_sequence=journal_sequence,
                    blocked_reason=f"the stored snapshots cannot be read: {exc}",
                )

            # The window counts distinct *sequence generations*, not rows.
            # Several schema versions of one sequence are one generation: using
            # the row index would retain fewer generations than requested.
            keep_sequences, prune_sequences = self._window(stored)
            plan = RetentionPlan(
                engagement_id=engagement_id,
                keep=self.keep,
                stored=stored,
                keep_sequences=keep_sequences,
                prune_sequences=prune_sequences,
                journal_sequence=journal_sequence,
            )
            if not prune_sequences:
                return plan

            # A nonzero last sequence is not proof of rebuildability. Corrupt,
            # missing or out-of-order events can still leave a high-water mark,
            # and deleting a projection before proving the journal can replace
            # it would turn retention into data loss.
            problem = self._rebuild_blocker(
                journal, engagement_id, journal_sequence, prune_sequences
            )
            if problem:
                return RetentionPlan(
                    engagement_id=engagement_id,
                    keep=self.keep,
                    stored=stored,
                    keep_sequences=keep_sequences,
                    prune_sequences=prune_sequences,
                    blocked_reason=problem,
                    journal_sequence=journal_sequence,
                )
            return plan
        finally:
            if journal is not None:
                try:
                    journal.close()
                except Exception:  # pragma: no cover - best-effort cleanup
                    pass

    def _window(
        self, stored: Sequence[tuple[int, int]]
    ) -> tuple[tuple[int, ...], tuple[int, ...]]:
        """Split stored rows into the newest ``keep`` sequence generations."""
        generations = tuple(sorted({sequence for sequence, _ in stored}, reverse=True))
        if len(generations) <= self.keep:
            return generations, ()
        cutoff = generations[self.keep - 1]
        keep = tuple(sequence for sequence in generations if sequence >= cutoff)
        prune = tuple(sequence for sequence in generations if sequence < cutoff)
        return keep, prune

    def _rebuild_blocker(
        self,
        journal: ContinuityJournal,
        engagement_id: str,
        journal_sequence: int,
        prune_sequences: Sequence[int],
    ) -> str:
        """Prove the journal can replace every projection this plan removes."""
        try:
            events = journal.events(engagement_id)
        except ContinuityUnavailable as exc:
            return (
                "the journal cannot be read, so nothing can be proven "
                f"re-derivable: {exc}"
            )
        except Exception as exc:  # noqa: BLE001
            return (
                "the journal cannot be read, so nothing can be proven "
                f"re-derivable: {exc}"
            )

        sequences = [int(getattr(event, "sequence", 0) or 0) for event in events]
        if sequences != list(range(1, journal_sequence + 1)):
            return (
                "the journal does not hold a continuous sequence from 1 to "
                f"{journal_sequence}; its projections cannot be proven re-derivable"
            )

        current, problem = self._replay(journal, engagement_id)
        if problem:
            return f"the journal cannot be replayed to the present: {problem}"
        if current is None or current.covered_through_sequence != journal_sequence:
            return (
                "the journal replay does not cover its own last sequence "
                f"({journal_sequence}); its projections cannot be proven re-derivable"
            )

        for sequence in prune_sequences:
            historical, problem = self._replay(
                journal, engagement_id, up_to_sequence=sequence
            )
            if problem:
                return (
                    f"the snapshot at sequence {sequence} cannot be rebuilt: "
                    f"{problem}"
                )
            if historical is None or historical.covered_through_sequence != sequence:
                return (
                    "the journal replay stops before snapshot boundary "
                    f"{sequence}; that projection is not proven re-derivable"
                )

        try:
            latest = self.snapshot_store.latest(engagement_id)
        except ContinuityUnavailable as exc:
            return f"the retained snapshot cannot be read: {exc}"
        except Exception as exc:  # noqa: BLE001
            return f"the retained snapshot cannot be read: {exc}"
        if latest is None:
            return (
                "no retained snapshot is readable, so there is no proven recovery "
                "path after pruning"
            )
        try:
            restored = latest.to_memory()
        except Exception as exc:  # noqa: BLE001
            return f"the newest retained snapshot cannot be interpreted: {exc}"

        completed, problem = self._replay(
            journal, engagement_id, start_memory=restored
        )
        if problem:
            return (
                "the newest retained snapshot cannot be completed from the "
                f"journal: {problem}"
            )
        if completed is None or completed.covered_through_sequence != journal_sequence:
            return (
                "replaying the journal from the newest retained snapshot does "
                f"not reach its head ({journal_sequence}); pruning would leave no "
                "proven recovery path"
            )
        return ""

    def _replay(
        self,
        journal: ContinuityJournal,
        engagement_id: str,
        *,
        up_to_sequence: int | None = None,
        start_memory: EngagementMemory | None = None,
    ) -> tuple[ReconstructionResult | None, str]:
        """Replay the journal once, reporting failure instead of repairing it."""
        try:
            result = ContinuityMemory(journal, None).reconstruct(
                engagement_id,
                up_to_sequence=up_to_sequence,
                start_memory=start_memory,
            )
        except ContinuityUnavailable as exc:
            return None, str(exc)
        except Exception as exc:  # noqa: BLE001 - reported, never swallowed
            return None, str(exc)
        if result.problems:
            return None, "; ".join(result.problems[:3])
        return result, ""

    def apply(
        self,
        engagement_id: str,
        *,
        confirm: bool = False,
        decided_by: str = "memory_retention",
    ) -> RetentionResult:
        """Prune superseded snapshots. Refuses without an explicit ``confirm``."""
        plan = self.plan(engagement_id)
        result = RetentionResult(plan=plan)

        if not confirm:
            result.problems.append(
                "destructive retention requires confirm=True; nothing was deleted "
                "(call plan() to inspect, or apply(confirm=True) to prune)"
            )
            return result
        if plan.blocked:
            result.problems.append(plan.blocked_reason)
            return result
        if not plan.prune_sequences:
            result.problems.append(
                "every stored snapshot is inside the retention window; nothing to prune"
            )
            return result

        planned_rows = tuple(
            item for item in plan.stored if item[0] in set(plan.prune_sequences)
        )
        if not planned_rows:
            result.problems.append(
                "the plan named sequences that are no longer stored; nothing was deleted"
            )
            return result

        # Audit the plan before destroy. A projection removed without a record
        # of why is indistinguishable from data loss. The row says `deleted=0`
        # because at this point nothing has been removed.
        try:
            result.plan_record_id = self.store.record_retention(
                plan.engagement_id,
                action="plan",
                deleted=0,
                kept_sequences=plan.keep_sequences,
                pruned_sequences=plan.prune_sequences,
                reason=(
                    f"planned: keep the newest {self.keep} snapshot sequence(s); "
                    f"the journal ({plan.journal_sequence} events) can rebuild the rest"
                ),
                decided_by=decided_by,
            )
        except InvalidationStoreUnavailable as exc:
            result.problems.append(
                f"the retention record could not be written, so nothing was deleted: {exc}"
            )
            return result
        except Exception as exc:  # noqa: BLE001
            result.problems.append(
                f"the retention record could not be written, so nothing was deleted: {exc}"
            )
            return result

        try:
            # Exact generations, not a recomputed window: a snapshot arriving
            # between plan and apply must not make an unverified sequence
            # eligible for deletion.
            deleted = self.snapshot_store.delete_sequences(
                plan.engagement_id, plan.prune_sequences
            )
        except ContinuityUnavailable as exc:
            result.problems.append(f"the prune failed after the record was written: {exc}")
            return result
        except Exception as exc:  # noqa: BLE001
            result.problems.append(f"the prune failed after the record was written: {exc}")
            return result

        result.deleted = tuple((int(seq), int(version)) for seq, version in deleted)
        if not result.deleted:
            # Another retention worker removed the same generations between the
            # plan and this deletion. Nothing was applied, and claiming a prune
            # here would make the audit record say otherwise.
            result.problems.append(
                "the store removed nothing: another retention pass may have pruned "
                "these sequences first; the plan is recorded but no prune was applied"
            )
            return result

        result.applied = True
        if set(result.deleted) != set(planned_rows):
            result.problems.append(
                "the prune removed a different set of rows than the plan verified; "
                "the completion record names what was actually removed"
            )

        # Record what actually happened, as its own row. A failure here does not
        # undo the deletion (which already happened), but it must be reported.
        try:
            result.completion_record_id = self.store.record_retention(
                plan.engagement_id,
                action="prune",
                deleted=len(result.deleted),
                kept_sequences=plan.keep_sequences,
                pruned_sequences=[sequence for sequence, _ in result.deleted],
                reason=(
                    f"pruned {len(result.deleted)} snapshot row(s); the journal "
                    f"({plan.journal_sequence} events) can rebuild them"
                ),
                decided_by=decided_by,
            )
        except InvalidationStoreUnavailable as exc:
            result.problems.append(
                "the prune happened but its completion record could not be written: "
                f"{exc}"
            )
        except Exception as exc:  # noqa: BLE001
            result.problems.append(
                "the prune happened but its completion record could not be written: "
                f"{exc}"
            )
        return result

    def history(self, engagement_id: str, *, limit: int = 100) -> Sequence[dict]:
        return self.store.retention_history(engagement_id, limit=limit)
