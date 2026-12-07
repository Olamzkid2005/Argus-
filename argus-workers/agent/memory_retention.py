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
   cannot rebuild is not a cache. The audit record is written *before* the
   rows are removed; if that write fails, nothing is deleted.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from agent.continuity_compactor import CompactionSnapshotStore, get_snapshot_store
from agent.continuity_memory import ContinuityUnavailable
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
    applied: bool = False
    deleted: tuple[tuple[int, int], ...] = ()
    record_id: str = ""
    problems: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            **self.plan.to_dict(),
            "applied": self.applied,
            "deleted": [
                {"covered_through_sequence": seq, "schema_version": version}
                for seq, version in self.deleted
            ],
            "record_id": self.record_id,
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
        finally:
            if journal is not None:
                try:
                    journal.close()
                except Exception:  # pragma: no cover - best-effort cleanup
                    pass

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

        # The window is a *sequence* watermark, matching
        # ``CompactionSnapshotStore.delete_superseded``. Several schema versions
        # of one sequence are one snapshot generation: cutting between them
        # would report rows as pruned that the store deliberately keeps.
        cutoff = stored[self.keep - 1][0] if len(stored) > self.keep else None
        keep_sequences = tuple(
            sorted({seq for seq, _ in stored if cutoff is None or seq >= cutoff}, reverse=True)
        )
        prune_sequences = tuple(
            sorted({seq for seq, _ in stored if cutoff is not None and seq < cutoff}, reverse=True)
        )
        return RetentionPlan(
            engagement_id=engagement_id,
            keep=self.keep,
            stored=stored,
            keep_sequences=keep_sequences,
            prune_sequences=prune_sequences,
            journal_sequence=journal_sequence,
        )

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

        # Audit before destroy. A projection removed without a record of why is
        # indistinguishable from data loss.
        try:
            result.record_id = self.store.record_retention(
                plan.engagement_id,
                action="prune",
                deleted=len(plan.prune_sequences),
                kept_sequences=plan.keep_sequences,
                pruned_sequences=plan.prune_sequences,
                reason=(
                    f"keep the newest {self.keep} snapshot sequence(s); the journal "
                    f"({plan.journal_sequence} events) can rebuild the rest"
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
            deleted = self.snapshot_store.delete_superseded(
                plan.engagement_id, keep=self.keep
            )
        except ContinuityUnavailable as exc:
            result.problems.append(f"the prune failed after the record was written: {exc}")
            return result
        except Exception as exc:  # noqa: BLE001
            result.problems.append(f"the prune failed after the record was written: {exc}")
            return result

        result.deleted = tuple((int(seq), int(version)) for seq, version in deleted)
        result.applied = True
        if not result.deleted:
            result.problems.append(
                "the store reported nothing pruned; the retention window may have "
                "changed between plan and apply"
            )
        return result

    def history(self, engagement_id: str, *, limit: int = 100) -> Sequence[dict]:
        return self.store.retention_history(engagement_id, limit=limit)
