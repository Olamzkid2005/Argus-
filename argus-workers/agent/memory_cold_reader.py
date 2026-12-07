"""Independent ("cold") reading of persisted memory (Phase 3).

The gap this closes: nothing ever re-derived memory from durable storage and
checked it against the record. ``ContinuityMemory.reconstruct`` trusts the
stored snapshot and replays only the journal tail, so a snapshot that lost an
entry, gained one, or altered a confirmation is indistinguishable from a
correct one — and the read that produces the compaction packet is the *same*
process that produced the snapshot.

A cold read is deliberately expensive and deliberately independent:

1. **Fresh handles.** The journal, memory store and snapshot store are opened
   for this pass, never taken from the process-wide singletons.
2. **Two independent reconstructions.** The snapshot fast path (what a resumed
   worker would use) and a full replay from sequence 0 (what the record says).
   Comparing their canonical projections is the provenance check.
3. **Evidence check.** Every claimed confirmation is looked up in
   ``verification_results``; rules from ``memory_invalidation`` then decide
   expiry, contradiction and supersession.
4. **One report, one filtered view.** ``usable_memory`` contains only entries
   whose state is ``valid``. An entry that could not be checked is not valid.

Failure is always explicit. An unreadable journal, an unreadable evidence store,
an empty journal or a snapshot that disagrees with the replay produces
``inspection_complete=False`` and an empty usable view — never a pass.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime

from agent.continuity_compactor import CompactionSnapshotStore, get_snapshot_store
from agent.continuity_memory import (
    ContinuityMemory,
    ContinuityUnavailable,
    EngagementMemory,
)
from agent.continuity_repository import ContinuityJournal, open_continuity_journal
from agent.memory_invalidation import (
    DEFAULT_POLICY,
    ENTRY_FINDING,
    ENTRY_HYPOTHESIS,
    ENTRY_OBSERVATION,
    InvalidationPolicy,
    InvalidationReport,
    MemoryInvalidator,
    entry_key,
)

logger = logging.getLogger(__name__)

__all__ = [
    "ColdReadReport",
    "InvalidationPolicy",
    "ColdReader",
    "EvidenceUnavailable",
    "Mismatch",
    "default_evidence_reader",
]

#: Projections compared between the snapshot and the full replay. Each names
#: what a memory entry *is*, so a difference is about content, not ordering.
_PROJECTIONS = (
    (ENTRY_FINDING, "findings"),
    (ENTRY_HYPOTHESIS, "active_hypotheses"),
    (ENTRY_OBSERVATION, "observations"),
)


class EvidenceUnavailable(RuntimeError):
    """The verification record cannot be read, so evidence cannot be checked."""


def default_evidence_reader(engagement_id: str) -> list[dict]:
    """Read ``verification_results`` for one engagement, read-only.

    Delegates to the pre-gate's reader so there is one implementation of "what
    evidence exists" and one failure mode: local mode has no verification table,
    and the pre-gate raises instead of reporting "no evidence exists".
    """
    from runtime.pre_gate import StoreUnavailable, default_verifications_reader

    try:
        return list(default_verifications_reader(engagement_id) or [])
    except StoreUnavailable as exc:
        raise EvidenceUnavailable(str(exc)) from exc


def default_scope_resolver(engagement_id: str):
    from tools.effective_scope import resolve_effective_scope

    return resolve_effective_scope(engagement_id)


@dataclass(frozen=True)
class Mismatch:
    """One difference between the stored snapshot and the full replay."""

    kind: str
    key: str
    detail: str

    def to_dict(self) -> dict:
        return {"kind": self.kind, "key": self.key, "detail": self.detail}


@dataclass
class ColdReadReport:
    """What an independent reader concluded about one engagement's memory."""

    engagement_id: str
    backend: str
    inspection_complete: bool
    problems: list[str] = field(default_factory=list)
    mismatches: list[Mismatch] = field(default_factory=list)
    journal_events: int = 0
    last_sequence: int = 0
    snapshot_sequence: int | None = None
    invalidations: InvalidationReport | None = None
    memory: EngagementMemory | None = None
    usable_memory: EngagementMemory | None = None
    read_at: str = ""

    @property
    def usable(self) -> bool:
        """Whether the usable view may be trusted as a whole.

        An incomplete inspection has no usable view at all: the reader must not
        hand back "whatever it managed to read" as knowledge.
        """
        return self.inspection_complete and self.usable_memory is not None

    def summary(self) -> dict:
        return {
            "engagement_id": self.engagement_id,
            "backend": self.backend,
            "read_at": self.read_at,
            "inspection_complete": self.inspection_complete,
            "usable": self.usable,
            "journal_events": self.journal_events,
            "last_sequence": self.last_sequence,
            "snapshot_sequence": self.snapshot_sequence,
            "problems": list(self.problems),
            "mismatches": [item.to_dict() for item in self.mismatches],
            "invalidations": (
                self.invalidations.summary() if self.invalidations is not None else None
            ),
        }


def _projection(memory: EngagementMemory) -> dict[tuple[str, str], tuple]:
    """Canonical, order-independent view of the entries a memory holds."""
    projected: dict[tuple[str, str], tuple] = {}
    for kind, attribute in _PROJECTIONS:
        for item in getattr(memory, attribute, []) or []:
            key = entry_key(kind, item)
            projected[(kind, key)] = (
                int(item.get("sequence") or 0),
                bool(item.get("confirmed")),
                tuple(str(ref) for ref in (item.get("evidence_refs") or [])),
            )
    return projected


class ColdReader:
    """Reads persisted memory from scratch and verifies it against the record."""

    def __init__(
        self,
        *,
        journal_factory: Callable[[], ContinuityJournal] = open_continuity_journal,
        snapshot_factory: Callable[[], CompactionSnapshotStore] = get_snapshot_store,
        evidence_reader: Callable[[str], Sequence[Mapping[str, object]]] = default_evidence_reader,
        scope_resolver: Callable[[str], object] = default_scope_resolver,
        policy: InvalidationPolicy = DEFAULT_POLICY,
        max_replay_events: int | None = None,
        invalidation_store_factory: Callable[[], object] | None = None,
    ) -> None:
        self.journal_factory = journal_factory
        self.snapshot_factory = snapshot_factory
        self.evidence_reader = evidence_reader
        self.scope_resolver = scope_resolver
        self.policy = policy
        self.max_replay_events = max_replay_events
        #: Where persisted decisions go. ``None`` uses the process-wide store;
        #: a reader opened over an explicit database must pass a factory for the
        #: *same* database, or the verdict would be recorded somewhere the
        #: journal it describes is not.
        self.invalidation_store_factory = invalidation_store_factory

    # -- public API -------------------------------------------------------

    def read(
        self,
        engagement_id: str,
        *,
        now: datetime | None = None,
        persist: bool = False,
        decided_by: str = "cold_reader",
    ) -> ColdReadReport:
        """Reconstruct, verify and invalidate. Never mutates stored memory.

        Args:
            engagement_id: Engagement to read.
            now: evaluation instant (defaults to the current UTC time).
            persist: append the invalidation decisions to the store. Off by
                default: a read must not write.
            decided_by: recorded with persisted decisions.
        """
        engagement_id = str(engagement_id or "").strip()
        if not engagement_id:
            raise ValueError("a cold read needs an engagement id")

        report = ColdReadReport(
            engagement_id=engagement_id,
            backend="unknown",
            inspection_complete=False,
            read_at=(now or datetime.now(UTC)).astimezone(UTC).isoformat(),
        )

        journal = None
        try:
            journal = self.journal_factory()
            report.backend = getattr(journal, "backend", "unknown")

            full, clock, problems = self._replay(journal, engagement_id, report)
            report.problems.extend(problems)
            if full is None:
                return report

            report.memory = full
            report.journal_events = len(clock)
            report.last_sequence = max(clock) if clock else 0

            snapshot = self._snapshot(engagement_id, report)
            if snapshot is not None:
                report.snapshot_sequence = int(snapshot.covered_through_sequence)
                self._compare(snapshot, full, report)

            evidence, evidence_ok = self._evidence(engagement_id, report)
            scope = self._scope(engagement_id, report)

            invalidations = MemoryInvalidator(self.policy).evaluate(
                full,
                scope=scope,
                clock=clock,
                evidence=evidence if evidence_ok else None,
                now=now,
            )
            report.invalidations = invalidations
            report.problems.extend(invalidations.problems)

            # A snapshot entry with no journal backing is memory nobody can
            # justify. It is reported as unverifiable, never silently kept.
            for mismatch in report.mismatches:
                if mismatch.detail.startswith("snapshot_only"):
                    report.problems.append(
                        f"{mismatch.kind} '{mismatch.key}' exists only in the stored "
                        "snapshot and has no journal event behind it"
                    )

            complete = not report.problems and not report.mismatches
            if not evidence_ok:
                complete = False
            if not getattr(scope, "authorized", False) and scope is not None:
                # An engagement that is not authorized cannot have its target
                # memory confirmed as still applicable.
                complete = False
            report.inspection_complete = bool(complete) and invalidations.inspection_complete
            report.usable_memory = (
                invalidations.usable_memory(full) if report.inspection_complete else None
            )

            if persist:
                self._persist(engagement_id, invalidations, decided_by, report)
            return report
        finally:
            if journal is not None:
                try:
                    journal.close()
                except Exception:  # pragma: no cover - best-effort cleanup
                    pass

    # -- steps -------------------------------------------------------------

    def _replay(
        self,
        journal: ContinuityJournal,
        engagement_id: str,
        report: ColdReadReport,
    ) -> tuple[EngagementMemory | None, dict[int, str], list[str]]:
        """Full replay from sequence 0, plus the journal clock."""
        problems: list[str] = []
        try:
            events = journal.events(
                engagement_id,
                limit=(self.max_replay_events + 1) if self.max_replay_events else None,
            )
        except ContinuityUnavailable as exc:
            return None, {}, [f"continuity unavailable: {exc}"]
        except Exception as exc:  # noqa: BLE001 - reported, never swallowed
            return None, {}, [f"journal could not be read: {exc}"]

        if self.max_replay_events and len(events) > self.max_replay_events:
            return (
                None,
                {},
                [
                    f"the journal holds more than {self.max_replay_events} events; "
                    "the full record was not read, so nothing is verified"
                ],
            )
        if not events:
            return (
                None,
                {},
                [
                    "the journal holds no events for this engagement; there is "
                    "nothing to verify and no memory to trust"
                ],
            )

        clock = {
            int(event.sequence): str(getattr(event, "recorded_at", "") or "")
            for event in events
        }

        # Start from an empty memory: the snapshot is not an input to this pass.
        result = ContinuityMemory(journal, None).reconstruct(
            engagement_id, start_memory=EngagementMemory(engagement_id=engagement_id)
        )
        problems.extend(result.problems)
        if result.incomplete:
            problems.append(
                f"the journal replay covered {result.covered_through_sequence} of "
                f"{result.high_water_mark} sequences"
            )
        return result.memory, clock, problems

    def _snapshot(
        self, engagement_id: str, report: ColdReadReport
    ) -> object | None:
        try:
            snapshot = self.snapshot_factory().latest(engagement_id)
        except ContinuityUnavailable as exc:
            report.problems.append(f"stored snapshot could not be read: {exc}")
            return None
        except Exception as exc:  # noqa: BLE001
            report.problems.append(f"stored snapshot could not be read: {exc}")
            return None
        return snapshot

    def _compare(
        self, snapshot: object, full: EngagementMemory, report: ColdReadReport
    ) -> None:
        """Compare the stored snapshot with the full replay, entry by entry."""
        try:
            restored = snapshot.to_memory()  # type: ignore[attr-defined]
        except Exception as exc:  # noqa: BLE001
            report.problems.append(f"stored snapshot could not be interpreted: {exc}")
            return
        stored = _projection(restored)
        replayed = _projection(full)

        # A snapshot can never cover more of the journal than the journal holds.
        # Claiming otherwise means the projection was written by something that
        # did not read the record, so nothing in it can be trusted by itself.
        covered = int(getattr(snapshot, "covered_through_sequence", 0) or 0)
        if covered > report.last_sequence:
            report.mismatches.append(
                Mismatch(
                    kind="snapshot",
                    key="covered_through_sequence",
                    detail=(
                        "ahead_of_journal: the snapshot claims to cover sequence "
                        f"{covered} but the journal ends at {report.last_sequence}"
                    ),
                )
            )

        for key, value in sorted(stored.items()):
            if key not in replayed:
                report.mismatches.append(
                    Mismatch(
                        kind=key[0],
                        key=key[1],
                        detail="snapshot_only: no journal event supports this entry",
                    )
                )
                continue
            if value != replayed[key]:
                report.mismatches.append(
                    Mismatch(
                        kind=key[0],
                        key=key[1],
                        detail=(
                            "divergent: snapshot "
                            f"{_describe(value)} but the journal replay yields "
                            f"{_describe(replayed[key])}"
                        ),
                    )
                )
        for key in sorted(replayed):
            if key not in stored:
                report.mismatches.append(
                    Mismatch(
                        kind=key[0],
                        key=key[1],
                        detail=(
                            "journal_only: the snapshot does not contain this entry; "
                            "the snapshot is behind the record"
                        ),
                    )
                )

    def _evidence(
        self, engagement_id: str, report: ColdReadReport
    ) -> tuple[list[Mapping[str, object]] | None, bool]:
        if self.evidence_reader is None:
            report.problems.append(
                "no verification evidence reader is configured; confirmations "
                "cannot be checked"
            )
            return None, False
        try:
            return list(self.evidence_reader(engagement_id) or []), True
        except EvidenceUnavailable as exc:
            report.problems.append(f"verification evidence unavailable: {exc}")
        except Exception as exc:  # noqa: BLE001
            report.problems.append(f"verification evidence unavailable: {exc}")
        return None, False

    def _scope(self, engagement_id: str, report: ColdReadReport):
        try:
            return self.scope_resolver(engagement_id)
        except Exception as exc:  # noqa: BLE001
            report.problems.append(f"authorization could not be resolved: {exc}")
            return None

    def _persist(
        self,
        engagement_id: str,
        invalidations: InvalidationReport,
        decided_by: str,
        report: ColdReadReport,
    ) -> None:
        if not invalidations.decisions:
            return
        from agent.memory_invalidation_store import (
            InvalidationStoreUnavailable,
            get_invalidation_store,
        )

        try:
            store = (
                self.invalidation_store_factory()
                if self.invalidation_store_factory is not None
                else get_invalidation_store()
            )
            store.record(
                engagement_id,
                invalidations.decisions,
                decided_by=decided_by,
                decided_at=report.read_at,
            )
        except InvalidationStoreUnavailable as exc:
            # The read stays valid; the record of it did not happen, and saying
            # so is the difference between an audited decision and a logged one.
            report.problems.append(f"invalidation decisions were not recorded: {exc}")
            report.inspection_complete = False
            report.usable_memory = None


def _describe(value: tuple) -> str:
    sequence, confirmed, refs = value
    return f"sequence={sequence} confirmed={confirmed} evidence={len(refs)}"
