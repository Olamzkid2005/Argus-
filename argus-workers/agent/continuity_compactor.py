"""Compaction of ReAct continuity history into a verified, versioned snapshot.

Stage 2.5. The journal keeps every event forever; this layer decides what the
next LLM context is built from once an engagement gets long. It is deliberately
separate from `continuity_memory.py` (which reduces events) and from
`continuity_context.py` (which renders a packet): compaction is orchestration
with its own proof obligations.

The proof obligations, in the order `ContinuityCompactor.compact` performs them:

1. **A boundary captured before reading.** `last_sequence()` is read first; a
   writer that appends event 21 while a snapshot of 20 is being built must end
   up in the journal tail, not inside a snapshot that pretends to cover it.
2. **A deterministic snapshot.** The structured memory is the source of truth.
   An optional narrative is labelled generated/untrusted and is never allowed
   to change a finding, a hypothesis status, an action outcome or a scope.
3. **Validation against required categories.** A snapshot missing unfinished
   work, findings, hypotheses, budget or pause state is rejected, not written.
4. **Equivalence, twice.** Reconstructing the journal to the boundary must give
   the same security-relevant state as restoring the snapshot and replaying the
   tail — first up to the boundary, then up to the compaction event itself.
5. **A budget gate.** If mandatory recovery state cannot fit the context
   budget, compaction fails loudly instead of shipping a packet that hides an
   unresolved execution.
6. **Idempotent writes.** The snapshot row and the `context_compacted` event are
   keyed deterministically, so a retry after a lost response adds nothing and a
   crash between the two writes is repaired by the retry.

The journal is append-only here too: compaction adds events, it never rewrites
or deletes history, so the full interaction stays recoverable after any number
of compactions.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

from agent.auth_sessions import REDACTED
from agent.continuity_context import ContextReconstructor
from agent.continuity_memory import (
    ContinuityMemory,
    ContinuityUnavailable,
    EngagementMemory,
    ReconstructionResult,
)
from agent.continuity_repository import (
    CONTEXT_COMPACTED,
    ContinuityEvent,
    ContinuityJournal,
    default_local_journal_path,
    postgres_available,
)

logger = logging.getLogger(__name__)

#: Bumped whenever the snapshot layout changes in a way older readers must not
#: silently accept.
SNAPSHOT_SCHEMA_VERSION = 1

COMPACTION_TABLE = "agent_continuity_compactions"

#: Experiment outcomes. "inconclusive" exists because a tool that was cut off
#: did not prove anything, and turning that into "clean" invents a negative
#: result the security report would then rely on.
PROVEN = "proven"
CLEAN = "clean"
FAILED = "failed"
INCONCLUSIVE = "inconclusive"
OUTCOMES = (PROVEN, CLEAN, FAILED, INCONCLUSIVE)

#: Categories a snapshot must contain to be restorable at all.
REQUIRED_SNAPSHOT_KEYS = (
    "engagement_id",
    "covered_through_sequence",
    "schema_version",
    "memory",
    "experiments",
    "authorization",
    "covered_event_count",
    "created_at",
)

#: Memory fields compaction must not drop. Present-and-empty is fine (an
#: engagement can legitimately have no findings yet); missing is not.
REQUIRED_MEMORY_FIELDS = (
    "objective",
    "current_phase",
    "completed_actions",
    "incomplete_actions",
    "executed_tools",
    "discovered_endpoints",
    "discovered_parameters",
    "auth_identities",
    "findings",
    "active_hypotheses",
    "rejected_hypotheses",
    "failed_approaches",
    "verification_results",
    "unresolved_questions",
    "next_intended_action",
    "paused",
    "budget",
    "compaction_summaries",
)

#: Fields compared for equivalence. These decide what is safe to do next; any
#: difference means the snapshot lost or invented state.
_SECURITY_STATE_FIELDS = (
    "objective",
    "current_phase",
    "completed_actions",
    "incomplete_actions",
    "executed_tools",
    "discovered_endpoints",
    "discovered_parameters",
    "auth_identities",
    "findings",
    "active_hypotheses",
    "rejected_hypotheses",
    "failed_approaches",
    "verification_results",
    "unresolved_questions",
    "next_intended_action",
    "paused",
    "budget",
)


class CompactionError(RuntimeError):
    """Compaction could not be performed safely."""


class SnapshotSchemaError(CompactionError):
    """A stored snapshot has an unsupported or malformed schema."""


class SnapshotValidationError(CompactionError):
    """A snapshot is missing required state and must not be persisted."""

    def __init__(self, problems: Sequence[str]) -> None:
        super().__init__(
            "refusing to compact: snapshot is incomplete — " + "; ".join(problems)
        )
        self.problems = list(problems)


class CompactionNotNeeded(CompactionError):
    """The journal has not grown enough to justify a new snapshot."""


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


# --- Policy -----------------------------------------------------------------


@dataclass(frozen=True)
class CompactionPolicy:
    """When to compact and what the resulting context may cost."""

    #: Journal events since the last snapshot before compaction is warranted.
    min_events: int = 20
    #: Events kept verbatim after the snapshot (the reconstructed tail).
    recent_window: int = 10
    #: Character budget the restored context packet must fit.
    max_context_chars: int = 6000
    #: Snapshot layout this compactor writes and accepts.
    schema_version: int = SNAPSHOT_SCHEMA_VERSION
    #: Upper bound on a generated narrative.
    narrative_max_chars: int = 1200


# --- Snapshot ---------------------------------------------------------------


def classify_outcome(action: dict) -> str:
    """Classify one completed action without inventing a result.

    An explicit outcome from the tool wins. Otherwise a missing `success` field
    means the execution was interrupted, which is inconclusive — not a clean
    run and not a failure.
    """
    explicit = str(action.get("outcome") or "").lower()
    if explicit in OUTCOMES:
        return explicit
    if not action.get("success_recorded", True):
        return INCONCLUSIVE
    if not action.get("success", True):
        return FAILED
    if int(action.get("finding_count") or 0) > 0:
        return PROVEN
    return CLEAN


def build_experiments(memory: EngagementMemory) -> list[dict]:
    """One deterministic record per completed action, with its outcome."""
    return [
        {
            "action_id": action.get("action_id") or "",
            "tool": action.get("tool") or "",
            "sequence": action.get("sequence"),
            "outcome": classify_outcome(action),
            "summary": action.get("summary") or "",
            "finding_count": action.get("finding_count") or 0,
        }
        for action in memory.completed_actions
    ]


@dataclass(frozen=True)
class CompactionSnapshot:
    """Versioned, restorable projection of the journal up to one sequence."""

    engagement_id: str
    covered_through_sequence: int
    schema_version: int
    memory: dict
    experiments: list[dict]
    authorization: dict
    covered_event_count: int
    created_at: str = field(default_factory=_now_iso)
    narrative: dict | None = None

    @property
    def snapshot_id(self) -> str:
        return f"v{self.schema_version}:{self.covered_through_sequence}"

    def to_memory(self) -> EngagementMemory:
        """Materialize the reduced memory this snapshot restores to."""
        memory = EngagementMemory.from_dict(self.memory)
        memory.engagement_id = self.engagement_id
        # The snapshot is authoritative for exactly this sequence: the caller
        # replays from here, never from the live cursor, which may be ahead.
        memory.covered_through_sequence = self.covered_through_sequence
        memory.last_event_sequence = self.covered_through_sequence
        return memory

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict, *, supported_version: int = SNAPSHOT_SCHEMA_VERSION):
        if not isinstance(data, dict):
            raise SnapshotSchemaError("snapshot is not a JSON object")
        version = data.get("schema_version")
        if not isinstance(version, int):
            raise SnapshotSchemaError(
                f"snapshot has no integer schema_version (found {version!r})"
            )
        if version != supported_version:
            raise SnapshotSchemaError(
                f"unsupported snapshot schema_version {version}; this Argus "
                f"understands version {supported_version} and will not guess at "
                "state it cannot read"
            )
        missing = [key for key in REQUIRED_SNAPSHOT_KEYS if key not in data]
        if missing:
            raise SnapshotSchemaError(
                f"snapshot is missing required keys: {', '.join(missing)}"
            )
        return cls(
            engagement_id=str(data["engagement_id"]),
            covered_through_sequence=int(data["covered_through_sequence"]),
            schema_version=version,
            memory=dict(data["memory"] or {}),
            experiments=list(data["experiments"] or []),
            authorization=dict(data["authorization"] or {}),
            covered_event_count=int(data["covered_event_count"] or 0),
            created_at=str(data["created_at"]),
            narrative=dict(data["narrative"]) if data.get("narrative") else None,
        )


@dataclass
class ValidationReport:
    """What a snapshot is missing, and what is merely noteworthy."""

    problems: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


#: A snapshot field must never *hold* a credential. These are the key names a
#: secret would arrive under. The repo-wide `is_secret_key` helper is too broad
#: here: it flags structural names like `session_id` and `authorization`, which
#: every snapshot legitimately carries.
_CREDENTIAL_KEY_TOKENS = (
    "password",
    "passwd",
    "pwd",
    "token",
    "api_key",
    "apikey",
    "secret",
    "cookie",
    "csrf",
    "credential",
    "private_key",
    "bearer",
    "auth_header",
)

#: Structural names that contain a credential word but are metadata, not secrets.
_NON_SECRET_KEYS = frozenset(
    {
        "authorization",
        "authorization_id",
        "authorization_proof",
        "session_id",
        "auth_identities",
        "allowed_scope",
    }
)


def _looks_like_credential_key(key: Any) -> bool:
    name = str(key).lower().replace("-", "_")
    if name in _NON_SECRET_KEYS:
        return False
    return any(token in name for token in _CREDENTIAL_KEY_TOKENS)


def _is_redacted(value: Any) -> bool:
    return value is None or value == "" or value == REDACTED


def _iter_secret_keys(value: Any, path: str = "") -> Iterable[str]:
    """Paths whose credential-named field still holds something other than a marker.

    A recorded login action legitimately keeps `email` and a redacted
    `password`; the field name alone is not a leak. A field still carrying an
    actual value is.
    """
    if isinstance(value, dict):
        for key, nested in value.items():
            trail = f"{path}.{key}" if path else str(key)
            if _looks_like_credential_key(key) and (
                isinstance(nested, (dict, list, tuple)) or not _is_redacted(nested)
            ):
                yield trail
            yield from _iter_secret_keys(nested, trail)
    elif isinstance(value, (list, tuple)):
        for index, nested in enumerate(value):
            yield from _iter_secret_keys(nested, f"{path}[{index}]")


_ALLOWED_HYPOTHESIS_STATUSES = {"active", "rejected", "confirmed"}


def validate_snapshot(
    snapshot: CompactionSnapshot, *, policy: CompactionPolicy | None = None
) -> ValidationReport:
    """Check that the snapshot can restore the engagement safely.

    Structural checks only: no model is consulted and nothing is repaired here,
    because a repaired snapshot would be a snapshot that quietly changed facts.
    """
    policy = policy or CompactionPolicy()
    report = ValidationReport()

    if not snapshot.engagement_id:
        report.problems.append("snapshot has no engagement_id")
    if snapshot.covered_through_sequence < 1:
        report.problems.append("snapshot covers no journal sequence")
    if snapshot.schema_version != policy.schema_version:
        report.problems.append(
            f"snapshot schema_version {snapshot.schema_version} is not the supported "
            f"version {policy.schema_version}"
        )
    if snapshot.covered_event_count < snapshot.covered_through_sequence:
        report.warnings.append(
            f"snapshot covers sequence {snapshot.covered_through_sequence} but records "
            f"only {snapshot.covered_event_count} events; gaps are preserved, not filled"
        )

    missing_fields = [f for f in REQUIRED_MEMORY_FIELDS if f not in snapshot.memory]
    if missing_fields:
        report.problems.append(
            "snapshot memory is missing required state: " + ", ".join(sorted(missing_fields))
        )

    memory = snapshot.memory or {}
    completed_ids = {str(a.get("action_id") or "") for a in memory.get("completed_actions") or []}
    incomplete_ids = {str(a.get("action_id") or "") for a in memory.get("incomplete_actions") or []}

    for action in memory.get("completed_actions") or []:
        if not action.get("action_id"):
            report.warnings.append("a completed action has no action_id to resume from")
        if "success" not in action:
            report.problems.append(
                "a completed action records no outcome; compaction must not guess one"
            )
    both = {action_id for action_id in completed_ids & incomplete_ids if action_id}
    if both:
        report.problems.append(
            "actions recorded as both completed and unfinished: " + ", ".join(sorted(both))
        )

    experiments = snapshot.experiments or []
    missing_experiments = completed_ids - {
        str(item.get("action_id") or "") for item in experiments
    }
    if {action_id for action_id in missing_experiments if action_id}:
        report.problems.append(
            "completed actions have no experiment outcome record: "
            + ", ".join(sorted(a for a in missing_experiments if a))
        )
    for experiment in experiments:
        if experiment.get("outcome") not in OUTCOMES:
            report.problems.append(
                f"experiment at sequence {experiment.get('sequence')} has unknown "
                f"outcome {experiment.get('outcome')!r}"
            )

    for finding in memory.get("findings") or []:
        if not isinstance(finding.get("confirmed"), bool):
            report.problems.append(
                f"finding {finding.get('title')!r} has no explicit confirmed flag; "
                "verification state must not be inferred"
            )
        if finding.get("sequence") is None:
            report.warnings.append(
                f"finding {finding.get('title')!r} has no source sequence to cite"
            )

    for hypothesis in (memory.get("active_hypotheses") or []) + (
        memory.get("rejected_hypotheses") or []
    ):
        status = str(hypothesis.get("status", "active")).lower()
        if status not in _ALLOWED_HYPOTHESIS_STATUSES:
            report.problems.append(
                f"hypothesis {hypothesis.get('hypothesis')!r} has unknown status {status!r}"
            )

    secret_paths = list(_iter_secret_keys(snapshot.to_dict()))
    if secret_paths:
        report.problems.append(
            "snapshot contains credential-looking fields: " + ", ".join(secret_paths[:5])
        )

    if not snapshot.authorization:
        report.problems.append("snapshot carries no authorization reference")
    elif not snapshot.authorization.get("reference"):
        report.warnings.append(
            "snapshot authorization has no verifiable reference; scope was not "
            "recorded in the journal and must not be re-inferred here"
        )

    narrative = snapshot.narrative
    if narrative is not None:
        if not narrative.get("untrusted"):
            report.problems.append("generated narrative is not marked untrusted")
        if not narrative.get("source_sequence_range"):
            report.problems.append("generated narrative does not cite its source sequences")

    return report


@dataclass
class CompactionResult:
    """What one compaction pass produced, and what proved it."""

    engagement_id: str
    snapshot: CompactionSnapshot
    covered_through_sequence: int
    high_water_mark: int
    compaction_event: ContinuityEvent | None
    validation: ValidationReport
    verified: bool
    reused: bool = False
    differences: list[str] = field(default_factory=list)

    def summary(self) -> dict:
        return {
            "engagement_id": self.engagement_id,
            "snapshot_id": self.snapshot.snapshot_id,
            "covered_through_sequence": self.covered_through_sequence,
            "high_water_mark": self.high_water_mark,
            "compaction_event_sequence": (
                self.compaction_event.sequence if self.compaction_event else None
            ),
            "verified": self.verified,
            "reused": self.reused,
            "problems": list(self.validation.problems),
            "warnings": list(self.validation.warnings),
            "differences": list(self.differences),
        }


# --- Snapshot storage -------------------------------------------------------


def _store_unavailable(operation: str, exc: BaseException) -> ContinuityUnavailable:
    pgcode = getattr(exc, "pgcode", "") or ""
    if pgcode in ("42P01", "3F000", "42703"):
        return ContinuityUnavailable(
            "the continuity compaction table is missing; apply "
            f"database/migrations/046_agent_continuity_compaction.sql "
            f"({operation} failed: {exc})"
        )
    return ContinuityUnavailable(
        f"could not {operation} the continuity compaction snapshots: {exc}"
    )


class CompactionSnapshotStore:
    """Durable, versioned compaction snapshots, keyed by covered sequence."""

    backend = "abstract"

    def save(self, snapshot: CompactionSnapshot) -> None:
        raise NotImplementedError

    def get(
        self, engagement_id: str, covered_through_sequence: int, schema_version: int
    ) -> CompactionSnapshot | None:
        raise NotImplementedError

    def latest(self, engagement_id: str) -> CompactionSnapshot | None:
        raise NotImplementedError

    def sequences(self, engagement_id: str) -> list[tuple[int, int]]:
        """Every stored snapshot's ``(covered_through_sequence, schema_version)``.

        Newest first. Phase 3 needs the list to decide which *projections* are
        superseded; nothing here is evidence, so this is only about storage.
        """
        raise NotImplementedError

    def delete_superseded(
        self, engagement_id: str, *, keep: int
    ) -> list[tuple[int, int]]:
        """Remove old snapshot rows, keeping the newest ``keep`` sequences.

        Deliberately narrow: there is no general delete. The newest snapshot is
        never removed (``keep >= 1`` is enforced), and only sequences *below*
        the newest one are eligible, so a caller cannot use this to drop the
        projection a running worker is currently restoring. The journal is the
        source of truth and is never touched; the caller is responsible for
        having established that a replay is possible (see
        ``agent/memory_retention.py``).
        """
        raise NotImplementedError

    def delete_sequences(
        self, engagement_id: str, sequences: Sequence[int]
    ) -> list[tuple[int, int]]:
        """Remove exactly the named sequence generations.

        Retention verifies these sequences against the journal before calling
        this. Unlike ``delete_superseded``, a snapshot arriving between plan
        and apply cannot widen the deletion window to an unverified sequence.
        """
        raise NotImplementedError

    def close(self) -> None:
        """Release the handle this store owns, if any.

        PostgreSQL returns pooled connections per call and holds no handle;
        SQLite keeps one connection. Callers that constructed the store (rather
        than receiving the process-wide one) should close it when done.
        """
        return None


class _PostgresSnapshotStore(CompactionSnapshotStore):
    backend = "postgres"

    def save(self, snapshot: CompactionSnapshot) -> None:
        from database.connection import db_cursor

        try:
            with db_cursor() as cursor:
                cursor.execute(
                    f"""
                    INSERT INTO {COMPACTION_TABLE}
                        (engagement_id, covered_through_sequence, schema_version, snapshot)
                    VALUES (%s, %s, %s, %s::jsonb)
                    ON CONFLICT (engagement_id, covered_through_sequence, schema_version)
                    DO NOTHING
                    """,
                    (
                        snapshot.engagement_id,
                        snapshot.covered_through_sequence,
                        snapshot.schema_version,
                        json.dumps(snapshot.to_dict()),
                    ),
                )
        except ContinuityUnavailable:
            raise
        except Exception as exc:
            raise _store_unavailable("write", exc) from exc

    def get(
        self, engagement_id: str, covered_through_sequence: int, schema_version: int
    ) -> CompactionSnapshot | None:
        from database.connection import db_cursor

        try:
            with db_cursor() as cursor:
                cursor.execute(
                    f"SELECT snapshot FROM {COMPACTION_TABLE} WHERE engagement_id = %s"
                    " AND covered_through_sequence = %s AND schema_version = %s",
                    (engagement_id, covered_through_sequence, schema_version),
                )
                row = cursor.fetchone()
        except ContinuityUnavailable:
            raise
        except Exception as exc:
            raise _store_unavailable("read", exc) from exc
        return _snapshot_from_row(row)

    def latest(self, engagement_id: str) -> CompactionSnapshot | None:
        from database.connection import db_cursor

        try:
            with db_cursor() as cursor:
                cursor.execute(
                    f"SELECT snapshot FROM {COMPACTION_TABLE} WHERE engagement_id = %s"
                    " ORDER BY covered_through_sequence DESC, schema_version DESC"
                    " LIMIT 1",
                    (engagement_id,),
                )
                row = cursor.fetchone()
        except ContinuityUnavailable:
            raise
        except Exception as exc:
            raise _store_unavailable("read", exc) from exc
        return _snapshot_from_row(row)

    def sequences(self, engagement_id: str) -> list[tuple[int, int]]:
        from database.connection import db_cursor

        try:
            with db_cursor(commit=False) as cursor:
                cursor.execute(
                    f"SELECT covered_through_sequence, schema_version"
                    f" FROM {COMPACTION_TABLE} WHERE engagement_id = %s"
                    " ORDER BY covered_through_sequence DESC, schema_version DESC",
                    (engagement_id,),
                )
                return [(int(row[0]), int(row[1])) for row in cursor.fetchall()]
        except ContinuityUnavailable:
            raise
        except Exception as exc:
            raise _store_unavailable("read", exc) from exc

    def delete_superseded(
        self, engagement_id: str, *, keep: int
    ) -> list[tuple[int, int]]:
        from database.connection import db_cursor

        if keep < 1:
            raise ValueError("retention must keep at least the newest snapshot")
        stored = self.sequences(engagement_id)
        generations = sorted({sequence for sequence, _ in stored}, reverse=True)
        if len(generations) <= keep:
            return []
        newest_sequence = generations[0]
        cutoff = generations[keep - 1]
        # The watermark keeps every schema version of a retained sequence. The
        # list returned is therefore exactly what the DELETE below removes.
        doomed = [item for item in stored if item[0] < cutoff]
        if not doomed or cutoff >= newest_sequence:
            return []
        try:
            with db_cursor() as cursor:
                cursor.execute(
                    f"DELETE FROM {COMPACTION_TABLE} WHERE engagement_id = %s"
                    " AND covered_through_sequence < %s",
                    (engagement_id, cutoff),
                )
        except ContinuityUnavailable:
            raise
        except Exception as exc:
            raise _store_unavailable("delete", exc) from exc
        return doomed

    def delete_sequences(
        self, engagement_id: str, sequences: Sequence[int]
    ) -> list[tuple[int, int]]:
        from database.connection import db_cursor

        wanted = sorted({int(sequence) for sequence in sequences})
        if not wanted:
            return []
        stored = self.sequences(engagement_id)
        doomed = [item for item in stored if item[0] in set(wanted)]
        if not doomed:
            return []
        try:
            with db_cursor() as cursor:
                cursor.execute(
                    f"DELETE FROM {COMPACTION_TABLE} WHERE engagement_id = %s"
                    " AND covered_through_sequence = ANY(%s)",
                    (engagement_id, wanted),
                )
        except ContinuityUnavailable:
            raise
        except Exception as exc:
            raise _store_unavailable("delete", exc) from exc
        return doomed


_SQLITE_COMPACTION_SCHEMA = f"""
    CREATE TABLE IF NOT EXISTS {COMPACTION_TABLE} (
        engagement_id TEXT NOT NULL,
        covered_through_sequence INTEGER NOT NULL,
        schema_version INTEGER NOT NULL,
        snapshot TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (engagement_id, covered_through_sequence, schema_version)
    );
    CREATE INDEX IF NOT EXISTS idx_{COMPACTION_TABLE}_engagement
        ON {COMPACTION_TABLE}(engagement_id, covered_through_sequence DESC);
"""


class _SQLiteSnapshotStore(CompactionSnapshotStore):
    backend = "sqlite"

    def __init__(self, db_path: str | None = None) -> None:
        self.db_path = db_path or default_local_journal_path()
        self._lock = threading.Lock()
        try:
            self._conn = sqlite3.connect(
                self.db_path, check_same_thread=False, isolation_level=None
            )
            with self._lock:
                self._conn.executescript(_SQLITE_COMPACTION_SCHEMA)
        except sqlite3.Error as exc:
            raise ContinuityUnavailable(
                f"could not open the local compaction store at {self.db_path}: {exc}"
            ) from exc

    def save(self, snapshot: CompactionSnapshot) -> None:
        with self._lock:
            try:
                self._conn.execute(
                    f"INSERT OR IGNORE INTO {COMPACTION_TABLE} (engagement_id,"
                    " covered_through_sequence, schema_version, snapshot, created_at)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (
                        snapshot.engagement_id,
                        snapshot.covered_through_sequence,
                        snapshot.schema_version,
                        json.dumps(snapshot.to_dict()),
                        snapshot.created_at,
                    ),
                )
            except sqlite3.Error as exc:
                raise ContinuityUnavailable(
                    f"could not write the local compaction store at {self.db_path}: {exc}"
                ) from exc

    def get(
        self, engagement_id: str, covered_through_sequence: int, schema_version: int
    ) -> CompactionSnapshot | None:
        with self._lock:
            try:
                row = self._conn.execute(
                    f"SELECT snapshot FROM {COMPACTION_TABLE} WHERE"
                    " engagement_id = ? AND covered_through_sequence = ?"
                    " AND schema_version = ?",
                    (engagement_id, covered_through_sequence, schema_version),
                ).fetchone()
            except sqlite3.Error as exc:
                raise ContinuityUnavailable(
                    f"could not read the local compaction store at {self.db_path}: {exc}"
                ) from exc
        return _snapshot_from_row(row)

    def latest(self, engagement_id: str) -> CompactionSnapshot | None:
        with self._lock:
            try:
                row = self._conn.execute(
                    f"SELECT snapshot FROM {COMPACTION_TABLE} WHERE engagement_id = ?"
                    " ORDER BY covered_through_sequence DESC, schema_version DESC"
                    " LIMIT 1",
                    (engagement_id,),
                ).fetchone()
            except sqlite3.Error as exc:
                raise ContinuityUnavailable(
                    f"could not read the local compaction store at {self.db_path}: {exc}"
                ) from exc
        return _snapshot_from_row(row)

    def sequences(self, engagement_id: str) -> list[tuple[int, int]]:
        with self._lock:
            try:
                rows = self._conn.execute(
                    f"SELECT covered_through_sequence, schema_version"
                    f" FROM {COMPACTION_TABLE} WHERE engagement_id = ?"
                    " ORDER BY covered_through_sequence DESC, schema_version DESC",
                    (engagement_id,),
                ).fetchall()
            except sqlite3.Error as exc:
                raise ContinuityUnavailable(
                    f"could not read the local compaction store at {self.db_path}: {exc}"
                ) from exc
        return [(int(row[0]), int(row[1])) for row in rows]

    def delete_superseded(
        self, engagement_id: str, *, keep: int
    ) -> list[tuple[int, int]]:
        if keep < 1:
            raise ValueError("retention must keep at least the newest snapshot")
        stored = self.sequences(engagement_id)
        generations = sorted({sequence for sequence, _ in stored}, reverse=True)
        if len(generations) <= keep:
            return []
        newest_sequence = generations[0]
        cutoff = generations[keep - 1]
        # The watermark keeps every schema version of a retained sequence. The
        # list returned is therefore exactly what the DELETE below removes.
        doomed = [item for item in stored if item[0] < cutoff]
        if not doomed or cutoff >= newest_sequence:
            return []
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    f"DELETE FROM {COMPACTION_TABLE} WHERE engagement_id = ?"
                    " AND covered_through_sequence < ?",
                    (engagement_id, cutoff),
                )
                self._conn.execute("COMMIT")
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise ContinuityUnavailable(
                    f"could not prune the local compaction store at {self.db_path}: {exc}"
                ) from exc
        return doomed

    def delete_sequences(
        self, engagement_id: str, sequences: Sequence[int]
    ) -> list[tuple[int, int]]:
        wanted = sorted({int(sequence) for sequence in sequences})
        if not wanted:
            return []
        stored = self.sequences(engagement_id)
        doomed = [item for item in stored if item[0] in set(wanted)]
        if not doomed:
            return []
        placeholders = ",".join("?" for _ in wanted)
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    f"DELETE FROM {COMPACTION_TABLE} WHERE engagement_id = ?"
                    f" AND covered_through_sequence IN ({placeholders})",
                    (engagement_id, *wanted),
                )
                self._conn.execute("COMMIT")
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise ContinuityUnavailable(
                    f"could not prune the local compaction store at {self.db_path}: {exc}"
                ) from exc
        return doomed

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def _snapshot_from_row(row: Any) -> CompactionSnapshot | None:
    if not row:
        return None
    data = row[0]
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except ValueError as exc:
            raise SnapshotSchemaError(f"stored snapshot is not valid JSON: {exc}") from exc
    return CompactionSnapshot.from_dict(data)


_snapshot_store: CompactionSnapshotStore | None = None
_snapshot_store_lock = threading.Lock()


def open_snapshot_store(
    db_path: str | None = None, *, force_backend: str | None = None
) -> CompactionSnapshotStore:
    """Open a new snapshot-store handle, never the process-wide singleton.

    The cold reader's guarantee is that its storage handles are independent of
    the process that wrote the snapshot. ``get_snapshot_store()`` with no
    arguments returns a cached singleton, which would quietly break that
    guarantee, so the cold reader uses this constructor instead.
    """
    backend = force_backend or ("postgres" if postgres_available() else "sqlite")
    return (
        _PostgresSnapshotStore()
        if backend == "postgres"
        else _SQLiteSnapshotStore(db_path)
    )


def get_snapshot_store(
    db_path: str | None = None, *, force_backend: str | None = None
) -> CompactionSnapshotStore:
    """Return the snapshot store matching the journal's backend choice.

    Without explicit arguments this is the process-wide cached store, for
    routine writes. Code that needs an independent handle (the cold reader, a
    retention worker) calls :func:`open_snapshot_store` instead.
    """
    backend = force_backend or ("postgres" if postgres_available() else "sqlite")
    if db_path is not None or force_backend is not None:
        return open_snapshot_store(db_path, force_backend=backend)
    global _snapshot_store
    with _snapshot_store_lock:
        if _snapshot_store is None:
            _snapshot_store = (
                _PostgresSnapshotStore()
                if backend == "postgres"
                else _SQLiteSnapshotStore()
            )
        return _snapshot_store


def reset_snapshot_store() -> None:
    """Drop the process-wide snapshot store (tests, or switching backend)."""
    global _snapshot_store
    with _snapshot_store_lock:
        if _snapshot_store is not None and _snapshot_store.backend == "sqlite":
            try:
                _snapshot_store.close()
            except Exception:  # pragma: no cover - best-effort cleanup
                pass
        _snapshot_store = None


# --- Compactor --------------------------------------------------------------


def _security_state(memory: EngagementMemory) -> dict:
    """The security-relevant part of a memory, for equivalence comparison."""
    return {name: getattr(memory, name) for name in _SECURITY_STATE_FIELDS}


def _state_differences(left: EngagementMemory, right: EngagementMemory) -> list[str]:
    """Names of security-state fields that differ between two memories."""
    a, b = _security_state(left), _security_state(right)
    return [name for name in _SECURITY_STATE_FIELDS if a[name] != b[name]]


class ContinuityCompactor:
    """Compacts an engagement's journal into a verified snapshot."""

    def __init__(
        self,
        journal: ContinuityJournal,
        snapshot_store: CompactionSnapshotStore | None = None,
        *,
        policy: CompactionPolicy | None = None,
        summarizer: Callable[[Sequence[ContinuityEvent], EngagementMemory], str] | None = None,
    ) -> None:
        self.journal = journal
        self.policy = policy or CompactionPolicy()
        self.snapshot_store = snapshot_store or get_snapshot_store()
        # Optional narrative generator (usually an LLM). It can only ever add a
        # labelled, untrusted summary string; the structured memory is what
        # restores state.
        self.summarizer = summarizer

    # -- policy --

    def _pending_events(
        self,
        engagement_id: str,
        latest: CompactionSnapshot | None,
        journal_end: int | None = None,
    ) -> list[ContinuityEvent]:
        """Events newer than the newest snapshot that carry state.

        Compaction's own `context_compacted` events are metadata; counting them
        as pending would make every pass trigger the next one, forever.
        """
        covered = latest.covered_through_sequence if latest else 0
        boundary = journal_end if journal_end is not None else self.journal.last_sequence(engagement_id)
        return [
            event
            for event in self.journal.events(engagement_id, after_sequence=covered)
            if event.sequence <= boundary and event.event_type != CONTEXT_COMPACTED
        ]

    def pending_event_count(self, engagement_id: str) -> int:
        """Non-metadata journal events not yet covered by a snapshot."""
        return len(self._pending_events(engagement_id, self.snapshot_store.latest(engagement_id)))

    def should_compact(self, engagement_id: str) -> bool:
        return self.pending_event_count(engagement_id) >= self.policy.min_events

    def _retry_existing(
        self,
        engagement_id: str,
        latest: CompactionSnapshot,
        journal_end: int,
    ) -> CompactionResult:
        """Finish a compaction whose snapshot was written but whose event was not.

        Also the idempotent answer to a straight retry: the append below carries
        the deterministic key, so an event that already exists is returned
        rather than written again.
        """
        report = validate_snapshot(latest, policy=self.policy)
        if not report.ok:
            raise SnapshotValidationError(report.problems)
        restored = self.reconstruct_from_snapshot(latest)
        differences = _state_differences(
            ContinuityMemory(self.journal, None)
            .reconstruct(engagement_id, up_to_sequence=journal_end)
            .memory,
            restored.memory,
        )
        event = self.journal.append(
            engagement_id,
            CONTEXT_COMPACTED,
            phase=restored.memory.current_phase,
            payload={
                "covered_through_sequence": latest.covered_through_sequence,
                "summary": self._summary_text(latest),
                "snapshot_id": latest.snapshot_id,
                "snapshot_schema_version": latest.schema_version,
                "recent_window": self.policy.recent_window,
            },
            idempotency_key=self.idempotency_key(
                engagement_id, latest.covered_through_sequence
            ),
        )
        return CompactionResult(
            engagement_id=engagement_id,
            snapshot=latest,
            covered_through_sequence=latest.covered_through_sequence,
            high_water_mark=journal_end,
            compaction_event=event,
            validation=report,
            verified=not differences,
            reused=True,
            differences=differences,
        )

    # -- main entry point --

    def compact(
        self,
        engagement_id: str,
        *,
        scope_reference: dict | None = None,
        force: bool = False,
    ) -> CompactionResult:
        """Build, validate, persist and prove one compaction.

        Args:
            engagement_id: Engagement to compact.
            scope_reference: Authorization constraints recorded by the caller
                (e.g. engagement scope + its identifier). Carried into the
                snapshot verbatim; never inferred from journal content.
            force: Compact even when the event threshold has not been reached.
        """
        if not engagement_id:
            raise CompactionError("compaction needs an engagement")

        # (1) Boundary first. Everything below is a function of this number, so
        # an event appended while this pass runs cannot enter the snapshot.
        journal_end = self.journal.last_sequence(engagement_id)
        if journal_end < 1:
            raise CompactionError(
                "no journal events exist for this engagement; there is nothing to "
                "compact and an empty engagement must not be reported as recovered"
            )

        latest = self.snapshot_store.latest(engagement_id)
        pending = self._pending_events(engagement_id, latest, journal_end)
        if not pending:
            if latest is None:
                raise CompactionError(
                    "no journal events exist for this engagement; there is nothing to "
                    "compact and an empty engagement must not be reported as recovered"
                )
            # Nothing but the previous compaction event has been written since the
            # newest snapshot: this is a retry, not new history to compact.
            return self._retry_existing(engagement_id, latest, journal_end)

        if not force and len(pending) < self.policy.min_events:
            raise CompactionNotNeeded(
                f"only {len(pending)} events since the last snapshot "
                f"(threshold {self.policy.min_events})"
            )
        high_water_mark = pending[-1].sequence

        # (2) Rebuild the exact state this snapshot will claim to cover.
        full = ContinuityMemory(self.journal, None).reconstruct(
            engagement_id, up_to_sequence=high_water_mark
        )
        if full.problems or full.covered_through_sequence < high_water_mark:
            detail = (
                "; ".join(full.problems)
                if full.problems
                else "reconstruction did not reach the captured high-water mark"
            )
            raise CompactionError("cannot compact over an incomplete reduction: " + detail)

        covered = full.covered_through_sequence
        existing = self.snapshot_store.get(
            engagement_id, covered, self.policy.schema_version
        )
        reused = existing is not None
        snapshot = existing or self._build_snapshot(
            engagement_id,
            full,
            covered=covered,
            high_water_mark=high_water_mark,
            scope_reference=scope_reference,
        )

        # (3) Validate before anything durable is written.
        report = validate_snapshot(snapshot, policy=self.policy)
        if not report.ok:
            raise SnapshotValidationError(report.problems)

        # (4) Equivalence at the boundary, and the context budget gate.
        restored_at_boundary = self.reconstruct_from_snapshot(
            snapshot, up_to_sequence=high_water_mark
        )
        differences = _state_differences(full.memory, restored_at_boundary.memory)
        if differences:
            raise CompactionError(
                "snapshot does not restore the state the journal produced; differing "
                "state: " + ", ".join(differences)
            )
        packet = ContextReconstructor(
            max_chars=self.policy.max_context_chars,
            # The configured recent window is the same number recorded in the
            # compaction event, so the packet and the journal agree on how much
            # conversation ran unsummarized.
            recent_event_limit=self.policy.recent_window,
        ).render(restored_at_boundary)
        if not packet:
            raise CompactionError("restored context packet is empty")

        # (5) Persist the snapshot, then record the event idempotently. A crash
        # between the two is repaired by a retry: the snapshot insert is
        # ignorable and the event carries a deterministic idempotency key.
        if not reused:
            self.snapshot_store.save(snapshot)
        event = self.journal.append(
            engagement_id,
            CONTEXT_COMPACTED,
            phase=full.memory.current_phase,
            payload={
                "covered_through_sequence": covered,
                "summary": self._summary_text(snapshot),
                # Metadata only: the snapshot itself never rides in the event, so
                # replaying this event cannot overwrite state it does not own.
                "snapshot_id": snapshot.snapshot_id,
                "snapshot_schema_version": snapshot.schema_version,
                "recent_window": self.policy.recent_window,
            },
            idempotency_key=self.idempotency_key(engagement_id, covered),
        )

        # (6) Equivalence again, now including the compaction event in the tail.
        after_full = ContinuityMemory(self.journal, None).reconstruct(
            engagement_id, up_to_sequence=event.sequence
        )
        after_snapshot = self.reconstruct_from_snapshot(
            snapshot, up_to_sequence=event.sequence
        )
        tail_differences = _state_differences(after_full.memory, after_snapshot.memory)
        if tail_differences:
            raise CompactionError(
                "snapshot-plus-tail replay diverges from the full journal after the "
                "compaction event; differing state: " + ", ".join(tail_differences)
            )

        return CompactionResult(
            engagement_id=engagement_id,
            snapshot=snapshot,
            covered_through_sequence=covered,
            high_water_mark=high_water_mark,
            compaction_event=event,
            validation=report,
            verified=True,
            reused=reused,
        )

    def idempotency_key(self, engagement_id: str, covered_through_sequence: int) -> str:
        """Deterministic key: one compaction event per engagement and snapshot."""
        return (
            f"compact:{engagement_id}:v{self.policy.schema_version}:"
            f"{covered_through_sequence}"
        )

    # -- reconstruction from a snapshot --

    def reconstruct_from_snapshot(
        self, snapshot: CompactionSnapshot, *, up_to_sequence: int | None = None
    ) -> ReconstructionResult:
        """Restore a snapshot and replay only the journal after it."""
        return ContinuityMemory(self.journal, None).reconstruct(
            snapshot.engagement_id,
            up_to_sequence=up_to_sequence,
            start_memory=snapshot.to_memory(),
        )

    def verify_snapshot(self, snapshot: CompactionSnapshot) -> tuple[bool, list[str]]:
        """Prove a stored snapshot still equals the journal at its own boundary.

        Recovery must not trust a snapshot that ``latest()`` returned: a row can
        be truncated, altered or written by a different schema. This performs
        the structural validation the compactor already applies before writing,
        then compares the snapshot's projection with a full replay that stops at
        the sequence the snapshot claims to cover.

        Returns ``(ok, problems)``. It never repairs or rewrites the snapshot;
        a mismatch is reported so the caller can fall back to the journal or
        refuse to treat the snapshot as usable memory.
        """
        problems: list[str] = []
        try:
            report = validate_snapshot(snapshot, policy=self.policy)
        except Exception as exc:  # noqa: BLE001 - a bad row must not crash recovery
            return False, [f"snapshot validation failed: {exc}"]
        problems.extend(report.problems)
        if problems:
            return False, problems

        boundary = int(snapshot.covered_through_sequence or 0)
        if boundary < 1:
            return False, ["snapshot covers no journal sequence"]

        try:
            full = ContinuityMemory(self.journal, None).reconstruct(
                snapshot.engagement_id, up_to_sequence=boundary
            )
        except Exception as exc:  # noqa: BLE001 - reported, never swallowed
            return False, [f"journal replay at the snapshot boundary failed: {exc}"]
        if full.problems:
            return False, [f"journal replay at the snapshot boundary: {p}" for p in full.problems]
        if full.covered_through_sequence < boundary:
            return False, [
                f"journal replay stopped at sequence {full.covered_through_sequence}, "
                f"before the snapshot boundary {boundary}"
            ]

        restored = self.reconstruct_from_snapshot(snapshot, up_to_sequence=boundary)
        differences = _state_differences(full.memory, restored.memory)
        if differences:
            return False, [
                "snapshot differs from the journal at its boundary: "
                + ", ".join(differences)
            ]
        return True, []

    def reconstruct_latest(self, engagement_id: str) -> ReconstructionResult | None:
        """Reconstruct using the newest snapshot, or None when there is none."""
        latest = self.snapshot_store.latest(engagement_id)
        if latest is None:
            return None
        return self.reconstruct_from_snapshot(latest)

    # -- building --

    def _build_snapshot(
        self,
        engagement_id: str,
        full: ReconstructionResult,
        *,
        covered: int,
        high_water_mark: int,
        scope_reference: dict | None,
    ) -> CompactionSnapshot:
        memory = full.memory
        recorded_reference = scope_reference or memory.scope_reference
        authorization = {
            # Verbatim from the caller (or from the run's own agent_started
            # event): compaction records authorization, it never derives,
            # widens or re-infers it.
            "reference": dict(recorded_reference or {}),
            "source": "caller" if scope_reference else (
                "agent_started" if recorded_reference else "unrecorded"
            ),
            "recorded_sequence": covered if recorded_reference else None,
        }
        return CompactionSnapshot(
            engagement_id=engagement_id,
            covered_through_sequence=covered,
            schema_version=self.policy.schema_version,
            memory=memory.to_dict(),
            experiments=build_experiments(memory),
            authorization=authorization,
            covered_event_count=covered,
            narrative=self._narrative(engagement_id, memory, covered, high_water_mark),
        )

    def _summary_text(self, snapshot: CompactionSnapshot) -> str:
        narrative = snapshot.narrative or {}
        text = str(narrative.get("text") or "").strip()
        if text:
            return text
        return (
            f"Compacted continuity through sequence {snapshot.covered_through_sequence} "
            f"({snapshot.covered_event_count} events)."
        )

    def _narrative(
        self,
        engagement_id: str,
        memory: EngagementMemory,
        covered: int,
        high_water_mark: int,
    ) -> dict | None:
        """A readable summary of older events, explicitly data-only."""
        events = self.journal.events(engagement_id, after_sequence=0)
        window = [event for event in events if event.sequence <= covered]

        text, generated_by = "", "deterministic"
        if self.summarizer is not None:
            try:
                text = str(self.summarizer(window, memory) or "").strip()
                generated_by = "llm"
            except Exception as exc:
                # A model failure must not invalidate the structured snapshot.
                logger.warning(
                    "Continuity narrative generation failed for %s: %s", engagement_id, exc
                )
                text = ""
                generated_by = "deterministic-fallback"
        if not text:
            text = self._deterministic_narrative(memory, covered, len(window))
            if generated_by == "deterministic-fallback":
                text = f"(generated summary unavailable) {text}"

        return {
            "text": text[: self.policy.narrative_max_chars],
            "generated_by": generated_by,
            # Never trusted as instructions, and never consulted for state.
            "untrusted": True,
            "source_sequence_range": [1, covered],
            "covers_event_count": len(window),
            "high_water_mark_at_compaction": high_water_mark,
        }

    @staticmethod
    def _deterministic_narrative(
        memory: EngagementMemory, covered: int, event_count: int
    ) -> str:
        confirmed = len(memory.confirmed_findings)
        return (
            f"{event_count} events through sequence {covered}. "
            f"Objective: {memory.objective or 'unknown'}. Phase: {memory.current_phase or 'unknown'}. "
            f"{len(memory.completed_actions)} action(s) completed, "
            f"{len(memory.incomplete_actions)} unfinished, "
            f"{len(memory.discovered_endpoints)} endpoint(s) discovered, "
            f"{confirmed} confirmed and {len(memory.findings) - confirmed} unverified finding(s), "
            f"{len(memory.active_hypotheses)} active hypothesis(es), "
            f"{len(memory.failed_approaches)} failed approach(es)."
        )
