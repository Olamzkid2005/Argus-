"""
database/sqlite_checkpoint.py — SQLite-backed checkpoint manager for local mode.

Provides checkpoint save/load/resume for the CLI's ``argus assess --local``
flow, enabling recovery from crashes mid-assessment. Each phase completion
saves a checkpoint with engagement metadata, and a ``resume`` command can
pick up where the last assessment left off.

Usage::

    from database.sqlite_checkpoint import SQLiteCheckpointManager

    mgr = SQLiteCheckpointManager(":memory:")
    cpid = mgr.save_checkpoint(engagement_id, "scan", {
        "target": "https://example.com",
        "phase_results": [...],
    })
    plan = mgr.get_resume_plan(engagement_id)
    mgr.close()
"""

from __future__ import annotations

import logging
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

logger = logging.getLogger(__name__)


@dataclass
class ResumePlan:
    """Resume plan derived from the latest checkpoint."""

    engagement_id: str
    completed_phase: str | None
    next_phase: str | None
    remaining_phases: list[str]
    partial_results: dict
    checkpoint_timestamp: str
    can_resume: bool
    reason: str = ""


_PHASE_ORDER = ["recon", "scan", "analyze", "report"]


def _now_iso() -> str:
    """Return ISO 8601 timestamp string."""
    return datetime.now(UTC).isoformat()


def _ensure_tables(conn: sqlite3.Connection) -> None:
    """Create checkpoints table and upgrade legacy tables in place."""
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS checkpoints (
            id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            phase TEXT NOT NULL,
            data TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            schema_version INTEGER NOT NULL DEFAULT 1,
            checksum TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_checkpoints_engagement
            ON checkpoints(engagement_id, created_at DESC);
    """)
    columns = {
        row[1] for row in conn.execute("PRAGMA table_info(checkpoints)").fetchall()
    }
    if "schema_version" not in columns:
        conn.execute(
            "ALTER TABLE checkpoints ADD COLUMN schema_version INTEGER NOT NULL DEFAULT 1"
        )
    if "checksum" not in columns:
        conn.execute(
            "ALTER TABLE checkpoints ADD COLUMN checksum TEXT NOT NULL DEFAULT ''"
        )
    conn.commit()


class SQLiteCheckpointManager:
    """SQLite-backed checkpoint manager for standalone/local mode.

    Thread-safe via per-operation lock. Uses the same SQLite connection
    pattern as ``SQLiteEngagementRepo``.
    """

    def __init__(self, db_path: str = ":memory:"):
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._closed = False
        with self._lock:
            _ensure_tables(self._conn)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._conn.close()
            self._closed = True

    # ── Public API ───────────────────────────────────────────────────

    def save_checkpoint(self, engagement_id: str, phase: str, data: dict) -> str:
        """Save a checkpoint for a completed phase.

        Args:
            engagement_id: Engagement UUID.
            phase: Phase name (e.g. ``recon``, ``scan``).
            data: Arbitrary JSON-serializable data to checkpoint.

        Returns:
            Checkpoint ID.
        """
        from runtime.checkpoint_integrity import (
            CHECKPOINT_SCHEMA_VERSION,
            CheckpointPersistenceError,
            serialize_checkpoint,
        )

        if not str(engagement_id or "").strip():
            raise ValueError("engagement_id is required for a checkpoint")
        if not str(phase or "").strip():
            raise ValueError("phase is required for a checkpoint")
        data_text, checksum = serialize_checkpoint(data)
        cp_id = str(uuid.uuid4())
        now = _now_iso()
        with self._lock:
            if self._closed:
                raise CheckpointPersistenceError(
                    "checkpoint store is closed; checkpoint was not persisted"
                )
            try:
                with self._conn:
                    self._conn.execute(
                        """INSERT INTO checkpoints
                           (id, engagement_id, phase, data, created_at,
                            schema_version, checksum)
                           VALUES (?, ?, ?, ?, ?, ?, ?)""",
                        (
                            cp_id,
                            engagement_id,
                            phase,
                            data_text,
                            now,
                            CHECKPOINT_SCHEMA_VERSION,
                            checksum,
                        ),
                    )
            except sqlite3.Error as exc:
                raise CheckpointPersistenceError(
                    f"Failed to save checkpoint for {engagement_id}/{phase}: {exc}"
                ) from exc
            logger.debug("Saved checkpoint %s for %s/%s", cp_id[:8], engagement_id[:8], phase)
        return cp_id

    @staticmethod
    def _resolve_evidence_checker(evidence_checker=None):
        if evidence_checker is not None:
            return evidence_checker
        from runtime.checkpoint_integrity import default_evidence_checker

        return default_evidence_checker()

    def load_checkpoint_status(
        self, engagement_id: str, *, evidence_checker=None
    ):
        """Validate rows newest-first and classify the recovery outcome.

        If the newest row is invalid but an older valid row exists, the older
        row (last-known-good) is returned and the invalid row is listed in
        ``skipped``.
        """
        from runtime.checkpoint_integrity import (
            CheckpointLoadResult,
            CheckpointState,
            validate_checkpoint_payload,
        )

        evidence_checker = self._resolve_evidence_checker(evidence_checker)
        with self._lock:
            try:
                rows = self._conn.execute(
                    """SELECT id, engagement_id, phase, data, created_at,
                              schema_version, checksum
                       FROM checkpoints
                       WHERE engagement_id = ?
                       ORDER BY created_at DESC, rowid DESC""",
                    (engagement_id,),
                ).fetchall()
            except sqlite3.Error as exc:
                return CheckpointLoadResult(
                    CheckpointState.CORRUPTED,
                    error=f"checkpoint store could not be read: {exc}",
                )

        if not rows:
            return CheckpointLoadResult(CheckpointState.MISSING)

        skipped: list[str] = []
        first_invalid = None
        for row in rows:
            validation = validate_checkpoint_payload(
                engagement_id=row[1],
                phase=row[2],
                data=row[3],
                schema_version=row[5] if len(row) > 5 else 1,
                checksum=row[6] if len(row) > 6 else "",
                evidence_checker=evidence_checker,
                checkpoint_id=row[0],
                created_at=row[4],
            )
            if validation.valid:
                if skipped:
                    logger.warning(
                        "Ignored %d invalid checkpoint row(s) for %s; restored last-known-good %s",
                        len(skipped), engagement_id[:8], validation.checkpoint["id"][:8],
                    )
                return CheckpointLoadResult(
                    CheckpointState.VALID,
                    checkpoint=validation.checkpoint,
                    skipped=skipped,
                )
            skipped.append(f"{row[0]}: {validation.error}")
            if first_invalid is None:
                first_invalid = validation

        return CheckpointLoadResult(
            first_invalid.state if first_invalid else CheckpointState.CORRUPTED,
            error=first_invalid.error if first_invalid else "no valid checkpoint found",
            skipped=skipped,
        )

    def load_latest_checkpoint(
        self, engagement_id: str, *, evidence_checker=None
    ) -> dict | None:
        """Load the newest *valid* checkpoint for an engagement.

        Missing rows return None. Corrupted, truncated, incomplete,
        version-incompatible or evidence-unavailable rows are skipped when an
        older valid row exists; when none is valid, ``CheckpointIntegrityError``
        is raised instead of pretending recovery succeeded.
        """
        from runtime.checkpoint_integrity import (
            CheckpointIntegrityError,
            CheckpointState,
        )

        result = self.load_checkpoint_status(
            engagement_id, evidence_checker=evidence_checker
        )
        if result.state == CheckpointState.VALID:
            return result.checkpoint
        if result.state == CheckpointState.MISSING:
            return None
        raise CheckpointIntegrityError(
            result.error or "checkpoint could not be restored",
            state=result.state.value,
        )

    def restore_checkpoint(self, engagement_id: str, *, evidence_checker=None):
        """Return the validated checkpoint or classify why recovery failed."""
        return self.load_checkpoint_status(
            engagement_id, evidence_checker=evidence_checker
        )

    def get_resume_plan(
        self, engagement_id: str, *, evidence_checker=None
    ) -> ResumePlan | None:
        """Determine what to resume from the latest checkpoint.

        Args:
            engagement_id: Engagement UUID.
            evidence_checker: Optional evidence availability checker.

        Returns:
            ResumePlan describing the next phase to run, or None if
            no checkpoint exists or the engagement is already complete.
        """
        cp = self.load_latest_checkpoint(
            engagement_id, evidence_checker=evidence_checker
        )
        if cp is None:
            return None

        phase = cp["phase"]
        data = cp.get("data", {})

        # If the last completed phase is 'report', nothing to resume
        if phase == "report":
            return ResumePlan(
                engagement_id=engagement_id,
                completed_phase="report",
                next_phase=None,
                remaining_phases=[],
                partial_results=data,
                checkpoint_timestamp=cp["created_at"],
                can_resume=False,
                reason="Assessment already completed report phase",
            )

        # Find the next phase after the last completed one
        if phase in _PHASE_ORDER:
            idx = _PHASE_ORDER.index(phase)
            remaining = _PHASE_ORDER[idx + 1:]
            next_phase = remaining[0] if remaining else None
            return ResumePlan(
                engagement_id=engagement_id,
                completed_phase=phase,
                next_phase=next_phase,
                remaining_phases=remaining,
                partial_results=data,
                checkpoint_timestamp=cp["created_at"],
                can_resume=next_phase is not None,
                reason=f"Resuming after completed '{phase}' phase",
            )

        return ResumePlan(
            engagement_id=engagement_id,
            completed_phase=None,
            next_phase="recon",
            remaining_phases=_PHASE_ORDER,
            partial_results=data,
            checkpoint_timestamp=cp["created_at"],
            can_resume=True,
            reason=f"Unknown phase '{phase}' — restarting from beginning",
        )

    def save_tool_checkpoint(
        self, engagement_id: str, phase: str, tool_name: str, data: dict
    ) -> str:
        """Save a per-tool checkpoint, mirroring the PostgreSQL manager.

        A failure raises :class:`CheckpointPersistenceError`; it never returns
        an empty id or reports success without a committed row.
        """
        from runtime.checkpoint_integrity import (
            CHECKPOINT_SCHEMA_VERSION,
            CheckpointPersistenceError,
            serialize_checkpoint,
        )

        if not str(engagement_id or "").strip():
            raise ValueError("engagement_id is required for a tool checkpoint")
        if not str(phase or "").strip():
            raise ValueError("phase is required for a tool checkpoint")
        if not str(tool_name or "").strip():
            raise ValueError("tool_name is required for a tool checkpoint")
        data_text, checksum = serialize_checkpoint(data)
        cp_id = str(uuid.uuid4())
        now = _now_iso()
        with self._lock:
            if self._closed:
                raise CheckpointPersistenceError(
                    "checkpoint store is closed; tool checkpoint was not persisted"
                )
            try:
                with self._conn:
                    self._conn.execute(
                        """INSERT INTO checkpoints
                           (id, engagement_id, phase, data, created_at,
                            schema_version, checksum)
                           VALUES (?, ?, ?, ?, ?, ?, ?)""",
                        (
                            cp_id,
                            engagement_id,
                            f"{phase}:{tool_name}",
                            data_text,
                            now,
                            CHECKPOINT_SCHEMA_VERSION,
                            checksum,
                        ),
                    )
            except sqlite3.Error as exc:
                raise CheckpointPersistenceError(
                    f"Failed to save tool checkpoint for "
                    f"{engagement_id}/{phase}/{tool_name}: {exc}"
                ) from exc
        return cp_id

    def get_completed_tools(self, engagement_id: str, phase: str) -> list[str]:
        """Return tool names with a committed checkpoint for this phase."""
        from runtime.checkpoint_integrity import CheckpointPersistenceError

        prefix = f"{phase}:"
        with self._lock:
            if self._closed:
                raise CheckpointPersistenceError(
                    "checkpoint store is closed; completed tools cannot be read"
                )
            try:
                rows = self._conn.execute(
                    """SELECT phase FROM checkpoints
                       WHERE engagement_id = ? AND phase LIKE ?
                       ORDER BY created_at ASC""",
                    (engagement_id, f"{phase}:%"),
                ).fetchall()
            except sqlite3.Error as exc:
                raise CheckpointPersistenceError(
                    f"Failed to read completed tools for {engagement_id}/{phase}: {exc}"
                ) from exc
        completed: list[str] = []
        for row in rows:
            full_phase = str(row[0] or "")
            if full_phase.startswith(prefix):
                tool_name = full_phase[len(prefix):]
                if tool_name and tool_name not in completed:
                    completed.append(tool_name)
        return completed

    def has_checkpoint(self, engagement_id: str) -> bool:
        """Check if any checkpoints exist for an engagement."""
        with self._lock:
            cursor = self._conn.execute(
                "SELECT 1 FROM checkpoints WHERE engagement_id = ? LIMIT 1",
                (engagement_id,),
            )
            return cursor.fetchone() is not None

    def delete_checkpoints(self, engagement_id: str) -> int:
        """Delete all checkpoints for an engagement.

        Args:
            engagement_id: Engagement UUID.

        Returns:
            Number of checkpoints deleted.
        """
        with self._lock:
            cursor = self._conn.execute(
                "DELETE FROM checkpoints WHERE engagement_id = ?",
                (engagement_id,),
            )
            self._conn.commit()
            count = cursor.rowcount
            if count:
                logger.info("Deleted %d checkpoint(s) for %s", count, engagement_id[:8])
            return count

    def list_checkpoints(self, engagement_id: str) -> list[dict]:
        """List all checkpoint metadata for an engagement (data excluded)."""
        with self._lock:
            cursor = self._conn.execute(
                """SELECT id, engagement_id, phase, created_at
                   FROM checkpoints
                   WHERE engagement_id = ?
                   ORDER BY created_at DESC""",
                (engagement_id,),
            )
            return [
                {
                    "id": row[0],
                    "engagement_id": row[1],
                    "phase": row[2],
                    "created_at": row[3],
                }
                for row in cursor.fetchall()
            ]
