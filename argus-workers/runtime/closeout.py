"""Engagement closeout: explicit teardown with a durable, recoverable record.

Phase 7 asks for one teardown step when an assessment stops — stop workers,
cancel outstanding operations, close sessions, release workspaces and other
temporary resources, persist required artifacts, finalise engagement state and
record the cleanup result. Before this module the process had task-level
finalization (``aee.manager.AEEManager.finalize_task``) and a process-level
signal handler (``shutdown_handler.GracefulShutdownHandler``), but no
engagement-level closeout and no durable record of one.

Design rules, in the order they constrain the code:

**Cleanup never destroys evidence.** Nothing here deletes a finding, an
artifact, a quarantined bundle or a journal event. Workspaces are destroyed only
through ``AEEManager.finalize_task``, which persists and verifies the artifact
bundle first and quarantines the bundle when persistence fails. A workspace
directory with no session record is *reported*, never removed: without a session
record there is no proof its contents are disposable.

**Cleanup never turns cancellation into completion.** The record keeps two
separate fields: ``outcome`` is what the caller says happened (``cancelled``,
``failed``, ``completed``, ``interrupted``) and ``status`` is whether teardown
finished. An engagement state is only ever moved along a transition the
existing :class:`state_machine.EngagementStateMachine` allows, and a terminal
state is never overwritten.

**Closeout is idempotent and recoverable.** Re-running with the same run key
returns the completed record without redoing work. A partial or failed record is
re-run, because each underlying step is idempotent by construction
(``finalize_task`` caches its result; destroying an already-destroyed workspace
is a no-op that reports ``missing``; releasing auth sessions twice is a no-op).

**Closeup is not authorization.** It never re-executes an action. Unresolved
actions left by an interrupted run are *reported* so a human or the next run can
reconcile them; re-running them without approval would be exactly the unsafe
recovery the programme forbids.

**Cleanup failure is visible.** Every step appends a result with its own status,
and a step that raises becomes a ``failed`` entry instead of aborting the
remaining teardown. The overall record is ``partial`` when some steps failed, so
a caller (and the CLI/MCP surfaces) can distinguish "cleanly closed" from
"closed with problems".
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from runtime.closeout_store import (
    DEFAULT_RUN_KEY,
    OUTCOMES,
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_IN_PROGRESS,
    STATUS_PARTIAL,
    CloseoutRecord,
    CloseoutStore,
    CloseoutUnavailable,
    get_closeout_store,
)

logger = logging.getLogger(__name__)

STEP_COMPLETED = "completed"
STEP_SKIPPED = "skipped"
STEP_FAILED = "failed"
STEP_RECORDED = "recorded"

#: States from the existing engagement state model that closeout must never
#: overwrite. Reading them from the machine itself would import a DB dependency
#: at module import time, so the names are duplicated here and covered by a test
#: that asserts they are terminal in ``state_machine.EngagementStateMachine``.
TERMINAL_STATES: frozenset[str] = frozenset({"complete", "failed"})


@dataclass
class StepResult:
    """The outcome of one teardown step."""

    name: str
    status: str
    detail: dict = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        payload: dict[str, Any] = {
            "name": self.name,
            "status": self.status,
            "detail": _redact(self.detail),
        }
        if self.problems:
            payload["problems"] = [str(item) for item in self.problems]
        return payload


@dataclass
class CloseoutResult:
    """What a closeout did (or why it did nothing)."""

    engagement_id: str
    record: CloseoutRecord
    already_closed: bool = False

    @property
    def status(self) -> str:
        return self.record.status

    @property
    def problems(self) -> list[str]:
        return list(self.record.problems)

    def to_dict(self) -> dict:
        payload = self.record.to_dict()
        payload["already_closed"] = self.already_closed
        return payload


def _finished_at() -> str:
    """UTC timestamp of a closeout finish, in the store's ISO format."""
    return datetime.now(UTC).isoformat()


# Keys whose values must never reach the closeout record or the logs.
_SECRET_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "authorization",
        "cookie",
        "set-cookie",
        "credential",
        "credentials",
        "private_key",
        "session_key",
        "dsn",
    }
)


def _redact(value: Any, *, depth: int = 0) -> Any:
    """Copy a mapping with secret-looking values replaced, for the record."""
    if depth > 4:
        return "…"
    if isinstance(value, dict):
        return {
            key: (
                "[redacted]"
                if str(key).strip().lower() in _SECRET_KEYS
                else _redact(item, depth=depth + 1)
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact(item, depth=depth + 1) for item in value]
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


# ── individual steps ────────────────────────────────────────────────────


def _session_records(manager: Any, engagement_id: str) -> list[Any]:
    """Live sessions known to the manager plus sessions left on disk.

    Both sources matter: a session created in this process is in memory, and a
    session left by a crashed worker is only on disk.
    """
    seen: dict[str, Any] = {}
    for session in list(getattr(manager, "_sessions", {}).values()):
        if getattr(session, "engagement_id", "") == engagement_id:
            seen[session.session_id] = session
    workspace_manager = getattr(manager, "workspace_manager", None)
    if workspace_manager is not None:
        for directory in workspace_manager.session_dirs():
            session_file = directory / "session.json"
            if not session_file.is_file():
                continue
            try:
                import json

                from aee.contracts import EnvironmentSession

                loaded = EnvironmentSession.from_dict(
                    json.loads(session_file.read_text("utf-8"))
                )
            except Exception as exc:  # noqa: BLE001 — reported by the step
                logger.debug(
                    "Closeout could not read session record %s: %s", session_file, exc
                )
                continue
            if loaded.engagement_id != engagement_id:
                continue
            seen.setdefault(loaded.session_id, loaded)
    return list(seen.values())


def _step_workers(
    manager: Any, engagement_id: str
) -> tuple[StepResult, list[dict], list[dict]]:
    """Finalize every worker session of this engagement, one at a time."""
    sessions = _session_records(manager, engagement_id)
    finalized: list[dict] = []
    artifact_refs: list[dict] = []
    problems: list[str] = []
    if not sessions:
        return (
            StepResult("workers", STEP_SKIPPED, {"reason": "no worker sessions"}),
            finalized,
            artifact_refs,
        )

    for session in sessions:
        try:
            result = manager.finalize_task(session.session_id)
        except Exception as exc:  # noqa: BLE001 — one session must not stop the rest
            problems.append(f"session {session.session_id}: {exc}")
            finalized.append(
                {"session_id": session.session_id, "task_id": session.task_id,
                 "state": "unknown", "error": str(exc)}
            )
            continue
        state = getattr(result, "task_state", None)
        state_value = getattr(state, "value", str(state))
        failures = list(getattr(result, "failure_details", []) or [])
        problems.extend(failures)
        refs = list(getattr(result, "artifact_refs", []) or [])
        artifact_refs.extend(refs)
        finalized.append(
            {
                "session_id": session.session_id,
                "task_id": session.task_id,
                "state": state_value,
                "persistence": str(
                    getattr(
                        getattr(result, "persistence_outcome", None),
                        "value",
                        getattr(result, "persistence_outcome", ""),
                    )
                ),
                "artifact_refs": len(refs),
                "quarantine": getattr(result, "quarantine_status", ""),
                "failures": failures,
            }
        )

    status = STEP_FAILED if problems else STEP_COMPLETED
    return (
        StepResult(
            "workers",
            status,
            {"sessions": finalized, "session_count": len(finalized)},
            problems,
        ),
        finalized,
        artifact_refs,
    )


def _step_workspaces(manager: Any, engagement_id: str) -> StepResult:
    """Report workspace directories this engagement owns, never delete them."""
    workspace_manager = getattr(manager, "workspace_manager", None)
    if workspace_manager is None:
        return StepResult(
            "workspaces", STEP_SKIPPED, {"reason": "no workspace manager attached"}
        )
    orphaned: list[str] = []
    present: list[str] = []
    try:
        for directory in workspace_manager.session_dirs():
            if not directory.is_dir():
                continue
            if f"/engagements/{engagement_id}/" not in str(directory) + "/":
                continue
            present.append(str(directory))
            if not (directory / "session.json").is_file():
                orphaned.append(str(directory))
    except Exception as exc:  # noqa: BLE001
        return StepResult("workspaces", STEP_FAILED, {}, [f"workspace scan failed: {exc}"])

    problems = [
        "workspace has no session record; not deleted because its contents are "
        f"unproven: {path}"
        for path in orphaned
    ]
    return StepResult(
        "workspaces",
        STEP_RECORDED,
        {"present": len(present), "orphaned": orphaned},
        problems,
    )


def _step_continuity(engagement_id: str, journal: Any | None) -> StepResult:
    """Report unresolved actions; never re-execute or rewrite the journal."""
    owned = False
    if journal is None:
        try:
            from agent.continuity_repository import open_continuity_journal

            # Uncached on purpose: a teardown read must not take ownership of
            # the process-wide journal a running worker resolves.
            journal = open_continuity_journal()
            owned = True
        except Exception as exc:  # noqa: BLE001
            return StepResult(
                "continuity",
                STEP_SKIPPED,
                {"reason": f"continuity store unavailable: {exc}"},
            )
    try:
        from agent.continuity_repository import TOOL_COMPLETED, TOOL_STARTED

        events = journal.events(
            engagement_id, event_types=[TOOL_STARTED, TOOL_COMPLETED]
        )
    except Exception as exc:  # noqa: BLE001
        return StepResult(
            "continuity", STEP_SKIPPED, {"reason": f"continuity read failed: {exc}"}
        )
    finally:
        if owned:
            try:
                journal.close()
            except Exception:  # pragma: no cover - best-effort cleanup
                pass

    started = {
        event.action_id
        for event in events
        if event.event_type == TOOL_STARTED and event.action_id
    }
    completed_types = {
        event.action_id
        for event in events
        if event.event_type == TOOL_COMPLETED and event.action_id
    }
    unresolved = sorted(started - completed_types)
    detail = {
        "actions_started": len(started),
        "actions_completed": len(completed_types),
        "unresolved_actions": unresolved[:50],
        "unresolved_count": len(unresolved),
    }
    problems: list[str] = []
    if unresolved:
        problems.append(
            f"{len(unresolved)} action(s) have an unknown outcome; reconcile before "
            "resuming, they are not re-executed automatically"
        )
    return StepResult(
        "continuity",
        STEP_RECORDED if unresolved else STEP_COMPLETED,
        detail,
        problems,
    )


def _step_auth_sessions(auth_sessions: Any, engagement_id: str) -> StepResult:
    if auth_sessions is None:
        return StepResult(
            "auth_sessions",
            STEP_SKIPPED,
            {"reason": "no auth session store attached to this closeout"},
        )
    release = getattr(auth_sessions, "release", None)
    if release is None:
        return StepResult(
            "auth_sessions",
            STEP_SKIPPED,
            {"reason": "attached store has no release(); not assuming it is safe"},
        )
    try:
        released = release(engagement_id)
    except Exception as exc:  # noqa: BLE001
        return StepResult(
            "auth_sessions", STEP_FAILED, {}, [f"releasing auth sessions failed: {exc}"]
        )
    return StepResult(
        "auth_sessions", STEP_COMPLETED, {"released": int(released or 0)}
    )


def _step_engagement_state(
    engagement_id: str,
    *,
    outcome: str,
    reason: str,
    state_machine_factory: Callable[[str], Any] | None,
) -> StepResult:
    """Move the engagement to its outcome state, never past a terminal one."""
    from state_machine import EngagementStateMachine

    factory = state_machine_factory
    if factory is None:
        from database.connection import local_mode_active
        from utils.validation import is_uuid

        if local_mode_active() or not is_uuid(engagement_id):
            return StepResult(
                "engagement_state",
                STEP_SKIPPED,
                {
                    "reason": (
                        "engagement state is not held by the PostgreSQL state "
                        "machine in this run (local mode or local engagement id)"
                    )
                },
            )
        # current_state=None lets the machine resolve the authoritative state
        # itself. Constructing with the default "created" would make closeout
        # act on a guess: a run that has already left "created" would attempt a
        # transition from the wrong state.
        factory = lambda eng: EngagementStateMachine(eng, current_state=None)  # noqa: E731

    try:
        machine = factory(engagement_id)
    except Exception as exc:  # noqa: BLE001
        return StepResult(
            "engagement_state",
            STEP_SKIPPED,
            {"reason": f"state machine unavailable: {exc}"},
        )

    current = str(getattr(machine, "current_state", "") or "")
    if not current:
        # The state decides whether a transition is allowed at all, so resolve
        # it before deciding anything. An unreadable state is reported as
        # unavailable, never guessed.
        resolve = getattr(machine, "_resolve_state_if_needed", None)
        try:
            if resolve is not None:
                resolve()
            current = str(getattr(machine, "current_state", "") or "")
        except Exception as exc:  # noqa: BLE001
            return StepResult(
                "engagement_state",
                STEP_SKIPPED,
                {"reason": f"engagement state unavailable: {exc}"},
            )
    if not current:
        return StepResult(
            "engagement_state",
            STEP_SKIPPED,
            {"reason": "engagement state could not be resolved"},
        )
    if current in TERMINAL_STATES:
        return StepResult(
            "engagement_state",
            STEP_SKIPPED,
            {"state": current, "reason": "already terminal; not overwritten"},
        )

    if outcome == "completed":
        target = "complete"
    elif outcome in ("failed", "cancelled", "interrupted"):
        target = "failed"
    else:
        # The caller does not know what happened. Guessing would write a false
        # completion (or a false failure) into the authoritative state, so the
        # state is left exactly as it is and the gap is recorded.
        return StepResult(
            "engagement_state",
            STEP_SKIPPED,
            {
                "state": current,
                "reason": f"outcome {outcome!r} does not imply a state transition",
            },
        )
    allowed = getattr(machine, "TRANSITIONS", {}).get(current, [])
    if target not in allowed:
        return StepResult(
            "engagement_state",
            STEP_SKIPPED,
            {
                "state": current,
                "target": target,
                "reason": "no valid transition from the current state",
            },
        )
    try:
        transitioned = machine.safe_transition(
            target, reason or f"engagement closeout ({outcome})"
        )
    except Exception as exc:  # noqa: BLE001
        return StepResult(
            "engagement_state",
            STEP_FAILED,
            {"state": current, "target": target},
            [f"state transition failed: {exc}"],
        )
    if not transitioned:
        return StepResult(
            "engagement_state",
            STEP_SKIPPED,
            {
                "state": current,
                "target": target,
                "reason": "concurrent update moved the engagement; not retried",
            },
        )
    return StepResult(
        "engagement_state", STEP_COMPLETED, {"from": current, "to": target}
    )


def _step_incremental_intelligence(
    engagement_id: str, *, journal: Any | None = None
) -> StepResult:
    """Accumulate newly verified discoveries into reusable intelligence.

    This is a lifecycle hook, not verification: only discoveries SPEC already
    verified (and that re-validate against the authoritative verification
    store) become intelligence. An unavailable service is reported as skipped
    and never creates false knowledge or fails the teardown.
    """
    try:
        from incremental_intelligence.service import (
            get_incremental_service,
            incremental_intelligence_enabled,
        )

        if not incremental_intelligence_enabled():
            return StepResult(
                "incremental_intelligence",
                STEP_SKIPPED,
                {"reason": "Incremental Intelligence is disabled"},
            )
        service = get_incremental_service()
        result = service.accumulate_for_engagement(engagement_id)
        stale_marked: list[dict[str, Any]] = []
        if result.available and result.authorized:
            opened_journal = journal
            owned_journal = False
            try:
                stale_marked = service.apply_staleness(engagement_id)
            except Exception:  # noqa: BLE001 - staleness sweep is non-fatal
                stale_marked = []
            try:
                from incremental_intelligence.memory import journal_accumulation

                if opened_journal is None:
                    from agent.continuity_repository import open_continuity_journal

                    opened_journal = open_continuity_journal()
                    owned_journal = True
                journal_accumulation(opened_journal, engagement_id, result)
            except Exception:  # noqa: BLE001 - memory audit is non-fatal
                pass
            finally:
                if owned_journal:
                    try:
                        opened_journal.close()
                    except Exception:  # pragma: no cover - best-effort cleanup
                        pass
    except Exception as exc:  # noqa: BLE001 - optional lifecycle hook
        return StepResult(
            "incremental_intelligence",
            STEP_SKIPPED,
            {
                "available": False,
                "reason": f"intelligence accumulation unavailable: {exc}",
            },
        )
    detail = result.to_dict()
    if not result.available or not result.authorized:
        return StepResult(
            "incremental_intelligence",
            STEP_SKIPPED,
            {
                "available": bool(result.available),
                "authorized": bool(result.authorized),
                "reason": result.reason,
                "errors": detail.get("errors", [])[:10],
            },
        )
    return StepResult(
        "incremental_intelligence",
        STEP_COMPLETED,
        {
            "available": bool(result.available),
            "authorized": bool(result.authorized),
            "stale_marked": len(stale_marked),
            "created": result.created,
            "updated": result.updated,
            "duplicate": result.duplicate,
            "conflicted": result.conflicted,
            "stale": result.stale,
            "invalidated": result.invalidated,
            "skipped": result.skipped,
            "errors": detail.get("errors", [])[:10],
        },
    )


# ── the closeout ────────────────────────────────────────────────────────


class EngagementCloseout:
    """Runs the teardown steps for one engagement and records the result."""

    def __init__(
        self,
        *,
        store: CloseoutStore | None = None,
        aee_manager: Any | None = None,
        journal: Any | None = None,
        auth_sessions: Any | None = None,
        state_machine_factory: Callable[[str], Any] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._store = store
        self._aee_manager = aee_manager
        self._journal = journal
        self._auth_sessions = auth_sessions
        self._state_machine_factory = state_machine_factory
        self._clock = clock or time.time

    # -- dependencies resolved lazily so a missing one is reported, not fatal --

    def _store_or_fail(self) -> CloseoutStore:
        if self._store is None:
            self._store = get_closeout_store()
        return self._store

    def _manager(self) -> Any:
        if self._aee_manager is not None:
            return self._aee_manager
        from aee.manager import get_aee_manager

        return get_aee_manager()

    # -- public API --

    def run(
        self,
        engagement_id: str,
        *,
        outcome: str = "unknown",
        reason: str = "",
        run_key: str = DEFAULT_RUN_KEY,
        objective: str = "",
    ) -> CloseoutResult:
        engagement_id = str(engagement_id or "").strip()
        if not engagement_id:
            raise ValueError("closeout requires an engagement id")
        if outcome not in OUTCOMES:
            # Validate before any teardown: an unknown outcome would be recorded
            # as a cleanup that happened for a reason nobody can name, and the
            # caller's bug would be hidden behind a successful-looking record.
            raise ValueError(
                f"unknown closeout outcome {outcome!r}; expected one of "
                f"{sorted(OUTCOMES)}"
            )
        try:
            store = self._store_or_fail()
        except CloseoutUnavailable as exc:
            # No durable record: still run teardown, but say the record is missing
            # instead of pretending the closeout was recorded.
            logger.warning("Closeout store unavailable for %s: %s", engagement_id, exc)
            record = CloseoutRecord(
                engagement_id=engagement_id,
                run_key=run_key,
                outcome=outcome,
                reason=reason,
                status=STATUS_IN_PROGRESS,
            )
            return self._execute(engagement_id, record, store=None, objective=objective)

        record = CloseoutRecord(
            engagement_id=engagement_id,
            run_key=run_key,
            outcome=outcome,
            reason=reason,
            status=STATUS_IN_PROGRESS,
        )
        try:
            record = store.begin(record)
        except (CloseoutUnavailable, ValueError) as exc:
            logger.warning("Could not start closeout record for %s: %s", engagement_id, exc)
            return self._execute(engagement_id, record, store=None, objective=objective)

        if record.status == STATUS_COMPLETED:
            logger.info(
                "Engagement %s already closed (run key %s); not repeating teardown",
                engagement_id,
                run_key,
            )
            return CloseoutResult(
                engagement_id=engagement_id, record=record, already_closed=True
            )

        return self._execute(engagement_id, record, store=store, objective=objective)

    def _execute(
        self,
        engagement_id: str,
        record: CloseoutRecord,
        *,
        store: CloseoutStore | None,
        objective: str,
    ) -> CloseoutResult:
        steps: list[StepResult] = []
        problems: list[str] = []

        # 1. Continuity: report unresolved actions; never re-execute them.
        steps.append(_step_continuity(engagement_id, self._journal))

        # 2. Workers: terminate and finalize every session of this engagement.
        try:
            manager = self._manager()
            worker_step, finalized, _refs = _step_workers(manager, engagement_id)
        except Exception as exc:  # noqa: BLE001 — teardown continues
            worker_step = StepResult(
                "workers", STEP_FAILED, {}, [f"worker finalization unavailable: {exc}"]
            )
            finalized = []
        steps.append(worker_step)

        # 3. Workspaces: report what this engagement owns, delete nothing.
        try:
            steps.append(_step_workspaces(self._manager(), engagement_id))
        except Exception as exc:  # noqa: BLE001
            steps.append(
                StepResult("workspaces", STEP_FAILED, {}, [f"scan failed: {exc}"])
            )

        # 4. Artifacts: recorded from finalization; nothing is deleted here.
        artifact_count = sum(
            int(entry.get("artifact_refs", 0) or 0) for entry in finalized
        )
        quarantined = [
            entry["session_id"]
            for entry in finalized
            if entry.get("quarantine")
        ]
        steps.append(
            StepResult(
                "artifacts",
                STEP_COMPLETED,
                {
                    "durable_refs": artifact_count,
                    "quarantined_sessions": quarantined,
                    "deleted": 0,
                },
            )
        )

        # 5. Auth sessions: drop in-memory credentials for this engagement only.
        steps.append(_step_auth_sessions(self._auth_sessions, engagement_id))

        # 6. Engagement state: validated transition, never past a terminal state.
        steps.append(
            _step_engagement_state(
                engagement_id,
                outcome=record.outcome,
                reason=record.reason,
                state_machine_factory=self._state_machine_factory,
            )
        )

        # 7. Incremental Intelligence: accumulate verified discoveries at the
        # engagement lifecycle boundary (idempotent; never creates proof).
        steps.append(
            _step_incremental_intelligence(engagement_id, journal=self._journal)
        )

        for step in steps:
            problems.extend(step.problems)

        # Record the engagement's end in the existing continuity journal. This
        # is a record of the closeout, not a replay: an interrupted run keeps
        # its inconclusive actions unresolved. A journal that cannot be written
        # does not fail the cleanup, but the closeout problem list says so.
        try:
            from agent.continuity_session import record_engagement_end

            record_engagement_end(
                engagement_id,
                outcome=record.outcome,
                reason=record.reason,
                closeout_id=str(getattr(record, "id", "") or ""),
                journal=self._journal,
            )
        except Exception as exc:  # noqa: BLE001 - cleanup already happened
            logger.warning(
                "Could not record the continuity end for %s: %s", engagement_id, exc
            )
            problems.append(f"continuity end could not be recorded: {exc}")

        failed = [step for step in steps if step.status == STEP_FAILED]
        record.steps = [step.to_dict() for step in steps]
        record.problems = problems
        if store is None:
            record.status = STATUS_FAILED
            record.finished_at = _finished_at()
            record.error = (
                "closeout finished but its record could not be persisted; this "
                "cleanup is not recoverable from the database"
            )
            return CloseoutResult(engagement_id=engagement_id, record=record)
        record.status = STATUS_PARTIAL if failed else STATUS_COMPLETED
        if failed:
            record.error = f"{len(failed)} teardown step(s) failed"
        record.finished_at = _finished_at()
        try:
            store.finish(record)
        except CloseoutUnavailable as exc:
            logger.warning(
                "Could not persist closeout result for %s: %s", engagement_id, exc
            )
            record.status = STATUS_FAILED
            record.error = f"cleanup ran but the result could not be recorded: {exc}"
        return CloseoutResult(engagement_id=engagement_id, record=record)

    # -- observability --

    def status(self, engagement_id: str, *, limit: int = 5) -> dict:
        """The lifecycle view: latest closeout plus whether teardown is pending."""
        try:
            store = self._store_or_fail()
            latest = store.latest(engagement_id)
            history = store.history(engagement_id, limit=limit)
        except CloseoutUnavailable as exc:
            return {
                "engagement_id": engagement_id,
                "closed": False,
                "latest": None,
                "history": [],
                "pending_teardown": True,
                "evidence_deleted": 0,
                "unavailable": str(exc),
            }
        return {
            "engagement_id": engagement_id,
            "closed": bool(latest and latest.status == STATUS_COMPLETED),
            "latest": latest.to_dict() if latest else None,
            "history": [record.to_dict() for record in history],
            "pending_teardown": bool(
                latest is None
                or latest.status in (STATUS_IN_PROGRESS, STATUS_PARTIAL, STATUS_FAILED)
            ),
            "evidence_deleted": 0,
        }


def closeout_engagement(
    engagement_id: str,
    *,
    outcome: str = "unknown",
    reason: str = "",
    run_key: str = DEFAULT_RUN_KEY,
    closeout: EngagementCloseout | None = None,
) -> CloseoutResult:
    """Module-level convenience wrapper used by the MCP and CLI surfaces."""
    return (closeout or EngagementCloseout()).run(
        engagement_id, outcome=outcome, reason=reason, run_key=run_key
    )


#: Outcome implied by each terminal engagement state. `failed` stays `failed`
#: even when the transition reason mentions a cancellation: the state model has
#: no separate cancelled state, and the reason (which closeout records verbatim)
#: is what preserves "this was cancelled". Neither value is ever `completed`
#: unless the engagement actually reached `complete`.
TERMINAL_OUTCOMES: dict[str, str] = {
    "complete": "completed",
    "failed": "failed",
}

def closeout_on_terminal_state(
    engagement_id: str,
    state: str,
    *,
    reason: str = "",
    closeout: EngagementCloseout | None = None,
) -> CloseoutResult | None:
    """Run engagement closeout because the engagement itself reached a terminal state.

    This is the lifecycle boundary the teardown hangs from: the *engagement*
    ending, not one of its tasks finishing. It is called after a terminal
    transition has been committed, so it can never fire for a task that failed
    while the engagement continued (for example a retryable lock contention or a
    phase that hands over to the next phase).

    Guarantees:

    * never raises — teardown problems are recorded and logged, because a
      caller's already-committed transition must not be undone by cleanup;
    * idempotent — the closeout record is keyed per engagement, so a second
      caller (the reporting task's own hook, a retried transition) returns the
      completed record instead of repeating teardown;
    * never rewrites the outcome — the terminal state decides it, and
      ``EngagementCloseout`` never overwrites a terminal engagement state.

    Returns ``None`` for a non-terminal state (nothing to close).
    """
    outcome = TERMINAL_OUTCOMES.get(str(state or "").strip().lower())
    if outcome is None:
        return None
    try:
        return (closeout or EngagementCloseout()).run(
            engagement_id,
            outcome=outcome,
            reason=reason or f"engagement reached terminal state {state}",
            # The default run key on purpose: an automatic lifecycle closeout
            # and a manual `argus lifecycle closeout` of the same engagement are
            # the same attempt, so whichever runs second returns the completed
            # record instead of tearing down twice.
            run_key=DEFAULT_RUN_KEY,
        )
    except Exception as exc:  # noqa: BLE001 — cleanup never breaks a transition
        logger.warning(
            "Engagement %s reached %s but closeout failed: %s",
            engagement_id,
            state,
            exc,
        )
        return None


@contextmanager
def closeout_context(
    engagement_id: str,
    *,
    reason: str = "",
    closeout: EngagementCloseout | None = None,
    run_key: str = DEFAULT_RUN_KEY,
    success_outcome: str = "completed",
):
    """Run teardown on both the normal and the exceptional path.

    An exception from the body is not swallowed: teardown runs first (so the
    resources are released and the outcome recorded as ``failed``), then the
    original exception propagates. A cleanup failure inside teardown is recorded
    on the closeout record and still does not mask the body's exception.
    """
    runner = closeout or EngagementCloseout()
    try:
        yield
    except BaseException as exc:
        outcome = "cancelled" if _is_cancellation(exc) else "failed"
        try:
            runner.run(
                engagement_id,
                outcome=outcome,
                reason=f"{reason or 'engagement ended'}: {type(exc).__name__}",
                run_key=run_key,
            )
        except Exception as closeout_error:  # noqa: BLE001 — never mask the cause
            logger.warning(
                "Closeout after %s failed for %s: %s",
                type(exc).__name__,
                engagement_id,
                closeout_error,
            )
        raise
    else:
        runner.run(
            engagement_id,
            outcome=success_outcome,
            reason=reason or "engagement ended normally",
            run_key=run_key,
        )


def _is_cancellation(exc: BaseException) -> bool:
    """Recognise the framework's cancellation signal without importing Celery."""
    name = type(exc).__name__
    if name in {"OperatorCanceled", "CancelledError", "SoftTimeLimitExceeded",
                "TimeLimitExceeded", "KeyboardInterrupt"}:
        return True
    module = type(exc).__module__ or ""
    return module.split(".", 1)[0] in {"celery", "billiard", "asyncio"}


# ── stale execution detection (read-only) ───────────────────────────────


@dataclass(frozen=True)
class StaleExecution:
    """A session or engagement that looks abandoned. Reported, never deleted."""

    kind: str
    engagement_id: str
    identifier: str
    state: str
    age_seconds: float
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "engagement_id": self.engagement_id,
            "identifier": self.identifier,
            "state": self.state,
            "age_seconds": round(self.age_seconds, 1),
            "detail": self.detail,
        }


#: Default staleness window. Deliberately a single documented constant rather
#: than a new configuration system: it is the same order as the existing
#: worker shutdown timeout and the Celery task time limits, and callers that
#: know better pass their own window.
DEFAULT_STALE_AFTER_SECONDS = 6 * 60 * 60


def detect_stale_executions(
    *,
    stale_after_seconds: float = DEFAULT_STALE_AFTER_SECONDS,
    manager: Any | None = None,
    now: float | None = None,
) -> list[StaleExecution]:
    """Find non-terminal execution state older than the staleness window.

    Read-only: it inspects on-disk session records and their age, and returns
    findings. Deciding what to do about a stale execution — close it out, leave
    it, or investigate — stays with the operator, because deleting state that
    might still be running is worse than reporting it.
    """
    current = time.time() if now is None else now
    found: list[StaleExecution] = []
    if manager is None:
        try:
            from aee.manager import get_aee_manager

            manager = get_aee_manager()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Stale detection unavailable (no AEE manager): %s", exc)
            return found

    workspace_manager = getattr(manager, "workspace_manager", None)
    if workspace_manager is None:
        return found

    from aee.contracts import EnvironmentSession, SessionState

    terminal = {SessionState.COMPLETED, SessionState.REJECTED}
    for directory in workspace_manager.session_dirs():
        session_file = directory / "session.json"
        if not session_file.is_file():
            continue
        try:
            import json

            session = EnvironmentSession.from_dict(
                json.loads(session_file.read_text("utf-8"))
            )
        except Exception:  # noqa: BLE001 — an unreadable record is not a finding
            continue
        if session.state in terminal:
            continue
        try:
            mtime = session_file.stat().st_mtime
        except OSError:
            continue
        age = current - mtime
        if age >= stale_after_seconds:
            found.append(
                StaleExecution(
                    kind="aee_session",
                    engagement_id=session.engagement_id,
                    identifier=session.session_id,
                    state=session.state.value,
                    age_seconds=age,
                    detail=f"task {session.task_id}",
                )
            )
    return found
