"""Engagement-owned subprocess cancellation (Stage 6.1 item 3).

A cancelled run used to have no way to stop the scanners it had started: the
only handle was the Popen object inside a single call, so an operator cancel
stopped the loop and left the tool running, and a "cancel everything" sweep
could only have targeted processes by command name — which would also kill
another engagement's scanner.

This registry records every child the run starts under its engagement, with the
child in its own process group (``start_new_session=True``). Cancelling an
engagement signals exactly those groups (SIGTERM, then SIGKILL after a grace
period), reports what happened including cleanup errors, and never touches a
process owned by another engagement. ``ProcessCleanupError`` records a failure
to reap a process so the caller can report it instead of claiming a clean stop.

AEE extends the same registry with task-scoped ownership
``(engagement_id, task_id, session_id)`` so one task's workspace teardown
terminates only that task's process group. Engagement-level registration keeps
its original behaviour for every existing tool call.
"""

from __future__ import annotations

import logging
import os
import signal
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

#: Owner key: task/session are empty for engagement-level tool processes.
OwnerKey = tuple[str, str, str]

#: Per-thread/async owner scope. When a Blitz agent runs a tool inside
#: ``process_owner_context``, the process is registered under that task/session
#: so an intervention can terminate only that agent's process group.
_CURRENT_OWNER: ContextVar[OwnerKey | None] = ContextVar(
    "argus_process_owner", default=None
)


def current_owner_key() -> OwnerKey | None:
    """Owner key active in this execution context, if any."""
    return _CURRENT_OWNER.get()


@contextmanager
def process_owner_context(engagement_id: str, task_id: str, session_id: str):
    """Scope process registration to (engagement, task, session)."""
    key = task_owner_key(engagement_id, task_id, session_id)
    token = _CURRENT_OWNER.set(key)
    try:
        yield key
    finally:
        _CURRENT_OWNER.reset(token)


def register_process(owner: str, process) -> None:
    """Register *process* under the active task owner, or engagement-level."""
    registry = get_process_registry()
    current = current_owner_key()
    if current is not None and current[0] == owner:
        registry.register_task(*current, process)
    else:
        registry.register(owner, process)


def unregister_process(owner: str, process) -> None:
    """Unregister *process* from the same owner scope it was registered in."""
    registry = get_process_registry()
    current = current_owner_key()
    if current is not None and current[0] == owner:
        registry.unregister_task(*current, process)
    else:
        registry.unregister(owner, process)


def task_owner_key(
    engagement_id: str, task_id: str, session_id: str
) -> OwnerKey:
    for label, value in (
        ("engagement_id", engagement_id),
        ("task_id", task_id),
        ("session_id", session_id),
    ):
        if not value:
            raise ValueError(f"a task-owned process needs {label}")
    return (engagement_id, task_id, session_id)


@dataclass
class CleanupReport:
    engagement_id: str
    terminated: list[int] = field(default_factory=list)
    escalated: list[int] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


class EngagementProcessRegistry:
    """Thread-safe registry of engagement- and task-owned process groups."""

    def __init__(self) -> None:
        self._owned: dict[OwnerKey, dict[int, object]] = {}
        self._lock = threading.Lock()

    # ----- registration -----

    def register(self, engagement_id: str, process) -> None:
        """Register an engagement-level process (existing ToolRunner call)."""
        if not engagement_id:
            raise ValueError("a spawned process must be owned by an engagement")
        self._register((engagement_id, "", ""), process)

    def register_task(
        self,
        engagement_id: str,
        task_id: str,
        session_id: str,
        process,
    ) -> None:
        """Register a task-scoped process group."""
        self._register(task_owner_key(engagement_id, task_id, session_id), process)

    def _register(self, key: OwnerKey, process) -> None:
        with self._lock:
            self._owned.setdefault(key, {})[process.pid] = process

    def unregister(self, engagement_id: str, process) -> None:
        self._unregister((engagement_id, "", ""), process)

    def unregister_task(
        self,
        engagement_id: str,
        task_id: str,
        session_id: str,
        process,
    ) -> None:
        self._unregister(task_owner_key(engagement_id, task_id, session_id), process)

    def _unregister(self, key: OwnerKey, process) -> None:
        with self._lock:
            owned = self._owned.get(key)
            if owned is None:
                return
            owned.pop(process.pid, None)
            if not owned:
                self._owned.pop(key, None)

    # ----- inspection -----

    def active_for(self, engagement_id: str) -> list[int]:
        """Every live pid owned by an engagement, task-level ones included."""
        with self._lock:
            return sorted(
                {
                    pid
                    for (eng, _task, _session), owned in self._owned.items()
                    if eng == engagement_id
                    for pid in owned
                }
            )

    def active_for_task(
        self, engagement_id: str, task_id: str, session_id: str = ""
    ) -> list[int]:
        with self._lock:
            pids: set[int] = set()
            for (eng, task, session), owned in self._owned.items():
                if eng != engagement_id or task != task_id:
                    continue
                if session_id and session != session_id:
                    continue
                pids.update(owned)
            return sorted(pids)

    def owners_for(self, engagement_id: str) -> list[OwnerKey]:
        with self._lock:
            return sorted(
                key for key in self._owned if key[0] == engagement_id
            )

    # ----- termination -----

    def terminate_engagement(
        self, engagement_id: str, *, grace_seconds: float = 2.0
    ) -> CleanupReport:
        """Stop only this engagement's process groups (all of its tasks)."""
        report = CleanupReport(engagement_id=engagement_id)
        with self._lock:
            keys = [key for key in self._owned if key[0] == engagement_id]
            owned = {key: dict(self._owned[key]) for key in keys}
        for key, processes in owned.items():
            self._terminate_owned(key, processes, report, grace_seconds)
        return report

    def terminate_task(
        self,
        engagement_id: str,
        task_id: str,
        session_id: str = "",
        *,
        grace_seconds: float = 2.0,
    ) -> CleanupReport:
        """Stop one task's process groups without touching sibling tasks."""
        report = CleanupReport(engagement_id=engagement_id)
        wanted = task_owner_key(engagement_id, task_id, session_id or task_id)
        with self._lock:
            keys = [
                key
                for key in self._owned
                if key[0] == engagement_id
                and key[1] == task_id
                and (not session_id or key[2] == session_id)
            ]
            # A task-keyed lookup must not silently fall back to the
            # engagement-level bucket: that bucket belongs to plain tool calls.
            if not keys and wanted in self._owned:
                keys = [wanted]
            owned = {key: dict(self._owned[key]) for key in keys}
        for key, processes in owned.items():
            self._terminate_owned(key, processes, report, grace_seconds)
        return report

    def _terminate_owned(
        self,
        key: OwnerKey,
        owned: dict[int, object],
        report: CleanupReport,
        grace_seconds: float,
    ) -> None:
        for pid, process in owned.items():
            self._signal_group(pid, signal.SIGTERM, report)
            deadline = time.monotonic() + max(0.0, grace_seconds)
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    break
                time.sleep(0.05)
            if process.poll() is None:
                self._signal_group(pid, signal.SIGKILL, report)
                report.escalated.append(pid)
            try:
                process.wait(timeout=5)
            except Exception as exc:  # noqa: BLE001 - reported, not hidden
                report.errors.append(f"pid {pid}: could not reap process: {exc}")
                continue
            report.terminated.append(pid)
            self._unregister(key, process)

        for error in report.errors:
            logger.warning(
                "Engagement %s process cleanup: %s", key[0], error
            )

    @staticmethod
    def _signal_group(pid: int, sig: int, report: CleanupReport) -> None:
        try:
            os.killpg(os.getpgid(pid), sig)
        except ProcessLookupError:
            # Already gone: not an error, and the caller still reaps it.
            return
        except Exception as exc:  # noqa: BLE001 - reported, not hidden
            report.errors.append(f"pid {pid}: signal {sig} failed: {exc}")


#: Process-wide registry used by ``ToolRunner`` and AEE.
_default_registry = EngagementProcessRegistry()


def get_process_registry() -> EngagementProcessRegistry:
    return _default_registry
