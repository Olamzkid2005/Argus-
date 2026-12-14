"""Per-session browser-egress state for this host.

The capability report needs to answer four different questions without
conflating them:

* is this platform *capable* of an OS-level browser boundary at all;
* has a boundary been *prepared* for a run (but no browser attested);
* is a particular browser session *actively attested* right now;
* did a session *end* or *fail*.

A single process-global value could not answer the last two: the supervisor
that attests the browser is a separate process, so an in-memory value was both
invisible to the report and overwritten by whichever run wrote last. Sessions
are therefore recorded as one file per run under the runtime directory and are
only reported as active while their supervisor, browser and proxy are all still
alive. Concurrent engagements never share a record.

The registry is write-only from the boundary itself: nothing here can promote a
run to ``ENFORCED``; :class:`runtime.browser_egress.BrowserEgressSupervisor`
records that only after its runtime checks pass.
"""

from __future__ import annotations

import json
import os
import platform
import socket
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

ENFORCED = "ENFORCED"
PARTIAL = "PARTIAL"
STATIC_ONLY = "STATIC_ONLY"
UNSUPPORTED = "UNSUPPORTED"
FAILED = "FAILED"

#: Session phases. They are deliberately separate from the capability status:
#: "prepared" and "attested" are live phases, "ended" is a clean shutdown.
PHASE_PREPARED = "prepared"
PHASE_ATTESTED = "attested"
PHASE_FAILED = "failed"
PHASE_LOST = "lost"
PHASE_ENDED = "ended"

STATE_DIR_ENV = "ARGUS_BROWSER_EGRESS_STATE_DIR"


@dataclass(frozen=True)
class BrowserEgressState:
    """One session's boundary facts, as written by its supervisor."""

    status: str
    mechanism: str = ""
    reason: str = ""
    engagement_id: str = ""
    run_id: str = ""
    phase: str = ""
    checks: dict[str, bool] = field(default_factory=dict)
    detail: dict[str, Any] = field(default_factory=dict)
    supervisor_pid: int = 0
    browser_pid: int = 0
    proxy_port: int = 0
    #: Process creation tokens, so a reused PID is not mistaken for the session.
    supervisor_start: str = ""
    browser_start: str = ""
    #: Per-run random health marker, so a reused port is not mistaken for the
    #: proxy. It is a liveness capability, not an authorization secret.
    proxy_marker: str = ""
    slot_id: str = ""
    proxy_instance_id: str = ""
    policy_version: str = ""
    policy_expires_at: str = ""
    updated_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "mechanism": self.mechanism,
            "reason": self.reason,
            "engagement_id": self.engagement_id,
            "run_id": self.run_id,
            "phase": self.phase,
            "checks": dict(self.checks),
            "detail": dict(self.detail),
            "supervisor_pid": self.supervisor_pid,
            "browser_pid": self.browser_pid,
            "proxy_port": self.proxy_port,
            "supervisor_start": self.supervisor_start,
            "browser_start": self.browser_start,
            "proxy_marker": self.proxy_marker,
            "slot_id": self.slot_id,
            "proxy_instance_id": self.proxy_instance_id,
            "policy_version": self.policy_version,
            "policy_expires_at": self.policy_expires_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> BrowserEgressState:
        known = {
            "status",
            "mechanism",
            "reason",
            "engagement_id",
            "run_id",
            "phase",
            "supervisor_pid",
            "browser_pid",
            "proxy_port",
            "supervisor_start",
            "browser_start",
            "proxy_marker",
            "slot_id",
            "proxy_instance_id",
            "policy_version",
            "policy_expires_at",
            "updated_at",
        }
        values = {name: payload[name] for name in known if name in payload}
        return cls(
            checks=dict(payload.get("checks") or {}),
            detail=dict(payload.get("detail") or {}),
            **values,
        )


def _host_supports_os_boundary() -> bool:
    """Whether this host has any OS network-confinement mechanism at all.

    Only a yes/no capability probe: it does not claim the boundary is active.
    """
    if platform.system() == "Darwin":
        import shutil

        return bool(shutil.which("sandbox-exec"))
    if platform.system() == "Linux":
        try:
            from runtime.browser_linux import netns_available

            return netns_available()
        except Exception:  # noqa: BLE001 - a failed capability probe is "no"
            return False
    return False


def _default_state_dir() -> Path:
    configured = (os.environ.get(STATE_DIR_ENV) or "").strip()
    if configured:
        return Path(configured)
    data = (os.environ.get("ARGUS_DATA_DIR") or "").strip()
    root = Path(data) if data else Path.home() / ".argus"
    return root / "runtime" / "browser-egress"


def state_dir() -> Path:
    return _default_state_dir()


def _reset_default() -> BrowserEgressState:
    return BrowserEgressState(
        status=PARTIAL if _host_supports_os_boundary() else UNSUPPORTED,
        phase="",
        reason=(
            "no browser egress boundary has been attested for this process; "
            "Playwright request routing is request interception, not an OS-level boundary"
        ),
    )


_lock = threading.Lock()
#: In-memory mirror for the writing process. Reports read the durable files so
#: a separate process (the CLI, MCP workers) sees live sessions.
_current = _reset_default()


def _policy_dir() -> Path:
    return state_dir() / "policies"


def _policy_path(engagement_id: str) -> Path:
    safe = "".join(
        char if char.isalnum() or char in "-_" else "-" for char in engagement_id
    )[:120]
    return _policy_dir() / f"{safe or 'engagement'}.json"


def register_policy_binding(
    engagement_id: str,
    *,
    version: str,
    expires_at: str = "",
    scope_fingerprint: str = "",
    run_id: str = "",
) -> None:
    """Record the policy version currently authorized for this engagement.

    One durable binding per engagement, written atomically. A supervisor that
    is still running under an older version polls this file and revokes itself,
    so a policy change cannot leave an old browser authorized indefinitely.
    Another engagement writes a different file and is unaffected.
    """
    if not engagement_id or not version:
        raise ValueError("a policy binding needs an engagement and a version")
    directory = _policy_dir()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    payload = json.dumps(
        {
            "engagement_id": engagement_id,
            "version": version,
            "expires_at": expires_at,
            "scope_fingerprint": scope_fingerprint,
            "run_id": run_id,
            "updated_at": datetime.now(UTC).isoformat(),
        },
        sort_keys=True,
    )
    handle, temp_name = tempfile.mkstemp(dir=directory, prefix=".policy-", suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(payload)
        os.chmod(temp_name, 0o600)
        os.replace(temp_name, _policy_path(engagement_id))
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def policy_binding(engagement_id: str) -> dict[str, Any] | None:
    """The current durable policy binding for one engagement, or None."""
    if not engagement_id:
        return None
    try:
        payload = json.loads(_policy_path(engagement_id).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None
    return payload if isinstance(payload, dict) else None


def _session_path(run_id: str) -> Path:
    safe = "".join(char if char.isalnum() or char in "-_." else "-" for char in run_id)[:120]
    return state_dir() / f"{safe or 'session'}.json"


def _write(record: BrowserEgressState) -> None:
    directory = state_dir()
    directory.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(record.to_dict(), sort_keys=True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    handle, temp_name = tempfile.mkstemp(dir=directory, prefix=".session-", suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(payload)
        os.chmod(temp_name, 0o600)
        os.replace(temp_name, _session_path(record.run_id))
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def _read_all() -> list[BrowserEgressState]:
    directory = state_dir()
    if not directory.is_dir():
        return []
    records: list[BrowserEgressState] = []
    for path in sorted(directory.glob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                continue
            record = BrowserEgressState.from_dict(payload)
        except (OSError, ValueError, TypeError):
            continue
        if not record.run_id:
            record = BrowserEgressState.from_dict({**record.to_dict(), "run_id": path.stem})
        records.append(record)
    return records


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


_HEALTH_PATH = "/__argus_egress__/health"


def process_start_token(pid: int) -> str:
    """A per-boot process identity, so a recycled PID is not a live session.

    Returns "" when the host cannot answer (a missing token never demotes a
    session on its own; the PID-alive check still applies).
    """
    if pid <= 0:
        return ""
    try:
        if sys.platform.startswith("linux"):
            raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
            fields = raw[raw.rfind(")") + 2 :].split()
            return fields[19]
        completed = subprocess.run(
            ["ps", "-p", str(pid), "-o", "lstart="],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        return completed.stdout.strip()
    except (OSError, IndexError, ValueError, subprocess.SubprocessError):
        return ""


def _proxy_identity(port: int, marker: str, timeout: float = 0.4) -> bool:
    """Whether the listener on ``port`` is *this* run's egress proxy.

    A bare TCP connect only proves something is listening; after a port reuse
    that could be an unrelated local service. The proxy answers its health
    endpoint with its per-run marker, so the check proves identity.
    """
    if port <= 0 or not marker:
        return False
    request = (
        f"GET {_HEALTH_PATH}?marker={quote(marker)} HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as conn:
            conn.settimeout(timeout)
            conn.sendall(request.encode("ascii"))
            chunks = b""
            while len(chunks) < 4096:
                part = conn.recv(1024)
                if not part:
                    break
                chunks += part
    except OSError:
        return False
    head, _, body = chunks.decode("latin-1", "replace").partition("\r\n\r\n")
    status = head.splitlines()[0] if head.splitlines() else ""
    return " 200 " in status and body.strip() == f"ok {marker}"


def _proxy_listening(port: int, timeout: float = 0.2) -> bool:
    if port <= 0:
        return False
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def _demote(record: BrowserEgressState, reason: str) -> BrowserEgressState:
    return BrowserEgressState(
        status=FAILED,
        mechanism=record.mechanism or "browser_egress",
        reason=reason,
        engagement_id=record.engagement_id,
        run_id=record.run_id,
        phase=PHASE_LOST,
        checks=dict(record.checks),
        detail=dict(record.detail),
        supervisor_pid=record.supervisor_pid,
        browser_pid=record.browser_pid,
        proxy_port=record.proxy_port,
        supervisor_start=record.supervisor_start,
        browser_start=record.browser_start,
        proxy_marker=record.proxy_marker,
        slot_id=record.slot_id,
        proxy_instance_id=record.proxy_instance_id,
        policy_version=record.policy_version,
        policy_expires_at=record.policy_expires_at,
    )


def _evaluate(record: BrowserEgressState) -> BrowserEgressState:
    """Demote a live record whose boundary is no longer there.

    A report that still says ``ENFORCED`` after the browser, supervisor or proxy
    is gone is worse than no report, so liveness is checked on read.
    """
    if record.phase in (PHASE_ENDED, PHASE_FAILED, PHASE_LOST):
        return record
    if record.status == UNSUPPORTED:
        return record
    if record.policy_expires_at:
        try:
            expires = datetime.fromisoformat(record.policy_expires_at.replace("Z", "+00:00"))
        except ValueError:
            return _demote(record, "the session's policy window could not be read")
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        if expires <= datetime.now(UTC):
            return _demote(record, "the session's authorization window has closed")
    if record.supervisor_pid and not _pid_alive(record.supervisor_pid):
        return _demote(record, "the egress supervisor that attested this session is gone")
    if record.supervisor_pid and record.supervisor_start:
        current = process_start_token(record.supervisor_pid)
        if current and current != record.supervisor_start:
            return _demote(
                record,
                "the recorded egress supervisor PID now belongs to a different process",
            )
    if record.status == ENFORCED:
        if record.browser_pid and not _pid_alive(record.browser_pid):
            return _demote(record, "the attested browser process has exited")
        if record.browser_pid and record.browser_start:
            current = process_start_token(record.browser_pid)
            if current and current != record.browser_start:
                return _demote(
                    record,
                    "the recorded browser PID now belongs to a different process",
                )
        if record.proxy_port and record.proxy_marker:
            if not _proxy_identity(record.proxy_port, record.proxy_marker):
                return _demote(
                    record,
                    "the recorded egress proxy port is no longer served by this "
                    "session's proxy",
                )
        elif record.proxy_port and not _proxy_listening(record.proxy_port):
            return _demote(record, "the attested egress proxy is no longer accepting connections")
    return record


def _persist(record: BrowserEgressState) -> None:
    global _current
    _current = record
    try:
        _write(record)
    except OSError:
        # An unwritable registry must not take the boundary down; the
        # report then falls back to in-process facts and the platform default.
        pass


def record_state(state: BrowserEgressState) -> None:
    """Record one session's current facts (create or replace its file)."""
    with _lock:
        record = state
        if not record.run_id:
            record = BrowserEgressState.from_dict(
                {**record.to_dict(), "run_id": f"pid-{os.getpid()}"}
            )
        # Identity tokens are filled at write time so every writer records
        # them, rather than each call site remembering to.
        if record.supervisor_pid and not record.supervisor_start:
            record = replace(record, supervisor_start=process_start_token(record.supervisor_pid))
        if record.browser_pid and not record.browser_start:
            record = replace(record, browser_start=process_start_token(record.browser_pid))
        _persist(record)


def end_session(
    run_id: str,
    *,
    status: str | None = None,
    reason: str = "the browser egress session ended",
) -> None:
    """Mark a session closed, so it can never be reported as active again."""
    if not run_id:
        return
    with _lock:
        existing = next((item for item in _read_all() if item.run_id == run_id), None)
        if existing is not None and existing.phase in (PHASE_FAILED, PHASE_LOST):
            # A failed boundary is not turned into a clean shutdown by teardown.
            return
        record = BrowserEgressState(
            status=status
            or (
                UNSUPPORTED
                if existing is not None and existing.status == UNSUPPORTED
                else PARTIAL
            ),
            mechanism=(existing.mechanism if existing else "browser_egress"),
            reason=reason,
            engagement_id=existing.engagement_id if existing else "",
            run_id=run_id,
            phase=PHASE_ENDED,
            checks=dict(existing.checks) if existing else {},
            detail=dict(existing.detail) if existing else {},
            supervisor_pid=existing.supervisor_pid if existing else 0,
            browser_pid=existing.browser_pid if existing else 0,
            proxy_port=0,
            supervisor_start=existing.supervisor_start if existing else "",
            browser_start=existing.browser_start if existing else "",
            proxy_marker="",
            slot_id=existing.slot_id if existing else "",
            proxy_instance_id=existing.proxy_instance_id if existing else "",
            policy_version=existing.policy_version if existing else "",
            policy_expires_at=existing.policy_expires_at if existing else "",
        )
        _persist(record)


def set_failed(
    reason: str,
    *,
    engagement_id: str = "",
    run_id: str = "",
    detail: dict[str, Any] | None = None,
    slot_id: str = "",
    proxy_instance_id: str = "",
    policy_version: str = "",
) -> None:
    """Record that enforcement was expected and could not be established."""
    record_state(
        BrowserEgressState(
            status=FAILED,
            mechanism="browser_egress",
            reason=reason,
            engagement_id=engagement_id,
            run_id=run_id or f"pid-{os.getpid()}",
            phase=PHASE_FAILED,
            detail=dict(detail or {}),
            supervisor_pid=os.getpid(),
            slot_id=slot_id,
            proxy_instance_id=proxy_instance_id,
            policy_version=policy_version,
        )
    )


def _aggregate(records: list[BrowserEgressState]) -> BrowserEgressState:
    if not records:
        return _reset_default()

    def summary(record: BrowserEgressState) -> dict[str, Any]:
        return {
            "run_id": record.run_id,
            "engagement_id": record.engagement_id,
            "phase": record.phase,
            "status": record.status,
            "browser_pid": record.browser_pid,
            "proxy_port": record.proxy_port,
            "slot_id": record.slot_id,
            "proxy_instance_id": record.proxy_instance_id,
            "policy_version": record.policy_version,
        }

    active = [item for item in records if item.phase in (PHASE_ATTESTED, PHASE_PREPARED)]
    attested = [item for item in active if item.phase == PHASE_ATTESTED]
    if attested:
        lead = attested[0]
        full_boundary = all(
            str(item.detail.get("boundary_class") or "network-only")
            == "network+renderer"
            for item in attested
        )
        return BrowserEgressState(
            status=ENFORCED if full_boundary else PARTIAL,
            mechanism=lead.mechanism or "browser_egress",
            reason=(
                "dedicated confined Chromium with a forced, authorized and "
                "journalled proxy; direct egress denied by the OS"
                if full_boundary
                else "the browser's network egress is confined, but renderer "
                "and filesystem containment is not established on this backend; "
                "not production-ready"
            ),
            engagement_id=lead.engagement_id if len(attested) == 1 else "",
            run_id=lead.run_id,
            phase=PHASE_ATTESTED,
            checks=dict(lead.checks),
            detail={
                **dict(lead.detail),
                "boundary_class": (
                    "network+renderer"
                    if all(
                        str(item.detail.get("boundary_class") or "network-only")
                        == "network+renderer"
                        for item in attested
                    )
                    else "network-only"
                ),
                "active_sessions": len(attested),
                "sessions": [summary(item) for item in attested],
                "additional_engagements": sorted(
                    {item.engagement_id for item in attested if item.engagement_id}
                ),
            },
            supervisor_pid=lead.supervisor_pid,
            browser_pid=lead.browser_pid,
            proxy_port=lead.proxy_port,
        )
    prepared = [item for item in active if item.phase == PHASE_PREPARED]
    if prepared:
        lead = prepared[0]
        return BrowserEgressState(
            status=PARTIAL,
            mechanism=lead.mechanism or "browser_egress",
            reason=(
                "a confined browser boundary is prepared but no managed browser "
                "has been attested"
            ),
            engagement_id=lead.engagement_id,
            run_id=lead.run_id,
            phase=PHASE_PREPARED,
            checks=dict(lead.checks),
            detail={**dict(lead.detail), "active_sessions": len(prepared)},
            supervisor_pid=lead.supervisor_pid,
            proxy_port=lead.proxy_port,
        )

    unsupported = [item for item in records if item.status == UNSUPPORTED]
    if unsupported:
        lead = unsupported[0]
        return BrowserEgressState(
            status=UNSUPPORTED,
            mechanism=lead.mechanism or "none",
            reason=lead.reason
            or "this platform offers no Chromium-compatible OS network boundary",
            engagement_id=lead.engagement_id,
            run_id=lead.run_id,
            phase=lead.phase,
            detail=dict(lead.detail),
        )

    failed = [
        item
        for item in records
        if item.phase in (PHASE_FAILED, PHASE_LOST) and item.status != UNSUPPORTED
    ]
    if failed:
        lead = sorted(failed, key=lambda item: item.updated_at)[-1]
        return BrowserEgressState(
            status=FAILED,
            mechanism=lead.mechanism or "browser_egress",
            reason=lead.reason or "the browser boundary could not be attested",
            engagement_id=lead.engagement_id,
            run_id=lead.run_id,
            phase=lead.phase,
            checks=dict(lead.checks),
            detail=dict(lead.detail),
        )

    ended = [item for item in records if item.phase == PHASE_ENDED]
    if ended:
        lead = sorted(ended, key=lambda item: item.updated_at)[-1]
        return BrowserEgressState(
            status=PARTIAL if _host_supports_os_boundary() else UNSUPPORTED,
            mechanism=lead.mechanism or "browser_egress",
            reason=(
                "no browser egress session is active; the last attested session "
                "ended and is not enforced any more"
            ),
            engagement_id=lead.engagement_id,
            run_id=lead.run_id,
            phase=PHASE_ENDED,
            checks=dict(lead.checks),
            detail={"sessions": [summary(item) for item in ended]},
        )

    return _reset_default()


def current_state() -> BrowserEgressState:
    """Aggregate of every live session, with dead ones demoted first."""
    with _lock:
        records = _read_all()
        evaluated: list[BrowserEgressState] = []
        for record in records:
            checked = _evaluate(record)
            if checked is not record and (
                checked.phase != record.phase or checked.status != record.status
            ):
                try:
                    _write(checked)
                except OSError:
                    pass
            evaluated.append(checked)
        global _current
        _current = _aggregate(evaluated)
        return _current


def sessions() -> list[dict[str, Any]]:
    """Every recorded session, for reports and diagnostics."""
    with _lock:
        return [item.to_dict() for item in (_evaluate(record) for record in _read_all())]


def reset_state() -> None:
    """Forget every recorded session (tests, or an explicit operator reset)."""
    global _current
    with _lock:
        directory = state_dir()
        if directory.is_dir():
            for path in directory.glob("*.json"):
                try:
                    path.unlink()
                except OSError:
                    pass
        _current = _reset_default()
