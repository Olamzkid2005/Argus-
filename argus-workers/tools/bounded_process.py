"""Bounded subprocess execution with process-group termination (F-13).

Shared by the MCP server and the tool runner.  Output is streamed into bounded
buffers by reader threads, so a scanner that prints gigabytes cannot exhaust
memory before truncation.  Timeout and cancellation terminate the whole process
group / tree: SIGTERM (or SIGINT) first, then SIGKILL after a grace period.
"""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

DEFAULT_STDOUT_LIMIT = 1024 * 1024  # 1 MiB
DEFAULT_STDERR_LIMIT = 256 * 1024  # 256 KiB
DEFAULT_GRACE_SECONDS = 5.0
_READ_CHUNK = 8192


@dataclass
class BoundedProcessResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    cancelled: bool = False
    stdout_truncated: bool = False
    stderr_truncated: bool = False


def _pump(stream, limit: int, sink: list[str], truncated: list[bool]) -> None:
    """Drain *stream* continuously, retaining at most *limit* bytes."""
    if stream is None:
        return
    retained = 0
    decoder_bytes = bytearray()
    fd = None
    try:
        fd = stream.fileno()
    except (AttributeError, OSError, ValueError):
        fd = None
    try:
        while True:
            try:
                if fd is not None:
                    chunk = os.read(fd, _READ_CHUNK)
                else:  # pragma: no cover - unusual stream object
                    chunk = stream.read(_READ_CHUNK)
            except (OSError, ValueError):
                break
            if not chunk:
                break
            if isinstance(chunk, str):
                chunk = chunk.encode("utf-8", errors="replace")
            if retained < limit:
                keep = chunk[: limit - retained]
                retained += len(keep)
                decoder_bytes.extend(keep)
                if len(keep) < len(chunk):
                    truncated[0] = True
            else:
                truncated[0] = True
    finally:
        if decoder_bytes:
            sink.append(decoder_bytes.decode("utf-8", errors="replace"))


def _signal_group(proc: subprocess.Popen, sig: int, *, pgid: int | None) -> None:
    if os.name == "nt":  # pragma: no cover - Windows path
        try:
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                capture_output=True,
                check=False,
            )
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
        return
    try:
        if pgid is not None:
            os.killpg(pgid, sig)
        elif proc.poll() is None:
            proc.send_signal(sig)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _wait_bounded(proc: subprocess.Popen, timeout: float | None, cancel_event) -> tuple[bool, bool]:
    """Wait for *proc*; return ``(timed_out, cancelled)``."""
    deadline = None if timeout is None else time.monotonic() + max(0.0, timeout)
    while True:
        if proc.poll() is not None:
            return False, False
        if cancel_event is not None and cancel_event.is_set():
            return False, True
        if deadline is not None and time.monotonic() >= deadline:
            return True, False
        time.sleep(0.02)


def _join_pumps(threads: list[threading.Thread], timeout: float) -> None:
    deadline = time.monotonic() + timeout
    for thread in threads:
        remaining = max(0.0, deadline - time.monotonic())
        thread.join(timeout=remaining)


def run_bounded(
    cmd: Sequence[str],
    *,
    timeout: float | None,
    env: Mapping[str, str] | None = None,
    cwd: str | None = None,
    stdin: int | None = subprocess.DEVNULL,
    stdout_limit: int = DEFAULT_STDOUT_LIMIT,
    stderr_limit: int = DEFAULT_STDERR_LIMIT,
    grace_seconds: float = DEFAULT_GRACE_SECONDS,
    cancel_event: threading.Event | None = None,
    terminate_signal: int = signal.SIGTERM,
    timeout_returncode: int | None = None,
    start_new_session: bool = True,
) -> BoundedProcessResult:
    """Run *cmd* with bounded capture and group termination.

    ``timeout`` covers the whole execution; ``cancel_event`` lets a caller
    cancel promptly.  On timeout/cancel the process group receives
    ``terminate_signal`` and then SIGKILL after ``grace_seconds``.
    """
    stdout_parts: list[str] = []
    stderr_parts: list[str] = []
    stdout_truncated = [False]
    stderr_truncated = [False]

    proc = subprocess.Popen(  # noqa: S603 - list form, no shell
        list(cmd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=stdin,
        cwd=cwd,
        env=dict(env) if env is not None else None,
        start_new_session=start_new_session and os.name != "nt",
    )
    pgid: int | None = None
    if start_new_session and os.name != "nt":
        try:
            pgid = os.getpgid(proc.pid)
        except (ProcessLookupError, OSError):
            pgid = None

    threads = [
        threading.Thread(
            target=_pump,
            args=(proc.stdout, stdout_limit, stdout_parts, stdout_truncated),
            daemon=True,
        ),
        threading.Thread(
            target=_pump,
            args=(proc.stderr, stderr_limit, stderr_parts, stderr_truncated),
            daemon=True,
        ),
    ]
    for thread in threads:
        thread.start()

    timed_out = False
    cancelled = False
    try:
        timed_out, cancelled = _wait_bounded(proc, timeout, cancel_event)
        if timed_out or cancelled:
            _signal_group(proc, terminate_signal, pgid=pgid)
            try:
                proc.wait(timeout=max(0.1, grace_seconds))
            except subprocess.TimeoutExpired:
                _signal_group(proc, signal.SIGKILL, pgid=pgid)
                try:
                    proc.wait(timeout=max(0.5, grace_seconds))
                except subprocess.TimeoutExpired:  # pragma: no cover
                    pass
        else:
            # Main child exited.  Kill any descendants still holding the pipe
            # open so the readers reach EOF and we do not leak a process group.
            _join_pumps(threads, 0.25)
            if any(thread.is_alive() for thread in threads):
                _signal_group(proc, signal.SIGKILL, pgid=pgid)
                _join_pumps(threads, max(0.5, grace_seconds))
    finally:
        # Close our pipe ends after the pumps drain; never leave a zombie or
        # stray group behind.
        if proc.poll() is None:
            _signal_group(proc, signal.SIGKILL, pgid=pgid)
            try:
                proc.wait(timeout=max(0.5, grace_seconds))
            except subprocess.TimeoutExpired:  # pragma: no cover
                pass
        _join_pumps(threads, 0.5)
        for stream in (proc.stdout, proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass

    returncode = proc.returncode if proc.returncode is not None else -1
    if timed_out and timeout_returncode is not None:
        # A caller that asks for a timeout sentinel (e.g. mcp_server's 124 wall
        # clock) needs it even when the child died from our termination signal.
        returncode = timeout_returncode
    return BoundedProcessResult(
        returncode=returncode,
        stdout="".join(stdout_parts),
        stderr="".join(stderr_parts),
        timed_out=timed_out,
        cancelled=cancelled,
        stdout_truncated=stdout_truncated[0],
        stderr_truncated=stderr_truncated[0],
    )
