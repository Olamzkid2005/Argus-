"""F-13: bounded subprocess runner limits output, time, and kills the tree."""

from __future__ import annotations

import sys
import time

from tools.bounded_process import run_bounded


def test_stdout_and_stderr_are_capped_and_flagged():
    script = (
        "import sys;"
        "sys.stdout.write('o' * 20000); sys.stdout.flush();"
        "sys.stderr.write('e' * 20000); sys.stderr.flush()"
    )
    result = run_bounded(
        [sys.executable, "-c", script],
        timeout=10,
        stdout_limit=1024,
        stderr_limit=512,
    )
    assert result.returncode == 0
    assert result.timed_out is False
    assert result.stdout_truncated is True
    assert result.stderr_truncated is True
    assert len(result.stdout) <= 1024
    assert len(result.stderr) <= 512


def test_timeout_returns_quickly_and_marks_timed_out():
    started = time.monotonic()
    result = run_bounded(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        timeout=0.3,
        grace_seconds=0.2,
        timeout_returncode=124,
    )
    elapsed = time.monotonic() - started
    assert result.timed_out is True
    assert result.returncode == 124
    assert elapsed < 5


def test_cancel_event_stops_the_child():
    class _Cancel:
        def is_set(self):
            return True

    result = run_bounded(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        timeout=10,
        grace_seconds=0.2,
        cancel_event=_Cancel(),
    )
    assert result.cancelled is True
    assert result.returncode != 0
