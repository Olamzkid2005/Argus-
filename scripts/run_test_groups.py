#!/usr/bin/env python3
"""Run one or more Argus backend test groups in a single pytest invocation.

Usage:
    python scripts/run_test_groups.py orchestrator swarm
    python scripts/run_test_groups.py --make-pid 1234 orchestrator swarm

The Makefile passes every make goal, so ``make test-orchestrator test-swarm``
selects the union once instead of running pytest twice. A test that belongs to
both groups still runs exactly once, because a single ``-m`` expression is used.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKEND = ROOT / "argus-workers"
GROUPS_DOC = "docs/testing/TESTING.md"

sys.path.insert(0, str(BACKEND))

from tests.grouping import GROUPS  # noqa: E402


def make_identity(make_pid: int) -> str:
    """Return a per-make-process identity that survives PID reuse.

    ``/proc/<pid>/stat`` field 22 is the process start time, which differs on
    every make invocation even when the PID is recycled.
    """
    try:
        stat = Path(f"/proc/{make_pid}/stat").read_text()
        fields = stat[stat.rindex(")") + 2 :].split()
        return f"{make_pid}-{fields[19]}"
    except (OSError, IndexError, ValueError):  # pragma: no cover - non-Linux
        return str(make_pid)


def already_running(make_pid: int) -> bool:
    """Atomically claim the run for this make process, else report a duplicate."""
    lock_dir = Path("/tmp/argus-test-groups")
    lock_dir.mkdir(exist_ok=True)
    lock = lock_dir / make_identity(make_pid)
    try:
        lock.touch(exist_ok=False)
    except FileExistsError:
        return True
    return False


def backend_python() -> str:
    venv_python = BACKEND / "venv" / "bin" / "python"
    return str(venv_python) if venv_python.exists() else sys.executable


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--make-pid",
        type=int,
        help="make's PID; suppress a second run for the same make process",
    )
    parser.add_argument("goals", nargs="*", help="group names or make goals")
    parser.add_argument(
        "pytest_args",
        nargs=argparse.REMAINDER,
        help="extra arguments forwarded to pytest after --",
    )
    args = parser.parse_args(argv)

    # ``make test-orchestrator`` passes the goal name; direct use passes the
    # bare group name. Non-group goals (``test-all``, ``test-v5``, ``help``)
    # are ignored when invoked through make.
    requested = [goal.removeprefix("test-") for goal in args.goals]
    groups = [name for name in requested if name in GROUPS]
    unknown = [name for name in requested if name not in GROUPS]
    if unknown and args.make_pid is None:
        print(
            f"unknown test group(s): {', '.join(unknown)}\n"
            f"valid groups: {', '.join(GROUPS)}\n"
            f"see {GROUPS_DOC}",
            file=sys.stderr,
        )
        return 2
    if not groups:
        print(
            f"no test group given; valid groups: {', '.join(GROUPS)}\n"
            f"see {GROUPS_DOC}",
            file=sys.stderr,
        )
        return 2

    if args.make_pid is not None and already_running(args.make_pid):
        # Another goal of the same make invocation already ran the union.
        print(
            f"test groups {', '.join(groups)} already run by this make invocation",
            file=sys.stderr,
        )
        return 0

    extra = list(args.pytest_args)
    if extra and extra[0] == "--":
        extra = extra[1:]

    expression = " or ".join(sorted(set(groups)))
    command = [
        backend_python(),
        "-m",
        "pytest",
        "tests/",
        "-m",
        expression,
        *extra,
    ]
    print(f"$ {' '.join(command)}", flush=True)
    return subprocess.call(command, cwd=BACKEND)


if __name__ == "__main__":
    raise SystemExit(main())
