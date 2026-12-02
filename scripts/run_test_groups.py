#!/usr/bin/env python3
"""Run one or more Argus backend test groups in a single pytest invocation.

Usage:
    python scripts/run_test_groups.py orchestrator swarm
    python scripts/run_test_groups.py orchestrator -- -q -x
    python scripts/run_test_groups.py orchestrator -m "not requires_db"

``make test-orchestrator test-swarm`` runs the union once, because every group
target is built by one shared make target (see the Makefile), not because this
script remembers anything: there is no lock file and no state on disk, so two
consecutive runs always both run.

A caller-supplied ``-m``/``--marker`` expression can only *narrow* the group
selection: it is ANDed with the group expression, so a targeted command cannot
silently turn into a full-suite run.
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

from tests.grouping import GROUPS, marker_for  # noqa: E402

MARKER_FLAGS = ("-m", "--marker")


def backend_python() -> str:
    """Return the interpreter to run pytest with (the venv when it exists)."""
    venv_python = BACKEND / "venv" / "bin" / "python"
    return str(venv_python) if venv_python.exists() else sys.executable


def split_marker_flags(extra: list[str]) -> tuple[list[str], list[str]]:
    """Split forwarded pytest args into (marker expressions, everything else).

    Raises ``ValueError`` when a marker flag has no value.
    """
    markers: list[str] = []
    forwarded: list[str] = []
    index = 0
    while index < len(extra):
        token = extra[index]
        if token in MARKER_FLAGS:
            if index + 1 >= len(extra):
                raise ValueError(f"{token} needs a value")
            markers.append(extra[index + 1])
            index += 2
            continue
        if token.startswith("--marker=") or token.startswith("-m="):
            markers.append(token.split("=", 1)[1])
        else:
            forwarded.append(token)
        index += 1
    return markers, forwarded


def build_expression(groups: list[str], markers: list[str]) -> str:
    """Return the pytest marker expression for *groups*, narrowed by *markers*."""
    group_expression = " or ".join(
        marker_for(name) for name in sorted(set(groups))
    )
    if not markers:
        return group_expression
    narrowed = " and ".join(f"({marker})" for marker in markers)
    return f"({group_expression}) and {narrowed}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("goals", nargs="*", help="group names or make goals")

    raw = list(sys.argv[1:] if argv is None else argv)
    # The first bare ``--`` separates this script's arguments from pytest's.
    # argparse would treat everything after it as positionals (the reason the
    # old ``nargs=argparse.REMAINDER`` form swallowed pytest flags as goals).
    if "--" in raw:
        raw.pop(raw.index("--"))

    args, extra = parser.parse_known_args(raw)

    # ``make test-orchestrator`` passes the goal name; direct use passes the
    # bare group name.
    requested = [goal.removeprefix("test-") for goal in args.goals]
    groups = [name for name in requested if name in GROUPS]
    unknown = [name for name in requested if name not in GROUPS]
    if unknown:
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

    try:
        markers, forwarded = split_marker_flags(extra)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    command = [
        backend_python(),
        "-m",
        "pytest",
        "tests/",
        "-m",
        build_expression(groups, markers),
        *forwarded,
    ]
    print("$ " + " ".join(command), flush=True)
    return subprocess.call(command, cwd=BACKEND)


if __name__ == "__main__":
    raise SystemExit(main())
