#!/usr/bin/env python3
"""Record a per-group timing baseline for the Argus backend test suite.

The baseline answers "which group is slow, and how do I reproduce that run?"
It does **not** gate on time: there are no thresholds here, because a
wall-clock assertion on a shared runner is flaky by construction. Instead the
file records the measurement together with the ``pytest-randomly`` seed that
produced it, so a slow ordering can be replayed exactly.

Usage:
    python scripts/test_timing.py                      # run, random seed
    python scripts/test_timing.py --seed 424242        # reproducible order
    python scripts/test_timing.py --junit /tmp/r.xml --seed 424242

Reproduce a recorded run::

    cd argus-workers && ./venv/bin/python -m pytest tests/ \\
        -m "not requires_db and not requires_redis and not e2e and not docker" \\
        --randomly-seed 424242

A test module may belong to several groups; its duration is attributed to each
of them, so group seconds overlap and must not be summed to the total.
"""

from __future__ import annotations

import argparse
import json
import platform
import random
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKEND = ROOT / "argus-workers"
DEFAULT_OUT = ROOT / "docs" / "testing" / "timing-baseline.json"

sys.path.insert(0, str(BACKEND))

from tests.grouping import GROUPS, classify, marker_for  # noqa: E402

#: The same selection the required `Python Workers (tests)` CI job runs.
CI_MARKER = "not requires_db and not requires_redis and not e2e and not docker"
TESTS_ROOT = BACKEND / "tests"
SLOWEST_PER_GROUP = 8
SCHEMA_VERSION = 1


def backend_python() -> str:
    """Return the interpreter to run pytest with (the venv when it exists)."""
    venv_python = BACKEND / "venv" / "bin" / "python"
    return str(venv_python) if venv_python.exists() else sys.executable


def _module_for(classname: str, file_attr: str | None) -> Path | None:
    """Resolve a JUnit ``classname``/``file`` to the test module on disk.

    pytest records ``classname`` as a dotted path from the rootdir
    (``tests.test_foo.TestClass``) and usually omits ``file``, so the dotted
    prefix has to be resolved against ``argus-workers/`` first and against
    ``tests/`` second (for a classname that already starts at the tests root).
    """
    if file_attr:
        for base in (BACKEND, TESTS_ROOT):
            candidate = (base / file_attr).resolve()
            if candidate.exists():
                return candidate
    parts = [part for part in classname.split(".") if part]
    for end in range(len(parts), 0, -1):
        for base in (BACKEND, TESTS_ROOT):
            candidate = base.joinpath(*parts[:end]).with_suffix(".py")
            if candidate.exists():
                return candidate
    return None


def _empty_group() -> dict:
    return {"tests": 0, "seconds": 0.0, "failed": 0, "skipped": 0, "slowest": []}


def summarise(xml_path: Path) -> dict:
    """Attribute every JUnit test case to its subsystem groups."""
    root = ET.parse(xml_path).getroot()
    groups: dict[str, dict] = {name: _empty_group() for name in GROUPS}
    unclassified: dict[str, int] = {}
    total = 0
    total_seconds = 0.0
    failed = 0
    skipped = 0
    slowest: list[dict] = []

    for case in root.iter("testcase"):
        seconds = float(case.get("time") or 0.0)
        total += 1
        total_seconds += seconds
        case_failed = any(
            child.tag in ("failure", "error") for child in case
        )
        case_skipped = any(child.tag == "skipped" for child in case)
        failed += int(case_failed)
        skipped += int(case_skipped)
        slowest.append(
            {
                "seconds": round(seconds, 3),
                "test": f"{case.get('classname', '')}::{case.get('name', '')}",
            }
        )

        module = _module_for(
            case.get("classname", "") or case.get("name", ""),
            case.get("file"),
        )
        if module is None:
            key = case.get("classname", "").split(".")[0]
            unclassified[key] = unclassified.get(key, 0) + 1
            continue
        try:
            memberships = classify(module, TESTS_ROOT)
        except LookupError:
            key = module.name
            unclassified[key] = unclassified.get(key, 0) + 1
            continue

        for group in memberships:
            entry = groups[group]
            entry["tests"] += 1
            entry["seconds"] = round(entry["seconds"] + seconds, 3)
            entry["failed"] += int(case_failed)
            entry["skipped"] += int(case_skipped)
            entry["slowest"].append(
                {
                    "seconds": round(seconds, 3),
                    "test": f"{module.name}::{case.get('name', '')}",
                }
            )

    for entry in groups.values():
        entry["slowest"] = sorted(
            entry["slowest"], key=lambda item: item["seconds"], reverse=True
        )[:SLOWEST_PER_GROUP]

    return {
        "totals": {
            "tests": total,
            "seconds": round(total_seconds, 3),
            "failed": failed,
            "skipped": skipped,
        },
        "groups": groups,
        "unclassified": unclassified,
        "slowest": sorted(slowest, key=lambda item: item["seconds"], reverse=True)[:20],
    }


def run_suite(seed: int, timeout: float, selection: str) -> tuple[Path, int, float]:
    """Run the selection once and return (xml, exit_code, seconds)."""
    cmd = [
        backend_python(),
        "-m",
        "pytest",
        "tests/",
        "-m",
        selection,
        "-q",
        "--timeout=600",
        f"--randomly-seed={seed}",
        "-p",
        "no:cacheprovider",
    ]
    print("$ " + " ".join(cmd), flush=True)
    tmp = Path(tempfile.mkdtemp(prefix="argus-timing-")) / "results.xml"
    cmd.append(f"--junitxml={tmp}")
    started = time.monotonic()
    try:
        completed = subprocess.run(cmd, cwd=BACKEND, timeout=timeout)
        exit_code = completed.returncode
    except subprocess.TimeoutExpired:
        exit_code = 124
    elapsed = time.monotonic() - started
    return tmp, exit_code, elapsed


def build_baseline(
    *,
    seed: int | None,
    xml: Path | None,
    elapsed: float | None,
    exit_code: int | None,
    marker: str = CI_MARKER,
) -> dict:
    """The JSON document written to ``--out``."""
    summary = summarise(xml) if xml is not None and xml.exists() else {
        "totals": {"tests": 0, "seconds": 0.0, "failed": 0, "skipped": 0},
        "groups": {name: _empty_group() for name in GROUPS},
        "unclassified": {},
        "slowest": [],
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "recorded_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "seed": seed,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "marker": marker,
        "command": [
            "python",
            "-m",
            "pytest",
            "tests/",
            "-m",
            marker,
            f"--randomly-seed={seed}",
        ]
        if seed is not None
        else [],
        "wall_seconds": round(elapsed, 3) if elapsed is not None else None,
        "exit_code": exit_code,
        **summary,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=None, help="pytest-randomly seed")
    parser.add_argument(
        "--groups",
        default="all",
        help="comma-separated subsystem groups, or 'all' (default)",
    )
    parser.add_argument("--junit", type=Path, default=None, help="summarise an existing XML")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--timeout", type=float, default=900.0, help="wall cap for the run")
    args = parser.parse_args(argv)

    seed = args.seed
    xml = args.junit
    elapsed: float | None = None
    exit_code: int | None = None

    marker = CI_MARKER
    if args.groups != "all":
        names = [name.strip() for name in args.groups.split(",") if name.strip()]
        unknown = [name for name in names if name not in GROUPS]
        if unknown:
            parser.error(f"unknown group(s): {', '.join(unknown)}")
        marker = f"({' or '.join(marker_for(name) for name in names)}) and ({CI_MARKER})"

    if xml is None:
        seed = seed if seed is not None else random.randint(0, 2**32 - 1)
        xml, exit_code, elapsed = run_suite(seed, args.timeout, marker)
        print(f"\nseed={seed} wall={elapsed:.1f}s exit={exit_code}", flush=True)

    baseline = build_baseline(
        seed=seed,
        xml=xml,
        elapsed=elapsed,
        exit_code=exit_code,
        marker=marker,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(baseline, indent=2) + "\n", encoding="utf-8")

    totals = baseline["totals"]
    print(
        f"\n{totals['tests']} tests, {totals['failed']} failed, "
        f"{totals['skipped']} skipped; wrote {args.out}"
    )
    for name, entry in sorted(
        baseline["groups"].items(), key=lambda item: item[1]["seconds"], reverse=True
    ):
        if entry["tests"]:
            print(f"  {name:<14} {entry['seconds']:8.2f}s  {entry['tests']:5d} tests")
    if baseline["unclassified"]:
        print(f"  unclassified: {baseline['unclassified']}", file=sys.stderr)
    return exit_code or 0


if __name__ == "__main__":
    raise SystemExit(main())
