#!/usr/bin/env python3
"""Deterministic fixture benchmark harness (Phase 5 P5-4).

This does **not** claim EVMBench or an external benchmark. It runs the existing
fixture/smoke tests with a recorded seed and writes exactly what happened:
measured cases, skipped cases, failures and wall-clock time. Missing data stays
missing; a zero exit code is not turned into a performance claim.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from xml.etree import ElementTree


def _parse_junit(path: Path) -> dict:
    if not path.is_file():
        return {"available": False, "reason": "junit_report_not_written"}
    try:
        root = ElementTree.parse(path).getroot()
    except Exception as exc:  # noqa: BLE001 - reported, not hidden
        return {"available": False, "reason": f"junit_parse_failed: {exc}"}
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    tests = failures = errors = skipped = 0
    durations = []
    for suite in suites:
        tests += int(suite.attrib.get("tests", 0) or 0)
        failures += int(suite.attrib.get("failures", 0) or 0)
        errors += int(suite.attrib.get("errors", 0) or 0)
        skipped += int(suite.attrib.get("skipped", 0) or 0)
        durations.append(float(suite.attrib.get("time", 0) or 0))
    return {
        "available": True,
        "tests": tests,
        "failures": failures,
        "errors": errors,
        "skipped": skipped,
        "measured": max(0, tests - skipped - failures - errors),
        "duration_seconds": round(sum(durations), 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--suite",
        default="tests/test_fixture_smoke.py",
        help="Pytest target(s) for the fixture benchmark",
    )
    parser.add_argument("--seed", type=int, default=0, help="pytest-randomly seed")
    parser.add_argument("--output", default="docs/testing/fixture-benchmark.json")
    parser.add_argument(
        "--timeout", type=float, default=600.0, help="hard timeout in seconds"
    )
    args = parser.parse_args()

    junit = Path("docs/testing/fixture-benchmark-junit.xml")
    junit.parent.mkdir(parents=True, exist_ok=True)
    started = time.time()
    env = dict(os.environ)
    env["PYTHONHASHSEED"] = str(args.seed)
    command = [
        sys.executable,
        "-m",
        "pytest",
        args.suite,
        "-q",
        "-p",
        "no:cacheprovider",
        f"--junit-xml={junit}",
    ]
    if args.seed:
        command[3:3] = ["-p", "randomly", "-o", f"randomly_seed={args.seed}"]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=args.timeout,
            env=env,
        )
        exit_code = completed.returncode
        stdout_tail = (completed.stdout or "")[-2000:]
        stderr_tail = (completed.stderr or "")[-2000:]
        timed_out = False
    except subprocess.TimeoutExpired as exc:
        exit_code = -1
        stdout_tail = (exc.stdout or "")[-2000:] if exc.stdout else ""
        stderr_tail = (exc.stderr or "")[-2000:] if exc.stderr else ""
        timed_out = True

    report = {
        "schema_version": 1,
        "generated_at": datetime.now(UTC).isoformat(),
        "suite": args.suite,
        "seed": args.seed,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "wall_seconds": round(time.time() - started, 3),
        "junit": _parse_junit(junit),
        "stdout_tail": stdout_tail,
        "stderr_tail": stderr_tail,
        "limitations": [
            "Fixture benchmark only; no EVMBench or external benchmark is claimed.",
            "A skipped case is reported as skipped, never as measured.",
        ],
    }
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if exit_code == 0 and not timed_out else 1


if __name__ == "__main__":
    raise SystemExit(main())
