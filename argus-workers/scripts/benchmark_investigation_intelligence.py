#!/usr/bin/env python3
"""Run the controlled investigation-intelligence benchmark and write JSON."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from investigation_intelligence.benchmark import run_benchmark  # noqa: E402


def main() -> int:
    default_output = (
        ROOT.parent / "docs" / "benchmarks" / "autonomous-investigation-intelligence-benchmark.json"
    )
    output = sys.argv[1] if len(sys.argv) > 1 else str(default_output)
    report = run_benchmark(tool_delay=0.01)
    import json

    out = Path(output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    new = report["new"]
    baseline = report["baseline"]
    print(f"wrote {out}")
    print(
        "baseline: probes=%s duplicates=%s blocked=%s verified=%s elapsed=%s"
        % (
            baseline["probes_used"],
            baseline["duplicate_probes"],
            baseline["blocked_route_probes"],
            baseline["independently_verified_findings"],
            baseline["elapsed_seconds"],
        )
    )
    print(
        "new: tool_calls=%s duplicates=%s blocked=%s verified=%s elapsed=%s paths=%s"
        % (
            new["tool_calls"],
            new["duplicate_investigations"],
            new["blocked_route_probes"],
            new["independently_verified_findings"],
            new["elapsed_seconds"],
            new["verified_paths"],
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
