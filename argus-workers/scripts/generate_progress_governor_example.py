"""Generate the example execution analysis from the deterministic local fixture.

Run from ``argus-workers``:

    python3 scripts/generate_progress_governor_example.py
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ARGUS_WORKERS = Path(__file__).resolve().parents[1]
REPO_ROOT = ARGUS_WORKERS.parent
if str(ARGUS_WORKERS) not in sys.path:
    sys.path.insert(0, str(ARGUS_WORKERS))

from tests.blitz_acceptance_fixture import run_acceptance  # noqa: E402


def main() -> int:
    example_dir = REPO_ROOT / "docs" / "reports" / "progress-aware-governor-example"
    example_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        data = run_acceptance(Path(tmp), artifact_dir=example_dir)
        result = data["result"]
        metrics = result.governor["metrics"]
        timeline = data["supervisor"]._telemetry.timeline()
        summary = {
            "engagement_id": "ENG-ACCEPTANCE",
            "phase": "scan",
            "event_count": timeline["event_count"],
            "objective_statuses": {
                item["objective_id"]: item["status"] for item in result.objectives
            },
            "metrics": metrics,
            "replans": result.replans,
            "artifacts": {
                "timeline": "docs/reports/progress-aware-governor-example/execution-timeline.json",
                "analysis": "docs/reports/progress-aware-governor-example/execution-analysis.md",
            },
        }
        print(json.dumps(summary, indent=2, default=str))
        (example_dir / "acceptance-summary.json").write_text(
            json.dumps(summary, indent=2, default=str) + "\n", encoding="utf-8"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
