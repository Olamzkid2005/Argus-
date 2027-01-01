"""CLI contract for ``run_engagement.py --metrics``.

The metrics report is read-only. In a local run there is no PostgreSQL
``verification_results`` store, so the CLI must print an honest
``available: false`` report with the existing reason instead of a zero, and
must stay exit-0 when the engagement is unknown.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

WORKERS_DIR = Path(__file__).resolve().parent.parent
SCRIPT = WORKERS_DIR / "tools" / "run_engagement.py"

SCRUBBED_ENV = (
    "ARGUS_SCOPE_MODE",
    "ARGUS_ALLOWED_TARGETS",
    "ARGUS_ALLOW_UNSCOPED",
    "ARGUS_PYTHON",
    "ARGUS_LOCAL_MODE",
    "ARGUS_SPEC_DB",
    "ARGUS_CONTINUITY_DB",
    "ARGUS_LOCAL_DB",
    "ARGUS_RUN_DB",
)


def _local_env(tmp_path: Path) -> dict[str, str]:
    env = dict(os.environ)
    for name in SCRUBBED_ENV:
        env.pop(name, None)
    env["ARGUS_RUN_DB"] = str(tmp_path / "engagements.db")
    env["ARGUS_LOCAL_MODE"] = "1"
    env["HOME"] = str(tmp_path)
    return env


def test_metrics_cli_local_mode_reports_unavailable(tmp_path):
    env = _local_env(tmp_path)
    created = subprocess.run(
        [sys.executable, str(SCRIPT), "--target", "https://metrics-cli.example", "--json"],
        cwd=WORKERS_DIR,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    engagement_id = json.loads(created.stdout)["engagement_id"]

    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--metrics", engagement_id, "--json"],
        cwd=WORKERS_DIR,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    payload = json.loads(result.stdout)
    assert isinstance(payload["available"], bool)
    assert payload["available"] is False
    assert payload["reason"] == "local_mode_has_no_verification_results"
    assert payload["engagement_id"] == engagement_id


def test_metrics_cli_unknown_engagement_does_not_crash(tmp_path):
    env = _local_env(tmp_path)
    missing_id = "ENG-missing-metrics-1"

    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--metrics", missing_id, "--json"],
        cwd=WORKERS_DIR,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    payload = json.loads(result.stdout)
    assert isinstance(payload["available"], bool)
    assert payload["available"] is False
    assert payload["engagement_id"] == missing_id
