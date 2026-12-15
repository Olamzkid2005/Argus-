"""Phase 12.4 / P2 — Python degradation crash windows.

Real separate processes and real SQLite. The first process records a phase
failure and is terminated by the checkpoint wrapper on the first checkpoint that
carries the entry, before the next ordinary phase-boundary checkpoint and before
any finalization write. The second process resumes and must recover the exact
category, criticality and original reason.

Disclosed test doubles (no live scanners/LLM exist here): the orchestrator and
the startup health check. Everything else — engagement repos, checkpoint
manager, phase loop, outcome contract — is the real CLI code.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from assessment_outcome import (
    Outcome,
    decide_outcome,
    degradation_ledger,
    record_degradation,
    record_phase_degradation,
    reset_llm_degradation,
    restore_degradation_ledger,
    start_degradation_ledger,
)

FIXTURE = Path(__file__).parent / "fixtures" / "crash_window_child.py"
WORKERS_ROOT = Path(__file__).resolve().parents[1]
TARGET = "https://app.example.test/"


@pytest.fixture(autouse=True)
def _clean_recorder():
    reset_llm_degradation()
    yield
    reset_llm_degradation()


def _run_child(
    mode: str,
    scenario: str,
    db_path: Path,
    out_path: Path,
    engagement_id: str | None = None,
) -> subprocess.CompletedProcess:
    env = {
        **os.environ,
        "ARGUS_LOCAL_MODE": "1",
        "ARGUS_SCOPE_MODE": "allowlist",
        "ARGUS_ALLOWED_TARGETS": "app.example.test",
        "ARGUS_ALLOW_INTERNAL_TARGETS": "1",
        "ARGUS_LLM_ENABLED": "0",
    }
    env.pop("DATABASE_URL", None)
    args = [sys.executable, str(FIXTURE), mode, scenario, str(db_path), str(out_path)]
    if engagement_id:
        args.append(engagement_id)
    return subprocess.run(
        args,
        cwd=str(WORKERS_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )


def _latest_ledger(db_path: Path, engagement_id: str) -> list[dict]:
    from database.sqlite_checkpoint import SQLiteCheckpointManager

    mgr = SQLiteCheckpointManager(str(db_path))
    try:
        latest = mgr.load_latest_checkpoint(engagement_id)
        assert latest is not None, "no checkpoint was written"
        raw = latest["data"].get("degradation_ledger")
        assert isinstance(raw, list), "checkpoint did not persist a degradation ledger"
        return raw
    finally:
        mgr.close()


def _run_window(tmp_path: Path, scenario: str, name: str):
    db_path = tmp_path / f"{name}.db"
    fresh_out = tmp_path / f"{name}.fresh.out"
    id_file = Path(str(fresh_out) + ".id")

    fresh = _run_child("fresh", scenario, db_path, fresh_out)
    assert fresh.returncode == 2, (
        f"fresh child did not stop at the ledger checkpoint (exit {fresh.returncode})\n"
        f"stdout:\n{fresh.stdout}\nstderr:\n{fresh.stderr}"
    )
    engagement_id = id_file.read_text()
    ledger_at_crash = _latest_ledger(db_path, engagement_id)

    resume_out = tmp_path / f"{name}.resume.json"
    resumed = _run_child("resume", scenario, db_path, resume_out, engagement_id)
    assert resumed.returncode == 0, (
        f"resume child failed ({resumed.returncode})\nstdout:\n{resumed.stdout}\nstderr:\n{resumed.stderr}"
    )
    summary = json.loads(resume_out.read_text())
    return engagement_id, ledger_at_crash, summary


def _assert_failed_phase_entry(ledger: list[dict], engagement_id: str, reason_fragment: str):
    entries = [e for e in ledger if e.get("category") == "phase-failed"]
    assert len(entries) == 1
    entry = entries[0]
    assert entry["criticality"] == "critical"
    assert entry["affects_final_confidence"] is True
    assert entry["engagement_id"] == engagement_id
    assert reason_fragment in entry["reason"]
    return entry


def test_exception_path_phase_failure_survives_crash(tmp_path):
    """A phase exception records the failure and it is durable before the crash."""
    engagement_id, ledger, summary = _run_window(tmp_path, "exception-scan", "exception-scan")

    at_crash = _assert_failed_phase_entry(ledger, engagement_id, "scanner exploded")
    assert at_crash["phase"] == "scan"

    assert summary["status"] == Outcome.DEGRADED.value
    assert summary["exit_code"] == 2
    assert summary["engagement_status"] == "degraded"
    kinds = {item["kind"] for item in summary["limitations"]}
    assert "phase_failed" in kinds

    restored = _assert_failed_phase_entry(summary["ledger"], engagement_id, "scanner exploded")
    assert restored["id"] == at_crash["id"]
    assert restored["reason"] == at_crash["reason"]


def test_early_return_phase_failure_survives_crash(tmp_path):
    """A recon exception returns early; its entry is durable before the return."""
    engagement_id, ledger, summary = _run_window(tmp_path, "exception-recon", "exception-recon")

    at_crash = _assert_failed_phase_entry(ledger, engagement_id, "scanner exploded")
    assert at_crash["phase"] == "recon"

    assert summary["status"] == Outcome.DEGRADED.value
    assert summary["exit_code"] == 2
    kinds = {item["kind"] for item in summary["limitations"]}
    assert "phase_failed" in kinds

    restored = _assert_failed_phase_entry(summary["ledger"], engagement_id, "scanner exploded")
    assert restored["id"] == at_crash["id"]
    assert restored["reason"] == at_crash["reason"]


def test_terminal_phase_failure_status_survives_crash(tmp_path):
    """A phase returning ``failed`` is a failure boundary, not a silent continue."""
    engagement_id, ledger, summary = _run_window(tmp_path, "status-failed", "status-failed")

    at_crash = _assert_failed_phase_entry(ledger, engagement_id, "scanner returned failure")
    assert at_crash["phase"] == "scan"

    assert summary["status"] == Outcome.DEGRADED.value
    assert summary["exit_code"] == 2

    restored = _assert_failed_phase_entry(
        summary["ledger"], engagement_id, "scanner returned failure"
    )
    assert restored["id"] == at_crash["id"]
    assert restored["reason"] == at_crash["reason"]


def test_restart_does_not_escalate_a_non_critical_omission():
    """A capability omission stays a completed-with-gaps limitation after restore."""
    start_degradation_ledger("ENG-crash-noncritical")
    record_degradation(
        "capability-missing",
        "exploit (no installed tool provides capability code_analysis)",
        engagement_id="ENG-crash-noncritical",
    )
    snapshot = degradation_ledger("ENG-crash-noncritical")
    restored = restore_degradation_ledger("ENG-crash-noncritical", snapshot)

    completed = [
        {"phase": "recon", "status": "completed", "findings_count": 0},
        {"phase": "scan", "status": "completed", "findings_count": 0},
    ]
    fresh = decide_outcome(
        phase_results=completed,
        expected_phases=("recon", "scan"),
        findings=[],
        degradation_ledger=snapshot,
    )
    resumed = decide_outcome(
        phase_results=completed,
        expected_phases=("recon", "scan"),
        findings=[],
        degradation_ledger=restored,
    )
    assert fresh.status is Outcome.COMPLETED_WITH_GAPS
    assert resumed.status is Outcome.COMPLETED_WITH_GAPS
    assert resumed.to_dict() == fresh.to_dict()


class _FailingLedgerCheckpoint:
    """Real save semantics for ordinary checkpoints; the ledger write fails."""

    def __init__(self):
        self.saved: list[tuple[str, str, dict]] = []

    def save_checkpoint(self, engagement_id: str, phase: str, data: dict):
        entries = data.get("degradation_ledger") if isinstance(data, dict) else None
        if isinstance(entries, list) and any(
            isinstance(entry, dict) and entry.get("category") == "phase-failed"
            for entry in entries
        ):
            raise RuntimeError("checkpoint store rejected the ledger write")
        self.saved.append((engagement_id, phase, data))
        return "cp-ok"


class _FailingOrch:
    def run(self, job):
        if job.get("type") == "scan":
            raise RuntimeError("scanner exploded: tool exited 1")
        return {"status": "completed", "findings_count": 0}


def test_required_ledger_checkpoint_failure_is_surfaced(monkeypatch):
    """A failed ledger write fails the run instead of reading as durable."""
    from cli._local_mode import _run_phases

    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "app.example.test")
    monkeypatch.setenv("ARGUS_ALLOW_INTERNAL_TARGETS", "1")

    start_degradation_ledger("ENG-crash-persist")
    cp = _FailingLedgerCheckpoint()
    failures: list[str] = []
    code, results = _run_phases(
        _FailingOrch(),
        TARGET,
        engagement_id="ENG-crash-persist",
        finding_repo=None,
        aggressiveness="moderate",
        output_format="json",
        phases=("recon", "scan"),
        cp_mgr=cp,
        persistence_failures=failures,
    )
    assert code == 0
    assert failures, "required ledger checkpoint failure was silently swallowed"
    assert "checkpoint store rejected the ledger write" in failures[0]

    # The original execution error is preserved, not replaced.
    failed_row = next(row for row in results if row["phase"] == "scan")
    assert "scanner exploded" in failed_row["reason"]
    ledger = degradation_ledger("ENG-crash-persist")
    assert any(
        entry.get("category") == "phase-failed" and "scanner exploded" in entry.get("reason", "")
        for entry in ledger
    )


def test_phase_degradation_keeps_deterministic_identity():
    start_degradation_ledger("ENG-crash-dedupe")
    first = record_phase_degradation(
        "scan", "failed", "Phase scan failed: scanner exploded", engagement_id="ENG-crash-dedupe"
    )
    second = record_phase_degradation(
        "scan", "failed", "Phase scan failed: scanner exploded", engagement_id="ENG-crash-dedupe"
    )
    assert first["id"] == second["id"]
    assert first["criticality"] == "critical"
    assert len(degradation_ledger("ENG-crash-dedupe")) == 1
