"""Phase 12.3 regression tests: durable degradation history across restarts."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from assessment_outcome import (
    MISSING_DEGRADATION_LEDGER,
    Outcome,
    decide_outcome,
    degradation_ledger,
    llm_degradation,
    record_degradation,
    record_llm_failure,
    record_phase_degradation,
    record_tool_unavailability,
    record_verification_degradation,
    reset_llm_degradation,
    restore_degradation_ledger,
    start_degradation_ledger,
)

FIXTURE = Path(__file__).parent / "fixtures" / "degradation_restart_child.py"
TARGET = "https://app.example.test/"


@pytest.fixture(autouse=True)
def _clean_recorder():
    reset_llm_degradation()
    yield
    reset_llm_degradation()


def _run_child(mode: str, scenario: str, db_path: Path, out_path: Path, engagement_id: str | None = None):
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
    proc = subprocess.run(
        args,
        cwd=str(Path(__file__).resolve().parents[1]),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    return proc


def _read_ledger_from_retry_checkpoint(db_path: Path, engagement_id: str) -> list[dict]:
    from database.sqlite_checkpoint import SQLiteCheckpointManager

    mgr = SQLiteCheckpointManager(str(db_path))
    try:
        plan = mgr.get_resume_plan(engagement_id)
        assert plan is not None
        raw = plan.partial_results.get("degradation_ledger")
        assert isinstance(raw, list), "checkpoint did not persist a degradation ledger"
        return raw
    finally:
        mgr.close()


def _scenario_restart(tmp_path: Path, scenario: str, name: str):
    db_path = tmp_path / f"{name}.db"
    out_fresh = tmp_path / f"{name}.fresh.out"
    id_file = Path(str(out_fresh) + ".id")
    fresh = _run_child("fresh", scenario, db_path, out_fresh)
    assert fresh.returncode == 0, (
        f"fresh child failed ({fresh.returncode})\nstdout:\n{fresh.stdout}\nstderr:\n{fresh.stderr}"
    )
    engagement_id = id_file.read_text()
    ledger = _read_ledger_from_retry_checkpoint(db_path, engagement_id)

    out_resume = tmp_path / f"{name}.resume.json"
    resumed = _run_child("resume", scenario, db_path, out_resume, engagement_id)
    assert resumed.returncode == 0, (
        f"resume child failed ({resumed.returncode})\nstdout:\n{resumed.stdout}\nstderr:\n{resumed.stderr}"
    )
    summary = json.loads(out_resume.read_text())
    return engagement_id, ledger, summary


def test_cross_process_llm_fallback_survives_restart(tmp_path):
    """Scenario A: LLM fallback before hard crash stays DEGRADED after resume."""
    engagement_id, ledger, summary = _scenario_restart(tmp_path, "llm", "llm")

    llm_entries = [e for e in ledger if e.get("category") == "llm"]
    assert len(llm_entries) == 1
    assert llm_entries[0]["criticality"] == "critical"
    assert llm_entries[0]["affects_final_confidence"] is True
    assert "HTTP 403" in llm_entries[0]["reason"]
    assert llm_entries[0]["engagement_id"] == engagement_id

    assert summary["status"] == Outcome.DEGRADED.value
    assert summary["exit_code"] == 2
    kinds = {item["kind"] for item in summary["limitations"]}
    assert "llm_unavailable" in kinds
    detail = next(item["detail"] for item in summary["limitations"] if item["kind"] == "llm_unavailable")
    assert "HTTP 403" in detail


def test_cross_process_verification_degradation_survives_restart(tmp_path):
    """Scenario B: verification failure survives restart as critical DEGRADED."""
    engagement_id, ledger, summary = _scenario_restart(
        tmp_path, "verification", "verification"
    )

    verification_entries = [e for e in ledger if e.get("category") == "verification"]
    assert len(verification_entries) == 1
    assert verification_entries[0]["criticality"] == "critical"
    assert verification_entries[0]["affects_final_confidence"] is True
    assert "verifier temporary failure" in verification_entries[0]["reason"]

    assert summary["status"] == Outcome.DEGRADED.value
    assert summary["exit_code"] == 2
    kinds = {item["kind"] for item in summary["limitations"]}
    assert "verification_degraded" in kinds


def test_cross_process_capability_omission_stays_completed_with_gaps(tmp_path):
    """Scenario C: non-critical capability omission survives without escalation."""
    engagement_id, ledger, summary = _scenario_restart(tmp_path, "capability", "capability")

    capability = [e for e in ledger if e.get("category") == "capability-missing"]
    assert len(capability) == 1
    assert capability[0]["criticality"] == "non-critical"
    assert capability[0]["affects_final_confidence"] is True
    assert capability[0]["reason"] == "no installed tool provides capability code_analysis"

    assert summary["status"] == Outcome.COMPLETED_WITH_GAPS.value
    assert summary["exit_code"] == 0
    kinds = {item["kind"] for item in summary["limitations"]}
    assert "capability_missing" in kinds
    detail = next(
        item["detail"] for item in summary["limitations"] if item["kind"] == "capability_missing"
    )
    assert "code_analysis" in detail
    assert "capability omitted" in summary["reasons"]


class _CaptureCheckpoint:
    def __init__(self):
        self.saved: list[tuple[str, str, dict]] = []

    def save_checkpoint(self, engagement_id: str, phase: str, data: dict):
        self.saved.append((engagement_id, phase, data))
        return "cp-1"


class _Orch:
    def run(self, job):
        return {"status": "completed", "findings_count": 0}


def test_run_phases_checkpoint_contains_degradation_ledger(monkeypatch):
    from cli._local_mode import _run_phases

    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "app.example.test")
    monkeypatch.setenv("ARGUS_ALLOW_INTERNAL_TARGETS", "1")

    record_llm_failure("LLM call failed (non-retryable): HTTP 403", non_retryable=True)
    cp = _CaptureCheckpoint()
    code, results = _run_phases(
        _Orch(),
        TARGET,
        engagement_id="ENG-123",
        finding_repo=None,
        aggressiveness="moderate",
        output_format="json",
        phases=("recon",),
        cp_mgr=cp,
    )
    assert code == 0
    assert cp.saved, "phase checkpoint was not saved"
    data = cp.saved[-1][2]
    assert "degradation_ledger" in data
    entries = data["degradation_ledger"]
    assert any(e.get("category") == "llm" and e.get("criticality") == "critical" for e in entries)


CLEAN_LLM = {
    "degraded": False,
    "failed_calls": 0,
    "non_retryable": 0,
    "reasons": [],
}
COMPLETED_RECON = [{"phase": "recon", "status": "completed", "findings_count": 0}]


def test_ledger_dedupe_preserves_criticality_and_original_reason():
    start_degradation_ledger("ENG-unit")
    first = record_degradation(
        "capability-missing",
        "code_analysis (no installed tool for code_analysis)",
        engagement_id="ENG-unit",
        phase="planning",
    )
    second = record_degradation(
        "capability-missing",
        "code_analysis (no installed tool for code_analysis)",
        engagement_id="ENG-unit",
        phase="planning",
    )
    assert first["id"] == second["id"]
    assert first["criticality"] == "non-critical"
    assert first["affects_final_confidence"] is True

    tool_entries = record_tool_unavailability(["nmap", "nmap"], engagement_id="ENG-unit")
    assert len(tool_entries) == 1
    assert tool_entries[0]["criticality"] == "non-critical"
    assert tool_entries[0]["details"] == {"tool": "nmap"}

    verification = record_verification_degradation(
        "verifier temporary failure", engagement_id="ENG-unit", phase="scan"
    )
    assert verification["criticality"] == "critical"
    assert verification["affects_final_confidence"] is True

    snapshot = degradation_ledger("ENG-unit")
    assert len(snapshot) == 3
    restored = restore_degradation_ledger("ENG-unit", snapshot)
    assert restored == snapshot
    assert [e["id"] for e in restored] == [e["id"] for e in snapshot]
    assert [e["reason"] for e in restored] == [e["reason"] for e in snapshot]

    # A new entry after restore is added without losing prior history, and a
    # repeated observation dedupes to the existing stable id.
    record_verification_degradation(
        "verifier temporary failure", engagement_id="ENG-unit", phase="scan"
    )
    assert len(degradation_ledger("ENG-unit")) == 3
    record_degradation(
        "blitz", "blitz mode skipped deep checks", engagement_id="ENG-unit"
    )
    after = degradation_ledger("ENG-unit")
    assert len(after) == 4
    assert {e["id"] for e in restored}.issubset({e["id"] for e in after})


def test_fresh_and_resumed_outcomes_are_equivalent():
    start_degradation_ledger("ENG-equiv")
    record_llm_failure("LLM call failed (non-retryable): HTTP 403", non_retryable=True)
    record_verification_degradation(
        "Auto-verify failed for finding f1: verifier temporary failure",
        engagement_id="ENG-equiv",
        phase="scan",
    )
    phase_results = [
        {"phase": "recon", "status": "completed", "findings_count": 0},
        {"phase": "scan", "status": "completed", "findings_count": 1},
    ]
    fresh_ledger = degradation_ledger("ENG-equiv")
    fresh = decide_outcome(
        phase_results=phase_results,
        expected_phases=("recon", "scan"),
        findings=[],
        llm=llm_degradation(),
        degradation_ledger=fresh_ledger,
    )
    assert fresh.status is Outcome.DEGRADED

    restored_ledger = restore_degradation_ledger("ENG-equiv", fresh_ledger)
    resumed = decide_outcome(
        phase_results=phase_results,
        expected_phases=("recon", "scan"),
        findings=[],
        llm=llm_degradation(),
        degradation_ledger=restored_ledger,
    )
    assert resumed.status is Outcome.DEGRADED
    assert resumed.limitations == fresh.limitations
    assert resumed.reasons == fresh.reasons
    assert resumed.to_dict() == fresh.to_dict()


def test_missing_and_corrupt_ledger_states_are_limitations_not_clean():
    missing = restore_degradation_ledger("ENG-missing", MISSING_DEGRADATION_LEDGER)
    assert len(missing) == 1
    assert missing[0]["category"] == "degradation-ledger-missing"
    assert missing[0]["criticality"] == "non-critical"
    assert missing[0]["affects_final_confidence"] is True
    missing_outcome = decide_outcome(
        phase_results=COMPLETED_RECON,
        expected_phases=("recon",),
        findings=[],
        llm=CLEAN_LLM,
        degradation_ledger=missing,
    )
    assert missing_outcome.status is Outcome.COMPLETED_WITH_GAPS
    assert any(
        item["kind"] == "degradation_ledger_missing"
        for item in missing_outcome.limitations
    )

    corrupt = restore_degradation_ledger("ENG-corrupt", {"not": "a list"})
    assert len(corrupt) == 1
    assert corrupt[0]["category"] == "degradation-ledger-corrupt"
    assert corrupt[0]["criticality"] == "non-critical"
    corrupt_outcome = decide_outcome(
        phase_results=COMPLETED_RECON,
        expected_phases=("recon",),
        findings=[],
        llm=CLEAN_LLM,
        degradation_ledger=corrupt,
    )
    assert corrupt_outcome.status is Outcome.COMPLETED_WITH_GAPS
    assert any(
        item["kind"] == "degradation_ledger_corrupt"
        for item in corrupt_outcome.limitations
    )
