"""Phase 12.2 regression tests: denied phases and outcome consistency.

A ``denied`` phase status was treated as known but not as a limitation, so a
required phase denied during a run could still produce ``COMPLETED``. A
phase-level denial is distinct from the whole-run authorization gate, which
keeps its dedicated FAILED/exit-3 result.
"""

from __future__ import annotations

import pytest

from assessment_outcome import (
    AUTHORIZATION_REFUSED_EXIT_CODE,
    CLI_ASSESSMENT_PHASES,
    Outcome,
    decide_outcome,
)


@pytest.fixture(autouse=True)
def _clean_scope(monkeypatch):
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("ARGUS_ALLOW_UNSCOPED", raising=False)
    monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "app.example.test")
    monkeypatch.setenv("ARGUS_ALLOW_INTERNAL_TARGETS", "1")
    monkeypatch.setenv("ARGUS_LLM_ENABLED", "0")


CLEAN_LLM = {"degraded": False, "failed_calls": 0, "non_retryable": 0, "reasons": []}
TARGET = "https://app.example.test/"


def _completed_phases():
    return [{"phase": name, "status": "completed"} for name in CLI_ASSESSMENT_PHASES]


def _outcome(rows):
    return decide_outcome(
        phase_results=rows,
        expected_phases=CLI_ASSESSMENT_PHASES,
        findings=[],
        llm=CLEAN_LLM,
    )


def test_expected_phase_denied_cannot_complete():
    rows = _completed_phases()
    rows[1] = {"phase": "scan", "status": "denied", "reason": "policy refused scan"}
    outcome = _outcome(rows)

    assert outcome.status is Outcome.DEGRADED
    assert outcome.status is not Outcome.COMPLETED
    assert outcome.exit_code == 2
    denied = next(item for item in outcome.limitations if item["kind"] == "phase_denied")
    assert denied["phases"] == ["scan"]
    assert "scan" in denied["detail"]
    assert "policy refused scan" in denied["detail"]


def test_unexpected_phase_denied_is_still_recorded():
    rows = _completed_phases() + [
        {"phase": "exploit", "status": "denied", "reason": "not approved"}
    ]
    outcome = _outcome(rows)

    assert outcome.status is Outcome.DEGRADED
    denied = next(item for item in outcome.limitations if item["kind"] == "phase_denied")
    assert denied["phases"] == ["exploit"]
    assert "not approved" in denied["detail"]


def test_whole_run_authorization_refusal_keeps_distinct_exit_code():
    outcome = decide_outcome(
        authorized=False,
        phase_results=[{"phase": "authorization", "status": "denied", "reason": "scope"}],
        expected_phases=CLI_ASSESSMENT_PHASES,
        findings=[],
        llm=CLEAN_LLM,
    )
    assert outcome.status is Outcome.FAILED
    assert outcome.exit_code == AUTHORIZATION_REFUSED_EXIT_CODE
    kinds = {item["kind"] for item in outcome.limitations}
    assert "authorization_denied" in kinds
    assert "phase_denied" not in kinds


def test_all_phases_completed_except_one_denied_is_not_completed():
    rows = _completed_phases()
    rows[2] = {"phase": "analyze", "status": "denied", "reason": "analysis blocked"}
    outcome = _outcome(rows)
    assert outcome.status is Outcome.DEGRADED
    assert outcome.exit_code == 2
    assert any(
        item["kind"] == "phase_denied" and item["phases"] == ["analyze"]
        for item in outcome.limitations
    )


def test_resume_denied_remaining_phase_is_recorded():
    from cli._local_mode import _run_phases

    class _Plan:
        def get_coverage_report(self):
            return {"coverage_pct": 1.0, "activated_count": 1, "total_phases": 1}

    class _Planner:
        def should_continue(self, **kwargs):
            return True

    class _Orch:
        _adaptive_planner = _Planner()
        _adaptive_plan = _Plan()

        def run(self, job):
            if job["type"] == "analyze":
                return {
                    "status": "denied",
                    "findings_count": 0,
                    "reason": "phase authorization refused",
                }
            return {"status": "completed", "findings_count": 0}

    code, results = _run_phases(
        _Orch(),
        TARGET,
        engagement_id="ENG-122",
        finding_repo=None,
        aggressiveness="moderate",
        output_format="json",
        phases=("analyze", "report"),
        phase_results=[
            {"phase": "recon", "status": "completed"},
            {"phase": "scan", "status": "completed"},
        ],
        expected_phases=("recon", "scan", "analyze", "report"),
    )

    by_name = {row["phase"]: row for row in results}
    assert by_name["analyze"]["status"] == "denied"
    assert by_name["analyze"]["reason"] == "phase authorization refused"

    outcome = decide_outcome(
        phase_results=results,
        expected_phases=("recon", "scan", "analyze", "report"),
        findings=[],
        llm=CLEAN_LLM,
    )
    assert outcome.status is Outcome.DEGRADED
    assert outcome.exit_code == 2
    denied = next(item for item in outcome.limitations if item["kind"] == "phase_denied")
    assert denied["phases"] == ["analyze"]
    assert "phase authorization refused" in denied["detail"]
