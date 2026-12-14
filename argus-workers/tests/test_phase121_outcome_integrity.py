"""Phase 12.1 regression tests: coverage, persistence and exit-code integrity.

Covers the review findings on Phase 12:

- a coverage-gate stop or a missing phase cannot produce a clean COMPLETED;
- every expected phase is represented in the outcome;
- failed outcome/status/coverage writes are visible and change the exit code;
- a refused resume is finalised like any other run, with a distinct exit code.
"""

from __future__ import annotations

import pytest

from assessment_outcome import (
    AUTHORIZATION_REFUSED_EXIT_CODE,
    CLI_ASSESSMENT_PHASES,
    PERSISTENCE_FAILED_EXIT_CODE,
    Outcome,
    decide_outcome,
)


@pytest.fixture(autouse=True)
def _clean_scope(monkeypatch):
    """Allow the synthetic test host; no real target is contacted."""
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("ARGUS_ALLOW_UNSCOPED", raising=False)
    monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "app.example.test")
    monkeypatch.setenv("ARGUS_ALLOW_INTERNAL_TARGETS", "1")
    monkeypatch.setenv("ARGUS_LLM_ENABLED", "0")


CLEAN_LLM = {"degraded": False, "failed_calls": 0, "non_retryable": 0, "reasons": []}
TARGET = "https://app.example.test/"


class _Repo:
    """Engagement repository double with controllable write failures."""

    def __init__(
        self,
        *,
        fail_metadata: bool = False,
        fail_status: bool = False,
        fail_read: bool = False,
    ):
        self.fail_metadata = fail_metadata
        self.fail_status = fail_status
        self.fail_read = fail_read
        self.metadata: dict = {}
        self.status: str | None = None

    def find_by_id(self, engagement_id: str):
        if self.fail_read:
            raise RuntimeError("database is closed")
        return {"id": engagement_id, "metadata": self.metadata}

    def update_by_id(self, engagement_id: str, data: dict):
        if "metadata" in data and self.fail_metadata:
            raise RuntimeError("metadata write failed")
        if "status" in data and self.fail_status:
            raise RuntimeError("status write failed")
        if "metadata" in data:
            self.metadata = data["metadata"]
        if "status" in data:
            self.status = data["status"]


# ── Expected-phase contract ───────────────────────────────────────────

def test_all_required_phases_complete_without_gaps():
    outcome = decide_outcome(
        phase_results=[{"phase": name, "status": "completed"} for name in CLI_ASSESSMENT_PHASES],
        expected_phases=CLI_ASSESSMENT_PHASES,
        findings=[],
        llm=CLEAN_LLM,
    )
    assert outcome.status is Outcome.COMPLETED
    assert outcome.exit_code == 0


def test_missing_report_phase_prevents_clean_completion():
    outcome = decide_outcome(
        phase_results=[
            {"phase": "recon", "status": "completed"},
            {"phase": "scan", "status": "completed"},
            {"phase": "analyze", "status": "completed"},
        ],
        expected_phases=CLI_ASSESSMENT_PHASES,
        findings=[],
        llm=CLEAN_LLM,
    )
    assert outcome.status is Outcome.COMPLETED_WITH_GAPS
    assert any(item["kind"] == "coverage_gap" for item in outcome.limitations)


def test_missing_scan_phase_prevents_clean_completion():
    outcome = decide_outcome(
        phase_results=[
            {"phase": "recon", "status": "completed"},
            {"phase": "analyze", "status": "completed"},
            {"phase": "report", "status": "completed"},
        ],
        expected_phases=CLI_ASSESSMENT_PHASES,
        findings=[],
        llm=CLEAN_LLM,
    )
    assert outcome.status is Outcome.COMPLETED_WITH_GAPS
    gap = next(item for item in outcome.limitations if item["kind"] == "coverage_gap")
    assert gap["phases"] == ["scan"]


def test_skipped_phase_is_a_gap_not_a_success():
    outcome = decide_outcome(
        phase_results=[
            {"phase": "recon", "status": "completed"},
            {"phase": "scan", "status": "skipped", "reason": "coverage gate"},
            {"phase": "analyze", "status": "skipped", "reason": "coverage gate"},
            {"phase": "report", "status": "completed"},
        ],
        expected_phases=CLI_ASSESSMENT_PHASES,
        findings=[],
        llm=CLEAN_LLM,
    )
    assert outcome.status is Outcome.COMPLETED_WITH_GAPS
    partial = next(item for item in outcome.limitations if item["kind"] == "phase_partial")
    assert "scan" in partial["phases"]


def test_unknown_phase_status_cannot_complete():
    outcome = decide_outcome(
        phase_results=[
            {"phase": "recon", "status": "completed"},
            {"phase": "scan", "status": "unknown"},
            {"phase": "analyze", "status": "completed"},
            {"phase": "report", "status": "completed"},
        ],
        expected_phases=CLI_ASSESSMENT_PHASES,
        findings=[],
        llm=CLEAN_LLM,
    )
    assert outcome.status is Outcome.COMPLETED_WITH_GAPS
    assert any(item["kind"] == "unknown_phase_status" for item in outcome.limitations)


# ── Coverage-gate stop ────────────────────────────────────────────────

class _Plan:
    def get_coverage_report(self):
        return {"coverage_pct": 1.0, "activated_count": 1, "total_phases": 1}


class _Planner:
    def should_continue(self, *, plan, phase_results, total_expected):
        # A zero-finding recon deliberately stops technical testing.
        return not any(row["phase"] == "recon" for row in phase_results)


class _Orch:
    _adaptive_planner = _Planner()
    _adaptive_plan = _Plan()

    def __init__(self):
        self.jobs: list[str] = []

    def run(self, job):
        self.jobs.append(job["type"])
        return {"status": "completed", "findings_count": 0}


def test_coverage_gate_stop_records_skips_and_still_runs_report():
    from cli._local_mode import _run_phases

    orch = _Orch()
    code, results = _run_phases(
        orch,
        TARGET,
        engagement_id="ENG-121",
        finding_repo=None,
        aggressiveness="moderate",
        output_format="json",
        phases=("recon", "scan", "analyze", "report"),
        expected_phases=CLI_ASSESSMENT_PHASES,
    )

    assert code == 0
    assert orch.jobs == ["recon", "report"]
    by_name = {row["phase"]: row for row in results}
    assert by_name["recon"]["status"] == "completed"
    assert by_name["scan"]["status"] == "skipped"
    assert by_name["analyze"]["status"] == "skipped"
    assert "coverage gate" in by_name["scan"]["reason"]
    assert by_name["report"]["status"] == "completed"

    outcome = decide_outcome(
        phase_results=results,
        expected_phases=CLI_ASSESSMENT_PHASES,
        findings=[],
        llm=CLEAN_LLM,
    )
    assert outcome.status is Outcome.COMPLETED_WITH_GAPS


def test_resumed_run_accounts_for_phases_completed_before_interruption():
    from cli._local_mode import _run_phases

    orch = _Orch()
    orch._adaptive_planner = None  # no gate: run exactly what is scheduled
    code, results = _run_phases(
        orch,
        TARGET,
        engagement_id="ENG-121",
        finding_repo=None,
        aggressiveness="moderate",
        output_format="json",
        phases=("analyze",),
        phase_results=[
            {"phase": "recon", "status": "completed"},
            {"phase": "scan", "status": "completed"},
        ],
        expected_phases=("recon", "scan", "analyze", "report"),
    )

    assert code == 0
    by_name = {row["phase"]: row for row in results}
    # The phase the resumed schedule does not contain is still accounted for.
    assert by_name["report"]["status"] == "skipped"
    assert "not present in this run's phase schedule" in by_name["report"]["reason"]

    outcome = decide_outcome(
        phase_results=results,
        expected_phases=("recon", "scan", "analyze", "report"),
        findings=[],
        llm=CLEAN_LLM,
    )
    assert outcome.status is Outcome.COMPLETED_WITH_GAPS


# ── Persistence visibility ────────────────────────────────────────────

def test_outcome_metadata_write_succeeds():
    from cli._local_mode import _record_outcome

    repo = _Repo()
    outcome = decide_outcome(findings=[], llm=CLEAN_LLM, expected_phases=())
    assert _record_outcome(repo, "ENG-121", outcome) is True
    assert repo.metadata["outcome"]["status"] == "COMPLETED"


def test_outcome_metadata_write_failure_is_reported():
    from cli._local_mode import _record_outcome

    repo = _Repo(fail_metadata=True)
    outcome = decide_outcome(findings=[], llm=CLEAN_LLM, expected_phases=())
    assert _record_outcome(repo, "ENG-121", outcome) is False


def test_final_status_write_failure_changes_the_process_outcome():
    from cli._local_mode import _finalize_outcome

    repo = _Repo(fail_status=True)
    outcome = decide_outcome(findings=[], llm=CLEAN_LLM, expected_phases=())
    final = _finalize_outcome(repo, "ENG-121", outcome)
    assert final.status is Outcome.FAILED
    assert final.exit_code == PERSISTENCE_FAILED_EXIT_CODE
    kinds = {item["kind"] for item in final.limitations}
    assert "persistence_failed" in kinds
    assert "original_outcome" in kinds


def test_coverage_report_write_failure_is_visible():
    from cli._local_mode import _finalize_outcome, _store_coverage_report

    repo = _Repo(fail_metadata=True)
    assert _store_coverage_report(_Orch(), repo, "ENG-121") is False

    outcome = decide_outcome(findings=[], llm=CLEAN_LLM, expected_phases=())
    final = _finalize_outcome(repo, "ENG-121", outcome, coverage_ok=False)
    assert final.status is Outcome.FAILED
    assert final.exit_code == PERSISTENCE_FAILED_EXIT_CODE


def test_coverage_report_absent_is_not_a_failure():
    from cli._local_mode import _store_coverage_report

    class _NoPlan:
        pass

    assert _store_coverage_report(_NoPlan(), _Repo(), "ENG-121") is True


def test_closed_store_cannot_produce_successful_finalisation():
    from cli._local_mode import _finalize_outcome

    repo = _Repo(fail_read=True, fail_metadata=True, fail_status=True)
    outcome = decide_outcome(findings=[], llm=CLEAN_LLM, expected_phases=())
    final = _finalize_outcome(repo, "ENG-121", outcome)
    assert final.status is Outcome.FAILED
    assert final.exit_code == PERSISTENCE_FAILED_EXIT_CODE


# ── Authorization refusal and exit-code contract ──────────────────────

def test_resume_authorization_refusal_is_recorded_and_exits_three():
    from cli._local_mode import _finalize_outcome

    repo = _Repo()
    outcome = decide_outcome(
        authorized=False,
        phase_results=[{"phase": "authorization", "status": "denied"}],
        expected_phases=CLI_ASSESSMENT_PHASES,
        findings=[],
        llm=CLEAN_LLM,
    )
    final = _finalize_outcome(repo, "ENG-121", outcome)
    assert final.status is Outcome.FAILED
    assert final.exit_code == AUTHORIZATION_REFUSED_EXIT_CODE
    assert repo.status == "failed"
    assert repo.metadata["outcome"]["status"] == "FAILED"
    assert any(item["kind"] == "authorization_denied" for item in final.limitations)


def test_phase_failure_during_resume_is_recorded():
    from cli._local_mode import _finalize_outcome

    repo = _Repo()
    outcome = decide_outcome(
        execution_failed=True,
        phase_results=[{"phase": "scan", "status": "failed"}],
        expected_phases=("recon", "scan", "report"),
        findings=[],
        llm=CLEAN_LLM,
    )
    final = _finalize_outcome(repo, "ENG-121", outcome)
    assert final.status is Outcome.FAILED
    assert final.exit_code == 1
    assert repo.status == "failed"
    assert repo.metadata["outcome"]["status"] == "FAILED"


def test_execution_failure_exits_one():
    outcome = decide_outcome(
        execution_failed=True,
        phase_results=[{"phase": "recon", "status": "failed"}],
        expected_phases=CLI_ASSESSMENT_PHASES,
        findings=[],
        llm=CLEAN_LLM,
    )
    assert outcome.status is Outcome.FAILED
    assert outcome.exit_code == 1


@pytest.mark.parametrize(
    ("outcome", "exit_code"),
    [
        (decide_outcome(phase_results=[], expected_phases=(), llm=CLEAN_LLM), 0),
        (
            decide_outcome(
                phase_results=[{"phase": "scan", "status": "partial"}],
                expected_phases=CLI_ASSESSMENT_PHASES,
                llm=CLEAN_LLM,
            ),
            0,
        ),
        (
            decide_outcome(
                phase_results=[{"phase": "scan", "status": "failed"}],
                expected_phases=CLI_ASSESSMENT_PHASES,
                llm=CLEAN_LLM,
            ),
            2,
        ),
        (decide_outcome(interrupted=True, llm=CLEAN_LLM), 130),
        (decide_outcome(authorized=False, llm=CLEAN_LLM), AUTHORIZATION_REFUSED_EXIT_CODE),
        (decide_outcome(persistence_ok=False, llm=CLEAN_LLM), PERSISTENCE_FAILED_EXIT_CODE),
    ],
)
def test_exit_code_contract_table(outcome, exit_code):
    assert outcome.exit_code == exit_code
