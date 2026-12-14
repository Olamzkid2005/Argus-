"""Phase 12 regression tests: truthful outcomes, candidate semantics, scope gate.

Covers DEF-001 (LLM failure must degrade the run), DEF-003 (candidate vs
verified findings), DEF-005 (one authorization decision for scope and assess)
and the resume revalidation of the saved scope reference.
"""

from __future__ import annotations

import json

import pytest

from assessment_outcome import (
    Outcome,
    classify_findings,
    decide_outcome,
    llm_degradation,
    record_llm_failure,
    reset_llm_degradation,
)


@pytest.fixture(autouse=True)
def _clean_llm_recorder():
    reset_llm_degradation()
    yield
    reset_llm_degradation()


@pytest.fixture
def scope_env(monkeypatch):
    """A clean local-mode scope environment: deny-all unless a test sets a scope."""
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("ARGUS_ALLOW_UNSCOPED", raising=False)
    monkeypatch.delenv("ARGUS_ALLOWED_TARGETS", raising=False)
    monkeypatch.delenv("ARGUS_SCOPE_MODE", raising=False)
    monkeypatch.delenv("ARGUS_ALLOW_INTERNAL_TARGETS", raising=False)


def _finding(status: str = "PENDING", ftype: str = "sqli", **extra) -> dict:
    return {
        "id": extra.pop("id", "f-1"),
        "type": ftype,
        "status": status,
        "evidence": extra.pop("evidence", {}),
        **extra,
    }


# ── DEF-001: LLM degradation must be visible in the outcome ───────────

def test_non_retryable_llm_failure_degrades_the_run():
    record_llm_failure("LLM call failed (non-retryable): HTTP 403", non_retryable=True)
    snapshot = llm_degradation()
    assert snapshot["degraded"] is True
    assert snapshot["non_retryable"] == 1

    outcome = decide_outcome(
        phase_results=[{"phase": "scan", "status": "completed"}],
        findings=[],
        llm=snapshot,
    )
    assert outcome.status is Outcome.DEGRADED
    assert outcome.exit_code == 2
    assert any(item["kind"] == "llm_unavailable" for item in outcome.limitations)


def test_llm_service_fallback_records_degradation():
    from llm_service import LLMService

    class _DeadClient:
        model = "dead-model"

        def is_available(self) -> bool:
            return True

        def chat_sync(self, **kwargs):
            raise RuntimeError("LLM call failed (non-retryable): HTTP 403")

    service = LLMService(llm_client=_DeadClient())
    result = service.chat_json("system", "user")
    assert result["_fallback"] is True
    snapshot = llm_degradation()
    assert snapshot["degraded"] is True
    assert snapshot["failed_calls"] >= 1


def test_clean_verified_run_is_completed():
    outcome = decide_outcome(
        phase_results=[
            {"phase": "recon", "status": "completed"},
            {"phase": "scan", "status": "completed"},
        ],
        findings=[_finding("CONFIRMED", evidence={"verification_status": "CONFIRMED"})],
        llm={"degraded": False, "failed_calls": 0, "non_retryable": 0, "reasons": []},
    )
    assert outcome.status is Outcome.COMPLETED
    assert outcome.exit_code == 0


# ── DEF-003: candidate observations are not verified findings ─────────

def test_pending_findings_are_candidates_and_yield_gaps():
    findings = [
        _finding("CONFIRMED", id="v1", evidence={"verification_status": "CONFIRMED"}),
        _finding("PENDING", id="c1"),
        _finding("PENDING", id="c2", ftype="discovered_endpoint"),
    ]
    classification = classify_findings(findings)
    assert [f["id"] for f in classification["verified"]] == ["v1"]
    assert [f["id"] for f in classification["candidates"]] == ["c1", "c2"]
    assert classification["unsupported_types"] == {"discovered_endpoint": 1}

    outcome = decide_outcome(
        phase_results=[{"phase": "scan", "status": "completed"}],
        findings=findings,
        llm={"degraded": False},
    )
    assert outcome.status is Outcome.COMPLETED_WITH_GAPS
    kinds = {item["kind"] for item in outcome.limitations}
    assert "unverified_candidates" in kinds
    assert "unsupported_finding_type" in kinds


def test_rejected_finding_is_not_a_candidate():
    classification = classify_findings([_finding("REJECTED", id="r1")])
    assert [f["id"] for f in classification["rejected"]] == ["r1"]
    assert classification["candidates"] == []


def test_output_results_separates_verified_and_candidates(tmp_path):
    from cli._local_mode import _output_results

    findings = [
        {
            "id": "v1",
            "type": "sqli",
            "status": "CONFIRMED",
            "evidence": {"verification_status": "CONFIRMED"},
        },
        {"id": "c1", "type": "discovered_endpoint", "status": "PENDING", "evidence": {}},
    ]

    class _Repo:
        def get_findings_by_engagement(self, engagement_id, limit=1000):
            return findings, len(findings)

        def get_summary_by_engagement(self, engagement_id):
            return {"total": len(findings)}

    output_path = tmp_path / "result.json"
    _output_results("ENG-local", "http://127.0.0.1:8080", _Repo(), str(output_path))
    data = json.loads(output_path.read_text())
    assert data["status"] == "COMPLETED_WITH_GAPS"
    assert [f["id"] for f in data["verified_findings"]] == ["v1"]
    assert [f["id"] for f in data["candidates"]] == ["c1"]
    assert all("verification_state" in f for f in data["findings"])
    assert data["coverage"]["unsupported_finding_types"] == {"discovered_endpoint": 1}


# ── DEF-005: one authorization decision for scope and assessment ──────

class _FakeEngRepo:
    def __init__(self, metadata: dict | None = None):
        self.metadata = metadata or {}

    def find_by_id(self, engagement_id: str):
        return {"id": engagement_id, "metadata": self.metadata}

    def update_by_id(self, engagement_id: str, data: dict):
        if "metadata" in data:
            self.metadata = data["metadata"]


def test_deny_all_scope_refuses_execution(scope_env):
    from cli._local_mode import _authorization_gate

    assert _authorization_gate("http://127.0.0.1:8080", "ENG-local", None) == 2


def test_out_of_scope_target_is_rejected(scope_env, monkeypatch):
    from cli._local_mode import _authorization_gate

    monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "app.example.test")
    monkeypatch.setenv("ARGUS_ALLOW_INTERNAL_TARGETS", "1")
    assert _authorization_gate("https://app.example.test/login", "ENG-local", None) is None
    assert _authorization_gate("https://other.example.test/", "ENG-local", None) == 2


def test_resume_rejects_a_changed_or_corrupt_scope_reference(scope_env, monkeypatch):
    from cli._local_mode import _authorization_gate

    monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "app.example.test")
    monkeypatch.setenv("ARGUS_ALLOW_INTERNAL_TARGETS", "1")
    repo = _FakeEngRepo()

    assert _authorization_gate("https://app.example.test/", "ENG-local", repo) is None
    saved = repo.metadata["authorization_reference"]
    assert saved["fingerprint"].startswith("sha256:")

    # Same authority → resume allowed
    assert (
        _authorization_gate(
            "https://app.example.test/", "ENG-local", repo, verify_reference=True
        )
        is None
    )

    # A widened allowlist changes the fingerprint → resume refused
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "app.example.test,other.example.test")
    assert (
        _authorization_gate(
            "https://app.example.test/", "ENG-local", repo, verify_reference=True
        )
        == 2
    )

    # A corrupt saved reference is refused
    repo.metadata["authorization_reference"] = {
        "schema_version": 1,
        "fingerprint": "sha256:deadbeef",
        "source": "environment_allowlist",
    }
    assert (
        _authorization_gate(
            "https://app.example.test/", "ENG-local", repo, verify_reference=True
        )
        == 2
    )


def test_run_phases_refuses_without_calling_the_orchestrator(scope_env):
    from cli._local_mode import _run_phases

    class _Orch:
        def run(self, job):  # pragma: no cover - must never run
            raise AssertionError("orchestrator ran despite a denied authorization")

    code, results = _run_phases(
        _Orch(),
        "http://127.0.0.1:8080",
        engagement_id="ENG-local",
        finding_repo=None,
        aggressiveness="moderate",
        output_format="json",
        phases=("recon",),
    )
    assert code == 2
    assert results[-1]["phase"] == "authorization"
    assert results[-1]["status"] == "denied"
