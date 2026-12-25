"""End-to-end verification -> report gate test.

Proves one complete chain with the real components:

    Save finding -> Verify finding -> Persist verification
    -> Retrieve verification -> Report gate recognises verified finding

Only the test-only loopback opt-in for the reproduction engine and the
webhook sink are adjusted here. The finding store, verification agent,
verification store, authority lookup and report gate all run unmodified.
"""

from __future__ import annotations

import uuid

import pytest

from database.repositories.verification_repository import VerificationRepository
from database.sqlite_backend import SQLiteFindingRepo
from orchestrator_pkg.orchestrator import Orchestrator
from orchestrator_pkg.persistence.finding_persistence_service import (
    FindingPersistenceService,
)
from reporting.verification_gate import evaluate_finding_verification
from spec.verification_authority import load_verification_for_finding
from tests.verification_support import serve, vulnerable_sqli_handler
from tool_core.base import ToolContext
from tools.verification_agent import VerificationAgent


@pytest.fixture(autouse=True)
def _isolated_local_store(tmp_path, monkeypatch):
    db = tmp_path / "assessments.db"
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_LOCAL_DB", str(db))
    monkeypatch.setenv("ARGUS_SPEC_DB", str(db))
    monkeypatch.setenv("ARGUS_RUN_DB", str(db))
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ARGUS_VERIFICATION_TEST_ENV", "1")
    monkeypatch.delenv("DATABASE_URL", raising=False)

    import post_finding_hooks

    monkeypatch.setattr(
        post_finding_hooks, "fire_finding_webhooks", lambda *a, **k: None
    )

    # Keep collected proof artifacts inside the test directory while still
    # using the real evidence collector.
    from tools.verification import evidence_collector

    real_init = evidence_collector.VerificationEvidenceCollector.__init__

    def _init(self, output_dir=None):
        real_init(self, output_dir or str(tmp_path / "verification-evidence"))

    monkeypatch.setattr(
        evidence_collector.VerificationEvidenceCollector, "__init__", _init
    )
    return db


def _enable_loopback_engine(monkeypatch):
    """Use the real ReproductionEngine with the test-only loopback opt-in."""
    from tools.verification import reproduction_engine
    from tools.verification.http_guard import VerificationTargetGuard

    real_engine = reproduction_engine.ReproductionEngine

    def _guard_factory(**kwargs):
        return VerificationTargetGuard(
            engagement_id=kwargs.get("engagement_id"),
            mode=kwargs.get("mode", "allowlist"),
            allowed_targets=["127.0.0.1"],
            blocked_targets=kwargs.get("blocked_targets"),
            allow_internal=True,
        )

    def _engine():
        return real_engine(allow_internal=True, guard_factory=_guard_factory)

    monkeypatch.setattr(reproduction_engine, "ReproductionEngine", _engine)


def test_save_verify_persist_retrieve_and_report_gate(
    _isolated_local_store, monkeypatch
):
    db_path = _isolated_local_store
    engagement_id = f"eng-e2e-{uuid.uuid4().hex[:12]}"

    finding_repo = SQLiteFindingRepo(str(db_path))
    verification_repo = VerificationRepository()
    try:
        service = FindingPersistenceService(
            engagement_id=engagement_id,
            finding_repo=finding_repo,
            classify_finding_type_fn=lambda _: {
                "owasp_category": "A03",
                "cwe_id": "CWE-89",
            },
        )

        _enable_loopback_engine(monkeypatch)
        with serve(vulnerable_sqli_handler()) as base:
            endpoint = f"{base}/search?q=1"

            # 1. Save finding.
            finding = {
                "type": "SQL_INJECTION",
                "severity": "HIGH",
                "endpoint": endpoint,
                "parameter": "q",
                "confidence": 0.4,
                "source_tool": "nuclei",
                "status": "PENDING",
                "evidence": {"payload": "' OR '1'='1"},
            }
            assert service.save([finding]) == 0
            saved_id = str(finding["id"])
            assert saved_id
            assert finding["_saved_id"] == saved_id

            # 2. Verify finding through the verification agent and the real
            # reproduction engine against a real local HTTP target.
            ctx = ToolContext(target=base, engagement_id=engagement_id)
            ctx._verification_input = [
                Orchestrator._verification_payload_finding(finding)
            ]
            ctx._verification_repo = verification_repo
            result = VerificationAgent().execute(ctx)

            confirmed = next(
                f for f in result.findings if f.get("record_kind") == "finding"
            )
            assert confirmed["id"] == saved_id
            assert confirmed["status"] == "CONFIRMED", confirmed.get(
                "verification_reason"
            )
            verification_result_id = confirmed["evidence"][
                "verification_result_id"
            ]
            assert verification_result_id

            # 3. Persist the verified finding. The verification agent already
            # wrote the verification_results row; the normal save path updates
            # the finding row and drops the verification summary record.
            assert service.save(result.findings) == 0

        # 4. Retrieve the finding and verification from the local store.
        rows, total = finding_repo.get_findings_by_engagement(engagement_id)
        assert total == 1
        stored = rows[0]
        assert stored["id"] == saved_id
        assert stored["status"] == "CONFIRMED"
        assert stored["verified"] is True

        retrieved = verification_repo.latest_for_finding(engagement_id, saved_id)
        assert retrieved is not None
        assert retrieved["id"] == verification_result_id
        assert retrieved["finding_id"] == saved_id
        assert retrieved["proof_status"] == "reproduced"
        assert retrieved["reproduced"] is True
        assert retrieved["supported"] is True
        assert retrieved["completed"] is True
        assert retrieved["contract_id"] == "sql-injection-differential-response"
        assert retrieved["evidence_refs"]
        assert retrieved["control_refs"] == ["control:same-request-benign-value"]
        assert verification_repo.load_by_id(verification_result_id)["id"] == (
            verification_result_id
        )
        authority_row = load_verification_for_finding(engagement_id, saved_id)
        assert authority_row is not None
        assert authority_row["id"] == verification_result_id

        # 5. The report gate accepts the finding with the default authoritative
        # verification lookup and default evidence checker.
        gated = evaluate_finding_verification(stored, engagement_id=engagement_id)
        assert gated["verification_gate"]["passed"] is True, gated[
            "verification_gate"
        ]["reasons"]
        assert gated["verification_state"] == "verified"
        assert gated["verification_gate"]["verification_result_id"] == (
            verification_result_id
        )
        assert gated["status"] == "CONFIRMED"
        assert gated["verified"] is True
    finally:
        local = getattr(verification_repo, "_local", None)
        if local is not None:
            local.close()
        finding_repo.close()
