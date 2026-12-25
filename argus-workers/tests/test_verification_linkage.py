"""Regression tests for the verification -> report finding-id linkage.

The persistence layer records the persisted row id on both ``_saved_id`` and
``id`` so a verification record written after a normal scan save carries a
non-empty ``finding_id`` that the report gate can resolve.
"""

from __future__ import annotations

import json
import sqlite3
from unittest.mock import MagicMock

import pytest

from database.sqlite_backend import SQLiteFindingRepo
from orchestrator_pkg.orchestrator import Orchestrator
from orchestrator_pkg.persistence.finding_persistence_service import (
    FindingPersistenceService,
)

ENDPOINT = "https://app.example.test/search"


def _finding(**overrides):
    finding = {
        "type": "XSS",
        "severity": "HIGH",
        "endpoint": ENDPOINT,
        "confidence": 0.6,
        "source_tool": "nuclei",
        "status": "PENDING",
        "evidence": {"payload": "<script>alert(1)</script>"},
    }
    finding.update(overrides)
    return finding


def _service(repo, engagement_id="eng-link"):
    return FindingPersistenceService(
        engagement_id=engagement_id,
        finding_repo=repo,
        classify_finding_type_fn=lambda _: {
            "owasp_category": "A03",
            "cwe_id": "CWE-79",
        },
    )


@pytest.fixture(autouse=True)
def _no_webhooks(monkeypatch):
    import post_finding_hooks

    monkeypatch.setattr(
        post_finding_hooks, "fire_finding_webhooks", lambda *a, **k: None
    )


def test_sqlite_batch_save_sets_id_equal_to_saved_row_id(tmp_path):
    db = tmp_path / "assessments.db"
    repo = SQLiteFindingRepo(str(db))
    finding = _finding()
    try:
        assert _service(repo).save([finding]) == 0
    finally:
        repo.close()

    assert finding["id"] == finding["_saved_id"]
    assert finding["id"]
    conn = sqlite3.connect(str(db))
    try:
        row = conn.execute(
            "SELECT id FROM findings WHERE engagement_id = ? AND type = ? AND endpoint = ?",
            ("eng-link", "XSS", ENDPOINT),
        ).fetchone()
    finally:
        conn.close()
    assert row is not None
    assert str(row[0]) == finding["id"]


def test_sqlite_conflict_links_the_existing_row_id(tmp_path):
    db = tmp_path / "assessments.db"
    repo = SQLiteFindingRepo(str(db))
    first = _finding()
    second = _finding(evidence={"payload": "second payload"})
    try:
        assert _service(repo).save([first]) == 0
        assert _service(repo).save([second]) == 0
    finally:
        repo.close()

    assert first["id"]
    assert second["id"] == first["id"]
    assert second["_saved_id"] == first["id"]
    conn = sqlite3.connect(str(db))
    try:
        count = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE engagement_id = ?",
            ("eng-link",),
        ).fetchone()[0]
    finally:
        conn.close()
    assert count == 1


def test_batch_save_links_saved_id_into_id_for_postgres_shape():
    class Repo:
        def batch_create_or_update_findings(self, engagement_id, findings):
            findings[0]["_saved_id"] = "pg-row-1"
            return 1, 0

    finding = _finding()
    service = _service(Repo())
    emitter = MagicMock()
    assert service._batch_save_non_secret([finding], emitter) == 0
    assert finding["_saved_id"] == "pg-row-1"
    assert finding["id"] == "pg-row-1"
    emitter.emit_finding.assert_called_once_with(finding)


def test_verification_payload_uses_saved_id_when_id_is_absent():
    finding = _finding(_saved_id="saved-row-7")
    payload = Orchestrator._verification_payload_finding(finding)
    assert payload["id"] == "saved-row-7"


def test_run_verification_passes_persisted_id_to_verification_agent(monkeypatch):
    import tools.finding_verifier as fv

    async def fake_verify(finding, engagement_id=""):
        return {"id": finding.get("id"), "verification": {"verified": False}}

    monkeypatch.setattr(fv, "verify_finding", fake_verify)
    monkeypatch.setitem(fv.VERIFIERS, "xss", lambda *a, **k: None)

    captured = {}
    orch = Orchestrator.__new__(Orchestrator)
    orch.engagement_id = "eng-link"
    orch.finding_repo = MagicMock()
    orch.bug_bounty_mode = False
    orch._timeout_reference = 0
    orch._save_findings = lambda findings: 0

    def fake_mcp(tool, arguments=None, cache_mode=None):
        captured["payload"] = json.loads(arguments["extra"])
        return {
            "success": True,
            "data": {
                "findings": [
                    {
                        "id": "saved-row-9",
                        "type": "XSS",
                        "severity": "HIGH",
                        "endpoint": ENDPOINT,
                        "confidence": 0.9,
                        "source_tool": "nuclei",
                        "status": "CONFIRMED",
                        "verification_status": "CONFIRMED",
                    }
                ]
            },
        }

    orch.mcp_run = fake_mcp
    finding = _finding()
    finding.pop("id", None)
    finding["_saved_id"] = "saved-row-9"
    orch.run_verification(
        {
            "findings": [finding],
            "threshold": 3,
            "target": "https://app.example.test",
        }
    )
    assert captured["payload"]["findings"][0]["id"] == "saved-row-9"


def test_verification_agent_records_saved_id_when_id_is_absent():
    from types import SimpleNamespace

    from tools.verification_agent import VerificationAgent

    recorded = {}

    class Repo:
        def record(self, **kwargs):
            recorded.update(kwargs)
            return "vr-9"

    ctx = SimpleNamespace(
        engagement_id="eng-link",
        target="https://app.example.test",
        _verification_repo=Repo(),
        authorized_scope=None,
        _scope_mode="engagement",
    )
    finding = _finding(_saved_id="saved-row-11")
    contract = SimpleNamespace(
        contract_id="sql-injection-differential-response",
        version="1.0.0",
        verifier_id="finding_verifier.sqli_differential",
        verifier_version="1.0.0",
    )
    result_id = VerificationAgent()._persist_result(
        ctx=ctx,
        finding=finding,
        contract=contract,
        reproduction={
            "reproduced": True,
            "supported": True,
            "completed": True,
        },
        proof_status="reproduced",
        evidence={"artifacts": []},
        evidence_refs=[],
    )
    assert result_id == "vr-9"
    assert recorded["finding_id"] == "saved-row-11"


def test_local_verification_repository_close_is_idempotent(monkeypatch, tmp_path):
    from database.repositories.verification_repository import VerificationRepository

    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_LOCAL_DB", str(tmp_path / "assessments.db"))
    repo = VerificationRepository()
    assert repo._local is not None
    repo.close()
    repo.close()
    assert repo._local is None


def test_strategy_verification_links_every_finding_and_closes_repo(
    tmp_path, monkeypatch
):
    from types import SimpleNamespace

    import database.repositories.verification_repository as verification_module
    from security_verification.common import Verdict
    from security_verification.coverage_checks import CheckOutcome
    from security_verification.investigation_executor import (
        _persist_strategy_verification,
    )
    from security_verification.investigation_registry import get_strategy
    from tools.verification.contracts import contract_by_id

    strategy = get_strategy("VB-BOLA-001")
    assert strategy is not None
    contract = contract_by_id(strategy.verification_contract)
    assert contract is not None
    target = "http://127.0.0.1:5011"
    evidence_file = tmp_path / "evidence.json"
    evidence_file.write_text("{}", encoding="utf-8")

    findings = [
        {
            "record_kind": "finding",
            "id": "row-1",
            "finding_id": "row-1",
            "type": "BOLA",
            "severity": "HIGH",
            "endpoint": f"{target}/api/accounts/1",
            "confidence": 0.8,
            "evidence": {},
        },
        {
            "record_kind": "finding",
            "id": "row-2",
            "finding_id": "row-2",
            "type": "BOLA",
            "severity": "HIGH",
            "endpoint": f"{target}/api/accounts/2",
            "confidence": 0.8,
            "evidence": {},
        },
    ]
    outcome = CheckOutcome(
        verdict=Verdict(
            reproduced=True,
            completed=True,
            supported=True,
            findings=findings,
        ),
        negative_control={"status": "passed"},
        tool_ids=[contract.verifier_id],
    )

    recorded: list[dict] = []
    created_repos: list = []

    class FakeVerificationRepo:
        def __init__(self):
            self.closed = False

        def record(self, **kwargs):
            recorded.append(kwargs)
            return f"vr-{kwargs['finding_id']}"

        def close(self):
            self.closed = True

    def fake_factory():
        repo = FakeVerificationRepo()
        created_repos.append(repo)
        return repo

    class FakeFindingRepo:
        def __init__(self):
            self.rows: list[dict] = []

        def batch_create_or_update_findings(self, engagement_id, rows):
            self.rows = rows
            for index, row in enumerate(rows, start=1):
                row["id"] = f"row-{index}"
                row["_saved_id"] = f"row-{index}"
            return len(rows), 0

    monkeypatch.setattr(verification_module, "VerificationRepository", fake_factory)
    finding_repo = FakeFindingRepo()
    ctx = SimpleNamespace(
        engagement_id="eng-multi",
        target=target,
        finding_repo=finding_repo,
    )
    record = {
        "finding_refs": ["row-1", "row-2"],
        "coverage_status": "verified",
        "verifier_result": "reproduced",
        "requests_made": 2,
        "endpoint": target,
        "controls": ["second-identity", "resource-owner"],
        "evidence_hashes": [{"path": str(evidence_file), "sha256": "abc"}],
        "negative_control_status": "passed",
        "scope_decision": "allowed",
        "reason": "verified",
    }
    _persist_strategy_verification(
        ctx,
        strategy,
        outcome,
        record,
        attachment={"evidence_file": ""},
        source_tool=f"coverage:{strategy.strategy_id}"[:80],
        evidence_file=evidence_file,
    )

    assert [item["finding_id"] for item in recorded] == ["row-1", "row-2"]
    assert all(item["contract"] is contract for item in recorded)
    assert created_repos[0].closed is True
    assert record["verification_result_id"] == "vr-row-1"
    assert record["verification_result_ids"] == {
        "row-1": "vr-row-1",
        "row-2": "vr-row-2",
    }
    assert record["verification_status"] == "verified"
    assert findings[0]["verification_result_id"] == "vr-row-1"
    assert findings[1]["verification_result_id"] == "vr-row-2"
    assert findings[0]["status"] == "CONFIRMED"
    assert findings[1]["status"] == "CONFIRMED"
    assert findings[0]["evidence"]["proof_status"] == "reproduced"
    assert len(finding_repo.rows) == 2
    assert (
        finding_repo.rows[0]["evidence"]["verification_result_id"]
        == "vr-row-1"
    )
    assert (
        finding_repo.rows[1]["evidence"]["verification_result_id"]
        == "vr-row-2"
    )


def test_coverage_finding_fallback_stays_unverified():
    from orchestrator_pkg.planning.coverage_planning import _finding_from_record
    from security_verification.investigation_registry import get_strategy

    strategy = get_strategy("VB-BOLA-001")
    assert strategy is not None
    finding = _finding_from_record(
        "eng-fallback",
        strategy,
        {
            "evidence_sha256": "abc",
            "negative_control_status": "passed",
            "record": {
                "endpoint": "https://app.example.test/api/accounts/1",
                "source_refs": [],
                "request_response_refs": {"evidence_refs": ["ev-1"]},
                "verification_result_id": "vr-9",
            },
        },
        "row-9",
        "/tmp/evidence.json",
    )
    assert finding["status"] == "PENDING"
    assert finding["status_authoritative"] is False
    assert finding["verification_status"] == ""
    assert finding["verification_result"] == ""
    assert finding["proof_status"] == "suspected"
    assert finding["real_http"] is False
    assert finding["verification_result_id"] == ""
    assert finding["verification_contract_id"] == ""
    assert finding["verification_contract_version"] == ""
    assert finding["verifier_version"] == ""
