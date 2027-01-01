"""R3 — Gate A canary against a known-positive local fixture, plus a negative control.

Positive canary
    A loopback HTTP fixture exposes one planted, independently verifiable
    finding: ``GET /search?q=1`` with an injection payload returns an SQL error,
    the benign value returns a normal page. The finding is SQL injection (CWE-89)
    and its reproduction is one sentence: *the SQL error marker appears only for
    the injection payload, never for the benign control value.*

    The test runs the real verification pipeline (FindingPersistenceService ->
    VerificationAgent -> VerificationRepository -> finding persistence), asserts
    the finding is CONFIRMED with a persisted ``verification_results`` row, and
    writes the captured artifact under ``docs/audits/evidence/r3-canary/``.

Negative control
    The same pipeline is pointed at a fixture that returns the same body for
    every payload (a finding-like signal without a valid differential proof).
    The pipeline must refuse to promote it to CONFIRMED. A direct promoter call
    without a verification contract is also refused.

Replay recipe:
    cd argus-workers
    .venv/bin/python -m pytest tests/test_r3_canary.py -q
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from pathlib import Path

import pytest

from database.repositories.verification_repository import VerificationRepository
from database.sqlite_backend import SQLiteFindingRepo
from orchestrator_pkg.orchestrator import Orchestrator
from orchestrator_pkg.persistence.finding_persistence_service import (
    FindingPersistenceService,
)
from tests.verification_support import safe_handler, serve, vulnerable_sqli_handler
from tool_core.base import ToolContext
from tools.verification_agent import VerificationAgent

ARTIFACT_DIR = Path(__file__).resolve().parents[2] / "docs" / "audits" / "evidence" / "r3-canary"


@pytest.fixture(autouse=True)
def _canary_env(tmp_path, monkeypatch):
    data_dir = tmp_path / "argus-data"
    data_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("ARGUS_DATA_DIR", str(data_dir))
    for key in (
        "ARGUS_SPEC_DB",
        "ARGUS_CONTINUITY_DB",
        "ARGUS_LOCAL_DB",
        "ARGUS_RUN_DB",
        "ARGUS_COORD_DB",
        "ARGUS_SKILL_LIBRARY",
        "DATABASE_URL",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_VERIFICATION_TEST_ENV", "1")

    import post_finding_hooks

    monkeypatch.setattr(post_finding_hooks, "fire_finding_webhooks", lambda *a, **k: None)

    from tools.verification import evidence_collector

    real_init = evidence_collector.VerificationEvidenceCollector.__init__

    def _init(self, output_dir=None):
        real_init(self, output_dir or str(tmp_path / "verification-evidence"))

    monkeypatch.setattr(
        evidence_collector.VerificationEvidenceCollector, "__init__", _init
    )
    return tmp_path, data_dir


def _enable_loopback_engine(monkeypatch):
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


def _run_pipeline(assessments_db: Path, base_url: str, monkeypatch):
    engagement_id = f"eng-canary-{uuid.uuid4().hex[:12]}"
    finding_repo = SQLiteFindingRepo(str(assessments_db))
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
        finding = {
            "type": "SQL_INJECTION",
            "severity": "HIGH",
            "endpoint": f"{base_url}/search?q=1",
            "parameter": "q",
            "confidence": 0.4,
            "source_tool": "nuclei",
            "status": "PENDING",
            "evidence": {"payload": "' OR '1'='1"},
        }
        service.save([finding])
        saved_id = str(finding["id"])
        ctx = ToolContext(target=base_url, engagement_id=engagement_id)
        ctx._verification_input = [Orchestrator._verification_payload_finding(finding)]
        ctx._verification_repo = verification_repo
        result = VerificationAgent().execute(ctx)
        confirmed = next(
            item for item in result.findings if item.get("record_kind") == "finding"
        )
        service.save(result.findings)
        rows = verification_repo.load_for_finding(engagement_id, saved_id)
        return engagement_id, saved_id, confirmed, rows
    finally:
        verification_repo.close()
        finding_repo.close()


def _raw_rows(assessments_db: Path) -> list[dict]:
    if not assessments_db.is_file():
        return []
    with sqlite3.connect(str(assessments_db)) as conn:
        conn.row_factory = sqlite3.Row
        try:
            return [dict(row) for row in conn.execute("SELECT * FROM verification_results").fetchall()]
        except sqlite3.Error:
            return []


def test_r3_positive_canary_captures_one_verified_finding(_canary_env, monkeypatch):
    tmp_path, data_dir = _canary_env
    assessments_db = data_dir / "assessments" / "assessments.db"
    assessments_db.parent.mkdir(parents=True, exist_ok=True)

    with serve(vulnerable_sqli_handler()) as base_url:
        engagement_id, saved_id, confirmed, rows = _run_pipeline(
            assessments_db, base_url, monkeypatch
        )

    assert confirmed["status"] == "CONFIRMED", confirmed.get("verification_reason")
    assert len(rows) >= 1
    raw = _raw_rows(assessments_db)
    assert len(raw) >= 1

    artifact = {
        "canary": "r3-sqli-differential",
        "target": "local loopback fixture (tests.verification_support.vulnerable_sqli_handler)",
        "reproduction_sentence": (
            "GET /search?q=1 with an SQL injection payload returns an SQL error marker, "
            "while the benign control value returns a normal page."
        ),
        "engagement_id": engagement_id,
        "finding_id": saved_id,
        "finding_status": confirmed["status"],
        "verification_results_count": len(raw),
        "verification_results_row": raw[0],
        "finding": confirmed,
    }
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    (ARTIFACT_DIR / "canary-result.json").write_text(
        json.dumps(artifact, indent=2, default=str) + "\n", encoding="utf-8"
    )

    report = (
        f"# R3 Gate A Canary Report\n\n"
        f"- Engagement: `{engagement_id}`\n"
        f"- Finding: `{saved_id}`\n"
        f"- Status: {confirmed['status']}\n"
        f"- Verification contract: `{complete_contract(confirmed)}`\n"
        f"- verification_results rows: {len(raw)}\n\n"
        f"## Reproduction\n\n{artifact['reproduction_sentence']}\n"
    )
    (ARTIFACT_DIR / "report.md").write_text(report, encoding="utf-8")


def complete_contract(finding: dict) -> str:
    evidence = finding.get("evidence") or {}
    if isinstance(evidence, dict):
        return str(evidence.get("contract_id") or "")
    return ""


def test_r3_negative_control_refuses_safe_fixture(_canary_env, monkeypatch):
    _, data_dir = _canary_env
    assessments_db = data_dir / "assessments" / "assessments.db"
    assessments_db.parent.mkdir(parents=True, exist_ok=True)

    with serve(safe_handler()) as base_url:
        _, _, confirmed, _rows = _run_pipeline(assessments_db, base_url, monkeypatch)

    assert confirmed["status"] != "CONFIRMED", (
        "a finding-like signal without a differential reproduction must not confirm"
    )


def test_r3_negative_control_refuses_promotion_without_contract():
    from tools.verification.finding_promoter import promote_finding

    promoted = promote_finding(
        {"id": "neg-1", "type": "SQL_INJECTION", "confidence": 0.2},
        0.99,
        True,
        evidence_refs=["evidence/request.txt"],
        contract=None,
        real_http=True,
    )
    assert promoted["status"] != "CONFIRMED"
