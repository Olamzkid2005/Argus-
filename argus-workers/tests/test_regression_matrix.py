"""Stage 0 tests for the regression checklist, matrix, and runner."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
from pathlib import Path

import pytest

WORKERS = Path(__file__).resolve().parent.parent
PROJECT = WORKERS.parent
for path in (WORKERS, WORKERS / "tools"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from tools import regression_matrix as vr  # noqa: E402


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture()
def checklist():
    data, _ = vr.load_checklist()
    return data


def _write_evidence(tmp_path, engagement_id: str):
    data_dir = tmp_path / "data"
    root = data_dir / "evidence" / engagement_id
    root.mkdir(parents=True)
    proof = root / "proof.json"
    body = json.dumps(
        {"engagement_id": engagement_id, "tool": "stage0-fixture", "ok": True}
    ).encode("utf-8")
    proof.write_bytes(body)
    return data_dir, {"path": "proof.json", "sha256": _sha256(body)}


def _base_record(record_engagement: str, item_id: str) -> dict:
    return {
        "item_id": item_id,
        "engagement_id": record_engagement,
        "tool_execution_id": f"exec-{item_id}",
        "endpoint": "https://lab.test/api/object/1",
        "identity": "identity-a",
        "scope_decision": "allowed",
    }


def test_checklist_schema_covers_all_official_classes(checklist):
    assert vr.validate_checklist(checklist) == []
    assert checklist["classes"] == list(vr.CLASSES)
    assert len(checklist["items"]) >= 14

    taxonomy = vr._taxonomy_objectives()
    for item in checklist["items"]:
        assert item["class"] in vr.CLASSES
        assert item["required_evidence"]
        assert all(
            token in checklist["evidence_vocabulary"]
            for token in item["required_evidence"]
        )
        objective = item["coverage_objective"]
        assert objective is None or objective in taxonomy


def test_initial_matrix_lists_every_item_as_pending(checklist):
    matrices = sorted((PROJECT / "live-testing").glob("*regression-matrix.md"))
    assert matrices, "initial regression matrix artifact is missing"
    matrix = matrices[0].read_text(encoding="utf-8")

    for class_name in vr.CLASSES:
        assert f"| {class_name} |" in matrix
    for item in checklist["items"]:
        row = next(
            (line for line in matrix.splitlines() if f"| {item['id']} |" in line),
            None,
        )
        assert row is not None, f"missing matrix row for {item['id']}"
        assert "| Pending |" in row
    assert "| Verified |" in matrix
    assert "| Detected (not verified) |" in matrix
    assert "| Missed |" in matrix
    assert "| Not assessable / not executed |" in matrix


def test_missing_records_never_become_a_pass(checklist):
    summary = vr.run_regression(
        "https://lab.test",
        records=[],
        dry_run=True,
    )

    assert summary["dry_run"] is True
    assert summary["counts"]["coverage_status"]["verified"] == 0
    assert summary["counts"]["coverage_status"]["missed"] == 0
    assert summary["counts"]["coverage_status"]["not_executed"] == len(checklist["items"])
    assert summary["artifact_path"] is None


def test_runner_separates_outcomes_and_stores_one_engagement(
    tmp_path, monkeypatch, checklist
):
    items = checklist["items"]
    engagement_id = "ENG-STAGE0-FIXTURE"
    data_dir, evidence = _write_evidence(tmp_path, engagement_id)
    db_path = tmp_path / "assessments.db"
    monkeypatch.setenv("ARGUS_RUN_DB", str(db_path))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")

    verified = _base_record(engagement_id, items[0]["id"])
    verified.update(
        {
            "finding_refs": ["finding-1"],
            "request_response_refs": {
                "request": "evidence/request.json",
                "response": "evidence/response.json",
            },
            "evidence_hashes": [evidence],
            "verification_contract": "bola",
            "verifier": "browser-verifier:bola",
            "controls": ["owner_access", "anonymous_denied"],
            "verifier_result": "reproduced",
            "coverage_status": "verified",
        }
    )
    detected = _base_record(engagement_id, items[1]["id"])
    detected.update(
        {
            "finding_refs": ["finding-2"],
            "verifier_result": "not_reproduced",
            "coverage_status": "verified",  # claim must be downgraded
        }
    )
    missed = _base_record(engagement_id, items[2]["id"])
    missed.update({"verifier_result": "not_reproduced"})
    inconclusive = _base_record(engagement_id, items[3]["id"])
    inconclusive.update({"verifier_result": "inconclusive", "reason": "target timeout"})
    denied = _base_record(engagement_id, items[4]["id"])
    denied.update({"scope_decision": "denied", "verifier_result": "reproduced"})
    wrong_engagement = _base_record("ENG-OTHER", items[5]["id"])
    wrong_engagement.update({"finding_refs": ["finding-6"], "verifier_result": "reproduced"})

    matrix_path = tmp_path / "matrix.md"
    summary = vr.run_regression(
        "https://lab.test",
        records=[
            verified,
            detected,
            missed,
            inconclusive,
            denied,
            wrong_engagement,
        ],
        engagement_id=engagement_id,
        db_path=db_path,
        data_dir=data_dir,
        matrix_path=matrix_path,
    )

    by_id = {item["item_id"]: item for item in summary["items"]}
    assert by_id[items[0]["id"]]["coverage_status"] == "verified"
    assert by_id[items[1]["id"]]["coverage_status"] == "detected_unverified"
    assert by_id[items[1]["id"]]["claimed_coverage_status"] == "verified"
    assert by_id[items[2]["id"]]["coverage_status"] == "missed"
    assert by_id[items[3]["id"]]["coverage_status"] == "inconclusive"
    assert by_id[items[4]["id"]]["coverage_status"] == "not_assessable"
    assert by_id[items[5]["id"]]["coverage_status"] == "not_assessable"
    assert "does not match" in by_id[items[5]["id"]]["reason"]

    counts = summary["counts"]["coverage_status"]
    assert counts["verified"] == 1
    assert counts["detected_unverified"] == 1
    assert counts["missed"] == 1
    assert counts["inconclusive"] == 1
    assert counts["not_assessable"] == 2
    assert counts["not_executed"] == len(items) - 6

    assert summary["artifact_path"]
    artifact = Path(summary["artifact_path"])
    assert artifact.is_file()
    assert artifact.parent == (data_dir / "evidence" / engagement_id).resolve()
    assert _sha256(artifact.read_bytes()) == summary["artifact_sha256"]
    stored = json.loads(artifact.read_text(encoding="utf-8"))
    assert stored["engagement_id"] == engagement_id
    assert len(stored["items"]) == len(items)

    matrix = matrix_path.read_text(encoding="utf-8")
    assert "| Verified | 1 |" in matrix
    assert "| Detected (not verified) | 1 |" in matrix
    assert "| Missed | 1 |" in matrix

    conn = sqlite3.connect(str(db_path))
    try:
        engagement_count = conn.execute("SELECT COUNT(*) FROM engagements").fetchone()[0]
    finally:
        conn.close()
    assert engagement_count == 1


def test_finding_without_saved_proof_never_verifies(tmp_path, checklist):
    item = checklist["items"][0]
    engagement_id = "ENG-PROOF"
    data_dir = tmp_path / "data"
    record = _base_record(engagement_id, item["id"])
    record.update(
        {
            "finding_refs": ["finding-1"],
            "request_response_refs": {
                "request": "evidence/request.json",
                "response": "evidence/response.json",
            },
            "evidence_hashes": [{"path": "missing.json", "sha256": "0" * 64}],
            "verification_contract": "bola",
            "verifier": "browser-verifier:bola",
            "controls": ["owner_access"],
            "verifier_result": "reproduced",
            "coverage_status": "verified",
        }
    )

    summary = vr.run_regression(
        "https://lab.test",
        records=[record],
        engagement_id=engagement_id,
        dry_run=True,
        data_dir=data_dir,
    )

    result = summary["items"][0]
    assert result["coverage_status"] == "detected_unverified"
    assert result["matrix_outcome"] == "Detected (not verified)"
    assert result["claimed_coverage_status"] == "verified"
    assert any("does not exist" in error for error in result["validation_errors"])
    assert summary["counts"]["coverage_status"]["verified"] == 0


def test_every_regression_run_records_tool_health_levels(checklist):
    """W6.4: a regression run must record the five-level health of each tool."""
    summary = vr.run_regression("https://lab.test", dry_run=True)
    health = {entry["tool"]: entry for entry in summary["tool_health"]}

    for tool in (
        "ai-surface",
        "bucket_upload",
        "phpcs",
        "dual_auth_scanner",
        "playwright-bola",
        "graphql",
        "ai_vuln_scanner",
        "browser-verifier:bola",
    ):
        assert tool in health, tool
        assert health[tool]["level"] in range(6)
        assert health[tool]["level_label"]

    matrix = vr.render_matrix(summary)
    assert "## Tool health" in matrix
    assert "`ai-surface`" in matrix
    assert "A registered definition is not availability" in matrix


def test_stored_artifact_carries_tool_health(tmp_path, monkeypatch, checklist):
    engagement_id = "ENG-HEALTH-ARTIFACT"
    db_path = tmp_path / "assessments.db"
    monkeypatch.setenv("ARGUS_RUN_DB", str(db_path))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    summary = vr.run_regression(
        "https://lab.test",
        records=[],
        engagement_id=engagement_id,
        db_path=db_path,
        data_dir=tmp_path / "data",
    )
    stored = json.loads(Path(summary["artifact_path"]).read_text("utf-8"))
    assert stored["tool_health"] == summary["tool_health"]


def test_evidence_hash_mismatch_downgrades_verification(tmp_path, checklist):
    item = checklist["items"][0]
    engagement_id = "ENG-HASH"
    data_dir, evidence = _write_evidence(tmp_path, engagement_id)
    record = _base_record(engagement_id, item["id"])
    record.update(
        {
            "finding_refs": ["finding-1"],
            "request_response_refs": {
                "request": "evidence/request.json",
                "response": "evidence/response.json",
            },
            "evidence_hashes": [{"path": evidence["path"], "sha256": "f" * 64}],
            "verification_contract": "bola",
            "verifier": "browser-verifier:bola",
            "controls": ["owner_access"],
            "verifier_result": "reproduced",
        }
    )

    summary = vr.run_regression(
        "https://lab.test",
        records=[record],
        engagement_id=engagement_id,
        dry_run=True,
        data_dir=data_dir,
    )

    result = summary["items"][0]
    assert result["coverage_status"] == "detected_unverified"
    assert any("sha256 mismatch" in error for error in result["validation_errors"])
    assert summary["counts"]["coverage_status"]["verified"] == 0
