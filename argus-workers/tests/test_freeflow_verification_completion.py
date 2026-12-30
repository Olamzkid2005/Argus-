"""Workstream 4/5 — free-flow findings feed verification and completion.

The free-flow brief must show the real proof state of every finding and must
not let a status word ("CONFIRMED") stand in for persisted verification. A
finding counts as verified only when the latest ``verification_results`` row is
reproduced with a result id, contract id and evidence/control references.
Completion stays blocked until every active finding is terminal and verified.
"""

from __future__ import annotations

import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from database.sqlite_backend import SQLiteFindingRepo
from orchestrator_pkg.planning.spec_graph_activation import SpecActivation
from tools.finding_verifier import verify_finding
from tools.run_intel_brief import build_brief

ENGAGEMENT_ID = "eng-ws5"
TARGET = "https://ws5.example.test"


def _activation():
    return SpecActivation.load(availability=lambda _name: True)


def _seed(tmp_path, monkeypatch, *, severity="HIGH"):
    db_path = tmp_path / "assessments.db"
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_SPEC_DB", str(db_path))
    monkeypatch.setenv("ARGUS_COLLABORATION_DB", str(tmp_path / "collab.db"))
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    for name in ("ARGUS_CONTINUITY_DB", "ARGUS_LOCAL_DB", "ARGUS_RUN_DB"):
        monkeypatch.delenv(name, raising=False)
    repo = SQLiteFindingRepo(str(db_path))
    try:
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                """INSERT INTO engagements (id, org_id, target, target_url, status)
                   VALUES (?, ?, ?, ?, ?)""",
                (ENGAGEMENT_ID, "local", TARGET, TARGET, "active"),
            )
            conn.commit()
        finally:
            conn.close()
        finding_id = repo.create_finding(
            ENGAGEMENT_ID,
            "sql-injection",
            severity,
            f"{TARGET}/search",
            {"evidence_file": "/tmp/evidence/ws5-xss.json"},
            0.8,
            "nuclei",
            title="Reflected XSS",
        )
    finally:
        repo.close()
    return db_path, finding_id


def _set_finding_status(db_path, finding_id, status):
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "UPDATE findings SET status = ?, verified = ? WHERE id = ?",
            (status, 1 if status == "CONFIRMED" else 0, finding_id),
        )
        conn.commit()
    finally:
        conn.close()


def _brief(db_path):
    return build_brief(
        ENGAGEMENT_ID,
        target=TARGET,
        objective=f"Investigate {TARGET}",
        db_path=db_path,
        graph=None,
        activation=_activation(),
        max_objectives=2,
        session_id="sess-ws5",
    )


async def _persist_verification(monkeypatch, *, finding_id, reproduced, control_refs=None):
    async def fake_run(finding, endpoint, engagement_id, allowed_targets=None):
        return {
            "reproduced": reproduced,
            "supported": True,
            "completed": True,
            "blocked": False,
            "inconclusive": False,
            "reason": "ok" if reproduced else "not reproduced",
            "evidence": {"contract_id": "sql-injection-differential-response", "real_http": True},
            "evidence_refs": [],
            "control_refs": (
                control_refs
                if control_refs is not None
                else (["control:benign-marker"] if reproduced else [])
            ),
            "contract_id": "sql-injection-differential-response",
            "contract_version": "1.0.0",
            "verifier_id": "finding_verifier.sqli_differential",
            "verifier_version": "1.0.0",
        }

    monkeypatch.setattr("tools.finding_verifier._run", fake_run)
    monkeypatch.setattr(
        "tools.verification.evidence_collector.VerificationEvidenceCollector.collect",
        lambda self, finding, outcome: {
            "finding_id": str(finding.get("id") or ""),
            "artifacts": [{"path": "/tmp/verification-proof.json", "type": "response"}],
            "real_http": True,
        },
    )
    result = await verify_finding(
        {"id": finding_id, "type": "sql-injection", "endpoint": f"{TARGET}/search"},
        engagement_id=ENGAGEMENT_ID,
    )
    assert result["verification"]["persisted"] is True
    return result["verification"]


@pytest.mark.asyncio
async def test_unverified_finding_blocks_completion_and_suggests_verification(
    tmp_path, monkeypatch
):
    db_path, finding_id = _seed(tmp_path, monkeypatch)
    brief = _brief(db_path)

    verification = brief["verification"]
    assert verification["available"] is True
    assert verification["total"] == 1
    assert verification["verified"] == 0
    assert verification["unverified"] == 1
    assert verification["unverified_findings"][0]["id"] == finding_id
    assert verification["unverified_findings"][0]["reason"] == "no persisted verification result"

    completion = brief["completion"]
    assert completion["complete"] is False
    assert completion["status"] == "COMPLETED_WITH_GAPS"
    gaps = " | ".join(completion["gaps"])
    assert "verification not attempted" in gaps
    assert "goal unproven" in gaps
    assert "assessment goal still open" in gaps

    todo = next(
        (item for item in brief["suggested_todos"] if f"Verify finding {finding_id}" in item["content"]),
        None,
    )
    assert todo is not None
    assert todo["priority"] == "high"
    assert "finding_id" in todo["content"]
    assert brief["plan_influence"]["verification"]["used_in"] == ["suggested_todos"]
    assert brief["plan_influence"]["completion"]["complete"] is False


def test_claimed_confirmed_without_proof_is_inconclusive(tmp_path, monkeypatch):
    db_path, finding_id = _seed(tmp_path, monkeypatch)
    _set_finding_status(db_path, finding_id, "CONFIRMED")

    brief = _brief(db_path)
    verification = brief["verification"]
    assert verification["verified"] == 0
    assert verification["unverified"] == 1
    assert verification["confirmed_claims"] == 1

    completion = brief["completion"]
    assert completion["complete"] is False
    gaps = " | ".join(completion["gaps"])
    assert "confirmed claim(s) have no persisted reproduced verification result" in gaps
    assert "assessment goal still open" in gaps


@pytest.mark.asyncio
async def test_persisted_reproduced_proof_completes_verified_finding(
    tmp_path, monkeypatch
):
    db_path, finding_id = _seed(tmp_path, monkeypatch)
    verification = await _persist_verification(
        monkeypatch, finding_id=finding_id, reproduced=True
    )
    assert verification["verified"] is True
    assert verification["verification_result_id"]
    _set_finding_status(db_path, finding_id, "CONFIRMED")

    brief = _brief(db_path)
    block = brief["verification"]
    assert block["total"] == 1
    assert block["attempted"] == 1
    assert block["verified"] == 1
    assert block["confirmed"] == 1
    assert block["unverified"] == 0
    assert block["confirmed_claims"] == 0
    assert block["unverified_findings"] == []
    assert finding_id in block["verified_finding_ids"]

    completion = brief["completion"]
    assert completion["complete"] is True
    assert completion["status"] == "COMPLETED"
    assert completion["gaps"] == []
    assert completion["verification"]["verified"] == 1
    assert brief["plan_influence"]["completion"]["complete"] is True
    assert not any(
        f"Verify finding {finding_id}" in item["content"]
        for item in brief["suggested_todos"]
    )


@pytest.mark.asyncio
async def test_reproduced_row_without_contract_is_not_proof(tmp_path, monkeypatch):
    db_path, finding_id = _seed(tmp_path, monkeypatch)
    verification = await _persist_verification(
        monkeypatch, finding_id=finding_id, reproduced=True
    )
    result_id = verification["verification_result_id"]
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "UPDATE verification_results SET contract_id = '' WHERE id = ?",
            (result_id,),
        )
        conn.commit()
    finally:
        conn.close()
    _set_finding_status(db_path, finding_id, "CONFIRMED")

    brief = _brief(db_path)
    block = brief["verification"]
    assert block["verified"] == 0
    assert block["confirmed_claims"] == 1
    assert block["unverified_findings"][0]["proof_status"] == "reproduced"
    assert "missing persisted result id, contract id, or proof references" in block["unverified_findings"][0]["reason"]
    assert brief["completion"]["complete"] is False


@pytest.mark.asyncio
async def test_failed_verification_keeps_completion_blocked(tmp_path, monkeypatch):
    db_path, finding_id = _seed(tmp_path, monkeypatch)
    verification = await _persist_verification(
        monkeypatch, finding_id=finding_id, reproduced=False
    )
    assert verification["verified"] is False
    assert verification["proof_status"] == "not_reproduced"
    _set_finding_status(db_path, finding_id, "CONFIRMED")

    brief = _brief(db_path)
    block = brief["verification"]
    assert block["attempted"] == 1
    assert block["failed"] == 1
    assert block["verified"] == 0
    assert block["unverified_findings"][0]["proof_status"] == "not_reproduced"
    assert "latest attempt was not_reproduced" in block["unverified_findings"][0]["reason"]
    assert brief["completion"]["complete"] is False
    gaps = " | ".join(brief["completion"]["gaps"])
    assert "verification inconclusive" in gaps


def test_empty_engagement_is_not_complete(tmp_path, monkeypatch):
    db_path = tmp_path / "assessments.db"
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_SPEC_DB", str(db_path))
    monkeypatch.setenv("ARGUS_COLLABORATION_DB", str(tmp_path / "collab.db"))
    for name in ("ARGUS_CONTINUITY_DB", "ARGUS_LOCAL_DB", "ARGUS_RUN_DB"):
        monkeypatch.delenv(name, raising=False)
    repo = SQLiteFindingRepo(str(db_path))
    try:
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                """INSERT INTO engagements (id, org_id, target, target_url, status)
                   VALUES (?, ?, ?, ?, ?)""",
                (ENGAGEMENT_ID, "local", TARGET, TARGET, "active"),
            )
            conn.commit()
        finally:
            conn.close()
    finally:
        repo.close()

    brief = _brief(db_path)
    assert brief["verification"]["total"] == 0
    completion = brief["completion"]
    assert completion["complete"] is False
    assert "no candidate outcomes" in " | ".join(completion["gaps"])


def test_finding_verifier_native_spec_exposes_finding_id():
    repo_root = Path(__file__).resolve().parents[2]
    script = repo_root / "argus-workers" / "scripts" / "generate_argus_tools_ts.py"
    result = subprocess.run(
        [sys.executable, str(script), "--check"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr or result.stdout
    specs = (
        repo_root
        / "Argus-Tui"
        / "packages"
        / "opencode"
        / "src"
        / "tool"
        / "argus-tools.specs.generated.ts"
    ).read_text(encoding="utf-8")
    assert '{ name: "finding_id", flag: "--finding-id" }' in specs
