"""Milestone 6 — role-aware skills, SPEC and planning influence tests."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from datetime import UTC, datetime, timedelta

from supervision import capabilities, progress
from tools import investigation_supervision, run_engagement, run_intel_brief

CTF_BODY = """# Solve CTF Challenge

FULL-PY-MARKER-CTF: enumerate the challenge, inspect the source, verify the flag.
"""
REPORT_BODY = """# Write Security Report

Write only verified findings.
"""


def _skill_record(skill_id: str, name: str, *, phases: list[str], keywords: list[str], body: str) -> dict:
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    return {
        "id": skill_id,
        "name": name,
        "category": skill_id.split("--")[0],
        "cluster": "m6-fixture",
        "description": f"{name} test skill",
        "triggers": [],
        "keywords": keywords,
        "technologies": [],
        "concepts": [],
        "phases": phases,
        "relatedCapabilities": [],
        "tier": "elite",
        "score": 30,
        "entry": "SKILL.md",
        "contentHash": digest,
        "files": [{"path": "SKILL.md", "sha256": digest, "bytes": len(body.encode("utf-8"))}],
    }


def _write_library(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    skills = [
        (
            "ctf-demo--solve-challenge",
            "Solve CTF Challenge",
            ["recon", "vuln_scan", "verification"],
            ["ctf", "challenge", "flag", "web"],
            CTF_BODY,
        ),
        (
            "reporting-demo--write-report",
            "Write Security Report",
            ["reporting"],
            ["ctf", "challenge", "report"],
            REPORT_BODY,
        ),
    ]
    records = []
    for skill_id, name, phases, keywords, body in skills:
        directory = root / skill_id
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "SKILL.md").write_text(body, encoding="utf-8")
        records.append(
            _skill_record(
                skill_id, name, phases=phases, keywords=keywords, body=body
            )
        )
    index = {
        "schemaVersion": "1.0",
        "libraryVersion": "fixture@000000000000",
        "skillCount": len(records),
        "skills": records,
    }
    (root / "argus-index.json").write_text(json.dumps(index), encoding="utf-8")


def _fixture_env(tmp_path: Path, monkeypatch) -> tuple[Path, str]:
    db = tmp_path / "engagement.db"
    root = tmp_path / "skill-library"
    _write_library(root)
    monkeypatch.setenv("ARGUS_SKILL_LIBRARY", str(root))
    monkeypatch.setenv("ARGUS_RUN_DB", str(db))
    monkeypatch.setenv("ARGUS_SPEC_DB", str(db))
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    engagement_id = run_engagement.create_engagement(
        "https://ctf.example.test", db_path=db
    )
    return db, engagement_id


def test_role_skill_policy_mirrors_typescript():
    assert capabilities.skill_policy_for_role("authority-coordinator")["library"] is True
    assert capabilities.skill_policy_for_role("attacker")["library"] is True
    assert "vuln_scan" in capabilities.skill_policy_for_role("attacker")["phases"]
    assert "reporting" not in capabilities.skill_policy_for_role("attacker")["phases"]
    for role in ("code-refactor", "build", "explore", "general", "unknown"):
        policy = capabilities.skill_policy_for_role(role)
        assert policy["library"] is False
        assert "does not receive Argus security library skills" in policy["reason"]
        assert capabilities.role_allows_skill_record(role, {"phases": ["vuln_scan"]}) is False


def test_search_skills_is_role_gated_and_explains_exclusions(tmp_path, monkeypatch):
    root = tmp_path / "skill-library"
    _write_library(root)
    monkeypatch.setenv("ARGUS_SKILL_LIBRARY", str(root))

    attacker = capabilities.search_skills("ctf challenge flag", role="attacker")
    assert attacker["available"] is True
    assert attacker["role"] == "attacker"
    assert attacker["role_eligible"] is True
    assert any(item["id"] == "ctf-demo--solve-challenge" for item in attacker["selected"])
    assert any(item["id"] == "reporting-demo--write-report" for item in attacker["excluded"])
    assert "outside role attacker permitted skill phases" in attacker["excluded"][0]["reason"]

    refactor = capabilities.search_skills("ctf challenge flag", role="code-refactor")
    assert refactor["selected"] == []
    assert refactor["excluded"] == []
    assert refactor["role"] == "code-refactor"
    assert refactor["role_eligible"] is False
    assert "does not receive Argus security library skills" in refactor["reason"]


def test_select_skill_skips_ineligible_role_and_activates_eligible_role(tmp_path, monkeypatch):
    db, engagement_id = _fixture_env(tmp_path, monkeypatch)

    refactor = capabilities.select_skill_for_investigation(
        engagement_id,
        "Solve the CTF challenge and capture the flag",
        "https://ctf.example.test",
        role="code-refactor",
        db_path=db,
    )
    assert refactor["loaded"] is False
    assert refactor["role"] == "code-refactor"
    assert refactor["role_eligible"] is False
    assert "does not receive Argus security library skills" in refactor["reason"]

    attacker = capabilities.select_skill_for_investigation(
        engagement_id,
        "Solve the CTF challenge and capture the flag",
        "https://ctf.example.test",
        role="attacker",
        db_path=db,
    )
    assert attacker["loaded"] is True
    assert attacker["role"] == "attacker"
    assert attacker["role_eligible"] is True
    assert attacker["skill_id"] == "ctf-demo--solve-challenge"
    assert attacker["procedures"]
    assert any(
        item["id"] == "reporting-demo--write-report"
        for item in attacker["excluded_candidates"]
    )


def test_activate_skill_enforces_role_policy_and_dispatch_passes_role(tmp_path, monkeypatch):
    db, engagement_id = _fixture_env(tmp_path, monkeypatch)

    denied = investigation_supervision.dispatch(
        "skill-activate",
        {
            "engagement_id": engagement_id,
            "skill_id": "ctf-demo--solve-challenge",
            "role": "code-refactor",
            "reason": "attempted activation by repair role",
            "db_path": str(db),
        },
    )
    assert denied["loaded"] is False
    assert denied["role"] == "code-refactor"
    assert denied["role_eligible"] is False
    assert "does not receive Argus security library skills" in denied["reason"]
    with sqlite3.connect(str(db)) as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM skill_invocations WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()[0]
    assert count == 0

    reporter = capabilities.activate_skill(
        engagement_id,
        "ctf-demo--solve-challenge",
        role="reporter",
        db_path=db,
    )
    assert reporter["loaded"] is False
    assert reporter["role_eligible"] is True
    assert "outside role reporter permitted skill phases" in reporter["reason"]

    allowed = investigation_supervision.dispatch(
        "skill-activate",
        {
            "engagement_id": engagement_id,
            "skill_id": "ctf-demo--solve-challenge",
            "role": "attacker",
            "task_id": "ses_m6_attacker",
            "reason": "CTF objective",
            "db_path": str(db),
        },
    )
    assert allowed["loaded"] is True
    assert allowed["role"] == "attacker"
    assert allowed["role_eligible"] is True
    receipts = capabilities.list_skill_invocations(engagement_id, db_path=db)
    assert len(receipts) == 1
    assert receipts[0]["skill_id"] == "ctf-demo--solve-challenge"
    assert receipts[0]["task_id"] == "ses_m6_attacker"

    # Dedupe must not let an ineligible role reuse the allowed role's receipt.
    dedupe_attempt = capabilities.activate_skill(
        engagement_id,
        "ctf-demo--solve-challenge",
        task_id="ses_m6_attacker",
        role="reporter",
        dedupe=True,
        db_path=db,
    )
    assert dedupe_attempt["loaded"] is False
    assert "outside role reporter permitted skill phases" in dedupe_attempt["reason"]
    assert len(capabilities.list_skill_invocations(engagement_id, db_path=db)) == 1


def test_replan_investigation_enforces_role_policy_on_skill(tmp_path, monkeypatch):
    db, engagement_id = _fixture_env(tmp_path, monkeypatch)

    result = investigation_supervision.dispatch(
        "replan",
        {
            "engagement_id": engagement_id,
            "objective": "Solve the CTF challenge and capture the flag",
            "target": "https://ctf.example.test",
            "force": True,
            "role": "code-refactor",
            "db_path": str(db),
        },
    )
    assert result["replanned"] is True
    skill = result["skill"]
    assert skill["loaded"] is False
    assert skill["role"] == "code-refactor"
    assert skill["role_eligible"] is False
    assert skill["skill_id"] == ""
    assert "does not receive Argus security library skills" in skill["reason"]
    assert skill.get("instructions_excerpt", "") == ""
    assert result["selected_strategy"]["skill_id"] == ""
    assert not any(
        "Apply loaded skill" in str(todo) for todo in result.get("todos") or []
    )
    assert capabilities.list_skill_invocations(engagement_id, db_path=db) == []


def test_replan_default_role_applies_policy_and_activates_skill(tmp_path, monkeypatch):
    db, engagement_id = _fixture_env(tmp_path, monkeypatch)

    result = progress.replan_investigation(
        engagement_id,
        objective="Solve the CTF challenge and capture the flag",
        target="https://ctf.example.test",
        force=True,
        db_path=db,
    )
    assert result["replanned"] is True
    skill = result["skill"]
    assert skill["role"] == "authority-coordinator"
    assert skill["role_eligible"] is True
    assert skill["loaded"] is True
    assert skill["skill_id"] == "ctf-demo--solve-challenge"


def test_build_brief_replan_strips_skill_for_ineligible_role(tmp_path, monkeypatch):
    db, engagement_id = _fixture_env(tmp_path, monkeypatch)
    progress.record_activity(
        engagement_id,
        "evidence",
        payload={"summary": "earlier evidence"},
        now_ts=datetime.now(UTC) - timedelta(hours=1),
        db_path=db,
    )

    brief = run_intel_brief.build_brief(
        engagement_id,
        target="https://ctf.example.test",
        objective="Solve the CTF challenge and capture the flag",
        db_path=db,
        graph=None,
        max_objectives=2,
        role="code-refactor",
    )
    assert brief["available"] is True
    assert brief["replan"]["replanned"] is True
    replan_activation = brief["replan"]["activation"]
    assert replan_activation["loaded"] is False
    assert replan_activation["role"] == "code-refactor"
    assert replan_activation["role_eligible"] is False
    assert replan_activation["skill_id"] == ""
    assert replan_activation["procedures"] == []
    assert replan_activation["instructions_excerpt"] == ""
    assert "skill_id" not in brief["replan"]["selected_strategy"]
    serialized = json.dumps(brief)
    assert "FULL-PY-MARKER-CTF" not in serialized
    assert "ctf-demo--solve-challenge" not in serialized
    assert capabilities.list_skill_invocations(engagement_id, db_path=db) == []


def _set_tenant(db: Path, engagement_id: str) -> str:
    tenant = "00000000-0000-0000-0000-00000000d606"
    with sqlite3.connect(str(db)) as conn:
        conn.execute(
            "UPDATE engagements SET org_id = ? WHERE id = ?", (tenant, engagement_id)
        )
        conn.commit()
    return tenant


def _insert_finding(
    db: Path,
    engagement_id: str,
    finding_id: str,
    *,
    evidence: dict,
    status: str = "CONFIRMED",
    finding_type: str = "sql_injection",
    source_tool: str = "verification_agent",
) -> None:
    with sqlite3.connect(str(db)) as conn:
        conn.execute(
            """INSERT INTO findings (
                id, engagement_id, type, title, severity, confidence, endpoint,
                evidence, source_tool, status, verified, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                finding_id,
                engagement_id,
                finding_type,
                f"M6 {finding_id}",
                "MEDIUM",
                0.9,
                "https://ctf.example.test/search",
                json.dumps(evidence),
                source_tool,
                status,
                1 if status in ("CONFIRMED", "VERIFIED") else 0,
                "2026-12-28T10:00:00+00:00",
                "2026-12-28T10:00:00+00:00",
            ),
        )
        conn.commit()


def _insert_verification(
    db: Path,
    engagement_id: str,
    finding_id: str,
    result_id: str,
    *,
    proof_status: str,
    reproduced: int,
    supported: int = 1,
    completed: int = 1,
    evidence_ref: str = "/tmp/argus-m6-evidence.json",
    error: str = "",
) -> Any:
    from tools.verification.contracts import contracts

    contract = contracts()[0]
    artifacts = (
        [{"path": evidence_ref, "type": "response"}] if proof_status == "reproduced" else []
    )
    evidence = {
        "proof_status": proof_status,
        "contract_id": contract.contract_id,
        "contract_version": contract.version,
        "verifier_id": contract.verifier_id,
        "verifier_version": contract.verifier_version,
        "reproduced": bool(reproduced),
        "real_http": True,
        "artifacts": artifacts,
    }
    if error:
        evidence["error"] = error
    with sqlite3.connect(str(db)) as conn:
        conn.execute(
            """INSERT INTO verification_results (
                id, engagement_id, finding_id, target, contract_id, contract_version,
                verifier_id, verifier_version, proof_status, reproduced, supported,
                completed, evidence_refs, control_refs, artifacts, evidence,
                error, blocked_reason, scope_context, authorization_context,
                payload_digest, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                result_id,
                engagement_id,
                finding_id,
                "https://ctf.example.test",
                contract.contract_id,
                contract.version,
                contract.verifier_id,
                contract.verifier_version,
                proof_status,
                reproduced,
                supported,
                completed,
                json.dumps([evidence_ref]),
                json.dumps([]),
                json.dumps(artifacts),
                json.dumps(evidence),
                error,
                "",
                json.dumps({"engagement_id": engagement_id}),
                json.dumps({"authorized": True}),
                f"m6-{result_id}",
                "2026-12-28T10:00:00+00:00",
            ),
        )
        conn.commit()
    return contract


def test_build_brief_withholds_unverified_claimed_finding(tmp_path, monkeypatch):
    db, engagement_id = _fixture_env(tmp_path, monkeypatch)
    tenant = _set_tenant(db, engagement_id)
    _insert_finding(
        db,
        engagement_id,
        "claim-m6-unverified",
        evidence={
            "proof_status": "reproduced",
            "real_http": True,
            "proof_evidence_refs": ["/tmp/argus-m6-claimed-only.json"],
        },
    )

    from spec.service import reset_spec_service

    reset_spec_service()
    try:
        brief = run_intel_brief.build_brief(
            engagement_id,
            target="https://ctf.example.test",
            objective="Solve the CTF challenge and capture the flag",
            db_path=db,
            graph=None,
            max_objectives=2,
            role="authority-coordinator",
        )
        learning = brief["spec_learning"]
        assert learning["available"] is True
        assert learning["verified_submissions"] == 0
        assert learning["diagnostic_submissions"] == 0
        assert learning["accepted"] == 0
        assert learning["skipped"] == 1
        decision = next(
            item
            for item in learning["decisions"]
            if item.get("finding_id") == "claim-m6-unverified"
        )
        assert decision["recorded"] is False
        assert "no canonical verifier record; not learned" in decision["reason"]
        with sqlite3.connect(str(db)) as conn:
            total = conn.execute(
                "SELECT COUNT(*) FROM spec_experiences WHERE org_id = ?", (tenant,)
            ).fetchone()[0]
        assert total == 0
        assert brief["plan_influence"]["spec_recall"]["applicable_count"] == 0
    finally:
        reset_spec_service()


def test_build_brief_negative_verification_is_diagnostic_history(tmp_path, monkeypatch):
    db, engagement_id = _fixture_env(tmp_path, monkeypatch)
    tenant = _set_tenant(db, engagement_id)
    negative_ref = "/tmp/argus-m6-negative.json"
    _insert_finding(
        db,
        engagement_id,
        "fail-m6-negative",
        evidence={"error": "differential response did not reproduce"},
        status="UNVERIFIED",
        source_tool="finding_verifier",
    )
    _insert_verification(
        db,
        engagement_id,
        "fail-m6-negative",
        "vr-m6-negative",
        proof_status="not_reproduced",
        reproduced=0,
        supported=0,
        completed=1,
        evidence_ref=negative_ref,
        error="differential response did not reproduce",
    )

    from spec.service import reset_spec_service

    reset_spec_service()
    try:
        brief = run_intel_brief.build_brief(
            engagement_id,
            target="https://ctf.example.test",
            objective="Solve the CTF challenge and capture the flag",
            db_path=db,
            graph=None,
            max_objectives=2,
            role="authority-coordinator",
        )
        learning = brief["spec_learning"]
        assert learning["available"] is True
        assert learning["verified_submissions"] == 0
        assert learning["diagnostic_submissions"] == 1
        assert learning["accepted"] == 1
        decision = next(
            item
            for item in learning["decisions"]
            if item.get("finding_id") == "fail-m6-negative"
        )
        assert decision["recorded"] is True
        assert decision["relation"] == "diagnostic"
        assert "recorded as diagnostic history" in decision["reason"]
        assert brief["plan_influence"]["spec_learning"]["used_in"] == [
            "spec_learning.diagnostic"
        ]

        with sqlite3.connect(str(db)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT experience_id, record_kind, outcome, independently_verified, record "
                "FROM spec_experiences WHERE org_id = ? AND source_engagement_id = ?",
                (tenant, engagement_id),
            ).fetchall()
        assert len(rows) == 1
        row = dict(rows[0])
        assert row["record_kind"] == "diagnostic"
        assert row["outcome"] == "unsuccessful"
        assert row["independently_verified"] == 0
        record = json.loads(row["record"])
        assert record["record_kind"] == "diagnostic"
        assert "verification outcome: failed" in record["actual_result"]
        assert record["independently_verified"] is False

        # A diagnostic is not offered as a reusable baseline on later recall.
        second = run_intel_brief.build_brief(
            engagement_id,
            target="https://ctf.example.test",
            objective="Solve the CTF challenge and capture the flag",
            db_path=db,
            graph=None,
            max_objectives=2,
            role="authority-coordinator",
        )
        recall_ids = {
            str(item.get("experience_id") or "")
            for item in second["spec_recall"].get("candidates", [])
            if isinstance(item, dict)
        }
        assert row["experience_id"] not in recall_ids
        assert second["plan_influence"]["spec_recall"]["applicable_count"] == 0
    finally:
        reset_spec_service()


def test_build_brief_role_aware_activation_and_plan_influence(tmp_path, monkeypatch):
    db, engagement_id = _fixture_env(tmp_path, monkeypatch)

    coordinator = run_intel_brief.build_brief(
        engagement_id,
        target="https://ctf.example.test",
        objective="Solve the CTF challenge and capture the flag",
        db_path=db,
        graph=None,
        max_objectives=2,
        role="authority-coordinator",
    )
    assert coordinator["available"] is True
    assert coordinator["role"] == "authority-coordinator"
    activation = coordinator["activation"]
    assert activation["loaded"] is True
    assert activation["skill_id"] == "ctf-demo--solve-challenge"
    assert activation["role"] == "authority-coordinator"
    assert activation["role_eligible"] is True
    influence = coordinator["plan_influence"]
    assert influence["authorization"] == {"grants_execution": False}
    assert influence["skills"]["role"] == "authority-coordinator"
    assert "ctf-demo--solve-challenge" in influence["skills"]["selected"]
    assert "skill_activation" in influence["skills"]["used_in"]
    assert "spec_recall" in influence
    assert "incremental_intelligence" in influence

    attacker = run_intel_brief.build_brief(
        engagement_id,
        target="https://ctf.example.test",
        objective="Solve the CTF challenge and capture the flag",
        db_path=db,
        graph=None,
        max_objectives=2,
        role="attacker",
    )
    assert attacker["activation"]["loaded"] is True
    assert attacker["activation"]["role"] == "attacker"
    assert attacker["activation"]["skill_id"] == "ctf-demo--solve-challenge"
    assert any(
        item["id"] == "reporting-demo--write-report"
        for item in attacker["activation"]["excluded_candidates"]
    )

    refactor = run_intel_brief.build_brief(
        engagement_id,
        target="https://ctf.example.test",
        objective="Solve the CTF challenge and capture the flag",
        db_path=db,
        graph=None,
        max_objectives=2,
        role="code-refactor",
    )
    assert refactor["role"] == "code-refactor"
    refactor_activation = refactor["activation"]
    assert refactor_activation["loaded"] is False
    assert refactor_activation["role"] == "code-refactor"
    assert refactor_activation["role_eligible"] is False
    assert "does not receive Argus security library skills" in refactor_activation["reason"]
    assert refactor["capability_map"]["relevant_skills"] == []
    assert refactor["plan_influence"]["skills"]["used_in"] == []
    assert refactor["plan_influence"]["skills"]["selected"] == []


def test_build_brief_plan_influence_reports_spec_recall(tmp_path, monkeypatch):
    db, engagement_id = _fixture_env(tmp_path, monkeypatch)
    tenant = "00000000-0000-0000-0000-00000000d606"
    conn = sqlite3.connect(str(db))
    try:
        conn.execute(
            "UPDATE engagements SET org_id = ? WHERE id = ?",
            (tenant, engagement_id),
        )
        conn.commit()
    finally:
        conn.close()

    from database.sqlite_backend import SQLiteFindingRepo
    from spec.service import reset_spec_service
    from tools.verification.contracts import contracts

    contract = contracts()[0]
    evidence_ref = "/tmp/argus-m6-proof.json"
    result_id = "vr-m6-1"
    findings = SQLiteFindingRepo(str(db))
    try:
        finding_id = findings.create_finding(
            engagement_id,
            "xss",
            "MEDIUM",
            "https://ctf.example.test/search",
            {
                "proof_status": "reproduced",
                "real_http": True,
                "proof_evidence_refs": [evidence_ref],
            },
            0.9,
            contract.verifier_id,
            title="Reflected XSS in CTF challenge",
        )
    finally:
        findings.close()
    evidence = {
        "proof_status": "reproduced",
        "contract_id": contract.contract_id,
        "contract_version": contract.version,
        "verifier_id": contract.verifier_id,
        "verifier_version": contract.verifier_version,
        "reproduced": True,
        "real_http": True,
        "artifacts": [{"path": evidence_ref, "type": "response"}],
    }
    conn = sqlite3.connect(str(db))
    try:
        conn.execute(
            """INSERT INTO verification_results (
                id, engagement_id, finding_id, target, contract_id, contract_version,
                verifier_id, verifier_version, proof_status, reproduced, supported,
                completed, evidence_refs, control_refs, artifacts, evidence,
                blocked_reason, scope_context, authorization_context,
                payload_digest, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                result_id,
                engagement_id,
                finding_id,
                "https://ctf.example.test",
                contract.contract_id,
                contract.version,
                contract.verifier_id,
                contract.verifier_version,
                "reproduced",
                1,
                1,
                1,
                json.dumps([evidence_ref]),
                json.dumps([]),
                json.dumps(evidence["artifacts"]),
                json.dumps(evidence),
                "",
                json.dumps({"engagement_id": engagement_id}),
                json.dumps({"authorized": True}),
                "m6-payload-digest",
                "2026-12-28T10:00:00+00:00",
            ),
        )
        conn.commit()
    finally:
        conn.close()

    reset_spec_service()
    try:
        first = run_intel_brief.build_brief(
            engagement_id,
            target="https://ctf.example.test",
            objective="Solve the CTF challenge and capture the flag",
            db_path=db,
            graph=None,
            max_objectives=2,
            role="authority-coordinator",
        )
        assert first["spec_learning"]["verified_submissions"] >= 1
        assert first["spec_learning"]["accepted"] >= 1

        second = run_intel_brief.build_brief(
            engagement_id,
            target="https://ctf.example.test",
            objective="Solve the CTF challenge and capture the flag",
            db_path=db,
            graph=None,
            max_objectives=2,
            role="authority-coordinator",
        )
        influence = second["plan_influence"]
        assert influence["spec_recall"]["available"] is True
        assert influence["spec_recall"]["applicable_count"] >= 1
        assert influence["spec_recall"]["experience_ids"]
        assert "suggested_todos" in influence["spec_recall"]["used_in"]
    finally:
        reset_spec_service()
