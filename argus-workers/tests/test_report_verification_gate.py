"""P0.2: the report-time verification gate.

A stored CONFIRMED status is a claim. These tests prove every reporting path
independently re-evaluates the claim against verifier provenance, evidence
references, an associated verification result, freshness and conflicts, and
never upgrades an unverified finding.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

from reporting.verification_gate import (
    evaluate_finding_verification,
    gate_report_findings,
    verification_summary,
)

NOW = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)


def _proof_evidence(**overrides) -> dict:
    evidence = {
        "proof_status": "reproduced",
        "proof_evidence_refs": ["evidence/proof-response.txt"],
        "real_http": True,
        "verification_contract_id": "stored-xss-execution",
        "verification_contract_version": "1.0.0",
        "verifier_id": "xss.StoredXSSVerifier",
        "verifier_version": "1.0.0",
        "verification_timestamp": "2026-12-12T00:00:00Z",
    }
    evidence.update(overrides)
    return evidence


def _verified_finding(**overrides) -> dict:
    finding = {
        "id": "finding-1",
        "type": "XSS",
        "severity": "HIGH",
        "endpoint": "https://app.example/search",
        "title": "Stored XSS",
        "source_tool": "verification_agent",
        "status": "CONFIRMED",
        "verified": True,
        "evidence": _proof_evidence(),
    }
    finding.update(overrides)
    return finding


def test_verified_findings_are_reportable():
    result = evaluate_finding_verification(_verified_finding(), now=NOW)
    assert result["verification_state"] == "verified"
    assert result["reported_status"] == "verified"
    assert result["verification_gate"]["passed"] is True
    assert result["verified"] is True
    assert result["status"] == "CONFIRMED"
    assert "evidence/proof-response.txt" in result["verification_evidence_refs"]


def test_unverified_finding_cannot_be_represented_as_confirmed():
    finding = _verified_finding(
        id="finding-2",
        status="CONFIRMED",
        verified=True,
        source_tool="nuclei",
        evidence={"output": "scanner banner claimed verified"},
    )
    result = evaluate_finding_verification(finding, now=NOW)
    assert result["verification_state"] == "unverified"
    assert result["verification_gate"]["passed"] is False
    assert result["status"] == "UNVERIFIED"
    assert result["reported_status"] == "unverified"
    assert result["verified"] is False
    assert result["verification_downgraded_from"] == "CONFIRMED"
    assert result["verification_gate"]["reasons"]


def test_failed_verification_cannot_produce_confirmed_finding():
    evidence = _proof_evidence(proof_status="not_reproduced")
    finding = _verified_finding(id="finding-3", status="CONFIRMED", evidence=evidence)
    result = evaluate_finding_verification(finding, now=NOW)
    assert result["verification_state"] == "rejected"
    assert result["reported_status"] == "rejected"
    assert result["verification_gate"]["passed"] is False
    assert result["status"] != "CONFIRMED"
    assert result["verified"] is False


def test_missing_evidence_is_rejected():
    finding = _verified_finding(id="finding-4", status="CONFIRMED", evidence={})
    result = evaluate_finding_verification(finding, now=NOW)
    assert result["verification_state"] == "unverified"
    assert "no supporting evidence" in result["verification_gate"]["reasons"]
    assert result["verification_gate"]["passed"] is False
    assert result["verified"] is False


def test_invalid_evidence_reference_is_rejected():
    finding = _verified_finding(
        id="finding-5",
        evidence=_proof_evidence(proof_evidence_refs=["../outside/evidence.txt"]),
    )
    result = evaluate_finding_verification(finding, now=NOW)
    assert result["verification_state"] == "unverified"
    assert any(
        "invalid evidence reference" in reason
        for reason in result["verification_gate"]["reasons"]
    )
    assert result["verification_gate"]["passed"] is False
    assert result["verified"] is False


def test_stale_verification_is_handled_correctly():
    finding = _verified_finding(
        id="finding-6",
        evidence=_proof_evidence(
            verification_timestamp="2025-01-01T00:00:00Z",
            evidence_modified_at="2026-12-10T00:00:00Z",
        ),
    )
    result = evaluate_finding_verification(
        finding, now=NOW, max_verification_age_days=30
    )
    assert result["verification_state"] == "unverified"
    reasons = result["verification_gate"]["reasons"]
    assert any("stale" in reason or "changed" in reason for reason in reasons)
    assert result["verification_gate"]["passed"] is False


def test_evidence_changed_since_verification_is_rejected():
    finding = _verified_finding(
        id="finding-7",
        evidence=_proof_evidence(
            verification_timestamp="2026-12-12T00:00:00Z",
            evidence_modified_at="2026-12-14T00:00:00Z",
        ),
    )
    result = evaluate_finding_verification(finding, now=NOW)
    assert result["verification_state"] == "unverified"
    assert "evidence changed since verification" in result["verification_gate"]["reasons"]
    assert result["verified"] is False


def test_conflicting_verification_outcomes_are_rejected():
    finding = _verified_finding(
        id="finding-8",
        status="CONFIRMED",
        verification_status="REJECTED",
    )
    result = evaluate_finding_verification(finding, now=NOW)
    assert result["verification_state"] == "rejected"
    assert any(
        "conflicting" in reason for reason in result["verification_gate"]["reasons"]
    )
    assert result["verification_gate"]["passed"] is False
    assert result["verified"] is False


def test_associated_verification_result_is_validated():
    finding = _verified_finding(
        id="finding-9", verification_result_id="vr-1"
    )

    def lookup(**kwargs):
        assert kwargs["finding_id"] == "finding-9"
        assert kwargs["verification_result_id"] == "vr-1"
        return {
            "finding_id": "finding-9",
            "engagement_id": "eng-1",
            "proof_status": "reproduced",
            "reproduced": True,
            "completed": True,
            "supported": True,
            "evidence_refs": ["evidence/proof-response.txt"],
            "created_at": "2026-12-12T00:00:00Z",
        }

    result = evaluate_finding_verification(
        finding, engagement_id="eng-1", verification_lookup=lookup, now=NOW
    )
    assert result["verification_state"] == "verified"
    assert result["verification_gate"]["passed"] is True
    assert result["verification_gate"]["verification_result_id"] == "vr-1"


def test_missing_verification_result_record_fails_closed():
    finding = _verified_finding(id="finding-10", verification_result_id="vr-missing")
    result = evaluate_finding_verification(
        finding, verification_lookup=lambda **kwargs: None, now=NOW
    )
    assert result["verification_state"] == "unverified"
    assert "associated verification result was not found" in result[
        "verification_gate"
    ]["reasons"]
    assert result["verification_gate"]["passed"] is False


def test_verification_result_for_another_finding_or_engagement_is_rejected():
    finding = _verified_finding(id="finding-11")
    result = evaluate_finding_verification(
        finding,
        engagement_id="eng-1",
        verification_lookup=lambda **kwargs: {
            "finding_id": "finding-other",
            "engagement_id": "eng-other",
            "proof_status": "reproduced",
            "evidence_refs": ["evidence/proof-response.txt"],
            "created_at": "2026-12-12T00:00:00Z",
        },
        now=NOW,
    )
    assert result["verification_state"] == "unverified"
    reasons = result["verification_gate"]["reasons"]
    assert any("another engagement" in reason for reason in reasons)
    assert any("another finding" in reason for reason in reasons)
    assert result["verification_gate"]["passed"] is False


def test_partially_verified_finding_is_not_promoted():
    finding = _verified_finding(
        id="finding-12",
        status="PENDING",
        verified=False,
    )
    result = evaluate_finding_verification(finding, now=NOW)
    assert result["verification_state"] == "partially_verified"
    assert result["reported_status"] == "partially_verified"
    assert result["verification_gate"]["passed"] is False
    assert result["verified"] is False
    assert result["status"] == "PENDING"


def test_inconclusive_and_informational_findings_keep_classification():
    findings = [
        {
            "id": "finding-13",
            "type": "XSS",
            "severity": "MEDIUM",
            "status": "PENDING",
            "evidence": {"proof_status": "blocked", "proof_blocked_reason": "no credential"},
        },
        {
            "id": "finding-14",
            "type": "TECHNOLOGY_DETECTED",
            "severity": "INFO",
            "status": "UNVERIFIED",
            "evidence": {"plugins": {"nginx": "1.25"}},
        },
    ]
    gated = gate_report_findings(findings, now=NOW)
    assert gated[0]["verification_state"] == "inconclusive"
    assert gated[0]["reported_status"] == "inconclusive"
    assert gated[0]["verification_gate"]["passed"] is False
    assert gated[1]["verification_state"] == "unverified"
    assert gated[1]["reported_status"] == "unverified"
    assert gated[1]["severity"] == "INFO"
    summary = verification_summary(gated)
    assert summary["inconclusive"] == 1
    assert summary["unverified"] == 1
    assert summary["verified"] == 0


def test_html_report_enforces_the_gate():
    from reporting.html_report import render_html_report

    unverified = _verified_finding(
        id="finding-15",
        status="CONFIRMED",
        source_tool="nuclei",
        evidence={"output": "scanner banner"},
        title="Unsupported claim",
    )
    html = render_html_report(findings=[unverified])
    assert "UNVERIFIED" in html
    assert "Unsupported claim" in html
    # The report must not output a verified badge for an unproven claim.
    assert ">VERIFIED<" not in html


def test_pdf_report_enforces_the_gate(monkeypatch):
    import reporting.pdf_report as pdf_report

    captured: list[dict] = []
    original = pdf_report._draw_findings_table

    def _spy(pdf, findings):
        captured.extend(findings)
        original(pdf, findings)

    monkeypatch.setattr(pdf_report, "_draw_findings_table", _spy)
    unverified = _verified_finding(
        id="finding-16",
        status="CONFIRMED",
        source_tool="nuclei",
        evidence={"output": "scanner banner"},
    )
    pdf = pdf_report.render_pdf_report(findings=[unverified])
    assert isinstance(pdf, bytes)
    assert pdf.startswith(b"%PDF")
    assert captured[0]["reported_status"] == "unverified"
    assert captured[0]["status"] == "UNVERIFIED"


def test_cli_report_cannot_bypass_the_gate(tmp_path, capsys, monkeypatch):
    from unittest.mock import patch

    from cli.cmd.report import cmd_report

    finding = _verified_finding(
        id="finding-17",
        status="CONFIRMED",
        source_tool="nuclei",
        evidence={"output": "banner"},
    )
    args = type(
        "Args",
        (),
        {
            "engagement_id": "eng-test",
            "format": "json",
            "output": None,
            "open": False,
            "local": False,
            "db": str(tmp_path / "argus.db"),
            "compliance": None,
            "coverage": False,
        },
    )()
    with patch("database.sqlite_backend.SQLiteFindingRepo") as repo_cls:
        repo_cls.return_value.get_findings_by_engagement.return_value = ([finding], 1)
        repo_cls.return_value.get_summary_by_engagement.return_value = {}
        monkeypatch.setattr(
            "cli._local_mode._apply_local_mode", lambda *a, **k: str(tmp_path / "argus.db")
        )
        assert cmd_report(args) == 0
    payload = json.loads(capsys.readouterr().out)
    row = payload["findings"][0]
    assert row["reported_status"] == "unverified"
    assert row["status"] == "UNVERIFIED"
    assert row["verified"] is False
    assert row["verification_gate"]["passed"] is False


def test_report_export_writes_only_gated_content(tmp_path):
    from reporting.exporter import save_report
    from reporting.html_report import render_html_report

    unverified = _verified_finding(
        id="finding-18",
        status="CONFIRMED",
        source_tool="nuclei",
        evidence={"output": "banner"},
    )
    html = render_html_report(findings=[unverified])
    result = save_report(html, "report.html", fmt="html", report_dir=tmp_path)
    written = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "UNVERIFIED" in written
    assert result.fmt == "html"
