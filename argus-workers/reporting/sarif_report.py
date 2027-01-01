"""SARIF 2.1.0 report rendering (Python worker parity with TS generator).

Findings pass through the same report-time verification gate used by the HTML
and PDF renderers before they are turned into SARIF results, so an unproven
claim is never exported with a confirmed proof status.
"""

from __future__ import annotations

import datetime
import json
from collections.abc import Iterable
from typing import Any

from tool_core._compat import utc

_SEVERITY_LEVELS = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}


def _severity_number(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, (int, float)):
        return max(0, min(4, int(value)))
    text = str(value or "").strip().upper()
    if text.isdigit():
        return max(0, min(4, int(text)))
    return _SEVERITY_LEVELS.get(text, 0)


def _level(severity: int) -> str:
    if severity >= 3:
        return "error"
    if severity >= 1:
        return "warning"
    return "note"


def _proof_status(finding: dict[str, Any]) -> str:
    raw = str(
        finding.get("reported_status")
        or finding.get("verification_state")
        or finding.get("proof_status")
        or "unverified"
    ).strip().lower()
    if raw in {"verified", "reproduced", "confirmed"}:
        return "verified"
    if raw in {"partially_verified", "partial"}:
        return "partially_verified"
    if raw in {"inconclusive", "unknown"}:
        return "inconclusive"
    if raw in {"rejected", "refuted", "failed"}:
        return "rejected"
    return "unverified"


def render_sarif_report(
    findings: Iterable[dict[str, Any]] | None,
    *,
    engagement_id: str = "",
    target: str = "",
    workflow: str = "",
    tool_version: str = "5.0.0",
    evidence_by_finding: dict[str, list[dict[str, Any]]] | None = None,
) -> str:
    """Render findings as a SARIF 2.1.0 JSON document string."""
    from reporting.verification_gate import gate_report_findings

    gated = gate_report_findings(findings or [], engagement_id=engagement_id)
    evidence_map = evidence_by_finding or {}

    def rule_key(item: dict[str, Any]) -> str:
        subtype = str(item.get("subtype") or "").strip()
        cwe = str(item.get("cwe_id") or item.get("cwe") or "").strip()
        tool = str(item.get("source_tool") or item.get("tool") or "argus").strip()
        return subtype or cwe or f"argus-{tool}"

    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    by_status: dict[str, list[str]] = {}
    attention: list[str] = []

    for item in gated:
        if not isinstance(item, dict):
            continue
        key = rule_key(item)
        severity = _severity_number(item.get("severity"))
        title = str(item.get("title") or item.get("finding_type") or item.get("type") or "Finding")
        description = str(
            item.get("description") or item.get("evidence_summary") or title
        )
        cwe = str(item.get("cwe_id") or item.get("cwe") or "").strip()
        cve = str(item.get("cve_id") or item.get("cve") or "").strip()
        if key not in rules:
            rule: dict[str, Any] = {
                "id": key,
                "shortDescription": {
                    "text": str(item.get("subtype") or item.get("source_tool") or key)
                },
                "fullDescription": {"text": description},
            }
            if cwe:
                digits = cwe.upper().replace("CWE-", "").strip()
                if digits.isdigit():
                    rule["helpUri"] = (
                        f"https://cwe.mitre.org/data/definitions/{digits}.html"
                    )
            elif cve:
                rule["helpUri"] = (
                    f"https://cve.mitre.org/cgi-bin/cvename.cgi?name={cve}"
                )
            rules[key] = rule

        finding_id = str(item.get("id") or item.get("finding_id") or "")
        proof_status = _proof_status(item)
        by_status.setdefault(proof_status, []).append(finding_id)
        if proof_status != "verified":
            attention.append(finding_id)
        refs = item.get("verification_evidence_refs") or item.get("evidence_refs") or []
        if isinstance(refs, str):
            refs = [refs]
        evidence = evidence_map.get(finding_id) or []
        controls = item.get("control_refs") or item.get("verification_control_refs") or []
        if isinstance(controls, str):
            controls = [controls]
        results.append(
            {
                "ruleId": key,
                "level": _level(severity),
                "message": {"text": title},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": target or str(item.get("endpoint") or "")},
                            "region": {"snippet": {"text": description[:2000]}},
                        }
                    }
                ],
                "properties": {
                    "findingId": finding_id,
                    "endpoint": str(item.get("endpoint") or ""),
                    "severity": str(item.get("severity") or ""),
                    "proofStatus": proof_status,
                    "verifier": item.get("verifier") or item.get("verified_by"),
                    "confidence": item.get("confidence"),
                    "verifiedAt": item.get("verified_at") or item.get("verifiedAt"),
                    "controls": len(controls) if isinstance(controls, list) else 0,
                    "evidenceRefs": [str(ref) for ref in refs],
                    "evidencePackages": len(evidence),
                },
            }
        )

    return json.dumps(
        {
            "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cos01/schemas/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "automationDetails": {
                        "id": f"{engagement_id}/{workflow}".strip("/")
                    },
                    "tool": {
                        "driver": {
                            "name": "Argus",
                            "version": tool_version,
                            "rules": list(rules.values()),
                        }
                    },
                    "properties": {
                        "engagementId": engagement_id,
                        "target": target,
                        "workflow": workflow,
                        "generatedAt": datetime.datetime.now(utc).isoformat(),
                        "proofByStatus": {
                            status: len(ids) for status, ids in sorted(by_status.items())
                        },
                        "reproducedFindingIds": by_status.get("verified", []),
                        "attentionFindingIds": attention,
                    },
                    "results": results,
                }
            ],
        },
        indent=2,
    )


__all__ = ["render_sarif_report"]
