"""Supervisor-side synthesis of Blitz agent reports.

The main orchestrator stays the authority. This module only prepares its
decision input: deduplicate overlapping findings, surface conflicts, keep
provenance, and name the gaps. Nothing here promotes a suspected finding to
confirmed — that remains evidence- and verification-driven.
"""

from __future__ import annotations

from typing import Any

from .models import BlitzAgentReport


def finding_key(finding: dict[str, Any]) -> tuple[str, str, str]:
    """Identity of what was found, where, and of what kind."""
    asset = str(
        finding.get("endpoint")
        or finding.get("target")
        or finding.get("asset")
        or finding.get("url")
        or ""
    )
    return (
        str(finding.get("type") or finding.get("title") or ""),
        asset,
        str(finding.get("subtype") or ""),
    )


def _severity_rank(value: Any) -> int:
    order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    text = str(value or "").strip().lower()
    return order.get(text, -1)


def synthesize(reports: list[BlitzAgentReport]) -> dict[str, Any]:
    """Merge reports into a provenance-preserving synthesis for the parent."""
    grouped: dict[tuple[str, str, str], list[tuple[BlitzAgentReport, dict[str, Any]]]] = {}
    for report in reports:
        for finding in report.findings:
            grouped.setdefault(finding_key(finding), []).append((report, finding))

    merged: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    duplicates_removed = 0
    for key, entries in grouped.items():
        duplicates_removed += max(len(entries) - 1, 0)
        sources = [
            {
                "agent_id": report.agent_id,
                "role": report.role,
                "verification_status": finding.get("verification_status"),
                "confidence": finding.get("confidence"),
                "evidence_refs": list(finding.get("evidence_refs") or ()),
            }
            for report, finding in entries
        ]
        # Keep the strongest evidence-backed entry; every source stays visible.
        best_report, best = max(
            entries,
            key=lambda pair: (
                _severity_rank(pair[1].get("severity")),
                float(pair[1].get("confidence") or 0.0),
                1 if str(pair[1].get("verification_status")) == "confirmed" else 0,
            ),
        )
        merged_finding = dict(best)
        merged_finding["source_agent"] = best_report.agent_id
        merged_finding["source_role"] = best_report.role
        merged_finding["sources"] = sources
        merged_finding["evidence_refs"] = sorted(
            {ref for entry in entries for ref in (entry[1].get("evidence_refs") or ())}
        )
        statuses = {
            str(entry[1].get("verification_status") or "suspected") for entry in entries
        }
        if len(statuses) > 1:
            # One agent calling it confirmed does not confirm it for the run.
            merged_finding["verification_status"] = "suspected"
            merged_finding["provenance_note"] = "divergent_verification_status"
        severities = sorted({str(entry[1].get("severity") or "").upper() for entry in entries})
        if len(severities) > 1:
            conflicts.append(
                {
                    "type": key[0],
                    "asset": key[1],
                    "values": severities,
                    "resolution": "requires_verification",
                    "sources": [report.agent_id for report, _ in entries],
                }
            )
            merged_finding["conflict"] = {
                "values": severities,
                "resolution": "requires_verification",
            }
        merged.append(merged_finding)

    confirmed = [
        finding
        for finding in merged
        if str(finding.get("verification_status")) == "confirmed"
        and finding.get("evidence_refs")
    ]
    suspected = [finding for finding in merged if finding not in confirmed]

    gaps: list[str] = []
    for report in reports:
        for question in report.unresolved:
            text = f"{report.agent_id}: {question}"
            if text not in gaps:
                gaps.append(text)
        if report.status not in ("completed",):
            gaps.append(f"{report.agent_id} ({report.role}) finished {report.status}")
        if report.coverage.get("tool_executions", 0) == 0:
            gaps.append(f"{report.agent_id} ({report.role}) executed no tools")

    provenance = [
        {
            "agent_id": report.agent_id,
            "role": report.role,
            "status": report.status,
            "objective": report.objective,
            "findings": len(report.findings),
            "evidence_refs": list(report.evidence_refs),
            "tools_executed": [item.tool for item in report.tool_executions],
            "duration_ms": report.duration_ms,
        }
        for report in reports
    ]

    return {
        "agents": len(reports),
        "findings_total": len(merged),
        "confirmed": len(confirmed),
        "suspected": len(suspected),
        "duplicates_removed": duplicates_removed,
        "conflicts": conflicts,
        "gaps": gaps,
        "provenance": provenance,
        "findings": merged,
    }
