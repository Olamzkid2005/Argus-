"""Record-type boundary between vulnerability findings and execution records.

A tool result list can carry more than vulnerabilities: agent messages,
verification summaries, diagnostics, strategy outcomes and evidence artifacts.
Only a vulnerability finding may enter the findings table or a report. This
module is the single place that decides the difference, so every persistence
and promotion path applies the same rule.

A record can state its kind explicitly with ``record_kind``. Legacy records
that predate that key are classified by their type: the known non-finding
types below are refused, and every other non-empty type is treated as a
finding. A record with no type is invalid and is not persisted as a finding.
"""

from __future__ import annotations

from typing import Any

#: Type strings that name execution bookkeeping, never a vulnerability.
NON_FINDING_RECORD_TYPES = frozenset({"VERIFICATION_SUMMARY"})

#: Explicit non-finding kinds. ``finding`` is the only vulnerability kind.
NON_FINDING_RECORD_KINDS = frozenset(
    {
        "verification_summary",
        "execution_artifact",
        "diagnostic",
        "agent_message",
        "strategy_outcome",
        "evidence_artifact",
    }
)


def record_kind(record: Any) -> str:
    """Return the lower-case explicit record kind, or an empty string."""
    if not isinstance(record, dict):
        return ""
    return str(record.get("record_kind") or "").strip().lower()


def is_vulnerability_finding(record: Any) -> bool:
    """Whether *record* may be persisted or reported as a vulnerability."""
    if not isinstance(record, dict):
        return False
    kind = record_kind(record)
    if kind:
        return kind == "finding"
    finding_type = str(record.get("type") or "").strip().upper()
    if not finding_type:
        return False
    return finding_type not in NON_FINDING_RECORD_TYPES


def split_findings(records: Any) -> tuple[list[dict], list[dict]]:
    """Return (vulnerability findings, non-finding records).

    Non-dict entries are dropped; they cannot be persisted as either.
    """
    findings: list[dict] = []
    other: list[dict] = []
    for record in records or []:
        if not isinstance(record, dict):
            continue
        if is_vulnerability_finding(record):
            findings.append(record)
        else:
            other.append(record)
    return findings, other
