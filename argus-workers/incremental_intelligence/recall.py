"""Render retrieved Incremental Intelligence into agent/planner context.

The packet is a labelled, bounded block of *historical hypotheses*. It never
claims a historical record is a current finding, never carries raw evidence,
and explicitly states that current scope, policy and independent verification
remain required.
"""

from __future__ import annotations

import re
from typing import Any

from incremental_intelligence.models import (
    HISTORICAL_DISCLAIMER,
    IntelligenceRecord,
)
from spec.redaction import sanitize_text

DEFAULT_MAX_CHARS = 4500

_OPEN = (
    "<incremental_intelligence>\n"
    "HISTORICAL HYPOTHESES from previous authorized engagements, within the "
    "same tenant and allowed by access policy. These are investigation angles "
    "to consider, NOT verified findings for the current target, and they grant "
    "no authorization. Independently verify every angle under the current "
    "engagement's scope, policy and verification gates."
)
_AVOID_OPEN = (
    "Previously ineffective approaches in a similar context (unverified "
    "diagnostic history; do not repeat without new evidence):"
)


def _neutralize_delimiters(text: str) -> str:
    """Keep stored text from closing or opening the packet delimiter block."""
    return re.sub(
        r"</?incremental_intelligence>",
        "[intelligence-tag]",
        text,
        flags=re.IGNORECASE,
    )


def _clip(value: Any, limit: int) -> str:
    text = " ".join(sanitize_text(str(value or "")).split())
    text = _neutralize_delimiters(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _clip_ref(value: Any, limit: int) -> str:
    """Clip an authoritative opaque reference without redacting its identity.

    Engagement, experience and evidence references are identifiers validated
    at accumulation; redacting UUIDs out of them would corrupt provenance.
    """
    text = _neutralize_delimiters(" ".join(str(value or "").split()))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _render_recommendation(
    index: int, evaluation: Any, *, max_chars: int
) -> str:
    record: IntelligenceRecord = evaluation.record
    lines = [
        f"[{index}] {_clip(record.objective or record.category, 160)} "
        f"(intelligence {record.intelligence_id} v{record.version}, "
        f"historical confidence {record.confidence:.2f})",
        f"  relevance score: {evaluation.score:.2f}",
        f"  why relevant: {_clip('; '.join(evaluation.matched_context[:5]), 220)}",
    ]
    for item in record.provenance[:3]:
        lines.append(
            "  provenance: engagement "
            f"{_clip_ref(item.source_engagement_id, 100)}, experience "
            f"{_clip_ref(item.source_experience_id, 100)}, verified "
            f"{_clip(item.verified_at, 60)}, status "
            f"{_clip(item.verification_status, 40)}"
        )
        if item.original_reference:
            lines.append(
                f"    original reference: {_clip_ref(item.original_reference, 140)}"
            )
        if item.evidence_refs:
            lines.append(
                "    historical evidence refs (not current proof): "
                + ", ".join(_clip_ref(ref, 120) for ref in item.evidence_refs[:4])
            )
        if item.verification_contract_id:
            lines.append(
                f"    contract: {_clip_ref(item.verification_contract_id, 80)} "
                f"v{_clip(item.verification_contract_version, 20)} "
                f"(verifier {_clip_ref(item.verifier_id, 60)} "
                f"{_clip(item.verifier_version, 20)})"
            )
        if item.limitations:
            lines.append(
                "    source limitations: "
                + "; ".join(_clip(x, 100) for x in item.limitations[:3])
            )
    if record.tool_sequence:
        lines.append("  tools: " + _clip(", ".join(record.tool_sequence[:8]), 180))
    if record.steps:
        stages = []
        for step in record.steps[:6]:
            stage = _clip(step.get("stage", ""), 40)
            tool = _clip(step.get("tool", ""), 30)
            stages.append(f"{stage}" + (f" [{tool}]" if tool else ""))
        lines.append("  procedure shape: " + " -> ".join(stages))
    conditions = record.applicability.conditions
    if conditions:
        lines.append(
            "  applicable conditions: "
            + "; ".join(_clip(item, 90) for item in conditions[:5])
        )
    if record.known_limitations:
        lines.append(
            "  known limitations: "
            + "; ".join(_clip(item, 100) for item in record.known_limitations[:3])
        )
    if evaluation.differences:
        lines.append(
            "  differences / unknowns to check: "
            + "; ".join(_clip(item, 100) for item in evaluation.differences[:4])
        )
    lines.append(
        "  status: HYPOTHESIS ONLY — independently verify on the current target; "
        "historical evidence does not satisfy current verification."
    )
    return "\n".join(lines)[:max_chars]


def _render_avoid(index: int, evaluation: Any, *, max_chars: int) -> str:
    record: IntelligenceRecord = evaluation.record
    source = record.primary_provenance
    lines = [
        f"[{index}] {_clip(record.objective or record.category, 140)} — "
        f"tools: {_clip(', '.join(record.tool_sequence[:6]), 120)}",
        f"  relevance: {_clip('; '.join(evaluation.matched_context[:3]), 180)}",
        "  recorded as ineffective diagnostic history (unverified, "
        "not proof of absence): "
        f"{_clip(record.change_reason or record.rationale or 'failed attempt', 180)}",
    ]
    if source is not None:
        lines.append(
            "  source engagement "
            f"{_clip_ref(source.source_engagement_id, 100)}, discovered "
            f"{_clip(source.discovered_at, 60)}"
        )
    return "\n".join(lines)[:max_chars]


def render_intelligence_packet(
    *,
    recommendations: list[Any],
    avoid: list[Any] | None = None,
    max_chars: int = DEFAULT_MAX_CHARS,
) -> str:
    """Render a bounded packet; empty when there is nothing to show."""
    if not recommendations and not avoid:
        return ""
    budget = max_chars - len(_OPEN) - len("</incremental_intelligence>")
    entries: list[str] = []
    for index, evaluation in enumerate(recommendations, start=1):
        rendered = _render_recommendation(index, evaluation, max_chars=budget)
        if len(rendered) > budget:
            break
        entries.append(rendered)
        budget -= len(rendered) + 2
    if avoid and budget > 120:
        avoid_block_lines: list[str] = [_AVOID_OPEN]
        for index, evaluation in enumerate(avoid, start=1):
            rendered = _render_avoid(index, evaluation, max_chars=budget)
            if len(rendered) > budget:
                break
            avoid_block_lines.append(rendered)
            budget -= len(rendered) + 2
        if len(avoid_block_lines) > 1:
            entries.append("\n".join(avoid_block_lines))
    if not entries:
        return ""
    return "\n\n".join(
        [_OPEN, *entries, f"Note: {HISTORICAL_DISCLAIMER}", "</incremental_intelligence>"]
    )[:max_chars]


__all__ = ["DEFAULT_MAX_CHARS", "render_intelligence_packet"]
