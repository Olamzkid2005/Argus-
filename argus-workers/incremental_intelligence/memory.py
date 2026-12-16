"""Lifecycle integration with Persistent Investigation Memory.

The continuity journal / reconstructed working memory remains the
per-engagement investigation memory. Incremental Intelligence does not write
findings or verification into it and does not read it as evidence:

* at an engagement lifecycle boundary, the accumulation outcome is journaled
  as a bounded observation event so a resumed/closed engagement has an audit
  trail of what reusable intelligence its verified discoveries produced;
* historical intelligence is recorded in the journal only as hypotheses
  (``HYPOTHESIS_RECORDED`` with ``status="active"`` and a historical marker),
  never as findings or verification.

Everything here is best-effort and non-fatal: a missing or unavailable
journal must not block planning, execution, closeout or accumulation.
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)


def _counts(accumulation: Any) -> dict[str, int]:
    return {
        "created": int(getattr(accumulation, "created", 0) or 0),
        "updated": int(getattr(accumulation, "updated", 0) or 0),
        "duplicate": int(getattr(accumulation, "duplicate", 0) or 0),
        "conflicted": int(getattr(accumulation, "conflicted", 0) or 0),
        "stale": int(getattr(accumulation, "stale", 0) or 0),
        "invalidated": int(getattr(accumulation, "invalidated", 0) or 0),
        "skipped": int(getattr(accumulation, "skipped", 0) or 0),
    }


def journal_accumulation(
    journal: Any,
    engagement_id: str,
    accumulation: Any,
) -> bool:
    """Append a bounded observation of accumulated intelligence to the journal.

    Only counters and the sanitized action links are recorded; no methodology,
    evidence content or secret can enter the journal through this path.
    """
    if journal is None or not str(engagement_id or "").strip():
        return False
    if accumulation is None or not bool(getattr(accumulation, "available", False)):
        return False
    if not bool(getattr(accumulation, "authorized", False)):
        return False
    try:
        from agent.continuity_repository import OBSERVATION_RECORDED

        records = []
        for record in list(getattr(accumulation, "records", []) or [])[:10]:
            if not isinstance(record, dict):
                continue
            records.append(
                {
                    "intelligence_id": str(record.get("intelligence_id") or ""),
                    "action": str(record.get("action") or ""),
                    "state": str(record.get("state") or ""),
                    "version": int(record.get("version") or 0),
                }
            )
        payload = {
            "kind": "incremental_intelligence_accumulation",
            "value": (
                "Verified discoveries were evaluated for reusable cross-engagement "
                "intelligence."
            ),
            "source_tool": "incremental_intelligence",
            "counts": _counts(accumulation),
            "records": records,
            "historical_notice": (
                "Reusable intelligence remains historical hypothesis data; it is "
                "not a current finding or an authorization."
            ),
        }
        journal.append(
            str(engagement_id),
            OBSERVATION_RECORDED,
            phase="closeout",
            tool="incremental_intelligence",
            action_id="incremental-intelligence-accumulation",
            payload=payload,
            idempotency_key=f"incremental-intelligence-accumulation:{engagement_id}",
        )
        return True
    except Exception as exc:  # noqa: BLE001 - memory integration is non-fatal
        logger.debug("Could not journal intelligence accumulation: %s", exc)
        return False


def record_retrieved_hypotheses(
    journal: Any,
    engagement_id: str,
    result: Any,
) -> int:
    """Record retrieved historical angles as *hypotheses* in the journal.

    Returns the number of journal events appended. Nothing is written if the
    journal is absent, the retrieval was refused, or there are no
    recommendations. The record is explicitly marked unverified/historical.
    """
    if journal is None or not str(engagement_id or "").strip():
        return 0
    if result is None or not bool(getattr(result, "available", False)):
        return 0
    if not bool(getattr(result, "authorized", False)):
        return 0
    recommendations = list(getattr(result, "recommendations", None) or [])
    if not recommendations:
        return 0
    appended = 0
    try:
        from agent.continuity_repository import HYPOTHESIS_RECORDED
    except Exception:  # noqa: BLE001 - journal vocabulary unavailable
        return 0
    for evaluation in recommendations[:5]:
        record = getattr(evaluation, "record", None)
        if record is None:
            continue
        try:
            journal.append(
                str(engagement_id),
                HYPOTHESIS_RECORDED,
                phase="planning",
                tool="incremental_intelligence",
                payload={
                    "hypothesis": (
                        f"Historical hypothesis from engagement "
                        f"{record.source_engagement_id}: {record.objective}"
                    )[:500],
                    "status": "active",
                    "source": "incremental_intelligence",
                    "historical": True,
                    "requires_independent_verification": True,
                    "is_current_verified_finding": False,
                    "intelligence_id": record.intelligence_id,
                    "intelligence_version": record.version,
                    "confidence": float(record.confidence),
                    "grants_execution": False,
                },
                idempotency_key=(
                    f"intel-hypothesis:{engagement_id}:{record.intelligence_id}:"
                    f"v{record.version}"
                ),
            )
            appended += 1
        except Exception as exc:  # noqa: BLE001 - one event never breaks a run
            logger.debug("Could not journal historical hypothesis: %s", exc)
            break
    return appended


__all__ = ["journal_accumulation", "record_retrieved_hypotheses"]
