"""Confidence scoring for verification results."""

from __future__ import annotations


def score_confidence(finding: dict, reproduction_result: dict, evidence: dict) -> float:
    """Score the confidence of a finding based on verification evidence.

    The score describes how strongly the finding is believed; it is not a proof
    claim (Stage 4.1). Two structural facts drive it:

    * ``supported`` — False for placeholder strategies that never replayed the
      attack. Those cannot add an evidence bonus, however many artifacts the
      collector wrote, and they are not penalised either: nothing was learned.
    * ``reproduced`` — only a real replay raises the score, carrying the
      ``ProofStatus.REPRODUCED`` claim.

    Returns a float between 0.0 and 1.0.
    """
    raw_confidence = finding.get("confidence", 0.5)
    if isinstance(raw_confidence, str):
        _labels = {
            "critical": 0.95,
            "high": 0.9,
            "confirmed": 0.9,
            "verified": 0.9,
            "medium": 0.6,
            "moderate": 0.6,
            "low": 0.3,
            "info": 0.2,
            "informational": 0.2,
        }
        try:
            raw_confidence = float(raw_confidence)
        except ValueError:
            raw_confidence = _labels.get(raw_confidence.strip().lower(), 0.5)
    try:
        base_confidence = float(raw_confidence)
    except (TypeError, ValueError):
        base_confidence = 0.5
    base_confidence = min(1.0, max(0.0, base_confidence))

    if reproduction_result.get("blocked") or reproduction_result.get("blocked_reason"):
        # A blocked check learned nothing: it must not raise confidence just
        # because a blocked log artifact was written.
        return base_confidence

    if not reproduction_result.get("supported", True):
        # No real verification was attempted for this issue type. Descriptor or
        # error artifacts are not evidence, so the score stays where it was.
        return base_confidence

    if reproduction_result.get("reproduced") is True:
        return min(1.0, base_confidence + 0.3)

    if reproduction_result.get("error"):
        return base_confidence

    if reproduction_result.get("inconclusive") or reproduction_result.get("completed") is False:
        # The check could not establish an outcome. Artifacts do not make an
        # unknown result more likely, so the score is held where it was.
        return base_confidence

    if reproduction_result.get("reproduced") is False:
        # A completed negative is evidence against the finding. Artifacts from
        # the attempt must not turn that negative into a bonus.
        return max(0.1, base_confidence - 0.2)

    # No reproduction signal (for example a supported check that only reported
    # artifacts): hold the score.
    return base_confidence
