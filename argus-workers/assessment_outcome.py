"""Phase 12 outcome contract: one truthful answer for an assessment run.

The baseline audit found that a failed LLM call, zero verified findings and an
unproven goal all finished as a successful ``completed`` run. This module defines
the outcome vocabulary and computes the run outcome from observed facts, so the
exit code and the persisted status are tied to what actually happened.

Outcomes:

``COMPLETED``
    Required phases ran, analysis was available and every observed candidate
    was verified or rejected.
``COMPLETED_WITH_GAPS``
    The run finished, but explicit limitations remain: unverified candidates,
    unsupported finding classes, missing tools or partial phases.
``DEGRADED``
    A critical dependency failed (LLM analysis, a phase failure) and only a
    limited result was produced.
``FAILED``
    No valid result could be produced (authorization refused, persistence
    failed, recon failed).
``INTERRUPTED``
    Execution stopped before completion.

Exit codes (Phase 12.1 contract):

=========== ==========================================================
0           ``COMPLETED`` or ``COMPLETED_WITH_GAPS``
1           ``FAILED`` (general execution failure)
2           ``DEGRADED``
3           authorization refused (a distinct, auditable failure)
4           required persistence failed
130         ``INTERRUPTED``
=========== ==========================================================

A zero exit code therefore never claims more than the persisted outcome.
"""

from __future__ import annotations

import json
import threading
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Outcome(str, Enum):
    COMPLETED = "COMPLETED"
    COMPLETED_WITH_GAPS = "COMPLETED_WITH_GAPS"
    DEGRADED = "DEGRADED"
    FAILED = "FAILED"
    INTERRUPTED = "INTERRUPTED"


EXIT_CODES: dict[Outcome, int] = {
    Outcome.COMPLETED: 0,
    Outcome.COMPLETED_WITH_GAPS: 0,
    Outcome.DEGRADED: 2,
    Outcome.FAILED: 1,
    Outcome.INTERRUPTED: 130,
}

#: Authorization refusal is not a generic failure and must be distinguishable.
AUTHORIZATION_REFUSED_EXIT_CODE = 3
#: Required durable state (outcome, status, findings, coverage) was not written.
PERSISTENCE_FAILED_EXIT_CODE = 4

#: The phases every CLI assessment must account for. A resumed run derives its
#: own list from the checkpoint; both are compared in :func:`decide_outcome`.
CLI_ASSESSMENT_PHASES: tuple[str, ...] = ("recon", "scan", "analyze", "report")
#: Phase statuses that carry a definite, understood result. ``denied`` is a
#: known phase-level refusal; it is never a success (Phase 12.2).
KNOWN_PHASE_STATUSES = frozenset({"completed", "partial", "failed", "skipped", "denied"})

VERIFIED_STATUSES = frozenset({"CONFIRMED", "VERIFIED", "FINALIZED"})
REJECTED_STATUSES = frozenset({"REJECTED", "DISMISSED"})

#: Finding types the Python finding verifier can re-test over HTTP.
VERIFIABLE_FINDING_TYPES = frozenset({
    "sqli", "sql_injection", "sql-injection",
    "xss", "cross-site-scripting", "cross_site_scripting",
    "open-redirect", "open_redirect", "openredirect",
})

_NON_RETRYABLE_MARKERS = (
    "non-retryable",
    "not configured",
    "not available",
    "http 400", "http 401", "http 403", "http 404", "http 422",
    " 400 ", " 401 ", " 403 ", " 404 ", " 422 ",
)


# ── LLM degradation recorder ──────────────────────────────────────────

class _LLMTracker:
    """Process-wide record of LLM fallbacks and failures.

    The LLM client deliberately degrades to a fallback response instead of
    raising. That is useful for continuing a run, but the fallback must be
    visible in the run outcome. Every ``LLMService`` fallback records here.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._failed_calls = 0
        self._non_retryable = 0
        self._reasons: list[str] = []

    def reset(self) -> None:
        with self._lock:
            self._failed_calls = 0
            self._non_retryable = 0
            self._reasons = []

    def record(self, reason: str, *, non_retryable: bool = False) -> None:
        with self._lock:
            self._failed_calls += 1
            if non_retryable:
                self._non_retryable += 1
            text = str(reason or "unknown")[:300]
            if text and text not in self._reasons and len(self._reasons) < 10:
                self._reasons.append(text)

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "degraded": self._failed_calls > 0,
                "failed_calls": self._failed_calls,
                "non_retryable": self._non_retryable,
                "reasons": list(self._reasons),
            }


_TRACKER = _LLMTracker()


def record_llm_failure(reason: str, *, non_retryable: bool | None = None) -> None:
    """Record one LLM fallback/failure. Called by ``LLMService._fallback``."""
    if non_retryable is None:
        lowered = str(reason or "").lower()
        non_retryable = any(marker in lowered for marker in _NON_RETRYABLE_MARKERS)
    _TRACKER.record(reason, non_retryable=bool(non_retryable))


def llm_degradation() -> dict:
    """Snapshot of the process-wide LLM degradation record."""
    return _TRACKER.snapshot()


def reset_llm_degradation() -> None:
    """Clear the recorder (tests and the start of a new CLI run)."""
    _TRACKER.reset()


# ── Finding classification ────────────────────────────────────────────

def _evidence_dict(finding: dict) -> dict:
    evidence = finding.get("evidence")
    if isinstance(evidence, dict):
        return evidence
    if isinstance(evidence, str) and evidence.strip():
        try:
            parsed = json.loads(evidence)
        except (TypeError, ValueError):
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def verification_state(finding: dict) -> str:
    """Terminal verification state of one finding row.

    Uses the persisted finding status first (``CONFIRMED``/``REJECTED``/
    ``PENDING``) and falls back to the evidence's verification record.
    """
    status = str(finding.get("status") or "").upper()
    if status in VERIFIED_STATUSES:
        return "verified"
    if status in REJECTED_STATUSES:
        return "rejected"
    evidence = _evidence_dict(finding)
    evidence_status = str(
        evidence.get("verification_status") or evidence.get("proof_status") or ""
    ).upper()
    if evidence_status in ("UNSUPPORTED", "BLOCKED", "INCONCLUSIVE"):
        return evidence_status.lower()
    if evidence_status in VERIFIED_STATUSES:
        return "verified"
    if evidence_status in REJECTED_STATUSES:
        return "rejected"
    return "candidate"


def finding_type_key(finding: dict) -> str:
    return str(finding.get("type") or "").lower().replace(" ", "_")


def classify_findings(findings: list[dict]) -> dict:
    """Split findings into verified, rejected and candidate observations.

    Each returned row is a shallow copy with an explicit ``verification_state``
    so no display path can present a candidate as an equivalent verified
    finding.
    """
    verified: list[dict] = []
    rejected: list[dict] = []
    candidates: list[dict] = []
    for finding in findings:
        state = verification_state(finding)
        row = {**finding, "verification_state": state}
        if state == "verified":
            verified.append(row)
        elif state == "rejected":
            rejected.append(row)
        else:
            candidates.append(row)
    unsupported: dict[str, int] = {}
    for candidate in candidates:
        key = finding_type_key(candidate)
        if key and key not in VERIFIABLE_FINDING_TYPES:
            unsupported[key] = unsupported.get(key, 0) + 1
    return {
        "verified": verified,
        "rejected": rejected,
        "candidates": candidates,
        "counts": {
            "total": len(findings),
            "verified": len(verified),
            "rejected": len(rejected),
            "candidates": len(candidates),
        },
        "unsupported_types": unsupported,
    }


# ── Outcome decision ──────────────────────────────────────────────────

@dataclass
class AssessmentOutcome:
    status: Outcome
    limitations: list[dict] = field(default_factory=list)
    counts: dict = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)

    @property
    def exit_code(self) -> int:
        kinds = {str(item.get("kind")) for item in self.limitations}
        if self.status is Outcome.FAILED and "persistence_failed" in kinds:
            return PERSISTENCE_FAILED_EXIT_CODE
        if self.status is Outcome.FAILED and "authorization_denied" in kinds:
            return AUTHORIZATION_REFUSED_EXIT_CODE
        return EXIT_CODES[self.status]

    @property
    def degraded(self) -> bool:
        return self.status in (Outcome.DEGRADED, Outcome.FAILED, Outcome.INTERRUPTED)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["status"] = self.status.value
        data["exit_code"] = self.exit_code
        return data


def _limitation(kind: str, detail: str, **extra: Any) -> dict:
    entry = {"kind": kind, "detail": detail}
    entry.update(extra)
    return entry


def _phase_status_map(phase_results: list[dict]) -> dict[str, str]:
    """Last recorded status per phase name (a resumed run may repeat a phase)."""
    statuses: dict[str, str] = {}
    for row in phase_results:
        name = str(row.get("phase") or "").strip()
        if not name:
            continue
        statuses[name] = str(row.get("status") or "").strip().lower()
    return statuses


def decide_outcome(
    *,
    phase_results: list[dict] | None = None,
    expected_phases: list[str] | tuple[str, ...] | None = None,
    findings: list[dict] | None = None,
    llm: dict | None = None,
    missing_tools: list[str] | None = None,
    authorized: bool = True,
    persistence_ok: bool = True,
    interrupted: bool = False,
    execution_failed: bool = False,
    extra_limitations: list[dict] | None = None,
) -> AssessmentOutcome:
    """Compute the run outcome from observed facts, fail-closed.

    Args:
        phase_results: Phase rows with ``phase`` and ``status``.
        expected_phases: Phases this workflow must account for. A phase that is
            absent, or whose status is unknown, is a coverage gap — never a
            silent success.
        findings: Persisted finding rows.
        llm: Snapshot from :func:`llm_degradation`.
        missing_tools: Tool names that were unavailable (health check).
        authorized: False when the authorization gate refused the run.
        persistence_ok: False when results could not be persisted.
        interrupted: True when execution stopped before completion.
        execution_failed: True when the run could not produce a valid result
            (for example the recon phase failed).
        extra_limitations: Additional limitation records.
    """
    phase_results = list(phase_results or [])
    findings = list(findings or [])
    llm = llm if llm is not None else llm_degradation()
    missing_tools = list(missing_tools or [])

    limitations: list[dict] = []
    reasons: list[str] = []
    classification = classify_findings(findings)
    counts = classification["counts"]

    if not authorized:
        limitations.append(_limitation(
            "authorization_denied",
            "The effective scope denied the target; no assessment work ran.",
        ))
        return AssessmentOutcome(
            status=Outcome.FAILED,
            limitations=limitations,
            counts=counts,
            reasons=["authorization denied"],
        )

    if interrupted:
        limitations.append(_limitation(
            "interrupted",
            "Execution stopped before the assessment completed.",
        ))
        return AssessmentOutcome(
            status=Outcome.INTERRUPTED,
            limitations=limitations,
            counts=counts,
            reasons=["interrupted"],
        )

    if not persistence_ok:
        limitations.append(_limitation(
            "persistence_failed",
            "The assessment results could not be persisted.",
        ))
        return AssessmentOutcome(
            status=Outcome.FAILED,
            limitations=limitations,
            counts=counts,
            reasons=["persistence failed"],
        )

    if execution_failed:
        limitations.append(_limitation(
            "execution_failed",
            "The assessment could not continue because a required phase failed.",
        ))
        return AssessmentOutcome(
            status=Outcome.FAILED,
            limitations=limitations,
            counts=counts,
            reasons=["execution failed"],
        )

    degraded = False
    gaps = False

    # LLM degradation: a fallback is placeholder output, never real analysis.
    if llm.get("degraded"):
        degraded = True
        detail = "LLM analysis fell back to placeholder output"
        if llm.get("reasons"):
            detail += f": {llm['reasons'][0]}"
        limitations.append(_limitation(
            "llm_unavailable",
            detail,
            failed_calls=llm.get("failed_calls", 0),
            non_retryable=llm.get("non_retryable", 0),
        ))
        reasons.append("llm degraded")

    # Coverage contract: compare what the workflow required with what the run
    # actually recorded. A coverage-gate stop records explicit ``skipped`` rows;
    # this check also catches a phase list that was cut short before it could
    # record anything.
    if expected_phases:
        observed = _phase_status_map(phase_results)
        missing = [name for name in expected_phases if name not in observed]
        if missing:
            gaps = True
            limitations.append(_limitation(
                "coverage_gap",
                f"Required phase(s) have no result: {', '.join(missing)}.",
                phases=missing,
            ))
            reasons.append("required phases missing")
        unknown = [
            name for name in expected_phases
            if name in observed and observed[name] not in KNOWN_PHASE_STATUSES
        ]
        if unknown:
            gaps = True
            detail = ", ".join(f"{name}={observed[name] or 'unknown'}" for name in unknown)
            limitations.append(_limitation(
                "unknown_phase_status",
                f"Phase status could not be interpreted: {detail}.",
                phases=unknown,
            ))
            reasons.append("unknown phase status")

    # A phase-level denial is distinct from the whole-run authorization gate
    # (which returns FAILED with exit code 3 above). Required work was refused,
    # so the run is DEGRADED (exit 2), never COMPLETED, and the phase name plus
    # refusal reason are kept for the operator and the report.
    denied_phases = [p for p in phase_results if str(p.get("status", "")).lower() == "denied"]
    if denied_phases:
        degraded = True
        denied_details = []
        denied_names = []
        for row in denied_phases:
            name = str(row.get("phase") or "?")
            reason = str(
                row.get("reason")
                or row.get("error")
                or row.get("detail")
                or "phase-level refusal"
            ).strip()
            denied_names.append(name)
            denied_details.append(f"{name}: {reason}")
        limitations.append(_limitation(
            "phase_denied",
            f"Phase(s) denied: {'; '.join(denied_details)}",
            phases=denied_names,
        ))
        reasons.append("phase denied")

    failed_phases = [p for p in phase_results if str(p.get("status", "")).lower() == "failed"]
    partial_phases = [
        p for p in phase_results
        if str(p.get("status", "")).lower() in ("partial", "skipped")
    ]
    if failed_phases:
        degraded = True
        names = ", ".join(str(p.get("phase", "?")) for p in failed_phases)
        limitations.append(_limitation(
            "phase_failed",
            f"Phase(s) failed: {names}",
            phases=[str(p.get("phase", "?")) for p in failed_phases],
        ))
        reasons.append("phase failed")
    if partial_phases:
        gaps = True
        names = ", ".join(str(p.get("phase", "?")) for p in partial_phases)
        limitations.append(_limitation(
            "phase_partial",
            f"Phase(s) completed only partly: {names}",
            phases=[str(p.get("phase", "?")) for p in partial_phases],
        ))
        reasons.append("phase partial")

    if missing_tools:
        gaps = True
        limitations.append(_limitation(
            "missing_tool",
            f"Tools unavailable at run start: {', '.join(missing_tools)}",
            tools=missing_tools,
        ))
        reasons.append("missing tools")

    if counts["candidates"]:
        gaps = True
        limitations.append(_limitation(
            "unverified_candidates",
            f"{counts['candidates']} of {counts['total']} observation(s) remain "
            "candidate observations (unverified); they are not verified findings.",
            count=counts["candidates"],
        ))
        reasons.append("unverified candidates")

    if classification["unsupported_types"]:
        gaps = True
        for finding_type, count in sorted(classification["unsupported_types"].items()):
            limitations.append(_limitation(
                "unsupported_finding_type",
                f"No verifier supports finding type '{finding_type}' "
                f"({count} observation(s) not verified).",
                finding_type=finding_type,
                count=count,
            ))
        reasons.append("unsupported finding types")

    if counts["rejected"]:
        limitations.append(_limitation(
            "rejected_findings",
            f"{counts['rejected']} observation(s) were rejected by verification.",
            count=counts["rejected"],
        ))

    if extra_limitations:
        for entry in extra_limitations:
            limitations.append(entry)
            gaps = True

    if degraded:
        status = Outcome.DEGRADED
    elif gaps:
        status = Outcome.COMPLETED_WITH_GAPS
    else:
        status = Outcome.COMPLETED

    return AssessmentOutcome(
        status=status,
        limitations=limitations,
        counts=counts,
        reasons=reasons,
    )
