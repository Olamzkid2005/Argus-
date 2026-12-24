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

import copy
import hashlib
import json
import threading
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


class Outcome(StrEnum):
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


# ── Durable structured degradation ledger ─────────────────────────────

MISSING_DEGRADATION_LEDGER = object()

# category -> (criticality, affects_final_confidence, default source)
_DEGRADATION_RULES: dict[str, tuple[str, bool, str]] = {
    "llm": ("critical", True, "llm_service"),
    "verification": ("critical", True, "verification"),
    "phase-failed": ("critical", True, "runtime"),
    "phase-denied": ("critical", True, "runtime"),
    "capability-missing": ("non-critical", True, "planner"),
    "tool-unavailable": ("non-critical", True, "tool-health"),
    "phase-skipped": ("non-critical", True, "runtime"),
    "phase-partial": ("non-critical", True, "runtime"),
    "blitz": ("non-critical", True, "blitz"),
    "execution": ("non-critical", True, "runtime"),
    "degradation-ledger-missing": ("non-critical", True, "resume"),
    "degradation-ledger-corrupt": ("non-critical", True, "resume"),
}

_DEGRADATION_ALIASES: dict[str, str] = {
    "llm": "llm",
    "llm_fallback": "llm",
    "llm-fallback": "llm",
    "verification": "verification",
    "verification_degraded": "verification",
    "verification-degraded": "verification",
    "capability_missing": "capability-missing",
    "capability-missing": "capability-missing",
    "capability_omission": "capability-missing",
    "tool_unavailable": "tool-unavailable",
    "tool-unavailable": "tool-unavailable",
    "missing_tool": "tool-unavailable",
    "missing-tool": "tool-unavailable",
    "phase_failed": "phase-failed",
    "phase-failed": "phase-failed",
    "phase_denied": "phase-denied",
    "phase-denied": "phase-denied",
    "phase_skipped": "phase-skipped",
    "phase-skipped": "phase-skipped",
    "phase_partial": "phase-partial",
    "phase-partial": "phase-partial",
    "blitz": "blitz",
    "execution": "execution",
    "degradation-ledger-missing": "degradation-ledger-missing",
    "degradation-ledger-corrupt": "degradation-ledger-corrupt",
}


def _normalize_degradation_category(kind: str) -> str:
    key = str(kind or "").strip().lower()
    return _DEGRADATION_ALIASES.get(key, "execution")


def _degradation_now() -> str:
    return datetime.now(UTC).isoformat()


def _parse_iso_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def _degradation_entry_id(
    engagement_id: str,
    category: str,
    phase: str | None,
    source: str,
    reason: str,
) -> str:
    raw = "\0".join([engagement_id, category, phase or "", source, reason])
    return "deg-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _make_degradation_entry(
    *,
    engagement_id: str,
    category: str,
    reason: str,
    phase: str | None = None,
    source: str | None = None,
    created_at: str | None = None,
    criticality: str | None = None,
    affects_final_confidence: bool | None = None,
    details: dict | None = None,
) -> dict:
    category = _normalize_degradation_category(category)
    rule_criticality, rule_affects, default_source = _DEGRADATION_RULES[category]
    if category == "execution" and criticality in ("critical", "non-critical"):
        final_criticality = str(criticality)
    else:
        final_criticality = rule_criticality
    if category == "execution" and isinstance(affects_final_confidence, bool):
        final_affects = affects_final_confidence
    else:
        final_affects = rule_affects
    final_source = str(source or default_source).strip() or default_source
    final_reason = str(reason or "").strip()[:1000] or "unspecified degradation"
    final_phase = str(phase).strip() if isinstance(phase, str) and phase.strip() else None
    entry = {
        "id": _degradation_entry_id(
            str(engagement_id or ""), category, final_phase, final_source, final_reason
        ),
        "engagement_id": str(engagement_id or ""),
        "category": category,
        "criticality": final_criticality,
        "affects_final_confidence": final_affects,
        "phase": final_phase,
        "reason": final_reason,
        "created_at": str(created_at or _degradation_now()),
        "source": final_source,
    }
    if isinstance(details, dict) and details:
        entry["details"] = dict(details)
    return entry


class _DegradationTracker:
    """Process tracker for the durable structured degradation ledger.

    The LLM client degrades to a fallback response instead of raising. The
    fallback, verification failures, missing tools, planner omissions and
    phase failures all record here with stable ids and canonical criticality,
    so they can be persisted in a checkpoint and restored by a new process.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._engagement_id = ""
        self._entries: list[dict] = []
        self._failed_calls = 0
        self._non_retryable = 0
        self._reasons: list[str] = []

    def _reset_locked(self) -> None:
        self._engagement_id = ""
        self._entries = []
        self._failed_calls = 0
        self._non_retryable = 0
        self._reasons = []

    def reset(self) -> None:
        with self._lock:
            self._reset_locked()

    def start(self, engagement_id: str) -> list[dict]:
        with self._lock:
            self._reset_locked()
            self._engagement_id = str(engagement_id or "")
            return copy.deepcopy(self._entries)

    def _record_entry_locked(self, entry: dict) -> dict:
        existing = next((e for e in self._entries if e.get("id") == entry["id"]), None)
        if existing is None:
            self._entries.append(entry)
            return entry
        if existing.get("criticality") != "critical" and entry.get("criticality") == "critical":
            existing["criticality"] = "critical"
            existing["affects_final_confidence"] = True
        return existing

    def _add_llm_locked(
        self,
        reason: str,
        *,
        non_retryable: bool,
        engagement_id: str | None = None,
    ) -> dict:
        eng = str(engagement_id if engagement_id is not None else self._engagement_id)
        text = str(reason or "unknown")[:300]
        self._failed_calls += 1
        if non_retryable:
            self._non_retryable += 1
        if text and text not in self._reasons and len(self._reasons) < 10:
            self._reasons.append(text)
        candidate = _make_degradation_entry(
            engagement_id=eng,
            category="llm",
            reason=text,
            source="llm_service",
            details={
                "non_retryable": bool(non_retryable),
                "failed_calls": 1,
                **({"non_retryable_calls": 1} if non_retryable else {}),
            },
        )
        existing = next((e for e in self._entries if e.get("id") == candidate["id"]), None)
        if existing is not None:
            details = existing.setdefault("details", {})
            details["failed_calls"] = int(details.get("failed_calls", 1)) + 1
            if non_retryable:
                details["non_retryable"] = True
                details["non_retryable_calls"] = int(details.get("non_retryable_calls", 0)) + 1
            return existing
        self._entries.append(candidate)
        return candidate

    def record_llm(self, reason: str, *, non_retryable: bool = False) -> dict:
        with self._lock:
            return copy.deepcopy(self._add_llm_locked(reason, non_retryable=bool(non_retryable)))

    def record(
        self,
        category: str,
        reason: str,
        *,
        engagement_id: str | None = None,
        phase: str | None = None,
        source: str | None = None,
        criticality: str | None = None,
        affects_final_confidence: bool | None = None,
        details: dict | None = None,
    ) -> dict:
        with self._lock:
            eng = str(engagement_id if engagement_id is not None else self._engagement_id)
            normalized = _normalize_degradation_category(category)
            if normalized == "llm":
                details = dict(details or {})
                non_retryable = bool(details.get("non_retryable", False))
                return copy.deepcopy(
                    self._add_llm_locked(reason, non_retryable=non_retryable, engagement_id=eng)
                )
            entry = _make_degradation_entry(
                engagement_id=eng,
                category=normalized,
                reason=reason,
                phase=phase,
                source=source,
                criticality=criticality,
                affects_final_confidence=affects_final_confidence,
                details=details,
            )
            stored = self._record_entry_locked(entry)
            return copy.deepcopy(stored)

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "degraded": self._failed_calls > 0,
                "failed_calls": self._failed_calls,
                "non_retryable": self._non_retryable,
                "reasons": list(self._reasons),
            }

    def entries_snapshot(self, engagement_id: str | None = None) -> list[dict]:
        with self._lock:
            entries = [
                copy.deepcopy(entry)
                for entry in self._entries
                if engagement_id is None
                or not entry.get("engagement_id")
                or entry.get("engagement_id") == str(engagement_id)
            ]
            return entries

    def _rebuild_llm_snapshot_locked(self) -> None:
        llm_entries = [e for e in self._entries if e.get("category") == "llm"]
        if not llm_entries:
            self._failed_calls = 0
            self._non_retryable = 0
            self._reasons = []
            return
        failed = 0
        non_retryable = 0
        reasons: list[str] = []
        for entry in llm_entries:
            details = entry.get("details") if isinstance(entry.get("details"), dict) else {}
            failed += max(1, int(details.get("failed_calls", 1) or 1))
            non_retryable += int(
                details.get(
                    "non_retryable_calls",
                    1 if details.get("non_retryable") else 0,
                )
                or 0
            )
            reason = str(entry.get("reason") or "")
            if reason and reason not in reasons and len(reasons) < 10:
                reasons.append(reason)
        self._failed_calls = failed
        self._non_retryable = non_retryable
        self._reasons = reasons

    def restore(self, engagement_id: str, raw: Any) -> list[dict]:
        with self._lock:
            self._reset_locked()
            self._engagement_id = str(engagement_id or "")
            restored: list[dict] = []
            issues: list[dict] = []

            def issue(category: str, reason: str) -> dict:
                return _make_degradation_entry(
                    engagement_id=self._engagement_id,
                    category=category,
                    reason=reason,
                    source="resume",
                )

            if raw is MISSING_DEGRADATION_LEDGER or raw is None:
                issues.append(issue(
                    "degradation-ledger-missing",
                    "Degradation ledger state is missing from this checkpoint; "
                    "previous degradation history is unknown and cannot be assumed clean.",
                ))
                self._entries = issues
                return copy.deepcopy(self._entries)

            if not isinstance(raw, list):
                issues.append(issue(
                    "degradation-ledger-corrupt",
                    "Degradation ledger state is corrupt (expected a list); "
                    "previous degradation history may be incomplete.",
                ))
                self._entries = issues
                return copy.deepcopy(self._entries)

            invalid = 0
            for item in raw:
                if not isinstance(item, dict):
                    invalid += 1
                    continue
                category_raw = str(item.get("category") or "").strip().lower()
                if category_raw not in _DEGRADATION_ALIASES:
                    invalid += 1
                    continue
                category = _normalize_degradation_category(category_raw)
                reason = item.get("reason")
                source = item.get("source")
                entry_id = item.get("id")
                entry_engagement = item.get("engagement_id")
                created_at = item.get("created_at")
                phase = item.get("phase")
                criticality = item.get("criticality")
                affects = item.get("affects_final_confidence")
                details = item.get("details")
                if (
                    not isinstance(entry_id, str)
                    or not entry_id.strip()
                    or not isinstance(reason, str)
                    or not reason.strip()
                    or not isinstance(source, str)
                    or not source.strip()
                    or not isinstance(entry_engagement, str)
                    or entry_engagement != self._engagement_id
                    or not _parse_iso_timestamp(created_at)
                    or (phase is not None and not isinstance(phase, str))
                    or criticality not in ("critical", "non-critical")
                    or not isinstance(affects, bool)
                    or (details is not None and not isinstance(details, dict))
                ):
                    invalid += 1
                    continue
                rule_criticality, rule_affects, _ = _DEGRADATION_RULES[category]
                if category != "execution" and criticality != rule_criticality:
                    issues.append(issue(
                        "degradation-ledger-corrupt",
                        f"Degradation ledger entry \"{entry_id}\" had inconsistent "
                        f"criticality; restored using its canonical {rule_criticality} classification.",
                    ))
                entry = _make_degradation_entry(
                    engagement_id=self._engagement_id,
                    category=category,
                    reason=reason,
                    phase=phase,
                    source=source,
                    created_at=created_at,
                    criticality=criticality if category == "execution" else rule_criticality,
                    affects_final_confidence=(
                        affects if category == "execution" else rule_affects
                    ),
                    details=details,
                )
                existing = next((e for e in restored if e.get("id") == entry["id"]), None)
                if existing is not None:
                    if existing.get("criticality") != "critical" and entry.get("criticality") == "critical":
                        existing["criticality"] = "critical"
                        existing["affects_final_confidence"] = True
                else:
                    restored.append(entry)

            if invalid > 0:
                issues.append(issue(
                    "degradation-ledger-corrupt",
                    f"Degradation ledger state is corrupt: {invalid} invalid "
                    f"entr{'y was' if invalid == 1 else 'ies were'} ignored; "
                    "previous degradation history may be incomplete.",
                ))

            self._entries = restored + issues
            self._rebuild_llm_snapshot_locked()
            return copy.deepcopy(self._entries)


_TRACKER = _DegradationTracker()


def start_degradation_ledger(engagement_id: str) -> list[dict]:
    """Start a fresh run with a clean durable degradation ledger."""
    return _TRACKER.start(engagement_id)


def restore_degradation_ledger(
    engagement_id: str,
    raw: Any = MISSING_DEGRADATION_LEDGER,
) -> list[dict]:
    """Restore prior degradation entries; missing/corrupt state becomes a limitation."""
    return _TRACKER.restore(engagement_id, raw)


def degradation_ledger(engagement_id: str | None = None) -> list[dict]:
    """Snapshot of the structured degradation ledger for this process."""
    return _TRACKER.entries_snapshot(engagement_id)


def record_degradation(
    category: str,
    reason: str,
    *,
    engagement_id: str | None = None,
    phase: str | None = None,
    source: str | None = None,
    criticality: str | None = None,
    affects_final_confidence: bool | None = None,
    details: dict | None = None,
) -> dict:
    """Record one structured degradation entry in the durable ledger."""
    return _TRACKER.record(
        category,
        reason,
        engagement_id=engagement_id,
        phase=phase,
        source=source,
        criticality=criticality,
        affects_final_confidence=affects_final_confidence,
        details=details,
    )


def record_verification_degradation(
    reason: str,
    *,
    engagement_id: str | None = None,
    phase: str | None = None,
) -> dict:
    """Record a critical verification-stage degradation."""
    return record_degradation(
        "verification",
        reason,
        engagement_id=engagement_id,
        phase=phase,
        source="verification",
    )


def record_phase_degradation(
    phase: str,
    status: str,
    reason: str | None = None,
    *,
    engagement_id: str | None = None,
) -> dict | None:
    """Record a failed/denied/skipped/partial phase with its classification."""
    mapping = {
        "failed": "phase-failed",
        "denied": "phase-denied",
        "skipped": "phase-skipped",
        "partial": "phase-partial",
    }
    normalized = str(status or "").strip().lower()
    category = mapping.get(normalized)
    if category is None:
        return None
    detail = str(reason).strip() if reason else f"Phase {phase} {normalized}"
    return record_degradation(
        category,
        detail,
        engagement_id=engagement_id,
        phase=str(phase or "") or None,
    )


def record_tool_unavailability(
    tools: list[str] | tuple[str, ...],
    *,
    engagement_id: str | None = None,
) -> list[dict]:
    """Record each unavailable tool as a non-critical capability limitation."""
    entries: list[dict] = []
    seen: set[str] = set()
    for tool in tools or []:
        name = str(tool or "").strip()
        if not name or name in seen:
            continue
        seen.add(name)
        entries.append(record_degradation(
            "tool-unavailable",
            f"Tool unavailable at run start: {name}",
            engagement_id=engagement_id,
            source="tool-health",
            details={"tool": name},
        ))
    return entries


def record_llm_failure(reason: str, *, non_retryable: bool | None = None) -> None:
    """Record one LLM fallback/failure. Called by ``LLMService._fallback``."""
    if non_retryable is None:
        lowered = str(reason or "").lower()
        non_retryable = any(marker in lowered for marker in _NON_RETRYABLE_MARKERS)
    _TRACKER.record_llm(reason, non_retryable=bool(non_retryable))


def llm_degradation() -> dict:
    """Snapshot of the process-wide LLM degradation record."""
    return _TRACKER.snapshot()


def reset_llm_degradation() -> None:
    """Clear the process recorder (tests and legacy fresh-run callers)."""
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
    degradation_ledger: list[dict] | None = None,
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
        degradation_ledger: Structured durable degradation entries. When
            supplied, their stored classification and original reasons are
            authoritative instead of reconstructing history from prose.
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
    ledger_entries = [e for e in (degradation_ledger or []) if isinstance(e, dict)]
    handled_ledger: set[int] = set()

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

    ledger_llm = [
        e for e in ledger_entries
        if _normalize_degradation_category(e.get("category", "")) == "llm"
    ]
    # LLM degradation: a fallback is placeholder output, never real analysis.
    if llm.get("degraded") or ledger_llm:
        degraded = True
        detail = "LLM analysis fell back to placeholder output"
        llm_reasons = list(llm.get("reasons") or [])
        if llm_reasons:
            detail += f": {llm_reasons[0]}"
        elif ledger_llm:
            detail += f": {ledger_llm[0].get('reason', 'unknown')}"
        ledger_failed = 0
        for entry in ledger_llm:
            details = entry.get("details") if isinstance(entry.get("details"), dict) else {}
            ledger_failed += max(1, int(details.get("failed_calls", 1) or 1))
        limitations.append(_limitation(
            "llm_unavailable",
            detail,
            failed_calls=max(int(llm.get("failed_calls", 0) or 0), ledger_failed),
            non_retryable=int(llm.get("non_retryable", 0) or 0),
            category="llm",
            criticality="critical",
            affects_final_confidence=True,
        ))
        reasons.append("llm degraded")
        for entry in ledger_llm:
            handled_ledger.add(id(entry))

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

    # Ledger phase entries that describe the same recorded phase row are
    # represented by the phase limitations above, not duplicated.
    phase_ledger_statuses = {
        "phase-failed": {"failed"},
        "phase-denied": {"denied"},
        "phase-skipped": {"skipped", "partial"},
        "phase-partial": {"partial", "skipped"},
    }
    for entry in ledger_entries:
        category = _normalize_degradation_category(entry.get("category", ""))
        wanted = phase_ledger_statuses.get(category)
        if not wanted:
            continue
        phase_name = str(entry.get("phase") or "").strip()
        if not phase_name:
            continue
        if any(
            str(row.get("phase") or "").strip() == phase_name
            and str(row.get("status") or "").strip().lower() in wanted
            for row in phase_results
        ):
            handled_ledger.add(id(entry))

    ledger_tools = [
        e for e in ledger_entries
        if _normalize_degradation_category(e.get("category", "")) == "tool-unavailable"
    ]
    combined_tools: list[str] = []
    for tool in missing_tools:
        if str(tool) not in combined_tools:
            combined_tools.append(str(tool))
    for entry in ledger_tools:
        details = entry.get("details") if isinstance(entry.get("details"), dict) else {}
        tool = str(details.get("tool") or entry.get("phase") or entry.get("reason") or "").strip()
        if tool and tool not in combined_tools:
            combined_tools.append(tool)
    if combined_tools:
        gaps = True
        detail = (
            f"Tools unavailable at run start: {', '.join(combined_tools)}"
            if missing_tools
            else f"Tools unavailable: {', '.join(combined_tools)}"
        )
        tool_extra = (
            {"reasons": [str(e.get("reason") or "") for e in ledger_tools]}
            if ledger_tools else {}
        )
        limitations.append(_limitation(
            "missing_tool",
            detail,
            tools=combined_tools,
            **tool_extra,
        ))
        reasons.append("missing tools")
        for entry in ledger_tools:
            handled_ledger.add(id(entry))

    # Remaining durable degradation entries: preserve their stored classification
    # and original reason. Missing/corrupt ledger state is an explicit evidence
    # limitation (non-critical gap), never an assumption of clean history.
    for entry in ledger_entries:
        if id(entry) in handled_ledger:
            continue
        category = _normalize_degradation_category(entry.get("category", ""))
        rule_criticality, rule_affects, _ = _DEGRADATION_RULES[category]
        stored_criticality = entry.get("criticality")
        if category == "execution" and stored_criticality in ("critical", "non-critical"):
            criticality = str(stored_criticality)
        else:
            criticality = rule_criticality
        affects = bool(entry.get("affects_final_confidence", rule_affects))
        if category != "execution":
            affects = rule_affects
        reason_text = str(entry.get("reason") or entry.get("detail") or "degradation")
        meta = {
            "category": category,
            "criticality": criticality,
            "affects_final_confidence": affects,
            "entry_id": entry.get("id"),
            "phase": entry.get("phase"),
        }
        if category == "verification":
            degraded = True
            limitations.append(_limitation(
                "verification_degraded",
                f"Verification degraded: {reason_text}",
                **meta,
            ))
            reasons.append("verification degraded")
        elif category == "capability-missing":
            gaps = True
            limitations.append(_limitation(
                "capability_missing",
                reason_text,
                **meta,
            ))
            reasons.append("capability omitted")
        elif category in ("degradation-ledger-missing", "degradation-ledger-corrupt"):
            gaps = True
            limitations.append(_limitation(
                category.replace("-", "_"),
                reason_text,
                **meta,
            ))
            reasons.append("degradation history incomplete")
        else:
            if criticality == "critical":
                degraded = True
                reasons.append(f"{category} degraded")
            else:
                gaps = True
                reasons.append(f"{category} limitation")
            kind = "execution_degradation" if category == "execution" else category.replace("-", "_")
            limitations.append(_limitation(kind, reason_text, **meta))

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


# ── WP5: one truthful engagement outcome calculator ───────────────────

class EngagementOutcome(StrEnum):
    """Engagement-level outcome vocabulary (FIVE-MANDATES-PLAN Section 5)."""

    VERIFIED = "verified"
    COMPLETED = "completed"
    PARTIALLY_COMPLETED = "partially_completed"
    BLOCKED = "blocked"
    FAILED = "failed"
    INTERRUPTED = "interrupted"


#: Exit codes for the engagement outcome. Only ``verified`` and ``completed``
#: return success; partial and blocked runs are distinct non-zero codes.
ENGAGEMENT_EXIT_CODES: dict[EngagementOutcome, int] = {
    EngagementOutcome.VERIFIED: 0,
    EngagementOutcome.COMPLETED: 0,
    EngagementOutcome.PARTIALLY_COMPLETED: 6,
    EngagementOutcome.BLOCKED: 5,
    EngagementOutcome.FAILED: 1,
    EngagementOutcome.INTERRUPTED: 130,
}
PARTIALLY_COMPLETED_EXIT_CODE = 6
BLOCKED_EXIT_CODE = 5
ENGAGEMENT_OUTCOME_POLICY_VERSION = "argus.engagement_outcome.v1"

_SETTLED_OBJECTIVE_STATES = frozenset(
    {"verified", "satisfied", "completed", "done", "closed", "settled"}
)
_OPEN_WORK_STATES = frozenset(
    {
        "ready",
        "pending",
        "running",
        "claimed",
        "in_progress",
        "retrying",
        "queued",
        "created",
        "blocked",
    }
)


def _eng_text(value: Any, limit: int = 400) -> str:
    return " ".join(str(value or "").split())[:limit]


def _eng_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"1", "true", "yes", "valid"}


def _eng_facts_digest(facts: dict[str, Any]) -> str:
    canonical = json.dumps(facts, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def calculate_engagement_outcome(
    facts: dict[str, Any] | None = None,
    *,
    now: str | None = None,
) -> dict[str, Any]:
    """Derive the one truthful engagement outcome from recorded facts.

    The caller never supplies a final outcome label: only facts are accepted.
    A ``status``/``outcome`` key in the facts mapping is deliberately ignored.
    See Section 5 of ``docs/FIVE-MANDATES-PLAN.md`` for the vocabulary.
    """
    source = dict(facts or {})
    stamp = str(now or datetime.now(UTC).isoformat())
    reasons: list[str] = []
    unresolved: list[str] = []
    required_outcomes = [
        dict(item)
        for item in (source.get("required_outcomes") or [])
        if isinstance(item, dict)
    ]
    objectives = [
        dict(item) for item in (source.get("objectives") or []) if isinstance(item, dict)
    ]
    objectives_by_id = {
        _eng_text(item.get("id")): item for item in objectives if item.get("id")
    }
    work_items = [
        dict(item)
        for item in (source.get("work_items") or [])
        if isinstance(item, dict)
    ]
    proof_checks = [
        dict(item) for item in (source.get("proof_checks") or []) if isinstance(item, dict)
    ]
    blockers = [
        dict(item) for item in (source.get("blockers") or []) if isinstance(item, dict)
    ]

    digest = _eng_facts_digest(source)
    base = {
        "policy_version": ENGAGEMENT_OUTCOME_POLICY_VERSION,
        "timestamp": stamp,
        "input_digest": digest,
        "unresolved_outcome_ids": unresolved,
        "reasons": reasons,
    }

    def finish(outcome: EngagementOutcome, **extra: Any) -> dict[str, Any]:
        return {
            **base,
            "outcome": outcome.value,
            "exit_code": ENGAGEMENT_EXIT_CODES[outcome],
            **extra,
        }

    # Execution states are kept separate from engagement outcome.
    if _eng_bool(source.get("persistence_failed")):
        reasons.append("persistence_failed")
        return finish(
            EngagementOutcome.FAILED, exit_code=PERSISTENCE_FAILED_EXIT_CODE
        )
    if _eng_bool(source.get("authorization_refused")):
        reasons.append("authorization_refused")
        return finish(
            EngagementOutcome.FAILED, exit_code=AUTHORIZATION_REFUSED_EXIT_CODE
        )
    if _eng_bool(source.get("interrupted")):
        reasons.append("interrupted")
        return finish(EngagementOutcome.INTERRUPTED)
    if _eng_bool(source.get("execution_failed")):
        reasons.append("execution_failed")
        return finish(EngagementOutcome.FAILED)

    goal = source.get("goal")
    if not isinstance(goal, dict) or not required_outcomes:
        reasons.append("objective_contract_missing")
        return finish(EngagementOutcome.PARTIALLY_COMPLETED)

    required = [item for item in required_outcomes if item.get("required", True)]
    if not required:
        reasons.append("objective_contract_missing")
        return finish(EngagementOutcome.PARTIALLY_COMPLETED)

    unresolved_required: list[dict[str, Any]] = []
    proof_required = False
    all_proof_valid = True
    for outcome in required:
        outcome_id = _eng_text(
            outcome.get("id") or outcome.get("outcome_id") or outcome.get("description"),
            200,
        )
        mode = _eng_text(
            outcome.get("acceptance_mode") or outcome.get("mode") or "coverage", 32
        ).lower()
        is_proof = mode == "proof"
        if is_proof:
            proof_required = True
        linked_ids = [
            _eng_text(item, 200)
            for item in (outcome.get("objective_ids") or [])
            if _eng_text(item, 200)
        ]
        linked = [objectives_by_id[item] for item in linked_ids if item in objectives_by_id]
        if linked:
            objectives_settled = all(
                _eng_text(item.get("status"), 40).lower() in _SETTLED_OBJECTIVE_STATES
                for item in linked
            )
        else:
            # An outcome without linked objectives can still carry a recorded
            # settled fact from a concrete coverage run.
            objectives_settled = _eng_bool(outcome.get("settled"))

        proof_valid = False
        if is_proof:
            checks = [
                item
                for item in proof_checks
                if _eng_text(item.get("outcome_id"), 200) == outcome_id
                or _eng_text(item.get("objective_id"), 200) in linked_ids
                or (
                    not item.get("outcome_id")
                    and not item.get("objective_id")
                    and _eng_text(item.get("id"), 200) == outcome_id
                )
            ]
            proof_valid = bool(checks) and all(_eng_bool(item.get("valid")) for item in checks)
            if not proof_valid:
                all_proof_valid = False

        settled = objectives_settled and (proof_valid if is_proof else True)
        if not settled:
            unresolved_required.append(outcome)
            if outcome_id:
                unresolved.append(outcome_id)

    # Required work that is still open prevents a terminal completion claim.
    open_required_work = []
    for item in work_items:
        if item.get("required") is False:
            continue
        status = _eng_text(item.get("status"), 40).lower()
        if status not in _OPEN_WORK_STATES:
            continue
        open_required_work.append(item)

    if not unresolved_required and not open_required_work:
        if proof_required:
            if not all_proof_valid:
                reasons.append("proof_not_valid")
                return finish(EngagementOutcome.PARTIALLY_COMPLETED)
            return finish(EngagementOutcome.VERIFIED)
        return finish(EngagementOutcome.COMPLETED)

    # Valid external blockers only produce ``blocked`` when no viable work
    # remains. Budget, time and model failures stay partial.
    valid_blocker_for_unresolved = False
    blocker_targets: set[str] = set()
    for blocker in blockers:
        valid = blocker.get("valid")
        if valid is None:
            valid = (
                bool(_eng_text(blocker.get("code"), 80))
                and bool(_eng_text(blocker.get("observed_evidence"), 500))
                and bool(_eng_text(blocker.get("unblock_condition"), 300))
                and _eng_text(blocker.get("status"), 30).lower()
                not in {"resolved", "closed"}
            )
        if not _eng_bool(valid):
            continue
        target = _eng_text(
            blocker.get("outcome_id") or blocker.get("objective_id"), 200
        )
        if target:
            blocker_targets.add(target)
    if unresolved_required:
        # ``blocked`` means every unsettled required outcome is held by a valid
        # external precondition. One blocked outcome plus another unblocked
        # outcome is only partially completed.
        valid_blocker_for_unresolved = all(
            (_eng_text(item.get("id"), 200) in blocker_targets)
            or any(
                _eng_text(oid, 200) in blocker_targets
                for oid in (item.get("objective_ids") or [])
            )
            for item in unresolved_required
        )
    viable_work = any(
        _eng_bool(item.get("viable", True))
        and _eng_text(item.get("status"), 40).lower()
        in (_OPEN_WORK_STATES - {"blocked"})
        for item in open_required_work
    )
    if valid_blocker_for_unresolved and not viable_work:
        reasons.append("valid_blocker")
        return finish(EngagementOutcome.BLOCKED)

    if unresolved_required:
        reasons.append("required_outcome_unresolved")
    if open_required_work:
        reasons.append("required_work_open")
    return finish(EngagementOutcome.PARTIALLY_COMPLETED)


def _outcome_snapshot_row(row: dict[str, Any]) -> dict[str, Any]:
    def _load(value: Any, default: Any) -> Any:
        if isinstance(value, (dict, list)):
            return value
        if not value:
            return default
        try:
            parsed = json.loads(str(value))
        except (TypeError, ValueError):
            return default
        return parsed if isinstance(parsed, type(default)) else default

    return {
        "snapshot_id": row.get("snapshot_id", ""),
        "engagement_id": row.get("engagement_id", ""),
        "outcome": row.get("outcome", ""),
        "policy_version": row.get("policy_version", ""),
        "input_digest": row.get("input_digest", ""),
        "unresolved_outcome_ids": _load(row.get("unresolved_outcome_ids"), []),
        "reasons": _load(row.get("reasons"), []),
        "facts": _load(row.get("facts"), {}),
        "created_at": row.get("created_at", ""),
    }


def store_engagement_outcome(
    engagement_id: str,
    facts: dict[str, Any],
    *,
    now: str | None = None,
    db_path: Any = None,
    force: bool = False,
) -> dict[str, Any]:
    """Calculate and persist the outcome, replacing a changed previous result.

    Recomputes every time; a new snapshot is written when the input digest
    changes (or ``force``). Returns the calculated outcome with ``snapshot_id``.
    """
    from supervision.store import dump_json, new_id, now_iso, store_for

    engagement = str(engagement_id or "").strip()
    if not engagement:
        raise ValueError("engagement_id is required")
    outcome = calculate_engagement_outcome(facts, now=now)
    store = store_for(db_path, create=True)
    with store.tx() as db:
        latest = db.one(
            "SELECT * FROM engagement_outcome_snapshots WHERE engagement_id = ? "
            "ORDER BY created_at DESC LIMIT 1",
            (engagement,),
        )
        if (
            latest
            and not force
            and str(latest.get("input_digest") or "") == outcome["input_digest"]
            and str(latest.get("policy_version") or "") == outcome["policy_version"]
        ):
            stored = _outcome_snapshot_row(latest)
            return {**outcome, "snapshot_id": stored["snapshot_id"]}
        snapshot_id = new_id("outcome")
        row = {
            "snapshot_id": snapshot_id,
            "engagement_id": engagement,
            "outcome": outcome["outcome"],
            "policy_version": outcome["policy_version"],
            "input_digest": outcome["input_digest"],
            "unresolved_outcome_ids": dump_json(outcome["unresolved_outcome_ids"]),
            "reasons": dump_json(outcome["reasons"]),
            "facts": dump_json(facts),
            "created_at": outcome["timestamp"],
        }
        db.insert("engagement_outcome_snapshots", row)
    return {**outcome, "snapshot_id": snapshot_id}


def latest_engagement_outcome(
    engagement_id: str, *, db_path: Any = None
) -> dict[str, Any] | None:
    """Read the latest stored calculated outcome snapshot."""
    from supervision.store import store_for

    engagement = str(engagement_id or "").strip()
    if not engagement:
        return None
    try:
        store = store_for(db_path, create=False)
        with store.tx() as db:
            row = db.one(
                "SELECT * FROM engagement_outcome_snapshots WHERE engagement_id = ? "
                "ORDER BY created_at DESC LIMIT 1",
                (engagement,),
            )
    except Exception:
        return None
    if not row:
        return None
    snapshot = _outcome_snapshot_row(row)
    return {
        **snapshot,
        "exit_code": engagement_outcome_exit_code(snapshot["outcome"]),
    }


def engagement_outcome_exit_code(outcome: str) -> int:
    try:
        return ENGAGEMENT_EXIT_CODES[EngagementOutcome(str(outcome).strip().lower())]
    except ValueError:
        return 1


def collect_engagement_outcome_facts(
    engagement_id: str, *, db_path: Any = None
) -> dict[str, Any]:
    """Read recorded facts for the outcome calculator from the existing stores.

    Only reads existing tables; legacy rows without a goal/contract produce the
    ``objective_contract_missing`` partial outcome rather than an inferred
    completion claim.
    """
    from supervision.store import list_of_strings, load_json, store_for

    engagement = str(engagement_id or "").strip()
    if not engagement:
        return {"goal": None, "required_outcomes": []}
    try:
        store = store_for(db_path, create=False)
    except Exception:
        return {"goal": None, "required_outcomes": []}
    with store.tx() as db:
        goal_row = db.one(
            "SELECT * FROM engagement_goals WHERE engagement_id = ?", (engagement,)
        )
        objective_rows = db.execute(
            "SELECT * FROM investigation_objectives WHERE engagement_id = ?",
            (engagement,),
        ) or []
        try:
            work_rows = db.execute(
                "SELECT task_id, objective_id, status, work_kind FROM coord_tasks "
                "WHERE engagement_id = ?",
                (engagement,),
            ) or []
        except Exception:
            work_rows = []
        try:
            blocker_rows = db.execute(
                "SELECT * FROM work_item_blockers WHERE engagement_id = ? "
                "AND status = 'open'",
                (engagement,),
            ) or []
        except Exception:
            blocker_rows = []

    goal = None
    required_outcomes: list[dict[str, Any]] = []
    if goal_row:
        goal = {
            "original_objective": goal_row.get("original_objective", ""),
            "contract_version": goal_row.get("contract_version", "legacy.v0"),
        }
        raw = load_json(goal_row.get("required_outcomes"), [])
        if isinstance(raw, list):
            required_outcomes = [item for item in raw if isinstance(item, dict)]

    objectives = []
    proof_checks = []
    for row in objective_rows:
        status = str(row.get("status") or "").lower()
        objective_id = str(row.get("id") or "")
        mode = str(row.get("acceptance_mode") or "coverage").lower()
        objectives.append(
            {
                "id": objective_id,
                "status": status,
                "acceptance_mode": mode,
            }
        )
        if status in _SETTLED_OBJECTIVE_STATES:
            # The objective lifecycle gate now requires proof for verified
            # vulnerability/finding objectives; a verified objective is a
            # recorded proof fact for its linked required outcome.
            proof_checks.append(
                {
                    "objective_id": objective_id,
                    "valid": bool(
                        list_of_strings(row.get("evidence_refs"))
                        and list_of_strings(row.get("verification_refs"))
                    ),
                }
            )

    work_items = [
        {
            "id": str(row.get("task_id") or ""),
            "objective_id": str(row.get("objective_id") or ""),
            "status": str(row.get("status") or ""),
            "required": True,
        }
        for row in work_rows
    ]
    blockers = []
    from supervision.contract import validate_blocker

    for row in blocker_rows:
        raw = dict(row)
        raw["evidence_refs"] = load_json(row.get("evidence_refs"), [])
        try:
            validate_blocker(raw)
            valid = True
        except Exception:
            valid = False
        blockers.append(
            {
                "objective_id": str(row.get("objective_id") or ""),
                "code": str(row.get("code") or ""),
                "observed_evidence": str(row.get("observed_evidence") or ""),
                "unblock_condition": str(row.get("unblock_condition") or ""),
                "status": str(row.get("status") or "open"),
                "valid": valid,
            }
        )
    return {
        "goal": goal,
        "required_outcomes": required_outcomes,
        "objectives": objectives,
        "work_items": work_items,
        "proof_checks": proof_checks,
        "blockers": blockers,
    }
