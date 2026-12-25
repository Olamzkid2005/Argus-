"""Convert verification outcomes into SPEC submissions.

This module does not own a learning path. It only classifies one verification
pass and builds the ``OutcomeSubmission`` records that
``EngagementIntelligenceRuntime`` hands to the existing ``SpecService``.

The gate stays with the SPEC learner. This module never decides that a result
is verified:

* a finding whose canonical verifier record is present is converted into a
  candidate experience; the learner still checks the persisted
  ``verification_results`` row, contract, verifier identity and evidence;
* a failed or contradictory verification becomes diagnostic history;
* an inconclusive or non-canonical result is kept as history only, never as a
  reusable procedure.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from spec.models import EnvironmentProfile, ProcedureStep

logger = logging.getLogger(__name__)

_VERIFIED = frozenset(
    {"verified", "reproduced", "confirmed", "success", "true", "passed"}
)
_FAILED = frozenset(
    {
        "failed",
        "failure",
        "rejected",
        "refuted",
        "not_reproduced",
        "not reproduced",
        "false_positive",
        "contradictory",
        "contradiction",
        "error",
    }
)
_INCONCLUSIVE = frozenset(
    {"inconclusive", "unknown", "partial", "partially_verified", "unsupported"}
)
#: A result that was not evaluated is not evidence either way.
_NOT_EVALUATED = frozenset({"", "pending", "queued", "not_started"})
#: Replan outcomes that mean a tool was never actually attempted.
_NOT_ATTEMPTED = frozenset(
    {
        "unauthorized",
        "denied",
        "forbidden",
        "policy_denied",
        "scope_error",
        "skipped",
        "not_installed",
        "unavailable",
        "tool_unavailable",
        "blocked",
    }
)

_EVIDENCE_KEYS = (
    "evidence_refs",
    "proof_evidence_refs",
    "proof_control_refs",
    "control_refs",
    "artifact_refs",
)


def _norm(value: Any) -> str:
    raw = getattr(value, "value", value)
    return str(raw or "").strip().lower().replace(" ", "_")


def _text(value: Any) -> str:
    return str(value or "").strip()


def _string_list(value: Any) -> list[str]:
    if value in (None, ""):
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, Mapping):
        return [str(value)] if value else []
    if not isinstance(value, (list, tuple, set)):
        return [str(value)]
    result: list[str] = []
    for item in value:
        if isinstance(item, Mapping):
            item = item.get("path") or item.get("ref") or item.get("id")
        text = _text(item)
        if text and text not in result:
            result.append(text)
    return result


def _evidence_refs(finding: Mapping[str, Any]) -> list[str]:
    verification = finding.get("verification")
    if not isinstance(verification, Mapping):
        verification = {}
    evidence = finding.get("evidence")
    if not isinstance(evidence, Mapping):
        evidence = {}
    refs: list[str] = []
    for source in (verification, finding, evidence):
        for key in _EVIDENCE_KEYS:
            for ref in _string_list(source.get(key)):
                if ref not in refs:
                    refs.append(ref)
    return refs


def _finding_outcome(finding: Mapping[str, Any]) -> str:
    """Classify one finding's verification without upgrading an unknown status.

    An explicit failure wins over a stale optimistic flag. Otherwise a finding
    with ``_verified=True`` and a persisted ``not_reproduced`` row would be
    sent as a verified candidate, skipped for missing proof, and its useful
    failure history would be lost.
    """
    verification = finding.get("verification")
    if not isinstance(verification, Mapping):
        verification = {}
    raw = _norm(
        verification.get("status")
        or verification.get("proof_status")
        or finding.get("verification_status")
        or finding.get("proof_status")
        or finding.get("status")
    )
    # A blocked or skipped tool was never attempted: no evidence either way.
    if raw in _NOT_ATTEMPTED:
        return ""
    if raw in _FAILED:
        return "failed"
    if finding.get("_verified") is True or verification.get("verified") is True:
        # Keep an optimistic flag as a candidate even when the status is
        # missing. The runtime skips it for lack of canonical proof, which is
        # visible history; silently ignoring it would hide the bad claim.
        return "verified"
    if raw in _NOT_EVALUATED:
        return ""
    if raw in _VERIFIED:
        return "verified"
    if raw in _INCONCLUSIVE:
        return "inconclusive"
    return ""


def _canonical_proof(finding: Mapping[str, Any]) -> dict[str, Any] | None:
    """Return the canonical verifier block, or None when it is incomplete.

    The presence of the block does not make a finding verified: the learner
    re-reads the persisted verification row and validates it. This only stops
    metadata-only or scanner-reported results from being sent as candidates.
    """
    verification = finding.get("verification")
    if not isinstance(verification, Mapping):
        verification = {}
    evidence = finding.get("evidence")
    if not isinstance(evidence, Mapping):
        evidence = {}

    def pick(*keys: str) -> str:
        # The canonical verification agent writes its proof block into the
        # finding's ``evidence``; the HTTP verifier writes it into
        # ``verification``. Read both, but only after the outcome was already
        # classified as verified, so a scanner's evidence dictionary cannot
        # create a verification on its own.
        for source in (verification, finding, evidence):
            for key in keys:
                value = _text(source.get(key))
                if value:
                    return value
        return ""

    # The proof block must state its own status. Never synthesize
    # "reproduced" from a verified flag: the persisted verification row is
    # the authority, and this structure only describes what to look up.
    proof_status = _norm(pick("proof_status"))
    block = {
        "proof_status": proof_status,
        "verification_result_id": pick(
            "verification_result_id", "result_id", "verification_id"
        ),
        "contract_id": pick(
            "verification_contract_id", "contract_id", "verification_contract"
        ),
        "contract_version": pick(
            "verification_contract_version", "contract_version"
        ),
        "verifier_id": pick("verifier_id", "verifier"),
        "verifier_version": pick("verifier_version"),
        "timestamp": pick(
            "verification_timestamp", "verified_at", "timestamp"
        ),
        "evidence_refs": _evidence_refs(finding),
    }
    required = (
        "verification_result_id",
        "contract_id",
        "contract_version",
        "verifier_id",
        "verifier_version",
    )
    if proof_status != "reproduced" or not block["evidence_refs"]:
        return None
    if any(not block[key] for key in required):
        return None
    real_http = finding.get("real_http")
    if real_http is None:
        real_http = verification.get("real_http")
    if real_http is None:
        real_http = evidence.get("real_http")
    block["real_http"] = real_http is True
    return block


@dataclass(frozen=True)
class InvestigationAttempt:
    """One evaluated attempt that can become experience or diagnostic history."""

    outcome: str  # verified | failed | inconclusive
    objective: str = ""
    category: str = ""
    tool: str = ""
    phase: str = ""
    finding_id: str = ""
    evidence_refs: tuple[str, ...] = ()
    reason: str = ""
    hypothesis: str = ""
    proof: Mapping[str, Any] = field(default_factory=dict)

    def key(self) -> str:
        # One attempt per finding, tool and phase. The outcome is not part of
        # the identity: two observers of the same attempt must collapse to the
        # strongest evidence, not become a verified and a failed submission.
        return "|".join(
            (
                self.finding_id,
                self.tool.lower(),
                self.phase.lower(),
            )
        )

    @property
    def is_verified(self) -> bool:
        return self.outcome == "verified"

    @property
    def rank(self) -> int:
        """Prefer canonical proof, then an unproven verified claim, then failure."""
        if self.is_verified:
            return 3 if self.proof else 2
        return 1 if self.outcome == "failed" else 0


@dataclass
class LearningReport:
    """What one verification pass handed to SPEC, for the phase result."""

    attempted: int = 0
    submitted: int = 0
    accepted: int = 0
    #: Asynchronous submissions accepted by the queue but not yet learned.
    queued: int = 0
    verified: int = 0
    diagnostics: int = 0
    skipped: int = 0
    reason: str = ""
    decisions: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempted": self.attempted,
            "submitted": self.submitted,
            "accepted": self.accepted,
            "queued": self.queued,
            "verified_submissions": self.verified,
            "diagnostic_submissions": self.diagnostics,
            "skipped": self.skipped,
            "reason": self.reason,
            "decisions": list(self.decisions[:50]),
        }


def outcome_attempts(
    *,
    findings: Iterable[Mapping[str, Any]] = (),
    decisions: Iterable[Mapping[str, Any]] = (),
    objective: str = "",
) -> list[InvestigationAttempt]:
    """Collect distinct evaluated attempts from one verification pass."""
    attempts: list[InvestigationAttempt] = []
    # A finding can appear twice: once with the legacy verification payload
    # and once from the canonical verification agent. Keep the attempt that
    # carries the verifier record; never let the weaker copy win.
    positions: dict[str, int] = {}

    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        outcome = _finding_outcome(finding)
        if not outcome:
            continue
        verification = finding.get("verification")
        if not isinstance(verification, Mapping):
            verification = {}
        tool = _text(
            finding.get("source_tool")
            or finding.get("tool")
            or verification.get("source_tool")
        )
        finding_id = _text(
            finding.get("finding_id")
            or finding.get("id")
            or verification.get("finding_id")
        )
        category = _text(
            finding.get("type")
            or finding.get("finding_type")
            or verification.get("type")
            or tool
        )
        attempt = InvestigationAttempt(
            outcome=outcome,
            objective=_text(objective or finding.get("objective")),
            category=category,
            tool=tool,
            phase=_text(finding.get("phase") or verification.get("phase")),
            finding_id=finding_id,
            evidence_refs=tuple(_evidence_refs(finding)),
            reason=_text(
                finding.get("verification_reason")
                or verification.get("reason")
                or finding.get("error")
            ),
            hypothesis=_text(
                finding.get("failed_assumption")
                or finding.get("assumption")
            ),
            proof=_canonical_proof(finding) or {},
        )
        key = attempt.key()
        position = positions.get(key)
        if position is not None:
            if attempt.rank > attempts[position].rank:
                attempts[position] = attempt
            continue
        positions[key] = len(attempts)
        attempts.append(attempt)

    # A replan decision records the approach that failed even when the
    # finding list has no per-tool detail for it.
    for decision in decisions:
        if not isinstance(decision, Mapping):
            continue
        if _text(decision.get("action")) not in ("replan", "blocked"):
            continue
        event = decision.get("event")
        if not isinstance(event, Mapping):
            continue
        event_outcome = _norm(event.get("outcome"))
        if event_outcome in ("confirmed", "verified", "success"):
            continue
        if event_outcome in _NOT_ATTEMPTED:
            continue
        tool = _text(event.get("tool"))
        if not tool:
            continue
        outcome = "failed" if event_outcome in _FAILED else "inconclusive"
        attempt = InvestigationAttempt(
            outcome=outcome,
            objective=_text(objective),
            category=_text(event.get("category") or tool),
            tool=tool,
            phase=_text(event.get("phase")),
            finding_id=_text(event.get("finding_id") or event.get("task_id")),
            evidence_refs=tuple(_string_list(event.get("evidence_refs"))),
            reason=_text(decision.get("reason")),
            hypothesis=_text(event.get("failed_assumption")),
        )
        key = attempt.key()
        position = positions.get(key)
        if position is not None:
            if attempt.rank > attempts[position].rank:
                attempts[position] = attempt
            continue
        positions[key] = len(attempts)
        attempts.append(attempt)
    return attempts


def build_submission(
    engagement_id: str,
    attempt: InvestigationAttempt,
    environment: EnvironmentProfile,
    *,
    objective: str = "",
) -> Any:
    """Build the SPEC submission for one attempt. The learner still gates it."""
    from spec.learner import OutcomeSubmission

    resolved_objective = (
        attempt.objective
        or _text(objective)
        or (f"test {attempt.category}" if attempt.category else "")
        or f"run {attempt.tool}"
    )
    stage = attempt.phase or "verification"
    material = f"{attempt.key()}|{resolved_objective}".encode()
    action_id = hashlib.sha256(material).hexdigest()[:32]
    proof = attempt.proof
    verified = attempt.is_verified and bool(proof)
    return OutcomeSubmission(
        engagement_id=engagement_id,
        action_id=action_id,
        category=attempt.category or attempt.tool,
        objective=resolved_objective,
        tool=attempt.tool,
        tool_sequence=[attempt.tool] if attempt.tool else [],
        steps=[
            ProcedureStep(
                stage=stage,
                tool=attempt.tool,
                expected_observation=(
                    f"independently reproduce {attempt.category or attempt.tool}"
                ),
            )
        ],
        rationale=(
            attempt.hypothesis
            or (
                "independent verification of the reported finding"
                if verified
                else attempt.reason
                or "the verification did not establish the finding"
            )
        ),
        expected_result="independent reproduction of the finding",
        environment=environment,
        proof_status=str(proof.get("proof_status") or "") if verified else "",
        verification_contract_id=str(proof.get("contract_id") or "")
        if verified
        else "",
        verification_contract_version=str(
            proof.get("contract_version") or ""
        )
        if verified
        else "",
        verifier_id=str(proof.get("verifier_id") or "") if verified else "",
        verifier_version=str(proof.get("verifier_version") or "")
        if verified
        else "",
        verification_timestamp=str(proof.get("timestamp") or "")
        if verified
        else "",
        verification_result_id=str(
            proof.get("verification_result_id") or ""
        )
        if verified
        else "",
        source_tool=attempt.tool,
        real_http=bool(proof.get("real_http")) if verified else None,
        evidence_refs=list(attempt.evidence_refs),
        evidence_engagement_id=engagement_id,
        independently_verified=verified,
        actual_result=(
            f"verification outcome: {attempt.outcome}"
            + (f"; {attempt.reason}" if attempt.reason else "")
        )[:1000],
        error="" if verified else attempt.reason or attempt.outcome,
        failed=attempt.outcome == "failed",
        # A failed verification is not proof that a procedure step is broken.
        # Keep the diagnostic, but never stale a matching success from an
        # unrelated failed scan.
        failure_kind="" if verified else "verification",
    )


def replan_decisions_to_events(
    rows: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Adapt persisted supervision replan rows to learner decision events.

    A ``replan_decisions`` row stores the replaced approach in
    ``failed_strategy`` (including observed ``failed_tools`` when available)
    and the trigger in ``trigger_reason``. The SPEC learner's decision contract
    expects ``{action, reason, event}`` with one concrete failed tool per
    event, so each row expands into one decision per attributable failed tool.
    Rows with no attributable tool are skipped: there is no observed
    unsuccessful action to remember. Already-normalized decision events pass
    through unchanged.
    """
    decisions: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        if _text(row.get("action")) in ("replan", "blocked") and isinstance(
            row.get("event"), Mapping
        ):
            decisions.append(dict(row))
            continue
        decision_id = _text(row.get("id") or row.get("decision_id"))
        if not decision_id:
            continue
        failed = row.get("failed_strategy")
        if not isinstance(failed, Mapping):
            failed = {}
        tools = _string_list(failed.get("failed_tools")) or _string_list(
            failed.get("tools")
        )
        if not tools:
            continue
        outcome = _norm(row.get("outcome"))
        action = "blocked" if outcome == "blocked" else "replan"
        reason = _text(
            row.get("trigger_reason")
            or row.get("reason")
            or f"strategy replan: {outcome or 'stagnation'}"
        )
        evidence_refs = _string_list(row.get("evidence_refs"))
        phase = _text(failed.get("phase") or failed.get("domain") or "replan")
        category = _text(failed.get("domain") or failed.get("strategy_key") or "")
        assumption = _text(
            failed.get("hypothesis")
            or failed.get("methodology")
            or failed.get("name")
            or failed.get("strategy_key")
        )
        for tool in tools:
            decisions.append(
                {
                    "action": action,
                    "reason": reason,
                    "event": {
                        "outcome": "failed",
                        "tool": tool,
                        "phase": phase,
                        "finding_id": decision_id,
                        "task_id": _text(row.get("task_id")),
                        "failed_assumption": assumption,
                        "evidence_refs": list(evidence_refs),
                        "category": category or tool,
                        "replan_decision_id": decision_id,
                    },
                }
            )
    return decisions


__all__ = [
    "InvestigationAttempt",
    "LearningReport",
    "build_submission",
    "outcome_attempts",
    "replan_decisions_to_events",
]
