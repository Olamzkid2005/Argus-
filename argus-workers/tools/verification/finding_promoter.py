"""Promote or reject findings based on verification evidence (P6).

A finding reaches ``CONFIRMED`` only through all six conditions P6 requires:

1. an independent reproduction was observed (``reproduced is True``);
2. the applicable *versioned contract* ran — passed as a
   :class:`tools.verification.contracts.VerificationContract`, never as a bare
   string a scanner could invent;
3. the contract's verifier identity and version match the contract;
4. at least one evidence reference or control comparison was captured;
5. the promotion records the contract/verifier provenance on the finding, so the
   persisted row can be audited later; and
6. the proof is not blocked, inconclusive, unsupported or negative.

Confidence may prioritise verification, but it can never establish proof. A
caller that merely sets ``reproduced=True`` — a scanner's self-report — has not
reproduced anything and stops at ``PENDING``.
"""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime

from tools.verification.contracts import (
    VerificationContract,
    catalogue_mismatch,
    check_contract_passed,
)
from tools.verification.proof_status import (
    ProofResult,
    ProofStatus,
    proof_status_for,
)

logger = logging.getLogger(__name__)

#: Implementations this promoter accepts. The Python promoter is used by the
#: worker verification path; a TypeScript contract is not a Python pass.
_PYTHON_IMPLEMENTATION = "python"

#: A CVE identifier as it appears in a contract id, category or alias.
_CVE_TOKEN_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

#: Proof statuses that are not negatives: a blocked, unsupported or
#: inconclusive verification established nothing either way, so a low
#: confidence score must not turn it into a rejection.
_NON_NEGATIVE_PROOF = frozenset(
    {ProofStatus.BLOCKED, ProofStatus.UNSUPPORTED, ProofStatus.INCONCLUSIVE}
)


def _contract_cve_targets(contract: VerificationContract) -> tuple[str, ...]:
    """CVE identifiers the contract itself declares a procedure for.

    Only the contract says what a verification proves. A generic contract such
    as ``sql-injection-differential-response`` names no CVE, so it can never
    verify one however the finding was labelled.
    """
    found: list[str] = []
    for label in (contract.contract_id, contract.category, *contract.aliases):
        for match in _CVE_TOKEN_RE.finditer(str(label or "")):
            cve = match.group(0).upper()
            if cve not in found:
                found.append(cve)
    return tuple(found)


def _record_cve_associations(
    evidence: dict, *, contract: VerificationContract, proof: ProofResult
) -> None:
    """Record this run's evidence-to-CVE association for a CVE-specific contract.

    The verifier is the only component allowed to write
    ``evidence.cve_evidence``: it names the artifacts *this run* captured, so
    :func:`detection.cve.cve_verification_allowed` can tell a real CVE-specific
    reproduction from scanner- or LLM-supplied metadata. The block is replaced
    rather than merged, so an association left by another run cannot be reused
    to confirm a CVE this verification did not test.

    A contract that names no CVE writes nothing — it drops any association a
    previous run left behind — which leaves any CVE the finding carries
    unverified and the row at ``PENDING``.
    """
    from detection.cve import CVE_EVIDENCE_KEY

    targets = _contract_cve_targets(contract)
    if not targets:
        # This run tested no CVE. Anything a previous run associated stays out
        # of the current proof, so a persisted row cannot claim a CVE was
        # verified by a procedure that did not test it.
        evidence.pop(CVE_EVIDENCE_KEY, None)
        return
    recorded_at = datetime.now(UTC).isoformat()
    refs = [*proof.evidence_refs, *proof.control_refs]
    evidence[CVE_EVIDENCE_KEY] = [
        {
            "cve_id": cve,
            "contract_id": proof.contract_id,
            "contract_version": proof.contract_version,
            "verifier_id": proof.verifier_id,
            "verifier_version": proof.verifier_version,
            "generated_by": proof.verifier_id,
            "evidence_refs": refs,
            "recorded_at": recorded_at,
        }
        for cve in targets
    ]


def promote_finding(
    finding: dict,
    confidence: float,
    reproduced: bool | None,
    *,
    completed: bool = True,
    supported: bool = True,
    blocked: bool = False,
    inconclusive: bool = False,
    evidence_refs: list[str] | tuple[str, ...] = (),
    control_refs: list[str] | tuple[str, ...] = (),
    error: str | None = None,
    blocked_reason: str = "",
    contract: VerificationContract | None = None,
    verifier_version: str = "",
    repo_proof: dict | None = None,
    real_http: bool | None = None,
    verification_result_id: str | None = None,
    engagement_id: str | None = None,
    verification_lookup=None,
) -> dict:
    """Update a finding's status based on a contract-backed verification.

    The finding always carries an explicit ``proof_status`` from the shared
    vocabulary, with the evidence/control references and, when the verification
    could not complete, the verifier's error. ``confidence`` never decides the
    proof claim by itself: a high score without a reproduction is only
    ``suspected``.

    Args:
        finding: The finding dict being promoted.
        confidence: Graded confidence, used only to prioritise or reject.
        reproduced: ``True``/``False`` from the verifier, ``None`` when it
            produced no reproduction signal.
        completed: ``False`` when a step failed or timed out.
        supported: ``False`` when no real verifier exists for the issue type.
        blocked: ``True`` when authorization/scope/policy stopped the check.
        inconclusive: ``True`` when the check completed but could not establish
            either outcome; never treated as a negative.
        evidence_refs: Captured artifact paths the verifier produced.
        control_refs: Captured control comparisons.
        error: The verifier's failure detail, preserved for audit.
        blocked_reason: Why verification could not proceed.
        contract: The versioned contract that actually ran. Required for
            confirmation; a string id is not enough.
        verifier_version: The verifier version that ran. Defaults to the
            contract's declared version when omitted.
        repo_proof: The source-code verification this finding rests on, from
            ``tools.source_context``. When supplied, the finding is also held
            unless the weakness is traceable in the real call flow and was not
            mitigated by an interacting function.
        real_http: Whether the reproduction used a real HTTP client against the
            target. ``False`` (an injected/mocked client) can never confirm;
            ``None`` means the caller did not report it and the existing
            contract checks decide.
        verification_result_id: The authoritative persisted verification
            row that must exist before a finding can become CONFIRMED. When
            ``engagement_id`` is supplied the row is loaded and validated
            through :mod:`spec.verification_authority`; a missing, stale or
            mismatched row leaves the finding at PENDING.
        engagement_id: Engagement the finding and verification belong to.
        verification_lookup: Optional callable returning the persisted row
            (used by callers with an injected repository). Defaults to the
            authoritative loader.

    Returns:
        The updated finding dict (a copy; the input is not mutated).
    """
    updated = dict(finding)
    updated["confidence"] = confidence

    proof = ProofResult(
        status=proof_status_for(
            reproduced=reproduced,
            completed=completed,
            supported=supported,
            blocked=blocked,
            inconclusive=inconclusive,
        ),
        evidence_refs=tuple(evidence_refs),
        control_refs=tuple(control_refs),
        error=error,
        contract_id=contract.contract_id if contract else "",
        contract_version=contract.version if contract else "",
        verifier_id=contract.verifier_id if contract else "",
        verifier_version=(
            verifier_version
            or (contract.verifier_version if contract else "")
        ),
        blocked_reason=blocked_reason,
    )
    updated["proof_status"] = str(proof.status)
    updated["proof_evidence_refs"] = list(proof.evidence_refs)
    updated["proof_control_refs"] = list(proof.control_refs)
    if proof.error:
        updated["proof_error"] = proof.error
    elif "proof_error" in updated:
        updated.pop("proof_error")
    if proof.blocked_reason:
        updated["proof_blocked_reason"] = proof.blocked_reason
    elif "proof_blocked_reason" in updated:
        updated.pop("proof_blocked_reason")
    if contract is not None:
        updated["verification_contract_id"] = proof.contract_id
        updated["verification_contract_version"] = proof.contract_version
        updated["verifier_id"] = proof.verifier_id
        updated["verifier_version"] = proof.verifier_version
        # P6: the timestamp is part of the audit block, so a persisted proof
        # states when the verifier observed the reproduction.
        updated["verification_timestamp"] = datetime.now(UTC).isoformat()
    if real_http is True:
        # The attestation travels with the proof on the finding itself, so
        # ``evidence_with_proof`` and every persistence boundary can read it.
        updated["real_http"] = True

    contract_error = _confirmation_contract_error(
        proof=proof, contract=contract, verifier_version=proof.verifier_version
    )
    has_auditable_proof = bool(proof.evidence_refs or proof.control_refs)
    repo_error = _repo_proof_error(repo_proof)
    # Missing real-HTTP provenance fails closed. A reproduction only counts when
    # the engine attested that it talked to the target: the truth is stamped on
    # `evidence.real_http`, and a caller's `real_http=True` is a claim that can
    # never override an evidence stamp of False (an injected client). Legacy
    # proofs that carry neither are refused too, so an old shape cannot create a
    # new confirmed finding.
    evidence_real_http = (
        (updated.get("evidence") or {}).get("real_http")
        if isinstance(updated.get("evidence"), dict)
        else None
    )
    # A persisted verification row is always required for confirmation.
    # Omitting both ids used to skip this check and confirm without proof
    # (F-12); the resolver now fails closed on a missing id or engagement.
    authority_error = _authoritative_verification_error(
        finding=finding,
        proof=proof,
        engagement_id=engagement_id,
        verification_result_id=verification_result_id,
        verification_timestamp=str(updated.get("verification_timestamp") or ""),
        lookup=verification_lookup,
    )
    if authority_error is None and verification_result_id:
        updated["verification_result_id"] = str(verification_result_id).strip()
    mocked_error = None
    if real_http is False or evidence_real_http is False:
        mocked_error = (
            "the reproduction used an injected HTTP client, not the real target"
        )
    elif evidence_real_http is True:
        pass  # the engine already attested a real interaction
    elif real_http is True:
        # The attestation is recorded beside the proof, so persistence and the
        # graph can enforce the same requirement from the row alone.
        attestation = dict(updated.get("evidence") or {})
        attestation["real_http"] = True
        updated["evidence"] = attestation
    else:
        mocked_error = (
            "no real-HTTP provenance: the verification did not attest that it "
            "contacted the target"
        )
    if repo_proof is not None:
        # The source references and their conclusions are part of the record,
        # confirmed or not: an incomplete analysis must stay visible on the row
        # rather than disappear because the finding was not confirmed.
        evidence = dict(updated.get("evidence") or {})
        evidence["source_context"] = dict(repo_proof)
        updated["evidence"] = evidence

    if (
        proof.status is ProofStatus.REPRODUCED
        and contract_error is None
        and has_auditable_proof
        and repo_error is None
        and mocked_error is None
        and authority_error is None
    ):
        updated["status"] = "CONFIRMED"
        updated["verification"] = "REPRODUCED"
        # A generic reproduction does not verify every CVE the finding
        # mentions. When the finding carries CVE identifiers, the verifier
        # must have written an explicit evidence-to-CVE association for each
        # of them; otherwise the row stops at PENDING and does not claim the
        # CVE was verified. The current proof fields are copied onto a new
        # evidence dict so the gate checks this run, not a stale caller field.
        from detection.cve import cve_verification_allowed, finding_cve_ids

        evidence = dict(updated.get("evidence") or {})
        updated["evidence"] = evidence
        if contract is not None:
            evidence["contract_id"] = proof.contract_id
            evidence["verification_contract_id"] = proof.contract_id
            evidence["verifier_id"] = proof.verifier_id
            evidence["verifier_version"] = proof.verifier_version
            evidence["proof_evidence_refs"] = list(proof.evidence_refs)
            evidence["proof_control_refs"] = list(proof.control_refs)
            _record_cve_associations(evidence, contract=contract, proof=proof)
        unverified = [
            cve
            for cve in finding_cve_ids(updated)
            if not cve_verification_allowed(updated, cve)[0]
        ]
        if unverified:
            updated["status"] = "PENDING"
            updated["verification"] = "NEEDS_REVIEW"
            logger.info(
                "Finding %s not CONFIRMED: no explicit evidence-to-CVE "
                "association for %s",
                finding.get("id", "unknown"),
                ", ".join(unverified),
            )
        else:
            logger.info(
                "Finding %s CONFIRMED (contract=%s v%s, verifier=%s v%s)",
                finding.get("id", "unknown"),
                proof.contract_id,
                proof.contract_version,
                proof.verifier_id,
                proof.verifier_version,
            )
    elif confidence >= 0.4 or proof.status in _NON_NEGATIVE_PROOF:
        # Confidence no longer confirms on its own: metadata and error-artifact
        # scores stop at PENDING, which is why a failed verification cannot be
        # promoted by calling this again with the same inputs.
        #
        # A low score only rejects a *negative* (or a bare suspicion).
        # Blocked, unsupported and inconclusive outcomes are not negatives
        # ("we could not ask" is not "it is not there"), so they hold at
        # PENDING however low the score.
        updated["status"] = "PENDING"
        updated["verification"] = "NEEDS_REVIEW"
        logger.info(
            "Finding %s PENDING (confidence %.2f, proof %s, contract=%s, "
            "source=%s, mocked=%s, authority=%s)",
            finding.get("id", "unknown"),
            confidence,
            proof.status,
            "yes" if contract is not None else "no",
            repo_error or "n/a",
            "yes" if mocked_error else "no",
            authority_error or "ok",
        )
        if authority_error:
            updated["verification_authority_error"] = authority_error
        elif "verification_authority_error" in updated:
            updated.pop("verification_authority_error", None)
    else:
        updated["status"] = "REJECTED"
        updated["verification"] = "LOW_CONFIDENCE"
        logger.info(
            "Finding %s REJECTED (low confidence %.2f)",
            finding.get("id", "unknown"),
            confidence,
        )

    return updated


def _authoritative_verification_error(
    *,
    finding: dict,
    proof: ProofResult,
    engagement_id: str | None,
    verification_result_id: str | None,
    verification_timestamp: str,
    lookup=None,
) -> str | None:
    """Explain why no authoritative persisted verification row backs a confirmation.

    Called for every promotion. A caller without persistence context gets a
    refusal: confirmation always needs a persisted row (F-12).
    """
    engagement = str(engagement_id or "").strip()
    if not engagement:
        return "no engagement id was supplied for the authoritative verification lookup"
    identifier = str(verification_result_id or "").strip()
    if not identifier:
        return "no persisted verification result id was supplied"
    try:
        if lookup is not None:
            record = lookup(verification_result_id=identifier)
        else:
            from spec.verification_authority import load_verification_record

            record = load_verification_record(identifier)
    except Exception as exc:  # noqa: BLE001 - unreadable authority is a refusal
        return f"authoritative verification record {identifier!r} is unavailable: {exc}"
    if not isinstance(record, dict):
        return f"authoritative verification record {identifier!r} was not found"
    persisted_id = str(record.get("id") or "").strip()
    if not persisted_id or persisted_id != identifier:
        return (
            f"authoritative verification record id {persisted_id!r} does not "
            f"match the submitted {identifier!r}"
        )
    finding_id = str(
        finding.get("id") or finding.get("_saved_id") or finding.get("finding_id") or ""
    )
    from spec.verification_authority import validate_record

    if proof.contract_id and proof.verifier_id:
        return validate_record(
            record,
            engagement_id=engagement,
            finding_id=finding_id,
            proof_status=str(proof.status),
            contract_id=proof.contract_id,
            contract_version=proof.contract_version,
            verifier_id=proof.verifier_id,
            verifier_version=proof.verifier_version,
            evidence_refs=list(proof.evidence_refs),
            verification_timestamp=verification_timestamp,
        )
    return "no verification contract provenance was supplied for the authoritative row check"


def _repo_proof_error(repo_proof: dict | None) -> str | None:
    """Explain why a source-code verification cannot confirm the finding.

    A source finding is a claim about code, so a reproduced HTTP interaction
    is not enough: the weakness must be present in the real call flow
    (``interaction_traceable``), and an interacting function that already
    enforces the control must not be contradicted (``mitigated``). Incomplete
    analysis is not a confirmation either: ``analysis_complete`` False keeps
    the finding at PENDING rather than asserting a whole-flow review.
    """
    if repo_proof is None:
        return None
    if repo_proof.get("mitigated"):
        control = repo_proof.get("mitigation_control") or "a security control"
        where = repo_proof.get("mitigation_location") or "an interacting function"
        return f"the weakness is mitigated by {control} in {where}"
    if repo_proof.get("interaction_traceable") is not True:
        return "the vulnerable function's interaction with the application flow was not traced"
    if repo_proof.get("analysis_complete") is not True:
        return "the source-context analysis is incomplete"
    return None


def _confirmation_contract_error(
    *,
    proof: ProofResult,
    contract: VerificationContract | None,
    verifier_version: str,
) -> str | None:
    """Explain why a `reproduced` claim still cannot confirm the finding."""
    if contract is None:
        return "no versioned verification contract was supplied"
    # The contract object is caller-supplied, so it is only trustworthy when it
    # is the catalogue's own contract. A hand-built copy — a generic procedure
    # relabelled as a CVE reproduction, say — proves nothing a contract did.
    drift = catalogue_mismatch(contract)
    if drift:
        return drift
    if not contract.supports(_PYTHON_IMPLEMENTATION):
        return (
            f"contract {contract.contract_id!r} has no Python implementation; "
            "the Python promoter cannot claim its reproduction"
        )
    return check_contract_passed(
        contract,
        verifier_id=proof.verifier_id,
        verifier_version=verifier_version,
        contract_version=proof.contract_version,
    )
