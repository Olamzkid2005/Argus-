"""The verifier-provenance contract, shared by the graph gate and persistence.

A finding's ``status`` is a claim until its evidence records a verification.
``prove_goal_from_findings`` has always enforced that when concluding a goal;
finding persistence applies the same rule when a row is written, so a
CONFIRMED status cannot be stored without the proof a later reader would rely
on (D1). Keeping the check in one module means the graph, the repository and
the verification pipeline cannot drift apart.

P6 tightens the claim in two ways:

* a **scanner cannot satisfy verifier provenance**. A row produced by a scanner
  carries ``source_tool="nuclei"`` and may contain any evidence keys it likes,
  including ``proof_status: "reproduced"``. When the writer knows the source
  tool, only a registered verifier tool may claim proof.
* a verifier-produced proof that names a contract must name it completely: an
  id without a version, verifier identity and timestamp cannot be audited, and
  a partial block is refused rather than treated as legacy.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

logger = logging.getLogger(__name__)

#: ``evidence.proof_status`` value that means a verifier observed the exploit.
#: Mirrors ``tools.verification.proof_status.ProofStatus`` without importing it:
#: the persistence layer only needs the one word it accepts.
REPRODUCED_PROOF_STATUS = "reproduced"

#: Findings statuses that assert proof, and therefore require provenance.
PROVEN_STATUSES = frozenset({"CONFIRMED", "VERIFIED"})

#: Tools allowed to write verifier provenance. A scanner's own "verified" flag,
#: confidence score or proof-shaped evidence keys are claims, not proof.
VERIFIER_TOOLS = frozenset({"verification_agent", "finding_verifier"})

#: The complete verifier-identity block P6 persists with every result. A proof
#: that carries *some* of these is auditable by nobody, so it is refused rather
#: than silently downgraded to the legacy shape.
CONTRACT_EVIDENCE_KEYS = (
    "verification_contract_id",
    "verification_contract_version",
    "verifier_id",
    "verifier_version",
    "verification_timestamp",
)


def _flatten(value: object, *, limit: int = 120) -> str:
    """Bound untrusted verifier text (same rule as the graph repository's helper).

    A local three-line helper rather than an import: this module is used by
    finding persistence, which must not import the graph write surface (C-18).
    """
    cleaned = "".join(
        " " if (ch.isspace() or ord(ch) < 32) else ch for ch in str(value or "")
    )
    return " ".join(cleaned.split())[:limit]


def captured_artifact_refs(evidence: dict) -> list[str]:
    """Paths of artifacts a verifier captured, excluding error/blocked logs.

    An error log records a failed attempt and a blocked log records that the
    check could not run; neither is a reproduction.
    """
    refs: list[str] = []
    artifacts = evidence.get("artifacts")
    if not isinstance(artifacts, list):
        return refs
    for artifact in artifacts:
        if isinstance(artifact, str):
            if artifact:
                refs.append(artifact)
            continue
        if not isinstance(artifact, dict):
            continue
        if str(artifact.get("type") or "") in ("error_log", "blocked_log"):
            continue
        path = artifact.get("path")
        if path:
            refs.append(str(path))
    return refs


def _contract_evidence_error(evidence: dict) -> str | None:
    """Validate the verifier-identity block when one is present.

    The real-HTTP attestation is checked separately by
    :func:`verifier_provenance_error`, after the proof shape has been judged, so
    a row with another problem still reports that most specific reason.
    """
    present = {
        key: evidence.get(key)
        for key in CONTRACT_EVIDENCE_KEYS
        if evidence.get(key) not in (None, "")
    }
    if not present:
        return None  # no block: a legacy shape, judged by the caller
    missing = [key for key in CONTRACT_EVIDENCE_KEYS if key not in present]
    if missing:
        return (
            "verifier provenance is incomplete: missing "
            + ", ".join(missing)
        )
    contract_id = str(present["verification_contract_id"]).strip()
    contract_version = str(present["verification_contract_version"]).strip()
    verifier_id = str(present["verifier_id"]).strip()
    verifier_version = str(present["verifier_version"]).strip()
    timestamp = str(present["verification_timestamp"]).strip()
    if not all((contract_id, contract_version, verifier_id, verifier_version, timestamp)):
        return "verifier provenance contains an empty field"

    # Canonical validation: the block must name a contract the shared catalogue
    # actually publishes, at that version, run by that contract's verifier.
    # A complete-looking block for a contract that does not exist is not
    # provenance — it is a scanner inventing an auditable-looking shape.
    try:
        from tools.verification.contracts import ContractCatalogueError, contract_by_id

        contract = contract_by_id(contract_id)
    except ContractCatalogueError as exc:
        return f"verification contract catalogue could not be read: {exc}"
    if contract is None:
        return f"verification contract {contract_id!r} does not exist in the catalogue"
    if contract.version != contract_version:
        return (
            f"contract version {contract_version!r} is not {contract.version!r} "
            f"for {contract_id!r}"
        )
    if contract.verifier_id != verifier_id:
        return (
            f"verifier {verifier_id!r} did not run contract {contract_id!r} "
            f"(expected {contract.verifier_id!r})"
        )
    if contract.verifier_version != verifier_version:
        return (
            f"verifier version {verifier_version!r} is not "
            f"{contract.verifier_version!r} for contract {contract_id!r}"
        )
    try:
        datetime.fromisoformat(timestamp)
    except (TypeError, ValueError):
        return f"verification timestamp {timestamp!r} is not an ISO-8601 instant"
    return None


def _contract_evidence_complete(evidence: Any) -> bool:
    """Whether *evidence* carries the full verifier-identity block."""
    if not isinstance(evidence, dict):
        return False
    return (
        evidence.get("real_http") is True
        and all(
            evidence.get(key) not in (None, "")
            for key in CONTRACT_EVIDENCE_KEYS
        )
    )


def verifier_provenance_error(
    evidence: Any, *, source_tool: str | None = None
) -> str | None:
    """Explain why *evidence* is not verifier proof (``None`` when it is).

    A goal, or a CONFIRMED finding row, may only rest on evidence that records
    an actual verification, in the shapes Argus's verifier pipeline persists:

    - ``proof_status: "reproduced"`` plus at least one ``proof_evidence_refs``
      or ``proof_control_refs`` entry — the same rule
      ``tools/verification/finding_promoter.py`` uses to write CONFIRMED;
    - ``verification: {verified: true, ...}`` from the HTTP verifiers;
    - ``verification_status: "CONFIRMED"`` from the verification agent *and* the
      artifacts it captured (error logs are failed attempts, not proof).

    Everything else is a claim, not proof: the ``findings.status`` column on its
    own, a scanner's self-reported ``verified`` flag, an analyst feedback verdict
    (``findings.verified``) or a reproduction with no captured artifact.

    Args:
        evidence: The finding's ``evidence`` JSON.
        source_tool: The tool that produced the finding, when the caller knows
            it. A non-verifier source is refused outright *unless* the evidence
            carries the complete, catalogue-shaped verifier-identity block: that
            block names the verifier that actually ran, so a scanning pipeline
            can merge a verifier's verdict onto a scanner's row without the
            scanner itself being trusted. Scanner prose that merely looks like
            proof (``proof_status``/``verification.verified`` with no contract)
            still fails, which is what the block distinguishes.
    """
    if source_tool and not _contract_evidence_complete(evidence):
        tool = str(source_tool).strip().lower()
        if tool not in VERIFIER_TOOLS:
            return (
                f"source_tool {tool!r} is not a verifier; scanner evidence "
                "cannot satisfy verifier provenance"
            )

    if not isinstance(evidence, dict) or not evidence:
        return "no verification evidence was recorded"

    # An explicit False is a hard refusal: the verification used a client a test
    # injected, whatever else the row claims.
    if evidence.get("real_http") is False:
        return (
            "real_http is false: the verification used an injected HTTP "
            "client, not the real target"
        )

    shape_error = verifier_proof_shape_error(evidence)
    if shape_error is not None:
        return shape_error

    # A proof shape is not enough: it must also attest a real interaction, or a
    # legacy row (which predates the attestation) could create a new confirmed
    # finding. Historical rows are not rewritten: the guard only runs on writes,
    # and the CONFIRMED-preserving upsert keeps their evidence.
    if evidence.get("real_http") is not True:
        return (
            "no real-HTTP attestation: the verification did not record that it "
            "contacted the target"
        )
    # ... and it must name its verifier: a pre-P6 row carries a proof_status
    # with no contract block and may not create a new confirmed finding.
    if not _contract_evidence_complete(evidence):
        return (
            "no verifier-identity block: a legacy proof shape cannot establish "
            "a new confirmed finding"
        )
    return None


def verifier_proof_shape_error(evidence: dict) -> str | None:
    """Whether *evidence* has a verifier proof shape, ignoring real_http.

    Split from :func:`verifier_provenance_error` so the real-HTTP requirement
    can be applied last: a row with a malformed contract block or a verifier
    error reports that reason instead of being concealed behind the attestation.
    """
    contract_error = _contract_evidence_error(evidence)
    if contract_error is not None:
        return contract_error

    captured = captured_artifact_refs(evidence)

    proof_status = str(evidence.get("proof_status") or "").strip().lower()
    if proof_status:
        if proof_status != REPRODUCED_PROOF_STATUS:
            return f"proof_status is {proof_status!r}, not 'reproduced'"
        refs = evidence.get("proof_evidence_refs") or []
        control_refs = evidence.get("proof_control_refs") or []
        if not isinstance(refs, list):
            refs = [refs]
        if not isinstance(control_refs, list):
            control_refs = [control_refs]
        if not (refs or control_refs or captured):
            return (
                "proof_status is 'reproduced' but no evidence or control "
                "reference was captured"
            )
        return None

    verification_status = str(evidence.get("verification_status") or "").upper()
    if verification_status == "CONFIRMED":
        # The verification agent records CONFIRMED next to the artifacts it
        # captured. The word alone is as self-asserted as the status column.
        if not captured:
            return "verification_status is 'CONFIRMED' but no artifact was captured"
        return None

    verification = evidence.get("verification")
    if isinstance(verification, dict):
        error = verification.get("error")
        if error:
            return f"the verifier reported an error: {_flatten(error)}"
        verified = verification.get("verified")
        if verified is True or str(verified).strip().lower() == "true":
            return None
        return f"verification.verified is {verified!r}"

    return (
        "no verifier provenance (expected evidence.proof_status='reproduced' with "
        "captured refs, evidence.verification.verified=true, or "
        "evidence.verification_status='CONFIRMED')"
    )


def verified_state(
    status: Any, evidence: Any, *, source_tool: str | None = None
) -> bool:
    """Whether *status* plus *evidence* may persist ``findings.verified = true``.

    This is the single rule both finding stores use. ``verified`` is true only
    for a proof status (``CONFIRMED``/``VERIFIED``) whose evidence passes the
    verifier-provenance contract. A bare ``CONFIRMED`` from a scanner is not
    proof, so it stays ``verified = false``; a ``PENDING``/``REJECTED`` verdict
    is never verified, so a failed run cannot leave a stale verified state.
    """
    text = str(status or "").strip().upper()
    if text not in PROVEN_STATUSES:
        return False
    return verifier_provenance_error(evidence, source_tool=source_tool) is None


def persistable_verification(
    status: Any, evidence: Any, *, source_tool: str | None = None
) -> tuple[Any, bool]:
    """Return the status and verified flag one write may persist.

    The status is still guarded (an unproven terminal claim becomes
    ``PENDING``), and the verified flag is computed from the guarded status and
    the same evidence. The two values therefore cannot disagree.
    """
    guarded = guard_persisted_status(status, evidence, source_tool=source_tool)
    verified = verified_state(guarded, evidence, source_tool=source_tool)
    if str(guarded or "").strip().upper() in PROVEN_STATUSES and not verified:
        # Defence in depth: a proof status that the evidence cannot back must
        # not be stored at all.
        guarded = "PENDING"
    return guarded, verified


def guard_persisted_status(
    status: Any, evidence: Any, *, source_tool: str | None = None
) -> Any:
    """Return the finding status that may be persisted for *evidence*.

    ``CONFIRMED``/``VERIFIED`` are proof claims: a row may only keep them when
    the evidence records how the issue was verified. Anything else is
    downgraded to ``PENDING`` — never ``REJECTED``, because an unproven finding
    is not a negative — and the reason is logged. Non-proof statuses are
    returned untouched so a caller cannot lose its own vocabulary here.

    This is the one rule both the PostgreSQL and the SQLite finding stores
    apply, so a local-mode write cannot persist a claim the graph would refuse.
    """
    if not status:
        return status
    text = str(status).strip().upper()
    if text not in PROVEN_STATUSES:
        return status
    error = verifier_provenance_error(evidence, source_tool=source_tool)
    if error is None:
        return text
    logger.warning(
        "Finding status %s downgraded to PENDING (source_tool=%r): %s",
        text,
        source_tool,
        error,
    )
    return "PENDING"
