"""The verifier-provenance contract, shared by the graph gate and persistence.

A finding's ``status`` is a claim until its evidence records a verification.
``prove_goal_from_findings`` has always enforced that when concluding a goal;
finding persistence now applies the same rule when a row is written, so a
CONFIRMED status cannot be stored without the proof a later reader would rely
on (D1). Keeping the check in one module means the graph, the repository and
the verification pipeline cannot drift apart.
"""

from __future__ import annotations

from typing import Any

#: ``evidence.proof_status`` value that means a verifier observed the exploit.
#: Mirrors ``tools.verification.proof_status.ProofStatus`` without importing it:
#: the persistence layer only needs the one word it accepts.
REPRODUCED_PROOF_STATUS = "reproduced"

#: Findings statuses that assert proof, and therefore require provenance.
PROVEN_STATUSES = frozenset({"CONFIRMED", "VERIFIED"})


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
    """Paths of artifacts a verifier captured, excluding error logs.

    An error log records a failed attempt, not a reproduction.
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
        if str(artifact.get("type") or "") == "error_log":
            continue
        path = artifact.get("path")
        if path:
            refs.append(str(path))
    return refs


def verifier_provenance_error(evidence: Any) -> str | None:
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
    """
    if not isinstance(evidence, dict) or not evidence:
        return "no verification evidence was recorded"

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
