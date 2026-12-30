"""The proof vocabulary shared by every verification path (Stage 4.1, P6).

A verification produces a claim, and the claim has exactly six possible values:
a finding was independently reproduced, it was not reproduced by the prescribed
procedure, it is merely suspected, the verification could not complete, no real
verification exists for that issue type, or verification was blocked by scope,
authorization, credentials or policy.

Two distinctions are load-bearing and are enforced here, not left to callers:

* ``INCONCLUSIVE`` and ``BLOCKED`` are *not* negatives. A failed tool, a
  timeout, a missing credential or a refused scope never establishes absence.
* ``BLOCKED`` is its own status, not a flavour of ``INCONCLUSIVE``: an operator
  must be able to tell "the target did not reproduce" from "we were not allowed
  to ask".

The mapping is deliberately conservative: nothing becomes ``REPRODUCED``
without an explicit reproduction, and a run that did not complete is
``INCONCLUSIVE`` rather than a negative.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class ProofStatus(StrEnum):
    """What a verification actually established."""

    SUSPECTED = "suspected"
    REPRODUCED = "reproduced"
    NOT_REPRODUCED = "not_reproduced"
    INCONCLUSIVE = "inconclusive"
    UNSUPPORTED = "unsupported"
    BLOCKED = "blocked"


#: Statuses that may never be reported as a completed negative. Kept explicit so
#: a caller that iterates statuses cannot accidentally treat a failure as proof
#: of absence.
NON_NEGATIVE_STATUSES: frozenset[ProofStatus] = frozenset(
    {
        ProofStatus.SUSPECTED,
        ProofStatus.INCONCLUSIVE,
        ProofStatus.UNSUPPORTED,
        ProofStatus.BLOCKED,
    }
)


@dataclass(frozen=True)
class ProofResult:
    """A verification outcome with everything needed to audit the claim."""

    status: ProofStatus
    evidence_refs: tuple[str, ...] = ()
    control_refs: tuple[str, ...] = field(default_factory=tuple)
    error: str | None = None
    contract_id: str = ""
    contract_version: str = ""
    verifier_id: str = ""
    verifier_version: str = ""
    blocked_reason: str = ""


def proof_status_for(
    *,
    reproduced: bool | None,
    completed: bool = True,
    supported: bool = True,
    blocked: bool = False,
    inconclusive: bool = False,
) -> ProofStatus:
    """Map a verifier outcome onto the proof vocabulary.

    Args:
        reproduced: True only when the verifier itself observed the exploit,
            False for a completed negative, None when the verifier produced no
            reproduction signal at all.
        completed: False when a step failed or timed out.
        supported: False when the issue type has no real verification yet.
        blocked: True when authorization, scope, credentials or policy stopped
            the check before it could run. This is never a negative.
        inconclusive: True when the procedure completed but its result was
            insufficient to establish either outcome (for example SQL markers
            in both the injection and the control response). This is never a
            negative either.

    Returns:
        The canonical :class:`ProofStatus`.
    """
    if not supported:
        return ProofStatus.UNSUPPORTED
    if blocked:
        return ProofStatus.BLOCKED
    if inconclusive or not completed:
        return ProofStatus.INCONCLUSIVE
    if reproduced is True:
        return ProofStatus.REPRODUCED
    if reproduced is False:
        return ProofStatus.NOT_REPRODUCED
    return ProofStatus.SUSPECTED


#: Keys ``promote_finding`` writes on a finding to describe its proof. They have
#: to survive into ``findings.evidence``: the graph only accepts a goal proof it
#: can see in the row (``database.graph_repository.verifier_provenance_error``),
#: so a proof that lives only in the in-memory dict cannot conclude anything.
PROOF_EVIDENCE_KEYS = (
    "proof_status",
    "proof_evidence_refs",
    "proof_control_refs",
    "proof_error",
    "proof_blocked_reason",
    # P6: verifier identity travels with the proof, so a row cannot claim a
    # confirmation without naming the contract and verifier that produced it.
    "verification_contract_id",
    "verification_contract_version",
    "verifier_id",
    "verifier_version",
    "verification_timestamp",
    # F-03: the authoritative verification_results row this finding's proof
    # cites must survive into persisted evidence, or SPEC cannot validate it.
    "verification_result_id",
    # Whether the verifier contacted the target (True) or a client a test
    # injected (False). Persistence and the graph require it to be True before
    # a row may claim proof.
    "real_http",
)


def evidence_with_proof(
    finding: dict, *, base: dict | None = None
) -> dict:
    """Return the evidence dict to persist for *finding*, proof included.

    The proof vocabulary is how a downstream reader tells "a verifier saw this"
    from "something called it CONFIRMED", so it is written next to the rest of
    the evidence rather than dropped when the finding leaves memory.

    Args:
        finding: A finding dict, usually the output of ``promote_finding``.
        base: Evidence to start from when the caller has already assembled some
            (for example the original evidence plus this run's verification).

    Returns:
        A new dict. ``finding`` and *base* are not mutated.
    """
    evidence: dict = dict(base if base is not None else (finding.get("evidence") or {}))
    for key in PROOF_EVIDENCE_KEYS:
        if key in finding and finding[key] is not None:
            evidence[key] = finding[key]
    # The promoter also writes the verifier block into the finding's own
    # evidence dict; carry it when the caller's base does not already have it,
    # so a persisted row never loses the contract identity beside the proof.
    own = finding.get("evidence")
    if isinstance(own, dict):
        for key in PROOF_EVIDENCE_KEYS:
            if key not in evidence and own.get(key) is not None:
                evidence[key] = own[key]
    # The verifier's own result travels too: it is what ``verifier_provenance_error``
    # reads as ``evidence.verification.verified``.
    verification = finding.get("verification")
    if isinstance(verification, dict) and "verification" not in evidence:
        evidence["verification"] = verification
    return evidence
