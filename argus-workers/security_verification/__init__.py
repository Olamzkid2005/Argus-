"""Verification oracles for Stage 2-5 workstreams.

The existing P6 catalogue (``contracts/verification_contracts.json``) and
``tools.verification.reproduction_engine`` cover the original differential
oracles. The modules in this package add the cross-account, business-flow,
session, upload, GraphQL, AI, mass-assignment, rate-limit, source-correlation
and static-proof verifiers. Every verifier:

* authorizes every request through the engagement scope/egress guard;
* keeps a control request/read-back and reports ``inconclusive`` rather than
  negative when a control or read-back is unavailable;
* returns a :class:`security_verification.common.Verdict` carrying evidence
  references that can be persisted to the Python verification ledger.
"""

from security_verification.common import (  # noqa: F401
    Verdict,
    build_guard,
    evidence_digest,
    make_guard,
    redact_evidence,
    request,
    response_snapshot,
)

__all__ = [
    "Verdict",
    "build_guard",
    "evidence_digest",
    "make_guard",
    "redact_evidence",
    "request",
    "response_snapshot",
]
