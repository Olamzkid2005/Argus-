"""P4 regression tests: dedicated JWT asymmetric-to-HMAC key-confusion contract."""

from __future__ import annotations

import json

import pytest

from database.verification_provenance import verifier_provenance_error
from orchestrator_pkg.persistence.finding_persistence_service import (
    FindingPersistenceService,
)
from tests.verification_support import (
    JWT_CONFUSION_PUBLIC_KEY,
    asymmetric_jwt,
    jwt_finding,
    jwt_handler,
    jwt_key_confusion_finding,
    jwt_key_confusion_handler,
    serve,
)
from tools.verification.contracts import contract_by_id, resolve_contract
from tools.verification.finding_promoter import promote_finding
from tools.verification.proof_status import ProofStatus
from tools.verification.reproduction_engine import ReproductionEngine
from tools.verification.verifier_registry import has_real_verifier

CONTRACT_ID = "jwt-asymmetric-to-hmac-key-confusion-http"
CONTRACT = contract_by_id(CONTRACT_ID)
JWT_NONE_CONTRACT = contract_by_id("jwt-none-algorithm-http")


@pytest.fixture(autouse=True)
def _persisted_promotions(request, monkeypatch):
    from tests import spec_authority_support as support

    support.install(monkeypatch)
    support.wrap_promote_finding(monkeypatch, request.module)
    yield
    support.clear()


def _engine(**kwargs) -> ReproductionEngine:
    return ReproductionEngine(allow_internal=True, **kwargs)


def _reproduce(engine: ReproductionEngine, finding: dict, target: str, **kwargs):
    return engine.reproduce(
        finding,
        target,
        engagement_id="eng-p6",
        allowed_targets=["127.0.0.1"],
        mode="allowlist",
        **kwargs,
    )


def _promote(outcome: dict, finding: dict | None = None, **kwargs) -> dict:
    base = finding or {"id": "f-kc", "type": "JWT_KEY_CONFUSION", "confidence": 0.2}
    if outcome.get("evidence"):
        base = {**base, "evidence": outcome["evidence"]}
    return promote_finding(
        base,
        kwargs.pop("confidence", 0.9),
        outcome.get("reproduced"),
        completed=outcome.get("completed", True),
        supported=outcome.get("supported", True),
        blocked=outcome.get("blocked", False),
        inconclusive=outcome.get("inconclusive", False),
        evidence_refs=kwargs.pop(
            "evidence_refs", ["evidence/jwt-key-confusion/request.txt"]
        ),
        control_refs=outcome.get("control_refs") or (),
        error=outcome.get("error"),
        blocked_reason=outcome.get("blocked_reason", ""),
        contract=kwargs.pop("contract", CONTRACT),
        verifier_version=outcome.get("verifier_version", ""),
        real_http=(outcome.get("evidence") or {}).get("real_http"),
        **kwargs,
    )


# ── contract definition and separation ───────────────────────────────────


def test_contract_is_separate_from_alg_none_and_has_required_evidence():
    assert CONTRACT is not None
    assert JWT_NONE_CONTRACT is not None
    assert CONTRACT.contract_id != JWT_NONE_CONTRACT.contract_id
    assert CONTRACT.category == "jwt_key_confusion"
    assert JWT_NONE_CONTRACT.category == "jwt"
    assert CONTRACT.verifier_id == "finding_verifier.jwt_key_confusion"
    assert CONTRACT.verifier_id != JWT_NONE_CONTRACT.verifier_id
    assert CONTRACT.supports("python") is True
    assert CONTRACT.supports("typescript") is False
    assert has_real_verifier("jwt_key_confusion", "python") is True
    assert has_real_verifier("jwt_key_confusion", "typescript") is False
    assert has_real_verifier("jwt", "python") is True
    # Required evidence / controls cover the public key, forged acceptance,
    # invalid-key control and HTTP request/response references.
    for item in (
        "request",
        "response",
        "control_request",
        "control_response",
        "public_key_fingerprint",
        "forged_accepted",
        "control_accepted",
    ):
        assert item in CONTRACT.required_evidence
    assert any("invalid-key" in control for control in CONTRACT.required_controls)
    assert any("public-key" in item for item in CONTRACT.required_prerequisites)
    assert "asymmetric" in CONTRACT.positive_oracle.lower()
    assert "invalid-key" in CONTRACT.negative_oracle.lower()
    assert CONTRACT.max_requests >= 2
    # Resolution by type/subtype/alias always selects the dedicated contract.
    for name in (
        "JWT_KEY_CONFUSION",
        "jwt_key_confusion",
        "jwt-asymmetric-to-hmac",
        "jwt_rs256_hs256",
    ):
        assert resolve_contract(name, implementation="python").contract_id == CONTRACT_ID
    assert resolve_contract("JWT", implementation="python").contract_id == "jwt-none-algorithm-http"
    assert resolve_contract("jwt_none_algorithm", implementation="python").contract_id == "jwt-none-algorithm-http"


def test_alg_none_oracle_no_longer_claims_key_confusion():
    with serve(jwt_handler("vulnerable")) as base:
        finding = jwt_finding(
            f"{base}/admin",
            evidence={
                "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyIn0.c2lnbmF0dXJl",
                "public_key_pem": JWT_CONFUSION_PUBLIC_KEY,
            },
        )
        outcome = _reproduce(_engine(), finding, base)
    assert outcome["contract_id"] == "jwt-none-algorithm-http"
    assert outcome["control_refs"] == ["control:invalid-signature-token"]
    assert "hs256_key_confusion" not in outcome["evidence"]
    assert outcome["evidence"]["jwt_header"] == {"alg": "none", "typ": "JWT"}


# ── key-confusion oracle outcomes ────────────────────────────────────────


def test_forged_token_accepted_and_invalid_control_rejected_reproduces():
    with serve(jwt_key_confusion_handler("vulnerable")) as base:
        finding = jwt_key_confusion_finding(f"{base}/admin")
        outcome = _reproduce(_engine(), finding, base)

    assert outcome["contract_id"] == CONTRACT_ID
    assert outcome["reproduced"] is True
    assert outcome["supported"] is True
    assert outcome["completed"] is True
    assert outcome["blocked"] is False
    assert outcome["proof_status"] == ProofStatus.REPRODUCED.value
    assert outcome["control_refs"] == ["control:invalid-key-hs256-token"]
    evidence = outcome["evidence"]
    assert evidence["forged_accepted"] is True
    assert evidence["control_accepted"] is False
    assert evidence["jwt_header"] == {"alg": "HS256", "source_alg": "RS256"}
    assert evidence["public_key_material_present"] is True
    assert evidence["public_key_fingerprint"]
    assert evidence["declared_token_fingerprint"]
    assert evidence["subject_matches"] is True
    assert evidence["unexpected_subject"] is False
    assert evidence["returned_subject"] == "user"
    assert evidence["request"] and evidence["control_request"]
    assert evidence["response"]["status"] == 200
    assert evidence["control_response"]["status"] == 401
    assert evidence["real_http"] is True
    for key in CONTRACT.required_evidence:
        assert key in evidence, f"required evidence {key} missing"
    # Neither the declared token nor the public key is persisted in evidence.
    serialized = json.dumps(evidence)
    assert asymmetric_jwt() not in serialized
    assert "BEGIN PUBLIC KEY" not in serialized


def test_both_forged_and_control_accepted_is_inconclusive():
    with serve(jwt_key_confusion_handler("permissive")) as base:
        outcome = _reproduce(_engine(), jwt_key_confusion_finding(f"{base}/admin"), base)

    assert outcome["reproduced"] is None
    assert outcome["inconclusive"] is True
    assert outcome["supported"] is True
    assert outcome["completed"] is True
    assert outcome["proof_status"] == ProofStatus.INCONCLUSIVE.value
    assert outcome["evidence"]["forged_accepted"] is True
    assert outcome["evidence"]["control_accepted"] is True
    promoted = _promote(outcome)
    assert promoted["status"] != "CONFIRMED"
    assert promoted["proof_status"] == ProofStatus.INCONCLUSIVE.value


def test_both_rejected_is_not_reproduced():
    with serve(jwt_key_confusion_handler("secure")) as base:
        outcome = _reproduce(_engine(), jwt_key_confusion_finding(f"{base}/admin"), base)

    assert outcome["reproduced"] is False
    assert outcome["completed"] is True
    assert outcome["supported"] is True
    assert outcome["proof_status"] == ProofStatus.NOT_REPRODUCED.value
    assert outcome["evidence"]["forged_accepted"] is False
    assert outcome["evidence"]["control_accepted"] is False
    promoted = _promote(outcome)
    assert promoted["status"] != "CONFIRMED"
    assert promoted["proof_status"] == ProofStatus.NOT_REPRODUCED.value


def test_unexpected_subject_returned_is_not_confirmed():
    with serve(jwt_key_confusion_handler("unexpected_subject")) as base:
        outcome = _reproduce(_engine(), jwt_key_confusion_finding(f"{base}/admin"), base)

    assert outcome["reproduced"] is False
    assert outcome["proof_status"] == ProofStatus.NOT_REPRODUCED.value
    assert outcome["evidence"]["forged_accepted"] is True
    assert outcome["evidence"]["control_accepted"] is False
    assert outcome["evidence"]["unexpected_subject"] is True
    assert outcome["evidence"]["returned_subject"] == "root"
    assert outcome["evidence"]["subject_matches"] is False
    assert "unexpected subject" in outcome["reason"].lower()
    assert "not confirmed" in outcome["reason"].lower()
    promoted = _promote(outcome)
    assert promoted["status"] != "CONFIRMED"


def test_success_without_identity_information_is_inconclusive():
    with serve(jwt_key_confusion_handler("no_identity")) as base:
        outcome = _reproduce(
            _engine(), jwt_key_confusion_finding(f"{base}/admin"), base
        )

    assert outcome["reproduced"] is None
    assert outcome["inconclusive"] is True
    assert outcome["proof_status"] == ProofStatus.INCONCLUSIVE.value
    assert outcome["evidence"]["forged_accepted"] is True
    assert outcome["evidence"]["identity_confirmed"] is False
    assert outcome["evidence"]["ambiguous_acceptance"] is True
    assert "ambiguous" in outcome["reason"].lower()
    promoted = _promote(outcome)
    assert promoted["status"] != "CONFIRMED"


def test_redirect_response_is_not_treated_as_acceptance():
    with serve(jwt_key_confusion_handler("redirect")) as base:
        outcome = _reproduce(
            _engine(), jwt_key_confusion_finding(f"{base}/admin"), base
        )

    assert outcome["reproduced"] is None
    assert outcome["inconclusive"] is True
    assert outcome["proof_status"] == ProofStatus.INCONCLUSIVE.value
    assert outcome["evidence"]["forged_accepted"] is False
    assert outcome["evidence"]["forged_redirect"] is True
    assert outcome["evidence"]["response"]["status"] == 302
    promoted = _promote(outcome)
    assert promoted["status"] != "CONFIRMED"


def test_symmetric_secret_does_not_satisfy_public_key_prerequisite():
    with serve(jwt_key_confusion_handler("vulnerable")) as base:
        finding = jwt_key_confusion_finding(
            f"{base}/admin",
            evidence={
                "token": asymmetric_jwt(),
                "hmac_secret": "shared-secret",
                "signing_secret": "shared-secret",
                "pem": "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----",
            },
        )
        outcome = _reproduce(_engine(), finding, base)

    assert outcome["supported"] is False
    assert outcome["reproduced"] is None
    assert outcome["proof_status"] == ProofStatus.UNSUPPORTED.value
    assert outcome["evidence"]["unsupported_type"] == "jwt_missing_public_key"
    assert "public-key" in outcome["reason"].lower()


def test_missing_public_key_evidence_is_unsupported():
    with serve(jwt_key_confusion_handler("vulnerable")) as base:
        finding = jwt_key_confusion_finding(
            f"{base}/admin", evidence={"token": asymmetric_jwt()}
        )
        outcome = _reproduce(_engine(), finding, base)

    assert outcome["supported"] is False
    assert outcome["reproduced"] is None
    assert outcome["proof_status"] == ProofStatus.UNSUPPORTED.value
    assert outcome["evidence"]["unsupported_type"] == "jwt_missing_public_key"
    assert "public-key" in outcome["reason"].lower()
    promoted = _promote(outcome)
    assert promoted["status"] != "CONFIRMED"
    assert promoted["proof_status"] == ProofStatus.UNSUPPORTED.value


def test_non_asymmetric_or_malformed_token_is_unsupported():
    with serve(jwt_key_confusion_handler("vulnerable")) as base:
        hs_finding = jwt_key_confusion_finding(f"{base}/admin")
        hs_finding["evidence"]["token"] = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyIn0.c2lnbmF0dXJl"
        )
        outcome = _reproduce(_engine(), hs_finding, base)
        missing = jwt_key_confusion_finding(f"{base}/admin", evidence={})
        missing_outcome = _reproduce(_engine(), missing, base)

    assert outcome["supported"] is False
    assert outcome["proof_status"] == ProofStatus.UNSUPPORTED.value
    assert outcome["evidence"]["unsupported_type"] == "jwt_not_asymmetric"
    assert missing_outcome["supported"] is False
    assert missing_outcome["evidence"]["unsupported_type"] == "jwt_key_confusion_no_token"


def test_blocked_execution_produces_no_confirmation():
    with serve(jwt_key_confusion_handler("vulnerable")) as base:
        finding = jwt_key_confusion_finding(f"{base}/admin")
        outcome = _engine().reproduce(
            finding,
            base,
            engagement_id="",
            allowed_targets=[],
            mode="allowlist",
        )
        out_of_scope = _engine().reproduce(
            finding,
            base,
            engagement_id="eng-p6",
            allowed_targets=["allowed.example"],
            mode="allowlist",
        )
    for blocked in (outcome, out_of_scope):
        assert blocked["blocked"] is True
        assert blocked["reproduced"] is None
        assert blocked["completed"] is False
        assert blocked["proof_status"] == ProofStatus.BLOCKED.value
        assert blocked["blocked_reason"]
        promoted = _promote(blocked)
        assert promoted["status"] != "CONFIRMED"
        assert promoted["proof_status"] == ProofStatus.BLOCKED.value


# ── promotion, evidence persistence and provenance ───────────────────────


def test_evidence_persistence_and_provenance_after_promotion():
    with serve(jwt_key_confusion_handler("vulnerable")) as base:
        finding = jwt_key_confusion_finding(f"{base}/admin")
        outcome = _reproduce(_engine(), finding, base)

    promoted = _promote(
        outcome,
        finding={**finding, "evidence": outcome["evidence"]},
        evidence_refs=[
            "evidence/jwt-key-confusion/request.txt",
            "evidence/jwt-key-confusion/response.json",
        ],
    )
    assert promoted["status"] == "CONFIRMED"
    assert promoted["proof_status"] == ProofStatus.REPRODUCED.value
    assert promoted["verification_contract_id"] == CONTRACT_ID
    assert promoted["verification_contract_version"] == "1.0.0"
    assert promoted["verifier_id"] == "finding_verifier.jwt_key_confusion"
    assert promoted["verifier_version"] == "1.0.0"
    assert promoted["real_http"] is True
    assert promoted["verification_timestamp"]
    assert "control:invalid-key-hs256-token" in promoted["proof_control_refs"]
    assert promoted["proof_evidence_refs"]

    # The persistence preprocessing merges the proof into evidence and keeps
    # the verified status only because the verifier provenance is complete.
    processed = FindingPersistenceService("eng-p6", finding_repo=None)._preprocess(
        [dict(promoted)]
    )[0]
    assert processed["status"] == "CONFIRMED"
    evidence = processed["evidence"]
    assert evidence["proof_status"] == ProofStatus.REPRODUCED.value
    assert evidence["verification_contract_id"] == CONTRACT_ID
    assert evidence["verifier_id"] == "finding_verifier.jwt_key_confusion"
    assert evidence["real_http"] is True
    assert evidence["forged_accepted"] is True
    assert evidence["control_accepted"] is False
    assert verifier_provenance_error(evidence, source_tool="finding_verifier") is None

    # A scanner-shaped proof without the catalogue block is refused.
    scanner_claim = {
        key: value
        for key, value in evidence.items()
        if key
        not in {
            "verification_contract_id",
            "verification_contract_version",
            "verifier_id",
            "verifier_version",
            "verification_timestamp",
        }
    }
    assert verifier_provenance_error(scanner_claim, source_tool="nuclei") is not None

    # A forged verifier identity is refused too.
    tampered = {**evidence, "verifier_id": "scanner.invented"}
    assert verifier_provenance_error(tampered, source_tool="finding_verifier") is not None
