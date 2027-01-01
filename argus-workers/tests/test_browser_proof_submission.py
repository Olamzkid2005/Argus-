"""W1.3 — browser proofs are validated and persisted by the Python ledger.

The TypeScript browser verifier emits a contract-shaped proof; these tests pin
the Python side: a reproduced proof must carry a real TypeScript contract,
matching verifier provenance, identity and evidence, and it is written through
``VerificationRepository.record``. A bare ``passed: true`` claim never becomes a
persisted reproduction, and failed/incomplete runs keep their honest status.
"""

from __future__ import annotations

import pytest

from security_coverage.evidence import (
    CoverageEvidence,
    FindingRecord,
    ToolExecution,
    VerificationRecord,
)
from tests.security_coverage_support import service
from tools.verification.browser_submission import (
    BrowserProofError,
    persist_browser_proof,
    validate_browser_proof,
)
from tools.verification.contracts import contract_by_id

pytestmark = pytest.mark.unit

BOLA = contract_by_id("bola-object-access")
XSS = contract_by_id("reflected-xss-execution")
SQLI = contract_by_id("sql-injection-differential-response")

VERIFIED_AT = "2026-01-01T00:00:00+00:00"


class RecordingRepo:
    def __init__(self, row_id: str | None = "verification-row-1") -> None:
        self.row_id = row_id
        self.calls: list[dict] = []

    def record(self, **kwargs):
        self.calls.append(kwargs)
        return self.row_id


def _payload(contract=BOLA, **overrides):
    payload = {
        "engagement_id": "ENG-w13",
        "finding_id": "finding-bola-1",
        "finding_type": "bola",
        "target": "https://example.com/api/invoices/42",
        "contract_id": contract.contract_id,
        "contract_version": contract.version,
        "verifier_id": contract.verifier_id,
        "verifier_version": contract.verifier_version,
        "verifier": contract.verifier_id,
        "proof_status": "reproduced",
        "passed": True,
        "real_http": True,
        "confidence": 0.9,
        "summary": "accessor received owner's protected data",
        "verified_at": VERIFIED_AT,
        "identity": [
            {"role": "victim", "username": "alice"},
            {"role": "attacker", "username": "mallory"},
        ],
        "evidence": {
            "evidence_refs": ["evidence/bola/owner-response.html"],
            "control_refs": ["second-identity:attacker denied by secure twin"],
            "artifacts": [
                {
                    "path": "evidence/bola/owner-response.html",
                    "type": "response",
                    "hash": "sha256:abc",
                }
            ],
        },
        "controls": [
            {
                "kind": "second-identity",
                "description": "attacker denied by secure twin",
                "reference": "control/bola-secure-twin.txt",
                "outcome": "403",
            }
        ],
    }
    payload.update(overrides)
    return payload


def test_bola_reproduced_proof_validates_and_persists_contract_evidence():
    repo = RecordingRepo()
    result = persist_browser_proof(_payload(), repo=repo)

    assert result["persisted"] is True
    assert result["verification_result_id"] == "verification-row-1"
    assert result["proof_status"] == "reproduced"
    assert result["contract_id"] == BOLA.contract_id

    assert len(repo.calls) == 1
    call = repo.calls[0]
    assert call["engagement_id"] == "ENG-w13"
    assert call["finding_id"] == "finding-bola-1"
    assert call["contract"].contract_id == BOLA.contract_id
    assert call["proof_status"] == "reproduced"
    assert call["reproduced"] is True
    assert call["supported"] is True
    assert call["completed"] is True
    assert call["evidence_refs"] == ["evidence/bola/owner-response.html"]
    assert call["control_refs"] == ["second-identity:attacker denied by secure twin"]
    assert call["evidence"]["source"] == "typescript_browser_verifier"
    assert call["evidence"]["verifier_id"] == BOLA.verifier_id
    assert call["evidence"]["identity"] == [
        {"role": "victim", "username": "alice"},
        {"role": "attacker", "username": "mallory"},
    ]
    assert call["authorization_context"]["authorized"] is True


def test_xss_reproduced_proof_uses_the_shared_contract_catalogue():
    payload = _payload(
        XSS,
        finding_type="xss",
        verifier=XSS.verifier_id,
        identity=[
            {"role": "victim", "context": "separate victim context"},
            {"role": "injector", "context": "injection context"},
        ],
    )
    repo = RecordingRepo()
    result = persist_browser_proof(payload, repo=repo)

    assert result["persisted"] is True
    assert repo.calls[0]["contract"].verifier_id == XSS.verifier_id
    assert repo.calls[0]["proof_status"] == "reproduced"


def test_a_reproduced_proof_requires_evidence_identity_and_provenance():
    with pytest.raises(BrowserProofError, match="contract provenance"):
        validate_browser_proof(
            _payload(contract_id="", contract_version="", verifier_id="", verifier_version="")
        )
    with pytest.raises(BrowserProofError, match="evidence or control"):
        validate_browser_proof(
            _payload(evidence={"evidence_refs": [], "control_refs": [], "artifacts": []},
                     controls=[])
        )
    with pytest.raises(BrowserProofError, match="identity"):
        validate_browser_proof(_payload(identity=[]))
    with pytest.raises(BrowserProofError, match="passed: true"):
        validate_browser_proof(_payload(passed=False))


def test_reproduced_proof_without_real_http_attestation_is_refused():
    payload = _payload()
    payload.pop("real_http")
    with pytest.raises(BrowserProofError, match="real_http"):
        validate_browser_proof(payload)
    repo = RecordingRepo()
    result = persist_browser_proof(payload, repo=repo)
    assert result["persisted"] is False
    assert repo.calls == []


def test_bare_passed_true_without_contract_or_identity_is_refused():
    payload = {
        "engagement_id": "ENG-w13",
        "finding_id": "finding-1",
        "target": "https://example.com/x",
        "proof_status": "reproduced",
        "passed": True,
    }
    with pytest.raises(BrowserProofError, match="provenance"):
        validate_browser_proof(payload)

    repo = RecordingRepo()
    result = persist_browser_proof(payload, repo=repo)
    assert result["persisted"] is False
    assert repo.calls == []


def test_mismatched_verifier_or_finding_type_is_refused():
    with pytest.raises(BrowserProofError, match="verifier version"):
        validate_browser_proof(_payload(verifier_version="9.9.9"))
    with pytest.raises(BrowserProofError, match="resolves to contract"):
        validate_browser_proof(_payload(finding_type="xss"))
    with pytest.raises(BrowserProofError, match="no TypeScript implementation"):
        validate_browser_proof(
            _payload(
                SQLI,
                finding_type="SQL_INJECTION",
                verifier=SQLI.verifier_id,
            )
        )


def test_reproduced_proof_cannot_claim_unauthorized_or_mismatched_contract():
    with pytest.raises(BrowserProofError, match="unauthorized"):
        validate_browser_proof(
            _payload(authorization_context={"authorized": False, "reason": "out of scope"})
        )
    with pytest.raises(BrowserProofError, match="not in the catalogue"):
        validate_browser_proof(_payload(contract_id="made-up-contract"))


def test_failed_incomplete_and_unsupported_runs_keep_their_honest_status():
    inconclusive = _payload(
        proof_status="inconclusive",
        passed=False,
        error={"step": "execute", "name": "LoginFailed", "message": "login failed"},
    )
    repo = RecordingRepo()
    result = persist_browser_proof(inconclusive, repo=repo)
    call = repo.calls[0]
    assert result["persisted"] is True
    assert call["proof_status"] == "inconclusive"
    assert call["reproduced"] is None
    assert call["completed"] is False
    assert call["supported"] is True
    assert call["error"] == "execute: LoginFailed: login failed"

    unsupported = _payload(
        proof_status="unsupported",
        passed=False,
        controls=[],
        evidence={"evidence_refs": [], "control_refs": [], "artifacts": []},
        error={"step": "setup", "name": "ObjectAccessPlanError", "message": "no identity"},
    )
    repo = RecordingRepo()
    result = persist_browser_proof(unsupported, repo=repo)
    call = repo.calls[0]
    assert result["persisted"] is True
    assert call["proof_status"] == "unsupported"
    assert call["reproduced"] is None
    assert call["supported"] is False
    assert call["completed"] is True

    negative = _payload(proof_status="not_reproduced", passed=False)
    repo = RecordingRepo()
    result = persist_browser_proof(negative, repo=repo)
    call = repo.calls[0]
    assert result["persisted"] is True
    assert call["proof_status"] == "not_reproduced"
    assert call["reproduced"] is False


def test_persistence_refusal_is_reported_without_raising():
    result = persist_browser_proof(_payload(), repo=RecordingRepo(row_id=None))
    assert result["persisted"] is False
    assert "refused or did not persist" in result["error"]


def test_browser_proof_verification_satisfies_coverage_only_for_the_verified_objective():
    """A persisted TypeScript contract can verify its own objective, not others."""
    evidence = CoverageEvidence(
        engagement_id="ENG-w13",
        target="https://example.com",
        target_kinds=("web",),
        tool_executions=(
            ToolExecution(tool_name="nuclei", success=True, duration_ms=10),
        ),
        findings=(
            FindingRecord(
                id="finding-bola-1",
                finding_type="BOLA",
                source_tool="nuclei",
                endpoint="https://example.com/api/invoices/42",
                evidence_present=True,
            ),
        ),
        verifications=(
            VerificationRecord(
                finding_id="finding-bola-1",
                contract_id=BOLA.contract_id,
                contract_version=BOLA.version,
                proof_status="reproduced",
                evidence_refs=("evidence/bola/owner-response.html",),
            ),
        ),
    )

    result = service().evaluate(evidence)
    verified = [record for record in result.records if record.verified]

    assert len(verified) == 1
    assert verified[0].objective_id == "API.AUTHZ.BROKEN_OBJECT_LEVEL_AUTHORIZATION"
    assert verified[0].verification_persistence == "persisted"
    assert verified[0].evidence_refs == ("evidence/bola/owner-response.html",)
    xss = result.by_id("WEB.INJECTION.CROSS_SITE_SCRIPTING")
    assert xss is not None
    assert xss.verified is False


def test_coverage_service_loads_with_all_typescript_contract_categories():
    service_instance = service()
    assert service_instance is not None
    # The default resolver must include TypeScript-only categories now that the
    # browser submission path persists them into verification_results.
    from security_coverage.engine import default_python_contract_categories

    assert "bola" in default_python_contract_categories()
    assert "xss_reflected" in default_python_contract_categories()
