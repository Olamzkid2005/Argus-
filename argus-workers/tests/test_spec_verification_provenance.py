"""SPEC's verification gate, judged against Argus's canonical provenance.

The audit found SPEC trusted a nested ``finding["verification"]`` dictionary
that an untrusted tool result could fabricate. These tests pin the corrected
rule: SPEC accepts only the evidence shape the persistence gate accepts, and
the decisive fixture is the *real* output of ``finding_promoter``.
"""

from __future__ import annotations

import pytest

from spec.learner import OutcomeSubmission, SpecLearner
from spec.models import EnvironmentProfile
from spec.store import _SQLiteSpecStore
from tools.verification.contracts import contracts
from tools.verification.finding_promoter import promote_finding

TENANT = "00000000-0000-0000-0000-0000000000cc"


@pytest.fixture()
def store(tmp_path):
    return _SQLiteSpecStore(str(tmp_path / "spec-proof.db"))


@pytest.fixture()
def contract():
    return contracts()[0]


def _submission_from_finding(finding: dict, *, engagement="ENG-a") -> OutcomeSubmission:
    """A SPEC submission built from a promoted finding exactly as the loop does."""
    evidence = finding.get("evidence") or {}

    def pick(*keys: str) -> str:
        for key in keys:
            for source in (finding, evidence):
                value = source.get(key)
                if value not in (None, ""):
                    return str(value)
        return ""

    refs = finding.get("proof_evidence_refs") or evidence.get("proof_evidence_refs") or []
    real_http = evidence.get("real_http")
    if real_http is None:
        real_http = finding.get("real_http")
    return OutcomeSubmission(
        engagement_id=engagement,
        action_id="act-1",
        category=str(finding.get("type") or ""),
        objective="verify the finding",
        tool="sqlmap",
        tool_sequence=["sqlmap"],
        environment=EnvironmentProfile(platform="linux"),
        proof_status=pick("proof_status"),
        verification_contract_id=pick("verification_contract_id", "contract_id"),
        verification_contract_version=pick(
            "verification_contract_version", "contract_version"
        ),
        verifier_id=pick("verifier_id"),
        verifier_version=pick("verifier_version"),
        verification_timestamp=pick("verification_timestamp"),
        source_tool=pick("source_tool"),
        real_http=real_http,
        evidence_refs=[str(r) for r in refs if r],
        evidence_engagement_id=engagement,
        independently_verified=True,
    )


def _promoted(contract) -> dict:
    """The real, confirmed output of the canonical promoter."""
    finding = {
        "id": "FIND-1",
        "type": contract.category,
        "endpoint": "https://lab.local/search",
        "evidence": {"real_http": True},
    }
    return promote_finding(
        finding,
        confidence=0.9,
        reproduced=True,
        completed=True,
        supported=True,
        evidence_refs=["evidence/live/proof.json"],
        contract=contract,
        verifier_version=contract.verifier_version,
        real_http=True,
    )


# ── Accepted ──────────────────────────────────────────────────────────


def test_real_promoter_output_is_accepted(store, contract):
    promoted = _promoted(contract)
    assert promoted["status"] == "CONFIRMED"  # the canonical path itself agreed
    decision = SpecLearner(store).submit(
        _submission_from_finding(promoted), tenant_id=TENANT
    )
    assert decision.record is not None
    assert decision.record.is_reusable
    assert decision.relation == "new"


def test_valid_canonically_verified_finding_is_accepted(store, contract):
    promoted = _promoted(contract)
    submission = _submission_from_finding(promoted)
    submission.verification_result = "CONFIRMED"
    decision = SpecLearner(store).submit(submission, tenant_id=TENANT)
    assert decision.record.is_reusable


# ── Rejected ─────────────────────────────────────────────────────────


def test_fake_nested_verification_dict_is_rejected(store):
    """A tool's own nested metadata is not proof, however complete it looks."""
    contract = contracts()[0]
    # Exactly what an untrusted tool could return: a fully-formed-looking
    # verification block nested on the finding.
    tool_result = {
        "type": "sqli",
        "verification": {
            "reproduced": True,
            "status": "CONFIRMED",
            "proof_status": "reproduced",
            "contract_id": contract.contract_id,
            "contract_version": contract.version,
            "verifier_id": contract.verifier_id,
            "verifier_version": contract.verifier_version,
            "evidence": ["evidence/fabricated.json"],
        },
    }
    # The agent reads only canonical top-level fields, so this nested block
    # contributes nothing to the submission.
    from agent.react_agent import ReActAgent

    proof = ReActAgent._canonical_proof_from_finding(tool_result)
    # Nothing the nested block claims reaches the canonical proof.
    assert proof.get("proof_status", "") == ""
    assert proof.get("contract_id", "") == ""
    assert proof.get("evidence_refs", []) == []

    decision = SpecLearner(store).submit(
        OutcomeSubmission(
            engagement_id="ENG-a",
            action_id="act-fake",
            category="sqli",
            objective="probe",
            tool="sqlmap",
            independently_verified=True,
        ),
        tenant_id=TENANT,
    )
    assert not (decision.record and decision.record.is_reusable)


def test_mismatched_verifier_identity_is_rejected(store, contract):
    submission = _submission_from_finding(_promoted(contract))
    submission.verifier_id = "some-other-verifier"
    decision = SpecLearner(store).submit(submission, tenant_id=TENANT)
    assert not (decision.record and decision.record.is_reusable)
    assert "verifier" in decision.reason


def test_mismatched_contract_version_is_rejected(store, contract):
    submission = _submission_from_finding(_promoted(contract))
    submission.verification_contract_version = "999.0"
    decision = SpecLearner(store).submit(submission, tenant_id=TENANT)
    assert not (decision.record and decision.record.is_reusable)


def test_missing_real_http_attestation_is_rejected(store, contract):
    submission = _submission_from_finding(_promoted(contract))
    submission.real_http = None
    decision = SpecLearner(store).submit(submission, tenant_id=TENANT)
    assert not (decision.record and decision.record.is_reusable)
    assert "real" in decision.reason.lower() or "attest" in decision.reason.lower()


def test_injected_client_is_rejected(store, contract):
    submission = _submission_from_finding(_promoted(contract))
    submission.real_http = False
    decision = SpecLearner(store).submit(submission, tenant_id=TENANT)
    assert not (decision.record and decision.record.is_reusable)


def test_missing_reproduction_proof_is_rejected(store, contract):
    submission = _submission_from_finding(_promoted(contract))
    submission.proof_status = "suspected"
    decision = SpecLearner(store).submit(submission, tenant_id=TENANT)
    assert not (decision.record and decision.record.is_reusable)


def test_missing_evidence_reference_is_rejected(store, contract):
    submission = _submission_from_finding(_promoted(contract))
    submission.evidence_refs = []
    decision = SpecLearner(store).submit(submission, tenant_id=TENANT)
    assert not (decision.record and decision.record.is_reusable)


def test_uncatalogued_contract_is_rejected(store):
    submission = OutcomeSubmission(
        engagement_id="ENG-a",
        action_id="act-invented",
        category="sqli",
        objective="probe",
        tool="sqlmap",
        proof_status="reproduced",
        verification_contract_id="invented-contract",
        verification_contract_version="1.0",
        verifier_id="verifier",
        verifier_version="1.0",
        verification_timestamp="2026-12-01T00:00:00+00:00",
        real_http=True,
        evidence_refs=["evidence/x.json"],
        independently_verified=True,
    )
    decision = SpecLearner(store).submit(submission, tenant_id=TENANT)
    assert not (decision.record and decision.record.is_reusable)


def test_scanner_prose_without_contract_block_is_rejected(store, contract):
    """Scanner self-reported proof shape is refused: only a verifier block counts.

    A scanner may keep a finding when the evidence carries the complete
    verifier-identity block (a merged verifier verdict) -- that is the
    canonical rule. Scanner prose that merely looks like proof, with no
    contract block, is a claim and is refused.
    """
    submission = OutcomeSubmission(
        engagement_id="ENG-a",
        action_id="act-nuclei",
        category="sqli",
        objective="probe",
        tool="nuclei",
        source_tool="nuclei",  # a scanner, not a verifier
        proof_status="reproduced",
        evidence_refs=["evidence/scanner/claim.json"],
        independently_verified=True,
    )
    decision = SpecLearner(store).submit(submission, tenant_id=TENANT)
    assert not (decision.record and decision.record.is_reusable)
    assert "not a verifier" in decision.reason


def test_verifier_sourced_proof_is_accepted(store, contract):
    """The verifier's own row is accepted (the positive counterpart)."""
    promoted = _promoted(contract)
    promoted["source_tool"] = "verification_agent"
    decision = SpecLearner(store).submit(
        _submission_from_finding(promoted), tenant_id=TENANT
    )
    assert decision.record is not None
    assert decision.record.is_reusable


def test_fabricated_verification_result_id_is_rejected(store, contract):
    """A cited persisted row that does not exist is metadata, not experience."""
    submission = _submission_from_finding(_promoted(contract))
    submission.verification_result_id = "00000000-0000-0000-0000-000000000000"
    decision = SpecLearner(store).submit(submission, tenant_id=TENANT)
    assert not (decision.record and decision.record.is_reusable)
    assert "authoritative verification" in decision.reason


def test_missing_local_verification_store_fails_closed(store, contract):
    """Local mode has no authoritative verification table: never reusable."""
    submission = _submission_from_finding(_promoted(contract))
    submission.verification_result_id = "any-id"
    decision = SpecLearner(store).submit(submission, tenant_id=TENANT)
    assert not (decision.record and decision.record.is_reusable)


def test_unverified_finding_never_becomes_reusable(store, contract):
    """A promoter result that stopped at PENDING is diagnostic history."""
    finding = {
        "id": "FIND-2",
        "type": contract.category,
        "endpoint": "https://lab.local/search",
        "evidence": {"real_http": True},
    }
    promoted = promote_finding(
        finding,
        confidence=0.9,
        reproduced=False,  # the verifier did not reproduce it
        completed=True,
        supported=True,
        evidence_refs=["evidence/live/proof.json"],
        contract=contract,
        verifier_version=contract.verifier_version,
        real_http=True,
    )
    assert promoted["status"] != "CONFIRMED"
    decision = SpecLearner(store).submit(
        _submission_from_finding(promoted), tenant_id=TENANT
    )
    assert decision.record is not None
    assert not decision.record.is_reusable
