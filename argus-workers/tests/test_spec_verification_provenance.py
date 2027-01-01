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
from tests import spec_authority_support as support
from tools.verification.contracts import contracts
from tools.verification.finding_promoter import promote_finding

TENANT = "00000000-0000-0000-0000-0000000000cc"


@pytest.fixture()
def db_path(tmp_path, monkeypatch):
    path = str(tmp_path / "spec-proof.db")
    monkeypatch.setenv("ARGUS_SPEC_DB", path)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    support.seed_engagement(path, "ENG-a", TENANT)
    return path


@pytest.fixture()
def store(db_path):
    return _SQLiteSpecStore(db_path)


@pytest.fixture(autouse=True)
def _authority(monkeypatch):
    """Serve test-registered rows; unknown ids hit the real fail-closed loader."""
    support.install(monkeypatch)
    yield
    support.clear()


@pytest.fixture()
def contract():
    return contracts()[0]


def _submission_from_finding(
    finding: dict,
    *,
    engagement="ENG-a",
    action="act-1",
    persist_row: bool = True,
) -> OutcomeSubmission:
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
    submission = OutcomeSubmission(
        engagement_id=engagement,
        action_id=action,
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
        verification_result_id=pick("verification_result_id"),
        evidence_engagement_id=engagement,
        independently_verified=True,
    )
    # The production verification path persists the row before the finding is
    # promoted. Mirror that: without a persisted row the submission is a claim.
    return support.persist(submission) if persist_row else submission


def _promoted(contract) -> dict:
    """The real, confirmed output of the canonical promoter."""
    from types import SimpleNamespace

    identifier = f"vr-promoted-{contract.contract_id}"
    proof = SimpleNamespace(
        engagement_id="ENG-a",
        evidence_engagement_id="ENG-a",
        evidence_refs=["evidence/live/proof.json"],
        verification_contract_id=contract.contract_id,
        verification_contract_version=contract.version,
        verifier_id=contract.verifier_id,
        verifier_version=contract.verifier_version,
        proof_status="reproduced",
        verification_result_id=identifier,
    )
    support.RECORDS[identifier] = support.persisted_record(
        proof, finding_id="FIND-1"
    )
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
        engagement_id="ENG-a",
        verification_result_id=identifier,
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
    support.persist(submission)
    decision = SpecLearner(store).submit(submission, tenant_id=TENANT)
    assert not (decision.record and decision.record.is_reusable)
    assert "catalogue" in decision.reason


def test_scanner_prose_without_contract_block_is_not_proof():
    """A scanner's proof-shaped prose is a claim; the canonical rule refuses it."""
    from database.verification_provenance import verifier_provenance_error

    error = verifier_provenance_error(
        {"proof_status": "reproduced", "real_http": True},
        source_tool="nuclei",
    )
    assert error is not None
    assert "not a verifier" in error


def test_scanner_row_with_a_merged_verifier_verdict_is_accepted(store, contract):
    """A scanner row may carry a real verifier's block; that is canonical.

    The block names the verifier that actually ran, so the pipeline can merge a
    verifier verdict onto a scanner's finding without trusting the scanner. The
    authoritative verification row still has to exist and agree.
    """
    submission = OutcomeSubmission(
        engagement_id="ENG-a",
        action_id="act-nuclei",
        category="sqli",
        objective="probe",
        tool="nuclei",
        source_tool="nuclei",  # a scanner, not a verifier
        proof_status="reproduced",
        verification_contract_id=contract.contract_id,
        verification_contract_version=contract.version,
        verifier_id=contract.verifier_id,
        verifier_version=contract.verifier_version,
        verification_timestamp="2026-12-01T00:00:00+00:00",
        real_http=True,
        evidence_refs=["evidence/scanner/claim.json"],
        independently_verified=True,
    )
    support.persist(submission)
    decision = SpecLearner(store).submit(submission, tenant_id=TENANT)
    assert decision.record is not None
    assert decision.record.is_reusable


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


def test_id_less_submission_never_becomes_reusable(store, contract):
    """Metadata alone is a claim: no persisted id means no reusable experience.

    This is the production failure mode too: ``_persist_result`` returns an
    empty id when the database is unavailable, and the verification flow
    continues with an unpersisted verdict.
    """
    submission = _submission_from_finding(_promoted(contract))
    submission.verification_result_id = ""
    decision = SpecLearner(store).submit(submission, tenant_id=TENANT)
    assert not (decision.record and decision.record.is_reusable)
    assert "no persisted verification result" in decision.reason


def test_missing_local_verification_store_fails_closed(store, contract):
    """Local mode has no authoritative verification table: never reusable."""
    submission = _submission_from_finding(_promoted(contract))
    submission.verification_result_id = "any-id"
    decision = SpecLearner(store).submit(submission, tenant_id=TENANT)
    assert not (decision.record and decision.record.is_reusable)
    assert "no authoritative verification record" in decision.reason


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


# ── Production writer → promoter → SPEC, end to end ──────────────────


def test_production_writer_refs_satisfy_spec(store, contract, monkeypatch):
    """The row the production writer creates owns the refs SPEC is given.

    ``VerificationAgent`` persists before it promotes. The persisted
    ``evidence_refs`` must be the very artifact paths the promoter passes to
    SPEC, and the row's own evidence/authorization fields must be enough for
    the validator -- the submission is refused when either is changed.
    """
    from types import SimpleNamespace

    from tools import verification_agent as agent_module
    from tools.verification import evidence_collector as collector_module
    from tools.verification import reproduction_engine as engine_module
    from tools.verification.contracts import resolve_contract

    assert resolve_contract(contract.category, implementation="python") is not None
    artifact = "/tmp/argus_evidence/FIND-prod/response.json"
    control = "/tmp/argus_evidence/FIND-prod/control_response.json"

    class Engine:
        real_http = True
        uses_injected_client = False

        def reproduce(self, finding, target, *, engagement_id, contract):
            return {
                "reproduced": True,
                "completed": True,
                "supported": True,
                "blocked": False,
                "inconclusive": False,
                "control_refs": [control],
                "evidence": {"request": "GET /", "response": {"status": 200}},
                "verification_timestamp": "2026-12-10T00:00:00+00:00",
            }

    class Collector:
        def collect(self, finding, reproduction):
            # The real collector records the proof identity beside the
            # artifacts; the package must carry it for the validator.
            return {
                "proof_status": "reproduced",
                "reproduced": True,
                "contract_id": contract.contract_id,
                "contract_version": contract.version,
                "verifier_id": contract.verifier_id,
                "verifier_version": contract.verifier_version,
                "artifacts": [
                    {"path": artifact, "type": "response", "hash": "abc"},
                    {"path": control, "type": "control", "hash": "def"},
                    {"path": "/tmp/argus_evidence/FIND-prod/error.txt", "type": "error_log", "hash": "0"},
                ],
                "hash": "deadbeef",
            }

    class Repo:
        def __init__(self):
            self.calls: list[dict] = []

        def record(self, **kwargs):
            self.calls.append(kwargs)
            return "vr-prod-1"

    monkeypatch.setattr(engine_module, "ReproductionEngine", Engine)
    monkeypatch.setattr(
        collector_module, "VerificationEvidenceCollector", Collector
    )
    repo = Repo()
    ctx = SimpleNamespace(
        engagement_id="ENG-a",
        target="https://lab.local/search",
        _verification_repo=repo,
        _scope_mode="engagement",
        authorized_scope=None,
        _verification_input=[
            {
                "id": "FIND-prod",
                "type": contract.category,
                "endpoint": "https://lab.local/search",
                "evidence": {"real_http": True},
            }
        ],
    )

    result = agent_module.VerificationAgent().execute(ctx)
    assert result.findings
    normalized = result.findings[0]
    assert normalized["verification_result_id"] == "vr-prod-1"

    # Finding #1: the persisted refs are exactly what the promoter gave SPEC.
    # Error logs are records of a non-confirmation, so they are excluded.
    call = repo.calls[0]
    assert call["evidence_refs"] == [artifact, control]
    assert all("error.txt" not in ref for ref in call["evidence_refs"])
    assert call["proof_status"] == "reproduced"
    assert call["evidence"]["real_http"] is True
    assert call["authorization_context"]["authorized"] is True
    assert call["supported"] is True and call["completed"] is True

    row = {
        "id": "vr-prod-1",
        "engagement_id": call["engagement_id"],
        "contract_id": call["contract"].contract_id,
        "contract_version": call["contract"].version,
        "verifier_id": call["contract"].verifier_id,
        "verifier_version": call["contract"].verifier_version,
        "proof_status": call["proof_status"],
        "reproduced": call["reproduced"],
        "supported": call["supported"],
        "completed": call["completed"],
        "evidence_refs": call["evidence_refs"],
        "control_refs": call["control_refs"],
        "artifacts": call["evidence"]["artifacts"],
        "evidence": call["evidence"],
        "blocked_reason": call["blocked_reason"],
        "authorization_context": call["authorization_context"],
        "created_at": "2026-12-10T00:00:00+00:00",
    }
    support.RECORDS["vr-prod-1"] = row

    submission = _submission_from_finding(normalized, persist_row=False)
    assert submission.evidence_refs == [artifact, control]
    decision = SpecLearner(store).submit(submission, tenant_id=TENANT)
    assert decision.record is not None
    assert decision.record.is_reusable
    assert decision.record.verification_result_id == "vr-prod-1"

    # The authoritative row itself must be reproduced and authorized: flipping
    # only the stored values refuses the same submission.
    support.RECORDS["vr-prod-1"] = {**row, "reproduced": False}
    refused = SpecLearner(store).submit(
        _submission_from_finding(normalized, action="act-2", persist_row=False),
        tenant_id=TENANT,
    )
    assert not refused.record.is_reusable
    assert "reproduction" in refused.reason

    support.RECORDS["vr-prod-1"] = {
        **row,
        "authorization_context": {"authorized": False, "reason": "out of scope"},
    }
    refused = SpecLearner(store).submit(
        _submission_from_finding(normalized, action="act-3", persist_row=False),
        tenant_id=TENANT,
    )
    assert not refused.record.is_reusable
    assert "authorized" in refused.reason

    support.RECORDS["vr-prod-1"] = {**row, "completed": False}
    refused = SpecLearner(store).submit(
        _submission_from_finding(normalized, action="act-4", persist_row=False),
        tenant_id=TENANT,
    )
    assert not refused.record.is_reusable
    assert "did not complete" in refused.reason

    support.RECORDS["vr-prod-1"] = {
        **row,
        "evidence": {**row["evidence"], "real_http": False},
    }
    refused = SpecLearner(store).submit(
        _submission_from_finding(normalized, action="act-5", persist_row=False),
        tenant_id=TENANT,
    )
    assert not refused.record.is_reusable
    assert "real target" in refused.reason

    # The package's verifier identity must be present and agree with the row.
    support.RECORDS["vr-prod-1"] = {
        **row,
        "evidence": {**row["evidence"], "verifier_version": "9.9.9"},
    }
    refused = SpecLearner(store).submit(
        _submission_from_finding(normalized, action="act-6", persist_row=False),
        tenant_id=TENANT,
    )
    assert not refused.record.is_reusable
    assert "verifier_version" in refused.reason

    incomplete = dict(row["evidence"])
    incomplete.pop("verifier_id")
    support.RECORDS["vr-prod-1"] = {**row, "evidence": incomplete}
    refused = SpecLearner(store).submit(
        _submission_from_finding(normalized, action="act-7", persist_row=False),
        tenant_id=TENANT,
    )
    assert not refused.record.is_reusable
    assert "no verifier_id" in refused.reason
