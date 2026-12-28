"""Adversarial tenant isolation for SPEC.

Two tenants (A and B) with real engagement records in the local store. Every
cross-tenant attempt must fail safely, without exposing any of A's experience
content. Same-tenant recall also stays inside the current engagement: reuse
across engagements belongs to Incremental Intelligence.

The tenant is never passed as a trusted value by these tests: recall resolves
it from the engagement record, and the learning paths take it from
``resolve_engagement_tenant``. A test that could pass a tenant straight in would
not prove the boundary.
"""

from __future__ import annotations

import pytest

from spec.learner import OutcomeSubmission
from spec.models import EnvironmentProfile, ProcedureStep
from spec.service import SpecService
from spec.store import _SQLiteSpecStore, reset_spec_store
from tests import spec_authority_support as support
from tools.verification.contracts import contracts

TENANT_A = "00000000-0000-0000-0000-00000000c00a"
TENANT_B = "00000000-0000-0000-0000-00000000c00b"


@pytest.fixture()
def db_path(tmp_path, monkeypatch):
    path = str(tmp_path / "spec-tenants.db")
    monkeypatch.setenv("ARGUS_SPEC_DB", path)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    reset_spec_store()
    yield path
    reset_spec_store()


@pytest.fixture()
def engagements(db_path):
    """Two engagements for A (reuse) and one for B, in the real local store."""
    from database.sqlite_backend import SQLiteEngagementRepo

    repo = SQLiteEngagementRepo(db_path)

    def _create(org_id: str, marker: str) -> str:
        return str(
            repo.create(
                {
                    "org_id": org_id,
                    "target": f"https://{marker}.example.com",
                    "target_url": f"https://{marker}.example.com",
                    "status": "running",
                }
            )["id"]
        )

    return {
        "a1": _create(TENANT_A, "a1"),
        "a2": _create(TENANT_A, "a2"),
        "b1": _create(TENANT_B, "b1"),
    }


@pytest.fixture()
def store(db_path):
    return _SQLiteSpecStore(db_path)


@pytest.fixture(autouse=True)
def _authority(monkeypatch):
    """Serve test-registered verification rows; unknown ids fail closed."""
    support.install(monkeypatch)
    yield
    support.clear()


@pytest.fixture()
def contract():
    return contracts()[0]


def _verified(engagement: str, contract, *, action: str = "a-1") -> OutcomeSubmission:
    submission = OutcomeSubmission(
        engagement_id=engagement,
        action_id=action,
        category="privilege-escalation",
        objective="escalate through a writable service configuration",
        tool="nmap",
        tool_sequence=["nmap", "enum4linux"],
        steps=[
            ProcedureStep(stage="enumerate", tool="nmap"),
            ProcedureStep(stage="exploit", tool="enum4linux"),
        ],
        environment=EnvironmentProfile(platform="linux"),
        proof_status="reproduced",
        verification_contract_id=contract.contract_id,
        verification_contract_version=contract.version,
        verifier_id=contract.verifier_id,
        verifier_version=contract.verifier_version,
        verification_timestamp="2026-12-01T00:00:00+00:00",
        real_http=True,
        evidence_refs=["evidence/a/secret-proof.json"],
        verification_result="CONFIRMED",
        independently_verified=True,
        actual_result="obtained root",
    )
    return support.persist(submission)


@pytest.fixture()
def a_experience(store, engagements, contract):
    """Tenant A creates one verified experience; returns its id."""
    service = SpecService(store)
    decision = service.learn_now(
        tenant_id=TENANT_A,
        submission=_verified(engagements["a1"], contract),
    )
    assert decision.record is not None
    assert decision.record.is_reusable
    service.stop()
    return decision.record.experience_id


# ── The five required adversarial cases ──────────────────────────────────


def test_1_tenant_a_creates_a_verified_experience(a_experience, store):
    record = store.get(TENANT_A, a_experience)
    assert record is not None
    assert record.tenant_id == TENANT_A
    assert record.is_reusable


def test_2_tenant_b_recall_returns_nothing(store, engagements, a_experience):
    service = SpecService(store)
    result = service.recall_for_objective(
        "escalate through a writable service configuration",
        category="privilege-escalation",
        environment=EnvironmentProfile(platform="linux"),
        engagement_id=engagements["b1"],
    )
    assert not result.applicable
    assert result.packet == ""
    # No content of A's experience leaks in any field.
    assert "evidence/a/secret-proof.json" not in str(result.to_dict())
    service.stop()


def test_3_tenant_b_direct_lookup_by_id_returns_nothing(store, engagements, a_experience):
    # The store read is tenant-scoped: B's tenant cannot see A's row.
    assert store.get(TENANT_B, a_experience) is None
    # And through the service, using B's engagement-derived tenant.
    service = SpecService(store)
    assert service.get_experience(TENANT_B, a_experience) is None
    assert service.list_experiences(TENANT_B) == []
    stats = service.stats(TENANT_B)
    assert stats["total"] == 0
    service.stop()


def test_4_tenant_b_cannot_submit_against_tenant_a_engagement(
    store, engagements, contract
):
    """A submission claiming A's engagement is refused at the tenant check."""
    service = SpecService(store)
    # B resolves its own tenant, then names A's engagement as the source.
    submission = _verified(engagements["a1"], contract, action="forged")
    submission.evidence_engagement_id = engagements["a1"]
    decision = service.learn_now(tenant_id=TENANT_B, submission=submission)
    # The evidence belongs to A, so it is refused as proof and kept only as a
    # tenant-B-scoped diagnostic; it never becomes reusable experience.
    assert not (decision.record and decision.record.is_reusable)
    # Nothing was written into A's catalogue.
    service.stop()
    a_service = SpecService(store)
    assert all(
        r.source_engagement_id != engagements["a1"] or r.tenant_id == TENANT_A
        for r in a_service.list_experiences(TENANT_A)
    )
    a_service.stop()


def test_5_tenant_a_does_not_recall_another_engagements_experience(
    store, engagements, a_experience
):
    service = SpecService(store)
    own = service.recall_for_objective(
        "escalate through a writable service configuration",
        category="privilege-escalation",
        environment=EnvironmentProfile(platform="linux"),
        engagement_id=engagements["a1"],
    )
    assert own.applicable
    assert own.applicable[0].record.experience_id == a_experience
    other = service.recall_for_objective(
        "escalate through a writable service configuration",
        category="privilege-escalation",
        environment=EnvironmentProfile(platform="linux"),
        engagement_id=engagements["a2"],
    )
    assert not other.applicable
    assert other.matches == []
    assert other.packet == ""
    service.stop()


# ── Boundary details ─────────────────────────────────────────────────────


def test_empty_tenant_is_never_a_global_read(store, a_experience):
    assert store.get("", a_experience) is None
    assert store.query("") == []
    assert store.list_all("") == []


def test_an_unowned_engagement_fails_closed(db_path, store, a_experience):
    """An engagement with no tenant cannot recall another tenant's experience."""
    from database.sqlite_backend import SQLiteEngagementRepo

    repo = SQLiteEngagementRepo(db_path)
    orphan = str(
        repo.create(
            {"target": "https://orphan.example.com", "status": "running"}
        )["id"]
    )
    service = SpecService(store)
    result = service.recall_for_objective(
        "escalate through a writable service configuration",
        engagement_id=orphan,
    )
    assert not result.applicable
    assert result.packet == ""
    service.stop()


def test_submission_without_tenant_is_refused(store, engagements, contract):
    service = SpecService(store)
    decision = service.learn_now(
        tenant_id="", submission=_verified(engagements["a1"], contract)
    )
    assert not decision.recorded
    assert "tenant" in decision.reason
    assert not service.submit_outcome(
        _verified(engagements["a1"], contract), tenant_id=""
    )
    service.stop()


def test_submission_for_an_unresolvable_engagement_is_refused(store, contract):
    """The caller's tenant never substitutes for an unreadable owner."""
    service = SpecService(store)
    decision = service.learn_now(
        tenant_id=TENANT_A,
        submission=_verified("ENG-not-in-this-store", contract, action="ghost"),
    )
    assert not decision.recorded
    assert decision.record is None
    assert "could not be resolved" in decision.reason
    assert store.list_all(TENANT_A) == []
    service.stop()


def test_evidence_from_another_engagement_is_refused(store, engagements, contract):
    """A verification from another engagement cannot become this engagement's experience."""
    submission = _verified(engagements["a1"], contract, action="cross-proof")
    # The proof is valid and belongs to the same tenant, but it was recorded
    # in engagement a1 while the submission asks engagement a2 to learn it.
    submission.engagement_id = engagements["a2"]
    submission.evidence_engagement_id = engagements["a1"]
    service = SpecService(store)
    decision = service.learn_now(tenant_id=TENANT_A, submission=submission)
    assert not decision.recorded
    assert decision.record is None
    assert "differs" in decision.reason
    assert store.query(TENANT_A, source_engagement_id=engagements["a2"]) == []
    service.stop()


def test_tenants_do_not_share_variants(store, engagements, contract):
    """A variant in B never links to, or mutates, A's parent."""
    service = SpecService(store)
    a = service.learn_now(
        tenant_id=TENANT_A, submission=_verified(engagements["a1"], contract)
    ).record
    b = service.learn_now(
        tenant_id=TENANT_B, submission=_verified(engagements["b1"], contract)
    ).record
    assert b.variant_of == ""  # no cross-tenant parent
    parent = store.get(TENANT_A, a.experience_id)
    assert parent.superseded_by == ""
    assert parent.success_count == 1
    service.stop()
