"""SPEC stays inside the current engagement; cross-engagement reuse is Incremental Intelligence.

Engagement A establishes and verifies a procedure. A different engagement B in
the *same* tenant must not recall it: SPEC is engagement-scoped learning, while
Incremental Intelligence owns reuse across engagements under its tenant,
project and sharing controls.

The tests also pin that B learning its own outcome does not link to or mutate
A's experience, and that each engagement can still recall its own verified
experience. Cross-tenant refusals live in ``test_spec_tenant_isolation.py``.
"""

from __future__ import annotations

import copy
import uuid

import pytest

from spec.learner import OutcomeSubmission
from spec.models import EnvironmentProfile, ProcedureStep
from spec.service import SpecService
from spec.store import _SQLiteSpecStore, reset_spec_store
from tests import spec_authority_support as support
from tools.verification.contracts import contracts

TENANT = "00000000-0000-0000-0000-00000000b001"


@pytest.fixture()
def db_path(tmp_path, monkeypatch):
    path = str(tmp_path / "spec-e2e.db")
    monkeypatch.setenv("ARGUS_SPEC_DB", path)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    reset_spec_store()
    yield path
    reset_spec_store()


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


@pytest.fixture()
def engagements(db_path):
    """Create real engagements for this tenant and return their ids."""
    from database.sqlite_backend import SQLiteEngagementRepo

    repo = SQLiteEngagementRepo(db_path)

    def _create() -> str:
        return str(
            repo.create(
                {
                    "org_id": TENANT,
                    "target": "https://example.com",
                    "target_url": "https://example.com",
                    "status": "running",
                }
            )["id"]
        )

    return {"a": _create(), "b": _create(), "c": _create()}


def _procedure(environment: EnvironmentProfile, *, engagement: str, action: str,
               contract, persist: bool = True) -> OutcomeSubmission:
    submission = OutcomeSubmission(
        engagement_id=engagement,
        action_id=action,
        category="authentication-weakness",
        objective="bypass a login form using default administrative credentials",
        tool="hydra",
        tool_sequence=["httpx", "hydra"],
        steps=[
            ProcedureStep(stage="discover", tool="httpx", parameters={"path": "/login"}),
            ProcedureStep(stage="brute-force", tool="hydra", parameters={"service": "http-post-form"}),
        ],
        rationale="the login form returned a distinct length for a valid credential",
        expected_result="an authenticated session",
        environment=environment,
        proof_status="reproduced",
        verification_contract_id=contract.contract_id,
        verification_contract_version=contract.version,
        verifier_id=contract.verifier_id,
        verifier_version=contract.verifier_version,
        verification_timestamp="2026-12-01T00:00:00+00:00",
        real_http=True,
        evidence_refs=[f"evidence/{engagement}/login-proof.json"],
        verification_result="CONFIRMED",
        independently_verified=True,
        actual_result="authenticated as admin",
        state_change="session cookie obtained",
    )
    # Reusable experience requires the persisted verification row the production
    # path writes; register the row this submission cites.
    return support.persist(submission) if persist else submission


def _environment() -> EnvironmentProfile:
    return EnvironmentProfile(
        platform="linux",
        operating_system="debian",
        service="nginx",
        privileges=["network access"],
    )


def test_engagement_b_does_not_recall_engagement_a_experience(store, contract, engagements):
    engagement_a = SpecService(store)
    learned_a = engagement_a.learn_now(
        tenant_id=TENANT,
        submission=_procedure(
            _environment(), engagement=engagements["a"], action="a-1", contract=contract
        ),
    )
    assert learned_a.relation == "new"
    assert learned_a.record.is_reusable
    experience_a = learned_a.record.experience_id

    # Engagement A recalls its own verified experience.
    own = engagement_a.recall_for_objective(
        "bypass a login form using default administrative credentials",
        category="authentication-weakness",
        environment=_environment(),
        engagement_id=engagements["a"],
    )
    assert own.applicable
    assert own.applicable[0].record.experience_id == experience_a
    assert "<spec_recall>" in own.packet
    assert "HISTORICAL INTELLIGENCE" in own.packet

    # Engagement B (same tenant) gets nothing from A's engagement.
    engagement_b = SpecService(store)
    recall_b = engagement_b.recall_for_objective(
        "bypass a login form using default administrative credentials",
        category="authentication-weakness",
        environment=_environment(),
        engagement_id=engagements["b"],
    )
    assert not recall_b.applicable
    assert recall_b.matches == []
    assert recall_b.packet == ""
    assert experience_a not in str(recall_b.to_dict())

    for service in (engagement_a, engagement_b):
        service.stop()


def test_engagement_b_learning_its_own_outcome_stays_separate(store, contract, engagements):
    engagement_a = SpecService(store)
    learned_a = engagement_a.learn_now(
        tenant_id=TENANT,
        submission=_procedure(
            _environment(), engagement=engagements["a"], action="a-1", contract=contract
        ),
    )
    experience_a = learned_a.record.experience_id

    engagement_b = SpecService(store)
    learned_b = engagement_b.learn_now(
        tenant_id=TENANT,
        submission=_procedure(
            _environment(), engagement=engagements["b"], action="b-1", contract=contract
        ),
    )
    assert learned_b.recorded
    assert learned_b.relation == "new"
    assert learned_b.record.experience_id != experience_a
    assert learned_b.record.variant_of == ""
    assert learned_b.record.source_engagement_id == engagements["b"]

    # B learns its own experience; A's original is untouched by B's lineage.
    original = store.get(TENANT, experience_a)
    assert original.superseded_by == ""
    assert original.success_count == 1
    recalled_b = engagement_b.recall_for_objective(
        "bypass a login form using default administrative credentials",
        category="authentication-weakness",
        environment=_environment(),
        engagement_id=engagements["b"],
    )
    recalled_ids_b = {m.record.experience_id for m in recalled_b.applicable}
    assert recalled_ids_b == {learned_b.record.experience_id}

    # A still sees only its own experience.
    recalled_a = engagement_a.recall_for_objective(
        "bypass a login form using default administrative credentials",
        category="authentication-weakness",
        environment=_environment(),
        engagement_id=engagements["a"],
    )
    assert {m.record.experience_id for m in recalled_a.applicable} == {experience_a}

    for service in (engagement_a, engagement_b):
        service.stop()


def test_incompatible_environment_does_not_auto_recommend_within_engagement(
    store, contract, engagements
):
    engagement_a = SpecService(store)
    engagement_a.learn_now(
        tenant_id=TENANT,
        submission=_procedure(
            EnvironmentProfile(platform="linux", operating_system="debian"),
            engagement=engagements["a"],
            action="a-2",
            contract=contract,
        ),
    )
    recall = engagement_a.recall_for_objective(
        "bypass a login form using default administrative credentials",
        category="authentication-weakness",
        environment=EnvironmentProfile(platform="windows"),
        engagement_id=engagements["a"],
    )
    assert recall.matches  # it was found...
    assert not recall.applicable  # ...but not recommended
    assert recall.packet == ""
    assert any("platform" in r for r in recall.matches[0].exclusion_reasons)
    engagement_a.stop()


def test_engagement_b_cannot_learn_from_engagement_a_verification(
    store, contract, engagements
):
    """A valid verification from A cannot be re-labelled as B's experience."""
    service_a = SpecService(store)
    learned_a = service_a.learn_now(
        tenant_id=TENANT,
        submission=_procedure(
            _environment(), engagement=engagements["a"], action="a-1", contract=contract
        ),
    )
    proof_id = learned_a.record.verification_result_id
    assert proof_id

    # B submits the same persisted verification result, explicitly naming A as
    # its evidence engagement. The proof row is valid and owned by the same
    # tenant, but it does not belong to B's engagement.
    borrowed = _procedure(
        _environment(),
        engagement=engagements["b"],
        action="b-1",
        contract=contract,
        persist=False,
    )
    borrowed.evidence_engagement_id = engagements["a"]
    borrowed.verification_result_id = proof_id

    service_b = SpecService(store)
    decision = service_b.learn_now(tenant_id=TENANT, submission=borrowed)
    assert not decision.recorded
    assert decision.record is None
    assert "differs" in decision.reason

    # No B-owned record was created from A's proof, and B recalls nothing.
    assert store.query(TENANT, source_engagement_id=engagements["b"]) == []
    recall_b = service_b.recall_for_objective(
        "bypass a login form using default administrative credentials",
        category="authentication-weakness",
        environment=_environment(),
        engagement_id=engagements["b"],
    )
    assert recall_b.matches == []
    assert recall_b.packet == ""
    assert learned_a.record.experience_id not in str(recall_b.to_dict())

    for service in (service_a, service_b):
        service.stop()


def test_engagement_b_failure_with_same_procedure_does_not_stale_a(
    store, contract, engagements
):
    """A failure in B with the same digest and environment cannot stale A's record."""
    service_a = SpecService(store)
    learned_a = service_a.learn_now(
        tenant_id=TENANT,
        submission=_procedure(
            _environment(), engagement=engagements["a"], action="a-1", contract=contract
        ),
    )
    experience_a = learned_a.record.experience_id

    failure = _procedure(
        _environment(),
        engagement=engagements["b"],
        action="b-fail",
        contract=contract,
        persist=False,
    )
    failure.proof_status = ""
    failure.verification_result_id = ""
    failure.verification_result = ""
    failure.independently_verified = False
    failure.evidence_refs = []
    failure.failed = True
    failure.failure_kind = "procedure_step"
    failure.error = "hydra login returned an unexpected error page"

    service_b = SpecService(store)
    decision = service_b.learn_now(tenant_id=TENANT, submission=failure)
    assert decision.recorded
    assert decision.relation == "diagnostic"

    original = store.get(TENANT, experience_a)
    assert original.state == "verified"
    assert original.failure_count == 0
    assert original.success_count == 1

    for service in (service_a, service_b):
        service.stop()


def test_mismatched_stored_record_is_ignored_at_recall_and_lineage(
    store, contract, engagements
):
    """A legacy row with source B and evidence A is never recalled or used as lineage."""
    service = SpecService(store)
    learned_a = service.learn_now(
        tenant_id=TENANT,
        submission=_procedure(
            _environment(), engagement=engagements["a"], action="a-1", contract=contract
        ),
    )
    learned_b = service.learn_now(
        tenant_id=TENANT,
        submission=_procedure(
            _environment(), engagement=engagements["b"], action="b-1", contract=contract
        ),
    )
    tampered = store.get(TENANT, learned_b.record.experience_id)
    assert tampered is not None
    tampered.evidence_engagement_id = engagements["a"]
    store.update(tampered)
    assert not tampered.has_consistent_provenance()

    # Recall for B ignores the mismatched row.
    recall_b = service.recall_for_objective(
        "bypass a login form using default administrative credentials",
        category="authentication-weakness",
        environment=_environment(),
        engagement_id=engagements["b"],
    )
    assert recall_b.matches == []
    assert recall_b.packet == ""
    assert tampered.experience_id not in str(recall_b.to_dict())

    # A failure in B cannot stale a mismatched row either.
    failure = _procedure(
        _environment(),
        engagement=engagements["b"],
        action="b-fail",
        contract=contract,
        persist=False,
    )
    failure.proof_status = ""
    failure.verification_result_id = ""
    failure.verification_result = ""
    failure.independently_verified = False
    failure.evidence_refs = []
    failure.failed = True
    failure.failure_kind = "procedure_step"
    failure.error = "hydra login returned an unexpected error page"
    assert service.learn_now(tenant_id=TENANT, submission=failure).recorded
    assert store.get(TENANT, tampered.experience_id).state == "verified"

    # A new verified outcome in B does not link to the mismatched row.
    learned_b2 = service.learn_now(
        tenant_id=TENANT,
        submission=_procedure(
            _environment(), engagement=engagements["b"], action="b-2", contract=contract
        ),
    )
    assert learned_b2.recorded
    assert learned_b2.record.variant_of == ""
    assert learned_b2.record.experience_id != tampered.experience_id

    # A's own record is still consistent and unaffected.
    assert store.get(TENANT, learned_a.record.experience_id).state == "verified"

    # The audit reports exactly the mismatched row.
    audit = service.audit_provenance(TENANT)
    assert [r.experience_id for r in audit] == [tampered.experience_id]
    service.stop()


def _mismatched_copy(record, *, source: str, evidence: str, index: int):
    clone = copy.deepcopy(record)
    clone.experience_id = str(uuid.uuid4())
    clone.source_engagement_id = source
    clone.evidence_engagement_id = evidence
    clone.submission_key = f"legacy-mismatch-{index}-{clone.experience_id}"
    clone.created_at = f"2030-01-01T00:00:{index % 60:02d}+00:00"
    return clone


def test_mismatched_rows_do_not_consume_the_recall_limit(
    store, contract, engagements
):
    """More mismatched rows than the query limit cannot hide a valid record."""
    service = SpecService(store)
    learned_b = service.learn_now(
        tenant_id=TENANT,
        submission=_procedure(
            _environment(), engagement=engagements["b"], action="b-valid",
            contract=contract,
        ),
    )
    valid_id = learned_b.record.experience_id
    base = store.get(TENANT, valid_id)
    assert base is not None
    # 105 newer mismatched rows exceed the 100-row recall window.
    for index in range(105):
        store.save(
            _mismatched_copy(
                base,
                source=engagements["b"],
                evidence=engagements["a"],
                index=index,
            )
        )
    recall_b = service.recall_for_objective(
        "bypass a login form using default administrative credentials",
        category="authentication-weakness",
        environment=_environment(),
        engagement_id=engagements["b"],
    )
    assert {m.record.experience_id for m in recall_b.applicable} == {valid_id}
    service.stop()


def test_updated_mismatched_records_do_not_consume_the_recall_limit(
    store, contract, engagements
):
    """In-place updates that corrupt provenance cannot hide a valid record."""
    service = SpecService(store)
    learned_b = service.learn_now(
        tenant_id=TENANT,
        submission=_procedure(
            _environment(), engagement=engagements["b"], action="b-valid",
            contract=contract,
        ),
    )
    valid_id = learned_b.record.experience_id
    base = store.get(TENANT, valid_id)
    assert base is not None
    # Store 105 newer consistent records, then corrupt their provenance in
    # place through store.update(). They exceed the 100-row recall window.
    tampered_ids = []
    for index in range(105):
        clone = _mismatched_copy(
            base,
            source=engagements["b"],
            evidence=engagements["b"],
            index=index,
        )
        store.save(clone)
        tampered_ids.append(clone.experience_id)
    for tampered_id in tampered_ids:
        stored = store.get(TENANT, tampered_id)
        assert stored is not None
        stored.evidence_engagement_id = engagements["a"]
        store.update(stored)
    recall_b = service.recall_for_objective(
        "bypass a login form using default administrative credentials",
        category="authentication-weakness",
        environment=_environment(),
        engagement_id=engagements["b"],
    )
    assert {m.record.experience_id for m in recall_b.applicable} == {valid_id}
    service.stop()


def test_audit_provenance_paginates_through_the_whole_catalogue(
    monkeypatch, store, contract, engagements
):
    """The audit crosses page boundaries and finds every mismatch."""
    import spec.service as service_module

    monkeypatch.setattr(service_module, "_AUDIT_PAGE_SIZE", 2)
    service = SpecService(store)
    service.learn_now(
        tenant_id=TENANT,
        submission=_procedure(
            _environment(), engagement=engagements["a"], action="a-valid",
            contract=contract,
        ),
    )
    learned_b = service.learn_now(
        tenant_id=TENANT,
        submission=_procedure(
            _environment(), engagement=engagements["b"], action="b-valid",
            contract=contract,
        ),
    )
    base = store.get(TENANT, learned_b.record.experience_id)
    assert base is not None
    expected = []
    for index in range(3):
        clone = _mismatched_copy(
            base,
            source=engagements["b"],
            evidence=engagements["a"],
            index=index,
        )
        store.save(clone)
        expected.append(clone.experience_id)
    # 5 total rows with page size 2 means 3 pages.
    audit = service.audit_provenance(TENANT)
    assert {r.experience_id for r in audit} == set(expected)
    service.stop()


def test_recall_without_resolvable_engagement_is_refused(store, contract):
    """No tenant context means no recall, never a global read."""
    service = SpecService(store)
    service.learn_now(
        tenant_id=TENANT,
        submission=_procedure(
            EnvironmentProfile(platform="linux"), engagement="ENG-any", action="a-3",
            contract=contract,
        ),
    )
    result = service.recall_for_objective(
        "bypass a login form", environment=EnvironmentProfile(platform="linux")
    )
    assert not result.applicable
    assert result.packet == ""
    assert "no engagement context" in result.reason
    service.stop()
