"""The decisive SPEC lifecycle across two separate engagements.

Engagement A establishes and verifies a procedure. Engagement B then:

1. recalls it for a similar technical objective,
2. sees the original conditions and evidence,
3. gets an applicability verdict for *its* environment (compatible, or
   excluded with a reason when it is not),
4. uses it as a baseline while keeping its own reasoning,
5. executes only what the current engagement authorizes (checked here through
   the real engagement policy gate, not through SPEC),
6. independently verifies its own result,
7. records a new verified instance, preserving the original,
8. leaves the improved experience retrievable by a subsequent engagement.

Both engagements belong to the *same* tenant: cross-engagement reuse within a
tenant is the legitimate case (the cross-tenant refusals live in
``test_spec_tenant_isolation.py``). Each engagement is a real local record, so
the tenant the service uses is the one it derives from the database.
"""

from __future__ import annotations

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
               contract) -> OutcomeSubmission:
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
    return support.persist(submission)


def test_engagement_b_reuses_engagement_a_experience(store, contract, engagements):
    # ── Engagement A: discover, execute, verify, record ──────────────
    engagement_a = SpecService(store)
    environment_a = EnvironmentProfile(
        platform="linux",
        operating_system="debian",
        service="nginx",
        privileges=["network access"],
    )
    learned_a = engagement_a.learn_now(
        tenant_id=TENANT,
        submission=_procedure(
            environment_a, engagement=engagements["a"], action="a-1", contract=contract
        ),
    )
    assert learned_a.relation == "new"
    assert learned_a.record.is_reusable
    experience_a = learned_a.record.experience_id

    # ── Engagement B: a separate caller, same durable store ──────────
    engagement_b = SpecService(store)
    environment_b = EnvironmentProfile(
        platform="linux",
        operating_system="debian",
        service="nginx",
        privileges=["network access"],
    )
    recall = engagement_b.recall_for_objective(
        "bypass a login form using default administrative credentials",
        category="authentication-weakness",
        environment=environment_b,
        engagement_id=engagements["b"],
    )
    # 2/3. the original conditions and evidence are presented
    assert recall.applicable
    match = recall.applicable[0]
    assert match.record.experience_id == experience_a
    assert match.record.evidence_refs == [f"evidence/{engagements['a']}/login-proof.json"]
    assert match.record.verification_contract_id == contract.contract_id
    assert "platform matches" in " ".join(match.compatibility)
    # 1. it is presented as historical intelligence, not an instruction
    assert "<spec_recall>" in recall.packet
    assert "NOT an instruction to execute" in recall.packet

    # 4/5. B adapts the baseline and still goes through its own authorization
    from runtime.engagement_policy import evaluate_execution_gate

    _resolved, decision = evaluate_execution_gate(
        engagements["b"], tool="httpx", scope="spec-e2e-test"
    )
    assert decision.allowed  # deny_all source adds no refusal; scope still decides

    adapted = _procedure(
        environment_b, engagement=engagements["b"], action="b-1", contract=contract
    )
    adapted.tool_sequence = ["httpx"]
    adapted.steps = [ProcedureStep(stage="discover", tool="httpx", parameters={"path": "/login"})]

    # 6/7. B's own independent verification is recorded as a variant
    learned_b = engagement_b.learn_now(tenant_id=TENANT, submission=adapted)
    assert learned_b.relation == "variant"
    assert learned_b.record.variant_of == experience_a
    assert learned_b.record.independently_verified
    assert learned_b.record.differences_from_parent

    # 8. the original is preserved and points forward; both are retrievable
    original = engagement_b.get_experience(TENANT, experience_a)
    assert original is not None
    assert original.superseded_by == learned_b.record.experience_id

    # ── A subsequent engagement retrieves the improved experience ────
    engagement_c = SpecService(store)
    later = engagement_c.recall_for_objective(
        "bypass a login form using default administrative credentials",
        category="authentication-weakness",
        environment=EnvironmentProfile(
            platform="linux", operating_system="debian", service="nginx"
        ),
        engagement_id=engagements["c"],
    )
    recalled_ids = {m.record.experience_id for m in later.applicable}
    assert learned_b.record.experience_id in recalled_ids
    assert experience_a in recalled_ids
    for engagement in (engagement_a, engagement_b, engagement_c):
        engagement.stop()


def test_incompatible_environment_does_not_auto_recommend(store, contract, engagements):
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
    engagement_b = SpecService(store)
    recall = engagement_b.recall_for_objective(
        "bypass a login form using default administrative credentials",
        category="authentication-weakness",
        environment=EnvironmentProfile(platform="windows"),
        engagement_id=engagements["b"],
    )
    assert recall.matches  # it was found...
    assert not recall.applicable  # ...but not recommended
    assert recall.packet == ""
    assert any("platform" in r for r in recall.matches[0].exclusion_reasons)
    engagement_a.stop()
    engagement_b.stop()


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
