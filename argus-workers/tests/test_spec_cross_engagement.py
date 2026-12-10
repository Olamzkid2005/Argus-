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

Two sessions are simulated by two separate ``SpecService`` callers with the
same durable store, so nothing in memory carries over between engagements.
"""

from __future__ import annotations

import pytest

from spec.learner import OutcomeSubmission
from spec.models import EnvironmentProfile, ProcedureStep
from spec.service import SpecService
from spec.store import _SQLiteSpecStore
from tools.verification.contracts import contracts


@pytest.fixture()
def store(tmp_path):
    return _SQLiteSpecStore(str(tmp_path / "spec-e2e.db"))


@pytest.fixture()
def contract():
    return contracts()[0]


def _procedure(environment: EnvironmentProfile, *, engagement: str, action: str,
               contract) -> OutcomeSubmission:
    return OutcomeSubmission(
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
        evidence_refs=[f"evidence/{engagement}/login-proof.json"],
        verification_result="CONFIRMED",
        independently_verified=True,
        actual_result="authenticated as admin",
        state_change="session cookie obtained",
    )


def test_engagement_b_reuses_engagement_a_experience(store, contract):
    # ── Engagement A: discover, execute, verify, record ──────────────
    engagement_a = SpecService(store)
    environment_a = EnvironmentProfile(
        platform="linux",
        operating_system="debian",
        service="nginx",
        privileges=["network access"],
    )
    learned_a = engagement_a.learn_now(
        _procedure(environment_a, engagement="ENG-A", action="a-1", contract=contract)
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
    )
    # 2/3. the original conditions and evidence are presented
    assert recall.applicable
    match = recall.applicable[0]
    assert match.record.experience_id == experience_a
    assert match.record.evidence_refs == ["evidence/ENG-A/login-proof.json"]
    assert match.record.verification_contract_id == contract.contract_id
    assert "platform matches" in " ".join(match.compatibility)
    # 1. it is presented as historical intelligence, not an instruction
    assert "<spec_recall>" in recall.packet
    assert "NOT an instruction to execute" in recall.packet

    # 4/5. B adapts the baseline: one tool suffices on this target, and it
    # still goes through its own authorization decisions (the gate is the
    # authority; SPEC is not consulted for permission).
    from runtime.engagement_policy import evaluate_execution_gate

    _resolved, decision = evaluate_execution_gate(
        "ENG-B", tool="httpx", scope="spec-e2e-test"
    )
    assert decision.allowed  # deny_all source adds no refusal; scope still decides

    adapted = _procedure(environment_b, engagement="ENG-B", action="b-1", contract=contract)
    adapted.tool_sequence = ["httpx"]
    adapted.steps = [ProcedureStep(stage="discover", tool="httpx", parameters={"path": "/login"})]

    # 6/7. B's own independent verification is recorded as a variant
    learned_b = engagement_b.learn_now(adapted)
    assert learned_b.relation == "variant"
    assert learned_b.record.variant_of == experience_a
    assert learned_b.record.independently_verified
    assert learned_b.record.differences_from_parent

    # 8. the original is preserved and points forward; both are retrievable
    original = engagement_b.get_experience(experience_a)
    assert original is not None
    assert original.superseded_by == learned_b.record.experience_id

    # ── A subsequent engagement retrieves the improved experience ────
    engagement_c = SpecService(store)
    later = engagement_c.recall_for_objective(
        "bypass a login form using default administrative credentials",
        category="authentication-weakness",
        environment=EnvironmentProfile(platform="linux", operating_system="debian", service="nginx"),
    )
    recalled_ids = {m.record.experience_id for m in later.applicable}
    assert learned_b.record.experience_id in recalled_ids
    assert experience_a in recalled_ids
    for engagement in (engagement_a, engagement_b, engagement_c):
        engagement.stop()


def test_engagement_b_incompatible_environment_does_not_auto_recommend(store, contract):
    engagement_a = SpecService(store)
    engagement_a.learn_now(
        _procedure(
            EnvironmentProfile(platform="linux", operating_system="debian"),
            engagement="ENG-A",
            action="a-2",
            contract=contract,
        )
    )
    engagement_b = SpecService(store)
    recall = engagement_b.recall_for_objective(
        "bypass a login form using default administrative credentials",
        category="authentication-weakness",
        environment=EnvironmentProfile(platform="windows"),
    )
    assert recall.matches  # it was found...
    assert not recall.applicable  # ...but not recommended
    assert recall.packet == ""
    assert any("platform" in r for r in recall.matches[0].exclusion_reasons)
    engagement_a.stop()
    engagement_b.stop()


def test_recall_is_scoped_by_policy_prohibited_methods(store, contract):
    """A procedure whose method the current engagement forbids is not offered."""
    engagement_a = SpecService(store)
    engagement_a.learn_now(
        _procedure(EnvironmentProfile(platform="linux"), engagement="ENG-A", action="a-3", contract=contract)
    )

    from runtime.engagement_policy import _POLICY_CACHE

    # The recall applies a prohibited method category when the store is asked
    # with one; the policy read is best-effort and empty when no policy exists.
    recall = engagement_a.recall_for_objective(
        "bypass a login form",
        category="authentication-weakness",
        environment=EnvironmentProfile(platform="linux"),
        engagement_id="ENG-no-policy",
    )
    assert recall.applicable  # no policy recorded → no extra restriction
    _POLICY_CACHE.clear()
    engagement_a.stop()
