"""Staleness: failure-driven attribution and age-based expiry.

Two independent mechanisms, both required by the audit:

* **Failure-driven** (#9): a failure of the procedure the agent actually
  recalled marks that experience stale. An unrelated failure does not.
* **Age-driven** (#10): a verified experience older than its freshness window
  is no longer presented as currently verified and reusable, and a fresh
  verification restores eligibility without rewriting history.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from spec.learner import OutcomeSubmission, SpecLearner
from spec.matcher import RecallQuery, match_experience
from spec.models import (
    EnvironmentProfile,
    ExperienceRecord,
    ProcedureStep,
    ReusabilityProfile,
)
from spec.service import SpecService
from spec.store import _SQLiteSpecStore
from tests import spec_authority_support as support
from tools.verification.contracts import contracts

TENANT = "00000000-0000-0000-0000-0000000000fa"
OTHER_TENANT = "00000000-0000-0000-0000-0000000000fb"


@pytest.fixture()
def db_path(tmp_path, monkeypatch):
    path = str(tmp_path / "spec-stale.db")
    monkeypatch.setenv("ARGUS_SPEC_DB", path)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    support.seed_engagement(path, "ENG-a", TENANT)
    support.seed_engagement(path, "ENG-b", TENANT)
    support.seed_engagement(path, "ENG-other", OTHER_TENANT)
    return path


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


def _verified(contract, *, engagement="ENG-a", action="a-1", objective="escalate privileges"):
    submission = OutcomeSubmission(
        engagement_id=engagement,
        action_id=action,
        category="privilege-escalation",
        objective=objective,
        tool="nmap",
        tool_sequence=["nmap", "enum4linux"],
        steps=[
            ProcedureStep(stage="enumerate", tool="nmap", parameters={"flags": "-sV"}),
            ProcedureStep(stage="exploit", tool="enum4linux"),
        ],
        environment=EnvironmentProfile(platform="linux", operating_system="debian"),
        proof_status="reproduced",
        verification_contract_id=contract.contract_id,
        verification_contract_version=contract.version,
        verifier_id=contract.verifier_id,
        verifier_version=contract.verifier_version,
        verification_timestamp="2026-12-01T00:00:00+00:00",
        real_http=True,
        evidence_refs=["evidence/x.json"],
        verification_result="CONFIRMED",
        independently_verified=True,
    )
    return support.persist(submission)


# ── #9 failure-driven ────────────────────────────────────────────────


def test_matching_failure_stales_the_recalled_experience(store, contract):
    learner = SpecLearner(store)
    record = learner.submit(_verified(contract), tenant_id=TENANT).record
    failure = OutcomeSubmission(
        engagement_id="ENG-a",
        action_id="a-fail",
        category=record.category,
        objective=record.objective,
        tool="nmap",
        failed=True,
        error="the sudo rule was patched",
    )
    learner.submit(
        failure, tenant_id=TENANT, recalled_experience_id=record.experience_id
    )
    stored = store.get(TENANT, record.experience_id)
    assert stored.state == "stale"
    assert stored.failure_count == 1
    assert any("patched" in c for c in stored.reusability.known_failure_conditions)


def test_unrelated_failure_cannot_stale_an_experience(store, contract):
    learner = SpecLearner(store)
    record = learner.submit(_verified(contract), tenant_id=TENANT).record
    unrelated = OutcomeSubmission(
        engagement_id="ENG-b",
        action_id="b-2",
        category="sqli",
        objective="a completely different objective",
        tool="sqlmap",
        failed=True,
        error="network unreachable",
    )
    learner.submit(
        unrelated,
        tenant_id=TENANT,
        # No recalled experience, and the digest does not match either.
    )
    stored = store.get(TENANT, record.experience_id)
    assert stored.state == "verified"
    assert stored.failure_count == 0


def test_failure_cannot_stale_another_tenants_experience(store, contract):
    learner = SpecLearner(store)
    record = learner.submit(_verified(contract), tenant_id=TENANT).record
    other = "00000000-0000-0000-0000-0000000000fb"
    failure = OutcomeSubmission(
        engagement_id="ENG-other",
        action_id="o-1",
        category=record.category,
        objective=record.objective,
        tool="nmap",
        failed=True,
        error="not mine",
    )
    # Even naming the experience id, a different tenant reads no row.
    learner.submit(
        failure, tenant_id=other, recalled_experience_id=record.experience_id
    )
    stored = store.get(TENANT, record.experience_id)
    assert stored.state == "verified"
    assert stored.failure_count == 0


# ── #10 age-based ──────────────────────────────────────────────────


def _aged(days: int, *, state="verified") -> ExperienceRecord:
    verified = datetime(2026, 1, 1, tzinfo=UTC)
    record = ExperienceRecord(
        category="privilege-escalation",
        objective="escalate",
        tool_sequence=["nmap"],
        environment=EnvironmentProfile(platform="linux"),
        state=state,
        outcome="verified",
        independently_verified=True,
        evidence_refs=["evidence/x.json"],
        proof_status="reproduced",
        verified_environment_count=1,
        verified_environments=["env"],
        success_count=1,
        verified_at=verified.isoformat(),
        reusability=ReusabilityProfile(
            applicability_confidence=0.8,
            last_verified_at=verified.isoformat(),
            revalidation_days=180,
        ),
    )
    return record


def test_age_boundary_inside_the_window_is_fresh():
    record = _aged(0)
    inside = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(days=179)
    fresh, _reason = record.is_fresh(inside)
    assert fresh


def test_age_boundary_past_the_window_is_expired():
    record = _aged(0)
    outside = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(days=181)
    fresh, reason = record.is_fresh(outside)
    assert not fresh
    assert "revalidation" in reason


def test_expired_experience_is_excluded_from_recall():
    record = _aged(400)
    match = match_experience(
        record,
        RecallQuery(
            objective="escalate",
            environment=EnvironmentProfile(platform="linux"),
            now=datetime(2026, 12, 1, tzinfo=UTC),
        ),
    )
    assert not match.applicable
    assert any("stale verification" in r for r in match.exclusion_reasons)


def test_expired_experience_is_not_reported_as_currently_verified(store, contract):
    learner = SpecLearner(store)
    record = learner.submit(_verified(contract), tenant_id=TENANT).record
    # A genuinely old record: both its verification instant and its
    # last-verified marker are old, and its window is short.
    record.reusability.revalidation_days = 1
    record.verified_at = "2020-01-01T00:00:00+00:00"
    record.reusability.last_verified_at = "2020-01-01T00:00:00+00:00"
    store.update(record)
    loaded = store.get(TENANT, record.experience_id)
    fresh, _reason = loaded.is_fresh()
    assert not fresh
    # The historical verification date is preserved verbatim.
    assert loaded.verified_at == "2020-01-01T00:00:00+00:00"


def test_reverification_restores_eligibility(store, contract):
    learner = SpecLearner(store)
    record = learner.submit(_verified(contract), tenant_id=TENANT).record
    record.verified_at = "2020-01-01T00:00:00+00:00"
    record.reusability.last_verified_at = "2020-01-01T00:00:00+00:00"
    record.reusability.revalidation_days = 30
    store.update(record)
    assert not store.get(TENANT, record.experience_id).is_fresh()[0]

    # A new independent verification in the same environment is a revalidation.
    again = _verified(contract, action="a-2")
    decision = learner.submit(again, tenant_id=TENANT)
    assert decision.relation == "instance"
    parent = store.get(TENANT, record.experience_id)
    assert parent.is_fresh()[0]
    # The original date was not rewritten, only the last-verified marker.
    assert parent.verified_at == "2020-01-01T00:00:00+00:00"


# ── #9 through the live ReAct hooks ─────────────────────


def _agent(service, engagement_id, *, can_run_procedure: bool = True):
    from agent.react_agent import ReActAgent
    from agent.tool_registry import ToolRegistry

    registry = ToolRegistry()
    if can_run_procedure:
        # The engagement can run every tool the stored procedure used;
        # otherwise the matcher correctly excludes it as unavailable.
        for name in ("nmap", "enum4linux"):
            registry.register(
                name,
                lambda **_kwargs: None,
                {"name": name, "description": "scanner", "parameters": []},
            )
    return ReActAgent(registry, engagement_id=engagement_id, spec_service=service)


def _action(tool: str):
    return type(
        "Action",
        (),
        {"tool": tool, "arguments": {}, "action_id": f"act-{tool}", "reasoning": "r", "source": "llm"},
    )()


def _failed_result(tool: str, error: str):
    from agent.agent_result import AgentResult

    return AgentResult(tool=tool, success=False, error=error)


@pytest.fixture()
def engaged_service(store, tmp_path, monkeypatch):
    """A service plus a real engagement id for the agent hooks."""
    from database.sqlite_backend import SQLiteEngagementRepo

    monkeypatch.setenv("ARGUS_SPEC_DB", store.db_path)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    engagement_id = str(
        SQLiteEngagementRepo(store.db_path).create(
            {"org_id": TENANT, "target": "https://lab.local", "status": "running"}
        )["id"]
    )
    return SpecService(store, queue_size=16), engagement_id


def test_live_hook_stales_a_recalled_experience_after_its_failure(
    engaged_service, contract
):
    service, engagement_id = engaged_service
    seeded = service.learn_now(
        tenant_id=TENANT, submission=_verified(contract, engagement=engagement_id)
    ).record
    agent = _agent(service, engagement_id)
    # The agent recalls the procedure for its objective...
    agent._spec_recall(seeded.objective)
    assert agent._spec_recalled_experience_id == seeded.experience_id
    # ...then the execution following it fails.
    agent._spec_learn(_action("nmap"), _failed_result("nmap", "the rule was patched"))
    assert service.drain(timeout=10)

    stored = service.store.get(TENANT, seeded.experience_id)
    assert stored.state == "stale"
    assert stored.failure_count == 1


def test_live_hook_ignores_an_unrelated_failure(engaged_service, contract):
    service, engagement_id = engaged_service
    seeded = service.learn_now(
        tenant_id=TENANT, submission=_verified(contract, engagement=engagement_id)
    ).record
    # This engagement cannot run the stored procedure's tools, so the matcher
    # excludes it and nothing is recalled.
    agent = _agent(service, engagement_id, can_run_procedure=False)
    agent._spec_recall(seeded.objective)
    assert agent._spec_recalled_experience_id == ""
    agent._spec_learn(_action("sqlmap"), _failed_result("sqlmap", "network unreachable"))
    assert service.drain(timeout=5)

    stored = service.store.get(TENANT, seeded.experience_id)
    assert stored.state == "verified"
    assert stored.failure_count == 0


def test_live_hook_ignores_a_different_tool_after_recall(engaged_service, contract):
    """A failure after recall is not proof it belonged to the procedure."""
    service, engagement_id = engaged_service
    seeded = service.learn_now(
        tenant_id=TENANT, submission=_verified(contract, engagement=engagement_id)
    ).record
    agent = _agent(service, engagement_id)
    agent._spec_recall(seeded.objective)
    assert agent._spec_recalled_experience_id == seeded.experience_id
    # sqlmap is not a step of the recalled nmap/enum4linux procedure.
    agent._spec_learn(_action("sqlmap"), _failed_result("sqlmap", "the payload was rejected"))
    assert service.drain(timeout=5)
    stored = service.store.get(TENANT, seeded.experience_id)
    assert stored.state == "verified"
    assert stored.failure_count == 0


def test_live_hook_ignores_a_blocked_replay(engaged_service, contract):
    service, engagement_id = engaged_service
    seeded = service.learn_now(
        tenant_id=TENANT, submission=_verified(contract, engagement=engagement_id)
    ).record
    agent = _agent(service, engagement_id)
    agent._spec_recall(seeded.objective)
    agent._spec_learn(
        _action("nmap"), _failed_result("nmap", "blocked by scope: target is out of scope")
    )
    assert service.drain(timeout=5)
    stored = service.store.get(TENANT, seeded.experience_id)
    assert stored.state == "verified"


def test_live_hook_ignores_an_infrastructure_failure(engaged_service, contract):
    service, engagement_id = engaged_service
    seeded = service.learn_now(
        tenant_id=TENANT, submission=_verified(contract, engagement=engagement_id)
    ).record
    agent = _agent(service, engagement_id)
    agent._spec_recall(seeded.objective)
    agent._spec_learn(
        _action("nmap"), _failed_result("nmap", "temporarily unavailable: network unreachable")
    )
    assert service.drain(timeout=5)
    stored = service.store.get(TENANT, seeded.experience_id)
    assert stored.state == "verified"


def test_failure_attributed_to_one_procedure_does_not_stale_a_sibling(
    engaged_service, contract
):
    service, engagement_id = engaged_service
    first = service.learn_now(
        tenant_id=TENANT, submission=_verified(contract, engagement=engagement_id)
    ).record
    second = service.learn_now(
        tenant_id=TENANT,
        submission=_verified(
            contract,
            engagement=engagement_id,
            action="a-2",
            objective="escalate privileges",
        ),
    ).record
    agent = _agent(service, engagement_id)
    agent._spec_recall(first.objective)
    agent._spec_learn(_action("nmap"), _failed_result("nmap", "the rule was patched"))
    assert service.drain(timeout=5)
    # Both share the objective; only the recalled procedure is stale.
    assert service.store.get(TENANT, first.experience_id).state == "stale"
    sibling = service.store.get(TENANT, second.experience_id)
    assert sibling is None or sibling.state in ("verified", "revalidated")
