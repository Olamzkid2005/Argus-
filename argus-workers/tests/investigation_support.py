"""Helpers shared by the investigation-intelligence acceptance tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from database.investigation_repository import InvestigationRepository
from investigation_intelligence.contracts import ObjectiveContract, ObjectiveStatus
from investigation_intelligence.objective_service import ObjectiveContractService
from investigation_intelligence.plan_service import InvestigationPlanService
from investigation_intelligence.scheduler import ObjectiveScheduler, RateBudget


def open_repo(tmp_path: Path, name: str = "investigation.db") -> InvestigationRepository:
    return InvestigationRepository(db_path=str(tmp_path / name))


def make_contract(
    engagement_id: str = "eng-1",
    objective_id: str = "obj-1",
    *,
    plan_id: str = "plan-1",
    status: str = ObjectiveStatus.PROPOSED.value,
    objective_type: str = "relationship_observation",
    title: str = "Observe a relationship",
    description: str = "Establish the relationship with an authorized observation",
    target_refs: tuple[str, ...] = ("asset:app-a",),
    dependencies: tuple[str, ...] = (),
    prerequisites: dict[str, Any] | None = None,
    required_capabilities: tuple[str, ...] = (),
    completion_contract: dict[str, Any] | None = None,
    evidence_requirements: tuple[Any, ...] | None = None,
    priority: float = 0.5,
    confidence: float = 0.7,
    owner_agent_id: str = "",
    policy_requirements: dict[str, Any] | None = None,
    provenance: dict[str, Any] | None = None,
    candidate_path_refs: tuple[str, ...] = (),
    retry_policy: dict[str, Any] | None = None,
    hypothesis_refs: tuple[str, ...] = (),
    **extra: Any,
) -> ObjectiveContract:
    if completion_contract is None:
        completion_contract = {
            "contract_version": 1,
            "all_conditions_required": True,
            "conditions": [
                {
                    "type": "evidence_exists",
                    "evidence_type": "http_observation",
                    "required": True,
                }
            ],
        }
    if evidence_requirements is None:
        evidence_requirements = ({"evidence_type": "http_observation", "required": True},)
    return ObjectiveContract(
        objective_id=objective_id,
        engagement_id=engagement_id,
        plan_id=plan_id,
        title=title,
        description=description,
        objective_type=objective_type,
        target_refs=target_refs,
        hypothesis_refs=hypothesis_refs,
        dependencies=dependencies,
        prerequisites=dict(prerequisites or {}),
        owner_agent_id=owner_agent_id,
        required_capabilities=required_capabilities,
        policy_requirements=dict(policy_requirements or {}),
        completion_contract=completion_contract,
        evidence_requirements=evidence_requirements,
        priority=priority,
        confidence=confidence,
        status=status,
        retry_policy=dict(retry_policy or {"max_retries": 2}),
        provenance=dict(provenance or {}),
        candidate_path_refs=candidate_path_refs,
        **extra,
    )


def commit_plan(
    repo: InvestigationRepository,
    contracts: list[ObjectiveContract],
    *,
    engagement_id: str = "eng-1",
    plan_id: str = "plan-1",
) -> dict[str, Any]:
    plan_service = InvestigationPlanService(repo)
    return plan_service.commit_plan(
        engagement_id,
        contracts,
        plan_id=plan_id,
        reason="test plan",
    )


def make_ready(
    repo: InvestigationRepository,
    objective_id: str,
    *,
    engagement_id: str = "eng-1",
) -> dict[str, Any]:
    service = ObjectiveContractService(repo)
    ok, reason = service.evaluate_readiness(engagement_id, objective_id, promote=True)
    assert ok, reason
    return repo.get_objective(engagement_id, objective_id)


def claim_ready(
    repo: InvestigationRepository,
    objective_id: str,
    agent_id: str = "agent-a",
    *,
    engagement_id: str = "eng-1",
) -> dict[str, Any]:
    make_ready(repo, objective_id, engagement_id=engagement_id)
    row = repo.claim_objective(engagement_id, objective_id, agent_id)
    assert row is not None
    return row


def complete_objective(
    repo: InvestigationRepository,
    *,
    engagement_id: str = "eng-1",
    objective_id: str,
    agent_id: str = "agent-a",
) -> dict[str, Any]:
    service = ObjectiveContractService(repo)
    row = repo.get_objective(engagement_id, objective_id)
    assert row is not None
    if row["status"] == ObjectiveStatus.READY.value:
        row = repo.claim_objective(engagement_id, objective_id, agent_id)
        assert row is not None
    if row["status"] == ObjectiveStatus.ASSIGNED.value:
        row = service.transition(
            engagement_id,
            objective_id,
            ObjectiveStatus.RUNNING,
            expected_version=row["version"],
        )
    attempt = service.record_attempt(
        engagement_id,
        objective_id,
        agent_id=agent_id,
        result_classification="completed",
        status="completed",
    )
    service.record_evidence(
        engagement_id,
        objective_id=objective_id,
        attempt_id=attempt["attempt_id"],
        evidence_id=f"ev-{objective_id}",
        evidence_type="http_observation",
        source="test",
        target_ref="asset:app-a",
        content_digest="digest",
        verification_status="verified",
        provenance={
            "verifier_id": "verifier-1",
            "contract_id": "contract-1",
            "contract_version": "1",
            "proof_status": "reproduced",
        },
    )
    row = repo.get_objective(engagement_id, objective_id)
    assert row is not None
    row = service.transition(
        engagement_id,
        objective_id,
        ObjectiveStatus.AWAITING_VERIFICATION,
        expected_version=row["version"],
    )
    result = service.verify_completion(engagement_id, objective_id)
    assert result["satisfied"] is True
    return result["objective"]


def make_scheduler(
    repo: InvestigationRepository,
    *,
    engagement_id: str = "eng-1",
    capabilities_by_agent: dict[str, set[str]] | None = None,
    policy_gate: Any = None,
    scope_check: Any = None,
    rate_budget: RateBudget | None = None,
    clock: Any = None,
    **kwargs: Any,
) -> ObjectiveScheduler:
    return ObjectiveScheduler(
        repo,
        engagement_id=engagement_id,
        policy_gate=policy_gate if policy_gate is not None else (lambda obj, targets: True),
        scope_check=scope_check if scope_check is not None else (lambda target: True),
        capabilities_by_agent=capabilities_by_agent
        if capabilities_by_agent is not None
        else {"agent-a": {"*"}, "agent-b": {"*"}},
        rate_budget=rate_budget,
        clock=clock,
        **kwargs,
    )
