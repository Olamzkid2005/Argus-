"""Versioned objective-plan service (DAG validation + atomic revisions)."""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Mapping
from typing import Any

from database.investigation_repository import InvestigationRepository
from investigation_intelligence.contracts import (
    DagValidationResult,
    ObjectiveContract,
    ObjectiveContractError,
    ObjectiveStatus,
    utc_now_iso,
    validate_objective_dag,
)
from investigation_intelligence.events import make_event
from investigation_intelligence.objective_service import ObjectiveContractService


class InvestigationPlanService:
    """Validate objective DAGs and commit versioned plan revisions atomically."""

    def __init__(
        self,
        repository: InvestigationRepository,
        *,
        objective_service: ObjectiveContractService | None = None,
        clock: Any = None,
    ) -> None:
        self.repo = repository
        self.objectives = objective_service or ObjectiveContractService(
            repository, clock=clock
        )
        self._clock = clock

    def now(self) -> Any:
        return self._clock() if self._clock is not None else None

    @staticmethod
    def _coerce(
        objectives: Iterable[ObjectiveContract | Mapping[str, Any]],
        *,
        plan_id: str | None = None,
        engagement_id: str | None = None,
    ) -> list[ObjectiveContract]:
        contracts: list[ObjectiveContract] = []
        for item in objectives:
            if isinstance(item, ObjectiveContract):
                contract = ObjectiveContract.from_dict(item.to_dict())
            else:
                contract = ObjectiveContract.from_dict(dict(item))
            if engagement_id is not None and not contract.engagement_id:
                contract.engagement_id = engagement_id
            if plan_id is not None:
                # The plan revision that introduces an objective owns its plan_id.
                contract.plan_id = plan_id
            contracts.append(contract)
        return contracts

    def validate_plan(
        self,
        engagement_id: str,
        objectives: Iterable[ObjectiveContract | Mapping[str, Any]],
        *,
        plan_id: str | None = None,
        policy_validator: Any | None = None,
        prerequisite_context: Mapping[str, Any] | None = None,
        extra_validation_objectives: Iterable[ObjectiveContract | Mapping[str, Any]] = (),
    ) -> DagValidationResult:
        contracts = self._coerce(
            objectives,
            plan_id=plan_id or None,
            engagement_id=engagement_id,
        )
        for contract in contracts:
            if not contract.plan_id:
                contract.plan_id = "uncommitted-plan"
            if not contract.engagement_id:
                contract.engagement_id = engagement_id
        combined = contracts + self._coerce(
            extra_validation_objectives, engagement_id=engagement_id
        )
        return validate_objective_dag(
            combined,
            engagement_id=engagement_id,
            policy_validator=policy_validator,
            prerequisite_context=prerequisite_context,
        )

    def commit_plan(
        self,
        engagement_id: str,
        objectives: Iterable[ObjectiveContract | Mapping[str, Any]] = (),
        *,
        plan_id: str | None = None,
        revision: int | None = None,
        parent_plan_id: str | None = None,
        status: str = "committed",
        trigger_event: str = "plan_created",
        reason: str = "",
        added_objectives: Iterable[str] | None = None,
        removed_objectives: Iterable[str] = (),
        modified_dependencies: Iterable[Any] = (),
        retained_completed: Iterable[str] | None = None,
        superseded_objectives: Iterable[str] = (),
        supersede_objective_ids: Iterable[str] = (),
        evidence_refs: Iterable[str] = (),
        expected_previous_plan_id: str | None = None,
        policy_validator: Any | None = None,
        prerequisite_context: Mapping[str, Any] | None = None,
        extra_validation_objectives: Iterable[ObjectiveContract | Mapping[str, Any]] = (),
        emit_events: bool = True,
    ) -> dict[str, Any]:
        resolved_plan_id = plan_id or uuid.uuid4().hex
        removed_ids = list(removed_objectives)
        modified_dependency_list = list(modified_dependencies)
        supersede_ids = list(dict.fromkeys(supersede_objective_ids or ()))
        superseded = list(superseded_objectives or ())
        evidence_list = list(evidence_refs)
        contracts = self._coerce(
            objectives,
            plan_id=resolved_plan_id,
            engagement_id=engagement_id,
        )
        validation = self.validate_plan(
            engagement_id,
            contracts,
            plan_id=resolved_plan_id,
            policy_validator=policy_validator,
            prerequisite_context=prerequisite_context,
            extra_validation_objectives=extra_validation_objectives,
        )
        if not validation.valid:
            raise ObjectiveContractError(validation.errors)
        existing_ids = {
            row["objective_id"] for row in self.repo.list_objectives(engagement_id)
        }
        duplicates = [
            contract.objective_id
            for contract in contracts
            if contract.objective_id in existing_ids
            and contract.objective_id not in set(supersede_ids)
        ]
        if duplicates:
            raise ObjectiveContractError(
                [f"duplicate objective_id {objective_id!r}" for objective_id in duplicates]
            )

        for objective_id in supersede_ids:
            if objective_id not in superseded:
                superseded.append(objective_id)

        existing = self.repo.list_objectives(engagement_id)
        completed_ids = [
            row["objective_id"]
            for row in existing
            if row["status"] == ObjectiveStatus.COMPLETED.value
            and row["objective_id"] not in set(supersede_ids)
        ]
        retained = (
            list(retained_completed)
            if retained_completed is not None
            else completed_ids
        )
        latest = self.repo.latest_plan(engagement_id)
        added = (
            list(added_objectives)
            if added_objectives is not None
            else [contract.objective_id for contract in contracts]
        )
        is_revision = latest is not None or parent_plan_id is not None
        event_type = "PLAN_REVISED" if is_revision else "PLAN_CREATED"
        plan_event = make_event(
            event_type,
            engagement_id,
            entity_id=resolved_plan_id,
            idempotency_key=f"{event_type}:{resolved_plan_id}",
            payload={
                "plan_id": resolved_plan_id,
                "parent_plan_id": parent_plan_id,
                "trigger_event": trigger_event,
                "reason": reason,
                "added_objectives": added,
                "removed_objectives": removed_ids,
                "superseded_objectives": superseded,
                "retained_completed": retained,
                "evidence_refs": evidence_list,
            },
            timestamp=utc_now_iso(),
        )
        with self.repo.transaction():
            plan_row = self.repo.save_plan_revision(
                engagement_id,
                plan_id=resolved_plan_id,
                revision=revision,
                parent_plan_id=parent_plan_id,
                status=status,
                trigger_event=trigger_event,
                reason=reason,
                added_objectives=added,
                removed_objectives=removed_ids,
                modified_dependencies=modified_dependency_list,
                retained_completed=retained,
                superseded_objectives=superseded,
                evidence_refs=evidence_list,
                objectives=contracts,
                supersede_objective_ids=supersede_ids,
                expected_previous_plan_id=expected_previous_plan_id,
                now=self.now(),
                event=plan_event if emit_events else None,
            )
            if emit_events:
                for contract in contracts:
                    self.repo.append_event(
                        make_event(
                            "OBJECTIVE_PROPOSED",
                            engagement_id,
                            entity_id=contract.objective_id,
                            idempotency_key=f"OBJECTIVE_PROPOSED:{contract.objective_id}",
                            payload={
                                "objective_id": contract.objective_id,
                                "plan_id": resolved_plan_id,
                                "objective_type": contract.objective_type,
                                "priority": contract.priority,
                                "candidate_path_refs": list(contract.candidate_path_refs),
                            },
                            timestamp=utc_now_iso(),
                        ),
                        now=self.now(),
                    )
                for objective_id in superseded:
                    self.repo.append_event(
                        make_event(
                            "OBJECTIVE_SUPERSEDED",
                            engagement_id,
                            entity_id=objective_id,
                            idempotency_key=f"OBJECTIVE_SUPERSEDED:{objective_id}:{resolved_plan_id}",
                            payload={
                                "objective_id": objective_id,
                                "superseded_by_plan": resolved_plan_id,
                                "reason": reason,
                            },
                            timestamp=utc_now_iso(),
                        ),
                        now=self.now(),
                    )
        return {
            "plan": plan_row,
            "objectives": self.repo.list_objectives(
                engagement_id, plan_id=resolved_plan_id
            ),
            "all_objectives": self.repo.list_objectives(engagement_id),
        }

    def replan(
        self,
        engagement_id: str,
        *,
        trigger_event: str,
        reason: str,
        new_objectives: Iterable[ObjectiveContract | Mapping[str, Any]] = (),
        supersede_objective_ids: Iterable[str] = (),
        removed_objectives: Iterable[str] | None = None,
        modified_dependencies: Iterable[Any] = (),
        evidence_refs: Iterable[str] = (),
        expected_previous_plan_id: str | None = None,
        policy_validator: Any | None = None,
        prerequisite_context: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        latest = self.repo.latest_plan(engagement_id)
        existing = self.repo.list_objectives(engagement_id)
        supersede_ids = list(dict.fromkeys(supersede_objective_ids or ()))
        supersede_set = set(supersede_ids)
        for row in existing:
            if row["objective_id"] in supersede_set and row["status"] == ObjectiveStatus.COMPLETED.value:
                raise ObjectiveContractError(
                    [f"completed objective {row['objective_id']!r} cannot be superseded"]
                )
        active_existing = [
            row
            for row in existing
            if row["status"]
            not in {ObjectiveStatus.SUPERSEDED.value, ObjectiveStatus.CANCELLED.value}
            and row["objective_id"] not in supersede_set
        ]
        plan_id = uuid.uuid4().hex
        new_contracts = self._coerce(
            new_objectives,
            plan_id=plan_id,
            engagement_id=engagement_id,
        )
        validation = validate_objective_dag(
            [
                ObjectiveContract.from_dict(row)
                for row in active_existing
            ]
            + new_contracts,
            engagement_id=engagement_id,
            policy_validator=policy_validator,
            prerequisite_context=prerequisite_context,
        )
        if not validation.valid:
            raise ObjectiveContractError(validation.errors)

        new_ids = {contract.objective_id for contract in new_contracts}
        retained_ids = {row["objective_id"] for row in active_existing}
        after_ids = retained_ids | new_ids
        if removed_objectives is None:
            removed_ids = [
                row["objective_id"]
                for row in existing
                if row["objective_id"] not in after_ids
                and row["objective_id"] not in supersede_set
            ]
        else:
            removed_ids = list(removed_objectives)
        retained_completed = [
            row["objective_id"]
            for row in existing
            if row["status"] == ObjectiveStatus.COMPLETED.value
            and row["objective_id"] not in supersede_set
        ]
        return self.commit_plan(
            engagement_id,
            new_contracts,
            plan_id=plan_id,
            parent_plan_id=latest["plan_id"] if latest else None,
            trigger_event=trigger_event,
            reason=reason,
            removed_objectives=removed_ids,
            modified_dependencies=modified_dependencies,
            retained_completed=retained_completed,
            superseded_objectives=supersede_ids,
            supersede_objective_ids=supersede_ids,
            evidence_refs=evidence_refs,
            expected_previous_plan_id=(
                expected_previous_plan_id
                if expected_previous_plan_id is not None
                else (latest["plan_id"] if latest else None)
            ),
            policy_validator=policy_validator,
            prerequisite_context=prerequisite_context,
            extra_validation_objectives=[
                ObjectiveContract.from_dict(row) for row in active_existing
            ],
        )

    def plan_state(
        self,
        engagement_id: str,
        *,
        prerequisite_context: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        latest = self.repo.latest_plan(engagement_id)
        objectives = self.repo.list_objectives(engagement_id)
        non_terminal = [
            ObjectiveContract.from_dict(row)
            for row in objectives
            if row["status"]
            not in {ObjectiveStatus.SUPERSEDED.value, ObjectiveStatus.CANCELLED.value}
        ]
        dag = validate_objective_dag(
            non_terminal,
            engagement_id=engagement_id,
            prerequisite_context=prerequisite_context,
        )
        return {
            "plan": latest,
            "plans": self.repo.list_plans(engagement_id),
            "objectives": objectives,
            "dag": dag,
        }


__all__ = ["InvestigationPlanService"]
