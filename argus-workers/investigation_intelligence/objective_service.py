"""Objective contract service: persistence, lifecycle, attempts and verification."""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Mapping
from typing import Any

from database.investigation_repository import (
    InvestigationRepository,
    NotFoundError,
)
from investigation_intelligence.contracts import (
    DEFAULT_RETRY_POLICY,
    ExecutionAttempt,
    ObjectiveContract,
    ObjectiveStatus,
    evaluate_completion_contract,
    evaluate_prerequisites,
    utc_now_iso,
    validate_transition,
)
from investigation_intelligence.events import STATUS_EVENT_MAP, make_event

_VERIFIED_STATES = frozenset({"verified", "confirmed", "reproduced"})
_FAILED_RESULTS = frozenset({"failed", "worker_lost", "denied", "timed_out"})
_STALLED_RESULTS = frozenset({"stalled"})
_CONTEXT_MERGE_KEYS = (
    "assets",
    "endpoints",
    "identities",
    "relationships",
    "hypotheses_tested",
    "hypotheses",
    "negative_results",
    "findings",
    "target_identities",
    "coverage_objectives",
    "coverage_satisfied",
    "attack_path_prerequisites",
    "verification_records",
    "evidence",
    "evidence_types",
)


class ObjectiveContractService:
    """Create, transition, execute and verify investigation objectives."""

    def __init__(self, repository: InvestigationRepository, *, clock: Any = None) -> None:
        self.repo = repository
        self._clock = clock

    def now(self) -> Any:
        return self._clock() if self._clock is not None else None

    # ── creation ────────────────────────────────────────────────────────

    def create(
        self,
        objective: ObjectiveContract | Mapping[str, Any],
        *,
        emit_event: bool = True,
    ) -> dict[str, Any]:
        contract = (
            objective
            if isinstance(objective, ObjectiveContract)
            else ObjectiveContract.from_dict(dict(objective))
        )
        if not contract.plan_id:
            raise ValueError("objective plan_id is required")
        contract.validate_or_raise()
        with self.repo.transaction():
            row = self.repo.insert_objective(contract, now=self.now())
            if emit_event:
                self.repo.append_event(
                    make_event(
                        "OBJECTIVE_PROPOSED",
                        contract.engagement_id,
                        entity_id=contract.objective_id,
                        idempotency_key=f"OBJECTIVE_PROPOSED:{contract.objective_id}",
                        payload={
                            "objective_id": contract.objective_id,
                            "plan_id": contract.plan_id,
                            "objective_type": contract.objective_type,
                            "priority": contract.priority,
                        },
                        timestamp=utc_now_iso(),
                    ),
                    now=self.now(),
                )
        return row

    # ── lifecycle ───────────────────────────────────────────────────────

    def get(self, engagement_id: str, objective_id: str) -> dict[str, Any] | None:
        return self.repo.get_objective(engagement_id, objective_id)

    def transition(
        self,
        engagement_id: str,
        objective_id: str,
        new_status: str | ObjectiveStatus,
        *,
        expected_version: int | None = None,
        prerequisites_satisfied: bool = False,
        completion_verified: bool = False,
        recovery_decision: bool = False,
        retry_allowed: bool = False,
        reason: str = "",
        updates: Mapping[str, Any] | None = None,
        emit_event: bool = True,
    ) -> dict[str, Any]:
        current = self.repo.get_objective(engagement_id, objective_id)
        if current is None:
            raise NotFoundError(
                f"objective {objective_id!r} not found in engagement {engagement_id!r}"
            )
        target = str(getattr(new_status, "value", new_status)).upper()
        validate_transition(
            current["status"],
            target,
            prerequisites_satisfied=prerequisites_satisfied,
            completion_verified=completion_verified,
            recovery_decision=recovery_decision,
            retry_allowed=retry_allowed,
        )
        merged = dict(updates or {})
        if reason:
            if target in {
                ObjectiveStatus.BLOCKED.value,
                ObjectiveStatus.FAILED.value,
                ObjectiveStatus.STALLED.value,
                ObjectiveStatus.CANCELLED.value,
                ObjectiveStatus.SUPERSEDED.value,
            }:
                reasons = list(current.get("blocking_reasons") or [])
                if reason not in reasons:
                    reasons.append(reason)
                merged["blocking_reasons"] = reasons
        version = int(expected_version if expected_version is not None else current["version"])
        with self.repo.transaction():
            row = self.repo.transition_status(
                engagement_id,
                objective_id,
                target,
                expected_version=version,
                updates=merged,
                now=self.now(),
            )
            if emit_event:
                event_type = STATUS_EVENT_MAP.get(target, "OBJECTIVE_PROGRESS")
                payload = {
                    "objective_id": objective_id,
                    "previous_status": current["status"],
                    "status": target,
                    "version": row["version"],
                }
                if reason:
                    payload["reason"] = reason
                self.repo.append_event(
                    make_event(
                        event_type,
                        engagement_id,
                        entity_id=objective_id,
                        idempotency_key=f"{event_type}:{objective_id}:v{row['version']}",
                        payload=payload,
                        timestamp=utc_now_iso(),
                    ),
                    now=self.now(),
                )
                if target == ObjectiveStatus.COMPLETED.value:
                    self.repo.append_event(
                        make_event(
                            "OBJECTIVE_VERIFIED",
                            engagement_id,
                            entity_id=objective_id,
                            idempotency_key=f"OBJECTIVE_VERIFIED:{objective_id}:v{row['version']}",
                            payload={
                                "objective_id": objective_id,
                                "verified": True,
                                "version": row["version"],
                            },
                            timestamp=utc_now_iso(),
                        ),
                        now=self.now(),
                    )
        return row

    def readiness_blockers(
        self,
        engagement_id: str,
        objective_id: str,
        *,
        prerequisite_context: Mapping[str, Any] | None = None,
        policy_eligible: bool = True,
        policy_reason: str = "",
    ) -> list[str]:
        if not policy_eligible:
            return [f"policy_denied: {policy_reason or 'not eligible'}"]
        current = self.repo.get_objective(engagement_id, objective_id)
        if current is None:
            return ["objective_not_found"]
        if current["status"] in {
            ObjectiveStatus.COMPLETED.value,
            ObjectiveStatus.CANCELLED.value,
            ObjectiveStatus.SUPERSEDED.value,
        }:
            return [f"terminal_status:{current['status'].lower()}"]
        blockers: list[str] = []
        for dependency_id in current.get("dependencies") or []:
            dep = self.repo.get_objective(engagement_id, dependency_id)
            if dep is None:
                blockers.append(f"dependency_missing:{dependency_id}")
            elif dep["status"] != ObjectiveStatus.COMPLETED.value:
                blockers.append(f"dependency_incomplete:{dependency_id}")
        context = dict(prerequisite_context or {})
        completed = set(context.get("completed_objectives") or ())
        for dependency_id in current.get("dependencies") or []:
            dep = self.repo.get_objective(engagement_id, dependency_id)
            if dep is not None and dep["status"] == ObjectiveStatus.COMPLETED.value:
                completed.add(dependency_id)
        context["completed_objectives"] = sorted(completed)
        prereq = evaluate_prerequisites(current.get("prerequisites") or {}, context)
        if not prereq.satisfied:
            blockers.extend(prereq.reasons or ("prerequisites_not_satisfied",))
        return blockers

    def evaluate_readiness(
        self,
        engagement_id: str,
        objective_id: str,
        *,
        prerequisite_context: Mapping[str, Any] | None = None,
        policy_eligible: bool = True,
        policy_reason: str = "",
        promote: bool = True,
    ) -> tuple[bool, str]:
        current = self.repo.get_objective(engagement_id, objective_id)
        if current is None:
            raise NotFoundError(
                f"objective {objective_id!r} not found in engagement {engagement_id!r}"
            )
        if current["status"] == ObjectiveStatus.READY.value:
            blockers = self.readiness_blockers(
                engagement_id,
                objective_id,
                prerequisite_context=prerequisite_context,
                policy_eligible=policy_eligible,
                policy_reason=policy_reason,
            )
            return (not blockers, "ready" if not blockers else "; ".join(blockers))
        if current["status"] not in {
            ObjectiveStatus.PROPOSED.value,
            ObjectiveStatus.BLOCKED.value,
        }:
            return (False, f"status:{current['status'].lower()}")
        blockers = self.readiness_blockers(
            engagement_id,
            objective_id,
            prerequisite_context=prerequisite_context,
            policy_eligible=policy_eligible,
            policy_reason=policy_reason,
        )
        if blockers:
            return (False, "; ".join(blockers))
        if promote:
            self.transition(
                engagement_id,
                objective_id,
                ObjectiveStatus.READY,
                expected_version=current["version"],
                prerequisites_satisfied=True,
                reason="all mandatory prerequisites satisfied",
            )
        return (True, "ready")

    def promote_ready(
        self,
        engagement_id: str,
        *,
        prerequisite_context: Mapping[str, Any] | None = None,
        objective_ids: Iterable[str] | None = None,
    ) -> dict[str, Any]:
        wanted = set(objective_ids) if objective_ids is not None else None
        promoted: list[str] = []
        ready: list[str] = []
        blocked: list[dict[str, str]] = []
        for row in self.repo.list_objectives(engagement_id):
            if wanted is not None and row["objective_id"] not in wanted:
                continue
            if row["status"] not in {
                ObjectiveStatus.PROPOSED.value,
                ObjectiveStatus.BLOCKED.value,
                ObjectiveStatus.READY.value,
            }:
                continue
            ok, reason = self.evaluate_readiness(
                engagement_id,
                row["objective_id"],
                prerequisite_context=prerequisite_context,
                promote=True,
            )
            if ok:
                ready.append(row["objective_id"])
                if row["status"] != ObjectiveStatus.READY.value:
                    promoted.append(row["objective_id"])
            else:
                blocked.append({"objective_id": row["objective_id"], "reason": reason})
        return {"promoted": promoted, "ready": ready, "blocked": blocked}

    def block(
        self,
        engagement_id: str,
        objective_id: str,
        reason: str,
        *,
        expected_version: int | None = None,
    ) -> dict[str, Any]:
        return self.transition(
            engagement_id,
            objective_id,
            ObjectiveStatus.BLOCKED,
            expected_version=expected_version,
            reason=reason,
        )

    # ── attempts and evidence ───────────────────────────────────────────

    def record_attempt(
        self,
        engagement_id: str,
        objective_id: str,
        *,
        agent_id: str = "",
        result_classification: str = "",
        status: str = "",
        input_state_digest: str = "",
        started_at: str = "",
        completed_at: str = "",
        tool_executions: Iterable[Any] = (),
        evidence_generated: Iterable[Any] = (),
        errors: Iterable[str] = (),
        policy_decisions: Iterable[Any] = (),
        recovery_action: str = "",
        verification_result: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self.repo.transaction():
            # Compute the next attempt number inside the write transaction so
            # concurrent recorders cannot allocate the same number.
            existing = self.repo.list_attempts(engagement_id, objective_id)
            attempt_number = len(existing) + 1
            tool_list = list(tool_executions)
            evidence_list = list(evidence_generated)
            error_list = list(errors)
            policy_list = list(policy_decisions)
            attempt = ExecutionAttempt(
                attempt_id=uuid.uuid4().hex,
                engagement_id=engagement_id,
                objective_id=objective_id,
                attempt_number=attempt_number,
                agent_id=agent_id,
                status=status,
                result_classification=result_classification,
                input_state_digest=input_state_digest,
                started_at=started_at,
                completed_at=completed_at,
                tool_executions=tuple(tool_list),
                evidence_generated=tuple(evidence_list),
                errors=tuple(error_list),
                policy_decisions=tuple(policy_list),
                recovery_action=recovery_action,
                verification_result=dict(verification_result or {}),
                created_at=utc_now_iso(),
            )
            errors_found = attempt.validate()
            if errors_found:
                raise ValueError("; ".join(errors_found))
            row = self.repo.record_attempt(engagement_id, attempt, now=self.now())
            if result_classification in _STALLED_RESULTS:
                event_type = "OBJECTIVE_STALLED"
            elif result_classification in _FAILED_RESULTS:
                event_type = "OBJECTIVE_FAILED"
            else:
                event_type = "OBJECTIVE_PROGRESS"
            self.repo.append_event(
                make_event(
                    event_type,
                    engagement_id,
                    entity_id=objective_id,
                    idempotency_key=f"attempt:{row['attempt_id']}",
                    payload={
                        "objective_id": objective_id,
                        "attempt_id": row["attempt_id"],
                        "attempt_number": row["attempt_number"],
                        "result_classification": result_classification,
                        "agent_id": agent_id,
                        "evidence_generated": evidence_list,
                    },
                    timestamp=utc_now_iso(),
                ),
                now=self.now(),
            )
        return row

    def record_evidence(
        self,
        engagement_id: str,
        *,
        objective_id: str,
        attempt_id: str = "",
        evidence_id: str,
        evidence_type: str,
        source: str = "",
        target_ref: str = "",
        observed_at: Any = None,
        original_artifact_ref: str = "",
        content_digest: str = "",
        provenance: Mapping[str, Any] | None = None,
        verification_status: str = "unverified",
        policy_decision: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self.repo.transaction():
            row = self.repo.record_evidence_link(
                engagement_id,
                objective_id=objective_id,
                attempt_id=attempt_id,
                evidence_id=evidence_id,
                evidence_type=evidence_type,
                source=source,
                target_ref=target_ref,
                observed_at=observed_at,
                original_artifact_ref=original_artifact_ref,
                content_digest=content_digest,
                provenance=provenance,
                verification_status=verification_status,
                policy_decision=policy_decision,
                now=self.now(),
            )
            if str(verification_status).lower() in _VERIFIED_STATES:
                self.repo.append_event(
                    make_event(
                        "OBJECTIVE_PROGRESS",
                        engagement_id,
                        entity_id=objective_id,
                        idempotency_key=(
                            f"evidence:{objective_id}:{attempt_id}:{evidence_id}"
                        ),
                        payload={
                            "objective_id": objective_id,
                            "attempt_id": attempt_id,
                            "evidence_id": evidence_id,
                            "verification_status": verification_status,
                        },
                        timestamp=utc_now_iso(),
                    ),
                    now=self.now(),
                )
        return row

    # ── completion evaluation ───────────────────────────────────────────

    def build_evidence_context(
        self,
        engagement_id: str,
        objective_id: str,
        extra_context: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        links = self.repo.list_evidence(engagement_id, objective_id=objective_id)
        attempts = self.repo.list_attempts(engagement_id, objective_id)
        evidence: list[dict[str, Any]] = []
        verification_records: list[dict[str, Any]] = []
        evidence_types: list[str] = []
        for link in links:
            evidence_type = str(link.get("evidence_type") or "")
            if evidence_type:
                evidence_types.append(evidence_type)
            evidence.append(
                {
                    "evidence_id": link.get("evidence_id"),
                    "evidence_type": evidence_type,
                    "verification_status": link.get("verification_status"),
                    "source": link.get("source"),
                    "target_ref": link.get("target_ref"),
                    "provenance": link.get("provenance"),
                }
            )
            provenance = link.get("provenance") or {}
            status = str(link.get("verification_status") or "").lower()
            if isinstance(provenance, Mapping) and status in _VERIFIED_STATES:
                record = {
                    "objective_id": objective_id,
                    "finding_id": provenance.get("finding_id", ""),
                    "contract_id": provenance.get("contract_id", ""),
                    "contract_version": provenance.get("contract_version", "1"),
                    "verifier_id": provenance.get("verifier_id", ""),
                    "verifier_version": provenance.get("verifier_version", ""),
                    "proof_status": provenance.get("proof_status")
                    or ("reproduced" if status in _VERIFIED_STATES else status),
                    "evidence_refs": provenance.get("evidence_refs")
                    or [link.get("evidence_id")],
                }
                verification_records.append(record)
        for attempt in attempts:
            result = attempt.get("verification_result") or {}
            if isinstance(result, Mapping):
                nested = result.get("records") if isinstance(result.get("records"), list) else None
                if nested:
                    verification_records.extend(dict(item) for item in nested if isinstance(item, Mapping))
                elif result:
                    candidate = dict(result)
                    candidate.setdefault("objective_id", objective_id)
                    verification_records.append(candidate)

        context: dict[str, Any] = {
            "objective_id": objective_id,
            "evidence": evidence,
            "evidence_types": list(dict.fromkeys(evidence_types)),
            "verification_records": verification_records,
        }
        if extra_context:
            for key, value in extra_context.items():
                if key in _CONTEXT_MERGE_KEYS:
                    merged = list(context.get(key) or [])
                    incoming = value if isinstance(value, (list, tuple, set)) else [value]
                    for item in incoming:
                        if item not in merged:
                            merged.append(item)
                    context[key] = merged
                else:
                    context[key] = value
        return context

    def verify_completion(
        self,
        engagement_id: str,
        objective_id: str,
        *,
        evidence_context: Mapping[str, Any] | None = None,
        apply: bool = True,
    ) -> dict[str, Any]:
        row = self.repo.get_objective(engagement_id, objective_id)
        if row is None:
            raise NotFoundError(
                f"objective {objective_id!r} not found in engagement {engagement_id!r}"
            )
        contract = ObjectiveContract.from_dict(row)
        context = self.build_evidence_context(
            engagement_id, objective_id, extra_context=evidence_context
        )
        verdict = evaluate_completion_contract(contract.completion_contract, context)
        transitioned = False
        updated = row
        if apply and verdict.satisfied and row["status"] == ObjectiveStatus.AWAITING_VERIFICATION.value:
            with self.repo.transaction():
                updated = self.transition(
                    engagement_id,
                    objective_id,
                    ObjectiveStatus.COMPLETED,
                    expected_version=row["version"],
                    completion_verified=True,
                    reason="completion contract verified",
                )
                transitioned = True
        return {
            "objective_id": objective_id,
            "verdict": verdict.to_dict(),
            "satisfied": verdict.satisfied,
            "transitioned": transitioned,
            "objective": updated,
        }

    def next_attempt_number(self, engagement_id: str, objective_id: str) -> int:
        return len(self.repo.list_attempts(engagement_id, objective_id)) + 1

    def retry_budget_remaining(self, engagement_id: str, objective_id: str) -> bool:
        row = self.repo.get_objective(engagement_id, objective_id)
        if row is None:
            return False
        policy = row.get("retry_policy") or DEFAULT_RETRY_POLICY
        max_retries = int(policy.get("max_retries", DEFAULT_RETRY_POLICY["max_retries"]))
        attempts = self.repo.list_attempts(engagement_id, objective_id)
        failures = sum(
            1
            for attempt in attempts
            if attempt.get("result_classification") in (_FAILED_RESULTS | _STALLED_RESULTS)
        )
        return failures <= max_retries


__all__ = ["ObjectiveContractService"]
