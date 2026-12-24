"""Investigation Commander: evidence-driven observe/analyze/prioritize/plan/
delegate/supervise/verify/reassess cycle with persistent explainable decisions.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any

from database.investigation_repository import (
    InvestigationRepository,
    NotFoundError,
    to_iso,
)
from investigation_intelligence.attack_paths import (
    AttackPathAnalysisService,
    missing_evidence_opportunities,
)
from investigation_intelligence.contracts import (
    ObjectiveStatus,
    stable_digest,
)
from investigation_intelligence.events import make_event
from investigation_intelligence.objective_generation import (
    ObjectiveGenerationService,
)
from investigation_intelligence.objective_service import ObjectiveContractService
from investigation_intelligence.plan_service import InvestigationPlanService
from investigation_intelligence.prioritization import (
    AttackPathPrioritizationService,
)
from investigation_intelligence.relationship_graph import RelationshipGraph
from investigation_intelligence.scheduler import ObjectiveScheduler


def _to_epoch(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


def _plan_id(plan_like: Any) -> str:
    if not isinstance(plan_like, Mapping):
        return ""
    if plan_like.get("plan_id"):
        return str(plan_like["plan_id"])
    inner = plan_like.get("plan")
    if isinstance(inner, Mapping) and inner.get("plan_id"):
        return str(inner["plan_id"])
    return ""


class InvestigationCommander:
    """Coordinates attack-path intelligence and the objective execution DAG."""

    def __init__(
        self,
        repository: InvestigationRepository,
        engagement_id: str,
        *,
        graph: RelationshipGraph | None = None,
        clock: Any = None,
        capabilities_by_agent: Mapping[str, Iterable[str]] | None = None,
        policy_gate: Any = None,
        scope_check: Any = None,
        rate_budget: Any = None,
        analyzer: AttackPathAnalysisService | None = None,
        prioritizer: AttackPathPrioritizationService | None = None,
        generator: ObjectiveGenerationService | None = None,
        plans: InvestigationPlanService | None = None,
        objectives: ObjectiveContractService | None = None,
        scheduler: ObjectiveScheduler | None = None,
        max_replans: int = 6,
        stall_seconds: float = 120.0,
        stagnation_rounds: int = 2,
        path_policy_checker: Any = None,
        objective_policy_checker: Any = None,
    ) -> None:
        if not engagement_id:
            raise ValueError("engagement_id is required")
        self.repo = repository
        self.engagement_id = engagement_id
        self.graph = graph
        self.clock = clock
        self.analyzer = analyzer or AttackPathAnalysisService(
            repository, engagement_id=engagement_id, clock=clock
        )
        self.prioritizer = prioritizer or AttackPathPrioritizationService(repository)
        self.generator = generator or ObjectiveGenerationService(repository)
        self.plans = plans or InvestigationPlanService(repository, clock=clock)
        self.objectives = objectives or ObjectiveContractService(
            repository, clock=clock
        )
        if scheduler is None:
            scheduler = ObjectiveScheduler(
                repository,
                engagement_id=engagement_id,
                capabilities_by_agent=(
                    dict(capabilities_by_agent)
                    if capabilities_by_agent is not None
                    else {"agent-a": {"*"}, "agent-b": {"*"}}
                ),
                policy_gate=policy_gate,
                scope_check=scope_check,
                rate_budget=rate_budget,
                clock=clock,
            )
        self.scheduler = scheduler
        self.max_replans = max(0, int(max_replans))
        self.stall_seconds = float(stall_seconds)
        self.stagnation_rounds = max(1, int(stagnation_rounds))
        self.path_policy_checker = path_policy_checker
        self.objective_policy_checker = objective_policy_checker
        self._replan_counts: dict[str, int] = {}
        self._recovery_counts: dict[str, int] = {}
        self._progress_rounds: dict[str, int] = {}
        self._fingerprints: dict[str, str] = {}

    # ── time helpers ────────────────────────────────────────────────────

    def now_epoch(self) -> float:
        return float(self.clock()) if self.clock is not None else time.time()

    def now_iso(self) -> str:
        return to_iso(self.now_epoch())

    def _replan_used(self) -> int:
        return self._replan_counts.get(self.engagement_id, 0)

    def _take_replan_budget(self) -> bool:
        if self._replan_used() >= self.max_replans:
            return False
        self._replan_counts[self.engagement_id] = self._replan_used() + 1
        return True

    def _persisted_recovery_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for decision in self.repo.list_decisions(self.engagement_id, limit=10000):
            selected = decision.get("selected") or {}
            if selected.get("action") != "stalled_work_handled":
                continue
            for objective_id in selected.get("recovered") or []:
                key = str(objective_id)
                counts[key] = counts.get(key, 0) + 1
        return counts

    # ── 1. Observe ──────────────────────────────────────────────────────

    def observe(self) -> dict[str, Any]:
        plan = self.repo.latest_plan(self.engagement_id)
        objectives = self.repo.list_objectives(self.engagement_id)
        paths = self.repo.list_attack_paths(self.engagement_id)
        nodes = self.repo.list_nodes(self.engagement_id)
        relationships = self.repo.list_relationships(self.engagement_id)
        objective_counts: dict[str, int] = {}
        for row in objectives:
            objective_counts[row["status"]] = objective_counts.get(row["status"], 0) + 1
        path_states: dict[str, int] = {}
        for row in paths:
            state = str(row.get("feasibility_state") or "")
            path_states[state] = path_states.get(state, 0) + 1
        digest_payload = {
            "engagement_id": self.engagement_id,
            "plan_id": _plan_id(plan),
            "objectives": sorted(
                (row["objective_id"], row["status"], int(row.get("version", 0)))
                for row in objectives
            ),
            "paths": sorted(
                (
                    row["path_id"],
                    row.get("feasibility_state"),
                    tuple(row.get("unknown_conditions") or []),
                )
                for row in paths
            ),
            "relationships": sorted(
                (row["relationship_id"], row.get("state"), int(row.get("version", 0)))
                for row in relationships
            ),
        }
        return {
            "engagement_id": self.engagement_id,
            "plan": plan,
            "plan_id": _plan_id(plan) if plan else "",
            "objectives": objectives,
            "paths": paths,
            "nodes": nodes,
            "relationships": relationships,
            "objective_counts": objective_counts,
            "path_states": path_states,
            "ready_objective_ids": sorted(
                row["objective_id"]
                for row in objectives
                if row["status"] == ObjectiveStatus.READY.value
            ),
            "active_objective_ids": sorted(
                row["objective_id"]
                for row in objectives
                if row["status"]
                not in {
                    ObjectiveStatus.COMPLETED.value,
                    ObjectiveStatus.CANCELLED.value,
                    ObjectiveStatus.SUPERSEDED.value,
                }
            ),
            "state_digest": stable_digest(digest_payload),
        }

    def progress_fingerprint(self, snapshot: Mapping[str, Any] | None = None) -> str:
        snap = snapshot or self.observe()
        evidence = self.repo.list_evidence(self.engagement_id)
        payload = {
            "objectives": sorted(
                (row["objective_id"], row["status"])
                for row in snap["objectives"]
            ),
            "paths": sorted(
                (
                    row["path_id"],
                    row.get("feasibility_state"),
                    tuple(row.get("unknown_conditions") or []),
                )
                for row in snap["paths"]
            ),
            "relationships": sorted(
                (row["relationship_id"], row.get("state"))
                for row in snap["relationships"]
            ),
            "evidence": sorted(str(row.get("evidence_id") or "") for row in evidence),
        }
        return stable_digest(payload)

    # ── 2. Analyze ──────────────────────────────────────────────────────

    def analyze(self, snapshot: Mapping[str, Any] | None = None) -> dict[str, Any]:
        snap = snapshot or self.observe()
        missing_by_path: dict[str, list[dict[str, Any]]] = {}
        viable_paths: list[dict[str, Any]] = []
        blocked_paths: list[dict[str, Any]] = []
        for path in snap["paths"]:
            path_id = str(path["path_id"])
            state = str(path.get("feasibility_state") or "CANDIDATE")
            opportunities = missing_evidence_opportunities(path)
            missing_by_path[path_id] = opportunities
            summary = {
                "path_id": path_id,
                "feasibility_state": state,
                "impact": path.get("impact", 0.0),
                "confidence": path.get("confidence", 0.0),
                "unknown_condition_count": len(opportunities),
                "blocked_reasons": list(path.get("blocked_reasons") or []),
            }
            if state in {"CONTRADICTED", "BLOCKED"}:
                blocked_paths.append(summary)
            else:
                viable_paths.append(summary)

        blockers_by_objective: dict[str, list[str]] = {}
        for row in snap["objectives"]:
            if row["status"] in {
                ObjectiveStatus.COMPLETED.value,
                ObjectiveStatus.CANCELLED.value,
                ObjectiveStatus.SUPERSEDED.value,
            }:
                continue
            blockers = self.objectives.readiness_blockers(
                self.engagement_id, row["objective_id"]
            )
            if blockers:
                blockers_by_objective[row["objective_id"]] = blockers

        linked_conditions: dict[str, set[str]] = {}
        for path_id in missing_by_path:
            linked_conditions[path_id] = {
                str(link.get("condition_id") or "")
                for link in self.repo.objectives_for_path(
                    self.engagement_id, path_id
                )
            }
        covered_fact_keys = {
            str((row.get("provenance") or {}).get("missing_fact_key") or "")
            for row in snap["objectives"]
            if row["status"]
            not in {
                ObjectiveStatus.CANCELLED.value,
                ObjectiveStatus.SUPERSEDED.value,
            }
        }
        coverage_gaps: list[dict[str, Any]] = []
        for path_id, opportunities in missing_by_path.items():
            for opportunity in opportunities:
                condition_id = str(opportunity.get("condition_id") or "")
                missing_key = str(opportunity.get("missing_fact_key") or "")
                if condition_id in connected_conditions(
                    linked_conditions.get(path_id, set())
                ):
                    continue
                if missing_key in covered_fact_keys:
                    continue
                coverage_gaps.append(
                    {
                        "path_id": path_id,
                        "condition_id": condition_id,
                        "missing_fact_key": missing_key,
                        "capability": opportunity.get("capability", ""),
                    }
                )
        return {
            "state_digest": snap["state_digest"],
            "viable_paths": viable_paths,
            "blocked_paths": blocked_paths,
            "missing_evidence_by_path": missing_by_path,
            "missing_evidence": sorted(
                (
                    item
                    for items in missing_by_path.values()
                    for item in items
                ),
                key=lambda item: (item.get("path_id", ""), item.get("condition_id", "")),
            ),
            "blockers_by_objective": blockers_by_objective,
            "coverage_gaps": sorted(
                coverage_gaps,
                key=lambda item: (item["path_id"], item["condition_id"]),
            ),
        }

    # ── 3. Prioritize ───────────────────────────────────────────────────

    def prioritize(
        self,
        snapshot: Mapping[str, Any] | None = None,
        analysis: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        snap = snapshot or self.observe()
        return self.prioritizer.rank_investigations(
            snap["paths"],
            objectives=snap["objectives"],
            ready_objectives=snap["objectives"],
            policy_checker=self.path_policy_checker,
            objective_policy_checker=self.objective_policy_checker,
            engagement_id=self.engagement_id,
        )

    # ── decision audit ──────────────────────────────────────────────────

    def _record_decision(
        self,
        trigger_event: str,
        *,
        snapshot: Mapping[str, Any] | None = None,
        candidates: Iterable[Mapping[str, Any]] = (),
        selected: Mapping[str, Any] | None = None,
        rejected: Iterable[Mapping[str, Any]] = (),
        priority_calculation: Mapping[str, Any] | None = None,
        plan_id: str = "",
        evidence_refs: Iterable[str] = (),
        policy_decisions: Iterable[Mapping[str, Any]] = (),
    ) -> dict[str, Any]:
        snap = snapshot or {}
        decision_id = "dec:" + uuid.uuid4().hex[:24]
        payload = {
            "decision_id": decision_id,
            "trigger_event": trigger_event,
            "state_digest": str(snap.get("state_digest") or ""),
            "candidates": [dict(item) for item in candidates],
            "selected": dict(selected or {}),
            "rejected": [dict(item) for item in rejected],
            "priority_calculation": dict(priority_calculation or {}),
            "plan_id": plan_id,
            "evidence_refs": sorted({str(item) for item in evidence_refs if item}),
            "policy_decisions": [dict(item) for item in policy_decisions],
        }
        row = self.repo.record_decision(
            self.engagement_id, payload, now=self.now_epoch()
        )
        event = make_event(
            "COMMANDER_DECISION_RECORDED",
            self.engagement_id,
            entity_id=decision_id,
            payload={
                "decision_id": decision_id,
                "trigger_event": trigger_event,
                "selected": payload["selected"],
                "plan_id": plan_id,
            },
            idempotency_key=f"COMMANDER_DECISION_RECORDED:{decision_id}",
            timestamp=row.get("created_at") or self.now_iso(),
            provenance={"source": "investigation_commander"},
        )
        self.repo.append_event(event)
        return row

    # ── 4. Plan ─────────────────────────────────────────────────────────

    def plan(
        self,
        snapshot: Mapping[str, Any] | None = None,
        analysis: Mapping[str, Any] | None = None,
        prioritized: Mapping[str, Any] | None = None,
        *,
        trigger_event: str = "commander_cycle",
        reason: str = "derive objectives from attack-path intelligence",
        evidence_refs: Iterable[str] = (),
        context: Mapping[str, Any] | None = None,
        canonical_refs: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        snap = snapshot or self.observe()
        analysis = analysis or self.analyze(snap)
        prioritized = prioritized or self.prioritize(snap, analysis)
        eligible_ids = {
            str(row["path_id"])
            for row in prioritized.get("scores", [])
            if row.get("policy_eligible")
        }
        path_scores = {
            str(row["path_id"]): {
                "score": row.get("score"),
                "investigation_value": row.get("investigation_value"),
            }
            for row in prioritized.get("scores", [])
            if row.get("policy_eligible")
        }
        paths_by_id = {str(row["path_id"]): row for row in snap["paths"]}
        candidate_paths = [
            paths_by_id[path_id]
            for path_id in sorted(eligible_ids)
            if path_id in paths_by_id
        ]
        generation = self.generator.generate_for_paths(
            self.engagement_id,
            candidate_paths,
            canonical_refs=canonical_refs,
            context=context,
            path_scores=path_scores,
        )
        proposals = generation["proposals"]
        latest = self.repo.latest_plan(self.engagement_id)
        plan_row: Any = latest
        plan_action = "no_change"
        replan_bounded = False
        if proposals:
            if latest is None:
                plan_row = self.plans.commit_plan(
                    self.engagement_id,
                    proposals,
                    trigger_event="plan_created",
                    reason=reason,
                    evidence_refs=list(evidence_refs),
                )
                plan_action = "created"
            elif not self._take_replan_budget():
                plan_action = "replan_bounded"
                replan_bounded = True
            else:
                plan_row = self.plans.replan(
                    self.engagement_id,
                    trigger_event=trigger_event,
                    reason=reason,
                    new_objectives=proposals,
                    evidence_refs=list(evidence_refs),
                )
                plan_action = "revised"
            if not replan_bounded:
                self.generator.link_traceability(
                    self.engagement_id, generation["links"], now=self.now_epoch()
                )
        elif latest is None:
            plan_row = self.plans.commit_plan(
                self.engagement_id,
                (),
                trigger_event="plan_created",
                reason=reason or "no unresolved path conditions",
                evidence_refs=list(evidence_refs),
            )
            plan_action = "created_empty"
        resolved_plan_id = _plan_id(plan_row) or _plan_id(latest)
        candidates = [
            {
                "objective_id": contract.objective_id,
                "title": contract.title,
                "priority": contract.priority,
                "required_capabilities": list(contract.required_capabilities),
                "candidate_path_refs": list(contract.candidate_path_refs),
                "missing_fact_key": str(
                    (contract.provenance or {}).get("missing_fact_key") or ""
                ),
            }
            for contract in proposals
        ]
        rejected = [
            {
                "canonical_key": item.get("canonical_key"),
                "path_id": item.get("path_id"),
                "reason": item.get("reason"),
                "existing_objective_id": item.get("existing_objective_id", ""),
            }
            for item in generation["suppressed"]
        ]
        policy_decisions = [
            {
                "path_id": row.get("path_id"),
                "policy_eligible": row.get("policy_eligible"),
                "policy_reason": row.get("policy_reason", ""),
            }
            for row in prioritized.get("scores", [])
        ]
        decision = self._record_decision(
            trigger_event,
            snapshot=snap,
            candidates=candidates,
            selected={
                "action": plan_action,
                "plan_id": resolved_plan_id,
                "objective_ids": [c.objective_id for c in proposals],
            },
            rejected=rejected,
            priority_calculation={
                "formula": prioritized.get("formula", ""),
                "path_priority": prioritized.get("path_priority", []),
                "investigation_value": prioritized.get("investigation_value", []),
            },
            plan_id=resolved_plan_id,
            evidence_refs=list(evidence_refs),
            policy_decisions=policy_decisions,
        )
        return {
            "committed": plan_action in {"created", "created_empty", "revised"},
            "plan_action": plan_action,
            "plan": plan_row,
            "plan_id": resolved_plan_id,
            "proposals": proposals,
            "generated": generation,
            "suppressed": generation["suppressed"],
            "decision": decision,
            "replan_bounded": replan_bounded,
        }

    # ── 5. Delegate ─────────────────────────────────────────────────────

    def delegate(
        self,
        agent_ids: Iterable[str],
        *,
        max_per_agent: int = 1,
        context: Mapping[str, Any] | None = None,
        snapshot: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        snap = snapshot or self.observe()
        self.scheduler.promote_ready(prerequisite_context=context)
        claims: list[dict[str, Any]] = []
        for agent_id in agent_ids:
            for _ in range(max(0, int(max_per_agent))):
                row = self.scheduler.claim_next(
                    str(agent_id), prerequisite_context=context
                )
                if row is None:
                    break
                claims.append(row)
        ready_ids = [
            row["objective_id"]
            for row in snap["objectives"]
            if row["status"] == ObjectiveStatus.READY.value
        ]
        decision = self._record_decision(
            "delegation",
            snapshot=snap,
            candidates=[{"objective_id": oid} for oid in ready_ids],
            selected={
                "action": "delegated" if claims else "no_ready_objective",
                "claims": [
                    {
                        "objective_id": row["objective_id"],
                        "agent_id": row.get("assigned_agent_id", ""),
                        "status": row["status"],
                    }
                    for row in claims
                ],
            },
            rejected=[],
            priority_calculation={},
            plan_id=str(snap.get("plan_id") or ""),
        )
        return {"claims": claims, "decision": decision}

    # ── 6. Supervise (stagnation and bounded recovery) ──────────────────

    def supervise(self, *, now: Any = None) -> dict[str, Any]:
        now_epoch = float(now) if now is not None else self.now_epoch()
        now_iso = to_iso(now_epoch)
        rows = self.repo.list_objectives(self.engagement_id)
        stalled: list[str] = []
        recovered: list[str] = []
        bounded: list[dict[str, Any]] = []
        persisted_recoveries = self._persisted_recovery_counts()
        for initial in rows:
            objective_id = str(initial["objective_id"])
            row = initial
            status = str(row["status"])
            if status == ObjectiveStatus.RUNNING.value:
                evidence_ids = sorted(
                    str(evidence.get("evidence_id") or "")
                    for evidence in self.repo.list_evidence(
                        self.engagement_id, objective_id=objective_id
                    )
                )
                fingerprint = stable_digest(
                    {
                        "objective_id": objective_id,
                        "status": status,
                        "attempt_count": int(row.get("attempt_count", 0)),
                        "evidence_ids": evidence_ids,
                    }
                )
                if self._fingerprints.get(objective_id) == fingerprint:
                    rounds = self._progress_rounds.get(objective_id, 1) + 1
                else:
                    rounds = 1
                self._fingerprints[objective_id] = fingerprint
                self._progress_rounds[objective_id] = rounds
                last_seen = (
                    row.get("last_heartbeat_at")
                    or row.get("updated_at")
                    or row.get("created_at")
                )
                elapsed = (
                    now_epoch - _to_epoch(last_seen)
                    if _to_epoch(last_seen) is not None
                    else 0.0
                )
                stall_after = float(
                    (row.get("retry_policy") or {}).get(
                        "stall_seconds", self.stall_seconds
                    )
                )
                if elapsed > stall_after or rounds >= self.stagnation_rounds:
                    try:
                        self.objectives.transition(
                            self.engagement_id,
                            objective_id,
                            ObjectiveStatus.STALLED,
                            expected_version=row["version"],
                            reason="no meaningful progress within stall limits",
                        )
                    except Exception:
                        continue
                    stalled.append(objective_id)
                    refreshed = self.repo.get_objective(
                        self.engagement_id, objective_id
                    )
                    if refreshed is None:
                        continue
                    row = refreshed
                    status = str(row["status"])
            if status in {
                ObjectiveStatus.STALLED.value,
                ObjectiveStatus.FAILED.value,
            }:
                retry_policy = row.get("retry_policy") or {}
                max_retries = int(retry_policy.get("max_retries", 2))
                used = max(
                    self._recovery_counts.get(objective_id, 0),
                    persisted_recoveries.get(objective_id, 0),
                )
                if used >= max_retries:
                    bounded.append(
                        {
                            "objective_id": objective_id,
                            "status": status,
                            "reason": "retry_budget_exhausted",
                            "recovery_attempts": used,
                        }
                    )
                    continue
                try:
                    self.objectives.transition(
                        self.engagement_id,
                        objective_id,
                        ObjectiveStatus.READY,
                        expected_version=row["version"],
                        recovery_decision=True,
                        retry_allowed=True,
                        reason="commander recovery decision after bounded failure",
                    )
                except Exception:
                    continue
                self._recovery_counts[objective_id] = used + 1
                self._progress_rounds[objective_id] = 0
                self._fingerprints.pop(objective_id, None)
                recovered.append(objective_id)
        snapshot = self.observe()
        decision = None
        if stalled or recovered or bounded:
            trigger = "objective_stalled" if stalled else "supervision"
            decision = self._record_decision(
                trigger,
                snapshot=snapshot,
                candidates=[
                    {"objective_id": item} for item in sorted(set(stalled + recovered))
                ],
                selected={
                    "action": "stalled_work_handled",
                    "stalled": stalled,
                    "recovered": recovered,
                    "bounded": bounded,
                },
                rejected=[
                    {
                        "objective_id": item["objective_id"],
                        "reason": item["reason"],
                    }
                    for item in bounded
                ],
                priority_calculation={},
                plan_id=str(snapshot.get("plan_id") or ""),
            )
        return {
            "stalled": stalled,
            "recovered": recovered,
            "bounded": bounded,
            "decision": decision,
            "now": now_iso,
        }

    # ── 7. Verify ───────────────────────────────────────────────────────

    def verify_awaiting(
        self, *, context: Mapping[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        snapshot = self.observe()
        outcomes: list[dict[str, Any]] = []
        for row in snapshot["objectives"]:
            if row["status"] != ObjectiveStatus.AWAITING_VERIFICATION.value:
                continue
            objective_id = row["objective_id"]
            evidence_ids = [
                str(evidence.get("evidence_id") or "")
                for evidence in self.repo.list_evidence(
                    self.engagement_id, objective_id=objective_id
                )
            ]
            result = self.objectives.verify_completion(
                self.engagement_id,
                objective_id,
                evidence_context=context,
            )
            if result.get("satisfied"):
                outcomes.append(
                    {
                        "objective_id": objective_id,
                        "satisfied": True,
                        "action": "completed",
                        "objective": result.get("objective"),
                    }
                )
                continue
            current = self.repo.get_objective(self.engagement_id, objective_id)
            if current is None:
                continue
            failure_reason = str(
                result.get("reason")
                or (result.get("verdict") or {}).get("reason")
                or "completion contract not satisfied"
            )
            try:
                self.objectives.transition(
                    self.engagement_id,
                    objective_id,
                    ObjectiveStatus.FAILED,
                    expected_version=current["version"],
                    reason="verification failed: " + failure_reason,
                )
            except Exception as exc:
                outcomes.append(
                    {
                        "objective_id": objective_id,
                        "satisfied": False,
                        "action": "transition_skipped",
                        "reason": str(exc),
                    }
                )
                continue
            plan_revision = None
            if (
                self.repo.latest_plan(self.engagement_id) is not None
                and self._take_replan_budget()
            ):
                plan_revision = self.plans.replan(
                    self.engagement_id,
                    trigger_event="verification_failed",
                    reason=f"objective {objective_id} failed verification",
                    evidence_refs=evidence_ids,
                    new_objectives=(),
                )
            current_snapshot = self.observe()
            decision = self._record_decision(
                "verification_failed",
                snapshot=current_snapshot,
                candidates=[{"objective_id": objective_id}],
                selected={
                    "action": "failed_and_replanned",
                    "objective_id": objective_id,
                    "plan_id": _plan_id(plan_revision)
                    or str(current_snapshot.get("plan_id") or ""),
                    "reason": failure_reason,
                },
                rejected=[{"reason": "objective_completed_without_valid_evidence"}],
                priority_calculation={},
                plan_id=_plan_id(plan_revision)
                or str(current_snapshot.get("plan_id") or ""),
                evidence_refs=evidence_ids,
            )
            outcomes.append(
                {
                    "objective_id": objective_id,
                    "satisfied": False,
                    "action": "failed_and_replanned",
                    "reason": failure_reason,
                    "plan": plan_revision,
                    "decision": decision,
                }
            )
        return outcomes

    # ── 8. Reassess ─────────────────────────────────────────────────────

    def handle_relationship_change(
        self,
        changed_relationship_ids: Iterable[str],
        *,
        graph: RelationshipGraph | None = None,
        context: Mapping[str, Any] | None = None,
        sources: Iterable[str] | None = None,
        targets: Iterable[str] | None = None,
        evidence_refs: Iterable[str] = (),
    ) -> dict[str, Any]:
        used_graph = graph or self.graph
        if used_graph is None:
            used_graph = RelationshipGraph.load(
                self.repo, self.engagement_id, clock=self.clock
            )
        recalc = self.analyzer.recalculate_for_relationship_change(
            used_graph,
            list(changed_relationship_ids),
            sources=sources,
            targets=targets,
            context=context,
            emit_events=True,
        )
        contradicted_path_ids = [
            str(row["path_id"])
            for row in recalc.get("paths", [])
            if str(row.get("feasibility_state")) == "CONTRADICTED"
        ]
        supersession: dict[str, Any] = {"superseded": [], "plan": None}
        if contradicted_path_ids:
            if self._take_replan_budget():
                supersession = self.generator.supersede_for_invalidation(
                    self.engagement_id,
                    plan_service=self.plans,
                    contradicted_path_ids=contradicted_path_ids,
                    trigger_event="relationship_contradicted",
                    reason="contradictory evidence invalidated candidate path objectives",
                    evidence_refs=evidence_refs,
                )
            else:
                supersession = {
                    "superseded": [],
                    "plan": None,
                    "bounded": True,
                    "reason": "replan_budget_exhausted",
                }
        return {
            "recalculation": recalc,
            "supersession": supersession,
            "contradicted_path_ids": contradicted_path_ids,
            "recalculated_path_ids": recalc.get("recalculated_path_ids", []),
        }

    def reassess(
        self,
        trigger_event: str = "cycle",
        *,
        graph: RelationshipGraph | None = None,
        changed_relationship_ids: Iterable[str] = (),
        evidence_refs: Iterable[str] = (),
        context: Mapping[str, Any] | None = None,
        canonical_refs: Mapping[str, str] | None = None,
        sources: Iterable[str] | None = None,
        targets: Iterable[str] | None = None,
        agents: Iterable[str] | None = None,
        max_per_agent: int = 1,
        delegate: bool = False,
        verify: bool = False,
        supervise: bool = False,
    ) -> dict[str, Any]:
        if self._replan_used() >= self.max_replans:
            snapshot = self.observe()
            decision = self._record_decision(
                "replan_bounded",
                snapshot=snapshot,
                selected={
                    "action": "terminated_bounded",
                    "trigger_event": trigger_event,
                },
                rejected=[{"reason": "max_replans_reached"}],
                priority_calculation={},
                plan_id=str(snapshot.get("plan_id") or ""),
                evidence_refs=list(evidence_refs),
            )
            return {
                "bounded": True,
                "decision": decision,
                "claims": [],
                "plan": None,
                "snapshot": snapshot,
                "analysis": {},
                "prioritized": {},
                "relationship_change": None,
                "verification": [],
                "supervision": None,
            }
        relationship_change = None
        changed_ids = list(changed_relationship_ids)
        if changed_ids:
            relationship_change = self.handle_relationship_change(
                changed_ids,
                graph=graph,
                context=context,
                sources=sources,
                targets=targets,
                evidence_refs=evidence_refs,
            )
        snapshot = self.observe()
        analysis = self.analyze(snapshot)
        prioritized = self.prioritize(snapshot, analysis)
        plan_result = self.plan(
            snapshot,
            analysis,
            prioritized,
            trigger_event=trigger_event,
            reason=f"reassessment triggered by {trigger_event}",
            evidence_refs=evidence_refs,
            context=context,
            canonical_refs=canonical_refs,
        )
        verified = self.verify_awaiting(context=context) if verify else []
        supervised = self.supervise() if supervise else None
        claims: list[dict[str, Any]] = []
        if delegate and agents is not None:
            delegation = self.delegate(
                agents,
                max_per_agent=max_per_agent,
                context=context,
                snapshot=snapshot,
            )
            claims = delegation["claims"]
        snapshot_after = self.observe()
        selected = {
            "trigger_event": trigger_event,
            "plan_action": plan_result.get("plan_action"),
            "plan_id": plan_result.get("plan_id")
            or str(snapshot_after.get("plan_id") or ""),
            "objective_ids": [
                contract.objective_id for contract in plan_result.get("proposals", [])
            ],
            "claimed_objectives": [claim["objective_id"] for claim in claims],
            "superseded": (
                (relationship_change or {})
                .get("supersession", {})
                .get("superseded", [])
            ),
            "verified_outcomes": [
                {
                    "objective_id": outcome.get("objective_id"),
                    "action": outcome.get("action"),
                }
                for outcome in verified
            ],
        }
        decision = self._record_decision(
            trigger_event,
            snapshot=snapshot_after,
            candidates=[
                {
                    "path_id": row.get("path_id"),
                    "rank": row.get("rank"),
                    "score": row.get("score"),
                }
                for row in prioritized.get("path_priority", [])
            ],
            selected=selected,
            rejected=[
                {
                    "path_id": row.get("path_id"),
                    "reason": row.get("policy_reason", "policy ineligible"),
                }
                for row in prioritized.get("ineligible", [])
            ],
            priority_calculation={
                "formula": prioritized.get("formula", ""),
                "path_priority": prioritized.get("path_priority", []),
                "investigation_value": prioritized.get("investigation_value", []),
                "execution_readiness": prioritized.get("execution_readiness", []),
            },
            plan_id=selected["plan_id"],
            evidence_refs=list(evidence_refs),
            policy_decisions=[
                {
                    "path_id": row.get("path_id"),
                    "policy_eligible": row.get("policy_eligible"),
                    "policy_reason": row.get("policy_reason", ""),
                }
                for row in prioritized.get("scores", [])
            ],
        )
        return {
            "bounded": bool(plan_result.get("replan_bounded")),
            "decision": decision,
            "snapshot": snapshot_after,
            "analysis": analysis,
            "prioritized": prioritized,
            "plan": plan_result,
            "relationship_change": relationship_change,
            "verification": verified,
            "supervision": supervised,
            "claims": claims,
        }

    def run_cycle(self, **kwargs: Any) -> dict[str, Any]:
        return self.reassess(**kwargs)

    # ── explainability chain ────────────────────────────────────────────

    def explain_objective(self, objective_id: str) -> dict[str, Any]:
        row = self.repo.get_objective(self.engagement_id, objective_id)
        if row is None:
            raise NotFoundError(
                f"objective {objective_id!r} not found in engagement {self.engagement_id!r}"
            )
        provenance = dict(row.get("provenance") or {})
        links = self.repo.paths_for_objective(self.engagement_id, objective_id)
        path_ids = list(
            dict.fromkeys(
                list(row.get("candidate_path_refs") or [])
                + list(provenance.get("path_ids") or [])
                + [str(link.get("path_id") or "") for link in links]
            )
        )
        path_ids = [path_id for path_id in path_ids if path_id]
        condition_ids = {
            str(item) for item in (provenance.get("condition_ids") or []) if item
        }
        if provenance.get("condition_id"):
            condition_ids.add(str(provenance["condition_id"]))
        missing_fact_key = str(provenance.get("missing_fact_key") or "")
        security_objectives: list[dict[str, Any]] = []
        candidate_paths: list[dict[str, Any]] = []
        unresolved_conditions: list[dict[str, Any]] = []
        for path_id in path_ids:
            path = self.repo.get_attack_path(self.engagement_id, path_id)
            if path is None:
                continue
            candidate_paths.append(
                {
                    "path_id": path_id,
                    "source_node": path.get("source_node"),
                    "target_node": path.get("target_node"),
                    "node_sequence": list(path.get("node_sequence") or []),
                    "edge_sequence": list(path.get("edge_sequence") or []),
                    "feasibility_state": path.get("feasibility_state"),
                    "blocked_reasons": list(path.get("blocked_reasons") or []),
                    "impact": path.get("impact", 0.0),
                    "confidence": path.get("confidence", 0.0),
                    "unknown_conditions": list(path.get("unknown_conditions") or []),
                }
            )
            target_node = self.repo.get_node(
                self.engagement_id, str(path.get("target_node") or "")
            ) or {}
            security_objectives.append(
                {
                    "target_node": path.get("target_node"),
                    "canonical_key": target_node.get("canonical_key")
                    or path.get("target_node"),
                    "label": target_node.get("label", ""),
                    "impact": path.get("impact", 0.0),
                    "path_id": path_id,
                }
            )
            for condition in path.get("condition_details") or path.get("conditions") or []:
                if not isinstance(condition, Mapping):
                    continue
                details = dict(condition.get("details") or {})
                matches_condition = (
                    str(condition.get("condition_id") or "") in condition_ids
                    if condition_ids
                    else False
                )
                matches_key = (
                    bool(missing_fact_key)
                    and str(details.get("missing_fact_key") or "") == missing_fact_key
                )
                if condition_ids and not (matches_condition or matches_key):
                    continue
                if not condition_ids and not matches_key:
                    continue
                unresolved_conditions.append(
                    {
                        "path_id": path_id,
                        "condition_id": str(condition.get("condition_id") or ""),
                        "kind": str(condition.get("kind") or ""),
                        "description": str(condition.get("description") or ""),
                        "status": str(condition.get("status") or ""),
                        "missing_fact_key": str(
                            details.get("missing_fact_key") or ""
                        ),
                        "edge_id": str(condition.get("edge_id") or ""),
                        "node_id": str(condition.get("node_id") or ""),
                        "investigation_hint": str(
                            details.get("investigation_hint") or ""
                        ),
                    }
                )
        evidence = self.repo.list_evidence(
            self.engagement_id, objective_id=objective_id
        )
        attempts = self.repo.list_attempts(self.engagement_id, objective_id)
        verified_evidence = [
            item
            for item in evidence
            if str(item.get("verification_status") or "").lower()
            in {"verified", "confirmed", "reproduced"}
        ]
        current_paths = []
        for path_id in path_ids:
            current = self.repo.get_attack_path(self.engagement_id, path_id)
            if current is not None:
                current_paths.append(
                    {
                        "path_id": path_id,
                        "feasibility_state": current.get("feasibility_state"),
                        "unknown_conditions": list(
                            current.get("unknown_conditions") or []
                        ),
                        "blocked_reasons": list(current.get("blocked_reasons") or []),
                    }
                )
        latest_decisions = self.repo.list_decisions(self.engagement_id, limit=5)
        latest_decision = latest_decisions[0] if latest_decisions else None
        investigation_objective = {
            "objective_id": row["objective_id"],
            "title": row.get("title", ""),
            "description": row.get("description", ""),
            "objective_type": row.get("objective_type", ""),
            "status": row.get("status", ""),
            "required_capabilities": list(row.get("required_capabilities") or []),
            "completion_contract": row.get("completion_contract") or {},
            "evidence_requirements": list(row.get("evidence_requirements") or []),
            "priority": row.get("priority", 0.0),
            "priority_explanation": provenance.get("priority_explanation", ""),
            "dependencies": list(row.get("dependencies") or []),
            "canonical_key": row.get("canonical_key", ""),
        }
        evidence_and_verification = {
            "evidence": [
                {
                    "evidence_id": item.get("evidence_id"),
                    "evidence_type": item.get("evidence_type"),
                    "attempt_id": item.get("attempt_id"),
                    "verification_status": item.get("verification_status"),
                    "source": item.get("source"),
                    "target_ref": item.get("target_ref"),
                    "content_digest": item.get("content_digest"),
                }
                for item in evidence
            ],
            "attempts": [
                {
                    "attempt_id": item.get("attempt_id"),
                    "attempt_number": item.get("attempt_number"),
                    "agent_id": item.get("agent_id"),
                    "status": item.get("status"),
                    "result_classification": item.get("result_classification"),
                    "recovery_action": item.get("recovery_action"),
                    "verification_result": item.get("verification_result"),
                }
                for item in attempts
            ],
            "verified_evidence_count": len(verified_evidence),
            "objective_status": row.get("status", ""),
        }
        updated_and_next = {
            "paths_now": current_paths,
            "latest_decision": (
                {
                    "decision_id": latest_decision.get("decision_id"),
                    "trigger_event": latest_decision.get("trigger_event"),
                    "selected": latest_decision.get("selected"),
                    "plan_id": latest_decision.get("plan_id"),
                    "evidence_refs": list(
                        latest_decision.get("evidence_refs") or []
                    ),
                }
                if latest_decision is not None
                else None
            ),
        }
        chain = [
            {
                "stage": "security_objective",
                "question": "What matters?",
                "data": security_objectives,
            },
            {
                "stage": "candidate_attack_path",
                "question": "What might connect to it?",
                "data": candidate_paths,
            },
            {
                "stage": "unresolved_condition",
                "question": "What do we not know?",
                "data": unresolved_conditions,
            },
            {
                "stage": "investigation_objective",
                "question": "What must we establish?",
                "data": investigation_objective,
            },
            {
                "stage": "evidence_and_verification",
                "question": "What did we actually learn?",
                "data": evidence_and_verification,
            },
            {
                "stage": "updated_intelligence_and_next_decision",
                "question": "What should we investigate now, and why?",
                "data": updated_and_next,
            },
        ]
        return {
            "objective_id": objective_id,
            "engagement_id": self.engagement_id,
            "security_objective": security_objectives,
            "candidate_paths": candidate_paths,
            "unresolved_conditions": unresolved_conditions,
            "investigation_objective": investigation_objective,
            "evidence_and_verification": evidence_and_verification,
            "updated_intelligence_and_next_decision": updated_and_next,
            "links": links,
            "chain": chain,
        }


def connected_conditions(values: set[str]) -> set[str]:
    """Condition ids linked from a path (compatibility helper)."""
    return {value for value in values if value}


InvestigationCommanderAlias = InvestigationCommander

__all__ = ["InvestigationCommander"]
