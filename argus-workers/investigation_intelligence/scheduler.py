"""Dependency-aware objective scheduler.

The scheduler calculates the ready frontier from persisted state and claims
objectives through the repository's lease/fencing protocol. Authorization is
never inferred from priority or graph state: the policy/scope gate is called
again immediately before every claim.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime
from typing import Any

from database.investigation_repository import InvestigationRepository, to_iso
from investigation_intelligence.contracts import (
    ObjectiveContract,
    ObjectiveStatus,
    utc_now_iso,
)
from investigation_intelligence.events import make_event
from investigation_intelligence.objective_service import ObjectiveContractService

logger = logging.getLogger(__name__)


def _to_epoch(value: Any = None) -> float:
    if value is None:
        return datetime.now(UTC).timestamp()
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=UTC)
        return dt.timestamp()
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return datetime.now(UTC).timestamp()


class RateBudget:
    """Sliding-window shared rate budget (safe across concurrent schedulers)."""

    def __init__(self, max_actions: int = 100, window_seconds: float = 60.0) -> None:
        if isinstance(max_actions, bool) or int(max_actions) < 0:
            raise ValueError("max_actions must be a non-negative integer")
        if float(window_seconds) <= 0:
            raise ValueError("window_seconds must be positive")
        self.max_actions = int(max_actions)
        self.window_seconds = float(window_seconds)
        self._lock = threading.Lock()
        self._events: dict[str, list[float]] = {}
        self._blocked = 0

    def _prune(self, key: str, now: float) -> list[float]:
        cutoff = now - self.window_seconds
        kept = [stamp for stamp in self._events.get(key, []) if stamp > cutoff]
        self._events[key] = kept
        return kept

    def remaining(self, key: str, now: Any = None) -> int:
        now_epoch = _to_epoch(now)
        with self._lock:
            used = len(self._prune(str(key), now_epoch))
            return max(0, self.max_actions - used)

    def try_consume(self, key: str, now: Any = None, cost: int = 1) -> bool:
        if cost < 0:
            raise ValueError("cost must be non-negative")
        now_epoch = _to_epoch(now)
        with self._lock:
            used = self._prune(str(key), now_epoch)
            if len(used) + cost > self.max_actions:
                self._blocked += 1
                return False
            used.extend([now_epoch] * cost)
            self._events[str(key)] = used
            return True

    @property
    def blocked_count(self) -> int:
        return self._blocked


class ObjectiveScheduler:
    """Calculate the ready frontier and claim eligible objectives."""

    def __init__(
        self,
        repository: InvestigationRepository,
        *,
        engagement_id: str,
        objective_service: ObjectiveContractService | None = None,
        policy_gate: Callable[[dict[str, Any], list[str]], Any] | None = None,
        scope_check: Callable[[str], bool] | None = None,
        capabilities_by_agent: Mapping[str, Iterable[str]] | None = None,
        default_agent: str = "generalist",
        max_concurrent_per_engagement: int = 4,
        max_concurrent_per_agent: int = 2,
        max_concurrent_per_target: int = 2,
        rate_budget: RateBudget | None = None,
        clock: Any = None,
        lease_seconds: int = 300,
    ) -> None:
        if not engagement_id:
            raise ValueError("engagement_id is required")
        self.repo = repository
        self.engagement_id = engagement_id
        self.clock = clock
        self.objectives = objective_service or ObjectiveContractService(
            repository, clock=clock
        )
        self.policy_gate = policy_gate
        self.scope_check = scope_check
        self.capabilities_by_agent: dict[str, set[str]] = {
            str(agent): set(str(cap) for cap in caps)
            for agent, caps in (capabilities_by_agent or {default_agent: ()}).items()
        }
        self.default_agent = default_agent
        self.max_concurrent_per_engagement = int(max_concurrent_per_engagement)
        self.max_concurrent_per_agent = int(max_concurrent_per_agent)
        self.max_concurrent_per_target = int(max_concurrent_per_target)
        self.rate_budget = rate_budget
        self.lease_seconds = int(lease_seconds)
        self._claim_lock = threading.Lock()

    def _now_epoch(self) -> float:
        return _to_epoch(self.clock() if self.clock is not None else None)

    def _now_iso(self) -> str:
        return to_iso(self._now_epoch())

    # ── policy / scope gates ────────────────────────────────────────────

    def _target_refs(self, objective: Mapping[str, Any]) -> list[str]:
        policy_req = objective.get("policy_requirements") or {}
        configured = policy_req.get("targets") if isinstance(policy_req, Mapping) else None
        refs: list[str] = []
        if isinstance(configured, (list, tuple)):
            refs.extend(str(item) for item in configured)
        # Every target reference must be scope-checked, including canonical
        # target_refs when policy_requirements also lists targets.
        refs.extend(str(ref) for ref in objective.get("target_refs") or [])
        return list(dict.fromkeys(ref for ref in refs if ref.strip()))

    def authorize_dispatch(self, objective: Mapping[str, Any]) -> tuple[bool, str]:
        """Authoritative dispatch authorization: policy gate plus target scope."""
        return self._check_policy(objective)

    @staticmethod
    def _coerce_gate_result(result: Any) -> tuple[bool, str]:
        if isinstance(result, bool):
            return result, ""
        if isinstance(result, Mapping):
            allowed = result.get("allowed", result.get("eligible", False))
            reason = str(result.get("reason") or result.get("policy_reason") or "")
            return (allowed is True), reason
        if isinstance(result, (tuple, list)):
            allowed = result[0] if result else False
            reason = str(result[1]) if len(result) > 1 else ""
            return (allowed is True), reason
        allowed_attr = getattr(result, "allowed", None)
        if isinstance(allowed_attr, bool):
            return allowed_attr, str(getattr(result, "reason", "") or "")
        return False, "policy gate returned unsupported decision"

    def _check_policy(self, objective: Mapping[str, Any]) -> tuple[bool, str]:
        policy_req = objective.get("policy_requirements") or {}
        if not isinstance(policy_req, Mapping):
            policy_req = {}
        targets = self._target_refs(objective)
        if "authentication_required" in policy_req and policy_req.get(
            "authentication_required"
        ):
            # Authentication state is checked by the existing execution gate.
            pass
        if self.policy_gate is not None:
            try:
                result = self.policy_gate(dict(objective), targets)
            except Exception as exc:  # fail closed
                return False, f"policy evaluation failed: {exc}"
            allowed, denied_reason = self._coerce_gate_result(result)
            if not allowed:
                return False, denied_reason or "engagement policy denied execution"
            return self._check_scope(targets)
        try:
            from runtime.engagement_policy import evaluate_execution_gate

            tools = policy_req.get("tools") or []
            tool = str(tools[0]) if isinstance(tools, (list, tuple)) and tools else None
            _resolved, decision = evaluate_execution_gate(
                self.engagement_id,
                tool=tool,
                scope="investigation_scheduler.dispatch",
                use_cache=False,
            )
            if not bool(getattr(decision, "allowed", False)):
                return False, str(getattr(decision, "reason", "") or "policy denied")
        except Exception as exc:  # fail closed
            return False, f"policy evaluation failed: {exc}"
        return self._check_scope(targets)

    def _check_scope(self, targets: Iterable[str]) -> tuple[bool, str]:
        for target in targets:
            try:
                if self.scope_check is not None:
                    allowed = bool(self.scope_check(target))
                else:
                    from tools.scope_validator import authorize_target

                    allowed = bool(
                        authorize_target(target, self.engagement_id).authorized
                    )
            except Exception as exc:  # fail closed
                return False, f"scope check failed: {exc}"
            if not allowed:
                return False, f"target outside authorized scope: {target}"
        return True, ""

    # ── capability matching ─────────────────────────────────────────────

    def _agent_capabilities(self, agent_id: str) -> set[str]:
        return set(self.capabilities_by_agent.get(agent_id, set()))

    def eligible_agents(self, objective: Mapping[str, Any]) -> list[str]:
        required = {str(cap) for cap in (objective.get("required_capabilities") or [])}
        owner = str(objective.get("owner_agent_id") or "")
        candidates = [owner] if owner else sorted(self.capabilities_by_agent)
        matched: list[str] = []
        for agent in candidates:
            caps = self._agent_capabilities(agent)
            if required and "*" not in caps and not required.issubset(caps):
                continue
            matched.append(agent)
        return matched

    # ── concurrency / budgets ───────────────────────────────────────────

    def _active_claims(self, now_iso: str) -> list[dict[str, Any]]:
        active = []
        for row in self.repo.list_objectives(self.engagement_id):
            if row["status"] not in {
                ObjectiveStatus.ASSIGNED.value,
                ObjectiveStatus.RUNNING.value,
            }:
                continue
            lease = row.get("lease_expires_at")
            if lease and to_iso(lease) > now_iso:
                active.append(row)
        return active

    def _concurrency_blockers(
        self,
        objective: Mapping[str, Any],
        agent_id: str,
        active_claims: list[dict[str, Any]],
    ) -> list[str]:
        blockers: list[str] = []
        if len(active_claims) >= self.max_concurrent_per_engagement:
            blockers.append("concurrency_limit:engagement")
        agent_claims = [
            row for row in active_claims if row.get("assigned_agent_id") == agent_id
        ]
        if len(agent_claims) >= self.max_concurrent_per_agent:
            blockers.append(f"concurrency_limit:agent:{agent_id}")
        target_refs = {str(ref) for ref in objective.get("target_refs") or []}
        if target_refs:
            for target in sorted(target_refs):
                target_claims = [
                    row
                    for row in active_claims
                    if target in {str(ref) for ref in row.get("target_refs") or []}
                ]
                if len(target_claims) >= self.max_concurrent_per_target:
                    blockers.append(f"concurrency_limit:target:{target}")
        return blockers

    def _budget_key(self) -> str:
        return f"engagement:{self.engagement_id}"

    # ── frontier ────────────────────────────────────────────────────────

    def ready_frontier(
        self,
        *,
        prerequisite_context: Mapping[str, Any] | None = None,
        check_policy: bool = True,
        now: Any = None,
    ) -> list[dict[str, Any]]:
        now_iso = to_iso(now if now is not None else self._now_epoch())
        active_claims = self._active_claims(now_iso)
        entries: list[dict[str, Any]] = []
        objectives = self.repo.list_objectives(self.engagement_id)
        for row in objectives:
            status = row["status"]
            if status in {
                ObjectiveStatus.COMPLETED.value,
                ObjectiveStatus.CANCELLED.value,
                ObjectiveStatus.SUPERSEDED.value,
                ObjectiveStatus.AWAITING_VERIFICATION.value,
                ObjectiveStatus.FAILED.value,
                ObjectiveStatus.STALLED.value,
            }:
                continue
            if status in {
                ObjectiveStatus.ASSIGNED.value,
                ObjectiveStatus.RUNNING.value,
            }:
                lease = row.get("lease_expires_at")
                if lease and to_iso(lease) > now_iso:
                    continue
                # Expired or missing lease: reclaimable by a new owner.
            blockers = self.objectives.readiness_blockers(
                self.engagement_id,
                row["objective_id"],
                prerequisite_context=prerequisite_context,
                policy_eligible=True,
            )
            agents = self.eligible_agents(row)
            if not agents:
                blockers.append(
                    "capability_unavailable:"
                    + ",".join(sorted(row.get("required_capabilities") or []))
                )
            policy_eligible = True
            policy_reason = ""
            if check_policy:
                policy_eligible, policy_reason = self._check_policy(row)
                if not policy_eligible:
                    blockers.append(f"policy_denied: {policy_reason}")
            concurrency_candidates = agents or [""]
            per_agent_blockers = {
                agent: self._concurrency_blockers(row, agent, active_claims)
                for agent in concurrency_candidates
            }
            if not any(not items for items in per_agent_blockers.values()):
                blockers.extend(per_agent_blockers[concurrency_candidates[0]])
            if self.rate_budget is not None and self.rate_budget.remaining(
                self._budget_key(), self._now_epoch()
            ) <= 0:
                blockers.append("rate_budget_exhausted")
            entries.append(
                {
                    "objective_id": row["objective_id"],
                    "title": row.get("title", ""),
                    "status": status,
                    "priority": float(row.get("priority", 0.0)),
                    "eligible": not blockers,
                    "blockers": blockers,
                    "policy_eligible": policy_eligible,
                    "policy_reason": policy_reason,
                    "target_refs": list(row.get("target_refs") or []),
                    "required_capabilities": list(
                        row.get("required_capabilities") or []
                    ),
                    "candidate_agents": agents,
                }
            )

        # Deterministic fairness: priority first, then fewest active claims for
        # the best candidate agent, then creation order/objective id.
        active_counts: dict[str, int] = {}
        for claim in active_claims:
            agent = str(claim.get("assigned_agent_id") or "")
            active_counts[agent] = active_counts.get(agent, 0) + 1
        created_order = {
            row["objective_id"]: index
            for index, row in enumerate(objectives)
        }

        def sort_key(entry: dict[str, Any]) -> tuple[Any, ...]:
            agents = entry.get("candidate_agents") or [""]
            fairness = min(active_counts.get(agent, 0) for agent in agents)
            return (
                -float(entry.get("priority", 0.0)),
                fairness,
                created_order.get(entry["objective_id"], 10_000),
                entry["objective_id"],
            )

        entries.sort(key=sort_key)
        return entries

    def promote_ready(
        self,
        *,
        prerequisite_context: Mapping[str, Any] | None = None,
        objective_ids: Iterable[str] | None = None,
    ) -> dict[str, Any]:
        return self.objectives.promote_ready(
            self.engagement_id,
            prerequisite_context=prerequisite_context,
            objective_ids=objective_ids,
        )

    # ── claiming ────────────────────────────────────────────────────────

    def _choose_agent(
        self,
        objective: Mapping[str, Any],
        preferred: str | None,
        active_claims: list[dict[str, Any]],
    ) -> str | None:
        eligible = self.eligible_agents(objective)
        if not eligible:
            return None
        if preferred:
            if preferred not in eligible:
                return None
            return preferred
        counts = {
            agent: sum(
                1
                for row in active_claims
                if row.get("assigned_agent_id") == agent
            )
            for agent in eligible
        }
        return sorted(eligible, key=lambda agent: (counts.get(agent, 0), agent))[0]

    def claim_next(
        self,
        agent_id: str | None = None,
        *,
        prerequisite_context: Mapping[str, Any] | None = None,
        now: Any = None,
    ) -> dict[str, Any] | None:
        """Claim the highest-priority eligible objective; revalidate at dispatch."""
        now_iso = to_iso(now if now is not None else self._now_epoch())
        with self._claim_lock:
            frontier = self.ready_frontier(
                prerequisite_context=prerequisite_context,
                check_policy=True,
                now=now,
            )
            for entry in frontier:
                if not entry["eligible"]:
                    if entry.get("policy_eligible") is False:
                        reason = str(
                            entry.get("policy_reason") or "engagement policy denied execution"
                        )
                        self.repo.record_decision(
                            self.engagement_id,
                            {
                                "trigger_event": "dispatch_policy_denied",
                                "state_digest": entry.get("objective_id", ""),
                                "candidates": [entry.get("objective_id", "")],
                                "selected": {
                                    "objective_id": entry.get("objective_id", ""),
                                    "action": "deny",
                                },
                                "rejected": [
                                    {
                                        "objective_id": entry.get("objective_id", ""),
                                        "reason": reason,
                                    }
                                ],
                                "policy_decisions": [
                                    {
                                        "objective_id": entry.get("objective_id", ""),
                                        "allowed": False,
                                        "reason": reason,
                                    }
                                ],
                            },
                            now=now,
                        )
                    continue
                objective_id = entry["objective_id"]
                with self.repo.transaction():
                    row = self.repo.get_objective(self.engagement_id, objective_id)
                    if row is None:
                        continue
                    # Promotion happens only after structural prerequisites pass.
                    if row["status"] in {
                        ObjectiveStatus.PROPOSED.value,
                        ObjectiveStatus.BLOCKED.value,
                    }:
                        ok, _reason = self.objectives.evaluate_readiness(
                            self.engagement_id,
                            objective_id,
                            prerequisite_context=prerequisite_context,
                            promote=True,
                        )
                        if not ok:
                            continue
                        row = self.repo.get_objective(self.engagement_id, objective_id)
                        assert row is not None
                    reclaimable = (
                        row["status"] in {
                            ObjectiveStatus.ASSIGNED.value,
                            ObjectiveStatus.RUNNING.value,
                        }
                        and (
                            not row.get("lease_expires_at")
                            or to_iso(row["lease_expires_at"]) <= now_iso
                        )
                    )
                    if row["status"] != ObjectiveStatus.READY.value and not reclaimable:
                        continue
                    # Dispatch-time revalidation: dependencies, prerequisites,
                    # capabilities, scope and policy are checked again here.
                    blockers = self.objectives.readiness_blockers(
                        self.engagement_id,
                        objective_id,
                        prerequisite_context=prerequisite_context,
                    )
                    if blockers:
                        continue
                    active_now_iso = to_iso(now if now is not None else self._now_epoch())
                    active_claims = self._active_claims(active_now_iso)
                    chosen_agent = self._choose_agent(row, agent_id, active_claims)
                    if chosen_agent is None:
                        continue
                    limits = self._concurrency_blockers(row, chosen_agent, active_claims)
                    if limits:
                        continue
                    allowed, reason = self._check_policy(row)
                    if not allowed:
                        self.repo.record_decision(
                            self.engagement_id,
                            {
                                "trigger_event": "dispatch_policy_denied",
                                "state_digest": row["version"],
                                "candidates": [objective_id],
                                "selected": {"objective_id": objective_id, "action": "deny"},
                                "rejected": [
                                    {
                                        "objective_id": objective_id,
                                        "reason": reason or "policy denied",
                                    }
                                ],
                                "policy_decisions": [
                                    {"objective_id": objective_id, "allowed": False, "reason": reason}
                                ],
                            },
                            now=now,
                        )
                        continue
                    budget_key = self._budget_key()
                    if self.rate_budget is not None and self.rate_budget.remaining(
                        budget_key, self._now_epoch()
                    ) <= 0:
                        continue
                    claimed = self.repo.claim_objective(
                        self.engagement_id,
                        objective_id,
                        chosen_agent,
                        lease_seconds=self.lease_seconds,
                        now=now if now is not None else self._now_epoch(),
                    )
                    if claimed is None:
                        continue
                    if self.rate_budget is not None and not self.rate_budget.try_consume(
                        budget_key, self._now_epoch()
                    ):
                        # Release immediately; never execute without budget.
                        self.repo.release_objective_claim(
                            self.engagement_id,
                            objective_id,
                            claim_token=claimed["claim_token"],
                            new_status=ObjectiveStatus.READY,
                            reason="rate_budget_exhausted",
                            now=now,
                        )
                        continue
                    event_type = (
                        "OBJECTIVE_ASSIGNED"
                        if claimed["status"] == ObjectiveStatus.ASSIGNED.value
                        else "OBJECTIVE_STARTED"
                    )
                    self.repo.append_event(
                        make_event(
                            event_type,
                            self.engagement_id,
                            entity_id=objective_id,
                            idempotency_key=f"{event_type}:{objective_id}:v{claimed['version']}",
                            payload={
                                "objective_id": objective_id,
                                "agent_id": chosen_agent,
                                "status": claimed["status"],
                                "claim_token": claimed["claim_token"],
                                "lease_expires_at": claimed["lease_expires_at"],
                            },
                            timestamp=utc_now_iso(),
                        ),
                        now=now,
                    )
                claimed = dict(claimed)
                claimed["claim_token"] = claimed["claim_token"]
                return claimed
        return None

    def claim_ready(self, agent_id: str | None = None, *, max_count: int = 4, **kwargs: Any) -> list[dict[str, Any]]:
        claimed: list[dict[str, Any]] = []
        for _ in range(max(0, int(max_count))):
            row = self.claim_next(agent_id, **kwargs)
            if row is None:
                break
            claimed.append(row)
        return claimed


__all__ = ["ObjectiveScheduler", "RateBudget"]
