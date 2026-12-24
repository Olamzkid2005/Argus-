"""Explainable, deterministic prioritization for attack paths and objectives.

Scores are investigation-priority heuristics, never probabilities of
compromise. Policy eligibility is a hard execution gate, never a score term.
Path priority, investigation value and execution readiness are separate
rankings so a high-impact blocked path cannot masquerade as ready work.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass, field
from typing import Any

from database.investigation_repository import InvestigationRepository

DEFAULT_WEIGHTS: dict[str, float] = {
    "impact": 0.25,
    "feasibility": 0.20,
    "reachability": 0.15,
    "confidence": 0.15,
    "investigation_value": 0.15,
    "cost": 0.10,
}

FEASIBILITY_SCORES: dict[str, float] = {
    "VERIFIED": 1.0,
    "FEASIBLE_FOR_VALIDATION": 0.85,
    "PARTIALLY_SUPPORTED": 0.5,
    "CANDIDATE": 0.3,
    "STALE": 0.15,
    "BLOCKED": 0.1,
    "CONTRADICTED": 0.0,
}

EDGE_REACHABILITY: dict[str, float] = {
    "CONFIRMED": 1.0,
    "OBSERVED": 0.75,
    "INFERRED": 0.35,
    "STALE": 0.2,
    "CONTRADICTED": 0.0,
    "INVALIDATED": 0.0,
}

IDENTITY_BOUNDARY_KINDS = frozenset(
    {"runtime_identity", "effective_permission", "identity_boundary"}
)
_OPEN_OBJECTIVE_STATUSES = frozenset(
    {"PROPOSED", "READY", "BLOCKED", "ASSIGNED", "RUNNING", "AWAITING_VERIFICATION"}
)


def _clamp(value: Any, default: float = 0.0) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return max(0.0, min(1.0, number))


def _round(value: float) -> float:
    return round(float(value), 6)


@dataclass
class PrioritizationConfig:
    weights: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_WEIGHTS))
    feasibility_scores: dict[str, float] = field(
        default_factory=lambda: dict(FEASIBILITY_SCORES)
    )

    def __post_init__(self) -> None:
        merged = dict(DEFAULT_WEIGHTS)
        merged.update({str(k): float(v) for k, v in self.weights.items()})
        for name in DEFAULT_WEIGHTS:
            if name not in merged or merged[name] < 0:
                raise ValueError(f"weight {name!r} must be a non-negative number")
        self.weights = merged
        score_weights = {k: v for k, v in merged.items() if k != "cost"}
        if sum(score_weights.values()) > 1.0 + 1e-6:
            raise ValueError(
                "impact/feasibility/reachability/confidence/investigation_value "
                "weights must not sum above 1.0"
            )
        feasibility = dict(FEASIBILITY_SCORES)
        feasibility.update(
            {str(k).upper(): float(v) for k, v in self.feasibility_scores.items()}
        )
        self.feasibility_scores = feasibility

    def to_dict(self) -> dict[str, Any]:
        return {"weights": dict(self.weights), "feasibility_scores": dict(self.feasibility_scores)}

    def formula(self) -> str:
        w = self.weights
        return (
            f"S(P)={w['impact']:.2f}I+{w['feasibility']:.2f}F+"
            f"{w['reachability']:.2f}R+{w['confidence']:.2f}C+"
            f"{w['investigation_value']:.2f}V-{w['cost']:.2f}K"
        )


@dataclass
class PathScoreBreakdown:
    path_id: str
    score: float | None
    raw_score: float
    policy_eligible: bool
    policy_reason: str
    feasibility_state: str
    impact: float
    feasibility: float
    reachability: float
    confidence: float
    investigation_value: float
    cost: float
    unknown_condition_count: int
    shared_prerequisite_count: int
    linked_objective_count: int
    missing_fact_keys: list[str] = field(default_factory=list)
    rationale: list[str] = field(default_factory=list)
    components: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AttackPathPrioritizationService:
    """Ranks paths, missing-evidence investigations and ready objectives."""

    def __init__(
        self,
        repository: InvestigationRepository | None = None,
        *,
        config: PrioritizationConfig | Mapping[str, Any] | None = None,
        weights: Mapping[str, float] | None = None,
    ) -> None:
        if isinstance(config, PrioritizationConfig):
            self.config = config
        elif isinstance(config, Mapping):
            self.config = PrioritizationConfig(weights=dict(config))
        elif weights is not None:
            self.config = PrioritizationConfig(weights=dict(weights))
        else:
            self.config = PrioritizationConfig()
        self.repo = repository

    # ── helpers ─────────────────────────────────────────────────────────

    @staticmethod
    def _coerce_policy_result(result: Any, denial_reason: str) -> tuple[bool, str]:
        if isinstance(result, bool):
            return (True, "") if result else (False, denial_reason)
        if isinstance(result, Mapping):
            allowed = result.get("allowed", result.get("eligible", False))
            reason = str(result.get("reason") or result.get("policy_reason") or "")
            if allowed is not True:
                return False, reason or denial_reason
            return True, ""
        if isinstance(result, (tuple, list)):
            allowed = result[0] if result else False
            reason = str(result[1]) if len(result) > 1 else ""
            if allowed is not True:
                return False, reason or denial_reason
            return True, ""
        allowed_attr = getattr(result, "allowed", None)
        if isinstance(allowed_attr, bool):
            if allowed_attr:
                return True, ""
            return False, str(getattr(result, "reason", "") or "") or denial_reason
        return False, denial_reason

    def _policy_gate(
        self,
        path: Mapping[str, Any],
        checker: Callable[[Mapping[str, Any]], Any] | None,
    ) -> tuple[bool, str]:
        meta = path.get("path_meta") or {}
        if meta.get("policy_eligible") is False:
            return False, str(meta.get("policy_reason") or "path policy ineligible")
        if meta.get("authorized") is False:
            return False, str(meta.get("policy_reason") or "path not authorized")
        if checker is not None:
            try:
                result = checker(path)
            except Exception as exc:  # fail closed
                return False, f"policy checker failed: {exc}"
            allowed, denied_reason = self._coerce_policy_result(
                result, "policy gate denied path"
            )
            if not allowed:
                return False, denied_reason
        return True, ""

    @staticmethod
    def _unknown_conditions(path: Mapping[str, Any]) -> list[dict[str, Any]]:
        conditions = path.get("condition_details") or path.get("conditions") or []
        unknown: list[dict[str, Any]] = []
        if conditions:
            for condition in conditions:
                if not isinstance(condition, Mapping):
                    continue
                if not condition.get("required", True):
                    continue
                if str(condition.get("status") or "").upper() not in {
                    "UNKNOWN",
                    "STALE",
                }:
                    continue
                details = dict(condition.get("details") or {})
                unknown.append(
                    {
                        "condition_id": str(condition.get("condition_id") or ""),
                        "kind": str(condition.get("kind") or ""),
                        "missing_fact_key": str(
                            details.get("missing_fact_key")
                            or condition.get("condition_id")
                            or ""
                        ),
                    }
                )
            return unknown
        for condition_id in path.get("unknown_conditions") or []:
            unknown.append(
                {
                    "condition_id": str(condition_id),
                    "kind": "",
                    "missing_fact_key": str(condition_id),
                }
            )
        return unknown

    def _linked_objective_ids(
        self,
        engagement_id: str,
        path: Mapping[str, Any],
        objectives: Iterable[Mapping[str, Any]] | None,
    ) -> set[str]:
        path_id = str(path.get("path_id") or "")
        linked: set[str] = set()
        if self.repo is not None and engagement_id and path_id:
            for row in self.repo.objectives_for_path(engagement_id, path_id):
                linked.add(str(row.get("objective_id") or ""))
        for objective in objectives or []:
            if not isinstance(objective, Mapping):
                continue
            refs = objective.get("candidate_path_refs") or []
            provenance = objective.get("provenance") or {}
            if path_id in {str(item) for item in refs} or str(
                provenance.get("path_id") or ""
            ) == path_id:
                linked.add(str(objective.get("objective_id") or ""))
        linked.discard("")
        return linked

    @staticmethod
    def _reachability(path: Mapping[str, Any], context: Mapping[str, Any]) -> float:
        path_id = str(path.get("path_id") or "")
        overrides = context.get("reachability_overrides") or {}
        if isinstance(overrides, Mapping) and path_id in overrides:
            return _clamp(overrides[path_id])
        meta = path.get("path_meta") or {}
        if isinstance(meta.get("reachability"), (int, float)):
            return _clamp(meta["reachability"])
        edge_states = meta.get("edge_states") or {}
        if isinstance(edge_states, Mapping) and edge_states:
            values = [
                EDGE_REACHABILITY.get(str(state).upper(), 0.3)
                for state in edge_states.values()
            ]
            return _clamp(sum(values) / len(values))
        state = str(path.get("feasibility_state") or "").upper()
        if state in {"VERIFIED", "FEASIBLE_FOR_VALIDATION"}:
            return 0.85
        if state == "PARTIALLY_SUPPORTED":
            return 0.6
        if state == "CANDIDATE":
            return 0.4
        return 0.0

    def _cost(self, path: Mapping[str, Any], unknown_count: int, context: Mapping[str, Any]) -> float:
        path_id = str(path.get("path_id") or "")
        overrides = context.get("cost_overrides") or {}
        if isinstance(overrides, Mapping) and path_id in overrides:
            return _clamp(overrides[path_id])
        meta = path.get("path_meta") or {}
        if isinstance(meta.get("estimated_cost"), (int, float)):
            return _clamp(meta["estimated_cost"])
        edge_count = len(path.get("edge_sequence") or [])
        return _clamp(0.1 + 0.12 * edge_count + 0.08 * unknown_count)

    # ── scoring ─────────────────────────────────────────────────────────

    def score_paths(
        self,
        paths: Iterable[Mapping[str, Any]],
        *,
        objectives: Iterable[Mapping[str, Any]] | None = None,
        context: Mapping[str, Any] | None = None,
        policy_checker: Callable[[Mapping[str, Any]], Any] | None = None,
        engagement_id: str = "",
    ) -> list[PathScoreBreakdown]:
        ctx = dict(context or {})
        path_list = [dict(path) for path in paths]
        by_id = {str(path.get("path_id") or ""): path for path in path_list}
        unknown_by_path = {
            path_id: self._unknown_conditions(path) for path_id, path in by_id.items()
        }
        # Which other candidate paths share each missing fact?
        paths_by_key: dict[str, set[str]] = {}
        for path_id, unknowns in unknown_by_path.items():
            for item in unknowns:
                key = item["missing_fact_key"]
                paths_by_key.setdefault(key, set()).add(path_id)

        weights = self.config.weights
        breakdowns: list[PathScoreBreakdown] = []
        for path in sorted(path_list, key=lambda item: str(item.get("path_id") or "")):
            path_id = str(path.get("path_id") or "")
            state = str(path.get("feasibility_state") or "CANDIDATE").upper()
            unknowns = unknown_by_path.get(path_id, [])
            unknown_keys = sorted({item["missing_fact_key"] for item in unknowns})
            shared_count = max(
                (
                    len(paths_by_key.get(key, set()) - {path_id})
                    for key in unknown_keys
                ),
                default=0,
            )
            linked_ids = self._linked_objective_ids(
                engagement_id or str(path.get("engagement_id") or ""), path, objectives
            )
            required_count = len(path.get("required_conditions") or []) or len(
                path.get("condition_details") or path.get("conditions") or []
            )
            if required_count <= 0:
                required_count = max(1, len(unknown_keys))
            impact = _clamp(path.get("impact"), 0.0)
            feasibility = _clamp(
                self.config.feasibility_scores.get(state, 0.2), 0.2
            )
            reachability = self._reachability(path, ctx)
            confidence = _clamp(path.get("confidence"), 0.0)
            unknown_count = len(unknown_keys)

            if unknown_count == 0:
                investigation_value = 0.0
            else:
                unresolved_ratio = _clamp(unknown_count / required_count)
                shared_factor = _clamp(shared_count / 2.0)
                unlock_factor = _clamp(len(linked_ids) / 2.0)
                identity_unknown = 1.0 if any(
                    item["kind"] in IDENTITY_BOUNDARY_KINDS for item in unknowns
                ) else 0.0
                investigation_value = _clamp(
                    0.40 * unresolved_ratio
                    + 0.30 * shared_factor
                    + 0.15 * unlock_factor
                    + 0.15 * identity_unknown
                )
            cost = self._cost(path, unknown_count, ctx)

            raw_score = (
                weights["impact"] * impact
                + weights["feasibility"] * feasibility
                + weights["reachability"] * reachability
                + weights["confidence"] * confidence
                + weights["investigation_value"] * investigation_value
                - weights["cost"] * cost
            )
            eligible, policy_reason = self._policy_gate(path, policy_checker)
            score = _round(raw_score) if eligible else None
            rationale = [
                f"impact={impact:.4f} weight={weights['impact']:.2f}",
                f"feasibility={feasibility:.4f} state={state} weight={weights['feasibility']:.2f}",
                f"reachability={reachability:.4f} weight={weights['reachability']:.2f}",
                f"confidence={confidence:.4f} weight={weights['confidence']:.2f}",
                (
                    f"investigation_value={investigation_value:.4f} "
                    f"unknown_conditions={unknown_count} "
                    f"shared_prerequisite_paths={shared_count} "
                    f"linked_objectives={len(linked_ids)} "
                    f"weight={weights['investigation_value']:.2f}"
                ),
                f"cost={cost:.4f} weight=-{weights['cost']:.2f}",
                (
                    f"policy_eligible={str(eligible).lower()}"
                    + (f" reason={policy_reason}" if policy_reason else "")
                    + " (hard gate)"
                ),
            ]
            breakdowns.append(
                PathScoreBreakdown(
                    path_id=path_id,
                    score=score,
                    raw_score=_round(raw_score),
                    policy_eligible=eligible,
                    policy_reason=policy_reason,
                    feasibility_state=state,
                    impact=_round(impact),
                    feasibility=_round(feasibility),
                    reachability=_round(reachability),
                    confidence=_round(confidence),
                    investigation_value=_round(investigation_value),
                    cost=_round(cost),
                    unknown_condition_count=unknown_count,
                    shared_prerequisite_count=shared_count,
                    linked_objective_count=len(linked_ids),
                    missing_fact_keys=unknown_keys,
                    rationale=rationale,
                    components={
                        "impact": _round(impact),
                        "feasibility": _round(feasibility),
                        "reachability": _round(reachability),
                        "confidence": _round(confidence),
                        "investigation_value": _round(investigation_value),
                        "cost": _round(cost),
                    },
                )
            )
        return breakdowns

    def rank_investigations(
        self,
        paths: Iterable[Mapping[str, Any]],
        *,
        objectives: Iterable[Mapping[str, Any]] | None = None,
        ready_objectives: Iterable[Mapping[str, Any]] | None = None,
        context: Mapping[str, Any] | None = None,
        policy_checker: Callable[[Mapping[str, Any]], Any] | None = None,
        objective_policy_checker: Callable[[Mapping[str, Any]], Any] | None = None,
        engagement_id: str = "",
    ) -> dict[str, Any]:
        """Return separate path-priority, investigation-value and readiness rankings."""
        objective_list = [dict(item) for item in (objectives or []) if isinstance(item, Mapping)]
        path_list = [dict(item) for item in paths]
        breakdowns = self.score_paths(
            path_list,
            objectives=objective_list,
            context=context,
            policy_checker=policy_checker,
            engagement_id=engagement_id,
        )
        {item.path_id: item for item in breakdowns}
        path_by_id = {str(item.get("path_id") or ""): item for item in path_list}
        eligible = [item for item in breakdowns if item.policy_eligible and item.score is not None]
        ineligible = [item for item in breakdowns if not item.policy_eligible]

        def path_entry(item: PathScoreBreakdown, rank: int) -> dict[str, Any]:
            path = path_by_id.get(item.path_id, {})
            return {
                "rank": rank,
                "path_id": item.path_id,
                "score": item.score,
                "feasibility_state": item.feasibility_state,
                "policy_eligible": True,
                "unknown_conditions": list(path.get("unknown_conditions") or []),
                "missing_fact_keys": list(item.missing_fact_keys),
                "factors": dict(item.components),
                "rationale": list(item.rationale),
            }

        path_priority = [
            path_entry(item, index)
            for index, item in enumerate(
                sorted(eligible, key=lambda item: (-(item.score or 0.0), item.path_id)),
                start=1,
            )
        ]
        investigation_value = []
        for index, item in enumerate(
            sorted(
                eligible,
                key=lambda item: (
                    -item.investigation_value,
                    -(item.score or 0.0),
                    item.path_id,
                ),
            ),
            start=1,
        ):
            path = path_by_id.get(item.path_id, {})
            opportunities = [
                {
                    "condition_id": str(cond.get("condition_id") or ""),
                    "kind": str(cond.get("kind") or ""),
                    "missing_fact_key": str(
                        (cond.get("details") or {}).get("missing_fact_key") or ""
                    ),
                }
                for cond in (path.get("condition_details") or path.get("conditions") or [])
                if isinstance(cond, Mapping)
                and cond.get("required", True)
                and str(cond.get("status") or "").upper() == "UNKNOWN"
            ]
            investigation_value.append(
                {
                    "rank": index,
                    "path_id": item.path_id,
                    "investigation_value": item.investigation_value,
                    "score": item.score,
                    "policy_eligible": True,
                    "unknown_condition_count": item.unknown_condition_count,
                    "shared_prerequisite_count": item.shared_prerequisite_count,
                    "linked_objective_count": item.linked_objective_count,
                    "opportunities": opportunities,
                    "rationale": list(item.rationale),
                }
            )

        ready_source = (
            list(ready_objectives)
            if ready_objectives is not None
            else [obj for obj in objective_list if str(obj.get("status") or "") == "READY"]
        )
        readiness_candidates: list[dict[str, Any]] = []
        for objective in ready_source:
            if not isinstance(objective, Mapping):
                continue
            status = str(objective.get("status") or "READY").upper()
            if status != "READY":
                continue
            allowed, reason = self._objective_policy_gate(objective, objective_policy_checker)
            if not allowed:
                continue
            priority = _clamp(objective.get("priority"), 0.5)
            linked_paths = sorted(
                {
                    str(item)
                    for item in (objective.get("candidate_path_refs") or [])
                    if str(item)
                }
                | {
                    str(row.get("path_id"))
                    for row in (
                        self.repo.paths_for_objective(
                            engagement_id or str(objective.get("engagement_id") or ""),
                            str(objective.get("objective_id") or ""),
                        )
                        if self.repo is not None and (engagement_id or objective.get("engagement_id"))
                        else []
                    )
                }
            )
            readiness_candidates.append(
                {
                    "rank": 0,
                    "objective_id": str(objective.get("objective_id") or ""),
                    "title": str(objective.get("title") or ""),
                    "status": status,
                    "priority": _round(priority),
                    "required_capabilities": list(objective.get("required_capabilities") or []),
                    "candidate_path_refs": linked_paths,
                    "policy_eligible": True,
                    "originating_path_ids": sorted(
                        {
                            path_id
                            for path_id in linked_paths
                            if path_id in path_by_id
                        }
                    ),
                    "rationale": [
                        f"ready objective priority={priority:.4f}",
                        "policy_eligible=true (hard gate)",
                    ],
                }
            )
        readiness_candidates.sort(
            key=lambda item: (-float(item["priority"]), item["objective_id"])
        )
        execution_readiness = []
        for index, item in enumerate(readiness_candidates, start=1):
            entry = dict(item)
            entry["rank"] = index
            execution_readiness.append(entry)

        return {
            "formula": self.config.formula(),
            "weights": dict(self.config.weights),
            "scores": [item.to_dict() for item in breakdowns],
            "path_priority": path_priority,
            "investigation_value": investigation_value,
            "execution_readiness": execution_readiness,
            "ineligible": [
                {
                    "path_id": item.path_id,
                    "raw_score": item.raw_score,
                    "policy_reason": item.policy_reason,
                    "rationale": list(item.rationale),
                }
                for item in sorted(ineligible, key=lambda item: item.path_id)
            ],
        }

    @staticmethod
    def _objective_policy_gate(
        objective: Mapping[str, Any],
        checker: Callable[[Mapping[str, Any]], Any] | None,
    ) -> tuple[bool, str]:
        if objective.get("policy_eligible") is False:
            return False, str(objective.get("policy_reason") or "objective policy ineligible")
        requirements = objective.get("policy_requirements") or {}
        if isinstance(requirements, Mapping) and (
            requirements.get("denied") or requirements.get("policy_eligible") is False
        ):
            return False, str(requirements.get("reason") or "objective policy denied")
        if checker is not None:
            try:
                result = checker(objective)
            except Exception as exc:  # fail closed
                return False, f"policy checker failed: {exc}"
            allowed, denied_reason = AttackPathPrioritizationService._coerce_policy_result(
                result, "policy gate denied objective"
            )
            if not allowed:
                return False, denied_reason
        return True, ""

    def explain(self, breakdown: Mapping[str, Any]) -> str:
        path_id = breakdown.get("path_id", "?")
        score = breakdown.get("score")
        rationale = "; ".join(str(item) for item in breakdown.get("rationale") or [])
        return f"{path_id}: score={score} [{rationale}]"


AttackPathPrioritizationServiceAlias = AttackPathPrioritizationService
PrioritizationService = AttackPathPrioritizationService

__all__ = [
    "AttackPathPrioritizationService",
    "DEFAULT_WEIGHTS",
    "FEASIBILITY_SCORES",
    "PathScoreBreakdown",
    "PrioritizationConfig",
    "PrioritizationService",
]
