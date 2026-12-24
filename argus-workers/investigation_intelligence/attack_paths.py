"""Attack-path discovery and evidence-aware feasibility analysis.

Paths are sequences of typed relationships. Feasibility is evaluated from
relationship evidence, freshness, and explicit semantic requirements. Unknown
conditions stay unknown; inferred connectivity never becomes access. Every
state change explains itself with deterministic reason codes.
"""

from __future__ import annotations

import copy
import hashlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from database.investigation_repository import InvestigationRepository, to_iso
from investigation_intelligence.events import make_event
from investigation_intelligence.relationship_graph import (
    RelationshipGraph,
    RelationshipState,
    RelationshipType,
    authoritative_verification_proof,
)


class FeasibilityState(str, Enum):
    CANDIDATE = "CANDIDATE"
    PARTIALLY_SUPPORTED = "PARTIALLY_SUPPORTED"
    FEASIBLE_FOR_VALIDATION = "FEASIBLE_FOR_VALIDATION"
    BLOCKED = "BLOCKED"
    CONTRADICTED = "CONTRADICTED"
    STALE = "STALE"
    VERIFIED = "VERIFIED"


class ConditionStatus(str, Enum):
    CONFIRMED = "CONFIRMED"
    OBSERVED = "OBSERVED"
    UNKNOWN = "UNKNOWN"
    CONTRADICTED = "CONTRADICTED"
    STALE = "STALE"
    BLOCKED = "BLOCKED"


# Reason codes recorded on paths and conditions.
REASON_RELATIONSHIP_CONTRADICTED = "RELATIONSHIP_CONTRADICTED"
REASON_RELATIONSHIP_INVALIDATED = "RELATIONSHIP_INVALIDATED"
REASON_RELATIONSHIP_STALE = "RELATIONSHIP_STALE"
REASON_RELATIONSHIP_INFERRED = "RELATIONSHIP_INFERRED"
REASON_ACCESS_DENIED = "ACCESS_DENIED"
REASON_UNREACHABLE = "UNREACHABLE"
REASON_RELATIONSHIP_MISSING = "RELATIONSHIP_MISSING"
REASON_NODE_MISSING = "NODE_MISSING"

CAPABILITY_BY_CONDITION_KIND: dict[str, tuple[str, ...]] = {
    "relationship": ("relationship_validation",),
    "access_authorization": ("authorization_testing",),
    "effective_permission": ("permission_enumeration", "authorization_testing"),
    "resource_access_validation": ("access_validation", "authorization_testing"),
    "runtime_identity": ("identity_observation",),
}

MAX_PATH_DEPTH = 8
DEFAULT_MAX_PATHS = 100
DEFAULT_MAX_EXPANSIONS = 2000

_FEASIBILITY_ORDER = (
    FeasibilityState.CONTRADICTED.value,
    FeasibilityState.BLOCKED.value,
    FeasibilityState.STALE.value,
)


def _now_iso(clock: Any = None) -> str:
    if clock is None:
        return datetime.now(UTC).isoformat()
    return to_iso(clock())


def _clamp(value: Any, default: float = 0.0) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return max(0.0, min(1.0, number))


def _pair(source: str, target: str) -> str:
    return f"{source}->{target}"


def _normalize_pairs(values: Any) -> set[str]:
    pairs: set[str] = set()
    if not values:
        return pairs
    if isinstance(values, Mapping):
        values = list(values.values())
    if isinstance(values, str):
        values = [values]
    for item in values:
        if isinstance(item, str):
            if "->" in item:
                pairs.add(item.strip())
        elif isinstance(item, Mapping):
            source = item.get("source") or item.get("source_node") or item.get("from")
            target = item.get("target") or item.get("target_node") or item.get("to")
            if source and target:
                pairs.add(_pair(str(source), str(target)))
            elif item.get("pair"):
                pairs.add(str(item["pair"]))
    return pairs


def _job_add(  # small deterministic digest helper
    *parts: Any,
) -> str:
    return hashlib.sha256(repr(parts).encode("utf-8")).hexdigest()[:24]


def candidate_path_id(
    engagement_id: str,
    source_node: str,
    target_node: str,
    node_sequence: Iterable[str],
    edge_sequence: Iterable[str],
) -> str:
    """Deterministic identity for a candidate path."""
    return "path:" + _job_add(
        str(engagement_id),
        str(source_node),
        str(target_node),
        tuple(node_sequence),
        tuple(edge_sequence),
    )


def condition_id_for(
    path_id: str, kind: str, edge_id: str = "", node_id: str = "", key: str = ""
) -> str:
    return "cond:" + _job_add(str(path_id), kind, edge_id, node_id, key)


@dataclass
class FeasibilityContext:
    now: Any = None
    access_grants: set[str] = field(default_factory=set)
    access_denials: set[str] = field(default_factory=set)
    unreachable: set[str] = field(default_factory=set)
    verified_access: set[str] = field(default_factory=set)
    path_verifications: dict[str, dict[str, Any]] = field(default_factory=dict)
    impact_overrides: dict[str, float] = field(default_factory=dict)
    reachability_overrides: dict[str, float] = field(default_factory=dict)
    cost_overrides: dict[str, float] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_mapping(
        cls, context: "FeasibilityContext | Mapping[str, Any] | None"
    ) -> "FeasibilityContext":
        if isinstance(context, FeasibilityContext):
            return context
        if context is None:
            return cls()
        raw_verifications = context.get("path_verifications") or {}
        normalized_verifications: dict[str, dict[str, Any]] = {}
        if isinstance(raw_verifications, Mapping):
            for path_id, proof in raw_verifications.items():
                valid = authoritative_verification_proof(proof)
                if valid is not None:
                    normalized_verifications[str(path_id)] = valid
        return cls(
            now=context.get("now"),
            access_grants=_normalize_pairs(context.get("access_grants")),
            access_denials=_normalize_pairs(
                context.get("access_denials") or context.get("denied_transitions")
            ),
            unreachable=_normalize_pairs(
                context.get("unreachable") or context.get("unreachable_pairs")
            ),
            verified_access=_normalize_pairs(
                context.get("verified_access") or context.get("verified_access_pairs")
            ),
            path_verifications=normalized_verifications,
            impact_overrides={
                str(k): float(v)
                for k, v in dict(context.get("impact_overrides") or {}).items()
            },
            reachability_overrides={
                str(k): float(v)
                for k, v in dict(context.get("reachability_overrides") or {}).items()
            },
            cost_overrides={
                str(k): float(v)
                for k, v in dict(context.get("cost_overrides") or {}).items()
            },
            extra={str(k): v for k, v in context.items()},
        )


@dataclass
class CandidatePath:
    path_id: str
    engagement_id: str
    source_node: str
    target_node: str
    node_sequence: list[str]
    edge_sequence: list[str]
    required_conditions: list[str] = field(default_factory=list)
    confirmed_conditions: list[str] = field(default_factory=list)
    unknown_conditions: list[str] = field(default_factory=list)
    contradicted_conditions: list[str] = field(default_factory=list)
    blocked_conditions: list[str] = field(default_factory=list)
    condition_details: list[dict[str, Any]] = field(default_factory=list)
    feasibility_state: str = FeasibilityState.CANDIDATE.value
    confidence: float = 0.0
    impact: float = 0.0
    evidence_refs: list[str] = field(default_factory=list)
    blocked_reasons: list[str] = field(default_factory=list)
    last_recalculated_at: str = ""
    path_meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = {
            "path_id": self.path_id,
            "engagement_id": self.engagement_id,
            "source_node": self.source_node,
            "target_node": self.target_node,
            "node_sequence": list(self.node_sequence),
            "edge_sequence": list(self.edge_sequence),
            "required_conditions": list(self.required_conditions),
            "confirmed_conditions": list(self.confirmed_conditions),
            "unknown_conditions": list(self.unknown_conditions),
            "contradicted_conditions": list(self.contradicted_conditions),
            "blocked_conditions": list(self.blocked_conditions),
            "condition_details": copy.deepcopy(self.condition_details),
            "conditions": copy.deepcopy(self.condition_details),
            "feasibility_state": self.feasibility_state,
            "confidence": self.confidence,
            "impact": self.impact,
            "evidence_refs": list(self.evidence_refs),
            "blocked_reasons": list(self.blocked_reasons),
            "last_recalculated_at": self.last_recalculated_at,
            "path_meta": copy.deepcopy(self.path_meta),
        }
        return data


@dataclass
class PathSearchResult:
    paths: list[CandidatePath]
    truncated: bool = False
    uncovered_frontier: list[dict[str, Any]] = field(default_factory=list)
    expansions: int = 0
    candidate_count: int = 0


def _target_impact(graph: RelationshipGraph, target_node: str, ctx: FeasibilityContext) -> float:
    node = graph.get_node(target_node)
    if node is None:
        return 0.0
    if target_node in ctx.impact_overrides:
        return _clamp(ctx.impact_overrides[target_node])
    if node.canonical_key in ctx.impact_overrides:
        return _clamp(ctx.impact_overrides[node.canonical_key])
    metadata_impact = node.metadata.get("impact")
    if metadata_impact is not None:
        return _clamp(metadata_impact)
    defaults = {
        "OBJECTIVE": 0.9,
        "RESOURCE": 0.8,
        "SECURITY_BOUNDARY": 0.7,
        "IDENTITY": 0.6,
        "ASSET": 0.5,
        "APPLICATION": 0.5,
        "SERVICE": 0.4,
        "ENDPOINT": 0.4,
        "ENTRY_POINT": 0.2,
    }
    return defaults.get(node.node_type, 0.5)


def _relationship_condition_status(
    rel: Any, now_iso: str
) -> tuple[str, str, str]:
    """Return (condition_status, reason_code, explanation) for an edge."""
    if rel.state == RelationshipState.CONTRADICTED.value:
        return (
            ConditionStatus.CONTRADICTED.value,
            REASON_RELATIONSHIP_CONTRADICTED,
            "contradicted by evidence",
        )
    if rel.state == RelationshipState.INVALIDATED.value:
        return (
            ConditionStatus.CONTRADICTED.value,
            REASON_RELATIONSHIP_INVALIDATED,
            rel.invalidation_reason or "invalidated",
        )
    if rel.state == RelationshipState.STALE.value or not rel.is_fresh(now_iso):
        return (
            ConditionStatus.STALE.value,
            REASON_RELATIONSHIP_STALE,
            "evidence freshness policy expired",
        )
    if rel.state == RelationshipState.CONFIRMED.value:
        if not rel.evidence_refs:
            return (
                ConditionStatus.UNKNOWN.value,
                REASON_RELATIONSHIP_INFERRED,
                "confirmed relationship missing evidence",
            )
        return ConditionStatus.CONFIRMED.value, "", ""
    if rel.state == RelationshipState.OBSERVED.value:
        if not rel.evidence_refs:
            return (
                ConditionStatus.UNKNOWN.value,
                REASON_RELATIONSHIP_INFERRED,
                "observed relationship missing evidence",
            )
        return ConditionStatus.OBSERVED.value, "", ""
    return (
        ConditionStatus.UNKNOWN.value,
        REASON_RELATIONSHIP_INFERRED,
        "inferred relationship has no supporting evidence",
    )


def _make_condition(
    *,
    path_id: str,
    kind: str,
    description: str,
    status: str,
    edge_id: str = "",
    node_id: str = "",
    evidence_refs: Iterable[str] = (),
    details: Mapping[str, Any] | None = None,
    key: str = "",
) -> dict[str, Any]:
    payload = dict(details or {})
    capabilities = CAPABILITY_BY_CONDITION_KIND.get(kind, ("evidence_collection",))
    payload.setdefault("capability", capabilities[0])
    payload.setdefault("capabilities", list(capabilities))
    return {
        "condition_id": condition_id_for(path_id, kind, edge_id, node_id, key),
        "kind": kind,
        "description": description,
        "status": status,
        "required": True,
        "edge_id": edge_id,
        "node_id": node_id,
        "evidence_refs": sorted(set(str(item) for item in evidence_refs if item)),
        "details": payload,
    }


def _missing_fact_key(kind: str, edge_id: str, key: str, description: str) -> str:
    if kind == "relationship":
        return f"relationship:{edge_id}"
    return key or f"{kind}:{description}"


def evaluate_path(
    graph: RelationshipGraph,
    *,
    path_id: str,
    source_node: str,
    target_node: str,
    node_sequence: Iterable[str],
    edge_sequence: Iterable[str],
    context: FeasibilityContext | Mapping[str, Any] | None = None,
    now: Any = None,
) -> CandidatePath:
    """Evaluate feasibility of one candidate path against current graph state."""
    ctx = FeasibilityContext.from_mapping(context)
    now_iso = to_iso(now if now is not None else (ctx.now or _now_iso(graph.clock)))
    node_seq = [str(item) for item in node_sequence]
    edge_seq = [str(item) for item in edge_sequence]
    conditions: list[dict[str, Any]] = []
    evidence: set[str] = set()
    edge_states: dict[str, str] = {}
    missing_edges: list[str] = []
    missing_nodes: list[str] = [node for node in node_seq if graph.get_node(node) is None]

    confirmed_has_permission_pairs: set[str] = set()
    observed_access_pairs: set[str] = set()
    confirmed_access_pairs: set[str] = set()
    for rel in graph.relationships.values():
        if not (rel.evidence_refs and rel.is_fresh(now_iso)):
            continue
        if (
            rel.relationship_type == RelationshipType.HAS_PERMISSION.value
            and rel.state == RelationshipState.CONFIRMED.value
        ):
            confirmed_has_permission_pairs.add(_pair(rel.source_node, rel.target_node))
        elif (
            rel.relationship_type == RelationshipType.CAN_ACCESS.value
            and rel.state
            in {
                RelationshipState.OBSERVED.value,
                RelationshipState.CONFIRMED.value,
            }
        ):
            observed_access_pairs.add(_pair(rel.source_node, rel.target_node))
            if (
                rel.state == RelationshipState.CONFIRMED.value
                and authoritative_verification_proof(rel.verification) is not None
            ):
                confirmed_access_pairs.add(_pair(rel.source_node, rel.target_node))

    for edge_id in edge_seq:
        rel = graph.get_relationship(edge_id)
        if rel is None:
            missing_edges.append(edge_id)
            conditions.append(
                _make_condition(
                    path_id=path_id,
                    kind="relationship",
                    description=f"relationship {edge_id} still exists",
                    status=ConditionStatus.BLOCKED.value,
                    edge_id=edge_id,
                    details={
                        "reason_code": REASON_RELATIONSHIP_MISSING,
                        "missing_fact_key": f"relationship:{edge_id}",
                        "investigation_hint": "Re-observe the topology; the relationship is no longer present.",
                    },
                    key=edge_id,
                )
            )
            continue
        edge_states[rel.relationship_id] = rel.state
        evidence.update(rel.evidence_refs)
        status, reason_code, explanation = _relationship_condition_status(rel, now_iso)
        rel_details: dict[str, Any] = {
            "source_node": rel.source_node,
            "target_node": rel.target_node,
            "relationship_type": rel.relationship_type,
            "relationship_state": rel.state,
            "missing_fact_key": _missing_fact_key(
                "relationship", rel.relationship_id, "", ""
            ),
            "investigation_hint": (
                f"Establish the {rel.relationship_type} relationship between "
                f"{rel.source_node} and {rel.target_node} with evidence."
            ),
        }
        if reason_code:
            rel_details["reason_code"] = reason_code
            rel_details["explanation"] = explanation
        conditions.append(
            _make_condition(
                path_id=path_id,
                kind="relationship",
                description=(
                    f"{rel.relationship_type} relationship {rel.source_node} -> "
                    f"{rel.target_node} is supported by current evidence"
                ),
                status=status,
                edge_id=rel.relationship_id,
                evidence_refs=rel.evidence_refs,
                details=rel_details,
            )
        )
        pair = _pair(rel.source_node, rel.target_node)
        denied = pair in ctx.access_denials
        unreachable = pair in ctx.unreachable

        def semantic_condition(
            kind: str,
            description: str,
            hint: str,
            established: bool,
        ) -> dict[str, Any]:
            if denied:
                cond_status = ConditionStatus.BLOCKED.value
                code = REASON_ACCESS_DENIED
            elif unreachable:
                cond_status = ConditionStatus.BLOCKED.value
                code = REASON_UNREACHABLE
            elif established:
                cond_status = ConditionStatus.CONFIRMED.value
                code = ""
            else:
                cond_status = ConditionStatus.UNKNOWN.value
                code = ""
            details: dict[str, Any] = {
                "source_node": rel.source_node,
                "target_node": rel.target_node,
                "relationship_type": rel.relationship_type,
                "missing_fact_key": f"{kind}:{pair}",
                "investigation_hint": hint,
            }
            if code:
                details["reason_code"] = code
                details["explanation"] = description
            return _make_condition(
                path_id=path_id,
                kind=kind,
                description=description,
                status=cond_status,
                edge_id=rel.relationship_id,
                details=details,
                key=pair,
            )

        if rel.relationship_type == RelationshipType.CONNECTS_TO.value:
            # Connectivity never implies authorization to access the target.
            conditions.append(
                semantic_condition(
                    "access_authorization",
                    f"access authorization from {rel.source_node} to {rel.target_node} is established",
                    f"Establish whether {rel.source_node} is authorized to access "
                    f"{rel.target_node}; network connectivity alone does not grant access.",
                    pair in ctx.access_grants or pair in observed_access_pairs,
                )
            )
        elif rel.relationship_type == RelationshipType.AUTHENTICATES_TO.value:
            # Authentication never implies effective permission.
            conditions.append(
                semantic_condition(
                    "effective_permission",
                    f"effective permission of {rel.source_node} on {rel.target_node} is established",
                    f"Establish the effective permissions of {rel.source_node} on "
                    f"{rel.target_node}; authentication alone does not grant permission.",
                    pair in ctx.access_grants or pair in confirmed_has_permission_pairs,
                )
            )
        elif rel.relationship_type == RelationshipType.HAS_PERMISSION.value:
            # A permission is not verified access to the resource.
            conditions.append(
                semantic_condition(
                    "resource_access_validation",
                    f"access from {rel.source_node} to {rel.target_node} is validated",
                    f"Validate and independently verify that {rel.source_node} can "
                    f"actually access {rel.target_node}; a permission record alone is not verified access.",
                    pair in ctx.access_grants
                    or pair in ctx.verified_access
                    or pair in confirmed_access_pairs,
                )
            )

    if missing_nodes:
        for node in missing_nodes:
            conditions.append(
                _make_condition(
                    path_id=path_id,
                    kind="node",
                    description=f"node {node} exists in the engagement graph",
                    status=ConditionStatus.BLOCKED.value,
                    node_id=node,
                    details={
                        "reason_code": REASON_NODE_MISSING,
                        "missing_fact_key": f"node:{node}",
                        "investigation_hint": "Re-observe the topology; the node is no longer present.",
                    },
                    key=node,
                )
            )

    required = [c for c in conditions if c.get("required", True)]
    confirmed_ids: list[str] = []
    unknown_ids: list[str] = []
    contradicted_ids: list[str] = []
    blocked_ids: list[str] = []
    stale_ids: list[str] = []
    observed_present = False
    for condition in required:
        cond_status = condition["status"]
        if cond_status == ConditionStatus.CONFIRMED.value:
            confirmed_ids.append(condition["condition_id"])
        elif cond_status == ConditionStatus.OBSERVED.value:
            observed_present = True
        elif cond_status == ConditionStatus.UNKNOWN.value:
            unknown_ids.append(condition["condition_id"])
        elif cond_status == ConditionStatus.CONTRADICTED.value:
            contradicted_ids.append(condition["condition_id"])
        elif cond_status == ConditionStatus.BLOCKED.value:
            blocked_ids.append(condition["condition_id"])
        elif cond_status == ConditionStatus.STALE.value:
            stale_ids.append(condition["condition_id"])

    blocked_reasons: list[str] = []
    for condition in required:
        cond_status = condition["status"]
        details = condition.get("details") or {}
        if cond_status == ConditionStatus.CONTRADICTED.value:
            blocked_reasons.append(details.get("reason_code") or REASON_RELATIONSHIP_CONTRADICTED)
        elif cond_status == ConditionStatus.BLOCKED.value:
            blocked_reasons.append(details.get("reason_code") or "BLOCKED")
        elif cond_status == ConditionStatus.STALE.value:
            blocked_reasons.append(REASON_RELATIONSHIP_STALE)
        elif cond_status == ConditionStatus.UNKNOWN.value:
            key = details.get("missing_fact_key") or condition["condition_id"]
            blocked_reasons.append(f"MISSING_EVIDENCE:{key}")
    blocked_reasons = sorted(set(str(item) for item in blocked_reasons))

    proof = ctx.path_verifications.get(path_id)
    all_confirmed = bool(required) and len(confirmed_ids) == len(required)
    if contradicted_ids:
        feasibility = FeasibilityState.CONTRADICTED.value
    elif blocked_ids:
        feasibility = FeasibilityState.BLOCKED.value
    elif stale_ids:
        feasibility = FeasibilityState.STALE.value
    elif unknown_ids:
        feasibility = (
            FeasibilityState.PARTIALLY_SUPPORTED.value
            if (confirmed_ids or observed_present)
            else FeasibilityState.CANDIDATE.value
        )
    elif all_confirmed and proof is not None:
        feasibility = FeasibilityState.VERIFIED.value
    elif all_confirmed or observed_present:
        feasibility = FeasibilityState.FEASIBLE_FOR_VALIDATION.value
    else:
        feasibility = FeasibilityState.CANDIDATE.value

    status_confidence = {
        ConditionStatus.CONFIRMED.value: 0.95,
        ConditionStatus.OBSERVED.value: 0.72,
        ConditionStatus.UNKNOWN.value: 0.2,
        ConditionStatus.STALE.value: 0.1,
        ConditionStatus.BLOCKED.value: 0.0,
        ConditionStatus.CONTRADICTED.value: 0.0,
    }
    if required:
        confidence = sum(
            status_confidence.get(c["status"], 0.0) for c in required
        ) / len(required)
    else:
        confidence = 0.0
    if feasibility == FeasibilityState.VERIFIED.value:
        confidence = max(confidence, 0.95)
    confidence = round(_clamp(confidence), 4)

    path_meta = {
        "edge_states": edge_states,
        "required_condition_count": len(required),
        "confirmed_condition_count": len(confirmed_ids),
        "observed_condition_count": sum(
            1 for c in required if c["status"] == ConditionStatus.OBSERVED.value
        ),
        "unknown_condition_count": len(unknown_ids),
        "verification": copy.deepcopy(proof) if proof is not None else None,
        "has_unknown_conditions": bool(unknown_ids),
    }

    return CandidatePath(
        path_id=path_id,
        engagement_id=graph.engagement_id,
        source_node=source_node,
        target_node=target_node,
        node_sequence=node_seq,
        edge_sequence=edge_seq,
        required_conditions=[c["condition_id"] for c in required],
        confirmed_conditions=confirmed_ids,
        unknown_conditions=unknown_ids,
        contradicted_conditions=contradicted_ids,
        blocked_conditions=blocked_ids,
        condition_details=conditions,
        feasibility_state=feasibility,
        confidence=confidence,
        impact=_target_impact(graph, target_node, ctx),
        evidence_refs=sorted(evidence),
        blocked_reasons=blocked_reasons,
        last_recalculated_at=now_iso,
        path_meta=path_meta,
    )


def missing_evidence_opportunities(path: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Turn unresolved path conditions into deterministic investigation opportunities."""
    opportunities: list[dict[str, Any]] = []
    details_list = path.get("condition_details") or path.get("conditions") or []
    for condition in details_list:
        if not isinstance(condition, Mapping):
            continue
        if not condition.get("required", True):
            continue
        status = str(condition.get("status") or "").upper()
        if status not in {ConditionStatus.UNKNOWN.value, ConditionStatus.STALE.value}:
            continue
        details = dict(condition.get("details") or {})
        kind = str(condition.get("kind") or "condition")
        capabilities = list(
            details.get("capabilities")
            or CAPABILITY_BY_CONDITION_KIND.get(kind, ("evidence_collection",))
        )
        opportunities.append(
            {
                "condition_id": str(condition.get("condition_id") or ""),
                "path_id": str(path.get("path_id") or ""),
                "engagement_id": str(path.get("engagement_id") or ""),
                "kind": kind,
                "description": str(condition.get("description") or ""),
                "status": status,
                "required": True,
                "edge_id": str(condition.get("edge_id") or ""),
                "node_id": str(condition.get("node_id") or ""),
                "source_node": str(details.get("source_node") or ""),
                "target_node": str(details.get("target_node") or ""),
                "relationship_type": str(details.get("relationship_type") or ""),
                "missing_fact_key": str(
                    details.get("missing_fact_key") or condition.get("condition_id") or ""
                ),
                "capability": capabilities[0] if capabilities else "evidence_collection",
                "capabilities": capabilities,
                "investigation_hint": str(details.get("investigation_hint") or ""),
                "evidence_refs": list(condition.get("evidence_refs") or []),
            }
        )
    opportunities.sort(
        key=lambda item: (
            item["path_id"],
            item["condition_id"],
            item["missing_fact_key"],
        )
    )
    return opportunities


class AttackPathAnalysisService:
    """Bounded, deterministic path discovery, persistence and recalculation."""

    def __init__(
        self,
        repository: InvestigationRepository | None = None,
        *,
        engagement_id: str = "",
        clock: Any = None,
    ) -> None:
        self.repo = repository
        self.engagement_id = engagement_id
        self.clock = clock

    # ── search ──────────────────────────────────────────────────────────

    def search(
        self,
        graph: RelationshipGraph,
        *,
        sources: Iterable[str] | None = None,
        targets: Iterable[str] | None = None,
        context: FeasibilityContext | Mapping[str, Any] | None = None,
        max_depth: int = MAX_PATH_DEPTH,
        max_paths: int = DEFAULT_MAX_PATHS,
        max_expansions: int = DEFAULT_MAX_EXPANSIONS,
    ) -> PathSearchResult:
        if max_depth < 1 or max_depth > MAX_PATH_DEPTH:
            raise ValueError(f"max_depth must be between 1 and {MAX_PATH_DEPTH}")
        if max_paths < 1 or max_expansions < 1:
            raise ValueError("max_paths and max_expansions must be positive")
        ctx = FeasibilityContext.from_mapping(context)
        source_ids = (
            sorted(set(str(s) for s in sources))
            if sources is not None
            else [node.node_id for node in graph.nodes_of_type("ENTRY_POINT")]
        )
        if targets is not None:
            target_ids = sorted(set(str(t) for t in targets))
        else:
            objective_nodes = [node.node_id for node in graph.nodes_of_type("OBJECTIVE")]
            target_ids = (
                objective_nodes
                if objective_nodes
                else [node.node_id for node in graph.nodes_of_type("RESOURCE")]
            )
        for node_id in source_ids + target_ids:
            if graph.get_node(node_id) is None:
                raise KeyError(f"unknown node {node_id!r} in engagement {graph.engagement_id!r}")
        target_set = set(target_ids)

        discovered: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {}
        truncated = False
        uncovered_frontier: list[dict[str, Any]] = []
        expansions = 0

        def walk(
            current: str, node_seq: tuple[str, ...], edge_seq: tuple[str, ...]
        ) -> None:
            nonlocal expansions, truncated
            if current in target_set and edge_seq:
                if len(discovered) >= max_paths:
                    truncated = True
                    uncovered_frontier.append(
                        {"node_id": current, "reason": "max_paths", "depth": len(edge_seq)}
                    )
                    return
                discovered["|".join(node_seq)] = (node_seq, edge_seq)
                return
            if len(edge_seq) >= max_depth:
                return
            outgoing = graph.outgoing(current)
            for rel in outgoing:
                if len(discovered) >= max_paths:
                    truncated = True
                    uncovered_frontier.append(
                        {
                            "node_id": current,
                            "edge_id": rel.relationship_id,
                            "target_node": rel.target_node,
                            "reason": "max_paths",
                            "depth": len(edge_seq),
                        }
                    )
                    break
                if expansions >= max_expansions:
                    truncated = True
                    uncovered_frontier.append(
                        {
                            "node_id": current,
                            "edge_id": rel.relationship_id,
                            "target_node": rel.target_node,
                            "reason": "max_expansions",
                            "depth": len(edge_seq),
                        }
                    )
                    break
                if rel.target_node in node_seq:
                    continue  # cycle avoidance: simple paths only
                if rel.target_node not in graph.nodes:
                    continue
                expansions += 1
                walk(
                    rel.target_node,
                    node_seq + (rel.target_node,),
                    edge_seq + (rel.relationship_id,),
                )
                if truncated and len(discovered) >= max_paths:
                    break

        for source in source_ids:
            walk(source, (source,), ())

        now_iso = to_iso(ctx.now if ctx.now is not None else _now_iso(self.clock or graph.clock))
        results: dict[str, CandidatePath] = {}
        for key in sorted(discovered):
            node_seq, edge_seq = discovered[key]
            source = node_seq[0]
            target = node_seq[-1]
            path_id = candidate_path_id(
                graph.engagement_id, source, target, node_seq, edge_seq
            )
            if path_id in results:
                continue
            results[path_id] = evaluate_path(
                graph,
                path_id=path_id,
                source_node=source,
                target_node=target,
                node_sequence=node_seq,
                edge_sequence=edge_seq,
                context=ctx,
                now=now_iso,
            )
        ordered = sorted(
            results.values(),
            key=lambda item: (
                item.source_node,
                item.target_node,
                item.node_sequence,
                item.edge_sequence,
                item.path_id,
            ),
        )
        return PathSearchResult(
            paths=ordered,
            truncated=truncated,
            uncovered_frontier=uncovered_frontier,
            expansions=expansions,
            candidate_count=len(ordered),
        )

    # ── persistence / events ────────────────────────────────────────────

    def _emit_path_event(
        self,
        *,
        event_type: str,
        engagement_id: str,
        row: Mapping[str, Any],
        trigger: str,
        extra: Mapping[str, Any] | None = None,
    ) -> None:
        if self.repo is None:
            return
        payload = {
            "path_id": row.get("path_id"),
            "feasibility_state": row.get("feasibility_state"),
            "blocked_reasons": list(row.get("blocked_reasons") or []),
            "path_version": row.get("path_version"),
            "trigger": trigger,
        }
        if extra:
            payload.update(dict(extra))
        event = make_event(
            event_type,
            engagement_id,
            entity_id=str(row.get("path_id") or ""),
            payload=payload,
            idempotency_key=(
                f"{event_type}:{engagement_id}:{row.get('path_id')}:"
                f"v{row.get('path_version', 1)}:{_job_add(extra or {})}"
            ),
            timestamp=row.get("last_recalculated_at") or _now_iso(self.clock),
            provenance={"source": "attack_path_analysis", "trigger": trigger},
        )
        self.repo.append_event(event)

    def _persist_path(
        self, engagement_id: str, path: CandidatePath | Mapping[str, Any]
    ) -> dict[str, Any]:
        if self.repo is None:
            return path.to_dict() if isinstance(path, CandidatePath) else dict(path)
        payload = path.to_dict() if isinstance(path, CandidatePath) else dict(path)
        payload.setdefault("engagement_id", engagement_id)
        # ``clock`` is a callable; resolve it to an ISO timestamp. Passing the
        # callable itself persisted its repr as timestamps.
        return self.repo.save_attack_path(
            engagement_id, payload, now=_now_iso(self.clock)
        )

    @staticmethod
    def _restore_verification(
        evaluated: CandidatePath,
        previous_verification: Any,
    ) -> CandidatePath:
        """Preserve a VERIFIED path only when its conditions remain supported."""
        if (
            evaluated.feasibility_state == FeasibilityState.FEASIBLE_FOR_VALIDATION.value
            and previous_verification
            and not evaluated.unknown_conditions
            and not evaluated.contradicted_conditions
            and not evaluated.blocked_conditions
        ):
            proof = authoritative_verification_proof(previous_verification)
            if proof is not None:
                evaluated.feasibility_state = FeasibilityState.VERIFIED.value
                evaluated.path_meta["verification"] = proof
                evaluated.path_meta["has_unknown_conditions"] = False
                evaluated.confidence = max(float(evaluated.confidence or 0.0), 0.95)
                evaluated.evidence_refs = sorted(
                    set(evaluated.evidence_refs)
                    | set(proof.get("evidence_refs") or [])
                )
        return evaluated

    def discover_and_persist(
        self,
        graph: RelationshipGraph,
        *,
        sources: Iterable[str] | None = None,
        targets: Iterable[str] | None = None,
        context: FeasibilityContext | Mapping[str, Any] | None = None,
        max_depth: int = MAX_PATH_DEPTH,
        max_paths: int = DEFAULT_MAX_PATHS,
        max_expansions: int = DEFAULT_MAX_EXPANSIONS,
        emit_events: bool = True,
    ) -> dict[str, Any]:
        engagement_id = self.engagement_id or graph.engagement_id
        if engagement_id != graph.engagement_id:
            raise ValueError("graph engagement does not match analysis engagement")
        result = self.search(
            graph,
            sources=sources,
            targets=targets,
            context=context,
            max_depth=max_depth,
            max_paths=max_paths,
            max_expansions=max_expansions,
        )
        saved: list[dict[str, Any]] = []
        for candidate in result.paths:
            prior = (
                self.repo.get_attack_path(engagement_id, candidate.path_id)
                if self.repo is not None
                else None
            )
            if prior is not None:
                candidate = self._restore_verification(
                    candidate,
                    (prior.get("path_meta") or {}).get("verification"),
                )
            row = self._persist_path(engagement_id, candidate)
            if self.repo is not None and emit_events:
                if prior is None:
                    event_type = "ATTACK_PATH_DISCOVERED"
                    self._emit_path_event(
                        event_type=event_type,
                        engagement_id=engagement_id,
                        row=row,
                        trigger="discovery",
                    )
                elif (
                    prior.get("feasibility_state") != row.get("feasibility_state")
                    or prior.get("unknown_conditions") != row.get("unknown_conditions")
                    or prior.get("blocked_reasons") != row.get("blocked_reasons")
                ):
                    self._emit_path_event(
                        event_type="ATTACK_PATH_RECALCULATED",
                        engagement_id=engagement_id,
                        row=row,
                        trigger="recalculation",
                        extra={
                            "previous_state": prior.get("feasibility_state"),
                            "new_state": row.get("feasibility_state"),
                        },
                    )
                if (
                    row.get("feasibility_state")
                    in {FeasibilityState.BLOCKED.value, FeasibilityState.CONTRADICTED.value}
                    and (
                        prior is None
                        or prior.get("feasibility_state") != row.get("feasibility_state")
                    )
                ):
                    self._emit_path_event(
                        event_type="ATTACK_PATH_BLOCKED",
                        engagement_id=engagement_id,
                        row=row,
                        trigger="recalculation",
                    )
            saved.append(row)
        return {
            "paths": saved,
            "truncated": result.truncated,
            "uncovered_frontier": result.uncovered_frontier,
            "expansions": result.expansions,
            "candidate_count": result.candidate_count,
        }

    def evaluate_stored_path(
        self,
        graph: RelationshipGraph,
        stored: Mapping[str, Any],
        *,
        context: FeasibilityContext | Mapping[str, Any] | None = None,
    ) -> CandidatePath:
        """Re-evaluate an existing path against the current graph."""
        ctx = FeasibilityContext.from_mapping(context)
        now_iso = to_iso(ctx.now if ctx.now is not None else _now_iso(self.clock or graph.clock))
        node_seq = [str(item) for item in stored.get("node_sequence") or []]
        edge_seq = [str(item) for item in stored.get("edge_sequence") or []]
        source = str(stored.get("source_node") or (node_seq[0] if node_seq else ""))
        target = str(stored.get("target_node") or (node_seq[-1] if node_seq else ""))
        path_id = str(stored.get("path_id") or "")
        if not path_id:
            path_id = candidate_path_id(graph.engagement_id, source, target, node_seq, edge_seq)
        evaluated = evaluate_path(
            graph,
            path_id=path_id,
            source_node=source,
            target_node=target,
            node_sequence=node_seq,
            edge_sequence=edge_seq,
            context=ctx,
            now=now_iso,
        )
        # Preserve verification only if the path identity and evidence still match.
        previous_verification = (stored.get("path_meta") or {}).get("verification")
        return self._restore_verification(evaluated, previous_verification)

    def recalculate_for_relationship_change(
        self,
        graph: RelationshipGraph,
        changed_relationship_ids: Iterable[str] = (),
        *,
        sources: Iterable[str] | None = None,
        targets: Iterable[str] | None = None,
        context: FeasibilityContext | Mapping[str, Any] | None = None,
        emit_events: bool = True,
    ) -> dict[str, Any]:
        """Recalculate paths affected by relationship changes (or all if none given)."""
        engagement_id = self.engagement_id or graph.engagement_id
        if self.repo is None:
            raise ValueError("recalculation requires a repository")
        changed = {str(item) for item in changed_relationship_ids if str(item)}
        stored_paths = self.repo.list_attack_paths(engagement_id)
        updated: list[dict[str, Any]] = []
        recalced_ids: list[str] = []
        for stored in stored_paths:
            edge_ids = {str(item) for item in stored.get("edge_sequence") or []}
            path_nodes = {str(item) for item in stored.get("node_sequence") or []}
            path_nodes.update(
                {
                    str(stored.get("source_node") or ""),
                    str(stored.get("target_node") or ""),
                }
            )
            path_nodes.discard("")
            affected = (
                not changed
                or bool(edge_ids & changed)
                or any(
                    rel.source_node in path_nodes or rel.target_node in path_nodes
                    for rel in (
                        graph.get_relationship(rel_id) for rel_id in changed
                    )
                    if rel is not None
                )
            )
            if not affected:
                continue
            candidate = self.evaluate_stored_path(graph, stored, context=context)
            prior = stored
            row = self._persist_path(engagement_id, candidate)
            updated.append(row)
            recalced_ids.append(str(row["path_id"]))
            if emit_events:
                if prior.get("feasibility_state") != row.get("feasibility_state"):
                    self._emit_path_event(
                        event_type="ATTACK_PATH_RECALCULATED",
                        engagement_id=engagement_id,
                        row=row,
                        trigger="relationship_change",
                        extra={
                            "changed_relationship_ids": sorted(changed),
                            "previous_state": prior.get("feasibility_state"),
                            "new_state": row.get("feasibility_state"),
                        },
                    )
                if row.get("feasibility_state") in {
                    FeasibilityState.BLOCKED.value,
                    FeasibilityState.CONTRADICTED.value,
                } and prior.get("feasibility_state") != row.get("feasibility_state"):
                    self._emit_path_event(
                        event_type="ATTACK_PATH_BLOCKED",
                        engagement_id=engagement_id,
                        row=row,
                        trigger="relationship_change",
                    )
        # Discover newly possible candidate routes (new edges can enable paths).
        discovery: dict[str, Any] = {
            "paths": [],
            "truncated": False,
            "uncovered_frontier": [],
            "expansions": 0,
            "candidate_count": 0,
        }
        discovery_sources = list(sources) if sources is not None else [
            node.node_id for node in graph.nodes_of_type("ENTRY_POINT")
        ]
        discovery_targets: list[str]
        if targets is not None:
            discovery_targets = list(targets)
        else:
            discovery_targets = [node.node_id for node in graph.nodes_of_type("OBJECTIVE")]
            if not discovery_targets:
                discovery_targets = sorted(
                    {str(stored.get("target_node") or "") for stored in stored_paths}
                    - {""}
                )
        if discovery_sources and discovery_targets:
            try:
                discovery = self.discover_and_persist(
                    graph,
                    sources=discovery_sources,
                    targets=discovery_targets,
                    context=context,
                    emit_events=emit_events,
                )
            except KeyError:
                discovery = discovery
        all_paths = self.repo.list_attack_paths(engagement_id)
        return {
            "updated": updated,
            "recalculated_path_ids": sorted(recalced_ids),
            "discovered": [
                item
                for item in discovery["paths"]
                if str(item.get("path_id")) not in set(recalced_ids)
            ],
            "paths": all_paths,
            "truncated": bool(discovery.get("truncated", False)),
            "uncovered_frontier": list(discovery.get("uncovered_frontier") or []),
        }

    def apply_path_verification(
        self,
        engagement_id: str,
        path_id: str,
        proof: Mapping[str, Any],
        *,
        context: FeasibilityContext | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Mark a path VERIFIED only with authoritative verification provenance."""
        if self.repo is None:
            raise ValueError("path verification requires a repository")
        valid_proof = authoritative_verification_proof(proof)
        if valid_proof is None:
            raise ValueError(
                "path verification requires verifier_id, contract_id and a verified proof_status"
            )
        proof_path = proof.get("path_id")
        if proof_path and str(proof_path) != str(path_id):
            raise ValueError("verification proof targets a different path")
        row = self.repo.get_attack_path(engagement_id, path_id)
        if row is None:
            raise KeyError(f"unknown attack path {path_id!r} for engagement {engagement_id!r}")
        conditions = [
            condition
            for condition in (
                row.get("condition_details") or row.get("conditions") or []
            )
            if isinstance(condition, Mapping) and condition.get("required", True)
        ]
        unresolved = [
            condition
            for condition in conditions
            if str(condition.get("status") or "").upper()
            not in {
                ConditionStatus.OBSERVED.value,
                ConditionStatus.CONFIRMED.value,
            }
        ]
        if (
            row.get("unknown_conditions")
            or row.get("contradicted_conditions")
            or row.get("blocked_conditions")
            or unresolved
            or row.get("feasibility_state")
            not in {
                FeasibilityState.FEASIBLE_FOR_VALIDATION.value,
                FeasibilityState.VERIFIED.value,
            }
        ):
            raise ValueError("path still has unresolved conditions and cannot be VERIFIED")
        if row.get("feasibility_state") == FeasibilityState.VERIFIED.value:
            return row
        meta = dict(row.get("path_meta") or {})
        meta["verification"] = valid_proof
        row["path_meta"] = meta
        row["feasibility_state"] = FeasibilityState.VERIFIED.value
        row["confidence"] = max(float(row.get("confidence") or 0.0), 0.95)
        merged_refs = sorted(
            set(row.get("evidence_refs") or []) | set(valid_proof.get("evidence_refs") or [])
        )
        row["evidence_refs"] = merged_refs
        row["last_recalculated_at"] = _now_iso(self.clock)
        saved = self.repo.save_attack_path(
            engagement_id, row, now=_now_iso(self.clock)
        )
        self._emit_path_event(
            event_type="ATTACK_PATH_RECALCULATED",
            engagement_id=engagement_id,
            row=saved,
            trigger="verification",
            extra={"feasibility_state": "VERIFIED"},
        )
        return saved

    def missing_evidence(self, path: Mapping[str, Any]) -> list[dict[str, Any]]:
        return missing_evidence_opportunities(path)


AttackPathAnalyzer = AttackPathAnalysisService
AttackPathService = AttackPathAnalysisService

__all__ = [
    "AttackPathAnalysisService",
    "AttackPathAnalyzer",
    "AttackPathService",
    "CAPABILITY_BY_CONDITION_KIND",
    "CandidatePath",
    "ConditionStatus",
    "FeasibilityContext",
    "FeasibilityState",
    "PathSearchResult",
    "candidate_path_id",
    "condition_id_for",
    "evaluate_path",
    "missing_evidence_opportunities",
]
