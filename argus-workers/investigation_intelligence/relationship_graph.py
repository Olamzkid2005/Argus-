"""Typed, evidence-backed infrastructure relationship graph.

This is a planning/intelligence layer over canonical assets, not a replacement
for the canonical asset graph. Relationship semantics are explicit: network
connectivity is not access authorization, authentication is not permission, and
a permission is not verified resource access. Only an authoritative verification
proof can promote a relationship to CONFIRMED; confidence alone never does.
"""

from __future__ import annotations

import copy
import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Any

from database.investigation_repository import InvestigationRepository, to_iso


class NodeType(str, Enum):
    ASSET = "ASSET"
    SERVICE = "SERVICE"
    IDENTITY = "IDENTITY"
    APPLICATION = "APPLICATION"
    ENDPOINT = "ENDPOINT"
    RESOURCE = "RESOURCE"
    SECURITY_BOUNDARY = "SECURITY_BOUNDARY"
    ENTRY_POINT = "ENTRY_POINT"
    OBJECTIVE = "OBJECTIVE"


class RelationshipType(str, Enum):
    EXPOSES = "EXPOSES"
    HOSTS = "HOSTS"
    RUNS_ON = "RUNS_ON"
    CONNECTS_TO = "CONNECTS_TO"
    AUTHENTICATES_TO = "AUTHENTICATES_TO"
    TRUSTS = "TRUSTS"
    RUNS_AS = "RUNS_AS"
    HAS_PERMISSION = "HAS_PERMISSION"
    CAN_ACCESS = "CAN_ACCESS"
    DEPENDS_ON = "DEPENDS_ON"
    CONTAINS = "CONTAINS"
    CONTROLS = "CONTROLS"
    MEMBER_OF = "MEMBER_OF"
    REACHABLE_FROM = "REACHABLE_FROM"


class RelationshipState(str, Enum):
    INFERRED = "INFERRED"
    OBSERVED = "OBSERVED"
    CONFIRMED = "CONFIRMED"
    CONTRADICTED = "CONTRADICTED"
    INVALIDATED = "INVALIDATED"
    STALE = "STALE"


_VERIFIED_PROOF_STATUSES = frozenset({"reproduced", "verified", "confirmed"})
_ACTIVE_FOR_TRAVERSAL = frozenset(
    {
        RelationshipState.INFERRED.value,
        RelationshipState.OBSERVED.value,
        RelationshipState.CONFIRMED.value,
    }
)

# Semantic distinctions that must never be collapsed implicitly.
NON_EQUIVALENT_RELATIONSHIPS = {
    ("CONNECTS_TO", "CAN_ACCESS"): "network connectivity is not access authorization",
    ("AUTHENTICATES_TO", "HAS_PERMISSION"): "authentication is not effective permission",
    ("HAS_PERMISSION", "CAN_ACCESS"): "a permission is not verified resource access",
    ("HAS_PERMISSION", "VERIFIED_ACCESS_TO_RESOURCE"): "a permission is not verified resource access",
    ("CONNECTS_TO", "HAS_PERMISSION"): "network connectivity is not permission",
}


def relationship_implies(source_type: str, implied_type: str) -> bool:
    """Whether a relationship type logically implies another type.

    Only the same type implies itself. The non-equivalent pairs above are
    explicitly false; no structure or connectivity edge grants access.
    """
    left = str(source_type).upper()
    right = str(implied_type).upper()
    if left == right:
        return True
    if (left, right) in NON_EQUIVALENT_RELATIONSHIPS:
        return False
    return False


def _now_iso(clock: Any = None) -> str:
    if clock is None:
        return datetime.now(UTC).isoformat()
    return to_iso(clock())


def _stable_id(prefix: str, payload: Any) -> str:
    encoded = repr(payload).encode("utf-8")
    return f"{prefix}:{hashlib.sha256(encoded).hexdigest()[:24]}"


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    if not isinstance(value, (list, tuple, set)):
        return [str(value)]
    return [str(item) for item in value if item is not None and str(item) != ""]


def _unique(values: list[str]) -> list[str]:
    return list(dict.fromkeys(str(item) for item in values))


@dataclass
class InfrastructureNode:
    node_id: str
    node_type: str
    canonical_key: str
    engagement_id: str
    label: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""

    def __post_init__(self) -> None:
        self.node_type = str(self.node_type).upper()
        NodeType(self.node_type)
        if not self.node_id or not self.engagement_id:
            raise ValueError("node_id and engagement_id are required")
        if not self.canonical_key:
            self.canonical_key = self.node_id
        if not self.created_at:
            self.created_at = _now_iso()
        if not self.updated_at:
            self.updated_at = self.created_at

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "engagement_id": self.engagement_id,
            "node_type": self.node_type,
            "canonical_key": self.canonical_key,
            "label": self.label,
            "metadata": copy.deepcopy(self.metadata),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass
class TypedRelationship:
    relationship_id: str
    engagement_id: str
    source_node: str
    target_node: str
    relationship_type: str
    origin: str = ""
    confidence: float = 0.0
    state: str = RelationshipState.INFERRED.value
    evidence_refs: list[str] = field(default_factory=list)
    verification: dict[str, Any] = field(default_factory=dict)
    first_observed_at: str = ""
    last_observed_at: str = ""
    freshness_ttl_seconds: int | None = None
    contradiction_refs: list[str] = field(default_factory=list)
    invalidation_reason: str = ""
    version: int = 1
    created_at: str = ""
    updated_at: str = ""

    def __post_init__(self) -> None:
        self.relationship_type = str(self.relationship_type).upper()
        RelationshipType(self.relationship_type)
        self.state = str(self.state).upper()
        RelationshipState(self.state)
        if not self.relationship_id or not self.engagement_id:
            raise ValueError("relationship_id and engagement_id are required")
        if not self.source_node or not self.target_node:
            raise ValueError("source_node and target_node are required")
        if self.source_node == self.target_node:
            raise ValueError("a relationship cannot connect a node to itself")
        self.evidence_refs = _unique(_string_list(self.evidence_refs))
        self.contradiction_refs = _unique(_string_list(self.contradiction_refs))
        self.confidence = max(0.0, min(1.0, float(self.confidence)))
        if not self.first_observed_at:
            self.first_observed_at = _now_iso()
        if not self.last_observed_at:
            self.last_observed_at = self.first_observed_at
        if not self.created_at:
            self.created_at = self.first_observed_at
        if not self.updated_at:
            self.updated_at = self.last_observed_at

    @property
    def is_traversable(self) -> bool:
        return self.state in _ACTIVE_FOR_TRAVERSAL

    def is_fresh(self, now: Any = None) -> bool:
        if self.state in {
            RelationshipState.CONTRADICTED.value,
            RelationshipState.INVALIDATED.value,
            RelationshipState.STALE.value,
        }:
            return False
        if self.freshness_ttl_seconds is None:
            return True
        now_dt = datetime.fromisoformat(to_iso(now))
        observed_dt = datetime.fromisoformat(to_iso(self.last_observed_at))
        return observed_dt + timedelta(seconds=int(self.freshness_ttl_seconds)) > now_dt

    def to_dict(self) -> dict[str, Any]:
        return {
            "relationship_id": self.relationship_id,
            "engagement_id": self.engagement_id,
            "source_node": self.source_node,
            "target_node": self.target_node,
            "relationship_type": self.relationship_type,
            "origin": self.origin,
            "confidence": self.confidence,
            "state": self.state,
            "evidence_refs": list(self.evidence_refs),
            "verification": copy.deepcopy(self.verification),
            "first_observed_at": self.first_observed_at,
            "last_observed_at": self.last_observed_at,
            "freshness_ttl_seconds": self.freshness_ttl_seconds,
            "contradiction_refs": list(self.contradiction_refs),
            "invalidation_reason": self.invalidation_reason,
            "version": self.version,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


def relationship_id_for(
    engagement_id: str, source_node: str, relationship_type: str, target_node: str
) -> str:
    """Deterministic identity for one typed directed edge (idempotent dedupe)."""
    return _stable_id(
        "rel",
        (
            str(engagement_id),
            str(source_node),
            str(relationship_type).upper(),
            str(target_node),
        ),
    )


def node_id_for(
    engagement_id: str, node_type: str, canonical_key: str
) -> str:
    return _stable_id(
        "node", (str(engagement_id), str(node_type).upper(), str(canonical_key))
    )


def authoritative_verification_proof(proof: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """Return a normalised proof only when it carries verifier provenance."""
    if not isinstance(proof, Mapping):
        return None
    verifier = str(proof.get("verifier_id") or proof.get("verified_by") or "").strip()
    contract = str(proof.get("contract_id") or proof.get("verification_contract") or "").strip()
    status = str(proof.get("proof_status") or proof.get("status") or "").lower()
    if not verifier or not contract or status not in _VERIFIED_PROOF_STATUSES:
        return None
    return {
        "verifier_id": verifier,
        "contract_id": contract,
        "contract_version": str(proof.get("contract_version") or "1"),
        "proof_status": status,
        "evidence_refs": _string_list(proof.get("evidence_refs")),
        "verified_at": to_iso(proof.get("verified_at")),
    }


class RelationshipGraph:
    """Engagement-scoped typed infrastructure graph with provenance lifecycle."""

    def __init__(
        self,
        engagement_id: str,
        *,
        repository: InvestigationRepository | None = None,
        clock: Any = None,
        persist: bool = True,
    ) -> None:
        if not engagement_id:
            raise ValueError("engagement_id is required")
        self.engagement_id = engagement_id
        self.repo = repository
        self.clock = clock
        self.persist = persist and repository is not None
        self.nodes: dict[str, InfrastructureNode] = {}
        self.relationships: dict[str, TypedRelationship] = {}

    def now(self) -> str:
        return _now_iso(self.clock)

    # ── loading / saving ────────────────────────────────────────────────

    @classmethod
    def load(
        cls,
        repository: InvestigationRepository,
        engagement_id: str,
        *,
        clock: Any = None,
    ) -> "RelationshipGraph":
        graph = cls(engagement_id, repository=repository, clock=clock)
        for row in repository.list_nodes(engagement_id):
            node = InfrastructureNode(
                node_id=row["node_id"],
                node_type=row["node_type"],
                canonical_key=row["canonical_key"],
                engagement_id=engagement_id,
                label=row.get("label", ""),
                metadata=dict(row.get("metadata") or {}),
                created_at=row.get("created_at", ""),
                updated_at=row.get("updated_at", ""),
            )
            graph.nodes[node.node_id] = node
        for row in repository.list_relationships(engagement_id):
            rel = TypedRelationship(
                relationship_id=row["relationship_id"],
                engagement_id=engagement_id,
                source_node=row["source_node"],
                target_node=row["target_node"],
                relationship_type=row["relationship_type"],
                origin=row.get("origin", ""),
                confidence=row.get("confidence", 0.0),
                state=row.get("state", "INFERRED"),
                evidence_refs=list(row.get("evidence_refs") or []),
                verification=dict(row.get("verification") or {}),
                first_observed_at=row.get("first_observed_at", ""),
                last_observed_at=row.get("last_observed_at", ""),
                freshness_ttl_seconds=row.get("freshness_ttl_seconds"),
                contradiction_refs=list(row.get("contradiction_refs") or []),
                invalidation_reason=row.get("invalidation_reason", ""),
                version=int(row.get("version", 1)),
                created_at=row.get("created_at", ""),
                updated_at=row.get("updated_at", ""),
            )
            graph.relationships[rel.relationship_id] = rel
        return graph

    def _persist_node(self, node: InfrastructureNode) -> None:
        if self.persist and self.repo is not None:
            stored = self.repo.upsert_node(
                self.engagement_id, node.to_dict(), now=self.now()
            )
            node.updated_at = stored.get("updated_at", node.updated_at)

    def _persist_relationship(
        self,
        rel: TypedRelationship,
        *,
        history_event: str,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        if self.persist and self.repo is not None:
            stored = self.repo.upsert_relationship(
                self.engagement_id,
                rel.to_dict(),
                history_event=history_event,
                history_details=details,
                now=self.now(),
            )
            rel.version = int(stored.get("version", rel.version))

    # ── nodes ───────────────────────────────────────────────────────────

    def add_node(
        self,
        node_type: str | NodeType,
        canonical_key: str,
        *,
        node_id: str | None = None,
        label: str = "",
        metadata: Mapping[str, Any] | None = None,
    ) -> InfrastructureNode:
        type_value = str(getattr(node_type, "value", node_type)).upper()
        NodeType(type_value)
        key = str(canonical_key or "").strip()
        if not key:
            raise ValueError("canonical_key is required")
        resolved_id = node_id or node_id_for(self.engagement_id, type_value, key)
        if resolved_id in self.nodes:
            node = self.nodes[resolved_id]
            node.label = label or node.label
            if metadata:
                node.metadata.update(dict(metadata))
            node.updated_at = self.now()
            self._persist_node(node)
            return node
        node = InfrastructureNode(
            node_id=resolved_id,
            node_type=type_value,
            canonical_key=key,
            engagement_id=self.engagement_id,
            label=label,
            metadata=dict(metadata or {}),
            created_at=self.now(),
            updated_at=self.now(),
        )
        self.nodes[node.node_id] = node
        self._persist_node(node)
        return node

    def resolve_node(self, node_id: str, *, canonical_key: str = "") -> InfrastructureNode:
        if node_id in self.nodes:
            return self.nodes[node_id]
        if canonical_key:
            for node in self.nodes.values():
                if node.canonical_key == canonical_key:
                    return node
        raise KeyError(f"unknown node {node_id!r} in engagement {self.engagement_id!r}")

    def get_node(self, node_id: str) -> InfrastructureNode | None:
        return self.nodes.get(node_id)

    def nodes_of_type(self, node_type: str | NodeType) -> list[InfrastructureNode]:
        value = str(getattr(node_type, "value", node_type)).upper()
        return sorted(
            (node for node in self.nodes.values() if node.node_type == value),
            key=lambda node: (node.canonical_key, node.node_id),
        )

    # ── relationships ───────────────────────────────────────────────────

    def add_relationship(
        self,
        source_node: str,
        relationship_type: str | RelationshipType,
        target_node: str,
        *,
        state: str | RelationshipState = RelationshipState.INFERRED,
        evidence_refs: list[str] | tuple[str, ...] = (),
        origin: str = "",
        confidence: float = 0.0,
        verification_proof: Mapping[str, Any] | None = None,
        freshness_ttl_seconds: int | None = None,
        observed_at: str | None = None,
        relationship_id: str | None = None,
    ) -> TypedRelationship:
        source = self.resolve_node(source_node)
        target = self.resolve_node(target_node)
        type_value = str(getattr(relationship_type, "value", relationship_type)).upper()
        RelationshipType(type_value)
        state_value = str(getattr(state, "value", state)).upper()
        RelationshipState(state_value)
        rid = relationship_id or relationship_id_for(
            self.engagement_id, source.node_id, type_value, target.node_id
        )
        now_iso = to_iso(observed_at) if observed_at else self.now()

        existing = self.relationships.get(rid)
        if existing is not None:
            if (
                state_value == RelationshipState.CONFIRMED.value
                and authoritative_verification_proof(verification_proof) is not None
            ):
                return self.confirm(
                    rid,
                    verification_proof=verification_proof,
                    evidence_refs=evidence_refs,
                    observed_at=now_iso,
                )
            return self.observe(
                rid,
                evidence_refs=evidence_refs,
                origin=origin or existing.origin,
                confidence=max(existing.confidence, float(confidence)),
                observed_at=now_iso,
            )

        proof = authoritative_verification_proof(verification_proof)
        if state_value == RelationshipState.CONFIRMED.value and proof is None:
            raise ValueError(
                "CONFIRMED requires an authoritative verification proof; "
                "confidence alone cannot promote a relationship"
            )
        if state_value == RelationshipState.CONFIRMED.value and proof is not None:
            merged_refs = _unique(_string_list(evidence_refs) + list(proof.get("evidence_refs") or []))
        else:
            merged_refs = _unique(_string_list(evidence_refs))

        rel = TypedRelationship(
            relationship_id=rid,
            engagement_id=self.engagement_id,
            source_node=source.node_id,
            target_node=target.node_id,
            relationship_type=type_value,
            origin=origin,
            confidence=float(confidence),
            state=state_value,
            evidence_refs=merged_refs,
            verification=proof or {},
            first_observed_at=now_iso,
            last_observed_at=now_iso,
            freshness_ttl_seconds=freshness_ttl_seconds,
            created_at=now_iso,
            updated_at=now_iso,
        )
        if (
            rel.state in {RelationshipState.OBSERVED.value, RelationshipState.CONFIRMED.value}
            and not rel.evidence_refs
        ):
            raise ValueError("an observed or confirmed relationship requires evidence_refs")
        self.relationships[rid] = rel
        self._persist_relationship(
            rel,
            history_event="added",
            details={
                "origin": origin,
                "evidence_refs": list(rel.evidence_refs),
                "state": rel.state,
            },
        )
        return rel

    def get_relationship(self, relationship_id: str) -> TypedRelationship | None:
        return self.relationships.get(relationship_id)

    def find_relationship(
        self,
        source_node: str,
        relationship_type: str,
        target_node: str,
    ) -> TypedRelationship | None:
        rid = relationship_id_for(
            self.engagement_id, source_node, relationship_type, target_node
        )
        return self.relationships.get(rid)

    def list_relationships(self) -> list[TypedRelationship]:
        return sorted(self.relationships.values(), key=lambda rel: rel.relationship_id)

    def outgoing(self, node_id: str) -> list[TypedRelationship]:
        return sorted(
            (
                rel
                for rel in self.relationships.values()
                if rel.source_node == node_id
            ),
            key=lambda rel: (rel.relationship_type, rel.target_node, rel.relationship_id),
        )

    def observe(
        self,
        relationship_id: str,
        *,
        evidence_refs: list[str] | tuple[str, ...] = (),
        origin: str = "",
        confidence: float | None = None,
        observed_at: str | None = None,
    ) -> TypedRelationship:
        rel = self.relationships.get(relationship_id)
        if rel is None:
            raise KeyError(f"unknown relationship {relationship_id!r}")
        new_refs = _string_list(evidence_refs)
        changed = bool(new_refs) or rel.state == RelationshipState.INFERRED.value
        now_iso = to_iso(observed_at) if observed_at else self.now()
        if new_refs:
            rel.evidence_refs = _unique(list(rel.evidence_refs) + new_refs)
        if origin:
            rel.origin = origin
        if confidence is not None:
            rel.confidence = max(0.0, min(1.0, float(confidence)))
        rel.last_observed_at = now_iso
        # An observation never downgrades a confirmed relationship, and never
        # auto-promotes an inferred one to confirmed.
        if rel.state == RelationshipState.INFERRED.value and rel.evidence_refs:
            rel.state = RelationshipState.OBSERVED.value
        elif rel.state == RelationshipState.STALE.value and rel.evidence_refs:
            rel.state = RelationshipState.OBSERVED.value
            rel.invalidation_reason = ""
        rel.updated_at = now_iso
        rel.version += 1
        # Provenance history is preserved in the persisted history log; an
        # idempotent duplicate observation does not create a new network edge.
        self._persist_relationship(
            rel,
            history_event="observed" if changed else "reobserved",
            details={"evidence_refs": new_refs, "origin": origin},
        )
        return rel

    def confirm(
        self,
        relationship_id: str,
        *,
        verification_proof: Mapping[str, Any],
        evidence_refs: list[str] | tuple[str, ...] = (),
        observed_at: str | None = None,
    ) -> TypedRelationship:
        """Promote to CONFIRMED only with authoritative verification proof."""
        proof = authoritative_verification_proof(verification_proof)
        if proof is None:
            raise ValueError(
                "CONFIRMED requires verifier_id, contract_id and a verified proof_status"
            )
        rel = self.relationships.get(relationship_id)
        if rel is None:
            raise KeyError(f"unknown relationship {relationship_id!r}")
        evidence_added = _unique(
            _string_list(evidence_refs) + list(proof.get("evidence_refs") or [])
        )
        if rel.state == RelationshipState.CONTRADICTED.value and not any(
            ref not in rel.evidence_refs for ref in evidence_added
        ):
            raise ValueError(
                "a contradicted relationship cannot be confirmed without new evidence"
            )
        merged_refs = _unique(list(rel.evidence_refs) + evidence_added)
        if not merged_refs:
            raise ValueError("a confirmed relationship requires evidence references")
        now_iso = to_iso(observed_at) if observed_at else self.now()
        rel.evidence_refs = merged_refs
        rel.verification = proof
        rel.state = RelationshipState.CONFIRMED.value
        rel.contradiction_refs = []
        rel.invalidation_reason = ""
        rel.last_observed_at = now_iso
        rel.updated_at = now_iso
        rel.version += 1
        self._persist_relationship(
            rel,
            history_event="confirmed",
            details={"verification": proof},
        )
        return rel

    def contradict(
        self,
        relationship_id: str,
        *,
        contradiction_ref: str = "",
        evidence_refs: list[str] | tuple[str, ...] = (),
        reason: str = "",
        observed_at: str | None = None,
    ) -> TypedRelationship:
        rel = self.relationships.get(relationship_id)
        if rel is None:
            raise KeyError(f"unknown relationship {relationship_id!r}")
        if contradiction_ref:
            rel.contradiction_refs = _unique(
                list(rel.contradiction_refs) + [contradiction_ref]
            )
        if evidence_refs:
            rel.evidence_refs = _unique(
                list(rel.evidence_refs) + _string_list(evidence_refs)
            )
        rel.state = RelationshipState.CONTRADICTED.value
        rel.invalidation_reason = reason
        now_iso = to_iso(observed_at) if observed_at else self.now()
        rel.last_observed_at = now_iso
        rel.updated_at = now_iso
        rel.version += 1
        self._persist_relationship(
            rel,
            history_event="contradicted",
            details={
                "contradiction_ref": contradiction_ref,
                "reason": reason,
                "evidence_refs_added": _string_list(evidence_refs),
            },
        )
        return rel

    def invalidate(
        self,
        relationship_id: str,
        *,
        reason: str = "",
        observed_at: str | None = None,
    ) -> TypedRelationship:
        rel = self.relationships.get(relationship_id)
        if rel is None:
            raise KeyError(f"unknown relationship {relationship_id!r}")
        rel.state = RelationshipState.INVALIDATED.value
        rel.invalidation_reason = reason
        now_iso = to_iso(observed_at) if observed_at else self.now()
        rel.updated_at = now_iso
        rel.version += 1
        self._persist_relationship(
            rel, history_event="invalidated", details={"reason": reason}
        )
        return rel

    def refresh_freshness(self, now: Any = None) -> list[str]:
        """Mark expired relationships STALE; return the IDs that changed."""
        now_dt = datetime.fromisoformat(to_iso(now if now is not None else self.now()))
        changed: list[str] = []
        for rel in self.relationships.values():
            if rel.state in {
                RelationshipState.INFERRED.value,
                RelationshipState.CONTRADICTED.value,
                RelationshipState.INVALIDATED.value,
                RelationshipState.STALE.value,
            }:
                continue
            if rel.freshness_ttl_seconds is None:
                continue
            observed_dt = datetime.fromisoformat(to_iso(rel.last_observed_at))
            if observed_dt + timedelta(seconds=int(rel.freshness_ttl_seconds)) <= now_dt:
                rel.state = RelationshipState.STALE.value
                rel.invalidation_reason = "freshness policy expired"
                rel.updated_at = now_dt.isoformat()
                rel.version += 1
                changed.append(rel.relationship_id)
                self._persist_relationship(
                    rel,
                    history_event="stale",
                    details={"reason": "freshness policy expired"},
                )
        return changed

    def is_current(self, relationship_id: str, now: Any = None) -> bool:
        rel = self.relationships.get(relationship_id)
        return bool(rel and rel.is_fresh(now if now is not None else self.now()))

    def to_dict(self) -> dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "nodes": {
                node_id: node.to_dict() for node_id, node in sorted(self.nodes.items())
            },
            "relationships": {
                rel_id: rel.to_dict()
                for rel_id, rel in sorted(self.relationships.items())
            },
        }


__all__ = [
    "InfrastructureNode",
    "NON_EQUIVALENT_RELATIONSHIPS",
    "NodeType",
    "RelationshipGraph",
    "RelationshipState",
    "RelationshipType",
    "TypedRelationship",
    "authoritative_verification_proof",
    "node_id_for",
    "relationship_id_for",
    "relationship_implies",
]
