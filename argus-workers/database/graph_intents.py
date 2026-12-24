"""
Typed IntentProposal contract for graph planning (A3).

The planner is a proposal generator: it returns ``IntentProposal`` objects and
the dispatcher validates and persists them. Validation lives here so an invalid
proposal is rejected on the way in, before any graph mutation, and the derived
``intent_key`` gives duplicate suppression a stable identity.

The evidence-driven planner extends the contract with expected yield, typed
evidence references, hypothesis attribution and investigation dependencies.
All new fields are optional and default to empty so existing deterministic
proposals stay backward compatible.
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

MAX_OBJECTIVE_LENGTH = 500
MAX_RATIONALE_LENGTH = 2000
MAX_EXPECTED_YIELD_LENGTH = 500
MAX_TARGET_ASSETS = 25
MAX_FROM_FACTS = 50
MAX_EVIDENCE_REFS = 50
MAX_DEPENDENCIES = 25
MAX_PRIORITY = 100

EVIDENCE_REF_KINDS = frozenset(
    {"fact", "finding", "hypothesis", "observation", "trace"}
)


class IntentProposalError(ValueError):
    """A planner proposal does not satisfy the typed contract."""


def _is_uuid(value: str) -> bool:
    try:
        uuid.UUID(str(value))
        return True
    except (TypeError, ValueError):
        return False


@dataclass(frozen=True)
class EvidenceReference:
    """A typed, engagement-scoped reference supporting a proposal."""

    kind: str
    id: str

    def validated(self) -> EvidenceReference:
        kind = str(self.kind or "").strip().lower()
        if kind not in EVIDENCE_REF_KINDS:
            raise IntentProposalError(
                f"evidence_ref.kind must be one of {sorted(EVIDENCE_REF_KINDS)}"
            )
        ref_id = str(self.id or "").strip()
        if not _is_uuid(ref_id):
            raise IntentProposalError(f"evidence_ref.id is not a UUID: {ref_id}")
        return EvidenceReference(kind=kind, id=ref_id)

    def to_dict(self) -> dict[str, str]:
        ref = self.validated()
        return {"kind": ref.kind, "id": ref.id}


def _normalize_evidence_ref(value: Any) -> EvidenceReference:
    if isinstance(value, EvidenceReference):
        return value.validated()
    if isinstance(value, Mapping):
        return EvidenceReference(
            kind=str(value.get("kind") or ""), id=str(value.get("id") or "")
        ).validated()
    if isinstance(value, (tuple, list)) and len(value) == 2:
        return EvidenceReference(kind=str(value[0]), id=str(value[1])).validated()
    raise IntentProposalError(
        "evidence_ref must be an object with 'kind' and 'id'"
    )


@dataclass(frozen=True)
class IntentProposal:
    """One typed intent proposal from the planner."""

    objective: str
    target_asset_ids: tuple[str, ...] = ()
    from_fact_ids: tuple[str, ...] = ()
    goal_node_id: str | None = None
    priority: int = 0
    rationale: str = ""
    expected_yield: str = ""
    hypothesis_id: str | None = None
    depends_on_intent_ids: tuple[str, ...] = ()
    depends_on_todo_ids: tuple[str, ...] = ()
    evidence_refs: tuple[Any, ...] = ()

    def validated(self) -> IntentProposal:
        """Return a normalized copy or raise :class:`IntentProposalError`."""
        if not isinstance(self.objective, str):
            raise IntentProposalError("objective must be a string")
        objective = " ".join(self.objective.split())
        if not objective:
            raise IntentProposalError("objective is required")
        if len(objective) > MAX_OBJECTIVE_LENGTH:
            raise IntentProposalError(
                f"objective exceeds {MAX_OBJECTIVE_LENGTH} characters"
            )
        if not isinstance(self.rationale, str):
            raise IntentProposalError("rationale must be a string")
        if len(self.rationale) > MAX_RATIONALE_LENGTH:
            raise IntentProposalError(
                f"rationale exceeds {MAX_RATIONALE_LENGTH} characters"
            )
        if not isinstance(self.expected_yield, str):
            raise IntentProposalError("expected_yield must be a string")
        expected_yield = " ".join(self.expected_yield.split())
        if len(expected_yield) > MAX_EXPECTED_YIELD_LENGTH:
            raise IntentProposalError(
                f"expected_yield exceeds {MAX_EXPECTED_YIELD_LENGTH} characters"
            )

        targets = tuple(dict.fromkeys(str(value) for value in self.target_asset_ids))
        if not targets:
            raise IntentProposalError("at least one target_asset_id is required")
        if len(targets) > MAX_TARGET_ASSETS:
            raise IntentProposalError(
                f"at most {MAX_TARGET_ASSETS} target assets are allowed"
            )
        for target in targets:
            if not _is_uuid(target):
                raise IntentProposalError(f"target_asset_id is not a UUID: {target}")

        from_facts = tuple(dict.fromkeys(str(value) for value in self.from_fact_ids))
        if len(from_facts) > MAX_FROM_FACTS:
            raise IntentProposalError(
                f"at most {MAX_FROM_FACTS} source facts are allowed"
            )
        for fact_id in from_facts:
            if not _is_uuid(fact_id):
                raise IntentProposalError(f"from_fact_id is not a UUID: {fact_id}")

        if self.goal_node_id is not None and not _is_uuid(str(self.goal_node_id)):
            raise IntentProposalError("goal_node_id is not a UUID")

        if self.hypothesis_id is not None and not _is_uuid(str(self.hypothesis_id)):
            raise IntentProposalError("hypothesis_id is not a UUID")

        dependency_ids = tuple(
            dict.fromkeys(
                str(value) for value in (self.depends_on_intent_ids or ())
            )
        )
        if len(dependency_ids) > MAX_DEPENDENCIES:
            raise IntentProposalError(
                f"at most {MAX_DEPENDENCIES} investigation dependencies are allowed"
            )
        for dep_id in dependency_ids:
            if not _is_uuid(dep_id):
                raise IntentProposalError(
                    f"depends_on_intent_id is not a UUID: {dep_id}"
                )

        todo_ids = tuple(
            dict.fromkeys(str(value) for value in (self.depends_on_todo_ids or ()))
        )
        if len(todo_ids) > MAX_DEPENDENCIES:
            raise IntentProposalError(
                f"at most {MAX_DEPENDENCIES} todo dependencies are allowed"
            )
        for todo_id in todo_ids:
            if not _is_uuid(todo_id):
                raise IntentProposalError(
                    f"depends_on_todo_id is not a UUID: {todo_id}"
                )

        refs: list[EvidenceReference] = []
        seen_refs: set[tuple[str, str]] = set()
        for value in self.evidence_refs or ():
            ref = _normalize_evidence_ref(value)
            key = (ref.kind, ref.id)
            if key in seen_refs:
                continue
            seen_refs.add(key)
            refs.append(ref)
        if len(refs) > MAX_EVIDENCE_REFS:
            raise IntentProposalError(
                f"at most {MAX_EVIDENCE_REFS} evidence references are allowed"
            )

        if isinstance(self.priority, bool) or not isinstance(self.priority, int):
            raise IntentProposalError("priority must be an integer")
        if not 0 <= self.priority <= MAX_PRIORITY:
            raise IntentProposalError(
                f"priority must be between 0 and {MAX_PRIORITY}"
            )

        return IntentProposal(
            objective=objective,
            target_asset_ids=targets,
            from_fact_ids=from_facts,
            goal_node_id=str(self.goal_node_id) if self.goal_node_id else None,
            priority=self.priority,
            rationale=self.rationale,
            expected_yield=expected_yield,
            hypothesis_id=str(self.hypothesis_id) if self.hypothesis_id else None,
            depends_on_intent_ids=dependency_ids,
            depends_on_todo_ids=todo_ids,
            evidence_refs=tuple(refs),
        )

    def intent_key(self) -> str:
        """Stable identity for duplicate suppression (objective + targets + facts)."""
        proposal = self.validated()
        parts = [
            proposal.objective.lower(),
            ",".join(sorted(proposal.target_asset_ids)),
            ",".join(sorted(proposal.from_fact_ids)),
        ]
        if proposal.hypothesis_id:
            parts.append(f"hypothesis:{proposal.hypothesis_id}")
        if proposal.expected_yield:
            parts.append(f"yield:{proposal.expected_yield.lower()}")
        material = "|".join(parts)
        return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]

    def to_payload(self) -> dict:
        """JSON-serializable node payload for the persisted intent."""
        proposal = self.validated()
        payload = {
            "objective": proposal.objective,
            "intent_key": proposal.intent_key(),
            "target_asset_ids": list(proposal.target_asset_ids),
            "from_fact_ids": list(proposal.from_fact_ids),
            "goal_node_id": proposal.goal_node_id,
            "rationale": proposal.rationale,
            "origin": "planner",
        }
        if proposal.expected_yield:
            payload["expected_yield"] = proposal.expected_yield
        if proposal.hypothesis_id:
            payload["hypothesis_id"] = proposal.hypothesis_id
        if proposal.depends_on_intent_ids:
            payload["depends_on_intent_ids"] = list(proposal.depends_on_intent_ids)
        if proposal.depends_on_todo_ids:
            payload["depends_on_todo_ids"] = list(proposal.depends_on_todo_ids)
        if proposal.evidence_refs:
            payload["evidence_refs"] = [
                ref.to_dict() for ref in proposal.evidence_refs
            ]
        return payload

    def to_dict(self) -> dict[str, Any]:
        """Full contract view for shadow retention/comparison (no DB id/key)."""
        proposal = self.validated()
        return {
            "objective": proposal.objective,
            "target_asset_ids": list(proposal.target_asset_ids),
            "from_fact_ids": list(proposal.from_fact_ids),
            "goal_node_id": proposal.goal_node_id,
            "priority": proposal.priority,
            "rationale": proposal.rationale,
            "hypothesis_id": proposal.hypothesis_id,
            "expected_yield": proposal.expected_yield,
            "depends_on_intent_ids": list(proposal.depends_on_intent_ids),
            "depends_on_todo_ids": list(proposal.depends_on_todo_ids),
            "evidence_refs": [ref.to_dict() for ref in proposal.evidence_refs],
        }

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> "IntentProposal":
        """Build a proposal from a parsed JSON mapping (LLM/reason output)."""
        if not isinstance(data, Mapping):
            raise IntentProposalError("proposal must be an object")
        raw_priority = data.get("priority", 0)
        if isinstance(raw_priority, bool):
            priority = 0
        else:
            try:
                priority = int(raw_priority)
            except (TypeError, ValueError):
                priority = 0
        raw_targets = data.get("target_asset_ids")
        if raw_targets is None:
            raw_targets = data.get("targets")
        raw_facts = data.get("from_fact_ids")
        if raw_facts is None:
            raw_facts = data.get("from")
        return cls(
            objective=str(data.get("objective") or ""),
            target_asset_ids=tuple(str(item) for item in _iter_values(raw_targets)),
            from_fact_ids=tuple(str(item) for item in _iter_values(raw_facts)),
            goal_node_id=(
                str(data["goal_node_id"])
                if data.get("goal_node_id") not in (None, "")
                else None
            ),
            priority=priority,
            rationale=str(data.get("rationale") or ""),
            hypothesis_id=(
                str(data["hypothesis_id"])
                if data.get("hypothesis_id") not in (None, "")
                else None
            ),
            expected_yield=str(data.get("expected_yield") or ""),
            depends_on_intent_ids=tuple(
                str(item) for item in _iter_values(data.get("depends_on_intent_ids"))
            ),
            depends_on_todo_ids=tuple(
                str(item) for item in _iter_values(data.get("depends_on_todo_ids"))
            ),
            evidence_refs=tuple(
                _normalize_evidence_ref(item)
                for item in _iter_values(data.get("evidence_refs"))
            ),
        )


def _iter_values(value: Any) -> list[Any]:
    if value in (None, ""):
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]
