"""
Typed IntentProposal contract for graph planning (A3).

The planner is a proposal generator: it returns ``IntentProposal`` objects and
the dispatcher validates and persists them. Validation lives here so an invalid
proposal is rejected on the way in, before any graph mutation, and the derived
``intent_key`` gives duplicate suppression a stable identity.
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

MAX_OBJECTIVE_LENGTH = 500
MAX_RATIONALE_LENGTH = 2000
MAX_TARGET_ASSETS = 25
MAX_FROM_FACTS = 50
MAX_PRIORITY = 100
MAX_EXPECTED_YIELD_LENGTH = 500


class IntentProposalError(ValueError):
    """A planner proposal does not satisfy the typed contract."""


def _is_uuid(value: str) -> bool:
    try:
        uuid.UUID(str(value))
        return True
    except (TypeError, ValueError):
        return False


@dataclass(frozen=True)
class IntentProposal:
    """One typed intent proposal from the planner."""

    objective: str
    target_asset_ids: tuple[str, ...] = ()
    from_fact_ids: tuple[str, ...] = ()
    goal_node_id: str | None = None
    priority: int = 0
    rationale: str = ""
    # Lineage beyond prerequisites: the hypothesis this intent tests (if any)
    # and the evidence it is expected to yield. Both are optional and default to
    # empty so existing deterministic proposals keep the same payload/key.
    hypothesis_id: str | None = None
    expected_yield: str = ""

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

        targets = tuple(dict.fromkeys(str(value) for value in self.target_asset_ids))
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

        if isinstance(self.priority, bool) or not isinstance(self.priority, int):
            raise IntentProposalError("priority must be an integer")
        if not 0 <= self.priority <= MAX_PRIORITY:
            raise IntentProposalError(
                f"priority must be between 0 and {MAX_PRIORITY}"
            )

        hypothesis_id = None
        if self.hypothesis_id is not None:
            if not _is_uuid(str(self.hypothesis_id)):
                raise IntentProposalError("hypothesis_id is not a UUID")
            hypothesis_id = str(self.hypothesis_id)

        if not isinstance(self.expected_yield, str):
            raise IntentProposalError("expected_yield must be a string")
        expected_yield = self.expected_yield.strip()
        if len(expected_yield) > MAX_EXPECTED_YIELD_LENGTH:
            raise IntentProposalError(
                f"expected_yield exceeds {MAX_EXPECTED_YIELD_LENGTH} characters"
            )

        # Evidence-driven proposals do not have to map to one asset: an intent
        # is grounded if it targets an asset, derives from facts, or tests a
        # hypothesis. An ungrounded proposal is rejected before any mutation.
        if not targets and not from_facts and hypothesis_id is None:
            raise IntentProposalError(
                "at least one target_asset_id, from_fact_id or hypothesis_id is "
                "required"
            )

        return IntentProposal(
            objective=objective,
            target_asset_ids=targets,
            from_fact_ids=from_facts,
            goal_node_id=str(self.goal_node_id) if self.goal_node_id else None,
            priority=self.priority,
            rationale=self.rationale,
            hypothesis_id=hypothesis_id,
            expected_yield=expected_yield,
        )

    def intent_key(self) -> str:
        """Stable identity for duplicate suppression (objective + targets + facts)."""
        proposal = self.validated()
        parts = [
            proposal.objective.lower(),
            ",".join(sorted(proposal.target_asset_ids)),
            ",".join(sorted(proposal.from_fact_ids)),
        ]
        # Only append lineage identity when present so existing deterministic
        # proposals keep byte-identical keys and duplicate suppression.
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
        if proposal.hypothesis_id:
            payload["hypothesis_id"] = proposal.hypothesis_id
        if proposal.expected_yield:
            payload["expected_yield"] = proposal.expected_yield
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
        }

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> "IntentProposal":
        """Build a proposal from a parsed JSON mapping (LLM/reason output).

        Tolerant on input shape; ``validated()`` remains the authority for
        whether the proposal may be persisted.
        """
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
            target_asset_ids=tuple(
                str(item) for item in _iter_values(raw_targets)
            ),
            from_fact_ids=tuple(
                str(item) for item in _iter_values(raw_facts)
            ),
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
        )


def _iter_values(value: Any) -> list[Any]:
    if value in (None, ""):
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]
