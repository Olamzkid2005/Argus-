"""Path-to-objective generation: turn unresolved path conditions into objectives.

The attack-path engine never dispatches tools. It proposes investigation
objectives with explicit evidence and completion contracts. Generation is
deterministic and suppresses duplicate work while keeping full provenance
from originating path and condition back to the objective.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from database.investigation_repository import InvestigationRepository
from investigation_intelligence.attack_paths import (
    CAPABILITY_BY_CONDITION_KIND,
    missing_evidence_opportunities,
)
from investigation_intelligence.contracts import (
    ObjectiveContract,
    ObjectiveStatus,
)
from investigation_intelligence.plan_service import InvestigationPlanService

_OPEN_STATUSES = frozenset(
    {
        ObjectiveStatus.PROPOSED.value,
        ObjectiveStatus.BLOCKED.value,
        ObjectiveStatus.READY.value,
        ObjectiveStatus.ASSIGNED.value,
        ObjectiveStatus.RUNNING.value,
        ObjectiveStatus.AWAITING_VERIFICATION.value,
    }
)
_NON_VIABLE_PATH_STATES = frozenset({"CONTRADICTED", "BLOCKED"})

_RELATIONSHIP_CAPABILITIES = {
    "CONNECTS_TO": ("network_observation",),
    "REACHABLE_FROM": ("network_observation",),
    "HAS_PERMISSION": ("permission_enumeration",),
    "CAN_ACCESS": ("access_validation",),
    "AUTHENTICATES_TO": ("authentication_observation",),
    "RUNS_AS": ("identity_observation",),
}


@dataclass
class ObjectiveSpec:
    objective_type: str
    required_capabilities: tuple[str, ...]
    evidence_type: str
    verification_required: bool
    title_prefix: str


def _clamp(value: Any, default: float = 0.5) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return max(0.0, min(1.0, number))


def _digest(*parts: Any) -> str:
    return hashlib.sha256(repr(parts).encode("utf-8")).hexdigest()[:24]


def objective_id_for(engagement_id: str, canonical_key: str) -> str:
    return "obj:" + _digest(str(engagement_id), str(canonical_key))


def canonical_key_for(opportunity: Mapping[str, Any], spec: ObjectiveSpec) -> str:
    fact = str(
        opportunity.get("missing_fact_key")
        or opportunity.get("condition_id")
        or opportunity.get("description")
        or ""
    )
    return f"path-condition:{spec.objective_type}:{fact}"


def spec_for_opportunity(opportunity: Mapping[str, Any]) -> ObjectiveSpec:
    kind = str(opportunity.get("kind") or "relationship")
    relationship_type = str(opportunity.get("relationship_type") or "").upper()
    if kind == "relationship":
        capabilities = _RELATIONSHIP_CAPABILITIES.get(
            relationship_type, ("relationship_validation",)
        )
        return ObjectiveSpec(
            objective_type="relationship_observation",
            required_capabilities=capabilities,
            evidence_type="relationship_observation",
            verification_required=False,
            title_prefix="Establish relationship",
        )
    if kind == "access_authorization":
        return ObjectiveSpec(
            objective_type="hypothesis_test",
            required_capabilities=("authorization_testing",),
            evidence_type="authorization_observation",
            verification_required=False,
            title_prefix="Establish access authorization",
        )
    if kind == "effective_permission":
        return ObjectiveSpec(
            objective_type="hypothesis_test",
            required_capabilities=("permission_enumeration", "authorization_testing"),
            evidence_type="permission_observation",
            verification_required=False,
            title_prefix="Establish effective permissions",
        )
    if kind == "runtime_identity":
        return ObjectiveSpec(
            objective_type="identity_establishment",
            required_capabilities=("identity_observation",),
            evidence_type="identity_observation",
            verification_required=False,
            title_prefix="Establish runtime identity",
        )
    if kind == "resource_access_validation":
        return ObjectiveSpec(
            objective_type="attack_path_prerequisite",
            required_capabilities=("access_validation", "authorization_testing"),
            evidence_type="access_validation_observation",
            verification_required=True,
            title_prefix="Validate resource access",
        )
    if kind == "effective_permission_validation":
        return ObjectiveSpec(
            objective_type="attack_path_prerequisite",
            required_capabilities=("access_validation", "authorization_testing"),
            evidence_type="access_validation_observation",
            verification_required=True,
            title_prefix="Validate effective permissions",
        )
    fallback_capabilities = tuple(
        CAPABILITY_BY_CONDITION_KIND.get(kind, ("evidence_collection",))
    )
    return ObjectiveSpec(
        objective_type="attack_path_prerequisite",
        required_capabilities=fallback_capabilities or ("evidence_collection",),
        evidence_type="investigation_observation",
        verification_required=False,
        title_prefix="Resolve condition",
    )


def completion_contract_for(spec: ObjectiveSpec) -> dict[str, Any]:
    conditions: list[dict[str, Any]] = [
        {
            "type": "evidence_exists",
            "evidence_type": spec.evidence_type,
            "required": True,
            # Tool output is never trusted by itself: only evidence verified by
            # the verification authority satisfies an objective contract.
            "require_verified": True,
        }
    ]
    if spec.verification_required:
        conditions.append({"type": "verification_record_exists", "required": True})
    return {
        "contract_version": 1,
        "all_conditions_required": True,
        "conditions": conditions,
    }


def evidence_requirements_for(spec: ObjectiveSpec) -> tuple[dict[str, Any], ...]:
    requirement: dict[str, Any] = {
        "evidence_type": spec.evidence_type,
        "required": True,
        "verification_required": True,
    }
    return (requirement,)


class ObjectiveGenerationService:
    """Generate deduplicated objective proposals from candidate attack paths."""

    def __init__(self, repository: InvestigationRepository | None = None) -> None:
        self.repo = repository

    # ── helpers ─────────────────────────────────────────────────────────

    def _existing_rows(
        self,
        engagement_id: str,
        existing_objectives: Iterable[Mapping[str, Any]] | None,
    ) -> list[dict[str, Any]]:
        rows: dict[str, dict[str, Any]] = {}
        if self.repo is not None:
            for row in self.repo.list_objectives(engagement_id):
                rows[row["objective_id"]] = dict(row)
        for row in existing_objectives or ():
            if isinstance(row, Mapping):
                existing = dict(row)
                rows.setdefault(str(existing.get("objective_id") or ""), existing)
        rows.pop("", None)
        return [rows[key] for key in sorted(rows)]

    @staticmethod
    def _matching_rows(
        rows: list[dict[str, Any]], canonical_key: str, spec: ObjectiveSpec, key: str
    ) -> list[dict[str, Any]]:
        matches: list[dict[str, Any]] = []
        for row in rows:
            if str(row.get("canonical_key") or "") == canonical_key:
                matches.append(row)
                continue
            provenance = row.get("provenance") or {}
            if (
                isinstance(provenance, Mapping)
                and str(provenance.get("missing_fact_key") or "") == key
                and str(row.get("objective_type") or "") == spec.objective_type
            ):
                matches.append(row)
        return matches

    @staticmethod
    def _unique_id(
        base_id: str, existing_ids: set[str], taken_ids: set[str], canonical_key: str, attempt: int = 0  # noqa: ARG004
    ) -> str:
        candidate = base_id if attempt == 0 else f"{base_id}:r{attempt + 1}"
        if candidate not in existing_ids and candidate not in taken_ids:
            return candidate
        index = attempt + 1
        while True:
            candidate = f"{base_id}:r{index + 1}"
            if candidate not in existing_ids and candidate not in taken_ids:
                return candidate
            index += 1

    @staticmethod
    def _refs_for_opportunity(
        opportunity: Mapping[str, Any],
        path: Mapping[str, Any],
        canonical_refs: Mapping[str, str] | None,
    ) -> list[str]:
        node_ids: list[str] = []
        for key in ("source_node", "target_node"):
            value = str(opportunity.get(key) or "")
            if value:
                node_ids.append(value)
        for key in ("node_id",):
            value = str(opportunity.get(key) or "")
            if value:
                node_ids.append(value)
        if not node_ids:
            for key in ("source_node", "target_node"):
                value = str(path.get(key) or "")
                if value:
                    node_ids.append(value)
        if not node_ids:
            for node_id in path.get("node_sequence") or []:
                node_ids.append(str(node_id))
        refs: list[str] = []
        mapping = canonical_refs or {}
        for node_id in node_ids:
            refs.append(str(mapping.get(node_id) or node_id))
        return list(dict.fromkeys(ref for ref in refs if ref))

    @staticmethod
    def _would_cycle(
        proposals: Mapping[str, ObjectiveContract], objective_id: str, dependency_id: str
    ) -> bool:
        if objective_id == dependency_id:
            return True
        seen: set[str] = set()
        stack = [dependency_id]
        while stack:
            current = stack.pop()
            if current == objective_id:
                return True
            if current in seen:
                continue
            seen.add(current)
            proposal = proposals.get(current)
            if proposal is not None:
                stack.extend(proposal.dependencies)
        return False

    @staticmethod
    def _add_dependency(contract: ObjectiveContract, dependency_id: str) -> None:
        if (
            dependency_id
            and dependency_id != contract.objective_id
            and dependency_id not in contract.dependencies
        ):
            contract.dependencies = tuple(
                sorted(set(contract.dependencies) | {dependency_id})
            )

    def _priority_for_path(
        self,
        path: Mapping[str, Any],
        path_scores: Mapping[str, Mapping[str, Any]] | None,
    ) -> tuple[float, str]:
        path_id = str(path.get("path_id") or "")
        score_entry = None
        if path_scores and path_id in path_scores:
            score_entry = path_scores[path_id]
        impact = _clamp(path.get("impact"), 0.5)
        confidence = _clamp(path.get("confidence"), 0.5)
        if score_entry is not None:
            score = _clamp(score_entry.get("score"), 0.0)
            value = _clamp(score_entry.get("investigation_value"), 0.0)
            priority = _clamp(0.45 + 0.35 * score + 0.20 * value)
            explanation = (
                f"priority=0.45+0.35*path_score({score:.4f})"
                f"+0.20*investigation_value({value:.4f})={priority:.4f}"
            )
            return priority, explanation
        priority = _clamp(0.45 + 0.35 * impact + 0.20 * confidence)
        explanation = (
            f"priority=0.45+0.35*impact({impact:.4f})"
            f"+0.20*confidence({confidence:.4f})={priority:.4f}"
        )
        return priority, explanation

    # ── generation ──────────────────────────────────────────────────────

    def generate_for_paths(
        self,
        engagement_id: str,
        paths: Iterable[Mapping[str, Any]],
        *,
        canonical_refs: Mapping[str, str] | None = None,
        existing_objectives: Iterable[Mapping[str, Any]] | None = None,
        context: Mapping[str, Any] | None = None,
        path_scores: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if not engagement_id:
            raise ValueError("engagement_id is required")
        ctx = dict(context or {})
        covered_keys = {str(item) for item in (ctx.get("covered_fact_keys") or ())}
        retry_justification = bool(
            ctx.get("retry_justification") or ctx.get("new_evidence_refs")
        )
        existing_rows = self._existing_rows(engagement_id, existing_objectives)
        existing_by_id = {row["objective_id"]: row for row in existing_rows}
        existing_ids = set(existing_by_id)
        proposals_by_key: dict[str, ObjectiveContract] = {}
        proposal_ids: set[str] = set()
        suppressed: list[dict[str, Any]] = []
        links: list[dict[str, Any]] = []
        suppressed_occurrences: set[tuple[str, str, str]] = set()

        ordered_paths = sorted(paths, key=lambda item: str(item.get("path_id") or ""))
        for path in ordered_paths:
            path_id = str(path.get("path_id") or "")
            state = str(path.get("feasibility_state") or "CANDIDATE").upper()
            opportunities = missing_evidence_opportunities(path)
            if not opportunities:
                continue
            if state in _NON_VIABLE_PATH_STATES:
                for opportunity in opportunities:
                    spec = spec_for_opportunity(opportunity)
                    key = str(
                        opportunity.get("missing_fact_key") or opportunity.get("condition_id")
                    )
                    suppressed.append(
                        {
                            "canonical_key": canonical_key_for(opportunity, spec),
                            "missing_fact_key": key,
                            "path_id": path_id,
                            "condition_id": str(opportunity.get("condition_id") or ""),
                            "reason": f"path_{state.lower()}",
                        }
                    )
                continue
            edge_index = {
                str(edge_id): index
                for index, edge_id in enumerate(path.get("edge_sequence") or [])
            }
            opportunities.sort(
                key=lambda item: (
                    edge_index.get(str(item.get("edge_id") or ""), 10**6),
                    str(item.get("condition_id") or ""),
                    str(item.get("missing_fact_key") or ""),
                )
            )
            previous_objective_id: str | None = None
            for opportunity in opportunities:
                spec = spec_for_opportunity(opportunity)
                canonical_key = canonical_key_for(opportunity, spec)
                missing_key = str(
                    opportunity.get("missing_fact_key") or opportunity.get("condition_id") or ""
                )
                condition_id = str(opportunity.get("condition_id") or "")
                base_id = objective_id_for(engagement_id, canonical_key)

                def record_suppressed(
                    reason: str,
                    existing_row: Mapping[str, Any] | None,
                    *,
                    status: str = "",
                ) -> None:
                    occurrence = (path_id, condition_id, reason)
                    if occurrence in suppressed_occurrences:
                        return
                    suppressed_occurrences.add(occurrence)
                    suppressed.append(
                        {
                            "canonical_key": canonical_key,
                            "missing_fact_key": missing_key,
                            "path_id": path_id,
                            "condition_id": condition_id,
                            "reason": reason,
                            "existing_objective_id": (
                                str(existing_row.get("objective_id"))
                                if existing_row is not None
                                else ""
                            ),
                            "existing_status": status
                            or (
                                str(existing_row.get("status"))
                                if existing_row is not None
                                else ""
                            ),
                        }
                    )

                # 1) Evidence coverage: the fact is already established.
                if missing_key in covered_keys:
                    record_suppressed("evidence_coverage", None, status="EVIDENCE_COVERED")
                    previous_objective_id = None
                    continue
                # 2) Existing objective canonical-key suppression.
                matches = self._matching_rows(
                    existing_rows, canonical_key, spec, missing_key
                )
                if matches:
                    open_match = next(
                        (row for row in matches if row.get("status") in _OPEN_STATUSES),
                        None,
                    )
                    completed_match = next(
                        (
                            row
                            for row in matches
                            if row.get("status") == ObjectiveStatus.COMPLETED.value
                        ),
                        None,
                    )
                    failed_match = next(
                        (
                            row
                            for row in matches
                            if row.get("status")
                            in {
                                ObjectiveStatus.FAILED.value,
                                ObjectiveStatus.STALLED.value,
                            }
                        ),
                        None,
                    )
                    if open_match is not None:
                        record_suppressed("existing_open", open_match)
                        existing_id = str(open_match["objective_id"])
                        if (
                            previous_objective_id
                            and previous_objective_id in proposals_by_key
                        ):
                            proposal = proposals_by_key[previous_objective_id]
                            if not self._would_cycle(
                                proposals_by_key, previous_objective_id, existing_id
                            ):
                                self._add_dependency(proposal, existing_id)
                        links.append(
                            {
                                "path_id": path_id,
                                "condition_id": condition_id,
                                "objective_id": existing_id,
                                "missing_fact_key": missing_key,
                                "edge_id": str(opportunity.get("edge_id") or ""),
                                "node_id": str(opportunity.get("node_id") or ""),
                                "reason": str(opportunity.get("investigation_hint") or ""),
                                "capability": str(opportunity.get("capability") or ""),
                            }
                        )
                        previous_objective_id = existing_id
                        continue
                    if completed_match is not None:
                        record_suppressed("existing_completed", completed_match)
                        existing_id = str(completed_match["objective_id"])
                        links.append(
                            {
                                "path_id": path_id,
                                "condition_id": condition_id,
                                "objective_id": existing_id,
                                "missing_fact_key": missing_key,
                                "edge_id": str(opportunity.get("edge_id") or ""),
                                "node_id": str(opportunity.get("node_id") or ""),
                                "reason": str(opportunity.get("investigation_hint") or ""),
                                "capability": str(opportunity.get("capability") or ""),
                            }
                        )
                        previous_objective_id = existing_id
                        continue
                    if failed_match is not None and not retry_justification:
                        record_suppressed(
                            "existing_failed_requires_new_evidence", failed_match
                        )
                        previous_objective_id = None
                        continue
                    if failed_match is not None and retry_justification:
                        # New evidence or a changed environment justifies a retry
                        # revision; the old attempt history is preserved.
                        existing_id = self._unique_id(
                            base_id, existing_ids, proposal_ids, canonical_key
                        )
                    elif matches and not retry_justification:
                        # Only superseded/cancelled rows remain: allow a fresh
                        # revision with a distinct objective identity.
                        existing_id = self._unique_id(
                            base_id, existing_ids, proposal_ids, canonical_key
                        )
                    else:
                        existing_id = self._unique_id(
                            base_id, existing_ids, proposal_ids, canonical_key
                        )
                else:
                    existing_id = self._unique_id(
                        base_id, existing_ids, proposal_ids, canonical_key
                    )

                # 3) Merge with a proposal already generated in this pass.
                if canonical_key in proposals_by_key:
                    existing_proposal = proposals_by_key[canonical_key]
                    for ref in self._refs_for_opportunity(
                        opportunity, path, canonical_refs
                    ):
                        if ref not in existing_proposal.target_refs:
                            existing_proposal.target_refs = tuple(
                                sorted(set(existing_proposal.target_refs) | {ref})
                            )
                    if path_id not in existing_proposal.candidate_path_refs:
                        existing_proposal.candidate_path_refs = tuple(
                            sorted(
                                set(existing_proposal.candidate_path_refs) | {path_id}
                            )
                        )
                    provenance = existing_proposal.provenance
                    path_ids = set(provenance.get("path_ids") or []) | {path_id}
                    provenance["path_ids"] = sorted(path_ids)
                    trace = list(provenance.get("traceability") or [])
                    trace.append(
                        {
                            "path_id": path_id,
                            "condition_id": condition_id,
                            "edge_id": str(opportunity.get("edge_id") or ""),
                            "node_id": str(opportunity.get("node_id") or ""),
                            "reason": str(opportunity.get("investigation_hint") or ""),
                        }
                    )
                    provenance["traceability"] = trace
                    priority, explanation = self._priority_for_path(path, path_scores)
                    if priority > existing_proposal.priority:
                        existing_proposal.priority = priority
                        provenance["priority_explanation"] = explanation
                    existing_proposal.confidence = max(
                        existing_proposal.confidence, _clamp(path.get("confidence"), 0.5)
                    )
                    if (
                        previous_objective_id
                        and previous_objective_id != existing_proposal.objective_id
                        and not self._would_cycle(
                            proposals_by_key,
                            existing_proposal.objective_id,
                            previous_objective_id,
                        )
                    ):
                        self._add_dependency(
                            existing_proposal, previous_objective_id
                        )
                    links.append(
                        {
                            "path_id": path_id,
                            "condition_id": condition_id,
                            "objective_id": existing_proposal.objective_id,
                            "missing_fact_key": missing_key,
                            "edge_id": str(opportunity.get("edge_id") or ""),
                            "node_id": str(opportunity.get("node_id") or ""),
                            "reason": str(opportunity.get("investigation_hint") or ""),
                            "capability": str(opportunity.get("capability") or ""),
                        }
                    )
                    previous_objective_id = existing_proposal.objective_id
                    continue

                # 4) Build a new objective contract.
                target_refs = self._refs_for_opportunity(
                    opportunity, path, canonical_refs
                )
                if not target_refs:
                    target_refs = [f"path:{path_id}"]
                priority, priority_explanation = self._priority_for_path(
                    path, path_scores
                )
                source_label = (
                    str(opportunity.get("source_node") or "")
                    or str(path.get("source_node") or "")
                )
                target_label = (
                    str(opportunity.get("target_node") or "")
                    or str(path.get("target_node") or "")
                )
                title_subject = (
                    f"{source_label} -> {target_label}"
                    if source_label and target_label
                    else (target_label or source_label or missing_key)
                )
                title = f"{spec.title_prefix}: {title_subject}"
                hint = str(opportunity.get("investigation_hint") or "")
                description = (
                    f"{hint or opportunity.get('description', 'Establish the missing fact')} "
                    f"Investigate because candidate path {path_id} to security objective "
                    f"{target_label or 'target'} is unresolved by condition "
                    f"'{opportunity.get('description', condition_id)}' "
                    f"({missing_key})."
                )
                dependencies: list[str] = []
                if previous_objective_id and previous_objective_id != existing_id:
                    dependencies.append(previous_objective_id)
                provenance: dict[str, Any] = {
                    "source": "attack_path_analysis",
                    "path_id": path_id,
                    "path_ids": [path_id],
                    "condition_id": condition_id,
                    "condition_ids": [condition_id] if condition_id else [],
                    "traces": [
                        {
                            "path_id": path_id,
                            "condition_id": condition_id,
                            "edge_id": str(opportunity.get("edge_id") or ""),
                            "node_id": str(opportunity.get("node_id") or ""),
                            "reason": hint,
                        }
                    ],
                    "traceability": [
                        {
                            "path_id": path_id,
                            "condition_id": condition_id,
                            "edge_id": str(opportunity.get("edge_id") or ""),
                            "node_id": str(opportunity.get("node_id") or ""),
                            "reason": hint,
                        }
                    ],
                    "edge_id": str(opportunity.get("edge_id") or ""),
                    "edge_ids": (
                        [str(opportunity.get("edge_id"))]
                        if opportunity.get("edge_id")
                        else []
                    ),
                    "missing_fact_key": missing_key,
                    "relationship_id": str(opportunity.get("related_relationship_id") or opportunity.get("edge_id") or ""),
                    "unresolved_condition_id": condition_id,
                    "investigation_capability": str(
                        opportunity.get("capability") or ""
                    ),
                    "reason": hint or str(opportunity.get("description") or ""),
                    "priority_explanation": priority_explanation,
                    "required_evidence": [spec.evidence_type],
                    "retry_of": (
                        str(failed_match.get("objective_id"))
                        if matches
                        and failed_match is not None
                        and retry_justification
                        else ""
                    ),
                }
                contract = ObjectiveContract(
                    objective_id=existing_id,
                    engagement_id=engagement_id,
                    plan_id="pending-plan",
                    title=title,
                    description=description,
                    objective_type=spec.objective_type,
                    target_refs=tuple(target_refs),
                    hypothesis_refs=(),
                    dependencies=tuple(dependencies),
                    prerequisites={},
                    owner_agent_id="",
                    required_capabilities=spec.required_capabilities,
                    policy_requirements={},
                    completion_contract=completion_contract_for(spec),
                    evidence_requirements=evidence_requirements_for(spec),
                    priority=priority,
                    confidence=_clamp(path.get("confidence"), 0.5),
                    status=ObjectiveStatus.PROPOSED.value,
                    retry_policy={"max_retries": 2, "stall_seconds": 300},
                    provenance=provenance,
                    candidate_path_refs=(path_id,),
                    canonical_key=canonical_key,
                )
                contract.validate_or_raise()
                proposals_by_key[canonical_key] = contract
                proposal_ids.add(existing_id)
                links.append(
                    {
                        "path_id": path_id,
                        "condition_id": condition_id,
                        "objective_id": existing_id,
                        "missing_fact_key": missing_key,
                        "edge_id": str(opportunity.get("edge_id") or ""),
                        "node_id": str(opportunity.get("node_id") or ""),
                        "reason": hint,
                        "capability": str(opportunity.get("capability") or ""),
                    }
                )
                previous_objective_id = existing_id

        proposals = sorted(
            proposals_by_key.values(), key=lambda contract: contract.objective_id
        )
        return {
            "engagement_id": engagement_id,
            "proposals": proposals,
            "proposal_dicts": [contract.to_dict() for contract in proposals],
            "suppressed": sorted(
                suppressed,
                key=lambda item: (
                    item.get("path_id", ""),
                    item.get("canonical_key", ""),
                    item.get("reason", ""),
                ),
            ),
            "links": links,
            "generated_ids": [contract.objective_id for contract in proposals],
            "suppressed_ids": sorted(
                {
                    item["existing_objective_id"]
                    for item in suppressed
                    if item.get("existing_objective_id")
                }
            ),
        }

    def link_traceability(
        self,
        engagement_id: str,
        links: Iterable[Mapping[str, Any]],
        *,
        now: Any = None,
    ) -> int:
        """Persist bidirectional path<->objective links for generated objectives."""
        if self.repo is None:
            return 0
        count = 0
        for link in links:
            path_id = str(link.get("path_id") or "")
            objective_id = str(link.get("objective_id") or "")
            if not path_id or not objective_id:
                continue
            self.repo.link_path_objective(
                engagement_id,
                path_id,
                objective_id,
                condition_id=str(link.get("condition_id") or ""),
                node_id=str(link.get("node_id") or ""),
                edge_id=str(link.get("edge_id") or ""),
                reason=str(link.get("reason") or ""),
                now=now,
            )
            count += 1
        return count

    def supersede_for_invalidation(
        self,
        engagement_id: str,
        *,
        plan_service: InvestigationPlanService,
        contradicted_path_ids: Iterable[str] = (),
        invalidated_fact_keys: Iterable[str] = (),
        trigger_event: str = "relationship_contradicted",
        reason: str = "evidence invalidated the objective premise",
        evidence_refs: Iterable[str] = (),
    ) -> dict[str, Any]:
        """Supersede active objectives whose path assumption was invalidated.

        Completed objectives are never superseded: verified work is preserved.
        """
        contradicted = {str(item) for item in contradicted_path_ids if str(item)}
        invalidated = {str(item) for item in invalidated_fact_keys if str(item)}
        if self.repo is None:
            raise ValueError("invalidation requires a repository")
        obsolete: list[str] = []
        for row in self.repo.list_objectives(engagement_id):
            status = row.get("status")
            if status in {
                ObjectiveStatus.COMPLETED.value,
                ObjectiveStatus.CANCELLED.value,
                ObjectiveStatus.SUPERSEDED.value,
            }:
                continue
            provenance = row.get("provenance") or {}
            path_ids = set(row.get("candidate_path_refs") or [])
            path_ids.update(str(item) for item in (provenance.get("path_ids") or []))
            if contradicted and path_ids & contradicted:
                obsolete.append(str(row["objective_id"]))
                continue
            if invalidated and str(provenance.get("missing_fact_key") or "") in invalidated:
                obsolete.append(str(row["objective_id"]))
        if not obsolete:
            return {
                "superseded": [],
                "plan": None,
                "reason": "no active objective matched the invalidated assumption",
            }
        # Never supersede an objective that directly produced verified/contradicted
        # evidence unless the invalidation says its path assumption is wrong; the
        # contradiction of the path premise is exactly what is passed in here.
        plan_result = plan_service.replan(
            engagement_id,
            trigger_event=trigger_event,
            reason=reason,
            new_objectives=(),
            supersede_objective_ids=sorted(obsolete),
            evidence_refs=list(evidence_refs),
        )
        return {
            "superseded": sorted(obsolete),
            "plan": plan_result,
            "reason": reason,
        }


__all__ = [
    "ObjectiveGenerationService",
    "ObjectiveSpec",
    "canonical_key_for",
    "completion_contract_for",
    "evidence_requirements_for",
    "objective_id_for",
    "spec_for_opportunity",
]
