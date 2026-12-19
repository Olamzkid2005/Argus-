"""Operational activation of SPEC objectives and the dual-graph intelligence.

SPEC activation uses the existing security-coverage taxonomy, reviewed
capability mappings and evidence-based coverage engine. Objectives become real
``WorkflowPlan`` phases with associated tools; objective completion is decided
by evidence and verification contracts, never by the fact that a tool ran.

Dual-graph activation preserves the distinction between:

* the **asset graph** (canonical assets and infrastructure relationships stored
  through the existing dispatcher-owned graph), and
* the **investigation graph** (findings, hypotheses, evidence links and
  decision relationships stored as engagement-scoped exploration nodes/edges).

Graph writes go through an injected dispatcher-owned graph object; this module
does not import or bypass the graph write boundary. Graph information is data
for planning: it never grants authorization and never turns a hypothesis into
a verified finding.
"""

from __future__ import annotations

import copy
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from orchestrator_pkg.planning.adaptive_planner import (
    TestingPhase,
    ToolTask,
    WorkflowPlan,
)
from security_coverage.capabilities import Availability, evaluate_availability
from security_coverage.engine import CoverageRecord, CoverageResult
from security_coverage.evidence import (
    CoverageAnnotation,
    CoverageEvidence,
    FindingRecord,
    ToolExecution,
    VerificationRecord,
)
from security_coverage.service import CoverageService

logger = logging.getLogger(__name__)

_VERIFIED_VERIFICATION_STATES = frozenset({"verified", "confirmed", "reproduced"})


def _is_verified_state(value: Any) -> bool:
    return str(value or "").strip().lower() in _VERIFIED_VERIFICATION_STATES


def _string_list(value: Any) -> list[str]:
    """Normalise a scalar or iterable of non-empty values to strings."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    if not isinstance(value, (list, tuple, set)):
        return [str(value)]
    return [str(item) for item in value if item not in (None, "")]


# ── SPEC activation ─────────────────────────────────────────────────────


class SpecActivation:
    """Build executable plans and evidence-based coverage from SPEC data."""

    def __init__(self, coverage: CoverageService) -> None:
        self.coverage = coverage

    @classmethod
    def load(cls, **kwargs: Any) -> SpecActivation:
        return cls(CoverageService.load(**kwargs))

    @property
    def taxonomy(self):
        return self.coverage.taxonomy

    def _availability(self, objective) -> Availability:
        return evaluate_availability(
            objective,
            registry=self.coverage.registry,
            mappings=self.coverage.mappings,
        )

    @staticmethod
    def _graph_hint_order(graph_context: dict | None) -> list[str]:
        if not isinstance(graph_context, dict):
            return []
        ordered: list[str] = []
        for key in ("suggested_objective_ids",):
            ordered.extend(_string_list(graph_context.get(key)))
        hypotheses = graph_context.get("hypotheses")
        if not isinstance(hypotheses, (list, tuple)):
            hypotheses = []
        for hypothesis in hypotheses:
            if not isinstance(hypothesis, dict):
                continue
            if _is_verified_state(hypothesis.get("verification_state")):
                continue
            ordered.extend(
                _string_list(hypothesis.get("suggested_objective_ids"))
            )
        return list(dict.fromkeys(ordered))

    def objective_records(
        self,
        evidence: CoverageEvidence,
        *,
        objective_ids: list[str] | None = None,
        graph_context: dict | None = None,
    ) -> list[dict[str, Any]]:
        """Evaluate objectives and return planner-ready coverage records."""
        result = self.coverage.evaluate(evidence)
        if isinstance(objective_ids, str):
            wanted = {
                part.strip()
                for part in objective_ids.split(",")
                if part.strip()
            }
        else:
            wanted = set(objective_ids or [])
        hint_order = {
            oid: index
            for index, oid in enumerate(self._graph_hint_order(graph_context))
        }
        records: list[dict[str, Any]] = []
        for record in result.records:
            objective = self.taxonomy.objective(record.objective_id)
            if objective is None or objective.deprecated:
                continue
            if wanted and record.objective_id not in wanted:
                continue
            availability = self._availability(objective)
            mapped_tools = set(record.mapped_tools)
            usable_tools = [
                tool for tool in availability.usable_tools if tool in mapped_tools
            ]
            unavailable_tools = [
                tool for tool in availability.unavailable_tools if tool in mapped_tools
            ]
            records.append(
                {
                    "objective_id": record.objective_id,
                    "name": record.name,
                    "domain": record.domain_id,
                    "category": record.category_id,
                    "applies_to": list(record.applies_to),
                    "applicable": record.applicable,
                    "in_scope": record.in_scope,
                    "availability": record.availability_state,
                    "required_capabilities": list(objective.required_capabilities),
                    "required_evidence": list(objective.required_evidence),
                    "mapped_tools": list(record.mapped_tools),
                    "usable_tools": usable_tools,
                    "unavailable_tools": unavailable_tools,
                    "execution_state": record.execution_state,
                    # Completion requires evidence backing, not merely a tool run.
                    "completed": bool(record.completed and record.evidence_backed),
                    "executed": bool(record.completed),
                    "verified": bool(record.verified),
                    "evidence_backed": bool(record.evidence_backed),
                    "evidence_refs": list(record.evidence_refs),
                    "artifact_refs": list(record.artifact_refs),
                    "finding_ids": list(record.finding_ids),
                    "reasons": list(record.reasons),
                    "verifications_reproduced": record.verifications_reproduced,
                    "verifications_negative": record.verifications_negative,
                }
            )
        records.sort(
            key=lambda item: (
                0 if item["completed"] else 1,
                hint_order.get(item["objective_id"], 10_000),
                item["objective_id"],
            )
        )
        return records

    def select_objectives(
        self,
        evidence: CoverageEvidence,
        *,
        objective_ids: list[str] | None = None,
        graph_context: dict | None = None,
        max_objectives: int = 10,
    ) -> list[dict[str, Any]]:
        """Select applicable, supported, not-yet-covered objectives."""
        limit = max(0, int(max_objectives))
        if limit == 0:
            return []
        selected = []
        for record in self.objective_records(
            evidence, objective_ids=objective_ids, graph_context=graph_context
        ):
            if not record["applicable"] or not record["in_scope"]:
                continue
            if record["availability"] not in {"supported", "partial"}:
                continue
            # An objective with no usable tool cannot become executable work.
            if not record["usable_tools"]:
                continue
            if record["completed"]:
                continue
            selected.append(record)
            if len(selected) >= limit:
                break
        return selected

    def build_plan(
        self,
        evidence: CoverageEvidence,
        *,
        target: str = "",
        objective_ids: list[str] | None = None,
        max_objectives: int = 10,
        graph_context: dict | None = None,
    ) -> WorkflowPlan:
        """Turn selected SPEC objectives into executable adaptive phases."""
        selected = self.select_objectives(
            evidence,
            objective_ids=objective_ids,
            graph_context=graph_context,
            max_objectives=max_objectives,
        )
        phases: list[TestingPhase] = []
        for index, record in enumerate(selected):
            objective = self.taxonomy.objective(record["objective_id"])
            if objective is None:
                continue
            tool_names = list(record["usable_tools"])
            if not tool_names:
                # Mappings may name tools directly even when availability uses
                # the registry; never fall back to a tool known unavailable.
                unavailable = set(record["unavailable_tools"])
                tool_names = [
                    tool
                    for tool in record["mapped_tools"]
                    if tool not in unavailable
                ]
            if not tool_names:
                continue
            tools = [
                ToolTask(
                    tool_name=tool_name,
                    description=(
                        f"{record['objective_id']}: {tool_name} "
                        f"(relationship to {record['category']})"
                    ),
                    priority=100 + tool_index,
                    timeout=180,
                    args_template=["{target}"],
                    objective_id=record["objective_id"],
                )
                for tool_index, tool_name in enumerate(tool_names)
            ]
            phases.append(
                TestingPhase(
                    name=record["objective_id"],
                    description=objective.description or objective.name,
                    activation_reason=(
                        f"outstanding SPEC objective {record['objective_id']} "
                        f"(availability={record['availability']})"
                    ),
                    order=10 + index,
                    tools=tools,
                    objective_id=record["objective_id"],
                )
            )
        return WorkflowPlan(
            phases=phases,
            summary=(
                f"SPEC objectives: {', '.join(p.name for p in phases)}"
                if phases
                else "no outstanding SPEC objectives"
            ),
            target_url=target or evidence.target,
            total_phases=len(phases),
            activated_phases=len(phases),
        )

    def coverage_report(
        self,
        evidence: CoverageEvidence,
        *,
        objective_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        records = self.objective_records(evidence, objective_ids=objective_ids)
        applicable = [r for r in records if r["applicable"] and r["in_scope"]]
        completed = [r for r in applicable if r["completed"]]
        verified = [r for r in applicable if r["verified"]]
        return {
            "taxonomy_version": self.taxonomy.version,
            "taxonomy_ids": [r["objective_id"] for r in records],
            "objectives": records,
            "applicable_count": len(applicable),
            "completed_count": len(completed),
            "verified_count": len(verified),
            "covered_objective_ids": [r["objective_id"] for r in completed],
            "verified_objective_ids": [r["objective_id"] for r in verified],
            "uncovered_objective_ids": [
                r["objective_id"]
                for r in applicable
                if not r["completed"]
            ],
            "coverage_pct": round(len(completed) / len(applicable), 3)
            if applicable
            else 0.0,
        }


@dataclass
class SpecEvidenceTracker:
    """Accumulate persisted-evidence records and evaluate objective status."""

    coverage: CoverageService
    engagement_id: str
    executions: list[ToolExecution] = field(default_factory=list)
    findings: list[FindingRecord] = field(default_factory=list)
    verifications: list[VerificationRecord] = field(default_factory=list)
    annotations: list[CoverageAnnotation] = field(default_factory=list)
    evidence_by_finding: dict[str, list[str]] = field(default_factory=dict)
    objective_evidence_links: dict[str, list[dict]] = field(default_factory=dict)

    def record_execution(
        self, tool_name: str, *, success: bool = True, duration_ms: int = 0
    ) -> ToolExecution:
        execution = ToolExecution(
            tool_name=tool_name,
            success=bool(success),
            duration_ms=duration_ms,
            created_at=datetime.now(UTC),
        )
        self.executions.append(execution)
        return execution

    def record_finding(
        self,
        finding_id: str,
        finding_type: str,
        *,
        source_tool: str = "",
        endpoint: str = "",
        evidence_present: bool = True,
        evidence_refs: list[str] | tuple[str, ...] = (),
    ) -> FindingRecord:
        refs = _string_list(evidence_refs)
        if refs:
            self.evidence_by_finding.setdefault(finding_id, []).extend(
                r for r in refs if r not in self.evidence_by_finding.get(finding_id, [])
            )
        existing_index = next(
            (i for i, item in enumerate(self.findings) if item.id == finding_id),
            None,
        )
        existing = (
            self.findings[existing_index] if existing_index is not None else None
        )
        new_present = bool(evidence_present and (not evidence_refs or refs))
        resolved_type = finding_type or (existing.finding_type if existing else "")
        resolved_source_tool = source_tool or (
            existing.source_tool if existing else ""
        )
        resolved_endpoint = endpoint or (existing.endpoint if existing else "")
        finding = FindingRecord(
            id=finding_id,
            finding_type=resolved_type,
            source_tool=resolved_source_tool,
            endpoint=resolved_endpoint,
            evidence_present=bool(new_present or (existing and existing.evidence_present)),
            created_at=(
                existing.created_at
                if existing is not None and existing.created_at is not None
                else datetime.now(UTC)
            ),
        )
        if existing_index is not None:
            self.findings[existing_index] = finding
        else:
            self.findings.append(finding)
        return finding

    def record_verification(
        self,
        finding_id: str,
        contract_id: str,
        proof_status: str,
        *,
        contract_version: str = "1",
        evidence_refs: list[str] | tuple[str, ...] = (),
        artifact_paths: list[str] | tuple[str, ...] = (),
    ) -> VerificationRecord:
        verification = VerificationRecord(
            finding_id=finding_id,
            contract_id=contract_id,
            contract_version=contract_version,
            proof_status=proof_status,
            evidence_refs=tuple(_string_list(evidence_refs)),
            artifact_paths=tuple(_string_list(artifact_paths)),
            created_at=datetime.now(UTC),
        )
        self.verifications.append(verification)
        return verification

    def add_annotation(
        self,
        objective_id: str,
        state: str,
        reason: str,
        *,
        evidence_refs: list[str] | tuple[str, ...] = (),
    ) -> CoverageAnnotation:
        annotation = CoverageAnnotation(
            objective_id=objective_id,
            state=state,
            reason=reason,
            taxonomy_version=self.coverage.taxonomy.version,
            evidence_refs=tuple(_string_list(evidence_refs)),
            recorded_by="spec_activation",
            recorded_at=datetime.now(UTC),
        )
        self.annotations.append(annotation)
        return annotation

    def link_evidence(
        self, objective_id: str, finding_id: str, evidence_refs: list[str] | tuple[str, ...]
    ) -> dict:
        refs = _string_list(evidence_refs)
        links = self.objective_evidence_links.setdefault(objective_id, [])
        for existing in links:
            if existing.get("finding_id") == finding_id:
                for ref in refs:
                    if ref not in existing.setdefault("evidence_refs", []):
                        existing["evidence_refs"].append(ref)
                return existing
        link = {
            "objective_id": objective_id,
            "finding_id": finding_id,
            "evidence_refs": refs,
        }
        links.append(link)
        return link

    def evidence(
        self,
        *,
        target: str = "",
        target_kinds: tuple[str, ...] = ("web",),
        run_id: str = "",
    ) -> CoverageEvidence:
        return CoverageEvidence(
            engagement_id=self.engagement_id,
            target=target,
            target_kinds=target_kinds,
            run_id=run_id,
            tool_executions=tuple(self.executions),
            findings=tuple(self.findings),
            verifications=tuple(self.verifications),
            annotations=tuple(self.annotations),
        )

    def evaluate(self, **kwargs: Any) -> CoverageResult:
        return self.coverage.evaluate(self.evidence(**kwargs))

    def evidence_refs_for_objective(
        self,
        objective_id: str,
        *,
        result: CoverageResult | None = None,
        **kwargs: Any,
    ) -> list[str]:
        evaluated = result if result is not None else self.evaluate(**kwargs)
        record = evaluated.by_id(objective_id)
        refs: list[str] = []
        if record is not None:
            for finding_id in record.finding_ids:
                for ref in self.evidence_by_finding.get(finding_id, []):
                    if ref not in refs:
                        refs.append(ref)
        for link in self.objective_evidence_links.get(objective_id, []):
            for ref in link.get("evidence_refs", []):
                if ref not in refs:
                    refs.append(ref)
        return refs

    def objective_status(self, objective_id: str, **kwargs: Any) -> dict[str, Any]:
        result = self.evaluate(**kwargs)
        record: CoverageRecord | None = result.by_id(objective_id)
        if record is None:
            return {
                "objective_id": objective_id,
                "status": "unknown",
                "execution_state": "unknown",
                "completed": False,
                "executed": False,
                "verified": False,
                "evidence_backed": False,
                "reasons": [],
                "finding_ids": [],
                "evidence_refs": self.evidence_refs_for_objective(
                    objective_id, result=result
                ),
            }
        evidence_complete = bool(record.completed and record.evidence_backed)
        status = (
            "verified"
            if record.verified
            else "completed"
            if evidence_complete
            else "executed_pending_evidence"
            if record.completed
            else record.execution_state
        )
        return {
            "objective_id": objective_id,
            "status": status,
            "execution_state": record.execution_state,
            "completed": evidence_complete,
            "executed": bool(record.completed),
            "verified": bool(record.verified),
            "evidence_backed": bool(record.evidence_backed),
            "reasons": list(record.reasons),
            "finding_ids": list(record.finding_ids),
            "evidence_refs": self.evidence_refs_for_objective(
                objective_id, result=result
            ),
        }


# ── Dual-graph activation ───────────────────────────────────────────────


class DualGraphActivator:
    """Connect asset and investigation graphs to engagement orchestration.

    ``graph`` is a dispatcher-owned graph object (normally ``DispatcherGraph``)
    injected by the caller. Read helpers use the attached repository when
    available; all writes go through the dispatcher-owned methods.
    """

    def __init__(self, graph: Any, engagement_id: str, *, scope_id: str | None = None) -> None:
        if not engagement_id:
            raise ValueError("engagement_id is required")
        self.graph = graph
        self.engagement_id = str(engagement_id)
        self.scope_id = str(scope_id or engagement_id)

    def _repo(self):
        return getattr(self.graph, "repository", None)

    def _existing_asset(self, canonical_key: str, asset_type: str) -> dict | None:
        repo = self._repo()
        if repo is None or not hasattr(repo, "find_asset_by_identity"):
            return None
        try:
            return repo.find_asset_by_identity(
                str(canonical_key or "").strip(),
                asset_type,
                scope_id=self.scope_id,
            )
        except Exception:
            return None

    @staticmethod
    def _relationship_key(relationship: dict) -> tuple[str, str, str, str, str]:
        return (
            str(relationship.get("from") or ""),
            str(relationship.get("from_type") or ""),
            str(relationship.get("to") or ""),
            str(relationship.get("to_type") or ""),
            str(relationship.get("type") or ""),
        )

    @classmethod
    def _merge_relationship(
        cls, relationships: list[dict], relationship: dict
    ) -> list[dict]:
        key = cls._relationship_key(relationship)
        merged_refs = _string_list(relationship.get("evidence_refs"))
        for index, existing in enumerate(relationships):
            if not isinstance(existing, dict):
                continue
            if cls._relationship_key(existing) != key:
                continue
            refs = _string_list(existing.get("evidence_refs"))
            for ref in merged_refs:
                if ref not in refs:
                    refs.append(ref)
            updated = copy.deepcopy(existing)
            updated["evidence_refs"] = refs
            relationships[index] = updated
            return relationships
        relationships.append(copy.deepcopy(relationship))
        return relationships

    def _upsert_asset(
        self,
        canonical_key: str,
        asset_type: str,
        *,
        display_value: str | None = None,
        evidence_refs: list[str] | tuple[str, ...] = (),
        relationship: dict | None = None,
        metadata: dict | None = None,
    ) -> dict:
        canonical_key = str(canonical_key or "").strip()
        if not canonical_key or not asset_type:
            raise ValueError("canonical_key and asset_type are required")
        existing = self._existing_asset(canonical_key, asset_type)
        existing_metadata = (existing or {}).get("metadata") or {}
        merged_meta = (
            copy.deepcopy(dict(existing_metadata))
            if isinstance(existing_metadata, dict)
            else {}
        )
        if metadata:
            merged_meta.update(copy.deepcopy(metadata))
        merged_meta["engagement_id"] = self.engagement_id
        refs = list(merged_meta.get("evidence_refs") or [])
        for ref in evidence_refs:
            if ref and str(ref) not in refs:
                refs.append(str(ref))
        if refs:
            merged_meta["evidence_refs"] = refs
        if relationship:
            relationships = [
                copy.deepcopy(item)
                for item in merged_meta.get("relationships") or []
                if isinstance(item, dict)
            ]
            merged_meta["relationships"] = self._merge_relationship(
                relationships, relationship
            )
        resolved_display = (
            display_value
            or (existing or {}).get("display_value")
            or canonical_key
        )
        return self.graph.ensure_asset(
            canonical_key,
            asset_type,
            display_value=resolved_display,
            scope_id=self.scope_id,
            metadata=merged_meta,
        )

    def record_recon_asset(
        self,
        asset_type: str,
        observed_value: str,
        *,
        source: str = "recon",
        evidence_ref: str = "",
    ) -> dict:
        """Record a recon discovery on the asset graph (not investigation)."""
        value = str(observed_value or "").strip()
        metadata = {"source": source}
        return self._upsert_asset(
            value,
            asset_type,
            display_value=value,
            evidence_refs=[evidence_ref] if evidence_ref else [],
            metadata=metadata,
        )

    def record_asset_relationship(
        self,
        parent_key: str,
        parent_type: str,
        child_key: str,
        child_type: str,
        *,
        relationship: str = "contains",
        evidence_ref: str = "",
    ) -> dict:
        """Record an infrastructure relationship in the asset graph."""
        parent_key = str(parent_key or "").strip()
        child_key = str(child_key or "").strip()
        parent = self._upsert_asset(
            parent_key,
            parent_type,
            evidence_refs=[evidence_ref] if evidence_ref else [],
        )
        relation = {
            "from": parent_key,
            "from_type": parent_type,
            "to": child_key,
            "to_type": child_type,
            "type": relationship,
            "evidence_refs": [evidence_ref] if evidence_ref else [],
        }
        child = self._upsert_asset(
            child_key,
            child_type,
            evidence_refs=[evidence_ref] if evidence_ref else [],
            relationship=relation,
        )
        return {
            "relation": relation,
            "parent": parent,
            "child": child,
        }

    def _find_nodes(self, kind: str | None = None) -> list[dict]:
        try:
            return list(
                self.graph.find_nodes_by_engagement(
                    self.engagement_id, kind=kind, limit=1000
                )
            )
        except Exception:
            return []

    @staticmethod
    def _node_identity(kind: str, payload: dict) -> tuple[str, str] | None:
        payload_type = str(payload.get("type") or "")
        if payload_type == "finding" or kind == "finding":
            finding_id = str(payload.get("finding_id") or "").strip()
            if finding_id:
                return ("finding_id", finding_id)
        if payload_type == "hypothesis":
            hypothesis_id = str(payload.get("hypothesis_id") or "").strip()
            if hypothesis_id:
                return ("hypothesis_id", hypothesis_id)
        if payload_type == "evidence_link":
            evidence_ref = str(payload.get("evidence_ref") or "").strip()
            if evidence_ref:
                return ("evidence_ref", evidence_ref)
        return None

    def _get_or_create_node(self, kind: str, payload: dict) -> dict:
        identity = self._node_identity(kind, payload)
        for node in self._find_nodes(kind=kind):
            existing_payload = dict(node.get("payload") or {})
            if existing_payload == payload:
                return node
            if identity is not None and self._node_identity(
                str(node.get("kind") or kind), existing_payload
            ) == identity:
                # One logical investigation entity (finding/hypothesis/evidence
                # fact) maps to one node even when an update carries more
                # evidence refs or a new verification state.
                merged_payload = copy.deepcopy(payload)
                for list_key in ("evidence_refs", "suggested_objective_ids"):
                    old_items = _string_list(existing_payload.get(list_key))
                    new_items = merged_payload.get(list_key)
                    if old_items and isinstance(new_items, list):
                        merged_payload[list_key] = list(
                            dict.fromkeys([*old_items, *new_items])
                        )
                for text_key in ("title", "description", "source_tool"):
                    if not merged_payload.get(text_key) and existing_payload.get(
                        text_key
                    ):
                        merged_payload[text_key] = existing_payload[text_key]
                old_state = str(
                    existing_payload.get("verification_state") or ""
                ).strip().lower()
                new_state = str(
                    merged_payload.get("verification_state") or ""
                ).strip().lower()
                if old_state and old_state != "unverified" and new_state in {
                    "",
                    "unverified",
                }:
                    merged_payload["verification_state"] = existing_payload[
                        "verification_state"
                    ]
                if merged_payload != existing_payload:
                    merger = getattr(self.graph, "merge_node_payload", None)
                    if callable(merger):
                        try:
                            updated = merger(
                                self.engagement_id, node["id"], merged_payload
                            )
                            if isinstance(updated, dict):
                                return updated
                        except Exception as exc:  # noqa: BLE001 - keep node
                            logger.debug(
                                "Investigation node payload update skipped: %s", exc
                            )
                return node
        return self.graph.create_node(
            self.engagement_id,
            kind,
            payload=payload,
            state="open",
            origin="spec_graph_activation",
        )

    def record_finding(
        self,
        finding_id: str,
        title: str,
        *,
        evidence_refs: list[str] | tuple[str, ...] = (),
        source_tool: str = "",
        verification_status: str = "unverified",
        asset_key: str | None = None,
    ) -> dict:
        """Attach a finding and evidence links to the investigation graph.

        The graph never marks a finding verified on its own: the verification
        state is copied as recorded by the verification authority and defaults
        to ``unverified``.
        """
        refs = _string_list(evidence_refs)
        payload = {
            "type": "finding",
            "finding_id": str(finding_id),
            "title": str(title),
            "source_tool": str(source_tool),
            "verification_state": str(verification_status or "unverified"),
            "evidence_refs": refs,
        }
        node = self._get_or_create_node("finding", payload)
        for ref in refs:
            self.link_evidence_to_entity(
                node["id"], ref, relationship="evidenced_by"
            )
        asset_key = str(asset_key or "").strip()
        if asset_key:
            asset = None
            for asset_type in (
                "endpoint",
                "subdomain",
                "root_domain",
                "domain",
                "ip",
                "service",
                "app",
                "asset",
            ):
                asset = self._existing_asset(asset_key, asset_type)
                if asset is not None:
                    break
            if asset is not None:
                self.graph.attach_anchor(node["id"], asset["id"], role="observed_on")
        return node

    def record_hypothesis(
        self,
        hypothesis_id: str,
        description: str,
        *,
        suggested_objective_ids: list[str] | tuple[str, ...] = (),
        evidence_refs: list[str] | tuple[str, ...] = (),
    ) -> dict:
        """Record an unverified investigation hypothesis (never a finding)."""
        refs = _string_list(evidence_refs)
        payload = {
            "type": "hypothesis",
            "hypothesis_id": str(hypothesis_id),
            "description": str(description),
            "verification_state": "unverified",
            "suggested_objective_ids": _string_list(suggested_objective_ids),
            "evidence_refs": refs,
        }
        node = self._get_or_create_node("hint", payload)
        for ref in refs:
            self.link_evidence_to_entity(
                node["id"], ref, relationship="supports"
            )
        return node

    def link_evidence_to_entity(
        self, entity_node_id: str, evidence_ref: str, *, relationship: str = "supports"
    ) -> dict:
        """Attach an evidence fact node to an entity/hypothesis node."""
        evidence_payload = {
            "type": "evidence_link",
            "evidence_ref": str(evidence_ref or "").strip(),
            "engagement_id": self.engagement_id,
        }
        evidence_node = self._get_or_create_node("fact", evidence_payload)
        repo = self._repo()
        finder = getattr(repo, "find_edges_for_engagement", None)
        if callable(finder):
            try:
                existing = finder(
                    self.engagement_id,
                    source_node_id=evidence_node["id"],
                    target_node_id=entity_node_id,
                    edge_type=relationship,
                )
                if existing:
                    return existing[0]
            except Exception:
                pass
        return self.graph.attach_edge(
            self.engagement_id,
            evidence_node["id"],
            entity_node_id,
            edge_type=relationship,
        )

    def record_hypothesis_evidence(
        self,
        hypothesis_id: str,
        evidence_ref: str,
        *,
        supports: bool,
    ) -> dict:
        needle = str(hypothesis_id or "").strip()
        if not needle:
            raise ValueError("hypothesis_id is required")
        hypothesis = None
        for node in self._find_nodes(kind="hint"):
            payload = node.get("payload") or {}
            if str(payload.get("hypothesis_id") or "").strip() == needle:
                hypothesis = node
                break
        if hypothesis is None:
            raise ValueError(f"unknown hypothesis: {hypothesis_id}")
        return self.link_evidence_to_entity(
            hypothesis["id"],
            evidence_ref,
            relationship="supports" if supports else "refutes",
        )

    def link_investigation_entities(
        self,
        source_node_id: str,
        target_node_id: str,
        *,
        edge_type: str = "related",
    ) -> dict:
        return self.graph.attach_edge(
            self.engagement_id,
            source_node_id,
            target_node_id,
            edge_type=edge_type,
        )

    def _edges(self) -> list[dict]:
        repo = self._repo()
        if repo is None or not hasattr(repo, "find_edges_for_engagement"):
            return []
        try:
            return list(repo.find_edges_for_engagement(self.engagement_id, limit=2000))
        except Exception:
            return []

    def find_contradictions(self) -> list[dict]:
        """Hypotheses supported by and refuted by recorded evidence."""
        nodes = self._find_nodes()
        by_id = {node["id"]: node for node in nodes}
        supported: set[str] = set()
        refuted: set[str] = set()
        for edge in self._edges():
            if edge.get("edge_type") == "supports":
                supported.add(str(edge.get("target_node_id")))
            elif edge.get("edge_type") == "refutes":
                refuted.add(str(edge.get("target_node_id")))
        contradictions = []
        for node_id in sorted(supported & refuted):
            node = by_id.get(node_id) or {}
            payload = node.get("payload") or {}
            contradictions.append(
                {
                    "node_id": node_id,
                    "hypothesis_id": payload.get("hypothesis_id", ""),
                    "description": payload.get("description", ""),
                    "status": "contradictory",
                }
            )
        return contradictions

    def find_outdated_relationships(self) -> list[dict]:
        """Asset relationships whose recorded evidence is absent."""
        outdated = []
        repo = self._repo()
        if repo is None or not hasattr(repo, "find_assets_for_scope"):
            return outdated
        try:
            assets = list(repo.find_assets_for_scope(self.scope_id, limit=1000))
        except Exception:
            return outdated
        for asset in assets:
            metadata = asset.get("metadata") or {}
            if not isinstance(metadata, dict):
                continue
            for relation in metadata.get("relationships") or []:
                if not isinstance(relation, dict):
                    continue
                refs = relation.get("evidence_refs") or []
                if isinstance(refs, str):
                    refs = [refs]
                has_evidence = any(
                    str(ref).strip() for ref in refs if ref is not None
                )
                if not has_evidence:
                    outdated.append(
                        {
                            "asset_id": asset.get("id"),
                            "relationship": copy.deepcopy(relation),
                            "reason": "relationship has no supporting evidence reference",
                        }
                    )
        return outdated

    def query_for_planner(self) -> dict[str, Any]:
        """Read both graphs as planning data (never execution authority)."""
        assets: list[dict] = []
        repo = self._repo()
        if repo is not None and hasattr(repo, "find_assets_for_scope"):
            try:
                assets = [
                    {
                        "id": asset.get("id"),
                        "canonical_key": asset.get("canonical_key"),
                        "asset_type": asset.get("asset_type"),
                        "display_value": asset.get("display_value"),
                        "metadata": copy.deepcopy(asset.get("metadata") or {}),
                    }
                    for asset in repo.find_assets_for_scope(
                        self.scope_id, limit=1000
                    )
                ]
            except Exception:
                assets = []
        nodes = self._find_nodes()
        investigation_nodes = []
        hypotheses = []
        findings: list[dict] = []
        finding_positions: dict[str, int] = {}
        for node in nodes:
            payload = copy.deepcopy(node.get("payload") or {})
            item = {
                "id": node.get("id"),
                "kind": node.get("kind"),
                "state": node.get("state"),
                "payload": payload,
            }
            investigation_nodes.append(item)
            # Planner coverage-gap hints also use kind="hint"; only nodes that
            # actually carry hypothesis identity are investigation hypotheses.
            is_hypothesis = payload.get("type") == "hypothesis" or bool(
                str(payload.get("hypothesis_id") or "").strip()
            )
            if is_hypothesis:
                hypotheses.append(
                    {
                        "id": node.get("id"),
                        "hypothesis_id": payload.get("hypothesis_id", ""),
                        "description": payload.get("description", ""),
                        "verification_state": payload.get(
                            "verification_state", "unverified"
                        ),
                        "suggested_objective_ids": _string_list(
                            payload.get("suggested_objective_ids")
                        ),
                    }
                )
            elif payload.get("type") == "finding" or node.get("kind") == "finding":
                finding_key = str(payload.get("finding_id") or item.get("id") or "")
                position = finding_positions.get(finding_key)
                if position is None:
                    finding_positions[finding_key] = len(findings)
                    findings.append(item)
                else:
                    existing_payload = findings[position].get("payload") or {}
                    existing_verified = _is_verified_state(
                        existing_payload.get("verification_state")
                    )
                    new_verified = _is_verified_state(
                        payload.get("verification_state")
                    )
                    if new_verified and not existing_verified:
                        findings[position] = item
        suggested: list[str] = []
        for hypothesis in hypotheses:
            # Only unverified hypotheses influence prioritization; verified
            # hypotheses remain in the list with their recorded state.
            if _is_verified_state(hypothesis.get("verification_state")):
                continue
            for objective_id in hypothesis.get("suggested_objective_ids") or []:
                if objective_id not in suggested:
                    suggested.append(objective_id)
        asset_relationships: list[dict] = []
        for asset in assets:
            metadata = asset.get("metadata")
            if not isinstance(metadata, dict):
                continue
            for relation in metadata.get("relationships") or []:
                if isinstance(relation, dict):
                    asset_relationships.append(relation)
        return {
            "engagement_id": self.engagement_id,
            "scope_id": self.scope_id,
            "assets": assets,
            "asset_relationships": asset_relationships,
            "investigation_nodes": investigation_nodes,
            "investigation_edges": self._edges(),
            "hypotheses": hypotheses,
            "findings": findings,
            "suggested_objective_ids": suggested,
            "contradictions": self.find_contradictions(),
            "outdated_relationships": self.find_outdated_relationships(),
            "authorization": {
                "grants_execution": False,
                "note": (
                    "Graph relationships and hypotheses are planning data only. "
                    "They are not verified findings and grant no execution permission."
                ),
            },
        }

    def prioritize_plan(
        self, plan: WorkflowPlan, graph_context: dict | None = None
    ) -> WorkflowPlan:
        """Use graph-discovered focus areas to reprioritize plan tasks."""
        context = graph_context if graph_context is not None else self.query_for_planner()
        suggested = _string_list(context.get("suggested_objective_ids"))
        rank = {objective_id: index for index, objective_id in enumerate(suggested)}
        if not rank:
            return plan
        marker = "[prioritized by graph hypothesis]"
        for phase in plan.phases:
            objective_id = getattr(phase, "objective_id", "") or ""
            for task in phase.tools:
                task_objective = getattr(task, "objective_id", "") or objective_id
                if task_objective in rank:
                    task.priority = min(task.priority, rank[task_objective])
                    description = str(getattr(task, "description", "") or "")
                    if marker not in description:
                        task.description = f"{description} {marker}".strip()
        return plan


__all__ = [
    "DualGraphActivator",
    "SpecActivation",
    "SpecEvidenceTracker",
]
