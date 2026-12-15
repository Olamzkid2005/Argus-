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
            values = graph_context.get(key) or []
            if isinstance(values, (list, tuple)):
                ordered.extend(str(v) for v in values if v)
        for hypothesis in graph_context.get("hypotheses") or []:
            if not isinstance(hypothesis, dict):
                continue
            if str(hypothesis.get("verification_state") or "").lower() == "verified":
                continue
            for value in hypothesis.get("suggested_objective_ids") or []:
                ordered.append(str(value))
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
                    "usable_tools": list(availability.usable_tools),
                    "unavailable_tools": list(availability.unavailable_tools),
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
        selected = []
        for record in self.objective_records(
            evidence, objective_ids=objective_ids, graph_context=graph_context
        ):
            if not record["applicable"] or not record["in_scope"]:
                continue
            if record["availability"] not in {"supported", "partial"}:
                continue
            if record["completed"]:
                continue
            selected.append(record)
            if len(selected) >= max(0, int(max_objectives)):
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
                # the registry; use the engine's matched tools as a fallback.
                tool_names = list(record["mapped_tools"])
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
        refs = [str(r) for r in evidence_refs if r]
        if refs:
            self.evidence_by_finding.setdefault(finding_id, []).extend(
                r for r in refs if r not in self.evidence_by_finding.get(finding_id, [])
            )
        finding = FindingRecord(
            id=finding_id,
            finding_type=finding_type,
            source_tool=source_tool,
            endpoint=endpoint,
            evidence_present=bool(evidence_present and (not evidence_refs or refs)),
            created_at=datetime.now(UTC),
        )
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
            evidence_refs=tuple(str(r) for r in evidence_refs if r),
            artifact_paths=tuple(str(r) for r in artifact_paths if r),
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
            evidence_refs=tuple(str(r) for r in evidence_refs if r),
            recorded_by="spec_activation",
            recorded_at=datetime.now(UTC),
        )
        self.annotations.append(annotation)
        return annotation

    def link_evidence(
        self, objective_id: str, finding_id: str, evidence_refs: list[str] | tuple[str, ...]
    ) -> dict:
        link = {
            "objective_id": objective_id,
            "finding_id": finding_id,
            "evidence_refs": [str(r) for r in evidence_refs if r],
        }
        self.objective_evidence_links.setdefault(objective_id, []).append(link)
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

    def evidence_refs_for_objective(self, objective_id: str) -> list[str]:
        result = self.evaluate()
        record = result.by_id(objective_id)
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
            return {"objective_id": objective_id, "status": "unknown", "completed": False, "verified": False}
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
            "evidence_refs": self.evidence_refs_for_objective(objective_id),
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
                canonical_key, asset_type, scope_id=self.scope_id
            )
        except Exception:
            return None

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
        merged_meta = dict((existing or {}).get("metadata") or {})
        merged_meta["engagement_id"] = self.engagement_id
        refs = list(merged_meta.get("evidence_refs") or [])
        for ref in evidence_refs:
            if ref and str(ref) not in refs:
                refs.append(str(ref))
        if refs:
            merged_meta["evidence_refs"] = refs
        if relationship:
            relationships = list(merged_meta.get("relationships") or [])
            if relationship not in relationships:
                relationships.append(relationship)
            merged_meta["relationships"] = relationships
        if metadata:
            merged_meta.update(copy.deepcopy(metadata))
        return self.graph.ensure_asset(
            canonical_key,
            asset_type,
            display_value=display_value or canonical_key,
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
        metadata = {"source": source}
        return self._upsert_asset(
            observed_value,
            asset_type,
            display_value=observed_value,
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

    def _get_or_create_node(self, kind: str, payload: dict) -> dict:
        for node in self._find_nodes(kind=kind):
            if dict(node.get("payload") or {}) == payload:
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
        refs = [str(r) for r in evidence_refs if r]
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
        if asset_key:
            asset = self._existing_asset(asset_key, "endpoint") or self._existing_asset(
                asset_key, "subdomain"
            ) or self._existing_asset(asset_key, "asset")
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
        payload = {
            "type": "hypothesis",
            "hypothesis_id": str(hypothesis_id),
            "description": str(description),
            "verification_state": "unverified",
            "suggested_objective_ids": [str(o) for o in suggested_objective_ids if o],
            "evidence_refs": [str(r) for r in evidence_refs if r],
        }
        return self._get_or_create_node("hint", payload)

    def link_evidence_to_entity(
        self, entity_node_id: str, evidence_ref: str, *, relationship: str = "supports"
    ) -> dict:
        """Attach an evidence fact node to an entity/hypothesis node."""
        evidence_payload = {
            "type": "evidence_link",
            "evidence_ref": str(evidence_ref),
            "engagement_id": self.engagement_id,
        }
        evidence_node = self._get_or_create_node("fact", evidence_payload)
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
        hypothesis = None
        for node in self._find_nodes(kind="hint"):
            payload = node.get("payload") or {}
            if payload.get("hypothesis_id") == hypothesis_id:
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
            for relation in metadata.get("relationships") or []:
                if not isinstance(relation, dict):
                    continue
                if not relation.get("evidence_refs"):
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
        findings = []
        for node in nodes:
            payload = copy.deepcopy(node.get("payload") or {})
            item = {
                "id": node.get("id"),
                "kind": node.get("kind"),
                "state": node.get("state"),
                "payload": payload,
            }
            investigation_nodes.append(item)
            if payload.get("type") == "hypothesis" or node.get("kind") == "hint":
                hypotheses.append(
                    {
                        "id": node.get("id"),
                        "hypothesis_id": payload.get("hypothesis_id", ""),
                        "description": payload.get("description", ""),
                        "verification_state": payload.get("verification_state", "unverified"),
                        "suggested_objective_ids": list(
                            payload.get("suggested_objective_ids") or []
                        ),
                    }
                )
            elif payload.get("type") == "finding" or node.get("kind") == "finding":
                findings.append(item)
        suggested: list[str] = []
        for hypothesis in hypotheses:
            # Only unverified hypotheses influence prioritization; they remain
            # unverified in the returned context.
            for objective_id in hypothesis.get("suggested_objective_ids") or []:
                if objective_id not in suggested:
                    suggested.append(objective_id)
        return {
            "engagement_id": self.engagement_id,
            "scope_id": self.scope_id,
            "assets": assets,
            "asset_relationships": [
                relation
                for asset in assets
                for relation in (asset.get("metadata") or {}).get("relationships") or []
            ],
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
        suggested = list(context.get("suggested_objective_ids") or [])
        rank = {objective_id: index for index, objective_id in enumerate(suggested)}
        if not rank:
            return plan
        for phase in plan.phases:
            objective_id = getattr(phase, "objective_id", "") or ""
            for task in phase.tools:
                task_objective = getattr(task, "objective_id", "") or objective_id
                if task_objective in rank:
                    task.priority = min(task.priority, rank[task_objective])
                    task.description = (
                        f"{task.description} [prioritized by graph hypothesis]"
                    ).strip()
        return plan


__all__ = [
    "DualGraphActivator",
    "SpecActivation",
    "SpecEvidenceTracker",
]
