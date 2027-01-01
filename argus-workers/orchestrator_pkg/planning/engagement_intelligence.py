"""Runtime wiring for SPEC objectives and the dual-graph intelligence.

This module is the single production facade that connects the existing
``SpecActivation`` / ``SpecEvidenceTracker`` / ``DualGraphActivator`` services
to an engagement's lifecycle:

* initialization (``create`` when the engagement orchestrator is constructed),
* planning (``prepare_plan`` merges outstanding SPEC objective phases and uses
  graph hypotheses as prioritization data),
* execution (``record_execution`` records tool outcomes and evidence links),
* evidence collection (``record_findings`` records findings and verification
  outcomes), and
* reporting (``reporting_snapshot`` returns SPEC coverage and graph context).

Graph data and SPEC objectives are planning data only. They never grant
authorization; every task still passes the orchestrator's policy and scope
gates when it executes. Failures in this facade are reported and isolated so an
unavailable graph or SPEC service never breaks a scan.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from typing import Any

from orchestrator_pkg.planning.adaptive_planner import (
    AdaptiveWorkflowPlanner,
    WorkflowPlan,
)
from orchestrator_pkg.planning.spec_graph_activation import (
    DualGraphActivator,
    SpecActivation,
    SpecEvidenceTracker,
)
from security_coverage.evidence import CoverageEvidence

logger = logging.getLogger(__name__)

_SUCCESS_STATUSES = frozenset(
    {"completed", "success", "success_empty", "ok", "done"}
)
_VERIFIED_STATUSES = frozenset(
    {"confirmed", "verified", "reproduced", "success", "true"}
)
_REJECTED_STATUSES = frozenset(
    {"rejected", "not_reproduced", "not reproduced", "false_positive", "failed"}
)
_INCONCLUSIVE_STATUSES = frozenset({"inconclusive", "pending", "unknown"})


def _field(source: Any, name: str, default: Any = None) -> Any:
    if isinstance(source, dict):
        return source.get(name, default)
    return getattr(source, name, default)


def _as_string_list(value: Any) -> list[str]:
    """Normalise one ref/artifact value (string, scalar, list or mapping)."""
    if value is None or value == "":
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        value = [value]
    if not isinstance(value, (list, tuple, set)):
        return [str(value)]
    items: list[str] = []
    for item in value:
        if isinstance(item, dict):
            item = (
                item.get("path")
                or item.get("artifact")
                or item.get("ref")
                or item.get("id")
            )
        if item in (None, ""):
            continue
        text = str(item)
        if text not in items:
            items.append(text)
    return items


def _evidence_refs(finding: dict) -> list[str]:
    evidence = finding.get("evidence")
    if isinstance(evidence, str):
        try:
            import json

            evidence = json.loads(evidence)
        except (TypeError, ValueError):
            evidence = {}
    if not isinstance(evidence, dict):
        evidence = {}
    refs: list[str] = []
    for source in (evidence, finding):
        for key in (
            "proof_evidence_refs",
            "proof_control_refs",
            "evidence_refs",
            "artifact_refs",
            "control_refs",
            "artifacts",
        ):
            for ref in _as_string_list(source.get(key)):
                if ref not in refs:
                    refs.append(ref)
    return refs


def _proof_status(finding: dict) -> str:
    verification = finding.get("verification")
    if not isinstance(verification, dict):
        verification = {}
    if finding.get("_verified") is True or verification.get("verified") is True:
        return "reproduced"
    raw = str(
        finding.get("verification_status")
        or verification.get("status")
        or verification.get("proof_status")
        or ""
    ).strip().lower()
    if raw in _VERIFIED_STATUSES:
        return "reproduced"
    if raw in _REJECTED_STATUSES:
        return "not_reproduced"
    if raw in _INCONCLUSIVE_STATUSES:
        return "inconclusive"
    return ""


class EngagementIntelligenceRuntime:
    """Wires SPEC and graph services into one engagement's lifecycle."""

    def __init__(
        self,
        engagement_id: str,
        planner: AdaptiveWorkflowPlanner,
        *,
        activator: DualGraphActivator | None = None,
        activation: SpecActivation | None = None,
        tracker: SpecEvidenceTracker | None = None,
        max_objectives: int = 5,
        intelligence_service: Any = None,
        spec_service: Any = None,
    ) -> None:
        self.engagement_id = str(engagement_id or "")
        self.planner = planner
        self.activator = activator
        self.activation = activation
        self.tracker = tracker or (
            SpecEvidenceTracker(activation.coverage, self.engagement_id)
            if activation is not None
            else None
        )
        self.max_objectives = max(0, int(max_objectives))
        self.intelligence_service = intelligence_service
        # The persistent procedural learner. Injected in tests; resolved
        # lazily from the flag-gated SPEC service in production.
        self.spec_service = spec_service
        self.last_plan_context: dict[str, Any] = {}
        self._recorded_finding_ids: set[str] = set()
        self._graph_recorded_finding_ids: set[str] = set()
        self._graph_finding_fingerprints: dict[str, tuple[tuple, ...]] = {}
        self._recorded_verifications: set[tuple[str, str, str, str]] = set()
        self._objectives_by_tool: dict[str, set[str]] = {}
        # Minimal vulnerability-class context from current findings discovered
        # through Persistent Investigation Memory / execution. Never raw data.
        self._finding_context: list[dict[str, str]] = []

    @staticmethod
    def _default_graph() -> Any:
        try:
            # Local runs use the SQLite adapter; PostgreSQL runs use the
            # dispatcher-owned repository (G1 backend factory).
            from database.graph_backend import create_dispatcher_graph

            return create_dispatcher_graph()
        except Exception as exc:  # noqa: BLE001 - graph is optional planning data
            logger.debug("Dual graph unavailable for planning: %s", exc)
            return None

    @classmethod
    def create(
        cls,
        engagement_id: str,
        planner: AdaptiveWorkflowPlanner,
        *,
        graph: Any = None,
        activation: SpecActivation | None = None,
        max_objectives: int = 5,
        intelligence_service: Any = None,
        spec_service: Any = None,
    ) -> EngagementIntelligenceRuntime:
        graph_obj = graph if graph is not None else cls._default_graph()
        activator = None
        if graph_obj is not None:
            try:
                activator = DualGraphActivator(graph_obj, engagement_id)
            except Exception as exc:  # noqa: BLE001
                logger.debug("Dual graph activator unavailable: %s", exc)
        act = activation
        if act is None:
            try:
                from spec.service import spec_enabled

                if spec_enabled():
                    act = SpecActivation.load()
            except Exception as exc:  # noqa: BLE001 - SPEC is optional
                logger.debug("SPEC activation unavailable: %s", exc)
        return cls(
            engagement_id,
            planner,
            activator=activator,
            activation=act,
            max_objectives=max_objectives,
            intelligence_service=intelligence_service,
            spec_service=spec_service,
        )

    # ── Incremental Intelligence ───────────────────────────────────

    def get_spec_service(self) -> Any:
        """Resolve the persistent SPEC learner once (flag-gated).

        This is the connection the orchestrator's lifecycle was missing. It is
        separate from the coverage tracker: that tracker records evidence for
        the current run, while this service stores reusable experience.
        """
        if self.spec_service is not None:
            return self.spec_service
        try:
            from spec.service import get_spec_service, spec_enabled

            if not spec_enabled():
                return None
            self.spec_service = get_spec_service()
        except Exception as exc:  # noqa: BLE001 - learning is optional
            logger.debug("SPEC service unavailable for learning: %s", exc)
            return None
        return self.spec_service

    def get_intelligence_service(self) -> Any:
        """Resolve the Incremental Intelligence service once (flag-gated)."""
        if self.intelligence_service is not None:
            return self.intelligence_service
        try:
            from incremental_intelligence.service import (
                get_incremental_service,
                incremental_intelligence_enabled,
            )

            if not incremental_intelligence_enabled():
                return None
            self.intelligence_service = get_incremental_service()
        except Exception as exc:  # noqa: BLE001 - optional service
            logger.debug("Incremental Intelligence unavailable: %s", exc)
            return None
        return self.intelligence_service

    def build_intelligence_context(
        self,
        *,
        target: str = "",
        recon_context: Any = None,
        graph_context: Any = None,
        findings: list[dict] | None = None,
        explicit: Any = None,
    ) -> Any:
        """Build the current engagement context for retrieval/accumulation."""
        try:
            from incremental_intelligence.access import load_engagement_snapshot
            from incremental_intelligence.context import build_context_profile

            snapshot = None
            try:
                snapshot = load_engagement_snapshot(self.engagement_id)
            except Exception:  # noqa: BLE001 - context source is optional
                snapshot = None
            return build_context_profile(
                engagement_id=self.engagement_id,
                engagement_record=snapshot,
                explicit=explicit,
                recon_context=recon_context,
                graph_context=graph_context,
                findings=(
                    findings if findings is not None else list(self._finding_context)
                ),
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("Intelligence context unavailable: %s", exc)
            return None

    def _incremental_planning(
        self,
        plan: WorkflowPlan,
        *,
        target: str = "",
        recon_context: Any = None,
        graph_ctx: dict[str, Any],
    ) -> dict[str, Any]:
        """Retrieve context-relevant intelligence and attach hypotheses to plan."""
        service = self.get_intelligence_service()
        if service is None:
            return {
                "available": False,
                "reason": "Incremental Intelligence is not enabled or attached",
                "authorization": {"grants_execution": False},
            }
        try:
            from incremental_intelligence.memory import record_retrieved_hypotheses
            from incremental_intelligence.planner import (
                apply_to_plan,
                graph_hypotheses,
            )

            context = self.build_intelligence_context(
                target=target,
                recon_context=recon_context,
                graph_context=graph_ctx,
            )
            plan_tools = [
                task.tool_name
                for phase in plan.phases
                for task in getattr(phase, "tools", None) or []
                if getattr(task, "tool_name", "")
            ]
            result = service.retrieve(
                self.engagement_id,
                objective="",
                context=context,
                purpose="planning",
                limit=5,
            )
            brief = apply_to_plan(plan, result)
            # Record retrieved historical hypotheses in the engagement's
            # persistent investigation journal (the shared continuity journal
            # by default, or an explicitly attached journal in tests).
            journal = self._journal_for_recording()
            if journal is not None:
                record_retrieved_hypotheses(journal, self.engagement_id, result)
            if self.activator is not None:
                for item in graph_hypotheses(result):
                    try:
                        self.activator.record_hypothesis(
                            item["hypothesis_id"], item["description"]
                        )
                    except Exception as exc:  # noqa: BLE001 - graph optional
                        logger.debug("Intelligence hypothesis graph write skipped: %s", exc)
            plan_tool_set = {tool.lower() for tool in plan_tools}
            for evaluation in result.recommendations:
                record_tools = {
                    str(tool).lower()
                    for tool in evaluation.record.tool_sequence
                    if tool
                }
                if record_tools & plan_tool_set:
                    service.record_usage(
                        self.engagement_id,
                        evaluation.record.intelligence_id,
                        decision="proposed",
                        purpose="planning",
                        detail={"tools": sorted(record_tools & plan_tool_set)},
                    )
            return brief
        except Exception as exc:  # noqa: BLE001 - planning must survive
            logger.debug("Incremental Intelligence planning skipped: %s", exc)
            return {
                "available": False,
                "reason": str(exc)[:200],
                "authorization": {"grants_execution": False},
            }

    def _journal_for_recording(self):
        """Return the persistent investigation journal, lazily opened.

        Planning must not fail when the journal backend is unavailable; the
        lookup result is cached so a missing backend is not retried per plan.
        """
        explicit = getattr(self, "continuity_journal", None)
        if explicit is not None:
            return explicit
        if getattr(self, "_journal_lookup_done", False):
            return None
        self._journal_lookup_done = True
        try:
            from agent.continuity_repository import get_continuity_journal

            self.continuity_journal = get_continuity_journal()
        except Exception as exc:  # noqa: BLE001 - journal is optional
            logger.debug("Continuity journal unavailable for intelligence: %s", exc)
            self.continuity_journal = None
        return self.continuity_journal

    # ── Planning ────────────────────────────────────────────────────

    def graph_context(self) -> dict[str, Any]:
        if self.activator is None:
            return {
                "available": False,
                "reason": "dual graph service unavailable",
                "authorization": {
                    "grants_execution": False,
                    "note": "Graph data is planning data only.",
                },
            }
        try:
            context = dict(self.activator.query_for_planner() or {})
            context["available"] = True
            return context
        except Exception as exc:  # noqa: BLE001
            logger.debug("Graph planning context unavailable: %s", exc)
            return {
                "available": False,
                "reason": str(exc)[:200],
                "authorization": {"grants_execution": False},
            }

    def record_recon_context(
        self, recon_context: Any, target: str = ""
    ) -> None:
        """Record bounded recon discoveries on the asset graph."""
        if self.activator is None:
            return
        target_value = str(
            target
            or _field(recon_context, "target_url", "")
            or ""
        ).strip()
        ref = f"recon:{self.engagement_id}"
        try:
            if target_value:
                self.activator.record_recon_asset(
                    "endpoint",
                    target_value,
                    source="recon",
                    evidence_ref=ref,
                )
            values = {
                "subdomain": _field(recon_context, "subdomains", []) or [],
                "endpoint": (_field(recon_context, "live_endpoints", []) or [])
                + (_field(recon_context, "api_endpoints", []) or []),
            }
            for asset_type, items in values.items():
                if not isinstance(items, (list, tuple)):
                    continue
                for item in list(items)[:25]:
                    if isinstance(item, dict):
                        item = (
                            item.get("url")
                            or item.get("endpoint")
                            or item.get("host")
                            or item.get("value")
                        )
                    if item is None or not str(item).strip():
                        continue
                    self.activator.record_recon_asset(
                        asset_type,
                        str(item),
                        source="recon",
                        evidence_ref=ref,
                    )
        except Exception as exc:  # noqa: BLE001 - graph failure is non-fatal
            logger.debug("Recon graph recording skipped: %s", exc)

    def _remember_objectives(self, plan: WorkflowPlan | None) -> None:
        if plan is None:
            return
        mapping: dict[str, set[str]] = {}
        for phase in getattr(plan, "phases", None) or []:
            phase_objective = str(getattr(phase, "objective_id", "") or "")
            for task in getattr(phase, "tools", None) or []:
                objective_id = str(
                    getattr(task, "objective_id", "") or phase_objective
                )
                if not objective_id:
                    continue
                tool_name = str(getattr(task, "tool_name", "") or "").lower()
                if tool_name:
                    mapping.setdefault(tool_name, set()).add(objective_id)
        if mapping:
            for tool_name, objectives in mapping.items():
                self._objectives_by_tool.setdefault(tool_name, set()).update(
                    objectives
                )

    def prepare_plan(
        self,
        base_plan: WorkflowPlan | None,
        *,
        target: str = "",
        recon_context: Any = None,
        objective_ids: list[str] | None = None,
        max_objectives: int | None = None,
    ) -> WorkflowPlan:
        """Merge SPEC objective phases into a plan using graph prioritization."""
        self.record_recon_context(recon_context, target)
        graph_ctx = self.graph_context()
        plan = base_plan if isinstance(base_plan, WorkflowPlan) else WorkflowPlan(
            target_url=str(target or ""),
            summary="no phases activated",
        )
        if not plan.target_url and target:
            plan.target_url = str(target)

        spec_plan: WorkflowPlan | None = None
        spec_objectives: list[str] = []
        if self.activation is not None and self.tracker is not None:
            try:
                target_kinds = (
                    self.activation.coverage.resolve_target_kinds(str(target))
                    if target
                    else ("web",)
                )
                evidence = self.tracker.evidence(
                    target=str(target or ""),
                    target_kinds=target_kinds,
                )
                objective_limit = self.max_objectives
                if max_objectives is not None:
                    try:
                        objective_limit = max(0, int(max_objectives))
                    except (TypeError, ValueError):
                        objective_limit = self.max_objectives
                spec_plan = self.activation.build_plan(
                    evidence,
                    target=str(target or ""),
                    objective_ids=objective_ids,
                    max_objectives=objective_limit,
                    graph_context=graph_ctx,
                )
                existing_names = {p.name for p in plan.phases}
                added = [
                    phase
                    for phase in spec_plan.phases
                    if phase.name not in existing_names
                ]
                spec_objectives = [
                    str(getattr(phase, "objective_id", "") or phase.name)
                    for phase in spec_plan.phases
                ]
                if added:
                    # SPEC objectives drive the opt-in plan first; existing
                    # recon-driven phases remain available after them.
                    plan.phases = added + list(plan.phases)
                    plan.total_phases = len(plan.phases)
                    plan.activated_phases = len(plan.phases)
            except Exception as exc:  # noqa: BLE001 - SPEC planning is optional
                logger.warning(
                    "SPEC objective planning failed for engagement %s: %s",
                    self.engagement_id,
                    exc,
                )

        if self.activator is not None:
            try:
                plan = self.activator.prioritize_plan(plan, graph_ctx)
            except Exception as exc:  # noqa: BLE001
                logger.debug("Graph plan prioritization skipped: %s", exc)

        incremental_brief = self._incremental_planning(
            plan,
            target=str(target or ""),
            recon_context=recon_context,
            graph_ctx=graph_ctx,
        )

        self._remember_objectives(plan)
        raw_hints = graph_ctx.get("suggested_objective_ids")
        if isinstance(raw_hints, str):
            hints = [raw_hints] if raw_hints else []
        elif isinstance(raw_hints, (list, tuple)):
            hints = [str(item) for item in raw_hints if item]
        else:
            hints = []
        raw_summary = str(plan.summary or "")
        parts = [part.strip() for part in raw_summary.split(";") if part.strip()]
        generated = [
            part
            for part in parts
            if part.startswith(("SPEC objectives:", "Graph focus:"))
        ]
        if spec_objectives or hints or generated:
            existing_bits = [
                part
                for part in parts
                if part != "no phases activated"
                and not part.startswith(("SPEC objectives:", "Graph focus:"))
            ]
            if spec_objectives:
                existing_bits.append(
                    "SPEC objectives: " + ", ".join(spec_objectives)
                )
            if hints:
                existing_bits.append(
                    "Graph focus: " + ", ".join(str(h) for h in hints)
                )
            plan.summary = "; ".join(existing_bits) or "no phases activated"
        self.last_plan_context = {
            "target": str(target or ""),
            "spec_available": self.activation is not None,
            "spec_objective_ids": spec_objectives,
            "graph_available": bool(graph_ctx.get("available")),
            "graph_suggested_objective_ids": hints,
            "incremental_intelligence": incremental_brief,
            "phase_names": [phase.name for phase in plan.phases],
        }
        return plan

    # ── Execution and evidence collection ───────────────────────────

    def record_execution(self, result: Any, *, target: str = "") -> None:
        """Record adaptive executor outcomes, findings and evidence links."""
        if result is None:
            return
        try:
            self._remember_objectives(getattr(result, "plan", None))
            if self.tracker is not None:
                for outcome in getattr(result, "outcomes", None) or []:
                    status = str(getattr(outcome, "status", "") or "")
                    self.tracker.record_execution(
                        str(getattr(outcome, "tool_name", "") or ""),
                        success=status in _SUCCESS_STATUSES,
                        duration_ms=int(
                            max(0.0, float(getattr(outcome, "duration_s", 0.0) or 0.0))
                            * 1000
                        ),
                    )
            findings = [
                dict(finding)
                for finding in (getattr(result, "findings", None) or [])
                if isinstance(finding, dict)
            ]
            if findings:
                self.record_findings(findings, target=target)
        except Exception as exc:  # noqa: BLE001 - recording is non-fatal
            logger.debug("Execution intelligence recording skipped: %s", exc)

    def record_findings(
        self, findings: list[dict], *, target: str = ""
    ) -> None:
        """Collect findings and verification verdicts for SPEC and graph."""
        if not findings:
            return
        for index, finding in enumerate(findings):
            if not isinstance(finding, dict):
                continue
            finding_id = str(
                finding.get("id")
                or finding.get("finding_id")
                or (
                    f"{finding.get('source_tool', '')}:"
                    f"{finding.get('type', '')}:"
                    f"{finding.get('endpoint', '')}"
                )
            )
            if not finding_id.strip(":"):
                finding_id = f"finding:{index}"
            refs = _evidence_refs(finding)
            finding_type = str(
                finding.get("type") or finding.get("finding_type") or ""
            )
            if finding_type and not any(
                str(item.get("finding_type") or "").lower()
                == finding_type.lower()
                for item in self._finding_context
            ):
                self._finding_context.append(
                    {"finding_type": finding_type[:160], "type": finding_type[:160]}
                )
                if len(self._finding_context) > 50:
                    del self._finding_context[: len(self._finding_context) - 50]
            source_tool = str(
                finding.get("source_tool") or finding.get("tool") or ""
            )
            endpoint = str(
                finding.get("endpoint")
                or finding.get("url")
                or finding.get("target")
                or target
                or ""
            )
            proof = _proof_status(finding)
            try:
                if self.tracker is not None:
                    # Re-recording an existing id merges new evidence refs and
                    # the updated evidence_present state instead of dropping it.
                    self.tracker.record_finding(
                        finding_id,
                        finding_type,
                        source_tool=source_tool,
                        endpoint=endpoint,
                        evidence_present=bool(
                            refs or finding.get("evidence")
                        ),
                        evidence_refs=refs,
                    )
                    for objective_id in sorted(
                        self._objectives_by_tool.get(source_tool.lower(), set())
                    ):
                        if refs:
                            self.tracker.link_evidence(
                                objective_id, finding_id, refs
                            )
                    self._recorded_finding_ids.add(finding_id)
                if self.activator is not None:
                    fingerprint = tuple(sorted(refs)) + (proof, endpoint)
                    if (
                        finding_id not in self._graph_recorded_finding_ids
                        or self._graph_finding_fingerprints.get(finding_id)
                        != fingerprint
                    ):
                        self.activator.record_finding(
                            finding_id,
                            str(
                                finding.get("title")
                                or finding.get("name")
                                or finding_type
                                or finding_id
                            ),
                            evidence_refs=refs,
                            source_tool=source_tool,
                            verification_status=proof or "unverified",
                            asset_key=endpoint or None,
                        )
                        self._graph_recorded_finding_ids.add(finding_id)
                        self._graph_finding_fingerprints[finding_id] = fingerprint
                self.record_verification_outcome(
                    finding_id,
                    proof_status=proof,
                    finding=finding,
                    evidence_refs=refs,
                )
            except Exception as exc:  # noqa: BLE001 - evidence collection is non-fatal
                logger.debug(
                    "Intelligence evidence recording skipped for %s: %s",
                    finding_id,
                    exc,
                )

    def record_verification_outcome(
        self,
        finding_id: str,
        *,
        proof_status: str,
        finding: dict | None = None,
        evidence_refs: list[str] | None = None,
    ) -> None:
        if self.tracker is None or not finding_id or not proof_status:
            return
        finding = finding if isinstance(finding, dict) else {}
        verification = finding.get("verification")
        if not isinstance(verification, dict):
            verification = {}
        contract_id = str(
            verification.get("contract_id")
            or finding.get("verification_contract")
            or finding.get("verification_contract_id")
            or f"{finding.get('type') or 'finding'}-verification"
        )
        contract_version = str(
            verification.get("contract_version")
            or finding.get("verification_contract_version")
            or "1"
        )
        key = (finding_id, contract_id, contract_version, proof_status)
        refs = (
            _as_string_list(evidence_refs)
            if evidence_refs is not None
            else _evidence_refs(finding)
        )
        artifacts = (
            _as_string_list(verification.get("artifact_paths"))
            or _as_string_list(finding.get("artifact_refs"))
            or _as_string_list(finding.get("artifacts"))
        )
        if key in self._recorded_verifications:
            # A repeated verdict with newly captured evidence extends the one
            # recorded attempt rather than being dropped or double-counted.
            for index, existing in enumerate(self.tracker.verifications):
                if (
                    existing.finding_id,
                    existing.contract_id,
                    existing.contract_version,
                    existing.proof_status,
                ) != key:
                    continue
                merged_refs = tuple(
                    dict.fromkeys((*existing.evidence_refs, *refs))
                )
                merged_artifacts = tuple(
                    dict.fromkeys((*existing.artifact_paths, *artifacts))
                )
                if (
                    merged_refs != existing.evidence_refs
                    or merged_artifacts != existing.artifact_paths
                ):
                    from dataclasses import replace

                    self.tracker.verifications[index] = replace(
                        existing,
                        evidence_refs=merged_refs,
                        artifact_paths=merged_artifacts,
                    )
                return
            return
        self.tracker.record_verification(
            finding_id,
            contract_id,
            proof_status,
            contract_version=contract_version,
            evidence_refs=refs,
            artifact_paths=artifacts,
        )
        self._recorded_verifications.add(key)

    # ── Persistent experience learning ──────────────────────────────

    def record_investigation_outcomes(
        self,
        *,
        findings: Any = (),
        decisions: Any = (),
        objective: str = "",
        environment: Any = None,
        max_submissions: int = 25,
        synchronous: bool = False,
    ) -> Any:
        """Submit this verification pass's outcomes to the SPEC learner.

        The coverage tracker above records what this run observed. This method
        turns completed investigative outcomes into reusable experience or
        diagnostic history through the existing ``SpecService``. The learner
        remains the only authority on whether a record is verified: this method
        only supplies the outcome and its evidence.

        A missing flag, tenant or service is reported and skipped. Learning
        never raises into the orchestrator or changes a verification result.
        """
        from orchestrator_pkg.planning.investigation_learning import (
            LearningReport,
            build_submission,
            outcome_attempts,
        )

        report = LearningReport()
        if not self.engagement_id:
            report.reason = "no engagement context; learning is refused"
            return report

        service = self.get_spec_service()
        if service is None:
            report.reason = "SPEC is not enabled or attached"
            return report

        try:
            from spec.tenancy import resolve_engagement_tenant

            tenant_id = (
                resolve_engagement_tenant(self.engagement_id, require=False) or ""
            )
        except Exception as exc:  # noqa: BLE001 - unresolved tenant is a refusal
            report.reason = f"the engagement's tenant could not be resolved: {exc}"
            return report
        if not tenant_id:
            report.reason = "the engagement has no authoritative tenant"
            return report

        try:
            attempts = outcome_attempts(
                findings=findings,
                decisions=decisions,
                objective=objective,
            )
        except Exception as exc:  # noqa: BLE001 - malformed history is not fatal
            report.reason = f"the verification outcomes could not be classified: {exc}"
            logger.warning("SPEC outcome classification failed: %s", exc)
            return report
        report.attempted = len(attempts)
        if not attempts:
            report.reason = "no evaluated verification outcome to learn from"
            return report

        bound = max(1, int(max_submissions))
        if len(attempts) > bound:
            report.skipped = len(attempts) - bound
            attempts = attempts[:bound]

        from spec.models import EnvironmentProfile

        try:
            if isinstance(environment, EnvironmentProfile):
                env = environment
            elif isinstance(environment, Mapping):
                env = EnvironmentProfile.from_dict(dict(environment))
            else:
                env = EnvironmentProfile()
        except Exception as exc:  # noqa: BLE001 - an environment is optional data
            logger.debug("SPEC environment could not be read: %s", exc)
            env = EnvironmentProfile()

        for attempt in attempts:
            if attempt.is_verified and not attempt.proof:
                report.skipped += 1
                report.decisions.append(
                    {
                        "finding_id": attempt.finding_id,
                        "tool": attempt.tool,
                        "outcome": attempt.outcome,
                        "recorded": False,
                        "reason": "no canonical verifier record; not learned",
                    }
                )
                continue
            queued = False
            try:
                submission = build_submission(
                    self.engagement_id, attempt, env, objective=objective
                )
                if synchronous:
                    decision = service.learn_now(
                        submission, tenant_id=tenant_id
                    )
                    accepted = bool(getattr(decision, "recorded", False))
                    relation = str(getattr(decision, "relation", "") or "")
                    reason = str(getattr(decision, "reason", "") or "")
                else:
                    queued = bool(
                        service.submit_outcome(
                            submission, tenant_id=tenant_id
                        )
                    )
                    # Queuing is not storage: the learner may still reject the
                    # outcome (duplicate, proof failure). Only synchronous
                    # decisions count as recorded outcomes.
                    accepted = False
                    relation = "queued" if queued else ""
                    reason = (
                        ""
                        if queued
                        else "learning queue refused the outcome"
                    )
            except Exception as exc:  # noqa: BLE001 - never break verification
                report.skipped += 1
                report.decisions.append(
                    {
                        "finding_id": attempt.finding_id,
                        "tool": attempt.tool,
                        "outcome": attempt.outcome,
                        "recorded": False,
                        "reason": f"submission failed: {exc}",
                    }
                )
                continue
            report.submitted += 1
            if accepted:
                report.accepted += 1
                # Count categories only after the learner actually stored the
                # outcome; queued work has not been decided yet.
                if attempt.is_verified:
                    report.verified += 1
                else:
                    report.diagnostics += 1
            elif queued:
                report.queued += 1
            report.decisions.append(
                {
                    "finding_id": attempt.finding_id,
                    "tool": attempt.tool,
                    "outcome": attempt.outcome,
                    "recorded": accepted,
                    "queued": queued,
                    "relation": relation,
                    "reason": reason,
                }
            )
        if report.queued and not report.accepted:
            report.reason = (
                f"{report.queued}/{report.submitted} outcome(s) queued for learning"
            )
        else:
            report.reason = (
                f"{report.accepted}/{report.submitted} outcome(s) accepted for learning"
                + (
                    f"; {report.queued} queued"
                    if report.queued
                    else ""
                )
            )
        return report

    # ── Reporting ───────────────────────────────────────────────────

    @staticmethod
    def _merge_coverage_evidence(
        persisted: CoverageEvidence, tracker: CoverageEvidence
    ) -> CoverageEvidence:
        """Union persisted ledger rows with this run's in-memory evidence."""
        findings: dict[str, Any] = {f.id: f for f in persisted.findings}
        for finding in tracker.findings:
            existing = findings.get(finding.id)
            if existing is not None and existing.evidence_present and not finding.evidence_present:
                continue
            findings[finding.id] = finding
        verifications: dict[tuple[str, str, str, str], Any] = {
            (
                v.finding_id,
                v.contract_id,
                v.contract_version,
                v.proof_status,
            ): v
            for v in persisted.verifications
        }
        for verification in tracker.verifications:
            key = (
                verification.finding_id,
                verification.contract_id,
                verification.contract_version,
                verification.proof_status,
            )
            existing = verifications.get(key)
            if existing is not None:
                from dataclasses import replace

                verification = replace(
                    verification,
                    evidence_refs=tuple(
                        dict.fromkeys(
                            (*existing.evidence_refs, *verification.evidence_refs)
                        )
                    ),
                    artifact_paths=tuple(
                        dict.fromkeys(
                            (*existing.artifact_paths, *verification.artifact_paths)
                        )
                    ),
                    created_at=existing.created_at or verification.created_at,
                )
            verifications[key] = verification
        annotations: dict[tuple[str, str], Any] = {
            (a.objective_id, a.taxonomy_version): a
            for a in persisted.annotations
        }
        for annotation in tracker.annotations:
            annotations[(annotation.objective_id, annotation.taxonomy_version)] = (
                annotation
            )
        return CoverageEvidence(
            engagement_id=persisted.engagement_id or tracker.engagement_id,
            target=tracker.target or persisted.target,
            target_kinds=tracker.target_kinds or persisted.target_kinds,
            run_id=tracker.run_id or persisted.run_id,
            tool_executions=(*persisted.tool_executions, *tracker.tool_executions),
            findings=tuple(findings.values()),
            verifications=tuple(verifications.values()),
            annotations=tuple(annotations.values()),
            limitations=tuple(
                dict.fromkeys([*persisted.limitations, *tracker.limitations])
            ),
        )

    def _coverage_evidence(self, target: str) -> CoverageEvidence:
        if self.activation is None:
            raise RuntimeError("SPEC activation is unavailable")
        target_kinds = (
            self.activation.coverage.resolve_target_kinds(target)
            if target
            else ("web",)
        )
        tracker_evidence = (
            self.tracker.evidence(target=target, target_kinds=target_kinds)
            if self.tracker is not None
            else None
        )
        try:
            from security_coverage.repository import load_evidence

            persisted = load_evidence(
                self.engagement_id,
                target=target,
                target_kinds=target_kinds,
                taxonomy_version=self.activation.taxonomy.version,
            )
        except Exception as exc:  # noqa: BLE001 - local/unavailable ledger
            logger.debug("Persisted coverage ledger unavailable: %s", exc)
            persisted = None
        if persisted is not None and tracker_evidence is not None:
            return self._merge_coverage_evidence(persisted, tracker_evidence)
        if persisted is not None:
            return persisted
        if tracker_evidence is not None:
            return tracker_evidence
        return CoverageEvidence(
            engagement_id=self.engagement_id,
            target=target,
            target_kinds=target_kinds,
        )

    def _spec_report(self, target: str) -> dict[str, Any]:
        if self.activation is None:
            return {
                "available": False,
                "reason": "SPEC activation is not enabled for this engagement",
            }
        try:
            evidence = self._coverage_evidence(target)
            report = dict(self.activation.coverage_report(evidence))
            report["available"] = True
            return report
        except Exception as exc:  # noqa: BLE001 - reporting must survive
            return {
                "available": False,
                "reason": str(exc)[:200],
            }

    def _graph_report(self) -> dict[str, Any]:
        context = self.graph_context()
        if not context.get("available"):
            return {
                "available": False,
                "reason": context.get("reason", "dual graph unavailable"),
                "authorization": context.get("authorization"),
            }
        return {
            "available": True,
            "asset_count": len(context.get("assets") or []),
            "relationship_count": len(context.get("asset_relationships") or []),
            "hypothesis_count": len(context.get("hypotheses") or []),
            "finding_count": len(context.get("findings") or []),
            "suggested_objective_ids": list(
                context.get("suggested_objective_ids") or []
            ),
            "hypotheses": [
                {
                    "hypothesis_id": h.get("hypothesis_id", ""),
                    "description": h.get("description", ""),
                    "verification_state": h.get("verification_state", "unverified"),
                    "suggested_objective_ids": list(
                        h.get("suggested_objective_ids") or []
                    ),
                }
                for h in (context.get("hypotheses") or [])[:20]
                if isinstance(h, dict)
            ],
            "contradictions": list(context.get("contradictions") or []),
            "outdated_relationships": list(
                context.get("outdated_relationships") or []
            ),
            "authorization": context.get("authorization"),
        }

    def _incremental_report(self, target: str) -> dict[str, Any]:
        """Accumulate this engagement's verified discoveries and summarise."""
        service = self.get_intelligence_service()
        if service is None:
            return {
                "available": False,
                "reason": "Incremental Intelligence is not enabled or attached",
                "authorization": {"grants_execution": False},
            }
        try:
            from incremental_intelligence.planner import planning_brief

            graph_ctx = self.graph_context()
            context = self.build_intelligence_context(
                target=target, graph_context=graph_ctx
            )
            accumulation = service.accumulate_for_engagement(
                self.engagement_id,
                context=context,
                graph_context=graph_ctx,
            )
            summary = service.summary(self.engagement_id)
            retrieval = service.retrieve(
                self.engagement_id,
                objective="",
                context=context,
                purpose="reporting",
                limit=5,
                record_usage=False,
            )
            brief = planning_brief(retrieval)
            authorized = bool(accumulation.authorized)
            available = bool(
                (accumulation.available and authorized)
                or summary.get("available")
            )
            return {
                "available": available,
                "authorized": authorized,
                "reason": accumulation.reason or summary.get("reason", ""),
                "summary": summary,
                "accumulation": accumulation.to_dict(),
                "hypotheses": brief.get("hypotheses", []),
                "avoid": brief.get("avoid", []),
                "recommended_tools": brief.get("recommended_tools", []),
                "ineffective_tools": brief.get("ineffective_tools", []),
                "excluded_count": brief.get("excluded_count", 0),
                "malformed_count": brief.get("malformed_count", 0),
                "incomplete_count": brief.get("incomplete_count", 0),
                "complete": bool(brief.get("complete", False)),
                "brief_reason": brief.get("reason", ""),
                "note": (
                    "Historical intelligence is not a current finding and grants "
                    "no execution authorization."
                ),
                "authorization": {"grants_execution": False},
            }
        except Exception as exc:  # noqa: BLE001 - reporting survives
            return {
                "available": False,
                "reason": str(exc)[:200],
                "authorization": {"grants_execution": False},
            }

    def reporting_snapshot(self, *, target: str = "") -> dict[str, Any]:
        """Return report-ready SPEC, graph and incremental intelligence blocks."""
        return {
            "spec_coverage": self._spec_report(str(target or "")),
            "graph_intelligence": self._graph_report(),
            "incremental_intelligence": self._incremental_report(str(target or "")),
            "intelligence_plan": dict(self.last_plan_context),
        }


__all__ = ["EngagementIntelligenceRuntime"]
