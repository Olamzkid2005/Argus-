"""Offensive investigation engine — the live objective/strategy lifecycle.

This facade wires the existing Argus investigation intelligence components into
one evidence-driven cycle:

    OBSERVE -> UNDERSTAND -> FORM HYPOTHESES -> CREATE OBJECTIVES
    -> GENERATE STRATEGIES -> RESOLVE CAPABILITIES -> (governed execution)
    -> INTERPRET RESULTS -> REVISE STRATEGIES -> VERIFY -> LEARN

It is intentionally not a new execution engine. Every concrete action is
returned to the caller (ReAct/orchestrator) and still passes through the
existing scope, policy, approval and tool registry controls. The engine itself
only reasons over persisted state and repository-backed graph relationships.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin, urlsplit

from agent.engagement_observations import extract_structured_observations
from database.investigation_repository import (
    InvestigationRepository,
    OptimisticConcurrencyError,
    RepositoryValidationError,
)
from investigation_intelligence.attack_paths import (
    AttackPathAnalysisService,
    FeasibilityState,
    missing_evidence_opportunities,
)
from investigation_intelligence.contracts import (
    DEFAULT_RETRY_POLICY,
    ObjectiveContract,
    ObjectiveContractError,
    ObjectiveStatus,
    canonical_objective_key,
)
from investigation_intelligence.hypothesis_evaluation import assess_evidence
from investigation_intelligence.identity_contract import (
    IdentityResolution,
    REQUIRES_OPERATOR_INPUT,
    configured_identities,
    identity_credentials,
    resolve_identity,
)
from investigation_intelligence.objective_service import ObjectiveContractService
from investigation_intelligence.offensive_hypotheses import (
    apply_hypothesis_update,
    generate_hypotheses_from_observations,
    normalize_observations,
    observation_to_dict,
)
from investigation_intelligence.relationship_graph import (
    NodeType,
    RelationshipGraph,
    RelationshipState,
    RelationshipType,
)
from investigation_intelligence.strategies import (
    AttackStrategy,
    CapabilityResolution,
    CapabilityResolutionStatus,
    CapabilityResolver,
    OutcomeInterpreter,
    OutcomeVerdict,
    RevisionBudget,
    RevisionKind,
    StepStatus,
    StrategyGenerator,
    StrategyRevisionEngine,
    StrategyStatus,
    StrategyStep,
    StrategyValidationError,
    strategy_id_for,
)

RESOLVED_OBJECTIVE_STATUSES = frozenset(
    {
        ObjectiveStatus.COMPLETED.value,
        ObjectiveStatus.CANCELLED.value,
        ObjectiveStatus.SUPERSEDED.value,
        ObjectiveStatus.REFUTED.value,
    }
)
ACTIVE_OBJECTIVE_STATUSES = (
    ObjectiveStatus.INVESTIGATING.value,
    ObjectiveStatus.READY.value,
    ObjectiveStatus.PROPOSED.value,
    ObjectiveStatus.ASSIGNED.value,
    ObjectiveStatus.RUNNING.value,
    ObjectiveStatus.AWAITING_VERIFICATION.value,
)

_RELATIONSHIP_ALIASES: dict[str, str] = {
    "OWNS": RelationshipType.CONTROLS.value,
    "OWNED_BY": RelationshipType.CONTROLS.value,
    "REFERENCES": RelationshipType.DEPENDS_ON.value,
    "CREATES": RelationshipType.CONTAINS.value,
    "ACCESSES": RelationshipType.CAN_ACCESS.value,
    "AUTHENTICATED_SESSION": RelationshipType.AUTHENTICATES_TO.value,
    "HAS_ROLE": RelationshipType.HAS_PERMISSION.value,
    "CONNECTED_TO": RelationshipType.CONNECTS_TO.value,
    "REACHABLE": RelationshipType.REACHABLE_FROM.value,
}

_NODE_PREFIX_TO_TYPE: dict[str, str] = {
    "entry": NodeType.ENTRY_POINT.value,
    "endpoint": NodeType.ENDPOINT.value,
    "identity": NodeType.IDENTITY.value,
    "resource": NodeType.RESOURCE.value,
    "application": NodeType.APPLICATION.value,
    "asset": NodeType.ASSET.value,
    "service": NodeType.SERVICE.value,
    "objective": NodeType.OBJECTIVE.value,
}


def _digest(*parts: Any) -> str:
    encoded = json.dumps(parts, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:24]


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _clamp(value: Any, default: float = 0.5) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return max(0.0, min(1.0, number))


def _unique(values: Iterable[Any]) -> list[str]:
    return list(
        dict.fromkeys(str(item).strip() for item in values if str(item).strip())
    )


def _mapping_result(result: Any) -> dict[str, Any]:
    if isinstance(result, Mapping):
        return dict(result)
    payload: dict[str, Any] = {}
    for key in ("tool", "success", "output", "error", "findings", "verification", "duration_ms"):
        if hasattr(result, key):
            payload[key] = getattr(result, key)
    structured = getattr(result, "structured_output", None)
    if isinstance(structured, Mapping):
        payload["structured_output"] = dict(structured)
    observations = getattr(result, "observations", None)
    if isinstance(observations, (list, tuple)) and observations:
        payload["observations"] = list(observations)
    return payload


def _node_canonical(key: str) -> str:
    return str(key or "").strip()


def _endpoint_url(raw: str) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    if text.startswith(("http://", "https://")):
        return text
    if text.startswith("/"):
        return text
    return text


def _host_of(url: str) -> str:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return ""
    return parsed.netloc or ""


def _path_of(url: str) -> str:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return url
    return parsed.path or url


class OffensiveInvestigationEngine:
    """Integrated observation -> hypothesis -> objective -> strategy engine."""

    def __init__(
        self,
        repository: InvestigationRepository,
        *,
        engagement_id: str,
        registry: Any = None,
        observation_store: Any = None,
        spec_service: Any = None,
        incremental_intelligence: Any = None,
        identities: Iterable[str] | None = None,
        context: Mapping[str, Any] | None = None,
        llm_proposer: Callable[[Mapping[str, Any]], Any] | None = None,
        plan_id: str = "",
        agent_id: str = "react-agent",
        clock: Any = None,
        budget: RevisionBudget | None = None,
        canonical_graph: Any = None,
        verification_record_loader: Callable[[str], Mapping[str, Any] | None] | None = None,
        observation_cursor_name: str = "hypothesis_generation",
    ) -> None:
        if not engagement_id:
            raise ValueError("engagement_id is required")
        self.repo = repository
        self.engagement_id = str(engagement_id)
        self.registry = registry
        self.observation_store = observation_store
        self.spec_service = spec_service
        self.incremental_intelligence = incremental_intelligence
        self.identities = configured_identities(identities)
        self.canonical_graph = canonical_graph
        self.verification_record_loader = verification_record_loader
        self.observation_cursor_name = observation_cursor_name
        self.context = dict(context or {})
        self.plan_id = plan_id or f"offensive-plan:{self.engagement_id}"
        self.agent_id = agent_id
        self.clock = clock
        self.llm_proposer = llm_proposer
        self.objective_service = ObjectiveContractService(repository, clock=clock)
        self.graph = RelationshipGraph.load(repository, self.engagement_id, clock=clock)
        self.paths = AttackPathAnalysisService(
            repository, engagement_id=self.engagement_id, clock=clock
        )
        self.generator = StrategyGenerator(
            clock=clock,
            identities=self.identities,
            llm_proposer=llm_proposer,
        )
        self.resolver = CapabilityResolver(
            registry,
            available_identities=self.identities,
            context=self.context,
        )
        self.revisions = StrategyRevisionEngine(
            self.generator, budget=budget or RevisionBudget(), clock=clock
        )
        self.budget = self.revisions.budget
        self._unproductive: dict[str, int] = {}

    # ── metrics ──────────────────────────────────────────────────────────

    def metric(
        self, name: str, value: float = 1.0, *, tags: Mapping[str, Any] | None = None
    ) -> dict[str, Any]:
        try:
            return self.repo.record_metric_event(
                self.engagement_id,
                name,
                float(value),
                tags=dict(tags or {}),
                now=self.clock() if callable(self.clock) else None,
            )
        except Exception:
            return {}

    def _metrics(self) -> list[dict[str, Any]]:
        try:
            return self.repo.list_metric_events(self.engagement_id, limit=5000)
        except Exception:
            return []

    def _metric_count(self, metric: str, *, objective_id: str = "") -> int:
        total = 0
        for event in self._metrics():
            if event.get("metric") != metric:
                continue
            if objective_id and str((event.get("tags") or {}).get("objective_id") or "") != objective_id:
                continue
            total += 1
        return total

    def metrics_summary(self) -> dict[str, Any]:
        """Compute quality-oriented rates from persisted metric events."""
        events = self._metrics()
        counts: dict[str, int] = {}
        learning_values: list[float] = []
        for event in events:
            name = str(event.get("metric") or "")
            if not name:
                continue
            counts[name] = counts.get(name, 0) + 1
            if name == "learning_influence":
                try:
                    learning_values.append(float(event.get("value") or 0.0))
                except (TypeError, ValueError):
                    learning_values.append(0.0)

        def count(name: str) -> int:
            return counts.get(name, 0)

        observations = count("observation_recorded")
        hypotheses = count("hypothesis_generated")
        validated = (
            count("hypothesis_supported")
            + count("hypothesis_refuted")
            + count("hypothesis_inconclusive")
        )
        objectives = count("objective_generated")
        strategies = count("strategy_generated")
        executions = count("strategy_execution")
        resolved = count("capability_resolved")
        unsupported = count("capability_unsupported")
        revisions = count("strategy_revision")
        meaningful = count("strategy_meaningful_revision")
        multi_hop = count("multi_hop_objective")
        multi_hop_verified = count("multi_hop_verified")
        duplicates = count("duplicate_investigation_suppressed")
        verified = count("verification_completed")
        reported = count("verification_to_report")

        def rate(numerator: int, denominator: int) -> float:
            return round(numerator / denominator, 4) if denominator > 0 else 0.0

        capability_total = resolved + unsupported
        return {
            "counts": dict(sorted(counts.items())),
            "observation_to_hypothesis_rate": rate(hypotheses, observations),
            "hypothesis_validation_rate": rate(validated, hypotheses),
            "objective_generation_rate": rate(objectives, observations),
            "strategy_generation_rate": rate(strategies, objectives),
            "strategy_execution_rate": rate(executions, strategies),
            "capability_resolution_rate": rate(resolved, capability_total),
            "unsupported_capability_rate": rate(unsupported, capability_total),
            "strategy_revision_rate": rate(revisions, strategies),
            "meaningful_revision_rate": rate(meaningful, revisions),
            "multi_hop_objective_rate": rate(multi_hop, objectives),
            "multi_hop_verification_rate": rate(multi_hop_verified, multi_hop),
            "duplicate_investigation_rate": rate(duplicates, objectives + duplicates),
            "verification_to_report_success": rate(reported, verified),
            "learning_influence_rate": (
                round(sum(learning_values) / len(learning_values), 4)
                if learning_values
                else 0.0
            ),
            "learning_influence_decisions": len(learning_values),
        }

    # ── observations and graph ──────────────────────────────────────────

    def ingest_observations(
        self,
        observations: Iterable[Any],
        *,
        update_graph: bool = True,
        generate_hypotheses: bool = True,
    ) -> dict[str, Any]:
        incoming = list(observations)
        normalized = normalize_observations(incoming, self.engagement_id)
        stored: list[dict[str, Any]] = []
        for record in normalized:
            existing = self.repo.get_observation(
                self.engagement_id, record["observation_id"]
            )
            payload = {
                key: record[key]
                for key in (
                    "observation_id",
                    "kind",
                    "subject",
                    "target",
                    "source_tool",
                    "action_id",
                    "status_code",
                    "facts",
                    "evidence_ref",
                    "observed_at",
                )
            }
            saved = self.repo.upsert_observation(self.engagement_id, payload)
            stored.append(saved or record)
            if existing is None:
                self.metric(
                    "observation_recorded",
                    tags={"kind": record["kind"], "observation_id": record["observation_id"]},
                )
        if self.observation_store is not None:
            try:
                original_objects = [
                    item
                    for item in incoming
                    if hasattr(item, "kind") and hasattr(item, "engagement_id")
                ]
                if original_objects:
                    self.observation_store.record_many(original_objects)
            except Exception:
                pass
        if update_graph and stored:
            self._update_graph_from_observations(stored)
            for observation in stored:
                self._sync_canonical_observation(observation)
        created_hypotheses: list[dict[str, Any]] = []
        if generate_hypotheses and normalized:
            created_hypotheses = self._process_new_observations()
        if update_graph and created_hypotheses:
            self._sync_canonical_graph(created_hypotheses)
        return {
            "observations": stored,
            "hypotheses_created": created_hypotheses,
        }

    def _process_new_observations(self, *, batch_size: int = 500) -> list[dict[str, Any]]:
        """Incrementally process observations after a persistent keyset cursor.

        A long engagement may hold thousands of observations. Re-reading only
        the oldest page silently hides new evidence; the cursor guarantees each
        stored observation is analyzed once and new ones are never skipped.
        """
        created: list[dict[str, Any]] = []
        cursor = self.repo.get_observation_cursor(
            self.engagement_id, self.observation_cursor_name
        )
        observed_at = str(cursor.get("observed_at") or "")
        observation_id = str(cursor.get("observation_id") or "")
        while True:
            try:
                page = self.repo.list_observations_after(
                    self.engagement_id,
                    observed_at=observed_at,
                    observation_id=observation_id,
                    limit=batch_size,
                )
            except Exception:
                break
            if not page:
                break
            created.extend(self._persist_observation_hypotheses(page))
            last = page[-1]
            observed_at = str(last.get("observed_at") or "")
            observation_id = str(last.get("observation_id") or "")
            try:
                self.repo.set_observation_cursor(
                    self.engagement_id,
                    self.observation_cursor_name,
                    observed_at=observed_at,
                    observation_id=observation_id,
                    now=self.clock() if callable(self.clock) else None,
                )
            except Exception:
                break
            if len(page) < batch_size:
                break
        return created

    def _sync_canonical_graph(
        self, hypotheses: Sequence[Mapping[str, Any]]
    ) -> None:
        """Mirror new investigation hypotheses into the canonical dual graph.

        Best effort: the canonical graph is owned by the dispatcher/activator
        and may be unavailable in a local-only run.
        """
        activator = self.canonical_graph
        if activator is None:
            return
        for hypothesis in hypotheses:
            try:
                activator.record_hypothesis(
                    str(hypothesis.get("hypothesis_id") or ""),
                    str(
                        hypothesis.get("statement")
                        or hypothesis.get("security_question")
                        or ""
                    )[:1000],
                    suggested_objective_ids=list(
                        hypothesis.get("objective_ids") or []
                    ),
                    evidence_refs=list(
                        hypothesis.get("supporting_evidence_refs") or []
                    ),
                )
                self.metric(
                    "canonical_graph_hypothesis_synced",
                    tags={"hypothesis_id": hypothesis.get("hypothesis_id")},
                )
            except Exception as exc:  # noqa: BLE001 - graph mirror is non-fatal
                self.metric(
                    "canonical_graph_sync_error",
                    tags={"hypothesis_id": hypothesis.get("hypothesis_id"), "error": str(exc)[:200]},
                )

    def _sync_canonical_observation(
        self, observation: Mapping[str, Any]
    ) -> None:
        activator = self.canonical_graph
        if activator is None:
            return
        target = str(observation.get("target") or "").strip()
        facts = dict(observation.get("facts") or {})
        evidence_ref = str(observation.get("evidence_ref") or "")
        source = str(observation.get("source_tool") or "observation")
        if target.startswith(("http://", "https://")):
            try:
                activator.record_recon_asset(
                    "endpoint", target, source=source, evidence_ref=evidence_ref
                )
            except Exception:
                pass
        resource = str(
            facts.get("resource") or facts.get("resource_id") or ""
        ).strip()
        if resource:
            try:
                activator.record_recon_asset(
                    "resource", resource, source=source, evidence_ref=evidence_ref
                )
            except Exception:
                pass

    def _persist_observation_hypotheses(
        self, observations: Sequence[Mapping[str, Any]]
    ) -> list[dict[str, Any]]:
        candidates = generate_hypotheses_from_observations(
            observations,
            self.engagement_id,
            context=self._hypothesis_context(),
            llm_proposer=self.llm_proposer,
        )
        created: list[dict[str, Any]] = []
        for candidate in candidates:
            existing = self.repo.find_hypothesis_by_canonical_key(
                self.engagement_id, str(candidate.get("canonical_key") or "")
            )
            if existing is not None:
                if str(existing.get("status") or "") in {"REFUTED", "SUPERSEDED"}:
                    # A rejected hypothesis must not be recreated indefinitely.
                    self.metric(
                        "duplicate_investigation_suppressed",
                        tags={"kind": "hypothesis", "hypothesis_id": existing["hypothesis_id"]},
                    )
                    continue
                merged = dict(existing)
                merged["source_observation_ids"] = _unique(
                    [*(existing.get("source_observation_ids") or []), *(candidate.get("source_observation_ids") or [])]
                )
                merged["supporting_evidence_refs"] = _unique(
                    [*(existing.get("supporting_evidence_refs") or []), *(candidate.get("supporting_evidence_refs") or [])]
                )
                merged["target_entities"] = _unique(
                    [*(existing.get("target_entities") or []), *(candidate.get("target_entities") or [])]
                )
                if (
                    merged["source_observation_ids"] != (existing.get("source_observation_ids") or [])
                    or merged["supporting_evidence_refs"] != (existing.get("supporting_evidence_refs") or [])
                ):
                    self.repo.save_hypothesis(self.engagement_id, merged)
                self.metric(
                    "duplicate_investigation_suppressed",
                    tags={"kind": "hypothesis", "hypothesis_id": existing["hypothesis_id"]},
                )
                continue
            try:
                saved = self.repo.save_hypothesis(self.engagement_id, candidate)
            except Exception:
                continue
            created.append(saved)
            self.metric(
                "hypothesis_generated",
                tags={
                    "hypothesis_id": saved["hypothesis_id"],
                    "family": candidate.get("family") or "",
                },
            )
        return created

    def _hypothesis_context(self) -> dict[str, Any]:
        context = dict(self.context)
        context.setdefault("identities", list(self.identities))
        return context

    def _update_graph_from_observations(
        self, observations: Sequence[Mapping[str, Any]]
    ) -> list[dict[str, Any]]:
        """Persist evidence-backed nodes/edges derived strictly from observations."""
        touched: list[dict[str, Any]] = []
        for obs in observations:
            kind = str(obs.get("kind") or "")
            facts = dict(obs.get("facts") or {})
            evidence = str(obs.get("evidence_ref") or f"observation:{obs.get('observation_id')}")
            origin = str(obs.get("source_tool") or "observation")
            target = str(obs.get("target") or facts.get("endpoint") or "").strip()
            actor = str(
                obs.get("identity")
                or facts.get("identity")
                or facts.get("principal")
                or ""
            ).strip()
            status_code = obs.get("status_code")
            if not isinstance(status_code, int) or isinstance(status_code, bool):
                nested = facts.get("status_code")
                status_code = nested if isinstance(nested, int) and not isinstance(nested, bool) else None
            if kind in {"http_response", "authorization", "identity", "state_transition", "relationship"}:
                endpoint_node = None
                if target and kind != "relationship":
                    endpoint = target if target.startswith(("http://", "https://")) else ""
                    if not endpoint and target.startswith("/"):
                        base = str(self.context.get("target_url") or "")
                        endpoint = urljoin(base, target) if base else target
                    path_key = _path_of(endpoint or target)
                    host = _host_of(endpoint or target) or str(self.context.get("host") or "target")
                    entry = self.graph.add_node(
                        NodeType.ENTRY_POINT,
                        f"entry:{host}",
                        label=f"Entry {host}",
                        metadata={"host": host},
                    )
                    endpoint_node = self.graph.add_node(
                        NodeType.ENDPOINT,
                        f"endpoint:{path_key}",
                        label=f"Endpoint {path_key}",
                        metadata={
                            "url": endpoint or target,
                            "path": path_key,
                            "host": host,
                        },
                    )
                    try:
                        self.graph.add_relationship(
                            entry.node_id,
                            RelationshipType.EXPOSES.value,
                            endpoint_node.node_id,
                            state=RelationshipState.OBSERVED.value,
                            evidence_refs=[evidence],
                            origin=origin,
                            confidence=0.8,
                        )
                    except Exception:
                        pass
                    touched.append(
                        {
                            "observation_id": obs.get("observation_id"),
                            "entry_node": entry.node_id,
                            "endpoint_node": endpoint_node.node_id,
                        }
                    )
                if actor:
                    role = str(facts.get("role") or "").strip()
                    identity_node = self.graph.add_node(
                        NodeType.IDENTITY,
                        f"identity:{actor}",
                        label=actor,
                        metadata={"role": role} if role else {},
                    )
                    if endpoint_node is not None and (
                        kind in {"identity", "authorization", "http_response"}
                        and (status_code is None or status_code < 400 or facts.get("allowed") is True)
                    ):
                        try:
                            self.graph.add_relationship(
                                identity_node.node_id,
                                RelationshipType.AUTHENTICATES_TO.value,
                                endpoint_node.node_id,
                                state=RelationshipState.OBSERVED.value,
                                evidence_refs=[evidence],
                                origin=origin,
                                confidence=0.7,
                            )
                        except Exception:
                            pass
                resource = str(
                    facts.get("resource")
                    or facts.get("resource_id")
                    or facts.get("created_resource")
                    or facts.get("referenced_resource")
                    or ""
                ).strip()
                if resource:
                    owner = str(facts.get("owner") or "").strip()
                    metadata: dict[str, Any] = {"impact": 0.8}
                    if owner:
                        metadata["owner"] = owner
                    existing_resource = self.graph.get_node(
                        self.graph.add_node(
                            NodeType.RESOURCE,
                            f"resource:{resource}",
                            label=f"Resource {resource}",
                        ).node_id
                    )
                    endpoints_meta = list(
                        ((existing_resource.metadata or {}).get("endpoints") or [])
                        if existing_resource is not None
                        else []
                    )
                    if endpoint_node is not None:
                        endpoint_key = (
                            endpoint_node.canonical_key
                            or endpoint_node.node_id
                        )
                        if endpoint_key not in endpoints_meta:
                            endpoints_meta.append(endpoint_key)
                    if endpoints_meta:
                        metadata["endpoints"] = sorted(_unique(endpoints_meta))
                    resource_node = self.graph.add_node(
                        NodeType.RESOURCE,
                        f"resource:{resource}",
                        label=f"Resource {resource}",
                        metadata=metadata,
                    )
                    if endpoint_node is not None:
                        try:
                            self.graph.add_relationship(
                                endpoint_node.node_id,
                                RelationshipType.CONTAINS.value,
                                resource_node.node_id,
                                state=RelationshipState.OBSERVED.value,
                                evidence_refs=[evidence],
                                origin=origin,
                                confidence=0.75,
                            )
                        except Exception:
                            pass
                    allowed = status_code is not None and status_code < 400
                    if kind == "authorization" and isinstance(facts.get("allowed"), bool):
                        allowed = bool(facts.get("allowed"))
                    if actor and allowed:
                        try:
                            identity_node = self.graph.add_node(
                                NodeType.IDENTITY, f"identity:{actor}"
                            )
                            self.graph.add_relationship(
                                identity_node.node_id,
                                RelationshipType.CAN_ACCESS.value,
                                resource_node.node_id,
                                state=RelationshipState.OBSERVED.value,
                                evidence_refs=[evidence],
                                origin=origin,
                                confidence=0.65,
                            )
                        except Exception:
                            pass
                    if owner:
                        try:
                            owner_node = self.graph.add_node(
                                NodeType.IDENTITY, f"identity:{owner}"
                            )
                            self.graph.add_relationship(
                                owner_node.node_id,
                                RelationshipType.CONTROLS.value,
                                resource_node.node_id,
                                state=RelationshipState.OBSERVED.value,
                                evidence_refs=[evidence],
                                origin=origin,
                                confidence=0.75,
                            )
                        except Exception:
                            pass
                    touched.append(
                        {
                            "observation_id": obs.get("observation_id"),
                            "resource_node": resource_node.node_id,
                        }
                    )
            if kind == "relationship":
                source_key = str(facts.get("source") or "").strip()
                target_key = str(facts.get("target") or "").strip()
                rel_type = str(facts.get("relationship_type") or "").strip().upper()
                rel_type = _RELATIONSHIP_ALIASES.get(rel_type, rel_type)
                if not source_key or not target_key or not rel_type:
                    continue
                valid_types = {item.value for item in RelationshipType}
                if rel_type not in valid_types:
                    continue
                source_node = self._node_for_reference(source_key)
                target_node = self._node_for_reference(target_key)
                if source_node.node_id == target_node.node_id:
                    continue
                state = str(facts.get("state") or "OBSERVED").upper()
                if state not in {item.value for item in RelationshipState}:
                    state = RelationshipState.OBSERVED.value
                if state == RelationshipState.CONFIRMED.value:
                    # Confidence or tool claims never promote to CONFIRMED here.
                    state = RelationshipState.OBSERVED.value
                try:
                    rel = self.graph.add_relationship(
                        source_node.node_id,
                        rel_type,
                        target_node.node_id,
                        state=state,
                        evidence_refs=[evidence],
                        origin=origin,
                        confidence=_clamp(facts.get("confidence", 0.7), 0.7),
                    )
                    touched.append(
                        {
                            "observation_id": obs.get("observation_id"),
                            "relationship_id": rel.relationship_id,
                        }
                    )
                except Exception:
                    continue
        return touched

    def _node_for_reference(self, reference: str):
        key = str(reference or "").strip()
        prefix = key.split(":", 1)[0].lower() if ":" in key else ""
        node_type = _NODE_PREFIX_TO_TYPE.get(prefix)
        if node_type is None:
            if key.startswith(("http://", "https://")):
                node_type = NodeType.ENDPOINT.value
                key = f"endpoint:{_path_of(key)}"
            elif key.startswith("/"):
                node_type = NodeType.ENDPOINT.value
                key = f"endpoint:{key}"
            else:
                node_type = NodeType.ASSET.value
        return self.graph.add_node(node_type, key, label=key)

    # ── objectives ───────────────────────────────────────────────────────

    def _new_objective_id(self, canonical_key: str) -> str:
        return "objective:" + _digest(self.engagement_id, canonical_key)

    def _existing_objective_for_key(
        self, canonical_key: str
    ) -> tuple[dict[str, Any] | None, bool]:
        rows = self.repo.find_objectives_by_canonical_key(
            self.engagement_id, canonical_key
        )
        if not rows:
            return None, False
        active = [
            row for row in rows if row.get("status") not in RESOLVED_OBJECTIVE_STATUSES
        ]
        if active:
            return active[0], True
        # Resolved (completed/refuted/cancelled/superseded) objectives are not
        # recreated indefinitely; the caller records the duplicate.
        return None, True

    def _insert_objective(
        self,
        *,
        objective_type: str,
        title: str,
        statement: str,
        security_question: str,
        rationale: str,
        target_refs: Sequence[str],
        canonical_key: str,
        hypothesis_ids: Sequence[str] = (),
        source_observation_ids: Sequence[str] = (),
        supporting_evidence_refs: Sequence[str] = (),
        success_criteria: Sequence[str] = (),
        disconfirming_criteria: Sequence[str] = (),
        required_capabilities: Sequence[str] = (),
        priority: float = 0.5,
        confidence: float = 0.5,
        provenance: Mapping[str, Any] | None = None,
        candidate_path_refs: Sequence[str] = (),
        prerequisites: Mapping[str, Any] | None = None,
        created_by: str = "deterministic",
    ) -> dict[str, Any] | None:
        targets = _unique(target_refs)
        if not targets:
            targets = [f"objective:{canonical_key[-12:]}"]
        objective_id = self._new_objective_id(canonical_key)
        contract = ObjectiveContract.from_dict(
            {
                "objective_id": objective_id,
                "engagement_id": self.engagement_id,
                "plan_id": self.plan_id,
                "title": title[:240] or statement[:240],
                "description": statement,
                "objective_type": objective_type,
                "target_refs": targets,
                "hypothesis_refs": list(_unique(hypothesis_ids)),
                "dependencies": [],
                "prerequisites": dict(prerequisites or {}),
                "required_capabilities": list(_unique(required_capabilities)),
                "policy_requirements": {},
                "completion_contract": {
                    "contract_version": 1,
                    "all_conditions_required": False,
                    "conditions": [
                        {
                            "type": "evidence_exists",
                            "evidence_type": "observation",
                            "required": True,
                        }
                    ],
                },
                "evidence_requirements": [
                    {"evidence_type": "observation", "required": True}
                ],
                "priority": _clamp(priority),
                "confidence": _clamp(confidence),
                "status": ObjectiveStatus.PROPOSED.value,
                "retry_policy": dict(DEFAULT_RETRY_POLICY),
                "provenance": dict(provenance or {}),
                "candidate_path_refs": list(_unique(candidate_path_refs)),
                "canonical_key": canonical_key,
                "statement": statement,
                "security_question": security_question,
                "rationale": rationale,
                "source_observation_ids": list(_unique(source_observation_ids)),
                "source_hypothesis_ids": list(_unique(hypothesis_ids)),
                "supporting_evidence_refs": list(_unique(supporting_evidence_refs)),
                "related_objective_ids": [],
                "success_criteria": list(_unique(success_criteria)),
                "disconfirming_criteria": list(_unique(disconfirming_criteria)),
                "created_by": created_by,
            }
        )
        try:
            row = self.objective_service.create(contract)
        except (ObjectiveContractError, RepositoryValidationError, ValueError, OptimisticConcurrencyError) as exc:
            # Expected proposal conflict/duplicate: reuse an existing objective
            # for the same canonical key, or record the rejected proposal.
            existing = self.repo.get_objective(self.engagement_id, objective_id)
            if existing is not None:
                return existing
            matches = self.repo.find_objectives_by_canonical_key(
                self.engagement_id, canonical_key
            )
            if matches:
                return matches[0]
            self.metric(
                "objective_proposal_rejected",
                tags={"canonical_key": canonical_key, "error": str(exc)[:200]},
            )
            return None
        except Exception as exc:  # unexpected persistence failure is never swallowed
            self.metric(
                "objective_persistence_error",
                tags={"canonical_key": canonical_key, "error": str(exc)[:200]},
            )
            raise
        # Proposed -> Ready only when the typed prerequisite evaluator confirms
        # every declared prerequisite. Otherwise the objective is preserved as
        # BLOCKED with explicit blockers.
        blockers = self.objective_service.readiness_blockers(
            self.engagement_id,
            objective_id,
            prerequisite_context=self._prerequisite_context(),
        )
        try:
            if blockers:
                # Persist blockers but do not skip the prerequisite gate: the
                # objective stays PROPOSED until the typed evaluator passes.
                row = self.repo.update_objective(
                    self.engagement_id,
                    objective_id,
                    {"blocking_reasons": blockers},
                )
            else:
                row = self.objective_service.transition(
                    self.engagement_id,
                    objective_id,
                    ObjectiveStatus.READY,
                    expected_version=row["version"],
                    prerequisites_satisfied=True,
                    reason="declared prerequisites evaluated as satisfied; ready for strategy generation",
                )
        except Exception as exc:
            self.metric(
                "objective_transition_error",
                tags={"objective_id": objective_id, "error": str(exc)[:200]},
            )
            refreshed = self.repo.get_objective(self.engagement_id, objective_id)
            row = refreshed or row
        return row

    def _available_capabilities(self) -> list[str]:
        capabilities: list[str] = []
        if self.registry is not None:
            try:
                for item in self.registry.list_tools() or []:
                    if not isinstance(item, Mapping):
                        continue
                    name = str(item.get("name") or "").strip()
                    if name:
                        capabilities.append(name)
                    declared = item.get("capabilities") or []
                    if isinstance(declared, str):
                        declared = [declared]
                    capabilities.extend(
                        str(cap) for cap in declared if str(cap).strip()
                    )
            except Exception:
                pass
        return _unique(capabilities)

    def _prerequisite_context(self) -> dict[str, Any]:
        facts: dict[str, Any] = {}
        for identity in self.identities:
            facts[f"identity:{identity.lower()}"] = True
        if self.identities:
            facts["owner_established"] = bool(
                self.context.get("owner_identity") or self.identities[0]
            )
        owner = str(self.context.get("owner_identity") or "").strip()
        if owner:
            facts[f"identity:{owner.lower()}"] = True
        evidence_types: set[str] = set(
            _unique(self.context.get("evidence_types") or [])
        )
        try:
            if self.repo.list_observations(self.engagement_id, limit=1):
                evidence_types.add("observation")
        except Exception:
            pass
        completed: list[str] = []
        try:
            completed = [
                str(row.get("objective_id"))
                for row in self.repo.list_objectives(self.engagement_id)
                if row.get("status") == ObjectiveStatus.COMPLETED.value
            ]
        except Exception:
            pass
        conditions = self.context.get("conditions") or {}
        if not isinstance(conditions, Mapping):
            conditions = {str(item): True for item in conditions}
        return {
            "facts": facts,
            "evidence_types": sorted(evidence_types),
            "capabilities": self._available_capabilities(),
            "completed_objectives": completed,
            "conditions": dict(conditions),
            "policy_satisfied": dict(self.context.get("policy_satisfied") or {}),
        }

    @staticmethod
    def _identity_prerequisites(owner: str = "", actor: str = "") -> dict[str, Any]:
        requirements: list[dict[str, Any]] = []
        if owner:
            requirements.append(
                {"type": "fact", "key": f"identity:{owner.lower()}"}
            )
            requirements.append({"type": "fact", "key": "owner_established"})
        if actor:
            requirements.append(
                {"type": "fact", "key": f"identity:{actor.lower()}"}
            )
        if not requirements:
            return {}
        return {"all": requirements}

    def _hypothesis_target_context(
        self, hypothesis: Mapping[str, Any]
    ) -> dict[str, str]:
        """Extract owner/actor/resource that the hypothesis observations name."""
        owners: list[str] = []
        actors: list[str] = []
        resources: list[str] = []
        for observation_id in hypothesis.get("source_observation_ids") or []:
            observation = self.repo.get_observation(
                self.engagement_id, str(observation_id)
            )
            if observation is None:
                continue
            facts = dict(observation.get("facts") or {})
            for key in ("owner", "resource_owner"):
                value = str(facts.get(key) or "").strip()
                if value:
                    owners.append(value)
            for key in ("identity", "principal", "actor"):
                value = str(facts.get(key) or "").strip()
                if value:
                    actors.append(value)
            for key in ("resource", "resource_id", "created_resource", "referenced_resource"):
                value = str(facts.get(key) or "").strip()
                if value:
                    resources.append(value)
        owner = owners[0] if owners else ""
        actor = next((item for item in actors if item != owner), "")
        if not owner and len(actors) > 1:
            owner, actor = actors[0], actors[1]
        if not owner:
            owner = str(self.context.get("owner_identity") or "").strip()
        if not actor and self.identities:
            actor = next((item for item in self.identities if item != owner), "")
        return {
            "owner": owner,
            "actor": actor,
            "resource": resources[0] if resources else "",
        }

    def create_objectives_from_hypotheses(
        self, hypotheses: Sequence[Mapping[str, Any]] | None = None
    ) -> list[dict[str, Any]]:
        if hypotheses is None:
            hypotheses = self.repo.list_hypotheses(self.engagement_id, limit=500)
        created: list[dict[str, Any]] = []
        for hypothesis in hypotheses:
            if str(hypothesis.get("status") or "") in {"REFUTED", "SUPERSEDED"}:
                continue
            existing_links = [
                objective_id
                for objective_id in (hypothesis.get("objective_ids") or [])
                if self.repo.get_objective(self.engagement_id, objective_id) is not None
            ]
            if existing_links:
                continue
            targets = list(hypothesis.get("target_entities") or [])
            canonical_key = canonical_objective_key(
                engagement_id=self.engagement_id,
                objective_type="hypothesis_test",
                target_refs=targets or [str(hypothesis.get("hypothesis_id") or "")],
                title=str(hypothesis.get("security_question") or hypothesis.get("statement") or ""),
                condition_key=str(hypothesis.get("hypothesis_id") or ""),
                capability="",
            )
            existing, duplicate = self._existing_objective_for_key(canonical_key)
            if existing is None and duplicate:
                self.metric(
                    "duplicate_investigation_suppressed",
                    tags={
                        "kind": "hypothesis_objective",
                        "canonical_key": canonical_key,
                        "hypothesis_id": hypothesis.get("hypothesis_id"),
                    },
                )
                continue
            if existing is not None:
                self._link_hypothesis_objective(hypothesis, existing["objective_id"])
                self.metric(
                    "duplicate_investigation_suppressed",
                    tags={
                        "kind": "hypothesis_objective",
                        "objective_id": existing["objective_id"],
                    },
                )
                continue
            question = str(
                hypothesis.get("security_question")
                or hypothesis.get("statement")
                or "What security behavior explains the observed evidence?"
            )
            statement = str(
                hypothesis.get("statement")
                or hypothesis.get("description")
                or question
            )
            target_context = self._hypothesis_target_context(hypothesis)
            row = self._insert_objective(
                objective_type="hypothesis_test",
                title=question,
                statement=statement,
                security_question=question,
                rationale=str(hypothesis.get("explanation") or statement),
                target_refs=targets,
                canonical_key=canonical_key,
                hypothesis_ids=[str(hypothesis.get("hypothesis_id") or "")],
                source_observation_ids=list(
                    hypothesis.get("source_observation_ids") or []
                ),
                supporting_evidence_refs=list(
                    hypothesis.get("supporting_evidence_refs") or []
                ),
                success_criteria=list(hypothesis.get("supporting_criteria") or []),
                disconfirming_criteria=list(
                    hypothesis.get("disconfirming_criteria") or []
                ),
                required_capabilities=["http_request", "authorization_test"],
                priority=_clamp(0.45 + 0.35 * _clamp(hypothesis.get("confidence"), 0.5)),
                confidence=_clamp(hypothesis.get("confidence"), 0.5),
                prerequisites=self._identity_prerequisites(
                    target_context["owner"], target_context["actor"]
                ),
                provenance={
                    "source": "observation_hypothesis",
                    "hypothesis_id": hypothesis.get("hypothesis_id"),
                    "family": hypothesis.get("family") or "",
                    "observation_ids": list(
                        hypothesis.get("source_observation_ids") or []
                    ),
                    "owner": target_context["owner"],
                    "actor": target_context["actor"],
                    "resource": target_context["resource"],
                },
                created_by="observation_hypothesis_engine",
            )
            if row is None:
                continue
            saved = self.repo.get_objective(self.engagement_id, row["objective_id"])
            row = saved or row
            self._link_hypothesis_objective(hypothesis, row["objective_id"])
            created.append(row)
            self.metric(
                "objective_generated",
                tags={
                    "objective_id": row["objective_id"],
                    "source": "observation_hypothesis",
                    "objective_type": "hypothesis_test",
                },
            )
        return created

    def _link_hypothesis_objective(
        self, hypothesis: Mapping[str, Any], objective_id: str
    ) -> None:
        updated = dict(hypothesis)
        updated["objective_ids"] = _unique(
            [*(hypothesis.get("objective_ids") or []), objective_id]
        )
        if str(updated.get("status") or "") == "PROPOSED":
            updated["status"] = "ACTIVE"
        updated["updated_at"] = _now_iso()
        try:
            self.repo.save_hypothesis(self.engagement_id, updated)
        except Exception:
            pass

    def _node_label(self, node_id: str) -> str:
        node = self.graph.get_node(node_id)
        if node is None:
            return node_id
        return node.canonical_key or node.label or node_id

    def analyze_graph(self) -> dict[str, Any]:
        """Run the existing attack-path analysis and create objectives from paths."""
        if not self.graph.relationships:
            return {"paths": [], "objectives": []}
        entry_nodes = [
            node.node_id for node in self.graph.nodes_of_type(NodeType.ENTRY_POINT)
        ]
        identity_nodes = [
            node.node_id for node in self.graph.nodes_of_type(NodeType.IDENTITY)
        ]
        resource_nodes = [
            node.node_id for node in self.graph.nodes_of_type(NodeType.RESOURCE)
        ]
        objective_nodes = [
            node.node_id for node in self.graph.nodes_of_type(NodeType.OBJECTIVE)
        ]
        sources = _unique(entry_nodes + identity_nodes)
        targets = resource_nodes or objective_nodes
        if not sources or not targets:
            return {"paths": [], "objectives": []}
        search_context: dict[str, Any] = {}
        if self.context.get("access_grants"):
            search_context["access_grants"] = self.context["access_grants"]
        result = self.paths.discover_and_persist(
            self.graph,
            sources=sources,
            targets=targets,
            context=search_context,
            max_depth=int(self.context.get("max_path_depth", 4)),
            max_paths=int(self.context.get("max_paths", 30)),
        )
        rows = list(result.get("paths") or [])
        for row in rows:
            feasibility = str(row.get("feasibility_state") or "")
            if feasibility in {
                FeasibilityState.CONTRADICTED.value,
                FeasibilityState.STALE.value,
                FeasibilityState.VERIFIED.value,
            }:
                continue
            sequence = list(row.get("node_sequence") or [])
            if len(sequence) < 3:
                continue
            if not self._path_has_security_meaning(sequence, row):
                continue
        ranked = sorted(
            (
                row
                for row in rows
                if str(row.get("feasibility_state") or "")
                not in {
                    FeasibilityState.CONTRADICTED.value,
                    FeasibilityState.STALE.value,
                    FeasibilityState.VERIFIED.value,
                }
                and len(list(row.get("node_sequence") or [])) >= 3
                and self._path_has_security_meaning(
                    list(row.get("node_sequence") or []), row
                )
            ),
            key=lambda row: (
                -self._path_specificity(list(row.get("node_sequence") or [])),
                -float(row.get("impact") or 0.0),
                -float(row.get("confidence") or 0.0),
                str(row.get("path_id") or ""),
            ),
        )[: int(self.context.get("max_path_objectives", 8))]
        created: list[dict[str, Any]] = []
        for row in ranked:
            objective = self._objective_from_path(row)
            if objective is not None:
                created.append(objective)
        return {"paths": rows, "objectives": created}

    def _path_specificity(self, sequence: Sequence[str]) -> int:
        nodes = [self.graph.get_node(node_id) for node_id in sequence]
        identities = [node for node in nodes if node is not None and node.node_type == NodeType.IDENTITY.value]
        resources = [node for node in nodes if node is not None and node.node_type == NodeType.RESOURCE.value]
        if identities and resources:
            owner = str((resources[0].metadata or {}).get("owner") or "")
            actors = [
                node.canonical_key.removeprefix("identity:")
                for node in identities
                if node is not None and node.canonical_key.removeprefix("identity:") != owner
            ]
            if owner and actors:
                return 3
            return 2
        if resources:
            endpoints = (resources[0].metadata or {}).get("endpoints") or []
            if len(endpoints) >= 2:
                return 2
        return 1

    def _path_has_security_meaning(
        self, sequence: Sequence[str], row: Mapping[str, Any]
    ) -> bool:
        types = {
            self.graph.get_node(node_id).node_type
            for node_id in sequence
            if self.graph.get_node(node_id) is not None
        }
        if NodeType.IDENTITY.value in types and NodeType.RESOURCE.value in types:
            return True
        if len([item for item in sequence if self.graph.get_node(item) is not None]) >= 3:
            # Entry -> endpoint -> resource is meaningful when the path has a
            # missing or unknown condition or an observed access edge.
            if NodeType.RESOURCE.value in types:
                return True
            details = row.get("condition_details") or row.get("conditions") or []
            if any(
                str(item.get("status") or "").upper() == "UNKNOWN"
                for item in details
                if isinstance(item, Mapping)
            ):
                return True
        return False

    def _objective_from_path(self, path: Mapping[str, Any]) -> dict[str, Any] | None:
        path_id = str(path.get("path_id") or "")
        sequence = [str(item) for item in (path.get("node_sequence") or [])]
        if not path_id or len(sequence) < 3:
            return None
        nodes = [self.graph.get_node(node_id) for node_id in sequence]
        if any(node is None for node in nodes):
            return None
        canonical_refs = _unique(
            node.canonical_key or node.node_id for node in nodes if node is not None
        )
        canonical_key = canonical_objective_key(
            engagement_id=self.engagement_id,
            objective_type="attack_path_prerequisite",
            target_refs=canonical_refs,
            title=f"Investigate candidate path {path.get('source_node')}->{path.get('target_node')}",
            condition_key=path_id,
            capability="",
        )
        existing, duplicate = self._existing_objective_for_key(canonical_key)
        if existing is None and duplicate:
            self.metric(
                "duplicate_investigation_suppressed",
                tags={"kind": "graph_objective", "path_id": path_id},
            )
            return None
        if existing is not None:
            try:
                self.repo.link_path_objective(
                    self.engagement_id,
                    path_id,
                    existing["objective_id"],
                    reason="path analysis linked objective",
                )
            except Exception:
                pass
            self.metric(
                "duplicate_investigation_suppressed",
                tags={"kind": "graph_objective", "objective_id": existing["objective_id"]},
            )
            return None
        identity_nodes = [
            node for node in nodes if node is not None and node.node_type == NodeType.IDENTITY.value
        ]
        resource_nodes = [
            node for node in nodes if node is not None and node.node_type == NodeType.RESOURCE.value
        ]
        endpoint_nodes = [
            node for node in nodes if node is not None and node.node_type == NodeType.ENDPOINT.value
        ]
        owner = ""
        if resource_nodes:
            owner = str((resource_nodes[0].metadata or {}).get("owner") or "")
            endpoints_meta = (resource_nodes[0].metadata or {}).get("endpoints") or []
        else:
            endpoints_meta = []
        resource_name = (
            resource_nodes[0].canonical_key.removeprefix("resource:")
            if resource_nodes
            else self._node_label(sequence[-1])
        )
        actor_candidates = [
            node.canonical_key.removeprefix("identity:")
            for node in identity_nodes
            if node is not None
            and node.canonical_key.removeprefix("identity:") != owner
        ]
        actor = actor_candidates[0] if actor_candidates else ""
        if owner and actor:
            question = (
                f"Can identity {actor} act on resource {resource_name} owned by {owner} "
                f"along the observed path {' -> '.join(canonical_refs)}?"
            )
            statement = (
                f"Test whether the path from {actor} through the observed endpoint reaches "
                f"resource {resource_name} beyond the authorization boundary intended for {owner}."
            )
            success_criteria = (
                f"{actor} can read or change resource {resource_name}",
                f"an owner control confirms {owner} is the legitimate resource owner",
            )
            disconfirming_criteria = (
                f"{actor} receives the same denial as an unauthorized control",
                "the path only proves connectivity with no security-relevant effect",
            )
        elif len(set(_unique(endpoints_meta)) | {n.canonical_key for n in endpoint_nodes if n}) >= 2:
            endpoints = _unique(
                [*endpoints_meta, *(n.canonical_key for n in endpoint_nodes if n)]
            )
            question = (
                f"Can operations across endpoints {', '.join(endpoints[:2])} be combined "
                f"into an unauthorized workflow on resource {resource_name}?"
            )
            statement = (
                f"Test whether {endpoints[0]} and {endpoints[1]} can be composed to act on "
                f"shared resource {resource_name} without enforcing ownership or role boundaries."
            )
            success_criteria = (
                f"the combined sequence changes or exposes resource {resource_name} for an unauthorized identity",
            )
            disconfirming_criteria = (
                "the second endpoint enforces ownership and authorization for the same resource",
            )
        else:
            label_path = " -> ".join(canonical_refs)
            question = (
                f"Does the candidate multi-hop path {label_path} reach {resource_name or sequence[-1]} "
                "without enforcing the expected authorization boundary?"
            )
            statement = (
                f"The graph reports an evidence-backed candidate path {label_path}. "
                "Connectivity alone is not exploitability; test whether the path is authorized."
            )
            success_criteria = (
                "an unauthorized identity reaches the target through the path",
                "an authorized control confirms the protected behavior",
            )
            disconfirming_criteria = (
                "the path is explained by documented authorization",
                "the target denies access along the path",
            )
        opportunities = missing_evidence_opportunities(path)
        capabilities = _unique(
            capability
            for opportunity in opportunities
            for capability in (opportunity.get("required_capabilities") or [])
        ) or ["http_request", "authorization_test"]
        impact = _clamp(path.get("impact"), 0.5)
        confidence = _clamp(path.get("confidence"), 0.5)
        provenance = {
            "source": "attack_path",
            "path_id": path_id,
            "node_sequence": sequence,
            "edge_sequence": list(path.get("edge_sequence") or []),
            "feasibility_state": path.get("feasibility_state"),
            "missing_evidence": opportunities[:5],
            "owner": owner,
            "actor": actor,
            "resource": resource_name,
        }
        row = self._insert_objective(
            objective_type="attack_path_prerequisite",
            title=question,
            statement=statement,
            security_question=question,
            rationale=(
                "Discovered by live relationship-graph path analysis. "
                f"Path feasibility is {path.get('feasibility_state')} with "
                f"{len(path.get('unknown_conditions') or [])} unknown condition(s); "
                "this is an investigation opportunity, not proof of exploitability."
            ),
            target_refs=canonical_refs,
            canonical_key=canonical_key,
            supporting_evidence_refs=list(path.get("evidence_refs") or []),
            success_criteria=success_criteria,
            disconfirming_criteria=disconfirming_criteria,
            required_capabilities=capabilities,
            priority=_clamp(
                0.45
                + 0.35 * impact
                + 0.2 * confidence
                + (0.1 if owner and actor else 0.0)
            ),
            confidence=confidence,
            prerequisites=self._identity_prerequisites(owner, actor),
            provenance=provenance,
            candidate_path_refs=[path_id],
            created_by="graph_reasoning",
        )
        if row is None:
            return None
        saved = self.repo.get_objective(self.engagement_id, row["objective_id"])
        row = saved or row
        try:
            self.repo.link_path_objective(
                self.engagement_id,
                path_id,
                row["objective_id"],
                reason="multi-hop candidate becomes an investigation objective",
            )
        except Exception:
            pass
        self.metric(
            "objective_generated",
            tags={
                "objective_id": row["objective_id"],
                "source": "attack_path",
                "objective_type": "attack_path_prerequisite",
            },
        )
        if len(sequence) >= 3:
            self.metric(
                "multi_hop_objective",
                tags={"objective_id": row["objective_id"], "path_id": path_id},
            )
        return row

    # ── learning influence ───────────────────────────────────────────────

    def _available_tool_names(self) -> list[str]:
        if self.registry is None:
            return []
        try:
            return [
                str(item.get("name"))
                for item in (self.registry.list_tools() or [])
                if isinstance(item, Mapping) and item.get("name")
            ]
        except Exception:
            return []

    def _recall_learning(
        self, objective: Mapping[str, Any], hypotheses: Sequence[Mapping[str, Any]]
    ) -> dict[str, Any]:
        question = str(
            objective.get("security_question")
            or objective.get("statement")
            or objective.get("title")
            or ""
        )
        learning: dict[str, Any] = {
            "spec": {
                "recalled": False,
                "applied": False,
                "ids": [],
                "preferred_tools": [],
                "prerequisites": [],
                "notes": [],
                "reason": "",
            },
            "incremental": {
                "recalled": False,
                "applied": False,
                "ids": [],
                "preferred_tools": [],
                "avoid_tools": [],
                "preferred_capabilities": [],
                "prerequisites": [],
                "notes": [],
                "reason": "",
            },
            "preferred_tools": [],
            "avoid_tools": [],
            "preferred_capabilities": [],
            "prerequisites": [],
            "priority_delta": 0.0,
            "confidence_delta": 0.0,
            "changed": False,
        }
        available_tools = self._available_tool_names()
        if self.spec_service is not None:
            try:
                from spec.models import EnvironmentProfile

                environment = None
                if isinstance(self.context.get("environment"), Mapping):
                    environment = EnvironmentProfile.from_dict(
                        dict(self.context["environment"])
                    )
                elif isinstance(self.context.get("environment"), EnvironmentProfile):
                    environment = self.context["environment"]
                recall = self.spec_service.recall_for_objective(
                    question,
                    environment=environment,
                    available_tools=available_tools or None,
                    engagement_id=self.engagement_id,
                    limit=int(self.context.get("spec_recall_limit", 3)),
                )
                applicable = list(getattr(recall, "applicable", []) or [])
                spec = learning["spec"]
                spec["reason"] = str(getattr(recall, "reason", "") or "")
                matches = list(getattr(recall, "matches", []) or [])
                spec["recalled"] = bool(matches or applicable)
                if applicable:
                    ids: list[str] = []
                    tools: list[str] = []
                    prerequisites: list[str] = []
                    for match in applicable:
                        record = getattr(match, "record", None)
                        if record is None:
                            continue
                        ids.append(str(getattr(record, "experience_id", "") or ""))
                        tools.extend(
                            str(item)
                            for item in (getattr(record, "tool_sequence", []) or [])
                            if str(item).strip()
                        )
                        environment_profile = getattr(record, "environment", None)
                        if environment_profile is not None:
                            prerequisites.extend(
                                str(item)
                                for item in (
                                    getattr(environment_profile, "prerequisites", []) or []
                                )
                                if str(item).strip()
                            )
                    ids = _unique(ids)
                    prefer = _unique(
                        item for item in tools if not available_tools or item in available_tools
                    )
                    prereqs = _unique(prerequisites)
                    spec["ids"] = ids
                    spec["preferred_tools"] = prefer
                    spec["prerequisites"] = prereqs
                    if ids or prefer or prereqs:
                        spec["applied"] = True
                        spec["notes"].append(
                            "SPEC recalled verified within-engagement experience: "
                            + (", ".join(ids[:3]) or "applicable record")
                        )
                        learning["preferred_tools"].extend(prefer)
                        learning["prerequisites"].extend(prereqs)
                        learning["priority_delta"] += 0.12
                        learning["confidence_delta"] += 0.05
                self.metric(
                    "learning_evaluated",
                    tags={"source": "spec", "objective_id": objective.get("objective_id")},
                )
                self.metric(
                    "learning_influence",
                    1.0 if spec["applied"] else 0.0,
                    tags={
                        "source": "spec",
                        "objective_id": objective.get("objective_id"),
                        "ids": spec["ids"],
                        "changed": spec["applied"],
                    },
                )
            except Exception as exc:
                learning["spec"]["reason"] = f"SPEC recall unavailable: {exc}"
        if self.incremental_intelligence is not None:
            try:
                retrieval = self.incremental_intelligence.retrieve(
                    self.engagement_id,
                    objective=question,
                    context=self.context.get("context_profile") or {},
                    available_tools=available_tools or None,
                    limit=int(self.context.get("incremental_recall_limit", 3)),
                    purpose="strategy_generation",
                    record_usage=True,
                )
                inc = learning["incremental"]
                inc["reason"] = str(getattr(retrieval, "reason", "") or "")
                if getattr(retrieval, "authorized", False) and getattr(
                    retrieval, "available", False
                ):
                    recommendations = list(
                        getattr(retrieval, "recommendations", []) or []
                    )
                    avoid = list(getattr(retrieval, "avoid", []) or [])
                    inc["recalled"] = bool(recommendations or avoid)
                    if recommendations:
                        ids = [
                            str(item.record.intelligence_id)
                            for item in recommendations
                            if getattr(item, "record", None) is not None
                        ]
                        preferred_tools = _unique(
                            tool
                            for tool in (getattr(retrieval, "recommended_tools", lambda: [])() or [])
                            if not available_tools or tool in available_tools
                        )
                        prerequisites: list[str] = []
                        preferred_caps: list[str] = []
                        for evaluation in recommendations:
                            record = evaluation.record
                            for step in getattr(record, "steps", []) or []:
                                if not isinstance(step, Mapping):
                                    continue
                                for key in ("prerequisites", "required_prerequisites"):
                                    value = step.get(key)
                                    if isinstance(value, str):
                                        prerequisites.append(value)
                                    elif isinstance(value, (list, tuple)):
                                        prerequisites.extend(str(v) for v in value)
                                if step.get("capability"):
                                    preferred_caps.append(str(step["capability"]))
                        inc["ids"] = ids
                        inc["preferred_tools"] = preferred_tools
                        inc["prerequisites"] = _unique(prerequisites)
                        inc["preferred_capabilities"] = _unique(preferred_caps)
                        valid_avoid = [
                            item
                            for item in avoid
                            if getattr(item, "record", None) is not None
                        ]
                        avoid_tools = _unique(
                            tool
                            for tool in (getattr(retrieval, "ineffective_tools", lambda: [])() or [])
                        )
                        inc["avoid_tools"] = avoid_tools
                        inc["notes"].append(
                            "Incremental Intelligence recalled previously verified angle(s): "
                            + ", ".join(ids[:3])
                        )
                        inc["applied"] = bool(
                            inc["preferred_tools"]
                            or inc["avoid_tools"]
                            or inc["prerequisites"]
                            or inc["preferred_capabilities"]
                        )
                        learning["preferred_tools"].extend(preferred_tools)
                        learning["avoid_tools"].extend(avoid_tools)
                        learning["preferred_capabilities"].extend(preferred_caps)
                        learning["prerequisites"].extend(inc["prerequisites"])
                        learning["priority_delta"] += 0.10
                        learning["confidence_delta"] += 0.05
                        # Mark the top recommendation as actually applied, not
                        # merely retrieved, so decision provenance is explicit.
                        if inc["applied"] and hasattr(
                            self.incremental_intelligence, "record_usage"
                        ):
                            try:
                                self.incremental_intelligence.record_usage(
                                    self.engagement_id,
                                    ids[0],
                                    decision="applied",
                                    purpose="strategy_generation",
                                    objective=question,
                                    detail={
                                        "preferred_tools": preferred_tools,
                                        "avoid_tools": inc["avoid_tools"],
                                        "objective_id": objective.get("objective_id"),
                                    },
                                )
                            except Exception:
                                pass
                    elif avoid:
                        ids = [
                            str(item.record.intelligence_id)
                            for item in avoid
                            if getattr(item, "record", None) is not None
                        ]
                        avoid_tools = _unique(
                            tool
                            for tool in (getattr(retrieval, "ineffective_tools", lambda: [])() or [])
                        )
                        inc["ids"] = ids
                        inc["avoid_tools"] = avoid_tools
                        inc["applied"] = bool(avoid_tools)
                        inc["notes"].append(
                            "Incremental Intelligence flagged previously ineffective approach(es): "
                            + (", ".join(avoid_tools) or ", ".join(ids[:3]))
                        )
                        learning["avoid_tools"].extend(avoid_tools)
                        learning["priority_delta"] -= 0.05
                learning["preferred_tools"] = _unique(learning["preferred_tools"])
                learning["avoid_tools"] = _unique(learning["avoid_tools"])
                learning["preferred_capabilities"] = _unique(
                    learning["preferred_capabilities"]
                )
                learning["prerequisites"] = _unique(learning["prerequisites"])
                self.metric(
                    "learning_evaluated",
                    tags={"source": "incremental", "objective_id": objective.get("objective_id")},
                )
                self.metric(
                    "learning_influence",
                    1.0 if learning["incremental"]["applied"] else 0.0,
                    tags={
                        "source": "incremental",
                        "objective_id": objective.get("objective_id"),
                        "ids": learning["incremental"]["ids"],
                        "changed": learning["incremental"]["applied"],
                    },
                )
            except Exception as exc:
                learning["incremental"]["reason"] = (
                    f"Incremental Intelligence retrieval unavailable: {exc}"
                )
        learning["changed"] = bool(
            learning["spec"]["applied"] or learning["incremental"]["applied"]
        )
        return learning

    # ── strategy generation ─────────────────────────────────────────────

    def _generate_strategy_for_objective(
        self, objective: Mapping[str, Any]
    ) -> AttackStrategy:
        objective_id = str(objective["objective_id"])
        hypotheses = [
            hypothesis
            for hypothesis in (
                self.repo.get_hypothesis(self.engagement_id, hypothesis_id)
                for hypothesis_id in (objective.get("source_hypothesis_ids") or [])
            )
            if hypothesis is not None
        ]
        learning = self._recall_learning(objective, hypotheses)
        updates: dict[str, Any] = {}
        if learning["priority_delta"] or learning["confidence_delta"]:
            updates["priority"] = _clamp(
                float(objective.get("priority", 0.5)) + learning["priority_delta"]
            )
            updates["confidence"] = _clamp(
                float(objective.get("confidence", 0.5)) + learning["confidence_delta"]
            )
        provenance = dict(objective.get("provenance") or {})
        provenance["learning_context"] = {
            "spec": learning["spec"],
            "incremental": learning["incremental"],
            "preferred_tools": learning["preferred_tools"],
            "avoid_tools": learning["avoid_tools"],
            "preferred_capabilities": learning["preferred_capabilities"],
            "prerequisites": learning["prerequisites"],
            "changed": learning["changed"],
        }
        recent_observations: list[dict[str, Any]] = []
        try:
            observation_ids = list(objective.get("source_observation_ids") or [])
            for observation_id in observation_ids[:20]:
                row = self.repo.get_observation(self.engagement_id, str(observation_id))
                if row is not None:
                    recent_observations.append(row)
            if not recent_observations:
                recent_observations = self.repo.list_observations_after(
                    self.engagement_id, limit=20
                )
        except Exception:
            recent_observations = []
        previous_outcomes = [
            {
                "verdict": (event.get("tags") or {}).get("verdict"),
                "tool": (event.get("tags") or {}).get("tool"),
                "status_code": (event.get("tags") or {}).get("status_code"),
            }
            for event in self._metrics()
            if event.get("metric") == "strategy_execution"
            and str((event.get("tags") or {}).get("objective_id") or "") == objective_id
        ][-10:]
        if learning["changed"]:
            updates["provenance"] = provenance
        if updates:
            objective = self.repo.update_objective(
                self.engagement_id, objective_id, updates
            )
        extra_context = dict(self.context)
        extra_context.update(
            {
                "objective_id": objective_id,
                "objective_statement": objective.get("statement") or "",
                "identities": list(self.identities),
                "available_capabilities": self._available_capabilities(),
                "observations": recent_observations,
                "previous_outcomes": previous_outcomes,
                "owner": str(
                    (objective.get("provenance") or {}).get("owner")
                    or self.context.get("owner")
                    or (self.identities[0] if self.identities else "")
                ),
            }
        )
        strategy = self.generator.generate(
            objective,
            hypotheses=hypotheses,
            extra_context=extra_context,
        )
        if learning["prerequisites"]:
            strategy.preconditions = tuple(
                _unique([*strategy.preconditions, *learning["prerequisites"]])
            )
        if learning["changed"]:
            notes = [
                *learning["spec"]["notes"],
                *learning["incremental"]["notes"],
            ]
            strategy.rationale = (
                strategy.rationale
                + " Learning guidance applied: "
                + "; ".join(notes)
            ).strip()
            strategy.reasoning_mode = (
                f"{strategy.reasoning_mode}+learning"
                if hasattr(strategy, "reasoning_mode")
                else "deterministic+learning"
            )
        self._persist_strategy(strategy)
        self._record_initial_revision(strategy, objective)
        decision_id = self.repo.record_decision(
            self.engagement_id,
            {
                "trigger_event": "strategy_generation",
                "plan_id": self.plan_id,
                "selected": {
                    "objective_id": objective_id,
                    "strategy_id": strategy.id,
                    "revision": strategy.revision,
                    "reasoning_mode": strategy.reasoning_mode,
                    "preferred_tools": learning["preferred_tools"],
                    "avoid_tools": learning["avoid_tools"],
                    "recalled_preconditions": learning["prerequisites"],
                    "priority_before": objective.get("priority"),
                    "priority_after": updates.get("priority", objective.get("priority")),
                    "spec_ids": learning["spec"]["ids"],
                    "incremental_ids": learning["incremental"]["ids"],
                },
                "evidence_refs": list(objective.get("supporting_evidence_refs") or []),
                "priority_calculation": {
                    "priority_delta": learning["priority_delta"],
                    "confidence_delta": learning["confidence_delta"],
                    "spec_applied": learning["spec"]["applied"],
                    "incremental_applied": learning["incremental"]["applied"],
                },
                "policy_decisions": [
                    {
                        "gate": "strategy_generation",
                        "allowed": True,
                        "note": "strategy is an intent artifact; execution still requires policy/scope gates",
                    }
                ],
            },
            now=self.clock() if callable(self.clock) else None,
        )
        _ = decision_id
        self.metric(
            "strategy_generated",
            tags={
                "objective_id": objective_id,
                "strategy_id": strategy.id,
                "revision": strategy.revision,
                "reasoning_mode": strategy.reasoning_mode,
            },
        )
        return strategy

    def _persist_strategy(self, strategy: AttackStrategy) -> None:
        self.repo.save_strategy(
            self.engagement_id,
            strategy.to_dict(include_steps=True),
            [step.to_dict() for step in strategy.steps],
            now=self.clock() if callable(self.clock) else None,
        )

    def _record_initial_revision(
        self, strategy: AttackStrategy, objective: Mapping[str, Any]
    ) -> None:
        try:
            self.repo.record_strategy_revision(
                self.engagement_id,
                {
                    "revision_id": f"{strategy.id}:rev1",
                    "objective_id": strategy.objective_id,
                    "strategy_id": strategy.id,
                    "previous_strategy_id": "",
                    "revision_number": 1,
                    "revision_kind": RevisionKind.INITIAL.value,
                    "trigger": "objective_ready",
                    "triggering_observation_ids": list(
                        objective.get("source_observation_ids") or []
                    ),
                    "reason": strategy.rationale[:1000],
                    "changed_steps": [step.id for step in strategy.steps],
                    "retained_steps": [],
                    "abandoned_steps": [],
                    "new_prerequisites": list(strategy.preconditions),
                    "expected_outcomes": list(strategy.expected_observations),
                    "supporting_evidence_refs": list(
                        objective.get("supporting_evidence_refs") or []
                    ),
                    "previous_snapshot": {},
                    "new_snapshot": strategy.to_dict(include_steps=True),
                    "meaningful": False,
                },
                now=self.clock() if callable(self.clock) else None,
            )
        except Exception:
            pass

    def _strategy_from_row(self, row: Mapping[str, Any]) -> AttackStrategy:
        raw = dict(row)
        if not raw.get("steps"):
            raw["steps"] = self.repo.list_strategy_steps(
                self.engagement_id, str(raw["strategy_id"])
            )
        return AttackStrategy.from_dict(raw)

    def prepare_strategy(self, objective_id: str) -> dict[str, Any] | None:
        """Create and persist a strategy for an objective without selecting tools."""
        objective = self.repo.get_objective(self.engagement_id, objective_id)
        if objective is None:
            return None
        existing = self.repo.latest_strategy(self.engagement_id, objective_id)
        if existing is not None:
            return existing
        strategy = self._generate_strategy_for_objective(objective)
        return self.repo.get_strategy(self.engagement_id, strategy.id)

    # ── action selection ────────────────────────────────────────────────

    def _resolved_target(self, step: StrategyStep, objective: Mapping[str, Any]) -> str:
        candidates = _unique(
            [*step.target_entities, *(objective.get("target_refs") or [])]
        )
        base = str(self.context.get("target_url") or "")
        for candidate in candidates:
            if candidate.startswith(("http://", "https://")):
                return candidate
            normalised = candidate
            if normalised.startswith("endpoint:"):
                normalised = normalised.removeprefix("endpoint:")
                if normalised.startswith(("http://", "https://")):
                    return normalised
            # Observation subjects use "METHOD /path" form.
            method_match = re.match(
                r"^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/\S*)$",
                normalised,
            )
            if method_match:
                normalised = method_match.group(1)
            if normalised.startswith("/") and base:
                return urljoin(base.rstrip("/") + "/", normalised.lstrip("/"))
        if base:
            return base
        return candidates[0] if candidates else ""

    def _identity_resolution(self, symbolic: str) -> IdentityResolution:
        return resolve_identity(
            symbolic,
            self.identities,
            context_identity=str(self.context.get("identity") or ""),
        )

    def _resolved_identity(self, symbolic: str) -> str:
        resolution = self._identity_resolution(symbolic)
        return resolution.identity if resolution.resolved else ""

    def _active_objectives_sorted(self) -> list[dict[str, Any]]:
        rows = self.repo.list_objectives(self.engagement_id)
        active = [
            row
            for row in rows
            if row.get("status") in ACTIVE_OBJECTIVE_STATUSES
        ]
        active.sort(
            key=lambda row: (
                -float(row.get("priority") or 0.0),
                str(row.get("created_at") or ""),
                str(row.get("objective_id") or ""),
            )
        )
        return active

    def _objective_for_next_action(self) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        active = self._active_objectives_sorted()
        if not active:
            return None, None
        return active[0], None

    def _promote_if_ready(self, objective: Mapping[str, Any]) -> dict[str, Any]:
        """Evaluate typed prerequisites and promote PROPOSED/BLOCKED -> READY."""
        row = dict(objective)
        if row.get("status") in {
            ObjectiveStatus.READY.value,
            ObjectiveStatus.ASSIGNED.value,
            ObjectiveStatus.RUNNING.value,
            ObjectiveStatus.INVESTIGATING.value,
            *RESOLVED_OBJECTIVE_STATUSES,
        }:
            return row
        try:
            blockers = self.objective_service.readiness_blockers(
                self.engagement_id,
                row["objective_id"],
                prerequisite_context=self._prerequisite_context(),
            )
        except Exception:
            blockers = ["prerequisite evaluation unavailable"]
        if blockers:
            if row.get("status") == ObjectiveStatus.PROPOSED.value:
                try:
                    row = self.objective_service.transition(
                        self.engagement_id,
                        row["objective_id"],
                        ObjectiveStatus.BLOCKED,
                        expected_version=row["version"],
                        updates={"blocking_reasons": blockers},
                        reason="prerequisites outstanding: " + "; ".join(blockers[:5]),
                    )
                except Exception:
                    refreshed = self.repo.get_objective(
                        self.engagement_id, row["objective_id"]
                    )
                    row = refreshed or row
            return row
        try:
            return self.objective_service.transition(
                self.engagement_id,
                row["objective_id"],
                ObjectiveStatus.READY,
                expected_version=row["version"],
                prerequisites_satisfied=True,
                reason="declared prerequisites evaluated as satisfied",
            )
        except Exception:
            refreshed = self.repo.get_objective(
                self.engagement_id, row["objective_id"]
            )
            return refreshed or row

    def _ensure_ready_for_investigation(self, objective: Mapping[str, Any]) -> dict[str, Any]:
        return self._promote_if_ready(objective)

    def _claim_objective(
        self, objective: Mapping[str, Any]
    ) -> tuple[dict[str, Any] | None, str, str]:
        """Acquire or reuse the objective claim; never steal a live lease."""
        objective_id = str(objective["objective_id"])
        status = str(objective.get("status") or "")
        lease_seconds = int(self.context.get("objective_lease_seconds", 300) or 300)
        now = self.clock() if callable(self.clock) else None
        if status in {ObjectiveStatus.ASSIGNED.value, ObjectiveStatus.RUNNING.value}:
            token = str(objective.get("claim_token") or "")
            owner = str(objective.get("assigned_agent_id") or "")
            if token and owner == self.agent_id:
                try:
                    refreshed = self.repo.heartbeat_objective(
                        self.engagement_id,
                        objective_id,
                        claim_token=token,
                        lease_seconds=lease_seconds,
                        now=now,
                    )
                    return refreshed, token, ""
                except Exception:
                    pass
            if token and owner and owner != self.agent_id:
                lease = str(objective.get("lease_expires_at") or "")
                now_iso = self._clock_iso()
                if not lease or not now_iso or lease > now_iso:
                    return None, "", f"objective is claimed by another worker ({owner})"
                # Lease expired: fall through to claim_objective for a fenced
                # takeover with a new claim token.
        elif status == ObjectiveStatus.INVESTIGATING.value:
            return dict(objective), "", ""
        try:
            claimed = self.repo.claim_objective(
                self.engagement_id,
                objective_id,
                self.agent_id,
                lease_seconds=lease_seconds,
                now=now,
            )
        except Exception as exc:
            self.metric(
                "objective_claim_error",
                tags={"objective_id": objective_id, "error": str(exc)[:200]},
            )
            claimed = None
        if claimed is None:
            return None, "", "objective is claimed by another worker or is not claimable"
        return claimed, str(claimed.get("claim_token") or ""), ""

    def _block_objective(
        self,
        objective: Mapping[str, Any],
        reason: str,
        *,
        claim_token: str = "",
    ) -> dict[str, Any]:
        """Preserve an objective as BLOCKED and release its live claim first."""
        row = self.repo.get_objective(
            self.engagement_id, str(objective["objective_id"])
        ) or dict(objective)
        now = self.clock() if callable(self.clock) else None
        if row.get("status") in {
            ObjectiveStatus.ASSIGNED.value,
            ObjectiveStatus.RUNNING.value,
        } and claim_token:
            try:
                row = self.repo.release_objective_claim(
                    self.engagement_id,
                    row["objective_id"],
                    claim_token=claim_token,
                    new_status=ObjectiveStatus.READY,
                    reason=reason,
                    now=now,
                )
            except Exception:
                refreshed = self.repo.get_objective(
                    self.engagement_id, row["objective_id"]
                )
                row = refreshed or row
        if row.get("status") in {ObjectiveStatus.READY.value, ObjectiveStatus.PROPOSED.value}:
            try:
                row = self.objective_service.transition(
                    self.engagement_id,
                    row["objective_id"],
                    ObjectiveStatus.BLOCKED,
                    expected_version=row["version"],
                    reason=reason,
                )
            except Exception:
                refreshed = self.repo.get_objective(
                    self.engagement_id, row["objective_id"]
                )
                row = refreshed or row
        return row

    def next_action(self) -> dict[str, Any]:
        """Select and claim the next governed action for an objective."""
        candidates = self._active_objectives_sorted()
        if not candidates:
            blocked = [
                row
                for row in self.repo.list_objectives(self.engagement_id)
                if row.get("status") == ObjectiveStatus.BLOCKED.value
            ]
            if blocked:
                return {
                    "type": "blocked",
                    "objective_id": blocked[0]["objective_id"],
                    "reason": "objective preserved but blocked by a missing capability or prerequisite",
                    "blocking_reasons": list(blocked[0].get("blocking_reasons") or []),
                }
            return {"type": "idle", "reason": "no active investigation objectives"}
        objective: dict[str, Any] | None = None
        claim_token = ""
        busy_reason = ""
        blocked_row: dict[str, Any] | None = None
        for candidate in candidates:
            promoted = self._promote_if_ready(candidate)
            if promoted.get("status") in RESOLVED_OBJECTIVE_STATUSES:
                continue
            if promoted.get("status") == ObjectiveStatus.BLOCKED.value:
                blocked_row = promoted
                continue
            claimed, token, reason = self._claim_objective(promoted)
            if claimed is None:
                busy_reason = reason
                continue
            objective = claimed
            claim_token = token
            break
        if objective is None:
            if busy_reason:
                return {"type": "busy", "reason": busy_reason}
            if blocked_row is not None:
                return {
                    "type": "blocked",
                    "objective_id": blocked_row.get("objective_id"),
                    "reason": "objective preserved but blocked by a missing prerequisite",
                    "blocking_reasons": list(blocked_row.get("blocking_reasons") or []),
                }
            return {"type": "idle", "reason": "no active investigation objectives"}
        objective_id = objective["objective_id"]
        executions = self._metric_count("strategy_execution", objective_id=objective_id)
        if executions >= self.budget.max_executions:
            return self._terminate_objective(
                objective,
                object(),
                "execution_budget_exhausted",
            )
        if objective["status"] in RESOLVED_OBJECTIVE_STATUSES:
            return self._idle_for_objective(objective)
        strategy_row = self.repo.latest_strategy(self.engagement_id, objective_id)
        if strategy_row is None:
            strategy = self._generate_strategy_for_objective(objective)
            strategy_row = self.repo.get_strategy(self.engagement_id, strategy.id)
        if strategy_row is None:
            return {"type": "idle", "objective_id": objective_id, "reason": "strategy unavailable"}
        strategy = self._strategy_from_row(strategy_row)
        if strategy.status in {
            StrategyStatus.TERMINATED.value,
            StrategyStatus.COMPLETED.value,
            StrategyStatus.SUPPORTED.value,
            StrategyStatus.REFUTED.value,
        }:
            return self._idle_for_objective(objective)
        if strategy.status == StrategyStatus.BLOCKED.value:
            blocked_steps = [
                step
                for step in strategy.steps
                if step.execution_status
                in {
                    StepStatus.NO_CAPABILITY_AVAILABLE.value,
                    StepStatus.MISSING_PREREQUISITE.value,
                    StepStatus.REQUIRES_OPERATOR_INPUT.value,
                    StepStatus.REQUIRES_APPROVAL.value,
                    StepStatus.BLOCKED.value,
                }
            ]
            step = blocked_steps[0] if blocked_steps else strategy.current_step()
            return {
                "type": "blocked",
                "objective_id": objective_id,
                "strategy_id": strategy.id,
                "step_id": step.id if step else "",
                "reason": "strategy preserved as BLOCKED; objective is not discarded",
                "resolution": dict(step.capability_resolution) if step else {},
            }
        step = strategy.current_step()
        if step is None:
            return self._finish_strategy(objective, strategy)
        # Resume an already-resolved step without changing its tool. A step
        # started by another worker is never blindly re-executed: its persisted
        # execution id and claim fence expose the recovery state.
        if (
            step.mapped_tool
            and step.execution_status
            in {StepStatus.READY.value, StepStatus.IN_PROGRESS.value}
        ):
            if step.execution_status == StepStatus.IN_PROGRESS.value:
                stored = dict((step.capability_resolution or {}).get("execution") or {})
                stored_claim = str(stored.get("claim_token") or "")
                if stored_claim and stored_claim != claim_token:
                    self.metric(
                        "strategy_step_recovery_required",
                        tags={
                            "objective_id": objective_id,
                            "step_id": step.id,
                            "execution_id": stored.get("execution_id"),
                        },
                    )
                    return {
                        "type": "recovery_required",
                        "objective_id": objective_id,
                        "strategy_id": strategy.id,
                        "step_id": step.id,
                        "execution_id": stored.get("execution_id") or "",
                        "claim_token": claim_token,
                        "reason": (
                            "strategy step was started by a previous worker and its "
                            "result is not recorded; re-execution requires idempotent "
                            "recovery instead of a blind duplicate call"
                        ),
                    }
            return self._action_payload(
                objective, strategy, step, claim_token=claim_token
            )
        identity_resolution = self._identity_resolution(step.identity)
        identity = identity_resolution.identity if identity_resolution.resolved else ""
        if not identity_resolution.resolved:
            step.capability_resolution = {**step.capability_resolution, "identity_resolution": identity_resolution.to_dict()}
            step.execution_status = REQUIRES_OPERATOR_INPUT
            self.repo.update_strategy_step(
                self.engagement_id,
                step.id,
                {
                    "capability_resolution": step.capability_resolution,
                    "execution_status": step.execution_status,
                },
                now=self.clock() if callable(self.clock) else None,
            )
            self.metric(
                "identity_resolution_failed",
                tags={
                    "objective_id": objective_id,
                    "strategy_id": strategy.id,
                    "step_id": step.id,
                    "reason": identity_resolution.reason,
                },
            )
            objective = self._block_objective(
                objective,
                f"identity {REQUIRES_OPERATOR_INPUT}: {identity_resolution.reason}",
                claim_token=claim_token,
            )
            return {
                "type": "blocked",
                "objective_id": objective_id,
                "strategy_id": strategy.id,
                "step_id": step.id,
                "reason": identity_resolution.reason,
                "resolution": identity_resolution.to_dict(),
                "objective_status": (objective or {}).get("status", "BLOCKED"),
            }
        target = self._resolved_target(step, objective)
        provenance = dict(objective.get("provenance") or {})
        learning = dict(provenance.get("learning_context") or {})
        resolver_context: dict[str, Any] = dict(self.context)
        resolver_context.update(
            {
                "objective_id": objective_id,
                "objective_statement": objective.get("statement") or "",
                "hypothesis_statement": "",
                "strategy_id": strategy.id,
                "preferred_tools": list(learning.get("preferred_tools") or []),
                "avoid_tools": list(learning.get("avoid_tools") or []),
                "preferred_capabilities": list(
                    learning.get("preferred_capabilities") or []
                ),
                "satisfied_prerequisites": set(
                    [
                        *(self.context.get("satisfied_prerequisites") or []),
                        *(learning.get("prerequisites") or []),
                    ]
                ),
                "owner": str(
                    learning.get("owner")
                    or self.context.get("owner")
                    or (self.identities[0] if self.identities else "")
                ),
                "resource": str(
                    provenance.get("resource")
                    or self.context.get("resource")
                    or ""
                ),
            }
        )
        resolution: CapabilityResolution = self.resolver.resolve(
            step,
            target=target,
            identity=identity,
            context=resolver_context,
        )
        step.capability_resolution = resolution.to_dict()
        if resolution.resolved:
            step.mapped_tool = resolution.tool
            step.mapped_arguments = dict(resolution.arguments)
            step.execution_status = StepStatus.READY.value
            self.repo.update_strategy_step(
                self.engagement_id,
                step.id,
                {
                    "mapped_tool": step.mapped_tool,
                    "mapped_arguments": step.mapped_arguments,
                    "capability_resolution": step.capability_resolution,
                    "execution_status": step.execution_status,
                },
                now=self.clock() if callable(self.clock) else None,
            )
            if strategy.status != StrategyStatus.ACTIVE.value:
                strategy.status = StrategyStatus.ACTIVE.value
                self.repo.update_strategy(
                    self.engagement_id,
                    strategy.id,
                    {"status": strategy.status},
                    now=self.clock() if callable(self.clock) else None,
                )
            self.metric(
                "capability_resolved",
                tags={
                    "objective_id": objective_id,
                    "strategy_id": strategy.id,
                    "step_id": step.id,
                    "tool": resolution.tool,
                    "required_capabilities": list(resolution.required_capabilities),
                },
            )
            return self._action_payload(
                objective, strategy, step, claim_token=claim_token
            )

        # No suitable capability: never invent a tool and never drop the
        # objective. Record the resolution and revise/preserve the strategy.
        step.execution_status = resolution.status
        self.repo.update_strategy_step(
            self.engagement_id,
            step.id,
            {
                "capability_resolution": step.capability_resolution,
                "execution_status": step.execution_status,
            },
            now=self.clock() if callable(self.clock) else None,
        )
        self.metric(
            "capability_unsupported",
            tags={
                "objective_id": objective_id,
                "strategy_id": strategy.id,
                "step_id": step.id,
                "status": resolution.status,
                "required_capabilities": list(resolution.required_capabilities),
            },
        )
        revisions_used = self._revisions_used(objective_id)
        revision = self.revisions.decide(
            strategy,
            objective,
            OutcomeInterpreter.evaluate(
                step,
                result_success=None,
                observations=[],
                status_code=None,
            ),
            revisions_used=revisions_used,
            hypotheses=[
                hypothesis
                for hypothesis in (
                    self.repo.get_hypothesis(self.engagement_id, hypothesis_id)
                    for hypothesis_id in (objective.get("source_hypothesis_ids") or [])
                )
                if hypothesis is not None
            ],
            observation_ids=list(objective.get("source_observation_ids") or []),
            evidence_refs=list(objective.get("supporting_evidence_refs") or []),
            capability_status=resolution.status,
            identity=identity,
        )
        self._persist_revision(strategy, objective, revision)
        # Preserve the objective as BLOCKED with the unresolved capability
        # recorded. It is never silently discarded.
        objective = self._block_objective(
            objective,
            f"capability {resolution.status}: {resolution.reason}",
            claim_token=claim_token,
        )
        return {
            "type": "blocked",
            "objective_id": objective_id,
            "strategy_id": revision.strategy.id,
            "step_id": step.id,
            "reason": resolution.reason,
            "resolution": resolution.to_dict(),
            "alternative_strategy_proposed": bool(revision.meaningful),
            "objective_status": (objective or {}).get("status", "BLOCKED"),
        }

    def _action_payload(
        self,
        objective: Mapping[str, Any],
        strategy: AttackStrategy,
        step: StrategyStep,
        *,
        claim_token: str = "",
    ) -> dict[str, Any]:
        resolution = self._identity_resolution(step.identity)
        identity = resolution.identity if resolution.resolved else ""
        execution = dict((step.capability_resolution or {}).get("execution") or {})
        if not execution.get("execution_id"):
            execution = {
                "execution_id": _digest(
                    objective["objective_id"],
                    strategy.id,
                    step.id,
                    claim_token or "unclaimed",
                    "execution",
                ),
                "claim_token": claim_token,
                "strategy_id": strategy.id,
                "started_at": _now_iso(),
            }
        if step.execution_status != StepStatus.IN_PROGRESS.value:
            step.capability_resolution = {
                **dict(step.capability_resolution or {}),
                "execution": execution,
            }
            step.execution_status = StepStatus.IN_PROGRESS.value
            try:
                self.repo.update_strategy_step(
                    self.engagement_id,
                    step.id,
                    {
                        "capability_resolution": step.capability_resolution,
                        "execution_status": step.execution_status,
                    },
                    now=self.clock() if callable(self.clock) else None,
                )
            except Exception:
                pass
        return {
            "type": "tool",
            "tool": step.mapped_tool,
            "arguments": dict(step.mapped_arguments),
            "objective_id": objective["objective_id"],
            "strategy_id": strategy.id,
            "step_id": step.id,
            "step_intent": step.intent,
            "identity": identity,
            "claim_token": claim_token,
            "execution_id": execution.get("execution_id") or "",
            "target": self._resolved_target(step, objective),
            "expected_observation": step.expected_observation,
            "disconfirming_observation": step.disconfirming_observation,
            "completion_condition": step.completion_condition,
            "security_question": objective.get("security_question") or "",
            "strategy_revision": strategy.revision,
        }

    def _revisions_used(self, objective_id: str) -> int:
        try:
            rows = self.repo.list_strategy_revisions(
                self.engagement_id, objective_id=objective_id, limit=500
            )
        except Exception:
            return 0
        return sum(
            1
            for row in rows
            if str(row.get("revision_kind") or "") not in {
                RevisionKind.INITIAL.value,
                "",
            }
        )

    def _idle_for_objective(self, objective: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "type": "idle",
            "objective_id": objective.get("objective_id"),
            "objective_status": objective.get("status"),
            "reason": f"objective is {objective.get('status')}",
        }

    def _finish_strategy(
        self, objective: Mapping[str, Any], strategy: AttackStrategy
    ) -> dict[str, Any]:
        objective_id = objective["objective_id"]
        hypotheses = [
            self.repo.get_hypothesis(self.engagement_id, hypothesis_id)
            for hypothesis_id in (objective.get("source_hypothesis_ids") or [])
        ]
        supported = any(
            hypothesis is not None and hypothesis.get("status") == "SUPPORTED"
            for hypothesis in hypotheses
        ) or objective.get("status") == ObjectiveStatus.AWAITING_VERIFICATION.value
        status = objective.get("status")
        if supported and status not in RESOLVED_OBJECTIVE_STATUSES:
            row = objective
            if status != ObjectiveStatus.SUPPORTED.value:
                row = self._transition_objective(
                    objective, ObjectiveStatus.SUPPORTED,
                    reason="strategy steps completed with supporting evidence; independent verification is still required",
                )
            strategy.status = StrategyStatus.SUPPORTED.value
            self.repo.update_strategy(
                self.engagement_id,
                strategy.id,
                {"status": strategy.status},
                now=self.clock() if callable(self.clock) else None,
            )
            self.metric(
                "hypothesis_supported",
                tags={"objective_id": objective_id},
            )
            return {
                "type": "awaiting_verification",
                "objective_id": objective_id,
                "strategy_id": strategy.id,
                "objective_status": (row or objective).get("status"),
                "reason": "investigation produced supporting evidence; independent verification is required before a finding",
            }
        if status not in RESOLVED_OBJECTIVE_STATUSES:
            row = self._transition_objective(
                objective,
                ObjectiveStatus.INCONCLUSIVE,
                reason="strategy steps completed without establishing the security question",
            )
            strategy.status = StrategyStatus.INCONCLUSIVE.value
            self.repo.update_strategy(
                self.engagement_id,
                strategy.id,
                {"status": strategy.status},
                now=self.clock() if callable(self.clock) else None,
            )
            self.metric(
                "hypothesis_inconclusive",
                tags={"objective_id": objective_id},
            )
            return {
                "type": "complete",
                "objective_id": objective_id,
                "strategy_id": strategy.id,
                "objective_status": (row or objective).get("status"),
                "reason": "investigation inconclusive",
            }
        return self._idle_for_objective(objective)

    def _transition_objective(
        self,
        objective: Mapping[str, Any],
        target: ObjectiveStatus | str,
        *,
        updates: Mapping[str, Any] | None = None,
        reason: str = "",
        completion_verified: bool = False,
        prerequisites_satisfied: bool = False,
    ) -> dict[str, Any] | None:
        target_value = str(getattr(target, "value", target))
        row = self.repo.get_objective(self.engagement_id, objective["objective_id"])
        if row is None:
            return None
        if row["status"] == target_value:
            return row
        if target_value == ObjectiveStatus.READY.value:
            return self._promote_if_ready(row)
        investigating_targets = {
            ObjectiveStatus.AWAITING_VERIFICATION.value,
            ObjectiveStatus.SUPPORTED.value,
            ObjectiveStatus.REFUTED.value,
            ObjectiveStatus.INCONCLUSIVE.value,
        }
        if target_value in investigating_targets:
            if row["status"] in {
                ObjectiveStatus.PROPOSED.value,
                ObjectiveStatus.BLOCKED.value,
                ObjectiveStatus.FAILED.value,
                ObjectiveStatus.STALLED.value,
            }:
                promoted = self._promote_if_ready(row)
                if promoted.get("status") != ObjectiveStatus.READY.value:
                    return promoted
                row = promoted
            if row["status"] in {
                ObjectiveStatus.READY.value,
                ObjectiveStatus.ASSIGNED.value,
                ObjectiveStatus.RUNNING.value,
            }:
                try:
                    row = self.objective_service.transition(
                        self.engagement_id,
                        row["objective_id"],
                        ObjectiveStatus.INVESTIGATING,
                        expected_version=row["version"],
                        reason="investigation state required for conclusion",
                    )
                except Exception:
                    refreshed = self.repo.get_objective(
                        self.engagement_id, row["objective_id"]
                    )
                    return refreshed or row
        try:
            return self.objective_service.transition(
                self.engagement_id,
                row["objective_id"],
                target_value,
                expected_version=row["version"],
                updates=dict(updates or {}),
                reason=reason,
                completion_verified=completion_verified,
                prerequisites_satisfied=prerequisites_satisfied,
            )
        except Exception as exc:
            self.metric(
                "objective_transition_error",
                tags={
                    "objective_id": row.get("objective_id"),
                    "target": target_value,
                    "error": str(exc)[:200],
                },
            )
            refreshed = self.repo.get_objective(self.engagement_id, row["objective_id"])
            return refreshed or row

    # ── result interpretation and revision ──────────────────────────────

    def _clock_iso(self) -> str:
        if not callable(self.clock):
            return ""
        try:
            value = self.clock()
        except Exception:
            return ""
        if isinstance(value, datetime):
            return value.astimezone(UTC).isoformat()
        return str(value or "")

    def _recorded_result_for_execution(self, execution_id: str) -> dict[str, Any] | None:
        if not execution_id:
            return None
        for event in self._metrics():
            if event.get("metric") != "strategy_result":
                continue
            tags = event.get("tags") or {}
            if str(tags.get("execution_id") or "") == execution_id:
                return event
        return None

    def record_result(
        self, action: Mapping[str, Any], result: Any
    ) -> dict[str, Any]:
        """Consume an execution result, update evidence state and revise."""
        objective_id = str(action.get("objective_id") or "")
        strategy_id = str(action.get("strategy_id") or "")
        step_id = str(action.get("step_id") or "")
        if not objective_id or not strategy_id:
            return {"error": "action is missing objective_id or strategy_id"}
        objective = self.repo.get_objective(self.engagement_id, objective_id)
        if objective is None:
            return {"error": "objective not found"}
        strategy_row = self.repo.get_strategy(self.engagement_id, strategy_id)
        if strategy_row is None:
            return {"error": "strategy not found"}
        strategy = self._strategy_from_row(strategy_row)
        step = next((item for item in strategy.steps if item.id == step_id), None)
        stored_execution = dict(
            ((step.capability_resolution or {}).get("execution") if step else None)
            or {}
        )
        execution_id = str(
            action.get("execution_id") or stored_execution.get("execution_id") or ""
        )
        # Idempotent result recording: a retried or replayed result for an
        # execution already recorded is acknowledged without duplicating
        # observations, metrics, revisions or state transitions.
        previous = self._recorded_result_for_execution(execution_id)
        if previous is not None:
            tags = previous.get("tags") or {}
            return {
                "objective_id": objective_id,
                "strategy_id": strategy_id,
                "step_id": step_id,
                "execution_id": execution_id,
                "duplicate": True,
                "objective_status": objective.get("status"),
                "evaluation": {"verdict": tags.get("verdict")},
                "reason": "execution result already recorded (idempotent replay)",
            }
        # Claim fencing: a stale worker must not update an objective after
        # another worker reclaimed it or its lease expired.
        claim_token = str(action.get("claim_token") or "")
        if claim_token:
            current_token = str(objective.get("claim_token") or "")
            lease = str(objective.get("lease_expires_at") or "")
            now_iso = self._clock_iso()
            lease_expired = bool(lease and now_iso and lease <= now_iso)
            if current_token != claim_token or lease_expired:
                self.metric(
                    "strategy_result_fenced",
                    tags={
                        "objective_id": objective_id,
                        "step_id": step_id,
                        "execution_id": execution_id,
                    },
                )
                return {
                    "error": "claim_lost",
                    "fenced": True,
                    "objective_id": objective_id,
                    "objective_status": objective.get("status"),
                }
        payload = _mapping_result(result)
        success = payload.get("success")
        if success is None:
            success = not bool(payload.get("error"))
        output = str(payload.get("output") or payload.get("summary") or "")
        error = str(payload.get("error") or "")
        verification = payload.get("verification")
        tool = str((action.get("tool") or (step.mapped_tool if step else "")) or "")
        arguments = dict(action.get("arguments") or (step.mapped_arguments if step else {}) or {})
        identity = str(action.get("identity") or (step.identity if step else "") or "")
        extracted = extract_structured_observations(
            self.engagement_id,
            tool,
            arguments,
            success=bool(success),
            summary=output or error,
            result=result,
            action_id=str(action.get("step_id") or ""),
            identity=identity,
        )
        ingestion = self.ingest_observations(extracted, generate_hypotheses=True)
        # Newly observed relationships from strategy execution feed the live
        # attack-path analysis in the same engagement, so path discovery keeps
        # producing investigation objectives while the strategy engine runs.
        graph_analysis: dict[str, Any] = {"paths": [], "objectives": []}
        try:
            graph_analysis = self.analyze_graph()
        except Exception as exc:  # noqa: BLE001 - graph analysis is non-fatal
            self.metric(
                "graph_analysis_error",
                tags={"objective_id": objective_id, "error": str(exc)[:200]},
            )
        observation_dicts = [
            observation_to_dict(item)
            for item in ingestion.get("observations") or []
            if observation_to_dict(item) is not None
        ]
        observation_ids = [item["observation_id"] for item in observation_dicts]
        evidence_refs = [item["evidence_ref"] for item in observation_dicts]
        status_code = next(
            (
                item["status_code"]
                for item in reversed(observation_dicts)
                if item.get("status_code") is not None
            ),
            None,
        )
        evaluation = OutcomeInterpreter.evaluate(
            step or StrategyStep(id=step_id or "step", intent="", description=""),
            result_success=bool(success),
            result_error=error,
            observations=[dict(item) for item in observation_dicts],
            result_output=output or error,
            verification=verification if isinstance(verification, Mapping) else None,
            status_code=status_code,
        )
        # Record the governed execution itself.
        fingerprint = _digest(
            tool,
            arguments,
            identity,
            (step.expected_observation if step else ""),
        )
        self.revisions.record_execution(objective_id, fingerprint)
        self.metric(
            "strategy_execution",
            tags={
                "objective_id": objective_id,
                "strategy_id": strategy_id,
                "step_id": step_id,
                "tool": tool,
                "verdict": evaluation.verdict,
                "fingerprint": fingerprint,
                "status_code": status_code,
            },
        )
        if step is not None:
            if bool(success) and evaluation.verdict not in {
                OutcomeVerdict.FAILED.value,
                OutcomeVerdict.DISCONFIRMED.value,
            }:
                step.execution_status = StepStatus.COMPLETED.value
            else:
                step.execution_status = StepStatus.FAILED.value
            step.result_refs = tuple(_unique([*step.result_refs, *observation_ids]))
            step.evidence_refs = tuple(_unique([*step.evidence_refs, *evidence_refs]))
            step.mapped_tool = tool or step.mapped_tool
            step.mapped_arguments = arguments
            self.repo.update_strategy_step(
                self.engagement_id,
                step.id,
                {
                    "execution_status": step.execution_status,
                    "result_refs": list(step.result_refs),
                    "evidence_refs": list(step.evidence_refs),
                    "mapped_tool": step.mapped_tool,
                    "mapped_arguments": step.mapped_arguments,
                },
                now=self.clock() if callable(self.clock) else None,
            )
        # Update linked hypotheses / objective from the evidence, not from the
        # tool's own success flag alone.
        hypothesis_updates, hypothesis_statuses = self._update_hypotheses_and_objective(
            objective,
            observation_dicts,
            observation_ids=observation_ids,
            evidence_refs=evidence_refs,
        )
        objective = self.repo.get_objective(self.engagement_id, objective_id) or objective
        if isinstance(verification, Mapping):
            verification_result = self.record_verification(objective_id, verification)
        else:
            verification_result = None
        # Decide whether the strategy needs a meaningful revision.
        revision_info: dict[str, Any] | None = None
        resolved_after = objective.get("status") in RESOLVED_OBJECTIVE_STATUSES
        all_done = all(
            item.execution_status
            in {StepStatus.COMPLETED.value, StepStatus.SKIPPED.value}
            for item in strategy.steps
        )
        if not resolved_after:
            if self._is_unproductive(objective_id, fingerprint, evaluation):
                termination = self._terminate_objective(
                    objective, strategy, "stagnation_detected"
                )
                revision_info = {"termination": termination}
            elif evaluation.verdict in {
                OutcomeVerdict.UNEXPECTED.value,
                OutcomeVerdict.DISCONFIRMED.value,
                OutcomeVerdict.FAILED.value,
            } or (all_done and evaluation.verdict == OutcomeVerdict.INCONCLUSIVE.value):
                revisions_used = self._revisions_used(objective_id)
                linked_hypotheses = [
                    hypothesis
                    for hypothesis in (
                        self.repo.get_hypothesis(self.engagement_id, hypothesis_id)
                        for hypothesis_id in (objective.get("source_hypothesis_ids") or [])
                    )
                    if hypothesis is not None
                ]
                revision = self.revisions.decide(
                    strategy,
                    objective,
                    evaluation,
                    revisions_used=revisions_used,
                    hypotheses=linked_hypotheses,
                    observation_ids=observation_ids,
                    evidence_refs=evidence_refs,
                    result_observations=[dict(item) for item in observation_dicts],
                    depth=len(objective.get("candidate_path_refs") or []) if objective.get("provenance", {}).get("source") == "attack_path" else 0,
                    identity=identity,
                )
                revision_info = self._persist_revision(strategy, objective, revision)
                if revision.terminate:
                    reason = revision.trigger or "terminated"
                    if objective.get("status") not in RESOLVED_OBJECTIVE_STATUSES:
                        self._transition_objective(
                            objective, ObjectiveStatus.INCONCLUSIVE, reason=reason
                        )
                        self.metric(
                            "stagnation_detected",
                            tags={"objective_id": objective_id, "reason": reason, "strategy_id": strategy.id},
                        )
            elif all_done:
                revision_info = {"finished": self._finish_strategy(objective, strategy)}
        else:
            if all_done:
                if objective.get("status") == ObjectiveStatus.SUPPORTED.value:
                    final_status = StrategyStatus.SUPPORTED.value
                elif objective.get("status") == ObjectiveStatus.REFUTED.value:
                    final_status = StrategyStatus.REFUTED.value
                else:
                    final_status = StrategyStatus.COMPLETED.value
                try:
                    self.repo.update_strategy(
                        self.engagement_id,
                        strategy.id,
                        {"status": final_status},
                        now=self.clock() if callable(self.clock) else None,
                    )
                except Exception:
                    pass
        objective = self.repo.get_objective(self.engagement_id, objective_id) or objective
        self.metric(
            "strategy_result",
            tags={
                "execution_id": execution_id,
                "objective_id": objective_id,
                "strategy_id": strategy_id,
                "step_id": step_id,
                "tool": tool,
                "verdict": evaluation.verdict,
                "objective_status": objective.get("status"),
            },
        )
        return {
            "objective_id": objective_id,
            "strategy_id": strategy_id,
            "step_id": step_id,
            "execution_id": execution_id,
            "observations": observation_dicts,
            "hypotheses_created": ingestion.get("hypotheses_created") or [],
            "hypothesis_statuses": hypothesis_statuses,
            "evaluation": evaluation.to_dict(),
            "objective_status": objective.get("status"),
            "revision": revision_info,
            "verification": verification_result,
            "graph_objectives": [
                item.get("objective_id")
                for item in (graph_analysis.get("objectives") or [])
                if isinstance(item, Mapping)
            ],
        }

    def _is_unproductive(
        self,
        objective_id: str,
        fingerprint: str,
        evaluation: Any,
    ) -> bool:
        if evaluation.verdict == OutcomeVerdict.MATCHED.value:
            self._unproductive[objective_id] = 0
            return False
        count = self._unproductive.get(objective_id, 0) + 1
        # Also reconstruct persisted consecutive unproductive executions after
        # a process restart.
        events = [
            event
            for event in self._metrics()
            if event.get("metric") == "strategy_execution"
            and str((event.get("tags") or {}).get("objective_id") or "") == objective_id
        ]
        consecutive = 0
        repeated = 0
        for event in reversed(events):
            tags = event.get("tags") or {}
            if tags.get("verdict") == OutcomeVerdict.MATCHED.value:
                break
            consecutive += 1
            if tags.get("fingerprint") == fingerprint:
                repeated += 1
        self._unproductive[objective_id] = max(count, consecutive)
        return (
            max(count, consecutive) >= self.budget.stagnation_limit
            or repeated > self.budget.retry_limit
        )

    def _persist_revision(
        self,
        strategy: AttackStrategy,
        objective: Mapping[str, Any],
        revision: Any,
    ) -> dict[str, Any]:
        revised: AttackStrategy = revision.strategy
        previous_snapshot = strategy.to_dict(include_steps=True)
        if revised.id == strategy.id:
            # A retry may keep revision number separate; ensure new revision id.
            pass
        try:
            self.repo.update_strategy(
                self.engagement_id,
                strategy.id,
                {"status": StrategyStatus.SUPERSEDED.value},
                now=self.clock() if callable(self.clock) else None,
            )
        except Exception:
            pass
        self._persist_strategy(revised)
        history = revision.to_history_dict()
        history["revision_id"] = f"{revised.id}:rev{history.get('revision_number', revised.revision)}"
        history["previous_snapshot"] = previous_snapshot
        try:
            self.repo.record_strategy_revision(
                self.engagement_id,
                history,
                now=self.clock() if callable(self.clock) else None,
            )
        except Exception:
            pass
        if revision.kind not in {RevisionKind.INITIAL.value, ""}:
            self.metric(
                "strategy_revision",
                tags={
                    "objective_id": strategy.objective_id,
                    "strategy_id": revised.id,
                    "revision": revised.revision,
                    "kind": revision.kind,
                    "trigger": revision.trigger,
                    "meaningful": bool(revision.meaningful),
                },
            )
            if revision.meaningful:
                self.metric(
                    "strategy_meaningful_revision",
                    tags={
                        "objective_id": strategy.objective_id,
                        "strategy_id": revised.id,
                        "revision": revised.revision,
                        "kind": revision.kind,
                    },
                )
            if revision.kind == RevisionKind.RETRY.value:
                self.metric(
                    "strategy_retry",
                    tags={
                        "objective_id": strategy.objective_id,
                        "strategy_id": revised.id,
                    },
                )
        if revision.terminate:
            try:
                self.repo.update_strategy(
                    self.engagement_id,
                    revised.id,
                    {"status": StrategyStatus.TERMINATED.value},
                    now=self.clock() if callable(self.clock) else None,
                )
            except Exception:
                pass
        return {
            "revision": history.get("revision_number"),
            "kind": revision.kind,
            "trigger": revision.trigger,
            "reason": revision.reason,
            "meaningful": bool(revision.meaningful),
            "strategy_id": revised.id,
            "previous_strategy_id": strategy.id,
            "changed_steps": list(revision.changed_steps),
            "retained_steps": list(revision.retained_steps),
            "abandoned_steps": list(revision.abandoned_steps),
            "terminate": bool(revision.terminate),
        }

    def _observations_for_objective(
        self,
        objective: Mapping[str, Any],
        current_observations: Sequence[Mapping[str, Any]],
    ) -> list[dict[str, Any]]:
        """Combine the current step's observations with earlier correlated steps.

        An authorization comparison spans the owner baseline (an earlier step)
        and the non-owner probe (this step). Evaluating only the latest step's
        observations would hide the owner control and make the result
        inconclusive.
        """
        combined: dict[str, dict[str, Any]] = {
            str(obs.get("observation_id") or index): dict(obs)
            for index, obs in enumerate(current_observations)
        }
        step_ids: set[str] = set()
        step_refs: set[str] = set()
        try:
            strategy_row = self.repo.latest_strategy(
                self.engagement_id, str(objective.get("objective_id") or "")
            )
            for step in (strategy_row or {}).get("steps") or []:
                step_ids.add(str(step.get("step_id") or ""))
                step_refs.update(
                    str(ref) for ref in (step.get("evidence_refs") or []) if ref
                )
        except Exception:
            pass
        source_ids = set(str(item) for item in (objective.get("source_observation_ids") or []))
        try:
            for row in self.repo.list_observations_after(
                self.engagement_id, limit=1000
            ):
                observation_id = str(row.get("observation_id") or "")
                if (
                    observation_id in source_ids
                    or str(row.get("evidence_ref") or "") in step_refs
                    or str(row.get("action_id") or "") in step_ids
                ):
                    combined.setdefault(observation_id, row)
        except Exception:
            pass
        return list(combined.values())

    def _update_hypotheses_and_objective(
        self,
        objective: Mapping[str, Any],
        observations: Sequence[Mapping[str, Any]],
        *,
        observation_ids: Sequence[str],
        evidence_refs: Sequence[str],
    ) -> tuple[list[dict[str, Any]], dict[str, str]]:
        updates: list[dict[str, Any]] = []
        statuses: dict[str, str] = {}
        correlated_observations = self._observations_for_objective(
            objective, observations
        )
        linked_ids = list(objective.get("source_hypothesis_ids") or [])
        for hypothesis_id in linked_ids:
            hypothesis = self.repo.get_hypothesis(self.engagement_id, hypothesis_id)
            if hypothesis is None:
                continue
            if hypothesis.get("status") in {"REFUTED", "SUPERSEDED"}:
                continue
            assessment = self._assess_hypothesis_against_observations(
                hypothesis, correlated_observations
            )
            status = assessment["status"]
            updated = apply_hypothesis_update(
                hypothesis,
                supporting_observation_ids=assessment["supporting_observation_ids"]
                or (observation_ids if status == "SUPPORTED" else ()),
                refuting_observation_ids=assessment["refuting_observation_ids"]
                or (observation_ids if status == "REFUTED" else ()),
                supporting_evidence_refs=assessment["supporting_evidence_refs"]
                or (evidence_refs if status == "SUPPORTED" else ()),
                refuting_evidence_refs=assessment["refuting_evidence_refs"]
                or (evidence_refs if status == "REFUTED" else ()),
                status=status,
                confidence=assessment["confidence"],
                explanation=(
                    hypothesis.get("explanation", "")
                    + f" Latest result assessment: {assessment['reason']}"
                ).strip(),
            )
            saved = self.repo.save_hypothesis(self.engagement_id, updated)
            updates.append(saved)
            statuses[hypothesis_id] = status
            if status == "SUPPORTED":
                self.metric(
                    "hypothesis_supported",
                    tags={"objective_id": objective["objective_id"], "hypothesis_id": hypothesis_id},
                )
            elif status == "REFUTED":
                self.metric(
                    "hypothesis_refuted",
                    tags={"objective_id": objective["objective_id"], "hypothesis_id": hypothesis_id},
                )
            elif status == "INCONCLUSIVE":
                self.metric(
                    "hypothesis_inconclusive",
                    tags={"objective_id": objective["objective_id"], "hypothesis_id": hypothesis_id},
                )
        current = self.repo.get_objective(
            self.engagement_id, objective["objective_id"]
        ) or objective
        if not linked_ids:
            # Graph-derived and other hypothesis-less objectives are assessed
            # directly against the observations from their strategy steps.
            assessment = self._assess_objective_against_observations(
                current, correlated_observations
            )
            current_status = current.get("status")
            if current_status in RESOLVED_OBJECTIVE_STATUSES:
                return updates, statuses
            assessment_refs = (
                assessment.get("supporting_evidence_refs")
                if assessment.get("status") == "SUPPORTED"
                else assessment.get("refuting_evidence_refs")
            ) or []
            evidence = _unique(
                [
                    *(current.get("supporting_evidence_refs") or []),
                    *assessment_refs,
                ]
            )
            if assessment["status"] == "SUPPORTED":
                self._transition_objective(
                    current,
                    ObjectiveStatus.AWAITING_VERIFICATION,
                    updates={"supporting_evidence_refs": evidence},
                    reason=assessment["reason"],
                )
            elif assessment["status"] == "REFUTED":
                self._transition_objective(
                    current,
                    ObjectiveStatus.REFUTED,
                    updates={"supporting_evidence_refs": evidence},
                    reason=assessment["reason"],
                )
            else:
                try:
                    self.repo.update_objective(
                        self.engagement_id,
                        current["objective_id"],
                        {"supporting_evidence_refs": evidence},
                    )
                except Exception:
                    pass
            return updates, statuses
        if not statuses:
            return updates, statuses
        if current.get("status") in RESOLVED_OBJECTIVE_STATUSES:
            return updates, statuses
        evidence = _unique(
            [
                *(current.get("supporting_evidence_refs") or []),
                *evidence_refs,
            ]
        )
        if any(status == "SUPPORTED" for status in statuses.values()):
            self._transition_objective(
                current,
                ObjectiveStatus.AWAITING_VERIFICATION,
                updates={"supporting_evidence_refs": evidence},
                reason="supporting observations linked to the hypothesis; verify independently before making a finding",
            )
        elif any(status == "REFUTED" for status in statuses.values()):
            self._transition_objective(
                current,
                ObjectiveStatus.REFUTED,
                updates={"supporting_evidence_refs": evidence},
                reason="observations refuted the hypothesis",
            )
        else:
            try:
                self.repo.update_objective(
                    self.engagement_id,
                    current["objective_id"],
                    {"supporting_evidence_refs": evidence},
                )
            except Exception:
                pass
        return updates, statuses

    def _assess_objective_against_observations(
        self, objective: Mapping[str, Any], observations: Sequence[Mapping[str, Any]]
    ) -> dict[str, Any]:
        """Assess a hypothesis-less objective with correlated evidence rules."""
        provenance = dict(objective.get("provenance") or {})
        owner = str(
            provenance.get("owner")
            or self.context.get("owner_identity")
            or ""
        )
        actor = str(provenance.get("actor") or "")
        resource = str(
            provenance.get("resource") or self.context.get("resource") or ""
        )
        targets = list(objective.get("target_refs") or [])
        question = str(
            objective.get("security_question")
            or objective.get("statement")
            or objective.get("title")
            or ""
        )
        return assess_evidence(
            question=question,
            observations=observations,
            targets=targets,
            owner=owner,
            actor=actor,
            resource=resource,
            context=self.context,
        )

    def _assess_hypothesis_against_observations(
        self, hypothesis: Mapping[str, Any], observations: Sequence[Mapping[str, Any]]
    ) -> dict[str, Any]:
        targets = list(hypothesis.get("target_entities") or [])
        resource = ""
        for target in targets:
            text = str(target)
            if text.startswith("resource:"):
                resource = text.removeprefix("resource:")
        return assess_evidence(
            question=str(
                hypothesis.get("security_question")
                or hypothesis.get("statement")
                or ""
            ),
            observations=observations,
            targets=targets,
            owner=str(self.context.get("owner_identity") or ""),
            actor="",
            resource=resource,
            context=self.context,
        )

    def _terminate_objective(
        self,
        objective: Mapping[str, Any],
        strategy: Any,
        reason: str,
    ) -> dict[str, Any]:
        objective_id = objective["objective_id"]
        strategy_obj = (
            strategy
            if isinstance(strategy, AttackStrategy)
            else self.repo.latest_strategy(self.engagement_id, objective_id)
        )
        if isinstance(strategy_obj, Mapping):
            strategy_obj = self._strategy_from_row(strategy_obj)
        revision_row: dict[str, Any] = {}
        if isinstance(strategy_obj, AttackStrategy):
            previous_snapshot = strategy_obj.to_dict(include_steps=True)
            terminated = AttackStrategy.from_dict(previous_snapshot)
            terminated.id = strategy_id_for(
                self.engagement_id, objective_id, strategy_obj.revision + 1
            )
            terminated.revision = strategy_obj.revision + 1
            terminated.parent_strategy_id = strategy_obj.id
            terminated.status = StrategyStatus.TERMINATED.value
            terminated.revision_kind = RevisionKind.TERMINATION.value
            terminated.revision_trigger = reason
            terminated.revision_reason = f"bounded investigation stopped: {reason}"
            terminated.updated_at = _now_iso()
            try:
                self.repo.update_strategy(
                    self.engagement_id,
                    strategy_obj.id,
                    {"status": StrategyStatus.SUPERSEDED.value},
                    now=self.clock() if callable(self.clock) else None,
                )
            except Exception:
                pass
            self._persist_strategy(terminated)
            try:
                revision_row = self.repo.record_strategy_revision(
                    self.engagement_id,
                    {
                        "revision_id": f"{terminated.id}:termination",
                        "objective_id": objective_id,
                        "strategy_id": terminated.id,
                        "previous_strategy_id": strategy_obj.id,
                        "revision_number": terminated.revision,
                        "revision_kind": RevisionKind.TERMINATION.value,
                        "trigger": reason,
                        "triggering_observation_ids": list(
                            objective.get("source_observation_ids") or []
                        ),
                        "reason": terminated.revision_reason,
                        "changed_steps": [],
                        "retained_steps": [
                            step.id
                            for step in strategy_obj.steps
                            if step.execution_status == StepStatus.COMPLETED.value
                        ],
                        "abandoned_steps": [
                            step.id
                            for step in strategy_obj.steps
                            if step.execution_status != StepStatus.COMPLETED.value
                        ],
                        "new_prerequisites": [],
                        "expected_outcomes": [],
                        "supporting_evidence_refs": list(
                            objective.get("supporting_evidence_refs") or []
                        ),
                        "previous_snapshot": previous_snapshot,
                        "new_snapshot": terminated.to_dict(include_steps=True),
                        "meaningful": False,
                    },
                    now=self.clock() if callable(self.clock) else None,
                )
            except Exception:
                pass
            self.metric(
                "strategy_revision",
                tags={
                    "objective_id": objective_id,
                    "strategy_id": terminated.id,
                    "kind": RevisionKind.TERMINATION.value,
                    "trigger": reason,
                    "meaningful": False,
                },
            )
        updated_objective = self._transition_objective(
            objective,
            ObjectiveStatus.INCONCLUSIVE,
            reason=f"bounded investigation terminated: {reason}",
        ) or objective
        self.metric(
            "investigation_terminated",
            tags={"objective_id": objective_id, "reason": reason},
        )
        return {
            "type": "terminated",
            "objective_id": objective_id,
            "objective_status": updated_objective.get("status"),
            "reason": reason,
            "revision": revision_row.get("revision_number") if revision_row else None,
            "strategy_id": revision_row.get("strategy_id") if revision_row else "",
        }

    # ── verification and reporting hooks ────────────────────────────────

    def _load_authoritative_verification(self, verification_result_id: str) -> Mapping[str, Any] | None:
        if self.verification_record_loader is not None:
            try:
                return self.verification_record_loader(verification_result_id)
            except Exception:
                return None
        try:
            from spec.verification_authority import load_verification_record

            return load_verification_record(verification_result_id)
        except Exception:
            return None

    def _reject_verification(
        self, objective_id: str, reason: str, **tags: Any
    ) -> dict[str, Any]:
        self.metric(
            "verification_rejected",
            tags={"objective_id": objective_id, "reason": reason[:300], **tags},
        )
        return {"verified": False, "objective_id": objective_id, "reason": reason}

    def record_verification(
        self, objective_id: str, verification: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Promote a supported objective only on an authoritative persisted record.

        A caller-supplied assertion (``verified: true``, ``status: success`` or
        even proof-status-shaped metadata) is never proof. Promotion requires a
        persisted verification row resolved by id, validated for engagement,
        finding, contract/verifier provenance, reproduced outcome, authorization,
        freshness and captured evidence references.
        """
        objective = self.repo.get_objective(self.engagement_id, objective_id)
        if objective is None:
            return {"verified": False, "reason": "objective not found"}
        payload = dict(verification or {}) if isinstance(verification, Mapping) else {}
        required_fields = (
            "verification_result_id",
            "finding_id",
            "proof_status",
            "contract_id",
            "contract_version",
            "verifier_id",
            "verifier_version",
        )
        missing = [
            field
            for field in required_fields
            if not str(payload.get(field) or "").strip()
        ]
        if missing:
            return self._reject_verification(
                objective_id,
                "authoritative verification fields are missing: " + ", ".join(missing),
                missing=missing,
            )
        presentation_status = str(payload.get("proof_status") or "").strip().lower()
        if presentation_status != "reproduced":
            return self._reject_verification(
                objective_id,
                f"proof_status {presentation_status!r} is not authoritative 'reproduced'",
            )
        verification_result_id = str(payload["verification_result_id"]).strip()
        finding_id = str(payload["finding_id"]).strip()
        evidence_refs = _unique(payload.get("evidence_refs") or [])
        if not evidence_refs:
            return self._reject_verification(
                objective_id,
                "verification supplies no evidence references",
            )
        record = self._load_authoritative_verification(verification_result_id)
        if record is None:
            return self._reject_verification(
                objective_id,
                "no authoritative persisted verification record exists for the supplied id",
                verification_result_id=verification_result_id,
            )
        try:
            from spec.verification_authority import validate_record
        except Exception as exc:  # authority unavailable fails closed
            return self._reject_verification(
                objective_id, f"verification authority unavailable: {exc}"
            )
        error = validate_record(
            dict(record),
            engagement_id=self.engagement_id,
            finding_id=finding_id,
            proof_status=presentation_status,
            contract_id=str(payload["contract_id"]),
            contract_version=str(payload["contract_version"]),
            verifier_id=str(payload["verifier_id"]),
            verifier_version=str(payload["verifier_version"]),
            evidence_refs=list(evidence_refs),
            verification_timestamp=str(payload.get("verification_timestamp") or ""),
        )
        if error:
            return self._reject_verification(
                objective_id,
                f"authoritative verification record failed validation: {error}",
                verification_result_id=verification_result_id,
            )
        # Freshness: an old record cannot silently promote a new objective.
        created_raw = record.get("created_at")
        try:
            from datetime import datetime as _dt

            if isinstance(created_raw, _dt):
                created = created_raw if created_raw.tzinfo else created_raw.replace(tzinfo=UTC)
            else:
                created = _dt.fromisoformat(str(created_raw).replace("Z", "+00:00"))
                if created.tzinfo is None:
                    created = created.replace(tzinfo=UTC)
            max_age = float(self.context.get("max_verification_age_seconds", 30 * 86400))
            now = (
                self.clock()
                if callable(self.clock)
                else datetime.now(UTC)
            )
            if not isinstance(now, datetime):
                now = datetime.fromisoformat(str(now).replace("Z", "+00:00"))
            if now.tzinfo is None:
                now = now.replace(tzinfo=UTC)
            if max_age > 0 and (now - created).total_seconds() > max_age:
                return self._reject_verification(
                    objective_id,
                    "authoritative verification record is stale",
                    verification_result_id=verification_result_id,
                )
        except Exception:
            return self._reject_verification(
                objective_id,
                "authoritative verification record has no valid freshness timestamp",
            )
        # The verified finding must be the objective's linked finding when known.
        objective_provenance = dict(objective.get("provenance") or {})
        objective_finding = str(
            objective_provenance.get("finding_id")
            or objective_provenance.get("source_finding_id")
            or ""
        ).strip()
        if objective_finding and objective_finding != finding_id:
            return self._reject_verification(
                objective_id,
                "authoritative verification belongs to a different finding than the objective",
            )
        proof = {
            "verification_result_id": verification_result_id,
            "finding_id": finding_id,
            "verifier_id": str(payload["verifier_id"]),
            "contract_id": str(payload["contract_id"]),
            "contract_version": str(payload["contract_version"]),
            "verifier_version": str(payload["verifier_version"]),
            "proof_status": "reproduced",
            "evidence_refs": evidence_refs,
            "verified_at": str(created_raw),
        }
        # Promote only graph relationships that belong to this objective's
        # candidate path(s) or target references. Unrelated edges are never
        # promoted by an unrelated verification.
        confirmed_edges: list[str] = []
        provenance = objective_provenance
        allowed_nodes: set[str] = set()
        relevant_keys: set[str] = set(objective.get("target_refs") or [])
        try:
            for linked_path in self.repo.paths_for_objective(
                self.engagement_id, objective_id
            ):
                allowed_nodes.update(
                    str(item) for item in (linked_path.get("node_sequence") or [])
                )
        except Exception:
            pass
        for node_id in allowed_nodes:
            node = self.graph.get_node(node_id)
            if node is not None:
                relevant_keys.add(node.canonical_key or node.node_id)
        for rel in list(self.graph.list_relationships()):
            if rel.relationship_type not in {
                RelationshipType.CAN_ACCESS.value,
                RelationshipType.CONTAINS.value,
            }:
                continue
            if rel.state == RelationshipState.CONFIRMED.value:
                continue
            source_node = self.graph.get_node(rel.source_node)
            target_node = self.graph.get_node(rel.target_node)
            if source_node is None or target_node is None:
                continue
            source_relevant = (
                source_node.node_id in allowed_nodes
                or (source_node.canonical_key or "") in relevant_keys
            )
            target_relevant = (
                target_node.node_id in allowed_nodes
                or (target_node.canonical_key or "") in relevant_keys
            )
            if not (source_relevant and target_relevant):
                continue
            try:
                self.graph.confirm(
                    rel.relationship_id,
                    verification_proof=proof,
                    evidence_refs=evidence_refs,
                )
                confirmed_edges.append(rel.relationship_id)
            except Exception:
                continue
        current = dict(objective)
        if current.get("status") in {
            ObjectiveStatus.INVESTIGATING.value,
            ObjectiveStatus.READY.value,
            ObjectiveStatus.PROPOSED.value,
            ObjectiveStatus.ASSIGNED.value,
            ObjectiveStatus.RUNNING.value,
        }:
            current = self._transition_objective(
                current,
                ObjectiveStatus.AWAITING_VERIFICATION,
                updates={
                    "supporting_evidence_refs": evidence_refs,
                    "provenance": {**provenance, "verification": proof},
                },
                reason="authoritative verification record received",
                prerequisites_satisfied=True,
            ) or current
        if current.get("status") == ObjectiveStatus.AWAITING_VERIFICATION.value:
            current = self._transition_objective(
                current,
                ObjectiveStatus.SUPPORTED,
                updates={
                    "supporting_evidence_refs": evidence_refs,
                    "provenance": {**provenance, "verification": proof},
                },
                reason="persisted verification proves the objective",
            ) or current
        if current.get("status") in {
            ObjectiveStatus.SUPPORTED.value,
            ObjectiveStatus.AWAITING_VERIFICATION.value,
        }:
            current = self._transition_objective(
                current,
                ObjectiveStatus.COMPLETED,
                completion_verified=True,
                updates={
                    "supporting_evidence_refs": evidence_refs,
                    "provenance": {**provenance, "verification": proof},
                },
                reason="authoritative verification completed the objective",
            ) or current
        for hypothesis_id in objective.get("source_hypothesis_ids") or []:
            hypothesis = self.repo.get_hypothesis(self.engagement_id, hypothesis_id)
            if hypothesis is None:
                continue
            updated = apply_hypothesis_update(
                hypothesis,
                supporting_observation_ids=[],
                refuting_observation_ids=[],
                supporting_evidence_refs=evidence_refs,
                status="SUPPORTED",
                confidence=max(float(hypothesis.get("confidence") or 0.0), 0.9),
                explanation=(
                    hypothesis.get("explanation", "")
                    + " Independently verified against an authorized control."
                ).strip(),
            )
            try:
                self.repo.save_hypothesis(self.engagement_id, updated)
            except Exception:
                pass
        self.metric(
            "verification_completed",
            tags={
                "objective_id": objective_id,
                "verification_result_id": verification_result_id,
                "finding_id": finding_id,
                "proof_status": "reproduced",
                "confirmed_edges": confirmed_edges,
            },
        )
        if objective.get("provenance", {}).get("source") == "attack_path" or objective.get("candidate_path_refs"):
            self.metric(
                "multi_hop_verified",
                tags={
                    "objective_id": objective_id,
                    "path_ids": list(objective.get("candidate_path_refs") or []),
                },
            )
        return {
            "verified": True,
            "objective_id": objective_id,
            "objective_status": current.get("status"),
            "proof": proof,
            "confirmed_edges": confirmed_edges,
        }

    def note_report(self, objective_id: str, *, finding_id: str = "") -> dict[str, Any]:
        objective = self.repo.get_objective(self.engagement_id, objective_id)
        if objective is None:
            return {"recorded": False, "reason": "objective not found"}
        verification = (
            (objective.get("provenance") or {}).get("verification") or {}
        )
        if not isinstance(verification, Mapping) or not str(
            verification.get("verification_result_id") or ""
        ).strip():
            return {
                "recorded": False,
                "reason": "objective has no authoritative verification record",
            }
        proof_finding = str(verification.get("finding_id") or "").strip()
        if finding_id and proof_finding and finding_id != proof_finding:
            return {
                "recorded": False,
                "reason": "report finding does not match the verified finding",
            }
        self.metric(
            "verification_to_report",
            tags={"objective_id": objective_id, "finding_id": finding_id},
        )
        return {
            "recorded": True,
            "objective_id": objective_id,
            "finding_id": finding_id,
            "verification_result_id": str(verification.get("verification_result_id") or ""),
        }


__all__ = [
    "ACTIVE_OBJECTIVE_STATUSES",
    "OffensiveInvestigationEngine",
    "RESOLVED_OBJECTIVE_STATUSES",
]
