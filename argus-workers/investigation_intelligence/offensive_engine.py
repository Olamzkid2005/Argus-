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
import os
import re
import threading
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin, urlsplit

from agent.engagement_observations import extract_structured_observations
from database.investigation_repository import (
    InvestigationRepository,
    OptimisticConcurrencyError,
    RepositoryValidationError,
    add_seconds,
    to_iso,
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
    OutcomeEvaluation,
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
        execution_owner_id: str = "",
        auth_sessions: Any = None,
        credential_provider: Callable[[str], Mapping[str, Any]] | None = None,
        clock: Any = None,
        budget: RevisionBudget | None = None,
        canonical_graph: Any = None,
        verification_record_loader: Callable[[str], Mapping[str, Any] | None] | None = None,
        observation_cursor_name: str = "hypothesis_generation",
        retry_max_attempts: int = 5,
        retry_base_delay_seconds: float = 1.0,
        retry_max_delay_seconds: float = 300.0,
        retry_lease_seconds: float = 60.0,
        retry_poll_interval_seconds: float = 5.0,
        graph_sync_max_attempts: int | None = None,
        auto_recover: bool = True,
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
        # agent_id is the logical worker type (for example "react-agent").
        # execution_owner_id uniquely identifies this engine instance/worker
        # attempt so two production workers with the same logical type cannot
        # claim or heartbeat each other's objective.
        self.agent_id = str(agent_id or "react-agent").strip() or "react-agent"
        self.execution_owner_id = (
            str(execution_owner_id or "").strip()
            or f"{self.agent_id}:{os.getpid()}:{uuid.uuid4().hex[:16]}"
        )
        self._owned_claim_tokens: dict[str, str] = {}
        self.auth_sessions = auth_sessions
        self.credential_provider = credential_provider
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
        self.retry_max_attempts = max(1, int(retry_max_attempts))
        self.retry_base_delay_seconds = max(0.0, float(retry_base_delay_seconds))
        self.retry_max_delay_seconds = max(
            self.retry_base_delay_seconds, float(retry_max_delay_seconds)
        )
        self.retry_lease_seconds = max(0.0, float(retry_lease_seconds))
        self.retry_poll_interval_seconds = max(
            0.0, float(retry_poll_interval_seconds)
        )
        self.graph_sync_max_attempts = max(
            1,
            int(
                self.retry_max_attempts
                if graph_sync_max_attempts is None
                else graph_sync_max_attempts
            ),
        )
        self._retry_worker_thread: threading.Thread | None = None
        self._retry_stop = threading.Event()
        if auto_recover:
            self._startup_recovery()

    # ── recovery lifecycle ───────────────────────────────────────────────

    def _clock_value(self) -> Any:
        return self.clock() if callable(self.clock) else None

    def _startup_recovery(self) -> None:
        """Reconcile the canonical graph and drain eligible retries at startup."""
        if self.canonical_graph is not None:
            try:
                self.reconcile_canonical_graph()
            except Exception:
                pass
        try:
            self.process_due_retries()
        except Exception:
            pass

    def attach_canonical_graph(
        self, activator: Any, *, reconcile: bool = True
    ) -> dict[str, Any]:
        """Attach a canonical graph and backfill existing persisted records."""
        self.canonical_graph = activator
        if activator is None or not reconcile:
            return {"attached": activator is not None, "converged": False}
        return self.reconcile_canonical_graph()

    def _retry_delay_seconds(self, attempt_number: int) -> float:
        exponent = max(0, int(attempt_number) - 1)
        delay = self.retry_base_delay_seconds * (2 ** min(exponent, 20))
        return max(0.0, min(self.retry_max_delay_seconds, delay))

    def process_due_retries(self, *, limit: int = 100) -> dict[str, Any]:
        """Claim and process due observation retries independently of ingest."""
        now = self._clock_value()
        created: list[dict[str, Any]] = []
        processed = 0
        failed = 0
        exhausted = 0
        try:
            claimed = self.repo.claim_due_observation_retries(
                self.engagement_id,
                self.observation_cursor_name,
                now=now,
                lease_owner=self.execution_owner_id,
                lease_seconds=self.retry_lease_seconds,
                limit=limit,
            )
        except Exception:
            claimed = []
        for row in claimed:
            observation_id = str(row.get("observation_id") or "")
            lease_owner = str(row.get("lease_owner") or "")
            attempts = int(row.get("attempts") or 0)
            if not observation_id or not lease_owner:
                continue
            if attempts > self.retry_max_attempts:
                try:
                    self.repo.fail_observation_retry(
                        self.engagement_id,
                        self.observation_cursor_name,
                        observation_id,
                        lease_owner=lease_owner,
                        error="retry attempts exhausted after lease recovery",
                        terminal=True,
                        now=now,
                    )
                except Exception:
                    pass
                exhausted += 1
                self.metric(
                    "hypothesis_retry_exhausted",
                    tags={"observation_id": observation_id},
                )
                continue
            observation = self.repo.get_observation(
                self.engagement_id, observation_id
            )
            if observation is None:
                try:
                    self.repo.complete_observation_retry(
                        self.engagement_id,
                        self.observation_cursor_name,
                        observation_id,
                        lease_owner=lease_owner,
                        now=self._clock_value(),
                    )
                except Exception:
                    pass
                continue
            lease_lost = {"value": False}

            def renew_lease() -> bool:
                if lease_lost["value"]:
                    return False
                try:
                    renewed = self.repo.renew_observation_retry_lease(
                        self.engagement_id,
                        self.observation_cursor_name,
                        observation_id,
                        lease_owner=lease_owner,
                        lease_seconds=self.retry_lease_seconds,
                        now=self._clock_value(),
                    )
                except Exception:
                    renewed = False
                if not renewed:
                    lease_lost["value"] = True
                return renewed

            heartbeat_stop = threading.Event()
            heartbeat: threading.Thread | None = None
            if self.retry_lease_seconds > 0:
                heartbeat_interval = max(0.01, self.retry_lease_seconds / 3.0)

                def heartbeat_loop() -> None:
                    while not heartbeat_stop.wait(heartbeat_interval):
                        if not renew_lease():
                            return

                heartbeat = threading.Thread(
                    target=heartbeat_loop,
                    name=f"argus-retry-lease-{observation_id[:24]}",
                    daemon=True,
                )
                heartbeat.start()
            if not renew_lease():
                heartbeat_stop.set()
                if heartbeat is not None and heartbeat.is_alive():
                    heartbeat.join(timeout=1.0)
                self.metric(
                    "hypothesis_retry_lease_lost",
                    tags={"observation_id": observation_id},
                )
                continue
            try:
                batch_created, _unhandled, failed_ids = (
                    self._persist_observation_hypotheses(
                        [observation],
                        retrying=True,
                        retry_claims={observation_id: lease_owner},
                        lease_guard=renew_lease,
                    )
                )
            except Exception as exc:  # noqa: BLE001 - bounded retry failure
                heartbeat_stop.set()
                if heartbeat is not None and heartbeat.is_alive():
                    heartbeat.join(timeout=1.0)
                if lease_lost["value"]:
                    self.metric(
                        "hypothesis_retry_lease_lost",
                        tags={"observation_id": observation_id},
                    )
                    continue
                terminal = attempts >= self.retry_max_attempts
                next_at = (
                    None
                    if terminal
                    else add_seconds(
                        to_iso(now),
                        self._retry_delay_seconds(max(1, attempts)),
                    )
                )
                try:
                    self.repo.fail_observation_retry(
                        self.engagement_id,
                        self.observation_cursor_name,
                        observation_id,
                        lease_owner=lease_owner,
                        error=str(exc),
                        next_retry_at=next_at,
                        terminal=terminal,
                        now=self._clock_value(),
                    )
                except Exception:
                    pass
                failed += 1
                if terminal:
                    exhausted += 1
                continue
            finally:
                heartbeat_stop.set()
                if heartbeat is not None and heartbeat.is_alive():
                    heartbeat.join(timeout=1.0)
            if lease_lost["value"]:
                self.metric(
                    "hypothesis_retry_lease_lost",
                    tags={"observation_id": observation_id},
                )
                continue
            created.extend(batch_created)
            if observation_id in failed_ids:
                failed += 1
                try:
                    current = self.repo.get_observation_retry(
                        self.engagement_id,
                        self.observation_cursor_name,
                        observation_id,
                    )
                except Exception:
                    current = None
                if current is not None and str(current.get("status") or "") == "failed":
                    exhausted += 1
                continue
            if not renew_lease():
                self.metric(
                    "hypothesis_retry_lease_lost",
                    tags={"observation_id": observation_id},
                )
                continue
            try:
                completed = self.repo.complete_observation_retry(
                    self.engagement_id,
                    self.observation_cursor_name,
                    observation_id,
                    lease_owner=lease_owner,
                    now=self._clock_value(),
                )
            except Exception:
                completed = False
            if completed:
                processed += 1
        if created:
            self._sync_canonical_graph(created)
        return {
            "claimed": len(claimed),
            "processed": processed,
            "failed": failed,
            "exhausted": exhausted,
            "hypotheses_created": created,
        }

    def start_retry_worker(self, *, poll_interval: float | None = None) -> bool:
        """Start the background retry loop that drains durable retries."""
        current = self._retry_worker_thread
        if current is not None and current.is_alive():
            return False
        interval = (
            self.retry_poll_interval_seconds
            if poll_interval is None
            else max(0.0, float(poll_interval))
        )
        stop_event = threading.Event()
        self._retry_stop = stop_event

        def loop() -> None:
            while not stop_event.is_set():
                try:
                    self.process_due_retries()
                except Exception:
                    pass
                try:
                    self.process_due_graph_sync()
                except Exception:
                    pass
                stop_event.wait(interval if interval > 0 else 0.05)

        thread = threading.Thread(
            target=loop,
            name=f"argus-observation-retries-{self.engagement_id[:24]}",
            daemon=True,
        )
        self._retry_worker_thread = thread
        thread.start()
        return True

    def stop_retry_worker(self, timeout: float = 2.0) -> None:
        event = getattr(self, "_retry_stop", None)
        if event is not None:
            event.set()
        thread = self._retry_worker_thread
        if (
            thread is not None
            and thread.is_alive()
            and thread is not threading.current_thread()
        ):
            thread.join(timeout=timeout)
        self._retry_worker_thread = None

    def process_due_graph_sync(self, *, limit: int = 100) -> dict[str, Any]:
        """Retry pending/failed canonical graph writes with bounded backoff."""
        result = {
            "claimed": 0,
            "synced": 0,
            "failed": 0,
            "exhausted": 0,
        }
        if self.canonical_graph is None:
            return result
        now = self._clock_value()
        try:
            claimed = self.repo.claim_due_graph_sync(
                self.engagement_id,
                now=now,
                lease_owner=self.execution_owner_id,
                lease_seconds=self.retry_lease_seconds,
                limit=limit,
            )
        except Exception:
            claimed = []
        result["claimed"] = len(claimed)
        for row in claimed:
            entity_type = str(row.get("entity_type") or "")
            entity_id = str(row.get("entity_id") or "")
            lease_owner = str(row.get("lease_owner") or "")
            attempts = int(row.get("attempts") or 0)
            if not entity_type or not entity_id or not lease_owner:
                continue
            if attempts > self.graph_sync_max_attempts:
                try:
                    self.repo.mark_graph_sync_failed(
                        self.engagement_id,
                        entity_type,
                        entity_id,
                        fingerprint=str(row.get("fingerprint") or ""),
                        error="graph sync attempts exhausted after lease recovery",
                        terminal=True,
                        lease_owner=lease_owner,
                        now=now,
                    )
                except Exception:
                    pass
                result["exhausted"] += 1
                continue
            spec = self._graph_sync_entity_spec(entity_type, entity_id)
            if spec is None:
                # The underlying record no longer exists. Close the sync row so
                # it is not retried forever.
                try:
                    committed = self.repo.mark_graph_sync_synced(
                        self.engagement_id,
                        entity_type,
                        entity_id,
                        fingerprint=str(row.get("fingerprint") or ""),
                        lease_owner=lease_owner,
                        now=now,
                    )
                except Exception:
                    committed = False
                if committed:
                    result["synced"] += 1
                continue
            fingerprint, apply = spec
            if self._sync_entity(
                entity_type,
                entity_id,
                fingerprint,
                apply,
                now=now,
                lease_owner=lease_owner,
                attempts=attempts,
            ):
                result["synced"] += 1
            else:
                result["failed"] += 1
                if attempts >= self.graph_sync_max_attempts:
                    result["exhausted"] += 1
        return result

    # Alias that names the purpose of the loop for callers that schedule it.
    process_graph_sync_retries = process_due_graph_sync

    def _resolve_objective_link_entity(
        self, entity_id: str
    ) -> tuple[str, str] | None:
        marker = ":objective:"
        if marker in entity_id:
            hypothesis_id, rest = entity_id.split(marker, 1)
            return hypothesis_id, "objective:" + rest
        candidates: list[tuple[str, str]] = []
        try:
            for hypothesis in self.repo.list_hypotheses(
                self.engagement_id, limit=1000, offset=0
            ):
                hypothesis_id = str(hypothesis.get("hypothesis_id") or "")
                for objective_id in hypothesis.get("objective_ids") or []:
                    candidates.append((hypothesis_id, str(objective_id or "")))
        except Exception:
            pass
        try:
            for objective in self.repo.list_objectives(self.engagement_id):
                objective_id = str(objective.get("objective_id") or "")
                for hypothesis_id in [
                    *(objective.get("hypothesis_refs") or []),
                    *(objective.get("source_hypothesis_ids") or []),
                ]:
                    candidates.append((str(hypothesis_id or ""), objective_id))
        except Exception:
            pass
        for hypothesis_id, objective_id in candidates:
            if f"{hypothesis_id}:{objective_id}" == entity_id:
                return hypothesis_id, objective_id
        return None

    def _graph_sync_entity_spec(
        self, entity_type: str, entity_id: str
    ) -> tuple[str, Callable[[], None]] | None:
        if entity_type == "observation":
            try:
                observation = self.repo.get_observation(
                    self.engagement_id, entity_id
                )
            except Exception:
                observation = None
            if observation is None:
                return None
            return (
                self._observation_fingerprint(observation),
                lambda o=observation: self._apply_observation_sync(o),
            )
        if entity_type == "hypothesis":
            try:
                hypothesis = self.repo.get_hypothesis(
                    self.engagement_id, entity_id
                )
            except Exception:
                hypothesis = None
            if hypothesis is None:
                return None
            return (
                self._hypothesis_fingerprint(hypothesis),
                lambda h=hypothesis: self._apply_hypothesis_sync(h),
            )
        if entity_type == "objective":
            try:
                objective = self.repo.get_objective(
                    self.engagement_id, entity_id
                )
            except Exception:
                objective = None
            if objective is None:
                return None
            return (
                self._objective_fingerprint(objective),
                lambda o=objective: self._apply_objective_sync(o),
            )
        if entity_type == "objective_link":
            parsed = self._resolve_objective_link_entity(entity_id)
            if parsed is None:
                return None
            hypothesis_id, objective_id = parsed
            return (
                self._objective_link_fingerprint(hypothesis_id, objective_id),
                lambda h=hypothesis_id, o=objective_id: self._apply_objective_link_sync(
                    h, o
                ),
            )
        return None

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
        for observation in stored:
            observation_id = str(observation.get("observation_id") or "")
            if observation_id:
                self._mark_graph_sync_pending(
                    "observation",
                    observation_id,
                    fingerprint=self._observation_fingerprint(observation),
                )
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

        A failed hypothesis write is never treated as processed evidence: its
        observation is stored in a durable retry queue and retried before the
        cursor advances. If even queueing fails, the cursor stops before the
        affected observation so the next pass sees it again.
        """
        created: list[dict[str, Any]] = []
        now = self.clock() if callable(self.clock) else None
        # Retries run through the durable leased queue. The independent worker
        # uses the same path; this call only opportunistically drains due work.
        retry_result = self.process_due_retries()
        created.extend(retry_result.get("hypotheses_created") or [])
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
            page_created, unhandled_ids, _failed = self._persist_observation_hypotheses(
                page
            )
            created.extend(page_created)
            if unhandled_ids:
                # Queueing failed too: advance only to the last observation
                # before the first unhandled failure, never past it.
                safe_index = len(page) - 1
                for index, item in enumerate(page):
                    if str(item.get("observation_id") or "") in unhandled_ids:
                        safe_index = index - 1
                        break
                if safe_index < 0:
                    break
                last = page[safe_index]
                try:
                    self.repo.set_observation_cursor(
                        self.engagement_id,
                        self.observation_cursor_name,
                        observed_at=str(last.get("observed_at") or ""),
                        observation_id=str(last.get("observation_id") or ""),
                        now=now,
                    )
                except Exception:
                    break
                break
            last = page[-1]
            observed_at = str(last.get("observed_at") or "")
            observation_id = str(last.get("observation_id") or "")
            try:
                self.repo.set_observation_cursor(
                    self.engagement_id,
                    self.observation_cursor_name,
                    observed_at=observed_at,
                    observation_id=observation_id,
                    now=now,
                )
            except Exception:
                break
            if len(page) < batch_size:
                break
        return created

    def _sync_canonical_graph(
        self, hypotheses: Sequence[Mapping[str, Any]]
    ) -> None:
        """Mirror hypotheses, their evidence links and objective links."""
        activator = self.canonical_graph
        if activator is None:
            return
        for hypothesis in hypotheses:
            hypothesis_id = str(hypothesis.get("hypothesis_id") or "")
            if not hypothesis_id:
                continue
            fingerprint = self._hypothesis_fingerprint(hypothesis)
            self._mark_graph_sync_pending(
                "hypothesis", hypothesis_id, fingerprint=fingerprint
            )
            self._sync_entity(
                "hypothesis",
                hypothesis_id,
                fingerprint,
                lambda h=hypothesis: self._apply_hypothesis_sync(h),
                metric_name="canonical_graph_hypothesis_synced",
            )

    def _sync_canonical_hypothesis_link(
        self, hypothesis: Mapping[str, Any], objective_id: str
    ) -> None:
        updated = dict(hypothesis)
        updated["objective_ids"] = _unique(
            [*(hypothesis.get("objective_ids") or []), objective_id]
        )
        self._sync_canonical_graph([updated])
        self._sync_objective_link(updated, objective_id)

    def _sync_objective_link(
        self, hypothesis: Mapping[str, Any], objective_id: str
    ) -> None:
        hypothesis_id = str(hypothesis.get("hypothesis_id") or "")
        objective_id = str(objective_id or "")
        if not hypothesis_id or not objective_id or self.canonical_graph is None:
            return
        entity_id = f"{hypothesis_id}:{objective_id}"
        fingerprint = self._objective_link_fingerprint(hypothesis_id, objective_id)
        self._mark_graph_sync_pending(
            "objective_link", entity_id, fingerprint=fingerprint
        )
        self._sync_entity(
            "objective_link",
            entity_id,
            fingerprint,
            lambda: self._apply_objective_link_sync(hypothesis_id, objective_id),
        )

    def _sync_canonical_objective(self, objective: Mapping[str, Any]) -> None:
        objective_id = str(objective.get("objective_id") or "")
        if not objective_id or self.canonical_graph is None:
            return
        fingerprint = self._objective_fingerprint(objective)
        self._mark_graph_sync_pending(
            "objective", objective_id, fingerprint=fingerprint
        )
        self._sync_entity(
            "objective",
            objective_id,
            fingerprint,
            lambda o=objective: self._apply_objective_sync(o),
        )

    def _sync_canonical_observation(
        self, observation: Mapping[str, Any]
    ) -> None:
        """Mirror observation assets, identities and access relationships."""
        activator = self.canonical_graph
        if activator is None:
            return
        observation_id = str(observation.get("observation_id") or "")
        if not observation_id:
            return
        fingerprint = self._observation_fingerprint(observation)
        self._sync_entity(
            "observation",
            observation_id,
            fingerprint,
            lambda o=observation: self._apply_observation_sync(o),
        )

    # ── canonical graph reconciliation ───────────────────────────────────

    def _observation_fingerprint(self, observation: Mapping[str, Any]) -> str:
        return _digest(
            "observation",
            observation.get("observation_id"),
            observation.get("kind"),
            observation.get("target"),
            observation.get("status_code"),
            observation.get("source_tool"),
            observation.get("evidence_ref"),
            observation.get("facts") or {},
        )

    def _hypothesis_fingerprint(self, hypothesis: Mapping[str, Any]) -> str:
        return _digest(
            "hypothesis",
            hypothesis.get("hypothesis_id"),
            hypothesis.get("statement"),
            hypothesis.get("security_question"),
            hypothesis.get("status"),
            hypothesis.get("objective_ids") or [],
            hypothesis.get("supporting_evidence_refs") or [],
            hypothesis.get("refuting_evidence_refs") or [],
            hypothesis.get("target_entities") or [],
            hypothesis.get("source_observation_ids") or [],
        )

    def _objective_fingerprint(self, objective: Mapping[str, Any]) -> str:
        return _digest(
            "objective",
            objective.get("objective_id"),
            objective.get("title"),
            objective.get("statement"),
            objective.get("objective_type"),
            objective.get("status"),
            objective.get("security_question"),
            objective.get("hypothesis_refs") or [],
            objective.get("source_hypothesis_ids") or [],
            objective.get("supporting_evidence_refs") or [],
            objective.get("target_refs") or [],
            objective.get("provenance") or {},
        )

    def _objective_link_fingerprint(
        self, hypothesis_id: str, objective_id: str
    ) -> str:
        return _digest("objective_link", hypothesis_id, objective_id)

    def _mark_graph_sync_pending(
        self, entity_type: str, entity_id: str, *, fingerprint: str = ""
    ) -> None:
        if not entity_id:
            return
        try:
            self.repo.mark_graph_sync_pending(
                self.engagement_id,
                entity_type,
                entity_id,
                fingerprint=fingerprint,
                now=self._clock_value(),
            )
        except Exception:
            pass

    def _observation_sync_specs(
        self, observation: Mapping[str, Any]
    ) -> tuple[list[tuple[str, str]], list[tuple[str, str, str, str, str]]]:
        target = str(observation.get("target") or "").strip()
        facts = dict(observation.get("facts") or {})
        actor = str(
            facts.get("identity")
            or facts.get("principal")
            or observation.get("identity")
            or ""
        ).strip()
        owner = str(facts.get("owner") or facts.get("resource_owner") or "").strip()
        resource = str(
            facts.get("resource")
            or facts.get("resource_id")
            or facts.get("created_resource")
            or ""
        ).strip()
        endpoint = target if target.startswith(("http://", "https://")) else ""
        assets: list[tuple[str, str]] = []
        if endpoint:
            assets.append(("endpoint", endpoint))
        if resource:
            assets.append(("resource", resource))
        for identity in _unique([actor, owner]):
            assets.append(("identity", identity))
        relationships: list[tuple[str, str, str, str, str]] = []
        if endpoint and resource:
            relationships.append(
                (endpoint, "endpoint", resource, "resource", "contains")
            )
        wildcard_allow = facts.get("allowed")
        if not isinstance(wildcard_allow, bool):
            status = observation.get("status_code")
            wildcard_allow = isinstance(status, int) and status < 400
        if actor and resource and wildcard_allow:
            relationships.append(
                (actor, "identity", resource, "resource", "can_access")
            )
        if owner and resource:
            relationships.append(
                (owner, "identity", resource, "resource", "controls")
            )
        return assets, relationships

    def _apply_observation_sync(self, observation: Mapping[str, Any]) -> None:
        activator = self.canonical_graph
        if activator is None:
            raise RuntimeError("canonical graph is not attached")
        source = str(observation.get("source_tool") or "observation")
        evidence_ref = str(observation.get("evidence_ref") or "")
        assets, relationships = self._observation_sync_specs(observation)
        for asset_type, key in assets:
            activator.record_recon_asset(
                asset_type, key, source=source, evidence_ref=evidence_ref
            )
        record_relationship = getattr(activator, "record_asset_relationship", None)
        if callable(record_relationship):
            for parent, parent_type, child, child_type, kind in relationships:
                record_relationship(
                    parent,
                    parent_type,
                    child,
                    child_type,
                    relationship=kind,
                    evidence_ref=evidence_ref,
                )

    def _apply_hypothesis_sync(self, hypothesis: Mapping[str, Any]) -> None:
        activator = self.canonical_graph
        if activator is None:
            raise RuntimeError("canonical graph is not attached")
        hypothesis_id = str(hypothesis.get("hypothesis_id") or "")
        if not hypothesis_id:
            return
        activator.record_hypothesis(
            hypothesis_id,
            str(
                hypothesis.get("statement")
                or hypothesis.get("security_question")
                or ""
            )[:1000],
            suggested_objective_ids=list(hypothesis.get("objective_ids") or []),
            evidence_refs=list(hypothesis.get("supporting_evidence_refs") or []),
        )
        recorder = getattr(activator, "record_hypothesis_evidence", None)
        if callable(recorder):
            for ref in hypothesis.get("supporting_evidence_refs") or []:
                recorder(hypothesis_id, str(ref), supports=True)
            for ref in hypothesis.get("refuting_evidence_refs") or []:
                recorder(hypothesis_id, str(ref), supports=False)

    def _apply_objective_sync(self, objective: Mapping[str, Any]) -> None:
        activator = self.canonical_graph
        if activator is None:
            raise RuntimeError("canonical graph is not attached")
        recorder = getattr(activator, "record_objective", None)
        if not callable(recorder):
            return
        objective_id = str(objective.get("objective_id") or "")
        if not objective_id:
            return
        recorder(
            objective_id,
            str(
                objective.get("title")
                or objective.get("security_question")
                or objective_id
            ),
            statement=str(objective.get("statement") or ""),
            objective_type=str(objective.get("objective_type") or ""),
            status=str(objective.get("status") or ""),
            security_question=str(objective.get("security_question") or ""),
            hypothesis_refs=_unique(
                [
                    *(objective.get("hypothesis_refs") or []),
                    *(objective.get("source_hypothesis_ids") or []),
                ]
            ),
            evidence_refs=list(
                objective.get("supporting_evidence_refs") or []
            ),
        )

    def _apply_objective_link_sync(
        self, hypothesis_id: str, objective_id: str
    ) -> None:
        activator = self.canonical_graph
        if activator is None:
            raise RuntimeError("canonical graph is not attached")
        linker = getattr(activator, "link_hypothesis_objective", None)
        if callable(linker):
            linker(hypothesis_id, objective_id)

    def _sync_entity(
        self,
        entity_type: str,
        entity_id: str,
        fingerprint: str,
        apply: Callable[[], None],
        *,
        metric_name: str = "",
        now: Any = None,
        lease_owner: str | None = None,
        attempts: int | None = None,
    ) -> bool:
        now_value = self._clock_value() if now is None else now
        try:
            apply()
        except Exception as exc:  # noqa: BLE001 - recorded for replay
            if lease_owner:
                attempt_number = max(1, int(attempts or 1))
            else:
                try:
                    existing_row = self.repo.get_graph_sync(
                        self.engagement_id, entity_type, entity_id
                    )
                except Exception:
                    existing_row = None
                attempt_number = int(
                    (existing_row or {}).get("attempts") or 0
                ) + 1
            terminal = attempt_number >= self.graph_sync_max_attempts
            next_at = (
                None
                if terminal
                else add_seconds(
                    to_iso(now_value),
                    self._retry_delay_seconds(max(1, attempt_number)),
                )
            )
            try:
                self.repo.mark_graph_sync_failed(
                    self.engagement_id,
                    entity_type,
                    entity_id,
                    fingerprint=fingerprint,
                    error=str(exc),
                    next_retry_at=next_at,
                    terminal=terminal,
                    lease_owner=lease_owner,
                    now=now_value,
                )
            except Exception:
                pass
            self.metric(
                "canonical_graph_sync_error",
                tags={
                    "entity_type": entity_type,
                    "entity_id": entity_id,
                    "hypothesis_id": entity_id if entity_type == "hypothesis" else "",
                    "error": str(exc)[:200],
                },
            )
            return False
        if lease_owner:
            try:
                committed = self.repo.mark_graph_sync_synced(
                    self.engagement_id,
                    entity_type,
                    entity_id,
                    fingerprint=fingerprint,
                    lease_owner=lease_owner,
                    now=now_value,
                )
            except Exception:
                committed = False
            if not committed:
                self.metric(
                    "canonical_graph_sync_lease_lost",
                    tags={"entity_type": entity_type, "entity_id": entity_id},
                )
                return False
        else:
            try:
                self.repo.mark_graph_sync_synced(
                    self.engagement_id,
                    entity_type,
                    entity_id,
                    fingerprint=fingerprint,
                    now=now_value,
                )
            except Exception:
                pass
        self.metric(
            metric_name or "canonical_graph_entity_synced",
            tags={"entity_type": entity_type, "entity_id": entity_id},
        )
        return True

    def _list_all_observations(
        self,
    ) -> tuple[list[dict[str, Any]], list[str]]:
        items: list[dict[str, Any]] = []
        errors: list[str] = []
        observed_at = ""
        observation_id = ""
        previous_key: tuple[str, str] | None = None
        while True:
            try:
                page = self.repo.list_observations_after(
                    self.engagement_id,
                    observed_at=observed_at,
                    observation_id=observation_id,
                    limit=500,
                )
            except Exception as exc:
                errors.append(
                    f"observation enumeration failed: {exc}"
                )
                break
            if not page:
                break
            items.extend(page)
            last = page[-1]
            next_key = (
                str(last.get("observed_at") or ""),
                str(last.get("observation_id") or ""),
            )
            if next_key == previous_key:
                errors.append(
                    "observation enumeration did not advance"
                )
                break
            previous_key = next_key
            observed_at, observation_id = next_key
            if len(page) < 500:
                break
        return items, errors

    def _list_all_hypotheses(
        self,
    ) -> tuple[list[dict[str, Any]], list[str]]:
        items: list[dict[str, Any]] = []
        errors: list[str] = []
        offset = 0
        while True:
            try:
                page = self.repo.list_hypotheses(
                    self.engagement_id, limit=1000, offset=offset
                )
            except Exception as exc:
                errors.append(f"hypothesis enumeration failed: {exc}")
                break
            if not page:
                break
            items.extend(page)
            if len(page) < 1000:
                break
            offset += len(page)
        return items, errors

    def _canonical_entities(
        self,
    ) -> tuple[
        list[dict[str, Any]],
        list[dict[str, Any]],
        list[dict[str, Any]],
        list[tuple[str, str]],
        list[str],
    ]:
        observations, read_errors = self._list_all_observations()
        hypotheses, hypothesis_errors = self._list_all_hypotheses()
        read_errors = list(read_errors) + list(hypothesis_errors)
        try:
            objectives = list(self.repo.list_objectives(self.engagement_id))
        except Exception as exc:
            read_errors.append(f"objective enumeration failed: {exc}")
            objectives = []
        hypothesis_ids = {
            str(item.get("hypothesis_id") or "") for item in hypotheses
        }
        objective_ids = {
            str(item.get("objective_id") or "") for item in objectives
        }
        links: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()

        def add_link(hypothesis_id: str, objective_id: str) -> None:
            key = (hypothesis_id, objective_id)
            if (
                hypothesis_id in hypothesis_ids
                and objective_id in objective_ids
                and key not in seen
            ):
                seen.add(key)
                links.append(key)

        for hypothesis in hypotheses:
            hypothesis_id = str(hypothesis.get("hypothesis_id") or "")
            for objective_id in hypothesis.get("objective_ids") or []:
                add_link(hypothesis_id, str(objective_id or ""))
        for objective in objectives:
            objective_id = str(objective.get("objective_id") or "")
            for hypothesis_id in [
                *(objective.get("hypothesis_refs") or []),
                *(objective.get("source_hypothesis_ids") or []),
            ]:
                add_link(str(hypothesis_id or ""), objective_id)
        return observations, hypotheses, objectives, links, read_errors

    def _canonical_graph_missing(
        self,
        observations: Sequence[Mapping[str, Any]],
        hypotheses: Sequence[Mapping[str, Any]],
        objectives: Sequence[Mapping[str, Any]],
        links: Sequence[tuple[str, str]],
    ) -> list[str]:
        missing: list[str] = []

        def add(item: str) -> None:
            if item not in missing:
                missing.append(item)

        # 1. The durable sync ledger must show every expected entity synced
        # with the same fingerprint as the persisted record.
        ledger_checks: list[tuple[str, str, str]] = []
        for observation in observations:
            observation_id = str(observation.get("observation_id") or "")
            if observation_id:
                ledger_checks.append(
                    (
                        "observation",
                        observation_id,
                        self._observation_fingerprint(observation),
                    )
                )
        for hypothesis in hypotheses:
            hypothesis_id = str(hypothesis.get("hypothesis_id") or "")
            if hypothesis_id:
                ledger_checks.append(
                    (
                        "hypothesis",
                        hypothesis_id,
                        self._hypothesis_fingerprint(hypothesis),
                    )
                )
        for objective in objectives:
            objective_id = str(objective.get("objective_id") or "")
            if objective_id:
                ledger_checks.append(
                    (
                        "objective",
                        objective_id,
                        self._objective_fingerprint(objective),
                    )
                )
        for hypothesis_id, objective_id in links:
            ledger_checks.append(
                (
                    "objective_link",
                    f"{hypothesis_id}:{objective_id}",
                    self._objective_link_fingerprint(hypothesis_id, objective_id),
                )
            )
        for entity_type, entity_id, fingerprint in ledger_checks:
            try:
                row = self.repo.get_graph_sync(
                    self.engagement_id, entity_type, entity_id
                )
            except Exception as exc:
                add(f"graph_sync_read_error:{entity_type}:{entity_id}:{exc}")
                continue
            if (
                row is None
                or str(row.get("status") or "") != "synced"
                or str(row.get("fingerprint") or "") != fingerprint
            ):
                add(f"{entity_type}:{entity_id}")

        # 2. The actual canonical graph must contain all expected nodes,
        # metadata and relationships.
        activator = self.canonical_graph
        query = getattr(activator, "query_for_planner", None)
        context: Any = None
        if callable(query):
            try:
                context = query()
            except Exception as exc:
                add(f"graph_query_error:{exc}")
                context = None
        else:
            add("graph_query_unavailable")
        if not isinstance(context, Mapping):
            add("graph_query_unavailable")
            return missing

        asset_metadata: dict[tuple[str, str], Mapping[str, Any]] = {}
        for asset in context.get("assets") or []:
            if isinstance(asset, Mapping):
                key = (
                    str(asset.get("asset_type") or ""),
                    str(asset.get("canonical_key") or ""),
                )
                metadata = asset.get("metadata")
                asset_metadata[key] = (
                    metadata if isinstance(metadata, Mapping) else {}
                )
        relationship_refs: dict[tuple[str, str, str, str, str], set[str]] = {}
        for relation in context.get("asset_relationships") or []:
            if not isinstance(relation, Mapping):
                continue
            key = (
                str(relation.get("from") or ""),
                str(relation.get("from_type") or ""),
                str(relation.get("to") or ""),
                str(relation.get("to_type") or ""),
                str(relation.get("type") or ""),
            )
            refs = relationship_refs.setdefault(key, set())
            for ref in relation.get("evidence_refs") or []:
                if str(ref):
                    refs.add(str(ref))
        has_relationship_writer = callable(
            getattr(activator, "record_asset_relationship", None)
        )
        for observation in observations:
            observation_id = str(observation.get("observation_id") or "")
            if not observation_id:
                continue
            evidence_ref = str(observation.get("evidence_ref") or "")
            assets, relationships = self._observation_sync_specs(observation)
            for asset_type, key in assets:
                asset_key = (asset_type, key)
                if asset_key not in asset_metadata:
                    add(
                        f"observation_asset:{observation_id}:{asset_type}:{key}"
                    )
                elif evidence_ref:
                    metadata = asset_metadata.get(asset_key) or {}
                    metadata_refs = {
                        str(ref)
                        for ref in (metadata.get("evidence_refs") or [])
                        if str(ref)
                    }
                    if evidence_ref not in metadata_refs:
                        add(
                            "observation_asset_metadata:"
                            f"{observation_id}:{asset_type}:{key}"
                        )
            if has_relationship_writer:
                for relation in relationships:
                    relation_key = (
                        str(relation[0]),
                        str(relation[1]),
                        str(relation[2]),
                        str(relation[3]),
                        str(relation[4]),
                    )
                    if relation_key not in relationship_refs:
                        add(
                            "observation_relationship:"
                            f"{observation_id}:{relation[0]}:{relation[4]}:{relation[2]}"
                        )
                    elif evidence_ref and evidence_ref not in relationship_refs[
                        relation_key
                    ]:
                        add(
                            "observation_relationship_metadata:"
                            f"{observation_id}:{relation[0]}:{relation[4]}:{relation[2]}"
                        )

        nodes_by_id: dict[str, Mapping[str, Any]] = {}
        fact_nodes_by_ref: dict[str, list[str]] = {}
        for item in context.get("investigation_nodes") or []:
            if not isinstance(item, Mapping):
                continue
            node_id = str(item.get("id") or "")
            if not node_id:
                continue
            nodes_by_id[node_id] = item
            payload = item.get("payload")
            if isinstance(payload, Mapping) and str(
                payload.get("type") or ""
            ) == "evidence_link":
                ref = str(payload.get("evidence_ref") or "").strip()
                if ref:
                    fact_nodes_by_ref.setdefault(ref, []).append(node_id)
        investigation_edges: set[tuple[str, str, str]] = set()
        for edge in context.get("investigation_edges") or []:
            if isinstance(edge, Mapping):
                investigation_edges.add(
                    (
                        str(edge.get("source_node_id") or ""),
                        str(edge.get("target_node_id") or ""),
                        str(edge.get("edge_type") or ""),
                    )
                )

        def node_payload(node_id: str) -> Mapping[str, Any]:
            payload = (nodes_by_id.get(node_id) or {}).get("payload")
            return payload if isinstance(payload, Mapping) else {}

        def has_evidence_edge(
            hypothesis_or_objective_node: str, ref: str, edge_type: str
        ) -> bool:
            for fact_id in fact_nodes_by_ref.get(ref) or []:
                if (
                    fact_id,
                    hypothesis_or_objective_node,
                    edge_type,
                ) in investigation_edges:
                    return True
            return False

        graph_hypotheses: dict[str, str] = {}
        for item in context.get("hypotheses") or []:
            if isinstance(item, Mapping):
                hypothesis_id = str(item.get("hypothesis_id") or "")
                if hypothesis_id:
                    graph_hypotheses[hypothesis_id] = str(item.get("id") or "")
        for hypothesis in hypotheses:
            hypothesis_id = str(hypothesis.get("hypothesis_id") or "")
            if not hypothesis_id:
                continue
            node_id = graph_hypotheses.get(hypothesis_id)
            if not node_id:
                add(f"hypothesis:{hypothesis_id}")
                continue
            payload = node_payload(node_id)
            expected_description = str(
                hypothesis.get("statement")
                or hypothesis.get("security_question")
                or ""
            )[:1000]
            if str(payload.get("description") or "") != expected_description:
                add(f"hypothesis_metadata:description:{hypothesis_id}")
            expected_objectives = {
                str(item)
                for item in (hypothesis.get("objective_ids") or [])
                if str(item)
            }
            actual_objectives = {
                str(item)
                for item in (payload.get("suggested_objective_ids") or [])
                if str(item)
            }
            if not expected_objectives.issubset(actual_objectives):
                add(f"hypothesis_metadata:objectives:{hypothesis_id}")
            supporting_refs = [
                str(item)
                for item in (hypothesis.get("supporting_evidence_refs") or [])
                if str(item)
            ]
            refuting_refs = [
                str(item)
                for item in (hypothesis.get("refuting_evidence_refs") or [])
                if str(item)
            ]
            actual_refs = {
                str(item)
                for item in (payload.get("evidence_refs") or [])
                if str(item)
            }
            if not set(supporting_refs).issubset(actual_refs):
                add(f"hypothesis_metadata:evidence_refs:{hypothesis_id}")
            for ref in supporting_refs:
                if not has_evidence_edge(node_id, ref, "supports"):
                    add(
                        "hypothesis_evidence:supports:"
                        f"{hypothesis_id}:{ref}"
                    )
            for ref in refuting_refs:
                if not has_evidence_edge(node_id, ref, "refutes"):
                    add(
                        "hypothesis_evidence:refutes:"
                        f"{hypothesis_id}:{ref}"
                    )

        graph_objectives: dict[str, str] = {}
        for item in context.get("objectives") or []:
            if isinstance(item, Mapping):
                objective_id = str(item.get("objective_id") or "")
                if objective_id:
                    graph_objectives[objective_id] = str(item.get("id") or "")
        if callable(getattr(activator, "record_objective", None)):
            for objective in objectives:
                objective_id = str(objective.get("objective_id") or "")
                if not objective_id:
                    continue
                node_id = graph_objectives.get(objective_id)
                if not node_id:
                    add(f"objective:{objective_id}")
                    continue
                payload = node_payload(node_id)
                expected_title = str(
                    objective.get("title")
                    or objective.get("security_question")
                    or objective_id
                )
                if str(payload.get("title") or "") != expected_title:
                    add(f"objective_metadata:title:{objective_id}")
                for field in (
                    "statement",
                    "objective_type",
                    "status",
                    "security_question",
                ):
                    if str(payload.get(field) or "") != str(
                        objective.get(field) or ""
                    ):
                        add(
                            f"objective_metadata:{field}:{objective_id}"
                        )
                expected_hypotheses = {
                    str(item)
                    for item in [
                        *(objective.get("hypothesis_refs") or []),
                        *(objective.get("source_hypothesis_ids") or []),
                    ]
                    if str(item)
                }
                actual_hypotheses = {
                    str(item)
                    for item in (payload.get("hypothesis_ids") or [])
                    if str(item)
                }
                if not expected_hypotheses.issubset(actual_hypotheses):
                    add(f"objective_metadata:hypotheses:{objective_id}")
                objective_refs = [
                    str(item)
                    for item in (
                        objective.get("supporting_evidence_refs") or []
                    )
                    if str(item)
                ]
                actual_objective_refs = {
                    str(item)
                    for item in (payload.get("evidence_refs") or [])
                    if str(item)
                }
                if not set(objective_refs).issubset(actual_objective_refs):
                    add(
                        f"objective_metadata:evidence_refs:{objective_id}"
                    )
                for ref in objective_refs:
                    if not has_evidence_edge(node_id, ref, "evidenced_by"):
                        add(
                            "objective_evidence:"
                            f"{objective_id}:{ref}"
                        )

        if callable(getattr(activator, "link_hypothesis_objective", None)):
            for hypothesis_id, objective_id in links:
                source_node = graph_hypotheses.get(hypothesis_id)
                target_node = graph_objectives.get(objective_id)
                if (
                    not source_node
                    or not target_node
                    or (source_node, target_node, "suggests_objective")
                    not in investigation_edges
                ):
                    add(f"objective_link:{hypothesis_id}:{objective_id}")
        return missing

    def verify_canonical_graph_convergence(self) -> dict[str, Any]:
        if self.canonical_graph is None:
            return {
                "attached": False,
                "converged": False,
                "missing": [],
                "entities": 0,
            }
        observations, hypotheses, objectives, links, read_errors = (
            self._canonical_entities()
        )
        missing = self._canonical_graph_missing(
            observations, hypotheses, objectives, links
        )
        for error in read_errors:
            marker = f"read_error:{error}"
            if marker not in missing:
                missing.append(marker)
        return {
            "attached": True,
            "converged": not missing and not read_errors,
            "missing": missing,
            "read_errors": read_errors,
            "complete": not read_errors,
            "entities": len(observations)
            + len(hypotheses)
            + len(objectives)
            + len(links),
        }

    def reconcile_canonical_graph(self) -> dict[str, Any]:
        """Backfill and converge all persisted investigation records."""
        activator = self.canonical_graph
        result: dict[str, Any] = {
            "attached": activator is not None,
            "entities": 0,
            "synced": 0,
            "failed": 0,
            "failed_entities": [],
            "missing": [],
            "converged": False,
        }
        if activator is None:
            return result
        observations, hypotheses, objectives, links, read_errors = (
            self._canonical_entities()
        )
        result["read_errors"] = read_errors
        result["complete"] = not read_errors
        now = self._clock_value()
        failed_entities: list[str] = result["failed_entities"]

        def run(
            entity_type: str,
            entity_id: str,
            fingerprint: str,
            apply: Callable[[], None],
        ) -> None:
            result["entities"] += 1
            if self._sync_entity(
                entity_type,
                entity_id,
                fingerprint,
                apply,
                now=now,
            ):
                result["synced"] += 1
            else:
                result["failed"] += 1
                failed_entities.append(f"{entity_type}:{entity_id}")

        for observation in observations:
            observation_id = str(observation.get("observation_id") or "")
            if not observation_id:
                continue
            run(
                "observation",
                observation_id,
                self._observation_fingerprint(observation),
                lambda o=observation: self._apply_observation_sync(o),
            )
        for hypothesis in hypotheses:
            hypothesis_id = str(hypothesis.get("hypothesis_id") or "")
            if not hypothesis_id:
                continue
            run(
                "hypothesis",
                hypothesis_id,
                self._hypothesis_fingerprint(hypothesis),
                lambda h=hypothesis: self._apply_hypothesis_sync(h),
            )
        for objective in objectives:
            objective_id = str(objective.get("objective_id") or "")
            if not objective_id:
                continue
            run(
                "objective",
                objective_id,
                self._objective_fingerprint(objective),
                lambda o=objective: self._apply_objective_sync(o),
            )
        for hypothesis_id, objective_id in links:
            run(
                "objective_link",
                f"{hypothesis_id}:{objective_id}",
                self._objective_link_fingerprint(hypothesis_id, objective_id),
                lambda h=hypothesis_id, o=objective_id: self._apply_objective_link_sync(
                    h, o
                ),
            )
        result["missing"] = self._canonical_graph_missing(
            observations, hypotheses, objectives, links
        )
        for error in read_errors:
            marker = f"read_error:{error}"
            if marker not in result["missing"]:
                result["missing"].append(marker)
        result["converged"] = (
            result["failed"] == 0
            and not result["missing"]
            and not read_errors
        )
        self.metric(
            "canonical_graph_reconciled",
            tags={
                "converged": bool(result["converged"]),
                "entities": result["entities"],
                "failed": result["failed"],
                "missing": len(result["missing"]),
                "read_errors": len(read_errors),
            },
        )
        return result

    def _import_canonical_graph(self) -> None:
        """Import canonical asset relationships into the local planning graph.

        The investigation path planner must see relationships recorded through
        the canonical dual graph, not only relationships observed locally.
        """
        activator = self.canonical_graph
        if activator is None:
            return
        query = getattr(activator, "query_for_planner", None)
        if not callable(query):
            return
        try:
            context = query()
        except Exception:
            return
        if not isinstance(context, Mapping):
            return

        def local_node(
            asset_type: str, key: str, metadata: Mapping[str, Any] | None = None
        ):
            text = str(key or "").strip()
            if not text:
                return None
            kind = str(asset_type or "").strip().lower()
            if text.startswith(("http://", "https://")):
                path_key = _path_of(text)
                host = _host_of(text) or str(self.context.get("host") or "target")
                entry = self.graph.add_node(
                    NodeType.ENTRY_POINT,
                    f"entry:{host}",
                    label=f"Entry {host}",
                    metadata={"host": host},
                )
                endpoint = self.graph.add_node(
                    NodeType.ENDPOINT,
                    f"endpoint:{path_key}",
                    label=f"Endpoint {path_key}",
                    metadata={"url": text, "path": path_key, "host": host},
                )
                try:
                    self.graph.add_relationship(
                        entry.node_id,
                        RelationshipType.EXPOSES.value,
                        endpoint.node_id,
                        state=RelationshipState.OBSERVED.value,
                        evidence_refs=[f"canonical:{text}"],
                        origin="canonical_graph",
                        confidence=0.7,
                    )
                except Exception:
                    pass
                return endpoint
            if kind in {"resource", "resource_id"} or text.startswith("resource:"):
                resource = text.removeprefix("resource:")
                meta = dict(metadata or {})
                return self.graph.add_node(
                    NodeType.RESOURCE,
                    f"resource:{resource}",
                    label=f"Resource {resource}",
                    metadata=meta,
                )
            if kind in {"identity", "user", "account", "principal"} or text.startswith("identity:"):
                identity = text.removeprefix("identity:")
                return self.graph.add_node(
                    NodeType.IDENTITY,
                    f"identity:{identity}",
                    label=f"Identity {identity}",
                )
            if kind in {"endpoint", "url"} or text.startswith("/"):
                path_key = text if text.startswith("/") else text
                return self.graph.add_node(
                    NodeType.ENDPOINT,
                    f"endpoint:{path_key}",
                    label=f"Endpoint {path_key}",
                    metadata={"path": path_key},
                )
            return self.graph.add_node(
                NodeType.ASSET, f"asset:{text}", label=text
            )

        for asset in context.get("assets") or []:
            if not isinstance(asset, Mapping):
                continue
            local_node(
                str(asset.get("asset_type") or ""),
                str(asset.get("canonical_key") or ""),
                {
                    key: value
                    for key, value in dict(asset.get("metadata") or {}).items()
                    if key in {"owner", "resource", "resource_id", "engagement_id"}
                },
            )
        valid_types = {item.value for item in RelationshipType}
        for relation in context.get("asset_relationships") or []:
            if not isinstance(relation, Mapping):
                continue
            source = local_node(
                str(relation.get("from_type") or ""),
                str(relation.get("from") or ""),
            )
            target = local_node(
                str(relation.get("to_type") or ""),
                str(relation.get("to") or ""),
            )
            if source is None or target is None or source.node_id == target.node_id:
                continue
            rel_type = str(relation.get("type") or "").strip().upper()
            rel_type = _RELATIONSHIP_ALIASES.get(rel_type, rel_type)
            if rel_type not in valid_types:
                continue
            refs = [str(item) for item in (relation.get("evidence_refs") or []) if str(item)]
            if not refs:
                refs = [f"canonical:{relation.get('from')}->{relation.get('to')}"]
            try:
                self.graph.add_relationship(
                    source.node_id,
                    rel_type,
                    target.node_id,
                    state=RelationshipState.OBSERVED.value,
                    evidence_refs=refs,
                    origin="canonical_graph",
                    confidence=0.7,
                )
            except Exception:
                continue

    def _persist_observation_hypotheses(
        self,
        observations: Sequence[Mapping[str, Any]],
        *,
        retrying: bool = False,
        retry_claims: Mapping[str, str] | None = None,
        lease_guard: Callable[[], bool] | None = None,
    ) -> tuple[list[dict[str, Any]], set[str], set[str]]:
        """Persist hypotheses, queue failures and return (created, unhandled, failed)."""
        created: list[dict[str, Any]] = []
        failed_ids: set[str] = set()
        unhandled_ids: set[str] = set()
        claims = dict(retry_claims or {})
        observed_at_by_id = {
            str(item.get("observation_id") or ""): str(
                item.get("observed_at") or ""
            )
            for item in observations
        }
        now = self._clock_value()

        def mark_failed(source_ids: Sequence[str], exc: Exception) -> None:
            affected = [str(item) for item in source_ids if str(item)] or list(
                observed_at_by_id
            )
            for obs_id in affected:
                failed_ids.add(obs_id)
                lease_owner = claims.get(obs_id, "")
                if lease_owner:
                    try:
                        row = self.repo.get_observation_retry(
                            self.engagement_id,
                            self.observation_cursor_name,
                            obs_id,
                        ) or {}
                        attempts = int(row.get("attempts") or 0)
                        terminal = attempts >= self.retry_max_attempts
                        failure_now = self._clock_value()
                        next_at = (
                            None
                            if terminal
                            else add_seconds(
                                to_iso(failure_now),
                                self._retry_delay_seconds(max(1, attempts)),
                            )
                        )
                        self.repo.fail_observation_retry(
                            self.engagement_id,
                            self.observation_cursor_name,
                            obs_id,
                            lease_owner=lease_owner,
                            error=str(exc)[:500],
                            next_retry_at=next_at,
                            terminal=terminal,
                            now=failure_now,
                        )
                        if terminal:
                            self.metric(
                                "hypothesis_retry_exhausted",
                                tags={"observation_id": obs_id},
                            )
                        else:
                            self.metric(
                                "hypothesis_retry_queued",
                                tags={"observation_id": obs_id},
                            )
                    except Exception as queue_exc:  # noqa: BLE001 - lease recovers it
                        unhandled_ids.add(obs_id)
                        self.metric(
                            "hypothesis_retry_queue_error",
                            tags={"observation_id": obs_id, "error": str(queue_exc)[:200]},
                        )
                    continue
                try:
                    existing_row = self.repo.get_observation_retry(
                        self.engagement_id,
                        self.observation_cursor_name,
                        obs_id,
                    ) or {}
                    attempt_number = int(existing_row.get("attempts") or 0) + 1
                    self.repo.enqueue_observation_retry(
                        self.engagement_id,
                        self.observation_cursor_name,
                        obs_id,
                        observed_at=observed_at_by_id.get(obs_id, ""),
                        error=str(exc)[:500],
                        next_retry_at=add_seconds(
                            to_iso(now),
                            self._retry_delay_seconds(attempt_number),
                        ),
                        now=now,
                    )
                    self.metric(
                        "hypothesis_retry_queued",
                        tags={"observation_id": obs_id},
                    )
                except Exception as queue_exc:  # noqa: BLE001 - keep cursor behind it
                    unhandled_ids.add(obs_id)
                    self.metric(
                        "hypothesis_retry_queue_error",
                        tags={"observation_id": obs_id, "error": str(queue_exc)[:200]},
                    )
            self.metric(
                "hypothesis_persistence_failed",
                tags={
                    "error": str(exc)[:200],
                    "retrying": bool(retrying),
                },
            )

        try:
            candidates = generate_hypotheses_from_observations(
                observations,
                self.engagement_id,
                context=self._hypothesis_context(),
                llm_proposer=self.llm_proposer,
            )
        except Exception as exc:  # noqa: BLE001 - never advance past failed work
            mark_failed([], exc)
            return created, unhandled_ids, failed_ids
        for candidate in candidates:
            if lease_guard is not None and not lease_guard():
                self.metric(
                    "hypothesis_retry_lease_lost",
                    tags={
                        "observation_id": str(
                            candidate.get("source_observation_ids")
                            or [""]
                        )[0]
                    },
                )
                return created, unhandled_ids, failed_ids
            source_ids = [
                str(item)
                for item in (candidate.get("source_observation_ids") or [])
                if str(item)
            ]
            try:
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
                        [*(existing.get("source_observation_ids") or []), *source_ids]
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
                        self._mark_graph_sync_pending(
                            "hypothesis",
                            str(merged.get("hypothesis_id") or ""),
                            fingerprint=self._hypothesis_fingerprint(merged),
                        )
                    self.metric(
                        "duplicate_investigation_suppressed",
                        tags={"kind": "hypothesis", "hypothesis_id": existing["hypothesis_id"]},
                    )
                    continue
                saved = self.repo.save_hypothesis(self.engagement_id, candidate)
            except Exception as exc:  # noqa: BLE001 - queue durable retry
                mark_failed(source_ids, exc)
                continue
            self._mark_graph_sync_pending(
                "hypothesis",
                str(saved.get("hypothesis_id") or ""),
                fingerprint=self._hypothesis_fingerprint(saved),
            )
            created.append(saved)
            self.metric(
                "hypothesis_generated",
                tags={
                    "hypothesis_id": saved["hypothesis_id"],
                    "family": candidate.get("family") or "",
                },
            )
        return created, unhandled_ids, failed_ids

    def _hypothesis_context(self) -> dict[str, Any]:
        from investigation_intelligence.context_safety import project_llm_context

        context = project_llm_context(self.context)
        context.setdefault("identities", list(self.identities))
        return context

    def _session_valid(self, identity: str) -> bool:
        identity = str(identity or "").strip()
        if not identity or self.auth_sessions is None:
            return False
        try:
            session = self.auth_sessions.get(self.engagement_id, identity)
            if session is None or getattr(session, "expired", False):
                return False
            context = getattr(session, "context", None)
            return context is not None and bool(
                getattr(context, "session", None)
                or getattr(context, "authorization", "")
                or getattr(context, "cookie_string", "")
            )
        except Exception:
            return False

    def credentials_for(self, identity: str) -> dict[str, Any]:
        """Resolve runtime credentials for one identity, never persisted."""
        identity = str(identity or "").strip()
        if not identity:
            return {}
        credentials: dict[str, Any] = {}
        if self.credential_provider is not None:
            try:
                provided = self.credential_provider(identity)
                if isinstance(provided, Mapping):
                    credentials.update(dict(provided))
            except Exception:
                pass
        if not credentials:
            credentials.update(identity_credentials(identity, self.context))
        else:
            for key, value in identity_credentials(identity, self.context).items():
                credentials.setdefault(key, value)
        return credentials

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
        if row is not None:
            self._mark_graph_sync_pending(
                "objective",
                str(row.get("objective_id") or ""),
                fingerprint=self._objective_fingerprint(row),
            )
            self._sync_canonical_objective(row)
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
        # Configuration is not authentication and does not establish ownership.
        for identity in self.identities:
            key = identity.lower()
            facts[f"identity_configured:{key}"] = True
            if self._session_valid(identity) or identity in set(
                _unique(self.context.get("authenticated_identities") or [])
            ):
                facts[f"identity_authenticated:{key}"] = True
        owner = str(self.context.get("owner_identity") or "").strip()
        if owner:
            facts[f"identity_configured:{owner.lower()}"] = True
        # Ownership facts require evidence (an owner control observation) or an
        # explicit operator assertion; configured identities never imply them.
        observations: list[dict[str, Any]] = []
        try:
            observations = self.repo.list_observations(
                self.engagement_id, limit=1000
            )
        except Exception:
            observations = []
        for observation in observations:
            obs_facts = dict(observation.get("facts") or {})
            obs_identity = str(
                obs_facts.get("identity")
                or obs_facts.get("principal")
                or observation.get("identity")
                or ""
            ).strip()
            obs_owner = str(
                obs_facts.get("owner") or obs_facts.get("resource_owner") or ""
            ).strip()
            obs_resource = str(
                obs_facts.get("resource")
                or obs_facts.get("resource_id")
                or obs_facts.get("created_resource")
                or ""
            ).strip()
            status = observation.get("status_code")
            allowed = obs_facts.get("allowed")
            if not isinstance(allowed, bool):
                allowed = isinstance(status, int) and status < 400
            if obs_owner and obs_identity and obs_owner.lower() == obs_identity.lower() and allowed:
                facts[f"owner_verified:{obs_owner.lower()}"] = True
                facts["owner_verified"] = True
                if obs_resource:
                    facts[f"resource_owner_established:{obs_resource.lower()}"] = True
                    facts["resource_owner_established"] = True
            elif obs_owner and obs_resource:
                # Observing an owner label alone is not a verified owner control.
                facts.setdefault(f"owner_claimed:{obs_owner.lower()}", True)
        if self.context.get("owner_verified") is True:
            facts["owner_verified"] = True
        if self.context.get("resource_owner_established") is True:
            facts["resource_owner_established"] = True
        evidence_types: set[str] = set(
            _unique(self.context.get("evidence_types") or [])
        )
        if observations:
            evidence_types.add("observation")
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
                {"type": "fact", "key": f"identity_configured:{owner.lower()}"}
            )
        if actor:
            requirements.append(
                {"type": "fact", "key": f"identity_configured:{actor.lower()}"}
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
        self._sync_canonical_hypothesis_link(updated, objective_id)

    def _node_label(self, node_id: str) -> str:
        node = self.graph.get_node(node_id)
        if node is None:
            return node_id
        return node.canonical_key or node.label or node_id

    def analyze_graph(self) -> dict[str, Any]:
        """Run the existing attack-path analysis and create objectives from paths."""
        self._import_canonical_graph()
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
        """Acquire or reuse the objective claim; never steal a live lease.

        Ownership is decided by the unique execution-owner id plus the exact
        claim token this engine instance holds. A shared logical agent name is
        never proof that a claim belongs to this worker.
        """
        objective_id = str(objective["objective_id"])
        status = str(objective.get("status") or "")
        lease_seconds = int(self.context.get("objective_lease_seconds", 300) or 300)
        now = self.clock() if callable(self.clock) else None
        owned_token = self._owned_claim_tokens.get(objective_id, "")
        if status in {ObjectiveStatus.ASSIGNED.value, ObjectiveStatus.RUNNING.value}:
            token = str(objective.get("claim_token") or "")
            owner = str(objective.get("assigned_agent_id") or "")
            if (
                token
                and owner == self.execution_owner_id
                and owned_token == token
            ):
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
                    self._owned_claim_tokens.pop(objective_id, None)
                    owned_token = ""
            if token and owner and (
                owner != self.execution_owner_id or owned_token != token
            ):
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
                self.execution_owner_id,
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
        token = str(claimed.get("claim_token") or "")
        if token:
            self._owned_claim_tokens[objective_id] = token
        return claimed, token, ""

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
                self._owned_claim_tokens.pop(str(row.get("objective_id") or ""), None)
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
        """Consume one execution result exactly once through a durable ledger."""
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
        claim_token = str(action.get("claim_token") or "")
        execution_id = str(
            action.get("execution_id") or stored_execution.get("execution_id") or ""
        )
        if not execution_id:
            execution_id = _digest(
                objective_id,
                strategy_id,
                step_id,
                claim_token or "unclaimed",
                "execution",
            )
        # Claim fencing: a stale worker must not update an objective after
        # another worker reclaimed it or its lease expired.
        if claim_token:
            current_objective = self.repo.get_objective(
                self.engagement_id, objective_id
            ) or objective
            current_token = str(current_objective.get("claim_token") or "")
            lease = str(current_objective.get("lease_expires_at") or "")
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
        # Atomically claim the durable execution ledger. A completed row is an
        # idempotent replay; a live processing row held elsewhere is busy.
        ledger = self.repo.claim_execution_result(
            self.engagement_id,
            execution_id,
            objective_id=objective_id,
            strategy_id=strategy_id,
            step_id=step_id,
            owner_id=self.execution_owner_id,
            lease_seconds=int(self.context.get("execution_result_lease_seconds", 120) or 120),
            now=self.clock() if callable(self.clock) else None,
        )
        if ledger is None:
            return {
                "error": "execution_result_ledger_unavailable",
                "objective_id": objective_id,
                "execution_id": execution_id,
            }
        if not ledger.get("acquired"):
            if str(ledger.get("status") or "") == "completed":
                stored = dict(ledger.get("result_summary") or {})
                return {
                    **stored,
                    "objective_id": stored.get("objective_id") or objective_id,
                    "strategy_id": stored.get("strategy_id") or strategy_id,
                    "step_id": stored.get("step_id") or step_id,
                    "execution_id": execution_id,
                    "duplicate": True,
                    "reason": "execution result already recorded (idempotent replay)",
                }
            return {
                "error": "execution_in_progress",
                "recovery_required": True,
                "objective_id": objective_id,
                "strategy_id": strategy_id,
                "step_id": step_id,
                "execution_id": execution_id,
                "reason": "another worker is recording this execution result",
            }
        ledger_token = str(ledger.get("claim_token") or "")
        ledger_phases = dict(ledger.get("phases") or {})
        state = dict(ledger.get("phase_data") or {})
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
        now = self.clock() if callable(self.clock) else None

        def run_phase(name: str, fn: Callable[[], dict[str, Any]]) -> dict[str, Any]:
            nonlocal ledger, ledger_phases, state
            if ledger_phases.get(name):
                return {}
            with self.repo.transaction():
                data = fn()
                updated = self.repo.update_execution_result_phase(
                    self.engagement_id,
                    execution_id,
                    claim_token=ledger_token,
                    phase=name,
                    data=data,
                    now=now,
                )
            ledger = updated
            ledger_phases = dict(updated.get("phases") or {})
            state = dict(updated.get("phase_data") or {})
            return data

        try:
            # Phase 1: persist observations. A crash rolls this phase back
            # atomically with its marker, so replay never duplicates it.
            def _observations_phase() -> dict[str, Any]:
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
                ingestion = self.ingest_observations(
                    extracted, generate_hypotheses=True
                )
                observation_dicts = [
                    item
                    for item in (
                        observation_to_dict(obs)
                        for obs in (ingestion.get("observations") or [])
                    )
                    if item is not None
                ]
                return {
                    "observation_dicts": observation_dicts,
                    "hypothesis_ids": [
                        str(item.get("hypothesis_id") or "")
                        for item in (ingestion.get("hypotheses_created") or [])
                        if str(item.get("hypothesis_id") or "")
                    ],
                }

            run_phase("observations", _observations_phase)
            observation_dicts = list(state.get("observation_dicts") or [])
            observation_ids = [
                str(item.get("observation_id") or "") for item in observation_dicts
            ]
            evidence_refs = [
                str(item.get("evidence_ref") or "") for item in observation_dicts
            ]
            status_code = next(
                (
                    item.get("status_code")
                    for item in reversed(observation_dicts)
                    if item.get("status_code") is not None
                ),
                None,
            )

            # Phase 2: graph analysis from the newly observed relationships.
            def _graph_phase() -> dict[str, Any]:
                graph_analysis: dict[str, Any] = {"paths": [], "objectives": []}
                try:
                    graph_analysis = self.analyze_graph()
                except Exception as exc:  # noqa: BLE001 - graph analysis is non-fatal
                    self.metric(
                        "graph_analysis_error",
                        tags={"objective_id": objective_id, "error": str(exc)[:200]},
                    )
                return {
                    "graph_objectives": [
                        item.get("objective_id")
                        for item in (graph_analysis.get("objectives") or [])
                        if isinstance(item, Mapping)
                    ]
                }

            run_phase("graph", _graph_phase)

            # Phase 3: interpret outcome and record the governed execution once.
            def _evaluation_phase() -> dict[str, Any]:
                evaluation = OutcomeInterpreter.evaluate(
                    step or StrategyStep(id=step_id or "step", intent="", description=""),
                    result_success=bool(success),
                    result_error=error,
                    observations=[dict(item) for item in observation_dicts],
                    result_output=output or error,
                    verification=verification if isinstance(verification, Mapping) else None,
                    status_code=status_code,
                )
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
                return {
                    "evaluation": evaluation.to_dict(),
                    "fingerprint": fingerprint,
                }

            run_phase("evaluation", _evaluation_phase)
            evaluation_data = dict(state.get("evaluation") or {})
            evaluation = OutcomeEvaluation(
                verdict=str(evaluation_data.get("verdict") or OutcomeVerdict.INCONCLUSIVE.value),
                reason=str(evaluation_data.get("reason") or ""),
                matched=bool(evaluation_data.get("matched")),
                disconfirmed=bool(evaluation_data.get("disconfirmed")),
                unexpected=bool(evaluation_data.get("unexpected")),
                evidence_refs=tuple(evaluation_data.get("evidence_refs") or ()),
                observation_ids=tuple(evaluation_data.get("observation_ids") or ()),
                facts=dict(evaluation_data.get("facts") or {}),
            )
            fingerprint = str(state.get("fingerprint") or "")

            # Phase 4: update the executed strategy step.
            def _step_phase() -> dict[str, Any]:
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
                        now=now,
                    )
                return {}

            run_phase("step_update", _step_phase)

            # Phase 5: update linked hypotheses and the objective from evidence.
            def _evidence_phase() -> dict[str, Any]:
                current_objective = self.repo.get_objective(
                    self.engagement_id, objective_id
                ) or objective
                _updates, statuses = self._update_hypotheses_and_objective(
                    current_objective,
                    observation_dicts,
                    observation_ids=observation_ids,
                    evidence_refs=evidence_refs,
                )
                return {"hypothesis_statuses": statuses}

            run_phase("hypotheses_objective", _evidence_phase)
            hypothesis_statuses = state.get("hypothesis_statuses") or []

            # Phase 6: authoritative verification, if supplied.
            def _verification_phase() -> dict[str, Any]:
                if isinstance(verification, Mapping):
                    return {
                        "verification_result": self.record_verification(
                            objective_id, verification
                        )
                    }
                return {"verification_result": None}

            run_phase("verification", _verification_phase)
            verification_result = state.get("verification_result")

            # Phase 7: revision decision / termination / strategy status.
            def _revision_phase() -> dict[str, Any]:
                current_objective = self.repo.get_objective(
                    self.engagement_id, objective_id
                ) or objective
                current_strategy = self._strategy_from_row(
                    self.repo.get_strategy(self.engagement_id, strategy_id)
                    or strategy_row
                )
                revision_info: dict[str, Any] | None = None
                resolved_after = current_objective.get("status") in RESOLVED_OBJECTIVE_STATUSES
                all_done = all(
                    item.execution_status
                    in {StepStatus.COMPLETED.value, StepStatus.SKIPPED.value}
                    for item in current_strategy.steps
                )
                if not resolved_after:
                    if self._is_unproductive(objective_id, fingerprint, evaluation):
                        termination = self._terminate_objective(
                            current_objective, current_strategy, "stagnation_detected"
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
                                for hypothesis_id in (current_objective.get("source_hypothesis_ids") or [])
                            )
                            if hypothesis is not None
                        ]
                        revision = self.revisions.decide(
                            current_strategy,
                            current_objective,
                            evaluation,
                            revisions_used=revisions_used,
                            hypotheses=linked_hypotheses,
                            observation_ids=observation_ids,
                            evidence_refs=evidence_refs,
                            result_observations=[dict(item) for item in observation_dicts],
                            depth=len(current_objective.get("candidate_path_refs") or []) if current_objective.get("provenance", {}).get("source") == "attack_path" else 0,
                            identity=identity,
                        )
                        revision_info = self._persist_revision(
                            current_strategy, current_objective, revision
                        )
                        if revision.terminate:
                            reason = revision.trigger or "terminated"
                            if current_objective.get("status") not in RESOLVED_OBJECTIVE_STATUSES:
                                self._transition_objective(
                                    current_objective, ObjectiveStatus.INCONCLUSIVE, reason=reason
                                )
                                self.metric(
                                    "stagnation_detected",
                                    tags={"objective_id": objective_id, "reason": reason, "strategy_id": current_strategy.id},
                                )
                    elif all_done:
                        revision_info = {"finished": self._finish_strategy(current_objective, current_strategy)}
                else:
                    if all_done:
                        if current_objective.get("status") == ObjectiveStatus.SUPPORTED.value:
                            final_status = StrategyStatus.SUPPORTED.value
                        elif current_objective.get("status") == ObjectiveStatus.REFUTED.value:
                            final_status = StrategyStatus.REFUTED.value
                        else:
                            final_status = StrategyStatus.COMPLETED.value
                        try:
                            self.repo.update_strategy(
                                self.engagement_id,
                                current_strategy.id,
                                {"status": final_status},
                                now=now,
                            )
                        except Exception:
                            pass
                return {"revision_info": revision_info}

            run_phase("revision", _revision_phase)
            revision_info = state.get("revision_info")

            final_objective = self.repo.get_objective(
                self.engagement_id, objective_id
            ) or objective
            hypotheses_created = [
                hypothesis
                for hypothesis in (
                    self.repo.get_hypothesis(self.engagement_id, hypothesis_id)
                    for hypothesis_id in (state.get("hypothesis_ids") or [])
                )
                if hypothesis is not None
            ]
            summary = {
                "objective_id": objective_id,
                "strategy_id": strategy_id,
                "step_id": step_id,
                "execution_id": execution_id,
                "observations": observation_dicts,
                "hypotheses_created": hypotheses_created,
                "hypothesis_statuses": hypothesis_statuses,
                "evaluation": evaluation.to_dict(),
                "objective_status": final_objective.get("status"),
                "revision": revision_info,
                "verification": verification_result,
                "graph_objectives": list(state.get("graph_objectives") or []),
            }
            # Final result metric and completion of the durable ledger are one
            # transaction so a crash cannot record the metric without completion.
            with self.repo.transaction():
                self.metric(
                    "strategy_result",
                    tags={
                        "execution_id": execution_id,
                        "objective_id": objective_id,
                        "strategy_id": strategy_id,
                        "step_id": step_id,
                        "tool": tool,
                        "verdict": evaluation.verdict,
                        "objective_status": final_objective.get("status"),
                    },
                )
                self.repo.complete_execution_result(
                    self.engagement_id,
                    execution_id,
                    claim_token=ledger_token,
                    summary=summary,
                    now=now,
                )
            return {**summary, "duplicate": False}
        except Exception as exc:
            try:
                self.repo.fail_execution_result(
                    self.engagement_id,
                    execution_id,
                    claim_token=ledger_token,
                    error=str(exc),
                    now=now,
                )
            except Exception:
                pass
            raise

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

    @staticmethod
    def _verification_anchor_tokens(value: Any) -> set[str]:
        text = str(value or "").strip().lower()
        tokens: set[str] = set()
        if not text:
            return tokens
        if text.startswith(("http://", "https://")):
            parts = urlsplit(text)
            path = (parts.path or "/").rstrip("/") or "/"
            tokens.update({text.rstrip("/"), parts.netloc.lower() + path, path})
            return tokens
        for prefix in ("resource:", "identity:", "endpoint:", "asset:"):
            if text.startswith(prefix):
                inner = text[len(prefix):].strip()
                tokens.add(text)
                if inner:
                    tokens.add(inner)
                    tokens.add(prefix + inner)
                if prefix == "endpoint:":
                    inner_path = inner.split("?", 1)[0].rstrip("/") or "/"
                    tokens.add(inner_path)
                return tokens
        path_match = re.search(r"(/[^\s?#]+)", text)
        if path_match:
            path = path_match.group(1).rstrip("/") or "/"
            tokens.add(path)
            tokens.add(text)
            return tokens
        tokens.add(text)
        return tokens

    @staticmethod
    def _verification_question_tokens(value: Any) -> set[str]:
        stop = {
            "can", "could", "does", "the", "this", "that", "with", "from",
            "access", "resource", "identity", "owned", "have", "into", "over",
        }
        words = re.findall(r"[a-z0-9_.@-]{4,}", str(value or "").lower())
        return {word for word in words if word not in stop}

    def _verification_binding(
        self,
        objective: Mapping[str, Any],
        finding_id: str,
        record: Mapping[str, Any],
        payload: Mapping[str, Any],
    ) -> tuple[str, dict[str, Any]]:
        """Bind a verification to an objective without an explicit finding id.

        Matching uses concrete target/resource/identity anchors from objective
        target refs and linked candidate paths against the persisted record
        target and evidence package. A mismatching target or resource is
        rejected; a matching security question also counts when no concrete
        anchor overlaps.
        """
        provenance = dict(objective.get("provenance") or {})
        explicit_finding = str(
            provenance.get("finding_id") or provenance.get("source_finding_id") or ""
        ).strip()
        if explicit_finding:
            if explicit_finding != finding_id:
                return (
                    "authoritative verification belongs to a different finding than the objective",
                    {},
                )
            return "", {"kind": "finding_id", "finding_id": explicit_finding}

        objective_tokens: set[str] = set()
        objective_endpoint_tokens: set[str] = set()
        objective_resource_tokens: set[str] = set()
        for ref in objective.get("target_refs") or []:
            text = str(ref or "").strip()
            if not text:
                continue
            tokens = self._verification_anchor_tokens(text)
            objective_tokens.update(tokens)
            lowered = text.lower()
            if lowered.startswith("resource:"):
                objective_resource_tokens.update(tokens)
            elif lowered.startswith(("http://", "https://", "/")) or "/" in text:
                objective_endpoint_tokens.update(tokens)
        for key in ("target", "endpoint", "url", "resource", "resource_id", "identity"):
            value = provenance.get(key)
            if value:
                tokens = self._verification_anchor_tokens(value)
                objective_tokens.update(tokens)
                if key in {"resource", "resource_id"}:
                    objective_resource_tokens.update(tokens)
                elif key in {"target", "endpoint", "url"}:
                    objective_endpoint_tokens.update(tokens)
        try:
            for linked_path in self.repo.paths_for_objective(
                self.engagement_id, str(objective.get("objective_id") or "")
            ):
                for node_id in linked_path.get("node_sequence") or []:
                    node = self.graph.get_node(str(node_id))
                    if node is None:
                        continue
                    for value in (node.node_id, node.canonical_key):
                        tokens = self._verification_anchor_tokens(value)
                        objective_tokens.update(tokens)
                        lowered = str(value or "").lower()
                        if lowered.startswith("resource:"):
                            objective_resource_tokens.update(tokens)
                        elif lowered.startswith("endpoint:"):
                            objective_endpoint_tokens.update(tokens)
        except Exception:
            pass

        evidence = record.get("evidence")
        if isinstance(evidence, str):
            try:
                evidence = json.loads(evidence)
            except (TypeError, ValueError):
                evidence = {}
        if not isinstance(evidence, Mapping):
            evidence = {}
        record_values: list[Any] = [record.get("target"), payload.get("target")]
        record_endpoint_tokens: set[str] = set()
        for value in (record.get("target"), payload.get("target")):
            record_endpoint_tokens.update(self._verification_anchor_tokens(value))
        record_resource_tokens: set[str] = set()
        record_tokens: set[str] = set()

        def collect(source: Mapping[str, Any]) -> None:
            for key in (
                "target", "endpoint", "url", "path", "resource", "resource_id",
                "resourceId", "created_resource", "identity", "principal",
                "subject", "actor", "owner", "asset_id", "claim",
            ):
                value = source.get(key)
                if value in (None, "") or isinstance(value, (dict, list, tuple)):
                    continue
                record_values.append(value)
                tokens = self._verification_anchor_tokens(value)
                record_tokens.update(tokens)
                if key in {"resource", "resource_id", "resourceId", "created_resource"}:
                    record_resource_tokens.update(tokens)
                if key in {"target", "endpoint", "url", "path"}:
                    record_endpoint_tokens.update(tokens)

        collect(record)
        collect(payload)
        collect(evidence)
        for nested_key in ("request", "response", "proof", "control"):
            nested = evidence.get(nested_key)
            if isinstance(nested, Mapping):
                collect(nested)
        record_tokens.update(record_resource_tokens)
        record_tokens.update(record_endpoint_tokens)

        if objective_resource_tokens and record_resource_tokens:
            if not (objective_resource_tokens & record_resource_tokens):
                return (
                    "verified resource does not match the objective resource binding",
                    {},
                )
        if objective_endpoint_tokens and record_endpoint_tokens:
            if not (objective_endpoint_tokens & record_endpoint_tokens):
                return (
                    "verified target does not match the objective target binding",
                    {},
                )
        matched = objective_tokens & record_tokens
        if matched:
            return "", {
                "kind": "target_resource",
                "matched_anchors": sorted(matched)[:8],
            }
        # Fall back to the objective security question when it is explicitly
        # carried in the verification payload/evidence.
        objective_question = str(
            objective.get("security_question")
            or provenance.get("security_question")
            or ""
        ).strip()
        record_question = ""
        for source in (payload, record, evidence):
            for key in ("security_question", "question", "claim"):
                if source.get(key):
                    record_question = str(source[key])
                    break
            if record_question:
                break
        if objective_question and record_question:
            overlap = self._verification_question_tokens(
                objective_question
            ) & self._verification_question_tokens(record_question)
            if overlap:
                return "", {
                    "kind": "security_question",
                    "matched_anchors": sorted(overlap)[:8],
                }
            return (
                "verified security question does not match the objective",
                {},
            )
        return (
            "objective has no explicit finding binding and the verification target/resource does not match",
            {},
        )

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
        # Bind the verification explicitly to the objective finding, or when
        # no finding id is linked, validate matching target/resource/question.
        objective_provenance = dict(objective.get("provenance") or {})
        objective_finding = str(
            objective_provenance.get("finding_id")
            or objective_provenance.get("source_finding_id")
            or ""
        ).strip()
        binding_error, objective_binding = self._verification_binding(
            objective, finding_id, record, payload
        )
        if binding_error:
            return self._reject_verification(objective_id, binding_error)
        proof = {
            "verification_result_id": verification_result_id,
            "finding_id": finding_id,
            "objective_id": objective_id,
            "objective_binding": objective_binding,
            "verifier_id": str(payload["verifier_id"]),
            "contract_id": str(payload["contract_id"]),
            "contract_version": str(payload["contract_version"]),
            "verifier_version": str(payload["verifier_version"]),
            "proof_status": "reproduced",
            "evidence_refs": evidence_refs,
            "verified_at": str(created_raw),
        }
        bound_provenance = {
            **objective_provenance,
            "finding_id": objective_finding or finding_id,
            "verification": proof,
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
                    "provenance": bound_provenance,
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
                    "provenance": bound_provenance,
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
                    "provenance": bound_provenance,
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
        if finding_id and proof_finding != finding_id:
            return {
                "recorded": False,
                "reason": "report finding does not match the verified finding",
            }
        if not proof_finding:
            return {
                "recorded": False,
                "reason": "objective verification has no bound finding",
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
