"""
Dispatcher-owned graph mutation surface.

This is the smallest control-plane surface needed to own the first durable
graph write for A-04 and the rest of the first-pass graph surfaces. It exists
so workers/agents return structured output and the dispatcher decides what
actually gets committed through the graph repository.

Every mutating method runs inside ``dispatcher_write_scope`` (C-18): the graph
repository rejects mutations outside that scope at runtime, and
``scripts/check_graph_import_boundary.py`` rejects direct imports of the graph
write surface from worker/agent modules.
"""

from __future__ import annotations

import functools
import logging
import os
import uuid
from typing import Any

from database.graph_ingest import GraphIngestor
from database.graph_ownership import dispatcher_write_scope
from database.graph_repository import (
    AnchorCoverageState,
    ExplorationGraphRepository,
    GraphMutationError,
    GraphNodeKind,
    GraphNodeState,
    GraphTenantViolation,
    load_authorized_scope,
    resolve_scope_tenant,
)

_UNSET = object()

logger = logging.getLogger(__name__)


def _outbox_scope(value: str | None) -> str | None:
    """Return a usable outbox scope id, or None for non-UUID/legacy ids."""
    if not value:
        return None
    try:
        uuid.UUID(str(value))
    except (TypeError, ValueError):
        return None
    return str(value)


def dispatcher_owned(method):
    """Run a dispatcher mutation inside the C-18 graph write-ownership scope."""

    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with dispatcher_write_scope():
            return method(self, *args, **kwargs)

    return wrapper


class DispatcherGraph:
    """
    Dispatcher-owned graph owner for the first graph implementation pass.

    The dispatcher (not workers/agents) is the only caller expected to use this
    directly for durable mutations.
    """

    def __init__(self, repository: ExplorationGraphRepository) -> None:
        self._repo = repository
        self._ingestor = GraphIngestor(repository)

    @property
    def repository(self) -> ExplorationGraphRepository:
        """The dispatcher-owned repository, for reads and tests."""
        return self._repo

    # ----- canonical assets -----

    @dispatcher_owned
    def ensure_asset(
        self,
        canonical_key: str,
        asset_type: str,
        *,
        display_value: str | None = None,
        scope_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        """
        Ensure a canonical asset exists and return it.

        Canonical assets are authoritative. Engagements reference them through
        anchors and coverage, not by copying subgraphs. When the scope has a known
        owner tenant, a write naming a different tenant is rejected (A-03).
        """
        if not canonical_key or not asset_type:
            raise GraphMutationError("canonical_key and asset_type are required")
        tenant = self._resolve_tenant(scope_id, tenant_id)
        asset = self._repo.upsert_asset(
            canonical_key,
            asset_type,
            display_value=display_value,
            scope_id=scope_id,
            metadata=metadata,
            tenant_id=tenant,
        )
        wake_scope = _outbox_scope(scope_id)
        if wake_scope:
            # A canonical asset change is a planner-relevant graph change: wake
            # the planner through the outbox instead of polling.
            self.enqueue_outbox(
                scope_type="graph",
                scope_id=wake_scope,
                event_type="graph.asset.upserted",
                payload={"asset_id": asset["id"], "asset_type": asset_type},
                cause_engagement_id=wake_scope,
            )
        return asset

    @dispatcher_owned
    def merge_asset_metadata(
        self,
        asset_id: str,
        *,
        scope_id: str,
        tenant_id: str | None = None,
        auth_context: dict[str, Any] | None = None,
        tech: dict[str, Any] | None = None,
        identities: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Merge authentication/technology/identity metadata into one asset."""
        tenant = self._resolve_tenant(scope_id, tenant_id)
        if not tenant:
            raise GraphMutationError(
                "a tenant is required to attach intelligence metadata to an asset"
            )
        return self._repo.merge_asset_metadata(
            asset_id,
            scope_id=scope_id,
            tenant_id=tenant,
            auth_context=auth_context,
            tech=tech,
            identities=identities,
        )

    def find_fact_for_intent(
        self, engagement_id: str, intent_node_id: str
    ) -> dict[str, Any] | None:
        """Read the fact a concluded intent produced (conclusion recovery)."""
        return self._repo.find_fact_for_intent(engagement_id, intent_node_id)

    def _resolve_tenant(
        self, scope_id: str | None, tenant_id: str | None
    ) -> str | None:
        """Resolve the write tenant and reject a mismatch with the scope owner."""
        if not scope_id:
            return tenant_id
        owner = resolve_scope_tenant(scope_id)
        if tenant_id is not None and owner is not None and str(tenant_id) != owner:
            raise GraphTenantViolation(
                f"scope {scope_id} is owned by tenant {owner}, not {tenant_id}"
            )
        return tenant_id if tenant_id is not None else owner

    # ----- exploration nodes -----

    @dispatcher_owned
    def create_intent(
        self,
        engagement_id: str,
        objective: str,
        *,
        priority: int = 0,
        owner: str | None = None,
    ) -> dict[str, Any]:
        """
        Create an exploration intent node for an engagement.

        Returns the created node.
        """
        if not engagement_id or not objective:
            raise GraphMutationError("engagement_id and objective are required")
        return self._repo.create_node(
            engagement_id,
            kind=GraphNodeKind.INTENT,
            payload={"objective": objective},
            state=GraphNodeState.OPEN,
            priority=priority,
            owner=owner,
        )

    @dispatcher_owned
    def create_node(
        self,
        engagement_id: str,
        kind: str,
        *,
        payload: dict[str, Any] | None = None,
        state: str | None = None,
        priority: int = 0,
        owner: str | None = None,
        origin: str | None = None,
    ) -> dict[str, Any]:
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        if not kind:
            raise GraphMutationError("kind is required")
        if payload is None:
            payload = {}
        if state is None:
            state = GraphNodeState.OPEN
        node = self._repo.create_node(
            engagement_id,
            kind,
            payload=payload,
            state=state,
            priority=priority,
            owner=owner,
            origin=origin,
        )
        wake_scope = _outbox_scope(engagement_id)
        if wake_scope:
            self.enqueue_outbox(
                scope_type="graph",
                scope_id=wake_scope,
                event_type="graph.node.created",
                payload={"node_id": node["id"], "kind": kind},
                cause_node_id=node["id"],
                cause_engagement_id=wake_scope,
            )
        return node

    @dispatcher_owned
    def update_node_state(self, node_id: str, state: str) -> dict[str, Any] | None:
        if not node_id or not state:
            raise GraphMutationError("node_id and state are required")
        return self._repo.update_node_state(node_id, state)

    @dispatcher_owned
    def merge_node_payload(
        self,
        engagement_id: str,
        node_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Merge fields into one engagement's exploration node payload."""
        if not engagement_id or not node_id or not isinstance(payload, dict):
            raise GraphMutationError(
                "engagement_id, node_id and payload are required"
            )
        return self._repo.merge_node_payload(engagement_id, node_id, payload)

    # ----- anchors + coverage -----

    @dispatcher_owned
    @dispatcher_owned
    def attach_anchor(
        self,
        node_id: str,
        asset_id: str,
        *,
        role: str = "related",
    ) -> dict[str, Any]:
        """
        Anchor an exploration node to a canonical asset.

        Returns the anchor row.
        """
        if not node_id or not asset_id:
            raise GraphMutationError("node_id and asset_id are required")
        return self._repo.attach_anchor(node_id, asset_id, role=role)

    def anchor_summary(
        self, scope_id: str, *, limit: int = 50
    ) -> list[dict[str, Any]]:
        """Anchored assets and their engagement coverage states (read-only)."""
        if not scope_id:
            raise GraphMutationError("scope_id is required")
        return self._repo.anchor_coverage_for_scope(scope_id, limit=limit)

    @dispatcher_owned
    def attach_anchor_scope(
        self,
        anchor_id: str,
        scope_id: str,
        *,
        incorporated_by: str | None = None,
        coverage_state: str | None = None,
    ) -> dict[str, Any]:
        """
        Attach an engagement-scoped anchor handle + coverage metadata on top of
        a canonical anchor.

        Canonical assets are authoritative; engagements reference them through
        anchors and coverage, not by copying subgraphs.
        """
        if not anchor_id or not scope_id:
            raise GraphMutationError("anchor_id and scope_id are required")
        if coverage_state is None:
            coverage_state = AnchorCoverageState.PENDING
        return self._repo.attach_anchor_scope(
            anchor_id,
            scope_id,
            incorporated_by=incorporated_by,
            coverage_state=coverage_state,
        )

    @dispatcher_owned
    def update_anchor_coverage(
        self,
        anchor_id: str,
        scope_id: str,
        *,
        coverage_state: str,
        incorporated_by: str | None = None,
    ) -> dict[str, Any] | None:
        """
        Update an anchor scope's coverage state through the dispatcher-owned path.
        """
        if not anchor_id or not scope_id or not coverage_state:
            raise GraphMutationError("anchor_id, scope_id and coverage_state are required")
        return self._repo.update_anchor_coverage(
            anchor_id, scope_id, coverage_state=coverage_state, incorporated_by=incorporated_by
        )

    # ----- exploration edges -----

    @dispatcher_owned
    def attach_edge(
        self,
        engagement_id: str,
        source_node_id: str,
        target_node_id: str,
        *,
        edge_type: str = "related",
    ) -> dict[str, Any]:
        """
        Attach a per-engagement exploration edge between two nodes.

        Exploration edges are separate from canonical anchors: they describe how
        an engagement links exploration nodes to each other, traceable back to the
        canonical node(s) they derive from.
        """
        if not engagement_id or not source_node_id or not target_node_id:
            raise GraphMutationError(
                "engagement_id, source_node_id and target_node_id are required"
            )
        try:
            return self._repo.attach_edge(
                engagement_id, source_node_id, target_node_id, edge_type=edge_type
            )
        except GraphMutationError as exc:
            self._repo.record_write_rejection(
                engagement_id,
                "attach_edge",
                str(exc),
                detail={
                    "source_node_id": str(source_node_id),
                    "target_node_id": str(target_node_id),
                    "edge_type": edge_type,
                },
            )
            raise

    # ----- planner frontier -----

    @dispatcher_owned
    def set_frontier_node(
        self,
        engagement_id: str,
        node_id: str,
        *,
        kind: str,
        state: str | None = None,
        priority: int = 0,
        frontier_reason: str | None = None,
    ) -> dict[str, Any]:
        """
        Insert or refresh a node in the recoverable per-engagement planner frontier.
        """
        if not engagement_id or not node_id or not kind:
            raise GraphMutationError("engagement_id, node_id and kind are required")
        return self._repo.set_frontier_node(
            engagement_id,
            node_id,
            kind=kind,
            state=state,
            priority=priority,
            frontier_reason=frontier_reason,
        )

    @dispatcher_owned
    def remove_frontier_node(self, engagement_id: str, node_id: str) -> bool:
        """
        Remove a node from the frontier in the dispatcher-owned path.
        """
        if not engagement_id or not node_id:
            raise GraphMutationError("engagement_id and node_id are required")
        return self._repo.remove_frontier_node(engagement_id, node_id)

    @dispatcher_owned
    def clear_frontier_for_engagement(self, engagement_id: str) -> int:
        """
        Clear the frontier for an engagement through the dispatcher-owned path.
        """
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        return self._repo.clear_frontier_for_engagement(engagement_id)

    # ----- planner todos -----

    @dispatcher_owned
    def create_todo(
        self,
        engagement_id: str,
        *,
        todo_type: str = "plan",
        canonical_node_id: str | None = None,
        exploration_node_id: str | None = None,
        frontier_position: dict[str, Any] | None = None,
        payload: dict[str, Any] | None = None,
        depends_on: str | None = None,
        owner: str | None = None,
        dedupe_key: str | None = None,
        plan_id: str | None = None,
        item_key: str | None = None,
        stage: str | None = None,
        phase: str | None = None,
        intent: str | None = None,
        acceptance: list[str] | tuple[str, ...] | None = None,
        targets: list[str] | tuple[str, ...] | None = None,
        priority: int = 0,
    ) -> dict[str, Any]:
        """
        Create a persistent planner todo through the dispatcher-owned path.

        Todos are the durable representation of planner work, not ephemeral
        in-process state. ``dedupe_key`` makes a dispatcher-generated todo
        idempotent (conclusion replays resolve to one logical todo).
        """
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        return self._repo.create_todo(
            engagement_id,
            todo_type=todo_type,
            canonical_node_id=canonical_node_id,
            exploration_node_id=exploration_node_id,
            frontier_position=frontier_position,
            payload=payload,
            depends_on=depends_on,
            owner=owner,
            dedupe_key=dedupe_key,
            plan_id=plan_id,
            item_key=item_key,
            stage=stage,
            phase=phase,
            intent=intent,
            acceptance=acceptance,
            targets=targets,
            priority=priority,
        )

    @dispatcher_owned
    def update_todo_status(
        self,
        todo_id: str,
        status: str,
        *,
        owner: str | None = None,
    ) -> dict[str, Any] | None:
        """
        Transition a todo status through the dispatcher-owned path.
        """
        if not todo_id or not status:
            raise GraphMutationError("todo_id and status are required")
        return self._repo.update_todo_status(todo_id, status, owner=owner)

    def find_todos_for_engagement(
        self,
        engagement_id: str,
        *,
        status: str | None = None,
        todo_type: str | None = None,
    ) -> list[dict[str, Any]]:
        """
        Return planner todos for an engagement through the dispatcher-owned path.
        """
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        return self._repo.find_todos_for_engagement(
            engagement_id, status=status, todo_type=todo_type
        )

    def get_todo(
        self, engagement_id: str, todo_id: str
    ) -> dict[str, Any] | None:
        """Read one planner todo through the dispatcher-owned path."""
        if not engagement_id or not todo_id:
            raise GraphMutationError("engagement_id and todo_id are required")
        return self._repo.get_todo(engagement_id, todo_id)

    @dispatcher_owned
    def add_todo_dependency(
        self, engagement_id: str, todo_id: str, depends_on_todo_id: str
    ) -> dict[str, Any]:
        """Persist a multi-dependency edge between two todos."""
        if not engagement_id or not todo_id or not depends_on_todo_id:
            raise GraphMutationError(
                "engagement_id, todo_id and depends_on_todo_id are required"
            )
        return self._repo.add_todo_dependency(
            engagement_id, todo_id, depends_on_todo_id
        )

    # ----- coverage-gap recon execution (A2) -----

    @dispatcher_owned
    def claim_recon_todo(
        self,
        engagement_id: str,
        *,
        owner: str,
        lease_seconds: int = 300,
        gap_key: str | None = None,
    ) -> dict[str, Any] | None:
        """Claim the next scheduled planner todo for an engagement."""
        if not engagement_id or not owner:
            raise GraphMutationError("engagement_id and owner are required")
        return self._repo.claim_recon_todo(
            engagement_id,
            owner=owner,
            lease_seconds=lease_seconds,
            gap_key=gap_key,
        )

    @dispatcher_owned
    def heartbeat_recon_todo(
        self,
        engagement_id: str,
        todo_id: str,
        *,
        claim_token: str,
        lease_seconds: int = 300,
    ) -> dict[str, Any]:
        """Renew a live claim's lease; stale tokens receive CLAIM_LOST."""
        if not engagement_id or not todo_id or not claim_token:
            raise GraphMutationError(
                "engagement_id, todo_id and claim_token are required"
            )
        return self._repo.heartbeat_recon_todo(
            engagement_id,
            todo_id,
            claim_token=claim_token,
            lease_seconds=lease_seconds,
        )

    @dispatcher_owned
    def complete_recon_todo(
        self,
        engagement_id: str,
        todo_id: str,
        *,
        claim_token: str | None = None,
        asset_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        """Close a claimed coverage-gap todo and record coverage of its results."""
        if not engagement_id or not todo_id:
            raise GraphMutationError("engagement_id and todo_id are required")
        completed = self._repo.complete_recon_todo(
            engagement_id, todo_id, claim_token=claim_token, asset_ids=asset_ids
        )
        wake_scope = _outbox_scope(engagement_id)
        if wake_scope:
            self.enqueue_outbox(
                scope_type="graph",
                scope_id=wake_scope,
                event_type="graph.todo.completed",
                payload={
                    "todo_id": completed["id"],
                    "coverage_gap_key": (completed.get("payload") or {}).get(
                        "coverage_gap_key"
                    ),
                },
                cause_node_id=completed.get("exploration_node_id"),
                cause_engagement_id=wake_scope,
            )
        return completed

    @dispatcher_owned
    def release_recon_todo(
        self,
        engagement_id: str,
        todo_id: str,
        *,
        claim_token: str | None = None,
        reason: str | None = None,
    ) -> dict[str, Any] | None:
        """Release a claimed todo back to the frontier after a dispatch failure."""
        if not engagement_id or not todo_id:
            raise GraphMutationError("engagement_id and todo_id are required")
        return self._repo.release_recon_todo(
            engagement_id, todo_id, claim_token=claim_token, reason=reason
        )

    # ----- stage plans and todo orchestration (M2) -----

    @dispatcher_owned
    def begin_stage_plan(
        self,
        engagement_id: str,
        stage: str,
        phase: str | None = None,
        *,
        author: str = "llm",
        model: str | None = None,
        prompt_digest: str | None = None,
        parent_plan_id: str | None = None,
        replan_reason: str | None = None,
        plan_summary: str = "",
        validation_errors=None,
    ) -> dict[str, Any]:
        """Open a draft stage-plan revision through the dispatcher-owned path."""
        if not engagement_id or not stage:
            raise GraphMutationError("engagement_id and stage are required")
        return self._repo.begin_stage_plan(
            engagement_id,
            stage,
            phase,
            author=author,
            model=model,
            prompt_digest=prompt_digest,
            parent_plan_id=parent_plan_id,
            replan_reason=replan_reason,
            plan_summary=plan_summary,
            validation_errors=validation_errors,
        )

    @dispatcher_owned
    def commit_stage_plan(
        self,
        engagement_id: str | None = None,
        stage: str | None = None,
        items=None,
        *,
        plan_id: str | None = None,
        phase: str | None = None,
        plan_digest: str | None = None,
        plan_summary: str = "",
        author: str = "llm",
        model: str | None = None,
        prompt_digest: str | None = None,
        parent_plan_id: str | None = None,
        replan_reason: str | None = None,
        validation_errors=None,
        snapshot_digest: str | None = None,
    ) -> dict[str, Any]:
        """Commit a stage plan revision through the dispatcher-owned path."""
        if plan_id is None and not engagement_id:
            raise GraphMutationError("engagement_id and stage are required")
        return self._repo.commit_stage_plan(
            engagement_id,
            stage,
            items,
            plan_id=plan_id,
            phase=phase,
            plan_digest=plan_digest,
            plan_summary=plan_summary,
            author=author,
            model=model,
            prompt_digest=prompt_digest,
            parent_plan_id=parent_plan_id,
            replan_reason=replan_reason,
            validation_errors=validation_errors,
            snapshot_digest=snapshot_digest,
        )

    def fetch_todo_snapshot(
        self,
        engagement_id: str,
        stage: str,
        phase: str | None = None,
        *,
        history_limit: int = 200,
        open_limit: int = 500,
    ) -> dict[str, Any]:
        """Read the bounded stage snapshot with its canonical digest."""
        if not engagement_id or not stage:
            raise GraphMutationError("engagement_id and stage are required")
        return self._repo.fetch_todo_snapshot(
            engagement_id,
            stage,
            phase,
            history_limit=history_limit,
            open_limit=open_limit,
        )

    @dispatcher_owned
    def record_stage_gate_event(
        self,
        engagement_id: str,
        stage: str,
        *,
        kind: str,
        phase: str | None = None,
        plan_id: str | None = None,
        snapshot_digest: str | None = None,
        detail=None,
    ) -> dict[str, Any]:
        """Append a stage gate audit event through the dispatcher-owned path."""
        if not engagement_id or not stage or not kind:
            raise GraphMutationError("engagement_id, stage and kind are required")
        return self._repo.record_stage_gate_event(
            engagement_id,
            stage,
            kind=kind,
            phase=phase,
            plan_id=plan_id,
            snapshot_digest=snapshot_digest,
            detail=detail,
        )

    def find_stage_gate_events(
        self,
        engagement_id: str,
        *,
        stage: str | None = None,
        kind: str | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        """Read stage gate events through the dispatcher-owned path."""
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        return self._repo.find_stage_gate_events(
            engagement_id, stage=stage, kind=kind, limit=limit
        )

    @dispatcher_owned
    def claim_todo(
        self,
        engagement_id: str,
        todo_id: str | None = None,
        owner: str | None = None,
        *,
        item_key: str | None = None,
        stage: str | None = None,
        phase: str | None = None,
        plan_id: str | None = None,
        lease_seconds: int = 300,
        snapshot_digest: str | None = None,
    ) -> dict[str, Any] | None:
        """Claim a ready stage todo with fencing token and lease."""
        if not engagement_id or not owner:
            raise GraphMutationError("engagement_id and owner are required")
        return self._repo.claim_todo(
            engagement_id,
            todo_id,
            owner,
            item_key=item_key,
            stage=stage,
            phase=phase,
            plan_id=plan_id,
            lease_seconds=lease_seconds,
            snapshot_digest=snapshot_digest,
        )

    @dispatcher_owned
    def heartbeat_todo(
        self,
        engagement_id: str,
        todo_id: str,
        *,
        claim_token: str,
        lease_seconds: int = 300,
    ) -> dict[str, Any]:
        """Renew a live todo claim; stale tokens receive CLAIM_LOST."""
        if not engagement_id or not todo_id or not claim_token:
            raise GraphMutationError(
                "engagement_id, todo_id and claim_token are required"
            )
        return self._repo.heartbeat_todo(
            engagement_id,
            todo_id,
            claim_token=claim_token,
            lease_seconds=lease_seconds,
        )

    @dispatcher_owned
    def complete_todo(
        self,
        engagement_id: str,
        todo_id: str | None = None,
        *,
        claim_token: str | None = None,
        outcome: str = "done",
        evidence_refs=None,
        item_key: str | None = None,
        stage: str | None = None,
        phase: str | None = None,
        plan_id: str | None = None,
        snapshot_digest: str | None = None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Complete a claimed todo with evidence or a failed/blocked outcome."""
        if not engagement_id or not (todo_id or item_key):
            raise GraphMutationError(
                "engagement_id and todo_id or item_key are required"
            )
        return self._repo.complete_todo(
            engagement_id,
            todo_id,
            claim_token=claim_token,
            outcome=outcome,
            evidence_refs=evidence_refs,
            item_key=item_key,
            stage=stage,
            phase=phase,
            plan_id=plan_id,
            snapshot_digest=snapshot_digest,
            reason=reason,
        )

    @dispatcher_owned
    def supersede_open_todos(
        self,
        engagement_id: str,
        stage: str | None = None,
        phase: str | None = None,
        superseded_by: str | None = None,
        *,
        plan_id: str | None = None,
        reason: str | None = None,
        snapshot_digest: str | None = None,
    ) -> list[dict[str, Any]]:
        """Archive open/in_progress todos as superseded without deleting them."""
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        return self._repo.supersede_open_todos(
            engagement_id,
            stage,
            phase,
            superseded_by,
            plan_id=plan_id,
            reason=reason,
            snapshot_digest=snapshot_digest,
        )

    # ----- planner turns + typed intent proposals (A3) -----

    @dispatcher_owned
    def begin_planner_turn(
        self,
        engagement_id: str,
        *,
        trigger: str = "outbox",
        planner_mode: str | None = None,
    ) -> dict[str, Any]:
        """Record the start of one planning turn."""
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        return self._repo.begin_planner_turn(
            engagement_id, trigger=trigger, planner_mode=planner_mode
        )

    @dispatcher_owned
    def consume_planner_events(
        self,
        engagement_id: str,
        turn_id: str,
        *,
        scope_type: str = "graph",
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        """Coalesce every queued outbox event for an engagement into one turn."""
        if not engagement_id or not turn_id:
            raise GraphMutationError("engagement_id and turn_id are required")
        return self._repo.consume_planner_events(
            engagement_id, turn_id, scope_type=scope_type, limit=limit
        )

    @dispatcher_owned
    def complete_planner_turn(
        self,
        turn_id: str,
        *,
        events_consumed: int,
        proposals_received: int,
        intents_created: int,
        duplicates_suppressed: int,
        planner_mode: str | None = None,
        proposals: Any | None = None,
        shadow_comparison: Any | None = None,
        planner_kind: str | None = None,
        model_provider: str | None = None,
        model_name: str | None = None,
        fallback_reason: str | None = None,
        failure_class: str | None = None,
        latency_ms: int | None = None,
        input_tokens: int | None = None,
        output_tokens: int | None = None,
        cost_usd: float | None = None,
        decision_summary: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Mark a planning turn completed with its counts and planner telemetry."""
        if not turn_id:
            raise GraphMutationError("turn_id is required")
        return self._repo.complete_planner_turn(
            turn_id,
            events_consumed=events_consumed,
            proposals_received=proposals_received,
            intents_created=intents_created,
            duplicates_suppressed=duplicates_suppressed,
            planner_mode=planner_mode,
            proposals=proposals,
            shadow_comparison=shadow_comparison,
            planner_kind=planner_kind,
            model_provider=model_provider,
            model_name=model_name,
            fallback_reason=fallback_reason,
            failure_class=failure_class,
            latency_ms=latency_ms,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=cost_usd,
            decision_summary=decision_summary,
        )

    @dispatcher_owned
    def fail_planner_turn(self, turn_id: str, error: str) -> dict[str, Any]:
        """Record a loud planning-turn failure."""
        if not turn_id:
            raise GraphMutationError("turn_id is required")
        return self._repo.fail_planner_turn(turn_id, error)

    def find_planner_turns(
        self, engagement_id: str, *, limit: int = 50
    ) -> list[dict[str, Any]]:
        """List recent planning turns for an engagement."""
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        return self._repo.find_planner_turns(engagement_id, limit=limit)

    def count_queued_outbox(
        self, engagement_id: str, *, scope_type: str = "graph"
    ) -> int:
        """Count outbox events still waiting for a planning turn."""
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        return self._repo.count_queued_outbox(
            engagement_id, scope_type=scope_type
        )

    def find_nodes_by_engagement(self, engagement_id: str, **kwargs: Any) -> list[dict[str, Any]]:
        """Read an engagement's exploration nodes (dispatcher-owned read)."""
        return self._repo.find_nodes_by_engagement(engagement_id, **kwargs)

    def find_node_by_id(self, node_id: str) -> dict[str, Any] | None:
        """Read one exploration node by id (dispatcher-owned read)."""
        return self._repo.find_node_by_id(node_id)

    def planner_overview(self, engagement_id: str) -> dict[str, Any]:
        """Read the bounded planner snapshot for an engagement."""
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        return self._repo.planner_overview(engagement_id)

    @dispatcher_owned
    def apply_intent_proposals(
        self, engagement_id: str, proposals: list
    ) -> dict[str, Any]:
        """Validate and persist typed planner intent proposals."""
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        try:
            return self._repo.apply_intent_proposals(engagement_id, proposals)
        except GraphMutationError as exc:
            self._repo.record_write_rejection(
                engagement_id,
                "apply_intent_proposals",
                str(exc),
                detail={"proposals": [getattr(p, "objective", None) for p in proposals]},
            )
            raise

    @dispatcher_owned
    def apply_hypothesis_proposals(
        self, engagement_id: str, hypotheses: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Validate and persist planner hypothesis creations/reassessments."""
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        try:
            return self._repo.apply_hypothesis_proposals(
                engagement_id, hypotheses
            )
        except GraphMutationError as exc:
            self._repo.record_write_rejection(
                engagement_id,
                "apply_hypothesis_proposals",
                str(exc),
                detail={"count": len(hypotheses or [])},
            )
            raise

    def find_hypotheses(
        self, engagement_id: str, *, limit: int = 100
    ) -> list[dict[str, Any]]:
        """Read the canonical hypotheses of one engagement."""
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        return self._repo.find_hypotheses(engagement_id, limit=limit)

    def lineage_summary(
        self, engagement_id: str, *, limit: int = 200
    ) -> list[dict[str, Any]]:
        """Read bounded exploration lineage edges for one engagement."""
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        return self._repo.lineage_summary(engagement_id, limit=limit)

    def intent_lineage(
        self, engagement_id: str, intent_node_id: str
    ) -> dict[str, Any]:
        """Trace one intent's source facts, dependencies and yielded evidence."""
        return self._repo.intent_lineage(engagement_id, intent_node_id)

    @dispatcher_owned
    def record_shadow_record(
        self, engagement_id: str, **kwargs: Any
    ) -> dict[str, Any]:
        """Persist one durable deterministic-vs-LLM shadow comparison."""
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        return self._repo.record_shadow_record(engagement_id, **kwargs)

    def find_shadow_records(
        self, engagement_id: str, *, limit: int = 20
    ) -> list[dict[str, Any]]:
        """List recent shadow comparison records for one engagement."""
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        return self._repo.find_shadow_records(engagement_id, limit=limit)

    # ----- worker protocol: action ledger, traces, intent claims, proofs (A4) -----

    @dispatcher_owned
    def record_action(
        self,
        engagement_id: str,
        action_id: str,
        *,
        intent_node_id: str | None = None,
        worker_id: str | None = None,
        tool: str | None = None,
        canonical_arguments: dict[str, Any] | None = None,
        outcome: str = "completed",
        result: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record one worker action/result idempotently (A-16)."""
        if not engagement_id or not action_id:
            raise GraphMutationError("engagement_id and action_id are required")
        return self._repo.record_action(
            engagement_id,
            action_id,
            intent_node_id=intent_node_id,
            worker_id=worker_id,
            tool=tool,
            canonical_arguments=canonical_arguments,
            outcome=outcome,
            result=result,
        )

    def find_action(self, engagement_id: str, action_id: str) -> dict[str, Any] | None:
        """Read one recorded action/result."""
        if not engagement_id or not action_id:
            raise GraphMutationError("engagement_id and action_id are required")
        return self._repo.find_action(engagement_id, action_id)

    @dispatcher_owned
    def record_trace(
        self,
        engagement_id: str,
        summary: str,
        *,
        intent_node_id: str | None = None,
        worker_id: str | None = None,
        tool: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Store a redacted trace summary other workers may reuse (A-13)."""
        if not engagement_id or not summary:
            raise GraphMutationError("engagement_id and summary are required")
        return self._repo.record_trace(
            engagement_id,
            summary,
            intent_node_id=intent_node_id,
            worker_id=worker_id,
            tool=tool,
            payload=payload,
        )

    def search_traces(
        self,
        engagement_id: str,
        *,
        query: str | None = None,
        intent_node_id: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Search engagement-scoped, untrusted trace summaries."""
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        return self._repo.search_traces(
            engagement_id,
            query=query,
            intent_node_id=intent_node_id,
            limit=limit,
        )

    @dispatcher_owned
    def claim_intent_node(
        self,
        engagement_id: str,
        worker_id: str,
        *,
        intent_node_id: str | None = None,
        lease_seconds: int = 90,
    ) -> dict[str, Any] | None:
        """Claim exactly one intent for a worker, with a fencing token and lease."""
        if not engagement_id or not worker_id:
            raise GraphMutationError("engagement_id and worker_id are required")
        return self._repo.claim_intent_node(
            engagement_id,
            worker_id,
            intent_node_id=intent_node_id,
            lease_seconds=lease_seconds,
        )

    @dispatcher_owned
    def release_intent_node(
        self,
        engagement_id: str,
        intent_node_id: str,
        *,
        claim_token: str | None = None,
    ) -> dict[str, Any] | None:
        """Release one intent claim back to the open frontier."""
        return self._repo.release_intent_node(
            engagement_id, intent_node_id, claim_token=claim_token
        )

    @dispatcher_owned
    def heartbeat_intent_node(
        self,
        engagement_id: str,
        intent_node_id: str,
        *,
        claim_token: str,
        lease_seconds: int = 90,
    ) -> dict[str, Any]:
        """Renew a worker intent claim; stale tokens get CLAIM_LOST."""
        if not engagement_id or not intent_node_id or not claim_token:
            raise GraphMutationError(
                "engagement_id, intent_node_id and claim_token are required"
            )
        return self._repo.heartbeat_intent_node(
            engagement_id,
            intent_node_id,
            claim_token=claim_token,
            lease_seconds=lease_seconds,
        )

    @dispatcher_owned
    def complete_intent_node(
        self,
        engagement_id: str,
        intent_node_id: str,
        *,
        claim_token: str,
        fact_description: str,
    ) -> dict[str, Any]:
        """Close a claimed intent with one conclusion fact and a yields edge."""
        if not engagement_id or not intent_node_id or not claim_token:
            raise GraphMutationError(
                "engagement_id, intent_node_id and claim_token are required"
            )
        completed = self._repo.complete_intent_node(
            engagement_id,
            intent_node_id,
            claim_token=claim_token,
            fact_description=fact_description,
        )
        wake_scope = _outbox_scope(engagement_id)
        if wake_scope:
            self.enqueue_outbox(
                scope_type="graph",
                scope_id=wake_scope,
                event_type="graph.intent.completed",
                payload={"intent_node_id": str(intent_node_id)},
                cause_node_id=intent_node_id,
                cause_engagement_id=wake_scope,
            )
        return completed

    def worker_intent_package(
        self,
        engagement_id: str,
        intent_node_id: str,
        *,
        trace_limit: int = 5,
    ) -> dict[str, Any]:
        """Build the bounded, read-only work package for one claimed intent."""
        if not engagement_id or not intent_node_id:
            raise GraphMutationError("engagement_id and intent_node_id are required")
        return self._repo.worker_intent_package(
            engagement_id, intent_node_id, trace_limit=trace_limit
        )

    @dispatcher_owned
    def prove_goal_from_findings(
        self,
        engagement_id: str,
        goal_id: str,
        finding_ids: list[str],
        *,
        proof_summary: str = "",
    ) -> dict[str, Any]:
        """Prove a goal only from verifier-proven findings, then conclude it (A-08).

        A CONFIRMED/VERIFIED status is not enough: the finding's evidence must also
        record the verification (see ``verifier_provenance_error``).
        """
        if not engagement_id or not goal_id or not finding_ids:
            raise GraphMutationError(
                "engagement_id, goal_id and at least one verified finding are required"
            )
        proven = self._repo.prove_goal_from_findings(
            engagement_id, goal_id, finding_ids, proof_summary=proof_summary
        )
        wake_scope = _outbox_scope(engagement_id)
        if wake_scope:
            self.enqueue_outbox(
                scope_type="graph",
                scope_id=wake_scope,
                event_type="graph.goal.proven",
                payload={"goal_id": str(goal_id), "finding_ids": finding_ids},
                cause_node_id=goal_id,
                cause_engagement_id=wake_scope,
            )
        return proven

    def find_engagements_with_queued_outbox(self, *, limit: int = 100) -> list[str]:
        """List engagements with queued planner wake events (production drain)."""
        return self._repo.find_engagements_with_queued_outbox(limit=limit)

    @dispatcher_owned
    def record_write_rejection(
        self,
        engagement_id: str | None,
        operation: str,
        reason: str,
        *,
        detail: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record a rejected graph write for audit (A-05)."""
        return self._repo.record_write_rejection(
            engagement_id, operation, reason, detail=detail
        )

    # ----- graph outbox -----

    @dispatcher_owned
    def enqueue_outbox(
        self,
        *,
        event_type: str,
        scope_id: str,
        scope_type: str = "graph",
        payload: dict[str, Any] | None = None,
        cause_node_id: str | None = None,
        cause_engagement_id: str | None = None,
    ) -> dict[str, Any]:
        """
        Stage a graph-side change onto the dispatcher-owned outbox.

        Outbox events let downstream planning/exploration/reconciliation react
        to graph changes without tight coupling.
        """
        if not event_type:
            raise GraphMutationError("event_type is required")
        if not scope_id:
            raise GraphMutationError("scope_id is required")
        event = self._repo.enqueue_outbox(
            scope_type=scope_type,
            scope_id=scope_id,
            event_type=event_type,
            payload=payload,
            cause_node_id=cause_node_id,
            cause_engagement_id=cause_engagement_id,
        )
        self._wake_planner(scope_id, scope_type=scope_type)
        return event

    def _wake_planner(self, scope_id: str, *, scope_type: str = "graph") -> None:
        """Optionally wake the drain task immediately; the beat drain is the floor."""
        if scope_type != "graph":
            return
        if os.getenv("ARGUS_PLANNER_WAKE_DISPATCH", "").lower() not in ("1", "true"):
            return
        try:
            from celery_app import app

            app.send_task(
                "tasks.graph_planner.run_planner_loop",
                args=[scope_id],
                kwargs={"max_turns": 5},
            )
        except Exception as exc:  # pragma: no cover - broker may be unavailable
            logger.debug("Planner wake dispatch skipped for %s: %s", scope_id, exc)

    @dispatcher_owned
    def dequeue_outbox(
        self,
        *,
        scope_id: str,
        scope_type: str = "graph",
        batch: int = 50,
    ) -> list[dict[str, Any]]:
        """
        Claim queued outbox rows for a scope through the dispatcher-owned path.

        This is at-least-once friendly: dequeued rows are marked dequeued and
        timestamped, but not deleted, so downstream consumers can reconcile
        against the outbox if needed.
        """
        if not scope_id:
            raise GraphMutationError("scope_id is required")
        return self._repo.dequeue_outbox(
            scope_type=scope_type, scope_id=scope_id, batch=batch
        )

    @dispatcher_owned
    def record_outbox_error(self, outbox_id: str, error: str) -> dict[str, Any] | None:
        """
        Record a dequeue error on an outbox row through the dispatcher-owned path.
        """
        if not outbox_id or not error:
            raise GraphMutationError("outbox_id and error are required")
        return self._repo.record_outbox_error(outbox_id, error)

    @dispatcher_owned
    def requeue_outbox(self, outbox_id: str) -> dict[str, Any] | None:
        """
        Put a dequeued/errored outbox row back into the queue.
        """
        if not outbox_id:
            raise GraphMutationError("outbox_id is required")
        return self._repo.requeue_outbox(outbox_id)

    # ----- asset ingestion + coverage (A2) -----

    @dispatcher_owned
    def ingest_observation(
        self,
        asset_type: str,
        observed_value: str,
        *,
        source: str,
        scope_id: str | None = None,
        parser_version: str | None = None,
        confidence: float | None = None,
        authorized_scope: dict | str | None = None,
        create_parents: bool = True,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        """
        Ingest one raw observation as canonical graph data.

        Canonicalization, authorized-scope enforcement, parent linking and
        observation merging all happen inside this dispatcher-owned call, so a
        tool cannot add assets to the graph by itself. A write naming a tenant
        other than the scope owner is rejected before anything is written.
        """
        tenant = self._resolve_tenant(scope_id, tenant_id)
        outcome = self._ingestor.ingest_observation(
            asset_type,
            observed_value,
            source=source,
            scope_id=scope_id,
            parser_version=parser_version,
            confidence=confidence,
            authorized_scope=authorized_scope,
            create_parents=create_parents,
            tenant_id=tenant,
        )
        wake_scope = _outbox_scope(scope_id)
        if wake_scope and outcome.get("accepted"):
            self.enqueue_outbox(
                scope_type="graph",
                scope_id=wake_scope,
                event_type="graph.asset.observed",
                payload={
                    "asset_id": outcome["asset"]["id"],
                    "asset_type": asset_type,
                    "source": source,
                },
                cause_engagement_id=wake_scope,
            )
        return outcome

    def compute_coverage(
        self,
        scope_id: str,
        *,
        authorized_scope: dict | str | None = None,
    ) -> dict[str, Any]:
        """Read discovered-asset coverage and untested asset classes for a scope."""
        if not scope_id:
            raise GraphMutationError("scope_id is required")
        return self._repo.compute_scope_coverage(
            scope_id, authorized_scope=authorized_scope
        )

    def coverage_report(
        self,
        scope_id: str,
        *,
        authorized_scope: dict | str | None = _UNSET,
    ) -> dict[str, Any]:
        """
        Coverage report comparing discovered assets with the engagement's approved
        scope (A2). When no scope is supplied, ``engagements.authorized_scope`` is
        read first, so callers cannot accidentally compare against nothing.
        """
        if not scope_id:
            raise GraphMutationError("scope_id is required")
        if authorized_scope is _UNSET:
            authorized_scope = load_authorized_scope(scope_id)
        report = self._repo.compute_scope_coverage(
            scope_id, authorized_scope=authorized_scope
        )
        report["authorized_scope_checked"] = authorized_scope is not None
        return report

    @dispatcher_owned
    def schedule_coverage_gaps(
        self,
        engagement_id: str,
        scope_id: str | None = None,
        *,
        authorized_scope: dict | str | None = _UNSET,
        priority: int = 10,
        owner: str | None = None,
    ) -> dict[str, Any]:
        """
        Schedule computed coverage gaps as planner frontier nodes and todos (A2).

        Approved-but-undiscovered scope entries become ``expand`` work and
        asset classes with discovered-but-untested assets become ``verify`` work,
        so gaps reported by :meth:`coverage_report` turn into recon the planner
        can pick up. ``scope_id`` defaults to the engagement, and the approved
        scope is read from ``engagements.authorized_scope`` when not supplied.
        """
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        scope = scope_id or engagement_id
        if authorized_scope is _UNSET:
            authorized_scope = load_authorized_scope(scope)
        return self._repo.schedule_coverage_gaps(
            engagement_id,
            scope,
            authorized_scope=authorized_scope,
            priority=priority,
            owner=owner,
        )
