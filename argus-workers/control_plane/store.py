"""PostgreSQL persistence for the fact-and-intent control plane.

The store is dispatcher-owned. It owns leader/reason leases, worker capacity,
task records with fencing tokens, reason checkpoints, the reserved bootstrap
intent and every graph write (through ``DispatcherGraph``). Workers only ever
see the job payload built here; they never receive a claim token or database
credentials.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Mapping
from contextlib import contextmanager
from typing import Any
from urllib.parse import parse_qs, urlsplit

from psycopg2.extras import Json, RealDictCursor

from control_plane.contracts import ProtocolError, ReasonDecision
from control_plane.intelligence import ScopeViolation, SharedIntelligenceReader
from control_plane.intelligence_submission import (
    SharedIntelligenceSubmitter,
    SubmissionConflict,
    SubmissionInProgress,
    directions_from_subtasks,
)
from database.connection import get_db
from database.dispatcher_graph import DispatcherGraph
from database.graph_errors import GraphClaimLostError, GraphMutationError
from database.graph_intents import IntentProposal
from database.graph_repository import ExplorationGraphRepository

logger = logging.getLogger(__name__)

ACTIVE_ENGAGEMENT_STATUSES = frozenset(
    {"created", "pending", "running", "scanning", "analyzing", "recon"}
)
TERMINAL_TASK_STATUSES = frozenset(
    {"succeeded", "failed", "cancelled", "rejected", "timed_out"}
)

_SECRET_PAYLOAD_KEYS = frozenset(
    {"claim_token", "lease_token", "database_url", "dsn"}
)


def _worker_safe_value(value: Any) -> Any:
    """Recursively strip authority secrets before snapshot data reaches a worker."""
    if isinstance(value, Mapping):
        return {
            str(key): _worker_safe_value(item)
            for key, item in value.items()
            if str(key).lower() not in _SECRET_PAYLOAD_KEYS
        }
    if isinstance(value, (list, tuple)):
        return [_worker_safe_value(item) for item in value]
    return value


def _acceptance_list(record: Mapping[str, Any]) -> list[str]:
    """Read acceptance criteria from a todo row or its payload."""
    raw = record.get("acceptance")
    if not raw:
        payload = record.get("payload")
        if isinstance(payload, Mapping):
            raw = payload.get("acceptance")
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return []
    return [str(item).strip() for item in raw if str(item or "").strip()]


def _ref_identity(ref: Any) -> str:
    if isinstance(ref, str):
        return "text:" + ref.strip()
    try:
        return "json:" + json.dumps(
            ref, sort_keys=True, separators=(",", ":"), default=str
        )
    except (TypeError, ValueError):
        return "repr:" + repr(ref)


def _todo_evidence_gaps(
    acceptance: list[str], evidence_refs: tuple[Any, ...] | list[Any]
) -> list[str]:
    """Distinct evidence refs must cover every acceptance criterion (M2 rule)."""
    distinct = {
        _ref_identity(ref)
        for ref in (evidence_refs or ())
        if not (isinstance(ref, str) and not ref.strip())
        and ref not in (None, "")
    }
    if not acceptance:
        return [] if distinct else ["evidence_refs must contain at least one ref"]
    if len(distinct) < len(acceptance):
        return [
            f"evidence_refs cover {len(distinct)} of {len(acceptance)} "
            "acceptance criteria"
        ]
    return []


class LeaseLost(ProtocolError):
    """The caller no longer holds the lease or claim it is writing with."""


class LateResult(ProtocolError):
    """A result arrived for a cancelled, failed or lost task."""


class NotLeader(ProtocolError):
    """Another dispatcher owns this engagement's scheduling authority."""


class ConclusionDeferred(ProtocolError):
    """The conclusion is durable, but its submission is not committed yet.

    Raised instead of finishing a task: a task must never be marked succeeded
    while its intelligence submission is pending or owned by another live
    worker. The task stays running so the next tick retries the same
    submission key.
    """


@contextmanager
def _cursor(commit: bool = True):
    with get_db().connection(commit=commit) as conn:
        cursor = conn.cursor(cursor_factory=RealDictCursor)
        try:
            yield cursor
        finally:
            cursor.close()


_ITEM_ERROR_INDEX_PATTERN = re.compile(r"^items\[(\d+)\]")


def _target_aliases(value: str) -> set[str]:
    """Exact target plus URL path and query-parameter aliases."""
    text = str(value or "").strip()
    if not text:
        return set()
    aliases = {text}
    if "://" in text:
        try:
            parts = urlsplit(text)
        except ValueError:
            return aliases
        path = parts.path or ""
        if path and path != "/":
            aliases.add(path)
        if parts.query:
            for key in parse_qs(parts.query, keep_blank_values=True):
                stripped = key.strip()
                if stripped:
                    aliases.add(stripped)
    return aliases


def _implicated_item_indices(errors: Any, items: list[Any]) -> set[int]:
    indices: set[int] = set()
    for error in errors:
        match = _ITEM_ERROR_INDEX_PATTERN.match(getattr(error, "field", ""))
        if match:
            position = int(match.group(1))
            if 0 <= position < len(items):
                indices.add(position)
            continue
        extra = getattr(error, "extra", None) or {}
        code = getattr(error, "code", "")
        if code == "duplicate_item_key":
            key = extra.get("item_key")
            for position, item in enumerate(items):
                if item.item_key == key:
                    indices.add(position)
        elif code == "dependency_cycle":
            cycle = set(extra.get("cycle") or ())
            for position, item in enumerate(items):
                if item.item_key in cycle:
                    indices.add(position)
    return indices


class PostgresControlPlaneStore:
    def __init__(self, graph: DispatcherGraph | None = None) -> None:
        self._graph = graph or DispatcherGraph(ExplorationGraphRepository())

    @property
    def graph(self) -> DispatcherGraph:
        return self._graph

    # ----- engagement + graph reads -----

    def engagement_active(self, engagement_id: str) -> bool:
        status = self.engagement_status(engagement_id)
        return status is not None and status in ACTIVE_ENGAGEMENT_STATUSES

    def engagement_status(self, engagement_id: str) -> str | None:
        with _cursor(False) as cur:
            cur.execute("SELECT status FROM engagements WHERE id = %s", (engagement_id,))
            row = cur.fetchone()
        return str(row["status"]).lower() if row else None

    def list_active_engagements(self, *, limit: int = 50) -> list[str]:
        """Ids of active engagements, oldest first, for the scheduled tick."""
        if limit < 1:
            raise ProtocolError("limit must be positive")
        with _cursor(False) as cur:
            cur.execute(
                "SELECT id FROM engagements "
                "WHERE LOWER(status) = ANY(%s) "
                "ORDER BY created_at ASC, id ASC LIMIT %s",
                (sorted(ACTIVE_ENGAGEMENT_STATUSES), limit),
            )
            return [str(row["id"]) for row in cur.fetchall()]

    def graph_counts(self, engagement_id: str) -> dict[str, int]:
        with _cursor(False) as cur:
            cur.execute(
                """
                SELECT
                  COUNT(*) FILTER (
                    WHERE kind = 'fact' AND state <> 'cancelled'
                  ) AS facts,
                  COUNT(*) FILTER (WHERE kind = 'hint') AS hints,
                  COUNT(*) FILTER (
                    WHERE kind = 'intent' AND state IN ('open', 'running')
                      AND COALESCE(payload->>'bootstrap', 'false') <> 'true'
                  ) AS open_intents,
                  COUNT(*) FILTER (
                    WHERE kind = 'goal' AND state = 'open'
                  ) AS open_goals
                FROM graph_nodes WHERE engagement_id = %s
                """,
                (engagement_id,),
            )
            row = cur.fetchone()
        return {key: int(value or 0) for key, value in dict(row).items()}

    def open_goal(self, engagement_id: str) -> dict[str, Any] | None:
        with _cursor(False) as cur:
            cur.execute(
                "SELECT * FROM graph_nodes WHERE engagement_id = %s "
                "AND kind = 'goal' AND state = 'open' ORDER BY created_at ASC LIMIT 1",
                (engagement_id,),
            )
            row = cur.fetchone()
        return dict(row) if row else None

    def _find_fact(self, engagement_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        with _cursor(False) as cur:
            cur.execute(
                "SELECT * FROM graph_nodes WHERE engagement_id = %s "
                "AND kind = 'fact' AND payload @> %s ORDER BY created_at ASC LIMIT 1",
                (engagement_id, Json(payload)),
            )
            row = cur.fetchone()
        return dict(row) if row else None

    # ----- leases -----

    def acquire_lease(
        self,
        engagement_id: str,
        lease_type: str,
        owner: str,
        *,
        ttl_seconds: int = 60,
    ) -> dict[str, Any] | None:
        if lease_type not in {"dispatcher", "reason", "bootstrap"}:
            raise ProtocolError(f"unknown lease type {lease_type!r}")
        if ttl_seconds < 1:
            raise ProtocolError("ttl_seconds must be positive")
        with _cursor() as cur:
            cur.execute(
                """
                INSERT INTO control_plane_leases AS l
                    (engagement_id, lease_type, owner, expires_at)
                VALUES (%s, %s, %s, NOW() + (%s * INTERVAL '1 second'))
                ON CONFLICT (engagement_id, lease_type) DO UPDATE
                SET owner = EXCLUDED.owner,
                    token = gen_random_uuid(),
                    acquired_at = NOW(),
                    heartbeat_at = NOW(),
                    expires_at = EXCLUDED.expires_at
                WHERE l.expires_at <= NOW() OR l.owner = EXCLUDED.owner
                RETURNING *
                """,
                (engagement_id, lease_type, owner, ttl_seconds),
            )
            row = cur.fetchone()
        return dict(row) if row else None

    def heartbeat_lease(
        self,
        engagement_id: str,
        lease_type: str,
        *,
        owner: str,
        token: str,
        ttl_seconds: int = 60,
    ) -> dict[str, Any]:
        with _cursor() as cur:
            cur.execute(
                """
                UPDATE control_plane_leases
                SET heartbeat_at = NOW(),
                    expires_at = NOW() + (%s * INTERVAL '1 second')
                WHERE engagement_id = %s AND lease_type = %s
                  AND owner = %s AND token::text = %s
                RETURNING *
                """,
                (ttl_seconds, engagement_id, lease_type, owner, token),
            )
            row = cur.fetchone()
        if row is None:
            raise LeaseLost(f"{lease_type} lease for {engagement_id} is no longer held")
        return dict(row)

    def holds_lease(
        self, engagement_id: str, lease_type: str, *, owner: str, token: str
    ) -> bool:
        with _cursor(False) as cur:
            cur.execute(
                "SELECT 1 FROM control_plane_leases WHERE engagement_id = %s "
                "AND lease_type = %s AND owner = %s AND token::text = %s "
                "AND expires_at > NOW()",
                (engagement_id, lease_type, owner, token),
            )
            return cur.fetchone() is not None

    def release_lease(self, engagement_id: str, lease_type: str, *, token: str) -> bool:
        with _cursor() as cur:
            cur.execute(
                "DELETE FROM control_plane_leases WHERE engagement_id = %s "
                "AND lease_type = %s AND token::text = %s",
                (engagement_id, lease_type, token),
            )
            return cur.rowcount > 0

    def lease_holder(self, engagement_id: str, lease_type: str) -> dict[str, Any] | None:
        with _cursor(False) as cur:
            cur.execute(
                "SELECT * FROM control_plane_leases WHERE engagement_id = %s "
                "AND lease_type = %s",
                (engagement_id, lease_type),
            )
            row = cur.fetchone()
        return dict(row) if row else None

    # ----- worker registry -----

    def register_worker(
        self,
        worker_id: str,
        task_types: list[str],
        *,
        max_running: int = 1,
        priority: int = 0,
        healthy: bool = True,
    ) -> dict[str, Any]:
        if not worker_id:
            raise ProtocolError("worker_id is required")
        if max_running < 1:
            raise ProtocolError("max_running must be positive")
        with _cursor() as cur:
            cur.execute(
                """
                INSERT INTO control_plane_workers
                    (worker_id, task_types, max_running, priority, healthy)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (worker_id) DO UPDATE
                SET task_types = EXCLUDED.task_types,
                    max_running = EXCLUDED.max_running,
                    priority = EXCLUDED.priority,
                    healthy = EXCLUDED.healthy,
                    last_seen_at = NOW(),
                    updated_at = NOW()
                RETURNING *
                """,
                (worker_id, task_types, max_running, priority, healthy),
            )
            return dict(cur.fetchone())

    def set_worker_health(
        self,
        worker_id: str,
        *,
        healthy: bool,
        unavailable_for_seconds: int = 0,
    ) -> dict[str, Any]:
        with _cursor() as cur:
            cur.execute(
                """
                UPDATE control_plane_workers
                SET healthy = %s,
                    unavailable_until = CASE WHEN %s > 0
                        THEN NOW() + (%s * INTERVAL '1 second') ELSE NULL END,
                    updated_at = NOW()
                WHERE worker_id = %s
                RETURNING *
                """,
                (healthy, unavailable_for_seconds, unavailable_for_seconds, worker_id),
            )
            row = cur.fetchone()
        if row is None:
            raise ProtocolError(f"worker {worker_id!r} is not registered")
        return dict(row)

    def list_workers(self) -> list[dict[str, Any]]:
        with _cursor(False) as cur:
            cur.execute("SELECT * FROM control_plane_workers ORDER BY worker_id")
            return [dict(row) for row in cur.fetchall()]

    # ----- task records -----

    def start_task(
        self,
        engagement_id: str,
        task_type: str,
        worker_id: str,
        *,
        intent_node_id: str | None = None,
        lease_token: str | None = None,
        request: dict[str, Any] | None = None,
        timeout_seconds: int = 120,
    ) -> dict[str, Any]:
        with _cursor() as cur:
            cur.execute(
                """
                INSERT INTO control_plane_tasks
                    (engagement_id, task_type, worker_id, intent_node_id,
                     lease_token, request, deadline_at)
                VALUES (%s, %s, %s, %s, %s, %s,
                        NOW() + (%s * INTERVAL '1 second'))
                RETURNING *
                """,
                (
                    engagement_id,
                    task_type,
                    worker_id,
                    intent_node_id,
                    lease_token,
                    Json(request or {}),
                    timeout_seconds,
                ),
            )
            task = dict(cur.fetchone())
            cur.execute(
                "UPDATE control_plane_workers SET running = running + 1, "
                "last_seen_at = NOW(), updated_at = NOW() WHERE worker_id = %s",
                (worker_id,),
            )
        return task

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        with _cursor(False) as cur:
            cur.execute("SELECT * FROM control_plane_tasks WHERE id = %s", (task_id,))
            row = cur.fetchone()
        return dict(row) if row else None

    def _require_live_task(
        self, task_id: str, *, engagement_id: str
    ) -> dict[str, Any]:
        """Reject a commit whose task or engagement stopped while it was running.

        A result is only accepted for a running task whose engagement is still
        active. The check and the write it guards are consecutive statements in
        the same dispatcher process, so a cancellation that lands here cancels
        the task first and never reaches the graph.
        """
        task = self.get_task(task_id)
        if task is None:
            raise ProtocolError(f"task {task_id} does not exist")
        if str(task["engagement_id"]) != str(engagement_id):
            raise ProtocolError(f"task {task_id} belongs to a different engagement")
        if not self.engagement_active(engagement_id):
            self.cancel_task(task_id, "engagement is no longer active")
            raise LateResult(
                f"engagement {engagement_id} is no longer active; result rejected"
            )
        if task["status"] != "running":
            raise LateResult(f"task {task_id} is {task['status']}; result rejected")
        return task

    def finish_task(
        self,
        task_id: str,
        status: str,
        *,
        result: dict[str, Any] | None = None,
        error: str | None = None,
        conclusion_written: bool = False,
    ) -> dict[str, Any]:
        if status not in TERMINAL_TASK_STATUSES:
            raise ProtocolError(f"invalid terminal task status {status!r}")
        with _cursor() as cur:
            cur.execute(
                """
                UPDATE control_plane_tasks
                SET status = %s, result = %s, error = %s,
                    conclusion_written = conclusion_written OR %s,
                    finished_at = NOW(), updated_at = NOW()
                WHERE id = %s AND status = 'running'
                RETURNING *
                """,
                (status, Json(result or {}, dumps=lambda value: json.dumps(value, default=str)), error, conclusion_written, task_id),
            )
            row = cur.fetchone()
            if row is not None:
                cur.execute(
                    "UPDATE control_plane_workers SET running = GREATEST(running - 1, 0), "
                    "updated_at = NOW() WHERE worker_id = %s",
                    (row["worker_id"],),
                )
                return dict(row)
            cur.execute("SELECT * FROM control_plane_tasks WHERE id = %s", (task_id,))
            existing = cur.fetchone()
        if existing is None:
            raise ProtocolError(f"task {task_id} does not exist")
        result_row = dict(existing)
        result_row["_already_terminal"] = True
        return result_row

    def cancel_task(self, task_id: str, reason: str) -> dict[str, Any]:
        with _cursor() as cur:
            cur.execute(
                """
                UPDATE control_plane_tasks
                SET status = 'cancelled', error = %s, finished_at = NOW(),
                    updated_at = NOW()
                WHERE id = %s AND status = 'running'
                RETURNING *
                """,
                (reason, task_id),
            )
            row = cur.fetchone()
            if row is None:
                existing = self.get_task(task_id)
                if existing is None:
                    raise ProtocolError(f"task {task_id} does not exist")
                return existing
            cur.execute(
                "UPDATE control_plane_workers SET running = GREATEST(running - 1, 0), "
                "updated_at = NOW() WHERE worker_id = %s",
                (row["worker_id"],),
            )
            task = dict(row)
        if task.get("intent_node_id"):
            self._graph.release_intent_node(
                task["engagement_id"],
                task["intent_node_id"],
                claim_token=(
                    str(task["lease_token"]) if task.get("lease_token") else None
                ),
            )
        return task

    def cancel_engagement_tasks(
        self, engagement_id: str, reason: str
    ) -> list[dict[str, Any]]:
        with _cursor(False) as cur:
            cur.execute(
                "SELECT id FROM control_plane_tasks WHERE engagement_id = %s "
                "AND status = 'running'",
                (engagement_id,),
            )
            ids = [row["id"] for row in cur.fetchall()]
        return [self.cancel_task(task_id, reason) for task_id in ids]

    # ----- reason checkpoints -----

    def reason_checkpoint(self, engagement_id: str) -> dict[str, Any] | None:
        with _cursor(False) as cur:
            cur.execute(
                "SELECT * FROM control_plane_reason_checkpoints WHERE engagement_id = %s",
                (engagement_id,),
            )
            row = cur.fetchone()
        return dict(row) if row else None

    def reason_trigger(self, engagement_id: str) -> str | None:
        counts = self.graph_counts(engagement_id)
        checkpoint = self.reason_checkpoint(engagement_id)
        if checkpoint is None:
            return "initial"
        if counts["facts"] > checkpoint["fact_count"]:
            return "facts_increased"
        if counts["hints"] > checkpoint["hint_count"]:
            return "hints_increased"
        if checkpoint["open_intent_count"] > 0 and counts["open_intents"] == 0:
            return "intents_exhausted"
        return None

    def record_reason_checkpoint(
        self, engagement_id: str, outcome: str
    ) -> dict[str, Any]:
        counts = self.graph_counts(engagement_id)
        with _cursor() as cur:
            cur.execute(
                """
                INSERT INTO control_plane_reason_checkpoints
                    (engagement_id, fact_count, hint_count, open_intent_count,
                     last_outcome)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (engagement_id) DO UPDATE
                SET fact_count = EXCLUDED.fact_count,
                    hint_count = EXCLUDED.hint_count,
                    open_intent_count = EXCLUDED.open_intent_count,
                    last_outcome = EXCLUDED.last_outcome,
                    last_run_at = NOW()
                RETURNING *
                """,
                (
                    engagement_id,
                    counts["facts"],
                    counts["hints"],
                    counts["open_intents"],
                    outcome,
                ),
            )
            return dict(cur.fetchone())

    # ----- bootstrap -----

    def bootstrap_row(self, engagement_id: str) -> dict[str, Any] | None:
        with _cursor(False) as cur:
            cur.execute(
                "SELECT * FROM control_plane_bootstrap WHERE engagement_id = %s",
                (engagement_id,),
            )
            row = cur.fetchone()
        return dict(row) if row else None

    def bootstrap_eligible(self, engagement_id: str) -> bool:
        if not self.engagement_active(engagement_id):
            return False
        row = self.bootstrap_row(engagement_id)
        if row is not None:
            if row["status"] == "reserved":
                return True
            if row["status"] != "released":
                return False
            # A released reservation (worker crash/refusal) is retryable while
            # the goal is still open and nothing was committed.
            return self.open_goal(engagement_id) is not None
        counts = self.graph_counts(engagement_id)
        return (
            counts["open_goals"] == 1
            and counts["open_intents"] == 0
            and counts["facts"] == 0
        )

    def reserve_bootstrap(self, engagement_id: str) -> dict[str, Any] | None:
        row = self.bootstrap_row(engagement_id)
        if row is not None:
            if row["status"] == "reserved":
                return row
            if row["status"] != "released":
                return None
        goal = self.open_goal(engagement_id)
        if goal is None:
            return None
        with _cursor(False) as cur:
            cur.execute(
                "SELECT * FROM graph_nodes WHERE engagement_id = %s "
                "AND kind = 'intent' AND payload->>'bootstrap' = 'true' "
                "ORDER BY created_at DESC LIMIT 1",
                (engagement_id,),
            )
            existing = cur.fetchone()
        if existing is not None:
            reserved_intent = dict(existing)
            if reserved_intent["state"] != "reserved":
                self._graph.update_node_state(reserved_intent["id"], "reserved")
        else:
            reserved_intent = self._graph.create_node(
                engagement_id,
                "intent",
                payload={"bootstrap": True, "goal_node_id": str(goal["id"])},
                state="reserved",
                origin="dispatcher",
            )
        with _cursor() as cur:
            cur.execute(
                """
                INSERT INTO control_plane_bootstrap
                    (engagement_id, status, goal_node_id, reserved_intent_node_id)
                VALUES (%s, 'reserved', %s, %s)
                ON CONFLICT (engagement_id) DO UPDATE
                SET status = 'reserved',
                    goal_node_id = EXCLUDED.goal_node_id,
                    reserved_intent_node_id = EXCLUDED.reserved_intent_node_id,
                    attempt = control_plane_bootstrap.attempt + 1,
                    updated_at = NOW()
                RETURNING *
                """,
                (engagement_id, goal["id"], reserved_intent["id"]),
            )
            return dict(cur.fetchone())

    def mark_bootstrap(self, engagement_id: str, status: str) -> dict[str, Any]:
        if status not in {"completed", "concluded", "released"}:
            raise ProtocolError(f"invalid bootstrap status {status!r}")
        with _cursor() as cur:
            cur.execute(
                "UPDATE control_plane_bootstrap SET status = %s, updated_at = NOW() "
                "WHERE engagement_id = %s RETURNING *",
                (status, engagement_id),
            )
            row = cur.fetchone()
        if row is None:
            raise ProtocolError(f"bootstrap reservation for {engagement_id} is missing")
        return dict(row)

    def release_bootstrap(self, engagement_id: str, reason: str) -> dict[str, Any]:
        row = self.bootstrap_row(engagement_id)
        if row is None:
            raise ProtocolError(f"bootstrap reservation for {engagement_id} is missing")
        if row.get("reserved_intent_node_id"):
            self._graph.update_node_state(row["reserved_intent_node_id"], "cancelled")
        with _cursor() as cur:
            cur.execute(
                "UPDATE control_plane_bootstrap SET status = 'released', "
                "updated_at = NOW() WHERE engagement_id = %s RETURNING *",
                (engagement_id,),
            )
            released = dict(cur.fetchone())
        released["reason"] = reason
        return released

    def _write_fact(self, engagement_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        existing = self._find_fact(engagement_id, payload)
        if existing is not None:
            return existing
        return self._graph.create_node(
            engagement_id, "fact", payload=payload, state="open", origin="dispatcher"
        )

    def operational_completion(
        self, engagement_id: str, goal_id: str
    ) -> dict[str, Any] | None:
        """The completion fact already recorded for a goal, if any."""
        with _cursor(False) as cur:
            cur.execute(
                """
                SELECT * FROM graph_nodes
                 WHERE engagement_id = %s AND kind = 'fact'
                   AND payload->>'operational_complete' = 'true'
                   AND payload->>'goal_node_id' = %s
                 ORDER BY created_at ASC LIMIT 1
                """,
                (engagement_id, str(goal_id)),
            )
            row = cur.fetchone()
        return dict(row) if row else None

    def record_operational_completion(
        self,
        engagement_id: str,
        goal_id: str,
        *,
        source: str,
        summary: str,
        context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record that the assigned work finished — never that the goal is proven.

        D5 (Option B): operational completion is a fact linked to the goal, not
        ``goal.state = concluded``. Only
        ``DispatcherGraph.prove_goal_from_findings`` may conclude a goal. The
        write is idempotent: a repeated completion returns the same fact.
        """
        existing = self.operational_completion(engagement_id, goal_id)
        if existing is not None:
            return existing

        from datetime import UTC, datetime

        payload = {
            "operational_complete": True,
            "goal_node_id": str(goal_id),
            "source": str(source),
            "completed_at": datetime.now(UTC).isoformat(),
            "summary": str(summary or "")[:1000],
            "context": context or {},
        }
        fact = self._graph.create_node(
            engagement_id, "fact", payload=payload, state="open", origin="dispatcher"
        )
        self._graph.attach_edge(
            engagement_id, str(goal_id), fact["id"], edge_type="derives"
        )
        self._last_operational_completion = fact["id"]
        return fact

    def bootstrap_execute_result(
        self,
        engagement_id: str,
        fact_description: str,
        complete_description: str,
        *,
        task_id: str,
    ) -> dict[str, Any]:
        self._require_live_task(task_id, engagement_id=engagement_id)
        row = self.bootstrap_row(engagement_id)
        if row is None or row["status"] != "reserved":
            raise ProtocolError("bootstrap is not reserved for this engagement")
        goal_id = row["goal_node_id"]
        fact = self._write_fact(
            engagement_id,
            {
                "bootstrap": True,
                "goal_node_id": str(goal_id),
                "summary": fact_description,
            },
        )
        self._graph.attach_edge(engagement_id, goal_id, fact["id"], edge_type="derives")
        completion = self.record_operational_completion(
            engagement_id,
            str(goal_id),
            source="bootstrap",
            summary=complete_description,
            context={"fact_id": str(fact["id"]), "task_id": task_id},
        )
        self.mark_bootstrap(engagement_id, "completed")
        return {
            "fact": fact,
            "goal_node_id": goal_id,
            "complete": complete_description,
            # The goal is NOT concluded here: finishing the work is not proof.
            "operational_completion_id": str(completion["id"]),
        }

    def bootstrap_conclude_result(
        self, engagement_id: str, fact_description: str, *, task_id: str
    ) -> dict[str, Any]:
        self._require_live_task(task_id, engagement_id=engagement_id)
        row = self.bootstrap_row(engagement_id)
        if row is None or row["status"] != "reserved":
            raise ProtocolError("bootstrap is not reserved for this engagement")
        fact = self._write_fact(
            engagement_id,
            {
                "bootstrap_conclusion": True,
                "goal_node_id": str(row["goal_node_id"]),
                "summary": fact_description,
            },
        )
        self.mark_bootstrap(engagement_id, "concluded")
        return {"fact": fact, "goal_node_id": row["goal_node_id"]}

    # ----- reason -----

    def graph_overview(self, engagement_id: str) -> dict[str, Any]:
        """Bounded graph context for the reason job (plan §5.2B, §6.3 step 3).

        The same snapshot the graph planner proposes from — goals, open
        intents, facts, untested assets, anchored assets with coverage, and
        open/scheduled todo state — so reason proposals can be coverage- and
        anchor-aware. Reads only; failures degrade to an empty overview rather
        than blocking a reason round.
        """
        overview: dict[str, Any] = {
            "engagement_id": engagement_id,
            "goals": [],
            "open_intents": [],
            "facts": [],
            "untested_assets": [],
            "anchors": [],
            "assets": [],
            "findings": [],
            "hypotheses": [],
            "investigation_history": [],
            "observations": [],
            "worker_debriefs": [],
            "lineage": [],
            "open_todo_count": 0,
            "open_gap_keys": [],
            "open_todos": [],
            "committed_plan_items": [],
            "coverage": {},
        }
        try:
            snapshot = self._graph.planner_overview(engagement_id)
        except Exception as exc:
            logger.warning(
                "graph overview unavailable for %s: %s", engagement_id, exc
            )
            return overview
        overview["goals"] = [
            {
                "id": str(row["id"]),
                "objective": str((row.get("payload") or {}).get("objective", "")),
                "state": str(row.get("state") or ""),
            }
            for row in snapshot.get("goals", [])
        ]
        overview["open_intents"] = [
            {
                "id": str(row["id"]),
                "objective": str((row.get("payload") or {}).get("objective", "")),
            }
            for row in snapshot.get("open_intents", [])
        ]
        overview["facts"] = [
            {"id": str(row["id"]), "summary": str((row.get("payload") or {}).get("summary", ""))[:200]}
            for row in snapshot.get("facts", [])
        ]
        overview["untested_assets"] = [
            {
                "id": str(row.get("id") or ""),
                "asset_type": str(row.get("asset_type") or ""),
                "canonical_key": str(row.get("canonical_key") or ""),
                "display": str(
                    row.get("display_value") or row.get("canonical_key") or ""
                ),
            }
            for row in snapshot.get("untested_assets", [])[:50]
        ]
        for field in (
            "assets",
            "findings",
            "hypotheses",
            "investigation_history",
            "observations",
            "worker_debriefs",
            "lineage",
        ):
            rows = snapshot.get(field) or []
            overview[field] = [
                dict(row) for row in rows[:200] if isinstance(row, Mapping)
            ]
        overview["open_todo_count"] = int(snapshot.get("open_todo_count") or 0)
        overview["open_gap_keys"] = list(snapshot.get("open_gap_keys") or [])
        overview["open_todos"] = [
            dict(row)
            for row in (snapshot.get("open_todos") or [])[:100]
            if isinstance(row, Mapping)
        ]
        overview["committed_plan_items"] = [
            dict(row)
            for row in (snapshot.get("committed_plan_items") or [])[:200]
            if isinstance(row, Mapping)
        ]
        try:
            anchors = self._graph.anchor_summary(engagement_id, limit=50)
        except Exception as exc:
            logger.warning(
                "anchor summary unavailable for %s: %s", engagement_id, exc
            )
            anchors = []
        overview["anchors"] = [
            {
                "asset_type": str(row.get("asset_type") or ""),
                "display": str(
                    row.get("display_value") or row.get("canonical_key") or ""
                ),
                "coverage_state": str(row.get("coverage_state") or ""),
            }
            for row in anchors
        ]
        try:
            report = self._graph.coverage_report(engagement_id)
        except Exception as exc:
            logger.warning(
                "coverage report unavailable for %s: %s", engagement_id, exc
            )
            report = {}
        overview["coverage"] = {
            key: report.get(key)
            for key in (
                "approved_scope_checked",
                "authorized_scope_checked",
                "covered",
                "uncovered",
                "gaps",
                "totals",
                "summary",
            )
            if key in report
        }
        return overview

    @staticmethod
    def _normalize_objective(objective: str) -> str:
        """Stable identity for cross-path duplicate suppression."""
        return " ".join(str(objective or "").split()).lower()

    def _intent_objective_exists(self, engagement_id: str, objective: str) -> bool:
        """True when a live intent already carries this objective.

        The single cross-path dedupe: the graph planner and the reason worker
        propose through different writers, so neither writer's key alone can
        see the other's intent. A normalized-objective match suppresses the
        duplicate no matter which path created it first.
        """
        wanted = self._normalize_objective(objective)
        if not wanted:
            return False
        with _cursor(False) as cur:
            cur.execute(
                "SELECT payload->>'objective' AS objective FROM graph_nodes "
                "WHERE engagement_id = %s AND kind = 'intent' "
                "AND state IN ('open', 'running', 'concluded')",
                (engagement_id,),
            )
            return any(
                self._normalize_objective(row["objective"] or "") == wanted
                for row in cur.fetchall()
            )

    def reason_snapshot(self, engagement_id: str) -> dict[str, Any]:
        with _cursor(False) as cur:
            cur.execute(
                "SELECT * FROM graph_nodes WHERE engagement_id = %s "
                "AND kind IN ('goal', 'intent', 'fact', 'hint') "
                "ORDER BY created_at ASC",
                (engagement_id,),
            )
            rows = [dict(row) for row in cur.fetchall()]

            def ids(query: str, params: tuple) -> list[str]:
                cur.execute(query, params)
                return [str(row["id"]) for row in cur.fetchall()]

            asset_ids = ids(
                "SELECT id FROM graph_assets WHERE scope_id = %s LIMIT 500",
                (engagement_id,),
            )
            intent_ids = ids(
                "SELECT id FROM graph_nodes WHERE engagement_id = %s "
                "AND kind = 'intent' LIMIT 500",
                (engagement_id,),
            )
            todo_ids = ids(
                "SELECT id FROM planner_todos WHERE engagement_id = %s LIMIT 500",
                (engagement_id,),
            )
            hypothesis_ids = ids(
                "SELECT id FROM hypotheses WHERE engagement_id = %s LIMIT 500",
                (engagement_id,),
            )
            finding_ids = ids(
                "SELECT id FROM findings WHERE engagement_id = %s LIMIT 500",
                (engagement_id,),
            )
            observation_ids = ids(
                "SELECT id FROM graph_asset_observations WHERE scope_id = %s "
                "LIMIT 500",
                (engagement_id,),
            )
            trace_ids = ids(
                "SELECT id FROM graph_traces WHERE engagement_id = %s LIMIT 500",
                (engagement_id,),
            )
        goals = [row for row in rows if row["kind"] == "goal"]
        facts = [
            row for row in rows if row["kind"] == "fact" and row["state"] != "cancelled"
        ]
        hints = [row for row in rows if row["kind"] == "hint"]
        intents = [
            row
            for row in rows
            if row["kind"] == "intent"
            and row["state"] in ("open", "running")
            and not (row.get("payload") or {}).get("bootstrap")
        ]
        return {
            "engagement_id": engagement_id,
            "goals": goals,
            "goal_ids": [str(row["id"]) for row in goals],
            "facts": facts,
            "valid_fact_ids": [str(row["id"]) for row in facts],
            "hints": hints,
            "open_intents": intents,
            "valid_asset_ids": asset_ids,
            "valid_intent_ids": intent_ids,
            "valid_todo_ids": todo_ids,
            "valid_hypothesis_ids": hypothesis_ids,
            "valid_finding_ids": finding_ids,
            "valid_observation_ids": observation_ids,
            "valid_trace_ids": trace_ids,
        }

    def apply_reason(
        self, engagement_id: str, decision: ReasonDecision, *, task_id: str
    ) -> dict[str, Any]:
        self._require_live_task(task_id, engagement_id=engagement_id)
        if decision.kind == "noop":
            # Both intent-creation paths share the goal-specific progress guard:
            # an explicit no-op is only valid when every outstanding goal already
            # has relevant active or scheduled work.
            from orchestrator_pkg.planning.planner_progress import uncovered_goals

            overview = self._graph.planner_overview(engagement_id)
            uncovered = uncovered_goals(overview)
            if uncovered:
                raise ProtocolError(
                    "reason noop is invalid: outstanding goal(s) with no relevant "
                    f"active or scheduled work: {sorted(str(g.get('id')) for g in uncovered)}"
                )
            return {
                "kind": "noop",
                "created": [],
                "no_new_work": bool(decision.no_new_work),
                "rationale": decision.rationale,
            }
        snapshot = self.reason_snapshot(engagement_id)
        valid = set(snapshot["valid_fact_ids"])
        if decision.from_fact_ids and not set(decision.from_fact_ids) <= valid:
            raise ProtocolError("reason decision references facts outside the engagement")
        goal = next((row for row in snapshot["goals"] if row["state"] == "open"), None)
        if decision.kind == "complete":
            if goal is None:
                raise ProtocolError("reason cannot complete an engagement with no goal")
            fact = self._write_fact(
                engagement_id,
                {
                    "completion": True,
                    "goal_node_id": str(goal["id"]),
                    "from_fact_ids": sorted(decision.from_fact_ids),
                    "summary": decision.description,
                },
            )
            self._graph.attach_edge(
                engagement_id, goal["id"], fact["id"], edge_type="derives"
            )
            completion = self.record_operational_completion(
                engagement_id,
                str(goal["id"]),
                source="reason_complete",
                summary=decision.description,
                context={
                    "fact_id": str(fact["id"]),
                    "from_fact_ids": sorted(decision.from_fact_ids),
                    "task_id": task_id,
                },
            )
            return {
                "kind": "complete",
                "fact": fact,
                "goal": goal,
                "created": [],
                # Operational completion only. The goal stays open until a
                # verifier-proven finding concludes it.
                "operational_completion_id": str(completion["id"]),
            }
        if decision.kind != "intents":
            raise ProtocolError(f"unknown reason decision {decision.kind!r}")

        # Any decision that creates no intents (including a hypothesis-only
        # reassessment) must satisfy the same goal-specific progress guard as an
        # explicit no-op. Validate before persisting hypotheses so a rejected
        # decision cannot leave partial state behind.
        creates_any_intent = any(
            not self._intent_objective_exists(engagement_id, intent.description)
            for intent in decision.intents
        )
        if not creates_any_intent:
            from orchestrator_pkg.planning.planner_progress import uncovered_goals

            overview = self._graph.planner_overview(engagement_id)
            uncovered = uncovered_goals(overview)
            if uncovered:
                raise ProtocolError(
                    "reason decision created no intents while outstanding goal(s) "
                    "have no relevant active or scheduled work: "
                    f"{sorted(str(goal.get('id')) for goal in uncovered)}"
                )

        # Hypothesis creations/reassessments are applied before intents so an
        # intent can attribute to a hypothesis written in this same decision.
        hypotheses_written = None
        if decision.hypotheses:
            hypotheses_written = self._graph.apply_hypothesis_proposals(
                engagement_id, [dict(entry) for entry in decision.hypotheses]
            )

        valid_assets = set(snapshot["valid_asset_ids"])
        valid_intents = set(snapshot["valid_intent_ids"])
        valid_todos = set(snapshot["valid_todo_ids"])
        valid_hypotheses = set(snapshot["valid_hypothesis_ids"])
        for intent in decision.intents:
            for asset_id in intent.target_asset_ids:
                if asset_id not in valid_assets:
                    raise ProtocolError(
                        "reason intent targets an asset outside the engagement: "
                        f"{asset_id}"
                    )
            if intent.hypothesis_id and intent.hypothesis_id not in valid_hypotheses:
                raise ProtocolError(
                    "reason intent references a hypothesis outside the engagement: "
                    f"{intent.hypothesis_id}"
                )
            for dep_id in intent.depends_on_intent_ids:
                if dep_id not in valid_intents:
                    raise ProtocolError(
                        "reason intent depends on an intent outside the engagement: "
                        f"{dep_id}"
                    )
            for todo_id in intent.depends_on_todo_ids:
                if todo_id not in valid_todos:
                    raise ProtocolError(
                        "reason intent depends on a todo outside the engagement: "
                        f"{todo_id}"
                    )

        created: list[dict[str, Any]] = []
        for intent in decision.intents:
            intent_goal_id = intent.goal_node_id or (
                str(goal["id"]) if goal else None
            )
            payload: dict[str, Any] = {
                "objective": intent.description,
                "from_fact_ids": sorted(intent.from_fact_ids),
                "goal_node_id": intent_goal_id,
                "origin": "reason",
            }
            if intent.expected_yield:
                payload["expected_yield"] = intent.expected_yield
            if intent.rationale:
                payload["rationale"] = intent.rationale
            if intent.hypothesis_id:
                payload["hypothesis_id"] = intent.hypothesis_id
            if intent.target_asset_ids:
                payload["target_asset_ids"] = list(intent.target_asset_ids)
            if intent.depends_on_intent_ids:
                payload["depends_on_intent_ids"] = list(
                    intent.depends_on_intent_ids
                )
            if intent.depends_on_todo_ids:
                payload["depends_on_todo_ids"] = list(intent.depends_on_todo_ids)
            if intent.evidence_refs:
                payload["evidence_refs"] = [dict(ref) for ref in intent.evidence_refs]
            if self._intent_objective_exists(engagement_id, intent.description):
                continue
            node = self._graph.create_node(
                engagement_id,
                "intent",
                payload=payload,
                state="open",
                priority=intent.priority,
                origin="reason",
            )
            for asset_id in intent.target_asset_ids:
                self._graph.attach_anchor(node["id"], asset_id, role="targets")
            for fact_id in intent.from_fact_ids:
                self._graph.attach_edge(
                    engagement_id, fact_id, node["id"], edge_type="derived_from"
                )
            for dep_id in intent.depends_on_intent_ids:
                self._graph.attach_edge(
                    engagement_id, node["id"], dep_id, edge_type="depends_on"
                )
            created.append(node)
        result: dict[str, Any] = {
            "kind": "intents",
            "created": created,
            "truncated": decision.truncated,
        }
        if hypotheses_written is not None:
            result["hypotheses"] = hypotheses_written
        return result

    # ----- explore -----

    def claim_explore(
        self, engagement_id: str, worker_id: str, *, lease_seconds: int = 90
    ) -> dict[str, Any] | None:
        claimed = self._graph.claim_intent_node(
            engagement_id, worker_id, lease_seconds=lease_seconds
        )
        if claimed is None:
            return None
        package = self._graph.worker_intent_package(engagement_id, claimed["id"])
        try:
            # P4: the shared engagement intelligence this specialist starts
            # from. Built by the dispatcher from the canonical stores, bounded
            # and classified; the worker receives data, never authority.
            from feature_flags import is_enabled as _ff_enabled

            if not _ff_enabled("shared_intelligence", default=True):
                raise ScopeViolation(
                    "shared intelligence retrieval is disabled by feature flag"
                )
            packet = SharedIntelligenceReader(engagement_id).packet_for_intent(
                str(claimed["id"])
            )
            intelligence_unavailable = None
        except ScopeViolation as exc:
            # No resolvable engagement authority. Reject the *retrieval* (no
            # unscoped or cross-tenant rows may be served) but keep the task
            # dispatchable, and say so explicitly so an empty packet is never
            # mistaken for "this engagement knows nothing".
            logger.warning(
                "shared intelligence unavailable for %s: %s",
                engagement_id,
                exc,
            )
            packet = None
            intelligence_unavailable = str(exc)
        intent_payload = claimed.get("payload")
        if not isinstance(intent_payload, Mapping):
            intent_payload = {}
        todo_stage = str(intent_payload.get("stage") or "explore")
        todo_phase = intent_payload.get("phase")
        todo_snapshot = self._fetch_explore_todo_snapshot(
            engagement_id, todo_stage, todo_phase
        )
        payload = {
            "intent": {
                "id": str(claimed["id"]),
                "objective": str(intent_payload.get("objective", "")),
            },
            "assets": package.get("assets", []),
            "prerequisite_facts": package.get("prerequisite_facts", []),
            "hints": [
                str((row.get("payload") or {}).get("text", ""))
                for row in self.reason_snapshot(engagement_id)["hints"]
            ],
            "intelligence": packet.as_dict() if packet is not None else {},
            "intelligence_unavailable": intelligence_unavailable,
            "todo_snapshot": todo_snapshot,
        }
        task = self.start_task(
            engagement_id,
            "explore",
            worker_id,
            intent_node_id=str(claimed["id"]),
            lease_token=str(claimed["claim_token"]),
            request=payload,
            timeout_seconds=lease_seconds,
        )
        return {"task": task, "job": self.explore_job(task)}

    def _fetch_explore_todo_snapshot(
        self,
        engagement_id: str,
        stage: str = "explore",
        phase: str | None = None,
    ) -> dict[str, Any]:
        """Build the bounded todo snapshot attached to an explore job.

        The snapshot is fetched before dispatch and stripped of claim/lease
        tokens: the worker receives data only. Missing or failed reads degrade
        to an explicit unavailable snapshot rather than blocking dispatch.
        """
        fallback: dict[str, Any] = {
            "stage": stage,
            "phase": phase,
            "plan": None,
            "items": [],
            "open_todos": [],
            "completed": [],
            "other_open_todos": [],
            "snapshot_digest": None,
        }
        fetcher = getattr(self._graph, "fetch_todo_snapshot", None)
        if not callable(fetcher):
            fallback["unavailable"] = "todo snapshot is unavailable"
            return fallback
        try:
            snapshot = fetcher(engagement_id, stage, phase)
        except Exception as exc:
            logger.warning(
                "todo snapshot unavailable for explore job of %s: %s",
                engagement_id,
                exc,
            )
            fallback["unavailable"] = str(exc)
            return fallback
        if not isinstance(snapshot, Mapping):
            fallback["unavailable"] = "todo snapshot returned no object"
            return fallback
        safe = _worker_safe_value(dict(snapshot))
        safe.setdefault("stage", stage)
        safe.setdefault("phase", phase)
        safe.setdefault("plan", None)
        safe.setdefault("items", [])
        safe.setdefault("open_todos", [])
        safe.setdefault("completed", [])
        safe.setdefault("other_open_todos", [])
        safe.setdefault("snapshot_digest", None)
        return safe

    def explore_job(self, task: dict[str, Any]) -> dict[str, Any]:
        request = dict(task.get("request") or {})
        snapshot = request.get("todo_snapshot")
        if not isinstance(snapshot, Mapping):
            snapshot = {}
        snapshot = _worker_safe_value(dict(snapshot))
        items = snapshot.get("items")
        if not isinstance(items, list):
            items = []
        return {
            "task_id": str(task["id"]),
            "task_type": "explore",
            "engagement_id": str(task["engagement_id"]),
            "intent": request.get("intent"),
            "assets": request.get("assets", []),
            "prerequisite_facts": request.get("prerequisite_facts", []),
            "hints": request.get("hints", []),
            # Immutable, bounded shared intelligence packet (data only).
            "intelligence": request.get("intelligence") or {},
            "intelligence_unavailable": request.get("intelligence_unavailable"),
            # Fetched before dispatch; data only, with no claim/lease secrets.
            "todo_snapshot": snapshot,
            "todo_snapshot_digest": snapshot.get("snapshot_digest"),
            "todo_items": items,
            "expected": "one non-empty fact description",
        }

    def conclude_explore(
        self,
        task_id: str,
        description: str,
        *,
        findings: tuple | list = (),
        anchors: tuple | list = (),
        todos: tuple | list = (),
        observations: tuple | list = (),
    ) -> dict[str, Any]:
        """Write the full explore conclusion lifecycle (plan §6.3 step 6, P4).

        The required conclusion is exactly one Fact linked to the intent; on
        top of it the dispatcher commits the delegation work's products through
        **one** persistence path: the shared-intelligence submitter owns
        findings, observations and attempt records (it deduplicates, refuses
        secret material and can never write a proven status), while anchors and
        planner todos stay in their existing dispatcher-owned writers.

        The method is re-entrant so a crash at any boundary can be recovered:

        * if the fact was already written by a previous attempt, it is reused
          from the intent's ``yields`` edge instead of re-claiming the intent;
        * the submission is keyed by ``<task id>:<intent node id>``, so a retry
          with the same payload replays the original receipt;
        * the task is only marked succeeded after the receipt is committed. A
          submission still owned by another live worker raises
          :class:`ConclusionDeferred` and leaves the task running.
        """
        task = self.get_task(task_id)
        if task is None:
            raise ProtocolError(f"task {task_id} does not exist")
        if task["status"] == "succeeded":
            return task
        if task["status"] != "running":
            raise LateResult(f"task {task_id} is {task['status']}; result rejected")
        if not self.engagement_active(task["engagement_id"]):
            self.cancel_task(task_id, "engagement is no longer active")
            raise LateResult("engagement stopped; result rejected")
        engagement_id = str(task["engagement_id"])
        intent_node_id = str(task.get("intent_node_id") or "")
        if not intent_node_id:
            raise ProtocolError(
                f"task {task_id} has no intent node; there is no conclusion to write"
            )

        fact, intent = self._resolve_conclusion_fact(task, description)
        warnings: list[str] = []
        receipt = self._submit_conclusion(
            task,
            task_id=task_id,
            engagement_id=engagement_id,
            intent_node_id=intent_node_id,
            findings=list(findings or []),
            observations=list(observations or []),
            warnings=warnings,
        )
        anchor_ids = self._persist_conclusion_anchors(
            engagement_id, str(fact["id"]), list(anchors or []), warnings
        )
        todo_updates = self._persist_conclusion_todos(
            engagement_id, list(todos or []), warnings, task_id=task_id
        )
        edge_count = self._link_prerequisite_facts(
            engagement_id, task, str(fact["id"]), warnings
        )
        return self.finish_task(
            task_id,
            "succeeded",
            result={
                "fact": fact,
                "intent": intent,
                "finding_ids": list(receipt.finding_ids),
                "anchor_ids": anchor_ids,
                "todo_updates": todo_updates,
                "derived_from_edges": edge_count,
                "submission": receipt.as_dict(),
                "write_warnings": warnings,
            },
            conclusion_written=True,
        )

    def _resolve_conclusion_fact(
        self, task: dict[str, Any], description: str
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """Complete the intent, or recover the fact a crashed attempt wrote."""
        engagement_id = str(task["engagement_id"])
        intent_node_id = str(task["intent_node_id"])
        try:
            completed = self._graph.complete_intent_node(
                engagement_id,
                intent_node_id,
                claim_token=str(task["lease_token"]),
                fact_description=description,
            )
            return completed["fact"], completed["intent"]
        except GraphClaimLostError as exc:
            existing = self._graph.find_fact_for_intent(
                engagement_id, intent_node_id
            )
            if existing is None:
                self.finish_task(task["id"], "failed", error=str(exc))
                raise LateResult(f"claim is no longer live: {exc}") from exc
            logger.warning(
                "recovered conclusion fact %s for task %s after a lost claim",
                existing["id"],
                task["id"],
            )
            return existing, self._graph.find_node_by_id(intent_node_id)

    def _submit_conclusion(
        self,
        task: dict[str, Any],
        *,
        task_id: str,
        engagement_id: str,
        intent_node_id: str,
        findings: list,
        observations: list,
        warnings: list[str],
    ) -> Any:
        """Submit this conclusion once, idempotently, through the dispatcher.

        The submission key is stable for the logical conclusion, so a retry after
        a crash at any boundary replays the committed receipt instead of writing
        a second copy.
        """
        submitter = SharedIntelligenceSubmitter(self._graph)
        payload = {
            "findings": [_finding_payload(item) for item in findings],
            "observations": [_observation_payload(item) for item in observations],
            # Attempted directions come from persisted execution state, never
            # from the agent's own claim about what it tried.
            "directions": directions_from_subtasks(engagement_id, intent_node_id),
        }
        try:
            receipt = submitter.submit(
                engagement_id=engagement_id,
                submission_key=f"{task_id}:{intent_node_id}",
                specialist="delegation",
                action_id=task_id,
                payload=payload,
                evidence_defaults={
                    "provenance": "delegation",
                    "delegation_task_id": task_id,
                    "intent_node_id": intent_node_id,
                },
            )
            return receipt
        except SubmissionInProgress as exc:
            warnings.append(str(exc))
            logger.info(
                "conclusion for task %s deferred: intelligence submission is "
                "still leased",
                task_id,
            )
            raise ConclusionDeferred(str(exc)) from exc
        except SubmissionConflict as exc:
            # The same logical conclusion arrived with a different payload. That
            # is an integrity fault, not a replay: fail loudly and keep the fact.
            warnings.append(str(exc))
            raise ProtocolError(str(exc)) from exc

    def _persist_conclusion_anchors(
        self,
        engagement_id: str,
        fact_id: str,
        anchors: list,
        warnings: list[str],
    ) -> list[str]:
        """Anchor the conclusion fact to the assets the work covered."""
        if not anchors:
            return []
        anchored: list[str] = []
        for index, anchor in enumerate(anchors):
            try:
                asset_name = str(getattr(anchor, "asset", "") or "").strip()
                asset_type = str(getattr(anchor, "asset_type", "") or "").strip()
                if not asset_name or not asset_type:
                    raise GraphMutationError("anchor needs an asset and asset_type")
                asset = self._graph.ensure_asset(
                    asset_name,
                    asset_type,
                    display_value=asset_name,
                    scope_id=engagement_id,
                )
                row = self._graph.attach_anchor(
                    fact_id,
                    str(asset["id"]),
                    role=str(getattr(anchor, "role", "related") or "related"),
                )
                self._graph.attach_anchor_scope(
                    str(row["id"]),
                    engagement_id,
                    coverage_state=str(
                        getattr(anchor, "coverage_state", "covered") or "covered"
                    ),
                )
                anchored.append(str(row["id"]))
            except Exception as exc:
                warnings.append(f"anchor[{index}] not attached: {exc}")
                logger.warning("conclusion anchor %d not attached: %s", index, exc)
        return anchored

    def _engagement_todo_scope(self, engagement_id: str) -> dict[str, Any]:
        """Read scope authority plus in-scope graph target aliases."""
        with _cursor(False) as cur:
            cur.execute(
                "SELECT target_url, authorized_scope FROM engagements WHERE id = %s",
                (engagement_id,),
            )
            row = cur.fetchone() or {}
        authorized_scope = row.get("authorized_scope") if row else None
        allowed: set[str] = set()
        if authorized_scope is not None:
            from database.graph_identity import asset_in_scope

            target_url = str(row.get("target_url") or "").strip()
            if target_url and asset_in_scope("endpoint", target_url, authorized_scope):
                allowed.update(_target_aliases(target_url))
            repository = getattr(self._graph, "repository", None)
            if repository is not None:
                try:
                    assets = repository.find_assets_for_scope(engagement_id, limit=1000)
                except Exception as exc:
                    logger.warning("could not list assets for todo scope: %s", exc)
                    assets = []
                for asset in assets:
                    asset_type = str(asset.get("asset_type") or "")
                    canonical_key = str(asset.get("canonical_key") or "")
                    if not canonical_key or not asset_in_scope(
                        asset_type, canonical_key, authorized_scope
                    ):
                        continue
                    asset_id = str(asset.get("id") or "").strip()
                    if asset_id:
                        allowed.add(asset_id)
                    allowed.update(_target_aliases(canonical_key))
        return {
            "authorized_scope": authorized_scope,
            "allowed_targets": tuple(sorted(allowed)),
        }

    def record_todo_contract_rejection(
        self,
        engagement_id: str,
        *,
        task_id: str,
        reason: str,
        errors: list[dict[str, Any]] | tuple[dict[str, Any], ...],
        todo_index: int | None = None,
        operation: str = "create_todo",
    ) -> None:
        """Write one rejected todo delta to the audit table."""
        detail: dict[str, Any] = {
            "source": "explore_conclusion",
            "task_id": task_id,
            "errors": list(errors),
        }
        if todo_index is not None:
            detail["todo_index"] = todo_index
        try:
            self._graph.record_write_rejection(
                engagement_id, operation, reason, detail=detail
            )
        except Exception as audit_exc:
            logger.warning(
                "could not record conclusion todo rejection for audit: %s",
                audit_exc,
            )

    def _persist_conclusion_todos(
        self,
        engagement_id: str,
        todos: list,
        warnings: list[str],
        *,
        task_id: str,
    ) -> list[dict[str, Any]]:
        """Apply the conclusion's planner-todo state changes, idempotently.

        A created todo carries a stable identity derived from the control-plane
        task and the todo's position in the conclusion, so a retry after a crash
        between the todo insert and ``finish_task`` resolves to the same logical
        todo instead of inserting a second one. A replay whose content disagrees
        with the stored row is refused (``GraphTodoConflict``) rather than
        silently overwriting it.

        With ``ARGUS_TODO_ORCHESTRATION=on``, every ``create`` delta is validated
        as one batch by the M1 todo contract before ``create_todo``; an invalid
        delta is rejected with an audit row and a warning, never persisted as a
        generic todo.
        """
        if not todos:
            return []
        from database.graph_errors import GraphTodoConflict
        from database.graph_repository import TodoStatus
        from orchestrator_pkg.planning.flags import todo_orchestration_enabled
        from orchestrator_pkg.todo_orchestration.contracts import (
            StagePlanValidationError,
            StagePlanValidator,
        )

        enforced = todo_orchestration_enabled()
        records: list[dict[str, Any]] = []
        for index, todo in enumerate(todos):
            action = str(getattr(todo, "action", "") or "").lower()
            todo_type = str(getattr(todo, "todo_type", "plan") or "plan")
            payload = getattr(todo, "payload", None) or {}
            payload_dict = dict(payload) if payload else {}
            if action == "create" and enforced and "todo_type" not in payload_dict:
                payload_dict["todo_type"] = todo_type
            raw_refs = getattr(todo, "evidence_refs", ()) or ()
            if not raw_refs:
                raw_refs = payload_dict.get("evidence_refs") or ()
            if isinstance(raw_refs, (list, tuple)):
                evidence_refs = tuple(raw_refs)
            else:
                evidence_refs = (raw_refs,) if raw_refs else ()
            reason = getattr(todo, "reason", None) or payload_dict.get("reason")
            claim_token = getattr(todo, "claim_token", None) or payload_dict.get(
                "claim_token"
            )
            records.append(
                {
                    "index": index,
                    "todo": todo,
                    "action": action,
                    "todo_type": todo_type,
                    "payload": payload_dict,
                    "validated": None,
                    "rejected": False,
                    "evidence_refs": evidence_refs,
                    "reason": reason,
                    "claim_token": claim_token,
                    "todo_record": None,
                }
            )

        if enforced:
            validator = StagePlanValidator()
            scope_snapshot: dict[str, Any] | None = None
            for record in records:
                if record["action"] == "complete":
                    todo_id = str(
                        getattr(record["todo"], "todo_id", "") or ""
                    )
                    target = self._get_todo_for_completion(engagement_id, todo_id)
                    record["todo_record"] = target
                    if target is None:
                        gaps = (
                            []
                            if record["evidence_refs"]
                            else ["evidence_refs must contain at least one ref"]
                        )
                    else:
                        gaps = _todo_evidence_gaps(
                            _acceptance_list(target), record["evidence_refs"]
                        )
                    if gaps:
                        message = "; ".join(gaps)
                        errors = [
                            {
                                "field": (
                                    f"todos[{record['index']}].payload.evidence_refs"
                                ),
                                "code": "evidence_required",
                                "message": gap,
                            }
                            for gap in gaps
                        ]
                        reason = (
                            f"conclusion todo[{record['index']}] completion refused: "
                            f"evidence does not cover acceptance criteria: {message}"
                        )
                        self.record_todo_contract_rejection(
                            engagement_id,
                            task_id=task_id,
                            reason=reason,
                            errors=errors,
                            todo_index=record["index"],
                            operation="complete_todo",
                        )
                        warnings.append(
                            f"todo[{record['index']}] completion refused: {message}"
                        )
                        logger.warning(
                            "conclusion todo %d completion refused: %s",
                            record["index"],
                            message,
                        )
                        record["rejected"] = True
                    continue
                if record["action"] != "create":
                    continue
                if scope_snapshot is None:
                    scope_snapshot = self._engagement_todo_scope(engagement_id)
                try:
                    record["validated"] = validator.validate_item(
                        record["payload"], snapshot=scope_snapshot
                    )
                except StagePlanValidationError as exc:
                    reason = (
                        f"conclusion todo[{record['index']}] rejected by the todo "
                        f"contract: {exc}"
                    )
                    self.record_todo_contract_rejection(
                        engagement_id,
                        task_id=task_id,
                        reason=reason,
                        errors=exc.as_dicts(),
                        todo_index=record["index"],
                    )
                    warnings.append(f"todo[{record['index']}] rejected: {exc}")
                    logger.warning(
                        "conclusion todo %d rejected: %s", record["index"], exc
                    )
                    record["rejected"] = True

            valid_records = [
                record
                for record in records
                if record["action"] == "create"
                and record["validated"] is not None
                and not record["rejected"]
            ]
            if valid_records:
                try:
                    validator.validate_items(
                        [record["validated"] for record in valid_records],
                        check_scope=False,
                        check_duplicates=False,
                    )
                except StagePlanValidationError as exc:
                    implicated = _implicated_item_indices(
                        exc.errors,
                        [record["validated"] for record in valid_records],
                    )
                    if not implicated:
                        implicated = set(range(len(valid_records)))
                    for position in sorted(implicated):
                        record = valid_records[position]
                        reason = (
                            f"conclusion todo[{record['index']}] rejected by the todo "
                            f"contract: {exc}"
                        )
                        self.record_todo_contract_rejection(
                            engagement_id,
                            task_id=task_id,
                            reason=reason,
                            errors=exc.as_dicts(),
                            todo_index=record["index"],
                        )
                        warnings.append(f"todo[{record['index']}] rejected: {exc}")
                        logger.warning(
                            "conclusion todo %d rejected: %s",
                            record["index"],
                            exc,
                        )
                        record["rejected"] = True
                        record["validated"] = None

        applied: list[dict[str, Any]] = []
        pending_dependencies: list[tuple[dict[str, Any], list[str]]] = []
        created_by_item_key: dict[str, str] = {}
        for record in records:
            index = record["index"]
            action = record["action"]
            if action == "create" and enforced:
                if record["rejected"] or record["validated"] is None:
                    continue
                validated_item = record["validated"]
                todo_type = validated_item.todo_type
                payload_dict = validated_item.to_dict()
            else:
                todo_type = record["todo_type"]
                payload_dict = record["payload"]
            try:
                if action == "complete":
                    todo_id = str(getattr(record["todo"], "todo_id", "") or "")
                    if not todo_id:
                        raise GraphMutationError("todo complete needs a todo_id")
                    if enforced:
                        if record["rejected"]:
                            continue
                        evidence_refs = list(record["evidence_refs"])
                        if not evidence_refs:
                            raise GraphMutationError(
                                "complete delta requires evidence_refs"
                            )
                        target = record.get("todo_record")
                        if target is None:
                            target = self._get_todo_for_completion(
                                engagement_id, todo_id
                            )
                        claim_token = record.get("claim_token") or (
                            target.get("claim_token")
                            if isinstance(target, Mapping)
                            else None
                        )
                        completer = getattr(self._graph, "complete_todo", None)
                        if callable(completer):
                            updated = completer(
                                engagement_id,
                                todo_id,
                                claim_token=claim_token,
                                outcome="done",
                                evidence_refs=evidence_refs,
                                reason=record.get("reason"),
                            )
                        else:
                            updater = getattr(
                                self._graph, "update_todo_status", None
                            )
                            if not callable(updater):
                                raise GraphMutationError(
                                    "graph surface cannot complete todos"
                                )
                            updated = updater(todo_id, TodoStatus.DONE)
                    else:
                        updated = self._graph.update_todo_status(
                            todo_id, TodoStatus.DONE
                        )
                    applied.append({"action": "complete", "todo": updated})
                elif action == "create":
                    create_kwargs: dict[str, Any] = {}
                    if enforced:
                        validated_item = record["validated"]
                        create_kwargs = {
                            "item_key": validated_item.item_key,
                            "stage": validated_item.stage,
                            "phase": validated_item.phase,
                            "intent": validated_item.intent,
                            "acceptance": list(validated_item.acceptance),
                            "targets": list(validated_item.targets),
                            "priority": validated_item.priority,
                        }
                    created = self._graph.create_todo(
                        engagement_id,
                        todo_type=todo_type,
                        payload=payload_dict,
                        dedupe_key=f"conclusion:{task_id}:{index}",
                        **create_kwargs,
                    )
                    applied.append({"action": "create", "todo": created})
                    if enforced and isinstance(created, Mapping):
                        created_id = str(created.get("id") or "")
                        item_key = (
                            payload_dict.get("item_key")
                            if isinstance(payload_dict, Mapping)
                            else None
                        )
                        if item_key and created_id:
                            created_by_item_key[str(item_key)] = created_id
                        deps = (
                            payload_dict.get("depends_on")
                            if isinstance(payload_dict, Mapping)
                            else None
                        )
                        if (
                            isinstance(deps, (list, tuple))
                            and deps
                            and created_id
                        ):
                            pending_dependencies.append(
                                (created, [str(dep) for dep in deps])
                            )
                else:
                    raise GraphMutationError(f"unknown todo action {action!r}")
            except GraphTodoConflict:
                # A retry that disagrees with the stored todo is an integrity
                # fault: surface it instead of hiding it in the warnings.
                raise
            except Exception as exc:
                warnings.append(f"todo[{index}] not applied: {exc}")
                logger.warning("conclusion todo %d not applied: %s", index, exc)
        if enforced and pending_dependencies:
            adder = getattr(self._graph, "add_todo_dependency", None)
            if callable(adder):
                for created, dep_keys in pending_dependencies:
                    created_id = str(created.get("id") or "")
                    if not created_id:
                        continue
                    for dep_key in dep_keys:
                        dep_id = created_by_item_key.get(dep_key)
                        if not dep_id or dep_id == created_id:
                            continue
                        try:
                            adder(engagement_id, created_id, dep_id)
                        except Exception as exc:
                            warnings.append(
                                f"todo dependency {dep_key} not applied: {exc}"
                            )
                            logger.warning(
                                "conclusion todo dependency %s not applied: %s",
                                dep_key,
                                exc,
                            )
        return applied

    def _get_todo_for_completion(
        self, engagement_id: str, todo_id: str
    ) -> dict[str, Any] | None:
        """Load one todo row so completion can verify acceptance coverage."""
        if not todo_id:
            return None
        try:
            getter = getattr(self._graph, "get_todo", None)
            if callable(getter):
                row = getter(engagement_id, todo_id)
                if isinstance(row, Mapping):
                    return dict(row)
            finder = getattr(self._graph, "find_todos_for_engagement", None)
            if callable(finder):
                for row in finder(engagement_id) or []:
                    if isinstance(row, Mapping) and str(row.get("id") or "") == str(
                        todo_id
                    ):
                        return dict(row)
        except Exception as exc:
            logger.debug(
                "could not load todo %s for completion check: %s", todo_id, exc
            )
        return None

    def _link_prerequisite_facts(
        self,
        engagement_id: str,
        task: dict[str, Any],
        fact_id: str,
        warnings: list[str],
    ) -> int:
        """Link prerequisite facts to the conclusion (derived_from)."""
        request = task.get("request") or {}
        prereqs = request.get("prerequisite_facts") or []
        linked = 0
        for entry in prereqs:
            prereq_id = str((entry or {}).get("id") or "") if isinstance(
                entry, dict
            ) else str(entry or "")
            if not prereq_id:
                continue
            try:
                self._graph.attach_edge(
                    engagement_id, prereq_id, fact_id, edge_type="derived_from"
                )
                linked += 1
            except Exception as exc:
                warnings.append(
                    f"derived_from edge from {prereq_id} not attached: {exc}"
                )
        return linked

    def fail_explore(self, task_id: str, error: str) -> dict[str, Any]:
        task = self.get_task(task_id)
        if task is None:
            raise ProtocolError(f"task {task_id} does not exist")
        finished = self.finish_task(task_id, "failed", error=error)
        if task.get("intent_node_id") and not finished.get("_already_terminal"):
            self._graph.release_intent_node(
                task["engagement_id"],
                task["intent_node_id"],
                claim_token=(
                    str(task["lease_token"]) if task.get("lease_token") else None
                ),
            )
        return finished

def _finding_payload(finding: Any) -> dict[str, Any]:
    """Normalise an ``ExploreFinding`` (or mapping) for the submitter."""
    if isinstance(finding, dict):
        return dict(finding)
    return {
        "title": getattr(finding, "title", "") or "",
        "severity": getattr(finding, "severity", "INFO") or "INFO",
        "endpoint": getattr(finding, "endpoint", "") or "",
        "confidence": getattr(finding, "confidence", 0.0) or 0.0,
        "source_tool": getattr(finding, "source_tool", "") or "",
        "source_agent": getattr(finding, "source_agent", "") or "",
        "evidence": dict(getattr(finding, "evidence", {}) or {}),
    }


def _observation_payload(observation: Any) -> dict[str, Any]:
    """Normalise an ``ExploreObservation`` (or mapping) for the submitter."""
    if isinstance(observation, dict):
        return dict(observation)
    return {
        "asset_type": getattr(observation, "asset_type", "") or "",
        "value": getattr(observation, "value", "") or "",
        "source": getattr(observation, "source", "") or "",
        "confidence": getattr(observation, "confidence", None),
        "parser_version": getattr(observation, "parser_version", None),
        "auth": dict(getattr(observation, "auth", {}) or {}),
        "tech": dict(getattr(observation, "tech", {}) or {}),
        "identities": [
            dict(identity)
            for identity in (getattr(observation, "identities", ()) or ())
        ],
    }
