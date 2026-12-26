"""Central delegation authority.

Every delegation request — from Blitz specialists, free-conversation agents or
tests — passes through :meth:`DelegationAuthority.delegate`.  Depth, direct
child count, duplicate objective and resource budget checks are computed from
persisted rows inside a single write transaction.  A caller-supplied ``depth``
or ``direct_children`` value is ignored, never trusted.
"""

from __future__ import annotations

import fnmatch
import json
import logging
from datetime import UTC, datetime
from typing import Any

from .config import DelegationConfigError, get_delegation_config
from .models import (
    ACTIVE_AGENT_STATUSES,
    DISCOVERY_STATUSES,
    MESSAGE_TYPES,
    TERMINAL_AGENT_STATUSES,
)
from .store import CollaborationStore, new_id, now_iso

_MAX_RESULT_JSON = 65536

logger = logging.getLogger(__name__)

_UNSET = object()


def open_collaboration_journal() -> Any:
    """Return the shared continuity journal, or None when unavailable.

    Collaboration events are additive: the durable collaboration store is the
    source of truth, and a missing continuity table must not break delegation.
    """
    try:
        from agent.continuity_repository import get_continuity_journal

        return get_continuity_journal()
    except Exception as exc:  # noqa: BLE001 - journal is an additive integration
        logger.debug("collaboration continuity journal unavailable: %s", exc)
        return None


def _tool_allowed(tool: str, tools: list[str]) -> bool:
    """Whether a tool is inside an explicit authorization grant.

    ``["*"]`` means unrestricted; an empty grant means no tools are
    authorized (fail closed)."""
    if not tools:
        return False
    allowed = {str(item).lower() for item in tools if str(item).strip()}
    if "*" in allowed:
        return True
    lowered = str(tool or "").lower()
    if not lowered:
        return False
    if lowered in allowed:
        return True
    return any(
        fnmatch.fnmatch(lowered, pattern)
        for pattern in allowed
        if "*" in pattern or "?" in pattern
    )


class CollaborationError(RuntimeError):
    """Base error for collaboration runtime failures."""


class DelegationDenied(CollaborationError):
    """The authority refused a delegation request."""

    def __init__(self, message: str, *, reason: str = "denied") -> None:
        super().__init__(message)
        self.reason = reason


class DuplicateObjectiveError(DelegationDenied):
    """An active agent already investigates the same objective."""

    def __init__(self, existing_agent_id: str, message: str) -> None:
        super().__init__(message, reason="duplicate_objective")
        self.existing_agent_id = existing_agent_id


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        text = value.strip()
        return [text] if text else []
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    return [str(value)]


def _normalize_objective(objective: str) -> str:
    return " ".join(str(objective or "").lower().split())


def _scope_covered(child_scope: list[str], parent_scope: list[str]) -> bool:
    """A child may only narrow its parent scope, never widen it."""
    if not child_scope:
        return True
    if not parent_scope:
        # An empty parent scope means the engagement's own scope authority is
        # the boundary; a child may still declare a narrower explicit target.
        return True
    for target in child_scope:
        lowered = target.lower()
        if not any(
            fnmatch.fnmatch(lowered, str(allowed).lower())
            or lowered == str(allowed).lower()
            for allowed in parent_scope
        ):
            return False
    return True


def _tools_covered(child_tools: list[str], parent_tools: list[str]) -> bool:
    """A child may only narrow its parent's tool grant, never widen it.

    An empty child request means "inherit the parent's grant", not "allow
    everything". An empty parent grant authorizes no tools, so any non-empty
    child request fails closed."""
    if not child_tools:
        return True
    if not parent_tools:
        return False
    allowed = {tool.lower() for tool in parent_tools}
    if "*" in allowed:
        return True
    for tool in child_tools:
        lowered = tool.lower()
        if lowered in allowed:
            continue
        if any(
            fnmatch.fnmatch(lowered, pattern)
            for pattern in allowed
            if "*" in pattern or "?" in pattern
        ):
            continue
        return False
    return True


def _json_size(value: Any) -> int:
    try:
        return len(json.dumps(value, default=str))
    except (TypeError, ValueError):
        return _MAX_RESULT_JSON + 1


def _lease_is_live(lease: dict[str, Any] | None, now: datetime) -> bool:
    """Whether a persisted worker lease has not expired yet."""
    if not lease:
        return False
    raw = str(lease.get("expires_at") or "").strip()
    if not raw:
        return False
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return False
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed > now


class DelegationAuthority:
    """Single authoritative validator and persistence owner for delegation."""

    def __init__(
        self,
        store: CollaborationStore | None = None,
        *,
        config_loader=get_delegation_config,
        journal: Any = _UNSET,
    ) -> None:
        if store is None:
            from .store import create_collaboration_store

            store = create_collaboration_store()
        self.store = store
        self._config_loader = config_loader or get_delegation_config
        # Production callers get the continuity journal by default; tests and
        # embedders can pass an explicit journal (or None to disable it).
        self.journal = open_collaboration_journal() if journal is _UNSET else journal

    # ── config ───────────────────────────────────────────────────────────
    def limits(self):
        try:
            return self._config_loader()
        except DelegationConfigError:
            raise
        except Exception as exc:  # noqa: BLE001 - fail closed on invalid config
            raise DelegationDenied(
                f"delegation configuration could not be evaluated: {exc}",
                reason="invalid_config",
            ) from exc

    def _record_event(
        self, agent_id: str, engagement_id: str, event_type: str, payload: dict
    ) -> None:
        self.store.append_event(engagement_id, agent_id, event_type, payload)
        if self.journal is None:
            return
        try:
            from agent.continuity_repository import OBSERVATION_RECORDED

            self.journal.append(
                engagement_id,
                OBSERVATION_RECORDED,
                session_id=agent_id,
                action_id=f"collaboration:{agent_id}:{event_type}",
                payload={
                    "kind": f"collaboration.{event_type}",
                    "value": json.dumps(payload, default=str)[:4000],
                },
            )
        except Exception as exc:  # noqa: BLE001 - journal is additive, store is durable
            logger.debug("collaboration journal append failed: %s", exc)

    def _policy_decision(
        self, engagement_id: str, tool: str, scope: str
    ) -> None:
        try:
            from runtime.engagement_policy import evaluate_execution_gate

            _, decision = evaluate_execution_gate(
                engagement_id, tool=tool, scope=scope
            )
        except Exception as exc:  # noqa: BLE001 - fail closed on evaluator error
            raise DelegationDenied(
                f"engagement policy could not be evaluated: {exc}",
                reason="policy_unavailable",
            ) from exc
        if not getattr(decision, "allowed", False):
            raise DelegationDenied(
                f"engagement policy refused delegation: "
                f"{getattr(decision, 'reason', 'denied')}",
                reason="policy_denied",
            )

    # ── creation ─────────────────────────────────────────────────────────
    def create_root(
        self,
        engagement_id: str,
        *,
        role: str,
        objective: str,
        session_id: str = "",
        execution_mode: str = "conversation",
        scope: Any = None,
        tool_authorization: Any = None,
        resource_budget: dict[str, Any] | None = None,
        target: str = "",
        metadata: dict[str, Any] | None = None,
        agent_id: str | None = None,
        root_id: str | None = None,
    ) -> dict[str, Any]:
        if not str(engagement_id or "").strip():
            raise DelegationDenied(
                "an engagement_id is required to create an agent",
                reason="missing_engagement",
            )
        if not str(objective or "").strip():
            raise DelegationDenied(
                "an agent objective is required", reason="missing_objective"
            )
        self._policy_decision(engagement_id, "delegate", "collaboration.create_root")
        aid = agent_id or new_id("agent")
        stamp = now_iso()
        budget = dict(resource_budget or {})
        row = {
            "id": aid,
            "engagement_id": str(engagement_id),
            "parent_agent_id": None,
            "root_agent_id": root_id or aid,
            "depth": 0,
            "session_id": session_id or "",
            "role": role or "Agent",
            "objective": str(objective).strip(),
            "task_type": "root",
            "reason": "",
            "deliverables": [],
            "completion_conditions": [],
            "scope": _as_list(scope),
            "tool_authorization": _as_list(tool_authorization),
            "execution_mode": execution_mode or "conversation",
            "target": target or "",
            "status": "running",
            "progress": "",
            "resource_budget": budget,
            "budget_remaining": dict(budget),
            "result": {},
            "error": "",
            "dedupe_key": "",
            "metadata": dict(metadata or {}),
            "created_at": stamp,
            "updated_at": stamp,
            "started_at": stamp,
            "completed_at": "",
        }
        with self.store.transaction() as conn:
            self.store.lock_engagement(conn, str(engagement_id))
            if agent_id:
                existing = self.store.get_agent(aid, conn)
                if existing is not None:
                    same_root = (
                        str(existing.get("engagement_id") or "")
                        == str(engagement_id)
                        and existing.get("parent_agent_id") is None
                        and str(existing.get("session_id") or "")
                        == str(session_id or "")
                    )
                    if same_root:
                        return existing
                    raise DelegationDenied(
                        f"agent id {aid!r} is already used by another agent",
                        reason="agent_conflict",
                    )
            self.store.insert_agent(conn, row)
        self._record_event(aid, row["engagement_id"], "agent_created", {"depth": 0, "role": row["role"]})
        return self.store.get_agent(aid) or row

    def delegate(
        self,
        parent_agent_id: str,
        *,
        objective: str,
        role: str = "Specialist",
        task_type: str = "specialist",
        reason: str = "",
        scope: Any = None,
        deliverables: Any = None,
        completion_conditions: Any = None,
        resource_budget: dict[str, Any] | None = None,
        tool_authorization: Any = None,
        session_id: str | None = None,
        engagement_id: str | None = None,
        execution_mode: str | None = None,
        target: str = "",
        dedupe_key: str = "",
        metadata: dict[str, Any] | None = None,
        agent_id: str | None = None,
        reuse_dedupe: bool = False,
        replace_agent_id: str = "",
        # Caller-supplied limits are accepted only so they can be ignored.
        depth: Any = None,
        direct_children: Any = None,
    ) -> dict[str, Any]:
        del depth, direct_children  # never trusted; calculated from persisted rows
        if not str(objective or "").strip():
            raise DelegationDenied(
                "a child objective is required", reason="missing_objective"
            )
        if not str(reason or "").strip():
            raise DelegationDenied(
                "a reason for delegation is required", reason="missing_reason"
            )
        config = self.limits()

        with self.store.transaction() as conn:
            parent = self.store.get_agent(parent_agent_id, conn)
            if parent is None:
                raise DelegationDenied(
                    f"parent agent {parent_agent_id!r} does not exist",
                    reason="unknown_parent",
                )
            if engagement_id and str(engagement_id) != str(parent["engagement_id"]):
                raise DelegationDenied(
                    "child engagement does not match the parent's engagement",
                    reason="engagement_mismatch",
                )
            # Serialize concurrent delegation decisions for this engagement so
            # two requests cannot both pass the depth/child/duplicate checks.
            self.store.lock_engagement(conn, parent["engagement_id"])
            if parent["status"] not in ACTIVE_AGENT_STATUSES:
                raise DelegationDenied(
                    f"parent agent {parent_agent_id!r} is {parent['status']} and "
                    "cannot delegate",
                    reason="parent_inactive",
                )
            effective_session = (
                session_id if session_id is not None else parent.get("session_id", "")
            )
            if (
                session_id is not None
                and parent.get("session_id")
                and str(session_id) != str(parent.get("session_id"))
            ):
                raise DelegationDenied(
                    "child session does not match the parent session",
                    reason="session_mismatch",
                )

            child_depth = int(parent.get("depth") or 0) + 1
            if child_depth > config.max_depth:
                raise DelegationDenied(
                    f"delegation depth {child_depth} exceeds configured "
                    f"maximum depth {config.max_depth}",
                    reason="max_depth",
                )
            existing_children = self.store.count_children(conn, parent_agent_id)
            if existing_children >= config.max_direct_children:
                raise DelegationDenied(
                    f"parent {parent_agent_id!r} already has "
                    f"{existing_children} direct children; configured maximum is "
                    f"{config.max_direct_children}",
                    reason="max_children",
                )

            if dedupe_key:
                existing = self.store.find_child_by_dedupe(
                    conn, parent_agent_id, dedupe_key
                )
                if existing is not None:
                    if reuse_dedupe:
                        return existing
                    raise DuplicateObjectiveError(
                        existing["id"],
                        f"a child already exists for dedupe key {dedupe_key!r}",
                    )

            # A replacement may reuse the objective of the child it replaces,
            # but only when that child belongs to the same parent in the same
            # engagement. All other duplicate-objective checks still apply.
            replacement_id = str(replace_agent_id or "").strip()
            if replacement_id:
                replaced = self.store.get_agent(replacement_id, conn)
                if replaced is not None:
                    if (
                        str(replaced.get("parent_agent_id") or "")
                        != str(parent_agent_id)
                        or str(replaced.get("engagement_id") or "")
                        != str(parent["engagement_id"])
                    ):
                        raise DelegationDenied(
                            f"agent {replacement_id!r} cannot be replaced by "
                            f"{parent_agent_id!r}",
                            reason="invalid_replacement",
                        )
                else:
                    replacement_id = ""

            normalized = _normalize_objective(objective)
            duplicate = self.store.find_active_by_objective(
                conn,
                parent["engagement_id"],
                normalized,
                exclude_agent_id=parent_agent_id,
                exclude_agent_ids={replacement_id} if replacement_id else None,
            )
            if duplicate is not None:
                raise DuplicateObjectiveError(
                    duplicate["id"],
                    f"an active agent {duplicate['id']!r} already investigates "
                    f"objective {objective!r} in this engagement",
                )

            child_scope = _as_list(scope)
            parent_scope = _as_list(parent.get("scope"))
            if not _scope_covered(child_scope, parent_scope):
                raise DelegationDenied(
                    "child scope is not a subset of the parent's authorized scope",
                    reason="scope_escape",
                )
            effective_scope = child_scope or parent_scope

            requested_tools = _as_list(tool_authorization)
            parent_tools = _as_list(parent.get("tool_authorization"))
            if tool_authorization is not None and not requested_tools:
                # An explicit empty grant authorizes no tools. It is distinct
                # from omitting `tool_authorization` (None), which inherits the
                # parent's grant. Without this, a child whose effective
                # permissions deny every tool would silently inherit the
                # parent's wider grant.
                effective_tools: list[str] = []
            else:
                if not _tools_covered(requested_tools, parent_tools):
                    raise DelegationDenied(
                        "child requested tools outside the parent's authorization",
                        reason="tool_escape",
                    )
                effective_tools = requested_tools or parent_tools

            parent_remaining = dict(parent.get("budget_remaining") or {})
            requested_budget = dict(resource_budget or {})
            if parent_remaining and requested_budget:
                for key, value in requested_budget.items():
                    if key not in parent_remaining:
                        continue
                    try:
                        requested_val = float(value)
                        remaining_val = float(parent_remaining[key])
                    except (TypeError, ValueError):
                        raise DelegationDenied(
                            f"resource budget {key} must be numeric",
                            reason="invalid_budget",
                        ) from None
                    if requested_val < 0:
                        raise DelegationDenied(
                            f"resource budget {key} cannot be negative",
                            reason="invalid_budget",
                        )
                    if requested_val > remaining_val:
                        raise DelegationDenied(
                            f"requested {key}={requested_val} exceeds parent's "
                            f"remaining budget {remaining_val}",
                            reason="budget_exhausted",
                        )
                # Reserve the child's request from the parent atomically.
                next_remaining = dict(parent_remaining)
                for key, value in requested_budget.items():
                    if key in next_remaining:
                        try:
                            next_remaining[key] = float(next_remaining[key]) - float(value)
                        except (TypeError, ValueError):
                            continue
                self.store.update_agent(
                    conn,
                    parent_agent_id,
                    budget_remaining=next_remaining,
                    updated_at=now_iso(),
                )

            self._policy_decision(
                parent["engagement_id"], "delegate", "collaboration.delegate"
            )

            aid = agent_id or new_id("agent")
            stamp = now_iso()
            row = {
                "id": aid,
                "engagement_id": parent["engagement_id"],
                "parent_agent_id": parent_agent_id,
                "root_agent_id": parent.get("root_agent_id") or parent_agent_id,
                "depth": child_depth,
                "session_id": effective_session or "",
                "role": role or "Specialist",
                "objective": str(objective).strip(),
                "task_type": task_type or "specialist",
                "reason": str(reason).strip(),
                "deliverables": _as_list(deliverables),
                "completion_conditions": _as_list(completion_conditions),
                "scope": effective_scope,
                "tool_authorization": effective_tools,
                "execution_mode": execution_mode
                or parent.get("execution_mode")
                or "conversation",
                "target": target or parent.get("target", ""),
                "status": "created",
                "progress": "",
                "resource_budget": requested_budget,
                "budget_remaining": dict(requested_budget),
                "result": {},
                "error": "",
                "dedupe_key": dedupe_key or "",
                "metadata": dict(metadata or {}),
                "created_at": stamp,
                "updated_at": stamp,
                "started_at": "",
                "completed_at": "",
            }
            self.store.insert_agent(conn, row)

        self._record_event(
            aid,
            row["engagement_id"],
            "agent_spawned",
            {
                "parent_agent_id": parent_agent_id,
                "depth": child_depth,
                "role": row["role"],
                "reason": row["reason"],
            },
        )
        return self.store.get_agent(aid) or row

    def create_child(
        self, parent_agent_id: str, **kwargs: Any
    ) -> dict[str, Any]:
        """Compatibility alias used by both orchestration modes."""
        return self.delegate(parent_agent_id, **kwargs)

    # ── lifecycle ────────────────────────────────────────────────────────
    def get_agent(self, agent_id: str) -> dict[str, Any] | None:
        return self.store.get_agent(agent_id)

    def is_active(self, agent_id: str) -> bool:
        row = self.store.get_agent(agent_id)
        return bool(row and row.get("status") in ACTIVE_AGENT_STATUSES)

    def update_status(
        self,
        agent_id: str,
        status: str,
        *,
        progress: str | None = None,
        result: dict[str, Any] | None = None,
        error: str = "",
    ) -> dict[str, Any]:
        allowed = ACTIVE_AGENT_STATUSES | TERMINAL_AGENT_STATUSES
        if status not in allowed:
            raise DelegationDenied(
                f"unknown agent status {status!r}", reason="invalid_status"
            )
        if result is not None and _json_size(result) > _MAX_RESULT_JSON:
            raise DelegationDenied(
                "agent result exceeds the durable result size limit",
                reason="result_too_large",
            )
        stamp = now_iso()
        changed = False
        with self.store.transaction() as conn:
            row = self.store.get_agent(agent_id, conn)
            if row is None:
                raise DelegationDenied(
                    f"agent {agent_id!r} does not exist", reason="unknown_agent"
                )
            if row["status"] in TERMINAL_AGENT_STATUSES:
                # Terminal states are immutable. Reopening a record is only
                # possible through the explicit resume_agent operation.
                return row
            fields: dict[str, Any] = {"status": status, "updated_at": stamp}
            if progress is not None:
                fields["progress"] = str(progress)[:4000]
            if result is not None:
                fields["result"] = result
            if error:
                fields["error"] = str(error)[:4000]
            if status == "running" and not row.get("started_at"):
                fields["started_at"] = stamp
            if status in TERMINAL_AGENT_STATUSES:
                fields["completed_at"] = stamp
            self.store.update_agent(conn, agent_id, **fields)
            updated = self.store.get_agent(agent_id, conn) or row
            changed = True
        if changed:
            self._record_event(
                agent_id,
                updated["engagement_id"],
                f"agent_{status}",
                {"status": status},
            )
        return updated

    def record_progress(
        self, agent_id: str, progress: str, *, objective: str | None = None
    ) -> dict[str, Any]:
        with self.store.transaction() as conn:
            row = self.store.get_agent(agent_id, conn)
            if row is None:
                raise DelegationDenied(
                    f"agent {agent_id!r} does not exist", reason="unknown_agent"
                )
            if row["status"] in TERMINAL_AGENT_STATUSES:
                return row
            stamp = now_iso()
            fields: dict[str, Any] = {
                "progress": str(progress)[:4000],
                "updated_at": stamp,
            }
            if objective is not None and str(objective).strip():
                fields["objective"] = str(objective).strip()
            if row["status"] == "created":
                fields["status"] = "running"
                fields["started_at"] = stamp
            self.store.update_agent(conn, agent_id, **fields)
            return self.store.get_agent(agent_id, conn) or row

    def complete_agent(
        self, agent_id: str, *, result: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        return self.update_status(
            agent_id, "completed", result=result or {}, progress="completed"
        )

    def resume_agent(
        self, agent_id: str, *, reason: str = "session resumed"
    ) -> dict[str, Any]:
        """Reopen a terminal agent so its existing hierarchy can continue.

        Lowering a configured limit must never destroy or reopen a hierarchy by
        itself; this is an explicit resume of one known agent record.
        """
        stamp = now_iso()
        with self.store.transaction() as conn:
            row = self.store.get_agent(agent_id, conn)
            if row is None:
                raise DelegationDenied(
                    f"agent {agent_id!r} does not exist", reason="unknown_agent"
                )
            if row["status"] in TERMINAL_AGENT_STATUSES:
                fields: dict[str, Any] = {
                    "status": "running",
                    "error": "",
                    "completed_at": "",
                    "updated_at": stamp,
                }
                if not row.get("started_at"):
                    fields["started_at"] = stamp
                self.store.update_agent(conn, agent_id, **fields)
            updated = self.store.get_agent(agent_id, conn) or row
        self._record_event(
            agent_id,
            updated["engagement_id"],
            "agent_resumed",
            {"reason": reason, "previous_status": row["status"]},
        )
        return updated

    def reconcile_interrupted(
        self,
        engagement_id: str,
        *,
        root_agent_id: str | None = None,
        keep_agent_ids: Any = None,
        reason: str = "orphaned: no active worker after restart",
    ) -> list[dict[str, Any]]:
        """Fail active agents that have no live worker after a runtime restart.

        Reconciliation is scoped to one hierarchy when ``root_agent_id`` is
        supplied (or to the hierarchies of explicitly kept agents). Other
        active roots in the same engagement are never touched. Liveness comes
        from persisted worker leases, not from process-local memory, so a
        worker owned by another live process is protected.

        This is recovery bookkeeping only: interrupted execution contexts are
        not restored. Relationships, messages and discoveries are preserved.
        """
        keep = {str(item) for item in (keep_agent_ids or ())}
        scope_root = str(root_agent_id).strip() if root_agent_id else None
        stamp = now_iso()
        stale: list[dict[str, Any]] = []
        now = datetime.now(UTC)
        with self.store.transaction() as conn:
            self.store.lock_engagement(conn, engagement_id)
            rows = self.store.list_agents(engagement_id=engagement_id, conn=conn)
            if scope_root:
                rows = [
                    row
                    for row in rows
                    if str(row.get("root_agent_id") or row["id"]) == scope_root
                ]
            elif keep:
                by_id = {row["id"]: row for row in rows}
                scoped_roots = {
                    str(by_id[agent_id].get("root_agent_id") or agent_id)
                    for agent_id in keep
                    if agent_id in by_id
                }
                if scoped_roots:
                    rows = [
                        row
                        for row in rows
                        if str(row.get("root_agent_id") or row["id"]) in scoped_roots
                    ]
            leases = {
                row["agent_id"]: row
                for row in self.store.list_leases(engagement_id, conn=conn)
            }
            for row in rows:
                if row["status"] not in ACTIVE_AGENT_STATUSES:
                    continue
                if row["id"] in keep:
                    continue
                if _lease_is_live(leases.get(row["id"]), now):
                    continue
                self.store.update_agent(
                    conn,
                    row["id"],
                    status="failed",
                    error=reason,
                    updated_at=stamp,
                    completed_at=stamp,
                )
                self.store.delete_leases_for_agents(conn, [row["id"]])
                stale.append(row)
        for row in stale:
            self._record_event(
                row["id"],
                engagement_id,
                "agent_reconciled",
                {"reason": reason, "previous_status": row["status"]},
            )
            parent_id = row.get("parent_agent_id")
            if not parent_id:
                continue
            try:
                self.send_message(
                    row["id"],
                    parent_id,
                    "BLOCKER",
                    payload={
                        "agent_id": row["id"],
                        "status": "failed",
                        "reason": reason,
                        "previous_status": row["status"],
                    },
                    correlation_id=row["id"],
                    engagement_id=engagement_id,
                )
            except Exception as exc:  # noqa: BLE001 - notification is best effort
                logger.debug("orphan notification failed for %s: %s", row["id"], exc)
        return stale

    def fail_agent(self, agent_id: str, error: str) -> dict[str, Any]:
        return self.update_status(agent_id, "failed", error=str(error)[:4000])

    def cancel_agent(self, agent_id: str, *, reason: str = "cancelled") -> list[str]:
        """Cancel an agent and every active descendant atomically."""
        cancelled: list[str] = []
        stamp = now_iso()
        with self.store.transaction() as conn:
            rows = self.store.list_agents(conn=conn)
            by_id = {row["id"]: row for row in rows if row}
            target = by_id.get(agent_id)
            if target is None:
                raise DelegationDenied(
                    f"agent {agent_id!r} does not exist", reason="unknown_agent"
                )
            to_cancel = [agent_id]
            changed = True
            while changed:
                changed = False
                for row in by_id.values():
                    if (
                        row["parent_agent_id"] in to_cancel
                        and row["id"] not in to_cancel
                        and row["status"] in ACTIVE_AGENT_STATUSES
                    ):
                        to_cancel.append(row["id"])
                        changed = True
            for aid in to_cancel:
                row = by_id.get(aid)
                if row is None or row["status"] in TERMINAL_AGENT_STATUSES:
                    continue
                self.store.update_agent(
                    conn,
                    aid,
                    status="cancelled",
                    error=reason,
                    updated_at=stamp,
                    completed_at=stamp,
                )
                cancelled.append(aid)
            if cancelled:
                self.store.delete_leases_for_agents(conn, cancelled)
        for aid in cancelled:
            row = by_id[aid]
            self._record_event(
                aid,
                row["engagement_id"],
                "agent_cancelled",
                {"reason": reason, "root": agent_id},
            )
        return cancelled

    # ── tool authorization (execution boundary) ──────────────────────────
    def is_tool_authorized(self, agent_id: str, tool_name: str) -> bool:
        """Whether this agent's persisted grant permits a tool execution."""
        row = self.store.get_agent(agent_id)
        if row is None:
            return False
        return _tool_allowed(tool_name, _as_list(row.get("tool_authorization")))

    def authorize_tool(self, agent_id: str, tool_name: str) -> bool:
        """Raise :class:`DelegationDenied` unless the grant permits the tool."""
        if not self.is_tool_authorized(agent_id, tool_name):
            raise DelegationDenied(
                f"tool {tool_name!r} is not authorized for agent {agent_id!r}",
                reason="tool_escape",
            )
        return True

    # ── hierarchy / observability ────────────────────────────────────────
    def get_hierarchy(self, root_agent_id: str) -> dict[str, Any] | None:
        root = self.store.get_agent(root_agent_id)
        if root is None:
            return None
        rows = self.store.list_agents(root_agent_id=root.get("root_agent_id") or root_agent_id)
        by_parent: dict[str | None, list[dict[str, Any]]] = {}
        for row in rows:
            by_parent.setdefault(row.get("parent_agent_id"), []).append(row)

        def build(node: dict[str, Any]) -> dict[str, Any]:
            children = [
                build(child)
                for child in sorted(
                    by_parent.get(node["id"], []), key=lambda r: (r["created_at"], r["id"])
                )
            ]
            return {
                "id": node["id"],
                "parent_agent_id": node.get("parent_agent_id"),
                "root_agent_id": node.get("root_agent_id"),
                "depth": node.get("depth"),
                "role": node.get("role"),
                "objective": node.get("objective"),
                "status": node.get("status"),
                "progress": node.get("progress"),
                "result": node.get("result") or {},
                "children": children,
            }

        return build(root)

    def hierarchy_for_engagement(self, engagement_id: str) -> list[dict[str, Any]]:
        rows = self.store.list_agents(engagement_id=engagement_id)
        roots = [r for r in rows if not r.get("parent_agent_id")]
        return [h for r in roots if (h := self.get_hierarchy(r["id"]))]

    def list_children(self, agent_id: str) -> list[dict[str, Any]]:
        return self.store.list_agents(parent_agent_id=agent_id)

    def descendants(self, agent_id: str) -> list[dict[str, Any]]:
        rows = self.store.list_agents(engagement_id=(self.get_agent(agent_id) or {}).get("engagement_id"))
        children_map: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            children_map.setdefault(row.get("parent_agent_id") or "", []).append(row)
        result: list[dict[str, Any]] = []
        stack = list(children_map.get(agent_id, []))
        while stack:
            node = stack.pop(0)
            result.append(node)
            stack.extend(children_map.get(node["id"], []))
        return result

    # ── messages ─────────────────────────────────────────────────────────
    def _relation_allowed(self, sender: dict, recipient: dict) -> bool:
        """Allowed: ancestor/descendant, siblings, or same root in engagement."""
        if sender["engagement_id"] != recipient["engagement_id"]:
            return False
        # Same engagement but separate root: allow only explicit parent chain.
        return sender.get("root_agent_id") == recipient.get("root_agent_id")

    def send_message(
        self,
        sender_agent_id: str,
        recipient_agent_id: str,
        message_type: str,
        *,
        payload: dict[str, Any] | None = None,
        correlation_id: str = "",
        evidence_refs: Any = None,
        engagement_id: str | None = None,
    ) -> dict[str, Any]:
        normalized_type = str(message_type or "").upper()
        if normalized_type not in MESSAGE_TYPES:
            raise DelegationDenied(
                f"unsupported message type {message_type!r}",
                reason="invalid_message_type",
            )
        with self.store.transaction() as conn:
            sender = self.store.get_agent(sender_agent_id, conn)
            recipient = self.store.get_agent(recipient_agent_id, conn)
            if sender is None:
                raise DelegationDenied(
                    f"sender agent {sender_agent_id!r} does not exist",
                    reason="unknown_sender",
                )
            if recipient is None:
                raise DelegationDenied(
                    f"recipient agent {recipient_agent_id!r} does not exist",
                    reason="unknown_recipient",
                )
            if engagement_id and str(engagement_id) not in (
                sender["engagement_id"],
                recipient["engagement_id"],
            ):
                raise DelegationDenied(
                    "message engagement does not match agents",
                    reason="engagement_mismatch",
                )
            if not self._relation_allowed(sender, recipient):
                raise DelegationDenied(
                    "agents are not related within the same engagement",
                    reason="cross_engagement_or_unrelated",
                )
            if sender["status"] not in ACTIVE_AGENT_STATUSES and normalized_type not in {
                "COMPLETION",
                "CANCELLATION",
                "STATUS_UPDATE",
                "BLOCKER",
            }:
                raise DelegationDenied(
                    f"sender {sender_agent_id!r} is {sender['status']}",
                    reason="sender_inactive",
                )
            # Bounded pending queue per recipient to prevent flooding.
            pending = conn.execute(
                "SELECT COUNT(*) AS n FROM collab_messages WHERE engagement_id = ? "
                "AND recipient_id = ? AND status != 'read'",
                (sender["engagement_id"], recipient_agent_id),
            ).fetchone()
            if pending and int(pending["n"]) >= 500:
                raise DelegationDenied(
                    "recipient message queue is full", reason="message_flood"
                )
            row = {
                "id": new_id("msg"),
                "engagement_id": sender["engagement_id"],
                "sender_id": sender_agent_id,
                "recipient_id": recipient_agent_id,
                "message_type": normalized_type,
                "correlation_id": correlation_id or "",
                "payload": dict(payload or {}),
                "evidence_refs": _as_list(evidence_refs),
                "status": "queued",
                "created_at": now_iso(),
                "delivered_at": "",
                "read_at": "",
            }
            self.store.insert_message(conn, row)
        self._record_event(
            sender_agent_id,
            row["engagement_id"],
            "message_sent",
            {
                "message_id": row["id"],
                "recipient_id": recipient_agent_id,
                "message_type": normalized_type,
                "correlation_id": row["correlation_id"],
            },
        )
        return row

    def read_messages(
        self,
        agent_id: str,
        *,
        unacknowledged: bool = True,
        message_types: Any = None,
        limit: int = 100,
        mark_delivered: bool = True,
    ) -> list[dict[str, Any]]:
        agent = self.store.get_agent(agent_id)
        if agent is None:
            raise DelegationDenied(
                f"agent {agent_id!r} does not exist", reason="unknown_agent"
            )
        types = (
            [str(t).upper() for t in message_types]
            if isinstance(message_types, (list, tuple, set))
            else None
        )
        rows = self.store.read_messages(
            agent["engagement_id"],
            recipient_id=agent_id,
            unacknowledged=unacknowledged,
            message_types=types,
            limit=limit,
            mark_delivered=mark_delivered,
        )
        return rows

    def acknowledge_messages(self, agent_id: str, message_ids: list[str]) -> int:
        agent = self.store.get_agent(agent_id)
        if agent is None:
            raise DelegationDenied(
                f"agent {agent_id!r} does not exist", reason="unknown_agent"
            )
        return self.store.acknowledge_messages(agent["engagement_id"], message_ids)

    def list_messages(self, agent_id: str, *, limit: int = 200) -> list[dict[str, Any]]:
        agent = self.store.get_agent(agent_id)
        if agent is None:
            raise DelegationDenied(
                f"agent {agent_id!r} does not exist", reason="unknown_agent"
            )
        return self.store.read_messages(
            agent["engagement_id"],
            recipient_id=agent_id,
            unacknowledged=False,
            limit=limit,
            mark_delivered=False,
        )

    # ── shared discoveries (durable persistence used by SwarmMemory) ─────
    def publish_discovery(
        self,
        origin_agent_id: str,
        discovery_type: str,
        summary: str,
        *,
        payload: dict[str, Any] | None = None,
        confidence: float = 0.5,
        status: str = "observed",
        evidence_refs: Any = None,
        provenance: dict[str, Any] | None = None,
        discovery_id: str | None = None,
    ) -> dict[str, Any]:
        if not str(summary or "").strip():
            raise DelegationDenied(
                "a discovery summary is required", reason="missing_summary"
            )
        if status not in DISCOVERY_STATUSES:
            raise DelegationDenied(
                f"unsupported discovery status {status!r}",
                reason="invalid_discovery_status",
            )
        agent = self.store.get_agent(origin_agent_id)
        if agent is None:
            raise DelegationDenied(
                f"origin agent {origin_agent_id!r} does not exist",
                reason="unknown_agent",
            )
        if agent["status"] not in ACTIVE_AGENT_STATUSES | {"completed"}:
            raise DelegationDenied(
                f"origin agent {origin_agent_id!r} cannot publish "
                f"({agent['status']})",
                reason="origin_inactive",
            )
        engagement_id = agent["engagement_id"]
        import hashlib

        normalized_summary = " ".join(str(summary).lower().split())
        fingerprint = hashlib.sha256(
            f"{discovery_type}|{normalized_summary}".encode()
        ).hexdigest()[:32]
        content_payload = {
            "payload": payload or {},
            "confidence": float(confidence),
            "status": status,
            "evidence_refs": _as_list(evidence_refs),
        }
        content_hash = hashlib.sha256(
            json.dumps(content_payload, sort_keys=True, default=str).encode()
        ).hexdigest()[:32]
        record_provenance = dict(provenance or {})
        record_provenance.setdefault("origin_agent_id", origin_agent_id)
        record_provenance.setdefault("root_agent_id", agent.get("root_agent_id"))
        record_provenance.setdefault("execution_mode", agent.get("execution_mode"))
        record_provenance.setdefault("engagement_id", engagement_id)

        with self.store.transaction() as conn:
            self.store.lock_engagement(conn, engagement_id)
            existing = self.store.find_discovery_by_content(
                conn, engagement_id, content_hash
            )
            if existing is not None:
                return {**existing, "deduplicated": True}
            conflict = self.store.find_discoveries_by_fingerprint(
                conn, engagement_id, fingerprint
            )
            stamp = now_iso()
            row = {
                "id": discovery_id or new_id("disc"),
                "engagement_id": engagement_id,
                "origin_agent_id": origin_agent_id,
                "discovery_type": str(discovery_type),
                "summary": str(summary).strip(),
                "payload": dict(payload or {}),
                "confidence": float(confidence),
                "status": status,
                "evidence_refs": _as_list(evidence_refs),
                "provenance": record_provenance,
                "fingerprint": fingerprint,
                "content_hash": content_hash,
                "conflict_of": conflict[0]["id"] if conflict else "",
                "superseded_by": "",
                "created_at": stamp,
                "updated_at": stamp,
            }
            self.store.insert_discovery(conn, row)
        self._record_event(
            origin_agent_id,
            engagement_id,
            "discovery_published",
            {
                "discovery_id": row["id"],
                "discovery_type": row["discovery_type"],
                "status": row["status"],
                "conflict_of": row["conflict_of"],
            },
        )
        result = dict(row)
        result["deduplicated"] = False
        result["conflict"] = bool(row["conflict_of"])
        return result

    def query_discoveries(
        self,
        agent_id: str,
        *,
        query: str = "",
        discovery_type: str | None = None,
        status: str | None = None,
        limit: int = 50,
        include_own: bool = True,
    ) -> list[dict[str, Any]]:
        agent = self.store.get_agent(agent_id)
        if agent is None:
            raise DelegationDenied(
                f"agent {agent_id!r} does not exist", reason="unknown_agent"
            )
        rows = self.store.query_discoveries(
            agent["engagement_id"],
            discovery_type=discovery_type,
            status=status,
            limit=500,
        )
        if not include_own:
            rows = [r for r in rows if r["origin_agent_id"] != agent_id]
        # Ensure no cross-engagement leakage even if a caller supplied ids.
        rows = [r for r in rows if r["engagement_id"] == agent["engagement_id"]]
        if query:
            terms = [t for t in str(query).lower().split() if t]
            scored = []
            for row in rows:
                haystack = (
                    f"{row.get('discovery_type','')} {row.get('summary','')} "
                    f"{json.dumps(row.get('payload') or {}, default=str)}"
                ).lower()
                score = sum(1 for term in terms if term in haystack)
                if score:
                    scored.append((score, row))
            scored.sort(key=lambda item: (-item[0], item[1]["created_at"]))
            rows = [row for _, row in scored]
        return rows[: max(1, min(int(limit), 200))]

    def update_discovery_status(
        self,
        discovery_id: str,
        status: str,
        *,
        actor_agent_id: str,
        evidence_refs: Any = None,
        superseded_by: str = "",
    ) -> dict[str, Any]:
        if status not in DISCOVERY_STATUSES:
            raise DelegationDenied(
                f"unsupported discovery status {status!r}",
                reason="invalid_discovery_status",
            )
        discovery = self.store.get_discovery(discovery_id)
        if discovery is None:
            raise DelegationDenied(
                f"discovery {discovery_id!r} does not exist",
                reason="unknown_discovery",
            )
        actor = self.store.get_agent(actor_agent_id)
        if actor is None or actor["engagement_id"] != discovery["engagement_id"]:
            raise DelegationDenied(
                "actor is not authorized for this engagement",
                reason="engagement_mismatch",
            )
        fields: dict[str, Any] = {"status": status, "updated_at": now_iso()}
        refs = _as_list(evidence_refs)
        if refs:
            existing = list(discovery.get("evidence_refs") or [])
            for ref in refs:
                if ref not in existing:
                    existing.append(ref)
            fields["evidence_refs"] = existing
        if superseded_by:
            target = self.store.get_discovery(superseded_by)
            if target is None or target["engagement_id"] != discovery["engagement_id"]:
                raise DelegationDenied(
                    "superseding discovery must belong to the same engagement",
                    reason="engagement_mismatch",
                )
            fields["superseded_by"] = superseded_by
        elif status == "superseded":
            raise DelegationDenied(
                "superseding requires superseded_by", reason="missing_superseder"
            )
        updated = self.store.update_discovery(discovery_id, **fields)
        self._record_event(
            actor_agent_id,
            discovery["engagement_id"],
            "discovery_updated",
            {"discovery_id": discovery_id, "status": status},
        )
        return updated or discovery

    def discovery_conflicts(self, agent_id: str) -> list[dict[str, Any]]:
        rows = self.query_discoveries(agent_id, limit=500, include_own=True)
        groups: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            groups.setdefault(row.get("fingerprint") or row["id"], []).append(row)
        conflicts = []
        for fingerprint, group in groups.items():
            distinct = {r.get("content_hash") for r in group}
            if len(distinct) > 1:
                conflicts.append({"fingerprint": fingerprint, "discoveries": group})
        return conflicts

    # ── challenge / independent verification workflow ────────────────────
    def _select_independent_verifier(
        self, requester: dict[str, Any], discovery: dict[str, Any]
    ) -> str:
        rows = self.store.list_agents(engagement_id=discovery["engagement_id"])
        by_id = {row["id"]: row for row in rows}
        origin = str(discovery.get("origin_agent_id") or "")
        excluded = {origin, str(requester["id"])}
        ancestors: set[str] = set()
        cursor = requester
        while cursor and cursor.get("parent_agent_id"):
            parent_id = str(cursor["parent_agent_id"])
            ancestors.add(parent_id)
            cursor = by_id.get(parent_id)
        candidates = [
            row
            for row in rows
            if row["id"] not in excluded
            and row["status"] in ACTIVE_AGENT_STATUSES
            and row.get("root_agent_id") == requester.get("root_agent_id")
        ]
        if not candidates:
            raise DelegationDenied(
                "no independent active verifier is available in this hierarchy",
                reason="no_verifier",
            )
        # Prefer a lateral peer over an ancestor, and a dedicated verification
        # role over an ordinary specialist; independent means not the origin
        # and not the requester, ideally not an orchestrating ancestor.
        candidates.sort(
            key=lambda row: (
                1 if row["id"] in ancestors else 0,
                0 if "verif" in str(row.get("role") or "").lower() else 1,
                str(row.get("created_at") or ""),
            )
        )
        return candidates[0]["id"]

    def raise_challenge(
        self,
        challenger_agent_id: str,
        discovery_id: str,
        *,
        reason: str,
        evidence_refs: Any = None,
    ) -> dict[str, Any]:
        """Record a structured challenge against another agent's discovery."""
        if not str(reason or "").strip():
            raise DelegationDenied(
                "a challenge reason is required", reason="missing_reason"
            )
        discovery = self.store.get_discovery(discovery_id)
        if discovery is None:
            raise DelegationDenied(
                f"discovery {discovery_id!r} does not exist",
                reason="unknown_discovery",
            )
        challenger = self.store.get_agent(challenger_agent_id)
        if challenger is None:
            raise DelegationDenied(
                f"agent {challenger_agent_id!r} does not exist",
                reason="unknown_agent",
            )
        if challenger["engagement_id"] != discovery["engagement_id"]:
            raise DelegationDenied(
                "challenger is not authorized for this engagement",
                reason="engagement_mismatch",
            )
        if str(discovery.get("origin_agent_id") or "") == str(challenger_agent_id):
            raise DelegationDenied(
                "an agent cannot challenge its own discovery; independent "
                "verification is required",
                reason="self_verification",
            )
        message = self.send_message(
            challenger_agent_id,
            str(discovery["origin_agent_id"]),
            "CHALLENGE",
            payload={
                "discovery_id": discovery_id,
                "claim": discovery.get("summary", ""),
                "reason": str(reason).strip(),
            },
            correlation_id=discovery_id,
            evidence_refs=evidence_refs,
            engagement_id=discovery["engagement_id"],
        )
        self._record_event(
            challenger_agent_id,
            discovery["engagement_id"],
            "challenge_raised",
            {"discovery_id": discovery_id, "challenge_message_id": message["id"]},
        )
        return {"challenge": message, "discovery": discovery}

    def request_verification(
        self,
        requester_agent_id: str,
        discovery_id: str,
        *,
        verifier_agent_id: str | None = None,
        reason: str = "",
        evidence_refs: Any = None,
    ) -> dict[str, Any]:
        """Send an independent verification request for one discovery."""
        discovery = self.store.get_discovery(discovery_id)
        if discovery is None:
            raise DelegationDenied(
                f"discovery {discovery_id!r} does not exist",
                reason="unknown_discovery",
            )
        requester = self.store.get_agent(requester_agent_id)
        if requester is None:
            raise DelegationDenied(
                f"agent {requester_agent_id!r} does not exist",
                reason="unknown_agent",
            )
        if requester["engagement_id"] != discovery["engagement_id"]:
            raise DelegationDenied(
                "requester is not authorized for this engagement",
                reason="engagement_mismatch",
            )
        if verifier_agent_id is None:
            verifier_agent_id = self._select_independent_verifier(requester, discovery)
        verifier = self.store.get_agent(verifier_agent_id)
        if verifier is None:
            raise DelegationDenied(
                f"verifier agent {verifier_agent_id!r} does not exist",
                reason="unknown_verifier",
            )
        if verifier["engagement_id"] != discovery["engagement_id"]:
            raise DelegationDenied(
                "verifier is not authorized for this engagement",
                reason="engagement_mismatch",
            )
        if str(verifier_agent_id) == str(discovery.get("origin_agent_id") or ""):
            raise DelegationDenied(
                "the discovery origin cannot verify its own claim",
                reason="self_verification",
            )
        if str(verifier_agent_id) == str(requester_agent_id):
            raise DelegationDenied(
                "requester cannot verify its own request",
                reason="self_verification",
            )
        if verifier["status"] not in ACTIVE_AGENT_STATUSES:
            raise DelegationDenied(
                f"verifier {verifier_agent_id!r} is {verifier['status']}",
                reason="verifier_inactive",
            )
        message = self.send_message(
            requester_agent_id,
            verifier_agent_id,
            "VERIFICATION_REQUEST",
            payload={
                "discovery_id": discovery_id,
                "claim": discovery.get("summary", ""),
                "claim_status": discovery.get("status", "observed"),
                "origin_agent_id": discovery.get("origin_agent_id"),
                "reason": str(reason or "").strip(),
                "requester_id": requester_agent_id,
            },
            correlation_id=discovery_id,
            evidence_refs=evidence_refs or discovery.get("evidence_refs"),
            engagement_id=discovery["engagement_id"],
        )
        assignment = {
            "id": new_id("ver"),
            "engagement_id": discovery["engagement_id"],
            "discovery_id": discovery_id,
            "requester_agent_id": requester_agent_id,
            "verifier_agent_id": verifier_agent_id,
            "status": "pending",
            "request_message_id": message["id"],
            "reason": str(reason or "").strip()[:2000],
            "created_at": now_iso(),
            "consumed_at": "",
        }
        with self.store.transaction() as conn:
            self.store.lock_engagement(conn, discovery["engagement_id"])
            self.store.insert_verification_assignment(conn, assignment)
        self._record_event(
            requester_agent_id,
            discovery["engagement_id"],
            "verification_requested",
            {
                "discovery_id": discovery_id,
                "verifier_agent_id": verifier_agent_id,
                "request_message_id": message["id"],
                "assignment_id": assignment["id"],
            },
        )
        return {
            "request": message,
            "verifier_agent_id": verifier_agent_id,
            "assignment_id": assignment["id"],
            "assignment": assignment,
            "discovery": discovery,
        }

    def record_verification_result(
        self,
        verifier_agent_id: str,
        discovery_id: str,
        outcome: str,
        *,
        evidence_refs: Any = None,
        notes: str = "",
    ) -> dict[str, Any]:
        """Apply an independent verifier's verdict to the discovery state."""
        normalized = str(outcome or "").strip().lower().replace("-", "_")
        if normalized in {
            "verified",
            "confirmed",
            "reproduced",
            "passed",
            "supported",
        }:
            status = "verified"
        elif normalized in {
            "disproved",
            "refuted",
            "rejected",
            "failed",
            "not_reproduced",
            "ruled_out",
        }:
            status = "disproved"
        else:
            raise DelegationDenied(
                f"unsupported verification outcome {outcome!r}",
                reason="invalid_verification_outcome",
            )
        refs = _as_list(evidence_refs)
        if not refs:
            raise DelegationDenied(
                "a verification result requires at least one evidence reference",
                reason="missing_evidence",
            )
        stamp = now_iso()
        with self.store.transaction() as conn:
            lookup = conn.execute(
                "SELECT engagement_id FROM collab_discoveries WHERE id = ?",
                (discovery_id,),
            ).fetchone()
            if lookup is None:
                raise DelegationDenied(
                    f"discovery {discovery_id!r} does not exist",
                    reason="unknown_discovery",
                )
            engagement_id = str(lookup["engagement_id"])
            self.store.lock_engagement(conn, engagement_id)
            discovery = self.store.get_discovery(discovery_id, conn)
            if discovery is None:
                raise DelegationDenied(
                    f"discovery {discovery_id!r} does not exist",
                    reason="unknown_discovery",
                )
            verifier = self.store.get_agent(verifier_agent_id, conn)
            if verifier is None:
                raise DelegationDenied(
                    f"verifier agent {verifier_agent_id!r} does not exist",
                    reason="unknown_agent",
                )
            if verifier["engagement_id"] != engagement_id:
                raise DelegationDenied(
                    "verifier is not authorized for this engagement",
                    reason="engagement_mismatch",
                )
            if str(verifier_agent_id) == str(discovery.get("origin_agent_id") or ""):
                raise DelegationDenied(
                    "the discovery origin cannot verify its own claim",
                    reason="self_verification",
                )
            if verifier["status"] not in ACTIVE_AGENT_STATUSES:
                raise DelegationDenied(
                    f"verifier {verifier_agent_id!r} is {verifier['status']} and cannot submit a verification result",
                    reason="verifier_inactive",
                )
            assignment = self.store.find_pending_verification_assignment(
                conn, engagement_id, discovery_id, verifier_agent_id
            )
            if assignment is None:
                raise DelegationDenied(
                    f"verifier {verifier_agent_id!r} has no pending verification assignment for discovery {discovery_id!r}",
                    reason="verification_not_assigned",
                )
            requester = self.store.get_agent(
                str(assignment.get("requester_agent_id") or ""), conn
            )
            if requester is None or requester["engagement_id"] != engagement_id:
                raise DelegationDenied(
                    "the verification assignment requester is no longer valid",
                    reason="assignment_invalid",
                )
            if not self.store.consume_verification_assignment(
                conn, assignment["id"], stamp
            ):
                raise DelegationDenied(
                    "the verification assignment was already consumed",
                    reason="verification_not_assigned",
                )
            existing_refs = list(discovery.get("evidence_refs") or [])
            for ref in refs:
                if ref not in existing_refs:
                    existing_refs.append(ref)
            updated = self.store.update_discovery(
                discovery_id,
                conn=conn,
                status=status,
                evidence_refs=existing_refs,
                updated_at=stamp,
            )
            requester_id = str(requester["id"])
        result_message = self.send_message(
            verifier_agent_id,
            requester_id,
            "VERIFICATION_RESULT",
            payload={
                "discovery_id": discovery_id,
                "outcome": normalized,
                "verification_status": status,
                "assignment_id": assignment["id"],
                "notes": str(notes or "")[:2000],
            },
            correlation_id=discovery_id,
            evidence_refs=refs,
            engagement_id=engagement_id,
        )
        self._record_event(
            verifier_agent_id,
            engagement_id,
            "verification_result",
            {
                "discovery_id": discovery_id,
                "verification_status": status,
                "outcome": normalized,
                "assignment_id": assignment["id"],
            },
        )
        return {
            "discovery": updated or discovery,
            "message": result_message,
            "requester_id": requester_id,
            "assignment_id": assignment["id"],
            "verification_status": status,
        }
