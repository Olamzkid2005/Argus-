"""Trusted runtime identity for coordination calls.

Every coordination API method takes an :class:`AgentContext` built here from
persisted registration state. The API never accepts an ``agent_id`` argument, so
an LLM-driven agent cannot claim to be another agent by supplying one in a tool
payload — the identity is a property of the runtime that called the API.

``verify_context`` re-reads the registry on every call and rejects a context
whose role, capabilities, tenant or commander flag do not match the registered
row, so hand-constructed ``AgentContext`` objects cannot escalate privileges.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from coordination.errors import IdentityError
from coordination.models import AgentContext, AgentLifecycle, normalise_capabilities

_TERMINAL_LIFECYCLES = {
    AgentLifecycle.COMPLETED.value,
    AgentLifecycle.FAILED.value,
    AgentLifecycle.TERMINATED.value,
}


def agent_context_from_runtime(
    store: Any,
    *,
    agent_id: str,
    org_id: str,
    engagement_id: str,
    session_id: str = "",
) -> AgentContext:
    """Build the context from the registered agent record (never from caller claims)."""
    agent_id = str(agent_id or "").strip()
    if not agent_id:
        raise IdentityError("an agent id is required")
    agent = store.get_agent(str(engagement_id), agent_id)
    if not agent:
        raise IdentityError(
            f"agent {agent_id!r} is not registered for engagement {engagement_id!r}"
        )
    if str(agent.get("org_id")) != str(org_id):
        raise IdentityError("agent registration does not belong to this tenant")
    return AgentContext(
        agent_id=agent_id,
        role=str(agent.get("role") or ""),
        org_id=str(agent.get("org_id")),
        engagement_id=str(engagement_id),
        capabilities=tuple(agent.get("capabilities") or ()),
        is_commander=bool(agent.get("is_commander")),
        session_id=session_id or str(agent.get("session_id") or ""),
        identity_source="runtime",
    )


def register_runtime_agent(
    store: Any,
    *,
    agent_id: str,
    role: str,
    org_id: str,
    engagement_id: str,
    capabilities: Iterable[str] | None = None,
    is_commander: bool = False,
    session_id: str = "",
) -> AgentContext:
    """Register (idempotently) and return the trusted context for one agent."""
    store.register_agent(
        org_id=str(org_id),
        engagement_id=str(engagement_id),
        agent_id=str(agent_id),
        role=str(role),
        capabilities=normalise_capabilities(capabilities),
        is_commander=bool(is_commander),
        session_id=session_id,
    )
    return agent_context_from_runtime(
        store,
        agent_id=agent_id,
        org_id=org_id,
        engagement_id=engagement_id,
        session_id=session_id,
    )


def verify_context(store: Any, ctx: AgentContext) -> dict[str, Any]:
    """Re-check a context against the registry; return the agent row."""
    if getattr(ctx, "identity_source", "") != "runtime":
        raise IdentityError("agent identity must be derived from the trusted runtime")
    agent = store.get_agent(ctx.engagement_id, ctx.agent_id)
    if not agent:
        raise IdentityError("agent is not registered for this engagement")
    if str(agent.get("org_id")) != str(ctx.org_id):
        raise IdentityError("agent identity does not match the registered tenant")
    registered_role = str(agent.get("role") or "")
    if ctx.role and ctx.role != registered_role:
        raise IdentityError("agent role does not match the registered role")
    registered_caps = set(agent.get("capabilities") or [])
    if set(ctx.capabilities) - registered_caps:
        raise IdentityError("agent capabilities exceed the registered capabilities")
    if bool(ctx.is_commander) != bool(agent.get("is_commander")):
        raise IdentityError("agent commander flag does not match the registration")
    return agent


def is_terminal_agent(agent: dict[str, Any]) -> bool:
    return str(agent.get("lifecycle_state") or "") in _TERMINAL_LIFECYCLES


def agent_is_terminated(agent: dict[str, Any]) -> bool:
    return str(agent.get("lifecycle_state") or "") in (
        AgentLifecycle.TERMINATING.value,
        AgentLifecycle.TERMINATED.value,
    )


__all__ = [
    "agent_context_from_runtime",
    "agent_is_terminated",
    "is_terminal_agent",
    "register_runtime_agent",
    "verify_context",
]
