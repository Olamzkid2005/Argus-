"""Durable investigation event vocabulary and envelope helpers.

Events are stored in the transactional outbox (``investigation_events``).
Every event carries an idempotency key; appending the same key twice returns
the original row, so a retried producer or dispatcher cannot duplicate work.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from typing import Any

from investigation_intelligence.contracts import stable_digest, utc_now_iso

OBJECTIVE_EVENTS = frozenset(
    {
        "OBJECTIVE_PROPOSED",
        "OBJECTIVE_READY",
        "OBJECTIVE_ASSIGNED",
        "OBJECTIVE_STARTED",
        "OBJECTIVE_PROGRESS",
        "OBJECTIVE_STALLED",
        "OBJECTIVE_FAILED",
        "OBJECTIVE_AWAITING_VERIFICATION",
        "OBJECTIVE_VERIFIED",
        "OBJECTIVE_COMPLETED",
        "OBJECTIVE_SUPERSEDED",
    }
)
RELATIONSHIP_EVENTS = frozenset(
    {
        "RELATIONSHIP_OBSERVED",
        "RELATIONSHIP_CONFIRMED",
        "RELATIONSHIP_CONTRADICTED",
        "RELATIONSHIP_INVALIDATED",
    }
)
ATTACK_PATH_EVENTS = frozenset(
    {
        "ATTACK_PATH_DISCOVERED",
        "ATTACK_PATH_RECALCULATED",
        "ATTACK_PATH_BLOCKED",
        "ATTACK_PATH_PRIORITY_CHANGED",
    }
)
PLAN_EVENTS = frozenset(
    {
        "PLAN_CREATED",
        "PLAN_REVISED",
        "PLAN_RECOVERED",
        "COMMANDER_DECISION_RECORDED",
    }
)
EVENT_TYPES = OBJECTIVE_EVENTS | RELATIONSHIP_EVENTS | ATTACK_PATH_EVENTS | PLAN_EVENTS

PAYLOAD_SCHEMA_VERSION = 1


def make_event(
    event_type: str,
    engagement_id: str,
    *,
    entity_id: str = "",
    payload: Mapping[str, Any] | None = None,
    idempotency_key: str | None = None,
    correlation_id: str = "",
    causation_id: str = "",
    provenance: Mapping[str, Any] | None = None,
    timestamp: str | None = None,
    event_id: str | None = None,
    payload_schema_version: int = PAYLOAD_SCHEMA_VERSION,
) -> dict[str, Any]:
    """Build a complete event envelope with a stable idempotency key."""
    if not event_type:
        raise ValueError("event_type is required")
    if not engagement_id:
        raise ValueError("engagement_id is required")
    payload_dict = dict(payload or {})
    if not idempotency_key:
        idempotency_key = f"{event_type}:{engagement_id}:{entity_id}:" + stable_digest(
            payload_dict
        )[:24]
    return {
        "event_id": event_id or uuid.uuid4().hex,
        "event_type": event_type,
        "engagement_id": engagement_id,
        "entity_id": entity_id,
        "timestamp": timestamp or utc_now_iso(),
        "correlation_id": correlation_id,
        "causation_id": causation_id,
        "payload_schema_version": payload_schema_version,
        "provenance": dict(provenance or {}),
        "idempotency_key": idempotency_key,
        "payload": payload_dict,
    }


STATUS_EVENT_MAP = {
    "PROPOSED": "OBJECTIVE_PROPOSED",
    "READY": "OBJECTIVE_READY",
    "ASSIGNED": "OBJECTIVE_ASSIGNED",
    "RUNNING": "OBJECTIVE_STARTED",
    "AWAITING_VERIFICATION": "OBJECTIVE_AWAITING_VERIFICATION",
    "COMPLETED": "OBJECTIVE_COMPLETED",
    "FAILED": "OBJECTIVE_FAILED",
    "STALLED": "OBJECTIVE_STALLED",
    "SUPERSEDED": "OBJECTIVE_SUPERSEDED",
}


__all__ = [
    "ATTACK_PATH_EVENTS",
    "EVENT_TYPES",
    "OBJECTIVE_EVENTS",
    "PAYLOAD_SCHEMA_VERSION",
    "PLAN_EVENTS",
    "RELATIONSHIP_EVENTS",
    "STATUS_EVENT_MAP",
    "make_event",
]
