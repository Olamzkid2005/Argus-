"""Incremental Intelligence: the cross-engagement intelligence lifecycle.

SPEC validates and records what works inside an engagement. Incremental
Intelligence makes verified discoveries from previous engagements available as
hypotheses to future authorized engagements, while preserving provenance,
version history, staleness/invalidation state and tenant/project isolation.
"""

from __future__ import annotations

from incremental_intelligence.models import (
    ContextProfile,
    IntelligenceRecord,
    Provenance,
)
from incremental_intelligence.service import (
    AccumulationResult,
    IncrementalIntelligenceService,
    IntelligenceDecision,
    RetrievalResult,
    attach_incremental_intelligence,
    get_incremental_service,
    incremental_intelligence_enabled,
    reset_incremental_service,
)
from incremental_intelligence.store import (
    get_incremental_store,
    reset_incremental_store,
)

__all__ = [
    "AccumulationResult",
    "ContextProfile",
    "IncrementalIntelligenceService",
    "IntelligenceDecision",
    "IntelligenceRecord",
    "Provenance",
    "RetrievalResult",
    "attach_incremental_intelligence",
    "get_incremental_service",
    "get_incremental_store",
    "incremental_intelligence_enabled",
    "reset_incremental_service",
    "reset_incremental_store",
]
