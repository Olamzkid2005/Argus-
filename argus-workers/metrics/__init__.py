"""Read-only assessment metrics (Phase 5 v1).

The contract is ``docs/architecture/phase-5-metrics.md``; the implementation is
one module with no writes, no cache and no schema change.
"""

from __future__ import annotations

from .assessment_metrics import (
    AGENT_PATH_NOTE,
    AGENT_PATH_SCOPE,
    DEFERRED_METRICS,
    AssessmentMetrics,
    AttemptMix,
    FindingPartition,
    MetricValue,
    SurfaceCounts,
    Surfaces,
    ToolHealth,
    ToolSuccess,
    compute_assessment_metrics,
)
from .counters import (
    CounterIdentifierError,
    MetricPersistenceError,
    get_counter,
    increment_counter,
)
from .feedback import MetricsFeedback, ReplanAdvice, StoppingAdvice, ToolMetrics

__all__ = [
    "AGENT_PATH_NOTE",
    "AGENT_PATH_SCOPE",
    "DEFERRED_METRICS",
    "AssessmentMetrics",
    "AttemptMix",
    "FindingPartition",
    "MetricValue",
    "SurfaceCounts",
    "Surfaces",
    "ToolHealth",
    "ToolSuccess",
    "CounterIdentifierError",
    "MetricPersistenceError",
    "MetricsFeedback",
    "ReplanAdvice",
    "StoppingAdvice",
    "ToolMetrics",
    "compute_assessment_metrics",
    "get_counter",
    "increment_counter",
]
