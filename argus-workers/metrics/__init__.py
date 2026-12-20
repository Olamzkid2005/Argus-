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

_INVESTIGATION_METRIC_EXPORTS = ("compute_investigation_metrics", "metric_values")


def __getattr__(name: str):
    """Lazily expose Blitz investigation metrics from the existing package."""
    if name in _INVESTIGATION_METRIC_EXPORTS:
        from agent.blitz import metrics as investigation_metrics

        return getattr(investigation_metrics, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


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
    "compute_investigation_metrics",
    "metric_values",
    "get_counter",
    "increment_counter",
]
