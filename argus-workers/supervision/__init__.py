"""Autonomous investigation supervision services.

Planning and execution state for the four AISIP workstreams:

* live subagent progress, checkpoints, termination and recovery;
* meaningful-progress evaluation, stagnation detection and bounded replanning;
* automatic skill and tool selection with invocation receipts;
* canonical engagement state, durable objectives and evidence-gated completion.

All services in this package are persistence/planning only. They never widen
scope, grant execution permission or bypass the existing governed tool path.
"""

from __future__ import annotations

__all__ = [
    "capabilities",
    "objectives",
    "progress",
    "store",
    "subagents",
]
