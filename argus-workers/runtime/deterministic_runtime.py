"""
DeterministicRuntime — Pure fallback runtime for when LLM is unavailable.

Extracted from orchestrator._run_deterministic_scan() logic.
Used ONLY as a fallback — never as primary execution path.

Every tool the fallback pipeline runs is sent through the shared execution
boundary (``ExecutionEngine``) when one is supplied: the pipeline keeps its
routing, retries and finding conversion, but it cannot reach a tool without
passing scope validation, rate limiting and execution recording first.
"""

import logging
from contextlib import contextmanager
from typing import Any

from pipeline_router import execute_scan_pipeline
from runtime.execution_engine import EngineToolRunner

logger = logging.getLogger(__name__)


class DeterministicRuntime:
    """
    Fallback execution runtime for when the LLM / agent is unavailable.

    Responsibilities:
    - Execute deterministic scan pipeline with phase-appropriate tools
    - No LLM calls, no reasoning, no dynamic planning
    - Pure pipeline execution with skip_tools to avoid duplication

    This runtime MUST NOT leak planning assumptions into:
    - orchestrator
    - execution layer
    - EngagementState
    - streaming layer
    """

    def __init__(
        self,
        ctx: Any,
        execution_engine: Any | None = None,
    ):
        self.ctx = ctx
        self.execution_engine = execution_engine

    @contextmanager
    def _shared_boundary(self):
        """Temporarily route ``ctx.tool_runner`` through the engine.

        The pipeline only knows ``ctx.tool_runner``. Replacing it for the
        duration of one deterministic run keeps the call shape (and therefore
        routing, retries, streaming and finding conversion) while making the
        engine the thing that actually dispatches. Restored afterwards, so a
        later agent path sees the runner it expects.
        """
        engine = self.execution_engine
        runner = getattr(self.ctx, "tool_runner", None)
        if engine is None or runner is None or isinstance(runner, EngineToolRunner):
            yield self.ctx
            return
        self.ctx.tool_runner = EngineToolRunner(engine, inner=runner)
        try:
            yield self.ctx
        finally:
            self.ctx.tool_runner = runner

    def run(
        self,
        targets: list[str],
        budget: dict,
        aggressiveness: str = "default",
        auth_config: dict | None = None,
        tech_stack: list[str] | None = None,
        skip_tools: set | None = None,
        recon_context: Any = None,
        skip_tools_by_target: dict[str, set[str]] | None = None,
        dual_auth_config: dict | None = None,
        cache_mode: str | None = None,
    ) -> list[dict]:
        """
        Execute deterministic fallback scan.

        Args:
            targets: List of target URLs
            budget: Budget configuration
            aggressiveness: Scan aggressiveness level
            auth_config: Authentication configuration
            tech_stack: Detected technology stack for SPA detection
            skip_tools: Set of tool names to skip (already run by agent)
            recon_context: Optional ReconContext
            skip_tools_by_target: Per-target exclusions, so a tool the agent
                ran against one target still runs against the others
            dual_auth_config: Optional second-identity credentials
            cache_mode: Cache policy forwarded to the pipeline (Gap 4.4)

        Returns:
            List of finding dicts
        """
        logger.info(
            "DeterministicRuntime: scanning %d targets (skip_tools=%s)",
            len(targets),
            skip_tools,
        )

        with self._shared_boundary():
            return execute_scan_pipeline(
                self.ctx,
                targets,
                budget,
                aggressiveness,
                auth_config,
                tech_stack=tech_stack,
                skip_tools=skip_tools,
                recon_context=recon_context,
                skip_tools_by_target=skip_tools_by_target,
                dual_auth_config=dual_auth_config,
                cache_mode=cache_mode,
            )

    def run_recon(
        self,
        target: str,
        budget: dict,
        aggressiveness: str = "default",
    ) -> tuple[list, Any]:
        """Execute deterministic recon."""
        from pipeline_router import execute_recon_pipeline

        logger.info("DeterministicRuntime: recon target=%s", target)
        with self._shared_boundary():
            return execute_recon_pipeline(self.ctx, target, budget, aggressiveness)
