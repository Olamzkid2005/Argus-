"""
Assessment Orchestrator — coordinates all assessment phases.

Executes tools in each phase by delegating to the MCP server's
planning pipeline (handle_agent_init / handle_agent_next / handle_agent_observe).
Fixes H7: orchestrator actually executes tools instead of just logging phases.
"""

from __future__ import annotations

import logging
from typing import Any

from mcp_server import get_mcp_server
from tool_core.base import AbstractTool, ToolContext
from tool_core.finding_builder import FindingBuilder
from tool_core.result import ToolStatus, UnifiedToolResult

logger = logging.getLogger(__name__)

PHASE_ORDER = ["recon", "scan", "deep_scan", "repo_scan", "analyze", "report"]
PHASE_DESCRIPTIONS = {
    "recon": "Reconnaissance",
    "scan": "Vulnerability scanning",
    "deep_scan": "Deep scanning",
    "repo_scan": "Repository scanning",
    "analyze": "Analysis",
    "report": "Reporting",
}

# Phase → pipeline tool IDs used to seed the planning engine
_SEVERITY_MAP = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}

PHASE_PIPELINE_TOOLS: dict[str, list[str]] = {
    "recon": ["subfinder", "httpx", "whatweb", "nmap", "gospider"],
    "scan": ["nuclei", "nikto", "dalfox", "wafw00f"],
    "deep_scan": ["nuclei", "sqlmap", "testssl", "commix"],
    "repo_scan": ["semgrep", "bandit", "brakeman", "eslint", "gosec", "phpcs", "spotbugs", "pip-audit", "npm-audit", "trivy", "gitleaks"],
    "analyze": [],
    "report": [],
}


def _eligible_pipeline_tools(phase: str, target: str) -> list[str]:
    """Pipeline tools for *phase* that can run against *target*.

    A ``target_kind: path`` tool cannot be handed a scheme-bearing URL — the MCP
    server refuses it before spawning anything. Scheduling those tools for a URL
    assessment made ``repo_scan`` report eleven "target kind mismatch" errors and
    no findings; they are dropped here when the target is a URL. A filesystem
    path target keeps them.
    """
    tools = list(PHASE_PIPELINE_TOOLS.get(phase, []))
    if "://" not in str(target or ""):
        return tools
    try:
        from tool_definitions import TOOLS
    except Exception:  # registry unavailable — leave the list as declared
        return tools
    eligible = []
    for name in tools:
        declared = TOOLS.get(name)
        kind = (getattr(declared, "target_kind", "any") or "any") if declared else "any"
        if kind == "path":
            continue
        eligible.append(name)
    return eligible


class AssessmentOrchestrator(AbstractTool):
    """Orchestrates the full assessment workflow across all phases."""

    tool_name: str = "assessment_orchestrator"

    def execute(self, ctx: ToolContext) -> UnifiedToolResult:
        result = UnifiedToolResult(tool_name=self.tool_name, target=ctx.target)
        builder = FindingBuilder(self.tool_name, engagement_id=ctx.engagement_id)

        start_phase = getattr(ctx, "_orchestrator_start_phase", "recon")
        end_phase = getattr(ctx, "_orchestrator_end_phase", "report")
        start_idx = PHASE_ORDER.index(start_phase) if start_phase in PHASE_ORDER else 0
        end_idx = (
            PHASE_ORDER.index(end_phase)
            if end_phase in PHASE_ORDER
            else len(PHASE_ORDER) - 1
        )
        planned_phases = PHASE_ORDER[start_idx : end_idx + 1]

        builder.info(
            "ORCHESTRATION_PLAN",
            ctx.target,
            {"total_phases": len(planned_phases), "phases": planned_phases},
        )

        phase_results: dict[str, list[dict[str, Any]]] = {}
        mcp = get_mcp_server()
        _cp_mgr = None

        for phase in planned_phases:
            builder.info(
                "PHASE_STARTED",
                ctx.target,
                {"phase": phase, "description": PHASE_DESCRIPTIONS.get(phase, phase)},
            )

            # Initialize a plan for this phase via the MCP server's planning engine
            pipeline_tools = _eligible_pipeline_tools(phase, ctx.target)
            init_params = {
                "target": ctx.target,
                "phase": phase,
                "engagementId": ctx.engagement_id,
                "techStack": ctx.tech_stack or [],
                "pipeline": [{"tool": t} for t in pipeline_tools],
                "context": {
                    "engagement_id": ctx.engagement_id,
                    "authorized_scope": ctx.authorized_scope,
                },
            }
            session_result = mcp.handle_agent_init(init_params) or {}
            session_id = session_result.get("session_id", "")
            tool_order = list(session_result.get("plan") or [])
            if not tool_order and pipeline_tools:
                # A phase whose plan comes back empty (an early error from the
                # session store, an empty engine plan, a provider outage) must
                # still execute its declared pipeline. Returning 0 executed
                # tools made a planned phase look complete while nothing ran.
                reason = session_result.get("error") or session_result.get("reasoning") or ""
                logger.warning(
                    "Phase %s: planning returned no tool order%s — falling back "
                    "to the phase pipeline (%d tool(s))",
                    phase,
                    f" ({reason})" if reason else "",
                    len(pipeline_tools),
                )
                tool_order = list(pipeline_tools)
            elif not tool_order:
                # No pipeline declared for this phase (analyze/report): nothing
                # to execute and nothing to warn about.
                logger.debug("Phase %s: no pipeline tools for this phase", phase)

            # Create scope validator once per phase (reused for all tools)
            _scope_validator = None
            if getattr(ctx, "authorized_scope", None):
                try:
                    from tools.scope_validator import ScopeValidator

                    _scope_validator = ScopeValidator(
                        ctx.engagement_id or "", ctx.authorized_scope or {}  # type: ignore[arg-type]
                    )
                except Exception as _scope_err:
                    logger.warning(
                        "Failed to create scope validator for phase %s (engagement %s): %s — "
                        "scope enforcement disabled for this phase",
                        phase,
                        ctx.engagement_id,
                        _scope_err,
                    )

            # Phase 4.1.1: Checkpoint manager for mid-phase tool-level checkpointing
            _cp_mgr = None
            _completed_tools: list[str] = []
            from database.connection import local_mode_active

            if local_mode_active():
                # Local mode keeps its state in SQLite. Use the same tool
                # checkpoint contract so an interrupted local engagement
                # resumes without repeating completed tools.
                import os as _os

                _local_db = _os.getenv("ARGUS_LOCAL_DB", "")
                if _local_db:
                    from database.sqlite_checkpoint import SQLiteCheckpointManager

                    _cp_mgr = SQLiteCheckpointManager(_local_db)
            else:
                # PostgreSQL checkpoints need a configured database. Without
                # one (unit/in-process tool calls, no DB-backed worker), run
                # without persistent checkpoints instead of turning a missing
                # DATABASE_URL into a hard failure before any tool executes.
                import os as _os

                if _os.getenv("DATABASE_URL", "").strip():
                    from checkpoint_manager import CheckpointManager

                    _cp_mgr = CheckpointManager()
            if _cp_mgr is not None and ctx.engagement_id:
                # Checkpoint retrieval is authoritative on resume. A read
                # failure must not look like "nothing was completed" and
                # re-run every tool; let the persistence error surface.
                _completed_tools = _cp_mgr.get_completed_tools(
                    ctx.engagement_id, phase
                )

            phase_tool_results = []
            skipped_checkpointed: list[str] = []
            for tool_name in tool_order:
                # Phase 4.1.3: Skip tools that already have checkpoints (on resume)
                if tool_name in _completed_tools:
                    skipped_checkpointed.append(tool_name)
                    logger.info("Skipping tool %s — already checkpointed in phase %s (resume)", tool_name, phase)
                    continue

                try:
                    tool_result = mcp.call_tool(
                        tool_name,
                        arguments={"target": ctx.target},
                        timeout=getattr(ctx, "timeout", 120),
                        engagement_id=ctx.engagement_id,
                        scope_validator=_scope_validator,
                    )
                    phase_tool_results.append(tool_result)

                    # Phase 4.1.2: Save checkpoint after each successful tool execution.
                    # A failed write is not a valid checkpoint: it propagates as
                    # a phase failure instead of being silently discarded.
                    if _cp_mgr and ctx.engagement_id and tool_result.get("isError", False) is False:
                        try:
                            _cp_mgr.save_tool_checkpoint(
                                ctx.engagement_id,
                                phase,
                                tool_name,
                                {"status": "completed", "tool": tool_name, "phase": phase},
                            )
                        except Exception as checkpoint_err:
                            logger.error(
                                "Tool checkpoint failed for %s/%s/%s; aborting phase: %s",
                                ctx.engagement_id,
                                phase,
                                tool_name,
                                checkpoint_err,
                            )
                            raise

                    # Emit via builder
                    _structured = tool_result.get("meta", {}).get("data", {}).get("structured") or []
                    logger.debug(
                        "Phase %s: tool %s returned %d structured finding(s)",
                        phase,
                        tool_name,
                        len(_structured),
                    )
                    if _structured:
                        for finding_data in _structured:
                            builder.add(
                                finding_type=finding_data.get("type", "SCAN_RESULT"),
                                severity=finding_data.get("severity", "INFO"),
                                endpoint=finding_data.get("endpoint", ctx.target),
                                evidence=finding_data.get("evidence", {}),
                                confidence=finding_data.get("confidence", 0.5),
                            )

                    # Record observation for planning engine
                    mcp.handle_agent_observe(
                        {
                            "session_id": session_id,
                            "tool": tool_name,
                            "arguments": {"target": ctx.target},
                            "success": tool_result.get("isError", False) is False,
                            "findingCount": len(
                                tool_result.get("meta", {})
                                .get("data", {})
                                .get("structured", [])
                            ),
                            "summary": f"Executed {tool_name} against {ctx.target}",
                        }
                    )
                except Exception as tool_err:
                    from runtime.checkpoint_integrity import CheckpointPersistenceError

                    if isinstance(tool_err, CheckpointPersistenceError):
                        raise
                    logger.warning(
                        "Tool %s failed in phase %s: %s", tool_name, phase, tool_err
                    )
                    phase_tool_results.append({"error": str(tool_err)})
                    mcp.handle_agent_observe(
                        {
                            "session_id": session_id,
                            "tool": tool_name,
                            "arguments": {"target": ctx.target},
                            "success": False,
                            "findingCount": 0,
                            "summary": f"Tool {tool_name} failed: {tool_err}",
                        }
                    )

            phase_results[phase] = phase_tool_results
            builder.info(
                "PHASE_COMPLETE",
                ctx.target,
                {
                    "phase": phase,
                    "tools_executed": len(phase_tool_results),
                    "tools_skipped_checkpointed": len(skipped_checkpointed),
                    "findings": len(builder.findings),
                },
            )

            # ── Phase 3.1.1: Browser verification recommendation ──
            # After each phase's tools complete, check if findings exceed a
            # configurable threshold. If so, emit a VERIFICATION_RECOMMENDED
            # finding so the TypeScript workflow runner can trigger browser
            # verification on the most severe findings.
            _verification_threshold = getattr(ctx, "verification_threshold", 3)
            _high_crit = [
                f for f in builder.findings
                if _SEVERITY_MAP.get(f.get("severity", "INFO"), 0) >= _verification_threshold
            ]
            if len(_high_crit) >= _verification_threshold:
                builder.info(
                    "VERIFICATION_RECOMMENDED",
                    ctx.target,
                    {
                        "phase": phase,
                        "high_severity_count": len(_high_crit),
                        "threshold": _verification_threshold,
                        "recommendation": (
                            f"Browser verification recommended for {len(_high_crit)} "
                            f"findings in phase '{phase}'"
                        ),
                    },
                )
                logger.info(
                    "Phase %s: %d findings exceed threshold %d — "
                    "browser verification recommended",
                    phase,
                    len(_high_crit),
                    _verification_threshold,
                )

        builder.info(
            "ORCHESTRATION_COMPLETE",
            ctx.target,
            {
                "total_phases": len(planned_phases),
                "results_by_phase": {k: len(v) for k, v in phase_results.items()},
            },
        )

        result.findings = builder.findings
        result.findings_count = len(builder.findings)
        result.status = ToolStatus.SUCCESS
        result.mark_finished()
        # Close a local SQLite checkpoint connection so repeated tool calls
        # do not leak file descriptors. PostgreSQL releases per operation.
        close = getattr(_cp_mgr, "close", None)
        if callable(close):
            close()
        return result
