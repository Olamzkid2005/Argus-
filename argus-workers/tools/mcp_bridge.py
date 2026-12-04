"""
MCP Bridge — registers ToolRunner-backed tools with the MCP protocol server.

Derives tool definitions from ``tool_definitions.py`` (the single source of
truth) instead of duplicating metadata inline.  Adding a new tool in
``tool_definitions.py`` automatically makes it available via MCP.
"""

from __future__ import annotations

import logging
import os

from mcp_server import get_mcp_server
from tool_core.result import UnifiedToolResult
from tool_definitions import build_mcp_tool_definitions
from tools.tool_runner import ToolRunner
from utils.logging_utils import ScanLogger

logger = logging.getLogger(__name__)


class MCPToolBridge:
    """
    Bridges between the existing ToolRunner and the new MCP protocol.

    Each tool registered in ``tool_definitions.py`` is registered with MCP,
    enabling:
    - Discovery via tools/list
    - Execution via tools/call
    - Streaming output
    - Schema validation

    Two kinds of registry entry are unrunnable for different reasons and are
    reported separately: a tool whose external binary is simply not installed
    (the operator can install it), and an in-process pipeline step the
    orchestrator runs itself (nothing to install, and calling it through a
    PATH-based runner could only fail). Both stay *registered* as disabled
    entries so the planner sees the capability gap instead of an unknown name.
    """

    def __init__(self, tool_runner: ToolRunner, engagement_id: str = None):
        self.tool_runner = tool_runner
        self.engagement_id = engagement_id
        self.mcp = get_mcp_server()
        self._register_tools()

    def _register_tools(self) -> None:
        """Register tools from tool_definitions.py with the MCP server.

        The declarative registry is the one classification contract
        (``tool_classification``). Every entry is published to the planner —
        including the tools the worker cannot run — so an unavailable tool
        reads as an actionable capability gap rather than an unknown name.
        ``disabled_reason`` distinguishes the four fixable-in-principle states:

        - ``agent``    — a Python callable, runnable once its launcher script
          and declared dependencies exist,
        - ``pipeline`` — an in-process step the orchestrator runs itself; no
          install can make it an MCP subprocess,
        - ``external`` — a tool whose binary, launcher script or declared
          engine dependency must resolve on the execution PATH.

        Nothing here executes a tool script: availability is filesystem
        existence plus PATH resolution (see ``tool_launch_problem``).
        """
        from tool_definitions import TOOLS as _DECLARED_TOOLS
        from tool_definitions import (
            is_pipeline_step,
            tool_unavailability_kind,
            tool_unavailability_reason,
        )
        from tools.tool_utils import is_tool_available

        slog = ScanLogger("mcp_bridge", engagement_id=self.engagement_id or "")

        # Build MCP ToolDefinition objects from the single source of truth
        mcp_tools = build_mcp_tool_definitions()

        registered_count = 0
        unrunnable: list[str] = []
        missing_binaries: list[str] = []
        missing_scripts: list[str] = []
        missing_dependencies: list[str] = []
        missing_credentials: list[str] = []
        missing_phases: list[str] = []
        pipeline_steps: list[str] = []

        for tool_def in mcp_tools:
            declared = _DECLARED_TOOLS.get(tool_def.name)
            # This loop just recomputed availability, so registration must be
            # able to clear a stale disabled reason once the prerequisite is
            # installed. Legacy invocation-only callers leave this False and
            # keep the previous verdict.
            tool_def.execution_state_assessed = True
            if declared is None:
                # Advertised by the YAML bridge but not in the declarative
                # registry: no phase/classification table applies, but the
                # same execution-time gates still do. A credential-gated tool
                # must stay discoverable and disabled, exactly like a declared
                # one, so the planner sees the missing key instead of getting
                # a bare authentication failure at spawn time.
                missing_required = [
                    var for var in tool_def.required_env if not os.environ.get(var)
                ]
                if missing_required:
                    reason = (
                        "requires environment variable(s) not set: "
                        f"{', '.join(missing_required)} (missing credentials)"
                    )
                    tool_def.disabled_reason = reason
                    self.mcp.register_tool(tool_def)
                    unrunnable.append(tool_def.name)
                    missing_credentials.append(tool_def.name)
                    slog.info(
                        "Registering '%s' as disabled — %s",
                        tool_def.name,
                        reason,
                    )
                    continue

                # Optional values are enhancements, never blockers: only
                # required_env gates availability on this path.
                binary_name = getattr(tool_def, "binary", None) or tool_def.command
                if not binary_name or is_tool_available(binary_name):
                    tool_def.disabled_reason = None
                    self.mcp.register_tool(tool_def)
                    registered_count += 1
                else:
                    reason = f"binary {binary_name!r} is not installed on PATH"
                    tool_def.disabled_reason = reason
                    unrunnable.append(tool_def.name)
                    missing_binaries.append(tool_def.name)
                    self.mcp.register_tool(tool_def)
                    slog.info(
                        "Registering '%s' as disabled — %s",
                        tool_def.name,
                        reason,
                    )
                continue

            if is_pipeline_step(tool_def.name):
                tool_def.pipeline_step = True
            reason = tool_unavailability_reason(tool_def.name)
            kind = tool_unavailability_kind(tool_def.name)
            tool_def.disabled_reason = reason

            if reason is None:
                self.mcp.register_tool(tool_def)
                registered_count += 1
                continue

            unrunnable.append(tool_def.name)
            # Register the entry even though it cannot run: the planner can
            # only plan around a capability gap it can see, and a name that is
            # absent reads as "unknown tool" — the failure this replaced.
            self.mcp.register_tool(tool_def)

            # Switch on the machine-readable kind, never on the wording, so a
            # message edit cannot silently move a tool into another bucket.
            if kind == "pipeline":
                pipeline_steps.append(tool_def.name)
                slog.info(
                    "Registering '%s' as disabled — %s",
                    tool_def.name,
                    reason,
                )
            elif kind == "credentials":
                missing_credentials.append(tool_def.name)
                slog.info(
                    "Registering '%s' as disabled — %s",
                    tool_def.name,
                    reason,
                )
            elif kind == "script":
                missing_scripts.append(tool_def.name)
                slog.warn(
                    "Registering '%s' as disabled — %s",
                    tool_def.name,
                    reason,
                )
            elif kind == "dependency":
                missing_dependencies.append(tool_def.name)
                slog.warn(
                    "Registering '%s' as disabled — %s",
                    tool_def.name,
                    reason,
                )
            elif kind == "no_phase":
                missing_phases.append(tool_def.name)
                slog.info(
                    "Registering '%s' as disabled — %s",
                    tool_def.name,
                    reason,
                )
            else:
                missing_binaries.append(tool_def.name)
                slog.info("Skipping tool '%s' — binary not found on PATH", tool_def.name)

        if unrunnable:
            logger.info(
                "%d tool(s) not runnable — registry disablement or missing "
                "prerequisites: %s",
                len(unrunnable),
                ", ".join(sorted(unrunnable)),
            )

        if missing_binaries:
            logger.warning(
                "Skipped %d tool(s) whose external binary is not on PATH: %s",
                len(missing_binaries),
                ", ".join(missing_binaries),
            )
        if missing_scripts:
            logger.warning(
                "Skipped %d tool(s) whose launcher script is missing: %s",
                len(missing_scripts),
                ", ".join(missing_scripts),
            )
        if missing_dependencies:
            logger.warning(
                "Skipped %d tool(s) whose required dependency is not on PATH: %s",
                len(missing_dependencies),
                ", ".join(missing_dependencies),
            )
        if missing_credentials:
            logger.info(
                "Skipped %d tool(s) whose required credentials are not set: %s",
                len(missing_credentials),
                ", ".join(missing_credentials),
            )
        if missing_phases:
            logger.info(
                "Skipped %d tool(s) with no execution phase: %s",
                len(missing_phases),
                ", ".join(missing_phases),
            )
        if pipeline_steps:
            logger.info(
                "%d in-process pipeline step(s) are published as disabled MCP "
                "entries so the planner sees the capability gap: %s",
                len(pipeline_steps),
                ", ".join(pipeline_steps),
            )
        slog.info(
            "Registered %d tools with MCP (%d skipped: %d missing binary, "
            "%d missing script, %d missing dependency, %d missing credentials, "
            "%d pipeline step)",
            registered_count,
            len(unrunnable),
            len(missing_binaries),
            len(missing_scripts),
            len(missing_dependencies),
            len(missing_credentials),
            len(pipeline_steps),
        )

    def call_via_mcp(
        self, tool: str, arguments: dict = None, cache_mode: str | None = None
    ) -> dict:
        """Call a tool via MCP with scope validation and cache control.

        Gap 4.4: cache_mode is forwarded to call_tool() to control
        whether tool outputs are cached/retrieved from cache.

        When ``engagement_id`` is set, this method creates a
        ``ScopeValidator`` and passes it to ``call_tool`` so the
        target is validated against the engagement's authorized scope
        before the tool subprocess is launched.

        Args:
            tool: Tool name
            arguments: Tool parameters
            cache_mode: Cache execution mode ("normal", "no_cache", "refresh")

        Returns:
            MCP-formatted result dict
        """
        scope_validator = None
        if self.engagement_id:
            try:
                from tools.effective_scope import resolve_effective_scope
                from tools.scope_validator import ScopeValidator

                # One resolver decides the effective scope (engagement record,
                # declared allowlist, explicit unscoped override, deny-all or an
                # unreachable authority) and the validator enforces exactly that
                # answer. Re-deriving the environment fallback here would let the
                # execution path disagree with the authorization reference that
                # was recorded when the run started.
                effective = resolve_effective_scope(self.engagement_id)
                # With an allowlist (recorded or declared) the bridge enforces it
                # through the same resolved view the record is fingerprinted from.
                # With nothing configured the bridge stays out of the way exactly
                # as before; the MCP server's own call_tool entry point remains
                # fail-closed for those runs.
                if effective.scope["domains"] or effective.scope["ipRanges"]:
                    scope_validator = ScopeValidator(
                        self.engagement_id, effective.scope, scope_resolved=True
                    )
            except Exception as e:
                logger.warning(
                    "Could not create scope validator for engagement %s: %s",
                    self.engagement_id,
                    e,
                )

        slog = ScanLogger("mcp_bridge", engagement_id=self.engagement_id or "")
        slog.tool_start(f"mcp_call:{tool}")
        result = self.mcp.call_tool(
            tool,
            arguments or {},
            cache_mode=cache_mode,
            engagement_id=self.engagement_id,
            scope_validator=scope_validator,
        )
        slog.tool_complete(f"mcp_call:{tool}")
        return result

    def call_via_runner(
        self,
        tool: str,
        args: list[str],
        timeout: int = None,
        cache_mode: str | None = None,
    ) -> UnifiedToolResult:
        """Call a tool via the existing ToolRunner.

        Gap 4.4: cache_mode is forwarded to tool_runner.run() to control
        whether tool outputs are cached/retrieved from cache.

        Args:
            tool: Tool name
            args: CLI arguments
            timeout: Execution timeout in seconds
            cache_mode: Cache execution mode ("normal", "no_cache", "refresh")

        Returns:
            UnifiedToolResult
        """
        timeout = timeout or 300
        from cache import CacheMode
        _cm = CacheMode(cache_mode) if cache_mode else CacheMode.NORMAL
        return self.tool_runner.run(tool, args, timeout=timeout, cache_mode=_cm)
