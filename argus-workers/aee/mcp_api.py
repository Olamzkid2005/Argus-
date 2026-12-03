"""MCP transport adapters for AEE.

The tools are registered as first-class MCP methods (``aee_*``) and are also
reachable through the existing ``call_tool`` route by name. They are not added
to the planner's tool list: AEE execution is an agent capability, not another
vulnerability scanner to schedule.
"""

from __future__ import annotations

import inspect
import json
from collections.abc import Callable
from typing import Any

from .agent_tools import TOOL_NAMES, build_aee_tools

AEE_TOOL_NAMES = frozenset(TOOL_NAMES)


def _tool_functions() -> dict[str, Callable[..., Any]]:
    return {name: fn for name, (fn, _meta) in build_aee_tools().items()}


def _filtered_kwargs(fn: Callable[..., Any], params: dict[str, Any]) -> dict[str, Any]:
    allowed = set(inspect.signature(fn).parameters)
    return {key: value for key, value in params.items() if key in allowed}


def dispatch_aee_tool(name: str, params: dict[str, Any] | None = None) -> dict:
    """Run one AEE tool and return an MCP-shaped result."""
    fn = _tool_functions().get(name)
    if fn is None:
        return {
            "content": [{"type": "text", "text": f"Unknown AEE tool: {name}"}],
            "isError": True,
            "meta": {"tool": name, "success": False},
        }
    try:
        result = fn(**_filtered_kwargs(fn, params or {}))
    except Exception as exc:  # noqa: BLE001 - surfaced as an MCP error
        return {
            "content": [{"type": "text", "text": f"{name} failed: {exc}"}],
            "isError": True,
            "meta": {"tool": name, "success": False},
        }
    meta: dict[str, Any] = {"tool": name, "success": bool(result.success)}
    if result.output:
        try:
            meta["data"] = json.loads(result.output)
        except (TypeError, ValueError):
            meta["data"] = {"output": result.output}
    return {
        "content": [
            {"type": "text", "text": result.output or result.error or ""}
        ],
        "isError": not result.success,
        "meta": meta,
    }


def aee_mcp_handlers() -> dict[str, Callable[[dict], dict]]:
    """Handlers keyed by transport method name, for ``transport.register``."""

    def make_handler(tool_name: str) -> Callable[[dict], dict]:
        def handle(params: dict) -> dict:
            return dispatch_aee_tool(tool_name, params or {})

        return handle

    return {name: make_handler(name) for name in TOOL_NAMES}
