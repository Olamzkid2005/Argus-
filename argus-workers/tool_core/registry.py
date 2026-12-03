"""
tool_core/registry.py — ToolRegistry

Central registry for tool discovery and availability checking.

- Resolves binaries through ``tools.tool_utils`` (the one resolver)
- Caches results with TTL, invalidated when the search path changes
- Reports availability for all consumers
- Provides tool metadata from ``ToolDefinition`` fields

Singleton pattern: one instance per worker process.
"""

from __future__ import annotations

import logging
import time

from tool_core.config.models import ToolMetadata

logger = logging.getLogger(__name__)


class ToolRegistry:
    """
    Central registry for tool discovery and availability checking.

    Usage::

        registry = ToolRegistry()
        if registry.is_available("nuclei"):
            path = registry.resolve("nuclei")
            # ...
    """

    def __init__(self) -> None:
        self._cache: dict[str, str | None] = {}
        self._last_scan: float = 0.0
        self._scan_interval: int = 300  # rescans PATH every 5 min
        self._search_path: str | None = None

    # ── Public API ───────────────────────────────────────────────────

    def is_available(self, tool_name: str) -> bool:
        """Check if *tool_name* resolves through the shared tool resolver."""
        self._maybe_rescan()
        if tool_name not in self._cache:
            self._cache[tool_name] = self._resolve(tool_name)
        return self._cache[tool_name] is not None

    def resolve(self, tool_name: str) -> str | None:
        """Resolve full path to *tool_name* binary, or ``None``."""
        self._maybe_rescan()
        cached = self._cache.get(tool_name)
        if cached is not None:
            return cached
        resolved = self._resolve(tool_name)
        self._cache[tool_name] = resolved
        return resolved

    def available_tools(self) -> list[str]:
        """Return list of all currently available tool names."""
        self._maybe_rescan()
        return [name for name, path in self._cache.items() if path is not None]

    def scan_path(self) -> None:
        """Force a rescan of PATH and known locations for all registered tools."""
        self._cache.clear()
        self._search_path = _search_path()
        self._last_scan = time.time()
        # Register tools from tool_definitions to populate cache
        try:
            from tool_definitions import TOOLS

            for name in TOOLS:
                self._cache[name] = self._resolve(name)
        except ImportError:
            pass

    def register_from_definition(self, tool_name: str) -> None:
        """Register a single tool from ``tool_definitions.TOOLS``."""
        try:
            from tool_definitions import TOOLS

            if tool_name in TOOLS:
                self._cache[tool_name] = self._resolve(tool_name)
        except ImportError:
            pass

    def get_metadata(self, tool_name: str) -> ToolMetadata | None:
        """Get metadata for *tool_name* from ``tool_definitions.py``."""
        try:
            from tool_definitions import TOOLS

            tool = TOOLS.get(tool_name)
            if tool and hasattr(tool, "metadata"):
                return tool.metadata
        except ImportError:
            pass
        return None

    # ── Internal helpers ─────────────────────────────────────────────

    def _maybe_rescan(self) -> None:
        """Rescan if the search path changed or the scan interval elapsed.

        Cached answers are only valid for the search path that produced them.
        A resolution taken while ``PATH`` or ``ARGUS_EXTRA_PATH`` was different
        must not outlive the change, so a new augmented PATH invalidates the
        cache immediately instead of waiting for the interval (which used to
        keep reporting a shadowed tool as available long after the operator
        fixed PATH).
        """
        now = time.time()
        current_path = _search_path()
        path_changed = current_path != self._search_path
        interval_elapsed = (now - self._last_scan) > self._scan_interval
        if not path_changed and not interval_elapsed:
            return
        if path_changed:
            self._cache.clear()
        self._search_path = current_path
        self._last_scan = now
        self._refresh_from_path()

    def _refresh_from_path(self) -> None:
        """Refresh cache by resolving all known tool names."""
        try:
            from tool_definitions import TOOLS

            for name in TOOLS:
                if name not in self._cache:
                    self._cache[name] = self._resolve(name)
        except ImportError:
            pass

    def _resolve(self, tool_name: str) -> str | None:
        """Resolve a single tool binary through the shared resolver.

        A private ``shutil.which`` against a locally built PATH used to answer
        this question here, so the registry could hand back ``venv/bin/httpx``
        (the Python HTTPX CLI) for a native-only tool the runner then refused.
        Delegating to ``tools.tool_utils.resolve_tool_binary`` means the
        registry, the startup guard, preflight, health checks and execution all
        share one search path and one shadowing rule.
        """
        from tools.tool_utils import resolve_tool_binary

        return resolve_tool_binary(tool_name)


def _search_path() -> str:
    """Return the shared augmented PATH.

    Imported at call time (as ``tool_definitions`` is) so importing
    ``tool_core`` does not require the worker package on ``sys.path``.
    """
    from tools.tool_utils import get_augmented_path

    return get_augmented_path()
