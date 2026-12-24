"""Cross-engagement tool outcome memory.

Stores, per technology signature, how each tool performed in past runs:
runs, findings (signal), clean/no-finding results (noise), and inconclusive
or failed executions. The agent uses this to order candidate tools, prefer
tools that produced findings on the same technology, and put noisy tools
last. It is advisory only: it never adds tools, changes scope or bypasses
policy.

The store is a small JSON file under ARGUS_DATA_DIR (or ~/.argus). Set
ARGUS_TOOL_OUTCOME_MEMORY_PATH to relocate it. Failures are swallowed so a
missing or read-only store never blocks an assessment.
"""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
OUTCOMES = ("HIT", "CLEAN", "INCONCLUSIVE", "FAILED")
_MAX_SIGNATURES = 200
_MAX_TOOLS_PER_SIGNATURE = 80


def tech_signature(tech_stack: Iterable[str] | str | None) -> str:
    """Stable key for a technology stack (sorted, lower-case, unique)."""
    if tech_stack is None:
        return "unknown"
    if isinstance(tech_stack, str):
        values = [tech_stack]
    else:
        values = [str(item) for item in tech_stack if str(item or "").strip()]
    cleaned = sorted({item.strip().lower() for item in values if item.strip()})
    return "+".join(cleaned) if cleaned else "unknown"


def default_memory_path() -> Path:
    override = os.getenv("ARGUS_TOOL_OUTCOME_MEMORY_PATH", "").strip()
    if override:
        return Path(override)
    data_dir = os.getenv("ARGUS_DATA_DIR", "").strip()
    base = Path(data_dir) if data_dir else Path.home() / ".argus"
    return base / "tool_outcomes.json"


class ToolOutcomeMemory:
    """Durable, bounded record of tool performance by technology signature."""

    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path) if path is not None else default_memory_path()
        self._lock = threading.RLock()
        self._entries: dict[str, dict[str, dict[str, Any]]] = {}
        self._load()

    # ── persistence ───────────────────────────────────────────────────────
    def _load(self) -> None:
        try:
            if not self.path.exists():
                return
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, ValueError):
            return
        if not isinstance(data, dict):
            return
        entries = data.get("entries")
        if not isinstance(entries, dict):
            return
        for signature, tools in entries.items():
            if not isinstance(tools, dict):
                continue
            clean_tools: dict[str, dict[str, Any]] = {}
            for tool, stats in tools.items():
                if isinstance(stats, dict):
                    clean_tools[str(tool)] = {
                        "runs": int(stats.get("runs", 0) or 0),
                        "hits": int(stats.get("hits", 0) or 0),
                        "clean": int(stats.get("clean", 0) or 0),
                        "noise": int(stats.get("noise", 0) or 0),
                        "inconclusive": int(stats.get("inconclusive", 0) or 0),
                        "failed": int(stats.get("failed", 0) or 0),
                        "last_outcome": str(stats.get("last_outcome", "") or ""),
                        "updated_at": str(stats.get("updated_at", "") or ""),
                    }
            if clean_tools:
                self._entries[str(signature)] = clean_tools

    def _save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "schema_version": SCHEMA_VERSION,
                "updated_at": datetime.now(UTC).isoformat(),
                "entries": self._entries,
            }
            tmp = self.path.with_suffix(self.path.suffix + ".tmp")
            tmp.write_text(
                json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8"
            )
            tmp.replace(self.path)
        except Exception:  # noqa: BLE001 - persistence is best effort
            pass

    # ── recording ─────────────────────────────────────────────────────────
    def record(
        self,
        tech_stack: Iterable[str] | str | None,
        tool: str,
        outcome: str,
        *,
        findings_count: int = 0,
        noise: bool = False,
    ) -> None:
        """Record one execution outcome for (tech signature, tool)."""
        tool_name = str(tool or "").strip()
        if not tool_name:
            return
        normalized = str(outcome or "").strip().upper()
        if normalized not in OUTCOMES:
            if findings_count > 0:
                normalized = "HIT"
            elif normalized in ("ERROR", "TIMEOUT"):
                normalized = "FAILED"
            else:
                normalized = "INCONCLUSIVE"
        signature = tech_signature(tech_stack)
        with self._lock:
            tools = self._entries.setdefault(signature, {})
            stats = tools.setdefault(
                tool_name,
                {
                    "runs": 0,
                    "hits": 0,
                    "clean": 0,
                    "noise": 0,
                    "inconclusive": 0,
                    "failed": 0,
                    "last_outcome": "",
                    "updated_at": "",
                },
            )
            stats["runs"] = int(stats.get("runs", 0)) + 1
            key = {
                "HIT": "hits",
                "CLEAN": "clean",
                "INCONCLUSIVE": "inconclusive",
                "FAILED": "failed",
            }[normalized]
            stats[key] = int(stats.get(key, 0)) + 1
            if noise or (normalized == "CLEAN" and findings_count == 0):
                stats["noise"] = int(stats.get("noise", 0)) + 1
            stats["last_outcome"] = normalized
            stats["updated_at"] = datetime.now(UTC).isoformat()
            # Bound the store so repeated use cannot grow it without limit.
            while len(tools) > _MAX_TOOLS_PER_SIGNATURE:
                oldest = min(
                    tools,
                    key=lambda name: str(tools[name].get("updated_at", "")),
                )
                tools.pop(oldest, None)
            if len(self._entries) > _MAX_SIGNATURES:
                oldest_sig = min(
                    self._entries,
                    key=lambda sig: max(
                        (str(item.get("updated_at", "")) for item in self._entries[sig].values()),
                        default="",
                    ),
                )
                if oldest_sig != signature:
                    self._entries.pop(oldest_sig, None)
            self._save()

    # ── queries ───────────────────────────────────────────────────────────
    def stats_for(
        self, tech_stack: Iterable[str] | str | None, tool: str
    ) -> dict[str, Any] | None:
        with self._lock:
            entry = (
                self._entries.get(tech_signature(tech_stack), {}).get(str(tool))
            )
            return dict(entry) if entry else None

    def signature_entries(
        self, tech_stack: Iterable[str] | str | None
    ) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {
                tool: dict(stats)
                for tool, stats in self._entries.get(
                    tech_signature(tech_stack), {}
                ).items()
            }

    def rank_tools(
        self,
        tech_stack: Iterable[str] | str | None,
        tool_names: Iterable[str],
    ) -> list[str]:
        """Return ``tool_names`` ordered by past signal on this tech stack.

        Tools with findings stay ahead of unknown tools; tools with more clean
        (no-finding) runs than hits move behind them. Ties keep the caller's
        original order, so the deterministic phase order is preserved when
        there is no evidence.
        """
        names = [str(name) for name in tool_names if str(name or "").strip()]
        entries = self.signature_entries(tech_stack)
        if not entries:
            return names

        def score(name: str) -> tuple[int, int]:
            stats = entries.get(name)
            if not stats:
                return (0, 0)
            hits = int(stats.get("hits", 0))
            clean = int(stats.get("clean", 0))
            runs = int(stats.get("runs", 0))
            if hits > clean:
                # Proven signal: prefer tools that found real issues before.
                return (2, hits - clean)
            if clean > hits and runs > 0:
                # Noisy on this stack: put behind unknown tools.
                return (-1, clean - hits)
            return (0, 0)

        indexed = list(enumerate(names))
        indexed.sort(key=lambda pair: (-score(pair[1])[0], -score(pair[1])[1], pair[0]))
        return [name for _, name in indexed]

    def noisy_tools(
        self, tech_stack: Iterable[str] | str | None, *, limit: int = 5
    ) -> list[str]:
        entries = self.signature_entries(tech_stack)
        noisy = [
            (name, int(stats.get("clean", 0)))
            for name, stats in entries.items()
            if int(stats.get("clean", 0)) > int(stats.get("hits", 0))
            and int(stats.get("clean", 0)) >= 2
        ]
        noisy.sort(key=lambda item: (-item[1], item[0]))
        return [name for name, _ in noisy[:limit]]

    def productive_tools(
        self, tech_stack: Iterable[str] | str | None, *, limit: int = 5
    ) -> list[str]:
        entries = self.signature_entries(tech_stack)
        productive = [
            (name, int(stats.get("hits", 0)))
            for name, stats in entries.items()
            if int(stats.get("hits", 0)) > 0
        ]
        productive.sort(key=lambda item: (-item[1], item[0]))
        return [name for name, _ in productive[:limit]]

    def guidance(
        self, tech_stack: Iterable[str] | str | None, *, limit: int = 8
    ) -> str:
        """Compact prompt block with real past tool outcomes for this stack."""
        entries = self.signature_entries(tech_stack)
        if not entries:
            return ""
        signature = tech_signature(tech_stack)
        ordered = sorted(
            entries.items(),
            key=lambda item: (
                -(int(item[1].get("hits", 0))),
                int(item[1].get("clean", 0)),
                item[0],
            ),
        )[:limit]
        lines = [
            "=== CROSS-ENGAGEMENT TOOL OUTCOMES ===",
            f"Past runs on technology signature '{signature}':",
        ]
        for name, stats in ordered:
            hits = int(stats.get("hits", 0))
            clean = int(stats.get("clean", 0))
            runs = int(stats.get("runs", 0))
            label = "signal" if hits > clean else ("noisy" if clean > hits else "mixed")
            lines.append(
                f"  - {name}: {runs} run(s), findings={hits}, "
                f"noise={int(stats.get('noise', clean))}, "
                f"inconclusive={int(stats.get('inconclusive', 0))}, "
                f"failed={int(stats.get('failed', 0))} [{label}]"
            )
        lines.append(
            "Order candidates by this evidence where it fits: prefer [signal] "
            "tools, put [noisy] tools last."
        )
        text = "\n".join(lines)
        return text[:1200]


_default_memory: ToolOutcomeMemory | None = None
_default_lock = threading.Lock()


def get_tool_outcome_memory() -> ToolOutcomeMemory:
    global _default_memory
    if _default_memory is None:
        with _default_lock:
            if _default_memory is None:
                _default_memory = ToolOutcomeMemory()
    return _default_memory


def reset_tool_outcome_memory() -> None:
    global _default_memory
    with _default_lock:
        _default_memory = None
