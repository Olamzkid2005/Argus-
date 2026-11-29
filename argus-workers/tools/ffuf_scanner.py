"""
FfufScanner — Web fuzzing for directory/parameter discovery via ToolRunner + FfufParser.

Wraps the ``ffuf`` binary tool execution and output parsing into an
``AbstractTool`` that returns a ``UnifiedToolResult`` with standardized
findings.

Usage::

    scanner = FfufScanner()
    result = scanner.execute(ToolContext(target="https://example.com/FUZZ"))
    for f in result.findings:
        print(f["type"], f["endpoint"])
"""

from __future__ import annotations

import logging
import os
import tempfile

from parsers.parsers.ffuf import FfufParser
from tool_core.base import AbstractTool, ToolContext
from tool_core.result import ToolStatus, UnifiedToolResult
from tools.tool_runner import ToolRunner
from utils.logging_utils import ScanLogger

logger = logging.getLogger(__name__)


def _read_output_file(path: str) -> str:
    """Best-effort read of ffuf's -o JSON (partial when -maxtime stopped it)."""
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return ""


class FfufScanner(AbstractTool):
    """
    Web fuzzing for directory/parameter discovery using the ``ffuf`` binary.

    Runs ffuf with ``-json`` output via ``ToolRunner``, then parses the
    JSON result with ``FfufParser`` to produce standardized
    ``DIRECTORY_FOUND`` findings.
    """

    tool_name: str = "ffuf"

    # Built-in wordlist paths (configurable via env)
    WORDLIST_MAP = {
        "passive": "common.txt",
        "normal": "common.txt",
        "aggressive": "extended.txt",
    }

    def __init__(self, tool_runner: ToolRunner | None = None) -> None:
        self._tool_runner = tool_runner or ToolRunner()

    @staticmethod
    def _get_wordlist_path(name: str) -> str:
        """Resolve path to a wordlist file."""
        try:
            from tools.tool_cache import get_wordlist_path  # type: ignore[attr-defined]

            return get_wordlist_path(name)
        except ImportError:
            # Fallback: look in common locations
            import os

            for base in (
                # The repo's own wordlists travel with the checkout, so a
                # fresh clone works without system wordlist packages.
                os.path.join(os.path.dirname(os.path.dirname(__file__)), "wordlists"),
                "/usr/share/wordlists",
                "/usr/share/ffuf",
                os.path.expanduser("~/wordlists"),
            ):
                candidate = os.path.join(base, name)
                if os.path.isfile(candidate):
                    return candidate
            return name

    def execute(self, ctx: ToolContext) -> UnifiedToolResult:
        target = ctx.target
        timeout = ctx.timeout or 300
        aggressiveness = ctx.aggressiveness or "normal"

        slog = ScanLogger(self.tool_name)

        result = UnifiedToolResult(
            tool_name=self.tool_name,
            target=target,
        )

        wordlist_name = self.WORDLIST_MAP.get(aggressiveness, "common.txt")
        wordlist_path = self._get_wordlist_path(wordlist_name)

        slog.tool_start("ffuf", [target])

        # Bound ffuf's own runtime just inside our timeout and capture results
        # to a file: against a throttled target (e.g. ~10 req/s observed on a
        # Heroku-hosted app) a full wordlist outruns any sane tool budget, and
        # without -o the kill discards everything found so far. -maxtime makes
        # ffuf stop itself and still emit the partial result set.
        scan_budget = max(int(timeout) - 20, 30)
        out_fd, out_path = tempfile.mkstemp(prefix="ffuf-", suffix=".json")
        os.close(out_fd)
        args = [
            "-u", target,
            "-w", wordlist_path,
            "-json",
            "-o", out_path,
            "-maxtime", str(scan_budget),
        ]
        if aggressiveness == "aggressive":
            args.extend(["-t", "100", "-mc", "all"])
        elif aggressiveness == "high":
            args.extend(["-t", "50"])

        try:
            tool_result = self._tool_runner.run("ffuf", args, timeout=timeout)

            if not tool_result.success:
                if tool_result.status == ToolStatus.TIMEOUT:
                    # ffuf may time out on large wordlists — return partial results if any
                    partial_stdout = tool_result.stdout or _read_output_file(out_path)
                    if not partial_stdout:
                        slog.tool_complete("ffuf", success=False)
                        result.status = ToolStatus.TIMEOUT
                        result.error_message = (
                            tool_result.error_message
                            or f"ffuf exceeded its {scan_budget}s scan budget "
                            "with no results recorded"
                        )
                        result.mark_finished()
                        return result
                    parsed = FfufParser().parse(partial_stdout)
                    for finding in parsed:
                        finding["source_tool"] = self.tool_name
                        finding["partial"] = True
                    result.findings = parsed
                    result.status = ToolStatus.SUCCESS
                    slog.tool_complete(
                        "ffuf", success=True, findings=len(parsed)
                    )
                    result.mark_finished()
                    return result

                else:
                    slog.tool_complete("ffuf", success=False)
                    result.status = ToolStatus.NONZERO_EXIT
                    result.stderr = tool_result.stderr
                    result.error_message = tool_result.error_message or "ffuf failed"
                    result.mark_finished()
                    return result

            # Parse stdout JSON (fall back to the -o file if stdout is empty)
            parsed = FfufParser().parse(tool_result.stdout or _read_output_file(out_path))

            for finding in parsed:
                finding["source_tool"] = self.tool_name
            result.findings = parsed
            result.status = ToolStatus.SUCCESS
            slog.tool_complete("ffuf", success=True, findings=len(parsed))

        except Exception as e:
            logger.warning("FfufScanner failed for %s: %s", target, e)
            result.status = ToolStatus.EXCEPTION
            result.error_message = str(e)

        finally:
            try:
                os.unlink(out_path)
            except OSError:
                pass

        result.mark_finished()
        return result
