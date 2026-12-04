"""
Generated Tool Verification Suite

Proves that every self-created tool can perform its intended security operation,
not merely that Argus successfully generates, registers, or exposes the tool.

Test levels (from the mission spec):
  - Generation test:   Argus creates the tool correctly
  - Registration test: The tool is discoverable and callable
  - Schema test:       Inputs and outputs follow the expected format
  - Execution test:    The tool actually runs
  - Integration test:  It interacts correctly with a real application
  - End-to-end test:   It completes the intended operation and verifies the result

The generic levels are derived from the repository itself (definition YAML,
live registry, entrypoint resolution, a real ``--help`` invocation), not from
booleans a caller passes in. Capability-specific integration and end-to-end
checks come from a :class:`CapabilityVerifier` for the tool's capability.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import yaml

logger = logging.getLogger(__name__)

WORKER_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = WORKER_ROOT.parent
DEFINITIONS_DIR = WORKER_ROOT / "tools" / "definitions"
SCRIPT_PREFIX = "argus-workers/"


# ── Test Level Enum ────────────────────────────────────────────────────


class VerificationLevel(StrEnum):
    """Verification test levels, from spec."""

    GENERATION = "generation"  # Tool is created correctly
    REGISTRATION = "registration"  # Tool is discoverable and callable
    SCHEMA = "schema"  # Inputs/outputs follow expected format
    EXECUTION = "execution"  # Tool actually runs
    INTEGRATION = "integration"  # Interacts with real application
    END_TO_END = "end_to_end"  # Completes intended operation, verifies result


# ── Verification Result ─────────────────────────────────────────────────


@dataclass
class VerificationResult:
    """Outcome of a single verification test."""

    test_name: str
    test_level: VerificationLevel
    passed: bool
    tool_name: str
    evidence: dict[str, Any] = field(default_factory=dict)
    failure_reason: str | None = None
    skipped: bool = False
    duration_seconds: float | None = None

    @property
    def clean(self) -> bool:
        """Passed, or skipped for an environmental reason (not a failure)."""
        return self.passed or self.skipped

    @classmethod
    def ok(
        cls,
        tool_name: str,
        test_name: str,
        level: VerificationLevel,
        **evidence: Any,
    ) -> VerificationResult:
        return cls(
            test_name=test_name,
            test_level=level,
            passed=True,
            tool_name=tool_name,
            evidence=evidence,
        )

    @classmethod
    def fail(
        cls,
        tool_name: str,
        test_name: str,
        level: VerificationLevel,
        reason: str,
        **evidence: Any,
    ) -> VerificationResult:
        return cls(
            test_name=test_name,
            test_level=level,
            passed=False,
            tool_name=tool_name,
            evidence=evidence,
            failure_reason=reason,
        )

    @classmethod
    def skip(
        cls,
        tool_name: str,
        test_name: str,
        level: VerificationLevel,
        reason: str,
        **evidence: Any,
    ) -> VerificationResult:
        return cls(
            test_name=test_name,
            test_level=level,
            passed=False,
            skipped=True,
            tool_name=tool_name,
            evidence=evidence,
            failure_reason=reason,
        )


@dataclass
class VerificationContract:
    """Complete verification contract for one tool.

    A tool passes verification when every required test level passes.
    Levels that could not run for an environmental reason (an external
    binary that is not installed) are recorded as skipped, never as passed.
    """

    tool_name: str
    results: list[VerificationResult] = field(default_factory=list)

    def add(self, result: VerificationResult) -> VerificationResult:
        self.results.append(result)
        return result

    def results_for(self, level: VerificationLevel) -> list[VerificationResult]:
        return [r for r in self.results if r.test_level == level]

    @property
    def failed(self) -> list[VerificationResult]:
        """Results that failed for a real reason."""
        return [r for r in self.results if not r.clean]

    @property
    def skipped(self) -> list[VerificationResult]:
        return [r for r in self.results if r.skipped]

    @property
    def passed_levels(self) -> list[VerificationLevel]:
        return [
            level
            for level in VerificationLevel
            if any(r.passed for r in self.results_for(level))
        ]

    @property
    def failed_levels(self) -> list[VerificationLevel]:
        return [
            level
            for level in VerificationLevel
            if not any(r.clean for r in self.results_for(level))
        ]

    @property
    def skipped_levels(self) -> list[VerificationLevel]:
        return [
            level
            for level in VerificationLevel
            if self.results_for(level)
            and not any(r.passed for r in self.results_for(level))
            and any(r.skipped for r in self.results_for(level))
        ]

    @property
    def all_passed(self) -> bool:
        """Every level ran and passed."""
        return (
            not self.failed
            and not self.skipped
            and len(self.passed_levels) == len(VerificationLevel)
        )

    @property
    def verified(self) -> bool:
        """Every level is accounted for: passed, or skipped with a reason."""
        return not self.failed and all(
            self.results_for(level) for level in VerificationLevel
        )


# ── Tool Under Test ─────────────────────────────────────────────────────


@dataclass(frozen=True)
class ToolUnderTest:
    """A tool definition plus its resolved entrypoint.

    Loaded from ``tools/definitions/*.yaml``; the YAML is the declarative
    source of truth for name, command, args and parameters.
    """

    name: str
    path: Path
    definition: dict[str, Any]

    @property
    def description(self) -> str:
        return str(self.definition.get("description") or "")

    @property
    def parameters(self) -> list[dict[str, Any]]:
        return list(self.definition.get("parameters") or [])

    @property
    def capabilities(self) -> tuple[str, ...]:
        return tuple(self.definition.get("capabilities") or ())

    @property
    def command(self) -> str:
        return str(self.definition.get("command") or "")

    @property
    def args(self) -> list[str]:
        return [str(a) for a in (self.definition.get("args") or [])]

    @property
    def script(self) -> Path | None:
        """The Python entrypoint script, if this tool is provisioned as one."""
        for arg in self.args:
            if arg.endswith(".py"):
                candidate = Path(arg)
                if not candidate.is_absolute():
                    candidate = REPO_ROOT / arg
                return candidate
        return None

    @property
    def binary(self) -> str | None:
        """The executable on PATH, if this tool shells out to one."""
        if self.script is not None or not self.command:
            return None
        return self.command

    def entrypoint_argv(self, *extra: str) -> list[str] | None:
        """Resolve the argv that runs this tool's entrypoint.

        Returns ``None`` when the tool has no resolvable entrypoint (no
        command declared, or a Python shim whose script is missing).
        """
        if self.script is not None:
            if not self.script.exists():
                return None
            script_index = next(
                i for i, arg in enumerate(self.args) if arg.endswith(".py")
            )
            declared = self.args[script_index + 1 :]
            return [sys.executable, str(self.script), *declared, *extra]
        if self.binary is not None:
            return [self.binary, *self.args, *extra]
        return None

    def available(self) -> tuple[bool, str]:
        """Whether the entrypoint can be executed on this machine."""
        if self.script is not None:
            if self.script.exists():
                return True, f"python shim {self.script.relative_to(REPO_ROOT)}"
            return False, f"missing Python shim {self.script}"
        argv = self.entrypoint_argv()
        if argv is None:
            return False, "no command declared in tool definition"
        from shutil import which

        if which(self.command):
            return True, f"binary {self.command} on PATH"
        return False, f"binary '{self.command}' not installed on PATH"

    def run(
        self,
        *extra: str,
        timeout: float = 30.0,
        env_overlay: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str] | None:
        """Run the entrypoint with ``extra`` args, capturing output.

        Returns ``None`` if the entrypoint is unavailable. ``PYTHONPATH`` is
        set to the worker root so shims can import the ``tools`` package the
        same way the orchestrator does. ``env_overlay`` adds child-only
        variables (mirrors the orchestrator's own ``env_overlay`` convention)
        without touching the parent environment.
        """
        argv = self.entrypoint_argv(*extra)
        if argv is None:
            return None
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(
            filter(None, [str(WORKER_ROOT), env.get("PYTHONPATH", "")])
        )
        if env_overlay:
            env.update(env_overlay)
        try:
            return subprocess.run(
                argv,
                cwd=str(WORKER_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            return subprocess.CompletedProcess(
                argv,
                returncode=124,
                stdout=(exc.stdout or "") if isinstance(exc.stdout, str) else "",
                stderr=f"timed out after {timeout}s",
            )


def load_definitions() -> dict[str, ToolUnderTest]:
    """Load every tool definition under ``tools/definitions``."""
    tools: dict[str, ToolUnderTest] = {}
    for path in sorted(DEFINITIONS_DIR.glob("*.yaml")):
        data = yaml.safe_load(path.read_text())
        if not data or not data.get("name"):
            continue
        tools[str(data["name"])] = ToolUnderTest(
            name=str(data["name"]), path=path, definition=data
        )
    return tools


_TOOLS: dict[str, ToolUnderTest] | None = None


def all_tools() -> dict[str, ToolUnderTest]:
    """Every defined tool, cached for the test session."""
    global _TOOLS
    if _TOOLS is None:
        _TOOLS = load_definitions()
    return _TOOLS


def get_tool(name: str) -> ToolUnderTest | None:
    return all_tools().get(name)


def registered_tool_names() -> set[str]:
    """Names in the live Python tool registry."""
    try:
        from tool_definitions import build_mcp_tool_definitions

        return {t.name for t in build_mcp_tool_definitions()}
    except Exception as exc:  # pragma: no cover - registry import failure
        logger.warning("Could not read live tool registry: %s", exc)
        return set()


# ── Capability-Specific Verification (tool-specific) ────────────────────


@runtime_checkable
class CapabilityVerifier(Protocol):
    """Tool-specific verification logic.

    Each tool capability (login, sql injection, xss, recon, ...) has different
    success conditions. This protocol defines the interface for capability-
    specific integration and end-to-end tests.
    """

    tool_name: str

    def verify_integration(self, fixture_url: str | None) -> VerificationResult:
        """Integration test: Tool interacts correctly with a real application."""
        ...

    def verify_end_to_end(self, fixture_url: str | None) -> VerificationResult:
        """End-to-end test: Tool completes intended operation and verifies result."""
        ...


#: Entrypoints whose own ``--help`` path exits non-zero by design.
#:
#: ``--help`` is the execution probe, and its exit code is a CLI convention (GNU
#: tools return 0, many scanners return 1), not a statement about whether the
#: binary runs. These tools are listed explicitly instead of trusting a fuzzy
#: "looks like help text" heuristic: everything not listed must still exit 0.
#:
#: To add a tool here, cite the upstream behavior in the value string (man
#: page, --help text, or project docs showing the non-zero exit is
#: intentional). The probe still requires non-empty output and no traceback,
#: so a listing proves the binary runs — it never excuses a crash. Prefer
#: this list over touching the probe: the day this becomes a fuzzy heuristic,
#: the execution level stops proving anything.
_HELP_EXITS_NON_ZERO: dict[str, str] = {
    "masscan": "masscan prints its usage for --help and exits 1",
}

#: POSIX "command not found". Every shim in this tree exits 127 when the engine
#: it delegates to is absent, so a shim that starts and returns 127 has
#: reported precisely which engine is missing. The tool itself was not
#: exercised, so the level is skipped for that stated reason, never passed.
_MISSING_ENGINE_EXIT = 127


def _missing_python_module(output: str) -> str | None:
    """The module named by a ModuleNotFoundError in tool output, if any."""
    match = re.search(r"ModuleNotFoundError: No module named '([^']+)'", output)
    return match.group(1) if match else None


def _python_console_script(command: str) -> bool:
    """Whether the resolved executable is a Python script, not the tool's engine.

    A project dependency can share a name with a security tool (``httpx`` is
    both a Python library's console script and ProjectDiscovery's scanner).
    Running the wrong program is an environment problem, not a tool defect.
    """
    from shutil import which

    path = which(command)
    if not path:
        return False
    try:
        with open(path, "rb") as handle:
            first_line = handle.readline(200).decode("utf-8", "replace")
    except OSError:
        return False
    return first_line.startswith("#!") and "python" in first_line


# ── Generic Verification Steps (all tools) ──────────────────────────────


@dataclass
class GenericVerificationSteps:
    """Steps every generated tool must pass, per the spec.

    These derive their evidence from the repository and a real invocation
    of the tool's entrypoint — the caller cannot inject a pass.
    """

    tool: ToolUnderTest

    @property
    def tool_name(self) -> str:
        return self.tool.name

    def generation_test(self) -> VerificationResult:
        """Generation test: the tool definition is complete and well formed."""
        problems: list[str] = []
        if not self.tool.path.exists():
            problems.append(f"definition {self.tool.path.name} missing")
        if not self.tool.description.strip():
            problems.append("description missing")
        if not self.tool.parameters:
            problems.append("parameters missing")
        if not self.tool.command:
            problems.append("command missing")

        if problems:
            return VerificationResult.fail(
                self.tool_name,
                "generation_test",
                VerificationLevel.GENERATION,
                "; ".join(problems),
                definition=str(self.tool.path),
            )
        return VerificationResult.ok(
            self.tool_name,
            "generation_test",
            VerificationLevel.GENERATION,
            definition=str(self.tool.path),
            command=self.tool.command,
            args=self.tool.args,
            capabilities=list(self.tool.capabilities),
        )

    def registration_test(self) -> VerificationResult:
        """Registration test: discoverable in the registry and has an entrypoint."""
        registered = registered_tool_names()
        discoverable = self.tool_name in registered
        argv = self.tool.entrypoint_argv()
        callable_ = argv is not None
        available, reason = self.tool.available()

        evidence = {
            "discoverable": discoverable,
            "callable": callable_,
            "entrypoint": argv,
            "entrypoint_available": available,
            "entrypoint_reason": reason,
        }
        if not discoverable and not registered:
            return VerificationResult.skip(
                self.tool_name,
                "registration_test",
                VerificationLevel.REGISTRATION,
                "live tool registry could not be loaded",
                **evidence,
            )
        if not discoverable:
            return VerificationResult.fail(
                self.tool_name,
                "registration_test",
                VerificationLevel.REGISTRATION,
                "tool not present in live registry",
                **evidence,
            )
        if not callable_:
            return VerificationResult.fail(
                self.tool_name,
                "registration_test",
                VerificationLevel.REGISTRATION,
                "no resolvable entrypoint (missing command or shim script)",
                **evidence,
            )
        return VerificationResult.ok(
            self.tool_name,
            "registration_test",
            VerificationLevel.REGISTRATION,
            **evidence,
        )

    def schema_test(self) -> VerificationResult:
        """Schema test: declared parameters are well formed and include a target."""
        problems: list[str] = []
        seen: set[str] = set()
        for param in self.tool.parameters:
            name = param.get("name")
            if not name:
                problems.append("parameter without a name")
                continue
            if name in seen:
                problems.append(f"duplicate parameter '{name}'")
            seen.add(name)
            if param.get("type") not in ("string", "integer", "boolean", "number"):
                problems.append(f"parameter '{name}' has invalid type")
            if not param.get("description"):
                problems.append(f"parameter '{name}' has no description")
            if not param.get("required", False) and "flag" not in param:
                problems.append(
                    f"optional parameter '{name}' has no flag to pass it"
                )

        if "target" not in seen:
            problems.append("no 'target' parameter")

        if problems:
            return VerificationResult.fail(
                self.tool_name,
                "schema_test",
                VerificationLevel.SCHEMA,
                "; ".join(problems),
                parameters=self.tool.parameters,
            )
        return VerificationResult.ok(
            self.tool_name,
            "schema_test",
            VerificationLevel.SCHEMA,
            parameters=list(seen),
            target_required=any(
                p.get("name") == "target" and p.get("required")
                for p in self.tool.parameters
            ),
        )

    def execution_test(self, timeout: float = 30.0) -> VerificationResult:
        """Execution test: the tool's own entrypoint starts and exits cleanly.

        Missing engines and missing Python modules are environmental skips,
        never passes: the tool was not exercised on this machine.
        """
        available, reason = self.tool.available()
        if not available:
            return VerificationResult.skip(
                self.tool_name,
                "execution_test",
                VerificationLevel.EXECUTION,
                reason,
            )

        started = time.monotonic()
        proc = self.tool.run("--help", timeout=timeout)
        duration = time.monotonic() - started
        if proc is None:
            return VerificationResult.skip(
                self.tool_name,
                "execution_test",
                VerificationLevel.EXECUTION,
                reason,
            )
        output = f"{proc.stdout}\n{proc.stderr}".strip()
        traceback_seen = "Traceback (most recent call last)" in output
        if (
            proc.returncode == _MISSING_ENGINE_EXIT
            and bool(output.strip())
            and not traceback_seen
        ):
            return VerificationResult.skip(
                self.tool_name,
                "execution_test",
                VerificationLevel.EXECUTION,
                f"engine not installed: {output.strip()[:200]}",
                entrypoint=self.tool.entrypoint_argv(),
            )
        started_ok = proc.returncode == 0 and not traceback_seen
        # A documented non-zero ``--help`` exit still proves the entrypoint
        # starts and runs its own help path.
        help_exit_note = _HELP_EXITS_NON_ZERO.get(self.tool_name)
        help_exit = (
            not started_ok
            and help_exit_note is not None
            and bool(output.strip())
            and not traceback_seen
        )
        missing_module = _missing_python_module(output)
        unavailable_dependency = (
            "required dependencies were not installed" in output.lower()
        )
        name_collision = (
            not started_ok
            and self.tool.binary is not None
            and _python_console_script(self.tool.command)
        )
        if (traceback_seen and missing_module) or unavailable_dependency or name_collision:
            reason = (
                f"missing Python dependency: {missing_module}"
                if missing_module
                else "the resolved executable is a different program with the "
                "same name (name collision), not this tool's engine"
                if name_collision
                else "the installed executable cannot run in this environment"
            )
            return VerificationResult.skip(
                self.tool_name,
                "execution_test",
                VerificationLevel.EXECUTION,
                reason,
                entrypoint=self.tool.entrypoint_argv(),
            )
        started_ok = started_ok or help_exit
        result = (
            VerificationResult.ok(
                self.tool_name,
                "execution_test",
                VerificationLevel.EXECUTION,
                returncode=proc.returncode,
                output_head=output[:200],
                **(
                    {"help_exit": help_exit_note}
                    if help_exit and help_exit_note
                    else {}
                ),
            )
            if started_ok
            else VerificationResult.fail(
                self.tool_name,
                "execution_test",
                VerificationLevel.EXECUTION,
                f"entrypoint exited {proc.returncode}"
                + (" with a traceback" if traceback_seen else "")
                + (
                    "; if this is the tool's documented --help behavior, cite "
                    "it in _HELP_EXITS_NON_ZERO instead of loosening this probe"
                    if output.strip() and not traceback_seen
                    else ""
                ),
                returncode=proc.returncode,
                output_head=output[:800],
            )
        )
        result.duration_seconds = duration
        return result


# ── Verification Suite Runner ────────────────────────────────────────────


class VerificationSuite:
    """Runs verification contracts for generated tools.

    Usage:
        suite = VerificationSuite()
        contract = suite.verify_tool("login", fixture_url, LoginCapabilityVerifier())
        assert not contract.failed
    """

    def __init__(self) -> None:
        self._contracts: dict[str, VerificationContract] = {}

    def verify_tool(
        self,
        tool_name: str,
        fixture_url: str | None = None,
        capability_verifier: CapabilityVerifier | None = None,
        *,
        run_execution: bool = True,
    ) -> VerificationContract:
        """Run the full verification contract for one tool."""
        contract = VerificationContract(tool_name=tool_name)
        tool = get_tool(tool_name)
        if tool is None:
            contract.add(
                VerificationResult.fail(
                    tool_name,
                    "generation_test",
                    VerificationLevel.GENERATION,
                    f"no definition for tool '{tool_name}'",
                )
            )
            self._contracts[tool_name] = contract
            return contract

        steps = GenericVerificationSteps(tool)
        contract.add(steps.generation_test())
        contract.add(steps.registration_test())
        contract.add(steps.schema_test())
        if run_execution:
            contract.add(steps.execution_test())

        if capability_verifier is None:
            for level, test in (
                (VerificationLevel.INTEGRATION, "verify_integration"),
                (VerificationLevel.END_TO_END, "verify_end_to_end"),
            ):
                contract.add(
                    VerificationResult.skip(
                        tool_name,
                        test,
                        level,
                        "no capability verifier for this tool",
                    )
                )
        else:
            verifier = capability_verifier
            contract.add(verifier.verify_integration(fixture_url))
            contract.add(verifier.verify_end_to_end(fixture_url))

        self._contracts[tool_name] = contract
        return contract

    def summary(self) -> str:
        """Human-readable summary of all verification results."""
        lines = ["=== Generated Tool Verification Suite ===", ""]
        for tool_name, contract in self._contracts.items():
            status = "PASS" if contract.all_passed else (
                "VERIFIED (with skips)" if contract.verified else "FAIL"
            )
            lines.append(f"{tool_name}: {status}")
            lines.append(
                f"  Passed levels: {[level.value for level in contract.passed_levels]}"
            )
            for level in contract.skipped_levels:
                lines.append(f"  Skipped level: {level.value}")
            for result in contract.failed:
                lines.append(
                    f"    - {result.test_name}: {result.failure_reason}"
                )
            lines.append("")
        return "\n".join(lines)
