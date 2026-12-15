"""
tool_core/sandbox.py — AsyncToolRunner

Async execution engine for external binary tools.

Wraps the existing synchronous ``tools/tool_runner.ToolRunner`` for security
measures (env locking, dangerous detection, output caps, circuit breaker,
arg redaction) while providing async subprocess execution via
``asyncio.create_subprocess_exec()``.

Adds scope validation on every ``run()`` invocation — the only security gap
from the audit findings that wasn't already present in ``ToolRunner``.

Usage::

    runner = AsyncToolRunner()
    result = await runner.run("nuclei", ["-u", "https://example.com", "-json"])
    print(result.to_report_dict())
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from typing import Any

from tool_core.registry import ToolRegistry
from tool_core.result import ToolStatus, UnifiedToolResult

logger = logging.getLogger(__name__)


class AsyncToolRunner:
    """
    Async execution engine for external binary tools.

    Delegates to the existing ``tools/tool_runner.ToolRunner`` for:
    - ``is_dangerous()`` — dangerous pattern detection
    - ``_locked_env()`` — environment sanitisation
    - ``_redact_sensitive_args()`` — API token redaction from CLI args
    - ``_resolve_tool_path()`` — binary path resolution
    - Circuit breaker state management

    Provides as its own addition:
    - ``asyncio.create_subprocess_exec()`` instead of ``subprocess.run()``
    - Scope validation on every ``run()``
    - ``UnifiedToolResult`` return type (vs legacy ``ToolResult``)
    - Async output streaming with per-line callbacks
    """

    MAX_OUTPUT_BYTES: int = 10 * 1024 * 1024  # 10 MB — matches ToolRunner

    # Tool-specific exit codes that signal "findings present, not an error"
    FINDINGS_EXIT_CODES: dict[str, set[int]] = {
        "semgrep": {1},
        "bandit": {1},
        "gitleaks": {1},
        "dalfox": {1},
        "trivy": {1},
        "pip-audit": {1},
        "nuclei": {1},
    }

    def __init__(
        self,
        registry: ToolRegistry | None = None,
        tool_runner: Any | None = None,
        engagement_id: str = "",
    ) -> None:
        """
        Args:
            registry: Shared ``ToolRegistry`` instance (created if None).
            tool_runner: Existing ``ToolRunner`` instance to delegate to.
                If None, one is created lazily on first ``run()``.
            engagement_id: Default engagement UUID for scope validation
                and logging.
        """
        self.registry = registry or ToolRegistry()
        self._runner: Any = tool_runner
        self.engagement_id = engagement_id

    # ── Lazy ToolRunner factory ──────────────────────────────────────

    def _get_runner(self) -> Any:
        """Get or create the delegate ``ToolRunner`` instance."""
        if self._runner is None:
            from tools.tool_runner import ToolRunner

            self._runner = ToolRunner(engagement_id=self.engagement_id)
        return self._runner

    # ── Destination validation ───────────────────────────────────────

    _DESTINATION_FLAGS: frozenset[str] = frozenset(
        {"-u", "--url", "-host", "--target"}
    )
    _DESTINATION_PARAM_NAMES: frozenset[str] = frozenset(
        {
            "target",
            "target_url",
            "url",
            "host",
            "hostname",
            "domain",
            "endpoint",
        }
    )
    _NON_TARGET_EXTENSIONS: frozenset[str] = frozenset(
        {
            ".nse", ".txt", ".json", ".yaml", ".yml", ".xml", ".csv",
            ".py", ".js", ".ts", ".md", ".conf", ".cfg", ".toml",
            ".ini", ".php", ".html", ".css", ".pdf", ".png", ".jpg",
            ".gif", ".svg", ".zip", ".tar.gz", ".gz", ".bz2", ".xz",
            ".so", ".dll", ".exe", ".pem", ".key", ".crt", ".cert",
            ".nmap", ".gnmap",
        }
    )

    @staticmethod
    def _declared_destination_flags(tool: str) -> set[str]:
        """Target flags from the authored tool schema, plus trusted aliases."""
        flags = set(AsyncToolRunner._DESTINATION_FLAGS)
        try:
            from tool_definitions import TOOLS

            definition = TOOLS.get(tool)
        except Exception:  # pragma: no cover - registry import failure is safest
            definition = None
        if definition is None:
            return flags
        for param in getattr(definition, "parameters", ()) or ():
            name = str(getattr(param, "name", "") or "").strip().lower()
            flag = str(getattr(param, "flag", "") or "").strip()
            if not flag:
                continue
            if name in AsyncToolRunner._DESTINATION_PARAM_NAMES or any(
                token in name for token in ("target", "url", "host", "domain", "endpoint")
            ):
                flags.add(flag)
        return flags

    @staticmethod
    def _looks_like_destination(token: str) -> bool:
        """Whether a positional token is a network destination candidate."""
        if not token or token.startswith("-"):
            return False
        if "://" in token:
            return True
        if token == "." or "/" in token or "\\" in token:
            return False
        if "." not in token:
            return False
        lowered = token.lower()
        return not any(
            lowered.endswith(ext) for ext in AsyncToolRunner._NON_TARGET_EXTENSIONS
        )

    def _destination_candidates(
        self,
        tool: str,
        args: list[str],
        target: str,
        runner: Any,
    ) -> tuple[list[str], str]:
        """Derive every destination from arguments and the supplied target.

        Callers control both ``target`` and ``args``; validating only the
        separate ``target`` parameter lets a destination in the command
        arguments bypass scope enforcement. The authored tool schema and the
        runner's own target extractor supply the candidate flags, and every
        extracted destination is validated.

        Returns ``(destinations, error)``. ``error`` is non-empty for an
        ambiguous network-capable invocation whose destination cannot be
        determined and checked.
        """
        destinations: list[str] = []
        argument_destinations: list[str] = []

        def add(value: Any) -> None:
            text = str(value or "").strip()
            if text and text not in destinations:
                destinations.append(text)

        def add_argument(value: Any) -> None:
            text = str(value or "").strip()
            if not text:
                return
            add(text)
            if text not in argument_destinations:
                argument_destinations.append(text)

        if target:
            add(target)

        flags = self._declared_destination_flags(tool)
        arg_list = list(args or [])
        for index, arg in enumerate(arg_list):
            text = str(arg)
            if "=" in text:
                flag, value = text.split("=", 1)
                if flag in flags:
                    add_argument(value)
                    continue
            if text in flags and index + 1 < len(arg_list):
                next_value = str(arg_list[index + 1])
                if not next_value.startswith("-"):
                    add_argument(next_value)
                continue
            if self._looks_like_destination(text):
                add_argument(text)

        extractor = getattr(runner, "_extract_target", None)
        if callable(extractor):
            try:
                extracted = extractor(arg_list)
            except Exception:  # noqa: BLE001 - failed extraction cannot widen
                extracted = None
            if isinstance(extracted, str) and extracted:
                add_argument(extracted)

        is_path_tool = getattr(runner, "_is_path_target_tool", None)
        path_target = is_path_tool(tool) is True if callable(is_path_tool) else False
        if path_target:
            return destinations, ""

        declared = None
        try:
            from tool_definitions import TOOLS

            declared = TOOLS.get(tool)
        except Exception:  # pragma: no cover - registry import failure is safest
            declared = None
        # A declared network-capable tool whose command arguments yield no
        # destination cannot be scope-checked. Do not let it run on a
        # caller-supplied target alone: the arguments may name another
        # destination in a form this gate cannot parse (for example a
        # target list file).
        if declared is not None and (
            not destinations or (arg_list and not argument_destinations)
        ):
            return [], (
                f"Tool '{tool}' is network-capable but its destination could not "
                "be determined from the supplied target or arguments; refusing "
                "an unverifiable invocation."
            )
        return destinations, ""

    def _validate_destinations(
        self,
        *,
        tool: str,
        args: list[str],
        target: str,
        engagement_id: str,
        runner: Any,
    ) -> UnifiedToolResult | None:
        """Refuse an out-of-scope, SSRF or unsupported destination before spawn."""
        is_path_tool = getattr(runner, "_is_path_target_tool", None)
        path_target = is_path_tool(tool) is True if callable(is_path_tool) else False
        if path_target:
            return None

        destinations, candidate_error = self._destination_candidates(
            tool, args, target, runner
        )
        if candidate_error:
            return self._refusal(
                tool, target or " ".join(args)[:200], args, candidate_error,
                status=ToolStatus.SCOPE_ERROR,
            )
        if not engagement_id:
            # Without an engagement identity the policy gate refuses the call
            # later. Still let an explicit internal/SSRF target be blocked now.
            destinations = [target] if target else []

        for destination in destinations:
            if "://" in destination and not destination.lower().startswith(
                ("http://", "https://")
            ):
                return self._refusal(
                    tool, destination, args,
                    f"Target {destination!r} uses an unsupported URL scheme.",
                )

            from urllib.parse import urlparse

            from tool_core.validators.scope import ScopeValidator, validate_target_scope

            hostname = (
                urlparse(destination).hostname
                or destination.split("/")[0].split(":")[0]
            )
            if hostname and ScopeValidator.is_internal_address(hostname):
                result = UnifiedToolResult(
                    tool_name=tool,
                    target=destination,
                    command=[tool, *args],
                    status=ToolStatus.SKIPPED,
                    error_message=(
                        f"Target {destination!r} is an internal/SSRF target — blocked"
                    ),
                )
                result.mark_finished()
                return result

            if engagement_id and not validate_target_scope(
                destination, engagement_id
            ):
                result = UnifiedToolResult(
                    tool_name=tool,
                    target=destination,
                    command=[tool, *args],
                    status=ToolStatus.SKIPPED,
                    error_message=(
                        f"Target {destination!r} is out of scope for engagement "
                        f"{engagement_id}"
                    ),
                )
                result.mark_finished()
                return result
        return None

    # ── Policy enforcement ───────────────────────────────────────────

    @staticmethod
    def _refusal(
        tool: str,
        target: str,
        args: list[str],
        reason: str,
        *,
        status: ToolStatus = ToolStatus.SCOPE_ERROR,
    ) -> UnifiedToolResult:
        result = UnifiedToolResult(
            tool_name=tool,
            target=target,
            command=[tool, *args],
            status=status,
            error_type="EngagementPolicyViolation",
            error_message=reason,
            stderr=reason,
            exit_code=1,
        )
        result.mark_finished()
        return result

    def _enforce_policy(
        self,
        *,
        tool: str,
        args: list[str],
        target: str,
        engagement_id: str,
        approval: dict[str, Any] | None = None,
    ) -> tuple[UnifiedToolResult | None, float | None]:
        """Run the one engagement gate and approval rule before any spawn.

        Called with ``use_cache=False`` immediately before the subprocess is
        created. A retry, queued task or a background task therefore cannot
        reuse a stale decision. Missing identity, evaluator errors, denials and
        missing high-impact approval all fail closed.

        Returns ``(refusal_result, remaining_seconds_to_policy_expiry)``.
        """
        if not engagement_id or not str(engagement_id).strip():
            return (
                self._refusal(
                    tool, target, args,
                    "Engagement identity is required to execute a tool; refusing to run.",
                ),
                None,
            )

        try:
            from agent.delegation.tool_executor import validate_approval

            approval_refusal = validate_approval(
                tool, {"argv": list(args), "approval": approval}
            )
        except Exception as exc:  # noqa: BLE001 - missing approval authority denies
            return (
                self._refusal(
                    tool, target, args,
                    f"Approval requirements could not be evaluated: {exc}",
                ),
                None,
            )
        if approval_refusal is not None:
            return (
                self._refusal(
                    tool, target, args,
                    str(approval_refusal.get("reason") or "Approval is required"),
                ),
                None,
            )

        try:
            from runtime.engagement_policy import evaluate_execution_gate

            resolved, decision = evaluate_execution_gate(
                engagement_id,
                tool=tool,
                scope="async_tool_runner.dispatch",
                use_cache=False,
            )
        except Exception as exc:  # noqa: BLE001 - fail closed on evaluator failure
            logger.warning(
                "Engagement policy could not be evaluated for %s: %s", tool, exc
            )
            return (
                self._refusal(
                    tool, target, args,
                    f"Tool '{tool}' refused: the engagement policy could not be "
                    f"evaluated ({exc}).",
                ),
                None,
            )
        if not decision.allowed:
            logger.warning(
                "Engagement policy blocked async %s for %s: %s",
                tool, engagement_id, decision.reason,
            )
            return (
                self._refusal(
                    tool, target, args,
                    f"Tool '{tool}' refused by the engagement policy: {decision.reason}.",
                ),
                None,
            )

        expiry = getattr(getattr(resolved, "policy", None), "expires_at", None)
        remaining: float | None = None
        if expiry is not None:
            try:
                from datetime import UTC, datetime

                remaining = (expiry - datetime.now(UTC)).total_seconds()
            except Exception:  # noqa: BLE001 - unreadable expiry cannot widen
                return (
                    self._refusal(
                        tool, target, args,
                        "Engagement policy expiry could not be evaluated; refusing to run.",
                    ),
                    None,
                )
            if remaining <= 0:
                return (
                    self._refusal(
                        tool, target, args,
                        "Engagement policy has expired; refusing to run.",
                    ),
                    None,
                )
        return None, remaining

    # ── Public API ───────────────────────────────────────────────────

    async def run(
        self,
        tool: str,
        args: list[str],
        timeout: int = 180,
        target: str = "",
        engagement_id: str = "",
        approval: dict[str, Any] | None = None,
    ) -> UnifiedToolResult:
        """
        Execute a tool binary asynchronously.

        Flow:
        1. Dangerous-arg detection (via ``ToolRunner.is_dangerous()``)
        2. Scope validation (via ``validate_target_scope()``)
        3. Circuit-breaker check
        4. Tool path resolution
        5. Locked env + arg redaction
        6. ``asyncio.create_subprocess_exec()`` with timeout
        7. Output size capping
        8. ``UnifiedToolResult`` construction

        Args:
            tool: Tool name (e.g. ``"nuclei"``, ``"httpx"``).
            args: List of CLI arguments.
            timeout: Seconds before the subprocess is killed.
            target: Target URL / hostname (for scope validation and result).
            engagement_id: Override default engagement ID.

        Returns:
            ``UnifiedToolResult`` with status, stdout, stderr, exit code, etc.

        Raises:
            ``SecurityError``: if dangerous patterns are detected in args.
        """
        from tools.tool_runner import SecurityError

        runner = self._get_runner()
        eng_id = engagement_id or self.engagement_id

        # 1. Dangerous-arg detection
        if runner.is_dangerous(tool, args):
            raise SecurityError(f"Blocked dangerous payload: {tool} {' '.join(args)}")

        # Required process credentials must reach this child or the run can only
        # fail. Refuse before scope resolution or spawning anything.
        _missing_env = runner._missing_required_env(tool)
        if _missing_env:
            result = runner._missing_env_result(tool, args, _missing_env)
            if target:
                result.target = target
            return result

        # 2. Scope validation (fail-closed — validate every destination derived
        # from the command arguments and the explicit target).
        scope_refusal = self._validate_destinations(
            tool=tool,
            args=args,
            target=target,
            engagement_id=eng_id,
            runner=runner,
        )
        if scope_refusal is not None:
            return scope_refusal

        # 3. Circuit-breaker check
        if not runner.is_tool_available(tool):
            from tools.circuit_breaker import CircuitOpenError

            raise CircuitOpenError(
                f"Circuit breaker is OPEN for tool {tool!r}. Wait before retrying."
            )

        # 4. Resolve tool path. Only the runner's resolver is consulted: it owns
        # shims and the tool cache and delegates to the shared resolver, and it
        # returns None for a native-only tool that exists solely as a pip
        # console script. Asking the registry first used to put that shadow
        # ahead of it, because the registry answered with its own shutil.which.
        tool_path = runner._resolve_tool_path(tool)
        if not tool_path:
            raise RuntimeError(
                f"Tool {tool!r} could not be resolved — no native binary found"
            )

        # 5. Locked env + arg redaction
        env = runner._locked_env(tool)
        safe_args, env = runner._redact_sensitive_args(args, env)

        # 5b. Engagement policy + approval immediately before the spawn.
        refusal, remaining = self._enforce_policy(
            tool=tool,
            args=args,
            target=target,
            engagement_id=eng_id,
            approval=approval,
        )
        if refusal is not None:
            return refusal
        run_timeout: float = float(timeout)
        if remaining is not None:
            run_timeout = max(0.1, min(run_timeout, remaining))

        # 6. Async subprocess execution
        result = UnifiedToolResult(
            tool_name=tool,
            target=target,
            command=[tool_path, *safe_args],
        )

        try:
            proc = await asyncio.create_subprocess_exec(
                tool_path,
                *safe_args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
                cwd=str(runner.sandbox_dir),
            )

            try:
                stdout_bytes, stderr_bytes = await asyncio.wait_for(
                    proc.communicate(), timeout=run_timeout
                )
            except asyncio.CancelledError:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
                raise
            except TimeoutError:
                proc.kill()
                await proc.wait()
                result.status = ToolStatus.TIMEOUT
                result.error_message = f"Tool execution timed out after {timeout}s"
                result.mark_finished()
                return result

            stdout = (
                stdout_bytes.decode("utf-8", errors="replace") if stdout_bytes else ""
            )
            stderr = (
                stderr_bytes.decode("utf-8", errors="replace") if stderr_bytes else ""
            )

            # 7. Output size capping
            if len(stdout) > self.MAX_OUTPUT_BYTES:
                logger.warning(
                    "Truncating stdout for %s (%d bytes > %d limit)",
                    tool,
                    len(stdout),
                    self.MAX_OUTPUT_BYTES,
                )
                stdout = stdout[: self.MAX_OUTPUT_BYTES]
            if len(stderr) > self.MAX_OUTPUT_BYTES:
                logger.warning(
                    "Truncating stderr for %s (%d bytes > %d limit)",
                    tool,
                    len(stderr),
                    self.MAX_OUTPUT_BYTES,
                )
                stderr = stderr[: self.MAX_OUTPUT_BYTES]

            exit_code = proc.returncode or 0

            # 8. Build UnifiedToolResult
            result.stdout = stdout
            result.stderr = stderr
            result.exit_code = exit_code

            result.status = (
                ToolStatus.SUCCESS
                if (
                    exit_code == 0
                    or exit_code in self.FINDINGS_EXIT_CODES.get(tool, set())
                )
                else ToolStatus.NONZERO_EXIT
            )

        except SecurityError:
            raise  # Re-raise — caller handles it

        except Exception as e:
            result = UnifiedToolResult.from_exception(
                tool,
                [tool_path, *safe_args],
                e,
                target=target,
            )

        finally:
            result.mark_finished()

        # Record circuit breaker outcome
        try:
            if result.status.is_ok:
                runner.record_tool_success(tool)
            else:
                runner.record_tool_failure(tool)
        except Exception:
            logger.debug("Circuit-breaker recording failed for %s", tool)

        return result

    async def run_streaming(
        self,
        tool: str,
        args: list[str],
        timeout: int = 180,
        on_line: Callable[[str], bool | None] | None = None,
        target: str = "",
        engagement_id: str = "",
        approval: dict[str, Any] | None = None,
    ) -> UnifiedToolResult:
        """
        Execute a tool asynchronously, streaming stdout line by line.

        Each line of stdout is passed to ``on_line()``. If the callback
        returns ``False``, the process is killed early.

        Stderr is collected in full and returned in the result.

        Args:
            tool: Tool name.
            args: CLI arguments.
            timeout: Maximum execution time.
            on_line: Called with each line of stdout (stripped).
                Return ``False`` to abort.
            target: Target URL.
            engagement_id: Engagement UUID.

        Returns:
            ``UnifiedToolResult`` with streamed stdout + full stderr.
        """
        from tools.tool_runner import SecurityError

        runner = self._get_runner()
        eng_id = engagement_id or self.engagement_id

        # 1. Dangerous-arg detection
        if runner.is_dangerous(tool, args):
            raise SecurityError(f"Blocked dangerous payload: {tool} {' '.join(args)}")

        _missing_env = runner._missing_required_env(tool)
        if _missing_env:
            result = runner._missing_env_result(tool, args, _missing_env)
            if target:
                result.target = target
            return result

        # 2. Scope validation (SSRF + scope over every derived destination)
        scope_refusal = self._validate_destinations(
            tool=tool,
            args=args,
            target=target,
            engagement_id=eng_id,
            runner=runner,
        )
        if scope_refusal is not None:
            return scope_refusal

        # 3. Circuit-breaker check
        if not runner.is_tool_available(tool):
            from tools.circuit_breaker import CircuitOpenError

            raise CircuitOpenError(f"Circuit breaker is OPEN for tool {tool!r}.")

        # 4. Resolve tool path. Canonical resolution only (see ``run``): a
        # shadowed binary must not be selectable through this path either.
        tool_path = runner._resolve_tool_path(tool)
        if not tool_path:
            raise RuntimeError(
                f"Could not resolve path for tool '{tool}': no native binary found."
            )

        # 5. Locked env + arg redaction
        env = runner._locked_env(tool)
        safe_args, env = runner._redact_sensitive_args(args, env)

        # 5b. Engagement policy + approval immediately before the spawn.
        refusal, remaining = self._enforce_policy(
            tool=tool,
            args=args,
            target=target,
            engagement_id=eng_id,
            approval=approval,
        )
        if refusal is not None:
            return refusal
        run_timeout: float = float(timeout)
        if remaining is not None:
            run_timeout = max(0.1, min(run_timeout, remaining))

        # 6. Async streaming subprocess
        result = UnifiedToolResult(
            tool_name=tool,
            target=target,
            command=[tool_path, *safe_args],
        )

        stdout_lines: list[str] = []
        total_bytes = 0
        timed_out = False
        proc = None
        stderr_future = None

        try:
            proc = await asyncio.create_subprocess_exec(
                tool_path,
                *safe_args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
                cwd=str(runner.sandbox_dir),
            )

            async def _read_stdout() -> None:
                """Read stdout line by line, calling on_line if provided."""
                nonlocal total_bytes
                assert proc.stdout is not None
                while True:
                    line_bytes = await proc.stdout.readline()
                    if not line_bytes:
                        break
                    total_bytes += len(line_bytes)
                    if total_bytes > self.MAX_OUTPUT_BYTES:
                        logger.warning(
                            "Streaming output for %s exceeded %d byte limit",
                            tool,
                            self.MAX_OUTPUT_BYTES,
                        )
                        proc.kill()
                        break
                    line = line_bytes.decode("utf-8", errors="replace")
                    stdout_lines.append(line)
                    if on_line is not None:
                        try:
                            if on_line(line.rstrip("\n\r")) is False:
                                proc.kill()
                                break
                        except Exception as cb_err:
                            logger.debug(
                                "on_line callback failed for %s: %s", tool, cb_err
                            )

            async def _read_stderr() -> str:
                """Read full stderr output."""
                assert proc.stderr is not None
                stderr_bytes = await proc.stderr.read()
                return (
                    stderr_bytes.decode("utf-8", errors="replace")
                    if stderr_bytes
                    else ""
                )

            # Run stdout reader and stderr reader concurrently
            stderr_future = asyncio.ensure_future(_read_stderr())

            try:
                await asyncio.wait_for(_read_stdout(), timeout=run_timeout)
            except asyncio.CancelledError:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
                if stderr_future is not None:
                    stderr_future.cancel()
                raise
            except TimeoutError:
                timed_out = True
                proc.kill()

            # Wait for stderr reader to finish
            stderr = await stderr_future
            await proc.wait()

            stderr_output = stderr or ""
            if len(stderr_output) > self.MAX_OUTPUT_BYTES:
                stderr_output = stderr_output[: self.MAX_OUTPUT_BYTES]

            result.stdout = "".join(stdout_lines)
            result.stderr = stderr_output
            result.exit_code = proc.returncode or 0

            if timed_out:
                result.status = ToolStatus.TIMEOUT
                result.error_message = (
                    f"Streaming tool execution timed out after {timeout}s"
                )
            else:
                result.status = (
                    ToolStatus.SUCCESS
                    if (
                        result.exit_code == 0
                        or result.exit_code in self.FINDINGS_EXIT_CODES.get(tool, set())
                    )
                    else ToolStatus.NONZERO_EXIT
                )

        except SecurityError:
            raise
        except asyncio.CancelledError:
            if proc is not None and proc.returncode is None:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
            raise
        except Exception as e:
            result = UnifiedToolResult.from_exception(
                tool,
                [tool_path, *safe_args],
                e,
                target=target,
            )
        finally:
            result.mark_finished()

        # Record circuit breaker outcome
        try:
            if result.status.is_ok:
                runner.record_tool_success(tool)
            else:
                runner.record_tool_failure(tool)
        except Exception:
            logger.debug("Circuit-breaker recording failed for %s", tool)

        return result

    # ── Sync wrapper ─────────────────────────────────────────────────

    def run_sync(
        self,
        tool: str,
        args: list[str],
        timeout: int = 180,
        target: str = "",
        engagement_id: str = "",
        approval: dict[str, Any] | None = None,
    ) -> UnifiedToolResult:
        """
        Synchronous wrapper for callers not yet migrated to async.

        Runs ``self.run()`` via ``asyncio.run()``. This creates a new
        event loop each call, so it's fine for occasional use but not
        for hot loops.
        """
        import asyncio

        return asyncio.run(
            self.run(
                tool,
                args,
                timeout=timeout,
                target=target,
                engagement_id=engagement_id,
                approval=approval,
            )
        )
