"""ExecutionEngine — the execution boundary shared by every runtime.

Both the agent runtime and the deterministic fallback dispatch through this
object, so a tool execution gets the same authorization, rate-limit, timeout,
error-normalisation and recording behaviour whichever runtime asked for it.

Lifecycle of one execution:

    1. Middleware chain (scope validation is registered first and cannot be
       removed; a middleware that raises blocks the execution).
    2. Dispatch — either to a ToolRunner, or to a caller-supplied dispatcher
       (the agent's ToolRegistry, which keeps argument-schema validation and
       the tool's own auth/session handling).
    3. Result normalisation — timeouts and exceptions become explicit
       non-success results, never silent successes.
    4. Recording — one ToolExecutionRecord per execution, with secrets
       redacted and an execution id so an outer layer observing the same
       execution cannot record it twice.

The engine deliberately does not own argument-schema validation, authentication
injection or retry policy: those already live in ToolRegistry and ToolRunner and
duplicating them here would create two sources of truth. The engine owns the
boundary they run behind.
"""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Callable
from typing import Any

logger = logging.getLogger(__name__)

#: Argument names that carry a scan target, in the formats tools actually use.
_TARGET_KEYS: frozenset = frozenset(
    {
        "target",
        "targets",
        "url",
        "urls",
        "uri",
        "host",
        "hostname",
        "domain",
        "endpoint",
        "base_url",
        "asset",
    }
)

#: A credential-shaped argument name is never written to execution history.
_SECRET_KEY_PARTS: tuple = (
    "password",
    "passwd",
    "secret",
    "token",
    "cookie",
    "authorization",
    "auth_header",
    "api_key",
    "apikey",
    "access_key",
    "private_key",
    "session_id",
    "sessionid",
)

REDACTED = "***REDACTED***"

#: Default timeout when a caller does not name one. The agent path passes
#: ``None`` through untouched (ToolRegistry decides what that means); only the
#: ToolRunner path needs a concrete number.
DEFAULT_TIMEOUT = 300


def _is_secret_key(name: str) -> bool:
    lowered = str(name).lower()
    return any(part in lowered for part in _SECRET_KEY_PARTS)


def redact_arguments(value: Any, *, _depth: int = 0) -> Any:
    """Return a copy of ``value`` with credential-shaped data removed.

    Applies to mapping keys (``password``, ``Authorization``, …), to
    ``scheme://user:pass@host`` targets, and to ``Bearer …`` header values.
    The function is total: anything unfamiliar is returned unchanged rather
    than raising, because a recording failure must not fail an execution.
    """
    if _depth > 6:
        return "<truncated>"
    if isinstance(value, dict):
        cleaned: dict = {}
        for key, item in value.items():
            if _is_secret_key(key):
                cleaned[key] = REDACTED
            else:
                cleaned[key] = redact_arguments(item, _depth=_depth + 1)
        return cleaned
    if isinstance(value, (list, tuple)):
        return type(value)(redact_arguments(v, _depth=_depth + 1) for v in value)
    if isinstance(value, str):
        text = value
        if "://" in text and "@" in text:
            head, _, tail = text.partition("://")
            if "@" in tail:
                credentials, _, rest = tail.partition("@")
                if ":" in credentials:
                    text = f"{head}://{REDACTED}@{rest}"
        lowered = text.lower()
        for scheme in ("bearer ", "basic "):
            if lowered.startswith(scheme):
                text = f"{text[: len(scheme)]}{REDACTED}"
        return text
    return value


class _Blocked(Exception):
    """Internal signal that a middleware refused the execution."""

    def __init__(self, reason: str, status: str = "skipped"):
        super().__init__(reason)
        self.reason = reason
        self.status = status


class EngineToolRunner:
    """Expose an ExecutionEngine under the ToolRunner interface.

    The deterministic pipeline (``orchestrator_pkg.scan``) only knows
    ``ctx.tool_runner.run(...)`` / ``run_streaming(...)``. This adapter keeps
    that shape while sending every call through the engine, so scope and
    rate-limit enforcement are not bypassed by the fallback path.

    Attributes of the wrapped runner (``sandbox_dir`` and friends) remain
    reachable through ``__getattr__``.
    """

    def __init__(self, engine: ExecutionEngine, inner: Any = None):
        self._engine = engine
        self._inner = inner if inner is not None else engine.tool_runner

    def run(self, tool_name, args=None, timeout=None, **kwargs):
        return self._engine.execute(tool_name, args=args, timeout=timeout, **kwargs)

    def run_streaming(self, tool_name, args, timeout, on_line, **kwargs):
        """Authorize, then delegate the streaming call, then record it once."""
        engine = self._engine
        blocked = engine.authorize(tool_name, list(args or []), kwargs)
        if blocked is not None:
            return blocked
        started = time.time()
        if self._inner is None or not hasattr(self._inner, "run_streaming"):
            result = engine.execute(tool_name, args=args, timeout=timeout, **kwargs)
            for line in str(getattr(result, "stdout", "") or "").splitlines():
                on_line(line)
            return result
        try:
            result = self._inner.run_streaming(
                tool_name, args, timeout, on_line, **kwargs
            )
        except Exception as exc:  # noqa: BLE001 - normalised below
            result = engine.failure_result(tool_name, exc)
        engine.record(
            tool_name,
            list(args or []),
            kwargs,
            result,
            started_at=started,
            execution_id=uuid.uuid4().hex,
        )
        return result

    def __getattr__(self, name):
        if self._inner is None:
            raise AttributeError(name)
        return getattr(self._inner, name)


class ExecutionEngine:
    """Shared tool execution boundary for the agent and deterministic runtimes.

    ``scope_validator`` is mandatory when supplied: it is registered as the
    first middleware and the block is fail-closed (a validator that raises
    blocks, it does not allow). ``rate_limiter`` is any object with the
    existing ``acquire(host)`` contract (``runtime.rate_limiter``); it defers
    or rejects according to that limiter, never through a competing system.
    """

    def __init__(
        self,
        tool_runner: Any | None = None,
        scope_validator: Any | None = None,
        engagement_state: Any | None = None,
        *,
        dispatcher: Callable[[str, list, dict, float | None], Any] | None = None,
        rate_limiter: Any | None = None,
    ):
        if tool_runner is None and dispatcher is None:
            raise TypeError(
                "ExecutionEngine requires a tool_runner or a dispatcher: an "
                "engine with no way to dispatch would silently swallow work"
            )
        self.tool_runner = tool_runner
        self.scope_validator = scope_validator
        self.engagement_state = engagement_state
        self._dispatcher = dispatcher
        self._middleware: list[Callable] = []
        self._rate_limiter = rate_limiter
        self._rate_events: list[dict] = []

        if scope_validator is not None:
            # First: nothing may run before the target is authorized.
            self.add_middleware(self._build_scope_middleware(scope_validator))
        if rate_limiter is not None:
            self.add_middleware(self._build_rate_limit_middleware(rate_limiter))

    # ── middleware ────────────────────────────────────────────────────────

    def add_middleware(self, fn: Callable) -> None:
        """Append a middleware.

        Signature ``fn(tool_name, args, kwargs) -> (tool_name, args, kwargs)``,
        or ``None`` to block. Raising also blocks: a middleware that cannot
        decide is not permission to execute.
        """
        self._middleware.append(fn)

    @property
    def middleware(self) -> tuple:
        return tuple(self._middleware)

    def _run_middleware(self, tool_name, args, kwargs) -> tuple:
        """Return the (possibly modified) request, or raise ``_Blocked``."""
        for fn in tuple(self._middleware):
            try:
                outcome = fn(tool_name, args, kwargs)
            except _Blocked:
                raise
            except Exception as exc:  # noqa: BLE001 — fail closed
                logger.warning(
                    "Execution middleware failed for %s — blocking (fail closed): %s",
                    tool_name,
                    exc,
                    exc_info=True,
                )
                raise _Blocked(f"middleware error: {exc}") from exc
            if outcome is None:
                raise _Blocked("Blocked by middleware")
            if isinstance(outcome, tuple) and len(outcome) == 3:
                tool_name, args, kwargs = outcome
                args = list(args or [])
                kwargs = dict(kwargs or {})
        return tool_name, args, kwargs

    # ── scope ─────────────────────────────────────────────────────────────

    def _build_scope_middleware(self, scope_validator: Any) -> Callable:
        checker = getattr(scope_validator, "validate_safe_target", None)
        if checker is None:
            checker = scope_validator.validate_target

        def _validate(label: str, tool_name: str, value: str) -> None:
            try:
                checker(value)
            except Exception as exc:  # noqa: BLE001 — scope failures deny
                logger.warning(
                    "Scope validation blocked %s: %s=%s — %s",
                    tool_name,
                    label,
                    redact_arguments(value),
                    exc,
                )
                raise _Blocked(
                    f"Blocked by middleware: out of scope: {exc}",
                    status="scope_error",
                ) from exc

        def _scope_check(tool_name: str, args: list, kwargs: dict) -> tuple:
            for key, raw in kwargs.items():
                if str(key).lower() not in _TARGET_KEYS:
                    continue
                if raw is None or raw == "" or raw == []:
                    # No target supplied: nothing to authorize. A tool that
                    # cannot name a target is not thereby authorized — every
                    # target-bearing argument it does carry is checked.
                    continue
                values = raw if isinstance(raw, (list, tuple)) else [raw]
                for value in values:
                    if not isinstance(value, str):
                        logger.warning(
                            "Scope validation blocked %s: %s is not a string (%s) — "
                            "cannot authorize it",
                            tool_name,
                            key,
                            type(value).__name__,
                        )
                        raise _Blocked(
                            f"unverifiable target argument {key!r}", status="scope_error"
                        )
                    if value.strip():
                        _validate(key, tool_name, value)

            for arg in args or []:
                if not _looks_like_target(arg):
                    continue
                _validate("positional", tool_name, arg)
            return (tool_name, args, kwargs)

        return _scope_check

    # ── rate limiting ─────────────────────────────────────────────────────

    def _build_rate_limit_middleware(self, limiter: Any) -> Callable:
        def _rate_check(tool_name: str, args: list, kwargs: dict) -> tuple:
            host = _target_host(args, kwargs)
            if not host:
                return (tool_name, args, kwargs)
            try:
                # The existing per-host limiter defers (sleeps) until a slot
                # is free; it never invents its own budget.
                limiter.acquire(host)
            except Exception as exc:  # noqa: BLE001 — a limiter that errors denies
                logger.warning(
                    "Rate limiter refused %s for %s — blocking: %s",
                    tool_name,
                    host,
                    exc,
                )
                raise _Blocked(
                    f"Blocked by middleware: rate limited: {exc}",
                    status="rate_limited",
                ) from exc
            event = {"tool": tool_name, "host": host, "at": time.time()}
            status = getattr(limiter, "get_status", None)
            if callable(status):
                try:
                    info = status(host) or {}
                    if info.get("backpressure_active"):
                        event["backpressure"] = True
                        logger.warning(
                            "Rate limit: %s for %s under backpressure (%.1f req/s)",
                            tool_name,
                            host,
                            info.get("effective_rps", 0.0),
                        )
                except Exception:  # noqa: BLE001 — observability is best effort
                    pass
            self._rate_events.append(event)
            if len(self._rate_events) > 200:
                del self._rate_events[:100]
            return (tool_name, args, kwargs)

        return _rate_check

    def rate_limit_events(self) -> list[dict]:
        """Executions that consulted the rate limiter (observable outcome)."""
        return list(self._rate_events)

    # ── execution ─────────────────────────────────────────────────────────

    def authorize(self, tool_name: str, args: list, kwargs: dict) -> Any | None:
        """Run only the middleware chain. Returns a blocked result or None."""
        try:
            self._run_middleware(tool_name, args, kwargs)
        except _Blocked as blocked:
            return self.blocked_result(tool_name, blocked)
        return None

    def execute(
        self,
        tool_name: str,
        args: list | None = None,
        timeout: float | None = None,
        **kwargs,
    ) -> Any:
        """Authorize, dispatch, normalise and record one tool execution."""
        args = list(args or [])
        kwargs = dict(kwargs)
        execution_id = uuid.uuid4().hex
        started = time.time()

        try:
            tool_name, args, kwargs = self._run_middleware(tool_name, args, kwargs)
        except _Blocked as blocked:
            result = self.blocked_result(tool_name, blocked)
            self.record(
                tool_name,
                args,
                kwargs,
                result,
                started_at=started,
                execution_id=execution_id,
                metadata={"blocked": blocked.status},
            )
            return result

        try:
            if self._dispatcher is not None:
                result = self._dispatcher(tool_name, args, kwargs, timeout)
            else:
                result = self.tool_runner.run(
                    tool_name,
                    args,
                    timeout=DEFAULT_TIMEOUT if timeout is None else timeout,
                    **kwargs,
                )
        except TimeoutError as exc:
            logger.warning("Tool %s timed out: %s", tool_name, exc)
            result = self.failure_result(
                tool_name, exc, status="timeout", message=f"Timed out: {exc}"
            )
        except Exception as exc:  # noqa: BLE001 — returned, not raised
            logger.warning("Tool %s raised: %s", tool_name, exc, exc_info=True)
            result = self.failure_result(tool_name, exc)

        self.record(
            tool_name,
            args,
            kwargs,
            result,
            started_at=started,
            execution_id=execution_id,
        )
        return result

    # ── results ───────────────────────────────────────────────────────────

    @staticmethod
    def failure_result(
        tool_name: str, exc: Exception, *, status: str = "exception", message: str = ""
    ) -> Any:
        from tool_core.result import ToolStatus, UnifiedToolResult

        tool_status = {
            "timeout": ToolStatus.TIMEOUT,
            "scope_error": ToolStatus.SCOPE_ERROR,
        }.get(status, ToolStatus.EXCEPTION)
        text = message or str(exc)
        result = UnifiedToolResult(
            tool_name=tool_name,
            status=tool_status,
            stderr=text,
            exit_code=-1,
            error_type=type(exc).__name__,
            error_message=text,
        )
        result.mark_finished()
        return result

    @staticmethod
    def blocked_result(tool_name: str, blocked: _Blocked) -> Any:
        from tool_core.result import ToolStatus, UnifiedToolResult

        status = (
            ToolStatus.SCOPE_ERROR
            if blocked.status == "scope_error"
            else ToolStatus.SKIPPED
        )
        result = UnifiedToolResult(
            tool_name=tool_name,
            status=status,
            stderr=blocked.reason,
            exit_code=-1,
            error_message=blocked.reason,
        )
        result.mark_finished()
        return result

    # ── recording ─────────────────────────────────────────────────────────

    def record(
        self,
        tool_name: str,
        args: list,
        kwargs: dict,
        result: Any,
        *,
        started_at: float,
        execution_id: str,
        metadata: dict | None = None,
    ) -> None:
        """Write exactly one record to EngagementState (best effort)."""
        state = self.engagement_state
        if state is None:
            return
        recorder = getattr(state, "record_tool_execution", None)
        if not callable(recorder):
            return

        success = bool(getattr(result, "success", False))
        stdout = getattr(result, "stdout", "") or ""
        stderr = getattr(result, "stderr", "") or ""
        failure = "" if success else (stderr or getattr(result, "error_message", "") or "")
        duration_ms = int((time.time() - started_at) * 1000)

        from runtime.engagement_state import ToolExecutionRecord

        record = ToolExecutionRecord(
            tool=tool_name,
            args=redact_arguments({"args": args, **kwargs}),
            timestamp=started_at,
            result_summary=(stdout or "")[:500],
            success=success,
            failure_state=failure[:200],
            duration_ms=duration_ms,
        )
        # A record that crosses layers carries its execution id, so the same
        # execution observed twice is stored once.
        record.execution_id = execution_id
        record.status = str(getattr(getattr(result, "status", ""), "value", "") or "")
        record.metadata = redact_arguments(dict(metadata or {}))
        try:
            recorder(record)
        except Exception:  # noqa: BLE001 — recording must not fail the tool
            logger.warning(
                "Could not record execution of %s to engagement state",
                tool_name,
                exc_info=True,
            )


def _looks_like_target(value: Any) -> bool:
    """Whether a positional argument should be treated as a target.

    Flags are skipped (they are options, not targets) and so are filesystem
    paths. Everything that parses as a URL or a bare host/IP is validated:
    the point of the check is that a tool cannot be handed ``example.org`` as
    a positional argument and escape scope validation because it lacks a
    slash.
    """
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text or text.startswith("-"):
        return False
    if " " in text or "\n" in text:
        return False
    if any(ch in text for ch in ("/", "\\")) and "://" not in text:
        return False  # a path, not a target
    if "://" in text:
        return True
    try:
        from tools.scope_validator import parse_target

        parsed = parse_target(text, require_http_scheme=False)
    except Exception:  # noqa: BLE001 — unparseable means not a target
        return False
    return bool(parsed.hostname)


def _target_host(args: list, kwargs: dict) -> str | None:
    """Extract the host a rate limit should apply to, if any."""
    from runtime.rate_limiter import extract_host

    for key, value in kwargs.items():
        if str(key).lower() in _TARGET_KEYS and isinstance(value, str) and value:
            host = extract_host(value)
            if host:
                return host
    for arg in args or []:
        if isinstance(arg, str):
            host = extract_host(arg)
            if host:
                return host
    return None
