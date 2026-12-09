"""
Secrets redaction utilities for logging.

Redacts sensitive information from logs to prevent credential leakage.
"""

import logging
import re
import time as _time
from typing import Any

# Patterns for sensitive data that should be redacted
REDACTED = "[REDACTED]"

#: Keys whose values are always secrets. The key comparison normalises ``-`` to
#: ``_`` and is case-insensitive.
SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "client_key",
        "token",
        "api_key",
        "apikey",
        "private_key",
        "access_token",
        "refresh_token",
        "auth_token",
        "bearer_token",
        "id_token",
        "connection_string",
        "database_url",
        "db_url",
        "credential",
        "credentials",
        "aws_access_key",
        "aws_secret_key",
        "session_token",
        "cookie",
        "set_cookie",
        "authorization",
        "proxy_authorization",
        "x_api_key",
        "x_auth_token",
        "x_csrf_token",
        "x_xsrf_token",
        "csrf_token",
    }
)

#: Substrings that make a key secret even when it is compound. The exclusions
#: keep telemetry such as ``input_tokens`` and ``token_budget`` readable; they
#: are counts, not credentials.
#:
#: ``session``, ``csrf``, ``auth_header`` and ``access_key`` are here because the
#: two redactors that used to sit beside this one redacted them, and unifying on
#: this helper must not silently drop coverage it had. They stay broad on
#: purpose: a bare ``session`` key almost always carries a session identifier,
#: which is a bearer credential.
_SENSITIVE_KEY_MARKERS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "credential",
    "authorization",
    "auth_header",
    "cookie",
    "api_key",
    "apikey",
    "private_key",
    "access_key",
    "access_token",
    "refresh_token",
    "auth_token",
    "bearer_token",
    "session",
    "csrf",
)
_NON_SECRET_KEY_SUFFIXES: tuple[str, ...] = (
    "_count",
    "_tokens",
    "_budget",
    "_limit",
    "_usage",
    "_total",
    # ``sessions`` is the plural *count* (see the budget ledger), while
    # ``session`` and ``session_id`` carry a session identifier. Redacting the
    # count would erase the execution total the record exists to explain.
    "sessions",
)

#: CLI flags whose following value (or ``=value``) must never be persisted.
SENSITIVE_ARGUMENT_FLAGS: tuple[str, ...] = (
    "--password",
    "--passwd",
    "--pass",
    "--token",
    "--api-token",
    "--api-key",
    "--apikey",
    "--secret",
    "--client-secret",
    "--refresh-token",
    "--access-token",
    "--auth",
    "--authorization",
    "--cookie",
    "--private-key",
)

SECRET_PATTERNS = {
    # API keys and tokens
    "api_key": re.compile(
        r'(?i)(api[_-]?key["\']?\s*[:=]\s*["\']?)([a-zA-Z0-9_\-]{8,})'
    ),
    "bearer_token": re.compile(r"(?i)(bearer\s+)([a-zA-Z0-9_\-\.~+/]+=*)"),
    "auth_token": re.compile(
        r'(?i)(auth[_-]?token["\']?\s*[:=]\s*["\']?)([a-zA-Z0-9_\-\.]{10,})'
    ),
    # Authorization / cookie headers in free text or captured tool output.
    "authorization_header": re.compile(
        r'(?i)(authorization\s*:\s*(?:basic|digest|bearer)\s+)([^\s,;"\']+)'
    ),
    "cookie_header": re.compile(
        r'(?i)((?:set-)?cookie\s*:\s*)([^\r\n]+)'
    ),
    # Passwords (including in URLs) - must check before JWT
    "password": re.compile(r'(?i)(password["\']?\s*[:=]\s*["\']?)([^\s"\'<>]{4,})'),
    "url_password": re.compile(
        r"((?:mysql|postgres|postgresql|mongodb|redis|amqp)://[^:]+):([^@]+)@"
    ),
    # Any scheme with userinfo (http, https, ftp, ssh, ...).
    "url_userinfo": re.compile(
        r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@"
    ),
    # Secret-bearing query values.
    "query_secret": re.compile(
        r'(?i)([?&](?:token|api[_-]?key|apikey|password|passwd|secret|auth|session|sid|sig|signature)=)([^&\s"\'<>]+)'
    ),
    "client_secret": re.compile(
        r'(?i)(client[_-]?secret["\']?\s*[:=]\s*["\']?)([^\s"\'<>,]{6,})'
    ),
    "refresh_token": re.compile(
        r'(?i)(refresh[_-]?token["\']?\s*[:=]\s*["\']?)([^\s"\'<>,]{6,})'
    ),
    # AWS credentials
    "aws_access": re.compile(r"(AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}"),
    "aws_secret": re.compile(
        r'(?i)(aws[_-]?secret[_-]?access[_-]?key["\']?\s*[:=]\s*["\']?)([a-zA-Z0-9/+=]{20,})'
    ),
    # JWT tokens
    "jwt": re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    # Private keys (the whole block, not only the header)
    "private_key_block": re.compile(
        r"-----BEGIN[^-\r\n]*PRIVATE KEY-----.+?-----END[^-\r\n]*PRIVATE KEY-----",
        re.DOTALL,
    ),
    "private_key": re.compile(
        r"-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+)?PRIVATE\s+KEY-----"
    ),
    # Database URLs
    "db_url": re.compile(
        r'(?i)(database[_-]?url|db[_-]?url|connection[_-]?string["\']?\s*[:=]\s*["\']?)((?:mysql|postgres|postgresql|mongodb)://[^\s"\'<>]+)'
    ),
    # Generic secret patterns
    "secret": re.compile(r'(?i)(secret["\']?\s*[:=]\s*["\']?)([a-zA-Z0-9_\-]{8,})'),
    "token": re.compile(r'(?i)(token["\']?\s*[:=]\s*["\']?)([a-zA-Z0-9_\-\.]{10,})'),
}


def redact_string(text: str) -> str:
    """
    Redact sensitive information from a string.

    Args:
        text: Input text that may contain secrets

    Returns:
        Text with secrets redacted
    """
    if not text:
        return text

    result = text

    # Order matters: check specific patterns first, then generic ones
    # URL password must come after JWT/private_key to avoid false matches
    for name, pattern in SECRET_PATTERNS.items():
        if name in (
            "jwt",
            "private_key",
            "private_key_block",
            "aws_access",
            "authorization_header",
            "cookie_header",
            "url_userinfo",
        ):
            if name == "url_userinfo":
                result = pattern.sub(r"\1\2:" + REDACTED + "@", result)
            elif name in ("authorization_header", "cookie_header"):
                result = pattern.sub(r"\1" + REDACTED, result)
            else:
                # Full value redaction for these patterns
                result = pattern.sub(REDACTED, result)
        elif name == "url_password":
            # URL password redaction
            result = pattern.sub(r"\1:" + REDACTED + "@", result)
        elif name == "query_secret":
            result = pattern.sub(r"\1" + REDACTED, result)
        else:
            # Partial redaction (show the key, redact the value)
            result = pattern.sub(r"\1" + REDACTED, result)

    return result


def _is_sensitive_key(key: object) -> bool:
    """Whether a mapping key names a credential."""
    normalised = str(key or "").strip().lower().replace("-", "_")
    if not normalised:
        return False
    if normalised in SENSITIVE_KEYS:
        return True
    if any(normalised.endswith(suffix) for suffix in _NON_SECRET_KEY_SUFFIXES):
        return False
    return any(marker in normalised for marker in _SENSITIVE_KEY_MARKERS)


def redact_value(value: Any, *, _depth: int = 0) -> Any:
    """Recursively redact a value of any supported shape.

    Dicts, lists and tuples are traversed. Strings are passed through
    :func:`redact_string`; other scalars are returned unchanged. The depth cap
    prevents a pathological self-referential structure from recursing forever.
    """
    if _depth > 12:
        return REDACTED
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact_string(value)
    if isinstance(value, dict):
        result: dict[Any, Any] = {}
        for key, item in value.items():
            if _is_sensitive_key(key):
                result[key] = REDACTED
            else:
                result[key] = redact_value(item, _depth=_depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return _redact_argument_list(list(value), _depth)
    return redact_string(str(value))


def _redact_argument_list(values: list[Any], depth: int = 0) -> list[Any]:
    """Redact one argument list, handling both CLI credential forms.

    ``--password=value`` and ``--password value`` are one credential in two
    spellings, so they are resolved together here rather than in the string
    patterns: the separated form is only recognisable as a *pair*, which a
    per-string regex cannot see.

    Non-string items (a nested mapping, a number) are redacted recursively so a
    credential cannot survive by being one level deeper than the flags.
    """
    flags = {flag.lower() for flag in SENSITIVE_ARGUMENT_FLAGS}
    redacted: list[Any] = []
    index = 0
    while index < len(values):
        item = values[index]
        if not isinstance(item, str):
            redacted.append(redact_value(item, _depth=depth + 1))
            index += 1
            continue

        text = item
        lowered = text.lower()

        # --flag=value
        matched_flag = next(
            (flag for flag in flags if lowered.startswith(flag + "=")), None
        )
        if matched_flag is not None:
            redacted.append(f"{text.split('=', 1)[0]}={REDACTED}")
            index += 1
            continue

        # --flag value
        if lowered in flags:
            redacted.append(text)
            if index + 1 < len(values) and not str(values[index + 1]).startswith("--"):
                redacted.append(REDACTED)
                index += 2
                continue
            index += 1
            continue

        redacted.append(redact_string(text))
        index += 1

    return redacted


def redact_tool_arguments(arguments: Any) -> Any:
    """Redact credential-bearing CLI arguments for logging/persistence.

    This is the canonical argument redactor. ``agent.auth_sessions`` and
    ``runtime.execution_engine`` delegate their public ``redact_arguments``
    helpers here, so a record reads the same whichever module produced it.

    The returned value is a copy for observation only. Callers must continue to
    pass the *original* arguments to the subprocess: rewriting a required
    credential here would break token-authenticated tools.

    Handles both ``--password=value`` and ``--password value`` forms and leaves
    non-sensitive arguments untouched apart from ordinary string redaction.
    """
    if not isinstance(arguments, (list, tuple)):
        return redact_value(arguments)

    return _redact_argument_list(list(arguments))


def redact_dict(data: dict[str, Any]) -> dict[str, Any]:
    """Recursively redact secrets from a dictionary.

    Lists of dicts and nested mappings are traversed, so a credential cannot
    survive by being one level deeper than the redactor looked.
    """
    if not isinstance(data, dict):
        return redact_value(data)
    return redact_value(data)


class SecretsRedactionFilter(logging.Filter):
    """
    Logging filter that automatically redacts secrets from log records.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        # Redact from message
        record.msg = redact_string(str(record.msg))

        # Redact every argument shape, including nested lists/dicts and
        # exception text. A logging call must not be able to reintroduce a
        # secret that the message itself did not contain.
        if record.args:
            if isinstance(record.args, dict):
                record.args = redact_dict(record.args)
            else:
                record.args = tuple(
                    redact_value(arg) for arg in record.args
                )

        if record.exc_info and record.exc_info[1] is not None:
            record.exc_text = redact_string(str(record.exc_info[1]))

        return True


class RedactedLogger:
    """
    Logger wrapper that automatically redacts secrets from log output.
    """

    def __init__(self, logger: logging.Logger):
        self.logger = logger

    def _redact_message(
        self, message: str, metadata: dict[str, Any] | None = None
    ) -> tuple[str, dict[str, Any] | None]:
        """Redact secrets from message and metadata."""
        message = redact_string(message)
        if metadata:
            metadata = redact_dict(metadata)
        return message, metadata

    def debug(self, message: str, **kwargs):
        msg, meta = self._redact_message(message, kwargs)
        self.logger.debug(msg, **(meta if meta else {}))

    def info(self, message: str, **kwargs):
        msg, meta = self._redact_message(message, kwargs)
        self.logger.info(msg, **(meta if meta else {}))

    def warning(self, message: str, **kwargs):
        msg, meta = self._redact_message(message, kwargs)
        self.logger.warning(msg, **(meta if meta else {}))

    def error(self, message: str, **kwargs):
        msg, meta = self._redact_message(message, kwargs)
        self.logger.error(msg, **(meta if meta else {}))


def get_redacted_logger(name: str) -> RedactedLogger:
    """Get a logger that automatically redacts secrets."""
    return RedactedLogger(logging.getLogger(name))


def setup_logging():
    """
    Setup global logging with secrets redaction filter.
    Call this once at application startup to enable automatic redaction
    for all loggers.
    """
    # Get the root logger
    root_logger = logging.getLogger()

    # Add our filter if not already added
    filter_name = "SecretsRedactionFilter"
    if not any(f.name == filter_name for f in root_logger.filters):
        secret_filter = SecretsRedactionFilter(filter_name)
        root_logger.addFilter(secret_filter)

    # Also add to common loggers that might be created before root logger setup
    for logger_name in ["argus", "celery", "uvicorn"]:
        logger = logging.getLogger(logger_name)
        if not any(f.name == filter_name for f in logger.filters):
            # Add filter directly to ensure it works before propagation
            logger.addFilter(SecretsRedactionFilter(filter_name))
            # Ensure propagate is on (default is True, but be explicit)
            logger.propagate = True


# ── Standardized Console Logging Utilities ──────────────────────────────


class ScanLogger:
    """
    Standardized console logger for the scan pipeline.

    Provides banner-style logging for phase boundaries, tool start/complete,
    and LLM call tracing — all with a consistent visual format.

    Usage:
        slog = ScanLogger("recon", engagement_id="abc-123")
        slog.phase_start("Reconnaissance", target="https://example.com")
        slog.tool_start("nuclei", ["-u", "target", "-severity", "high"])
        slog.tool_complete("nuclei", success=True, findings=5, duration_ms=12000)
        slog.phase_complete("recon", status="completed", findings=12)
    """

    # ANSI color codes for terminal output
    _CYAN = "\033[36m"
    _GREEN = "\033[32m"
    _YELLOW = "\033[33m"
    _RED = "\033[31m"
    _MAGENTA = "\033[35m"
    _BLUE = "\033[34m"
    _BOLD = "\033[1m"
    _RESET = "\033[0m"
    _DIM = "\033[2m"

    def __init__(self, phase: str, engagement_id: str = ""):
        self.phase = phase
        self.engagement_id = engagement_id[:8] if engagement_id else ""
        self._start_time = _time.time()
        # ScanLogger pre-formats a message and calls it without arguments, so
        # wrapping the underlying logger is the one place that guarantees every
        # banner, detail string and argument summary is filtered. Explicit
        # redaction remains in the helpers below for defence in depth.
        self._logger = RedactedLogger(logging.getLogger(f"argus.scan.{phase}"))

    def _elapsed(self) -> str:
        seconds = _time.time() - self._start_time
        if seconds < 60:
            return f"{seconds:.1f}s"
        return f"{seconds / 60:.1f}m"

    def _prefix(self) -> str:
        tag = self.phase.upper()
        eid = f"[{self.engagement_id}]" if self.engagement_id else ""
        return f"{self._DIM}{self._elapsed():>8}{self._RESET} {self._BLUE}{tag:>10}{self._RESET} {eid}"

    def phase_start(self, phase_label: str, **details):
        """Log a phase boundary start — emits a prominent banner.

        Args:
            phase_label: Human-readable phase name (e.g. "Reconnaissance")
            **details: Key-value pairs appended as context (target, budget, etc.)
        """
        detail_str = redact_string(" ".join(f"{k}={v}" for k, v in details.items()))
        msg = f"{self._prefix()} {self._CYAN}{self._BOLD}=== {phase_label.upper()} START ==={self._RESET}"
        if detail_str:
            msg += f"  ({detail_str})"
        self._logger.info(msg)

    def phase_complete(self, phase_label: str, status: str = "completed", **details):
        """Log a phase boundary completion.

        Args:
            phase_label: Human-readable phase name
            status: "completed", "failed", or "skipped"
            **details: Key-value pairs (findings, duration, etc.)
        """
        detail_str = redact_string(" ".join(f"{k}={v}" for k, v in details.items()))
        color = (
            self._GREEN
            if status == "completed"
            else self._RED
            if status == "failed"
            else self._YELLOW
        )
        msg = f"{self._prefix()} {color}{self._BOLD}=== {phase_label.upper()} {status.upper()} ==={self._RESET}"
        if detail_str:
            msg += f"  ({detail_str})"
        self._logger.info(msg)

    def phase_header(self, phase_label: str, detail: str = "", **details):
        """Log a phase entry header (less prominent than phase_start).

        Used for sub-phases within a larger phase.

        Args:
            phase_label: Human-readable phase name (e.g. "Port Scan")
            detail: Optional positional detail string (legacy format, e.g. "target=x, ports=y")
            **details: Optional key=value pairs appended as context
        """
        detail_str = redact_string(" ".join(f"{k}={v}" for k, v in details.items()))
        if detail and detail_str:
            detail_str = detail + " | " + detail_str
        elif detail:
            detail_str = detail
        msg = f"{self._prefix()} {self._CYAN}>>> {phase_label}{self._RESET}"
        if detail_str:
            msg += f"  {self._DIM}({detail_str}){self._RESET}"
        self._logger.info(msg)

    def tool_start(self, tool: str, args: list | None = None, **details):
        """Log a tool execution start.

        Args:
            tool: Tool name (e.g. "nuclei", "browser_scan")
            args: Optional list of argument strings (legacy format)
            **details: Optional key=value pairs appended as context
        """
        arg_summary = " ".join(
            str(a) for a in (redact_tool_arguments(args) or [])[:4]
        )
        if len(args or []) > 4:
            arg_summary += "..."
        if details:
            detail_str = redact_string(" ".join(f"{k}={v}" for k, v in details.items()))
            if arg_summary:
                arg_summary += " | " + detail_str
            else:
                arg_summary = detail_str
        msg = f"{self._prefix()}   {self._BOLD}├─{self._RESET} [{tool}] Starting"
        if arg_summary:
            msg += f"  {self._DIM}{arg_summary}{self._RESET}"
        self._logger.info(msg)

    def tool_complete(
        self,
        tool: str,
        success: bool = True,
        findings: int = 0,
        duration_ms: int = 0,
        **details,
    ):
        """Log a tool execution completion with findings count and duration.

        Args:
            tool: Tool name (e.g. "nuclei", "browser_scan")
            success: Whether the tool completed successfully
            findings: Number of findings discovered
            duration_ms: Execution duration in milliseconds
            **details: Optional key=value pairs appended as context
        """
        status_icon = (
            self._GREEN + "✓" + self._RESET
            if success
            else self._RED + "✗" + self._RESET
        )
        dur_str = (
            f"{duration_ms}ms" if duration_ms < 10000 else f"{duration_ms / 1000:.1f}s"
        )
        msg = f"{self._prefix()}   {self._BOLD}└─{self._RESET} [{tool}] {status_icon}  "
        parts = []
        if findings:
            parts.append(f"{findings} finding(s)")
        parts.append(f"{dur_str}")
        if details:
            detail_str = " ".join(f"{k}={v}" for k, v in details.items())
            parts.append(detail_str)
        msg += ", ".join(parts)
        self._logger.info(msg)

    def tool_result(self, tool: str, detail: str):
        """Log a tool result detail line (indented under a tool)."""
        msg = f"{self._prefix()}   {self._DIM}  -> [{tool}] {detail}{self._RESET}"
        self._logger.info(msg)

    def llm_start(self, model: str, action: str = "", **details):
        """Log an LLM call start."""
        detail_str = " ".join(f"{k}={v}" for k, v in details.items()) if details else ""
        action_part = f" {action}" if action else ""
        detail_part = f"  ({detail_str})" if detail_str else ""
        msg = f"{self._prefix()}   {self._MAGENTA}┌─ LLM [{model}]{action_part}{detail_part}{self._RESET}"
        self._logger.info(msg)

    def llm_complete(
        self,
        model: str,
        duration_ms: int = 0,
        tokens: int = 0,
        cost: float = 0.0,
        **details,
    ):
        """Log an LLM call completion."""
        dur_str = (
            f"{duration_ms}ms" if duration_ms < 10000 else f"{duration_ms / 1000:.1f}s"
        )
        msg = f"{self._prefix()}   {self._MAGENTA}└─ LLM [{model}] ✓ {dur_str}"
        if tokens:
            msg += f", {tokens} tokens"
        if cost:
            msg += f", ${cost:.6f}"
        if details:
            msg += " (" + " ".join(f"{k}={v}" for k, v in details.items()) + ")"
        msg += self._RESET
        self._logger.info(msg)

    def llm_result(self, detail: str, *args):
        """Log an LLM result detail.

        Supports printf-style format substitution via *args:
            slog.llm_result("Found %d findings", count)
            slog.llm_result("Static message")
        """
        if args:
            detail = detail % args
        msg = f"{self._prefix()}   {self._DIM}  -> {detail}{self._RESET}"
        self._logger.info(msg)

    def debug(self, message: str, *args, **kwargs):
        """Log a debug message with the standard prefix.

        Supports printf-style format substitution via *args, matching the
        standard logging.Logger.debug() API:
            slog.debug("Processing %d items", count)
            slog.debug("Static debug message")
        """
        if args:
            message = message % args
        msg = f"{self._prefix()}  {message}"
        self._logger.debug(msg, **kwargs)

    def info(self, message: str, *args, **kwargs):
        """Log a simple info message with the standard prefix.

        Supports printf-style format substitution via *args, matching the
        standard logging.Logger.info() API:
            slog.info("Found %d findings", count)
            slog.info("Static message")
        """
        if args:
            message = message % args
        msg = f"{self._prefix()}  {message}"
        self._logger.info(msg, **kwargs)

    def warn(self, message: str, *args, **kwargs):
        """Log a warning message with the standard prefix.

        Supports printf-style format substitution via *args:
            slog.warn("Found %d suspicious entries", count)
            slog.warn("Static warning message")
        """
        if args:
            message = message % args
        msg = f"{self._prefix()}  {self._YELLOW}{message}{self._RESET}"
        self._logger.warning(msg, **kwargs)

    def warning(self, message: str, *args, **kwargs):
        """Alias for warn(). Using the standard logging API name."""
        self.warn(message, *args, **kwargs)

    def error(self, message: str, *args, **kwargs):
        """Log an error message with the standard prefix.

        Supports printf-style format substitution via *args:
            slog.error("Failed after %d attempts: %s", retries, detail)
            slog.error("Static error message")
        """
        if args:
            message = message % args
        msg = f"{self._prefix()}  {self._RED}{self._BOLD}ERROR: {message}{self._RESET}"
        self._logger.error(msg, **kwargs)

    def target_start(self, target: str, index: int = 0, total: int = 1):
        """Log the start of processing a specific target."""
        label = f"[{index}/{total}]" if total > 1 else ""
        msg = f"{self._prefix()}   {self._BOLD}┌─ Target{label}: {target}{self._RESET}"
        self._logger.info(msg)

    def target_complete(self, target: str, findings: int = 0, tools: int = 0):
        """Log the completion of processing a target."""
        msg = f"{self._prefix()}   {self._BOLD}└─ Target: {target}{self._RESET} — {findings} findings, {tools} tools"
        self._logger.info(msg)

    def agent_iteration(
        self, iteration: int, tool: str, reasoning: str = "", cost: float = 0.0
    ):
        """Log an agent loop iteration."""
        rsn = f" — {reasoning[:80]}" if reasoning else ""
        cost_str = f" [${cost:.6f}]" if cost else ""
        msg = f"{self._prefix()}   {self._BLUE}├─ Iter {iteration}:{self._RESET} [{tool}]{rsn}{cost_str}"
        self._logger.info(msg)

    def agent_complete(self, tools_ran: int, total_cost: float = 0.0):
        """Log agent completion summary."""
        msg = f"{self._prefix()}   {self._BLUE}└─ AGENT: ran {tools_ran} tools"
        if total_cost:
            msg += f", total cost=${total_cost:.4f}"
        self._logger.info(msg)

    def swarm_activate(self, agents: list[str]):
        """Log swarm agent activations."""
        msg = f"{self._prefix()}   {self._MAGENTA}SWARM: activated {len(agents)} specialist(s): {', '.join(agents)}{self._RESET}"
        self._logger.info(msg)

    def swarm_complete(self, raw: int, deduped: int):
        """Log swarm completion with dedup stats."""
        msg = f"{self._prefix()}   {self._MAGENTA}SWARM: {raw} raw → {deduped} deduped findings{self._RESET}"
        self._logger.info(msg)

    def dispatch(self, task_name: str, task_id: str = ""):
        """Log a downstream task dispatch."""
        tid = f" (id={task_id})" if task_id else ""
        msg = f"{self._prefix()}  {self._GREEN}-> Dispatching: {task_name}{tid}{self._RESET}"
        self._logger.info(msg)

    def transition(self, from_state: str, to_state: str, reason: str = ""):
        """Log a state transition."""
        rsn = f": {reason}" if reason else ""
        msg = f"{self._prefix()}  {self._YELLOW}~> State: {from_state} -> {to_state}{rsn}{self._RESET}"
        self._logger.info(msg)
