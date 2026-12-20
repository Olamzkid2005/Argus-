"""
Tool Runner - Executes security tools safely in sandboxed environment

Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 5.6, 5.7, 20.4, 21.1, 21.2, 22.1
"""

import contextlib
import logging
import os
import select
import shutil
import site
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from cache import CacheMode, cache
from config.constants import CIRCUIT_BREAKER_COOLDOWN, CIRCUIT_BREAKER_THRESHOLD
from database.repositories.engagement_repository import EngagementRepository
from database.repositories.tool_metrics_repository import ToolMetricsRepository
from error_classifier import ErrorCode
from exceptions import SecurityError
from runtime.concurrency import (
    HIGH_COST_SEMAPHORE,
    HIGH_COST_TOOLS,
    SUBPROCESS_SEMAPHORE,
)
from runtime.rate_limiter import PER_HOST_LIMITER, acquire_for_execution, extract_host
from runtime.response_provenance import classify_text_provenance
from streaming import emit_error_hint
from tool_core._compat import UTC
from tool_core.result import ToolStatus, UnifiedToolResult
from tools.circuit_breaker import (
    CircuitOpenError,
    ToolCircuitBreakerManager,
)
from tools.process_ownership import (
    get_process_registry,
    register_process,
    unregister_process,
)
from tools.scope_config import (
    MISSING_SCOPE,
    SCOPE_UNAVAILABLE,
    PersistedScope,
    parse_persisted_scope,
)
from tools.tool_utils import env_for_declared_vars
from tracing import ExecutionSpan, StructuredLogger
from utils.error_hints import build_error_hint
from utils.logging_utils import (
    ScanLogger,
    redact_string,
    redact_tool_arguments,
)

logger = logging.getLogger(__name__)


def _is_rate_limited_output(text: str) -> bool:
    lowered = str(text or "").lower()
    if "429" not in lowered:
        return False
    return (
        "rate" in lowered
        or "too many requests" in lowered
        or "http/1.1 429" in lowered
        or "http/2 429" in lowered
    )


class ToolRunner:
    """
    Executes security tools with safety validation and sandboxing.
    MVP implementation uses subprocess with locked environment.
    """

    # Dangerous patterns that should be blocked (literal substring match).
    # These are checked via simple substring matching — no regex interpretation,
    # so metacharacters like |, $, () are treated as plain text, not regex ops.
    # Must be kept in sync with is_dangerous().
    DANGEROUS_PATTERNS = [
        # File/disk destruction
        "rm -rf",
        "rm -fr",
        "rm -r /",
        "mkfs",
        "dd if=",
        # Fork bomb
        ":(){ :|:& };:",
        # Shell command chaining (via injection)
        "; rm",
        "| rm",
        "&& rm",
        "$(rm",
        "`rm",
        # Redirection to devices
        ">/dev/",
        ">/dev/null",
        # Database destruction
        "DROP TABLE",
        "DROP DATABASE",
    ]

    # Database destruction patterns (regex with word boundaries to avoid URL
    # false positives — e.g. "/api/truncate" should NOT be blocked).
    # These use re.search() separately so regex metacharacters like \b work.
    _DANGEROUS_REGEX = [
        r"\bDROP\s+TABLE\b",
        r"\bDROP\s+DATABASE\b",
        r"\bDELETE\s+FROM\b",
        r"\bTRUNCATE\b",
        r"\$\(",  # subshell pattern $()
    ]

    # Short tool names that are dangerous when used standalone.
    # These require word-boundary matching to avoid URL false positives.
    DANGEROUS_TOOLS = {"curl", "wget", "nc", "netcat"}

    # Sensitive file paths (checked via substring — "/etc/passwd" in URL is always suspicious)
    DANGEROUS_PATHS = ["/etc/passwd", "/etc/shadow"]

    def __init__(
        self,
        sandbox_dir: str | None = None,
        connection_string: str = None,
        failure_threshold: int = CIRCUIT_BREAKER_THRESHOLD,
        cooldown_seconds: int = CIRCUIT_BREAKER_COOLDOWN,
        engagement_id: str = None,
    ):
        """
        Initialize Tool Runner

        Args:
            sandbox_dir: Directory for tool execution (default: temp directory)
            connection_string: Database connection string for logging
            failure_threshold: Failures before circuit breaker opens (default: 3)
            cooldown_seconds: Circuit breaker cooldown (default: 300 = 5 min)
            engagement_id: Optional engagement ID for org-scoped metrics
        """
        self.engagement_id = engagement_id
        #: Cached typed authorization answer for this job (see `_scope_authority`).
        self._authority: PersistedScope | None = None
        if sandbox_dir:
            self.sandbox_dir = Path(sandbox_dir)
            self.sandbox_dir.mkdir(parents=True, exist_ok=True)
        else:
            self.sandbox_dir = Path(tempfile.mkdtemp(prefix="argus_sandbox_"))

        # Initialize tracing
        self.connection_string = connection_string or os.getenv("DATABASE_URL")
        self.logger = StructuredLogger(self.connection_string)
        self.span_recorder = ExecutionSpan(self.connection_string)

        # Initialize metrics repository
        self.metrics_repo = (
            ToolMetricsRepository(self.connection_string)
            if self.connection_string
            else None
        )

        # Initialize per-tool circuit breakers for resilience
        self._failure_threshold = failure_threshold
        self._cooldown_seconds = cooldown_seconds
        self._circuit_breaker_mgr = ToolCircuitBreakerManager(
            failure_threshold=self._failure_threshold,
            cooldown_seconds=self._cooldown_seconds,
        )

    def _scope_authority(self) -> PersistedScope:
        """Typed authorization answer for this engagement.

        ``valid`` is authoritative, ``missing`` may fall back to the published
        run scope (the local/SQLite path), and ``invalid``/``unavailable`` deny:
        a corrupt or unreadable record must never be read as "no restriction",
        which is how ``ARGUS_ALLOW_UNSCOPED`` used to reopen it.

        Cached per runner: the record is read once per job rather than once per
        tool invocation, and every call site in this process sees one answer.
        """
        if self._authority is not None:
            return self._authority
        if not self.engagement_id or not self.connection_string:
            # No database-backed engagement: the published run scope is the only
            # statement of authorization (local runs).
            self._authority = MISSING_SCOPE
            return self._authority

        # A local engagement id (``ENG-...``, minted into the TUI's SQLite store)
        # cannot name a PostgreSQL row. Querying it would raise
        # ``invalid input syntax for type uuid``, which is a *known absence*, not
        # an outage — the published run scope then applies exactly as before.
        from utils.validation import is_uuid

        if not is_uuid(self.engagement_id):
            self._authority = MISSING_SCOPE
            return self._authority

        # Local mode has no PostgreSQL engagement by design; reading one would
        # raise a local-mode error. That is the same known absence (the run
        # scope applies), not an unreadable authority.
        try:
            from database.connection import local_mode_active

            if local_mode_active():
                self._authority = MISSING_SCOPE
                return self._authority
        except Exception:  # noqa: BLE001 - an unreadable flag is not a decision
            pass

        try:
            repo = EngagementRepository(connection=self.connection_string)
            engagement = repo.find_by_id(self.engagement_id)
        except Exception as exc:  # a failed read is an outage, not an absence
            if getattr(exc, "pgcode", "") == "22P02":
                self._authority = MISSING_SCOPE
                return self._authority
            self._authority = PersistedScope(SCOPE_UNAVAILABLE, error=str(exc))
            return self._authority
        if not engagement:
            self._authority = MISSING_SCOPE
            return self._authority

        # Same precedence and the same parser as every other reader of this
        # authority: column (migration 022), then the two legacy metadata keys.
        # One parser means a recorded scope cannot be read one way by the gate
        # and another way by the resolver.
        metadata = engagement.get("metadata") or {}
        for value in (
            engagement.get("authorized_scope"),
            metadata.get("authorized_scope"),
            metadata.get("_authorized_scope"),
        ):
            record = parse_persisted_scope(value)
            if record.valid or record.invalid:
                self._authority = record
                return record
        self._authority = MISSING_SCOPE
        return self._authority

    def _load_authorized_scope(self) -> dict | None:
        """The authorized scope dict for this engagement, when it is valid.

        Compatibility projection of :meth:`_scope_authority`; kept as the seam
        the existing gate tests patch. A caller that can continue after ``None``
        must check :meth:`_scope_authority` so corruption is denied rather than
        treated as an absent scope.
        """
        return self._scope_authority().as_scope()

    def _scope_block_reason(self, target: str) -> str | None:
        """Why this target must not be scanned, or None when it is authorized.

        Two sources, in order:

        1. The engagement record's ``authorized_scope`` (domains / IP ranges),
           which is how Postgres-backed deployments authorize a run.
        2. The run scope the orchestrator published with
           ``scope_validator.set_process_scope`` — the local/SQLite path, where
           the job payload is the only statement of authorization and no
           engagement record carries one.

        Fails closed: when neither source authorizes the target it is rejected,
        and the message says which sources were consulted so a denied run is
        diagnosable from the tool result alone.
        """
        from tools.scope_validator import (
            ScopeValidator,
            ScopeViolationError,
            validate_target_scope,
        )

        authority = self._scope_authority()
        if authority.invalid:
            return (
                f"Target '{target}' rejected: the engagement's recorded "
                f"authorized_scope is unusable ({authority.error}). Refusing every "
                f"target until the record is corrected; no environment override "
                f"can reopen it."
            )
        if authority.unavailable:
            return (
                f"Target '{target}' rejected: the engagement's authorization "
                f"record could not be read ({authority.error or 'no reason given'}). "
                f"Refusing every target rather than substituting another source."
            )

        scope = self._load_authorized_scope()
        if scope:
            validator = ScopeValidator(self.engagement_id or "", scope)
            try:
                validator.validate_target(target)
            except ScopeViolationError as e:
                return str(e)
            return None

        if not validate_target_scope(target, self.engagement_id or ""):
            return (
                f"Target '{target}' rejected: the engagement record carries no "
                f"authorized_scope and this process has no published run scope. "
                f"Set the job's scope (mode/allowed_targets), configure "
                f"authorized_scope on the engagement, or allow unscoped runs with "
                f"ARGUS_ALLOW_UNSCOPED=1."
            )
        return None

    def authorize_http_request(
        self, url: str, *, allowed_targets: list[str] | None = None
    ) -> str | None:
        """Authorize one verifier HTTP request through the ToolRunner gate.

        Uses the engagement scope or an explicit verifier allowlist, plus the
        egress policy. Returns None when allowed, else the refusal reason.
        """
        from tools.egress_policy import authorize_tool_egress
        from tools.scope_validator import authorize_target

        def _target_check(candidate: str) -> str | None:
            if allowed_targets:
                from security_verification.common import is_test_environment

                decision = authorize_target(
                    candidate,
                    self.engagement_id or None,
                    mode="allowlist",
                    allowed_targets=list(allowed_targets),
                    reject_internal=not is_test_environment(),
                )
                if decision.authorized:
                    return None
                return decision.reason or "target is outside authorized scope"
            return self._scope_block_reason(candidate)

        decision = authorize_tool_egress(
            "web_scanner", [url], target_check=_target_check
        )
        if not decision.allowed:
            return decision.reason
        if not decision.targets:
            return _target_check(url)
        return None

    def _egress_block(self, tool: str, args: list[str]):
        """Egress-policy verdict for this invocation (Stage 3.2 item 3).

        External tools make their own connections, so the only control point is
        before the process starts. The policy parses every destination in the
        argv and delegates the scope decision to ``_scope_block_reason`` — one
        authorization source — while excluding tools whose traffic cannot stay
        on the target and refusing vendor-update flags.

        In strict mode the tool's required transports must also all have an
        enforceable boundary on this host; otherwise the tool is refused rather
        than run unconfined.
        """
        from tools.egress_policy import authorize_tool_egress

        decision = authorize_tool_egress(
            tool, args, target_check=self._scope_block_reason
        )
        if not decision.allowed:
            return decision
        from runtime.egress_authority import strict_egress_enabled

        if strict_egress_enabled():
            from runtime.egress_transports import strict_transport_block

            reason = strict_transport_block(tool)
            if reason:
                from tools.egress_policy import EgressDecision

                return EgressDecision(
                    allowed=False,
                    reason=reason,
                    tool_class="strict_transport",
                    targets=decision.targets,
                )
        return decision

    def _audit_invocation(
        self, tool: str, args: list[str], allowed: bool, reason: str
    ) -> str:
        """Durably record invocation-level authorization for this launch.

        This is not a connection record: an unconfined scanner's own
        connections are not observed, and the record says so through its
        transport status. Returns the invocation id; raises when the record
        cannot be persisted in strict mode.
        """
        from runtime.egress_audit import NetworkAuditRecorder, new_invocation_id
        from runtime.egress_authority import strict_egress_enabled
        from runtime.egress_transports import transport_profile

        invocation_id = new_invocation_id()
        if not self.engagement_id:
            # No engagement means no authoritative journal to write to; the
            # strict mode refusal happens elsewhere (scope), never a silent run.
            return invocation_id
        try:
            recorder = NetworkAuditRecorder(
                self.engagement_id, tool="tool_runner", action_id=invocation_id
            )
            profile = transport_profile(tool)
            recorder.invocation(
                invocation_id,
                tool=tool,
                target=self._extract_target(args) or " ".join(args)[:200],
                allowed=allowed,
                reason=reason,
                transport_status=(
                    "ENFORCED" if profile.confinable() else "STATIC_ONLY"
                ),
                required=strict_egress_enabled(),
            )
        except Exception as exc:  # noqa: BLE001 - strict mode must not run unaudited
            from runtime.egress_audit import AuditUnavailable

            if strict_egress_enabled():
                raise AuditUnavailable(
                    f"the invocation audit could not be persisted: {exc}"
                ) from exc
            logger.warning("invocation audit could not be persisted: %s", exc)
        return invocation_id

    def _policy_block(self, tool: str) -> str | None:
        """Engagement-policy verdict for this tool (Phase 6).

        Checked before egress and before the process exists: a prohibited or
        non-permitted testing method, an expired policy, a closed testing window,
        a missing or over-age authentication session or an exhausted rate limit is
        a policy refusal, not a scope or availability problem. Only the authored
        registry data is consulted (``ToolDefinition.phases`` /
        ``exploit_categories``), so this can narrow what runs but never widen it.

        Authentication is passed as the safe session description from
        :func:`load_authentication_state` — never as a credential.
        """
        engagement_id = getattr(self, "engagement_id", None)
        if not engagement_id:
            return None
        try:
            from runtime.engagement_policy import evaluate_execution_gate

            # The one gate: resolve, clamp the existing limiter, evaluate
            # expiry/window/authentication/methods, and audit a refusal. Using
            # the same call as ``MCPServer.call_tool`` is what keeps the direct
            # MCP route and the ToolRunner route from drifting apart.
            _, decision = evaluate_execution_gate(
                engagement_id, tool=tool, scope="tool_runner.dispatch"
            )
        except Exception as exc:  # noqa: BLE001 - a policy failure must not allow
            logger.warning("Engagement policy could not be evaluated for %s: %s", tool, exc)
            return (
                f"Tool '{tool}' refused: the engagement policy could not be "
                f"evaluated ({exc})."
            )
        if decision.allowed:
            return None
        return f"Tool '{tool}' refused by the engagement policy: {decision.reason}."

    # File extensions that appear in tool args but are NOT valid TLDs.
    # Used by _extract_target to filter out non-target args like .nse scripts,
    # .txt wordlists, .json configs, .yaml templates, etc.
    _NON_TARGET_EXTENSIONS: frozenset = frozenset({
        ".nse", ".txt", ".json", ".yaml", ".yml", ".xml",
        ".csv", ".py", ".js", ".ts", ".md", ".conf", ".cfg",
        ".toml", ".ini", ".php", ".html", ".css", ".pdf",
        ".png", ".jpg", ".gif", ".svg", ".zip", ".tar.gz",
        ".gz", ".bz2", ".xz", ".so", ".dll", ".exe",
        ".pem", ".key", ".crt", ".cert",
        ".nmap", ".gnmap",
    })

    # Flags that indicate the next argument is a target URL/hostname.
    # Used by _extract_target to extract targets even when they don't
    # contain dots or look like URLs (e.g. "-u localhost").
    _TARGET_FLAGS: frozenset = frozenset({
        "-u", "--url",
        "-host",
        "--target",
    })

    def _extract_target(self, args: list[str]) -> str | None:
        r"""
        Extract a target URL/hostname from tool arguments.

        Uses a priority-based approach:
        1. ``http://`` or ``https://`` URLs are always treated as targets
        2. Flag-aware: values following known target flags (``-u``,
           ``--url``, ``-host``, ``--target``) are extracted regardless
           of their format — handles ``-u localhost``, ``--url=example.com``
        3. Positional args (not flags) containing dots are inspected:
           - Filtered out if they have known non-TLD file extensions
             (``.nse``, ``.txt``, ``.json``, etc.)
           - Filtered out if they contain path separators (``/``, ``\ ``)
           - Filtered out if they are a bare ``.`` (current directory)
           - Remaining args with dots are treated as hostnames/targets

        Returns:
            The first recognised target string, or ``None`` if no target found.
        """
        # First pass: URLs are always targets
        for arg in args:
            lowered = arg.lower()
            if lowered.startswith(("http://", "https://")):
                return arg

        # Second pass: flag-aware — extract values after known target flags
        i = 0
        while i < len(args):
            arg = args[i]
            # Handle --flag=value combined format
            if "=" in arg and arg.split("=", 1)[0] in self._TARGET_FLAGS:
                return arg.split("=", 1)[1]
            # Handle -flag value separate format
            elif (
                arg in self._TARGET_FLAGS
                and i + 1 < len(args)
                and not args[i + 1].startswith("-")
            ):
                return args[i + 1]
            i += 1

        # Third pass: look for hostnames/IPs, filtering out non-target patterns
        for arg in args:
            if arg.startswith("-"):
                continue  # Skip flags/options
            if "." not in arg:
                continue  # Must contain a dot (hostname, IP, or file ref)
            if arg == ".":
                continue  # Bare "." is a current-directory reference

            lowered = arg.lower()

            # Filter out values that are clearly file paths (contain path separators)
            if "/" in arg or "\\" in arg:
                continue

            # Filter out values with known non-TLD file extensions
            if any(lowered.endswith(ext) for ext in self._NON_TARGET_EXTENSIONS):
                continue

            # Likely a hostname/domain or IP address
            return arg

        return None

    def is_dangerous(self, tool: str, args: list[str]) -> bool:
        """
        Check if tool execution contains dangerous patterns

        Args:
            tool: Tool name/path
            args: Tool arguments

        Returns:
            True if dangerous pattern detected, False otherwise
        """
        # Check tool name against blocked tools (exact match — these are
        # standalone dangerous binaries, not args where false positives occur)
        if tool in self.DANGEROUS_TOOLS:
            return True

        # Check args and full command for dangerous patterns (literal substring match)
        # Patterns like "rm -rf" include the tool name, so we check the combined command
        args_str = " ".join(args)
        full_command = f"{tool} {args_str}"
        for pattern in self.DANGEROUS_PATTERNS:
            if pattern.lower() in full_command.lower():
                return True

        # Check for database destruction patterns using regex word boundaries
        import re
        for pattern in self._DANGEROUS_REGEX:
            if re.search(pattern, full_command, re.IGNORECASE):
                return True

        # Check for sensitive file paths (exact substring)
        for path in self.DANGEROUS_PATHS:
            if path.lower() in args_str.lower() or path.lower() in full_command.lower():
                return True

        return False

    _PYTHONPATH_CACHE: str | None = None  # class-level cache

    @staticmethod
    def _declared_tool(tool: str):
        """The declarative registry entry for *tool*, when one exists."""
        try:
            from tool_definitions import TOOLS as _TOOLS
        except Exception:  # pragma: no cover - definitions always importable
            return None
        return _TOOLS.get(tool)

    def _with_declared_default_args(self, tool: str, args: list[str]) -> list[str]:
        """Prepend the definition's static launcher/flags to caller arguments.

        The MCP and TUI paths already build argv from ``default_args``; the
        direct ``ToolRunner`` path used by the worker's real executor did not.
        A shim declaration therefore lost its script and ran ``python3`` against
        the caller's flags, while scanners lost their required static flags.
        """
        declared = self._declared_tool(tool)
        defaults = [str(part) for part in (getattr(declared, "default_args", ()) or ())]
        if not defaults:
            return list(args)
        return defaults + [str(part) for part in args]

    def _is_path_target_tool(self, tool: str) -> bool:
        """Whether this tool scans filesystem paths rather than network hosts."""
        declared = self._declared_tool(tool)
        return getattr(declared, "target_kind", None) == "path"

    def _missing_required_env(self, tool: str) -> list[str]:
        """Required process credentials this tool declares but cannot receive."""
        declared = self._declared_tool(tool)
        if declared is None:
            return []
        return [
            var
            for var in getattr(declared, "required_env", ()) or ()
            if not os.environ.get(var)
        ]

    def _missing_env_result(
        self, tool: str, args: list[str], missing: list[str]
    ) -> UnifiedToolResult:
        """Refuse a tool whose required credentials are absent (no spawn)."""
        reason = (
            "requires environment variable(s) not set: "
            f"{', '.join(missing)}"
        )
        result = UnifiedToolResult(
            tool_name=tool,
            command=[tool, *redact_tool_arguments(args)],
            target=self._extract_target(args) or "",
            status=ToolStatus.SKIPPED,
            error_type="MissingCredentials",
            error_message=reason,
            error_detail=reason,
            fix_hint=(
                "Set the required environment variable(s) for the worker "
                "process before scheduling this tool."
            ),
        )
        result.mark_finished()
        return result

    def _locked_env(self, tool: str = "") -> dict[str, str]:
        """
        Build the subprocess environment portably.

        PYTHONPATH is assembled from the live interpreter — never hardcoded paths.
        This survives Python upgrades and other machines.

        Args:
            tool: Tool name to determine if proxy should be stripped
        """
        venv_bin = str(Path(sys.executable).parent)

        # --- PYTHONPATH assembly (cached after first call) ---
        if ToolRunner._PYTHONPATH_CACHE is None:
            python_paths: list[str] = []

            # 1. System / venv site-packages
            with contextlib.suppress(AttributeError):
                python_paths.extend(
                    p for p in site.getsitepackages() if os.path.isdir(p)
                )

            # 2. User site-packages (~/.local/lib/... or ~/Library/Python/...)
            user_site = site.getusersitepackages()
            if user_site and os.path.isdir(user_site):
                python_paths.append(user_site)

            # 3. Running interpreter's sys.path (catches editable installs, .pth
            #    files). Skip stdlib dirs: the child may be a *different*
            #    Python version (e.g. `python3` -> 3.15 while the worker venv is
            #    3.11), and putting 3.11 stdlib on PYTHONPATH makes the child
            #    mix stdlib versions (`_sre` mismatch), breaking `import re`.
            def _is_stdlib_dir(p: str) -> bool:
                if "site-packages" in p:
                    return False
                return p.startswith(sys.base_prefix) or "/lib/python3" in p

            python_paths.extend(
                p
                for p in sys.path
                if p and os.path.isdir(p) and not _is_stdlib_dir(p)
            )

            # Deduplicate while preserving order
            seen: set[str] = set()
            unique_paths: list[str] = []
            for p in python_paths:
                if p not in seen:
                    seen.add(p)
                    unique_paths.append(p)
            ToolRunner._PYTHONPATH_CACHE = ":".join(unique_paths)

        python_path_str = ToolRunner._PYTHONPATH_CACHE

        # Tools that must NOT inherit proxy settings (they need full network access)
        no_proxy_tools = {
            "nuclei",
            "dalfox",
            "sqlmap",
            "httpx",
            "nikto",
            "nmap",
            "curl",
            "testssl",
            "arjun",
            "jwt_tool",
            "commix",
        }

        go_bin = os.path.expanduser("~/go/bin")

        # Engagement-scoped pass-through: the dispatcher sets these per run
        # (coverage ledger path, local LLM route). The locked env otherwise
        # drops them and subprocess shims silently run unlogged and
        # unreachable from Ollama.
        #
        # Auth is deliberately NOT in this list. Credentials are process state
        # that belongs to one identity, so they arrive only as a per-invocation
        # `env_overlay` built from that identity's session — never from the
        # parent environment, which every tool would share.
        _passthrough = (
            "ARGUS_COVERAGE_FILE",
            "ARGUS_COVERAGE_BUDGET",
            "OLLAMA_HOST",
            "ARGUS_LOCAL_MODEL",
            "OLLAMA_MODEL",
        )

        env = {
            "PATH": f"{venv_bin}:{go_bin}:/usr/local/bin:/usr/bin:/bin",
            # Pass through HOME so tools (gitleaks, nmap, git, nuclei) can find
            # ~/.config/ and other user-level configuration. Do NOT override it.
            "HOME": os.environ.get("HOME", os.path.expanduser("~")),
            "TMPDIR": str(self.sandbox_dir / "tmp"),
            "PYTHONPATH": python_path_str,
            "PYTHONDONTWRITEBYTECODE": "1",
            # Suppress semgrep telemetry / version-check latency
            "SEMGREP_SEND_METRICS": "off",
            "SEMGREP_ENABLE_VERSION_CHECK": "0",
        }

        # Also check for project venv bin and homebrew bin
        project_venv_bin = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "venv", "bin")
        )
        if project_venv_bin not in env["PATH"] and os.path.isdir(project_venv_bin):
            env["PATH"] = f"{project_venv_bin}:{env['PATH']}"
        homebrew_bin = "/opt/homebrew/bin"
        if homebrew_bin not in env["PATH"] and os.path.isdir(homebrew_bin):
            env["PATH"] = f"{homebrew_bin}:{env['PATH']}"

        for _var in _passthrough:
            _val = os.environ.get(_var)
            if _val:
                env[_var] = _val

        # The run's engagement binding travels to every child so a shim that
        # refuses an unbound security-tool call (delegate_shim,
        # run_agent_tool) is still runnable from here. It comes from this
        # runner's own engagement, never from the parent environment: an
        # ambient ARGUS_ENGAGEMENT_ID must not bind a tool to another run.
        if self.engagement_id:
            env["ARGUS_ENGAGEMENT_ID"] = str(self.engagement_id)

        # Declared process credentials are copied only for the tool that names
        # them. This is deliberately separate from the per-identity
        # ARGUS_AUTH_* overlay: a provider token is process-wide, while a login
        # session belongs to one engagement and identity.
        declared = self._declared_tool(tool)
        if declared is not None:
            env.update(
                env_for_declared_vars(
                    getattr(declared, "required_env", ()),
                    getattr(declared, "optional_env", ()),
                )
            )

        # For web scanning tools, strip proxy so they can reach the internet
        # Semgrep will get proxy settings from parent environment (for validation fallback)
        if tool in no_proxy_tools:
            # Explicitly unset proxy vars - subprocess inherits parent env unless overridden
            env["HTTP_PROXY"] = ""
            env["HTTPS_PROXY"] = ""
            env["http_proxy"] = ""
            env["https_proxy"] = ""
            env["no_proxy"] = "*"  # belt-and-suspenders

        return env

    @staticmethod
    def _shim_attach_failure(tool: str, returncode: int | None) -> bool:
        """Whether a delegate shim ran the scan but could not attach it.

        ``delegate_shim.py`` exits 3 when the findings are complete on stdout
        and only the persistence step failed. The scan is a success with a
        visible persistence warning, matching the MCP and native runners;
        treating it as a failed scan would hide real findings.
        """
        if returncode != 3:
            return False
        declared = ToolRunner._declared_tool(tool)
        return any(
            str(part).endswith("delegate_shim.py")
            for part in (getattr(declared, "default_args", ()) or ())
        )

    def _validate_tool_name(self, tool: str) -> str:
        """Validate tool name does not contain path traversal or shell metacharacters."""
        if not tool or "/" in tool or "\\" in tool or ".." in tool:
            raise SecurityError(f"Invalid tool name blocked (path traversal): {tool!r}")
        return tool

    @staticmethod
    def _shim_runner(tool: str) -> str | None:
        """The interpreter a shim-provisioned definition declares, if any.

        A shim definition carries ``binary: python3`` and a repository shim
        script among its args (``argus-workers/tools/scripts/wpscan_shim.py``).
        An ordinary tool carries neither, and returns ``None``.
        """
        try:
            from tool_definitions import TOOLS as _TOOLS
        except Exception:  # pragma: no cover - definitions always importable
            return None
        declared = _TOOLS.get(tool)
        if declared is None:
            return None
        runner = getattr(declared, "binary", None)
        if not runner or runner == tool:
            return None
        if not any(str(arg).endswith(".py") for arg in declared.default_args):
            return None
        return runner

    @staticmethod
    def _absolutize_shim_args(args: list[str]) -> list[str]:
        """Resolve repo-relative shim paths in ``args`` against the repository.

        The MCP dispatcher does this for definition args, but the in-process
        agent builds its argv with ``build_tool_argv`` and the child runs with
        ``cwd=sandbox_dir``, where ``argus-workers/…`` does not exist.
        """
        worker_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        project_root = os.path.dirname(worker_root)  # parent of argus-workers/
        resolved: list[str] = []
        for arg in args:
            text = str(arg)
            if (
                text.endswith(".py")
                and not os.path.isabs(text)
                and (text.startswith("argus-workers/") or text.startswith("tools/"))
            ):
                text = os.path.join(project_root, text)
            resolved.append(text)
        return resolved

    def _resolve_tool_path(self, tool: str) -> str | None:
        """
        Resolve the full path to a tool binary.

        Checks the ToolCache first, then falls back to the shared
        ``tools.tool_utils.resolve_tool_binary()`` which searches the
        augmented PATH (venv/bin, ~/go/bin, /opt/homebrew/bin, etc.).

        Args:
            tool: Tool name (e.g., 'nuclei', 'httpx')

        Returns:
            Full path to the tool binary, the bare tool name when it was not
            found (so PATH lookup at exec time still applies), or ``None`` when
            every candidate is a non-tool shadow (a pip console script).
        """
        self._validate_tool_name(tool)

        # 0. A definition provisioned as a shim runs through another binary —
        # ``binary: python3`` plus a ``scripts/*.py`` path in its args. Resolving
        # the tool's own name here hands the upstream engine the shim script as
        # an argument (``arjun /…/arjun_shim.py --target …``), and reports the
        # tool as unavailable on a worker where the upstream engine was never
        # installed even though the shim is runnable. The interpreter is the
        # entrypoint; the shim path stays in the args.
        shim_runner = self._shim_runner(tool)
        if shim_runner:
            # A Python shim must use the interpreter running this worker. The
            # augmented PATH deliberately puts ~/go/bin and the inherited PATH
            # ahead of the venv, so resolving the literal "python3" here picks
            # the system interpreter — which lacks the repo's dependencies and
            # can even have a mismatched stdlib. MCP already runs launchers under
            # sys.executable; the direct ToolRunner path must agree.
            if shim_runner == "python3":
                return sys.executable
            from tools.tool_utils import resolve_tool_binary

            resolved_runner = resolve_tool_binary(shim_runner)
            if resolved_runner:
                return resolved_runner

        # 1. Check ToolCache first (cached/pre-installed tools)
        try:
            from tools.tool_cache import get_cached_tool

            cached_path = get_cached_tool(tool)
            if cached_path and cached_path.exists():
                logger.debug("Resolved %s via ToolCache: %s", tool, cached_path)
                return str(cached_path)
        except ImportError:
            pass  # ToolCache not available — skip
        except Exception as e:
            logger.debug("ToolCache lookup failed for %s: %s", tool, e)

        # 2. Use shared utility for augmented PATH resolution
        from tools.tool_utils import resolve_tool_binary

        resolved = resolve_tool_binary(tool)
        if resolved:
            return resolved

        # None means "a candidate exists but none of them is this tool" (a pip
        # console script shadowing a native-only tool). Returning the bare name
        # here would run that unrelated script, so let run() report the gap.
        return None

    @staticmethod
    def _redact_sensitive_args(
        args: list[str], env: dict[str, str]
    ) -> tuple[list[str], dict[str, str]]:
        """
        Inject sensitive CLI arguments (API tokens, passwords) into environment
        variables (TOOL_TOKEN, TOOL_SECRET, etc.) so they are available to tools
        that support env-var auth. The CLI arguments themselves are passed through
        unchanged — subprocess.run uses list form (no shell), so the values are
        never interpreted by a shell and cannot cause injection.

        Previously this method replaced CLI values with "__REDACTED__", but no
        tool consumed the TOOL_* env vars. This broke every token-based tool
        (wpscan, etc.) that expects values on the command line.

        Handles both --flag=value and --flag value formats.

        Args:
            args: Original argument list
            env: Environment dict to inject redacted values into

        Returns:
            Tuple of (original_args, updated_env) — args are passed through
            unchanged; env receives TOOL_* vars as a bonus.
        """
        # Sensitive flag prefixes to detect.
        sensitive_prefixes = (
            "--api-token",
            "--token",
            "--password",
            "--secret",
            "--auth",
        )
        i = 0
        while i < len(args):
            arg = args[i]
            # Handle --flag=value format: split on '=' and check the key part
            if "=" in arg and any(
                arg.split("=")[0].startswith(p) for p in sensitive_prefixes
            ):
                flag_key, flag_value = arg.split("=", 1)
                env[f"TOOL_{flag_key.removeprefix('--').upper().replace('-', '_')}"] = (
                    flag_value
                )
                i += 1
                continue
            if any(arg.startswith(p) for p in sensitive_prefixes):
                flag = arg
                value = (
                    args[i + 1]
                    if i + 1 < len(args) and not args[i + 1].startswith("--")
                    else ""
                )
                if value:
                    env[f"TOOL_{flag.removeprefix('--').upper().replace('-', '_')}"] = (
                        value
                    )
                    i += 2
                    continue
            i += 1
        # Pass args through unchanged — subprocess uses list form, no shell involved
        return args[:], env

    def run(
        self,
        tool: str,
        args: list[str],
        timeout: int = 180,
        cache_mode: CacheMode = CacheMode.NORMAL,
        env_overlay: dict[str, str] | None = None,
    ) -> UnifiedToolResult:
        """
        Execute tool with safety validation

        Args:
            tool: Tool name/path to execute
            args: List of arguments
            timeout: Timeout in seconds (default: 180)
            cache_mode: Cache execution mode (default: NORMAL).
                        NO_CACHE skips both reads and writes.
                        REFRESH skips reads but still writes results.
            env_overlay: Extra environment for this child only, e.g. the
                        resolved identity's ARGUS_AUTH_* values. Never
                        inherited from the parent environment.

        Returns:
            UnifiedToolResult with stdout, stderr, exit_code, status

        Raises:
            SecurityError: If dangerous payload detected
            subprocess.TimeoutExpired: If execution times out
        """
        args = self._with_declared_default_args(tool, args)

        # Engagement policy — Phase 6. A prohibited method, an expired policy or
        # a closed testing window refuses before egress and before any process.
        policy_block = self._policy_block(tool)
        if policy_block:
            logger.warning("Engagement policy blocked %s: %s", tool, policy_block)
            result = UnifiedToolResult(
                tool_name=tool,
                stdout="",
                stderr=policy_block,
                exit_code=1,
                status=ToolStatus.SCOPE_ERROR,
            )
            result.mark_finished()
            return result

        # Egress policy — decided before the process exists, because an external
        # tool's own connections cannot be intercepted once it is running. It
        # comes first so a tool that can never meet the policy says so, instead
        # of being reported as an ordinary out-of-scope target. Its target check
        # delegates to _scope_block_reason, so scope is still enforced here.
        egress = self._egress_block(tool, args)
        if not egress.allowed:
            status = (
                ToolStatus.SKIPPED
                if egress.tool_class == "third_party"
                else ToolStatus.SCOPE_ERROR
            )
            logger.warning("Egress policy blocked %s: %s", tool, egress.reason)
            result = UnifiedToolResult(
                tool_name=tool,
                stdout="",
                stderr=egress.reason,
                exit_code=1,
                status=status,
                # Structured consumers read error_*; leaving them blank is how a
                # refusal reached the planner as a bare SCOPE_ERROR with no
                # explanation, while the reason sat unused in stderr.
                error_type="EgressPolicyViolation",
                error_message=egress.reason,
                error_detail=egress.reason,
            )
            result.mark_finished()
            self._audit_invocation(tool, args, False, egress.reason)
            return result

        # Invocation-level authorization is durable before the process exists.
        # It is not a connection record: an unconfined scanner's own sockets are
        # not observable from here, and the record's transport status says so.
        self._audit_invocation(tool, args, True, egress.reason)

        # Scope validation — keep LLM-selected tools within authorized boundaries
        # MUST run before cache check to prevent stale-cached results from
        # bypassing scope enforcement when the authorized scope changes.
        target = self._extract_target(args)
        if target and not self._is_path_target_tool(tool):
            block_reason = self._scope_block_reason(target)
            if block_reason:
                result = UnifiedToolResult(
                    tool_name=tool,
                    stdout="",
                    stderr=block_reason,
                    exit_code=1,
                    status=ToolStatus.SCOPE_ERROR,
                    error_type="ScopeViolation",
                    error_message=block_reason,
                    error_detail=block_reason,
                )
                result.mark_finished()
                return result

        # A tool whose genuinely required credentials cannot reach its child can
        # only fail. Refuse before cache lookup so a stale successful result
        # cannot hide the missing credential.
        _missing_env = self._missing_required_env(tool)
        if _missing_env:
            return self._missing_env_result(tool, args, _missing_env)

        # Cache check — skip on NO_CACHE and REFRESH modes
        import hashlib

        args_key = str(tuple(args))
        cache_key = f"tool_result:{tool}:{hashlib.md5(args_key.encode(), usedforsecurity=False).hexdigest()}"
        if cache_mode == CacheMode.NORMAL:
            cached_result = cache.get(cache_key)
            if cached_result is not None:
                return UnifiedToolResult.from_legacy_dict(
                    cached_result, tool_name_hint=tool
                )
        else:
            if cache_mode == CacheMode.NO_CACHE:
                cache.record_bypass()
            elif cache_mode == CacheMode.REFRESH:
                cache.record_refresh()
            logger.debug(
                "Cache %s for %s (mode=%s)",
                "skipped" if cache_mode == CacheMode.NO_CACHE else "refreshing",
                tool,
                cache_mode.value,
            )
        # Safety check
        if self.is_dangerous(tool, args):
            raise SecurityError(f"Blocked dangerous payload: {tool} {' '.join(args)}")

        # Create temp directory if it doesn't exist
        tmp_dir = self.sandbox_dir / "tmp"
        tmp_dir.mkdir(exist_ok=True)

        env = self._locked_env(tool)
        if env_overlay:
            env.update(env_overlay)

        # Detect and redact sensitive arguments (API tokens, passwords) that would
        # otherwise be visible in /proc/<pid>/cmdline. Instead of passing them as
        # CLI flags, inject them as environment variables (TOOL_TOKEN, TOOL_SECRET).
        args, env = self._redact_sensitive_args(args, env)

        # Per-host rate limiting — extract target hostname from args. The
        # engine may already hold this execution's slot; acquire_for_execution
        # keeps it to one acquisition rather than two.
        _target_host = next((extract_host(a) for a in args if extract_host(a)), None)
        acquire_for_execution(_target_host, engagement_id=self.engagement_id)

        # Record start time
        start_time = time.time()

        slog = ScanLogger("tool_runner", engagement_id=self.engagement_id or "")
        slog.tool_start(tool, ["running"])

        # Execute with span tracing
        with self.span_recorder.span(ExecutionSpan.SPAN_TOOL_EXECUTION, {"tool": tool}):
            # Resolve tool binary path for tools not in locked PATH
            tool_path = self._resolve_tool_path(tool)

            # Fail LOUDLY when the binary is missing instead of letting
            # subprocess raise a confusing FileNotFoundError that surfaces as a
            # generic EXCEPTION result. NOT_INSTALLED is a fatal status, so the
            # agent and operator both see the real cause + an install hint.
            if tool_path is None:
                from tools.tool_utils import shadowing_diagnostic

                reason = shadowing_diagnostic(tool)
                logger.error(
                    "Tool %r is not usable: %s",
                    tool,
                    reason or "no executable found on the worker PATH",
                )
                result = UnifiedToolResult.not_installed(
                    tool,
                    command=[tool] + redact_tool_arguments(args),
                    target=self._extract_target(args) or "",
                    reason=reason,
                )
                result.mark_finished()
                return result

            if not os.path.isfile(tool_path) and shutil.which(tool_path) is None:
                logger.error(
                    "Tool %r is not installed (resolved=%r) — refusing to run. "
                    "Install via 'python scripts/install_tools.py' or ensure the "
                    "binary is on the worker PATH.",
                    tool,
                    tool_path,
                )
                result = UnifiedToolResult.not_installed(
                    tool,
                    command=[tool_path] + redact_tool_arguments(args),
                    target=self._extract_target(args) or "",
                )
                result.mark_finished()
                return result

            try:
                # Execute with locked environment
                # Limit captured output to prevent OOM from large tool output
                max_output_bytes = 10 * 1024 * 1024  # 10MB
                # Acquire global concurrency semaphore — use stricter limit for
                # high-cost tools (sqlmap, masscan, etc.) to avoid saturating CPU/memory.
                _sem = HIGH_COST_SEMAPHORE if tool in HIGH_COST_TOOLS else SUBPROCESS_SEMAPHORE
                with _sem:
                    proc_result: subprocess.CompletedProcess[str] = self._run_bounded(
                        [tool_path] + self._absolutize_shim_args(args),
                        timeout=timeout,
                        cwd=str(self.sandbox_dir),
                        env=env,
                        max_output_bytes=max_output_bytes,
                    )
                # Truncate oversized output to prevent memory exhaustion.
                # Use byte-level truncation on the encoded string to handle
                # multi-byte UTF-8 characters correctly (H1). Decode safely
                # at the truncated boundary, discarding any partial multi-byte
                # character at the cut point.
                if len(proc_result.stdout.encode("utf-8")) > max_output_bytes:
                    logger.warning(
                        "Truncating stdout for %s (%d bytes > %d limit)",
                        tool,
                        len(proc_result.stdout),
                        max_output_bytes,
                    )
                    stdout_bytes = proc_result.stdout.encode("utf-8")[:max_output_bytes]
                    proc_result.stdout = stdout_bytes.decode("utf-8", errors="ignore")
                if len(proc_result.stderr.encode("utf-8")) > max_output_bytes:
                    logger.warning(
                        "Truncating stderr for %s (%d bytes > %d limit)",
                        tool,
                        len(proc_result.stderr),
                        max_output_bytes,
                    )
                    stderr_bytes = proc_result.stderr.encode("utf-8")[:max_output_bytes]
                    proc_result.stderr = stderr_bytes.decode("utf-8", errors="ignore")

                # Calculate duration
                duration_ms = int((time.time() - start_time) * 1000)

                # Determine success
                # Tool-specific exit codes that mean "findings present, not an error"
                # Canonical mapping lives on ToolDefinition.findings_exit_codes
                # (tool_definitions.FINDINGS_EXIT_TOOLS); this local copy must
                # match it — nuclei exit 1 is findings-bearing, not a failure.
                findings_exit_codes = {
                    "semgrep": {1},
                    "bandit": {1},
                    "gitleaks": {1},
                    "dalfox": {1},
                    "trivy": {1},
                    "pip-audit": {1},
                    "nuclei": {1},
                }
                success = (
                    proc_result.returncode == 0
                    or proc_result.returncode in findings_exit_codes.get(tool, set())
                    or self._shim_attach_failure(tool, proc_result.returncode)
                )

                # Record tool metrics (Requirement 22.1)
                if self.metrics_repo:
                    try:
                        self.metrics_repo.record_metric(
                            tool_name=tool,
                            duration_ms=duration_ms,
                            success=success,
                            engagement_id=self.engagement_id,
                        )
                    except Exception as metric_error:
                        # Don't fail execution if metrics recording fails
                        logger.warning("Failed to record tool metric: %s", metric_error)

                # Console logging
                slog.tool_complete(tool, success=success, findings=0)

                # Log tool execution
                try:
                    self.logger.log_tool_executed(
                        tool_name=tool,
                        arguments=redact_tool_arguments(args),
                        duration_ms=duration_ms,
                        success=success,
                        return_code=proc_result.returncode,
                    )
                except Exception as log_err:
                    logger.warning("Failed to log tool execution: %s", log_err)

                _combined_output = proc_result.stderr + "\n" + proc_result.stdout
                _provenance = classify_text_provenance(_combined_output)
                if _provenance:
                    slog.info(
                        "response provenance: layer=%s status=%s edge=%s origin=%s challenge=%s",
                        _provenance.get("layer"),
                        _provenance.get("status_code"),
                        _provenance.get("edge_reached"),
                        _provenance.get("origin_reached"),
                        _provenance.get("challenge"),
                    )
                tool_result = UnifiedToolResult(
                    tool_name=tool,
                    command=[tool_path] + redact_tool_arguments(args),
                    target="",
                    status=ToolStatus.SUCCESS
                    if (
                        proc_result.returncode == 0
                        or proc_result.returncode in findings_exit_codes.get(tool, set())
                        or self._shim_attach_failure(tool, proc_result.returncode)
                    )
                    else ToolStatus.NONZERO_EXIT,
                    stdout=proc_result.stdout,
                    stderr=proc_result.stderr,
                    exit_code=proc_result.returncode,
                    started_at=datetime.fromtimestamp(start_time, tz=UTC),
                    duration_seconds=time.time() - start_time,
                    error_message="",
                    response_provenance=_provenance,
                )
                tool_result.mark_finished()

                # Cross-tool backpressure: classify the tool's HTTP outcome and
                # let the shared governor apply the strategy (blocker 44).
                # Retry-After is respected; a timeout or 5xx is never treated as
                # proof the endpoint does not exist.
                if _target_host:
                    from runtime.rate_limiter import classify_tool_output

                    _outcome = classify_tool_output(
                        proc_result.stderr + "\n" + proc_result.stdout,
                        returncode=proc_result.returncode,
                    )
                    _classification = _outcome.get("classification")
                    if _classification == "rate_limited":
                        PER_HOST_LIMITER.classify_response(
                            _target_host,
                            status_code=_outcome.get("status_code") or 429,
                            retry_after=_outcome.get("retry_after"),
                            engagement_id=self.engagement_id,
                        )
                    elif _classification == "success" and proc_result.returncode == 0:
                        # Non-429 success — recover backpressure gradually.
                        PER_HOST_LIMITER.note_success(
                            _target_host, engagement_id=self.engagement_id
                        )
                    elif _classification == "unknown" and proc_result.returncode == 0:
                        PER_HOST_LIMITER.clear_backpressure(
                            _target_host, engagement_id=self.engagement_id
                        )

                # Cache only successful runs: a killed or failed result (for
                # example a process stopped by cancel-during-call, exit -15)
                # must never be replayed to a later run.
                _cacheable = (
                    proc_result.returncode == 0
                    or proc_result.returncode in findings_exit_codes.get(tool, set())
                    or self._shim_attach_failure(tool, proc_result.returncode)
                )
                if cache_mode != CacheMode.NO_CACHE and _cacheable:
                    cache.set(cache_key, tool_result.to_legacy_dict(), ttl=300)
                    slog.info("Tool cache set for %s", tool)
                else:
                    slog.info("Tool cache skipped for %s (no_cache mode)", tool)
                return tool_result

            except subprocess.TimeoutExpired:
                duration_ms = int((time.time() - start_time) * 1000)

                # Record tool metrics for timeout (Requirement 22.1)
                if self.metrics_repo:
                    try:
                        self.metrics_repo.record_metric(
                            tool_name=tool,
                            duration_ms=duration_ms,
                            success=False,
                            engagement_id=self.engagement_id,
                        )
                    except Exception as metric_error:
                        logger.warning("Failed to record tool metric: %s", metric_error)

                # Log timeout
                self.logger.log_tool_executed(
                    tool_name=tool,
                    arguments=redact_tool_arguments(args),
                    duration_ms=duration_ms,
                    success=False,
                    return_code=-1,
                )

                # Generate and emit error hint (must never crash the tool)
                try:
                    hint = build_error_hint(
                        TimeoutError(f"Tool {tool} timed out after {timeout}s"),
                        error_code=ErrorCode.TOOL_TIMED_OUT,
                        tool_name=tool,
                        task_name=f"tool_runner.run.{tool}",
                    )
                    if hint and self.engagement_id:
                        emit_error_hint(self.engagement_id, hint)
                except Exception:
                    logger.warning(
                        "Failed to generate error hint for timeout", exc_info=True
                    )

                return UnifiedToolResult(
                    tool_name=tool,
                    command=[tool_path] + redact_tool_arguments(args),
                    status=ToolStatus.TIMEOUT,
                    stderr=f"Tool execution timed out after {timeout} seconds",
                    exit_code=-1,
                    error_message=f"Tool execution timed out after {timeout}s",
                )
            except Exception as e:
                duration_ms = int((time.time() - start_time) * 1000)

                # Record tool metrics for error (Requirement 22.1)
                if self.metrics_repo:
                    try:
                        self.metrics_repo.record_metric(
                            tool_name=tool,
                            duration_ms=duration_ms,
                            success=False,
                            engagement_id=self.engagement_id,
                        )
                    except Exception as metric_error:
                        logger.warning("Failed to record tool metric: %s", metric_error)

                # Log error
                self.logger.log_tool_executed(
                    tool_name=tool,
                    arguments=redact_tool_arguments(args),
                    duration_ms=duration_ms,
                    success=False,
                    return_code=-1,
                )

                # Generate and emit error hint (must never crash the tool)
                try:
                    hint = build_error_hint(
                        e,
                        error_code=None,
                        tool_name=tool,
                        stderr=str(e),
                        task_name=f"tool_runner.run.{tool}",
                    )
                    if hint and self.engagement_id:
                        emit_error_hint(self.engagement_id, hint)
                except Exception:
                    logger.warning(
                        "Failed to generate error hint for exception", exc_info=True
                    )

                safe_error = redact_string(str(e))
                return UnifiedToolResult(
                    tool_name=tool,
                    command=[tool_path] + redact_tool_arguments(args),
                    status=ToolStatus.EXCEPTION,
                    stderr=safe_error,
                    exit_code=-1,
                    error_message=safe_error,
                )

    def _run_bounded(
        self,
        cmd: list[str],
        *,
        timeout: int,
        cwd: str,
        env: dict,
        max_output_bytes: int,
    ) -> subprocess.CompletedProcess[str]:
        """Run a tool while never buffering more than ``max_output_bytes``.

        ``subprocess.run(capture_output=True)`` reads the entire output into
        memory before the caller can truncate it, so a chatty scanner could
        exhaust memory despite the post-hoc limit. This reads both pipes in
        bounded chunks, keeps at most the cap from each, and kills the
        engagement-owned process group once the cap is exceeded — draining the
        rest so the child cannot block on a full pipe.
        """
        proc = subprocess.Popen(  # noqa: S603 — list form, validated args, resolved tool path
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=cwd,
            env=env,
            start_new_session=True,
        )
        owner = self.engagement_id or f"unowned-{proc.pid}"
        register_process(owner, proc)

        buffers: dict[str, list[str]] = {"stdout": [], "stderr": []}
        sizes: dict[str, int] = {"stdout": 0, "stderr": 0}
        over_limit = {"stdout": False, "stderr": False}

        def pump(name: str) -> None:
            stream = getattr(proc, name)
            assert stream is not None
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    return
                encoded = len(chunk.encode("utf-8"))
                remaining = max_output_bytes - sizes[name]
                if remaining > 0:
                    buffers[name].append(chunk[:remaining])
                sizes[name] += encoded
                if sizes[name] > max_output_bytes and not over_limit[name]:
                    over_limit[name] = True
                    logger.warning(
                        "%s exceeded %d byte output limit — killing process group %d",
                        name,
                        max_output_bytes,
                        proc.pid,
                    )
                    try:
                        os.killpg(os.getpgid(proc.pid), 9)
                    except Exception:
                        proc.kill()

        import threading

        readers = [
            threading.Thread(target=pump, args=(name,), daemon=True)
            for name in ("stdout", "stderr")
        ]
        for reader in readers:
            reader.start()

        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), 9)
            except Exception:
                proc.kill()
            for reader in readers:
                reader.join(timeout=5)
            raise
        finally:
            for reader in readers:
                reader.join(timeout=5)
            unregister_process(owner, proc)

        return subprocess.CompletedProcess(
            args=cmd,
            returncode=proc.returncode,
            stdout="".join(buffers["stdout"]),
            stderr="".join(buffers["stderr"]),
        )

    def cancel_engagement(self, engagement_id: str, *, grace_seconds: float = 2.0):
        """Stop only the tools owned by this engagement; reports cleanup."""
        return get_process_registry().terminate_engagement(
            engagement_id, grace_seconds=grace_seconds
        )

    def run_streaming(
        self, tool: str, args: list[str], timeout: int, on_line: Callable[[str], Any]
    ) -> UnifiedToolResult:
        """Stream tool output line by line, calling on_line() for each."""
        tool_path = self._resolve_tool_path(tool)
        if tool_path is None:
            from tools.tool_utils import shadowing_diagnostic

            result = UnifiedToolResult.not_installed(
                tool,
                command=[tool] + redact_tool_arguments(args),
                target=self._extract_target(args) or "",
                reason=shadowing_diagnostic(tool),
            )
            result.mark_finished()
            return result

        # Engagement policy — mirror run()'s pre-spawn check, in the same order
        policy_block = self._policy_block(tool)
        if policy_block:
            logger.warning("Engagement policy blocked %s: %s", tool, policy_block)
            return UnifiedToolResult(
                tool_name=tool,
                stdout="",
                stderr=policy_block,
                exit_code=1,
                status=ToolStatus.SCOPE_ERROR,
            )

        # Egress policy — mirror run()'s pre-spawn check, in the same order
        egress = self._egress_block(tool, args)
        if not egress.allowed:
            status = (
                ToolStatus.SKIPPED
                if egress.tool_class == "third_party"
                else ToolStatus.SCOPE_ERROR
            )
            logger.warning("Egress policy blocked %s: %s", tool, egress.reason)
            self._audit_invocation(tool, args, False, egress.reason)
            return UnifiedToolResult(
                tool_name=tool,
                stdout="",
                stderr=egress.reason,
                exit_code=1,
                status=status,
            )

        self._audit_invocation(tool, args, True, egress.reason)

        # Scope validation — mirror run()'s scope guard
        target = self._extract_target(args)
        if target and not self._is_path_target_tool(tool):
            block_reason = self._scope_block_reason(target)
            if block_reason:
                return UnifiedToolResult(
                    tool_name=tool,
                    stdout="",
                    stderr=block_reason,
                    exit_code=1,
                    status=ToolStatus.SCOPE_ERROR,
                )

        # Safety check — mirror run()'s is_dangerous guard
        if self.is_dangerous(tool, args):
            raise SecurityError(f"Blocked dangerous payload: {tool} {' '.join(args)}")

        _missing_env = self._missing_required_env(tool)
        if _missing_env:
            return self._missing_env_result(tool, args, _missing_env)

        env = self._locked_env(tool)

        # Redact sensitive args from command line (visible in /proc/pid/cmdline)
        args, env = self._redact_sensitive_args(args, env)

        # Per-host rate limiting — extract target hostname from args. Same
        # single-acquisition rule as run(): the engine, when present, owns it.
        _target_host = next((extract_host(a) for a in args if extract_host(a)), None)
        acquire_for_execution(_target_host, engagement_id=self.engagement_id)

        slog = ScanLogger("tool_runner", engagement_id=self.engagement_id or "")
        slog.tool_start(tool, [f"streaming, timeout={timeout}s"])

        # Acquire global concurrency semaphore — same pattern as run()
        _sem = HIGH_COST_SEMAPHORE if tool in HIGH_COST_TOOLS else SUBPROCESS_SEMAPHORE
        stdout_lines = []
        max_streaming_bytes = 50 * 1024 * 1024  # 50MB — stop reading after this
        total_bytes = 0
        start = time.time()
        timed_out = False
        process_killed = False

        _sem.acquire()
        proc = subprocess.Popen(  # noqa: S603 — safe: list form, tool_path resolved internally, args validated by is_dangerous()
            [tool_path] + args,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            cwd=str(self.sandbox_dir),
            env=env,
            # Own process group: cancellation signals exactly this engagement's
            # children and never another run's scanner.
            start_new_session=True,
        )
        _owner = self.engagement_id or f"unowned-{proc.pid}"
        register_process(_owner, proc)

        try:
            assert proc.stdout is not None, "stdout pipe required for streaming"
            while proc.poll() is None:
                if time.time() - start > timeout:
                    proc.kill()
                    process_killed = True
                    timed_out = True
                    break

                ready, _, _ = select.select([proc.stdout], [], [], 0.5)
                if ready:
                    line = proc.stdout.readline()
                    if line:
                        total_bytes += len(line.encode("utf-8"))
                        if total_bytes > max_streaming_bytes:
                            logger.warning(
                                "Streaming output for %s exceeded %d byte limit — killing process",
                                tool,
                                max_streaming_bytes,
                            )
                            proc.kill()
                            process_killed = True
                            break
                        stdout_lines.append(line)
                        try:
                            if on_line(line.rstrip("\n\r")) is False:
                                proc.kill()
                                process_killed = True
                                break
                        except Exception as line_err:
                            logger.debug(
                                "on_line callback failed for %s: %s — continuing",
                                tool,
                                line_err,
                            )

            # Read any remaining output after the process exits
            remaining_stdout, _ = proc.communicate(timeout=5)
            if remaining_stdout:
                for line in remaining_stdout.splitlines(keepends=True):
                    stdout_lines.append(line)
                    try:
                        if on_line(line.rstrip("\n\r")) is False:
                            break
                    except Exception as line_err:
                        logger.debug(
                            "on_line callback failed for %s: %s — continuing",
                            tool,
                            line_err,
                        )

        except subprocess.TimeoutExpired:
            logger.warning("Streaming communicate() timed out for %s, killing", tool)
            proc.kill()
            process_killed = True
            timed_out = True
        except Exception as e:
            logger.warning("Streaming error for %s: %s", tool, e)
            proc.kill()
            process_killed = True

        finally:
            # Ensure process is waited on to prevent zombies.
            # Use a reliable reaping strategy: SIGKILL + busy-wait with increasing delays
            try:
                proc.wait(timeout=5)
            except Exception:
                logger.warning(
                    "Could not wait on %s process (pid=%d) — force-reaping",
                    tool,
                    proc.pid,
                )
                try:
                    import signal as _signal

                    _SIGKILL = getattr(_signal, "SIGKILL", 9)
                    if not process_killed:
                        os.kill(proc.pid, _SIGKILL)
                        process_killed = True
                    # Poll with exponential backoff until reaped (max ~6.3s total)
                    _WNOHANG = getattr(os, "WNOHANG", 1)
                    _WIFEXITED = getattr(os, "WIFEXITED", lambda _s: True)
                    _WEXITSTATUS = getattr(os, "WEXITSTATUS", lambda s: s)
                    _WIFSIGNALED = getattr(os, "WIFSIGNALED", lambda _s: False)
                    _WTERMSIG = getattr(os, "WTERMSIG", lambda _s: 9)
                    for delay in [0.1, 0.2, 0.5, 1.0, 2.0, 2.5]:
                        try:
                            wpid, status = os.waitpid(proc.pid, _WNOHANG)
                            if wpid != 0:
                                # Update returncode from wait status
                                if _WIFEXITED(status):
                                    proc.returncode = _WEXITSTATUS(status)
                                elif _WIFSIGNALED(status):
                                    proc.returncode = -_WTERMSIG(status)
                                else:
                                    proc.returncode = -1
                                break
                        except ChildProcessError:
                            # Process already reaped
                            break
                        time.sleep(delay)
                    else:
                        logger.error(
                            "Failed to reap PID %d for %s after multiple attempts",
                            proc.pid,
                            tool,
                        )
                except Exception as reap_err:
                    logger.error(
                        "Failed to force-reap PID %d for %s: %s",
                        proc.pid,
                        tool,
                        reap_err,
                    )
            finally:
                unregister_process(_owner, proc)
                _sem.release()

        stdout = "".join(stdout_lines)
        returncode = proc.returncode if proc.returncode is not None else -1
        duration_ms = int((time.time() - start) * 1000)

        streaming_success = returncode == 0 or self._shim_attach_failure(
            tool, returncode
        )
        if _target_host:
            if _is_rate_limited_output(stdout):
                PER_HOST_LIMITER.record_backpressure(
                    _target_host, engagement_id=self.engagement_id
                )
            elif streaming_success:
                PER_HOST_LIMITER.clear_backpressure(
                    _target_host, engagement_id=self.engagement_id
                )
        streaming_provenance = classify_text_provenance(stdout)
        if streaming_provenance:
            slog.info(
                "response provenance: layer=%s status=%s challenge=%s",
                streaming_provenance.get("layer"),
                streaming_provenance.get("status_code"),
                streaming_provenance.get("challenge"),
            )
        slog.tool_complete(tool, success=streaming_success, duration_ms=duration_ms)
        return UnifiedToolResult(
            tool_name=tool,
            command=[tool_path] + redact_tool_arguments(args),
            status=ToolStatus.TIMEOUT
            if timed_out
            else ToolStatus.SUCCESS
            if streaming_success
            else ToolStatus.NONZERO_EXIT,
            stdout=stdout,
            exit_code=returncode,
            duration_seconds=(time.time() - start),
            response_provenance=streaming_provenance,
        )

    def run_nuclei(
        self,
        target: str,
        templates_path: str | None = None,
        severity: str | None = None,
        tags: str | None = None,
        timeout: int = 600,
        cache_mode: CacheMode = CacheMode.NORMAL,
    ) -> UnifiedToolResult:
        """
        Execute Nuclei with optional template path and filters

        Args:
            target: Target URL or host
            templates_path: Path to custom Nuclei templates directory
            severity: Comma-separated severity levels (info,low,medium,high,critical)
            tags: Comma-separated tags to filter templates
            timeout: Execution timeout in seconds
            cache_mode: Cache execution mode

        Returns:
            Tool execution result dictionary
        """
        args = ["-u", target, "-json", "-silent"]

        if templates_path:
            args.extend(["-t", templates_path])

        if severity:
            args.extend(["-severity", severity])

        if tags:
            args.extend(["-tags", tags])

        return self.run("nuclei", args, timeout=timeout, cache_mode=cache_mode)

    def run_naabu(
        self,
        target: str,
        top_ports: str | None = None,
        port_range: str | None = None,
        timeout: int = 300,
        cache_mode: CacheMode = CacheMode.NORMAL,
    ) -> UnifiedToolResult:
        """
        Execute Naabu port scanner

        Args:
            target: Target host or IP
            top_ports: Number of top ports to scan (e.g., "1000")
            port_range: Specific port range (e.g., "1-65535")
            timeout: Execution timeout in seconds
            cache_mode: Cache execution mode

        Returns:
            Tool execution result dictionary
        """
        args = ["-host", target, "-json"]

        if port_range:
            args.extend(["-p", port_range])
        elif top_ports:
            args.extend(["-top-ports", top_ports])

        return self.run("naabu", args, timeout=timeout, cache_mode=cache_mode)

    def run_gospider(
        self,
        target: str,
        depth: int = 3,
        timeout: int = 300,
        cache_mode: CacheMode = CacheMode.NORMAL,
    ) -> UnifiedToolResult:
        """
        Execute Gospider for JavaScript file and endpoint discovery

        Args:
            target: Target URL
            depth: Crawling depth
            timeout: Execution timeout in seconds
            cache_mode: Cache execution mode

        Returns:
            Tool execution result dictionary
        """
        args = ["-s", target, "-q", "-j", "-d", str(depth)]
        return self.run("gospider", args, timeout=timeout, cache_mode=cache_mode)

    def run_wpscan(
        self,
        target: str,
        api_token: str | None = None,
        enumerate_options: list[str] | None = None,
        timeout: int = 600,
        cache_mode: CacheMode = CacheMode.NORMAL,
    ) -> UnifiedToolResult:
        """
        Execute WPScan for WordPress security scanning

        Args:
            target: Target WordPress URL
            api_token: WPScan API token for vulnerability database access
            enumerate_options: List of enumeration options (e.g., ["p", "t", "u"])
            timeout: Execution timeout in seconds
            cache_mode: Cache execution mode

        Returns:
            Tool execution result dictionary
        """
        args = ["--url", target, "-f", "json", "--no-banner"]

        if api_token:
            args.extend(["--api-token", api_token])

        if enumerate_options:
            for opt in enumerate_options:
                args.extend(["--enumerate", opt])

        return self.run("wpscan", args, timeout=timeout, cache_mode=cache_mode)

    def cleanup(self):
        """Clean up sandbox directory"""
        import shutil

        if self.sandbox_dir.exists():
            shutil.rmtree(self.sandbox_dir)

    def is_tool_available(self, tool: str) -> bool:
        """
        Check if a tool is currently available (circuit not open).

        Args:
            tool: Tool name to check

        Returns:
            True if tool can be called, False if circuit is open
        """
        breaker = self._circuit_breaker_mgr.get_breaker(
            tool, self._failure_threshold, self._cooldown_seconds
        )
        return breaker.is_available()

    def get_circuit_state(self, tool: str = "") -> str:
        """Get the current circuit breaker state for a tool."""
        if tool:
            breaker = self._circuit_breaker_mgr.get_breaker(
                tool, self._failure_threshold, self._cooldown_seconds
            )
            return breaker.state.value
        return "unknown"

    def record_tool_success(self, tool: str):
        """Record successful tool execution."""
        breaker = self._circuit_breaker_mgr.get_breaker(
            tool, self._failure_threshold, self._cooldown_seconds
        )
        breaker.record_success()
        slog = ScanLogger("tool_runner", engagement_id=self.engagement_id or "")
        slog.info("Circuit breaker reset for %s (success)", tool)

    def record_tool_failure(self, tool: str):
        """Record failed tool execution."""
        breaker = self._circuit_breaker_mgr.get_breaker(
            tool, self._failure_threshold, self._cooldown_seconds
        )
        breaker.record_failure()
        slog = ScanLogger("tool_runner", engagement_id=self.engagement_id or "")
        slog.warn("Circuit breaker failure recorded for %s", tool)

    def run_with_circuit_breaker(
        self,
        tool: str,
        args: list[str],
        timeout: int = 180,
        cache_mode: CacheMode = CacheMode.NORMAL,
    ) -> UnifiedToolResult:
        """
        Execute tool with circuit breaker protection.

        If the circuit is open, raises CircuitOpenError.

        Args:
            tool: Tool name/path to execute
            args: List of arguments
            timeout: Timeout in seconds
            cache_mode: Cache execution mode

        Returns:
            Dictionary with stdout, stderr, returncode, tool

        Raises:
            CircuitOpenError: If circuit breaker is open
            SecurityError: If dangerous payload detected
        """
        breaker = self._circuit_breaker_mgr.get_breaker(
            tool, self._failure_threshold, self._cooldown_seconds
        )
        if not breaker.is_available():
            raise CircuitOpenError(
                f"Circuit breaker is OPEN for tool '{tool}'. "
                f"Wait {breaker._time_until_retry():.0f}s before retry."
            )

        try:
            result = self.run(tool, args, timeout, cache_mode=cache_mode)
            breaker.record_success()
            return result
        except SecurityError:
            # Safety successes should not count as failures
            raise
        except Exception:
            logger.warning(
                "Circuit breaker recording failure for tool '%s'", tool, exc_info=True
            )
            breaker.record_failure()
            raise
