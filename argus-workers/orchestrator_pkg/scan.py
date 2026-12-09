"""
Scan execution logic extracted from Orchestrator.
"""

import asyncio
import ipaddress
import json
import logging
import socket
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from types import SimpleNamespace
from typing import Any

from config.constants import (
    DEFAULT_AGGRESSIVENESS,
    RATE_LIMIT_DELAY_MS,
    SSL_TIMEOUT,
    TOOL_TIMEOUT_DEFAULT,
    TOOL_TIMEOUT_LONG,
)
from streaming import (
    clear_engagement_rt_fingerprints,
    emit_finding_rt,
    emit_tool_complete,
    emit_tool_start,
)
from tool_core.base import ToolContext as ScannerContext
from tool_core.config.models import DualAuthConfig
from tools.web_scanner import WebScanner
from utils.logging_utils import ScanLogger

# Lazy import for RateLimitRepository to avoid circular dependencies
_RATE_LIMIT_REPO = None


def _get_rate_limit_repo():
    """Lazy-loaded RateLimitRepository singleton for logging rate limit events."""
    global _RATE_LIMIT_REPO
    if _RATE_LIMIT_REPO is None:
        try:
            from database.repositories.rate_limit_repository import RateLimitRepository

            # IMPORTANT: Pass None so RateLimitRepository uses db_cursor()
            # (connection pool). Passing a connection string as db_connection
            # would crash on self.db.cursor() since strings have no cursor().
            _RATE_LIMIT_REPO = RateLimitRepository(db_connection=None)
        except ImportError:
            pass
    return _RATE_LIMIT_REPO


from .utils import get_nuclei_templates_path

# Module-level flag to avoid repeated import inside the per-target loop
try:
    from feature_flags import is_enabled as _feature_enabled
except ImportError:

    def _feature_enabled(name, default=False):
        return False


logger = logging.getLogger(__name__)


def _is_tool_skipped(
    tool: str,
    target: str,
    skip_tools: set[str] | None,
    skip_tools_by_target: dict[str, set[str]] | None,
) -> bool:
    """Whether ``tool`` must not run against ``target``.

    Two sources of exclusion, deliberately kept separate:

    * ``skip_tools`` — engagement-wide. The tool is already accounted for on
      every target (e.g. an explicit operator exclusion).
    * ``skip_tools_by_target`` — per target. The agent already executed this
      tool *against this target*, so the safety net must not repeat it there.
      Other targets keep the tool: a tool executed against target A is not
      evidence about target B, and skipping it globally silently dropped the
      safety-net scan for every other target.
    """
    if skip_tools and tool in skip_tools:
        return True
    if not skip_tools_by_target:
        return False
    return tool in (skip_tools_by_target.get(target) or ())


def _should_run_tool(
    tool_name: str,
    recon_context=None,
    tech_stack: list[str] | None = None,
    target: str = "",
) -> bool:
    """Check if a tool should run based on requires gate.

    Accepts either a ReconContext or raw tech_stack/target params.
    Returns True if tool should run, False if gate not satisfied.

    For the gate check we build a context that includes all ReconContext
    attributes (not just a hardcoded subset), so new recon_signals added
    to tool definitions are automatically supported.
    """
    from tool_definitions import TOOLS, evaluate_gate

    tool_def = TOOLS.get(tool_name)
    if not tool_def or not tool_def.requires:
        return True  # no gate → always run

    # Start with tech_stack and target_url
    gate_ctx: dict[str, Any] = {
        "tech_stack": tech_stack or [],
        "target_url": target,
    }
    # Dynamically copy ReconContext dataclass fields only (not methods)
    if recon_context is not None:
        if hasattr(recon_context, "__dataclass_fields__"):
            for attr in recon_context.__dataclass_fields__:
                gate_ctx[attr] = getattr(recon_context, attr)
        else:
            for attr in dir(recon_context):
                if not attr.startswith("_") and not callable(
                    getattr(recon_context, attr)
                ):
                    gate_ctx[attr] = getattr(recon_context, attr)
    # Ensure boolean signals default to False
    for signal in tool_def.requires.recon_signals or []:
        if signal not in gate_ctx:
            gate_ctx[signal] = False

    ctx = SimpleNamespace(**gate_ctx)
    return evaluate_gate(tool_name, ctx)


NUCLEI_SEVERITY_BY_AGGRESSIVENESS = {
    "default": "medium,high,critical",
    "high": "low,medium,high,critical",
    "extreme": "info,low,medium,high,critical",
}

TECH_TAG_MAP = {
    "wordpress": ["wordpress", "wp"],
    "php": ["php"],
    "apache": ["apache"],
    "nginx": ["nginx"],
    "java": ["java", "spring", "tomcat"],
    "node": ["nodejs", "express"],
    "react": ["javascript", "react", "reactjs"],
    "angular": ["javascript", "angular"],
    "vue": ["javascript", "vue"],
    "django": ["python", "django"],
    "flask": ["python", "flask"],
    "mysql": ["mysql"],
    "postgresql": ["postgresql"],
    "redis": ["redis"],
}

ALWAYS_INCLUDE_TAGS = [
    "cve",
    "rce",
    "sqli",
    "xss",
    "ssrf",
    "lfi",
    "exposed-panel",
    "default-login",
    "misconfig",
    "takeover",
]


def _build_nuclei_tags(tech_stack, agg="default") -> list[str]:
    tags = set(ALWAYS_INCLUDE_TAGS)
    if agg == "extreme":
        tags.add("fuzz")
    if tech_stack:
        for tech in tech_stack:
            tech_lower = tech.lower()
            for key, mapped_tags in TECH_TAG_MAP.items():
                # Match if the tech name directly corresponds to a key,
                # or if any mapped tag appears in the tech name.
                # Checks both directions to prevent false positives like
                # matching "java" key against "javascript" tech.
                if tech_lower == key or any(tag in tech_lower for tag in mapped_tags):
                    tags.update(mapped_tags)
    return ["-tags", ",".join(sorted(tags))]


def _is_reachable(target: str) -> bool:
    """Check if a target hostname is DNS-resolvable.

    Gap 13.1: IP/SSRF blocking logic removed — this is now handled by
    the Phase 0 scope+SSRF validation in execute_scan_tools() which uses
    the consolidated ScopeValidator.is_internal_address() from
    tools/scope_validator.py (the single source of truth).

    This function only checks DNS resolution:
    - Returns True if the hostname resolves (any IP, even private —
      private IPs are already blocked upstream by Phase 0)
    - Returns False only if DNS resolution fails (NXDOMAIN, SERVFAIL)
    - Returns True for bare IP addresses (they are always "reachable"
      from a DNS perspective)
    """
    # Use urlparse for reliable hostname extraction (handles IPv6, userinfo, etc.)
    from urllib.parse import urlparse

    try:
        parsed = urlparse(target)
        hostname = parsed.hostname or target
    except Exception:
        hostname = (
            target.replace("https://", "")
            .replace("http://", "")
            .split("/")[0]
            .split(":")[0]
        )

    # Bare IP addresses are always reachable from a DNS perspective
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass

    # DNS resolution check
    try:
        socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        return True
    except socket.gaierror as e:
        if e.errno in (-2, -3):
            logger.warning("DNS: %s not found — skipping", hostname)
            return False
        return True
    except Exception as e:
        logger.warning(
            "DNS resolution for %s failed with unexpected error — assuming NOT reachable: %s",
            hostname,
            e,
        )
        return False


# ---------------------------------------------------------------------------
# Thread-based async runner (H-04)
# Uses a dedicated daemon thread with a persistent event loop to safely call
# async code from synchronous functions without creating new event loops
# (which crashes with "asyncio.run() cannot be called from a running loop").
# ---------------------------------------------------------------------------
_ASYNC_LOOP: asyncio.AbstractEventLoop | None = None
_ASYNC_LOOP_LOCK = threading.Lock()


def _get_async_loop() -> asyncio.AbstractEventLoop:
    """Get or create the persistent async event loop running in a daemon thread."""
    global _ASYNC_LOOP
    if _ASYNC_LOOP is None or _ASYNC_LOOP.is_closed():
        with _ASYNC_LOOP_LOCK:
            if _ASYNC_LOOP is None or _ASYNC_LOOP.is_closed():
                loop = asyncio.new_event_loop()
                t = threading.Thread(
                    target=loop.run_forever, daemon=True, name="async-worker"
                )
                t.start()
                _ASYNC_LOOP = loop
    return _ASYNC_LOOP


def _run_async(coro) -> Any:
    """Run a coroutine on the persistent background event loop from a sync context."""
    loop = _get_async_loop()
    fut = asyncio.run_coroutine_threadsafe(coro, loop)
    return fut.result()


# Per-engagement in-memory dedup to prevent emitting duplicate findings during
# streaming across concurrent engagements (H-v4-05). Previously a single module-
# level set was used, causing findings from one engagement to be silently
# suppressed in another engagement scanning the same target.
_emitted_fingerprints: dict[str, set[str]] = {}
_emitted_fingerprints_lock = threading.Lock()

# L-19: Register atexit cleanup to prevent memory leaks if the worker
# process crashes mid-scan without reaching the cleanup code.
import atexit as _atexit


def _cleanup_emitted_fingerprints():
    with _emitted_fingerprints_lock:
        _emitted_fingerprints.clear()


_atexit.register(_cleanup_emitted_fingerprints)


def _get_fingerprint_set(engagement_id: str) -> set[str]:
    """Get or create a per-engagement fingerprint dedup set."""
    with _emitted_fingerprints_lock:
        if engagement_id not in _emitted_fingerprints:
            _emitted_fingerprints[engagement_id] = set()
        return _emitted_fingerprints[engagement_id]


def _dedup_fingerprint(engagement_id: str, fp: str) -> bool:
    """Atomically check-and-add a fingerprint. Returns True if new (not a dup)."""
    with _emitted_fingerprints_lock:
        fps = _emitted_fingerprints.get(engagement_id)
        if fps is None:
            fps = set()
            _emitted_fingerprints[engagement_id] = fps
        if fp in fps:
            return False
        fps.add(fp)
        return True


def _finding_fingerprint(normalized: dict) -> str:
    """Identity of one finding for live emission dedup.

    The source tool is deliberately excluded: the same finding reported by two
    tools is the same observation, and the second tool's provenance is appended
    to the index instead of producing a second row. Payload, parameter and
    method are included so two distinct vulnerabilities on one endpoint never
    collapse.
    """
    payload = (
        normalized.get("payload")
        or normalized.get("evidence", {}).get("payload")
        or normalized.get("evidence", {}).get("parameter")
    )
    if isinstance(payload, (dict, list)):
        payload = json.dumps(payload, sort_keys=True, default=str)
    return "|".join(
        str(value or "")
        for value in (
            normalized.get("type"),
            normalized.get("endpoint"),
            str(normalized.get("method") or "").upper(),
            normalized.get("parameter"),
            payload,
        )
    )


def _dedup_with_provenance(
    engagement_id: str, normalized: dict, tool_name: str
) -> bool:
    """Return True when this is the first emission; always record provenance."""
    fp = _finding_fingerprint(normalized)
    is_new = _dedup_fingerprint(engagement_id, fp)
    try:
        from agent.observation_index import get_observation_index

        get_observation_index().record(
            engagement_id,
            kind="finding",
            value=str(normalized.get("title") or normalized.get("endpoint") or fp),
            source_tool=str(normalized.get("source_tool") or tool_name or ""),
            endpoint=str(normalized.get("endpoint") or ""),
            method=str(normalized.get("method") or ""),
            parameter=str(normalized.get("parameter") or ""),
            payload=normalized.get("payload"),
            finding_type=str(normalized.get("type") or ""),
            contract_id=str(normalized.get("contract_id") or ""),
            target=str(normalized.get("endpoint") or ""),
            detail="emitted finding",
        )
    except Exception as exc:  # noqa: BLE001 - a projection must not stop a scan
        logger.debug("Observation provenance unavailable for %s: %s", tool_name, exc)
    return is_new


_streaming_tools: dict[str, dict] = {
    "dalfox": {"flag": "--json", "json_lines": True},
    "sqlmap": {"flag": "--output-format=json", "json_lines": False, "batch_json": True},
}

_sqlmap_json_support: bool | None = None


def _sqlmap_supports_json() -> bool:
    """Return True if the installed sqlmap accepts --output-format=json.

    Upstream sqlmap (git) supports JSON output; some pip-packaged builds
    (e.g. 1.10.3#pip) reject ``--output-format=json``/``--json-output`` and
    print a usage dump to stdout while exiting 0, which used to make sqlmap
    silently produce ZERO findings in the deterministic pipeline. Probe once
    per process and cache the result.
    """
    global _sqlmap_json_support
    if _sqlmap_json_support is not None:
        return _sqlmap_json_support
    try:
        import re
        import subprocess

        # Resolve through the same augmented-PATH mechanism ToolRunner uses
        # (venv/bin, ~/go/bin, /opt/homebrew/bin, ...) so the probe matches
        # the binary that would actually run.
        from tools.tool_utils import resolve_tool_binary

        sqlmap_path = resolve_tool_binary("sqlmap")
        if sqlmap_path is None:
            _sqlmap_json_support = False
            return False
        probe = subprocess.run(
            [sqlmap_path, "--help"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        combined = (probe.stdout or "") + (probe.stderr or "")
        _sqlmap_json_support = bool(
            re.search(r"json-output|output-format", combined, re.IGNORECASE)
        )
    except Exception:
        _sqlmap_json_support = False
    logger.info("sqlmap JSON output support detected: %s", _sqlmap_json_support)
    return _sqlmap_json_support


def _parse_line_buffer(ctx, tool_name, line_buffer, all_findings):
    """Parse accumulated JSON output from a streaming tool (e.g. sqlmap batch JSON)."""
    accumulated = "\n".join(line_buffer).strip()
    if not accumulated:
        return
    start = accumulated.find("{")
    end = accumulated.rfind("}")
    if start != -1 and end != -1 and end > start:
        json_str = accumulated[start : end + 1]
    else:
        json_str = accumulated
    try:
        data = json.loads(json_str)
    except json.JSONDecodeError:
        logger.log(5, "%s accumulated output is not valid JSON", tool_name)
        return
    items = data if isinstance(data, list) else [data]
    for item in items:
        if isinstance(item, dict):
            normalized = ctx._normalize_finding(item, tool_name)
            if normalized:
                if not _dedup_with_provenance(ctx.engagement_id, normalized, tool_name):
                    continue
                emit_finding_rt(ctx.engagement_id, normalized, tool_name)
                all_findings.append(normalized)


def _run_scan_tool(
    ctx,
    tool_name: str,
    args: list,
    timeout: int,
    all_findings: list,
    on_line: Callable | None = None,
    line_buffer: list[str] | None = None,
    cache_mode: str | None = None,
) -> tuple[str, bool, str | None]:
    """Thread-safe wrapper for running a scan tool.

    Gap 4.4: cache_mode is forwarded to tool_runner.run() to control
    whether tool outputs are cached/retrieved from cache.
    Streaming tools (on_line provided) do not cache — their output is
    processed in real-time and findings are accumulated inline.

    Findings are emitted in real-time via emit_finding_rt as each tool
    parses them, so analysts can start triaging critical findings while
    other tools are still running.

    If on_line is provided, uses run_streaming for real-time line processing.
    line_buffer is used for batch-JSON tools (sqlmap) that emit JSON at the end.
    """
    success = False
    try:
        emit_tool_start(ctx.engagement_id, tool_name, args)
        if on_line:
            result = ctx.tool_runner.run_streaming(tool_name, args, timeout, on_line)
            if line_buffer is not None and any(line_buffer):
                _parse_line_buffer(ctx, tool_name, line_buffer, all_findings)
            success = result.success
            return tool_name, success, result.stdout if success else None
        else:
            from cache import CacheMode
            _cm = CacheMode(cache_mode) if cache_mode else CacheMode.NORMAL
            result = ctx.tool_runner.run(tool_name, args, timeout=timeout, cache_mode=_cm)
            if result.success and result.stdout:
                parsed = ctx.parser.parse(tool_name, result.stdout)
                for p in parsed:
                    normalized = ctx._normalize_finding(p, tool_name)
                    if normalized:
                        if not _dedup_with_provenance(ctx.engagement_id, normalized, tool_name):
                            continue
                        emit_finding_rt(ctx.engagement_id, normalized, tool_name)
                        all_findings.append(normalized)
                success = True
            return tool_name, success, result.stdout if success else None
    except Exception as e:
        logger.warning("%s failed: %s", tool_name, e)
        return tool_name, False, None
    finally:
        emit_tool_complete(ctx.engagement_id, tool_name, success, 0)


def execute_scan_tools(
    ctx,
    targets: list[str],
    budget: dict,
    aggressiveness: str = DEFAULT_AGGRESSIVENESS,
    auth_config: dict | None = None,
    dual_auth_config: dict | None = None,
    tech_stack: list[str] | None = None,
    skip_tools: set | None = None,
    recon_context=None,
    cache_mode: str | None = None,
    skip_tools_by_target: dict[str, set[str]] | None = None,
) -> list[dict]:
    """
    Execute scanning tools against targets.

    Gap 4.4: cache_mode is forwarded to all tool_runner.run() calls to
    control whether tool outputs are cached/retrieved from cache.

    Args:
        ctx: ToolContext or Orchestrator (provides tool_runner, parser, normalizer)
        targets: List of target URLs
        budget: Budget configuration
        aggressiveness: Scan aggressiveness level (default, high, extreme)
        auth_config: Optional authentication configuration for scanning
        tech_stack: Detected technology stack (triggers browser scanner for SPAs)
        cache_mode: Cache execution mode ("normal", "no_cache", "refresh").
                     Forwarded to ToolRunner.run() for cache control.
        skip_tools_by_target: Per-target exclusions, e.g.
                     ``{"https://a.example": {"nuclei"}}``. Tools listed for a
                     target are not executed against *that* target only. This
                     is what the agent safety net needs: a tool the agent ran
                     against target A must still run as a safety-net pass
                     against target B.

    Returns:
        List of findings
    """
    # Lazily get a ToolContext-aware wrapper
    if not hasattr(ctx, "publish_activity"):
        from tools.context import ToolContext

        ctx = ToolContext.from_orchestrator(ctx)

    slog = ScanLogger("scan_pipeline", engagement_id=getattr(ctx, "engagement_id", ""))
    slog.phase_header(
        "EXECUTE SCAN TOOLS",
        targets=f"{len(targets)} target(s)",
        aggressiveness=aggressiveness,
    )
    # Clear per-engagement dedup fingerprints to prevent unbounded memory growth
    # across multiple execute_scan_tools invocations and cross-engagement pollution (H-v4-05).
    engagement_id = getattr(ctx, "engagement_id", "")
    with _emitted_fingerprints_lock:
        _emitted_fingerprints.pop(engagement_id, None)
    all_findings: list[dict] = []
    # M-v5-04: Track temp output files for cleanup to prevent disk exhaustion.
    _temp_outputs: list[str] = []
    agg = aggressiveness or DEFAULT_AGGRESSIVENESS
    _skip = set(skip_tools or [])
    # Per-target exclusions (agent safety net). Keyed by the exact target
    # string. The global `_skip` still applies on top for engagement-wide
    # exclusions, but a tool an agent already ran against one target must
    # not suppress that tool for the others.

    def _skip_for(tool: str, target: str) -> bool:
        """Whether ``tool`` must not run against ``target``."""
        return _is_tool_skipped(tool, target, _skip, skip_tools_by_target)

    # Guard against None targets list
    if not targets:
        logger.warning("execute_scan_tools called with empty/None targets list")
        slog.warn("No targets provided")
        return all_findings

    # Phase 0: Scope + SSRF validation — filter targets before any tool execution.
    # This ensures the deterministic path enforces both scope and SSRF/internal
    # target prevention, matching what the agent path does via _validate_arguments().
    # Consolidated SSOT: tools/scope_validator.py is the single entry point.
    engagement_id = getattr(ctx, "engagement_id", "")
    if engagement_id:
        try:
            from tools.scope_validator import ScopeValidator, validate_target_scope

            scope_mode = getattr(ctx, "scope_mode", "allowlist")
            allowed = getattr(ctx, "allowed_targets", None)
            blocked = getattr(ctx, "blocked_targets", None)

            scoped_targets = []
            blocked_targets = []
            from urllib.parse import urlparse as _urlparse
            for t in targets:
                hostname = _urlparse(t).hostname or t.split("/")[0].split(":")[0]

                # Step 1: cloud metadata / link-local are never scannable, under
                # any configuration — the internal-target opt-in does not apply.
                if ScopeValidator.is_always_blocked_target(hostname):
                    blocked_targets.append(t)
                    slog.warn(
                        "Target %s is a cloud metadata / link-local target — blocking",
                        t,
                    )
                    continue

                # Step 2: Engagement scope check (domain matching, allow/block lists).
                # Evaluated before the internal-target decision so an explicitly
                # authorized internal target can be told apart from an accidental one.
                in_scope = validate_target_scope(
                    t, engagement_id, mode=scope_mode,
                    allowed_targets=allowed, blocked_targets=blocked,
                )

                # Step 3: SSRF/internal guard. Private and loopback targets stay
                # blocked unless the operator opted in AND the target is explicitly
                # authorized in the engagement scope, so an accidental internal
                # target is still rejected.
                if ScopeValidator.is_blocked_internal_target(
                    hostname, authorized=in_scope
                ):
                    blocked_targets.append(t)
                    if in_scope and not ScopeValidator.internal_targets_opt_in():
                        slog.warn(
                            "Target %s is internal/SSRF and explicitly authorized, but "
                            "internal scanning is not enabled — blocking. Set "
                            "ARGUS_ALLOW_INTERNAL_TARGETS=1 to scan authorized "
                            "internal targets.",
                            t,
                        )
                    else:
                        slog.warn(
                            "Target %s is an unauthorized internal/SSRF target — blocking",
                            t,
                        )
                    continue

                if in_scope:
                    if hostname and ScopeValidator.is_internal_address(hostname):
                        slog.info(
                            "Target %s is internal but explicitly authorized and "
                            "opted in — allowing",
                            t,
                        )
                    scoped_targets.append(t)
                else:
                    blocked_targets.append(t)
                    slog.warn("Target %s is out of scope — skipping", t)
            if blocked_targets:
                logger.warning(
                    "Scope/SSRF filter blocked %d of %d targets for engagement %s",
                    len(blocked_targets),
                    len(targets),
                    engagement_id,
                )
            targets = scoped_targets
        except Exception as e:
            # L-06: Fail-closed — when scope validation is broken, do NOT
            # scan all targets. An error here likely means the scope DB is
            # unreachable or the validator is misconfigured, and scanning
            # without scope enforcement is a security risk.
            logger.error(
                "Scope validation FAILED (error): %s — aborting scan "
                "to prevent out-of-scope requests (L-06 fail-closed)",
                e,
            )
            slog.warn("Scope validation error — scan aborted: %s", e)
            targets = []
    if not targets:
        slog.warn("All targets filtered by scope — nothing to scan")
        return all_findings

    # Auto-update nuclei templates once before scanning (not per-target)
    if _feature_enabled("nuclei_templates_auto_update"):
        try:
            from tools.update_nuclei_templates import (
                update_nuclei_templates as _update_templates,
            )

            _update_templates(timeout=120)
        except Exception as e:
            logger.warning("Nuclei template update failed (scan continues): %s", e)

    # Cache nuclei templates path once before the loop
    nuclei_templates = get_nuclei_templates_path()
    templates_exist = nuclei_templates.exists() and any(
        nuclei_templates.rglob("*.yaml")
    )

    # Hoisted callback for streaming nuclei output (defined once, not per-target)
    def _on_nuclei_line(line: str):
        """Callback for streaming nuclei output.

        Findings are emitted in real-time as nuclei streams them,
        giving analysts visibility into each finding as it's discovered.

        Dedup: fingerprints by type+endpoint to prevent duplicate emissions
        when nuclei reports the same finding across multiple templates.
        """
        line = line.strip()
        if not line:
            return
        if not line.startswith("{"):
            return  # skip non-JSON progress lines
        try:
            finding = json.loads(line)
        except json.JSONDecodeError:
            logger.log(5, "Nuclei skipped malformed JSON: %s", line[:200])
            return
        try:
            from parsers.schemas.nuclei_schema import validate_nuclei_finding

            validated = validate_nuclei_finding(finding)
            if validated:
                normalized = ctx._normalize_finding(validated, "nuclei")
                if normalized:
                    # In-flight dedup: check fingerprint before emitting
                    if not _dedup_with_provenance(
                        ctx.engagement_id, normalized, "nuclei"
                    ):
                        return
                    # Emit in real-time as nuclei streams findings
                    emit_finding_rt(ctx.engagement_id, normalized, "nuclei")
                    all_findings.append(normalized)
        except Exception as e:
            logger.warning(
                "Nuclei streaming: failed to process line (%s): %s",
                type(e).__name__,
                str(e)[:200],
            )

    # Factory for per-tool streaming callbacks (captures ctx, all_findings via closure)
    def _make_on_tool_line(tool_name: str, json_lines: bool = True, line_buffer: list[str] | None = None):
        _json_acc = ""

        def on_tool_line(line: str) -> bool:
            nonlocal _json_acc
            line = line.strip()
            if not line:
                return True
            if json_lines:
                if _json_acc:
                    _json_acc += line
                elif line.startswith("{"):
                    _json_acc = line
                else:
                    return True
                try:
                    finding = json.loads(_json_acc)
                    _json_acc = ""
                except json.JSONDecodeError:
                    return True
                normalized = ctx._normalize_finding(finding, tool_name)
                if normalized:
                    if not _dedup_with_provenance(
                        ctx.engagement_id, normalized, tool_name
                    ):
                        return True
                    emit_finding_rt(ctx.engagement_id, normalized, tool_name)
                    all_findings.append(normalized)
            else:
                if line_buffer is not None:
                    line_buffer.append(line)
            return True

        return on_tool_line

    for target_idx, target in enumerate(targets):
        # Skip None/empty targets
        if not target:
            continue

        # Skip if target is unreachable (DNS NXDOMAIN/SERVFAIL only)
        if not _is_reachable(target):
            slog.info("Target %s unreachable, skipping", target)
            continue

        slog.target_start(target, index=target_idx + 1, total=len(targets))

        # Phase 1: arjun (parameter discovery) — must run first for injection tools
        if not _skip_for("arjun", target):
            try:
                import hashlib

                _target_slug = hashlib.md5(
                    target.encode(), usedforsecurity=False
                ).hexdigest()[:8]
                sandbox = (
                    ctx.tool_runner.sandbox_dir
                    if hasattr(ctx.tool_runner, "sandbox_dir")
                    and ctx.tool_runner.sandbox_dir
                    else None
                )
                if sandbox:
                    sandbox.mkdir(parents=True, exist_ok=True)
                    arjun_out = str(sandbox / "tmp" / f"arjun_{_target_slug}.json")
                else:
                    import os
                    import tempfile

                    arjun_out = os.path.join(
                        tempfile.gettempdir(), f"arjun_{_target_slug}.json"
                    )
                    _temp_outputs.append(arjun_out)
                arjun_threads = (
                    "20" if agg == "default" else "50" if agg == "high" else "100"
                )
                arjun_timeout = (
                    TOOL_TIMEOUT_DEFAULT if agg == "default" else TOOL_TIMEOUT_LONG
                )
                _run_scan_tool(
                    ctx,
                    "arjun",
                    ["-u", target, "-m", "GET", "-o", arjun_out, "-t", arjun_threads],
                    arjun_timeout,
                    all_findings,
                    cache_mode=cache_mode,
                )
            except Exception as e:
                logger.warning("arjun failed for %s: %s", target, e)

        # Phase 1.5: WAF detection — run before vulnerability scanners
        if not _skip_for("wafw00f", target):
            try:
                waf_timeout = 120
                slog.tool_start("wafw00f", [target])
                waf_result = ctx.tool_runner.run(
                    "wafw00f", [target, "-a"], timeout=waf_timeout, cache_mode=cache_mode
                )
                if waf_result.success and waf_result.stdout:
                    logger.info(
                        "WAF detection results for %s: %s",
                        target,
                        waf_result.stdout[:500],
                    )
                    waf_finding = {
                        "type": "WAF_DETECTED",
                        "severity": "info",
                        "endpoint": target,
                        "evidence": {"raw_output": waf_result.stdout.strip()},
                        "source_tool": "wafw00f",
                    }
                    normalized = ctx._normalize_finding(waf_finding, "wafw00f")
                    if normalized:
                        emit_finding_rt(ctx.engagement_id, normalized, "wafw00f")
                        all_findings.append(normalized)
                slog.tool_complete("wafw00f", success=waf_result.success)
            except Exception as e:
                slog.tool_complete("wafw00f", success=False)
                logger.debug("wafw00f failed for %s: %s", target, e)

        # Phase 2: all vulnerability scanners run simultaneously
        scan_jobs = []

        # Budget enforcement: limit scan tools per target if budget specifies a cap
        max_tools = (
            int(budget.get("max_scan_tools", 0)) if isinstance(budget, dict) else 0
        )
        _tool_count = 0

        def _budget_exceeded():
            return max_tools > 0 and _tool_count >= max_tools

        # Build and run nuclei command with streaming (real-time findings)
        # L-18: Nuclei counts toward the budget like all other tools.
        if not _skip_for("nuclei", target) and not _budget_exceeded():
            _tool_count += 1
            nuclei_cmd = ["-u", target, "-jsonl", "-silent"]
            if templates_exist:
                nuclei_cmd.extend(["-t", str(nuclei_templates)])
            nuclei_timeout = TOOL_TIMEOUT_LONG
            severity = NUCLEI_SEVERITY_BY_AGGRESSIVENESS.get(
                agg, NUCLEI_SEVERITY_BY_AGGRESSIVENESS["default"]
            )
            nuclei_cmd.extend(["-severity", severity])
            nuclei_cmd.extend(_build_nuclei_tags(tech_stack, agg))
            if agg == "high":
                nuclei_timeout = 600
            elif agg == "extreme":
                nuclei_timeout = 1200

            try:
                emit_tool_start(ctx.engagement_id, "nuclei", nuclei_cmd)
                ctx.tool_runner.run_streaming(
                    "nuclei", nuclei_cmd, nuclei_timeout, _on_nuclei_line
                )
                emit_tool_complete(
                    ctx.engagement_id,
                    "nuclei",
                    True,
                    0,
                    finding_count=len(
                        [f for f in all_findings if f.get("source_tool") == "nuclei"]
                    ),
                )
            except Exception as e:
                emit_tool_complete(ctx.engagement_id, "nuclei", False, 0)
                logger.warning("nuclei streaming failed for %s: %s", target, e)

        # Build dalfox command
        if not _skip_for("dalfox", target) and not _budget_exceeded():
            _tool_count += 1
            dalfox_cmd = ["url", target, "--json"]
            dalfox_timeout = TOOL_TIMEOUT_LONG
            if agg == "high":
                dalfox_cmd.append("-b")
                dalfox_timeout = 600
            elif agg == "extreme":
                dalfox_cmd.extend(["-b", "--deep-dom"])
                dalfox_timeout = 1200
            scan_jobs.append(("dalfox", dalfox_cmd, dalfox_timeout))

        # Build sqlmap command
        if not _skip_for("sqlmap", target) and not _budget_exceeded():
            _tool_count += 1
            if _sqlmap_supports_json():
                # Upstream sqlmap (git) supports JSON output.
                import hashlib

                _target_slug = hashlib.md5(
                    target.encode(), usedforsecurity=False
                ).hexdigest()[:8]
                sandbox = (
                    ctx.tool_runner.sandbox_dir
                    if hasattr(ctx.tool_runner, "sandbox_dir")
                    and ctx.tool_runner.sandbox_dir
                    else None
                )
                if sandbox:
                    sandbox.mkdir(parents=True, exist_ok=True)
                    sqlmap_out = str(sandbox / "tmp" / f"sqlmap_{_target_slug}.json")
                else:
                    import os
                    import tempfile

                    sqlmap_out = os.path.join(
                        tempfile.gettempdir(), f"sqlmap_{_target_slug}.json"
                    )
                    _temp_outputs.append(sqlmap_out)
                sqlmap_cmd = [
                    "-u",
                    target,
                    "--output-format=json",
                    "--json-output",
                    sqlmap_out,
                ]
            else:
                # pip-packaged sqlmap builds (e.g. 1.10.3#pip) reject
                # --output-format=json/--json-output and exit 0 with a usage
                # dump, which used to silently produce ZERO findings. Run in
                # text mode instead; SqlmapParser._parse_text handles it.
                sqlmap_cmd = ["-u", target, "--batch"]
            sqlmap_timeout = TOOL_TIMEOUT_LONG
            if agg == "high":
                sqlmap_cmd.extend(["--level", "3", "--risk", "2"])
                sqlmap_timeout = 600
                if not _sqlmap_supports_json():
                    # Bounded schema enumeration (database_exfiltration capability)
                    sqlmap_cmd.extend(["--dbs", "--tables"])
            elif agg == "extreme":
                sqlmap_cmd.extend(["--level", "5", "--risk", "3"])
                sqlmap_timeout = 1800
                if not _sqlmap_supports_json():
                    # Bounded data exfiltration: enumerate and dump up to
                    # --stop 50 entries per table (limitStop bounds each table).
                    sqlmap_cmd.extend(["--dbs", "--tables", "--dump", "--stop", "50"])
                else:
                    sqlmap_cmd.append("--all")
            scan_jobs.append(("sqlmap", sqlmap_cmd, sqlmap_timeout))

        # Build jwt_tool command
        if (
            not _skip_for("jwt_tool", target)
            and not _budget_exceeded()
            and _should_run_tool(
                "jwt_tool", recon_context=recon_context, tech_stack=tech_stack
            )
        ):
            _tool_count += 1
            scan_jobs.append(("jwt_tool", ["-u", target, "-C", "-d"], 120))

        # Build commix command
        if (
            not _skip_for("commix", target)
            and not _budget_exceeded()
            and _should_run_tool(
                "commix", recon_context=recon_context, tech_stack=tech_stack
            )
        ):
            import hashlib

            _target_slug = hashlib.md5(
                target.encode(), usedforsecurity=False
            ).hexdigest()[:8]
            sandbox = (
                ctx.tool_runner.sandbox_dir
                if hasattr(ctx.tool_runner, "sandbox_dir")
                and ctx.tool_runner.sandbox_dir
                else None
            )
            if sandbox:
                sandbox.mkdir(parents=True, exist_ok=True)
                commix_out = str(sandbox / "tmp" / f"commix_{_target_slug}.json")
            else:
                import os
                import tempfile

                commix_out = os.path.join(
                    tempfile.gettempdir(), f"commix_{_target_slug}.json"
                )
                _temp_outputs.append(commix_out)
            scan_jobs.append(
                (
                    "commix",
                    ["--url", target, "--batch", "--json-output", commix_out],
                    TOOL_TIMEOUT_DEFAULT if agg == "default" else TOOL_TIMEOUT_LONG,
                )
            )

        # Build testssl command
        if (
            not _skip_for("testssl", target)
            and not _budget_exceeded()
            and _should_run_tool("testssl", target=target)
        ):
            import hashlib

            _target_slug = hashlib.md5(
                target.encode(), usedforsecurity=False
            ).hexdigest()[:8]
            sandbox = (
                ctx.tool_runner.sandbox_dir
                if hasattr(ctx.tool_runner, "sandbox_dir")
                and ctx.tool_runner.sandbox_dir
                else None
            )
            if sandbox:
                sandbox.mkdir(parents=True, exist_ok=True)
                testssl_out = str(sandbox / "tmp" / f"testssl_{_target_slug}.json")
            else:
                import os
                import tempfile

                testssl_out = os.path.join(
                    tempfile.gettempdir(), f"testssl_{_target_slug}.json"
                )
                _temp_outputs.append(testssl_out)
            scan_jobs.append(
                (
                    "testssl",
                    ["--jsonfile", testssl_out, target],
                    TOOL_TIMEOUT_DEFAULT if agg == "default" else TOOL_TIMEOUT_LONG,
                )
            )

        # Log any rate limit events detected during scanning
        rate_limit_repo = _get_rate_limit_repo()

        # Run all Phase 2 tools in parallel
        slog.info(
            f"Phase 2: Running {len(scan_jobs)} vulnerability scanners in parallel"
        )
        if scan_jobs:
            with ThreadPoolExecutor(max_workers=5) as pool:
                futures = {}
                for name, args, timeout in scan_jobs:
                    config = _streaming_tools.get(name)
                    # pip sqlmap builds reject the JSON flags — route sqlmap
                    # through the non-streaming path so ctx.parser.parse()
                    # (SqlmapParser._parse_text) handles the text output.
                    if name == "sqlmap" and not _sqlmap_supports_json():
                        config = None
                    if config:
                        line_buffer: list[str] | None = [] if config.get("batch_json") else None
                        on_line = _make_on_tool_line(
                            name,
                            json_lines=config["json_lines"],
                            line_buffer=line_buffer,
                        )
                        future = pool.submit(
                            _run_scan_tool,
                            ctx,
                            name,
                            args,
                            timeout,
                            all_findings,
                            on_line=on_line,
                            line_buffer=line_buffer,
                            cache_mode=cache_mode,
                        )
                    else:
                        future = pool.submit(
                            _run_scan_tool,
                            ctx,
                            name,
                            args,
                            timeout,
                            all_findings,
                            cache_mode=cache_mode,
                        )
                    futures[future] = name
                try:
                    for future in as_completed(
                        futures, timeout=max(TOOL_TIMEOUT_LONG + 60, 900)
                    ):
                        tool_name = futures[future]
                        try:
                            future.result(timeout=30)
                        except Exception as e:
                            err_str = str(e).lower()
                            if rate_limit_repo and any(
                                kw in err_str
                                for kw in ["429", "rate limit", "too many requests"]
                            ):
                                try:
                                    rate_limit_repo.create_event(
                                        domain=target,
                                        event_type="tool_rate_limited",
                                        status_code=429,
                                        current_rps=0.0,
                                    )
                                except Exception as rl_err:
                                    logger.debug(
                                        "Failed to log rate limit event: %s", rl_err
                                    )
                            logger.warning("Scan tool %s error: %s", tool_name, e)
                except TimeoutError:
                    logger.warning(
                        "Scan tool batch timed out — some tools may not have completed"
                    )

        # Authenticate session if auth_config is provided
        authenticated_session = None
        if auth_config:
            try:
                from tools.auth_manager import AuthManager

                auth_manager = AuthManager(auth_config)
                authenticated_session = auth_manager.authenticate(target)
                logger.info("Authentication successful for %s", target)
            except Exception as e:
                logger.warning("Authentication failed for %s: %s", target, e)

        # ── Real-time finding streamer ──
        # Normalizes and emits findings inline as each scanner discovers them,
        # rather than waiting for the tool to complete. This lets analysts start
        # triaging critical findings during active scanning.
        def _stream_finding(eng_id, finding, tool):
            normalized = ctx._normalize_finding(finding, tool)
            if normalized:
                fingerprint = f"{normalized.get('type')}|{normalized.get('endpoint')}|{normalized.get('source_tool', tool)}"
                if not _dedup_fingerprint(eng_id, fingerprint):
                    return
                emit_finding_rt(eng_id, normalized, tool)
                all_findings.append(normalized)

        # Execute comprehensive web scanner
        slog.tool_start("web_scanner", [target])
        try:
            web_scanner = WebScanner(
                timeout=SSL_TIMEOUT,
                rate_limit=RATE_LIMIT_DELAY_MS / 1000.0,
                llm_payload_generator=ctx.llm_payload_generator,
                session=authenticated_session,
                tech_stack=tech_stack,
                engagement_id=ctx.engagement_id,
                emit_finding_callback=_stream_finding,
            )
            emit_tool_start(ctx.engagement_id, "web_scanner", [target])
            _ws_result = web_scanner.execute(
                ScannerContext(
                    target=target,
                    timeout=SSL_TIMEOUT,
                    rate_limit=RATE_LIMIT_DELAY_MS / 1000.0,
                    engagement_id=ctx.engagement_id,
                    tech_stack=tech_stack,
                    emit_finding=_stream_finding,
                )
            )
            web_findings = _ws_result.findings

            # Log any rate limit findings detected by the web scanner
            if rate_limit_repo:
                for wf in web_findings:
                    wf_type = (wf.get("type") or "").upper()
                    if "RATE_LIMIT" in wf_type:
                        try:
                            rate_limit_repo.create_event(
                                domain=target,
                                event_type="web_scanner_rate_limit",
                                status_code=429,
                                current_rps=0.0,
                            )
                        except Exception as rl_err:
                            logger.debug("Failed to log rate limit event: %s", rl_err)

            slog.tool_complete("web_scanner", success=True, findings=len(web_findings))
            # Findings already emitted inline via _stream_finding callback.
            # Batch loop below catches any that the callback missed (edge case).
            for wf in web_findings:
                normalized = ctx._normalize_finding(wf, "web_scanner")
                if normalized:
                    dedup_key = (normalized.get("type"), normalized.get("endpoint"))
                    if not any(
                        f.get("type") == dedup_key[0]
                        and f.get("endpoint") == dedup_key[1]
                        for f in all_findings
                    ):
                        emit_finding_rt(ctx.engagement_id, normalized, "web_scanner")
                        all_findings.append(normalized)
        except Exception as e:
            slog.tool_complete("web_scanner", success=False)
            logger.warning("WebScanner failed for %s: %s", target, e)

    # DualAuthScanner / BolaWorkflow — cross-account BOLA/BOPLA testing when dual_auth_config is provided
    if dual_auth_config is not None and auth_config is not None:
        if _feature_enabled("bola_workflow", default=False):
            # BolaWorkflow — step-based BOLA/BOPLA (V1, operator-supplied credentials)
            bola_slog = ScanLogger("bola_workflow", engagement_id=ctx.engagement_id)
            bola_slog.tool_start("bola_workflow", [target])
            try:
                from runtime.workflows import BolaWorkflow as _BolaWorkflow

                workflow = _BolaWorkflow(
                    target=target,
                    auth_config_a=auth_config,
                    auth_config_b=dual_auth_config,
                    engagement_id=ctx.engagement_id,
                    state=ctx.state,
                    emit_finding_callback=_stream_finding,
                    slog=bola_slog,
                )
                emit_tool_start(ctx.engagement_id, "bola_workflow", [target])
                result = workflow.execute()
                bola_slog.tool_complete(
                    "bola_workflow",
                    success=result.success,
                    findings=result.findings_created,
                )
                emit_tool_complete(
                    ctx.engagement_id,
                    "bola_workflow",
                    result.success,
                    0,
                    finding_count=result.findings_created,
                )
            except Exception as e:
                bola_slog.tool_complete("bola_workflow", success=False)
                logger.warning("BolaWorkflow failed for %s: %s", target, e)
        else:
            # Legacy DualAuthScanner path (unchanged)
            from tools.dual_auth_scanner import DualAuthScanner

            slog.tool_start("dual_auth_scanner", [target])
            try:
                dual_scanner = DualAuthScanner()
                emit_tool_start(ctx.engagement_id, "dual_auth_scanner", [target])
                _dual_result = dual_scanner.execute(
                    ScannerContext(
                        target=target,
                        timeout=SSL_TIMEOUT,
                        rate_limit=RATE_LIMIT_DELAY_MS / 1000.0,
                        engagement_id=ctx.engagement_id,
                        emit_finding=_stream_finding,
                        dual_auth=DualAuthConfig(
                            auth_a=auth_config,
                            auth_b=dual_auth_config,
                        ),
                    )
                )
                dual_findings = _dual_result.findings
                slog.tool_complete(
                    "dual_auth_scanner", success=True, findings=len(dual_findings)
                )
                for df in dual_findings:
                    normalized = ctx._normalize_finding(df, "dual_auth_scanner")
                    if normalized:
                        dedup_key = (normalized.get("type"), normalized.get("endpoint"))
                        if not any(
                            f.get("type") == dedup_key[0]
                            and f.get("endpoint") == dedup_key[1]
                            for f in all_findings
                        ):
                            emit_finding_rt(
                                ctx.engagement_id, normalized, "dual_auth_scanner"
                            )
                            all_findings.append(normalized)
                emit_tool_complete(
                    ctx.engagement_id,
                    "dual_auth_scanner",
                    True,
                    0,
                    finding_count=len(dual_findings),
                )
                logger.info(
                    "DualAuthScanner complete: %s findings for %s",
                    len(dual_findings),
                    target,
                )
            except Exception as e:
                slog.tool_complete("dual_auth_scanner", success=False)
                logger.warning("DualAuthScanner failed for %s: %s", target, e)

        # AIVulnScanner — prompt injection and AI information disclosure
        slog.tool_start("ai_vuln_scanner", [target])
        try:
            from tools.ai_vuln_scanner import AIVulnScanner

            ai_scanner = AIVulnScanner(
                timeout=SSL_TIMEOUT * 2,  # AI endpoints may be slower
                rate_limit=RATE_LIMIT_DELAY_MS / 1000.0,
                session=authenticated_session,
                engagement_id=ctx.engagement_id,
                emit_finding_callback=_stream_finding,
            )
            emit_tool_start(ctx.engagement_id, "ai_vuln_scanner", [target])
            _ai_result = ai_scanner.execute(
                ScannerContext(
                    target=target,
                    timeout=SSL_TIMEOUT * 2,
                    rate_limit=RATE_LIMIT_DELAY_MS / 1000.0,
                    engagement_id=ctx.engagement_id,
                    emit_finding=_stream_finding,
                )
            )
            ai_findings = _ai_result.findings
            slog.tool_complete(
                "ai_vuln_scanner", success=True, findings=len(ai_findings)
            )
            # Findings already emitted inline via _stream_finding callback
            # Collect any remaining that weren't streamed (backward compat)
            # L-05: Use fingerprint set for consistent dedup with other tools
            for af in ai_findings:
                normalized = ctx._normalize_finding(af, "ai_vuln_scanner")
                if normalized:
                    if not _dedup_with_provenance(ctx.engagement_id, normalized, "ai_vuln_scanner"):
                        continue
                    emit_finding_rt(ctx.engagement_id, normalized, "ai_vuln_scanner")
                    all_findings.append(normalized)
            emit_tool_complete(
                ctx.engagement_id,
                "ai_vuln_scanner",
                True,
                0,
                finding_count=len(ai_findings),
            )
            if ai_findings:
                logger.info(
                    "AIVulnScanner complete: %s findings for %s",
                    len(ai_findings),
                    target,
                )
        except Exception as e:
            slog.tool_complete("ai_vuln_scanner", success=False)
            logger.warning("AIVulnScanner failed for %s: %s", target, e)

        # WebSocketScanner — WebSocket security testing (origin validation, auth, injection, rate limiting)
        if _feature_enabled("WS_SCANNER", default=False):
            slog.tool_start("websocket_scanner", [target])
            try:
                from tools.websocket_scanner import WebSocketScanner

                ws_findings = []

                # Discover WebSocket URLs from the target page
                ws_urls: list[str] = []
                try:
                    ws_found = _run_async(
                        WebSocketScanner.discover_websocket_urls(target)
                    )
                    if ws_found:
                        ws_urls = ws_found
                except Exception as disc_err:
                    logger.debug(
                        "WebSocket URL discovery failed for %s: %s", target, disc_err
                    )

                if ws_urls:
                    slog.info(
                        f"Discovered {len(ws_urls)} WebSocket URL(s) for {target}: {ws_urls}"
                    )
                    for ws_url in ws_urls:
                        try:
                            scanner = WebSocketScanner(timeout=SSL_TIMEOUT)
                            _ws_result = _run_async(
                                scanner.async_execute(
                                    ScannerContext(
                                        target=ws_url,
                                        timeout=SSL_TIMEOUT,
                                    )
                                )
                            )
                            ws_findings.extend(_ws_result.findings)
                        except RuntimeError as ws_err:
                            # Missing dependency (websockets or httpx) — skip gracefully
                            if "is required" in str(ws_err):
                                slog.info(
                                    f"WebSocket scanning skipped (missing dependency): {ws_err}"
                                )
                                break
                            logger.debug(
                                "WebSocket scan failed for %s: %s", ws_url, ws_err
                            )
                        except Exception as ws_err:
                            logger.debug(
                                "WebSocket scan failed for %s: %s", ws_url, ws_err
                            )
                else:
                    slog.info("No WebSocket URLs discovered for %s", target)

                slog.tool_complete(
                    "websocket_scanner", success=True, findings=len(ws_findings)
                )
                # L-04: Use fingerprint set for consistent dedup with other tools
                for wf in ws_findings:
                    normalized = ctx._normalize_finding(wf, "websocket_scanner")
                    if normalized:
                        if not _dedup_with_provenance(
                            ctx.engagement_id, normalized, "websocket_scanner"
                        ):
                            continue
                        emit_finding_rt(
                            ctx.engagement_id, normalized, "websocket_scanner"
                        )
                        all_findings.append(normalized)
                emit_tool_complete(
                    ctx.engagement_id,
                    "websocket_scanner",
                    True,
                    0,
                    finding_count=len(ws_findings),
                )
                if ws_findings:
                    logger.info(
                        "WebSocketScanner complete: %s findings for %s",
                        len(ws_findings),
                        target,
                    )
            except Exception as e:
                slog.tool_complete("websocket_scanner", success=False)
                logger.warning("WebSocketScanner failed for %s: %s", target, e)

        slog.target_complete(target, findings=len(all_findings))

    # Clean up per-engagement RT fingerprints to prevent unbounded memory growth
    eng_id = getattr(ctx, "engagement_id", "")
    if eng_id:
        clear_engagement_rt_fingerprints(eng_id)
        # Also clean up the in-memory dedup set to prevent leaks on crash
        with _emitted_fingerprints_lock:
            _emitted_fingerprints.pop(eng_id, None)

    # M-v5-04: Clean up temporary tool output files to prevent disk exhaustion.
    # These files are created by tools like arjun, sqlmap, commix, testssl when
    # no sandbox directory is available. Files in the sandbox are cleaned up by
    # the Orchestrator's atexit handler (M-v4-06).
    import os as _os

    for _tmp_path in _temp_outputs:
        try:
            if _os.path.exists(_tmp_path):
                _os.remove(_tmp_path)
                logger.debug("Cleaned up temp file: %s", _tmp_path)
        except Exception:
            logger.debug("Failed to clean up temp file: %s", _tmp_path)

    # B.10: Optional async enrichment after scan — runs threat intel lookups
    # (CVE/EPSS) in parallel via asyncio.gather. Only fires when environment
    # has a DATABASE_URL configured (intelligence_engine constructs from it).
    try:
        db_conn = _os.environ.get("DATABASE_URL")
        if db_conn and all_findings:
            from intelligence_engine import IntelligenceEngine

            engine = IntelligenceEngine(db_conn)
            slog.info(
                f"Enriching {len(all_findings)} findings with threat intel (async)"
            )
            enriched = _run_async(
                engine.enrich_findings_with_threat_intel_async(all_findings)
            )
            if enriched:
                all_findings[:] = enriched
    except Exception:
        logger.debug("Async enrichment skipped (non-fatal)", exc_info=True)

    slog.info(
        f"Scan pipeline complete: {len(all_findings)} total findings across {len(targets)} targets"
    )
    return all_findings
