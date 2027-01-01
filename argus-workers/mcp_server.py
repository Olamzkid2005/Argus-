"""
MCP Protocol Server - Wraps tool execution with discoverable schemas
Implements Model Context Protocol for standardized tool calling
"""

import hashlib
import json
import logging
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from pathlib import Path
from typing import Any

# Load Argus's own worker configuration (LLM_MODEL / LLM_API_KEY / DATABASE_URL)
# from argus-workers/.env, falling back to the repo-root .env (the single
# source of truth — see .env.example). Without this the worker only saw
# whatever the parent shell exported, so it fell back to an ambient provider
# key — or to no key at all. Ambient provider keys are additionally ignored
# by policy (config/llm_env.py); an explicitly exported variable still wins
# because load_dotenv() does not override existing values.
try:
    from dotenv import load_dotenv

    _worker_env = Path(__file__).resolve().parent / ".env"
    if _worker_env.is_file():
        load_dotenv(_worker_env)
    else:
        load_dotenv(_worker_env.parent.parent / ".env")
except ImportError:  # python-dotenv is optional at runtime
    pass

from agent.action_policy import CoveragePolicy, check_action
from agent.auth_sessions import AuthExpiredError, redact_arguments
from agent.engagement_observations import (
    EngagementObservationStore,
    extract_observations,
    identity_from,
    public_identity_label,
)
from agent.react_agent import ReActAgent
from agent.session_store import AgentSessionStore, ToolExecution
from agent.tool_registry import ToolRegistry
from cache import CacheMode, WorkerCache
from config.llm_env import InvalidWorkerLlmConfig, set_worker_llm_config
from llm_client import LLMClient
from tool_core.parser import dispatch, has_parser
from tools.scope_validator import ScopeViolationError
from tools.tool_utils import (
    build_tool_process_env,
    resolve_tool_binary,
)


def scope_validator_for_engagement(engagement_id: str):
    """The single authorization entry point for one engagement's tool calls.

    An initial run and a resumed one both reach tools through ``call_tool`` with
    the engagement id, so both are authorized by the same record. When the
    engagement carries no scope — or a stale one that no longer loads — the
    validator still fails closed, so a resumed run cannot inherit a weaker
    check than the run that started it.
    """
    from tools.effective_scope import resolve_effective_scope
    from tools.scope_validator import ScopeValidator

    effective = resolve_effective_scope(engagement_id)
    return ScopeValidator(
        engagement_id,
        effective.scope,
        scope_resolved=True,
        policy=effective.policy,
    )


def _spec_attached(agent):
    """Attach SPEC to a freshly built ReActAgent through the one shared path.

    Every production ReActAgent constructed in this server goes through here,
    so ``ARGUS_FF_SPEC_SELF_LEARNING`` either activates SPEC on all of them or
    on none. The helper is flag-gated and failure-isolated: with the flag off no
    service is constructed, and a broken experience store leaves the agent
    without SPEC rather than changing any authorization decision.
    """
    try:
        from spec.service import attach_spec

        return attach_spec(agent)
    except Exception as exc:  # noqa: BLE001 - experience is an optimisation
        logger.debug("SPEC could not be attached: %s", exc)
        return agent

# ── Signal quality tiers for planner intelligence ──



# Tools that stream findings and can be told to stop early without losing what
# they already printed. Bounded by ARGUS_TOOL_WALL_SECONDS (default 240).
WALL_LIMITED_TOOLS = frozenset({"nuclei", "dalfox", "nikto", "cloud_enum", "s3scanner", "commix"})


class SignalQuality:
    """Signal quality tier for a tool's findings reliability.

    Maps to ConfidenceEngine baseline:
        CONFIRMED  → HIGH   (e.g. sqlmap, nuclei verified templates)
        PROBABLE   → MEDIUM (e.g. dalfox, semgrep)
        CANDIDATE  → LOW    (e.g. ffuf, nikto, passive recon)
    """

    CONFIRMED = "CONFIRMED"
    PROBABLE = "PROBABLE"
    CANDIDATE = "CANDIDATE"


# ── Tool cost tiers for planner ranking ──


class ToolCost:
    """Relative execution cost for a tool.

    Used by planner to select tools appropriate for scan depth:
        low    → quick scan (always run)
        medium → full assessment (run by default)
        high   → deep scan (only when explicitly requested)
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


logger = logging.getLogger(__name__)

#: Bounds for planner-selected skill guidance travelling through ``agent_init``.
#: The TypeScript loader already caps each document; these are the worker's own
#: last line of defence so a malformed or oversized payload cannot flood the
#: planning prompt.
_MAX_SKILLS_PER_PHASE = 5
_MAX_SKILL_BODY_CHARS = 20_000
_MAX_SKILL_CONTEXT_CHARS = 60_000


def _normalise_selection_tools(raw: Any) -> list[dict]:
    """Validate the driver-eligible tool list for this phase.

    The driver computes this with its own ToolRegistry, target-type and
    activation gates. The worker uses it only to widen *selection* within what
    the driver already approved; it never registers a tool that is absent
    here, and the driver still rejects an unknown action before dispatch.
    """
    if not isinstance(raw, list):
        return []
    tools: list[dict] = []
    seen: set[str] = set()
    for item in raw[:100]:
        if not isinstance(item, dict):
            continue
        name = item.get("tool")
        if not isinstance(name, str) or not name or name in seen:
            continue
        capabilities = item.get("capabilities")
        seen.add(name)
        tools.append(
            {
                "tool": name,
                "capabilities": [
                    str(cap) for cap in capabilities if isinstance(cap, str)
                ]
                if isinstance(capabilities, list)
                else [],
            }
        )
    return tools


def _normalise_skill_context(raw: Any) -> list[dict]:
    """Validate and bound planner-supplied skill guidance.

    Skill documents are third-party reference material. They are accepted here
    as plain data with a small, fixed shape. Nothing in this function can add a
    tool, change scope or alter authorization: the worker's tool registry and
    the AEE remain the only sources of execution authority.
    """
    if not isinstance(raw, list):
        return []
    skills: list[dict] = []
    total = 0
    for item in raw[:_MAX_SKILLS_PER_PHASE]:
        if not isinstance(item, dict):
            continue
        body = item.get("body")
        skill_id = item.get("id")
        if not isinstance(body, str) or not isinstance(skill_id, str) or not skill_id:
            logger.warning("Dropping malformed skill entry from agent_init context")
            continue
        body = body[:_MAX_SKILL_BODY_CHARS]
        if total + len(body) > _MAX_SKILL_CONTEXT_CHARS:
            logger.warning(
                "Skill context budget spent; dropping %s from planning context",
                skill_id,
            )
            continue
        total += len(body)
        source = item.get("source") if isinstance(item.get("source"), dict) else {}
        skills.append(
            {
                "id": skill_id,
                "library_version": str(item.get("libraryVersion", "")),
                "content_hash": str(item.get("contentHash", "")),
                "name": str(item.get("name", skill_id)),
                "category": str(item.get("category", "")),
                "reason": str(item.get("reason", "")),
                "truncated": bool(item.get("truncated", False)),
                "source": {
                    "repository": str(source.get("repository", "")),
                    "licence": str(source.get("licence", "")),
                    "pinned_commit": str(source.get("pinnedCommit", "")),
                    "link": str(source.get("link", "")),
                },
                "body": body,
            }
        )
    return skills

#: A URL with an explicit scheme (``http://``, ``https://``, ``ftp://``, ...).
#: Only scheme-bearing URLs are rejected for ``target_kind == "path"``: bare
#: host-shaped values ARE valid path-kind targets for some tools (trivy takes
#: ``registry.example.com/image:tag``), so
#: those must stay allowed.
_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


def _is_artifact_input(tool: "ToolDefinition") -> bool:
    """True when the tool's target is a *binary artifact*, not a repo path.

    Both kinds declare ``target_kind: path``. Only an artifact tool
    (``zword_*``) may have its target treated as a single sample: the
    repository scanners take a directory, a module path or a glob, so applying
    the one-file rule to them would refuse legitimate calls. The distinction is
    the declaration itself — the target parameter of an artifact tool is the
    same flag the TypeScript generator emits ``targetKind`` for.
    """
    if str(getattr(tool, "target_kind", "any") or "any") != "path":
        return False
    for param in getattr(tool, "parameters", []) or []:
        if getattr(param, "name", "") == "target":
            return str(getattr(param, "flag", "") or "") in ("--artifact", "--artifact-b")
    return False


def _local_path_input_error(raw: str) -> str | None:
    """Why a path-only tool cannot read *raw*, or None when the path is usable.

    This is the shared half of local-file authorization: the input must be an
    existing regular file that resolves through no symlink, and it must be
    bounded like every other tool input. The tool-specific half — which
    directories its inputs may come from, and where copies may land — belongs
    to the tool, because only it knows its own destination and staging rules
    (Zword's is ``tools/zword_backend.py::authorize_source``). Both run before
    any subprocess, and neither replaces the engagement policy gate.
    """
    text = (raw or "").strip()
    if not text:
        return None  # a missing value is handled by the tool's own validation
    if "\x00" in text or "\n" in text or "\r" in text:
        return "local input path contains control characters"
    if _URL_SCHEME_RE.match(text):
        return f"local input {text!r} is a URL, not a filesystem path"
    candidate = Path(text).expanduser()
    if candidate.is_symlink():
        return f"local input {text!r} is a symlink; pass the real file"
    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError:
        return f"local input {text!r} does not exist"
    except OSError as exc:  # pragma: no cover - unreadable parent
        return f"local input {text!r} is unreadable: {exc}"
    if not resolved.is_file():
        return f"local input {text!r} is not a regular file"
    return None


def _artifact_operation(tool: "ToolDefinition") -> str:
    """The Zword operation an artifact tool runs (``zword_import_artifact`` ->
    ``import_artifact``).

    The operation decides which approved roots a *relative* path may resolve
    inside: an import names a source, every other operation names the
    engagement's imported copy.
    """
    return str(getattr(tool, "name", "") or "").removeprefix("zword_")


def _artifact_path_input_error(tool: "ToolDefinition", raw: str) -> str | None:
    """Local-file verdict for a Zword artifact tool's target.

    Delegates to ``tools/zword_backend.py`` so the MCP gate, the native TUI
    runner and the backend resolve a path the same way — in particular a
    relative path, which is looked for inside the approved Zword roots and
    never against this process's working directory.
    """
    try:
        from tools.zword_backend import zword_path_input_error
    except Exception:  # pragma: no cover - import machinery failure
        return _local_path_input_error(raw)
    return zword_path_input_error(_artifact_operation(tool), raw)


def _target_kind_violation(tool: "ToolDefinition", arguments: dict | None) -> str | None:
    """Return a refusal message when ``target`` contradicts the definition.

    ``target_kind`` is part of the tool definition so the guard lives in one
    place instead of being patched into each path-only parser or caller. A
    ``path`` tool that receives a URL is rejected before any subprocess runs;
    ``url``/``host`` tools are only advisory today because their CLIs accept
    bare hosts as well as full URLs.
    """
    kind = getattr(tool, "target_kind", "any") or "any"
    if kind != "path":
        return None
    raw = (arguments or {}).get("target")
    if not isinstance(raw, str) or not _URL_SCHEME_RE.match(raw):
        return None
    return (
        f"Tool '{tool.name}' scans filesystem paths (target_kind=path); "
        f"it cannot be handed the URL '{raw}'. Pass a local path instead."
    )


def _augmented_tool_path() -> str:
    """PATH used for BOTH tool discovery and tool execution.

    Delegates to :func:`tools.tool_utils.get_augmented_path`, the one search
    path the resolver, preflight and the startup guard share. This module used
    to build its own ordering; two orderings meant discovery and execution
    could pick different programs for the same name. ``~/go/bin`` and
    ``ARGUS_EXTRA_PATH`` still precede the venv entries there, so a native
    ProjectDiscovery binary wins over ``venv/bin/httpx`` (the *Python* HTTPX
    CLI, which fails with ``Error: No such option: -s``).
    """
    from tools.tool_utils import get_augmented_path

    return get_augmented_path()


def _resolve_timeout_binary() -> str | None:
    """Locate a ``timeout(1)`` binary, if this platform has one.

    ``timeout`` is GNU coreutils and is absent on stock macOS (``gtimeout``
    only exists once coreutils is installed). Wall-limited scanners used to
    prefix it unconditionally, so on a Mac every nuclei/dalfox/katana run died
    instantly with ``FileNotFoundError: 'timeout'`` before the scanner started.
    """
    for name in ("timeout", "gtimeout"):
        found = shutil.which(name)
        # Only trust a hit for the name we asked for. A stubbed or shadowing
        # ``shutil.which`` (tests, alias wrappers) can otherwise hand back an
        # unrelated binary that cannot parse ``-s INT``.
        if found and Path(found).name in (name, f"{name}.exe"):
            return found
    return None


#: Argument keys whose value is a network destination (F-02). Names are
#: matched on the final path segment, so nested payloads and secondary
#: parameters (spec_url, js_url, blind, login_path, callback_url) are covered.
_URLISH_KEY_TOKENS = (
    "url",
    "uri",
    "target",
    "host",
    "domain",
    "endpoint",
    "callback",
    "webhook",
    "redirect",
    "return_to",
    "returnurl",
    "destination",
    "dest",
    "location",
    "login_path",
    "spec",
    "js",
    "blind",
)
_ABSOLUTE_URL_RE = re.compile(r"(?:https?|ftp)://[^\s\"'<>]+", re.IGNORECASE)


def _collect_scope_targets(
    arguments: Any, default_target: str = ""
) -> list[tuple[str, str]]:
    """Collect every URL-bearing value from tool arguments, recursively.

    Covers primary targets, secondary URLs (``spec_url``/``js_url``),
    callback/redirect destinations, nested objects/lists and relative paths
    resolved against the primary target. Values are normalized only enough to
    be parseable; the scope validator makes the authorization decision.
    """
    from urllib.parse import urljoin

    found: list[tuple[str, str]] = []
    seen: set[str] = set()

    def _add(path: str, candidate: str) -> None:
        text = candidate.strip()
        if not text or len(text) > 4096:
            return
        if text.startswith("//"):
            text = "https:" + text
        key = (path, text)
        if key in seen:
            return
        seen.add(key)
        found.append((path, text))

    def _walk(value: Any, prefix: str, depth: int) -> None:
        if depth > 8:
            return
        if isinstance(value, dict):
            for key, item in value.items():
                child = f"{prefix}.{key}" if prefix else str(key)
                _walk(item, child, depth + 1)
            return
        if isinstance(value, (list, tuple)):
            for index, item in enumerate(value):
                _walk(item, f"{prefix}[{index}]", depth + 1)
            return
        if isinstance(value, bool) or not isinstance(value, str):
            return
        text = value.strip()
        if not text:
            return
        final_key = prefix.split(".")[-1].split("[")[0].lower()
        lowered = text.lower()
        if lowered.startswith(("http://", "https://", "ftp://", "//")):
            _add(prefix, text)
            return
        # A string may embed a URL (payload, redirect target, callback body).
        embedded = _ABSOLUTE_URL_RE.findall(text)
        for url in embedded:
            _add(prefix, url)
        if embedded:
            return
        url_key = final_key == "blind" or any(
            token in final_key for token in _URLISH_KEY_TOKENS
        )
        if not url_key:
            return
        if final_key in ("login_path", "path") or text.startswith("/"):
            if default_target and text.startswith("/"):
                resolved = urljoin(default_target, text)
                if resolved.lower().startswith(("http://", "https://")):
                    _add(prefix, resolved)
            return
        if " " in text or "/" in text or "\\" in text:
            return
        # Bare host / host:port / IP target for a target-like parameter.
        _add(prefix, "http://" + text.lstrip("/"))

    _walk(arguments or {}, "", 0)
    return found


def _run_with_wall_limit(
    cmd: list[str],
    wall_seconds: int,
    env: dict[str, str],
    hard_timeout: float,
) -> subprocess.CompletedProcess:
    """Run *cmd* in its own process group and stop it after *wall_seconds*.

    Portable replacement for ``timeout -s INT -k 15 N cmd`` on platforms
    without GNU coreutils. SIGINT first so scanners flush the findings they
    already printed, SIGKILL after a short grace period for the ones that
    ignore it. The return code mirrors ``timeout``: 124 when the process exits
    on our SIGINT, 137 when it had to be killed, so the caller's existing
    wall-clock handling keeps working.
    """
    proc = subprocess.Popen(  # noqa: S603 — list form, validated by _validate_args_safe()
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
    )

    def _signal_group(sig: int) -> None:
        try:
            os.killpg(os.getpgid(proc.pid), sig)
        except (ProcessLookupError, PermissionError):
            pass

    try:
        out, err = proc.communicate(timeout=wall_seconds)
        return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
    except subprocess.TimeoutExpired:
        logger.debug("Wall clock hit for %s; sending SIGINT", cmd[0])

    _signal_group(signal.SIGINT)
    try:
        out, err = proc.communicate(timeout=15)
        return subprocess.CompletedProcess(cmd, 124, out, err)
    except subprocess.TimeoutExpired:
        logger.debug("%s ignored SIGINT; killing", cmd[0])

    _signal_group(signal.SIGKILL)
    try:
        out, err = proc.communicate(timeout=min(15, hard_timeout or 15))
    except subprocess.TimeoutExpired:  # pragma: no cover - unreapable child
        out, err = "", ""
    return subprocess.CompletedProcess(cmd, 137, out, err)


def _tool_environment_overrides() -> dict[str, str]:
    """Environment a spawned tool needs beyond PATH.

    The browser verifiers (playwright-bola/xss/privesc) launch Chromium, which
    in an unprivileged lab needs three things the image does not provide:
    shared libraries (`libnspr4`, `libnss3`, `libatk*`, …), a fontconfig file
    (without one Skia aborts with ``FATAL ... SkFontMgr_FontConfigInterface:
    Not implemented``), and a browser cache that does not depend on ``HOME``
    (gate runs use a throw-away HOME, so a cache under ``$HOME`` disappears and
    Playwright reports a missing executable). Everything is opt-in: a key is
    only set when the configured path exists, and an explicit value in the
    environment always wins.

    Locations default to the ``.livefire`` layout that
    ``scripts/livefire/install-tools.sh`` creates; ``ARGUS_BROWSER_LIBS``,
    ``ARGUS_FONTCONFIG_FILE`` and ``ARGUS_PLAYWRIGHT_BROWSERS`` override them.
    """
    repo = Path(__file__).resolve().parent.parent
    overrides: dict[str, str] = {}

    libs = os.environ.get("ARGUS_BROWSER_LIBS") or str(
        repo / ".livefire" / "tools" / "browser-libs" / "usr" / "lib" / "x86_64-linux-gnu"
    )
    if os.path.isdir(libs):
        existing = os.environ.get("LD_LIBRARY_PATH", "")
        overrides["LD_LIBRARY_PATH"] = libs + (os.pathsep + existing if existing else "")

    fonts = os.environ.get("ARGUS_FONTCONFIG_FILE") or str(
        repo / ".livefire" / "tools" / "browser-libs" / "etc" / "fonts" / "fonts.conf"
    )
    if os.path.isfile(fonts) and not os.environ.get("FONTCONFIG_FILE"):
        overrides["FONTCONFIG_FILE"] = fonts

    browsers = os.environ.get("ARGUS_PLAYWRIGHT_BROWSERS") or str(
        repo / ".livefire" / "tools" / "ms-playwright"
    )
    if os.path.isdir(browsers) and not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
        overrides["PLAYWRIGHT_BROWSERS_PATH"] = browsers

    return overrides


def _param_is_true(value: Any) -> bool:
    """Interpret a boolean tool parameter from MCP arguments.

    Callers pass booleans as real bools, but JSON round-trips can turn them
    into strings; treat the usual spellings as true and everything else as
    false rather than relying on Python truthiness of the string "false".
    """
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


class ToolSchema:
    """JSON Schema definition for a tool parameter."""

    def __init__(
        self,
        name: str,
        type: str,
        description: str = "",
        required: bool = False,
        enum: list[str] = None,
        default: Any = None,
        flag: str = None,
        **_kwargs,
    ):
        self.name = name
        self.type = type
        self.description = description
        self.required = required
        self.enum = enum or []
        self.default = default
        self.flag = flag
        # Ignore any extra keys from dict unpacking to avoid TypeError


#: Explanation attached to a tool disabled without one of its own (legacy
#: ``enabled: false`` declarations, for example). A disabled tool always has a
#: reason so the planner can print something actionable instead of a bare flag.
DEFAULT_DISABLED_REASON = "disabled by configuration"


class ToolDefinition:
    """
    A tool definition loaded from YAML or registered programmatically.
    Mirrors CyberStrikeAI's YAML tool definitions pattern.
    NOTE: Must stay in sync with tool_definitions.py ToolDefinition.
    Key fields shared by both:
        name, description, capabilities, signal_quality, requires, priority, cost,
        risk_level
    This class has additional execution fields (command, args, timeout, env, binary)
    that tool_definitions.py does not have. The two classes have diverged
    intentionally — this one is the runtime MCP server representation,
    tool_definitions.py is the declarative registry representation.
    Extended with planner intelligence fields:
        capabilities   — capabilities this tool satisfies (e.g. sqli_detection)
        signal_quality — reliability tier for confidence baseline
        requires       — gates that must pass before this tool is eligible
        priority       — ranking weight (0-100, higher = preferred)
        cost           — execution cost tier for scan-depth filtering
        risk_level     — risk tier (low, medium, high, critical) for tool execution
    """

    def __init__(
        self,
        name: str,
        command: str,
        description: str = "",
        args: list[str] = None,
        parameters: list[dict] = None,
        enabled: bool = True,
        disabled: bool = False,
        timeout: int = 300,
        env: dict[str, str] = None,
        binary: str | None = None,
        required_env: tuple[str, ...] = (),
        optional_env: tuple[str, ...] = (),
        dependencies: tuple[str, ...] = (),
        capabilities: list[str] = None,
        signal_quality: str = None,
        requires: dict = None,
        priority: int = None,
        cost: str = None,
        credential_roles: list[str] = None,
        risk_level: str | None = None,
        target_kind: str = "any",
        phases: list[str] = None,
        pipeline_step: bool = False,
        heads_up: tuple[str, ...] = (),
        disabled_reason: str | None = None,
        execution_state_assessed: bool = False,
    ):
        self.name = name
        self.command = command
        self.description = description
        self.args = args or []
        self.parameters = [
            ToolSchema(**p) if isinstance(p, dict) else p for p in (parameters or [])
        ]
        self.timeout = timeout
        self.env = env or {}
        self.binary = binary
        #: Declared process credentials. Only these names are copied from the
        #: worker environment into this tool's child, and never into another
        #: tool's child. Missing required names disable the tool; missing
        #: optional names do not.
        self.required_env = tuple(required_env or ())
        self.optional_env = tuple(optional_env or ())
        #: External binaries a launcher strictly needs on PATH beyond its
        #: interpreter — the engine a shim delegates to (semgrep for the SAST
        #: delegates, trivy for pip-audit). Optional helpers are not listed:
        #: testssl still returns protocol findings from Python's ssl module
        #: when openssl is absent. Availability reports a missing dependency
        #: separately from a missing interpreter or script; nothing here
        #: executes the script to find that out.
        self.dependencies = tuple(dependencies or ())
        # Planner intelligence fields
        self.capabilities = capabilities or []
        self.signal_quality = signal_quality
        self.requires = requires or {}
        self.priority = priority
        self.cost = cost
        self.credential_roles = credential_roles or []
        self.risk_level = risk_level
        #: What kind of value ``target`` is: "any" | "url" | "host" | "path".
        #: Enforced before execution: a "path" tool handed a URL is rejected
        #: (gitleaks/semgrep received one and failed with "stat http://...: no
        #: such file or directory").
        self.target_kind = target_kind or "any"
        #: Phases the declarative registry (tool_definitions.TOOLS) assigns this
        #: tool. ``[]`` means "not runnable in any phase" — see disabled_reason.
        self.phases = phases
        #: True when this entry names an in-process pipeline step rather than an
        #: executable (see tool_definitions.is_pipeline_step).
        self.pipeline_step = pipeline_step
        #: Operational warnings for the planner: the authored `heads_up`
        #: entries from the tool's YAML, plus the notes derived from the
        #: declarative fields. The merged registry assigns these from
        #: ``tool_definitions.ToolDefinition.heads_up_notes()`` so the MCP
        #: listing and ``docs/llms.txt`` cannot disagree about a tool.
        self.heads_up = tuple(heads_up or ())
        #: True when the caller just recomputed execution state from the
        #: filesystem/PATH (the MCP bridge's re-registration path). A fresh
        #: assessment is allowed to *clear* a stale ``disabled_reason``;
        #: invocation-only callers leave this False so a second registration
        #: cannot make a genuinely disabled tool runnable by omission.
        self.execution_state_assessed = execution_state_assessed
        #: `disabled`/`disabled_reason` are the canonical configuration-level
        #: disablement pair. An explicit `disabled: true` always wins over
        #: `enabled: true`, and a legacy `enabled: false` is normalised into the
        #: same state so the two flags can never disagree.
        reason = (disabled_reason or "").strip() or None
        if disabled or not enabled:
            reason = reason or DEFAULT_DISABLED_REASON
        #: Published over MCP so the TypeScript planner stops scheduling it:
        #: phase selection happens TS-side, so a worker-side `phases=[]` had no
        #: effect and dnsx/gospider were dispatched and failed on usage errors.
        self.disabled_reason = reason

    @property
    def disabled(self) -> bool:
        """True when the worker cannot run this tool at all right now."""
        return bool(self.disabled_reason)

    @property
    def enabled(self) -> bool:
        """Legacy read-only mirror of :attr:`disabled`.

        `enabled` is deliberately not stored: keeping it as an independent flag
        is what let a YAML `enabled: true` outvote `disabled: true`.
        """
        return not self.disabled

    def to_dict(self) -> dict:
        """Serialize to MCP tool schema format (includes planner metadata)."""
        result = {
            "name": self.name,
            "description": self.description,
            "inputSchema": {
                "type": "object",
                "properties": {
                    p.name: {
                        "type": p.type,
                        "description": p.description,
                        **({"enum": p.enum} if p.enum else {}),
                        **({"default": p.default} if p.default is not None else {}),
                    }
                    for p in self.parameters
                },
                "required": [p.name for p in self.parameters if p.required],
            },
            "capabilities": self.capabilities,
            "signal_quality": self.signal_quality,
            "requires": self.requires,
            "priority": self.priority,
            "cost": self.cost,
            "credential_roles": self.credential_roles,
            "risk_level": self.risk_level,
            "target_kind": self.target_kind,
            # Variable names only: the planner needs to know which credentials
            # gate a tool, but credential values must never be serialized.
            "required_env": list(self.required_env),
            "optional_env": list(self.optional_env),
            "dependencies": list(self.dependencies),
            # Execution truth the TS planner needs before it schedules a tool.
            # `disabled` is always present (never stripped) so a consumer can
            # tell "worker says runnable" from "worker said nothing" — the
            # latter only happens against an older worker build.
            "disabled": self.disabled,
            "pipeline_step": self.pipeline_step,
        }
        if self.disabled_reason:
            result["disabled_reason"] = self.disabled_reason
        # Published so the planner sees the same warnings as the discovery
        # document: a tool that sends traffic, needs credentials or produces
        # unverified observations must not look harmless in this listing.
        if self.heads_up:
            result["heads_up"] = list(self.heads_up)
        if self.phases:
            result["phases"] = self.phases
        # Strip None values for cleaner output
        return {k: v for k, v in result.items() if v is not None and v != []}


class MCPToolResult:
    """Result of an MCP tool execution."""

    def __init__(
        self,
        success: bool,
        output: str = "",
        error: str = "",
        duration_ms: int = 0,
        tool: str = "",
        data: dict = None,
        signal_quality: str = None,
    ):
        self.success = success
        self.output = output
        self.error = error
        self.duration_ms = duration_ms
        self.tool = tool
        self.data = data or {}
        self.signal_quality = signal_quality

    def to_dict(self) -> dict:
        meta = {
            "tool": self.tool,
            "duration_ms": self.duration_ms,
            "success": self.success,
        }
        if self.signal_quality:
            meta["signal_quality"] = self.signal_quality
        if self.data:
            meta["data"] = dict(self.data)
        return {
            "content": [{"type": "text", "text": self.output or self.error}],
            "isError": not self.success,
            "meta": meta,
        }


# MCP tool result cache (5-minute default TTL)
_mcp_cache = WorkerCache(ttl=300)


def _mcp_cache_key(
    name: str,
    arguments: dict | None,
    tool: "ToolDefinition | None" = None,
) -> str:
    """Build a deterministic cache key from tool name, arguments and definition.

    The tool's command, static args and parameter flags are folded into the key
    so that editing a definition (for example adding a missing ``flag``)
    invalidates entries produced by the previous definition instead of replaying
    a stale result for up to the cache TTL.
    """
    definition = ""
    if tool is not None:
        definition = repr(
            (
                tool.command,
                tuple(tool.args or ()),
                tuple(
                    (param.name, getattr(param, "flag", None))
                    for param in (tool.parameters or ())
                ),
            )
        )
    # Tool-command environment that changes argv must invalidate the cache:
    # otherwise a call under one template/wordlist directory replays the result
    # produced for another. Scope is checked before the cache, so it does not
    # need to be part of the key.
    command_env = (
        os.environ.get("ARGUS_NUCLEI_TEMPLATES", ""),
        os.environ.get("ARGUS_FFUF_WORDLIST", ""),
        os.environ.get("ARGUS_EXTRA_PATH", ""),
    )
    key_data = (
        f"mcp:{name}:{definition}:{command_env!r}:"
        f"{json.dumps(arguments or {}, sort_keys=True)}"
    )
    return hashlib.sha256(key_data.encode()).hexdigest()[:16]


# Legacy TS-side phase names → canonical ReActAgent phase keys.
_PHASE_NAME_MAP = {
    "reconnaissance": "recon",
    "scan": "scan",
    "vulnerability_scanning": "scan",
    "deep_scan": "deep_scan",
    "deep": "deep_scan",
    "repo_scan": "repo_scan",
    "analyze": "analyze",
    "report": "report",
}


def _canonical_phase_name(phase: str) -> str:
    """Normalize a (possibly legacy) phase name to its canonical key."""
    return _PHASE_NAME_MAP.get(phase, phase)


class _PlanningOnlyToolRunner:
    """Stand-in ToolRunner used by MCP replanning.

    Replanning only SELECTS the next tool — execution is handled by the TS
    executor via handle_execute. This runner lets ReActAgent.create_for_phase
    register the phase's real tool definitions (so the LLM branch of
    plan_next_action has valid tools to choose from) without executing
    anything.
    """

    def run(self, tool_name: str, args: list | None = None, timeout: int = 300):
        from agent import AgentResult

        return AgentResult(
            tool=tool_name,
            success=False,
            error="planning-only registration — execution handled by executor",
        )


#: Cap on how many tools the LLM chooses per phase when the MCP path builds a
#: plan. Each choice is one LLM call (seconds to tens of seconds on free tiers),
#: and the deterministic order covers whatever the cap leaves out.
_MAX_PLANNED_TOOLS = int(os.getenv("ARGUS_MAX_PLANNED_TOOLS", "6"))

#: Wall-clock cap on plan generation. `agent_init` is blocked on this work and
#: the engine may spend one LLM call per planned tool, so the loop stops asking
#: once the budget is spent and labels the rest of the phase deterministic. A
#: provider slow enough to exhaust it still gets the phase run with a recorded
#: partial plan, instead of the driver's RPC timing out. Zero disables the cap.
_PLAN_BUDGET_SECONDS = float(os.getenv("ARGUS_PLAN_BUDGET_SECONDS", "90"))

#: Cap on a single planning/replan LLM call. The budget above is checked between
#: calls, so one unreachable provider could still retry for ten minutes and take
#: the whole phase (and the run) down with the driver's RPC timeout. Zero
#: disables the cap.
_PLAN_CALL_TIMEOUT_SECONDS = float(
    os.getenv("ARGUS_PLAN_CALL_TIMEOUT_SECONDS", "20")
)

#: Cap on building the advisory attack graph for a completed phase.
_ATTACK_GRAPH_TIMEOUT_SECONDS = float(
    os.getenv("ARGUS_ATTACK_GRAPH_TIMEOUT_SECONDS", "15")
)


class _PlannerCallTimeout(Exception):
    """A single planning LLM call exceeded its slice of the plan budget."""


def _call_with_deadline(fn, timeout: float | None, label: str = "call"):
    """Run ``fn()`` but never wait on it longer than ``timeout`` seconds.

    The LLM client has its own retries and timeouts (three 180s attempts plus
    backoff), which is longer than a planning step may block. The worker thread
    is abandoned rather than joined: it may still sit in a socket read, and the
    MCP response must not wait for it.
    """
    if not timeout or timeout <= 0:
        return fn()
    pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="argus-plan")
    future = pool.submit(fn)
    try:
        return future.result(timeout=timeout)
    except FuturesTimeoutError as exc:
        raise _PlannerCallTimeout(label) from exc
    finally:
        pool.shutdown(wait=False)


def _planning_noop(**_kwargs) -> dict:
    """Stand-in callable for a tool registered for selection only.

    The MCP path selects tools; the driver executes them. Registration exists so
    an LLM choice passes the registry check in `_call_llm_for_action`, which
    rejects any tool the registry does not know.
    """
    return {}


def _agent_decision_repo():
    """An `AgentDecisionRepository` when a database is configured, else None.

    `agent_decisions` is the audit log for tool selection, so it pays to write
    whenever DATABASE_URL is available — for the worker that is the normal case,
    since `argus-workers/.env` provides it. Constructing the repository does not
    open a connection; `log_decision` does that per row and swallows its own
    failures.
    """
    if not os.getenv("DATABASE_URL"):
        return None
    try:
        from database.repositories.agent_decision_repository import (
            AgentDecisionRepository,
        )

        return AgentDecisionRepository()
    except Exception as exc:  # pragma: no cover - depends on deployment
        logger.debug("Agent decision logging unavailable: %s", exc)
        return None


class MCPServer:
    """
    MCP Protocol Server for tool execution.

    Supports:
    - tools/list - discover available tools
    - tools/call - execute a tool by name with parameters
    - Tool registration from YAML definitions
    - Execution tracking and statistics

    This is the foundation for replacing direct subprocess.run() calls
    with a discoverable, schematized protocol layer.
    """

    def __init__(self, tools_dir: str | None = None):
        from config.startup_guard import check_placeholder_credentials

        credential_issues = check_placeholder_credentials()
        if credential_issues:
            # Blocker 28: In autonomous mode, placeholder credentials are a hard block.
            # In manual/interactive mode, only warn so development is not disrupted.
            from feature_flags import is_autonomous_env
            _is_autonomous = is_autonomous_env()
            if _is_autonomous:
                issues_str = "\n  ".join(credential_issues)
                raise RuntimeError(
                    f"STARTUP GUARD: ARGUS_AUTONOMOUS=1 detected {len(credential_issues)} credential issue(s):\n"
                    f"  {issues_str}\n"
                    "Placeholder credentials are not allowed in autonomous mode. "
                    "Set valid API keys in your environment or .env file."
                )
            logger.warning(
                "STARTUP GUARD: Found %d credential issue(s):\n  %s",
                len(credential_issues),
                "\n  ".join(credential_issues),
            )

        self._tools: dict[str, ToolDefinition] = {}
        self._execution_stats: dict[str, dict] = {}
        # Live intent claims, keyed by worker id. A worker that claimed an
        # intent is inside that intent's goal, so the tools it runs are stamped
        # with the goal automatically instead of relying on the agent to pass
        # --goal-node-id on every call.
        self._active_claims: dict[str, dict] = {}
        self._tools_dir = tools_dir or os.path.join(
            os.path.dirname(__file__), "tools", "definitions"
        )
        self._load_yaml_tools()
        # An explicit tools_dir selects an isolated registry (tests, alternate
        # definition sets). Only the default deployment path overlays the
        # declarative worker registry.
        if tools_dir is None:
            self._apply_declarative_registry()
        self._check_critical_tools()
        self.session_store = AgentSessionStore()
        # Structured, engagement-keyed observations (Stage 5.1): recon/tool
        # results become typed endpoint/parameter/auth/finding/failure records
        # that the next decision sees, instead of free-text history.
        self.observation_store = EngagementObservationStore()
        # Stage 3: one durable continuity session per worker session, holding the
        # stable logical identity and the journal writer. In-memory sessions stay
        # a cache; the journal is the durable record.
        self._continuity_sessions: dict[str, object] = {}
        # Proactive DNS check — warn at startup if DNS is broken.
        # DNS-reliant tools (subfinder, amass, dnsx, etc.) silently fail
        # without producing useful error messages when DNS is unavailable
        # inside a container or restricted network environment.
        try:
            socket.getaddrinfo("dns.google", 53)
        except socket.gaierror:
            logger.warning(
                "DNS resolution failed — DNS-reliant tools (subfinder, amass, dnsx) may not work. "
                "Check container DNS config or set --dns-servers 8.8.8.8"
            )

        # ── Startup preflight is intentionally NOT run here ──
        # The preflight check (log_startup_preflight) is redundant with the
        # background health check thread started in main() via log_startup_health().
        # Running it synchronously here would block transport startup by ~8-12s
        # on systems where shutil.which() is slow (Windows) or DNS takes time.
        # The background health check in log_startup_health() handles preflight,
        # Celery ping, and LLM checks asynchronously.

    # Critical tools that must be available for full functionality.
    # Used by _check_critical_tools() to warn or enforce at startup.
    CRITICAL_TOOLS: frozenset = frozenset({
        "nuclei",
        "nmap",
        "sqlmap",
        "subfinder",
        "httpx",
        "whatweb",
    })

    def _binary_on_path(self, name: str) -> str | None:
        """Resolve a tool binary through the shared resolver (cached).

        The answer comes from :func:`tools.tool_utils.resolve_tool_binary`, the
        same function the registry, the MCP bridge and preflight call, so a
        tool reported ``available`` here is one execution can actually run.
        Raw ``shutil.which`` used to answer this question separately, which
        reported a pip console script such as ``venv/bin/httpx`` as available
        for a native-only tool the runner then refused.

        Positive lookups are cached for the process lifetime. Negative lookups
        (binary not found) are cached for ``_BINARY_CACHE_MISS_TTL_SECS`` and
        re-checked afterwards, so a tool installed while the server is running
        (or a fixed PATH) is discovered without a restart.

        A cached answer is only valid for the exact inputs that produced it:
        the augmented PATH string and the resolver itself. The cache is shared
        process-wide, so without that check a lookup taken while ``PATH`` (or
        ``ARGUS_EXTRA_PATH``) was different — or while the resolver was
        substituted — outlived the change and made ``available`` contradict
        the PATH ``call_tool`` actually executes with.
        """
        _cache = self.__class__._binary_cache
        _now = time.monotonic()
        _augmented_path = _augmented_tool_path()
        _resolver = resolve_tool_binary
        _cached = _cache.get(name)
        if _cached is not None:
            _path, _checked_at, _cached_path, _cached_resolver = _cached
            if (
                _cached_path == _augmented_path
                and _cached_resolver is _resolver
                and (_path is not None or (_now - _checked_at) < self._BINARY_CACHE_MISS_TTL_SECS)
            ):
                return _path
        _found = _resolver(name)
        _cache[name] = (_found, time.monotonic(), _augmented_path, _resolver)
        return _found

    def _check_critical_tools(self) -> None:
        """Check critical tools are available after YAML loading.

        Logs a consolidated warning listing all missing critical tools.
        If ``ARGUS_ENFORCE_TOOLS`` env var is set to "1" or "true",
        raises ``RuntimeError`` instead of just warning.

        Critical tools are defined in ``CRITICAL_TOOLS``.
        """
        # Check actual binary availability on PATH (not just registry)
        missing = [
            name for name in self.CRITICAL_TOOLS
            if not self._binary_on_path(name)
        ]
        if not missing:
            logger.info(
                "All %d critical tool(s) are available",
                len(self.CRITICAL_TOOLS),
            )
            return

        _enforce = os.environ.get("ARGUS_ENFORCE_TOOLS", "").lower() in ("1", "true")
        _msg = (
            f"{len(missing)} of {len(self.CRITICAL_TOOLS)} critical tool(s) missing:\n"
            f"  Missing: {', '.join(missing)}\n"
            f"  Available: {', '.join(sorted(self.CRITICAL_TOOLS - set(missing)))}\n"
            "Install the missing tools or add their directories to PATH. "
            "Set ARGUS_EXTRA_PATH for non-standard install locations.\n"
            "To enforce (abort on missing tools), set ARGUS_ENFORCE_TOOLS=1."
        )
        if _enforce:
            raise RuntimeError(f"ARGUS_ENFORCE_TOOLS=1: {_msg}")
        logger.warning("STARTUP GUARD: %s", _msg)

    def _load_yaml_tools(self):
        """Load tool definitions from YAML files in tools/definitions/."""
        tools_path = Path(self._tools_dir)
        if not tools_path.exists():
            tools_path.mkdir(parents=True, exist_ok=True)
            logger.info("Created tools definitions directory: %s", tools_path)
            return

        # Blocklist of dangerous command patterns for YAML-defined tools.
        # Categories of blocked commands, all verified as unused by any of the 65+
        # YAML tool definitions (see argus-workers/tools/definitions/):
        #   - Shell interpreters: sh, bash, zsh, dash           (arbitrary code exec)
        #   - File destruction:  rm, mv, cp, dd, mkfs, chmod, chown (data loss)
        #   - Data exfiltration: nc, netcat, curl, wget, telnet, ssh (network leakage)
        #   - Script interpreters: ruby, perl, node, php          (arbitrary code exec)
        # All security tools use their own binary names (nuclei, nmap, sqlmap, etc.),
        # so this blocklist does not block any legitimate tool registration.
        blocked_command_patterns = {
            "sh",
            "bash",
            "zsh",
            "dash",
            "/bin/sh",
            "/bin/bash",
            "rm",
            "mv",
            "cp",
            "dd",
            "mkfs",
            "chmod",
            "chown",
            "nc",
            "netcat",
            "curl",
            "wget",
            "telnet",
            "ssh",
            "ruby",
            "perl",
            "node",
            "php",
        }
        # Agent-internal tools run a Python script from this repository. Any
        # script inside argus-workers/tools/ is allowed; nothing else is. The
        # per-file allowlist this replaces only meant every new shim was
        # silently skipped until someone remembered to add it here (that is how
        # api_spec_scan, the recon shim and bucket_upload were lost). YAML is
        # trusted repo content, and resolving the real path before the scope
        # check keeps `..` and symlinks from escaping the tools tree.
        server_dir = os.path.dirname(os.path.abspath(__file__))  # .../argus-workers/
        project_dir = os.path.dirname(server_dir)  # project root
        tools_root = Path(server_dir, "tools").resolve()

        def _is_tool_script(script_arg: str) -> bool:
            """True when *script_arg* names a Python file inside tools/."""
            if script_arg.startswith(("argus-workers/", "tools/")):
                candidate = Path(project_dir, script_arg)
            else:
                candidate = Path(server_dir, script_arg)
            try:
                resolved = candidate.resolve(strict=True)
                resolved.relative_to(tools_root)
            except (OSError, ValueError):
                return False
            return resolved.is_file() and resolved.suffix == ".py"

        try:
            import yaml
        except ImportError:
            logger.info("PyYAML not installed, skipping YAML tool loading")
            return

        for yaml_file in sorted(tools_path.glob("*.yaml")):
            try:
                with open(yaml_file) as f:
                    data = yaml.safe_load(f)
                if not data:
                    continue

                command = data.get("command", "")
                cmd_basename = Path(command).name.lower() if command else ""

                # Allow python3 for whitelisted runner scripts, block everything else
                if cmd_basename == "python3":
                    args = data.get("args", [])
                    if not args:
                        continue  # bare python3 with no script — blocked
                    if not _is_tool_script(str(args[0])):
                        logger.warning(
                            "Skipping tool '%s': python3 script '%s' is outside the tools tree",
                            data.get("name", "unknown"),
                            args[0],
                        )
                        continue
                elif ".." in command or cmd_basename in blocked_command_patterns:
                    logger.warning(
                        "Skipping tool '%s': command '%s' is blocked",
                        data.get("name", "unknown"),
                        command,
                    )
                    continue

                # NOTE: Binary existence check is deferred to execution time
                # (in call_tool) to keep startup fast. shutil.which() is extremely
                # slow on Windows (~100ms per call). Skipping it here means all
                # YAML-defined tools are registered regardless of whether their
                # binary is on PATH. If a tool's binary is missing when call_tool
                # is invoked, a clear error message is returned.

                tool = ToolDefinition(
                    name=data["name"],
                    command=command,
                    description=data.get("description", ""),
                    args=data.get("args", []),
                    parameters=data.get("parameters", []),
                    enabled=data.get("enabled", True),
                    disabled=data.get("disabled", False),
                    disabled_reason=data.get("disabled_reason"),
                    required_env=tuple(data.get("required_env") or ()),
                    optional_env=tuple(data.get("optional_env") or ()),
                    timeout=data.get("timeout", 300),
                    capabilities=data.get("capabilities", []),
                    signal_quality=data.get("signal_quality"),
                    requires=data.get("requires", {}),
                    priority=data.get("priority"),
                    cost=data.get("cost"),
                    risk_level=data.get("risk_level"),
                    heads_up=tuple(data.get("heads_up") or ()),
                )
                self.register_tool(tool)
                logger.info("Loaded tool definition: %s", tool.name)
            except Exception as e:
                logger.warning("Failed to load tool %s: %s", yaml_file, e)

    def _apply_declarative_registry(self) -> None:
        """Merge the declarative worker registry (``tool_definitions.TOOLS``).

        ``tools/definitions/*.yaml`` is the file-level source of truth for how a
        tool is *invoked*; ``tool_definitions.TOOLS`` is the source of truth for
        whether it is currently *runnable at all*. This server only ever read
        the YAML, so two classes of tool ended up in the planner's hands that
        the worker could not run:

        - Tools that exist only as inline entries in ``tool_definitions.py``
          (``post_exploitation``, ``credential_replay``, ``internal_probe``,
          ``attack-graph``, ``report-generator`` and friends) were absent from
          the MCP registry entirely, so calling one returned "Unknown tool".
        - Tools whose YAML says ``enabled: true`` but whose registry entry is
          ``phases=[]`` because their installed build does not work (``dnsx``
          needs a wordlist, ``gospider`` segfaults). The YAML cannot express
          this, so the planner kept scheduling them.

        YAML invocation metadata is never overwritten here; the overlay only
        adds missing names and stamps ``disabled_reason``/``pipeline_step``
        onto entries it knows cannot run. Phase selection happens in
        TypeScript, so this is the only channel that tells the planner.
        """
        try:
            from tool_definitions import TOOLS as _DECLARED_TOOLS
            from tool_definitions import is_pipeline_step, tool_unavailability_reason
        except Exception as e:  # pragma: no cover - import machinery failure
            logger.debug("Declarative tool registry unavailable: %s", e)
            return

        missing = [name for name in _DECLARED_TOOLS if name not in self._tools]
        if missing:
            try:
                from tool_definitions import build_mcp_tool_definitions

                by_name = {t.name: t for t in build_mcp_tool_definitions()}
                for name in missing:
                    declared_def = by_name.get(name)
                    if declared_def is None:
                        continue
                    self.register_tool(declared_def)
                    logger.info("Registered declarative-only tool: %s", name)
            except Exception as e:  # pragma: no cover - defensive
                logger.warning("Could not register declarative-only tools: %s", e)

        disabled: list[str] = []
        for name, declared in _DECLARED_TOOLS.items():
            tool = self._tools.get(name)
            if tool is None:
                continue
            # A YAML target_kind restriction must survive: `any` is the lenient
            # default and never widens a path/url/host-only tool.
            declared_kind = getattr(declared, "target_kind", "any")
            if declared_kind not in (None, "any"):
                tool.target_kind = declared_kind
            if declared.phases:
                tool.phases = list(declared.phases)
            # Credential metadata must survive the declarative overlay: the
            # runtime object is what bridge re-registration and execution read.
            tool.required_env = tuple(getattr(declared, "required_env", ()) or ())
            tool.optional_env = tuple(getattr(declared, "optional_env", ()) or ())
            tool.dependencies = tuple(getattr(declared, "dependencies", ()) or ())
            if is_pipeline_step(name):
                tool.pipeline_step = True
            # One classification contract decides the verdict: disabled or
            # in-process pipeline step, missing required credential(s), missing
            # launcher script, missing dependency, or missing binary. Keeping
            # a second, local copy of these rules here is what let the review
            # find a path that still reported a tool the worker could not run.
            # Assign unconditionally: a registry entry that is runnable now
            # must not keep a reason stamped by an earlier registration.
            reason = tool_unavailability_reason(name)
            tool.disabled_reason = reason
            # The declarative registry owns the warning derivation; copying its
            # answer here is what keeps the MCP listing and docs/llms.txt
            # identical instead of growing a second set of rules.
            tool.heads_up = tuple(declared.heads_up_notes())
            if reason:
                disabled.append(name)

        if disabled:
            logger.info(
                "%d tool(s) marked disabled for planner dispatch: %s",
                len(disabled),
                ", ".join(sorted(disabled)),
            )

    def register_tool(self, tool: ToolDefinition):
        """Register a tool definition.

        Re-registering an existing name preserves execution-state fields and
        declarative metadata when the caller only supplies invocation metadata.
        Callers such as ``MCPToolBridge`` re-register from
        ``build_mcp_tool_definitions()`` — without this, a second registration
        of ``dnsx`` would silently clear the "no execution phase" verdict and
        put the tool back in front of the planner.

        A bridge re-registration is different: it has just recomputed
        availability, so it sets ``execution_state_assessed`` and may replace a
        stale ``disabled_reason`` with ``None`` once the missing prerequisite is
        installed. Pipeline classification and phase/credential/dependency
        metadata are preserved on both paths.
        """
        existing = self._tools.get(tool.name)
        if existing is not None:
            if not tool.execution_state_assessed and tool.disabled_reason is None:
                tool.disabled_reason = existing.disabled_reason
            if not tool.pipeline_step:
                tool.pipeline_step = existing.pipeline_step
            if tool.phases is None:
                tool.phases = existing.phases
            if not tool.required_env:
                tool.required_env = existing.required_env
            if not tool.optional_env:
                tool.optional_env = existing.optional_env
            if not tool.dependencies:
                tool.dependencies = existing.dependencies
            if not tool.heads_up:
                tool.heads_up = existing.heads_up
        self._tools[tool.name] = tool
        self._execution_stats[tool.name] = {
            "calls": 0,
            "successes": 0,
            "failures": 0,
            "total_duration_ms": 0,
        }

    def get_tools(self) -> list[dict]:
        """Get all tool definitions (mcp.tools/list equivalent).

        Each entry carries the worker's *execution truth* alongside the
        static invocation metadata: ``disabled``/``disabled_reason`` (the
        declarative registry gives this tool no phase), ``pipeline_step``
        (in-process step, never runnable as a subprocess) and ``available``
        (its binary exists on the augmented PATH). The TypeScript planner is
        the component that picks phases and tools, so it can only avoid
        dispatching dead tools if the worker tells it which ones are dead.
        """
        tools: list[dict] = []
        for tool in self._tools.values():
            # Disabled tools stay discoverable: the planner has to know the
            # capability exists so it can plan around it instead of treating a
            # deliberate disablement as an unknown tool. `disabled`/
            # `disabled_reason` carry that verdict.
            entry = tool.to_dict()
            # `available` describes the installed executable only. It must stay
            # independent of disablement: an installed-but-disabled masscan is
            # available yet disabled, while a missing nuclei is unavailable
            # without being deliberately disabled.
            entry["available"] = self._tool_is_available(tool)
            tools.append(entry)
        # Collaboration tools are dispatched by name interception in call_tool
        # rather than the subprocess registry, so advertise them here too —
        # otherwise a model/planner cannot discover them through tools/list.
        try:
            from agent.collaboration.tools import collaboration_tool_definitions

            tools.extend(collaboration_tool_definitions())
        except Exception as e:  # pragma: no cover - defensive
            logger.debug("Collaboration tool definitions unavailable: %s", e)
        # AEE structured capabilities (traffic snapshot, replay, environment
        # and script tools) are dispatched by name in call_tool and must be
        # discoverable through tools/list so an investigating agent can read
        # recorded traffic instead of only seeing subprocess scanners.
        try:
            from aee.agent_tools import build_aee_tools

            for aee_name, (_fn, meta) in build_aee_tools().items():
                params = meta.get("parameters") or []
                properties = {
                    str(item.get("name")): {
                        "type": item.get("type", "string"),
                        "description": item.get("description", ""),
                    }
                    for item in params
                    if isinstance(item, dict) and item.get("name")
                }
                tools.append(
                    {
                        "name": aee_name,
                        "description": meta.get("description", ""),
                        "inputSchema": {
                            "type": "object",
                            "properties": properties,
                            "required": [
                                str(item.get("name"))
                                for item in params
                                if isinstance(item, dict) and item.get("required")
                            ],
                        },
                        "available": True,
                        "disabled": False,
                        "source": "aee",
                    }
                )
        except Exception as e:  # pragma: no cover - defensive
            logger.debug("AEE tool definitions unavailable: %s", e)
        return tools

    def _tool_is_available(self, tool: ToolDefinition) -> bool:
        """Whether *tool* can actually launch on the execution PATH.

        Cheap enough to call from ``get_tools()``: positive results are cached
        for the process lifetime and negative results for
        ``_BINARY_CACHE_MISS_TTL_SECS``, so a 70-tool list does not turn into
        70 ``shutil.which`` calls on every poll.

        A launcher tool is not available merely because ``python3`` exists: the
        script its argv names must exist and the engine it declares as a
        dependency must resolve on PATH. ``tool_launch_problem`` consults only
        the filesystem and PATH — it never executes the script — and returns a
        distinct reason for each missing prerequisite. Agent-internal and
        pipeline-step entries have no executable of their own.
        """
        from tools.tool_utils import declared_launcher_script, tool_launch_problem

        binary = tool.binary or tool.command
        if not binary:
            # No command at all (agent-internal / pipeline step): nothing to
            # shell out to, so nothing can be missing.
            return True
        if declared_launcher_script(tool.args) is None and not tool.dependencies:
            return self._binary_on_path(binary) is not None
        return (
            tool_launch_problem(
                binary,
                tool.args,
                tool.dependencies,
            )
            is None
        )

    def get_tool(self, name: str) -> ToolDefinition | None:
        """Get a tool definition by name."""
        return self._tools.get(name)

    # Blocklist of characters that are dangerous in ANY execution context.
    # subprocess.run uses list form (no shell=True), so shell metacharacters
    # like &, $, (), [], <> are NOT dangerous. Only null bytes and control
    # characters that could corrupt the process execution are blocked.
    _SHELL_INJECTION_PATTERN = set("\x00\n\r")

    def _validate_args_safe(self, args: list[str]) -> None:
        """Validate that no arguments contain shell injection characters.

        Raises ValueError if any argument is unsafe.
        """
        for i, arg in enumerate(args):
            if any(c in arg for c in self._SHELL_INJECTION_PATTERN):
                raise ValueError(
                    f"Argument at position {i} contains shell metacharacters: {arg!r}"
                )

    # Findings-bearing exit codes per tool (mirrors ToolRunner.FINDINGS_EXIT_CODES).
    # Many security tools exit non-zero when vulnerabilities are found. These
    # exit codes mean "findings present, not an error." The MCP server must
    # treat them as successes and still parse/dispatch the output.
    # Blocker 25: This dict MUST stay in sync with ToolRunner.FINDINGS_EXIT_CODES
    # in tools/tool_runner.py. Any divergence causes findings-bearing output to be
    # treated as an error on the MCP path, silently losing findings.
    # Last verified: both match exactly (8 tools each).
    # Shared binary availability cache (class-level, shared across all instances)
    # Maps tool name -> (absolute_path_or_None, monotonic_check_time,
    # augmented_path_used, resolver_used). Positive hits live for the process
    # lifetime; negative hits (None) are re-checked after
    # _BINARY_CACHE_MISS_TTL_SECS so tools installed mid-session are picked up
    # instead of being reported missing forever. The PATH and resolver the
    # answer was derived from are part of the entry so a changed PATH or a
    # substituted resolver invalidates it instead of returning a stale verdict.
    _binary_cache: dict[str, tuple[str | None, float, str, object]] = {}
    _BINARY_CACHE_MISS_TTL_SECS = 60.0

    FINDINGS_EXIT_CODES: dict[str, set[int]] = {
        "semgrep": {1},
        "bandit": {1},
        "gitleaks": {1},
        "dalfox": {1},
        "trivy": {1},
        "pip-audit": {1},
        "nuclei": {1},
    }

    def call_tool(
        self,
        name: str,
        arguments: dict = None,
        timeout: int = None,
        cache_mode: str | None = None,
        engagement_id: str | None = None,
        scope_validator: Any = None,
        worker_id: str | None = None,
        task_id: str | None = None,
    ) -> dict:
        """
        Execute a tool by name with arguments (mcp.tools/call equivalent).

        Args:
            name: Tool name
            arguments: Tool parameters (will be mapped to CLI args based on schema)
            timeout: Execution timeout in seconds
            cache_mode: Cache execution mode ("normal", "no_cache", "refresh").
                        Passed through to tool execution when using the pipeline
                        router path. For direct subprocess calls,                        cache_mode controls whether tool results are cached.
                        "normal" -> read cache, write cache.
                        "no_cache" -> skip cache read AND write (fresh execution).
                        "refresh" -> skip cache read, still write (update cache).
            engagement_id: Optional engagement UUID for scope validation and audit.
            scope_validator: Optional ``ScopeValidator`` instance. When provided,
                             the tool's ``target`` argument is validated against the
                             authorized scope before execution. An out-of-scope
                             target is rejected with ``ScopeViolationError``.
            worker_id: Worker whose claimed intent this call belongs to. When the
                       worker has claimed an intent, its goal is stamped on the
                       findings and forwarded to ``run_agent_tool`` tools.

        Returns:
            MCP-formatted result dict

        Security:
            - Validates all arguments against shell injection patterns
            - Validates target against engagement scope when scope_validator is provided
            - Handles findings-bearing non-zero exit codes (semgrep, bandit, etc.)
            - Uses subprocess.run WITHOUT shell=True (safe by design)
            - Commands are vetted at registration time against a dangerous-command blocklist
        """
        # AEE tools are structured capabilities, not subprocess tools. They
        # share this route so a caller that already speaks call_tool can use
        # them, while the planner's tool list stays free of execution tools.
        from aee.mcp_api import AEE_TOOL_NAMES, dispatch_aee_tool
        from agent.collaboration.tools import (
            COLLABORATION_TOOL_NAMES,
            dispatch_collaboration_tool,
        )

        arguments = arguments if isinstance(arguments, dict) else (arguments or {})
        # Resolve the authorization context before ANY dispatch category runs.
        # Subprocess tools, AEE capabilities and collaboration tools all pass
        # the same policy gate. A caller that supplies only a scope validator
        # names its engagement through it; a caller that supplies neither has
        # no authorization decision and is refused.
        policy_engagement_id = str(
            engagement_id
            or arguments.get("engagement_id")
            or getattr(scope_validator, "engagement_id", "")
            or ""
        ).strip()

        def _authorization_refusal(tool_signal_quality=None) -> dict | None:
            """Return a refusal when the call has no authorization decision."""
            stats = getattr(self, "_execution_stats", {}).get(name)

            def _count_refusal() -> None:
                if stats is not None:
                    stats["calls"] += 1
                    stats["failures"] += 1

            if not policy_engagement_id:
                _count_refusal()
                logger.warning(
                    "Refusing tool '%s': no engagement_id or scope validator "
                    "was supplied",
                    name,
                )
                return MCPToolResult(
                    success=False,
                    error=(
                        f"Authorization required for tool '{name}': a tool call "
                        "needs an engagement_id or a scope validator bound to an "
                        "engagement."
                    ),
                    tool=name,
                    signal_quality=tool_signal_quality,
                ).to_dict()
            try:
                from runtime.engagement_policy import evaluate_execution_gate

                _, policy_decision = evaluate_execution_gate(
                    policy_engagement_id, tool=name, scope="mcp_server.call_tool"
                )
            except Exception as exc:  # noqa: BLE001 - a policy failure must not allow
                logger.error(
                    "Refusing tool '%s': the engagement policy could not be "
                    "evaluated for %s (%s)",
                    name,
                    policy_engagement_id,
                    exc,
                )
                _count_refusal()
                return MCPToolResult(
                    success=False,
                    error=(
                        f"Engagement policy refused tool '{name}': the policy "
                        f"could not be evaluated ({exc})"
                    ),
                    tool=name,
                    signal_quality=tool_signal_quality,
                ).to_dict()
            if not policy_decision.allowed:
                _count_refusal()
                logger.warning(
                    "Engagement policy refused tool '%s' on engagement %s: %s",
                    name,
                    policy_engagement_id,
                    policy_decision.reason,
                )
                return MCPToolResult(
                    success=False,
                    error=(
                        f"Engagement policy refused tool '{name}': "
                        f"{policy_decision.reason}"
                    ),
                    tool=name,
                    signal_quality=tool_signal_quality,
                ).to_dict()
            return None

        if name in AEE_TOOL_NAMES:
            refusal = _authorization_refusal()
            if refusal is not None:
                return refusal
            payload = dict(arguments)
            payload.setdefault("engagement_id", policy_engagement_id)
            return dispatch_aee_tool(name, payload)

        if name in COLLABORATION_TOOL_NAMES:
            refusal = _authorization_refusal()
            if refusal is not None:
                return refusal
            payload = dict(arguments)
            eng = policy_engagement_id or payload.pop("engagement_id", None)
            if not eng:
                return MCPToolResult(
                    success=False,
                    error="collaboration tools require an engagement_id",
                    tool=name,
                ).to_dict()
            # This MCP boundary has no agent executor: a child record created
            # here would never run. Refuse execution-requiring delegation
            # honestly instead of reporting "created" as success.
            execution_tools = {"delegate_agent", "delegate_agents_parallel", "challenge_discovery"}
            if name in execution_tools:
                return MCPToolResult(
                    success=False,
                    error=(
                        f"collaboration tool '{name}' is unavailable over MCP: "
                        "no agent executor is configured for delegated work. "
                        "Delegate from an active agent session instead."
                    ),
                    tool=name,
                ).to_dict()
            try:
                from agent.collaboration.runtime import CollaborativeRuntime

                runtime = CollaborativeRuntime()
                session_key = str(payload.pop("session_id", "") or f"mcp:{eng}")
                handle = runtime.root_for_session(
                    str(eng),
                    session_key=session_key,
                    role="Authority Coordinator",
                    objective="Free conversation coordination",
                    execution_mode="conversation",
                    target=str(payload.get("target", "") or ""),
                )
                outcome = dispatch_collaboration_tool(handle, name, payload)
            except Exception as exc:  # noqa: BLE001 - report the refusal
                return MCPToolResult(
                    success=False,
                    error=str(exc),
                    tool=name,
                ).to_dict()
            return MCPToolResult(
                success=bool(outcome.get("success")),
                output=str(outcome.get("output") or ""),
                error=str(outcome.get("error") or ""),
                tool=name,
                data={"structured": outcome.get("findings", [])},
            ).to_dict()

        tool = self._tools.get(name)
        if not tool:
            return MCPToolResult(
                success=False, error=f"Unknown tool: {name}", tool=name
            ).to_dict()
        # The entry exists so the planner can see it and know not to schedule it
        # (see _apply_declarative_registry). Calling it anyway gets the reason
        # rather than a confusing "binary not found" for a name that is not a
        # binary at all.
        if tool.disabled_reason:
            return MCPToolResult(
                success=False,
                error=f"Tool '{name}' is not runnable: {tool.disabled_reason}",
                tool=name,
            ).to_dict()

        # A programmatically registered definition may carry required_env without
        # having gone through _apply_declarative_registry(). Enforce the same
        # contract here so no dispatch path can run a tool whose credentials are
        # absent while its binary happens to exist.
        tool_signal_quality = (
            tool.signal_quality if hasattr(tool, "signal_quality") else None
        )
        missing_required_env = [
            var for var in tool.required_env if not os.environ.get(var)
        ]
        if missing_required_env:
            reason = (
                "requires environment variable(s) not set: "
                f"{', '.join(missing_required_env)}"
            )
            return MCPToolResult(
                success=False,
                error=f"Tool '{name}' is not runnable: {reason}",
                tool=name,
                signal_quality=tool_signal_quality,
            ).to_dict()

        # A programmatically registered launcher may have skipped
        # _apply_declarative_registry() too. Its argv must still name a script
        # and declare engines that actually exist; otherwise the spawn fails
        # with a bare OS error. The interpreter check stays below, where it is
        # resolved on the execution PATH.
        from tools.tool_utils import tool_launch_problem

        launch_problem = tool_launch_problem(None, tool.args, tool.dependencies)
        if launch_problem:
            return MCPToolResult(
                success=False,
                error=f"Tool '{name}' is not runnable: {launch_problem}",
                tool=name,
                signal_quality=tool_signal_quality,
            ).to_dict()

        # ── Engagement policy: the one pre-execution gate ──
        # Every execution category (subprocess tools, AEE capabilities and
        # collaboration tools) reaches the same evaluator in
        # _authorization_refusal above, before the tool handler runs. Nothing
        # recorded (``deny_all``) adds no refusal, so legacy engagements keep
        # the scope authority as their only decision.
        refusal = _authorization_refusal(tool_signal_quality)
        if refusal is not None:
            return refusal

        # A worker inside a claimed intent runs tools *for that intent's goal*.
        # Resolving it here means attribution cannot be forgotten by the agent.
        claim = self._claim_for_tool_call(engagement_id, worker_id)

        # ── Scope validation: reject out-of-scope targets before any I/O ──
        # An engagement-scoped call must carry an enforcement decision. Resolving
        # authorization here if the caller passed none means a caller cannot
        # reach execution by simply omitting the validator.
        if policy_engagement_id and scope_validator is None:
            try:
                scope_validator = scope_validator_for_engagement(policy_engagement_id)
            except Exception as exc:
                logger.error(
                    "Refusing tool '%s': authorization for engagement %s could not "
                    "be resolved (%s)",
                    name,
                    policy_engagement_id,
                    exc,
                )
                return MCPToolResult(
                    success=False,
                    error=(
                        "Authorization could not be resolved for engagement "
                        f"{policy_engagement_id}: {exc}"
                    ),
                    tool=name,
                    signal_quality=tool_signal_quality,
                ).to_dict()

        # Extract the target URL/domain from the raw arguments before argument
        # mapping (which may strip the scheme). Use the original value for
        # scope validation.
        #
        # A path-only tool is NOT scope-validated as a hostname: a filesystem
        # artifact is not a DNS name, and running it through the URL/DNS
        # validator either rejects a legitimate sample or (worse) treats a
        # directory name as a domain. Its authorization is the local-file
        # decision below, and the engagement policy gate above still applies.
        _path_input = _is_artifact_input(tool)
        if scope_validator is not None and not _path_input:
            arguments = arguments or {}
            _scope_violations: list[str] = []
            _default_target = str(
                arguments.get("target") or arguments.get("url") or ""
            )
            for _scope_param, _raw_target in _collect_scope_targets(
                arguments, default_target=_default_target
            ):
                try:
                    scope_validator.validate_target(_raw_target)
                except ScopeViolationError as _e:
                    _scope_violations.append(f"{_scope_param}: {_e}")
            if _scope_violations:
                _error_msg = "; ".join(_scope_violations)
                self._execution_stats[name]["calls"] += 1
                self._execution_stats[name]["failures"] += 1
                logger.warning(
                    "Scope violation for tool '%s' on engagement %s session %s worker %s: %s",
                    name,
                    engagement_id or "",
                    getattr(scope_validator, "engagement_id", "") or "",
                    worker_id or "",
                    _error_msg,
                )
                try:
                    from runtime.engagement_policy import (
                        PolicyDecision,
                        record_policy_decision,
                    )

                    if policy_engagement_id:
                        record_policy_decision(
                            policy_engagement_id,
                            PolicyDecision(
                                False,
                                "scope.violation",
                                f"scope violation: {_error_msg}",
                            ),
                            scope="mcp_server.call_tool",
                            target=name,
                        )
                except Exception:  # noqa: BLE001 - audit is best-effort
                    logger.debug("Could not record scope policy decision", exc_info=True)
                return MCPToolResult(
                    success=False,
                    error=f"Scope violation: {_error_msg}",
                    tool=name,
                    signal_quality=tool_signal_quality,
                    data={"error_type": "authorization_denied", "violations": _scope_violations},
                ).to_dict()

        # Reject a target whose kind contradicts the definition before any
        # subprocess runs (path-only tools must never receive a URL).
        _kind_error = _target_kind_violation(tool, arguments)
        if _kind_error:
            logger.warning("Target kind mismatch for tool '%s': %s", name, _kind_error)
            return MCPToolResult(
                success=False,
                error=_kind_error,
                tool=name,
                signal_quality=tool_signal_quality,
            ).to_dict()

        # Reject a path-only target that is not an existing regular file before
        # any subprocess runs. The tool's own authorization (which directories
        # it may read) is enforced by the tool; this gate is the one every
        # path-only definition shares, and it keeps a mistyped or model-invented
        # path from surfacing as a confusing CLI failure.
        if _path_input:
            _raw_target = str((arguments or {}).get("target") or "")
            _path_error = (
                _artifact_path_input_error(tool, _raw_target)
                if _is_artifact_input(tool)
                else _local_path_input_error(_raw_target)
            )
            if _path_error:
                logger.warning("Local input refused for tool '%s': %s", name, _path_error)
                return MCPToolResult(
                    success=False,
                    error=_path_error,
                    tool=name,
                    signal_quality=tool_signal_quality,
                ).to_dict()

        # Build command line from tool definition + arguments
        # Python launchers must run under the interpreter that already has the
        # repo's dependencies (this server's venv). Resolving `python3` off PATH
        # can select a system interpreter without `requests`/`httpx`, which the
        # worker never sees but a bare `python3` tool definition did.
        cmd = [sys.executable if tool.command == "python3" else tool.command]
        # Resolve relative paths in static args against the server's directory
        server_dir = os.path.dirname(os.path.abspath(__file__))
        project_dir = os.path.dirname(server_dir)  # parent of argus-workers/
        for static_arg in tool.args:
            if static_arg.startswith("argus-workers/") or static_arg.startswith(
                "tools/"
            ):
                static_arg = os.path.join(project_dir, static_arg)
            cmd.append(static_arg)

        # Agent tools run in their own process and need the engagement identity:
        # without it they cannot authorize a target (web_scanner refuses an
        # internal target the operator opted into, because there is no engagement
        # to authorize it against) and their findings lose correlation.
        if (
            engagement_id
            and "--engagement-id" not in cmd
            and any(os.path.basename(arg) == "run_agent_tool.py" for arg in cmd[1:])
        ):
            cmd.extend(["--engagement-id", str(engagement_id)])
        # Source-map artifacts are engagement-scoped. The caller may omit the
        # id because it is already known to this dispatch route, but the shim
        # needs it for the artifact tree and for its own scope re-check.
        if (
            engagement_id
            and "--engagement-id" not in cmd
            and "engagement_id" not in (arguments or {})
            and any(os.path.basename(arg) == "source_map_shim.py" for arg in cmd[1:])
        ):
            cmd.extend(["--engagement-id", str(engagement_id)])
        # A caller that already knows the owning task can pass it on the call;
        # the shim then stores the artifact run under that task instead of a
        # synthetic source-map run id. The argument form is handled by the
        # normal parameter mapping below, so only inject when it was not given.
        if (
            task_id
            and "--task-id" not in cmd
            and "task_id" not in (arguments or {})
            and any(os.path.basename(arg) == "source_map_shim.py" for arg in cmd[1:])
        ):
            cmd.extend(["--task-id", str(task_id)])

        # Forward the claimed intent's goal the same way: the tool run stamps it
        # on the findings it produced, including findings built without a
        # FindingBuilder. An explicit flag from the caller always wins.
        if claim and any(
            os.path.basename(arg) == "run_agent_tool.py" for arg in cmd[1:]
        ):
            if claim.get("goal_node_id") and "--goal-node-id" not in cmd:
                cmd.extend(["--goal-node-id", claim["goal_node_id"]])
            if claim.get("intent_node_id") and "--intent-node-id" not in cmd:
                cmd.extend(["--intent-node-id", claim["intent_node_id"]])

        # Arguments a tool needs from the environment rather than from the
        # caller. nuclei ships no bundled templates, so without `-t` it exits
        # with "no templates provided for scan" and the whole vuln_scan phase
        # loses its primary scanner. Only injected when the operator pointed
        # ARGUS_NUCLEI_TEMPLATES at a populated directory and the caller did not
        # choose templates itself.
        _templates_dir = os.environ.get("ARGUS_NUCLEI_TEMPLATES", "")
        if (
            tool.name == "nuclei"
            and _templates_dir
            and "-t" not in cmd
            and "templates" not in (arguments or {})
            and os.path.isdir(_templates_dir)
        ):
            cmd.extend(["-t", _templates_dir])
            # The official template set is ~14k files. Unfiltered, a single-host
            # scan runs well past the MCP call timeout (measured: killed at 150s
            # with only severities filtered, and still enumerating), so the
            # phase recorded a timeout instead of findings. The classes below
            # are the ones whose output an operator acts on; a caller that wants
            # a wider or narrower set passes `tags` or `severity` itself.
            if "-tags" not in cmd and "tags" not in (arguments or {}):
                cmd.extend(
                    [
                        "-tags",
                        "cve,default-login,exposure,misconfig,panel,takeover",
                    ]
                )

        # ffuf refuses to start without a wordlist and a URL it can fuzz, and
        # its only output in that case is the usage screen — which the planner
        # saw as a failed tool. Supply the repo's wordlist and make the target
        # fuzzable when the caller did neither.
        if (
            tool.name == "ffuf"
            and "-w" not in cmd
            and "wordlist" not in (arguments or {})
        ):
            _wordlist = os.environ.get("ARGUS_FFUF_WORDLIST") or os.path.join(
                server_dir, "wordlists", "common.txt"
            )
            if os.path.isfile(_wordlist):
                cmd.extend(["-w", _wordlist])
            _ffuf_target = (arguments or {}).get("target")
            if isinstance(_ffuf_target, str) and "FUZZ" not in _ffuf_target:
                arguments = dict(arguments)
                arguments["target"] = _ffuf_target.rstrip("/") + "/FUZZ"

        # A tool whose schema declares an `engagement_id` parameter gets the
        # dispatch route's engagement when the caller did not pass one. The
        # engagement is already known here — the policy gate above used it —
        # so requiring the model to repeat it in the arguments was redundant
        # double-entry, and a model that omitted it produced evidence with no
        # engagement identity at all.
        arguments = arguments or {}
        if engagement_id and "engagement_id" not in arguments:
            for param in tool.parameters:
                if getattr(param, "name", "") == "engagement_id":
                    arguments = dict(arguments)
                    arguments["engagement_id"] = str(engagement_id)
                    break

        # Map named arguments to CLI flags
        for param in tool.parameters:
            if param.name in arguments:
                value = arguments[param.name]
                # Boolean parameters are switches, not value options: emit the
                # flag on its own when the value is truthy and never pass the
                # bool through as an argument ("--deep-domxss True" is not
                # something any CLI accepts).
                if getattr(param, "type", None) == "boolean" or isinstance(
                    value, bool
                ):
                    if _param_is_true(value) and param.flag:
                        cmd.append(param.flag)
                    continue
                # Strip URL scheme for tools that expect bare hostnames/domains
                # Tools like nikto (-h), nmap, subfinder (-d), amass (-d),
                # dnsx (-d), naabu (-host) don't handle URL schemes.
                # Tools like nuclei (-u), httpx (-u), dalfox, sqlmap, ffuf (-u),
                # gospider (-s), katana (-u) DO expect full URLs with paths.
                # gau and waybackurls are ambiguous - they accept URLs but work
                # better with bare domains. Keep them in the URL group (H3).
                if isinstance(value, str) and (
                    value.startswith("http://") or value.startswith("https://")
                ):
                    from urllib.parse import urlparse

                    parsed = urlparse(value)
                    # Tools that strictly expect bare hostnames/domains.
                    # NOTE: stripping also drops the port, which is harmless
                    # for the domain-discovery tools here but would take the
                    # service port away from a web scanner — nikto is therefore
                    # NOT in this set and receives the full URL (its -h accepts
                    # one and reports the right Target Port).
                    _HOSTNAME_TOOLS = frozenset(
                        {
                            "nmap",
                            "subfinder",
                            "amass",
                            "dnsx",
                            "naabu",
                            "masscan",
                            "shuffledns",
                            "alterx",
                            "cloud_enum",
                            "chaos",
                        }
                    )
                    # Tools that need the full URL including path (bucket/org names)
                    _FULL_URL_TOOLS = frozenset(
                        {
                            "s3scanner",
                            "bucket_upload",
                            "github-endpoints",
                        }
                    )
                    if tool.name in _FULL_URL_TOOLS:
                        pass  # Keep full URL including path
                    elif tool.name in _HOSTNAME_TOOLS:
                        stripped = (
                            parsed.hostname or value.split("://", 1)[1].split("/")[0]
                        )
                        logger.debug(
                            "Stripped scheme from target '%s' -> '%s' for tool '%s'",
                            value,
                            stripped,
                            tool.name,
                        )
                        value = stripped
                    # For URL-expecting tools and ambiguous tools, keep full URL
                if hasattr(param, "flag") and param.flag:
                    cmd.append(param.flag)
                    cmd.append(str(value))
                else:
                    cmd.append(str(value))

        # Validate all arguments for shell injection before executing
        try:
            self._validate_args_safe(cmd[1:])
        except ValueError as e:
            self._execution_stats[name]["calls"] += 1
            self._execution_stats[name]["failures"] += 1
            return MCPToolResult(
                success=False,
                error=f"Security validation failed: {e}",
                tool=name,
                signal_quality=tool_signal_quality,
            ).to_dict()

        # Verify the tool binary exists on PATH before executing.
        # Binary existence is cached per tool so this check is fast after
        # the first call for each tool (and is a no-op for python3 tools
        # since they use the current interpreter).
        _tool_command = Path(tool.command).name.lower() if tool.command else ""
        if _tool_command != "python3" and not self._binary_on_path(tool.command):
            return MCPToolResult(
                success=False,
                error=(
                    f"Tool '{name}' binary '{tool.command}' not found on PATH. "
                    f"Install it or add its directory to PATH. "
                    f"Set ARGUS_EXTRA_PATH for custom install locations."
                ),
                tool=name,
                signal_quality=tool_signal_quality,
            ).to_dict()

        # Gap 4.4: Check cache before executing
        _cache_mode = (cache_mode or CacheMode.NORMAL.value)
        _cache_key = _mcp_cache_key(name, arguments, tool)
        if _cache_mode == CacheMode.NORMAL.value:
            _cached = _mcp_cache.get(_cache_key)
            if _cached is not None:
                logger.debug("MCP cache HIT for tool '%s'", name)
                # Zero out stale duration so consumers don't see old timestamps
                if "meta" in _cached and isinstance(_cached["meta"], dict):
                    _cached["meta"]["duration_ms"] = 0
                # The cache key does not include the claim, so a hit from an
                # earlier (or other) run is re-attributed to the caller's goal.
                return self._stamp_result_attribution(_cached, claim)

        # Track execution
        start = time.time()
        self._execution_stats[name]["calls"] += 1

        try:
            # Build an explicitly scoped environment: process plumbing plus the
            # variables this definition declares (required and optional), and
            # nothing else. Built from scratch rather than by copying the parent
            # environment and removing a fixed blocklist, because a sensitive
            # variable missing from any blocklist — CYBER_MODEL_API_KEY,
            # DB_PASSWORD, a provider token — would otherwise leak to an
            # unrelated child. This is the same approach as the TUI's
            # buildNativeToolEnv.
            _env = build_tool_process_env(
                getattr(tool, "required_env", ()),
                getattr(tool, "optional_env", ()),
            )
            # Use the same augmented PATH as the availability check so the
            # binary that was found is the binary that runs (see
            # _augmented_tool_path).
            _env["PATH"] = _augmented_tool_path()
            _env.update(_tool_environment_overrides())
            _env["PYTHONDONTWRITEBYTECODE"] = "1"

            # Planner-selected skill guidance for tools that reason on their own
            # (llm_polyglot, sqli_polyglot). The planner only sets this for tools
            # flagged `reasoning`, so scalar tools are unaffected; the payload is
            # already hash-verified and framed as untrusted reference material on
            # the TS side. Bounded again here so a large bundle cannot bloat the
            # tool's LLM prompt.
            _skill_guidance_arg = (arguments or {}).get("skill_guidance")
            if isinstance(_skill_guidance_arg, str) and _skill_guidance_arg.strip():
                _env["ARGUS_SKILL_GUIDANCE"] = _skill_guidance_arg[:6000]

            # Credentials are per-identity and per-tool: only a tool whose
            # implementation reads them receives them, and only for the
            # identity this call names (or the sole registered identity).
            # They are never inherited from the parent environment, which is
            # shared by every session in the process.
            try:
                from agent import auth_env as _auth_env

                if _auth_env.tool_accepts_auth(name):
                    _split_identity = str((arguments or {}).get("identity") or "")
                    if engagement_id and _split_identity not in _auth_env.known_identities(
                        engagement_id
                    ):
                        # A login/register tool ran in its own process; its
                        # encrypted checkpoint is the state the next tool call
                        # has to hydrate before resolving this identity.
                        _auth_env.hydrate_from_checkpoints(engagement_id)
                    _env.update(
                        _auth_env.env_for_invocation(
                            _split_identity, engagement_id or ""
                        )
                    )
            except AuthExpiredError as exc:
                # An expired session pauses for operator credentials instead
                # of running the tool anonymously under an authenticated plan.
                self._execution_stats[name]["failures"] += 1
                return MCPToolResult(
                    success=False,
                    error=str(exc),
                    duration_ms=int((time.time() - start) * 1000),
                    tool=name,
                    signal_quality=tool_signal_quality,
                ).to_dict()
            except Exception:  # pragma: no cover - auth is optional
                logger.debug("Auth env resolution failed for %s", name, exc_info=True)

            # A web scanner against a real internet host can run for hours: on
            # testasp.vulnweb.com nuclei and dalfox each blew through the MCP
            # call budget (measured: both killed at the 600s client timeout,
            # twice, failing the whole vuln_scan phase). They stream findings as
            # they go, so a wall clock that asks them to stop keeps every finding
            # already printed. Python tools and tools that need their full run
            # (sqlmap, nmap) are untouched.
            _wall = 0  # set below only for bounded scanners; the exit check reads it
            _timeout_bin: str | None = None
            if tool.name in WALL_LIMITED_TOOLS and os.name != "nt":
                _wall = int(os.environ.get("ARGUS_TOOL_WALL_SECONDS", "240"))
                if _wall > 0 and cmd and Path(cmd[0]).name not in ("timeout", "gtimeout"):
                    _timeout_bin = _resolve_timeout_binary()
                    if _timeout_bin:
                        # `-k` matters: without it `timeout` waits forever for a
                        # child that ignores SIGINT, which is exactly what nuclei
                        # does mid-request (measured: still alive at the 300s MCP
                        # call budget). 15s is enough for it to flush its JSONL.
                        cmd = [_timeout_bin, "-s", "INT", "-k", "15", str(_wall), *cmd]
                        logger.debug(
                            "Bounding %s to %ss of wall clock (ARGUS_TOOL_WALL_SECONDS)",
                            tool.name,
                            _wall,
                        )
                    else:
                        # No GNU timeout (stock macOS): bound it in-process
                        # instead of failing with FileNotFoundError: 'timeout'.
                        logger.debug(
                            "No timeout(1) available; bounding %s to %ss in-process",
                            tool.name,
                            _wall,
                        )

            # F-13: one bounded runner for every tool subprocess. Output is
            # streamed into capped buffers and the whole process group gets a
            # graceful signal then SIGKILL on timeout, so grandchildren cannot
            # hold pipes open or outlive the call.
            from tools.bounded_process import run_bounded

            _limit_stdout = int(os.environ.get("ARGUS_MCP_OUTPUT_LIMIT_BYTES", str(1024 * 1024)))
            _limit_stderr = int(os.environ.get("ARGUS_MCP_STDERR_LIMIT_BYTES", str(256 * 1024)))
            _effective_timeout = float(_wall or timeout or tool.timeout or 300)
            result = run_bounded(
                cmd,
                timeout=_effective_timeout,
                env=_env,
                stdout_limit=max(1024, _limit_stdout),
                stderr_limit=max(1024, _limit_stderr),
                grace_seconds=float(os.environ.get("ARGUS_MCP_KILL_GRACE_SECONDS", "5")),
                terminate_signal=(
                    signal.SIGINT if _wall and not _timeout_bin else signal.SIGTERM
                ),
                timeout_returncode=124 if _wall and not _timeout_bin else None,
            )
            duration_ms = int((time.time() - start) * 1000)

            # Always dispatch findings parsing — even on non-zero exit if
            # the exit code indicates findings were found. This ensures
            # tools like semgrep, bandit, gitleaks produce structured findings
            # on the MCP path.
            output_to_parse = result.stdout
            if not output_to_parse and result.stderr:
                output_to_parse = result.stderr
            structured = dispatch(name, output_to_parse)

            # F-10: the finding_verifier prints a typed JSON envelope. Parse it
            # strictly and surface it under meta.data.verification so the bridge
            # never has to guess from raw text.
            _verification_result = None
            _expected_finding = ""
            _expected_engagement = ""
            if name == "finding_verifier":
                from tools.verification.result_contract import (
                    is_authoritative_verification,
                    parse_verification_result,
                )

                _expected_finding = str((arguments or {}).get("finding_id") or "").strip()
                _expected_engagement = (
                    str(engagement_id or "")
                    or str((arguments or {}).get("engagement_id") or "")
                ).strip()
                _verification_result = parse_verification_result(
                    output_to_parse,
                    finding_id=_expected_finding or None,
                    engagement_id=_expected_engagement or None,
                )
                structured = [_verification_result]

            # Determine success: exit code 0 = success. Some security tools
            # exit non-zero when they FIND vulnerabilities (semgrep, bandit,
            # gitleaks, trivy, etc.) — treat those as successes too, but only
            # when the tool's own parser can actually extract findings from the
            # output. A findings-bearing exit code with nothing to parse is the
            # signature of a CLI error ("unknown flag", bad path, ...), and
            # reporting it as success lets the error text be promoted into a
            # finding downstream.
            findings_exit = self.FINDINGS_EXIT_CODES.get(name, set())
            success = result.returncode == 0 or result.returncode in findings_exit
            if name == "finding_verifier" and _verification_result is not None:
                success = (
                    result.returncode == 0
                    and bool(_expected_finding)
                    and bool(_expected_engagement)
                    and is_authoritative_verification(
                        _verification_result,
                        finding_id=_expected_finding,
                        engagement_id=_expected_engagement,
                    )
                )
            # 124 is our own wall clock (see WALL_LIMITED_TOOLS), not a scanner
            # failure: the tool ran and was stopped on purpose, so having no
            # findings yet is coverage, not an error.
            # `timeout -s INT -k 15` returns 124 when the tool honours SIGINT,
            # 130 when it exits on the signal itself, and 137 when it ignores
            # SIGINT and has to be killed after the grace period (commix does
            # this). All three mean our clock stopped it, not that it broke.
            wall_limited = result.returncode in (124, 130, 137)
            if not wall_limited and _wall:
                # commix re-execs its children, so the process that exits is not
                # always the one `timeout` signalled and the code can be its own
                # (1) instead of 137. If the run consumed the budget we gave it,
                # we stopped it, whatever code came back.
                wall_limited = (time.time() - start) >= 0.6 * _wall
            if wall_limited:
                success = True
            if success and engagement_id and name in ("login", "register"):
                try:
                    from agent import auth_env as _auth_env

                    _auth_env.hydrate_from_checkpoints(engagement_id)
                except Exception:  # pragma: no cover - auth is optional
                    logger.debug(
                        "Auth checkpoint hydration failed after %s", name, exc_info=True
                    )
            # ... and it must stay success. The check below demotes any non-zero
            # exit whose parser found nothing, which turned every bounded run
            # into "dalfox failed after 1 retry" and made the phase look broken.
            if (
                success
                and not wall_limited
                and result.returncode != 0
                and has_parser(name)
                and not dispatch(name, output_to_parse, allow_generic=False)
            ):
                success = False
                structured = []
                logger.info(
                    "Tool '%s' exited %d (findings code) but its parser produced no findings — reporting failure",
                    name,
                    result.returncode,
                )

            if success:
                self._execution_stats[name]["successes"] += 1
            else:
                self._execution_stats[name]["failures"] += 1
            self._execution_stats[name]["total_duration_ms"] += duration_ms

            _result_error = result.stderr
            if result.timed_out:
                _result_error = (
                    f"Tool execution timed out after {int(_effective_timeout)}s"
                    + (f" (stderr: {result.stderr[:500]})" if result.stderr else "")
                )
            elif name == "finding_verifier" and _verification_result is not None and not success:
                _result_error = (
                    str(_verification_result.get("reason") or _verification_result.get("error") or "")
                    or result.stderr
                )
            mcp_result = MCPToolResult(
                success=success,
                # On findings-bearing exit codes, include stderr as part of
                # the output so downstream parsers can extract all content.
                output=result.stdout,
                error=_result_error,
                duration_ms=duration_ms,
                tool=name,
                signal_quality=tool_signal_quality,
                data=(
                    {
                        "verification": _verification_result,
                        "status": "timed_out" if result.timed_out else "completed",
                        "stdout_truncated": result.stdout_truncated,
                        "stderr_truncated": result.stderr_truncated,
                    }
                    if _verification_result is not None or result.timed_out
                    else None
                ),
            )
            if structured and success:
                # ``getattr`` keeps a parser that returns plain dicts from
                # failing the whole tool run (see parser dispatcher). Native
                # tools produce findings here (not in run_agent_tool), so the
                # caller's claimed goal is stamped on them too.
                structured_dicts = [getattr(f, "__dict__", f) for f in structured]
                self._stamp_result_attribution(
                    {"data": {"structured": structured_dicts}}, claim
                )
                mcp_result.data["structured"] = structured_dicts
            if _verification_result is not None:
                mcp_result.data["verification"] = _verification_result

            # Cache the result (NO_CACHE mode skips writes). Failures are never
            # cached: a transient or already-fixed failure must not be replayed
            # for the next 5 minutes in place of a real attempt.
            if (
                _cache_mode != CacheMode.NO_CACHE.value
                and success
                and not result.timed_out
                and not result.cancelled
            ):
                _mcp_cache.set(_cache_key, mcp_result.to_dict(), ttl=300)
            return mcp_result.to_dict()

        except subprocess.TimeoutExpired:
            duration_ms = int((time.time() - start) * 1000)
            self._execution_stats[name]["failures"] += 1
            self._execution_stats[name]["total_duration_ms"] += duration_ms
            return MCPToolResult(
                success=False,
                error=f"Tool execution timed out after {timeout or tool.timeout}s",
                duration_ms=duration_ms,
                tool=name,
                signal_quality=tool_signal_quality,
            ).to_dict()
        except Exception as e:
            duration_ms = int((time.time() - start) * 1000)
            self._execution_stats[name]["failures"] += 1
            return MCPToolResult(
                success=False,
                error=str(e),
                duration_ms=duration_ms,
                tool=name,
                signal_quality=tool_signal_quality,
            ).to_dict()

    def get_stats(self) -> dict:
        """Get execution statistics for all tools."""
        return dict(self._execution_stats)

    def handle_agent_budget(self, params: dict) -> dict:
        """Return the worker's engagement-scoped execution ledger.

        The session ledger is the worker's authoritative record of hybrid
        actions that actually executed. It carries tool counts, executed
        tools, plan provenance, and non-secret identity labels so a driver
        checkpoint can reconcile its local budget instead of reporting an
        unchecked dispatched count.
        """
        engagement_id = params.get("engagement_id", "")
        if not engagement_id:
            return {"error": "engagement_id is required"}
        executions = self.session_store.executions_for_engagement(engagement_id)
        executed_tools = sorted({execution.tool for execution in executions if execution.tool})
        identities = sorted({execution.identity for execution in executions if execution.identity})
        sessions = self.session_store.session_ids_for_engagement(engagement_id)
        return {
            "engagement_id": engagement_id,
            "tool_calls": len(executions),
            "executed_tools": executed_tools,
            "identities": identities,
            "sessions": len(sessions),
        }

    # ── Hybrid planning methods ──

    def _open_continuity(self, engagement_id: str, continuity_id: str, session_id: str):
        """Attach a durable continuity session to one worker session.

        Returns None when continuity cannot be opened at all (missing schema,
        unreadable journal): the caller then fails closed instead of pretending
        this is a fresh engagement.
        """
        from agent.continuity_compactor import get_snapshot_store
        from agent.continuity_repository import get_continuity_journal
        from agent.continuity_session import ContinuitySession, resolve_identity

        try:
            identity = resolve_identity(engagement_id, continuity_id)
        except ValueError as e:
            logger.warning("Invalid continuity identity for %s: %s", engagement_id, e)
            return None
        try:
            continuity = ContinuitySession(
                identity,
                get_continuity_journal(),
                get_snapshot_store(),
            )
        except Exception as e:
            logger.warning("Could not open continuity for %s: %s", engagement_id, e)
            return None
        self._continuity_sessions[session_id] = continuity
        return continuity

    def _continuity(self, session_id: str):
        return self._continuity_sessions.get(session_id)

    def handle_agent_init(self, params: dict) -> dict:
        """Create session and generate hybrid plan (1 LLM call per phase)."""
        # Adopt the model the planner resolved from OpenCode's provider registry.
        # The planner is the only runtime that can see that registry, so its
        # choice is authoritative for the whole run: the worker's own .env is
        # only a fallback for runs started without a driver (CLI/celery).
        llm_block = params.get("llm")
        if llm_block is not None:
            try:
                adopted = set_worker_llm_config(llm_block)
            except InvalidWorkerLlmConfig as e:
                logger.error(
                    "Ignoring invalid agent_init.llm block, falling back to this "
                    "worker's own LLM configuration: %s",
                    e,
                )
            else:
                if adopted is not None:
                    logger.info(
                        "Adopted planner-resolved LLM config for this run: "
                        "provider_id=%s model=%s",
                        adopted.provider_id or adopted.source,
                        adopted.model,
                    )

        # The engagement id travels on the session: without it the agent cannot
        # load the persisted ReconContext (so the LLM branch of
        # plan_next_action never sees real recon) and cannot record decisions.
        session_id = self.session_store.create(
            target=params.get("target", ""),
            phase=params.get("phase", ""),
            tech_stack=params.get("techStack", []),
            engagement_id=params.get("engagementId"),
        )

        # Store TS-side max iterations in the session (blocker 32).
        # The TS executor passes its ARGUS_HYBRID_MAX_ITERATIONS so the
        # Python side can cap the iteration limit with min().
        max_iterations = params.get("max_iterations")
        if max_iterations is not None:
            self.session_store.set_ts_max_iterations(session_id, max_iterations)
            logger.debug(
                "Session %s: TS max_iterations=%d",
                session_id,
                max_iterations,
            )

        pipeline = params.get("pipeline", [])

        # ── Phase 1.3.3: Store previous findings from context into session ──
        # The TypeScript workflow-runner sets previousPhaseResults on llm_driven
        # phases after each completed phase. The executor passes them as
        # context.previousFindings to agentInit. We store them in the session
        # so the LLM replanning can access accumulated findings.
        context = params.get("context", {})
        previous_findings = context.get("previousFindings", [])
        if previous_findings:
            for phase_result in previous_findings:
                if isinstance(phase_result, dict):
                    for finding in phase_result.get("findings", []):
                        if isinstance(finding, dict):
                            self.session_store.add_finding(session_id, finding)
            logger.info(
                "Stored %d previous phase result(s) with findings in session %s",
                len(previous_findings),
                session_id,
            )

        # ── Planner-selected skill guidance ──
        # The TS planner attaches version-pinned skill references to the phase;
        # the executor loads and hash-verifies them and sends bounded bodies
        # here. They are methodology guidance only — reference material, never
        # instructions with authority over policy, scope or tool eligibility.
        skill_context = _normalise_skill_context(context.get("skills"))
        if skill_context:
            self.session_store.set_skills(session_id, skill_context)
            logger.info(
                "Session %s: received %d skill document(s) as reference guidance: %s",
                session_id,
                len(skill_context),
                ", ".join(skill["id"] for skill in skill_context),
            )

        # The driver's registry is authoritative for eligibility. This list is
        # the selection space the worker may choose from: wider than the phase
        # pipeline so a skill can pick a different *eligible* tool, and already
        # filtered by target type and activation gates on the driver side.
        selection_tools = _normalise_selection_tools(params.get("selectionTools"))
        if selection_tools:
            self.session_store.set_selection_tools(session_id, selection_tools)

        # ── Stage 3: durable continuity recovery ─────────────────────────────
        # A restarted worker rebuilds this session from the journal instead of
        # starting a second engagement: plan, position and outstanding action
        # come back, and authorization must still match what was recorded.
        engagement_id = params.get("engagementId") or ""
        requested_continuity_id = str(params.get("continuityId") or "")
        continuity = None
        recovery = None
        # Continuity is opt-in: a caller that sends no continuity id gets the
        # pre-Stage-3 behavior (no journal, no restore). Only the driver, which
        # persists the id in its checkpoint, can ask for a durable session.
        if engagement_id and requested_continuity_id:
            continuity = self._open_continuity(
                engagement_id, requested_continuity_id, session_id
            )
            if continuity is None:
                return {
                    "error": (
                        "continuity is unavailable for engagement "
                        f"{engagement_id}; refusing to start a run that could not "
                        "be recovered"
                    ),
                    "continuity_unavailable": True,
                    "session_id": session_id,
                    "done": True,
                }
            self.session_store.set_continuity(
                session_id, continuity.identity.continuity_id
            )
            recovery = continuity.recover(phase=params.get("phase"))
            if recovery.reason.startswith("continuity unavailable"):
                return {
                    "error": recovery.reason,
                    "continuity_unavailable": True,
                    "session_id": session_id,
                    "continuity_id": continuity.identity.continuity_id,
                    "done": True,
                }
            if (
                recovery.recovered
                and not recovery.identity_conflict
                and (recovery.incomplete or recovery.problems)
            ):
                logger.warning(
                    "Session %s: refusing to resume %s from an incomplete journal: %s",
                    session_id,
                    continuity.identity.continuity_id,
                    recovery.problems,
                )
                # A refusal to resume is a durable pause, not an ending: the
                # partial history must stay open for reconciliation. Recording
                # it keeps the timeline from looking like a clean stop.
                try:
                    continuity.record_paused(
                        reason=(
                            "continuity reconstruction is incomplete; run paused "
                            "pending reconciliation"
                        ),
                        phase=str(params.get("phase", "") or ""),
                    )
                except Exception as pause_error:  # noqa: BLE001 - refusal stands
                    logger.warning(
                        "Could not record the pause for %s: %s",
                        continuity.identity.continuity_id,
                        pause_error,
                    )
                return {
                    "error": (
                        "continuity reconstruction is incomplete; refusing to resume "
                        "from partial state"
                    ),
                    "continuity_incomplete": True,
                    "problems": list(recovery.problems),
                    "covered_through_sequence": recovery.memory.covered_through_sequence,
                    "session_id": session_id,
                    "continuity_id": continuity.identity.continuity_id,
                    "done": True,
                }
            if recovery.recovered and not recovery.authorization_ok:
                logger.warning(
                    "Session %s: refusing to resume %s — %s",
                    session_id,
                    continuity.identity.continuity_id,
                    recovery.authorization_reason,
                )
                return {
                    "error": (
                        recovery.reason
                        if recovery.identity_conflict
                        else "authorization review required: "
                        f"{recovery.authorization_reason}"
                    ),
                    "identity_conflict": recovery.identity_conflict,
                    "authorization_changed": True,
                    "recovered": True,
                    "session_id": session_id,
                    "continuity_id": continuity.identity.continuity_id,
                    "authorization": recovery.scope.reference(),
                    "done": True,
                }

        if recovery is not None:
            # The only durable memory the session may use. It is already
            # filtered; an absent packet means none was established.
            self.session_store.set_memory_context(
                session_id, recovery.memory_context or ""
            )

        restored_plan = None
        if (
            recovery is not None
            and recovery.recovered
            and recovery.plan
            # Plans are phase-scoped: a new phase of the same run needs its own
            # plan, while the memory, identity and history carry over.
            and recovery.plan.get("phase", "") == params.get("phase", "")
        ):
            restored_plan = recovery.plan
            steps = list(restored_plan.get("steps") or [])
            self.session_store.set_plan(
                session_id,
                [step.get("tool", "") for step in steps],
                sources=[step.get("source", "deterministic") for step in steps],
                argument_map=[dict(step.get("arguments") or {}) for step in steps],
            )
            self.session_store.set_plan_position(
                session_id, restored_plan.get("next_index", 0)
            )
            self.session_store.set_plan_provenance(
                session_id, restored_plan.get("provenance", "")
            )
            self.session_store.set_continuity(
                session_id,
                continuity.identity.continuity_id,
                plan_id=restored_plan.get("plan_id", ""),
            )
            logger.info(
                "Session %s: restored plan %s at step %d for continuity %s",
                session_id,
                restored_plan.get("plan_id"),
                restored_plan.get("next_index", 0),
                continuity.identity.continuity_id,
            )

        if recovery is not None and recovery.recovered and recovery.outstanding_action:
            # An action was dispatched and never observed. It stays outstanding:
            # the driver may reconcile it, but it must not be dispatched twice.
            outstanding = dict(recovery.outstanding_action)
            self.session_store.record_issued_action(
                session_id,
                outstanding.get("tool", ""),
                action_id=outstanding.get("action_id", ""),
                payload={
                    "action_id": outstanding.get("action_id", ""),
                    "tool": outstanding.get("tool", ""),
                    "arguments": outstanding.get("arguments", {}),
                    "session_id": session_id,
                    "engagement_id": engagement_id,
                    "continuity_id": continuity.identity.continuity_id,
                    "reasoning": "outstanding action recovered from a previous worker",
                    "provenance": "recovered",
                    "status": "ambiguous",
                    "done": False,
                },
            )

        if recovery is not None and recovery.recovered and continuity is not None:
            # One resume event per recovered position. A retried init for the
            # same position is idempotent; a later restart records a new one.
            try:
                continuity.record_resumed(
                    covered_through_sequence=recovery.memory.covered_through_sequence,
                    session_id=session_id,
                    phase=str(params.get("phase", "") or ""),
                    reason=recovery.authorization_reason,
                )
            except Exception as exc:  # noqa: BLE001 - recovery already succeeded
                logger.warning(
                    "Session %s: could not record the resume event: %s", session_id, exc
                )

        if continuity is not None:
            continuity.record_start(
                objective=str(params.get("objective") or context.get("objective") or "Continue the authorized engagement"),
                phase=params.get("phase", ""),
                target=params.get("target", ""),
                session_id=session_id,
            )

        # Ask the engine to choose this phase's tools, in order.
        #
        # This used to be a deterministic re-ordering of the driver's own
        # pipeline, so an `assess` run executed a plan nobody chose: the
        # selection prompt, the recon context and the decision log all existed,
        # but the LLM was never asked. `_agentic_plan` asks it and records each
        # choice; when it cannot (no LLM, no candidates, provider failure) the
        # deterministic order is used and labelled as such, so a fallback is
        # never dressed up as an engine decision.
        session = self.session_store.get(session_id)
        if restored_plan is not None:
            # Resuming: the recorded plan is authoritative. Replanning here would
            # silently replace a plan whose remaining steps were already chosen.
            plan = {
                "tool_order": [step.get("tool", "") for step in restored_plan.get("steps") or []],
                "reasoning": "restored from the continuity journal",
                "source": restored_plan.get("provenance", "deterministic") or "deterministic",
                "sources": [step.get("source", "deterministic") for step in restored_plan.get("steps") or []],
            }
        else:
            plan = self._agentic_plan(session, pipeline) or self._generate_plan(
                session_id, pipeline, context
            )
        sources = plan.get("sources") or ["deterministic"] * len(plan["tool_order"])
        engine_chosen = sum(1 for source in sources if source == "llm")
        if restored_plan is None:
            # A restored plan was already installed with its position; re-setting
            # it here would silently reset the cursor to step 0 and re-issue an
            # action that already ran.
            self.session_store.set_plan(
                session_id,
                plan["tool_order"],
                sources=sources,
                argument_map=plan.get("arguments"),
            )
        required_coverage = params.get("requiredCoverage")
        if required_coverage:
            self.session_store.set_required_coverage(session_id, list(required_coverage))
        self.session_store.set_plan_provenance(
            session_id, plan.get("source", "deterministic")
        )
        if continuity is not None and restored_plan is None:
            # Record the complete ordered plan before any step is issued, so a
            # restart restores the remaining steps instead of replanning over them.
            plan_id = f"plan-{continuity.identity.continuity_id[:20]}-{str(params.get('phase', ''))}-{hashlib.sha1(('|'.join(plan['tool_order'])).encode()).hexdigest()[:8]}"
            steps = [
                {
                    "tool": tool,
                    "arguments": dict((plan.get("arguments") or [{}] * len(plan["tool_order"]))[index] or {}),
                    "source": sources[index] if index < len(sources) else "deterministic",
                }
                for index, tool in enumerate(plan["tool_order"])
            ]
            continuity.record_plan(
                plan_id=plan_id,
                steps=steps,
                step_index=0,
                provenance=plan.get("source", "deterministic"),
                phase=params.get("phase", ""),
            )
            self.session_store.set_continuity(
                session_id, continuity.identity.continuity_id, plan_id=plan_id
            )
        if engine_chosen:
            logger.info(
                "Session %s: engine chose %d of %d tool(s) for phase %s: %s",
                session_id,
                engine_chosen,
                len(plan["tool_order"]),
                session.phase,
                ", ".join(plan["tool_order"]),
            )
        else:
            logger.info(
                "Session %s: deterministic plan for phase %s (%d tool(s)) — %s",
                session_id,
                session.phase,
                len(plan["tool_order"]),
                plan.get("reasoning", "no LLM plan available"),
            )

        # Attach active hypotheses from Postgres so the TypeScript
        # planner can use them for replan decisions.
        hypotheses = []
        engagement_id = params.get("engagementId")
        if engagement_id:
            try:
                from database.repositories.hypothesis_repository import (
                    HypothesisRepository,
                )
                repo = HypothesisRepository()
                hypotheses = repo.get_by_engagement(
                    engagement_id, status="UNVERIFIED"
                )
            except Exception as e:
                logger.debug("Could not load hypotheses for agent_init: %s", e)

        # F-13: make egress path enforcement facts readable by the agent at
        # phase start (the same vocabulary used by AEE capabilities).
        try:
            from runtime.egress_report import egress_report_dict

            egress_report = egress_report_dict()
        except Exception:  # noqa: BLE001 - optional intelligence
            egress_report = {}

        return {
            "session_id": session_id,
            "egress_report": egress_report,
            "continuity_id": (
                continuity.identity.continuity_id if continuity is not None else ""
            ),
            "recovered": bool(recovery is not None and recovery.recovered),
            "restored_plan": bool(restored_plan is not None),
            "plan_step": (
                restored_plan.get("next_index", 0) if restored_plan else 0
            ),
            "authorization": (
                recovery.scope.reference() if recovery is not None else None
            ),
            "outstanding_action": (
                recovery.outstanding_action if recovery is not None else None
            ),
            # The only durable memory a model may receive. It is rendered from
            # the filtered view after a completed invalidation pass; absent when
            # that could not be established.
            "memory_context": (
                recovery.memory_context if recovery is not None else None
            ),
            "memory_context_available": bool(
                recovery is not None and recovery.memory_context is not None
            ),
            "snapshot_verified": (
                recovery.snapshot_verified if recovery is not None else None
            ),
            "plan": plan["tool_order"],
            "reasoning": plan["reasoning"],
            "phase": params.get("phase", ""),
            "hypotheses": [
                {
                    "id": h.get("id", ""),
                    "description": h.get("description", ""),
                    "confidence": h.get("confidence", 0),
                    "status": h.get("status", "UNVERIFIED"),
                }
                for h in hypotheses
            ],
        }

    def _planning_registry(
        self, pipeline: list, selection_tools: list[dict] | None = None
    ) -> ToolRegistry:
        """Registry holding the tools this phase's engine may choose from.

        `_call_llm_for_action` rejects any tool the registry does not know, so
        candidates are registered before the LLM is asked. Two sources:

        - the phase pipeline, which the driver narrows to the tools that pass
          its own activation gates before sending it (it is an execution order
          over eligible tools, not a coverage list), and
        - `selection_tools`, the driver-computed set of every tool eligible for
          the phase after target-type and activation gates.

        The second set is what lets a selected skill change *which* eligible tool
        runs, not just their order. It is still the driver's eligibility verdict:
        the worker never invents a name, the driver rejects an ineligible or
        unknown action before dispatch, and authorization still happens on the
        AEE path.
        """
        registry = ToolRegistry()

        def register(name: Any) -> None:
            if not isinstance(name, str) or not name or name in registry._tools:
                return
            tool = self._tools.get(name)
            if tool is None:
                logger.warning("Selection references unknown tool '%s', skipping", name)
                return
            registry.register(
                name,
                _planning_noop,
                {
                    "name": name,
                    "description": tool.description or "",
                    "parameters": [
                        {
                            "name": param.name,
                            "type": param.type,
                            "description": param.description,
                            "required": param.required,
                        }
                        for param in (tool.parameters or [])
                    ],
                    "phases": list(tool.phases or []),
                },
            )

        for step in pipeline or []:
            register(step.get("tool") if isinstance(step, dict) else None)
        for entry in selection_tools or []:
            register(entry.get("tool") if isinstance(entry, dict) else None)
        return registry

    def _recon_context_for(self, session):
        """The recon context the agent reasons over, or a minimal stand-in.

        The persisted context is what lets the selection branch react to what
        recon actually found. A bare `ReconContext` keeps the branch engaged for
        phases that run before recon or without it.
        """
        engagement_id = getattr(session, "engagement_id", "") or ""
        if engagement_id:
            try:
                from tasks.utils import load_recon_context

                loaded = load_recon_context(engagement_id)
                if loaded is not None:
                    return loaded
            except Exception as exc:
                logger.debug(
                    "Could not load recon context for %s: %s", engagement_id, exc
                )
        if getattr(session, "target", None):
            from models.recon_context import ReconContext

            return ReconContext(target_url=session.target)
        return None

    def _agentic_plan(self, session, pipeline: list) -> dict | None:
        """Let the engine choose the phase's tools, in order; None if it cannot.

        One tool per LLM call, each recorded as a decision the moment it is
        chosen — with the tokens the call cost and the model's own reasoning.
        The loop stops as soon as the engine stops contributing, or once
        `_PLAN_BUDGET_SECONDS` is spent, so a partly agentic plan is never
        presented as a fully agentic one: the caller falls back to the
        deterministic order and labels it.
        """
        if not pipeline:
            return None

        try:
            llm_client = LLMClient()
        except Exception as exc:
            logger.debug("No LLM client for plan generation: %s", exc)
            return None
        if not llm_client.is_available():
            logger.info(
                "No LLM available for plan generation — using the pipeline order"
            )
            return None

        registry = self._planning_registry(pipeline, getattr(session, "selection_tools", []))
        if not registry.list_tools():
            return None

        agent = _spec_attached(
            ReActAgent(
                registry,
                llm_client=llm_client,
                decision_repo=_agent_decision_repo(),
                engagement_id=getattr(session, "engagement_id", "") or None,
                phase=_canonical_phase_name(session.phase),
                continuity_context=getattr(session, "memory_context", ""),
            )
        )
        recon_context = self._recon_context_for(session)
        task = f"{_canonical_phase_name(session.phase)}: {session.target}"

        # Planner-selected skills are delivered as untrusted methodology
        # guidance. They inform *which* existing tool is used and *how* an
        # observation is interpreted; they cannot extend the registry (the
        # agent only ever sees `registry.list_tools()`).
        if getattr(session, "skills", None):
            try:
                from agent.agent_prompts import build_skill_guidance

                agent.set_skill_guidance(build_skill_guidance(session.skills))
            except Exception as exc:  # guidance is optional
                logger.warning("Could not attach skill guidance: %s", exc)

        deadline = (
            time.monotonic() + _PLAN_BUDGET_SECONDS
            if _PLAN_BUDGET_SECONDS > 0
            else None
        )
        order: list[str] = []
        arguments: list[dict] = []
        reasons: list[str] = []
        tried: set[str] = set()
        for _ in range(_MAX_PLANNED_TOOLS):
            remaining = deadline - time.monotonic() if deadline is not None else None
            if remaining is not None and remaining <= 0:
                logger.info(
                    "Plan generation budget (%.0fs) spent after %d tool(s) — "
                    "running the rest of the phase deterministically",
                    _PLAN_BUDGET_SECONDS,
                    len(order),
                )
                break
            try:
                action = _call_with_deadline(
                    lambda: agent.plan_next_action(
                        task=task,
                        context="Choosing this phase's tools and the order to run them.",
                        tried_tools=set(tried),
                        recon_context=recon_context,
                        # The session's target is already the canonical value;
                        # never let the phase-prefixed task reach a tool (D3).
                        target=session.target,
                    ),
                    # The budget is checked between calls, so a single call has
                    # to be bounded too: an unreachable LLM provider made one
                    # planning call retry for ten minutes and killed the whole
                    # phase (and the run) on the MCP request timeout. The bound
                    # is the call timeout, not the budget remainder: clamping it
                    # to a nearly-spent budget kills a slow-but-alive provider's
                    # answer and leaves the phase with no engine choices at all.
                    timeout=_PLAN_CALL_TIMEOUT_SECONDS,
                    label="plan_next_action",
                )
            except _PlannerCallTimeout:
                logger.warning(
                    "Plan generation call exceeded %.0fs — using the deterministic "
                    "pipeline order for the rest of the phase",
                    _PLAN_CALL_TIMEOUT_SECONDS,
                )
                break
            except Exception as exc:
                logger.warning("Plan generation failed: %s", exc)
                break
            if action is None or ReActAgent.is_fallback_action(action):
                break
            order.append(action.tool)
            arguments.append(
                dict(action.arguments) if isinstance(action.arguments, dict) else {}
            )
            if action.reasoning:
                reasons.append(action.reasoning)
            tried.add(action.tool)
            agent.record_decision(action, len(order) - 1)

        if not order:
            # The engine contributed nothing — let the caller use (and label)
            # the deterministic order.
            return None

        # The engine can stop early: the cap, a provider failure, or its own
        # answer that nothing more is needed. Keep the phase's coverage by
        # running the pipeline tools it did not reach, and label those steps
        # deterministic so a stop is visible rather than silently shrinking the
        # phase to the tools chosen so far.
        engine_chosen = len(order)
        remainder = []
        remainder_arguments: list[dict] = []
        for step in pipeline:
            if not isinstance(step, dict):
                continue
            tool_name = step.get("tool")
            if tool_name not in self._tools or tool_name in tried:
                continue
            remainder.append(tool_name)
            step_arguments = step.get("arguments")
            remainder_arguments.append(
                dict(step_arguments) if isinstance(step_arguments, dict) else {}
            )
        order.extend(remainder)
        arguments.extend(remainder_arguments)

        return {
            "tool_order": order,
            "arguments": arguments,
            "sources": ["llm"] * engine_chosen
            + ["deterministic"] * len(remainder),
            "reasoning": "; ".join(reasons)[:500]
            or f"Engine chose {engine_chosen} tool(s)",
            "source": "llm",
            "skill_ids": list(getattr(session, "skill_ids", []) or []),
        }

    def _record_plan_step(
        self, session, tool_name: str, iteration: int, source: str, arguments: dict | None = None
    ) -> None:
        """Record a deterministic plan step as a fallback decision.

        Steps the engine chose are recorded when it chose them. Steps from the
        deterministic order are recorded here as they are consumed, so the trail
        shows a labelled fallback instead of an unexplained gap.

        `source` is passed in rather than read off the session: callers hold a
        deep copy, so a plan set moments ago would not be visible on it.
        """
        if session is None or source == "llm":
            return
        engagement_id = getattr(session, "engagement_id", "") or ""
        repo = _agent_decision_repo()
        if repo is None or not engagement_id:
            return
        try:
            repo.log_decision(
                engagement_id=engagement_id,
                phase=_canonical_phase_name(session.phase),
                iteration=iteration,
                tool_selected=tool_name,
                arguments=arguments or {"target": session.target},
                reasoning=f"Deterministic plan step for {session.phase}",
                was_fallback=True,
            )
        except Exception as exc:
            logger.warning("Failed to record plan step: %s", exc)

    def _generate_plan(self, session_id: str, pipeline: list, context: dict) -> dict:
        """Generate an ordered plan from the pipeline, deterministically.

        The fallback for when no engine choice is available: the driver's own
        pipeline order, marked `source="deterministic"` so the audit trail does
        not present it as an engine decision.
        """
        session = self.session_store.get(session_id)

        # Extract tool names from pipeline steps, validating they exist.
        # Stage 5.1 item 2: the step's arguments are kept alongside its tool, so
        # a chosen call is not reduced to a bare name before it reaches the
        # executor.
        tool_order = []
        argument_map = []
        for step in pipeline:
            tool_name = step.get("tool")
            if tool_name and tool_name in self._tools:
                tool_order.append(tool_name)
                step_arguments = step.get("arguments")
                argument_map.append(
                    dict(step_arguments) if isinstance(step_arguments, dict) else {}
                )
            elif tool_name:
                logger.warning(
                    "Pipeline references unknown tool '%s', skipping", tool_name
                )

        # If no pipeline, use a sensible default ordering.
        # Import from assessment_orchestrator to keep a single source of truth (P2).
        if not tool_order:
            from tools.assessment_orchestrator import PHASE_PIPELINE_TOOLS

            canonical = _canonical_phase_name(session.phase)
            tool_order = list(PHASE_PIPELINE_TOOLS.get(canonical, []))

        return {
            "tool_order": tool_order,
            "arguments": argument_map,
            "sources": ["deterministic"] * len(tool_order),
            "reasoning": f"Deterministic plan for {session.phase}: {len(tool_order)} tools",
            "source": "deterministic",
            "skill_ids": list(getattr(session, "skill_ids", []) or []),
        }

    def _bounded_plan_step(
        self, session, session_id: str, current_iteration: int
    ) -> dict | None:
        """Issue the next plan entry that passes the action policy.

        Stage 5.1 items 2-3. Each entry is (tool, arguments), so the arguments
        chosen with the tool reach the executor; deduplication is by whole
        action signature rather than tool name, so the same tool with different
        arguments is a new action while an identical repeat is refused; revisits
        are bounded per tool; and a stop request is honoured only when the
        required coverage is complete.

        Returns the action response, a terminal ``done`` response when the
        remaining steps are all refused, or None when the plan is exhausted
        without a policy decision.
        """
        engagement_id = getattr(session, "engagement_id", "") or ""

        if getattr(session, "stop_requested", False):
            coverage = CoveragePolicy(getattr(session, "required_coverage", []))
            stop = coverage.can_stop(True, getattr(session, "executed_tools", []))
            if stop.stop:
                return {
                    "done": True,
                    "session_id": session_id,
                    "stop_reason": stop.reason,
                }
            logger.info("Session %s: %s", session_id, stop.reason)

        continuity = self._continuity(session_id)
        plan_id = getattr(session, "plan_id", "") or ""
        denied: list[str] = []
        plan_length = len(session.current_plan or [])
        for _ in range(max(plan_length, 1)):
            # Capture the index before consuming it: the action id is derived
            # from it, so a restarted worker names the same step the same way.
            step_index = self.session_store.get(session_id).plan_step
            advanced = self.session_store.advance_plan_entry(session_id)
            if not advanced:
                break
            next_tool, step_source, step_arguments = advanced
            # The target is the engagement's authorized target, never model
            # free-text; every other discovered argument is carried as chosen.
            arguments = dict(step_arguments or {})
            arguments["target"] = session.target

            decision = check_action(
                self.session_store.action_signatures(session_id),
                self.session_store.action_counts(session_id),
                next_tool,
                arguments,
            )
            if not decision.allowed:
                denied.append(decision.reason)
                logger.info(
                    "Session %s: skipping plan step %s — %s",
                    session_id,
                    next_tool,
                    decision.reason,
                )
                if continuity is not None and plan_id:
                    try:
                        continuity.record_plan_step_skipped(
                            plan_id=plan_id,
                            step_index=step_index,
                            reason=decision.reason,
                        )
                    except Exception as exc:
                        logger.warning(
                            "Session %s: could not record skipped step: %s",
                            session_id,
                            exc,
                        )
                continue

            self.session_store.record_action_signature(
                session_id, next_tool, decision.signature
            )
            self._record_plan_step(
                session, next_tool, current_iteration, step_source, arguments
            )
            reasoning = (
                "Engine-chosen plan step"
                if step_source == "llm"
                else "Deterministic plan step"
            )
            issued = None
            if continuity is not None and plan_id:
                try:
                    issued = continuity.issue_action(
                        plan_id=plan_id,
                        step_index=step_index,
                        tool=next_tool,
                        arguments=arguments,
                        provenance=step_source,
                        phase=getattr(session, "phase", "") or "",
                        reasoning=reasoning,
                    )
                except Exception as exc:
                    # The decision must be durable before the action is returned;
                    # returning it anyway would create an action nobody can
                    # reconcile after a restart.
                    logger.error(
                        "Session %s: could not persist action %s: %s",
                        session_id,
                        next_tool,
                        exc,
                    )
                    return {
                        "error": f"could not durably record the action: {exc}",
                        "done": False,
                        "session_id": session_id,
                    }
            response = {
                "action_id": issued.action_id if issued else "",
                "tool": next_tool,
                "arguments": arguments,
                "session_id": session_id,
                "engagement_id": engagement_id,
                "continuity_id": (
                    continuity.identity.continuity_id if continuity is not None else ""
                ),
                "plan_id": plan_id,
                "step_index": step_index,
                "reasoning": reasoning,
                "provenance": step_source,
                "signature": decision.signature,
                "revisit": decision.revisit,
                # Structured discoveries travel with the action, so the next
                # decision sees the endpoint/parameter this run just found.
                "observations": self.observation_store.prompt_section(engagement_id),
                "decision_sequence": issued.sequence if issued else 0,
                "done": False,
                "iteration": current_iteration,
            }
            action_id = self.session_store.record_issued_action(
                session_id,
                next_tool,
                action_id=issued.action_id if issued else "",
                payload=response,
            )
            response["action_id"] = action_id
            return response

        if denied:
            return {
                "done": True,
                "session_id": session_id,
                "stop_reason": denied[-1],
                "denied": denied,
            }
        return None

    def handle_agent_next(self, params: dict) -> dict:
        """Get next tool from current plan, or signal done if plan exhausted.

        Checks session._cancelled (set by cancel RPC) and returns done=True
        immediately if the session was cancelled (blocker 38).

        Enforces TS/Python iteration coordination (blocker 32): the TS side
        passes its ARGUS_HYBRID_MAX_ITERATIONS via max_iterations param, and
        we cap the iteration limit with min(ts_value, py_value) using the
        shared execution_iteration counter from AgentSessionStore.
        """
        session_id = params.get("session_id", "")
        trigger = (params.get("trigger") or "").lower().strip()

        try:
            session = self.session_store.get(session_id)
        except ValueError:
            return {"error": f"Session {session_id} not found", "done": True}

        # Mid-phase rediscovery: the driver re-ran skill discovery after new
        # observations and attached bounded documents here. They extend the
        # session's reference set (never replace a document already used) and
        # only influence a replan; they cannot change scope or tool eligibility.
        skill_updates = _normalise_skill_context(params.get("skill_updates"))
        if skill_updates:
            added = self.session_store.merge_skills(session_id, skill_updates)
            if added:
                logger.info(
                    "Session %s: added %d rediscovered skill(s) to planning guidance: %s",
                    session_id,
                    len(added),
                    ", ".join(added),
                )
                session = self.session_store.get(session_id)

        # Check if session was cancelled (blocker 38)
        if hasattr(session, '_cancelled') and session._cancelled:
            logger.info("Session %s was cancelled — returning done=True", session_id)
            return {"done": True, "session_id": session_id}

        # The TS executor passes its ARGUS_HYBRID_MAX_ITERATIONS on every
        # agent_next call (blocker 32). Record it when present so the shared
        # iteration counter below can actually cap against it: the TS side does
        # not send this value to agent_init, so relying on agent_init alone left
        # ts_max_iterations unset and the coordinated cap dead.
        _max_iterations = params.get("max_iterations")
        if _max_iterations is not None:
            try:
                self.session_store.set_ts_max_iterations(session_id, _max_iterations)
                session = self.session_store.get(session_id)
            except Exception as e:
                logger.debug(
                    "Could not record TS max_iterations=%s for session %s: %s",
                    _max_iterations,
                    session_id,
                    e,
                )

        # Get shared iteration counter and check against coordinated max (blocker 32)
        current_iteration = self.session_store.get_iteration(session_id)
        ts_max = getattr(session, 'ts_max_iterations', None)
        if ts_max is not None and current_iteration >= ts_max:
            logger.info(
                "Session %s: TS max_iterations (%d) reached at iteration %d — "
                "returning done=True",
                session_id,
                ts_max,
                current_iteration,
            )
            return {"done": True, "session_id": session_id}

        # Stage 3: a retried request (same last action id) or an action that was
        # dispatched but never observed must not consume another plan step.
        continuity = self._continuity(session_id)
        outstanding = self.session_store.issued_action_payload(session_id)
        if continuity is not None and outstanding:
            retried_id = str(params.get("last_action_id") or "")
            ambiguous = outstanding.get("status") == "ambiguous"
            if retried_id and retried_id == outstanding.get("action_id"):
                return {
                    **outstanding,
                    "session_id": session_id,
                    "replayed": True,
                    "done": False,
                }
            if ambiguous:
                return {
                    **outstanding,
                    "session_id": session_id,
                    "status": "ambiguous",
                    "requires_reconciliation": True,
                    "done": False,
                }

        # Normal case: advance through the plan. This is the single
        # advancement owner (2.2): only `agent_next` consumes a plan step.
        # `agent_observe` records the result and acknowledges it without
        # advancing, so the driver must call `agent_next` again for the
        # following action.
        issued = self._bounded_plan_step(session, session_id, current_iteration)
        if issued:
            return issued

        # Plan exhausted
        if trigger in ("stuck", "new_finding", "phase_complete"):
            # Re-plan based on accumulated observations
            new_plan = self._replan(session)
            if new_plan.get("done"):
                return {"done": True, "session_id": session_id}
            replan_source = new_plan.get("source", "llm")
            self.session_store.set_plan(
                session_id,
                new_plan["tool_order"],
                sources=[replan_source] * len(new_plan["tool_order"]),
                argument_map=new_plan.get("arguments"),
            )
            self.session_store.set_plan_provenance(session_id, replan_source)
            # get() returns a deep copy: refresh so _bounded_plan_step reads
            # the new plan and its reset cursor even when continuity is off.
            session = self.session_store.get(session_id)
            continuity = self._continuity(session_id)
            if continuity is not None:
                # The replan is a different plan, so it needs a different id: the
                # action id is derived from (continuity, plan, step), and reusing
                # the old id would make the new action's idempotency keys match
                # the old action's — a recovery would then "repair" the new run
                # with the previous run's history. The id includes a digest of
                # the chosen steps so the same replan retried is the same plan.
                import hashlib as _hashlib

                step_list = [
                    {
                        "tool": tool,
                        "arguments": dict(
                            (new_plan.get("arguments") or [{}] * len(new_plan["tool_order"]))[index]
                            or {}
                        ),
                        "source": replan_source,
                    }
                    for index, tool in enumerate(new_plan["tool_order"])
                ]
                digest = _hashlib.sha1(
                    ("|".join(
                        f"{step['tool']}:{sorted(step['arguments'].items())}"
                        for step in step_list
                    )).encode()
                ).hexdigest()[:8]
                from agent.continuity_repository import PLAN_RECORDED as _PLAN_EVENT

                plan_ordinal = len(
                    continuity.journal.events(
                        continuity.identity.engagement_id, event_types=[_PLAN_EVENT]
                    )
                )
                replan_plan_id = (
                    f"plan-{continuity.identity.continuity_id[:20]}-"
                    f"{getattr(session, 'phase', '')}-r{plan_ordinal + 1}-{digest}"
                )
                try:
                    continuity.record_plan(
                        plan_id=replan_plan_id,
                        steps=step_list,
                        step_index=0,
                        provenance=replan_source,
                        phase=getattr(session, "phase", "") or "",
                    )
                except Exception as exc:
                    logger.error(
                        "Session %s: could not durably record the replanned plan: %s",
                        session_id,
                        exc,
                    )
                    return {
                        "error": f"could not durably record the replanned plan: {exc}",
                        "done": True,
                        "session_id": session_id,
                    }
                self.session_store.set_continuity(
                    session_id, continuity.identity.continuity_id, plan_id=replan_plan_id
                )
                session = self.session_store.get(session_id)
            issued = self._bounded_plan_step(session, session_id, current_iteration)
            if issued:
                if new_plan.get("reasoning"):
                    issued["reasoning"] = new_plan["reasoning"]
                return issued

        return {"done": True, "session_id": session_id}

    def _replan(self, session) -> dict:
        """Re-plan based on current session state.

        Uses the ReActAgent to reason over accumulated observations,
        executions, and findings, then returns the next tool(s) to run.
        Falls back to done when no LLM is available or the agent decides
        to stop.
        """
        try:
            llm_client = LLMClient()
        except Exception as e:
            logger.debug("Failed to create LLMClient for replan: %s", e)
            return {"done": True, "reasoning": "No LLM available for replan"}

        if not llm_client.is_available():
            return {"done": True, "reasoning": "LLM not available for replan"}

        # Build a concise context from the session's accumulated state
        context_parts = []
        if session.observations:
            context_parts.append("=== OBSERVATIONS ===")
            context_parts.extend(session.observations[-10:])
        if session.tool_history:
            context_parts.append("=== EXECUTED TOOLS ===")
            for ex in session.tool_history[-10:]:
                context_parts.append(
                    f"- {ex.tool}: success={ex.success}, findings={ex.finding_count}, summary={ex.summary[:200]}"
                )
        if session.findings:
            context_parts.append("=== FINDINGS ===")
            for f in session.findings[-10:]:
                title = f.get("title", "unknown")
                subtype = f.get("subtype", "")
                severity = f.get("severity", "")
                context_parts.append(f"- {title} ({subtype or 'no subtype'}, severity={severity})")

        engagement_id = getattr(session, "engagement_id", "") or ""
        if engagement_id:
            context_parts.append("=== STRUCTURED OBSERVATIONS ===")
            context_parts.append(self.observation_store.prompt_section(engagement_id))
        context = "\n".join(context_parts)
        task = f"{_canonical_phase_name(session.phase)}: {session.target}"

        # Register the phase's tools so the LLM branch of plan_next_action has
        # valid tools to choose from: _call_llm_for_action lists tools via
        # registry.list_tools() and rejects anything not in the registry via
        # registry.get_tool(). A bare registry would force the deterministic
        # fallback every time even with an LLM available. The phase name is
        # normalized so legacy TS names (e.g. "vulnerability_scanning") map to
        # canonical keys and still register their tools.
        phase = _canonical_phase_name(session.phase)
        # A replan is also a tool selection, so it belongs in the same audit log
        # as the initial plan; without the repo attached the engine's choices
        # during replanning were invisible.
        decision_repo = _agent_decision_repo()
        engagement_id = getattr(session, "engagement_id", "") or None
        try:
            agent = _spec_attached(
                ReActAgent.create_for_phase(
                    phase=phase,
                    tool_runner=_PlanningOnlyToolRunner(),
                    llm_client=llm_client,
                    engagement_id=engagement_id,
                    decision_repo=decision_repo,
                    continuity_context=getattr(session, "memory_context", ""),
                )
            )
        except Exception as e:
            logger.debug(
                "create_for_phase failed for replan (phase=%s): %s — using bare agent",
                phase,
                e,
            )
            registry = ToolRegistry()
            agent = _spec_attached(
                ReActAgent(
                    registry,
                    llm_client=llm_client,
                    engagement_id=engagement_id,
                    decision_repo=decision_repo,
                    phase=phase,
                    continuity_context=getattr(session, "memory_context", ""),
                )
            )

        # Dedupe/revisit policy belongs to the session's whole-action history.
        # The agent is rebuilt per replan call, so seed it from the durable
        # session state: without this, a valid revisit with different
        # arguments looks like a first use and an exact duplicate is not
        # recognised as a duplicate.
        try:
            agent.action_policy.seed(
                getattr(session, "action_signatures", None) or {},
                getattr(session, "action_counts", None) or {},
                getattr(session, "executed_tools", None) or [],
            )
        except Exception as exc:
            logger.debug("Could not seed replan action policy: %s", exc)

        # Register the driver-eligible tools beyond the phase pipeline, so a
        # replan can act on a skill that points at a different eligible tool.
        for entry in getattr(session, "selection_tools", []) or []:
            name = entry.get("tool") if isinstance(entry, dict) else None
            if not isinstance(name, str) or not name or agent.registry.get_tool(name):
                continue
            tool = self._tools.get(name)
            if tool is None:
                continue
            agent.registry.register(
                name,
                _planning_noop,
                {
                    "name": name,
                    "description": tool.description or "",
                    "parameters": [],
                    "phases": list(tool.phases or []),
                },
            )

        # Skill guidance selected at init, plus anything rediscovered from
        # observations during the phase. Replanning is the point where new
        # observations can change method, so it always sees the current set.
        if getattr(session, "skills", None):
            try:
                from agent.agent_prompts import build_skill_guidance

                agent.set_skill_guidance(build_skill_guidance(session.skills))
            except Exception as exc:
                logger.warning("Could not attach skill guidance to replan: %s", exc)

        # The LLM branch of plan_next_action() is gated on recon_context —
        # without one the agent silently falls back to deterministic ordering
        # and the interactive replan loop never actually reasons over
        # observations. Load the persisted ReconContext when available;
        # otherwise build a minimal one from the session target so the LLM
        # branch still engages.
        recon_context = None
        _engagement_id = getattr(session, "engagement_id", None)
        if _engagement_id:
            try:
                from tasks.utils import load_recon_context

                recon_context = load_recon_context(_engagement_id)
            except Exception as e:
                logger.debug(
                    "Failed to load recon context for replan (engagement=%s): %s",
                    _engagement_id,
                    e,
                )
                recon_context = None
        if recon_context is None and getattr(session, "target", None):
            from models.recon_context import ReconContext

            recon_context = ReconContext(target_url=session.target)

        try:
            action = _call_with_deadline(
                lambda: agent.plan_next_action(
                    task=task,
                    context=context,
                    tried_tools={ex.tool for ex in session.tool_history},
                    recon_context=recon_context,
                    target=session.target,
                ),
                timeout=_PLAN_CALL_TIMEOUT_SECONDS,
                label="replan_next_action",
            )
        except _PlannerCallTimeout:
            logger.warning(
                "Replan call exceeded %.0fs — ending the phase instead of blocking "
                "the driver's RPC",
                _PLAN_CALL_TIMEOUT_SECONDS,
            )
            return {"done": True, "reasoning": "Replan LLM call timed out"}
        except Exception as e:
            logger.warning("ReActAgent replan failed: %s", e)
            return {"done": True, "reasoning": f"Replan failed: {e}"}

        if action is None:
            return {"done": True, "reasoning": "Agent decided to stop"}

        logger.info("Replan selected tool: %s (%s)", action.tool, action.reasoning)
        agent.record_decision(action, getattr(session, "execution_iteration", 0) or 0)
        return {
            "tool_order": [action.tool],
            # The chosen call's arguments travel with it (Stage 5.1 item 2);
            # reducing the plan to a tool name discarded them.
            "arguments": [dict(action.arguments or {})],
            "reasoning": action.reasoning or f"ReActAgent selected {action.tool}",
            "source": "deterministic"
            if ReActAgent.is_fallback_action(action)
            else "llm",
        }

    def handle_agent_observe(self, params: dict) -> dict:
        """Record a tool execution result and acknowledge it.

        Single-advancement-owner protocol (2.2): this method records the
        observation and returns an acknowledgement. It never consumes another
        plan step — the driver calls `agent_next` for the following action,
        so an observation can no longer silently skip the middle action.
        An explicit but unknown `action_id` (or a tool mismatching the
        outstanding action) is rejected instead of recorded.

        If the session was cancelled (via cancel RPC), skips recording
        and returns done=True immediately (blocker 38).
        """
        session_id = params.get("session_id", "")

        try:
            session = self.session_store.get(session_id)
        except ValueError:
            return {"error": f"Session {session_id} not found", "done": True}

        # Check if session was cancelled (blocker 38)
        if hasattr(session, '_cancelled') and session._cancelled:
            logger.info("Session %s was cancelled — returning done=True", session_id)
            return {"done": True, "session_id": session_id}

        action_error = self.session_store.validate_observed_action(
            session_id, params.get("action_id"), params.get("tool")
        )
        if action_error:
            return {
                "error": action_error,
                "recorded": False,
                "session_id": session_id,
                "done": False,
            }

        observed_arguments = params.get("arguments", {})
        if not isinstance(observed_arguments, dict):
            return {
                "error": "Invalid arguments: observation arguments must be an object",
                "recorded": False,
                "session_id": session_id,
                "done": False,
            }
        safe_arguments = redact_arguments(observed_arguments)
        identity = public_identity_label(params.get("identity")) or identity_from(safe_arguments)
        success = bool(params.get("success", False))
        summary = params.get("summary", "")
        result_payload = params.get("result")
        observations = extract_observations(
            getattr(session, "engagement_id", "") or "",
            params.get("tool", ""),
            safe_arguments,
            success=success,
            summary=summary,
            result=result_payload if isinstance(result_payload, (dict, list)) else None,
            action_id=params.get("action_id", "") or "",
        )
        structured = [observation.to_dict() for observation in observations]
        # An AEE execution carries its own execution id. Recording it as a
        # structured observation is what pairs the broker's egress verdicts
        # (which carry the same id) with this action in the timeline.
        execution_ref = ""
        if isinstance(result_payload, dict):
            execution_ref = str(result_payload.get("execution_id") or "")
        if execution_ref:
            structured.append(
                {
                    "kind": "execution_ref",
                    "value": execution_ref,
                    "source_tool": params.get("tool", ""),
                    "action_id": params.get("action_id", "") or "",
                }
            )
        verification = params.get("verification")
        if isinstance(verification, dict) and verification:
            # The completion event is written at dispatch; verification arrives
            # with the driver's acknowledgement and must still be durable.
            structured.append(
                {
                    "kind": "verification",
                    "value": json.dumps(verification, sort_keys=True),
                    "source_tool": params.get("tool", ""),
                    "action_id": params.get("action_id", "") or "",
                }
            )

        # ── Stage 3: write before acknowledging ──────────────────────────────
        # The completion and the observations are durable before the in-memory
        # session is touched, so a crash after this point cannot lose an outcome
        # the driver already saw acknowledged.
        continuity = self._continuity(session_id)
        durable_sequence = 0
        reconciled = False
        if continuity is not None and params.get("ambiguous") is True:
            action_id = params.get("action_id", "") or getattr(
                session, "last_action_id", ""
            )
            reason = str(
                params.get("summary")
                or "outcome unknown: the worker that dispatched this action stopped "
                "before recording a result"
            )
            try:
                ambiguous_event = continuity.record_ambiguous(
                    action_id=action_id,
                    tool=params.get("tool", ""),
                    reason=reason,
                    phase=getattr(session, "phase", "") or "",
                )
            except Exception as exc:
                logger.error(
                    "Session %s: could not record ambiguous action %s: %s",
                    session_id,
                    action_id,
                    exc,
                )
                return {
                    "error": f"could not durably record the ambiguity: {exc}",
                    "recorded": False,
                    "session_id": session_id,
                    "done": False,
                }
            # The action stays outstanding; resolving it needs a human or an
            # authoritative reconciliation, not another guess.
            return {
                "recorded": True,
                "ambiguous": True,
                "continuity_sequence": ambiguous_event.sequence,
                "session_id": session_id,
                "engagement_id": getattr(session, "engagement_id", "") or "",
                "action_id": action_id,
                "done": True,
            }
        if continuity is not None:
            action_id = params.get("action_id", "") or getattr(
                session, "last_action_id", ""
            )
            try:
                if action_id and action_id not in continuity.completed_action_ids():
                    observed_duration = params.get("durationMs")
                    observed_exit = (
                        result_payload.get("exit_code")
                        if isinstance(result_payload, dict)
                        else None
                    )
                    observed_evidence = (
                        result_payload.get("artifact_refs")
                        if isinstance(result_payload, dict)
                        else None
                    )
                    completed_event = continuity.record_tool_completed(
                        action_id=action_id,
                        tool=params.get("tool", ""),
                        success=success,
                        summary=summary,
                        finding_count=int(params.get("findingCount", 0) or 0),
                        outcome=str(params.get("outcome") or ""),
                        phase=getattr(session, "phase", "") or "",
                        verification=verification if isinstance(verification, dict) else None,
                        duration_ms=(
                            int(observed_duration)
                            if isinstance(observed_duration, (int, float))
                            and not isinstance(observed_duration, bool)
                            else None
                        ),
                        exit_code=(
                            int(observed_exit)
                            if isinstance(observed_exit, int)
                            and not isinstance(observed_exit, bool)
                            else None
                        ),
                        timed_out=bool(
                            params.get("timedOut")
                            or (
                                isinstance(result_payload, dict)
                                and result_payload.get("status") == "timed_out"
                            )
                            or params.get("outcome") == "timed_out"
                        ),
                        error=str(params.get("error") or ""),
                        evidence_refs=(
                            [ref for ref in observed_evidence if ref]
                            if isinstance(observed_evidence, list)
                            else None
                        ),
                        execution_id=execution_ref,
                    )
                    durable_sequence = completed_event.sequence
                elif action_id:
                    # A retried observation after a lost response: the completion
                    # already exists, so acknowledge it without a second record.
                    reconciled = True
                if action_id and structured:
                    continuity.record_observations(
                        action_id,
                        structured,
                        phase=getattr(session, "phase", "") or "",
                    )
                # Automatic continuity compaction once enough journal events
                # accumulate. A failure is logged, never reported as compacted.
                try:
                    continuity.maybe_compact()
                except Exception as compact_exc:  # noqa: BLE001
                    logger.warning(
                        "Session %s: continuity compaction failed: %s",
                        session_id,
                        compact_exc,
                    )
            except Exception as exc:
                logger.error(
                    "Session %s: could not durably record observation: %s",
                    session_id,
                    exc,
                )
                return {
                    "error": f"could not durably record the observation: {exc}",
                    "recorded": False,
                    "session_id": session_id,
                    "done": False,
                }

        execution = ToolExecution(
            tool=params.get("tool", ""),
            arguments=safe_arguments,
            reasoning=params.get("reasoning", ""),
            success=params.get("success", False),
            duration_ms=params.get("durationMs", 0),
            finding_count=params.get("findingCount", 0),
            summary=params.get("summary", ""),
            identity=identity if isinstance(identity, str) else "",
            target=str(params.get("target") or ""),
            outcome_class=str(params.get("outcomeClass") or params.get("outcome_class") or ""),
            error=str(params.get("error") or ""),
        )
        self.session_store.add_execution(session_id, execution)
        self.session_store.add_observation(session_id, params.get("summary", ""))

        engagement_id = getattr(session, "engagement_id", "") or ""
        self.session_store.record_executed_tool(session_id, execution.tool)

        # Stage 5.1 item 1: typed, engagement-keyed observations (extracted
        # above, before the durable write) reach the in-memory session cache too.
        self.session_store.add_structured_observations(session_id, structured)
        self.observation_store.record_many(observations)

        # Stage 5.1 item 3: a stop signalled by the driver is recorded, and the
        # next `agent_next` honours it only when coverage allows.
        if params.get("stop") is True:
            self.session_store.set_stop_requested(session_id, True)

        # The action is durably acknowledged, so it is no longer outstanding.
        if continuity is not None:
            self.session_store.clear_issued_action(session_id)

        # Increment shared TS/Python iteration counter (blocker 32)
        iteration = self.session_store.increment_iteration(session_id)

        return {
            "recorded": True,
            "reconciled": reconciled,
            "continuity_sequence": durable_sequence,
            "session_id": session_id,
            "engagement_id": engagement_id,
            "action_id": params.get("action_id", ""),
            "iteration": iteration,
            "structured_observations": structured,
            "observations": self.observation_store.prompt_section(engagement_id),
            "done": False,
        }

    def handle_phase_complete(self, params: dict) -> dict:
        """Receive all findings from a completed phase and determine next capabilities.

        This closes the LLM-driven replanning feedback loop (Phase 1.2). After each
        phase finishes executing, the TypeScript workflow-runner calls this method
        with all accumulated findings. The LLM analyzes them and returns suggested
        capabilities for the next phase.

        Args:
            params: dict with:
                - engagement_id: str — engagement UUID
                - phase: str — the phase that just completed
                - target: str — the assessment target
                - findings: list[dict] — all findings accumulated so far

        Returns:
            dict with:
                - next_capabilities: list[str] — suggested capabilities
                - reasoning: str — LLM reasoning
                - stop: bool — whether to stop the assessment
        """
        engagement_id = params.get("engagement_id", "")
        phase = params.get("phase", "")
        target = params.get("target", "")
        findings = params.get("findings", [])

        if not engagement_id:
            return {
                "next_capabilities": [],
                "reasoning": "No engagement_id provided",
                "stop": True,
            }

        try:
            llm_client = LLMClient()
        except Exception as e:
            logger.debug("Failed to create LLMClient for phase_complete: %s", e)
            return self._fallback_phase_complete(phase, findings)

        if not llm_client.is_available():
            logger.debug("LLM not available for phase_complete — using fallback")
            return self._fallback_phase_complete(phase, findings)

        try:
            from agent.react_agent import ReActAgent

            registry = ToolRegistry()
            agent = _spec_attached(
                ReActAgent(
                    registry,
                    llm_client=llm_client,
                    engagement_id=engagement_id,
                    phase=phase,
                )
            )

            # Bounded like plan generation: an LLM provider that is reachable
            # but never answers used to hold this call for the driver's whole
            # 300s RPC budget after *every* phase. The fallback progression is
            # the honest answer in that case.
            try:
                result = _call_with_deadline(
                    lambda: agent.plan_next_phase(
                        findings=findings,
                        phase=phase,
                        target=target,
                    ),
                    timeout=_PLAN_CALL_TIMEOUT_SECONDS,
                    label="plan_next_phase",
                )
            except _PlannerCallTimeout:
                logger.warning(
                    "Phase-complete analysis exceeded %.0fs — using the "
                    "deterministic progression",
                    _PLAN_CALL_TIMEOUT_SECONDS,
                )
                return self._fallback_phase_complete(phase, findings)

            logger.info(
                "handle_phase_complete for engagement=%s phase=%s: "
                "next_capabilities=%s, stop=%s",
                engagement_id,
                phase,
                result.get("next_capabilities", []),
                result.get("stop", False),
            )

            return result

        except Exception as e:
            logger.warning(
                "handle_phase_complete failed for engagement=%s: %s. Using fallback.",
                engagement_id,
                e,
            )
            return self._fallback_phase_complete(phase, findings)

    def handle_verification_record(self, params: dict) -> dict:
        """Persist a TypeScript browser proof in the Python verification ledger.

        The browser verifier emits a contract-shaped proof; this is the
        authoritative write path. Validation and persistence live in
        ``tools.verification.browser_submission`` so no browser result can
        bypass the catalogue check or write a bare ``passed: true`` claim.
        """
        from tools.verification.browser_submission import persist_browser_proof

        return persist_browser_proof(params or {})

    # ── Phase 7: context and lifecycle surface ────────────────────────────

    def handle_engagement_pre_gate(self, params: dict) -> dict:
        """Read-only pre-gate pass for one engagement (Phase 7).

        Inspects the recorded authorization, prior findings, verification
        attempts and completed journal actions, then reports which proposed
        steps repeat completed work. It performs no active testing and writes
        nothing; ``active_testing_performed`` is always false.
        """
        from runtime.pre_gate import (
            PreGateEvaluation,
            record_pre_gate_evaluation,
            run_pre_gate,
        )

        params = params or {}
        engagement_id = str(params.get("engagement_id") or "")
        if not engagement_id:
            return {"error": "engagement_id is required", "read_only": True}
        steps = params.get("proposed_steps") or params.get("steps") or []
        target = str(params.get("target") or "")
        try:
            report = run_pre_gate(
                engagement_id,
                target=target,
                objective=str(params.get("objective") or ""),
                proposed_steps=steps,
            )
        except ValueError as exc:
            return {"error": str(exc), "read_only": True}
        except Exception as exc:  # noqa: BLE001 — reported, not hidden
            # Phase 11 / P-I: the failure carries the same structured record the
            # orchestrator writes, and is recorded in the audit log. It never
            # becomes an empty ("nothing found") report.
            evaluation = PreGateEvaluation.failed(
                engagement_id,
                operation="mcp.engagement_pre_gate",
                exc=exc,
                target=target,
            )
            record_pre_gate_evaluation(
                engagement_id, evaluation, enforcement_point="mcp.engagement_pre_gate"
            )
            logger.warning("Pre-gate failed for %s: %s", engagement_id, exc)
            return {
                "error": f"pre-gate failed: {exc}",
                "read_only": True,
                "active_testing_performed": False,
                "authorized": False,
                "evaluation": evaluation.to_dict(),
            }
        return report.to_dict()

    def handle_engagement_closeout(self, params: dict) -> dict:
        """Explicit engagement teardown with a durable record (Phase 7).

        Stops this engagement's worker sessions, persists their artifacts
        through the existing AEE finalization, records unresolved actions, and
        finalises engagement state. Never deletes evidence and never re-executes
        an action whose outcome is unknown.
        """
        from runtime.closeout import EngagementCloseout

        params = params or {}
        engagement_id = str(params.get("engagement_id") or "")
        if not engagement_id:
            return {"error": "engagement_id is required"}
        outcome = str(params.get("outcome") or "unknown")
        try:
            result = EngagementCloseout().run(
                engagement_id,
                outcome=outcome,
                reason=str(params.get("reason") or ""),
                run_key=str(params.get("run_key") or "final"),
            )
        except ValueError as exc:
            return {"error": str(exc)}
        except Exception as exc:  # noqa: BLE001
            logger.warning("Closeout failed for %s: %s", engagement_id, exc)
            return {"error": f"closeout failed: {exc}"}
        return result.to_dict()

    def handle_engagement_lifecycle(self, params: dict) -> dict:
        """Lifecycle view for one engagement: closeout state and stale work."""
        from runtime.closeout import (
            EngagementCloseout,
            detect_stale_executions,
        )

        params = params or {}
        engagement_id = str(params.get("engagement_id") or "")
        if not engagement_id:
            return {"error": "engagement_id is required"}
        payload = EngagementCloseout().status(engagement_id)
        if params.get("include_stale"):
            try:
                stale = detect_stale_executions()
            except Exception as exc:  # noqa: BLE001
                stale = []
                payload["stale_unavailable"] = str(exc)
            payload["stale_executions"] = [
                entry.to_dict()
                for entry in stale
                if entry.engagement_id == engagement_id
            ]
        return payload

    def handle_execution_timeline(self, params: dict) -> dict:
        """Read-only chronological reconstruction of an engagement's execution.

        This is inspection, never replay: no tool is dispatched, no command is
        repeated and no outcome is inferred. ``replay_performed`` is always
        false. The JSON document is produced by the same builder the CLI uses.
        """
        from agent.execution_timeline import build_execution_timeline

        params = params or {}
        engagement_id = str(params.get("engagement_id") or "")
        if not engagement_id:
            return {
                "error": "engagement_id is required",
                "read_only": True,
                "replay_performed": False,
            }
        try:
            timeline = build_execution_timeline(engagement_id)
        except ValueError as exc:
            return {
                "error": str(exc),
                "read_only": True,
                "replay_performed": False,
            }
        except Exception as exc:  # noqa: BLE001 - reported, not hidden
            logger.warning("Timeline reconstruction failed for %s: %s", engagement_id, exc)
            return {
                "error": f"timeline reconstruction failed: {exc}",
                "read_only": True,
                "replay_performed": False,
            }
        if str(params.get("format") or "json").lower() == "markdown":
            return {
                "engagement_id": engagement_id,
                "format": "markdown",
                "markdown": timeline.to_markdown(),
                "read_only": True,
                "replay_performed": False,
            }
        return timeline.to_dict()

    def handle_blitz_phase(self, params: dict) -> dict:
        """Run one assessment phase through the adaptive Blitz supervisor.

        The supervisor asks the LLM how the phase should be delegated, validates
        the plan, runs the requested subagents independently (possibly across
        several waves), validates their evidence, and returns a synthesis for the
        main orchestrator. Authorization, scope and the AEE execution boundary are
        the same ones every other tool path uses.

        A degraded result (``degraded: true``) means adaptive orchestration could
        not run; the caller must fall back to the ordinary phase and say so rather
        than reporting a Blitz phase that never happened.
        """
        from agent.blitz.service import run_blitz_phase

        return run_blitz_phase(self, params or {})

    @staticmethod
    def _fallback_phase_complete(phase: str, findings: list | None = None) -> dict:
        """Fallback phase progression when LLM is unavailable.

        Uses deterministic phase-to-capability mapping with awareness of
        HIGH/CRITICAL findings to suggest deeper inspection capabilities.

        NOTE: Returns a ``fallback: true`` flag so the TypeScript executor
        knows this is a degraded (non-LLM) response and can adjust confidence.

        Args:
            phase: The phase that just completed.
            findings: Accumulated findings (used to detect critical results).

        Returns:
            dict with next_capabilities, reasoning, and stop flag.
        """
        findings = findings or []

        # Phase-to-next-capabilities progression map
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
        for f in findings:
            sev = str(f.get("severity", "")).upper()
            if sev in severity_counts:
                severity_counts[sev] += 1

        has_critical = severity_counts["CRITICAL"] > 0 or severity_counts["HIGH"] > 0

        phase_lower = phase.lower().strip() if phase else ""

        phase_map = {
            "recon": ["VULN_SCAN", "AUTH_TEST"],
            "source_analysis": ["VULN_SCAN"],
            "scan": ["DEEP_SCAN", "XSS_DETECTION", "SQLI_DETECTION"],
            "deep_scan": ["POST_EXPLOIT", "EXPLOIT_CHAIN"],
            "repo_scan": ["VULN_SCAN"],
            "analyze": ["REPORT"],
            "report": [],
        }

        next_caps = list(phase_map.get(phase_lower, ["VULN_SCAN"]))

        if has_critical and phase_lower in ("recon", "scan", "deep_scan", "analyze"):
            if "EXPLOIT_CHAIN" not in next_caps:
                next_caps.append("EXPLOIT_CHAIN")
            if "POST_EXPLOIT" not in next_caps:
                next_caps.append("POST_EXPLOIT")

        stop = phase_lower in ("report",) or not next_caps

        return {
            "next_capabilities": next_caps,
            "reasoning": (
                f"Fallback phase progression from '{phase_lower}': "
                f"{severity_counts['CRITICAL']} CRITICAL, {severity_counts['HIGH']} HIGH, "
                f"{severity_counts['MEDIUM']} MEDIUM findings"
            ),
            "stop": stop,
            "fallback": True,  # Signal to TypeScript that this is degraded (non-LLM) response
        }

    # ----- fact-and-intent worker protocol: one intent at a time (A4) -----

    @staticmethod
    def _graph_worker_rpc():
        from database import graph_worker_rpc

        return graph_worker_rpc

    @staticmethod
    def _json_safe(value):
        return json.loads(json.dumps(value, default=str))

    def _record_intent_claim(
        self,
        *,
        engagement_id: str,
        worker_id: str,
        intent: dict,
        package: dict,
    ) -> None:
        """Remember the intent a worker holds so its tool runs can be attributed."""
        goal_node_id = package.get("goal_node_id")
        if goal_node_id is None:
            goal_node_id = (intent.get("payload") or {}).get("goal_node_id")
        self._active_claims[worker_id] = {
            "engagement_id": engagement_id,
            "worker_id": worker_id,
            "intent_node_id": str(intent.get("id", "") or ""),
            "claim_token": str(intent.get("claim_token", "") or ""),
            "goal_node_id": str(goal_node_id) if goal_node_id else "",
        }

    def _clear_intent_claim(
        self, *, worker_id: str | None = None, intent_node_id: str | None = None
    ) -> None:
        """Drop a claim once its intent is complete (or the claim was lost)."""
        if worker_id and worker_id in self._active_claims:
            if not intent_node_id or (
                self._active_claims[worker_id].get("intent_node_id") == intent_node_id
            ):
                self._active_claims.pop(worker_id, None)
            return
        if intent_node_id:
            for wid, claim in list(self._active_claims.items()):
                if claim.get("intent_node_id") == intent_node_id:
                    self._active_claims.pop(wid, None)

    def _claim_for_tool_call(
        self, engagement_id: str | None, worker_id: str | None = None
    ) -> dict | None:
        """The claim a tool call should be attributed to, if it is unambiguous."""
        if worker_id:
            claim = self._active_claims.get(worker_id)
            if claim and (not engagement_id or claim.get("engagement_id") == engagement_id):
                return claim
            return None
        candidates = [
            claim
            for claim in self._active_claims.values()
            if not engagement_id or claim.get("engagement_id") == engagement_id
        ]
        # One live claim = the worker running this call. Several claims in one
        # shared server are ambiguous, so attribute nothing rather than the
        # wrong goal.
        return candidates[0] if len(candidates) == 1 else None

    def _stamp_result_attribution(self, payload: dict, claim: dict | None) -> dict:
        """Stamp a tool result's findings with the caller's claimed goal."""
        if not claim:
            return payload
        from tool_core.goal_attribution import stamp_goal_attribution

        goal_node_id = claim.get("goal_node_id") or ""
        intent_node_id = claim.get("intent_node_id") or ""
        if not goal_node_id and not intent_node_id:
            return payload
        # Direct MCPToolResult dicts keep their payload under meta.data; the
        # cache stores exactly that shape, so a hit is re-attributed the same way.
        for container in (payload.get("data"), (payload.get("meta") or {}).get("data")):
            if not isinstance(container, dict):
                continue
            for key in ("structured", "findings"):
                if isinstance(container.get(key), list):
                    stamp_goal_attribution(
                        container[key],
                        goal_node_id=goal_node_id,
                        intent_node_id=intent_node_id,
                    )
        if isinstance(payload.get("findings"), list):
            stamp_goal_attribution(
                payload["findings"],
                goal_node_id=goal_node_id,
                intent_node_id=intent_node_id,
            )
        return payload

    def handle_graph_claim_intent(self, params: dict) -> dict:
        """Claim exactly one intent for this worker; a worker holds one at a time."""
        engagement_id = str(params.get("engagement_id", "") or "")
        worker_id = str(params.get("worker_id", "") or "")
        if not engagement_id or not worker_id:
            return {"error": "engagement_id and worker_id are required"}
        try:
            dispatcher = self._graph_worker_rpc()
            intent = dispatcher.claim_intent(
                engagement_id,
                worker_id,
                intent_node_id=params.get("intent_node_id") or None,
                lease_seconds=int(params.get("lease_seconds", 90)),
            )
            if intent is None:
                return {"intent": None, "reason": "no_claimable_intent"}
            package = dispatcher.worker_intent_package(
                engagement_id, str(intent["id"])
            )
            self._record_intent_claim(
                engagement_id=engagement_id,
                worker_id=worker_id,
                intent=intent,
                package=package,
            )
            return self._json_safe({"intent": intent, "package": package})
        except Exception as exc:
            logger.warning("graph_claim_intent failed: %s", exc)
            return {"error": str(exc)}

    def handle_graph_heartbeat_intent(self, params: dict) -> dict:
        """Renew a worker's live intent claim; stale tokens are rejected."""
        engagement_id = str(params.get("engagement_id", "") or "")
        intent_node_id = str(params.get("intent_node_id", "") or "")
        claim_token = str(params.get("claim_token", "") or "")
        if not engagement_id or not intent_node_id or not claim_token:
            return {
                "error": "engagement_id, intent_node_id and claim_token are required"
            }
        try:
            node = self._graph_worker_rpc().heartbeat_intent(
                engagement_id,
                intent_node_id,
                claim_token=claim_token,
                lease_seconds=int(params.get("lease_seconds", 90)),
            )
            return self._json_safe({"intent": node})
        except Exception as exc:
            return {"error": str(exc), "code": "CLAIM_LOST"}

    def handle_graph_complete_intent(self, params: dict) -> dict:
        """Conclude one claimed intent with exactly one fact (fact-and-intent explore)."""
        engagement_id = str(params.get("engagement_id", "") or "")
        intent_node_id = str(params.get("intent_node_id", "") or "")
        claim_token = str(params.get("claim_token", "") or "")
        description = str(params.get("fact_description", "") or "")
        if not engagement_id or not intent_node_id or not claim_token:
            return {
                "error": "engagement_id, intent_node_id and claim_token are required"
            }
        try:
            result = self._graph_worker_rpc().complete_intent(
                engagement_id,
                intent_node_id,
                claim_token=claim_token,
                fact_description=description,
            )
            # The work is done, so later tool calls must not be attributed to it.
            self._clear_intent_claim(
                worker_id=params.get("worker_id") or None,
                intent_node_id=intent_node_id,
            )
            return self._json_safe(result)
        except Exception as exc:
            return {"error": str(exc), "code": "CLAIM_LOST"}

    def handle_graph_report_trace(self, params: dict) -> dict:
        """Store a redacted trace summary another worker may reuse."""
        engagement_id = str(params.get("engagement_id", "") or "")
        summary = str(params.get("summary", "") or "")
        if not engagement_id or not summary:
            return {"error": "engagement_id and summary are required"}
        try:
            trace = self._graph_worker_rpc().report_trace(
                engagement_id,
                summary,
                intent_node_id=params.get("intent_node_id") or None,
                worker_id=params.get("worker_id") or None,
                tool=params.get("tool") or None,
                payload=params.get("payload") or {},
            )
            return self._json_safe({"trace": trace})
        except Exception as exc:
            return {"error": str(exc)}

    def handle_graph_search_traces(self, params: dict) -> dict:
        """Search this engagement's untrusted trace summaries."""
        engagement_id = str(params.get("engagement_id", "") or "")
        if not engagement_id:
            return {"error": "engagement_id is required"}
        try:
            traces = self._graph_worker_rpc().search_traces(
                engagement_id,
                query=params.get("query") or None,
                intent_node_id=params.get("intent_node_id") or None,
                limit=int(params.get("limit", 20)),
            )
            return self._json_safe({"traces": traces})
        except Exception as exc:
            return {"error": str(exc)}

    def handle_graph_record_action(self, params: dict) -> dict:
        """Record one action/result idempotently; a replay returns the original."""
        engagement_id = str(params.get("engagement_id", "") or "")
        action_id = str(params.get("action_id", "") or "")
        if not engagement_id or not action_id:
            return {"error": "engagement_id and action_id are required"}
        try:
            result = self._graph_worker_rpc().record_action(
                engagement_id,
                action_id,
                intent_node_id=params.get("intent_node_id") or None,
                worker_id=params.get("worker_id") or None,
                tool=params.get("tool") or None,
                canonical_arguments=params.get("canonical_arguments") or {},
                outcome=params.get("outcome") or "completed",
                result=params.get("result") or {},
            )
            return self._json_safe(result)
        except Exception as exc:
            return {"error": str(exc)}

    # ----- typed worker task protocol (bootstrap / reason / explore) -----

    @staticmethod
    def _task_request(method: str, params: Any) -> dict:
        """Validate and run one typed ``task_*`` request (see control_plane)."""
        from control_plane.task_service import dispatch_task_request

        return dispatch_task_request(method, params or {})

    def handle_task_bootstrap(self, params: dict) -> dict:
        """Run one bounded bootstrap job; the dispatcher commits the result."""
        return self._task_request("task_bootstrap", params)

    def handle_task_reason(self, params: dict) -> dict:
        """Run one bounded reason job; the dispatcher validates and commits it."""
        return self._task_request("task_reason", params)

    def handle_task_explore(self, params: dict) -> dict:
        """Run one claimed-intent explore job; the dispatcher writes the fact."""
        return self._task_request("task_explore", params)

    def handle_task_generate_subtasks(self, params: dict) -> dict:
        """Validate a proposed subtask plan; the dispatcher persists it."""
        return self._task_request("task_generate_subtasks", params)

    def handle_task_refine_subtasks(self, params: dict) -> dict:
        """Validate proposed refiner operations; the dispatcher applies them."""
        return self._task_request("task_refine_subtasks", params)

    def handle_task_progress(self, params: dict) -> dict:
        """Accept one progress event; it is not a durable graph write."""
        return self._task_request("task_progress", params)

    def handle_task_cancel(self, params: dict) -> dict:
        """Acknowledge a cancel request; the dispatcher owns cancellation."""
        return self._task_request("task_cancel", params)

    @staticmethod
    def _build_attack_graph(
        engagement_id: str,
        params_findings: list | None = None,
    ) -> tuple[Any, int, list]:
        """Build and populate an AttackGraph from findings.

        Shared helper used by both handle_get_attack_graph and
        handle_get_attack_graph_snapshot to avoid duplicate graph-building
        logic.

        Args:
            engagement_id: Engagement UUID
            params_findings: Optional pre-loaded findings from params.
                             If None or empty, reads from the database.

        Returns:
            tuple of (graph, skipped_count, raw_findings)
        """
        from attack_graph import AttackGraph

        graph = AttackGraph(engagement_id)
        findings = params_findings or []

        # Load from database if no findings provided
        if not findings:
            try:
                from database.repositories.finding_repository import FindingRepository
                repo = FindingRepository()
                findings, _ = repo.get_findings_by_engagement(engagement_id, limit=5000)
            except Exception as e:
                logger.debug("Could not load findings for attack graph: %s", e)

        # Build the graph from findings
        skipped_count = 0
        for raw_finding in findings:
            if isinstance(raw_finding, dict):
                from models.finding import VulnerabilityFinding
                try:
                    finding = VulnerabilityFinding(
                        type=raw_finding.get("type", "UNKNOWN"),
                        severity=raw_finding.get("severity", "INFO"),
                        endpoint=raw_finding.get("endpoint", ""),
                        evidence=raw_finding.get("evidence", {}),
                        source_tool=raw_finding.get("source_tool", ""),
                        confidence=raw_finding.get("confidence", 0.5),
                        cvss_score=raw_finding.get("cvss_score"),
                        repro_steps=None,
                        owasp_category=None,
                        cwe_id=None,
                        evidence_strength=None,
                        tool_agreement_level=None,
                        fp_likelihood=None,
                        discovered_at=None,
                        engagement_id=None,
                    )
                    graph.add_finding(finding)
                except Exception as e:
                    logger.debug("Skipping invalid finding in attack graph: %s", e)
                    skipped_count += 1
            else:
                skipped_count += 1

        return graph, skipped_count, findings

    def handle_get_attack_graph(self, params: dict) -> dict:
        """Return the attack graph chains and highest-risk paths for an engagement.

        Reads findings from the engagement database, builds an AttackGraph,
        detects vulnerability chains, and returns structured chain data that
        the TypeScript planner can use to insert exploitation phases.

        Args:
            params: dict with:
                - engagement_id: str — engagement UUID
                - findings: list[dict] — optional pre-loaded findings (if not
                  provided, reads from database)

        Returns:
            dict with:
                - chains: list[dict] — detected attack chains with risk scores
                - paths: list[dict] — highest-risk attack paths
                - chain_plans: list[dict] — ordered exploitation phase plans
        """
        engagement_id = params.get("engagement_id", "")
        if not engagement_id:
            return {"error": "engagement_id is required", "chains": [], "paths": [], "chain_plans": []}

        from attack_composition import generate_plan_from_graph

        # The graph is built from the engagement store. When that store is not
        # reachable this is an advisory lookup, so it must not hold the driver's
        # RPC open for minutes after every phase: report an empty graph and let
        # the run continue (the caller already treats the call as non-blocking).
        try:
            graph, skipped_count, findings = _call_with_deadline(
                lambda: self._build_attack_graph(
                    engagement_id,
                    params.get("findings"),
                ),
                timeout=_ATTACK_GRAPH_TIMEOUT_SECONDS,
                label="build_attack_graph",
            )
        except _PlannerCallTimeout:
            logger.warning(
                "Attack graph build exceeded %.0fs — returning an empty graph",
                _ATTACK_GRAPH_TIMEOUT_SECONDS,
            )
            return {
                "error": "attack graph unavailable: data store did not answer in time",
                "chains": [],
                "paths": [],
                "chain_plans": [],
            }

        # Get highest risk paths and chain plans
        chains = graph.find_chains()
        high_risk_paths = graph.get_highest_risk_paths(limit=10)
        chain_plans = generate_plan_from_graph(graph)

        # Blocker 18: Report how many findings were skipped so silent data loss is visible
        if skipped_count > 0:
            logger.warning(
                "Attack graph: %d finding(s) were skipped due to invalid format — "
                "findings may be incomplete.",
                skipped_count,
            )

        # Serialize chains to JSON-safe format
        serialized_chains = []
        for chain in chains:
            prereq_node = chain.get("prereq_node")
            chain_node = chain.get("chain_node")
            serialized_chains.append({
                "chain_id": chain.get("chain_id", ""),
                "name": chain.get("name", ""),
                "severity": chain.get("severity", "MEDIUM"),
                "correlation_factor": chain.get("correlation_factor", 1.0),
                "prerequisite_type": prereq_node.data.get("type", "") if prereq_node else "",
                "chain_type": chain_node.data.get("type", "") if chain_node else "",
                "description": chain.get("description", ""),
            })

        # get_highest_risk_paths() embeds raw Path objects under "path" —
        # not JSON-serializable. Drop the key (risk_score + nodes carry the
        # data the TS side consumes) so the strict transport serializer
        # doesn't reject the whole response with -32603.
        serialized_paths = [
            {
                "risk_score": p.get("risk_score"),
                "nodes": p.get("nodes", []),
            }
            for p in high_risk_paths
        ]

        return {
            "chains": serialized_chains,
            "paths": serialized_paths,
            "chain_plans": chain_plans,
        }

    def handle_get_attack_graph_snapshot(self, params: dict) -> dict:
        """Return the full attack graph snapshot for the frontend visualizer.

        Builds an AttackGraph from engagement findings, computes risk scores
        and chain metadata, and returns the complete `to_snapshot_dict()`
        output enriched with chain IDs and names for interactive visualization.

        Args:
            params: dict with:
                - engagement_id: str — engagement UUID
                - findings: list[dict] — optional pre-loaded findings

        Returns:
            dict with:
                - paths: list[dict] — serialized attack paths with nodes, edges, risk
                - metadata: dict — summary statistics (totalPaths, totalFindings,
                  highestRiskScore, chainsDetected)
        """
        engagement_id = params.get("engagement_id", "")
        if not engagement_id:
            return {
                "paths": [],
                "metadata": {
                    "totalPaths": 0,
                    "totalFindings": 0,
                    "highestRiskScore": 0,
                    "chainsDetected": 0,
                },
            }

        from attack_graph_db import AttackGraphRepository

        # Try loading from repository first (persisted graph)
        try:
            repo = AttackGraphRepository()
            graph = repo.load_graph(engagement_id)
        except Exception as e:
            logger.debug("Could not load persisted graph for %s: %s", engagement_id, e)
            graph = None

        # Load persisted chain_exploit_script data from DB if available
        chain_scripts: dict[str, Any] = {}
        try:
            import json as _json
            conn = None
            cursor = None
            try:
                from database.connection import get_db
                conn = get_db().get_connection()
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT id, path_nodes, chain_exploit_script FROM attack_paths "
                    "WHERE engagement_id = %s AND chain_exploit_script IS NOT NULL",
                    (engagement_id,),
                )
                for row in cursor.fetchall():
                    old_path_id, old_path_nodes_json, script = row
                    if script:
                        try:
                            old_nodes = (
                                _json.loads(old_path_nodes_json)
                                if isinstance(old_path_nodes_json, str)
                                else old_path_nodes_json
                            )
                            node_types = tuple(
                                n.get("data", {}).get("type", "")
                                for n in (old_nodes.get("nodes") or [])
                            )
                            # Parse script if it's a JSON string
                            if isinstance(script, str):
                                try:
                                    script = _json.loads(script)
                                except (_json.JSONDecodeError, TypeError):
                                    pass
                            chain_scripts[str(node_types)] = script
                        except (_json.JSONDecodeError, AttributeError, TypeError):
                            pass
            except Exception as e:
                logger.debug("Could not load chain_exploit_script data: %s", e)
            finally:
                if cursor:
                    cursor.close()
                if conn:
                    try:
                        get_db().release_connection(conn)
                    except Exception:
                        pass
        except Exception as e:
            logger.debug("Failed to query chain_exploit_script for %s: %s", engagement_id, e)

        if graph is None:
            # Build fresh from findings using the shared helper
            graph, _, _ = self._build_attack_graph(
                engagement_id,
                params.get("findings"),
            )

        # Get snapshot and enrich with chain metadata
        snapshot = graph.to_snapshot_dict()
        chains = graph.find_chains()

        # Enrich paths with chain IDs, names, and exploit scripts
        for path_data in snapshot.get("paths", []):
            for chain in chains:
                prereq_type = chain["prereq_node"].data.get("type", "")
                chain_type = chain["chain_node"].data.get("type", "")
                path_types = [
                    n.get("data", {}).get("type", "")
                    for n in path_data.get("nodes", [])
                    if n.get("type") == "vulnerability"
                ]
                if prereq_type in path_types and chain_type in path_types:
                    path_data["chain_id"] = chain["chain_id"]
                    path_data["chain_name"] = chain["name"]
                    break

            # Attach chain_exploit_script if available
            # Fingerprint MUST match the DB-side convention (see loader above
            # and attack_graph_db.py): ALL node types in path order — not just
            # vulnerability nodes. Filtering here previously produced tuples
            # that never matched the stored keys, silently dropping scripts
            # from every path in the visualizer.
            if path_data.get("chain_id"):
                node_types = tuple(
                    n.get("data", {}).get("type", "")
                    for n in path_data.get("nodes", [])
                )
                if str(node_types) in chain_scripts:
                    path_data["chain_exploit_script"] = chain_scripts[str(node_types)]

        # Compute metadata
        all_nodes = set()
        for p in snapshot.get("paths", []):
            for n in p.get("nodes", []):
                all_nodes.add(n.get("id", ""))

        risk_scores = [
            p.get("risk_score", 0)
            for p in snapshot.get("paths", [])
            if p.get("risk_score") is not None
        ]

        return {
            "paths": snapshot.get("paths", []),
            "metadata": {
                "totalPaths": len(snapshot.get("paths", [])),
                "totalFindings": len(all_nodes),
                "highestRiskScore": max(risk_scores) if risk_scores else 0,
                "chainsDetected": len(chains),
            },
        }


# Global MCP server instance
_mcp_server: MCPServer | None = None
_mcp_server_lock = threading.Lock()


def get_mcp_server() -> MCPServer:
    """Get the singleton MCP server instance."""
    global _mcp_server
    if _mcp_server is None:
        with _mcp_server_lock:
            if _mcp_server is None:
                _mcp_server = MCPServer()
    return _mcp_server


def main():
    """Entry point for stdio JSON-RPC transport mode."""
    # Set up tracing on-demand when the MCP server is actually used,
    # not at import time. This avoids a redundant OpenTelemetry setup
    # when both celery_app.py and mcp_server.py are imported in the
    # same process (e.g. orchestrator importing get_mcp_server).
    # The setup is idempotent — if celery_app already initialized it,
    # this call is a no-op.
    from tracing import setup_tracing
    from utils.logging_utils import setup_logging as setup_redaction

    setup_tracing()
    setup_redaction()

    logging.basicConfig(
        level=logging.INFO,
        stream=sys.stderr,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    from mcp_transport import MCPTransport, create_ping_handler

    server = get_mcp_server()
    transport = MCPTransport()

    transport.register("ping", create_ping_handler())

    def handle_list_tools(params: dict) -> dict:
        return {"tools": server.get_tools()}

    def handle_call_tool(params: dict) -> dict:
        name = params.get("name", "")
        arguments = params.get("arguments", {})
        timeout = params.get("timeout")
        cache_mode = params.get("cache_mode")
        engagement_id = str(params.get("engagement_id") or "").strip()
        worker_id = params.get("worker_id", "")
        phase_name = str(params.get("phase") or "").strip()
        phase_capability = str(params.get("capability") or "").strip()
        # Preserve the existing unknown/disabled tool result before the binding
        # refusal, so a bad name is still reported as an unknown tool.
        from aee.mcp_api import AEE_TOOL_NAMES

        tool_def = server.get_tool(name)
        if name not in AEE_TOOL_NAMES and (
            tool_def is None or getattr(tool_def, "disabled_reason", None)
        ):
            return server.call_tool(
                name,
                arguments,
                timeout,
                cache_mode,
                engagement_id=engagement_id,
            )
        if not engagement_id:
            message = (
                f"Refusing to call tool '{name}' without an engagement_id. "
                "Start an assessment with /assess, /recon, or /blitz and call "
                "tools under its engagement."
            )
            return {
                "content": [{"type": "text", "text": message}],
                "isError": True,
                "meta": {"tool": name, "success": False},
            }
        # Stage 3 dispatch correlation: the driver passes the action id it was
        # issued. Recording "this action actually started" here is what lets a
        # recovery tell a selected-but-never-dispatched action from an
        # interrupted one, which is the difference between "retry" and
        # "reconcile before retry".
        action_id = str(params.get("action_id") or "")
        task_id = str(params.get("task_id") or params.get("taskId") or "")
        continuity_id = str(params.get("continuity_id") or params.get("continuityId") or "")
        continuity = None
        dispatched = None
        if engagement_id and action_id:
            try:
                from agent.continuity_compactor import get_snapshot_store
                from agent.continuity_repository import get_continuity_journal
                from agent.continuity_session import (
                    ContinuitySession,
                    IssuedAction,
                    resolve_identity,
                )

                identity = resolve_identity(engagement_id, continuity_id)
                continuity = ContinuitySession(
                    identity, get_continuity_journal(), get_snapshot_store()
                )
                dispatched = IssuedAction(
                    action_id=action_id,
                    tool=name,
                    arguments=arguments if isinstance(arguments, dict) else {},
                    plan_id=str(params.get("plan_id") or ""),
                    step_index=int(params.get("step_index") or 0),
                    provenance="dispatch",
                )
                continuity.record_tool_started(dispatched)
            except Exception as exc:
                # "Persist before dispatch" is a guarantee, not a preference: if
                # the start cannot be written, a recovery could not tell whether
                # this tool ran at all. Refuse to run it.
                logger.error(
                    "Refusing dispatch of action %s: could not record tool_started: %s",
                    action_id,
                    exc,
                )
                return {
                    "content": [
                        {
                            "type": "text",
                            "text": (
                                "Could not durably record the start of action "
                                f"{action_id}: {exc}. The tool was not executed."
                            ),
                        }
                    ],
                    "isError": True,
                    "meta": {"tool": name, "success": False, "not_dispatched": True},
                }

        # Create ScopeValidator when engagement_id is provided
        # This ensures target validation against authorized scope even
        # when call_tool is invoked directly via MCP transport.
        _scope_validator = None
        if engagement_id:
            try:
                _scope_validator = scope_validator_for_engagement(engagement_id)
            except Exception as exc:
                # The authorization boundary failed. Running the tool anyway
                # would be an unvalidated scan, which is the one outcome this
                # path must never produce.
                logger.error(
                    "Refusing tool '%s': could not resolve authorization for "
                    "engagement %s: %s",
                    name,
                    engagement_id,
                    exc,
                )
                return {
                    "content": [
                        {
                            "type": "text",
                            "text": (
                                "Authorization could not be resolved for engagement "
                                f"{engagement_id}: {exc}"
                            ),
                        }
                    ],
                    "isError": True,
                    "meta": {"tool": name, "success": False},
                }

        result = server.call_tool(
            name,
            arguments,
            timeout,
            cache_mode,
            engagement_id=engagement_id,
            scope_validator=_scope_validator,
            worker_id=worker_id or None,
            task_id=task_id or None,
        )
        if continuity is not None and dispatched is not None:
            try:
                failed = bool(
                    isinstance(result, dict)
                    and (result.get("error") or result.get("isError"))
                )
                meta = result.get("meta") if isinstance(result, dict) else {}
                data = (meta or {}).get("data") if isinstance(meta, dict) else {}
                data = data if isinstance(data, dict) else {}
                continuity.record_tool_completed(
                    action_id=action_id,
                    tool=name,
                    success=not failed,
                    summary=(
                        str(result.get("error") or "")[:300]
                        if failed
                        else "dispatch completed"
                    ),
                    outcome="failed" if failed else "",
                    duration_ms=(
                        int(data["duration_ms"])
                        if isinstance(data.get("duration_ms"), (int, float))
                        else None
                    ),
                    exit_code=(
                        int(data["exit_code"])
                        if isinstance(data.get("exit_code"), int)
                        and not isinstance(data.get("exit_code"), bool)
                        else None
                    ),
                    timed_out=data.get("status") == "timed_out",
                    error=str(result.get("error") or "")[:4000] if failed else "",
                    evidence_refs=(
                        data.get("artifact_refs")
                        if isinstance(data.get("artifact_refs"), list)
                        else None
                    ),
                    execution_id=str(data.get("execution_id") or ""),
                )
                try:
                    continuity.maybe_compact()
                except Exception as compact_exc:  # noqa: BLE001
                    logger.warning(
                        "Action %s: continuity compaction failed: %s",
                        action_id,
                        compact_exc,
                    )
            except Exception as exc:
                logger.error(
                    "Action %s ran but its completion could not be recorded: %s",
                    action_id,
                    exc,
                )
                if isinstance(result, dict):
                    meta = dict(result.get("meta") or {})
                    meta["durability_uncertain"] = True
                    meta["durability_error"] = str(exc)[:300]
                    result["meta"] = meta

        # ── Deterministic phase SPEC learning (strict rule) ──
        # Only the driver's deterministic phase executor sends a phase and no
        # action id. The hybrid ReAct loop learns in its own observe path, so
        # this must not run for it (that would double-submit). Strictness lives
        # in spec.deterministic: a verified canonical proof attributed to this
        # exact tool, with no diagnostic rows for clean/unverified tool runs.
        if engagement_id and phase_name and not action_id:
            try:
                from spec.deterministic import (
                    record_deterministic_step,
                    submit_deterministic_outcome,
                )

                meta = result.get("meta") if isinstance(result, dict) else {}
                meta = meta if isinstance(meta, dict) else {}
                data = meta.get("data") if isinstance(meta, dict) else {}
                data = data if isinstance(data, dict) else {}
                structured = data.get("structured")
                findings = (
                    structured if isinstance(structured, list) else []
                )
                text = ""
                try:
                    text = str(result["content"][0]["text"] or "")
                except Exception:  # noqa: BLE001 - output is optional
                    text = ""
                if meta.get("success"):
                    record_deterministic_step(
                        engagement_id,
                        phase_name,
                        name,
                        arguments if isinstance(arguments, dict) else {},
                        findings,
                        text,
                    )
                    recorded = submit_deterministic_outcome(
                        engagement_id,
                        phase_name,
                        name,
                        findings,
                        text,
                        phase_capability,
                    )
                    if recorded:
                        logger.info(
                            "Session %s: deterministic phase %s learned a "
                            "verified %s outcome",
                            engagement_id,
                            phase_name,
                            name,
                        )
            except Exception as exc:  # noqa: BLE001 - learning is off the critical path
                logger.debug("deterministic SPEC learning failed: %s", exc)
        return result

    transport.register("list_tools", handle_list_tools)
    transport.register("call_tool", handle_call_tool)

    # ── Standard MCP protocol surface (F-11) ───────────────────────────────
    # Third-party MCP clients speak the standard lifecycle (initialize,
    # notifications/initialized, tools/list, tools/call). The custom bridge
    # methods above stay registered as an explicit compatibility adapter so
    # existing Argus clients keep working unchanged.
    from mcp_transport import INVALID_PARAMS, JSONRPCError

    SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")

    def handle_mcp_initialize(params):
        params = params if isinstance(params, dict) else {}
        requested = str(params.get("protocolVersion") or "").strip()
        version = (
            requested
            if requested in SUPPORTED_PROTOCOL_VERSIONS
            else SUPPORTED_PROTOCOL_VERSIONS[0]
        )
        return {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "argus", "version": "1.0.0"},
        }

    def _standard_input_schema(entry):
        if isinstance(entry, dict):
            for key in ("inputSchema", "input_schema"):
                schema = entry.get(key)
                if isinstance(schema, dict) and schema.get("type") == "object":
                    return schema
            params = entry.get("parameters") or []
        else:
            for key in ("input_schema", "inputSchema"):
                schema = getattr(entry, key, None)
                if isinstance(schema, dict):
                    return schema
            params = getattr(entry, "parameters", None) or []
        properties = {}
        required = []
        for param in params:
            if isinstance(param, dict):
                pname = str(param.get("name") or "")
                ptype = str(param.get("type") or "string")
                pdesc = str(param.get("description") or "")
                is_required = bool(param.get("required"))
                penum = param.get("enum")
            else:
                pname = str(getattr(param, "name", "") or "")
                raw_type = getattr(param, "type", "string")
                ptype = str(getattr(raw_type, "value", raw_type) or "string")
                pdesc = str(getattr(param, "description", "") or "")
                is_required = bool(getattr(param, "required", False))
                penum = getattr(param, "enum", None)
            if not pname:
                continue
            prop = {"type": ptype if ptype in ("string", "number", "integer", "boolean", "array", "object") else "string"}
            if pdesc:
                prop["description"] = pdesc
            if penum:
                prop["enum"] = list(penum)
            properties[pname] = prop
            if is_required:
                required.append(pname)
        return {"type": "object", "properties": properties, "required": required}

    def handle_mcp_list_tools(params):
        del params
        standard = []
        for entry in server.get_tools():
            name = entry.get("name") if isinstance(entry, dict) else getattr(entry, "name", "")
            description = (
                entry.get("description", "")
                if isinstance(entry, dict)
                else getattr(entry, "description", "")
            )
            # Unavailable or disabled tools are not advertised to standard MCP
            # clients: a model must not select a tool that cannot run (F-10).
            # The worker's own registry still lists them with their flags so
            # the planner can plan around a capability gap.
            if isinstance(entry, dict) and (
                entry.get("disabled") is True
                or entry.get("available") is False
                or entry.get("pipeline_step") is True
            ):
                continue
            standard.append(
                {
                    "name": name,
                    "description": str(description or ""),
                    "inputSchema": _standard_input_schema(entry),
                }
            )
        return {"tools": standard}

    def handle_mcp_call_tool(params):
        payload = dict(params or {})
        name = payload.get("name")
        arguments = payload.get("arguments", {})
        if not isinstance(name, str) or not name.strip():
            raise JSONRPCError(INVALID_PARAMS, "tools/call requires a tool name")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise JSONRPCError(INVALID_PARAMS, "tools/call arguments must be an object")
        payload["arguments"] = arguments
        result = handle_call_tool(payload)
        if isinstance(result, dict):
            # MCP 2025-06-18 structured content: mirror the bridge's structured
            # data so standard clients can read it without parsing text.
            meta = result.get("meta")
            if isinstance(meta, dict) and isinstance(meta.get("data"), dict) and meta["data"]:
                result = dict(result)
                result["structuredContent"] = meta["data"]
            return result
        # A handler that returns a non-MCP-shaped value failed the protocol
        # contract; the fallback must not report it as a success (F-11).
        return {
            "content": [
                {
                    "type": "text",
                    "text": result if isinstance(result, str) else json.dumps(result, default=str),
                }
            ],
            "isError": True,
        }

    def handle_mcp_initialized_notification(params):
        del params
        logger.debug("MCP client initialized notification received")
        return None

    transport.register("initialize", handle_mcp_initialize)
    transport.register("notifications/initialized", handle_mcp_initialized_notification)
    transport.register("tools/list", handle_mcp_list_tools)
    transport.register("tools/call", handle_mcp_call_tool)

    # Structured AEE capabilities: request/execute/inspect/collect/finalize.
    # Registered as first-class methods in addition to the call_tool route.
    # Each handler goes through handle_call_tool, so the engagement binding and
    # the policy gate apply to this surface exactly as they do to tools/call.
    from aee.mcp_api import AEE_TOOL_NAMES

    def _aee_transport_handler(tool_name: str):
        def handle(params: dict) -> dict:
            return handle_call_tool(
                {"name": tool_name, "arguments": params or {}}
            )

        return handle

    for aee_name in AEE_TOOL_NAMES:
        transport.register(aee_name, _aee_transport_handler(aee_name))

    def handle_agent_init(params):
        return server.handle_agent_init(params)

    def handle_agent_next(params):
        return server.handle_agent_next(params)

    def handle_agent_observe(params):
        return server.handle_agent_observe(params)

    transport.register("agent_init", handle_agent_init)
    transport.register("agent_next", handle_agent_next)
    transport.register("agent_observe", handle_agent_observe)

    def handle_execution_timeline(params):
        return server.handle_execution_timeline(params)

    transport.register("execution_timeline", handle_execution_timeline)

    def handle_graph_claim_intent(params):
        return server.handle_graph_claim_intent(params)

    def handle_graph_heartbeat_intent(params):
        return server.handle_graph_heartbeat_intent(params)

    def handle_graph_complete_intent(params):
        return server.handle_graph_complete_intent(params)

    def handle_graph_report_trace(params):
        return server.handle_graph_report_trace(params)

    def handle_graph_search_traces(params):
        return server.handle_graph_search_traces(params)

    def handle_graph_record_action(params):
        return server.handle_graph_record_action(params)

    transport.register("graph_claim_intent", handle_graph_claim_intent)
    transport.register("graph_heartbeat_intent", handle_graph_heartbeat_intent)
    transport.register("graph_complete_intent", handle_graph_complete_intent)
    transport.register("graph_report_trace", handle_graph_report_trace)
    transport.register("graph_search_traces", handle_graph_search_traces)
    transport.register("graph_record_action", handle_graph_record_action)

    def handle_task_bootstrap(params):
        return server.handle_task_bootstrap(params)

    def handle_task_reason(params):
        return server.handle_task_reason(params)

    def handle_task_explore(params):
        return server.handle_task_explore(params)

    def handle_task_generate_subtasks(params):
        return server.handle_task_generate_subtasks(params)

    def handle_task_refine_subtasks(params):
        return server.handle_task_refine_subtasks(params)

    def handle_task_progress(params):
        return server.handle_task_progress(params)

    def handle_task_cancel(params):
        return server.handle_task_cancel(params)

    transport.register("task_bootstrap", handle_task_bootstrap)
    transport.register("task_reason", handle_task_reason)
    transport.register("task_explore", handle_task_explore)
    transport.register("task_generate_subtasks", handle_task_generate_subtasks)
    transport.register("task_refine_subtasks", handle_task_refine_subtasks)
    transport.register("task_progress", handle_task_progress)
    transport.register("task_cancel", handle_task_cancel)

    def handle_get_attack_graph(params):
        return server.handle_get_attack_graph(params)

    transport.register("get_attack_graph", handle_get_attack_graph)

    def handle_get_attack_graph_snapshot(params):
        return server.handle_get_attack_graph_snapshot(params)

    transport.register("get_attack_graph_snapshot", handle_get_attack_graph_snapshot)

    def handle_phase_complete(params):
        return server.handle_phase_complete(params)

    transport.register("phase_complete", handle_phase_complete)

    def handle_verification_record(params):
        return server.handle_verification_record(params)

    transport.register("verification_record", handle_verification_record)

    def handle_blitz_phase(params):
        return server.handle_blitz_phase(params)

    transport.register("blitz_phase", handle_blitz_phase)

    # ── Phase 7: context and lifecycle methods ──
    def handle_engagement_pre_gate(params):
        return server.handle_engagement_pre_gate(params)

    def handle_engagement_closeout(params):
        return server.handle_engagement_closeout(params)

    def handle_engagement_lifecycle(params):
        return server.handle_engagement_lifecycle(params)

    transport.register("engagement_pre_gate", handle_engagement_pre_gate)
    transport.register("engagement_closeout", handle_engagement_closeout)
    transport.register("engagement_lifecycle", handle_engagement_lifecycle)

    # ── Phase 4.1.4: Checkpoint MCP handler ──
    def handle_agent_budget(params):
        return server.handle_agent_budget(params)

    transport.register("agent_budget", handle_agent_budget)

    def handle_get_checkpoint(params):
        """Return completed tool list for a given phase (Phase 4.1.4)."""
        engagement_id = params.get("engagement_id", "")
        phase = params.get("phase", "")
        if not engagement_id or not phase:
            return {"error": "engagement_id and phase are required"}
        try:
            from checkpoint_manager import CheckpointManager
            mgr = CheckpointManager()
            completed = mgr.get_completed_tools(engagement_id, phase)
            return {"completed_tools": completed}
        except Exception as e:
            logger.warning("get_checkpoint failed: %s", e)
            return {"completed_tools": [], "error": str(e)}

    transport.register("get_checkpoint", handle_get_checkpoint)

    # ── Phase 4.4.2: Distributed lock MCP handlers ──
    # Singleton lock instance so acquire and release share the same worker_id.
    # Creating separate DistributedLock instances would generate different
    # worker_ids, causing release() to fail the ownership check.
    _lock_instance = None

    def _get_lock():
        nonlocal _lock_instance
        if _lock_instance is None:
            from distributed_lock import DistributedLock
            redis_url = os.getenv("REDIS_URL", "redis://localhost:6379")
            _lock_instance = DistributedLock(redis_url)
        return _lock_instance

    def handle_acquire_lock(params):
        """Acquire a distributed lock for an engagement (Phase 4.4.2)."""
        engagement_id = params.get("engagement_id", "")
        if not engagement_id:
            return {"error": "engagement_id is required"}
        try:
            lock = _get_lock()
            acquired = lock.acquire(engagement_id)
            return {"acquired": acquired}
        except Exception as e:
            logger.warning("acquire_lock failed for %s: %s", engagement_id, e)
            return {"acquired": False, "error": str(e)}

    def handle_release_lock(params):
        """Release a distributed lock for an engagement (Phase 4.4.2)."""
        engagement_id = params.get("engagement_id", "")
        if not engagement_id:
            return {"error": "engagement_id is required"}
        try:
            lock = _get_lock()
            released = lock.release(engagement_id)
            return {"released": released}
        except Exception as e:
            logger.warning("release_lock failed for %s: %s", engagement_id, e)
            return {"released": False, "error": str(e)}

    transport.register("acquire_lock", handle_acquire_lock)
    transport.register("release_lock", handle_release_lock)

    # ── Phase 4.5.7: Cancel signal for ReActAgent (@opencode → Python) ──
    def handle_cancel(params):
        """Signal the ReActAgent to stop for a given engagement/phase (blocker 38).

        Called from TypeScript when the executor decides to halt mid-phase.
        Uses AgentSessionStore.cancel() to set the _cancelled flag on the
        session, which the ReActAgent loop checks on each iteration.
        """
        engagement_id = params.get("engagement_id", "")
        session_id = params.get("session_id", "")
        if not engagement_id:
            return {"cancelled": False, "error": "engagement_id is required"}
        try:
            cancelled = False
            # Blitz subagents are not ReAct sessions, so the engagement-level
            # cancel signal reaches them through their own cooperative flag.
            try:
                from agent.blitz.service import request_blitz_cancel

                request_blitz_cancel(engagement_id)
            except Exception as exc:  # noqa: BLE001 — cancellation is best effort
                logger.debug("Blitz cancel signal failed: %s", exc)
            if session_id:
                cancelled = server.session_store.cancel(session_id)
            elif engagement_id:
                # Cancel ALL sessions for this engagement
                logger.info(
                    "Cancelling all sessions for engagement %s",
                    engagement_id,
                )
                # AgentSessionStore has no get-by-engagement method, but
                # iterating sessions under lock would be expensive.
                # For now, session_id is always provided by the caller.
                pass
            logger.info(
                "Cancel signal sent for session %s (engagement %s): cancelled=%s",
                session_id,
                engagement_id,
                cancelled,
            )
            return {"cancelled": cancelled}
        except Exception as e:
            logger.warning("Cancel failed for %s/%s: %s", engagement_id, session_id, e)
            return {"cancelled": False, "error": str(e)}

    transport.register("cancel", handle_cancel)

    # ── Gap 8.3: Log startup health diagnostics ──
    # Run in a background daemon thread so it doesn't block the transport
    # from starting. The health check is slow (~8-10s) due to Celery ping
    # and preflight checks that scan for tools on PATH.
    from health_server import log_startup_health, start_health_server_from_env

    def _run_health_check():
        try:
            health = log_startup_health()
            if health["status"] == "degraded":
                logger.warning(
                    "Startup health: DEGRADED — %d/%d tools available, LLM=%s, Celery=%s",
                    health["tools"]["available"],
                    health["tools"]["total"],
                    health["llm_available"],
                    health["celery_worker"]["alive"],
                )
            else:
                logger.info("Startup health: OK")
        except Exception:
            logger.debug("Startup health diagnostics failed", exc_info=True)

    _health_thread = threading.Thread(target=_run_health_check, daemon=True)
    _health_thread.start()

    # ── Phase 5.1: Start health/metrics HTTP server (blocker 57) ──
    # Runs on a daemon thread so it doesn't block stdio transport shutdown.
    # Configurable via ARGUS_METRICS_PORT (default 9090) and
    # ARGUS_METRICS_HOST (default 127.0.0.1).
    # Set ARGUS_METRICS_PORT=0 or empty to disable.
    start_health_server_from_env()

    logger.info("MCP stdio transport starting")
    transport.run()


if __name__ == "__main__":
    main()
