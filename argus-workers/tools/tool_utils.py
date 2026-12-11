"""
Tool Utilities — shared PATH resolution, binary discovery and child env.

Consolidates the augmented PATH logic that was duplicated across:
  - tool_definitions.py::is_tool_available()
  - tool_runner.py::_resolve_tool_path()
  - mcp_bridge.py::_is_binary_available()

Also holds the one credential-name classification and the one explicit child
environment builder, so every subprocess path — the MCP server and the
in-process ToolRunner — agrees on what a tool may receive.

Usage:
    from tools.tool_utils import is_tool_available, resolve_tool_binary
"""

from __future__ import annotations

import logging
import os
import re
import sys
from collections.abc import Mapping
from pathlib import Path

logger = logging.getLogger(__name__)


#: Environment a tool child receives in addition to the variables its own
#: definition declares. Process plumbing, Python and browser runtime
#: configuration, and the engagement-scoped pass-through values the MCP worker
#: already forwards. None of these is a credential; a name that identifies a
#: credential is never copied even if it appears here (see
#: :func:`is_sensitive_env_name`). Nothing else is inherited, so no undeclared
#: secret becomes ambient for a child.
OPERATIONAL_ENV_VARS: tuple[str, ...] = (
    # Process plumbing.
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TMPDIR",
    "TMP",
    "TEMP",
    "TZ",
    "TERM",
    "NO_COLOR",
    "FORCE_COLOR",
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    # Python runtime configuration (a shim must run under the same interpreter
    # settings whether the worker launches it directly or through a tool).
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "PYTHONUNBUFFERED",
    "PYTHONDONTWRITEBYTECODE",
    "PYTHONIOENCODING",
    "PYTHONWARNINGS",
    "VIRTUAL_ENV",
    "VIRTUAL_ENV_PROMPT",
    # Browser runtime configuration for the playwright/BOLA/XSS verifiers.
    "PLAYWRIGHT_BROWSERS_PATH",
    "PLAYWRIGHT_BROWSER",
    "PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD",
    "CHROME_PATH",
    "CHROMIUM_PATH",
    "PUPPETEER_EXECUTABLE_PATH",
    "PUPPETEER_CACHE_DIR",
    "FONTCONFIG_FILE",
    "FONTCONFIG_PATH",
    "LD_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "BROWSER",
    # Windows process plumbing: without these a child cannot load its own DLLs.
    "SYSTEMROOT",
    "SystemRoot",
    "COMSPEC",
    "PATHEXT",
    "WINDIR",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "USERPROFILE",
    # Engagement-scoped pass-through (mirrors ToolRunner._locked_env): coverage
    # ledger, local LLM route and the operator's tool search paths.
    "ARGUS_COVERAGE_FILE",
    "ARGUS_COVERAGE_BUDGET",
    "OLLAMA_HOST",
    "ARGUS_LOCAL_MODEL",
    "OLLAMA_MODEL",
    "ARGUS_EXTRA_PATH",
    "ARGUS_NUCLEI_TEMPLATES",
    # Operator-configured state locations and budgets the shims read: paths and
    # numbers, never credentials. Without them a shim silently falls back to a
    # different database, cache directory or budget than the one the run
    # configured.
    "ARGUS_DATA_DIR",
    # Optional Zword backend: where it is installed, where its private store and
    # approved import directory live, and the sample/time budgets. These are
    # paths and numbers, never credentials. The worker and the zword shim it
    # spawns must resolve the SAME import root, store and binaries — without
    # them the shim silently uses ~/.argus while the worker imported into a
    # different directory and every call is refused as out of scope.
    "ARGUS_ZWORD_BIN",
    "ARGUS_ZWORD_MCP_BIN",
    "ARGUS_ZWORD_DISABLED",
    "ARGUS_ZWORD_STORE",
    "ARGUS_ZWORD_IMPORT_ROOT",
    "ARGUS_ZWORD_EVIDENCE_DIR",
    "ARGUS_ZWORD_MAX_BYTES",
    "ARGUS_ZWORD_BUDGET_BYTES",
    "ARGUS_ZWORD_SOURCE_ROOTS",
    "ARGUS_ZWORD_TIMEOUT",
    "ARGUS_ZWORD_COMMIT",
    "ARGUS_CONTINUITY_DB",
    "ARGUS_LOCAL_DB",
    "ARGUS_TOOL_CACHE_DIR",
    "ARGUS_LOCAL_LLM_BUDGET",
    "ARGUS_LOCAL_LLM_TIMEOUT",
    "ARGUS_LOGIN_BUDGET_SECONDS",
    "ARGUS_DEADLINE_AT",
    # An operator TLS opt-in the run already decided; the child must not reach
    # a different verdict than the rest of the engagement.
    "ARGUS_INSECURE_TLS",
    # The run's scope decision, read by the tool-level guard inside the child;
    # the worker already authorized the target, and the child must agree rather
    # than fall back to its own fail-closed default.
    "ARGUS_SCOPE_MODE",
    "ARGUS_ALLOWED_TARGETS",
    "ARGUS_BLOCKED_TARGETS",
    "ARGUS_ALLOW_INTERNAL_TARGETS",
    "ARGUS_ALLOW_UNSCOPED",
    # The exact TS-resolved git policy. Presence matters: an explicitly empty
    # hosts value must survive nested subprocess launches and must not be
    # omitted merely because it has no entries.
    "ARGUS_GIT_HOST_POLICY",
    "ARGUS_ALLOWED_GIT_HOSTS",
)

#: Names that identify a credential. Undeclared ones are never inherited, and
#: this also keeps an operational entry from ever naming one (defense in
#: depth). A variable a tool explicitly declares is unaffected: the declaration
#: is the authorization.
_SENSITIVE_ENV_PATTERN = re.compile(
    r"(?:^|_)(?:TOKEN|TOKENS|KEY|KEYS|SECRET|SECRETS|PASSWORD|PASSWORDS|PASSWD|"
    r"PASSPHRASE|CREDENTIAL|CREDENTIALS|AUTH|SESSION|COOKIE|COOKIES|CERT|"
    r"CERTIFICATE|PRIVATE)(?:_|$)",
    re.IGNORECASE,
)

#: Credential families that are sensitive even when the suffix reads innocently.
SENSITIVE_ENV_PREFIXES: tuple[str, ...] = (
    "ARGUS_AUTH_",
    "AWS_",
    "AZURE_",
    "ARM_",
    "GOOGLE_",
    "GCP_",
    "GITHUB_",
    "GITLAB_",
    "BITBUCKET_",
    "OPENAI_",
    "ANTHROPIC_",
    "COHERE_",
    "HUGGINGFACE_",
    "HF_",
    "DATABASE_",
    "DB_",
    "PGHOST",
    "PGPORT",
    "PGUSER",
    "PGPASSWORD",
    "PGDATABASE",
    "PGSSLMODE",
    "MONGO",
    "REDIS_",
    "VAULT_",
    "DOCKER_",
    "NPM_",
    "SLACK_",
    "SENDGRID_",
    "STRIPE_",
    "TWILIO_",
    "DIGITALOCEAN_",
    "SSH_",
)


def is_sensitive_env_name(name: str) -> bool:
    """True when *name* looks like a credential rather than process plumbing."""
    upper = str(name).upper()
    if upper.startswith(SENSITIVE_ENV_PREFIXES):
        return True
    return bool(_SENSITIVE_ENV_PATTERN.search(upper))


def env_for_declared_vars(
    required_env: object = (),
    optional_env: object = (),
    environ: dict[str, str] | None = None,
) -> dict[str, str]:
    """Environment values a tool declared by name, and nothing else.

    Required and optional variables are treated the same here: a value is
    copied only when it is actually set. Missing required variables are the
    registry's disabled-state decision (see ``ToolDefinition.required_env``),
    not this helper's; callers must not turn a missing optional variable into a
    disabled tool. Undeclared secrets are never included, so the worker's
    parent environment is not inherited wholesale.
    """
    source = os.environ if environ is None else environ
    declared: list[str] = []
    for group in (required_env, optional_env):
        for name in group or ():
            var = str(name).strip()
            if var and var not in declared:
                declared.append(var)

    values: dict[str, str] = {}
    for var in declared:
        # Presence, even with an empty value, is the contract for policy-like
        # settings. Copying only non-empty strings would erase an explicitly
        # empty forwarding value before a nested child can observe it.
        if var in source:
            values[var] = str(source[var])
    return values


def build_tool_process_env(
    required_env: object = (),
    optional_env: object = (),
    environ: Mapping[str, str] | None = None,
    overrides: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """The explicit environment one tool child runs with. Nothing inherited.

    Built from scratch, never from a copy of the parent environment: an
    undeclared secret cannot leak by being absent from a blocklist. Exactly two
    groups are included — operational plumbing (see ``OPERATIONAL_ENV_VARS``)
    and the variables this definition declares through ``required_env`` /
    ``optional_env`` — and a declared value is copied only when it is set.

    Required and optional credentials are treated identically here: a missing
    *required* variable is the registry's disabled-state decision (see
    ``ToolDefinition.required_env``), never this builder's; a missing
    *optional* one is simply absent and must not make the tool unavailable.

    ``ARGUS_AUTH_*`` identity credentials are deliberately not operational: they
    are per-engagement and per-identity, so the caller applies only the
    authorized overlay for this invocation on top of the result. Values are
    never logged or serialized here, only copied.
    """
    source = os.environ if environ is None else environ
    env: dict[str, str] = {}
    for name in OPERATIONAL_ENV_VARS:
        if is_sensitive_env_name(name):
            continue
        # Preserve explicitly set empty operational values (not merely truthy
        # ones), especially policy forwarding markers whose presence is data.
        if name in source:
            env[name] = str(source[name])
    env.update(env_for_declared_vars(required_env, optional_env, dict(source)))
    if overrides:
        # Presence-valued policy overrides are applied even when empty; every
        # other empty override remains absent, preserving prior behavior.
        env.update(
            {
                str(k): str(v)
                for k, v in overrides.items()
                if v is not None
                and (str(v) != "" or str(k) in {"ARGUS_GIT_HOST_POLICY", "ARGUS_ALLOWED_GIT_HOSTS"})
            }
        )
    return env


def get_augmented_path() -> str:
    """Build a PATH string that includes venv/bin, Go bin, and Homebrew bin.

    Returns the PATH with extra directories prepended so that tools installed
    via pip, go install, or Homebrew are findable regardless of the current
    shell environment. This is the single search path for tool discovery: the
    worker's startup guard, preflight and the tool runner all resolve through
    it, so they cannot report different answers for the same tool.

    ``~/go/bin`` comes first on purpose: the venv ships Python console scripts
    whose names collide with the Go security binaries — ``venv/bin/httpx`` is
    the *Python* HTTPX CLI, not ProjectDiscovery's httpx — so with the venv
    first this resolver returned a different program than the worker's
    discovery check, and execution failed with ``Error: No such option: -s``.

    ``ARGUS_EXTRA_PATH`` (operator-declared directories, ``os.pathsep``
    separated) is searched right after ``~/go/bin``. It used to be honoured
    only by the startup guard and preflight, so a tool installed in a non-standard
    location was reported available at startup and then refused at execution.
    """
    venv_bin = str(Path(sys.executable).parent)
    go_bin = os.path.expanduser("~/go/bin")
    local_bin = os.path.expanduser("~/.local/bin")

    # Also check the project-level venv (in case system python is used)
    project_venv_bin = os.path.abspath(
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "venv", "bin")
    )

    operator_dirs = [
        part
        for part in os.environ.get("ARGUS_EXTRA_PATH", "").split(os.pathsep)
        if part
    ]

    ordered: list[str] = []
    seen: set[str] = set()

    def add(directory: str) -> None:
        if directory and directory not in seen:
            seen.add(directory)
            ordered.append(directory)

    # Operator-declared locations first (a declared directory may not exist yet
    # — it still belongs in the reported search path), then the inherited PATH.
    add(go_bin)
    for directory in operator_dirs:
        add(directory)
    for part in os.environ.get("PATH", "").split(os.pathsep):
        add(part)

    # The interpreter's own bin and the platform install locations come after
    # the inherited PATH: the lab keeps native ProjectDiscovery builds in a
    # directory it puts on PATH, and a real binary an operator selected must not
    # be shadowed by ``venv/bin/httpx`` (the Python HTTPX CLI) in the child's
    # PATH. Console-script shadowing is also rejected by content in
    # :func:`resolve_tool_binary`, so ordering is a fallback, not the only guard.
    for directory in (
        local_bin,
        venv_bin,
        project_venv_bin,
        "/opt/homebrew/bin",
        "/snap/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
    ):
        add(directory)
    return os.pathsep.join(ordered)


# Tools whose real implementation is a native binary. A pip console script of
# the same name is a different program, never a substitute: `pip install httpx`
# installs the Python HTTP client's `httpx` CLI, and the venv's bin directory
# comes first on the worker PATH, so it shadowed ProjectDiscovery's httpx and
# every probe died on "The httpx command line client could not run".
NATIVE_ONLY_TOOLS = frozenset(
    {
        "amass",
        "alterx",
        "chaos",
        "dalfox",
        "dnsx",
        "ffuf",
        "gau",
        "gobuster",
        "gospider",
        "httpx",
        "katana",
        "naabu",
        "nuclei",
        "subfinder",
        "testssl",
        "uncover",
        "waybackurls",
        "wpscan",
    }
)


def is_python_console_script(path: str) -> bool:
    """True when *path* is a script whose shebang is a Python interpreter.

    A pip-installed console script (``venv/bin/httpx``) looks like an
    executable file to :func:`shutil.which`, so it has to be recognised by its
    shebang rather than by its name.
    """
    try:
        with open(path, "rb") as handle:
            first_line = handle.readline(200)
    except OSError:
        return False
    if not first_line.startswith(b"#!"):
        return False
    return b"python" in first_line.lower()


def _iter_candidates(
    tool_name: str, path_str: str, extra_dirs: list[str] | None
) -> list[str]:
    """Every executable named *tool_name* on the search path, in order."""
    dirs = [d for d in path_str.split(os.pathsep) if d]
    if extra_dirs:
        dirs.extend(extra_dirs)
    candidates: list[str] = []
    seen: set[str] = set()
    for directory in dirs:
        candidate = os.path.join(directory, tool_name)
        if not (os.path.isfile(candidate) and os.access(candidate, os.X_OK)):
            continue
        real = os.path.realpath(candidate)
        if real in seen:
            continue
        seen.add(real)
        candidates.append(candidate)
    return candidates


def shadowing_diagnostic(tool_name: str) -> str | None:
    """Explain why a native-only tool is unusable, or return None.

    Returns a message naming the offending interpreter script when the only
    executables found for *tool_name* are Python console scripts.
    """
    if tool_name not in NATIVE_ONLY_TOOLS:
        return None
    candidates = _iter_candidates(tool_name, get_augmented_path(), None)
    shadows = [c for c in candidates if is_python_console_script(c)]
    if not shadows or len(shadows) != len(candidates):
        return None
    return (
        f"{tool_name!r} resolves only to Python console script(s) "
        f"({', '.join(shadows)}), not the native {tool_name} binary; "
        f"install the native tool (e.g. go install "
        f"github.com/projectdiscovery/{tool_name}/cmd/{tool_name}@latest) "
        f"or put it earlier on the worker PATH."
    )


def resolve_tool_binary(
    tool_name: str, extra_dirs: list[str] | None = None
) -> str | None:
    """Resolve the full path to a tool binary.

    Checks the augmented PATH (venv, Go, Homebrew) via :func:`get_augmented_path`.
    If *extra_dirs* is provided, those directories are also searched as a
    final fallback via a direct file-existence check.

    Native binaries win over Python console scripts with the same name, and for
    :data:`NATIVE_ONLY_TOOLS` a console script alone means the tool is not
    installed: returning it would run an unrelated program and surface as a
    generic "failed after 1 retry".

    Args:
        tool_name: Name of the tool binary (e.g. "nuclei", "httpx").
        extra_dirs: Additional directories to scan as a direct-file fallback
            (``shutil.which`` may not find binaries in all contexts).

    Returns:
        Full path to the binary, or None if not found.
    """
    candidates = _iter_candidates(tool_name, get_augmented_path(), extra_dirs)
    if not candidates:
        return None

    natives = [c for c in candidates if not is_python_console_script(c)]
    if natives:
        if natives[0] != candidates[0]:
            logger.warning(
                "Ignoring Python console script %s for %r; using native binary %s",
                candidates[0],
                tool_name,
                natives[0],
            )
        return natives[0]

    if tool_name in NATIVE_ONLY_TOOLS:
        logger.warning(
            "%r is shadowed by Python console script %s and no native binary was "
            "found on the worker PATH",
            tool_name,
            candidates[0],
        )
        return None

    return candidates[0]


#: Declared dependency name -> environment variable that may name its
#: executable. A dependency resolves as: that variable (when it names an
#: executable file), else the augmented PATH.
#:
#: One table, because three gates must reach the same verdict. The registry's
#: availability reason, the MCP server's launch check and an adapter's own
#: detection each answer "can this tool run?", and when they disagree an
#: explicitly configured binary produces a healthy adapter behind tools the
#: planner silently filtered out. ``zword`` is the first declared dependency
#: configured this way; adding another is one entry here plus its own adapter.
DECLARED_BINARY_ENV_OVERRIDES: dict[str, str] = {
    "zword": "ARGUS_ZWORD_BIN",
}

#: Declared dependency name -> environment variable that switches it off.
#: Disablement belongs here, not only in the adapter: a tool the operator turned
#: off must disappear from the planner's tool list in every execution path
#: (MCP discovery, the native TUI runner, the launch check), not merely refuse
#: once scheduled.
DECLARED_BINARY_DISABLED_ENV: dict[str, str] = {
    "zword": "ARGUS_ZWORD_DISABLED",
}

_TRUTHY_SETTINGS = frozenset({"1", "true", "yes", "on"})


def declared_dependency_disabled(name: str) -> bool:
    """True when the operator switched this declared dependency off."""
    env_var = DECLARED_BINARY_DISABLED_ENV.get(name, "")
    if not env_var:
        return False
    return os.environ.get(env_var, "").strip().lower() in _TRUTHY_SETTINGS


def resolve_declared_binary(name: str) -> str | None:
    """Full path to a *declared dependency*'s executable, or None.

    An explicit override is authoritative and fail-closed: when the variable is
    set but does not name an executable file, the dependency is unavailable
    rather than silently resolving to a different build on PATH. With no
    override, resolution is the augmented PATH (``ARGUS_EXTRA_PATH``, Go bin,
    venv, inherited PATH), i.e. the same search the child process runs with.

    A disabled dependency resolves to None whatever is installed: turning a
    backend off must not depend on the operator also uninstalling it.
    """
    if declared_dependency_disabled(name):
        return None
    env_var = DECLARED_BINARY_ENV_OVERRIDES.get(name, "")
    override = os.environ.get(env_var, "").strip() if env_var else ""
    if override:
        candidate = Path(override).expanduser()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
        logger.warning(
            "%s=%r does not name an executable file; %r is unavailable",
            env_var,
            override,
            name,
        )
        return None
    return resolve_tool_binary(name)


def is_declared_binary_available(name: str) -> bool:
    """True when a declared dependency resolves to an executable.

    Only a dependency with an override entry takes the new path; every other
    one keeps answering through :func:`is_tool_available`, so this contract
    widens nothing that already worked.
    """
    if name not in DECLARED_BINARY_ENV_OVERRIDES:
        return is_tool_available(name)
    return resolve_declared_binary(name) is not None


def declared_binary_unavailable_reason(name: str) -> str | None:
    """Why a declared dependency cannot be used, or None when it can.

    Disabled, misconfigured and missing stay distinguishable because they need
    different fixes: an operator switch, a corrected path, or an install.
    """
    if not declared_dependency_disabled(name) and is_declared_binary_available(name):
        return None
    if declared_dependency_disabled(name):
        env_var = DECLARED_BINARY_DISABLED_ENV.get(name, "the disable switch")
        return f"is disabled by {env_var}"
    env_var = DECLARED_BINARY_ENV_OVERRIDES.get(name, "")
    if env_var and os.environ.get(env_var, "").strip():
        return f"is unusable ({env_var} does not name an executable file)"
    return "is not installed on PATH"


def is_tool_available(tool_name: str, extra_dirs: list[str] | None = None) -> bool:
    """Check if a tool binary is available on the system or augmented PATH.

    Args:
        tool_name: Name of the tool binary to check.
        extra_dirs: Optional extra directories to search as fallback.

    Returns:
        True if the tool binary is found, False otherwise.
    """
    return resolve_tool_binary(tool_name, extra_dirs=extra_dirs) is not None


#: Directory holding the worker package (argus-workers/).
WORKER_ROOT = Path(__file__).resolve().parent.parent
#: Project root — the parent of argus-workers/, which repository-relative
#: launcher scripts (``argus-workers/tools/...``) are anchored to.
PROJECT_ROOT = WORKER_ROOT.parent


def declared_launcher_script(args: object = ()) -> str | None:
    """The Python script a tool's argv launches, if it names one.

    Launcher tools declare ``binary: python3`` and carry the real
    implementation in ``args`` (``argus-workers/tools/run_agent_tool.py`` or a
    repository shim). Resolving availability from ``python3`` alone reported
    every one of them as available even when the script was gone.
    """
    for arg in args or ():
        text = str(arg)
        if text.endswith(".py") and not text.startswith("-"):
            return text
    return None


def resolve_launcher_script(script: str) -> str | None:
    """Absolute path of a declared launcher script, or None when it is missing.

    Repository scripts are declared relative to the project root
    (``argus-workers/tools/...``) or the worker root (``tools/...``); both are
    accepted so the answer matches what the runner actually spawns. This only
    inspects the filesystem — it never executes the script.
    """
    path = Path(script)
    candidates = [path] if path.is_absolute() else [PROJECT_ROOT / path, WORKER_ROOT / path]
    for candidate in candidates:
        try:
            if candidate.is_file():
                return str(candidate.resolve())
        except OSError:
            continue
    return None


#: Machine-readable launch-problem kinds. Callers that categorize a tool (the
#: MCP bridge logs a separate count per kind) must switch on this kind, never
#: on wording, so a message edit can never silently reclassify a tool.
LAUNCH_PROBLEM_KINDS = ("binary", "script", "dependency")


def _tool_launch_problem(
    binary: str | None,
    args: object = (),
    dependencies: object = (),
) -> tuple[str | None, str | None]:
    """The kind and wording of a launch problem, or (None, None) when runnable.

    Checks three distinct prerequisites without executing the tool:

    - the interpreter/binary itself resolves on the augmented PATH,
    - the launcher script its argv names exists in the repository,
    - every declared dependency (the engine a shim delegates to, e.g. semgrep
      for bandit or trivy for pip-audit) resolves on the PATH.

    Each failure is worded separately so the planner and the doctor can say
    *what* is missing instead of a generic "not available".
    """
    name = str(binary or "").strip()
    if name and not is_tool_available(name):
        return "binary", f"binary {name!r} is not installed on PATH"

    script = declared_launcher_script(args)
    if script is not None and resolve_launcher_script(script) is None:
        return "script", f"launcher script {script!r} is missing from the repository"

    problems: list[str] = []
    for dep in dependencies or ():
        name = str(dep).strip()
        if not name:
            continue
        reason = declared_binary_unavailable_reason(name)
        if reason:
            problems.append(f"{name!r} {reason}")
    if problems:
        return "dependency", "required dependency " + ", ".join(problems)
    return None, None


def tool_launch_problem(
    binary: str | None,
    args: object = (),
    dependencies: object = (),
) -> str | None:
    """Why a subprocess tool cannot launch, or None when it can."""
    return _tool_launch_problem(binary, args, dependencies)[1]


def tool_launch_problem_kind(
    binary: str | None,
    args: object = (),
    dependencies: object = (),
) -> str | None:
    """Which prerequisite is missing ("binary", "script", "dependency"), or None."""
    return _tool_launch_problem(binary, args, dependencies)[0]
