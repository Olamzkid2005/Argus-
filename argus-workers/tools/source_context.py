"""Targeted source interaction tracing and Git-history investigation.

A source-code finding is a claim about one function, but whether it is real
depends on the code around it: a caller that authenticates first, a callee that
already validates the input, or a commit that fixed exactly this issue. This
module answers that question for one finding, using the existing checkout and
the ``git`` CLI already used elsewhere in the worker.

It is deliberately not a call-graph engine. It:

* locates the affected function by name, from the finding's evidence or from
  the file around the reported line;
* finds the functions that reference it (callers) and the functions it
  references (callees), by scanning the repository's source files once;
* asks, for each interacting function, whether it enforces a security control
  (auth, authorization, validation, sanitization, escaping);
* reads Git history for the affected lines: when they were introduced, and
  whether an earlier commit fixed and a later one reverted a security fix.

Every limitation is recorded explicitly. When the checkout is missing or the
history is unreadable, the result says so instead of reporting a clean review.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

#: Extensions the tracer reads. Parsing is line-based, so it stays a targeted
#: examination of interactions rather than a language-specific AST project.
SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".rb", ".php", ".java",
        ".cs", ".rs", ".kt", ".swift", ".c", ".h", ".cc", ".cpp", ".scala",
    }
)

#: Directories never walked: dependencies and build output are not the code
#: under assessment, and walking them would make a caller match meaningless.
SKIP_DIRECTORIES: frozenset[str] = frozenset(
    {
        ".git", "node_modules", "vendor", "dist", "build", "coverage", ".venv",
        "venv", "__pycache__", ".next", ".nuxt", ".mypy_cache", ".pytest_cache",
        ".ruff_cache", "target", "bin", "obj",
    }
)

#: A security control, by the names functions and statements give it. Matching
#: is on identifier words (snake_case and camelCase split into parts), so
#: ``check_auth`` and ``isAuthorized`` both match while ``author`` does not.
CONTROL_MARKERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "authentication",
        ("auth", "authenticate", "authentication", "login", "session", "jwt", "token"),
    ),
    (
        "authorization",
        ("authorize", "authorization", "permission", "permissions", "role", "acl",
         "policy", "owner", "ownership", "tenant", "can_access", "is_admin"),
    ),
    (
        "input validation",
        ("validate", "validation", "validator", "sanitize", "sanitizer", "escape",
         "escaping", "clean", "filter", "verify", "allowlist", "whitelist",
         "parse_int", "is_safe", "check_input"),
    ),
    (
        "parameterized query",
        ("parameterize", "placeholder", "prepared", "execute_query", "bind"),
    ),
)

#: Words that weaken a control claim: the code names a check but the body says
#: it is bypassed. A caller with these near its control does not mitigate.
BYPASS_MARKERS: tuple[str, ...] = (
    "no_check", "skip_auth", "bypass", "disable_auth", "without_auth",
    "no_validation", "unsafe", "raw_sql", 'f"select', "f'select",
    "verify=false", "verify = false", "insecure",
)

#: Function-body lines examined after a matched control: enough to see a guard
#: clause or an early return without reading a whole large function.
_CONTROL_WINDOW = 40
_MAX_FILE_BYTES = 1_000_000

_FUNCTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*(?:async\s+)?def\s+(?P<name>[A-Za-z_]\w*)\s*\("),  # Python
    re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s+(?P<name>\w+)\s*\("),  # JS/TS
    re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+(?P<name>\w+)\s*=\s*(?:async\s*)?\("),  # JS arrow
    re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?(?P<name>\w+)\s*\("),  # Go
    re.compile(
        r"^\s*(?:public|private|protected|static|final|def|fun)\s+"
        r"[\w<>\[\], ?]+\s+(?P<name>\w+)\s*\("
    ),  # Java/C#/Kotlin/PHP
    re.compile(r"^\s*def\s+(?:self\.)?(?P<name>\w+[?!]?)"),  # Ruby
)


@dataclass
class FunctionLocation:
    """A function found in a file: its name, file and line span."""

    name: str
    path: str
    start: int
    end: int

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "file": self.path, "start": self.start, "end": self.end}


@dataclass
class Interaction:
    """A function that interacts with the affected one, and what was found."""

    relationship: str  # "caller" | "callee"
    function: FunctionLocation
    control: str = ""
    control_location: str = ""
    bypassed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "relationship": self.relationship,
            "function": self.function.name,
            "file": self.function.path,
            "line": self.function.start,
            "control": self.control,
            "control_location": self.control_location,
            "bypassed": self.bypassed,
        }


@dataclass
class GitHistory:
    """What Git history says about the affected lines."""

    available: bool = False
    limitation: str = ""
    file: str = ""
    introduced: dict[str, str] = field(default_factory=dict)
    blame: list[dict[str, Any]] = field(default_factory=list)
    symbol_commits: list[dict[str, str]] = field(default_factory=list)
    fix_commits: list[dict[str, str]] = field(default_factory=list)
    reverted_fix: dict[str, str] | None = None
    conclusion: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "limitation": self.limitation,
            "file": self.file,
            "introduced": dict(self.introduced),
            "blame": list(self.blame),
            "symbol_commits": list(self.symbol_commits),
            "fix_commits": list(self.fix_commits),
            "reverted_fix": dict(self.reverted_fix) if self.reverted_fix else None,
            "conclusion": self.conclusion,
        }


@dataclass
class SourceContextResult:
    """The complete record attached to a source finding."""

    file: str = ""
    line: int = 0
    function: FunctionLocation | None = None
    interactions: list[Interaction] = field(default_factory=list)
    entry_point: str = ""
    input_paths: list[str] = field(default_factory=list)
    output_paths: list[str] = field(default_factory=list)
    shared_state: list[str] = field(default_factory=list)
    history: GitHistory = field(default_factory=GitHistory)
    interaction_traceable: bool = False
    analysis_complete: bool = False
    limitations: list[str] = field(default_factory=list)
    mitigated: bool = False
    mitigation_control: str = ""
    mitigation_location: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "function": self.function.to_dict() if self.function else None,
            "interactions": [item.to_dict() for item in self.interactions],
            "entry_point": self.entry_point,
            "input_paths": list(self.input_paths),
            "output_paths": list(self.output_paths),
            "shared_state": list(self.shared_state),
            "history": self.history.to_dict(),
            "interaction_traceable": self.interaction_traceable,
            "analysis_complete": self.analysis_complete,
            "limitations": list(self.limitations),
            "mitigated": self.mitigated,
            "mitigation_control": self.mitigation_control,
            "mitigation_location": self.mitigation_location,
        }


# ── Reading the finding ──────────────────────────────────────────────


def _evidence(finding: dict) -> dict:
    value = finding.get("evidence")
    if isinstance(value, str):
        from urllib.parse import unquote

        return {"code_snippet": unquote(value)}
    return value if isinstance(value, dict) else {}


def _split_endpoint(endpoint: str) -> tuple[str, int]:
    """Return (file, line) from ``file:<path>:<line>`` or ``<path>:<line>``."""
    text = str(endpoint or "").strip()
    if text.startswith("file:"):
        text = text[len("file:"):]
    match = re.match(r"^(?P<path>.*?):(?P<line>\d+)$", text)
    if match:
        return match.group("path"), int(match.group("line"))
    return text, 0


def _affected_file_and_line(finding: dict) -> tuple[str, int]:
    evidence = _evidence(finding)
    path = str(evidence.get("file") or evidence.get("path") or "")
    try:
        line = int(evidence.get("line") or evidence.get("start_line") or 0)
    except (TypeError, ValueError):
        line = 0
    if not path:
        path, endpoint_line = _split_endpoint(finding.get("endpoint") or "")
        line = line or endpoint_line
    return path, line


def _declared_function(finding: dict) -> str:
    evidence = _evidence(finding)
    for source in (evidence, finding):
        for key in ("function", "function_name", "symbol", "method"):
            value = source.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return ""


# ── Repository walking ──────────────────────────────────────────────


def _repo_root(repo_path: str) -> Path | None:
    if not repo_path:
        return None
    root = Path(repo_path).expanduser()
    return root if root.is_dir() else None


def _read_text(path: Path) -> str:
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _source_files(root: Path, *, limit: int = 4000) -> list[Path]:
    seen = 0
    files: list[Path] = []
    for directory, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRECTORIES)
        for name in sorted(filenames):
            if Path(name).suffix.lower() not in SOURCE_EXTENSIONS:
                continue
            files.append(Path(directory) / name)
            seen += 1
            if seen >= limit:
                return files
    return files


def _functions_in(text: str, path: str) -> list[FunctionLocation]:
    """Function spans found by the line patterns, in file order."""
    lines = text.splitlines()
    starts: list[tuple[int, str]] = []
    for index, line in enumerate(lines, start=1):
        for pattern in _FUNCTION_PATTERNS:
            match = pattern.match(line)
            if match:
                starts.append((index, match.group("name")))
                break
    locations: list[FunctionLocation] = []
    for position, (start, name) in enumerate(starts):
        end = starts[position + 1][0] - 1 if position + 1 < len(starts) else len(lines)
        locations.append(FunctionLocation(name=name, path=path, start=start, end=end))
    return locations


def _enclosing(
    functions: list[FunctionLocation], line: int
) -> FunctionLocation | None:
    for function in functions:
        if function.start <= line <= function.end:
            return function
    return None


def _identifiers(text: str) -> set[str]:
    return set(re.findall(r"[A-Za-z_]\w*", text))


def _word_parts(name: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return [part.lower() for part in re.split(r"[^A-Za-z0-9]+", spaced) if part]


def _control_for(text: str) -> str:
    """The security control this text enforces, or ``""``."""
    parts = set(_word_parts(text))
    lowered = text.lower()
    for label, markers in CONTROL_MARKERS:
        if parts & set(markers) or any(marker in lowered for marker in markers):
            return label
    return ""


def _is_bypassed(window: str) -> bool:
    lowered = window.lower()
    return any(marker in lowered for marker in BYPASS_MARKERS)


# ── Git history ────────────────────────────────────────────────────


def _git(
    root: Path, args: list[str], *, timeout: int = 30
) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(
            ["git", *args],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("git %s failed: %s", " ".join(args), exc)
        return None


def _history_limitation(root: Path | None) -> str:
    """Why history cannot be read here, or ``""`` when it can."""
    if root is None:
        return "repository checkout is unavailable"
    completed = _git(root, ["rev-parse", "--is-inside-work-tree"])
    if completed is None or completed.returncode != 0:
        return "the checkout is not a readable Git work tree"
    shallow = _git(root, ["rev-parse", "--is-shallow-repository"])
    if shallow is not None and shallow.returncode == 0 and shallow.stdout.strip() == "true":
        return "the checkout is shallow; earlier commits may be missing"
    return ""


#: Commit messages that claim a security fix. ``git log --grep`` matches them.
FIX_MESSAGE_PATTERN = (
    r"fix|patch|mitigat|sanitiz|escap|vulnerab|security|CVE|"
    r"SQL injection|XSS|SSRF|traversal|auth bypass"
)


def investigate_history(
    root: Path | None,
    rel_path: str,
    line: int,
    *,
    symbol: str = "",
    mode: str = "",
) -> GitHistory:
    """Read Git history for the affected lines, recording what it establishes.

    ``symbol`` is the affected function (or security symbol) whose introduction
    is traced with ``git log -S``. ``mode`` is the clone depth recorded for the
    scan (``default``/``high``/``extreme``): a depth-limited clone is disclosed
    even when the work tree itself does not look shallow.
    """
    history = GitHistory(file=rel_path)
    limitation = _history_limitation(root)
    if limitation:
        history.limitation = limitation
        return history
    assert root is not None

    tracked = _git(root, ["ls-files", "--error-unmatch", "--", rel_path])
    if tracked is None or tracked.returncode != 0:
        history.limitation = f"{rel_path} is not tracked by the repository"
        return history

    history.available = True
    if mode and mode != "extreme":
        history.limitation = (
            f"the checkout is shallow (clone depth for aggressiveness {mode!r}); "
            "earlier commits may be missing"
        )

    # 1. Introduced: the oldest and newest commits that touched this file,
    #    following renames.
    touched = _git(
        root, ["log", "--all", "--follow", "--format=%H|%an|%ai|%s", "--", rel_path]
    )
    if touched is not None and touched.returncode == 0 and touched.stdout.strip():
        rows = touched.stdout.strip().splitlines()
        for label, raw in (("oldest", rows[-1]), ("newest", rows[0])):
            parts = raw.split("|", 3)
            if len(parts) == 4:
                history.introduced[label] = parts[0]
                history.introduced[f"{label}_detail"] = (
                    f"{parts[1]} {parts[2]}: {parts[3]}"
                )

    # 2. Blame the affected line.
    if line > 0:
        blame = _git(
            root, ["blame", "-L", f"{line},{line}", "--porcelain", "--", rel_path]
        )
        if blame is not None and blame.returncode == 0:
            entry: dict[str, Any] = {}
            for row in blame.stdout.splitlines():
                if row.startswith("author "):
                    entry["author"] = row[len("author "):]
                elif row.startswith("author-time "):
                    entry["author_time"] = row[len("author-time "):]
                elif row.startswith("summary "):
                    entry["summary"] = row[len("summary "):]
                elif re.match(r"^[0-9a-f]{40}\s", row):
                    entry = {"commit": row.split(" ")[0]}
            if entry.get("commit"):
                history.blame.append(entry)

    # 3. The symbol's own history: commits that added or removed it.
    if symbol:
        symbol_log = _git(
            root,
            ["log", "--all", f"-S{symbol}", "--format=%H|%ai|%s", "--", rel_path],
        )
        if symbol_log is not None and symbol_log.returncode == 0:
            for raw in symbol_log.stdout.strip().splitlines():
                parts = raw.split("|", 2)
                if len(parts) == 3:
                    history.symbol_commits.append(
                        {"commit": parts[0], "date": parts[1], "summary": parts[2]}
                    )

    # 4. Fixes: commits whose message claims a security fix for this file.
    fixes = _git(
        root,
        ["log", "--all", f"--grep={FIX_MESSAGE_PATTERN}", "-E",
         "--format=%H|%ai|%s", "--", rel_path],
    )
    if fixes is not None and fixes.returncode == 0:
        for raw in fixes.stdout.strip().splitlines():
            parts = raw.split("|", 2)
            if len(parts) == 3:
                history.fix_commits.append(
                    {"commit": parts[0], "date": parts[1], "summary": parts[2]}
                )

    # 5. Reverted fix: a later commit whose message reverts one of the fixes.
    for fix in history.fix_commits:
        revert = _git(
            root,
            ["log", "--all", "--format=%H|%ai|%s", "--grep", fix["commit"],
             "--", rel_path],
        )
        if revert is not None and revert.returncode == 0 and revert.stdout.strip():
            for raw in revert.stdout.strip().splitlines():
                parts = raw.split("|", 2)
                if len(parts) == 3 and "revert" in parts[2].lower():
                    history.reverted_fix = {
                        "fix_commit": fix["commit"],
                        "revert_commit": parts[0],
                        "date": parts[1],
                        "summary": parts[2],
                    }
                    break
        if history.reverted_fix:
            break

    if history.reverted_fix:
        history.conclusion = "a security fix for this file was reverted"
    elif history.limitation:
        # A truncated, shallow or partially readable history cannot establish
        # absence: saying "no fix commit was found" would report an incomplete
        # investigation as a successful one. Whatever was found is still named.
        found = (
            f"; {len(history.fix_commits)} fix/security commit(s) were visible"
            if history.fix_commits
            else ""
        )
        history.conclusion = (
            f"history is incomplete ({history.limitation}); "
            f"no conclusion can be drawn{found}"
        )
    elif history.fix_commits:
        history.conclusion = (
            "the file has prior fix/security commits; check whether the fix is "
            "still present at the affected lines"
        )
    else:
        history.conclusion = "no prior fix/security commit for this file was found"
    return history


# ── Interaction tracing ───────────────────────────────────────────


def _body(text: str, function: FunctionLocation) -> str:
    return "\n".join(text.splitlines()[function.start - 1 : function.end])


#: Framework names that identify the registration line a web entry point is
#: declared on. Only a dispatch mechanism this recognizes counts as an entry
#: point: an unknown decorator or registry call is not evidence of one.
ENTRY_POINT_MARKERS: frozenset[str] = frozenset(
    {
        # Python web frameworks / dispatch
        "route", "get", "post", "put", "patch", "delete", "head", "options",
        "websocket", "add_url_rule", "url", "path", "re_path", "include",
        "dispatch", "celery", "task", "shared_task", "command", "click",
        "asgi", "wsgi", "middleware",
        # JS/TS frameworks
        "app", "router", "use", "handle", "listen", "on", "action", "loader",
        "getServerSideProps", "getStaticProps",
        # Go / PHP / Ruby / Java style registration
        "HandleFunc", "Handle", "ServeHTTP", "register", "add_route",
        "map", "before_action", "RequestMapping", "GetMapping", "PostMapping",
    }
)

#: A registration line: a decorator, or a call/assignment that names both a
#: dispatch verb and the function, e.g. ``app.get("/x", handler)`` or
#: ``router.use(guard)``. The function name has to appear on the line, so a
#: generic ``app.use(cors())`` in the same file does not make every function an
#: entry point.
_REGISTRATION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*@(?P<target>[\w.]+)\s*(?:\(|$)"),
    re.compile(
        r"^\s*[\w.]*(?P<target>\w+)\s*\.\s*(?P<verb>get|post|put|patch|delete|"
        r"head|options|route|add_url_rule|url|re_path|include|use|handle|"
        r"HandleFunc|Handle|register|command|task|on|action)\s*\("
    ),
    re.compile(
        r"^\s*(?P<target>app|router|bp|blueprint|api|routes|server|urlpatterns|"
        r"celery|cli)\b[^=]*="
    ),
)


def _entry_point(target: FunctionLocation, lines: list[str]) -> str:
    """The registration that makes *target* externally invoked, or ``""``.

    A framework route, decorator, task registration or middleware hook is a
    legitimate way for a function to be reached from outside, so it is treated
    as an interaction: the affected function does not need a conventional
    caller in the checkout. A decorator directly above the definition, or a
    registration line that names the function, counts only when it uses a
    recognized framework marker; an unknown decorator is not evidence.
    """
    markers = {m.lower() for m in ENTRY_POINT_MARKERS}
    for offset, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("@"):
            match = _REGISTRATION_PATTERNS[0].match(line)
            if not match:
                continue
            # A decorator applies to the definition it precedes (allowing for
            # other decorators and blank lines in between).
            following = next(
                (
                    row
                    for row in lines[offset:]
                    if row.strip() and not row.strip().startswith("@")
                ),
                "",
            )
            if target.name not in _identifiers(following):
                continue
            target_text = match.group("target")
        else:
            if target.name not in _identifiers(line):
                continue
            match = next(
                (p.match(line) for p in _REGISTRATION_PATTERNS[1:] if p.match(line)),
                None,
            )
            if not match:
                continue
            target_text = match.groupdict().get("target") or ""
        parts = {p.lower() for p in _word_parts(target_text)}
        verb = ""
        try:
            verb = (match.groupdict().get("verb") or "").lower()
        except (IndexError, AttributeError):
            verb = ""
        if not (parts & markers or verb in markers):
            continue
        return f"{target.path}:{offset} ({stripped[:120]})"
    return ""


def _trace_interactions(
    root: Path,
    function: FunctionLocation,
    result: SourceContextResult,
) -> None:
    """Find callers and callees of *function* across the checkout.

    Callers are functions whose body references the affected function. Callees
    are functions the affected body references, from the same file or any file
    in the checkout. Matching is on identifier names, which is what a targeted
    examination needs: it establishes the relevant interactions without
    pretending to resolve dynamic dispatch or overloads.

    Interaction traceability is decided here, by what was actually found: a
    located function with no caller, callee, shared state or recognized entry
    point is not traceable, and the reason is recorded.
    """
    affected_body_ids = _identifiers(_body(_read_text(root / function.path), function))
    seen: set[tuple[str, int, str]] = set()

    for path in _source_files(root):
        text = _read_text(path)
        if not text:
            continue
        rel = str(path.relative_to(root))
        for candidate in _functions_in(text, rel):
            if candidate.path == function.path and candidate.start == function.start:
                continue
            body_ids = _identifiers(_body(text, candidate))
            if function.name in body_ids:
                relationship = "caller"
            elif candidate.name in affected_body_ids:
                relationship = "callee"
            else:
                continue
            key = (candidate.path, candidate.start, relationship)
            if key in seen:
                continue
            seen.add(key)
            interaction = Interaction(relationship=relationship, function=candidate)
            _examine_control(interaction, text.splitlines())
            result.interactions.append(interaction)

    # A function registered with a framework or dispatcher is reached from
    # outside the checkout, so the registration itself is the relationship.
    own_lines = _read_text(root / function.path).splitlines()
    registration = _entry_point(function, own_lines)
    if registration:
        result.entry_point = registration

    # Shared state only counts when it is touched by something beyond the
    # affected function's own body: a local assignment it makes alone is not an
    # interaction with the rest of the application.
    shared = [
        name
        for name in result.shared_state
        if _shared_elsewhere(root, function, name)
    ]

    if result.interactions or shared or registration:
        result.interaction_traceable = True
    else:
        result.limitations.append(
            "no caller, callee, shared state or recognized entry point was found "
            f"for {function.name}; this function was examined in isolation"
        )


def _shared_elsewhere(root: Path, function: FunctionLocation, name: str) -> bool:
    """Whether *name* is referenced outside *function*'s own body."""
    pattern = re.compile(rf"\b{re.escape(name)}\b")
    for path in _source_files(root):
        text = _read_text(path)
        if not text:
            continue
        rel = str(path.relative_to(root))
        for reference in _functions_in(text, rel):
            if reference.path == function.path and reference.start == function.start:
                continue
            if pattern.search(_body(text, reference)):
                return True
    return False


def _examine_control(interaction: Interaction, lines: list[str]) -> None:
    """Record the security control *interaction*'s function enforces, if any."""
    start = interaction.function.start - 1
    end = min(interaction.function.end, start + _CONTROL_WINDOW)
    window = "\n".join(lines[start:end])
    control = _control_for(interaction.function.name) or _control_for(window)
    if not control:
        return
    interaction.control = control
    interaction.control_location = (
        f"{interaction.function.path}:{interaction.function.start}"
    )
    interaction.bypassed = _is_bypassed(window)


def _data_paths(
    lines: list[str], function: FunctionLocation, result: SourceContextResult
) -> None:
    """Record the inputs and outputs the affected function reads or writes."""
    body = lines[function.start - 1 : function.end]
    for offset, line in enumerate(body, start=function.start):
        for params in re.findall(r"(?:def\s+\w+|function\s+\w+)\s*\(([^)]*)\)", line):
            for part in params.split(","):
                name = part.strip()
                if name and name not in result.input_paths:
                    result.input_paths.append(name)
        for match in re.finditer(r"\b(\w+)\s*\[[^\]]*\]\s*=", line):
            target = match.group(1)
            if target not in result.shared_state:
                result.shared_state.append(target)
        for match in re.finditer(r"\breturn\s+(.+)$", line):
            value = match.group(1).strip()[:80]
            result.output_paths.append(f"{function.path}:{offset} -> {value}")


# ── Entry point ───────────────────────────────────────────────────


def _resolve_in_checkout(root: Path, path_text: str) -> tuple[Path, str]:
    """Return (absolute path, path relative to the checkout) for a finding path."""
    candidate = Path(path_text)
    full = candidate if candidate.is_absolute() else root / candidate
    try:
        rel = str(full.resolve().relative_to(root.resolve()))
    except ValueError:
        rel = path_text
    return full, rel


def analyze_source_finding(
    finding: dict,
    repo_path: str,
    *,
    history_mode: str = "",
) -> dict[str, Any]:
    """Trace one source finding's interactions and history.

    Returns the record the promoter consumes. ``analysis_complete`` is only True
    when the function was located and its interactions were traced; history
    limitations (shallow clone, untracked file) are disclosed in the history
    record without pretending the interaction analysis did not run.
    """
    result = SourceContextResult()
    path_text, line = _affected_file_and_line(finding)
    result.file = path_text
    result.line = line
    root = _repo_root(repo_path)

    if root is None:
        result.limitations.append(
            "repository checkout is unavailable; source interactions were not traced"
        )
    elif not path_text:
        result.limitations.append(
            "the finding names no source file; the affected function could not be located"
        )

    if root is not None and path_text:
        full_path, rel_path = _resolve_in_checkout(root, path_text)
        result.file = rel_path
        text = _read_text(full_path) if full_path.is_file() else ""
        if not text:
            result.limitations.append(f"{rel_path} could not be read from the checkout")
        else:
            lines = text.splitlines()
            functions = _functions_in(text, rel_path)
            declared = _declared_function(finding)
            located = None
            if declared:
                located = next((fn for fn in functions if fn.name == declared), None)
            if located is None and line:
                located = _enclosing(functions, line)
            if located is None:
                result.limitations.append(
                    f"the affected function could not be identified in {rel_path}"
                )
            else:
                result.function = located
                # Traceability is decided by _trace_interactions, from what it
                # actually finds: locating the function is not a trace.
                _trace_interactions(root, located, result)
                _data_paths(lines, located, result)
                for item in result.interactions:
                    if item.control and not item.bypassed:
                        result.mitigated = True
                        result.mitigation_control = item.control
                        result.mitigation_location = (
                            f"{item.control_location} ({item.function.name}, "
                            f"{item.relationship})"
                        )
                        break
        result.history = investigate_history(
            root,
            rel_path,
            line,
            symbol=result.function.name if result.function else _declared_function(finding),
            mode=history_mode,
        )

    if result.history.limitation:
        result.limitations.append(f"Git history: {result.history.limitation}")

    result.analysis_complete = (
        result.function is not None
        and result.interaction_traceable
        and result.history.available
        and not result.history.limitation
        and not result.limitations
    )
    return result.to_dict()
