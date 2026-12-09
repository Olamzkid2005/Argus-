"""Zword adapter — an optional static-analysis backend for Argus's REA.

Zword (https://github.com/sai2fast/zword) is a fast whole-binary decompiler:
function discovery, typed C pseudocode, cross-references and binary diffing,
with every answer pinned to the original instruction bytes. This module is the
single adapter between that CLI and Argus. It does not replace anything the
worker already does — angr/claripy, Capstone/Unicorn, Ghidra headless,
radare2/r2pipe and Qiling stay the tools of record for symbolic execution,
emulation, tracing and deep manual reversing. It adds a second, faster
*static* backend for the questions Zword answers well.

Design rules (see docs/ZWORD_INTEGRATION.md):

- Optional. Nothing here is imported eagerly by the agent loop; every tool
  definition that uses it declares ``dependencies: [zword]``, so a machine
  without Zword reports the tools as unavailable through the registry's
  existing "required dependency ... is not installed on PATH" path and the
  rest of the assessment runs unchanged.
- Read-only. Zword never executes the analysed sample and this adapter never
  passes it a debugger/patch subcommand. Dynamic questions stay with the
  existing Qiling/angr/emulation tools, behind their own approval gates.
- Contained. Samples are only read from the operator-owned import directory,
  after realpath containment checks (``..`` and symlink escapes are refused),
  a regular-file check and a size cap.
- Evidence-first. Every call returns provenance (binary SHA-256, zword
  version, operation, timestamp, engagement) and the adapter writes a durable
  analysis record plus any recovered pseudocode next to it, so an operator can
  re-read the exact bytes behind an observation later.

Configuration is environment-only, so there are no developer-machine paths in
the repository:

===========================  ===============================================
``ARGUS_ZWORD_BIN``          absolute path to the ``zword`` executable
``ARGUS_ZWORD_MCP_BIN``      absolute path to ``zword-mcp`` (reported only)
``ARGUS_ZWORD_DISABLED``     ``1``/``true`` disables the backend entirely
``ARGUS_ZWORD_STORE``        Zword's on-disk store (default ``<data>/zword/store``)
``ARGUS_ZWORD_IMPORT_ROOT``  approved input directory (default ``<data>/zword/imports``)
``ARGUS_ZWORD_EVIDENCE_DIR`` analysis records (default ``<data>/zword/evidence``)
``ARGUS_ZWORD_MAX_BYTES``    largest accepted sample (default 256 MiB)
``ARGUS_ZWORD_TIMEOUT``      per-invocation timeout in seconds (default 300)
``ARGUS_ZWORD_COMMIT``       upstream commit the build came from (recorded)
``ARGUS_DATA_DIR``           Argus data root (default ``~/.argus``)
===========================  ===============================================
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import stat
import subprocess  # noqa: S404 - list-form argv, no shell, validated paths
import tempfile
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

#: Environment variable pointing at an explicit ``zword`` executable.
ENV_BIN = "ARGUS_ZWORD_BIN"
#: Environment variable pointing at ``zword-mcp`` (availability reporting only).
ENV_MCP_BIN = "ARGUS_ZWORD_MCP_BIN"
#: Set to "1"/"true" to disable the backend without uninstalling Zword.
ENV_DISABLED = "ARGUS_ZWORD_DISABLED"
ENV_STORE = "ARGUS_ZWORD_STORE"
ENV_IMPORT_ROOT = "ARGUS_ZWORD_IMPORT_ROOT"
ENV_EVIDENCE_DIR = "ARGUS_ZWORD_EVIDENCE_DIR"
ENV_MAX_BYTES = "ARGUS_ZWORD_MAX_BYTES"
#: The analysis budget: samples larger than this are handed to the existing
#: REA tools instead of being decompiled. Separate from the input cap so the
#: decision is reachable — an artefact can be small enough to accept and still
#: too large to be worth a whole-binary sweep. Defaults to the input cap.
ENV_BUDGET_BYTES = "ARGUS_ZWORD_BUDGET_BYTES"
ENV_TIMEOUT = "ARGUS_ZWORD_TIMEOUT"
ENV_COMMIT = "ARGUS_ZWORD_COMMIT"
#: Operator-approved directories an ``import_artifact`` may read a sample from.
#: ``os.pathsep``-separated. A path that is neither inside one of these nor
#: already inside the import directory is refused, so the tool cannot be used
#: as a general-purpose local-file reader.
ENV_SOURCE_ROOTS = "ARGUS_ZWORD_SOURCE_ROOTS"
ENV_DATA_DIR = "ARGUS_DATA_DIR"

#: The operations exposed to REA. Deliberately static-only: patching,
#: debugging, emulation and annotating stay with the existing Argus tools.
OPERATIONS: tuple[str, ...] = (
    "import_artifact",
    "inspect_artifact",
    "find_function",
    "decompile",
    "callers",
    "callees",
    "xrefs",
    "find_string",
    "diff_binaries",
)

#: Default cap on an accepted sample (256 MiB). Large enough for real
#: firmware images and app bundles, small enough that a copy is cheap.
DEFAULT_MAX_BYTES = 256 * 1024 * 1024
#: Default per-invocation wall clock. Whole-binary work is seconds, not minutes.
DEFAULT_TIMEOUT = 300
#: How many times one call may be repeated while Zword reports ``preparing``.
PREPARING_ATTEMPTS = 3
#: Pause between those attempts, in seconds.
PREPARING_SLEEP = 1.5


class ZwordError(RuntimeError):
    """Base class for adapter failures (never escapes as a tool crash)."""


class ZwordUnavailable(ZwordError):
    """Zword is not installed, or the operator disabled it."""


class ZwordArtifactError(ZwordError):
    """The requested sample is not an approved, safe input."""


class ZwordExecutionError(ZwordError):
    """Zword ran but failed, timed out or returned an unusable document.

    ``payload`` keeps the document Zword printed, when there was one, so a
    caller can explain *why* the process failed without treating it as a
    successful analysis.
    """

    def __init__(self, message: str, payload: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.payload = payload or {}


# ── configuration ────────────────────────────────────────────────────────────


def data_dir() -> Path:
    """Argus's data root: ``ARGUS_DATA_DIR`` or ``~/.argus``."""
    configured = os.environ.get(ENV_DATA_DIR, "").strip()
    return Path(configured).expanduser() if configured else Path.home() / ".argus"


def _configured(variable: str) -> bool:
    """True when the operator named this location explicitly."""
    return bool(os.environ.get(variable, "").strip())


def import_root() -> Path:
    """The only directory samples may be read from (configured spelling)."""
    configured = os.environ.get(ENV_IMPORT_ROOT, "").strip()
    if configured:
        return Path(configured).expanduser()
    return data_dir() / "zword" / "imports"


def source_roots() -> tuple[Path, ...]:
    """Directories an import may copy a sample *from*.

    Separate from the destination import root on purpose: the import root is
    writable by this adapter, the source roots are read-only inputs the operator
    approved. With ``ARGUS_ZWORD_SOURCE_ROOTS`` unset, the only source is the
    dedicated staging directory ``<data>/zword/sources`` — never an arbitrary
    filesystem path the model happens to name.
    """
    configured = os.environ.get(ENV_SOURCE_ROOTS, "").strip()
    if configured:
        return tuple(
            Path(entry).expanduser() for entry in configured.split(os.pathsep) if entry.strip()
        )
    return (data_dir() / "zword" / "sources",)


def store_dir() -> Path:
    """Zword's private analysis store (indexes, sweeps, artifacts)."""
    configured = os.environ.get(ENV_STORE, "").strip()
    if configured:
        return Path(configured).expanduser()
    return data_dir() / "zword" / "store"


def evidence_dir() -> Path:
    """Where this adapter writes durable analysis records."""
    configured = os.environ.get(ENV_EVIDENCE_DIR, "").strip()
    if configured:
        return Path(configured).expanduser()
    return data_dir() / "zword" / "evidence"


def max_bytes() -> int:
    return _positive_int(os.environ.get(ENV_MAX_BYTES), DEFAULT_MAX_BYTES)


def _budget_bytes() -> int:
    return _positive_int(os.environ.get(ENV_BUDGET_BYTES), max_bytes())


def budget_bytes() -> int:
    """Largest sample this engagement will decompile with Zword."""
    return _budget_bytes()


def timeout_seconds() -> int:
    return _positive_int(os.environ.get(ENV_TIMEOUT), DEFAULT_TIMEOUT)


def _positive_int(raw: str | None, default: int) -> int:
    if raw is None or not str(raw).strip():
        return default
    try:
        value = int(str(raw).strip())
    except ValueError:
        logger.warning("Ignoring non-numeric setting %r; using %d", raw, default)
        return default
    return value if value > 0 else default


def disabled_by_operator() -> bool:
    """True when this backend is switched off.

    Delegates to the shared dependency contract in ``tools.tool_utils`` so the
    switch that hides the tools from the planner is the same one that stops
    the adapter, instead of two spellings that can drift apart.
    """
    try:
        from tools.tool_utils import declared_dependency_disabled

        return declared_dependency_disabled("zword")
    except Exception:  # pragma: no cover - import machinery failure
        return os.environ.get(ENV_DISABLED, "").strip().lower() in ("1", "true", "yes", "on")


# ── availability ─────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class ZwordInstall:
    """What was found on this machine, and whether it is usable."""

    available: bool
    reason: str | None = None
    binary: str | None = None
    version: str | None = None
    mcp_binary: str | None = None
    source_commit: str | None = None
    store: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "reason": self.reason,
            "binary": self.binary,
            "version": self.version,
            "mcp_binary": self.mcp_binary,
            "source_commit": self.source_commit,
            "store": self.store,
        }


_VERSION_RE = re.compile(r"(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?)")


def _resolve_binary(env_var: str, name: str) -> str | None:
    """Resolve an executable: explicit env override, then the worker PATH.

    For ``zword`` this delegates to ``tools.tool_utils.resolve_declared_binary``
    — the one contract the registry's dependency gate, the MCP launch check and
    this adapter share. Otherwise an explicit ``ARGUS_ZWORD_BIN`` would produce
    a healthy adapter behind nine tools the planner had already filtered out as
    "dependency not installed on PATH".
    """
    try:
        from tools.tool_utils import (
            DECLARED_BINARY_ENV_OVERRIDES,
            resolve_declared_binary,
        )

        if name in DECLARED_BINARY_ENV_OVERRIDES:
            return resolve_declared_binary(name)
    except Exception:  # pragma: no cover - import machinery failure
        pass

    override = os.environ.get(env_var, "").strip()
    if override:
        candidate = Path(override).expanduser()
        return str(candidate) if candidate.is_file() else None
    try:
        from tools.tool_utils import resolve_tool_binary

        resolved = resolve_tool_binary(name)
    except Exception:  # pragma: no cover - import machinery failure
        resolved = shutil.which(name)
    return resolved


def detect_install(*, probe_version: bool = True) -> ZwordInstall:
    """Report whether Zword can be used, and which build it is.

    Never raises: a missing, disabled or broken installation is a normal,
    reportable state that must not stop an assessment.
    """
    if disabled_by_operator():
        return ZwordInstall(
            available=False,
            reason=f"disabled by {ENV_DISABLED}",
            store=str(store_dir()),
        )

    binary = _resolve_binary(ENV_BIN, "zword")
    if not binary:
        return ZwordInstall(
            available=False,
            reason=(
                "zword executable not found (set "
                f"{ENV_BIN} to its absolute path, or add its directory to ARGUS_EXTRA_PATH/PATH)"
            ),
            store=str(store_dir()),
        )

    version = _probe_version(binary) if probe_version else None
    if probe_version and version is None:
        return ZwordInstall(
            available=False,
            reason=f"{binary} did not report a version (zword --version failed)",
            binary=binary,
            mcp_binary=_resolve_binary(ENV_MCP_BIN, "zword-mcp"),
            store=str(store_dir()),
        )

    return ZwordInstall(
        available=True,
        binary=binary,
        version=version,
        mcp_binary=_resolve_binary(ENV_MCP_BIN, "zword-mcp"),
        source_commit=(os.environ.get(ENV_COMMIT, "").strip() or None),
        store=str(store_dir()),
    )


def _probe_version(binary: str) -> str | None:
    try:
        proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=30,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("zword --version failed: %s", exc)
        return None
    text = f"{proc.stdout}\n{proc.stderr}".strip()
    if proc.returncode != 0 and not text:
        return None
    match = _VERSION_RE.search(text)
    return match.group(1) if match else (text.splitlines()[0] if text else None)


def is_available() -> bool:
    return detect_install(probe_version=False).available


# ── artifact containment ─────────────────────────────────────────────────────


@dataclass(frozen=True)
class Artifact:
    """An approved sample, identified well enough to cite in evidence."""

    name: str
    path: str
    sha256: str
    size: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "path": self.path,
            "sha256": self.sha256,
            "size": self.size,
        }


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def resolve_artifact(path: str | os.PathLike[str], *, root: Path | None = None) -> Artifact:
    """Validate *path* as an approved sample and return its identity.

    Refusals are deliberate and separately worded, because they need different
    fixes: traversal, a symlink pointing outside the import directory, a
    symlink inside it, a non-regular file (fifo/device), an oversized input and
    a plain "not there".

    The order matters: the raw text is rejected for ``..`` before any
    filesystem access, then the *real* path is contained in the *real* import
    root, so neither ``a/../../etc/passwd`` nor ``link -> /etc/passwd`` can
    reach a file the operator never approved.
    """
    raw = str(path or "").strip()
    if not raw:
        raise ZwordArtifactError("artifact path is required")
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        raise ZwordArtifactError("artifact path contains control characters")
    parts = Path(raw).parts
    if ".." in parts:
        raise ZwordArtifactError(
            f"artifact path {raw!r} contains traversal segments; pass a path inside the import directory"
        )

    root_path = (root or import_root()).expanduser()
    try:
        root_real = root_path.resolve(strict=False)
    except OSError as exc:  # pragma: no cover - unreadable parent
        raise ZwordArtifactError(f"import root {root_path} is unusable: {exc}") from exc

    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = root_real / candidate

    # A symlink is refused by name, before it is followed: resolving it first
    # would make the escape check pass for a link that points anywhere, and an
    # operator auditing the import directory must see the bytes that were
    # actually analysed, not whatever the link pointed at later.
    if candidate.is_symlink():
        raise ZwordArtifactError(
            f"artifact {raw!r} is a symlink; import a regular file copy instead"
        )

    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError as exc:
        raise ZwordArtifactError(f"artifact {raw!r} does not exist") from exc
    except OSError as exc:
        raise ZwordArtifactError(f"artifact {raw!r} is unreadable: {exc}") from exc

    if not _is_within(resolved, root_real):
        raise ZwordArtifactError(
            f"artifact {raw!r} resolves outside the approved import directory {root_real}"
        )
    if not resolved.is_file():
        raise ZwordArtifactError(f"artifact {raw!r} is not a regular file")

    size = resolved.stat().st_size
    limit = max_bytes()
    if size == 0:
        raise ZwordArtifactError(f"artifact {raw!r} is empty")
    if size > limit:
        raise ZwordArtifactError(
            f"artifact {raw!r} is {size} bytes, above the configured limit of {limit} "
            f"({ENV_MAX_BYTES})"
        )

    return Artifact(
        name=resolved.name,
        path=str(resolved),
        sha256=sha256_file(resolved),
        size=size,
    )


def _safe_component(value: str, *, label: str) -> str:
    """One path component, letters/digits/._- only (no separators, no dots)."""
    text = str(value or "").strip()
    if not text or text in (".", ".."):
        raise ZwordArtifactError(f"{label} is not a valid path component: {value!r}")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", text):
        raise ZwordArtifactError(
            f"{label} must be letters, digits, dot, underscore or dash: {value!r}"
        )
    return text


def _real_root(path: Path, *, label: str) -> Path:
    """Resolve a configured root, refusing one that is not a directory.

    ``strict=False`` so a root that does not exist yet resolves to itself
    (creating it is the import's job); an existing symlink is resolved, and the
    containment checks below then run against the real path.
    """
    try:
        return path.expanduser().resolve(strict=False)
    except OSError as exc:  # pragma: no cover - unreadable parent
        raise ZwordArtifactError(f"{label} {path} is unusable: {exc}") from exc


def _data_anchor() -> Path:
    """The canonical trust anchor for Argus's data directory.

    Only the anchor itself is resolved. A symlinked ``ARGUS_DATA_DIR`` — an
    operator keeping data on another volume — and a platform alias such as
    macOS ``/var -> /private/var`` are normal behaviour, not an escape. Every
    directory *below* the anchor is managed by Argus, so a link there is a
    redirect nobody asked for.
    """
    return _real_root(data_dir(), label="data directory")


def _managed_default_path(relative: tuple[str, ...], *, label: str) -> Path:
    """Resolve a *default* Zword directory and refuse a redirected ancestor.

    ``relative`` is the path below ``ARGUS_DATA_DIR`` (``("zword", "imports")``
    and friends). Checking only the final directory is not enough: a symlinked
    ``<data>/zword`` moves the imports, sources, store and evidence somewhere
    the engagement never audits, while every recorded path still reads as if it
    were inside the data directory. So the *resolved* location must stay inside
    the managed ``<data>/zword`` area, and no component below the anchor may be
    a symlink.

    Applies to defaults only. An operator who sets ``ARGUS_ZWORD_*`` chose a
    location deliberately; those keep the documented behaviour.
    """
    spelled = data_dir().joinpath(*relative)
    try:
        resolved = spelled.resolve(strict=False)
    except OSError as exc:  # pragma: no cover - unreadable parent
        raise ZwordArtifactError(f"{label} {spelled} is unusable: {exc}") from exc

    anchor_real = _data_anchor()
    zone = anchor_real / "zword"
    if resolved != zone and not _is_within(resolved, zone):
        raise ZwordArtifactError(
            f"default {label} {spelled} resolves to {resolved}, outside the Argus data "
            f"directory's managed Zword area ({zone}); refusing to follow a redirected "
            "managed directory"
        )

    current = anchor_real
    for part in relative:
        current = current / part
        if current.is_symlink():
            raise ZwordArtifactError(
                f"default {label} {spelled} has a symlinked component ({current}); refusing "
                "to read or write through a redirected managed directory"
            )
    return resolved


def resolved_import_root() -> Path:
    """The import directory an operation may actually use.

    A default import root must be a real directory inside the managed Zword
    area. An explicitly configured ``ARGUS_ZWORD_IMPORT_ROOT`` is an operator
    decision and keeps its documented behaviour: it may live anywhere, and it
    may itself be a link.
    """
    if _configured(ENV_IMPORT_ROOT):
        return _real_root(import_root(), label="import root")
    return _managed_default_path(("zword", "imports"), label="import root")


def resolved_source_roots() -> tuple[Path, ...]:
    """The approved source directories, with a default that cannot be redirected."""
    if _configured(ENV_SOURCE_ROOTS):
        return tuple(
            _real_root(entry.expanduser(), label="source root") for entry in source_roots()
        )
    return (_managed_default_path(("zword", "sources"), label="source directory"),)


def resolved_store_dir() -> Path:
    """Zword's store, with a default that cannot be redirected."""
    if _configured(ENV_STORE):
        return _real_root(store_dir(), label="store root")
    return _managed_default_path(("zword", "store"), label="store root")


def resolved_evidence_dir() -> Path:
    """The evidence root, with a default that cannot be redirected."""
    if _configured(ENV_EVIDENCE_DIR):
        return _real_root(evidence_dir(), label="evidence directory")
    return _managed_default_path(("zword", "evidence"), label="evidence directory")


def _check_bounded_regular_file(resolved: Path, *, raw: str, label: str) -> int:
    """Shared size/regular-file gate for sources and imports."""
    if not resolved.is_file():
        raise ZwordArtifactError(f"{label} {raw!r} is not a regular file")
    size = resolved.stat().st_size
    limit = max_bytes()
    if size == 0:
        raise ZwordArtifactError(f"{label} {raw!r} is empty")
    if size > limit:
        raise ZwordArtifactError(
            f"{label} {raw!r} is {size} bytes, above the configured limit of {limit} "
            f"({ENV_MAX_BYTES})"
        )
    return size


def _reject_unsafe_path_text(raw: str) -> None:
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        raise ZwordArtifactError("path contains control characters")
    if ".." in Path(raw).parts:
        raise ZwordArtifactError(
            f"path {raw!r} contains traversal segments; pass an approved path"
        )


def authorize_source(source: str | os.PathLike[str], *, root: Path | None = None) -> Artifact:
    """Authorize *source* as an importable sample and return its identity.

    The authorization contract is deliberately narrow, because this is the one
    Zword entry point that reads a file the engagement did not produce:

    * an ``import_artifact`` *source* must already be inside the approved import
      directory (a re-import) or inside one of :func:`source_roots`
      (``ARGUS_ZWORD_SOURCE_ROOTS``, default ``<data>/zword/sources``),
    * the final component may not be a symlink, and the real path — not the
      spelled one — decides containment, so ``link -> /etc/passwd`` fails,
    * the file must be a regular, non-empty, bounded file.

    A relative path is resolved inside the approved roots, never against the
    caller's working directory: cwd is not an authorization.
    """
    raw = str(source or "").strip()
    if not raw:
        raise ZwordArtifactError("source path is required")
    _reject_unsafe_path_text(raw)

    if root is not None:
        root_real = _real_root(Path(root).expanduser(), label="import root")
    else:
        root_real = resolved_import_root()
    roots = [root_real]
    for resolved in resolved_source_roots():
        if resolved not in roots:
            roots.append(resolved)

    candidate = Path(raw).expanduser()
    candidates = [candidate] if candidate.is_absolute() else [r / candidate for r in roots]

    for spelled in candidates:
        if spelled.is_symlink():
            raise ZwordArtifactError(
                f"source {raw!r} is a symlink; pass the real file so the import is auditable"
            )
        try:
            resolved = spelled.resolve(strict=True)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ZwordArtifactError(f"source {raw!r} is unreadable: {exc}") from exc

        if not any(_is_within(resolved, allowed) for allowed in roots):
            raise ZwordArtifactError(
                f"source {raw!r} resolves outside the approved source directories "
                f"({', '.join(str(r) for r in roots)}); set {ENV_SOURCE_ROOTS} to approve its directory"
            )
        size = _check_bounded_regular_file(resolved, raw=raw, label="source")
        return Artifact(
            name=resolved.name,
            path=str(resolved),
            sha256=sha256_file(resolved),
            size=size,
        )

    approved = ", ".join(str(r) for r in roots)
    raise ZwordArtifactError(
        f"source {raw!r} does not exist in any approved source directory ({approved})"
    )


#: The only mode an import or evidence directory may have.
PRIVATE_DIRECTORY_MODE = 0o700
#: True when the platform carries real POSIX permission bits. Windows stores
#: ACLs, and ``os.chmod`` there can only toggle the read-only flag, so the 0700
#: promise is neither verifiable nor claimable.
_POSIX_PERMISSIONS = os.name != "nt"


def _directory_mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


#: A URL is never a local input, whatever the tool's argument is called.
_URL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


def approval_roots(operation: str) -> tuple[Path, ...]:
    """Directories a *relative* path for *operation* may resolve inside.

    ``import_artifact`` reads a source, so it may name anything in the approved
    import directory or in the approved source roots; every other operation
    reads the engagement's imported copy and may only name the import root.
    """
    if operation == "import_artifact":
        return (resolved_import_root(), *resolved_source_roots())
    return (resolved_import_root(),)


def zword_path_input_error(operation: str, raw: str) -> str | None:
    """Why *raw* is not a usable local input for *operation*, or ``None``.

    This is the pre-flight half of the contract, shared by the MCP gate and
    mirrored by the native TUI runner, so the same input is accepted or refused
    before any process starts on either execution path. Directory
    authorization stays with :func:`authorize_source` / :func:`resolve_artifact`;
    these checks only decide that the path is well-formed, that it names a
    regular file, and — for a **relative** path — which approved root it is
    resolved inside.

    A relative path is never resolved against the process working directory:
    cwd is not an authorization. It is looked for in exactly the roots the
    backend itself will search, which is what makes a relative source accepted
    by the backend acceptable here instead of being refused on the way in.
    """
    text = (raw or "").strip()
    if not text:
        return None  # a missing value is the tool's own validation
    if "\x00" in text or "\n" in text or "\r" in text:
        return "local input path contains control characters"
    if _URL_SCHEME_RE.match(text):
        return f"local input {text!r} is a URL, not a filesystem path"
    try:
        parts = Path(text).parts
    except (OSError, ValueError) as exc:  # pragma: no cover - exotic platform
        return f"local input {text!r} is not a usable path: {exc}"
    if ".." in parts:
        return (
            f"local input {text!r} contains traversal segments; pass a path inside an "
            "approved Zword directory"
        )

    try:
        roots = approval_roots(operation)
    except ZwordArtifactError as exc:
        return str(exc)

    candidate = Path(text).expanduser()
    if candidate.is_absolute():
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

    for root in roots:
        joined = root / candidate
        if joined.is_symlink():
            return f"local input {text!r} is a symlink; pass the real file"
        try:
            resolved = joined.resolve(strict=True)
        except FileNotFoundError:
            continue
        except OSError as exc:  # pragma: no cover - unreadable parent
            return f"local input {text!r} is unreadable: {exc}"
        if not _is_within(resolved, root):
            return (
                f"local input {text!r} resolves outside the approved Zword directory {root}; "
                "refusing to follow it"
            )
        if not resolved.is_file():
            return f"local input {text!r} is not a regular file"
        return None

    approved = ", ".join(str(root) for root in roots)
    return (
        f"local input {text!r} does not exist in any approved Zword directory ({approved}); "
        "pass a path inside one of them, or an absolute path"
    )


def _ensure_private_directory(
    path: Path, *, label: str, warnings: list[str] | None = None
) -> Path:
    """Create (or adopt) *path* as a private directory and return its real path.

    Used for the import root, per-engagement import directories, the Zword
    store and evidence directories. Two refusals are deliberate:

    * writing through a symlink — a link at the engagement directory is exactly
      the escape that would otherwise place a file outside the import root;
    * continuing with permissions that are *not* private — a warning logged and
      swallowed left the documented privacy contract unenforced, so a directory
      that cannot be made 0700 is now a refusal instead of a claim.

    On a platform without POSIX permission bits the limitation is stated
    truthfully (in ``warnings`` when the caller collects them) rather than
    pretending the directory is private.
    """
    if path.is_symlink():
        raise ZwordArtifactError(f"{label} {path} is a symlink; refusing to write through it")
    try:
        path.mkdir(parents=True, exist_ok=True, mode=PRIVATE_DIRECTORY_MODE)
    except OSError as exc:
        raise ZwordArtifactError(f"{label} {path} is unusable: {exc}") from exc
    if path.is_symlink():  # re-check after creation (race with a replacing link)
        raise ZwordArtifactError(f"{label} {path} became a symlink; refusing to write through it")

    if not _POSIX_PERMISSIONS:
        note = (
            f"{label} {path}: POSIX permission bits are not enforceable on this platform; "
            "directory privacy is not claimed"
        )
        logger.warning("%s", note)
        if warnings is not None:
            warnings.append(note)
        return path.resolve(strict=True)

    try:
        mode = _directory_mode(path)
    except OSError as exc:  # pragma: no cover - defensive
        raise ZwordArtifactError(f"{label} {path} is unreadable: {exc}") from exc

    if mode & 0o077:
        try:
            os.chmod(path, PRIVATE_DIRECTORY_MODE)
        except OSError as exc:
            raise ZwordArtifactError(
                f"{label} {path} is {oct(mode)}, not private, and its permissions could not "
                f"be set to {oct(PRIVATE_DIRECTORY_MODE)}: {exc}"
            ) from exc
        try:
            mode = _directory_mode(path)
        except OSError as exc:  # pragma: no cover - defensive
            raise ZwordArtifactError(f"{label} {path} is unreadable: {exc}") from exc
        if mode & 0o077:
            raise ZwordArtifactError(
                f"{label} {path} could not be made private (it is {oct(mode)} after chmod); "
                "refusing to write there"
            )
    return path.resolve(strict=True)


def _write_private_file(path: Path, data: bytes) -> None:
    """Atomically create *path* as a 0600 file, never through a symlink."""
    directory = path.parent
    fd, tmp_name = tempfile.mkstemp(dir=directory, prefix=".tmp-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except OSError:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def import_artifact(
    source: str | os.PathLike[str],
    *,
    engagement_id: str | None = None,
    root: Path | None = None,
) -> Artifact:
    """Copy an authorized sample into the restricted import directory.

    The copy is what Zword analyses: the original stays untouched, the sample
    is content-addressed by its full SHA-256 so repeated imports of the same
    build reuse one file, and the copy is read-only. Nothing is executed.

    Every filesystem step is explicit about symlinks and containment: the
    destination directory chain is refused when any configured component is a
    symlink, the destination is resolved and re-checked before anything is
    written, the copy is staged in a private temp file and ``os.replace``d into
    place, and the copied bytes are re-hashed and compared with the source
    digest. A truncated-hash name is never trusted to mean "same content".
    """
    # A default import root that has been replaced by a symlink — or moved by a
    # symlinked ancestor such as ``<data>/zword`` — is an escape, not a
    # configuration: the samples would land wherever the link points while every
    # path in the evidence record still read as if they were inside the data
    # directory. An explicitly configured ARGUS_ZWORD_IMPORT_ROOT may be a link,
    # because the operator asked for that location.
    if root is not None:
        configured_root = Path(root).expanduser()
        root_real = _real_root(configured_root, label="import root")
    elif _configured(ENV_IMPORT_ROOT):
        configured_root = import_root()
        root_real = _real_root(configured_root, label="import root")
    else:
        root_real = resolved_import_root()

    source_artifact = authorize_source(source, root=root)

    root_real = _ensure_private_directory(root_real, label="import root")
    engagement_component = (
        _safe_component(engagement_id, label="engagement_id") if engagement_id else "unassigned"
    )

    destination_dir = root_real / engagement_component
    destination_dir = _ensure_private_directory(destination_dir, label="import directory")
    if not _is_within(destination_dir, root_real):
        raise ZwordArtifactError(
            f"import directory {destination_dir} resolves outside the import root {root_real}"
        )

    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", source_artifact.name)[:80] or "sample"
    destination = destination_dir / f"{source_artifact.sha256}-{safe_name}"

    if destination.exists() or destination.is_symlink():
        if destination.is_symlink() or not destination.is_file():
            raise ZwordArtifactError(
                f"import destination {destination} is not a regular file; refusing to reuse it"
            )
        existing = sha256_file(destination)
        if existing != source_artifact.sha256:
            raise ZwordArtifactError(
                f"import destination {destination} holds different content "
                "(digest mismatch); refusing to reuse it"
            )
        return resolve_artifact(destination, root=root_real)

    try:
        fd, tmp_name = tempfile.mkstemp(dir=destination_dir, prefix=".import-")
        try:
            os.fchmod(fd, 0o400)
            with os.fdopen(fd, "wb") as handle:
                with open(source_artifact.path, "rb") as src:
                    shutil.copyfileobj(src, handle, 1024 * 1024)
                handle.flush()
                os.fsync(handle.fileno())
            copied = sha256_file(Path(tmp_name))
            if copied != source_artifact.sha256:
                raise ZwordArtifactError(
                    "the imported copy does not match the source digest; nothing was imported"
                )
            os.replace(tmp_name, destination)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
    except OSError as exc:
        raise ZwordArtifactError(
            f"could not copy {source_artifact.name!r} into the import directory: {exc}"
        ) from exc

    return resolve_artifact(destination, root=root_real)


# ── execution ────────────────────────────────────────────────────────────────


def _prepare_store(store: Path | None = None) -> Path:
    """Create Zword's store if needed, private to this user.

    Zword refuses a store root other accounts can read ("store root is not
    private to this user") because the store holds copies of evidence. The
    default location is ours, so it is created ``0700`` and a default that
    cannot be made private is refused rather than followed: silently continuing
    meant the store's privacy depended on the operator's umask. An explicitly
    configured ``ARGUS_ZWORD_STORE`` that already exists is left exactly as the
    operator made it and Zword's own check decides; one we create is tightened
    like a default.
    """
    store = store if store is not None else resolved_store_dir()
    if store.is_symlink():
        raise ZwordArtifactError(
            f"store root {store} is a symlink; refusing to write through it"
        )
    existed = store.exists()
    try:
        store.mkdir(parents=True, exist_ok=True, mode=PRIVATE_DIRECTORY_MODE)
    except OSError as exc:
        raise ZwordArtifactError(f"store root {store} is unusable: {exc}") from exc
    if not _configured(ENV_STORE) or not existed:
        return _ensure_private_directory(store, label="store root")
    return store.resolve(strict=True)


def _command_for(
    operation: str,
    *,
    binary: str,
    store: Path,
    artifact: Artifact,
    second: Artifact | None = None,
    function: str | None = None,
    address: str | None = None,
    text: str | None = None,
    view: str | None = None,
) -> list[str]:
    """Build the argv for one operation (list form; never a shell string)."""
    limit = str(max_bytes())
    base = [binary]
    target = artifact.path

    if operation == "import_artifact":
        return [*base, "import", target, "--store", str(store), "--max-input-bytes", limit]
    if operation == "inspect_artifact":
        # `inspect` reads the file directly and needs no store.
        return [*base, "inspect", target]
    if operation == "find_function":
        if not function:
            raise ZwordExecutionError("find_function needs a function name")
        return [
            *base, "find-function", target, function,
            "--detail", "full", "--store", str(store), "--max-input-bytes", limit,
        ]
    if operation == "decompile":
        subject = function or address
        if not subject:
            raise ZwordExecutionError("decompile needs a function name or an address")
        return [
            *base, "decompile", target, subject, "--evidence", "--detail", "full",
            "--store", str(store), "--max-input-bytes", limit,
        ]
    if operation in ("callers", "callees", "xrefs"):
        subject = function or address
        if not subject:
            raise ZwordExecutionError(f"{operation} needs a function name or an address")
        return [
            *base, operation, target, subject,
            "--detail", "full", "--store", str(store), "--max-input-bytes", limit,
        ]
    if operation == "find_string":
        if not text:
            raise ZwordExecutionError("find_string needs the text to search for")
        return [
            *base, "find-string", target, text,
            "--detail", "full", "--store", str(store), "--max-input-bytes", limit,
        ]
    if operation == "diff_binaries":
        if second is None:
            raise ZwordExecutionError("diff_binaries needs a second (new) artifact")
        return [
            *base, "diff", target, second.path, "--view", view or "changed",
            "--detail", "full", "--store", str(store), "--max-input-bytes", limit,
        ]
    raise ZwordExecutionError(f"unsupported operation {operation!r}")


def _invoke(argv: list[str], *, timeout: int) -> dict[str, Any]:
    """Run one Zword command and parse its single JSON document.

    Zword prints exactly one JSON document on stdout for every command. A
    non-JSON answer, a truncated document, a timeout or a crashed process all
    become :class:`ZwordExecutionError` with a message an operator can act
    on — never a partially-parsed "success".
    """
    started = time.monotonic()
    try:
        proc = subprocess.run(  # noqa: S603 - list argv, validated paths, no shell
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ZwordExecutionError(f"zword timed out after {timeout}s") from exc
    except OSError as exc:
        raise ZwordExecutionError(f"could not run zword: {exc}") from exc

    duration_ms = int((time.monotonic() - started) * 1000)
    stdout = (proc.stdout or "").strip()
    stderr_detail = (proc.stderr or "").strip().splitlines()
    stderr_tail = stderr_detail[-1] if stderr_detail else ""

    if not stdout:
        raise ZwordExecutionError(
            f"zword exited {proc.returncode}" + (f": {stderr_tail}" if stderr_tail else "")
            if proc.returncode != 0
            else "zword produced no output"
        )

    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise ZwordExecutionError(
            f"zword returned a malformed JSON document ({exc.msg} at byte {exc.pos})"
            + (f"; stderr: {stderr_tail}" if stderr_tail else "")
        ) from exc
    if not isinstance(payload, dict):
        raise ZwordExecutionError("zword returned an unexpected JSON document (not an object)")

    payload["_duration_ms"] = duration_ms
    payload["_exit_code"] = proc.returncode

    # A non-zero exit is a failure even when the process also printed a
    # well-formed document: a command that reports a partial result and then
    # dies must not be recorded as a completed analysis. The document is kept
    # on the exception so the caller can still explain what Zword said.
    if proc.returncode != 0:
        message = str(payload.get("message") or payload.get("error") or stderr_tail or "").strip()
        raise ZwordExecutionError(
            f"zword exited {proc.returncode}" + (f": {message}" if message else ""),
            payload=payload,
        )
    return payload


#: Statuses that carry an answer REA can use. ``partial``/``incomplete`` stay
#: successes because Zword states exactly which parts it could not prove, which
#: is information, not an error to swallow.
_ANSWERED_STATUSES = frozenset({"ok", "complete", "partial", "incomplete"})
#: Statuses that mean "this answer is whole". A `partial` answer is still a
#: real answer, so it clears `success`, but it must not be called complete: the
#: caller decides whether the missing rows matter for this engagement.
_COMPLETE_STATUSES = frozenset({"ok", "complete"})
#: Statuses that mean "not answered yet": the index is still building, so this
#: is not an analysis and must never be reported as a completed one.
_PENDING_STATUSES = frozenset({"preparing"})
#: Statuses that mean "Zword cannot answer this": a truthful negative that is
#: handed back to the existing REA tools, not a successful analysis.
_REJECTED_STATUSES = frozenset({"unsupported", "absent", "failed"})

#: What REA falls back to when Zword cannot handle a sample. Named so the
#: handoff is explicit, and so no code path claims an automated fallback it
#: did not perform.
EXISTING_REA_TOOLS = (
    "ghidra_headless",
    "radare2",
    "angr",
    "capstone",
    "unicorn",
    "qiling",
)


def _status_of(payload: dict[str, Any]) -> str:
    status = payload.get("status")
    if isinstance(status, str) and status:
        return status
    if payload.get("error"):
        return "error"
    return "ok"


def _observations(operation: str, payload: dict[str, Any], artifact: Artifact) -> list[dict[str, Any]]:
    """Turn a Zword answer into the observation records Argus records.

    These are observations, not findings: each carries ``confidence:
    "candidate"`` and the parser maps it to the registry's CANDIDATE tier, so
    nothing here can be promoted to a confirmed vulnerability without passing
    Argus's existing verification lifecycle.
    """
    status = _status_of(payload)
    common = {
        "operation": operation,
        "binary_sha256": artifact.sha256,
        "binary_name": artifact.name,
        "status": status,
    }
    observations: list[dict[str, Any]] = []

    # A pending index and an unanalysable sample are answers *about* the run,
    # not analyses of it. They are stated as such — never as a decompilation
    # of a function that was not decompiled, and never as a support claim.
    if status in _PENDING_STATUSES:
        observations.append(
            {
                **common,
                "type": f"{operation}_pending",
                "title": (
                    f"{operation} on {artifact.name}: Zword is still preparing its index"
                    " (no analysis yet)"
                ),
                "retryable": True,
                "detail": payload.get("note") or payload.get("next"),
                "confidence": "candidate",
            }
        )
        return observations
    if status in _REJECTED_STATUSES or payload.get("supported") is False:
        observations.append(
            {
                **common,
                "type": f"{operation}_handoff",
                "title": (
                    f"{operation} on {artifact.name}: Zword cannot analyse this sample"
                    " — hand off to the existing REA tools"
                ),
                "handoff": list(EXISTING_REA_TOOLS),
                "detail": payload.get("message") or payload.get("note"),
                "confidence": "candidate",
            }
        )
        return observations

    if operation == "import_artifact":
        observations.append(
            {
                **common,
                "type": "binary_import",
                "title": f"Imported {artifact.name} into Zword",
                "binary_id": payload.get("binary_id"),
                "size": payload.get("size", artifact.size),
            }
        )
        return observations

    if operation == "inspect_artifact":
        image = payload.get("image") if isinstance(payload.get("image"), dict) else {}
        observations.append(
            {
                **common,
                "type": "binary_identity",
                "title": f"{artifact.name}: {payload.get('kind') or image.get('format') or 'unknown format'}",
                "kind": payload.get("kind"),
                "architecture": image.get("architecture") or payload.get("architecture"),
                "entry": image.get("entry") or payload.get("entry"),
                "size": payload.get("size", artifact.size),
            }
        )
        return observations

    pseudocode = _pseudocode_of(payload)
    if operation == "decompile":
        function = payload.get("function") if isinstance(payload.get("function"), dict) else {}
        byte_evidence = _first_byte_evidence(payload)
        observations.append(
            {
                **common,
                "type": "function_decompile",
                "title": (
                    f"{function.get('name') or payload.get('address') or 'function'} pseudocode"
                    f" ({payload.get('analysis_status') or _status_of(payload)})"
                ),
                "name": function.get("name"),
                "address": payload.get("address") or function.get("address"),
                "bytes": byte_evidence,
                "chars": len(pseudocode) if pseudocode else 0,
                "confidence": "candidate",
            }
        )
        return observations

    rows = _first_row_list(payload, operation)
    if operation == "diff_binaries":
        for row in rows[:50]:
            if not isinstance(row, dict):
                continue
            old_side = row.get("old") if isinstance(row.get("old"), dict) else {}
            new_side = row.get("new") if isinstance(row.get("new"), dict) else {}
            name = new_side.get("name") or old_side.get("name")
            changed = list(row.get("changes") or [])
            observations.append(
                {
                    **common,
                    "type": f"binary_diff_{row.get('class') or 'changed'}",
                    "title": (
                        f"{name or 'function'} {row.get('class') or 'changed'}"
                        + (f" ({', '.join(changed)})" if changed else "")
                    )[:200],
                    "name": name,
                    "address": new_side.get("address") or old_side.get("address"),
                    "old_address": old_side.get("address"),
                    "new_address": new_side.get("address"),
                    "changes": changed,
                    "confidence": "candidate",
                }
            )
        if not observations:
            observations.append(
                {
                    **common,
                    "type": "diff_binaries_empty",
                    "title": f"diff_binaries on {artifact.name}: no changed rows",
                    "detail": payload.get("note"),
                    "confidence": "candidate",
                }
            )
        return observations

    for row in rows[:50]:
        if not isinstance(row, dict):
            continue
        name = row.get("name") or row.get("function") or row.get("symbol")
        address = row.get("address") or row.get("start") or row.get("target")
        if operation == "find_string":
            # Strings carry their referencing functions as a nested list.
            callers = [
                f.get("address") for f in (row.get("functions") or []) if isinstance(f, dict)
            ]
            observations.append(
                {
                    **common,
                    "type": "string_reference",
                    "title": _observation_title(
                        operation, row.get("text") or row.get("value"), address, row
                    ),
                    "name": row.get("text") or row.get("value"),
                    "address": address,
                    "section": row.get("section"),
                    "encoding": row.get("encoding"),
                    "byte_length": row.get("byte_length"),
                    "references_total": row.get("references_total"),
                    "callers": callers,
                    "caller_sites": [
                        site
                        for f in (row.get("functions") or [])
                        if isinstance(f, dict)
                        for site in (f.get("sites") or [])
                    ],
                    "bytes": row.get("encoding"),
                    "confidence": "candidate",
                }
            )
            continue
        observations.append(
            {
                **common,
                "type": (
                    f"function_{operation}"
                    if operation in ("find_function", "callers", "callees", "xrefs")
                    else operation
                ),
                "title": _observation_title(operation, name, address, row),
                "name": name,
                "address": address,
                "extent": row.get("extent"),
                "size": row.get("size"),
                "named_by": list(row.get("named_by") or []),
                "via": row.get("via"),
                "call_sites": row.get("call_sites") or row.get("sites"),
                "bytes": row.get("bytes") or row.get("source_bytes"),
                # Reference rows: keep both ends and the instruction so the edge
                # stays checkable from the record alone.
                "from_function": row.get("from_function") or row.get("from"),
                "from_address": row.get("from_address") or row.get("site"),
                "to_function": row.get("to_function") or row.get("callee"),
                "to_address": row.get("to_address") or row.get("target"),
                "instruction": row.get("instruction") or row.get("source_bytes"),
                "detail": row.get("detail") or row.get("note"),
                "confidence": "candidate",
            }
        )

    if not observations:
        # No rows is a real answer (an unreferenced function, a string nobody
        # encodes), not an error. Zword's own note explains what it can and
        # cannot prove, so it is carried instead of being flattened away.
        observations.append(
            {
                **common,
                "type": f"{operation}_empty",
                "title": f"{operation} on {artifact.name}: no matching rows",
                "detail": payload.get("note"),
                "confidence": "candidate",
            }
        )
    return observations


#: Which result key a one-call answer puts its rows under, per operation. The
#: same document can carry several of these (a decompile answer has both a
#: function and its lines), so the operation decides instead of key order.
_ROW_KEYS: dict[str, tuple[str, ...]] = {
    "find_function": ("matches", "functions", "rows", "results"),
    "callers": ("callers", "rows", "results"),
    "callees": ("callees", "rows", "results"),
    "xrefs": ("references", "xrefs", "rows", "results"),
    "find_string": ("strings", "rows", "results"),
    "diff_binaries": (
        "changed", "added", "removed", "identical", "unmatched", "pairs", "rows", "results",
    ),
}


def _first_row_list(payload: dict[str, Any], operation: str = "") -> list[Any]:
    keys = _ROW_KEYS.get(operation, ()) + (
        "matches", "rows", "results", "functions", "callers", "callees", "references",
        "strings", "changed", "added", "removed", "identical", "unmatched", "pairs",
    )
    for key in keys:
        value = payload.get(key)
        if isinstance(value, list):
            return value
        if isinstance(value, dict):
            for nested in value.values():
                if isinstance(nested, list):
                    return nested
    return []


def _pseudocode_of(payload: dict[str, Any]) -> str | None:
    """The pseudocode text of a decompile answer, if there is any."""
    text = payload.get("pseudocode")
    if isinstance(text, str) and text.strip():
        return text
    lines = payload.get("lines")
    if isinstance(lines, list):
        rendered = [
            str(line.get("text"))
            for line in lines
            if isinstance(line, dict) and line.get("text") is not None
        ]
        if rendered:
            return "\n".join(rendered) + "\n"
    return None


def _first_byte_evidence(payload: dict[str, Any]) -> str | None:
    """Concatenate the original instruction bytes Zword cites, bounded.

    This is the "original-byte evidence" half of an answer: the pseudocode line
    and the bytes it came from. It is kept short (``0xADDR:bytes`` pairs) so a
    whole function fits in an observation.
    """
    lines = payload.get("lines")
    if not isinstance(lines, list):
        return None
    pairs: list[str] = []
    for line in lines:
        if not isinstance(line, dict):
            continue
        source = line.get("source")
        if isinstance(source, dict) and source.get("address") and source.get("bytes"):
            pairs.append(f"{source['address']}:{source['bytes']}")
        if len(pairs) >= 8:
            break
    return " ".join(pairs) or None


def _observation_title(operation: str, name: Any, address: Any, row: dict[str, Any]) -> str:
    label = str(name or "").strip() or (f"0x{address:x}" if isinstance(address, int) else str(address or ""))
    if not label:
        label = row.get("kind") or "record"
    verb = {
        "callers": "callers of",
        "callees": "callees of",
        "xrefs": "references to",
        "find_string": "string reference",
        "find_function": "function",
        "diff_binaries": "changed",
    }.get(operation, operation)
    return f"{label} ({verb})"[:200]


def select_backend(
    operation: str,
    *,
    artifact_size: int = 0,
    install: ZwordInstall | None = None,
    budget_bytes: int | None = None,
) -> dict[str, Any]:
    """Decide whether Zword or the existing REA tools should answer.

    This is a policy function, not an orchestrator: it never runs a tool, it
    explains a choice so the decision can be logged and tested. REA remains the
    orchestrator — it passes the current objective and the sample it holds.

    Zword is preferred for whole-binary *static* questions (import, identity,
    function discovery, pseudocode, references, version diffing) because it
    answers them in seconds with byte-level provenance. The existing tools keep
    everything else — symbolic execution, emulation, tracing, dynamic runs,
    patch/debug — and remain the fallback when Zword is absent, disabled, or a
    sample is larger than the configured analysis budget.
    """
    install = install or detect_install()
    budget = budget_bytes if budget_bytes is not None else _budget_bytes()

    if operation not in OPERATIONS:
        return {
            "backend": "existing",
            "reason": f"{operation!r} is not a Zword operation",
            "detail": "symbolic execution, emulation, tracing and dynamic analysis stay with the existing REA tools",
        }
    if not install.available:
        return {
            "backend": "existing",
            "reason": install.reason or "zword is not available",
            "detail": "REA continues with its existing reverse-engineering tools",
        }
    if artifact_size and artifact_size > budget:
        return {
            "backend": "existing",
            "reason": (
                f"sample is {artifact_size} bytes, above the {budget}-byte Zword analysis budget "
                f"({ENV_BUDGET_BYTES})"
            ),
            "detail": "use the existing tools, or raise the budget deliberately for this engagement",
        }
    return {
        "backend": "zword",
        "reason": "fast static analysis with original-byte evidence",
        "detail": "hand deep behaviour work (symbolic execution, emulation) back to the existing tools",
    }


# ── evidence ─────────────────────────────────────────────────────────────────


def _utc_stamp() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")


def _evidence_root(engagement: str) -> tuple[Path, list[str]]:
    """Resolve the private evidence directory for one engagement.

    Privacy contract, in order:

    * the configured (or default) evidence root is resolved, so a symlink is
      followed deliberately rather than written through,
    * a *default* root that resolves somewhere other than ``<data>/zword`` is
      refused — nobody asked for evidence to leave the data directory, so a
      link placed there is an escape, not a configuration,
    * an explicitly configured ``ARGUS_ZWORD_EVIDENCE_DIR`` outside the data
      directory is allowed and reported, because an operator asked for it; the
      warning travels with the record,
    * the directory is created ``0700`` and a directory that *cannot* be made
      private is refused: a logged-and-ignored ``chmod`` failure left the
      privacy claim unenforced.
    """
    warnings: list[str] = []
    configured = _configured(ENV_EVIDENCE_DIR)
    data_real = _data_anchor()
    private_zone = data_real / "zword"

    try:
        root = resolved_evidence_dir()
    except ZwordArtifactError as exc:
        raise ZwordArtifactError(f"evidence directory is unsafe: {exc}") from exc

    if _is_within(root, data_real):
        pass
    elif configured:
        warnings.append(
            f"{ENV_EVIDENCE_DIR} points outside the Argus data directory ({data_real})"
        )
    else:
        raise ZwordArtifactError(
            f"evidence directory {root} resolves outside the Argus data directory "
            f"({data_real}); refusing to record evidence through it"
        )

    try:
        root = _ensure_private_directory(root, label="evidence directory", warnings=warnings)
    except ZwordArtifactError as exc:
        raise ZwordArtifactError(f"evidence directory is unsafe: {exc}") from exc

    engagement_dir = root / engagement
    engagement_dir = _ensure_private_directory(
        engagement_dir, label="evidence engagement directory", warnings=warnings
    )
    if not _is_within(engagement_dir, root):
        raise ZwordArtifactError(
            f"evidence engagement directory {engagement_dir} resolves outside {root}"
        )
    if not _is_within(root, private_zone) and not configured:
        raise ZwordArtifactError(f"evidence directory {root} is outside {private_zone}")
    return engagement_dir, warnings


def _canonical_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """The normalized answer without private bookkeeping keys.

    Names starting with ``_`` are runner metadata (exit code, duration), not
    part of the answer; dropping them keeps the persisted document stable
    between runs so its digest stays meaningful.
    """
    return {k: v for k, v in payload.items() if not k.startswith("_")}


def _write_evidence(
    *,
    operation: str,
    artifact: Artifact,
    second: Artifact | None,
    payload: dict[str, Any],
    observations: list[dict[str, Any]],
    install: ZwordInstall,
    engagement_id: str | None,
    decision: dict[str, Any],
    status: str,
) -> dict[str, Any]:
    """Persist the analysis record (and its artifacts); return refs + privacy.

    The record is written beside the publication point of the run, not inside
    an evidence package: Argus's existing custody code owns package manifests,
    so this hands back ``{path, sha256, type, size_bytes}`` refs in the same
    shape the collector already accepts, and lets that code decide when a
    package is created.

    Everything needed to re-read the evidence without re-running Zword is kept:
    both input binaries (for a diff), the Zword build identity, the operation
    and its status, the engagement, the original addresses and instruction
    bytes (in ``observations``), and the complete normalized answer as a
    content-addressed artifact — not only a digest of it.
    """
    engagement = "unassigned"
    if engagement_id:
        engagement = _safe_component(engagement_id, label="engagement_id")

    base_dir, privacy_warnings = _evidence_root(engagement)
    record_dir = base_dir / artifact.sha256[:16]
    record_dir = _ensure_private_directory(record_dir, label="evidence record directory")
    stamp = _utc_stamp()

    refs: list[dict[str, Any]] = []

    def _emit(kind: str, suffix: str, text: str, media: str, *, addressed: bool = False) -> None:
        # The raw document's name *is* its digest, so a re-run of the same
        # analysis lands on the same path instead of scattering near-copies, and
        # the file can be checked against the name without trusting the record.
        if addressed:
            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
            path = record_dir / f"{operation}-{digest}{suffix}"
        else:
            path = record_dir / f"{operation}-{stamp}{suffix}"
        _write_private_file(path, text.encode("utf-8"))
        refs.append(
            {
                "path": str(path),
                "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "type": kind,
                "size_bytes": path.stat().st_size,
                "media_type": media,
            }
        )

    pseudocode = _pseudocode_of(payload)
    if isinstance(pseudocode, str) and pseudocode.strip():
        _emit("decompilation", ".c", pseudocode, "text/x-c")

    # The full normalized answer, content-addressed: a digest alone cannot
    # reconstruct what was analysed.
    raw_document = json.dumps(_canonical_payload(payload), indent=2, sort_keys=True, default=str)
    _emit("analysis_output", "-result.json", raw_document, "application/json", addressed=True)

    binaries = [{"role": "primary", **artifact.to_dict()}]
    if second is not None:
        binaries.append({"role": "secondary", **second.to_dict()})

    record = {
        "schema": "argus.zword.analysis/v1",
        "operation": operation,
        "created_at": datetime.now(UTC).isoformat(),
        "engagement_id": engagement_id,
        "source_tool": "zword",
        "zword": {
            "version": install.version,
            "binary": install.binary,
            "source_commit": install.source_commit,
            "store": install.store,
        },
        # Primary first for readers that only know the old single-binary field;
        # ``binaries`` carries both inputs of a diff.
        "binary": artifact.to_dict(),
        "binaries": binaries,
        "status": status,
        "duration_ms": payload.get("_duration_ms"),
        "backend_decision": decision,
        "observations": observations,
        "evidence_privacy": {
            "directory": str(record_dir),
            "warnings": privacy_warnings,
        },
        # The digest of exactly the bytes in the `analysis_output` artifact, so
        # the record and the file can be checked against each other.
        "result_sha256": hashlib.sha256(raw_document.encode("utf-8")).hexdigest(),
        "artifacts": refs,
    }
    record_text = json.dumps(record, indent=2, default=str)
    record_path = record_dir / f"{operation}-{stamp}.json"
    _write_private_file(record_path, record_text.encode("utf-8"))
    refs.insert(
        0,
        {
            "path": str(record_path),
            "sha256": hashlib.sha256(record_text.encode("utf-8")).hexdigest(),
            "type": "analysis_record",
            "size_bytes": record_path.stat().st_size,
            "media_type": "application/json",
        },
    )
    return {
        "refs": refs,
        "directory": str(record_dir),
        "privacy_warnings": privacy_warnings,
    }


# ── public entry point ───────────────────────────────────────────────────────


@dataclass
class AnalysisResult:
    """One normalised Zword answer for REA."""

    operation: str
    status: str
    success: bool
    artifact: Artifact | None = None
    result: dict[str, Any] = field(default_factory=dict)
    observations: list[dict[str, Any]] = field(default_factory=list)
    provenance: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    #: False while Zword is still preparing an index: a partial answer and a
    #: completed analysis must stay distinguishable to every caller.
    completed: bool = False
    #: Set when the run was handed back to the existing REA tools.
    handoff: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "zword",
            "operation": self.operation,
            "status": self.status,
            "success": self.success,
            "completed": self.completed,
            "handoff": self.handoff,
            "artifact": self.artifact.to_dict() if self.artifact else None,
            "result": self.result,
            "observations": self.observations,
            "provenance": self.provenance,
            "error": self.error,
        }


def _handoff(operation: str, artifact: Artifact | None, reason: str, **extra: Any) -> dict[str, Any]:
    """The explicit "use the existing tools" record.

    Zword cannot answer this one, and Argus does not silently pretend it did:
    the caller gets a named list of the tools that can, so REA can schedule one
    of them deliberately.
    """
    return {
        "operation": operation,
        "reason": reason,
        "binary": artifact.to_dict() if artifact else None,
        "tools": list(EXISTING_REA_TOOLS),
        **extra,
    }


def run(
    operation: str,
    *,
    artifact: str | os.PathLike[str] | None = None,
    artifact_b: str | os.PathLike[str] | None = None,
    function: str | None = None,
    address: str | None = None,
    text: str | None = None,
    view: str | None = None,
    engagement_id: str | None = None,
    timeout: int | None = None,
    write_evidence: bool = True,
) -> AnalysisResult:
    """Run one Zword operation against an approved sample.

    Never raises for an operational problem: a missing install, a refused
    path, a budget refusal, a timeout or a malformed answer all come back as a
    failed result with a reason, so the calling tool cannot be turned into an
    unhandled exception on the MCP path.
    """
    if operation not in OPERATIONS:
        return AnalysisResult(
            operation=operation,
            status="error",
            success=False,
            error=f"unsupported operation {operation!r}; expected one of {', '.join(OPERATIONS)}",
        )

    install = detect_install()
    decision = select_backend(operation, install=install)
    if not install.available:
        return AnalysisResult(
            operation=operation,
            status="unavailable",
            success=False,
            error=install.reason,
            provenance={"backend_decision": decision, "zword": install.to_dict()},
        )

    try:
        # `import_artifact` is the one operation whose input is NOT yet in the
        # approved directory: its whole job is to copy an authorised source into
        # it. Every other operation only reads what was already imported, so the
        # containment check applies to them unchanged.
        if operation == "import_artifact":
            if not artifact:
                raise ZwordArtifactError("import_artifact needs a source path")
            primary = import_artifact(artifact, engagement_id=engagement_id)
        else:
            primary = resolve_artifact(artifact) if artifact else None
        if primary is None:
            raise ZwordArtifactError(f"{operation} needs an artifact path")
        secondary = resolve_artifact(artifact_b) if artifact_b else None
    except ZwordArtifactError as exc:
        return AnalysisResult(
            operation=operation,
            status="refused",
            success=False,
            error=str(exc),
            provenance={"backend_decision": decision, "zword": install.to_dict()},
        )

    binaries = [{"role": "primary", **primary.to_dict()}]
    if secondary is not None:
        binaries.append({"role": "secondary", **secondary.to_dict()})

    def _handoff_result(over: dict[str, Any]) -> AnalysisResult:
        """The explicit handoff, naming the input that broke the budget."""
        reason = (
            f"the {over['role']} binary {over['name']!r} is {over['size']} bytes, above the "
            f"{over['budget_bytes']}-byte Zword analysis budget ({ENV_BUDGET_BYTES})"
        )
        exceeded = select_backend(operation, artifact_size=over["size"], install=install)
        handoff = _handoff(operation, primary, reason, binaries=binaries, exceeded=over)
        return AnalysisResult(
            operation=operation,
            status="handoff",
            success=False,
            completed=False,
            artifact=primary,
            observations=[],
            error=reason,
            handoff=handoff,
            provenance={
                "backend_decision": exceeded,
                "zword": install.to_dict(),
                "handoff": handoff,
                "engagement_id": engagement_id,
                "binary_sha256": primary.sha256,
                "binary_name": primary.name,
                "binary_size": primary.size,
                "binaries": binaries,
                "budget_exceeded": over,
                "timestamp": datetime.now(UTC).isoformat(),
            },
        )

    # The budget decision is made here, where the sample size is known, and it
    # is obeyed: an over-budget sample is handed to the existing tools instead
    # of being run anyway.
    decision = select_backend(operation, artifact_size=primary.size, install=install)
    if decision["backend"] != "zword":
        return _handoff_result(
            {
                "role": "primary",
                "name": primary.name,
                "sha256": primary.sha256,
                "size": primary.size,
                "budget_bytes": _budget_bytes(),
                "variable": ENV_BUDGET_BYTES,
            }
        )

    # A diff has two inputs and the budget has to cover both: a small primary
    # with a huge second build still means a whole-binary sweep that was never
    # authorized. The refusal names the input that exceeded it.
    if secondary is not None and secondary.size > _budget_bytes():
        return _handoff_result(
            {
                "role": "secondary",
                "name": secondary.name,
                "sha256": secondary.sha256,
                "size": secondary.size,
                "budget_bytes": _budget_bytes(),
                "variable": ENV_BUDGET_BYTES,
            }
        )

    try:
        store = resolved_store_dir()
        argv = _command_for(
            operation,
            binary=install.binary or "zword",
            store=store,
            artifact=primary,
            second=secondary,
            function=function,
            address=address,
            text=text,
            view=view,
        )
        _prepare_store(store)
        payload: dict[str, Any] = {}
        status = "ok"
        for attempt in range(PREPARING_ATTEMPTS):
            payload = _invoke(argv, timeout=timeout or timeout_seconds())
            status = _status_of(payload)
            if status != "preparing":
                break
            if attempt + 1 < PREPARING_ATTEMPTS:
                time.sleep(PREPARING_SLEEP)
    except ZwordExecutionError as exc:
        return AnalysisResult(
            operation=operation,
            status="error",
            success=False,
            completed=False,
            error=str(exc),
            result=exc.payload,
            provenance={
                "backend_decision": decision,
                "zword": install.to_dict(),
                "engagement_id": engagement_id,
                "binary_sha256": primary.sha256,
                "exit_code": exc.payload.get("_exit_code"),
            },
        )
    except ZwordArtifactError as exc:
        # A redirected default store is a refusal, not a silent fallback.
        return AnalysisResult(
            operation=operation,
            status="refused",
            success=False,
            completed=False,
            error=str(exc),
            provenance={"backend_decision": decision, "zword": install.to_dict()},
        )
    except OSError as exc:  # pragma: no cover - defensive
        return AnalysisResult(
            operation=operation,
            status="error",
            success=False,
            completed=False,
            error=f"zword could not run: {exc}",
            provenance={"backend_decision": decision, "zword": install.to_dict()},
        )

    error_message = None
    if status == "error":
        # Zword reports its own refusals as {"status":"error","message":...}
        # with exit code 0; carry that sentence instead of calling it a success
        # with no rows.
        error_message = str(
            payload.get("message") or payload.get("error") or "zword reported an error"
        )
    observations = [] if error_message else _observations(operation, payload, primary)
    pending = status in _PENDING_STATUSES
    rejected = status in _REJECTED_STATUSES
    answered = error_message is None and status in _ANSWERED_STATUSES and not rejected
    completed = answered and status in _COMPLETE_STATUSES

    binaries = [{"role": "primary", **primary.to_dict()}]
    if secondary is not None:
        binaries.append({"role": "secondary", **secondary.to_dict()})

    handoff = None
    if rejected or pending:
        handoff = _handoff(
            operation,
            primary,
            (
                f"zword reported status {status!r}; it cannot answer this question for this sample"
                if rejected
                else f"zword reported status {status!r}; its index is still preparing after "
                f"{PREPARING_ATTEMPTS} attempts"
            ),
            status=status,
        )

    provenance: dict[str, Any] = {
        "source_tool": "zword",
        "operation": operation,
        "timestamp": datetime.now(UTC).isoformat(),
        "engagement_id": engagement_id,
        "binary_sha256": primary.sha256,
        "binary_name": primary.name,
        "binary_size": primary.size,
        "binaries": binaries,
        "zword": install.to_dict(),
        "backend_decision": decision,
        "status": status,
        "completed": completed,
        "duration_ms": payload.get("_duration_ms"),
        "handoff": handoff,
    }
    if write_evidence:
        try:
            written = _write_evidence(
                operation=operation,
                artifact=primary,
                second=secondary,
                payload=payload,
                observations=observations,
                install=install,
                engagement_id=engagement_id,
                decision=decision,
                status=status,
            )
            provenance["evidence"] = written["refs"]
            provenance["evidence_privacy"] = {
                "directory": written["directory"],
                "warnings": written["privacy_warnings"],
            }
        except ZwordArtifactError as exc:
            # An unsafe evidence location is a refusal, not a silent success:
            # the answer is kept but the caller is told the record is missing.
            provenance["evidence_error"] = str(exc)
            logger.warning("zword evidence refused: %s", exc)
        except OSError as exc:
            # Losing the record must not discard an answer the operator asked
            # for, but it must be visible rather than silent.
            provenance["evidence_error"] = f"could not write the analysis record: {exc}"
            logger.warning("zword evidence write failed: %s", exc)

    return AnalysisResult(
        operation=operation,
        status=status,
        success=answered,
        completed=completed,
        artifact=primary,
        result=payload,
        observations=observations,
        provenance=provenance,
        error=error_message or (handoff["reason"] if handoff else None),
        handoff=handoff,
    )
