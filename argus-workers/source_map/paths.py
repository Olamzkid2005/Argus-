"""Safe source paths for extracted files.

Recovered paths are attacker-controlled. They are normalised into a relative
path under the engagement artifact directory; absolute paths, traversal that
survives normalisation, NUL bytes and Windows drive prefixes are rejected.
Duplicate names are suffixed rather than overwriting one another.
"""

from __future__ import annotations

import posixpath
import re
import urllib.parse

_KNOWN_SCHEMES = ("webpack://", "file://", "http://", "https://")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")


class UnsafeSourcePath(ValueError):
    """The declared source path cannot be written safely."""


def _strip_scheme(value: str) -> str:
    for prefix in _KNOWN_SCHEMES:
        if value.lower().startswith(prefix):
            return value[len(prefix) :]
    return value


def safe_source_path(declared: str, source_root: str = "") -> str:
    """Return a relative, traversal-free path for one declared source.

    Raises :class:`UnsafeSourcePath` with a reason the caller records in the
    map result, rather than silently skipping the file.
    """
    raw = urllib.parse.unquote(str(declared or ""))
    # A declared source name is attacker-controlled and sometimes carries a
    # query string. It is a filename here, so never persist those values.
    raw = raw.split("?", 1)[0].split("#", 1)[0]
    if "\x00" in raw:
        raise UnsafeSourcePath("source path contains a NUL byte")
    raw = raw.replace("\\", "/")
    # webpack:// and file:// paths are virtual namespaces, not host paths. It
    # is safe to place them under the extraction root; a bare /etc/passwd is not.
    virtual_absolute = raw.lower().startswith(("webpack://", "file://"))
    raw = _strip_scheme(raw)
    root = _strip_scheme(str(source_root or "").replace("\\", "/"))

    if root:
        combined = posixpath.join(root, raw)
    else:
        combined = raw
    combined = posixpath.normpath(combined)

    if combined in ("", "."):
        raise UnsafeSourcePath("source path is empty")
    if combined == ".." or combined.startswith("../"):
        raise UnsafeSourcePath("source path escapes the extraction root")
    if combined.startswith("/"):
        # A sourceRoot defines a virtual root (webpack:/// or /static/js/).
        # Without one, an absolute path is a host path and is refused unless
        # it came from a virtual scheme such as webpack://.
        if not source_root and not virtual_absolute:
            raise UnsafeSourcePath("source path is absolute")
        combined = combined.lstrip("/")
    if _DRIVE_RE.match(combined):
        raise UnsafeSourcePath("source path contains a Windows drive prefix")

    parts = [part for part in combined.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        raise UnsafeSourcePath("source path contains a traversal segment")
    if not parts:
        raise UnsafeSourcePath("source path is empty")
    return "/".join(parts)


def unique_source_path(path: str, seen: set[str]) -> tuple[str, str]:
    """Return ``(path, duplicate_of)`` without overwriting an earlier file."""
    if path not in seen:
        seen.add(path)
        return path, ""
    base, dot, extension = path.rpartition(".")
    index = 2
    while True:
        candidate = f"{base}~{index}.{extension}" if dot and base else f"{path}~{index}"
        if candidate not in seen:
            seen.add(candidate)
            return candidate, path
        index += 1
