"""Validate and parse exactly one Source Map v3 document.

Concatenating several maps and calling ``json.loads`` once is never valid:
the combined stream is not JSON. Each map is parsed independently here and
returns an explicit status when it cannot be used.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from .models import MapStatus


@dataclass
class ParsedMap:
    status: MapStatus
    reason: str = ""
    version: int | str | None = None
    source_root: str = ""
    sources: list[tuple[str, str | None]] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)


def _decode(body: bytes | str) -> str:
    if isinstance(body, bytes):
        return body.decode("utf-8", "replace")
    return body


def looks_like_html(text: str) -> bool:
    """True for an SPA fallback page served at a ``.map`` URL."""
    head = (text or "").lstrip("\ufeff \t\r\n")[:256].lower()
    return (
        head.startswith("<!doctype")
        or head.startswith("<html")
        or head.startswith("<head")
    )


def parse_source_map(body: bytes | str) -> ParsedMap:
    """Parse a flat Source Map v3 document, or say precisely why not."""
    text = _decode(body)
    stripped = text.lstrip("\ufeff \t\r\n")
    if not stripped:
        return ParsedMap(MapStatus.EMPTY, "source map response body is empty")
    if looks_like_html(stripped):
        return ParsedMap(
            MapStatus.HTML_RESPONSE,
            "response begins with an HTML document, not a source map",
        )
    if not stripped.startswith("{"):
        return ParsedMap(
            MapStatus.INVALID_JSON,
            f"response does not start with a JSON object: {stripped[:80]!r}",
        )
    try:
        document = json.loads(stripped)
    except json.JSONDecodeError as exc:
        return ParsedMap(
            MapStatus.INVALID_JSON, f"invalid JSON: {exc.msg} at line {exc.lineno}"
        )
    if not isinstance(document, dict):
        return ParsedMap(MapStatus.INVALID_JSON, "source map JSON is not an object")

    if "sections" in document:
        sections = document.get("sections")
        count = len(sections) if isinstance(sections, list) else 0
        return ParsedMap(
            MapStatus.INDEXED_UNSUPPORTED,
            f"indexed source map with {count} section(s) is not supported",
        )

    if "version" not in document:
        return ParsedMap(
            MapStatus.MISSING_VERSION,
            "source map has no 'version' field",
        )
    version = document.get("version")
    if version not in (3, "3"):
        return ParsedMap(
            MapStatus.UNSUPPORTED_VERSION,
            f"unsupported source map version: {version!r}",
        )

    sources = document.get("sources")
    if not isinstance(sources, list):
        return ParsedMap(MapStatus.INVALID_JSON, "source map has no 'sources' array")

    contents = document.get("sourcesContent")
    source_root = document.get("sourceRoot")
    source_root = source_root if isinstance(source_root, str) else ""
    if not isinstance(contents, list):
        return ParsedMap(
            MapStatus.NO_SOURCES_CONTENT,
            "source map has no 'sourcesContent' array",
            version=version,
            source_root=source_root,
            sources=[(str(source), None) for source in sources],
        )

    pairs: list[tuple[str, str | None]] = []
    skipped: list[dict] = []
    for index, source in enumerate(sources):
        name = str(source)
        content = contents[index] if index < len(contents) else None
        if content is not None and not isinstance(content, str):
            skipped.append(
                {"source": name, "reason": "sourcesContent entry is not a string"}
            )
            content = None
        if content is None:
            skipped.append(
                {"source": name, "reason": "sourcesContent entry is missing"}
            )
        pairs.append((name, content))

    return ParsedMap(
        MapStatus.RECOVERED
        if any(content for _, content in pairs)
        else MapStatus.NO_SOURCES_CONTENT,
        ""
        if any(content for _, content in pairs)
        else "no source carries sourcesContent",
        version=version,
        source_root=source_root,
        sources=pairs,
        skipped=skipped,
    )
