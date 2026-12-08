"""URL discovery and resolution for source maps.

No wildcard expansion and no ``${bundle}.map`` assumption. Asset URLs come
from concrete HTML references, asset manifests or existing recon output, and a
map URL comes from the bundle's own ``sourceMappingURL`` reference.
"""

from __future__ import annotations

import json
import re
import urllib.parse

#: Matches ``//# sourceMappingURL=...`` and ``//@ sourceMappingURL=...``.
SOURCE_MAP_RE = re.compile(r"[#@]\s*sourceMappingURL=([^\s'\"<>]+)")

_SCRIPT_SRC_RE = re.compile(
    r"<script\b[^>]*\bsrc\s*=\s*([\"'])(.+?)\1", re.IGNORECASE | re.DOTALL
)
_LINK_HREF_RE = re.compile(
    r"<link\b[^>]*\bhref\s*=\s*([\"'])(.+?)\1", re.IGNORECASE | re.DOTALL
)
_JS_PATH_RE = re.compile(r"\.js(?:[?#].*)?$", re.IGNORECASE)
_IMPORT_JS_RE = re.compile(
    r"(?:import|require)\s*\(\s*([\"'])([^\"']+\.js(?:[?#][^\"']*)?)\1\s*\)"
)


def normalize_target(target: str) -> str:
    """Return an absolute http(s) URL for an authorized target."""
    value = (target or "").strip()
    if not value:
        raise ValueError("target must not be empty")
    if "://" not in value:
        value = "https://" + value
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"target must be an http(s) URL: {target!r}")
    if parsed.username or parsed.password:
        raise ValueError("target must not contain embedded credentials")
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, "")
    )


def origin_of(url: str) -> tuple[str, str, int | None]:
    """(scheme, hostname, effective port) for origin comparison."""
    parsed = urllib.parse.urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port or (
        443 if scheme == "https" else 80 if scheme == "http" else None
    )
    return scheme, host, port


def is_same_origin(left: str, right: str) -> bool:
    return origin_of(left) == origin_of(right)


def resolve_url(base_url: str, reference: str) -> str:
    """Resolve a relative, root-relative, scheme-relative or absolute URL.

    ``data:`` URLs are returned unchanged so the caller can decode an inline
    map. Fragments are stripped from HTTP URLs; query strings are preserved.
    """
    ref = (reference or "").strip()
    if not ref:
        return ""
    if ref.lower().startswith("data:"):
        return ref
    if ref.startswith(("javascript:", "file:")):
        raise ValueError(f"unsupported source-map URL scheme: {ref[:32]!r}")
    absolute = urllib.parse.urljoin(base_url, ref)
    parsed = urllib.parse.urlsplit(absolute)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"unsupported source-map URL scheme: {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise ValueError("source-map URL must not contain embedded credentials")
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, parsed.query, "")
    )


def extract_source_mapping_url(bundle_text: str) -> str:
    """The final ``sourceMappingURL`` reference in a bundle, or ""."""
    matches = SOURCE_MAP_RE.findall(bundle_text or "")
    return matches[-1].strip() if matches else ""


def _add_js(
    urls: list[str],
    seen: set[str],
    page_url: str,
    reference: str,
    *,
    require_js_suffix: bool = False,
) -> None:
    value = (reference or "").strip()
    if not value or value.startswith(("data:", "blob:", "javascript:")):
        return
    if require_js_suffix and not _JS_PATH_RE.search(value):
        return
    try:
        absolute = resolve_url(page_url, value)
    except ValueError:
        return
    if absolute not in seen:
        seen.add(absolute)
        urls.append(absolute)


def discover_js_urls(html: str, page_url: str) -> list[str]:
    """Concrete JavaScript URLs referenced by an HTML document."""
    urls: list[str] = []
    seen: set[str] = set()
    for match in _SCRIPT_SRC_RE.finditer(html or ""):
        _add_js(urls, seen, page_url, match.group(2))
    for match in _LINK_HREF_RE.finditer(html or ""):
        _add_js(urls, seen, page_url, match.group(2), require_js_suffix=True)
    for match in _IMPORT_JS_RE.finditer(html or ""):
        _add_js(urls, seen, page_url, match.group(2))
    return urls


def _walk_manifest(value: object, urls: list[str], seen: set[str]) -> None:
    if isinstance(value, str):
        if _JS_PATH_RE.search(urllib.parse.urlsplit(value).path) and value not in seen:
            seen.add(value)
            urls.append(value)
        return
    if isinstance(value, list):
        for item in value:
            _walk_manifest(item, urls, seen)
        return
    if isinstance(value, dict):
        # Vite: {"src/main.tsx": {"file": "assets/main.<hash>.js"}}
        file_value = value.get("file")
        if (
            isinstance(file_value, str)
            and _JS_PATH_RE.search(urllib.parse.urlsplit(file_value).path)
            and file_value not in seen
        ):
            seen.add(file_value)
            urls.append(file_value)
        for key, nested in value.items():
            if key == "file":
                continue
            _walk_manifest(nested, urls, seen)


def discover_manifest_js_urls(manifest_text: str, manifest_url: str) -> list[str]:
    """JavaScript URLs named by an asset manifest, or [] when it is not JSON.

    CRA's ``files`` map, Vite's ``file`` entries and webpack chunk maps are all
    covered by walking string values. The manifest is untrusted data: no key
    name is executed and every returned URL is resolved against the manifest
    URL by the caller.
    """
    try:
        manifest = json.loads(manifest_text)
    except (ValueError, TypeError):
        return []
    references: list[str] = []
    _walk_manifest(manifest, references, set())
    resolved: list[str] = []
    seen: set[str] = set()
    for reference in references:
        try:
            absolute = resolve_url(manifest_url, reference)
        except ValueError:
            continue
        if absolute not in seen:
            seen.add(absolute)
            resolved.append(absolute)
    return resolved
