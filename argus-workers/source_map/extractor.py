"""Orchestrate source-map discovery, retrieval and safe extraction.

The extractor never fetches a URL it built by guessing. It reads concrete JS
references, asks each bundle for its own ``sourceMappingURL``, and processes
each map independently. Every failure is returned explicitly.
"""

from __future__ import annotations

import base64
import hashlib
import re
import urllib.parse

from .fetch import FetchedResource, ScopedFetcher
from .models import (
    EXPOSED_MAP_STATUSES,
    ExtractionResult,
    MapResult,
    MapStatus,
    SourceFile,
)
from .parser import ParsedMap, looks_like_html, parse_source_map
from .paths import UnsafeSourcePath, safe_source_path, unique_source_path
from .urls import (
    discover_js_urls,
    discover_manifest_js_urls,
    extract_source_mapping_url,
    is_same_origin,
    normalize_target,
    resolve_url,
    url_without_query,
)

DEFAULT_MANIFEST_PATHS = (
    "/asset-manifest.json",
    "/manifest.json",
    "/.vite/manifest.json",
)

_URL_RE = re.compile(r"https?://[^\s\"'<>)\]}]+")
_QUOTED_API_PATH_RE = re.compile(r"[\"'](/api/[A-Za-z0-9_./?=&%~-]+)[\"']")
_INTERNAL_HOST_RE = re.compile(
    r"https?://(?:localhost|127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|[a-z0-9.-]+\.(?:internal|local))(?::\d+)?[^\s\"'<>)\]}]*",
    re.IGNORECASE,
)
_CONFIG_KEY_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret|token|password|auth[_-]?token|private[_-]?key)\b"
    r"\s*[:=]\s*[\"'][^\"']{6,}[\"']"
)
_CREDENTIAL_MARKERS = (
    ("firebase", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("aws", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("stripe", re.compile(r"sk_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.")),
)


def _decode(body: bytes) -> str:
    return body.decode("utf-8", "replace")


def _without_query(url: str) -> str:
    """Strip query/fragment from an observation URL.

    Recovered code frequently embeds tokens in query strings
    (``?token=...``). The restricted artifact keeps the original bytes; the
    observation and LLM-facing report only need the endpoint identity.
    """
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme in ("http", "https"):
        return urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, parsed.path, "", "")
        )
    return url.split("?", 1)[0].split("#", 1)[0]


def decode_inline_map(url: str) -> bytes:
    """Decode a bounded ``data:`` sourceMappingURL payload."""
    header, separator, payload = url.partition(",")
    if not separator:
        raise ValueError("inline source map has no data payload")
    if ";base64" in header.lower():
        return base64.b64decode(payload, validate=True)
    return urllib.parse.unquote_to_bytes(payload)


def _fetch_status(response: FetchedResource) -> MapStatus:
    if response.error:
        lowered = response.error.lower()
        if any(
            marker in lowered
            for marker in ("outside", "scope", "authoriz", "internal", "blocked")
        ):
            return MapStatus.OUT_OF_SCOPE
        return MapStatus.INACCESSIBLE
    if response.truncated:
        return MapStatus.OVERSIZED
    if response.status == 404:
        return MapStatus.NOT_FOUND
    if response.status != 200:
        return MapStatus.INACCESSIBLE
    return MapStatus.RECOVERED


class SourceMapExtractor:
    """Discover JS assets and recover original sources from their maps."""

    def __init__(
        self,
        fetcher: ScopedFetcher,
        *,
        max_bundles: int = 8,
        max_maps: int = 12,
        max_sources: int = 300,
        max_source_bytes: int = 1024 * 1024,
        max_total_source_bytes: int = 16 * 1024 * 1024,
        max_observations: int = 200,
    ) -> None:
        self.fetcher = fetcher
        self.max_bundles = max(1, int(max_bundles))
        self.max_maps = max(1, int(max_maps))
        self.max_sources = max(1, int(max_sources))
        self.max_source_bytes = max(1024, int(max_source_bytes))
        self.max_total_source_bytes = max(1024, int(max_total_source_bytes))
        self.max_observations = max(1, int(max_observations))

    def run(
        self,
        target: str,
        *,
        extra_js_urls: list[str] | None = None,
        manifest_paths: list[str] | None = None,
    ) -> ExtractionResult:
        target_url = normalize_target(target)
        result = ExtractionResult(target=target_url, status="no_assets")
        bundle_urls: list[str] = []

        parsed_target = urllib.parse.urlsplit(target_url)
        if parsed_target.path.lower().endswith(".js"):
            bundle_urls.append(target_url)
        else:
            page = self.fetcher.fetch(target_url)
            if not page.ok:
                result.errors.append(
                    page.error or f"target returned HTTP {page.status}"
                )
                result.status = "target_unreachable"
                return result
            html = _decode(page.body)
            bundle_urls.extend(discover_js_urls(html, target_url))
            for manifest_path in manifest_paths or list(DEFAULT_MANIFEST_PATHS):
                manifest_url = urllib.parse.urljoin(target_url, manifest_path)
                if not is_same_origin(manifest_url, target_url):
                    continue
                manifest = self.fetcher.fetch(manifest_url)
                if manifest.ok:
                    bundle_urls.extend(
                        discover_manifest_js_urls(_decode(manifest.body), manifest_url)
                    )

        for extra in extra_js_urls or []:
            try:
                resolved = resolve_url(target_url, extra)
            except ValueError as exc:
                result.errors.append(f"ignored JS URL {extra!r}: {exc}")
                continue
            bundle_urls.append(resolved)

        unique_bundles: list[str] = []
        seen_bundles: set[str] = set()
        for url in bundle_urls:
            if not is_same_origin(url, target_url):
                result.errors.append(f"ignored off-origin JavaScript asset: {url}")
                continue
            if url not in seen_bundles:
                seen_bundles.add(url)
                unique_bundles.append(url)
        if len(unique_bundles) > self.max_bundles:
            result.errors.append(
                f"{len(unique_bundles) - self.max_bundles} JavaScript asset(s) beyond "
                f"the {self.max_bundles}-bundle limit were not retrieved"
            )
            unique_bundles = unique_bundles[: self.max_bundles]

        maps: list[MapResult] = []
        processed_maps = 0
        for bundle_url in unique_bundles:
            if processed_maps >= self.max_maps:
                result.errors.append(
                    f"stopped after {self.max_maps} source map(s); further bundles "
                    "were not processed"
                )
                break
            entry = {
                "url": bundle_url,
                "status": "not_retrieved",
                "bytes": 0,
                "source_mapping_url": "",
                "map_url": "",
            }
            result.bundles.append(entry)
            bundle = self.fetcher.fetch(bundle_url)
            entry["bytes"] = len(bundle.body)
            if not bundle.ok:
                entry["status"] = _fetch_status(bundle).value
                entry["reason"] = bundle.error or f"HTTP {bundle.status}"
                continue
            bundle_text = _decode(bundle.body)
            if looks_like_html(bundle_text):
                entry["status"] = MapStatus.INVALID_CONTENT_TYPE.value
                entry["reason"] = "bundle response is HTML, not JavaScript"
                continue
            entry["status"] = "retrieved"

            reference = extract_source_mapping_url(bundle_text)
            # Never retain an inline map (or query secrets) in bundle metadata;
            # the decoded map itself is kept only for restricted persistence.
            entry["source_mapping_url"] = url_without_query(reference)
            if not reference:
                item = MapResult(
                    bundle_url=bundle_url,
                    map_url="",
                    status=MapStatus.NO_SOURCE_MAPPING_URL,
                    reason="bundle has no sourceMappingURL reference",
                    retrieval={"bundle": bundle.metadata()},
                    bundle_body=bundle.body,
                )
                maps.append(item)
                continue

            processed_maps += 1
            if reference.lower().startswith("data:"):
                try:
                    raw = decode_inline_map(reference)
                except (ValueError, TypeError) as exc:
                    maps.append(
                        MapResult(
                            bundle_url=bundle_url,
                            map_url="inline:invalid",
                            status=MapStatus.INVALID_JSON,
                            reason=f"inline source map could not be decoded: {exc}",
                            retrieval={"bundle": bundle.metadata(), "inline": True},
                            bundle_body=bundle.body,
                        )
                    )
                    continue
                map_url = f"inline:{hashlib.sha256(raw).hexdigest()[:16]}"
                parsed = parse_source_map(raw)
                retrieval = {
                    "bundle": bundle.metadata(),
                    "inline": True,
                    "bytes": len(raw),
                }
                entry["map_url"] = map_url
                map_result = self._map_result(
                    bundle_url,
                    map_url,
                    parsed,
                    retrieval,
                    bundle_body=bundle.body,
                    map_body=raw,
                )
                maps.append(map_result)
                continue

            try:
                map_url = resolve_url(bundle_url, reference)
            except ValueError as exc:
                maps.append(
                    MapResult(
                        bundle_url=bundle_url,
                        map_url="",
                        status=MapStatus.OUT_OF_SCOPE,
                        reason=f"sourceMappingURL is not a usable URL: {exc}",
                        retrieval={"bundle": bundle.metadata()},
                        bundle_body=bundle.body,
                    )
                )
                continue
            entry["map_url"] = map_url
            if not is_same_origin(map_url, target_url):
                maps.append(
                    MapResult(
                        bundle_url=bundle_url,
                        map_url=map_url,
                        status=MapStatus.OUT_OF_SCOPE,
                        reason="source map URL is outside the authorized target origin",
                        retrieval={"bundle": bundle.metadata()},
                        bundle_body=bundle.body,
                    )
                )
                continue

            response = self.fetcher.fetch(map_url)
            status = _fetch_status(response)
            if status is not MapStatus.RECOVERED:
                maps.append(
                    MapResult(
                        bundle_url=bundle_url,
                        map_url=map_url,
                        status=status,
                        reason=response.error
                        or f"source map returned HTTP {response.status}",
                        retrieval={
                            "bundle": bundle.metadata(),
                            "map": response.metadata(),
                        },
                        bundle_body=bundle.body,
                        map_body=response.body,
                    )
                )
                continue
            content_type = (response.content_type or "").lower()
            if "text/html" in content_type:
                maps.append(
                    MapResult(
                        bundle_url=bundle_url,
                        map_url=map_url,
                        status=MapStatus.HTML_RESPONSE,
                        reason="source map response has an HTML content type",
                        retrieval={
                            "bundle": bundle.metadata(),
                            "map": response.metadata(),
                        },
                        bundle_body=bundle.body,
                        map_body=response.body,
                    )
                )
                continue
            parsed = parse_source_map(response.body)
            maps.append(
                self._map_result(
                    bundle_url,
                    map_url,
                    parsed,
                    {"bundle": bundle.metadata(), "map": response.metadata()},
                    bundle_body=bundle.body,
                    map_body=response.body,
                )
            )

        result.maps = maps
        result.observations = self._observations(result)
        if any(item.sources for item in maps):
            result.status = "recovered"
        elif any(item.status is not MapStatus.NO_SOURCE_MAPPING_URL for item in maps):
            result.status = "maps_without_sources"
        elif result.bundles:
            result.status = "no_source_maps"
        return result

    def _map_result(
        self,
        bundle_url: str,
        map_url: str,
        parsed: ParsedMap,
        retrieval: dict,
        *,
        bundle_body: bytes = b"",
        map_body: bytes = b"",
    ) -> MapResult:
        if parsed.status not in (MapStatus.RECOVERED, MapStatus.NO_SOURCES_CONTENT):
            return MapResult(
                bundle_url=bundle_url,
                map_url=map_url,
                status=parsed.status,
                reason=parsed.reason,
                version=parsed.version,
                source_root=parsed.source_root,
                declared_sources=len(parsed.sources),
                skipped=parsed.skipped,
                retrieval=retrieval,
                bundle_body=bundle_body,
                map_body=map_body,
            )

        sources, skipped = self._extract_sources(parsed, bundle_url, map_url)
        if sources:
            status = MapStatus.RECOVERED
            reason = parsed.reason
        elif any(item["reason"].startswith("source path") for item in skipped):
            status = MapStatus.SOURCE_PATHS_REJECTED
            reason = "every declared source path was rejected as unsafe"
        elif any("limit" in item["reason"] for item in skipped):
            status = MapStatus.EXTRACTION_LIMIT
            reason = "every declared source exceeded an extraction limit"
        else:
            status = parsed.status
            reason = parsed.reason
        return MapResult(
            bundle_url=bundle_url,
            map_url=map_url,
            status=status,
            reason=reason,
            version=parsed.version,
            source_root=parsed.source_root,
            declared_sources=len(parsed.sources),
            sources=sources,
            skipped=parsed.skipped + skipped,
            retrieval=retrieval,
            bundle_body=bundle_body,
            map_body=map_body,
        )

    def _extract_sources(
        self, parsed: ParsedMap, bundle_url: str, map_url: str
    ) -> tuple[list[SourceFile], list[dict]]:
        sources: list[SourceFile] = []
        skipped: list[dict] = []
        seen_paths: set[str] = set()
        total = 0
        for declared, content in parsed.sources:
            if content is None:
                continue
            if not content.strip():
                skipped.append(
                    {"source": declared, "reason": "source content is empty"}
                )
                continue
            try:
                path = safe_source_path(declared, parsed.source_root)
            except UnsafeSourcePath as exc:
                skipped.append(
                    {"source": declared, "reason": f"source path rejected: {exc}"}
                )
                continue
            path, duplicate_of = unique_source_path(path, seen_paths)
            encoded = content.encode("utf-8")
            if len(encoded) > self.max_source_bytes:
                skipped.append(
                    {
                        "source": declared,
                        "reason": f"source exceeds the {self.max_source_bytes}-byte limit",
                    }
                )
                continue
            if total + len(encoded) > self.max_total_source_bytes:
                skipped.append(
                    {
                        "source": declared,
                        "reason": "source exceeds the total extraction limit",
                    }
                )
                continue
            if len(sources) >= self.max_sources:
                skipped.append(
                    {
                        "source": declared,
                        "reason": f"source exceeds the {self.max_sources}-file extraction limit",
                    }
                )
                continue
            total += len(encoded)
            sources.append(
                SourceFile(
                    path=path,
                    content=content,
                    sha256=hashlib.sha256(encoded).hexdigest(),
                    bytes=len(encoded),
                    map_url=map_url,
                    bundle_url=bundle_url,
                    declared_path=declared,
                    source_root=parsed.source_root,
                    duplicate_of=duplicate_of,
                )
            )
        return sources, skipped

    def _observations(self, result: ExtractionResult) -> list[dict]:
        observations: list[dict] = []
        seen: set[tuple[str, str]] = set()

        def add(kind: str, value: str, detail: str) -> None:
            key = (kind, value)
            if not value or key in seen or len(observations) >= self.max_observations:
                return
            seen.add(key)
            observations.append(
                {
                    "kind": kind,
                    "value": value,
                    "detail": detail,
                    "hypothesis": True,
                    "confidence": "candidate",
                }
            )

        for item in result.maps:
            if item.status in EXPOSED_MAP_STATUSES:
                add(
                    "source_map_exposed",
                    _without_query(item.map_url),
                    f"bundle {_without_query(item.bundle_url)} returned a source map",
                )
            if not item.sources:
                continue
            add(
                "original_source_recovered",
                f"{len(item.sources)} source(s) from {_without_query(item.map_url)}",
                "sourcesContent was present; files are stored as engagement artifacts",
            )
            for source in item.sources:
                for endpoint in self._endpoint_candidates(
                    source.content, result.target
                ):
                    add(
                        "api_endpoint_candidate",
                        endpoint,
                        f"string found in recovered source {source.path}",
                    )
                for host in _INTERNAL_HOST_RE.findall(source.content):
                    add(
                        "internal_hostname_reference",
                        _without_query(host),
                        f"internal reference found in recovered source {source.path}",
                    )
                for key in _CONFIG_KEY_RE.findall(source.content):
                    add(
                        "suspicious_config_candidate",
                        f"{key} assignment in {source.path}",
                        "credential-shaped assignment; value withheld",
                    )
                for provider, pattern in _CREDENTIAL_MARKERS:
                    if pattern.search(source.content):
                        add(
                            "suspicious_config_candidate",
                            f"{provider} credential-shaped value in {source.path}",
                            "suspected credential value withheld; source artifact retained",
                        )
        return observations

    def _endpoint_candidates(self, content: str, target: str) -> list[str]:
        found: list[str] = []
        seen: set[str] = set()
        for match in _URL_RE.findall(content):
            value = _without_query(match.rstrip(".,;)]}"))
            if len(value) <= 300 and value not in seen:
                seen.add(value)
                found.append(value)
            if len(found) >= 50:
                return found
        for match in _QUOTED_API_PATH_RE.findall(content):
            value = _without_query(urllib.parse.urljoin(target, match))
            if value not in seen:
                seen.add(value)
                found.append(value)
            if len(found) >= 50:
                return found
        return found
