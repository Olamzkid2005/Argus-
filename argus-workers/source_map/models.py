"""Typed outcomes for source-map discovery and extraction."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from .urls import redact_text_urls, redact_urls_in, url_without_query


class MapStatus(StrEnum):
    """Outcome of processing one source map.

    Every failure is explicit. A map that cannot be processed never disappears
    from the result and never becomes an empty success.
    """

    RECOVERED = "recovered"
    NO_SOURCES_CONTENT = "no_sources_content"
    INVALID_JSON = "invalid_json"
    HTML_RESPONSE = "html_response"
    NOT_FOUND = "not_found"
    INACCESSIBLE = "inaccessible"
    OVERSIZED = "oversized"
    EMPTY = "empty"
    UNSUPPORTED_VERSION = "unsupported_version"
    MISSING_VERSION = "missing_version"
    INDEXED_UNSUPPORTED = "indexed_unsupported"
    OUT_OF_SCOPE = "out_of_scope"
    INVALID_CONTENT_TYPE = "invalid_content_type"
    NO_SOURCE_MAPPING_URL = "no_source_mapping_url"
    SOURCE_PATHS_REJECTED = "source_paths_rejected"
    EXTRACTION_LIMIT = "extraction_limit"


#: A map was retrieved and identified, even if source reconstruction did not
#: succeed. Exposure is a fact independent of what the map contained.
EXPOSED_MAP_STATUSES = frozenset(
    {
        MapStatus.RECOVERED,
        MapStatus.NO_SOURCES_CONTENT,
        MapStatus.SOURCE_PATHS_REJECTED,
        MapStatus.EXTRACTION_LIMIT,
        MapStatus.INDEXED_UNSUPPORTED,
        MapStatus.UNSUPPORTED_VERSION,
        MapStatus.MISSING_VERSION,
    }
)


@dataclass
class FetchedResource:
    """One bounded HTTP retrieval, successful or not."""

    url: str
    status: int = 0
    content_type: str = ""
    body: bytes = b""
    error: str = ""
    truncated: bool = False
    elapsed_ms: int = 0

    @property
    def ok(self) -> bool:
        return self.status == 200 and not self.error and not self.truncated

    def metadata(self) -> dict:
        return {
            "url": url_without_query(self.url),
            "status": self.status,
            "content_type": self.content_type,
            "bytes": len(self.body),
            "truncated": self.truncated,
            "error": redact_text_urls(self.error),
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass
class SourceFile:
    """One original source recovered from ``sourcesContent``."""

    path: str
    content: str
    sha256: str
    bytes: int
    map_url: str
    bundle_url: str
    declared_path: str = ""
    source_root: str = ""
    duplicate_of: str = ""

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "bytes": self.bytes,
            "map_url": url_without_query(self.map_url),
            "bundle_url": url_without_query(self.bundle_url),
            "declared_path": url_without_query(self.declared_path),
            "source_root": url_without_query(self.source_root),
            "duplicate_of": self.duplicate_of,
        }


@dataclass
class MapResult:
    """Independent result for one bundle/source-map pair."""

    bundle_url: str
    map_url: str
    status: MapStatus
    reason: str = ""
    version: int | str | None = None
    source_root: str = ""
    declared_sources: int = 0
    sources: list[SourceFile] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)
    retrieval: dict = field(default_factory=dict)
    #: Raw bytes for artifact persistence. Never serialized into observations.
    bundle_body: bytes = field(default=b"", repr=False)
    map_body: bytes = field(default=b"", repr=False)

    def to_dict(self) -> dict:
        return {
            "bundle_url": url_without_query(self.bundle_url),
            "map_url": url_without_query(self.map_url),
            "status": self.status.value,
            "reason": redact_text_urls(self.reason),
            "version": self.version,
            "source_root": url_without_query(self.source_root),
            "declared_sources": self.declared_sources,
            "recovered_sources": len(self.sources),
            "sources": [source.to_dict() for source in self.sources],
            "skipped": redact_urls_in(list(self.skipped)),
            "retrieval": redact_urls_in(dict(self.retrieval)),
        }


@dataclass
class ExtractionResult:
    """Everything one source-map run produced."""

    target: str
    status: str
    bundles: list[dict] = field(default_factory=list)
    maps: list[MapResult] = field(default_factory=list)
    observations: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def recovered_source_count(self) -> int:
        return sum(len(item.sources) for item in self.maps)

    def to_dict(self) -> dict:
        return {
            "target": url_without_query(self.target),
            "status": self.status,
            "bundles": redact_urls_in(list(self.bundles)),
            "maps": [item.to_dict() for item in self.maps],
            "recovered_source_count": self.recovered_source_count,
            "observations": redact_urls_in(list(self.observations)),
            "errors": [redact_text_urls(error) for error in self.errors],
        }
