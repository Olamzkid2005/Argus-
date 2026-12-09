"""Source-map discovery and extraction for authorized web targets.

The capability is deliberately split from execution:

* :mod:`source_map.urls` discovers concrete JavaScript asset URLs and resolves
  ``sourceMappingURL`` references.
* :mod:`source_map.fetch` performs bounded, same-origin HTTP retrieval. It is
  never given an unrestricted URL: the shim and ToolRunner authorize the
  target first, and every derived URL is re-checked by origin and, when an
  engagement is present, by the existing scope validator.
* :mod:`source_map.parser` validates and parses one source map at a time.
* :mod:`source_map.extractor` orchestrates the flow and returns structured
  observations. It never executes recovered JavaScript.
* :class:`aee.persistence.TaskArtifactStore` persists bundles, maps and
  recovered sources with hashes and provenance.

Nothing here confirms a vulnerability, uses a credential, or writes outside
the engagement artifact directory.
"""

from .extractor import SourceMapExtractor
from .fetch import FetchedResource, ScopedFetcher, ScopeRejected
from .models import ExtractionResult, MapResult, MapStatus, SourceFile
from .parser import ParsedMap, parse_source_map
from .urls import (
    discover_js_urls,
    discover_manifest_js_urls,
    extract_source_mapping_url,
    resolve_url,
)

__all__ = [
    "SourceMapExtractor",
    "FetchedResource",
    "ScopedFetcher",
    "ScopeRejected",
    "ExtractionResult",
    "MapResult",
    "MapStatus",
    "SourceFile",
    "ParsedMap",
    "parse_source_map",
    "discover_js_urls",
    "discover_manifest_js_urls",
    "extract_source_mapping_url",
    "resolve_url",
]
