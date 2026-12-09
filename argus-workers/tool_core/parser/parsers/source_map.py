"""Parse source-map extraction output into existing finding records.

Only facts the extractor actually established become findings: an exposed
source map and recovered source files. Endpoint, hostname and configuration
candidates remain observations in the report and are not promoted to
vulnerabilities.
"""

from __future__ import annotations

import json
from typing import Any

from source_map.models import EXPOSED_MAP_STATUSES
from source_map.urls import redact_text_urls, redact_urls_in, url_without_query

from ..types import NormalizedFinding


def _clean_url(value: str) -> str:
    """Strip query/fragment before a URL enters a finding or report."""
    return url_without_query(value)


def _load(output: str) -> dict[str, Any] | None:
    try:
        document = json.loads(output or "")
    except (ValueError, TypeError):
        return None
    return document if isinstance(document, dict) else None


def parse(output: str) -> list[NormalizedFinding]:
    document = _load(output)
    if document is None:
        return []
    findings: list[NormalizedFinding] = []
    for item in document.get("maps") or []:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or "")
        map_url = _clean_url(str(item.get("map_url") or ""))
        bundle_url = _clean_url(str(item.get("bundle_url") or ""))
        if status not in {entry.value for entry in EXPOSED_MAP_STATUSES} or not map_url:
            continue
        recovered = int(item.get("recovered_sources") or 0)
        reason = redact_text_urls(str(item.get("reason") or ""))
        evidence = {
            "map_url": map_url,
            "bundle_url": bundle_url,
            "status": status,
            "reason": reason,
            "recovered_sources": recovered,
            "retrieval": redact_urls_in(item.get("retrieval") or {}),
        }
        findings.append(
            NormalizedFinding(
                title=f"Exposed source map: {map_url}"[:160],
                severity=0,
                confidence=2,
                description=(
                    f"The JavaScript bundle {bundle_url} references a retrievable "
                    f"source map at {map_url} (status: {status}). This records the "
                    "exposure even when source reconstruction did not succeed; it "
                    "is not a confirmed vulnerability."
                ),
                tool="source_map_extractor",
                subtype="SOURCE_MAP_EXPOSED",
                evidence=[{"content": json.dumps(evidence, sort_keys=True)}],
            )
        )
        if recovered > 0:
            findings.append(
                NormalizedFinding(
                    title=f"Recovered {recovered} source file(s) from {map_url}"[:160],
                    severity=0,
                    confidence=2,
                    description=(
                        f"{recovered} original source file(s) were recovered from "
                        f"{map_url} and stored as integrity-checked engagement "
                        "artifacts. Endpoint and configuration candidates are "
                        "observations that still need independent validation."
                    ),
                    tool="source_map_extractor",
                    subtype="SOURCE_RECOVERED",
                    evidence=[{"content": json.dumps(evidence, sort_keys=True)}],
                )
            )
    return findings
