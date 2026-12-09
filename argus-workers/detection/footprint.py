"""Structured threat footprint built only from findings already collected.

The footprint is a rearrangement of evidence the assessment already holds:
recon output, parsed HTTP fingerprints, findings and any CVE intelligence that
was explicitly enriched. It does not scan, resolve, probe, retest or verify
anything, and it never upgrades an inferred ATT&CK mapping or a CVE match into
a claim about exploitability.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from .mapping import (
    evidence_of,
    finding_type_of,
    is_present,
    map_findings,
    map_observations,
    proof_status_of,
    source_tool_of,
)
from .products import collect_products
from .vocabulary import ThreatVocabulary

#: Sources whose findings describe network names, not only HTTP endpoints.
_NETWORK_SOURCES = ("amass", "subfinder", "dnsx", "naabu", "nmap", "masscan")
_ENDPOINT_SOURCES = ("httpx", "katana", "ffuf", "gau", "waybackurls", "nuclei", "nikto")

_AUTH_KEYWORDS = ("login", "signin", "sign-in", "auth", "oauth", "sso", "password", "reset")
_API_KEYWORDS = ("/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/rest/", "/swagger", "/openapi")
_UPLOAD_KEYWORDS = ("upload", "attach", "media")

_MAX_ITEMS = 100

_CAVEATS = (
    "Every value is derived from findings already collected; nothing was "
    "re-scanned, re-tested or verified to produce this footprint.",
    "A CVE being applicable is a version match, not proof the target is "
    "exploitable.",
    "A CVSS score, an EPSS score or a CISA KEV listing is context about the "
    "vulnerability, not evidence about this target.",
    "An inferred ATT&CK mapping describes possible adversary behaviour; it is "
    "not observed activity, not detection coverage and not an instruction to act.",
    "A CVE has exploitation evidence only when reproduced evidence is "
    "explicitly associated with that CVE; a version match alone never is.",
)

_UNVERSIONED_CAVEAT = (
    "detected product(s) have no version, so CVE applicability for them is "
    "unresolved; absence of a CVE for those products is not a clean result"
)


def _dedupe(values: list[str]) -> list[str]:
    seen: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if text and text not in seen:
            seen.append(text)
    return seen[:_MAX_ITEMS]


def _contains_any(text: str, keywords: tuple[str, ...]) -> bool:
    lowered = text.lower()
    return any(keyword in lowered for keyword in keywords)


def _cve_entries(findings: list[dict]) -> list[dict]:
    """Known-CVE entries, using the latest retrieval when one is stored.

    ``evidence.threat_intel.latest`` is the current per-CVE intelligence; the
    older top-level evidence fields remain the documented fallback for rows
    enriched by an earlier writer. A CVE has exploitation evidence only when
    reproduced evidence is explicitly associated with that CVE: a generic
    request/response plus a scanner-supplied identifier never is.
    """
    from .cve import cve_verification_allowed, finding_cve_ids, intel_blocks_for

    entries: dict[str, dict] = {}
    for finding in findings:
        evidence = evidence_of(finding)
        intel = evidence.get("threat_intel")
        intel = intel if isinstance(intel, dict) else {}
        records = intel_blocks_for(finding)
        for cve in finding_cve_ids(finding):
            if cve in entries:
                continue
            record = records.get(cve, {})
            latest = record.get("latest")
            latest = latest if isinstance(latest, dict) else {}
            # A legacy top-level latest belongs only to the CVE it names.
            if not latest:
                candidate = intel.get("latest")
                if (
                    isinstance(candidate, dict)
                    and str(candidate.get("cve_id") or "").strip().upper()
                    == cve
                ):
                    latest = candidate

            def pick(key: str, default: Any = None) -> Any:
                for source in (latest, record, intel, evidence):
                    if not isinstance(source, dict):
                        continue
                    value = source.get(key)
                    if value not in (None, ""):
                        return value
                return default

            def nested(block: str, key: str, default: Any = None) -> Any:
                for source in (latest, record, intel, evidence):
                    if not isinstance(source, dict):
                        continue
                    value = source.get(block)
                    if isinstance(value, dict) and value.get(key) not in (None, ""):
                        return value[key]
                return default

            allowed, _reason = cve_verification_allowed(finding, cve)
            entries[cve] = {
                "cve_id": cve,
                # This finding's own match, never the CVE's best match.
                "applicability": str(pick("applicability") or ""),
                "applicability_basis": str(pick("applicability_basis") or ""),
                "registry_applicability": str(
                    pick("registry_applicability") or ""
                ),
                "matched_product": str(pick("matched_product") or ""),
                "matched_version": str(pick("matched_version") or ""),
                "cvss_score": nested("cvss", "score") or pick("cvss_score"),
                "cvss_version": nested("cvss", "version")
                or pick("cvss_version"),
                "cvss_severity": nested("cvss", "severity")
                or pick("cvss_severity"),
                "epss_score": nested("epss", "score") or pick("epss_score"),
                "epss_percentile": nested("epss", "percentile")
                or pick("epss_percentile"),
                "cisa_kev_listed": bool(
                    nested(
                        "cisa_kev",
                        "listed",
                        evidence.get("cisa_kev_listed", False),
                    )
                ),
                "kev_date_added": nested("cisa_kev", "date_added")
                or pick("kev_date_added"),
                "kev_due_date": nested("cisa_kev", "due_date")
                or pick("kev_due_date"),
                "exploitation_evidence": allowed,
                "intelligence_source": str(pick("source") or ""),
                "intelligence_retrieved_at": str(pick("retrieved_at") or ""),
            }
    return [entries[cve] for cve in sorted(entries)]


def build_footprint(
    target: str,
    findings: list[dict],
    *,
    vocabulary: ThreatVocabulary | None = None,
    attack: dict | None = None,
    observations: list[dict] | None = None,
) -> dict:
    """Build the footprint report from findings the assessment already has.

    Args:
        target: The target label. It labels the report; it is not fetched.
        findings: Findings already collected.
        vocabulary: Optional pre-loaded threat vocabulary.
        attack: Optional pre-computed :func:`~detection.mapping.map_findings`
            report, so one mapping pass serves both outputs.
        observations: Optional structured observations recorded during the
            engagement. When supplied, they are mapped with the existing
            :func:`~detection.mapping.map_observations` contract and reported in
            their own ``attack.from_observations`` block. ``None`` (the
            default) leaves the footprint exactly as it was before this
            argument existed, so existing reports stay comparable.

    Returns:
        A JSON-serialisable footprint. Every statement is a rearrangement of
        stored evidence; ``unsupported_conclusions`` names what the report
        deliberately does not claim.

    Observation-derived techniques are kept in their own list rather than
    merged into ``attack.observed``/``attack.inferred``. The two have different
    provenance -- a finding was adjudicated, an observation was merely seen --
    and merging them would let a reconnaissance fact read as finding evidence.
    """
    items = [item for item in (findings or []) if isinstance(item, dict)]
    sources = Counter(source_tool_of(finding) or "unknown" for finding in items)

    endpoints = _dedupe(
        [
            str(finding.get("endpoint") or "")
            for finding in items
            if is_present(finding.get("endpoint"))
        ]
    )
    subdomains = _dedupe(
        [
            str(finding.get("endpoint") or "")
            for finding in items
            if source_tool_of(finding) in _NETWORK_SOURCES
        ]
    )
    live_endpoints = _dedupe(
        [
            str(finding.get("endpoint") or "")
            for finding in items
            if source_tool_of(finding) == "httpx"
        ]
    )
    open_services = [
        {
            "endpoint": str(finding.get("endpoint") or ""),
            **{
                str(key): value
                for key, value in evidence_of(finding).items()
                if key in ("port", "protocol", "service", "state", "banner")
            },
        }
        for finding in items
        if source_tool_of(finding) in ("naabu", "nmap", "masscan")
    ][:_MAX_ITEMS]

    products = collect_products(items)
    unversioned = [product["product"] for product in products if not product["version"]]

    findings_by_type = Counter(finding_type_of(finding) or "unknown" for finding in items)

    mapping_report = attack or map_findings(
        items, target=target, vocabulary=vocabulary
    )
    mappings = mapping_report.get("mappings") or []
    observed = [m for m in mappings if m.get("mapping_kind") == "observed"]
    inferred = [m for m in mappings if m.get("mapping_kind") == "inferred"]

    # Observations are a separate input with separate provenance. They are only
    # mapped when the caller supplies them, so a findings-only call produces
    # exactly the footprint it produced before this parameter existed.
    observation_report: dict | None = None
    if observations is not None:
        observation_report = map_observations(
            observations, target=target, vocabulary=vocabulary
        )

    caveats = list(_CAVEATS)
    if unversioned:
        caveats.insert(
            0,
            f"{len(unversioned)} {_UNVERSIONED_CAVEAT}",
        )
    if not any(proof_status_of(finding) == "reproduced" for finding in items):
        caveats.append(
            "No finding carries reproduced evidence, so nothing in this "
            "footprint is verified."
        )

    return {
        "target": str(target or ""),
        "derived_from": {
            "findings": len(items),
            "sources": dict(sorted(sources.items())),
            "threat_intel_enrichment": any(
                isinstance(evidence_of(finding).get("threat_intel"), dict)
                for finding in items
            ),
            **(
                {"observations": len(observations or [])}
                if observation_report is not None
                else {}
            ),
        },
        "assets": {
            "endpoints": endpoints,
            "subdomains": subdomains,
            "live_endpoints": live_endpoints,
            "open_services": open_services,
            "technologies": [
                {
                    "product": product["product"],
                    "vendor": product["vendor"],
                    "version": product["version"],
                    "evidence_source": product["evidence_source"],
                }
                for product in products
            ],
        },
        "surfaces": {
            "auth_endpoints": [
                endpoint
                for endpoint in endpoints
                if _contains_any(endpoint, _AUTH_KEYWORDS)
            ],
            "api_endpoints": [
                endpoint
                for endpoint in endpoints
                if _contains_any(endpoint, _API_KEYWORDS)
            ],
            "upload_capable": [
                endpoint
                for endpoint in endpoints
                if _contains_any(endpoint, _UPLOAD_KEYWORDS)
            ],
            "discovery_note": (
                "Endpoint classes are keyword-derived from stored endpoints. "
                "No login page was probed and no endpoint was requested."
            ),
        },
        "vulnerabilities": {
            "known_cves": _cve_entries(items),
            "finding_types": dict(sorted(findings_by_type.items())),
            "reproduced_findings": sum(
                1 for finding in items if proof_status_of(finding) == "reproduced"
            ),
        },
        "attack": {
            "vocabulary_version": mapping_report.get("vocabulary_version", ""),
            "attack_version": mapping_report.get("attack_version", ""),
            "observed": observed,
            "inferred": inferred,
            "counts": mapping_report.get("counts", {}),
            "limitations": mapping_report.get("limitations", []),
            **(
                {
                    "from_observations": {
                        "observed": [
                            m
                            for m in observation_report["mappings"]
                            if m.get("mapping_kind") == "observed"
                        ],
                        "inferred": [
                            m
                            for m in observation_report["mappings"]
                            if m.get("mapping_kind") == "inferred"
                        ],
                        "mappings": list(observation_report["mappings"]),
                        "counts": observation_report.get("counts", {}),
                        "limitations": observation_report.get("limitations", []),
                    }
                }
                if observation_report is not None
                else {}
            ),
        },
        "unsupported_conclusions": caveats,
        "attribution": mapping_report.get("attribution", ""),
    }


def _bullet_list(values: list[str], *, empty: str = "none recorded") -> list[str]:
    return [f"- {value}" for value in values] if values else [f"- {empty}"]


def render_markdown(footprint: dict) -> str:
    """Render a footprint as Markdown for a report artifact."""
    target = str(footprint.get("target") or "").strip() or "(no target)"
    derived = footprint.get("derived_from") or {}
    assets = footprint.get("assets") or {}
    surfaces = footprint.get("surfaces") or {}
    vulns = footprint.get("vulnerabilities") or {}
    attack = footprint.get("attack") or {}

    sources = ", ".join(
        f"{name}={count}" for name, count in (derived.get("sources") or {}).items()
    )

    lines = [
        f"# Threat footprint — {target}",
        "",
        (
            f"Derived from {derived.get('findings', 0)} existing finding(s)"
            f"{f' ({sources})' if sources else ''}. Nothing was re-scanned, "
            "re-tested or verified to produce this report."
        ),
        "",
        "## Assets",
        "",
        "### Endpoints",
        *_bullet_list(assets.get("endpoints") or []),
        "",
        "### Subdomains and network names",
        *_bullet_list(assets.get("subdomains") or []),
        "",
        "### Live HTTP endpoints",
        *_bullet_list(assets.get("live_endpoints") or []),
        "",
        "### Open services",
    ]
    services = assets.get("open_services") or []
    if services:
        lines.extend(
            f"- {service.get('endpoint', '')} "
            f"port={service.get('port', '?')} "
            f"service={service.get('service', '?')}"
            for service in services
        )
    else:
        lines.append("- none recorded")

    lines.extend(["", "### Technology", ""])
    technologies = assets.get("technologies") or []
    if technologies:
        lines.extend(
            f"- {tech.get('product', '')} "
            f"{tech.get('version') or '(version unknown)'} "
            f"— from {tech.get('evidence_source', '')}"
            for tech in technologies
        )
    else:
        lines.append("- none recorded")

    lines.extend(
        [
            "",
            "## Surfaces",
            "",
            "### Authentication",
            *_bullet_list(surfaces.get("auth_endpoints") or []),
            "",
            "### API",
            *_bullet_list(surfaces.get("api_endpoints") or []),
            "",
            "### Upload",
            *_bullet_list(surfaces.get("upload_capable") or []),
            "",
            f"> {surfaces.get('discovery_note', '')}",
            "",
            "## Known vulnerabilities",
            "",
        ]
    )
    cves = vulns.get("known_cves") or []
    if cves:
        lines.extend(
            f"- {entry.get('cve_id', '')} "
            f"applicability={entry.get('applicability') or 'unknown'} "
            f"cvss={entry.get('cvss_score')} "
            f"epss={entry.get('epss_score')} "
            f"kev={entry.get('cisa_kev_listed')} "
            f"exploitation_evidence={entry.get('exploitation_evidence')}"
            for entry in cves
        )
    else:
        lines.append("- no CVE was reported")

    lines.extend(
        [
            "",
            (
                f"Reproduced findings: "
                f"{vulns.get('reproduced_findings', 0)} of "
                f"{derived.get('findings', 0)}"
            ),
            "",
            "## ATT&CK relevance",
            "",
            (
                f"Vocabulary {attack.get('vocabulary_version') or 'unknown'} on "
                f"ATT&CK {attack.get('attack_version') or 'unknown'}. "
                f"Observed {len(attack.get('observed') or [])}, "
                f"inferred {len(attack.get('inferred') or [])}."
            ),
            "",
        ]
    )
    for mapping in attack.get("observed") or []:
        lines.append(
            f"- {mapping.get('technique_id')} {mapping.get('technique_name')} "
            f"(observed, confidence {mapping.get('confidence')}, "
            f"rule {mapping.get('rule_id')} v{mapping.get('rule_version')})"
        )
    for mapping in attack.get("inferred") or []:
        lines.append(
            f"- {mapping.get('technique_id')} {mapping.get('technique_name')} "
            f"(inferred, confidence {mapping.get('confidence')}, "
            f"rule {mapping.get('rule_id')} v{mapping.get('rule_version')})"
        )
    if not (attack.get("observed") or attack.get("inferred")):
        lines.append("- no finding mapped to a technique in this vocabulary")

    # Observations are rendered in their own section, after the finding-derived
    # list, so a reader can tell what was adjudicated from what was merely seen.
    from_observations = attack.get("from_observations")
    if from_observations is not None:
        counts = from_observations.get("counts") or {}
        lines.extend(
            [
                "",
                "## ATT&CK relevance from observations",
                "",
                (
                    f"Derived from {counts.get('observations_mapped', 0)} "
                    "observation association(s) recorded during the "
                    f"assessment; {counts.get('observations_unmapped', 0)} "
                    "observation(s) had no pinned technique. "
                    "Reconnaissance observations are not findings: an "
                    "association is inferred unless the observation itself "
                    "carries reproduced evidence."
                ),
                "",
            ]
        )
        observation_mappings = from_observations.get("mappings") or []
        for mapping in observation_mappings:
            sources = mapping.get("source_observation_ids") or []
            evidence = mapping.get("evidence_refs") or []
            lines.append(
                f"- {mapping.get('technique_id')} {mapping.get('technique_name')} "
                f"({mapping.get('mapping_kind')}, "
                f"from {len(sources)} observation(s), "
                f"rule {mapping.get('rule_id')} v{mapping.get('rule_version')}"
                f"{f', {len(evidence)} evidence ref(s)' if evidence else ''})"
            )
        if not observation_mappings:
            lines.append("- no observation mapped to a technique in this vocabulary")

    lines.extend(
        [
            "",
            "## What this report does not claim",
            "",
            *[f"- {caveat}" for caveat in footprint.get("unsupported_conclusions") or []],
            "",
        ]
    )
    attribution = str(footprint.get("attribution") or "").strip()
    if attribution:
        lines.extend([f"> {attribution}", ""])
    return "\n".join(lines)
