"""Opt-in CVE intelligence enrichment through the existing finder.

Enrichment is **off by default**. It reuses :class:`cve_finder.CveFinder` and
:class:`cve_cache.CveEpssCache`; it adds no new source, no new cache and no new
target scanning. Nothing is probed, resolved, retested or executed.

What leaves the process when it is enabled is exactly:

* CVE identifiers referenced by existing findings;
* vendor, product, component and version strings that existing technology
  findings already recorded.

What never leaves the process: the target, an endpoint, a hostname, an IP, a
port, a parameter, a payload, a request or response, a credential, or any other
part of a finding. :data:`EXTERNAL_DATA_NOTE` states this to the caller, and
:data:`detection.products.collect_products` cannot produce the excluded fields.

Intelligence is context, not a verdict. Enrichment writes only
``findings.evidence.threat_intel`` and never changes a finding's severity,
status, verified flag or proof status. A refreshed retrieval appends to the
record's history; it never overwrites an earlier retrieval. A CVE finding can
only be verified by reproduced evidence specifically associated with that CVE,
which :func:`cve_verification_allowed` gates.
"""

from __future__ import annotations

import copy
import logging
import os
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from .mapping import (
    contract_id_of,
    evidence_of,
    is_present,
    proof_status_of,
)
from .products import collect_products

logger = logging.getLogger(__name__)

#: The explicit opt-in flag. Absent, empty or any other value means off.
ENRICHMENT_ENV = "ARGUS_THREAT_INTEL_CVE_ENRICHMENT"

_TRUTHY = frozenset({"1", "true", "yes", "on"})

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

#: How a version match translates into a match confidence. The same scale the
#: existing CVE finding builder uses, so a reader sees one number, not two.
APPLICABILITY_CONFIDENCE = {
    "confirmed_version_match": 0.9,
    "likely_applicable": 0.7,
    "potential": 0.5,
    "unknown": 0.4,
    "not_applicable": 0.2,
}

#: Fields the lookup may send. Everything else stays local.
EXTERNAL_DATA_FIELDS = ("cve_id", "vendor", "product", "component", "version")

EXTERNAL_DATA_NOTE = (
    "Only CVE identifiers and the vendor/product/version strings derived from "
    "existing findings are sent to NVD, FIRST EPSS and the CISA KEV catalogue. "
    "No target, endpoint, hostname, IP, port, parameter, payload, request, "
    "response or credential leaves the process."
)

INTELLIGENCE_NOTE = (
    "Enrichment only: these scores are context. They never change severity, "
    "status or verification, and they cannot verify a CVE finding."
)


@dataclass
class EnrichmentOutcome:
    """What an enrichment run did, including when it did nothing."""

    enabled: bool
    findings: list[dict]
    products: list[dict] = field(default_factory=list)
    cve_ids: list[str] = field(default_factory=list)
    applied: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    external_data: dict = field(default_factory=dict)
    note: str = ""

    @property
    def enriched_findings(self) -> int:
        """Number of findings that received at least one intelligence record."""
        return len({entry["finding_index"] for entry in self.applied})


def is_enrichment_enabled(environ: dict | None = None) -> bool:
    """Whether the explicit opt-in flag is set to a truthy value."""
    source = environ if environ is not None else os.environ
    raw = source.get(ENRICHMENT_ENV)
    return str(raw or "").strip().lower() in _TRUTHY


def _now_iso(now: Any) -> str:
    if now is None:
        return datetime.now(UTC).isoformat(timespec="seconds")
    if isinstance(now, datetime):
        moment = now if now.tzinfo else now.replace(tzinfo=UTC)
        return moment.isoformat(timespec="seconds")
    return str(now).strip()


def _cve_ids_from(value: Any) -> list[str]:
    if isinstance(value, str):
        candidates = [part for part in re.split(r"[,\s]+", value) if part]
    elif isinstance(value, (list, tuple, set)):
        candidates = [str(item) for item in value]
    else:
        return []
    found = []
    for candidate in candidates:
        text = candidate.strip().upper()
        if CVE_ID_RE.match(text):
            found.append(text)
    return found


def finding_cve_ids(finding: dict) -> list[str]:
    """CVE IDs a finding explicitly references (never inferred from prose)."""
    evidence = evidence_of(finding)
    ids: list[str] = []
    for key in ("cve_id", "cve", "cve_ids", "cves"):
        ids.extend(_cve_ids_from(evidence.get(key)))
    intel = evidence.get("threat_intel")
    if isinstance(intel, dict):
        ids.extend(_cve_ids_from(intel.get("cve_id")))
    seen: list[str] = []
    for cve_id in ids:
        if cve_id not in seen:
            seen.append(cve_id)
    return seen


def _record(cve_id: str, vuln: dict, retrieved_at: str) -> dict:
    cvss = vuln.get("cvss") if isinstance(vuln.get("cvss"), dict) else {}
    epss = vuln.get("epss") if isinstance(vuln.get("epss"), dict) else {}
    kev = vuln.get("cisa_kev") if isinstance(vuln.get("cisa_kev"), dict) else {}
    applicability = str(vuln.get("applicability") or "unknown").strip()
    sources = [str(s) for s in (vuln.get("sources") or []) if str(s).strip()]
    return {
        "cve_id": cve_id,
        "source": "nvd",
        "source_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "retrieved_at": retrieved_at,
        "applicability": applicability,
        "match_confidence": round(
            APPLICABILITY_CONFIDENCE.get(applicability, 0.4), 2
        ),
        "cvss": {
            "version": cvss.get("version"),
            "score": cvss.get("score"),
            "severity": cvss.get("severity"),
            "vector": cvss.get("vector"),
        },
        "epss": {
            "score": epss.get("score"),
            "percentile": epss.get("percentile"),
            "date": epss.get("date"),
        },
        "cisa_kev": {
            "listed": bool(kev.get("listed")),
            "date_added": kev.get("date_added"),
            "due_date": kev.get("due_date"),
            "required_action": kev.get("required_action"),
        },
        "sources": sorted(set(sources) | {"nvd"}),
    }


def _same_retrieval(left: dict, right: dict) -> bool:
    """Whether two retrievals are the same fetch of the same values."""
    return (
        left.get("retrieved_at") == right.get("retrieved_at")
        and left.get("cve_id") == right.get("cve_id")
        and (left.get("epss") or {}).get("score") == (right.get("epss") or {}).get("score")
        and (left.get("cisa_kev") or {}).get("listed")
        == (right.get("cisa_kev") or {}).get("listed")
        and left.get("applicability") == right.get("applicability")
    )


def merge_intel(
    finding: dict,
    cve_id: str,
    vuln: dict,
    *,
    retrieved_at: str | None = None,
) -> dict:
    """Return a copy of *finding* with one CVE record merged in.

    Only ``evidence.threat_intel`` changes. Every other evidence field, the
    severity, the status and the verification fields are preserved. Previous
    retrievals are kept in ``retrievals``; a refresh appends rather than
    overwrites, and ``first_retrieved_at`` never moves.
    """
    cve = str(cve_id or "").strip().upper()
    if not CVE_ID_RE.match(cve):
        raise ValueError(f"not a CVE identifier: {cve_id!r}")
    timestamp = _now_iso(retrieved_at)
    updated = copy.deepcopy(finding)
    evidence = updated.get("evidence")
    if not isinstance(evidence, dict):
        evidence = {}
        updated["evidence"] = evidence

    existing = evidence.get("threat_intel")
    block = copy.deepcopy(existing) if isinstance(existing, dict) else {}
    retrievals = block.get("retrievals")
    retrievals = (
        [dict(entry) for entry in retrievals if isinstance(entry, dict)]
        if isinstance(retrievals, list)
        else []
    )
    if not retrievals and isinstance(block.get("latest"), dict):
        # Seeded by an earlier version of this writer: keep its record.
        retrievals.append(dict(block["latest"]))

    record = _record(cve, vuln if isinstance(vuln, dict) else {}, timestamp)
    if not any(_same_retrieval(entry, record) for entry in retrievals):
        retrievals.append(record)

    block["cve_id"] = cve
    block["latest"] = record
    block["retrievals"] = retrievals
    block["retrieval_count"] = len(retrievals)
    block.setdefault("first_retrieved_at", record["retrieved_at"])
    block["source"] = record["source"]
    block["source_url"] = record["source_url"]
    block["retrieved_at"] = record["retrieved_at"]
    block["applicability"] = record["applicability"]
    block["match_confidence"] = record["match_confidence"]
    block["sources"] = sorted(
        {str(item) for item in (block.get("sources") or [])} | set(record["sources"])
    )
    block["verification_effect"] = "none"
    block["note"] = INTELLIGENCE_NOTE
    evidence["threat_intel"] = block
    return updated


def cve_verification_allowed(finding: dict, cve_id: str) -> tuple[bool, str]:
    """Whether captured evidence may verify a CVE finding.

    Only reproduced evidence *associated with that CVE* qualifies. A CVE being
    applicable, exploited in the wild, or scored highly is not evidence about
    this target.
    """
    cve = str(cve_id or "").strip().upper()
    if not CVE_ID_RE.match(cve):
        return False, f"not a CVE identifier: {cve_id!r}"
    if proof_status_of(finding) != "reproduced":
        return False, "no reproduced evidence was captured"
    if not contract_id_of(finding):
        return False, "no verification contract produced the evidence"
    if cve not in finding_cve_ids(finding):
        return False, "the captured evidence is not associated with that CVE"
    evidence = evidence_of(finding)
    missing = [
        key for key in ("request", "response") if not is_present(evidence.get(key))
    ]
    if missing:
        return False, f"missing captured artifacts: {', '.join(missing)}"
    return True, "reproduced evidence associated with this CVE was captured"


def _unchanged(
    findings: list[dict], *, enabled: bool, note: str, errors: list[str] | None = None
) -> EnrichmentOutcome:
    return EnrichmentOutcome(
        enabled=enabled,
        findings=list(findings),
        errors=list(errors or []),
        external_data={
            "sent": list(EXTERNAL_DATA_FIELDS) if enabled else [],
            "note": EXTERNAL_DATA_NOTE,
        },
        note=note,
    )


def _default_finder() -> Any:
    """Build the existing finder lazily so mapping-only use imports no HTTP."""
    from cve_finder import CveFinder

    return CveFinder()


def enrich_findings(
    findings: list[dict],
    *,
    enabled: bool | None = None,
    finder: Any = None,
    now: Any = None,
) -> EnrichmentOutcome:
    """Enrich CVE findings with threat intelligence, only when opted in.

    Args:
        findings: Findings already collected. They are never mutated.
        enabled: Explicit opt-in. When ``None`` the environment flag decides.
        finder: Optional object with ``find(target, products=, cve_ids=)``; the
            tests pass a stub so no request is made.
        now: Optional retrieval timestamp (ISO string or datetime).

    Returns:
        An :class:`EnrichmentOutcome`. When disabled, or when the lookup
        fails, the findings come back unchanged and ``errors``/``note`` say
        why. Enrichment never aborts an assessment.
    """
    items = [item for item in (findings or []) if isinstance(item, dict)]
    opted_in = is_enrichment_enabled() if enabled is None else bool(enabled)
    if not opted_in:
        return _unchanged(
            items,
            enabled=False,
            note=(
                f"CVE enrichment is off. Set {ENRICHMENT_ENV}=1 to enable it; "
                "nothing was sent externally."
            ),
        )

    products = collect_products(items)
    cve_ids: list[str] = []
    for finding in items:
        for cve_id in finding_cve_ids(finding):
            if cve_id not in cve_ids:
                cve_ids.append(cve_id)

    if not products and not cve_ids:
        return _unchanged(
            items,
            enabled=True,
            note="No technology version or CVE identifier to look up.",
        )

    active_finder = finder or _default_finder()
    try:
        report = active_finder.find("", products=products, cve_ids=cve_ids)
    except Exception as exc:  # enrichment must never break an assessment
        logger.warning("CVE enrichment failed: %s", exc)
        return _unchanged(
            items,
            enabled=True,
            note="The CVE lookup failed; findings were left unchanged.",
            errors=[f"lookup failed: {exc}"],
        )

    errors = [
        f"{source} lookup {state}"
        for source, state in sorted((report.get("lookup_status") or {}).items())
        if state in ("failed", "partial")
    ]
    lookup: dict[str, dict] = {}
    for vuln in report.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        cve = str(vuln.get("cve_id") or "").strip().upper()
        if CVE_ID_RE.match(cve):
            lookup[cve] = vuln

    retrieved_at = _now_iso(now)
    enriched = list(items)
    applied: list[dict] = []
    for index, finding in enumerate(items):
        matched = [cve for cve in finding_cve_ids(finding) if cve in lookup]
        if not matched:
            continue
        updated = finding
        for cve in matched:
            updated = merge_intel(
                updated, cve, lookup[cve], retrieved_at=retrieved_at
            )
            applied.append({"finding_index": index, "cve_id": cve})
        enriched[index] = updated

    return EnrichmentOutcome(
        enabled=True,
        findings=enriched,
        products=products,
        cve_ids=cve_ids,
        applied=applied,
        errors=errors,
        external_data={
            "sent": list(EXTERNAL_DATA_FIELDS),
            "note": EXTERNAL_DATA_NOTE,
        },
        note=(
            f"Enriched {len({entry['finding_index'] for entry in applied})} of "
            f"{len(items)} finding(s) from {len(lookup)} CVE record(s)."
        ),
    )
