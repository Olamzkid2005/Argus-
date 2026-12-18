"""CVE intelligence enrichment through the existing finder.

Enrichment is **on by default**; set ``ARGUS_THREAT_INTEL_CVE_ENRICHMENT=0``
to disable it. It reuses :class:`cve_finder.CveFinder` and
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
which :func:`cve_verification_allowed` gates: the verifier records
``evidence.cve_evidence``, an explicit association between the CVE and the
artifacts it captured. A generic reproduction plus a scanner's CVE label is not
that association.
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

#: The opt-out flag. Absent or empty means on; an explicit falsy value disables it.
ENRICHMENT_ENV = "ARGUS_THREAT_INTEL_CVE_ENRICHMENT"

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})

#: Intelligence older than this is refreshed. A re-save inside the window
#: reuses the stored record instead of paying for another lookup.
REFRESH_ENV = "ARGUS_THREAT_INTEL_REFRESH_SECONDS"
DEFAULT_REFRESH_SECONDS = 86400.0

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

#: The verifier's explicit association between captured evidence and a CVE.
#: A scanner's ``cve_id`` is a label, not this association; verification
#: needs the association, so a generic reproduction cannot verify a CVE.
CVE_EVIDENCE_KEY = "cve_evidence"

#: Applicability ordering used when one finding matches several CVEs. The
#: weakest record is merged first so ``latest`` holds the strongest match.
_RETRIEVAL_RANK = {
    "confirmed_version_match": 0,
    "likely_applicable": 1,
    "potential": 2,
    "unknown": 3,
    "not_applicable": 4,
}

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


def _engagement_transmission_veto(items: list[dict]) -> str | None:
    """Why the engagement policy forbids this external lookup, if it does.

    Returns ``None`` when the policy allows external transmission — including
    when no policy is recorded (``deny_all``, which leaves target authorization
    to the scope authority) and when the engagement is authorized by its legacy
    recorded scope. A policy that exists but is malformed or unreadable refuses
    the lookup: enrichment is optional and a policy that cannot be understood
    must never be treated as permissive.
    """
    engagement_id = ""
    for item in items:
        candidate = str(item.get("engagement_id") or "")
        if candidate:
            engagement_id = candidate
            break
    if not engagement_id:
        return None
    try:
        from runtime.engagement_policy import resolve_engagement_policy

        resolved = resolve_engagement_policy(engagement_id)
    except Exception:  # noqa: BLE001 - an unevaluable policy refuses enrichment
        return (
            "CVE enrichment skipped: the engagement policy could not be "
            "evaluated, so nothing was sent externally."
        )
    # ``deny_all`` means nothing is recorded: it must not be read as a policy
    # that forbids transmission. Only a policy that exists and cannot be honoured
    # (invalid or unavailable) is a refusal here; the data_handling section below
    # decides for a valid policy and for the legacy scope-derived one.
    if resolved.invalid or resolved.unavailable:
        return (
            "CVE enrichment skipped: the engagement policy could not be "
            f"resolved ({resolved.source}). Nothing was sent externally."
        )
    decision = resolved.policy.data_handling.check_external_transmission("CVE enrichment")
    if decision.allowed:
        return None
    return f"CVE enrichment skipped: {decision.reason}. Nothing was sent externally."


def is_enrichment_enabled(environ: dict | None = None) -> bool:
    """Whether enrichment is enabled.

    Enrichment is on unless the flag is explicitly falsy: an absent or empty
    value keeps the default on, and ``0``/``false``/``no``/``off`` disables it.
    """
    source = environ if environ is not None else os.environ
    raw = source.get(ENRICHMENT_ENV)
    if raw is None or str(raw).strip() == "":
        return True
    value = str(raw).strip().lower()
    if value in _TRUTHY:
        return True
    return value not in _FALSY


def _parse_instant(value: Any) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _now(now: Any) -> datetime:
    if now is None:
        return datetime.now(UTC)
    if isinstance(now, datetime):
        return now if now.tzinfo else now.replace(tzinfo=UTC)
    return _parse_instant(now) or datetime.now(UTC)


def _now_iso(now: Any) -> str:
    return _now(now).isoformat(timespec="seconds")


def _refresh_seconds(refresh_after_s: float | None) -> float:
    """The refresh window: explicit, from the environment, or one day."""
    if refresh_after_s is not None:
        return max(0.0, float(refresh_after_s))
    raw = os.environ.get(REFRESH_ENV, "")
    try:
        return max(0.0, float(raw))
    except (TypeError, ValueError):
        return DEFAULT_REFRESH_SECONDS


def _intel_blocks_in(block: Any) -> dict[str, dict]:
    """Every per-CVE record in one stored threat-intel block."""
    if not isinstance(block, dict):
        return {}
    records: dict[str, dict] = {}
    raw = block.get("cves")
    if isinstance(raw, dict):
        entries = raw.items()
    elif isinstance(raw, list):
        entries = (
            (entry.get("cve_id"), entry)
            for entry in raw
            if isinstance(entry, dict)
        )
    else:
        entries = ()
    for key, value in entries:
        if not isinstance(value, dict):
            continue
        cve = str(key or value.get("cve_id") or "").strip().upper()
        if not CVE_ID_RE.match(cve):
            continue
        records[cve] = value

    primary = str(block.get("cve_id") or "").strip().upper()
    if not primary and isinstance(block.get("latest"), dict):
        primary = str(block["latest"].get("cve_id") or "").strip().upper()
    if primary and primary not in records and (
        isinstance(block.get("latest"), dict) or block.get("retrievals")
    ):
        records[primary] = block
    return records


def intel_blocks_for(finding: dict) -> dict[str, dict]:
    """Every current per-CVE intelligence record on a finding, keyed by CVE."""
    block = evidence_of(finding).get("threat_intel")
    return _intel_blocks_in(block)


def _intel_blocks(finding: dict) -> dict[str, dict]:
    return intel_blocks_for(finding)


def _primary_cve(block: Any) -> str:
    if not isinstance(block, dict):
        return ""
    cve = str(block.get("cve_id") or "").strip().upper()
    if not cve and isinstance(block.get("latest"), dict):
        cve = str(block["latest"].get("cve_id") or "").strip().upper()
    return cve if CVE_ID_RE.match(cve) else ""


def intel_is_fresh(
    finding: dict,
    *,
    now: datetime,
    refresh_after_s: float,
    cve_id: str | None = None,
) -> bool:
    """Whether every stored CVE record was refreshed inside the window.

    When *cve_id* is passed, only that CVE's own record decides freshness.
    A timestamp on one CVE never stands in for another CVE's retrieval time.
    """
    records = _intel_blocks(finding)
    if cve_id is not None:
        wanted = str(cve_id or "").strip().upper()
        records = {wanted: records[wanted]} if wanted in records else {}
    if not records:
        return False
    for record in records.values():
        latest = record.get("latest")
        stamp = _parse_instant(record.get("retrieved_at"))
        if stamp is None and isinstance(latest, dict):
            stamp = _parse_instant(latest.get("retrieved_at"))
        if stamp is None or (now - stamp).total_seconds() >= refresh_after_s:
            return False
    return True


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
        for key in ("cve_id", "cve_ids"):
            ids.extend(_cve_ids_from(intel.get(key)))
        for key in _intel_blocks(finding):
            ids.extend(_cve_ids_from(key))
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
        # The match this *finding* produced. ``registry_applicability`` is the
        # finder's best match across every product it evaluated; it is context
        # for the CVE, not a statement about this finding, so the two are
        # stored separately and never substituted for one another.
        "applicability_basis": str(vuln.get("applicability_basis") or ""),
        "registry_applicability": str(
            vuln.get("registry_applicability") or applicability
        ).strip(),
        "matched_product": str(vuln.get("product") or ""),
        "matched_version": str(vuln.get("version") or ""),
        "affected_versions": [
            str(item) for item in (vuln.get("affected_versions") or []) if str(item)
        ],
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


#: Every top-level field ``_record`` stores. The retrieval timestamp is not
#: listed: a refresh that finds the same values updates ``latest`` but is not
#: a change, so repeated saves cannot grow the history on their own.
_RECORD_FIELDS = (
    "cve_id",
    "source",
    "source_url",
    "applicability",
    "applicability_basis",
    "registry_applicability",
    "matched_product",
    "matched_version",
    "match_confidence",
)

#: Every nested field ``_record`` stores, by block. Comparing all of them is
#: what keeps a changed EPSS percentile/date, KEV metadata, CVSS vector/version
#: or source from being silently treated as the same retrieval.
_NESTED_RECORD_FIELDS = {
    "cvss": ("version", "score", "severity", "vector"),
    "epss": ("score", "percentile", "date"),
    "cisa_kev": ("listed", "date_added", "due_date", "required_action"),
}

#: List-valued record fields. They are compared as tuples so a changed set of
#: affected versions is a material change and appends a retrieval.
_LIST_RECORD_FIELDS = ("affected_versions",)


def _block(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _same_values(left: dict, right: dict) -> bool:
    """Whether two retrievals carry the same intelligence.

    Every material field ``_record`` stores participates, including each
    nested CVSS, EPSS and KEV field and the source identity. Only the
    retrieval timestamp is excluded: a refresh that finds the same values
    updates ``latest`` and ``retrieved_at`` but adds no history entry, so
    repeated saves cannot grow a record without a change.
    """
    for key in _RECORD_FIELDS:
        if left.get(key) != right.get(key):
            return False
    for key in _LIST_RECORD_FIELDS:
        if list(left.get(key) or []) != list(right.get(key) or []):
            return False
    for name, keys in _NESTED_RECORD_FIELDS.items():
        left_block = _block(left.get(name))
        right_block = _block(right.get(name))
        for key in keys:
            if left_block.get(key) != right_block.get(key):
                return False
    return sorted(left.get("sources") or []) == sorted(right.get("sources") or [])


def _merge_intel_record(previous: dict, current: dict) -> dict:
    """Merge one CVE's stored record with one newly generated record."""
    if not current:
        return copy.deepcopy(previous)
    if not previous:
        return copy.deepcopy(current)

    retrievals: list[dict] = []
    existing = previous.get("retrievals")
    if isinstance(existing, list):
        retrievals = [dict(entry) for entry in existing if isinstance(entry, dict)]
    if not retrievals and isinstance(previous.get("latest"), dict):
        retrievals.append(dict(previous["latest"]))

    latest = current.get("latest")
    for entry in list(current.get("retrievals") or []) + (
        [latest] if isinstance(latest, dict) else []
    ):
        if isinstance(entry, dict) and not any(
            _same_values(entry, known) for known in retrievals
        ):
            retrievals.append(dict(entry))

    merged = {**previous, **current}
    merged["retrievals"] = retrievals
    merged["retrieval_count"] = len(retrievals)
    merged["first_retrieved_at"] = previous.get(
        "first_retrieved_at",
        previous.get("retrieved_at") or current.get("first_retrieved_at", ""),
    )
    merged["sources"] = sorted(
        {str(item) for item in previous.get("sources") or []}
        | {str(item) for item in current.get("sources") or []}
    )
    return merged


def merge_blocks(stored: Any, incoming: Any) -> dict:
    """Merge a stored threat-intel block with a newly generated one.

    The persistence layer calls this inside the same transaction as the
    upsert: a scan that re-emits a finding without its old block keeps the
    stored one, and a scan that refreshed it keeps the earlier retrievals.
    Each CVE is merged independently, so refreshing one CVE cannot overwrite
    another CVE's record or history. ``incoming`` wins the top-level legacy
    fields; history is the union, appended in retrieval order, and
    ``first_retrieved_at`` never moves.
    """
    previous = copy.deepcopy(stored) if isinstance(stored, dict) else {}
    current = copy.deepcopy(incoming) if isinstance(incoming, dict) else {}
    if not current:
        return previous
    if not previous:
        return current

    prior_records = _intel_blocks_in(previous)
    current_records = _intel_blocks_in(current)
    merged_records: dict[str, dict] = {}
    for cve in sorted(set(prior_records) | set(current_records)):
        merged_records[cve] = _merge_intel_record(
            prior_records.get(cve, {}), current_records.get(cve, {})
        )

    merged = {**previous, **current}
    merged["cves"] = merged_records
    merged["cve_ids"] = sorted(merged_records)
    primary = _primary_cve(current) or _primary_cve(previous)
    if primary in merged_records:
        record = merged_records[primary]
        for key in (
            "cve_id",
            "latest",
            "retrievals",
            "retrieval_count",
            "first_retrieved_at",
            "source",
            "source_url",
            "retrieved_at",
            "applicability",
            "match_confidence",
            "sources",
        ):
            if key in record:
                merged[key] = copy.deepcopy(record[key])
    return merged


def _product_key(
    product: dict, *, discovered: bool = False
) -> tuple[str, str]:
    """The (product, version) a finding and a discovered product share."""
    name = str(
        product.get("product") or product.get("component") or ""
    ).strip().lower()
    version = (
        product.get("detected_version")
        if discovered
        else product.get("version")
    )
    return name, str(version or "").strip()


def cve_owner_indexes(
    findings: list[dict],
    pending: list[int],
    report: dict,
    lookup: dict[str, dict],
) -> dict[str, dict[int, dict]]:
    """Map each returned CVE to the findings that own it, and to that match.

    The finder evaluates every product, so one CVE can belong to several
    findings with *different* applicability. The value recorded here is the
    match that this finding's own (product, version) fingerprint produced —
    ``applicability``, ``affected_versions`` and the matched product/version —
    so enrichment never copies the finder's global best applicability onto a
    finding that only matched weakly. A match is never widened to another
    version or an unrelated finding, and ``not_applicable`` never becomes an
    applicable product match.

    Where a report shape cannot establish this finding's own applicability
    (an older report naming a product and its CVE ids but no per-product
    result, or a finding that merely names the CVE), the association is kept
    but its applicability is ``unknown``: the report is still useful, and the
    CVE's own best match is carried as ``registry_applicability`` instead of
    being presented as this finding's result. There is deliberately no
    product-name fallback: a name alone cannot say which version is affected.
    """
    own: dict[int, set[tuple[str, str]]] = {
        index: {
            _product_key(product)
            for product in collect_products([findings[index]])
        }
        for index in pending
    }
    owners: dict[str, dict[int, dict]] = {}
    applicable = {"confirmed_version_match", "likely_applicable", "potential"}

    def _own(text: str, index: int, match: dict) -> None:
        # A precise product match always wins over a later, vaguer association.
        owners.setdefault(text, {}).setdefault(index, match)

    for entry in report.get("discovered_products") or []:
        if not isinstance(entry, dict):
            continue
        key = _product_key(entry, discovered=True)
        matches = entry.get("cve_matches")
        if isinstance(matches, list) and matches:
            for match in matches:
                if not isinstance(match, dict):
                    continue
                text = str(match.get("cve_id") or "").strip().upper()
                if not CVE_ID_RE.match(text):
                    continue
                if text not in lookup:
                    continue
                applicability = str(match.get("applicability") or "unknown")
                if applicability not in applicable:
                    continue
                match_key = _product_key(
                    {
                        "product": match.get("product"),
                        "detected_version": match.get("version"),
                    },
                    discovered=True,
                )
                if match_key != key:
                    continue
                for index, keys in own.items():
                    if key in keys:
                        _own(
                            text,
                            index,
                            {
                                "applicability": applicability,
                                "affected_versions": [
                                    str(item)
                                    for item in (match.get("affected_versions") or [])
                                    if str(item)
                                ],
                                "product": str(match.get("product") or ""),
                                "version": str(match.get("version") or ""),
                                "applicability_basis": "product_match",
                            },
                        )
            continue

        # Older report shape: the entry names cve_ids but no per-product
        # applicability. They still belong to this exact product/version, but
        # the report cannot say how strong the match was for it.
        for cve in entry.get("cve_ids") or []:
            text = str(cve or "").strip().upper()
            if not CVE_ID_RE.match(text):
                continue
            if text not in lookup:
                continue
            if str(lookup[text].get("applicability") or "unknown") == (
                "not_applicable"
            ):
                continue
            for index, keys in own.items():
                if key in keys:
                    _own(
                        text,
                        index,
                        {
                            "applicability": "unknown",
                            "affected_versions": [],
                            "product": key[0],
                            "version": key[1],
                            "applicability_basis": "legacy_product_listing",
                        },
                    )

    for index in pending:
        for cve in finding_cve_ids(findings[index]):
            if cve in lookup:
                _own(
                    cve,
                    index,
                    {
                        "applicability": "unknown",
                        "affected_versions": [],
                        "product": "",
                        "version": "",
                        "applicability_basis": "explicit_cve_identifier",
                    },
                )
    return owners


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
    retrievals are kept in ``retrievals``; a refresh that changes the values
    appends rather than overwrites, and ``first_retrieved_at`` never moves.
    A refresh that finds the same values updates ``latest`` and
    ``retrieved_at`` without adding a duplicate, so repeated saves cannot grow
    the history.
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
    records = _intel_blocks_in(block)
    record = _record(cve, vuln if isinstance(vuln, dict) else {}, timestamp)

    entry = copy.deepcopy(records.get(cve, {}))
    retrievals = entry.get("retrievals")
    retrievals = (
        [dict(item) for item in retrievals if isinstance(item, dict)]
        if isinstance(retrievals, list)
        else []
    )
    if not retrievals and isinstance(entry.get("latest"), dict):
        # Seeded by an earlier version of this writer: keep its record.
        retrievals.append(dict(entry["latest"]))
    if not any(_same_values(item, record) for item in retrievals):
        retrievals.append(record)

    entry["cve_id"] = cve
    entry["latest"] = record
    entry["retrievals"] = retrievals
    entry["retrieval_count"] = len(retrievals)
    entry.setdefault("first_retrieved_at", record["retrieved_at"])
    entry["source"] = record["source"]
    entry["source_url"] = record["source_url"]
    entry["retrieved_at"] = record["retrieved_at"]
    entry["applicability"] = record["applicability"]
    entry["applicability_basis"] = record["applicability_basis"]
    entry["registry_applicability"] = record["registry_applicability"]
    entry["matched_product"] = record["matched_product"]
    entry["matched_version"] = record["matched_version"]
    entry["affected_versions"] = list(record["affected_versions"])
    entry["match_confidence"] = record["match_confidence"]
    entry["sources"] = sorted(
        {str(item) for item in (entry.get("sources") or [])} | set(record["sources"])
    )
    records[cve] = entry

    block["cves"] = records
    block["cve_ids"] = sorted(records)
    # Keep the legacy top-level fields pointing at the CVE just merged, so
    # readers that only know the old shape still find current intelligence.
    for key in (
        "cve_id",
        "latest",
        "retrievals",
        "retrieval_count",
        "first_retrieved_at",
        "source",
        "source_url",
        "retrieved_at",
        "applicability",
        "applicability_basis",
        "registry_applicability",
        "matched_product",
        "matched_version",
        "affected_versions",
        "match_confidence",
        "sources",
    ):
        if key in entry:
            block[key] = copy.deepcopy(entry[key])
    block["verification_effect"] = "none"
    block["note"] = INTELLIGENCE_NOTE
    evidence["threat_intel"] = block
    return updated


def cve_evidence_for(finding: dict, cve_id: str) -> dict | None:
    """Return the verifier's explicit association for *cve_id*, if any.

    ``evidence.cve_evidence`` is either a list of ``{cve_id, contract_id,
    evidence_refs}`` objects or a mapping keyed by CVE. A scanner's
    ``cve_id`` is not this block: it says what the scanner thinks the finding
    is, not which captured artifacts the verifier associated with it.
    """
    raw = evidence_of(finding).get(CVE_EVIDENCE_KEY)
    entries: list[dict] = []
    if isinstance(raw, list):
        entries = [entry for entry in raw if isinstance(entry, dict)]
    elif isinstance(raw, dict):
        if "cve_id" in raw:
            entries = [raw]
        else:
            entries = [
                {"cve_id": key, **value}
                for key, value in raw.items()
                if isinstance(value, dict)
            ]
    wanted = str(cve_id or "").strip().upper()
    for entry in entries:
        if str(entry.get("cve_id") or "").strip().upper() == wanted:
            return entry
    return None


def _evidence_ref_present(evidence: dict, ref: Any) -> bool:
    """Whether an association's evidence reference resolves on the finding."""
    text = str(ref or "").strip()
    if not text:
        return False
    if text.startswith("evidence."):
        text = text[len("evidence.") :]
    node: Any = evidence
    for part in text.split("."):
        if not isinstance(node, dict):
            return False
        node = node.get(part)
    return is_present(node)


def cve_verification_allowed(finding: dict, cve_id: str) -> tuple[bool, str]:
    """Whether captured evidence may verify a CVE finding.

    Only reproduced evidence *explicitly associated with that CVE* qualifies.
    A generic request/response pair plus a scanner-supplied CVE identifier is
    not that association, and a CVE being applicable, exploited in the wild or
    scored highly is not evidence about this target. The contract that produced
    the evidence must also be a catalogued one, so a fabricated or relabelled
    contract id cannot stand in for a CVE-specific verifier.
    """
    cve = str(cve_id or "").strip().upper()
    if not CVE_ID_RE.match(cve):
        return False, f"not a CVE identifier: {cve_id!r}"
    if proof_status_of(finding) != "reproduced":
        return False, "no reproduced evidence was captured"
    contract = contract_id_of(finding)
    if not contract:
        return False, "no verification contract produced the evidence"
    if cve not in finding_cve_ids(finding):
        return False, "the captured evidence is not associated with that CVE"
    evidence = evidence_of(finding)
    missing = [
        key for key in ("request", "response") if not is_present(evidence.get(key))
    ]
    if missing:
        return False, f"missing captured artifacts: {', '.join(missing)}"

    association = cve_evidence_for(finding, cve)
    if association is None:
        return False, (
            "no explicit evidence-to-CVE association: a reproduced request/"
            "response plus a scanner-supplied CVE identifier does not verify "
            "that CVE"
        )
    declared = str(association.get("contract_id") or "").strip()
    if declared and declared != contract:
        return False, (
            f"the evidence-to-CVE association names contract {declared!r}, "
            f"not {contract!r}"
        )
    # The association must name the verifier that actually ran this CVE-specific
    # proof; scanner/LLM metadata on its own is not that provenance.
    generated_by = str(association.get("generated_by") or "").strip()
    verifier_id = str(evidence.get("verifier_id") or "").strip()
    if not verifier_id or generated_by != verifier_id:
        return False, (
            "the evidence-to-CVE association was not generated by the "
            "verifier that ran the proof"
        )
    declared_verifier = str(association.get("verifier_id") or "").strip()
    if declared_verifier and declared_verifier != verifier_id:
        return False, (
            f"the evidence-to-CVE association names verifier {declared_verifier!r}, "
            f"not {verifier_id!r}"
        )
    declared_version = str(association.get("verifier_version") or "").strip()
    proof_version = str(evidence.get("verifier_version") or "").strip()
    if declared_version and proof_version and declared_version != proof_version:
        return False, "the evidence-to-CVE association names another verifier version"

    # A generic reproduction contract has no CVE-specific procedure. The
    # contract id (or one of its declared aliases) must explicitly name this
    # CVE, so a passing SQLi/lfi verifier cannot verify a Log4j CVE merely
    # because the reproduction happened to work.
    if cve.lower() not in contract.lower():
        return False, (
            f"contract {contract!r} is not a CVE-specific verification "
            f"procedure for {cve}"
        )

    refs = association.get("evidence_refs")
    if isinstance(refs, str):
        refs = [refs]
    if not isinstance(refs, list) or not refs:
        return False, "the evidence-to-CVE association names no evidence reference"
    def _ref_list(value: Any) -> list[Any]:
        if isinstance(value, str):
            return [value]
        if isinstance(value, (list, tuple, set)):
            return list(value)
        return []

    current_refs = {
        str(ref).strip()
        for ref in _ref_list(evidence.get("proof_evidence_refs"))
        + _ref_list(evidence.get("proof_control_refs"))
        if str(ref).strip()
    }
    not_current = [
        str(ref)
        for ref in refs
        if str(ref).strip() not in current_refs
    ]
    if not_current:
        return False, (
            "the evidence-to-CVE association names evidence that is not part "
            f"of the current verification result: {', '.join(not_current)}"
        )
    unresolved = [
        str(ref) for ref in refs if not _evidence_ref_present(evidence, ref)
    ]
    if unresolved:
        return False, (
            "the evidence-to-CVE association names evidence that was not "
            f"captured: {', '.join(unresolved)}"
        )
    # Defence in depth: the stored contract id must still name a real
    # catalogue contract. A row written by another component, or edited after
    # the fact, cannot invent a CVE-specific verifier that Argus never shipped.
    from tools.verification.contracts import contract_by_id

    if contract_by_id(contract) is None:
        return False, (
            f"contract {contract!r} is not in the verification catalogue; no "
            "catalogued verifier ran a CVE-specific proof for this CVE"
        )
    return True, "reproduced evidence explicitly associated with this CVE was captured"


def _unchanged(
    findings: list[dict],
    *,
    enabled: bool,
    note: str,
    errors: list[str] | None = None,
    sent: list[str] | None = None,
) -> EnrichmentOutcome:
    return EnrichmentOutcome(
        enabled=enabled,
        findings=list(findings),
        errors=list(errors or []),
        external_data={
            "sent": (
                list(sent)
                if sent is not None
                else (list(EXTERNAL_DATA_FIELDS) if enabled else [])
            ),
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
    refresh_after_s: float | None = None,
) -> EnrichmentOutcome:
    """Enrich CVE findings with threat intelligence, unless disabled.

    Args:
        findings: Findings already collected. They are never mutated.
        enabled: Explicit override. When ``None`` the environment flag decides
            (on unless explicitly falsy).
        finder: Optional object with ``find(target, products=, cve_ids=)``; the
            tests pass a stub so no request is made.
        now: Optional retrieval timestamp (ISO string or datetime).
        refresh_after_s: Optional freshness window in seconds (defaults to
            ``ARGUS_THREAT_INTEL_REFRESH_SECONDS`` or one day). Intelligence
            younger than the window is reused instead of looked up again.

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
                f"CVE enrichment is off (set {ENRICHMENT_ENV}=0 to disable it); "
                "nothing was sent externally."
            ),
        )

    moment = _now(now)
    window = _refresh_seconds(refresh_after_s)

    # Phase 6: an engagement policy can forbid sending assessment data to an
    # external service. That is a hard refusal, not a warning: nothing leaves
    # the process and the findings are returned unchanged.
    veto = _engagement_transmission_veto(items)
    if veto is not None:
        return _unchanged(items, enabled=True, note=veto, sent=[])

    pending = [
        index
        for index, finding in enumerate(items)
        if not intel_is_fresh(finding, now=moment, refresh_after_s=window)
    ]
    if not pending:
        return _unchanged(
            items,
            enabled=True,
            note=(
                "Intelligence is already fresh for every finding; nothing was "
                "looked up."
            ),
            sent=[],
        )

    pending_findings = [items[index] for index in pending]
    products = collect_products(pending_findings)
    cve_ids: list[str] = []
    for finding in pending_findings:
        for cve_id in finding_cve_ids(finding):
            if cve_id not in cve_ids:
                cve_ids.append(cve_id)

    if not products and not cve_ids:
        return _unchanged(
            items,
            enabled=True,
            note="No technology version or CVE identifier to look up.",
            sent=[],
        )

    try:
        active_finder = finder or _default_finder()
        report = active_finder.find("", products=products, cve_ids=cve_ids)
    except Exception as exc:  # enrichment must never break an assessment
        logger.warning("CVE enrichment failed: %s", exc)
        return _unchanged(
            items,
            enabled=True,
            note="The CVE lookup failed; findings were left unchanged.",
            errors=[f"lookup failed: {exc}"],
            sent=[],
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

    retrieved_at = moment.isoformat(timespec="seconds")
    owners = cve_owner_indexes(items, pending, report, lookup)
    enriched = list(items)
    applied: list[dict] = []
    for index in pending:
        finding = items[index]
        owned = {
            cve: matches[index]
            for cve, matches in owners.items()
            if index in matches
        }
        # The weakest match is merged first so the strongest record ends up
        # in ``latest`` when one finding matches several CVEs. The ranking uses
        # this finding's own match, not the finder's best match for the CVE.
        matched = sorted(
            owned,
            key=lambda cve: (
                _RETRIEVAL_RANK.get(
                    str(owned[cve].get("applicability") or "unknown"), 3
                ),
                float((lookup[cve].get("cvss") or {}).get("score") or 0.0),
            ),
        )
        if not matched:
            continue
        updated = finding
        for cve in matched:
            # The CVE's own metadata (CVSS, EPSS, KEV, sources) is global; the
            # applicability, affected versions and matched product/version come
            # from the match this finding produced, so one finding's match is
            # never presented as another's.
            record_input = {**lookup[cve], **owned[cve]}
            record_input["registry_applicability"] = str(
                lookup[cve].get("applicability") or "unknown"
            )
            updated = merge_intel(
                updated, cve, record_input, retrieved_at=retrieved_at
            )
            applied.append(
                {
                    "finding_index": index,
                    "cve_id": cve,
                    "applicability": owned[cve].get("applicability", "unknown"),
                }
            )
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
