"""Phase 2 threat intelligence: ATT&CK mapping, CVE enrichment, footprint.

The package derives everything from findings that already exist. It does not
scan a target, run a tool, retest a finding or decide that a finding is
verified. Two boundaries are load-bearing:

* **Mapping is not proof.** A technique mapping is either ``observed`` (the
  captured evidence shows the behaviour happening) or ``inferred`` (the finding
  shows a condition an adversary could use). An inferred mapping is never
  proof, detection success or an instruction to act.
* **Intelligence is not verification.** CVE enrichment is off by default and
  never changes a finding's severity, status or verification. Only reproduced
  evidence associated with that specific CVE can verify a CVE finding.

The vocabulary in ``contracts/threat_vocabulary.json`` is a threat-intelligence
vocabulary. Phase 9 owns the coverage taxonomy and consumes these mappings by
technique id; it must not create a competing taxonomy.
"""

from __future__ import annotations

from .cve import (
    CVE_EVIDENCE_KEY,
    ENRICHMENT_ENV,
    EXTERNAL_DATA_NOTE,
    EnrichmentOutcome,
    cve_evidence_for,
    cve_verification_allowed,
    enrich_findings,
    is_enrichment_enabled,
    merge_blocks,
    merge_intel,
)
from .footprint import build_footprint, render_markdown
from .mapping import (
    MAPPING_LIMITATIONS,
    OBSERVATION_RULES,
    map_finding,
    map_findings,
    map_observations,
)
from .products import collect_products, parse_technology
from .vocabulary import (
    CATALOG_PATH,
    MAPPING_KINDS,
    PREDICATE_KINDS,
    MappingRule,
    Technique,
    ThreatVocabulary,
    ThreatVocabularyError,
    get_vocabulary,
    load_vocabulary,
    normalize_finding_type,
)

__all__ = [
    "CATALOG_PATH",
    "CVE_EVIDENCE_KEY",
    "ENRICHMENT_ENV",
    "EXTERNAL_DATA_NOTE",
    "MAPPING_KINDS",
    "MAPPING_LIMITATIONS",
    "OBSERVATION_RULES",
    "PREDICATE_KINDS",
    "EnrichmentOutcome",
    "MappingRule",
    "Technique",
    "ThreatVocabulary",
    "ThreatVocabularyError",
    "build_footprint",
    "collect_products",
    "cve_evidence_for",
    "cve_verification_allowed",
    "enrich_findings",
    "get_vocabulary",
    "is_enrichment_enabled",
    "load_vocabulary",
    "map_finding",
    "map_findings",
    "map_observations",
    "merge_blocks",
    "merge_intel",
    "normalize_finding_type",
    "parse_technology",
    "render_markdown",
]
