"""Deterministic ATT&CK mapping derived from findings at read time.

No mapping table, no new finding system: the rules are data in
``contracts/threat_vocabulary.json`` and they are evaluated against the
finding's own evidence. The output carries the vocabulary version, the rule id
and the rule version so a reader can tell which rule produced a mapping.

The observed/inferred boundary is the whole point of this module:

* ``observed`` requires reproduction evidence captured by a verifier under a
  named verification contract. The rule declares the evidence it rests on and
  the loader refuses an observed rule without it.
* ``inferred`` covers a vulnerability's presence. A finding's existence, a CVE
  applicability match, a CVSS score, an EPSS score or a KEV listing is a
  condition an adversary could use — never proof that a technique occurred.

An inferred mapping is deliberately inert: it carries no proof flag, no
detection-success flag, no exploit instructions and no recommended actions.
"""

from __future__ import annotations

import logging
from typing import Any

from .vocabulary import (
    MappingRule,
    ThreatVocabulary,
    ThreatVocabularyError,
    get_vocabulary,
    normalize_finding_type,
)

logger = logging.getLogger(__name__)

#: Shown with every mapping envelope. Mappings are threat context, not orders.
MAPPING_LIMITATIONS = (
    "A mapping describes threat-intelligence relevance; it is not detection "
    "coverage, a proof of exploitability, or authorisation to act.",
    "An inferred mapping means the finding shows a condition an adversary "
    "could use. It does not prove the technique occurred.",
    "Only a verifier's captured reproduction evidence can produce an observed "
    "mapping; CVSS, EPSS and KEV membership never can.",
    "Acting on a mapping still requires the engagement's scope check and the "
    "verification contracts.",
)

_OBSERVED_NOTE = (
    "Captured reproduction evidence shows the technique's behaviour occurring "
    "against the target during this assessment."
)
_INFERRED_NOTE = (
    "Vulnerability presence only: not proof the technique occurred, not a "
    "detection success and not an instruction to act."
)


def evidence_of(finding: dict) -> dict:
    evidence = finding.get("evidence")
    return evidence if isinstance(evidence, dict) else {}


def is_present(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, tuple, dict, set)):
        return bool(value)
    return True


def _verification_block(finding: dict) -> dict:
    block = evidence_of(finding).get("verification")
    return block if isinstance(block, dict) else {}


def proof_status_of(finding: dict) -> str:
    evidence = evidence_of(finding)
    for value in (
        finding.get("proof_status"),
        evidence.get("proof_status"),
        _verification_block(finding).get("proof_status"),
        _verification_block(finding).get("status"),
    ):
        text = str(value or "").strip().lower()
        if text:
            return text
    return ""


def contract_id_of(finding: dict) -> str:
    evidence = evidence_of(finding)
    for value in (
        evidence.get("contract_id"),
        evidence.get("verification_contract_id"),
        _verification_block(finding).get("contract_id"),
    ):
        text = str(value or "").strip()
        if text:
            return text
    return ""


def verification_status_of(finding: dict) -> str:
    evidence = evidence_of(finding)
    for value in (
        evidence.get("verification_status"),
        _verification_block(finding).get("status"),
    ):
        text = str(value or "").strip().upper()
        if text:
            return text
    return ""


def finding_type_of(finding: dict) -> str:
    return normalize_finding_type(
        finding.get("type") or finding.get("finding_type") or ""
    )


def source_tool_of(finding: dict) -> str:
    return str(finding.get("source_tool") or finding.get("tool") or "").strip().lower()


def _resolve_ref(finding: dict, ref: str) -> Any:
    """Resolve a dotted ``evidence.request``-style reference."""
    node: Any = finding
    for part in str(ref).split("."):
        if not isinstance(node, dict):
            return None
        node = node.get(part)
    return node


def _predicate_holds(predicate: dict, finding: dict) -> bool:
    kind = str(predicate.get("kind", ""))

    if kind == "proof_status_in":
        wanted = {str(v).strip().lower() for v in predicate.get("values", [])}
        return proof_status_of(finding) in wanted

    if kind == "contract_id_in":
        wanted = {str(v).strip() for v in predicate.get("values", [])}
        return contract_id_of(finding) in wanted

    if kind == "verification_status_in":
        wanted = {str(v).strip().upper() for v in predicate.get("values", [])}
        return verification_status_of(finding) in wanted

    evidence = evidence_of(finding)

    if kind == "evidence_key_all":
        return all(is_present(evidence.get(key)) for key in predicate.get("keys", []))

    if kind == "evidence_key_any":
        return any(is_present(evidence.get(key)) for key in predicate.get("keys", []))

    if kind == "evidence_value_in":
        wanted = {str(v).strip().lower() for v in predicate.get("values", [])}
        value = str(evidence.get(predicate.get("key", "")) or "").strip().lower()
        return value in wanted

    # The loader rejects unknown kinds; reaching here means the vocabulary was
    # built without going through it. Fail closed rather than guess.
    raise ThreatVocabularyError(f"unknown predicate kind {kind!r}")


def _rule_matches(rule: MappingRule, finding: dict) -> bool:
    if rule.finding_types and finding_type_of(finding) not in rule.finding_types:
        return False
    if rule.source_tools and source_tool_of(finding) not in rule.source_tools:
        return False
    return all(_predicate_holds(predicate, finding) for predicate in rule.requires)


def _observed_refs_resolve(finding: dict, rule: MappingRule) -> bool:
    """Every evidence field an observed rule cites must actually be present."""
    return all(is_present(_resolve_ref(finding, ref)) for ref in rule.evidence_refs)


def _build_mapping(
    rule: MappingRule,
    index: int,
    finding: dict,
    vocabulary: ThreatVocabulary,
) -> dict | None:
    technique = vocabulary.technique(rule.technique_id)
    if technique is None:
        logger.warning("rule %s cites unknown technique %s", rule.rule_id, rule.technique_id)
        return None
    if rule.mapping_kind == "observed" and not _observed_refs_resolve(finding, rule):
        # The rule matched but the evidence it names is not on this finding.
        # Emitting an observed mapping would claim more than was captured.
        logger.warning(
            "rule %s matched %s but its evidence is missing; not mapping as observed",
            rule.rule_id,
            finding_type_of(finding),
        )
        return None
    return {
        "technique_id": technique.technique_id,
        "technique_name": technique.name,
        "tactics": list(technique.tactics),
        "mapping_kind": rule.mapping_kind,
        "is_proof": rule.mapping_kind == "observed",
        "confidence": rule.confidence,
        "rule_id": rule.rule_id,
        "rule_version": rule.rule_version,
        "vocabulary_version": vocabulary.vocabulary_version,
        "attack_version": vocabulary.attack_version,
        "finding_index": index,
        "finding_id": str(finding.get("id") or ""),
        "finding_type": finding_type_of(finding),
        "endpoint": str(finding.get("endpoint") or ""),
        "source_tool": source_tool_of(finding),
        "evidence_refs": list(rule.evidence_refs),
        "note": _OBSERVED_NOTE if rule.mapping_kind == "observed" else _INFERRED_NOTE,
    }


def _preference(mapping: dict) -> tuple[int, float, str]:
    """Order mappings so the strongest one per technique wins."""
    return (
        0 if mapping["mapping_kind"] == "observed" else 1,
        -float(mapping["confidence"]),
        mapping["rule_id"],
    )


def _mappings_for_finding(
    index: int, finding: dict, vocabulary: ThreatVocabulary
) -> list[dict]:
    best: dict[str, dict] = {}
    for rule in vocabulary.rules:
        if not _rule_matches(rule, finding):
            continue
        mapping = _build_mapping(rule, index, finding, vocabulary)
        if mapping is None:
            continue
        current = best.get(mapping["technique_id"])
        if current is None or _preference(mapping) < _preference(current):
            best[mapping["technique_id"]] = mapping
    return sorted(
        best.values(),
        key=lambda m: (m["mapping_kind"] != "observed", m["technique_id"], m["rule_id"]),
    )


def map_finding(
    finding: dict, vocabulary: ThreatVocabulary | None = None
) -> list[dict]:
    """Map one finding to zero or more techniques, strongest first."""
    if not isinstance(finding, dict):
        return []
    vocab = vocabulary or get_vocabulary()
    return _mappings_for_finding(0, finding, vocab)


def map_findings(
    findings: list[dict],
    *,
    target: str = "",
    vocabulary: ThreatVocabulary | None = None,
) -> dict:
    """Map a finding list into one deterministic report envelope.

    Args:
        findings: Findings already collected by the assessment.
        target: Optional target label for the envelope. It is never sent
            anywhere; it only labels the result.
        vocabulary: Optional pre-loaded vocabulary (tests, or a caller that
            wants a pinned version).

    Returns:
        ``{mappings, counts, vocabulary_version, attack_version, ...}``. The
        same input always produces the same output, including ordering.
    """
    vocab = vocabulary or get_vocabulary()
    mappings: list[dict] = []
    mapped_indexes: set[int] = set()
    unmapped = 0
    for index, finding in enumerate(findings or []):
        if not isinstance(finding, dict):
            continue
        found = _mappings_for_finding(index, finding, vocab)
        if not found:
            unmapped += 1
            continue
        mapped_indexes.add(index)
        mappings.extend(found)

    observed = sum(1 for m in mappings if m["mapping_kind"] == "observed")
    return {
        "target": str(target or ""),
        "vocabulary_version": vocab.vocabulary_version,
        "attack_version": vocab.attack_version,
        "attack_source": dict(vocab.attack_source),
        "attribution": vocab.attribution(),
        "mappings": mappings,
        "counts": {
            "observed": observed,
            "inferred": len(mappings) - observed,
            "findings_mapped": len(mapped_indexes),
            "findings_unmapped": unmapped,
        },
        "limitations": list(MAPPING_LIMITATIONS),
    }


#: Deterministic observation rules. They use the same pinned technique subset as
#: finding rules and carry the same provenance fields; they are not a second
#: vocabulary. Observations are reconnaissance context, so every rule is
#: ``inferred`` unless the observation itself carries a reproduced verification
#: association.
OBSERVATION_RULES: tuple[dict[str, str], ...] = (
    {
        "rule_id": "argus.attack.rule.observation-endpoint",
        "rule_version": "1.0.0",
        "observation_kind": "endpoint",
        "technique_id": "T1590",
        "summary": "An endpoint was discovered during assessment reconnaissance.",
    },
    {
        "rule_id": "argus.attack.rule.observation-parameter",
        "rule_version": "1.0.0",
        "observation_kind": "parameter",
        "technique_id": "T1592",
        "summary": "A request parameter was enumerated during reconnaissance.",
    },
    {
        "rule_id": "argus.attack.rule.observation-auth",
        "rule_version": "1.0.0",
        "observation_kind": "auth",
        "technique_id": "T1078",
        "summary": "An authentication context was established during the assessment.",
    },
    {
        "rule_id": "argus.attack.rule.observation-failure",
        "rule_version": "1.0.0",
        "observation_kind": "failure",
        "technique_id": "T1595",
        "summary": "An active-scanning attempt was recorded without a successful result.",
    },
)


def _observation_source_id(observation: dict) -> str:
    return "|".join(
        str(observation.get(key) or "")
        for key in ("kind", "value", "endpoint", "parameter", "source_tool")
    )


def _observation_is_observed(observation: dict) -> tuple[bool, str]:
    proof = str(observation.get("proof_status") or "").strip().lower()
    contract = str(observation.get("contract_id") or "").strip()
    refs = observation.get("evidence_refs") or observation.get("artifact_refs") or []
    evidence = observation.get("evidence")
    has_evidence = bool(refs) or bool(evidence)
    if proof == "reproduced" and contract and has_evidence:
        return True, contract
    return False, ""


def map_observations(
    observations: list[dict],
    *,
    target: str = "",
    vocabulary: ThreatVocabulary | None = None,
) -> dict:
    """Map structured observations to techniques without promoting them to proof.

    Duplicate associations are merged by their stable identity; each association
    keeps every source observation id that produced it. An observation is
    ``observed`` only when it carries a reproduced proof status, a named
    contract and captured evidence; all other observations are ``inferred``.
    """
    vocab = vocabulary or get_vocabulary()
    by_rule = {rule["observation_kind"]: rule for rule in OBSERVATION_RULES}
    merged: dict[str, dict] = {}
    unmapped = 0

    for observation in observations or []:
        if not isinstance(observation, dict):
            continue
        kind = str(observation.get("kind") or "").strip().lower()
        rule = by_rule.get(kind)
        if rule is None:
            unmapped += 1
            continue
        technique = vocab.technique(rule["technique_id"])
        if technique is None:
            # A rule may not cite a technique outside the pinned subset.
            unmapped += 1
            continue
        observed, contract = _observation_is_observed(observation)
        key = "|".join(
            (
                rule["rule_id"],
                rule["rule_version"],
                rule["technique_id"],
                vocab.vocabulary_version,
            )
        )
        source_id = _observation_source_id(observation)
        mapping = merged.get(key)
        if mapping is None:
            mapping = {
                "technique_id": rule["technique_id"],
                "technique_name": technique.name,
                "tactics": list(technique.tactics),
                "mapping_kind": "observed" if observed else "inferred",
                "rule_id": rule["rule_id"],
                "rule_version": rule["rule_version"],
                "vocabulary_version": vocab.vocabulary_version,
                "attack_version": vocab.attack_version,
                "summary": rule["summary"],
                "source_observation_ids": [],
                "evidence_refs": [],
                "contract_id": contract,
                "source_tool": str(observation.get("source_tool") or ""),
            }
            merged[key] = mapping
        if observed:
            mapping["mapping_kind"] = "observed"
            if contract:
                mapping["contract_id"] = contract
        if source_id not in mapping["source_observation_ids"]:
            mapping["source_observation_ids"].append(source_id)
        for ref in observation.get("evidence_refs") or observation.get("artifact_refs") or []:
            if str(ref).strip() and str(ref) not in mapping["evidence_refs"]:
                mapping["evidence_refs"].append(str(ref))
        if not mapping["source_tool"]:
            mapping["source_tool"] = str(observation.get("source_tool") or "")

    mappings = sorted(
        merged.values(),
        key=lambda item: (
            item["mapping_kind"] != "observed",
            item["technique_id"],
            item["rule_id"],
        ),
    )
    observed_count = sum(1 for item in mappings if item["mapping_kind"] == "observed")
    return {
        "target": str(target or ""),
        "vocabulary_version": vocab.vocabulary_version,
        "attack_version": vocab.attack_version,
        "attack_source": dict(vocab.attack_source),
        "attribution": vocab.attribution(),
        "mappings": mappings,
        "counts": {
            "observed": observed_count,
            "inferred": len(mappings) - observed_count,
            "observations_mapped": sum(
                len(item["source_observation_ids"]) for item in mappings
            ),
            "observations_unmapped": unmapped,
        },
        "limitations": list(MAPPING_LIMITATIONS),
    }
