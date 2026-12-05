"""Versioned threat-intelligence vocabulary loaded from a pinned contract.

The catalogue in ``contracts/threat_vocabulary.json`` is the single source of
truth for the ATT&CK technique identifiers Argus may emit and for the rules
that connect a finding to one. It is data, not model output: the same finding
maps the same way on every run, and every mapping names the vocabulary
version, the rule id and the rule version that produced it.

The loader fails closed. A missing, malformed or self-inconsistent catalogue
raises :class:`ThreatVocabularyError` instead of degrading into an empty
vocabulary, because an empty vocabulary would silently drop threat context
while still looking like a successful mapping run.

This is a threat-intelligence vocabulary, not a coverage taxonomy. Phase 9 owns
the coverage taxonomy and consumes these mappings by technique id.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

#: Shape of the file. Bumped only when the schema changes incompatibly.
SCHEMA_VERSION = 1

#: Pinned audit source: ``argus-workers/detection/vocabulary.py`` → repo root.
CATALOG_PATH = Path(__file__).resolve().parents[2] / "contracts" / "threat_vocabulary.json"

#: A mapping is either evidence of the behaviour or a condition that could
#: enable it. There is no third, weaker kind.
MAPPING_KINDS = ("observed", "inferred")

#: The predicates a rule may use. Keeping the set closed means a new predicate
#: cannot be introduced by data alone without a code change and a test.
PREDICATE_KINDS = (
    "proof_status_in",
    "contract_id_in",
    "verification_status_in",
    "evidence_key_all",
    "evidence_key_any",
    "evidence_value_in",
)

#: ATT&CK STIX commits are full 40-character hashes; a short ref is not a pin.
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")


class ThreatVocabularyError(RuntimeError):
    """The threat vocabulary is missing, malformed or self-inconsistent."""


@dataclass(frozen=True)
class Technique:
    """One ATT&CK technique this vocabulary may cite."""

    technique_id: str
    name: str
    tactics: tuple[str, ...]


@dataclass(frozen=True)
class MappingRule:
    """A deterministic rule that connects a finding to one technique.

    ``mapping_kind`` is ``observed`` only when the rule requires captured
    reproduction evidence. The loader refuses an observed rule that does not
    require evidence or does not name the evidence it rests on.
    """

    rule_id: str
    rule_version: str
    technique_id: str
    mapping_kind: str
    confidence: float
    finding_types: tuple[str, ...]
    source_tools: tuple[str, ...]
    requires: tuple[Mapping[str, Any], ...]
    evidence_refs: tuple[str, ...]
    summary: str = ""


@dataclass(frozen=True)
class ThreatVocabulary:
    """The loaded, validated vocabulary."""

    schema_version: int
    vocabulary_version: str
    attack_version: str
    attack_source: Mapping[str, str]
    licence: Mapping[str, str]
    techniques: Mapping[str, Technique]
    rules: tuple[MappingRule, ...]

    def technique(self, technique_id: str) -> Technique | None:
        """Return the technique, or ``None`` when it is outside the subset."""
        return self.techniques.get(str(technique_id or "").strip().upper())

    def attribution(self) -> str:
        """The attribution line a copy of the data must carry."""
        return str(self.licence.get("attribution", "")).strip()


def normalize_finding_type(value: Any) -> str:
    """Normalise a finding type for rule matching (``xss`` → ``XSS``).

    Every run of separators collapses to one underscore, so ``" Known
    Vulnerability "`` and ``"known-vulnerability"`` match the same rule.
    """
    text = re.sub(r"[^A-Za-z0-9]+", "_", str(value or "").strip())
    return text.strip("_").upper()


def _text(block: Mapping[str, Any], key: str, *, where: str) -> str:
    value = block.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ThreatVocabularyError(f"{where}: missing {key!r}")
    return value.strip()


def _mapping_block(raw: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = raw.get(key)
    if not isinstance(value, dict):
        raise ThreatVocabularyError(f"missing {key!r} object")
    return value


def _parse_tactics(raw: Mapping[str, Any]) -> tuple[str, ...]:
    tactics = raw.get("tactics")
    if not isinstance(tactics, list) or not tactics:
        raise ThreatVocabularyError("tactics: every technique needs at least one tactic")
    ids = tuple(str(t).strip() for t in tactics if str(t).strip())
    if not ids:
        raise ThreatVocabularyError("tactics: every technique needs at least one tactic")
    return ids


def _parse_predicate(raw: Any) -> Mapping[str, Any]:
    if not isinstance(raw, dict):
        raise ThreatVocabularyError("rule requires: every predicate must be an object")
    kind = str(raw.get("kind", "")).strip()
    if kind not in PREDICATE_KINDS:
        raise ThreatVocabularyError(f"rule requires: unknown predicate kind {kind!r}")
    if kind.endswith("_in"):
        values = raw.get("values")
        if not isinstance(values, list) or not values:
            raise ThreatVocabularyError(f"{kind}: needs a non-empty 'values' list")
        if not all(isinstance(v, str) and v.strip() for v in values):
            raise ThreatVocabularyError(f"{kind}: values must be non-empty strings")
    if kind in ("evidence_key_all", "evidence_key_any"):
        keys = raw.get("keys")
        if not isinstance(keys, list) or not keys:
            raise ThreatVocabularyError(f"{kind}: needs a non-empty 'keys' list")
        if not all(isinstance(k, str) and k.strip() for k in keys):
            raise ThreatVocabularyError(f"{kind}: keys must be non-empty strings")
    if kind == "evidence_value_in" and not str(raw.get("key", "")).strip():
        raise ThreatVocabularyError("evidence_value_in: needs a 'key'")
    return dict(raw)


def _parse_string_list(raw: Any, *, where: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ThreatVocabularyError(f"{where}: expected a list")
    return tuple(str(item) for item in raw)


def _parse_rule(raw: Any, tactics: frozenset[str], techniques: Mapping[str, Technique]) -> MappingRule:
    if not isinstance(raw, dict):
        raise ThreatVocabularyError("rules: every rule must be an object")
    rule_id = _text(raw, "rule_id", where="rules")
    rule_version = _text(raw, "rule_version", where=rule_id)
    technique_id = _text(raw, "technique_id", where=rule_id).upper()
    if technique_id not in techniques:
        raise ThreatVocabularyError(
            f"{rule_id}: technique {technique_id} is not in this vocabulary"
        )
    mapping_kind = str(raw.get("mapping_kind", "")).strip()
    if mapping_kind not in MAPPING_KINDS:
        raise ThreatVocabularyError(f"{rule_id}: unknown mapping_kind {mapping_kind!r}")
    try:
        confidence = float(raw.get("confidence"))
    except (TypeError, ValueError) as exc:
        raise ThreatVocabularyError(f"{rule_id}: confidence must be a number") from exc
    if not 0.0 <= confidence <= 1.0:
        raise ThreatVocabularyError(f"{rule_id}: confidence must be within 0..1")

    match = raw.get("match")
    if not isinstance(match, dict):
        raise ThreatVocabularyError(f"{rule_id}: missing 'match' object")
    finding_types = tuple(
        normalize_finding_type(t)
        for t in _parse_string_list(
            match.get("finding_types_any"), where=f"{rule_id} match.finding_types_any"
        )
        if str(t).strip()
    )
    source_tools = tuple(
        str(t).strip().lower()
        for t in _parse_string_list(
            match.get("source_tools_any"), where=f"{rule_id} match.source_tools_any"
        )
        if str(t).strip()
    )
    if not finding_types and not source_tools:
        raise ThreatVocabularyError(
            f"{rule_id}: a rule must match a finding type or a source tool"
        )

    requires_raw = match.get("requires", [])
    if not isinstance(requires_raw, list):
        raise ThreatVocabularyError(f"{rule_id}: match.requires must be a list")
    requires = tuple(_parse_predicate(item) for item in requires_raw)

    evidence_refs = tuple(
        str(ref).strip()
        for ref in _parse_string_list(
            raw.get("evidence_refs"), where=f"{rule_id} evidence_refs"
        )
        if str(ref).strip()
    )
    if mapping_kind == "observed":
        # An observed mapping may not rest on a bare finding type: it has to
        # name the reproduction evidence it requires and the fields it cites.
        if not requires:
            raise ThreatVocabularyError(
                f"{rule_id}: an observed rule must require reproduction evidence"
            )
        if not evidence_refs:
            raise ThreatVocabularyError(
                f"{rule_id}: an observed rule must name the evidence it rests on"
            )

    return MappingRule(
        rule_id=rule_id,
        rule_version=rule_version,
        technique_id=technique_id,
        mapping_kind=mapping_kind,
        confidence=round(confidence, 2),
        finding_types=finding_types,
        source_tools=source_tools,
        requires=requires,
        evidence_refs=evidence_refs,
        summary=str(raw.get("summary", "")).strip(),
    )


def load_vocabulary(path: str | Path | None = None) -> ThreatVocabulary:
    """Load and validate the pinned vocabulary.

    Args:
        path: Optional catalogue path (tests use a temporary copy). Defaults to
            :data:`CATALOG_PATH`.

    Returns:
        The validated vocabulary.

    Raises:
        ThreatVocabularyError: The catalogue is missing, unreadable, malformed,
            or internally inconsistent.
    """
    resolved = Path(path) if path is not None else CATALOG_PATH
    try:
        raw = json.loads(resolved.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ThreatVocabularyError(
            f"threat vocabulary not found: {resolved}"
        ) from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise ThreatVocabularyError(
            f"threat vocabulary unreadable: {resolved}: {exc}"
        ) from exc
    if not isinstance(raw, dict):
        raise ThreatVocabularyError("threat vocabulary must be a JSON object")
    if raw.get("schema_version") != SCHEMA_VERSION:
        raise ThreatVocabularyError(
            f"unsupported schema_version {raw.get('schema_version')!r}; "
            f"expected {SCHEMA_VERSION}"
        )

    vocabulary_version = _text(raw, "vocabulary_version", where="vocabulary")
    attack = _mapping_block(raw, "attack")
    attack_version = _text(attack, "version", where="attack")
    source = _mapping_block(attack, "source")
    commit = _text(source, "commit", where="attack.source")
    if not _COMMIT_RE.match(commit.lower()):
        raise ThreatVocabularyError(
            "attack.source.commit must be a full 40-character STIX commit hash"
        )
    _text(source, "ref", where="attack.source")
    licence = _mapping_block(attack, "licence")
    for key in ("name", "url", "attribution"):
        _text(licence, key, where="attack.licence")

    tactics_raw = raw.get("tactics")
    if not isinstance(tactics_raw, list) or not tactics_raw:
        raise ThreatVocabularyError("tactics must be a non-empty list")
    tactic_ids = frozenset(
        str(item.get("id", "")).strip()
        for item in tactics_raw
        if isinstance(item, dict) and str(item.get("id", "")).strip()
    )

    techniques_raw = raw.get("techniques")
    if not isinstance(techniques_raw, list) or not techniques_raw:
        raise ThreatVocabularyError("techniques must be a non-empty list")
    techniques: dict[str, Technique] = {}
    for item in techniques_raw:
        if not isinstance(item, dict):
            raise ThreatVocabularyError("techniques: every entry must be an object")
        technique_id = _text(item, "technique_id", where="techniques").upper()
        if technique_id in techniques:
            raise ThreatVocabularyError(f"duplicate technique {technique_id}")
        technique_tactics = _parse_tactics(item)
        unknown = [t for t in technique_tactics if t not in tactic_ids]
        if unknown:
            raise ThreatVocabularyError(
                f"{technique_id}: unknown tactic(s) {', '.join(unknown)}"
            )
        techniques[technique_id] = Technique(
            technique_id=technique_id,
            name=_text(item, "name", where=technique_id),
            tactics=technique_tactics,
        )

    rules_raw = raw.get("rules")
    if not isinstance(rules_raw, list) or not rules_raw:
        raise ThreatVocabularyError("rules must be a non-empty list")
    rules: list[MappingRule] = []
    seen_rules: set[str] = set()
    for item in rules_raw:
        rule = _parse_rule(item, tactic_ids, techniques)
        if rule.rule_id in seen_rules:
            raise ThreatVocabularyError(f"duplicate rule {rule.rule_id}")
        seen_rules.add(rule.rule_id)
        rules.append(rule)

    return ThreatVocabulary(
        schema_version=SCHEMA_VERSION,
        vocabulary_version=vocabulary_version,
        attack_version=attack_version,
        attack_source={str(k): str(v) for k, v in source.items()},
        licence={str(k): str(v) for k, v in licence.items()},
        techniques=techniques,
        rules=tuple(sorted(rules, key=lambda rule: rule.rule_id)),
    )


@lru_cache(maxsize=1)
def get_vocabulary() -> ThreatVocabulary:
    """Load the pinned vocabulary once per process."""
    return load_vocabulary()


def clear_cache() -> None:
    """Drop the cached vocabulary (tests that repoint the catalogue)."""
    get_vocabulary.cache_clear()
