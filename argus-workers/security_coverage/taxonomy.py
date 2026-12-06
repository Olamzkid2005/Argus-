"""Security coverage taxonomy: loading, validation and lookup.

The taxonomy is a versioned, machine-readable description of the security
objectives Argus reasons about. It is deliberately separate from:

* the Phase 8 tool registry (``tools/definitions/*.yaml``), which says what a
  tool *is* and which capabilities it declares;
* runtime assessment records (``tool_metrics``, ``findings``,
  ``verification_results``), which say what actually happened.

Nothing in this module grants execution authority. An objective, a mapping or a
framework reference is descriptive metadata; scope validation, engagement
policy and risk gates stay where they already are.

Stable identifiers
------------------
An objective id is ``DOMAIN.CATEGORY.OBJECTIVE`` in upper case. The id is the
only identifier that is persisted (coverage annotations store it alongside the
taxonomy version), so it must not be derived from list position or insertion
order. Renaming an objective keeps its id; retiring it sets ``deprecated`` and
``replaced_by`` and the id stays resolvable through :meth:`Taxonomy.resolve`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFINITIONS_DIR = Path(__file__).resolve().parent / "definitions"
TAXONOMY_FILENAME = "taxonomy.yaml"
FRAMEWORKS_FILENAME = "frameworks.yaml"

OBJECTIVE_STATUSES = frozenset({"supported", "planned", "unsupported"})
RELATIONSHIPS = frozenset({"equivalent", "narrower", "broader", "related", "detects"})
CONFIDENCES = frozenset({"high", "medium", "low"})
EVIDENCE_KINDS = frozenset({"execution", "finding", "verification"})
FRAMEWORK_KINDS = frozenset(
    {
        "adversary-behavior",
        "testing-guide",
        "verification-standard",
        "risk-list",
        "weakness-catalogue",
    }
)

_OBJECTIVE_ID_RE = re.compile(r"^[A-Z][A-Z0-9_]*(?:\.[A-Z][A-Z0-9_]*){2}$")
_SEGMENT_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_FINDING_TYPE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,}$")
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")

_OBJECTIVE_KEYS = frozenset(
    {
        "id",
        "name",
        "description",
        "status",
        "applies_to",
        "required_capabilities",
        "evidence",
        "verification_categories",
        "finding_families",
        "finding_types",
        "finding_sources",
        "frameworks",
        "deprecated",
        "replaced_by",
        "implementation_note",
    }
)


class TaxonomyError(RuntimeError):
    """Base class for taxonomy loading failures."""


class TaxonomyValidationError(TaxonomyError):
    """The taxonomy was loaded but is internally inconsistent."""

    def __init__(self, errors: list[str], source: str = "") -> None:
        self.errors = tuple(errors)
        self.source = source
        location = f" ({source})" if source else ""
        joined = "\n".join(f"  - {error}" for error in self.errors)
        super().__init__(
            f"Invalid security coverage taxonomy{location}: {len(self.errors)} "
            f"error(s)\n{joined}"
        )


@dataclass(frozen=True, slots=True)
class Framework:
    """One external framework and the relationship vocabulary it accepts."""

    id: str
    name: str
    version: str
    kind: str
    url: str
    description: str
    allowed_relationships: frozenset[str]
    provenance: str


@dataclass(frozen=True, slots=True)
class FrameworkRef:
    """A cross-reference from an Argus objective into an external framework."""

    framework_id: str
    ref: str
    relationship: str
    confidence: str
    note: str = ""


@dataclass(frozen=True, slots=True)
class EvidenceRequirement:
    """A persisted artifact that has to exist before coverage is evidence-backed."""

    kind: str
    required: bool
    description: str = ""


@dataclass(frozen=True, slots=True)
class Objective:
    """One assessable security objective."""

    id: str
    name: str
    description: str
    domain_id: str
    category_id: str
    status: str
    applies_to: tuple[str, ...]
    required_capabilities: tuple[str, ...]
    evidence: tuple[EvidenceRequirement, ...]
    verification_categories: tuple[str, ...]
    finding_families: tuple[str, ...]
    finding_types: tuple[str, ...]
    finding_sources: tuple[str, ...]
    frameworks: tuple[FrameworkRef, ...]
    deprecated: bool = False
    replaced_by: str | None = None
    implementation_note: str = ""

    @property
    def required_evidence(self) -> tuple[str, ...]:
        return tuple(item.kind for item in self.evidence if item.required)

    def requires(self, kind: str) -> bool:
        return kind in self.required_evidence

    def applies_to_kind(self, kind: str) -> bool:
        return kind in self.applies_to

    def matches_finding(
        self,
        *,
        finding_type: str | None = None,
        family: str | None = None,
        source_tool: str | None = None,
    ) -> bool:
        """Whether a finding is attributable to this objective.

        Attribution is a whitelist: a persisted finding contributes evidence
        only when its type, normalized family or source tool was declared in
        the taxonomy. Nothing is inferred from free text.
        """
        if family and family in self.finding_families:
            return True
        if finding_type and finding_type.upper() in self.finding_types:
            return True
        return bool(
            source_tool
            and source_tool.lower()
            in {name.lower() for name in self.finding_sources}
        )


@dataclass(frozen=True, slots=True)
class Category:
    id: str
    name: str
    description: str
    domain_id: str
    objectives: tuple[Objective, ...]


@dataclass(frozen=True, slots=True)
class Domain:
    id: str
    name: str
    description: str
    categories: tuple[Category, ...]


@dataclass(frozen=True, slots=True)
class Taxonomy:
    """A validated taxonomy snapshot."""

    version: str
    released_at: str
    description: str
    target_kinds: tuple[str, ...]
    evidence_kinds: tuple[str, ...]
    domains: tuple[Domain, ...]
    frameworks: dict[str, Framework] = field(repr=False)
    objectives: dict[str, Objective] = field(repr=False)

    # -- lookup ---------------------------------------------------------
    def objective(self, objective_id: str) -> Objective | None:
        """Return the objective with *objective_id*, deprecated or not."""
        return self.objectives.get(objective_id)

    def resolve(self, objective_id: str) -> tuple[Objective, tuple[str, ...]] | None:
        """Resolve an id through any deprecation chain.

        Returns the current objective and the chain of ids that was followed,
        so a report can say "X was replaced by Y" instead of dropping a
        historical reference. A cycle is impossible in a validated taxonomy.
        """
        seen: list[str] = []
        current = self.objectives.get(objective_id)
        while current is not None:
            seen.append(current.id)
            if not current.deprecated:
                return current, tuple(seen)
            if not current.replaced_by:
                return None
            nxt = self.objectives.get(current.replaced_by)
            if nxt is None or nxt.id in seen:
                return None
            current = nxt
        return None

    def active_objectives(self) -> tuple[Objective, ...]:
        return tuple(o for o in self.objectives.values() if not o.deprecated)

    def domain_of(self, objective: Objective) -> Domain:
        for domain in self.domains:
            if domain.id == objective.domain_id:
                return domain
        raise KeyError(objective.domain_id)  # pragma: no cover - validated

    def as_dict(self) -> dict[str, Any]:
        """Machine-readable summary used by reports and the CLI."""
        return {
            "taxonomy_version": self.version,
            "released_at": self.released_at,
            "target_kinds": list(self.target_kinds),
            "domains": [
                {
                    "id": domain.id,
                    "name": domain.name,
                    "categories": [
                        {
                            "id": category.id,
                            "name": category.name,
                            "objective_ids": [o.id for o in category.objectives],
                        }
                        for category in domain.categories
                    ],
                }
                for domain in self.domains
            ],
            "objectives": {
                objective.id: {
                    "name": objective.name,
                    "status": objective.status,
                    "applies_to": list(objective.applies_to),
                    "required_capabilities": list(objective.required_capabilities),
                    "required_evidence": list(objective.required_evidence),
                    "verification_categories": list(objective.verification_categories),
                    "frameworks": [
                        {
                            "framework": ref.framework_id,
                            "version": self.frameworks[ref.framework_id].version,
                            "ref": ref.ref,
                            "relationship": ref.relationship,
                            "confidence": ref.confidence,
                        }
                        for ref in objective.frameworks
                    ],
                }
                for objective in self.objectives.values()
            },
        }


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise TaxonomyError(f"cannot read taxonomy file {path}: {exc}") from exc
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise TaxonomyValidationError([f"YAML parse error: {exc}"], str(path)) from exc
    if not isinstance(data, dict):
        raise TaxonomyValidationError(["top level must be a mapping"], str(path))
    return data


def _as_str_list(value: Any, where: str, errors: list[str]) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        errors.append(f"{where}: expected a list of strings")
        return ()
    return tuple(value)


def _require_text(value: Any, where: str, errors: list[str]) -> str:
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{where}: expected a non-empty string")
        return ""
    return value.strip()


def _check_keys(data: dict[str, Any], allowed: frozenset[str], where: str, errors: list[str]) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        errors.append(f"{where}: unknown key(s) {', '.join(unknown)}")


def _load_frameworks(path: Path) -> dict[str, Framework]:
    data = _read_yaml(path)
    errors: list[str] = []
    _check_keys(
        data,
        frozenset({"registry_version", "reviewed_at", "frameworks"}),
        "frameworks registry",
        errors,
    )
    frameworks: dict[str, Framework] = {}
    entries = data.get("frameworks")
    if not isinstance(entries, list) or not entries:
        errors.append("frameworks: expected a non-empty list")
        entries = []
    for index, entry in enumerate(entries):
        where = f"frameworks[{index}]"
        if not isinstance(entry, dict):
            errors.append(f"{where}: expected a mapping")
            continue
        framework_id = _require_text(entry.get("id"), f"{where}.id", errors)
        name = _require_text(entry.get("name"), f"{where}.name", errors)
        version = _require_text(entry.get("version"), f"{where}.version", errors)
        kind = _require_text(entry.get("kind"), f"{where}.kind", errors)
        url = _require_text(entry.get("url"), f"{where}.url", errors)
        description = _require_text(entry.get("description"), f"{where}.description", errors)
        provenance = _require_text(entry.get("provenance"), f"{where}.provenance", errors)
        allowed = _as_str_list(entry.get("allowed_relationships"), f"{where}.allowed_relationships", errors)
        if kind and kind not in FRAMEWORK_KINDS:
            errors.append(f"{where}.kind: {kind!r} is not a known framework kind")
        if not allowed:
            errors.append(f"{where}.allowed_relationships: at least one relationship is required")
        for relationship in allowed:
            if relationship not in RELATIONSHIPS:
                errors.append(f"{where}.allowed_relationships: {relationship!r} is not a valid relationship")
        if framework_id in frameworks:
            errors.append(f"{where}.id: duplicate framework id {framework_id!r}")
        elif framework_id:
            frameworks[framework_id] = Framework(
                id=framework_id,
                name=name,
                version=version,
                kind=kind,
                url=url,
                description=description,
                allowed_relationships=frozenset(allowed),
                provenance=provenance,
            )
    if errors:
        raise TaxonomyValidationError(errors, str(path))
    return frameworks


def _known_finding_families() -> frozenset[str]:
    from models.finding_types import TYPE_TO_FAMILY

    return frozenset(TYPE_TO_FAMILY.values())


def _contract_categories() -> frozenset[str] | None:
    """Categories declared in the shared verification contract catalogue."""
    try:
        from tools.verification.contracts import contracts
    except Exception:  # noqa: BLE001 - validation reports the gap, not a crash
        return None
    try:
        return frozenset(contract.category for contract in contracts())
    except Exception:  # noqa: BLE001
        return None


def load_taxonomy(
    *,
    taxonomy_path: Path | None = None,
    frameworks_path: Path | None = None,
) -> Taxonomy:
    """Load and validate the shipped taxonomy (or an explicit pair of files)."""
    taxonomy_file = taxonomy_path or DEFINITIONS_DIR / TAXONOMY_FILENAME
    frameworks_file = frameworks_path or DEFINITIONS_DIR / FRAMEWORKS_FILENAME
    frameworks = _load_frameworks(frameworks_file)
    data = _read_yaml(taxonomy_file)

    errors: list[str] = []
    _check_keys(
        data,
        frozenset(
            {
                "taxonomy_version",
                "released_at",
                "description",
                "target_kinds",
                "evidence_kinds",
                "domains",
            }
        ),
        "taxonomy",
        errors,
    )

    version = _require_text(data.get("taxonomy_version"), "taxonomy_version", errors)
    if version and not _VERSION_RE.match(version):
        errors.append("taxonomy_version: expected semantic version MAJOR.MINOR.PATCH")
    released_at = _require_text(data.get("released_at"), "released_at", errors)
    description = _require_text(data.get("description"), "description", errors)
    target_kinds = _as_str_list(data.get("target_kinds"), "target_kinds", errors)
    evidence_kinds = _as_str_list(data.get("evidence_kinds"), "evidence_kinds", errors)
    if not target_kinds:
        errors.append("target_kinds: at least one target kind is required")
    for kind in evidence_kinds:
        if kind not in EVIDENCE_KINDS:
            errors.append(f"evidence_kinds: {kind!r} is not a supported evidence kind")
    if set(evidence_kinds) != set(EVIDENCE_KINDS):
        errors.append(
            "evidence_kinds: must declare exactly "
            + ", ".join(sorted(EVIDENCE_KINDS))
        )

    families = _known_finding_families()
    contract_categories = _contract_categories()

    domains: list[Domain] = []
    objectives: dict[str, Objective] = {}
    domain_ids: set[str] = set()
    category_ids: set[str] = set()

    raw_domains = data.get("domains")
    if not isinstance(raw_domains, list) or not raw_domains:
        errors.append("domains: expected a non-empty list")
        raw_domains = []

    for d_index, raw_domain in enumerate(raw_domains):
        d_where = f"domains[{d_index}]"
        if not isinstance(raw_domain, dict):
            errors.append(f"{d_where}: expected a mapping")
            continue
        domain_id = _require_text(raw_domain.get("id"), f"{d_where}.id", errors)
        domain_name = _require_text(raw_domain.get("name"), f"{d_where}.name", errors)
        domain_description = _require_text(
            raw_domain.get("description"), f"{d_where}.description", errors
        )
        if domain_id and not _SEGMENT_RE.match(domain_id):
            errors.append(f"{d_where}.id: {domain_id!r} is not an upper-case identifier")
        if domain_id in domain_ids:
            errors.append(f"{d_where}.id: duplicate domain id {domain_id!r}")
        domain_ids.add(domain_id)

        categories: list[Category] = []
        raw_categories = raw_domain.get("categories")
        if not isinstance(raw_categories, list) or not raw_categories:
            errors.append(f"{d_where}.categories: expected a non-empty list")
            raw_categories = []

        for c_index, raw_category in enumerate(raw_categories):
            c_where = f"{d_where}.categories[{c_index}]"
            if not isinstance(raw_category, dict):
                errors.append(f"{c_where}: expected a mapping")
                continue
            category_id = _require_text(raw_category.get("id"), f"{c_where}.id", errors)
            category_name = _require_text(raw_category.get("name"), f"{c_where}.name", errors)
            category_description = _require_text(
                raw_category.get("description", category_name),
                f"{c_where}.description",
                errors,
            )
            if category_id:
                if not category_id.startswith(f"{domain_id}."):
                    errors.append(
                        f"{c_where}.id: {category_id!r} must start with {domain_id!r}"
                    )
                if category_id.count(".") != 1:
                    errors.append(
                        f"{c_where}.id: category ids take the form DOMAIN.CATEGORY"
                    )
            if category_id in category_ids:
                errors.append(f"{c_where}.id: duplicate category id {category_id!r}")
            category_ids.add(category_id)

            category_objectives: list[Objective] = []
            raw_objectives = raw_category.get("objectives")
            if not isinstance(raw_objectives, list) or not raw_objectives:
                errors.append(f"{c_where}.objectives: expected a non-empty list")
                raw_objectives = []

            for o_index, raw_objective in enumerate(raw_objectives):
                objective = _parse_objective(
                    raw_objective,
                    where=f"{c_where}.objectives[{o_index}]",
                    domain_id=domain_id,
                    category_id=category_id,
                    target_kinds=target_kinds,
                    families=families,
                    contract_categories=contract_categories,
                    frameworks=frameworks,
                    errors=errors,
                )
                if objective is None:
                    continue
                if objective.id in objectives:
                    errors.append(f"{c_where}: duplicate objective id {objective.id!r}")
                    continue
                objectives[objective.id] = objective
                category_objectives.append(objective)

            categories.append(
                Category(
                    id=category_id,
                    name=category_name,
                    description=category_description,
                    domain_id=domain_id,
                    objectives=tuple(category_objectives),
                )
            )

        domains.append(
            Domain(
                id=domain_id,
                name=domain_name,
                description=domain_description,
                categories=tuple(categories),
            )
        )

    _validate_deprecations(objectives, errors)

    if errors:
        raise TaxonomyValidationError(errors, str(taxonomy_file))

    return Taxonomy(
        version=version,
        released_at=released_at,
        description=description,
        target_kinds=target_kinds,
        evidence_kinds=evidence_kinds,
        domains=tuple(domains),
        frameworks=frameworks,
        objectives=objectives,
    )


def _parse_objective(
    raw: Any,
    *,
    where: str,
    domain_id: str,
    category_id: str,
    target_kinds: tuple[str, ...],
    families: frozenset[str],
    contract_categories: frozenset[str] | None,
    frameworks: dict[str, Framework],
    errors: list[str],
) -> Objective | None:
    if not isinstance(raw, dict):
        errors.append(f"{where}: expected a mapping")
        return None
    _check_keys(raw, _OBJECTIVE_KEYS, where, errors)

    objective_id = _require_text(raw.get("id"), f"{where}.id", errors)
    name = _require_text(raw.get("name"), f"{where}.name", errors)
    description = _require_text(raw.get("description"), f"{where}.description", errors)
    status = _require_text(raw.get("status"), f"{where}.status", errors)
    if objective_id:
        if not _OBJECTIVE_ID_RE.match(objective_id):
            errors.append(
                f"{where}.id: {objective_id!r} must be DOMAIN.CATEGORY.OBJECTIVE "
                "in upper case"
            )
        if not objective_id.startswith(f"{category_id}."):
            errors.append(f"{where}.id: {objective_id!r} must start with {category_id!r}")
    if status and status not in OBJECTIVE_STATUSES:
        errors.append(f"{where}.status: {status!r} is not a valid objective status")

    applies_to = _as_str_list(raw.get("applies_to"), f"{where}.applies_to", errors)
    if not applies_to:
        errors.append(f"{where}.applies_to: at least one target kind is required")
    unknown_targets = sorted(set(applies_to) - set(target_kinds))
    if unknown_targets:
        errors.append(
            f"{where}.applies_to: unknown target kind(s) {', '.join(unknown_targets)}"
        )

    required_capabilities = _as_str_list(
        raw.get("required_capabilities"), f"{where}.required_capabilities", errors
    )
    if status in {"planned", "unsupported"} and required_capabilities:
        errors.append(
            f"{where}.required_capabilities: a {status} objective must not declare "
            "required capabilities"
        )

    evidence = _parse_evidence(raw.get("evidence"), where, errors)

    verification_categories = _as_str_list(
        raw.get("verification_categories"), f"{where}.verification_categories", errors
    )
    if verification_categories:
        if contract_categories is None:
            errors.append(
                f"{where}.verification_categories: the verification contract "
                "catalogue is unavailable, so the references cannot be validated"
            )
        else:
            for category in verification_categories:
                if category not in contract_categories:
                    errors.append(
                        f"{where}.verification_categories: {category!r} is not a "
                        "category in the shared verification contract catalogue"
                    )
    if status == "supported" and "verification" in {
        item.kind for item in evidence if item.required
    } and not verification_categories:
        errors.append(
            f"{where}.verification_categories: a supported objective that requires "
            "verification evidence must name at least one contract category"
        )

    finding_families = _as_str_list(
        raw.get("finding_families"), f"{where}.finding_families", errors
    )
    for family in finding_families:
        if family not in families:
            errors.append(
                f"{where}.finding_families: {family!r} is not a canonical finding "
                "family (see models/finding_types.py)"
            )

    finding_types = _as_str_list(
        raw.get("finding_types"), f"{where}.finding_types", errors
    )
    for finding_type in finding_types:
        if not _FINDING_TYPE_RE.match(finding_type):
            errors.append(
                f"{where}.finding_types: {finding_type!r} is not an upper-case "
                "finding type identifier"
            )

    finding_sources = _as_str_list(
        raw.get("finding_sources"), f"{where}.finding_sources", errors
    )

    requires_finding = "finding" in {item.kind for item in evidence if item.required}
    if (
        status == "supported"
        and requires_finding
        and not (finding_families or finding_types or finding_sources)
    ):
        errors.append(
            f"{where}: a supported objective that requires finding evidence must "
            "declare finding_families, finding_types or finding_sources so a "
            "finding can be attributed deterministically"
        )

    framework_refs = _parse_framework_refs(
        raw.get("frameworks", []), where, frameworks, errors
    )

    deprecated = raw.get("deprecated", False)
    if not isinstance(deprecated, bool):
        errors.append(f"{where}.deprecated: expected a boolean")
        deprecated = False
    replaced_by_raw = raw.get("replaced_by")
    replaced_by = None
    if replaced_by_raw is not None:
        replaced_by = _require_text(replaced_by_raw, f"{where}.replaced_by", errors)
        if replaced_by and not _OBJECTIVE_ID_RE.match(replaced_by):
            errors.append(f"{where}.replaced_by: {replaced_by!r} is not a valid objective id")
    if deprecated and not replaced_by:
        errors.append(f"{where}.replaced_by: a deprecated objective must name its replacement")
    if replaced_by and not deprecated:
        errors.append(f"{where}.replaced_by: only a deprecated objective may set replaced_by")

    implementation_note = raw.get("implementation_note", "")
    if implementation_note and not isinstance(implementation_note, str):
        errors.append(f"{where}.implementation_note: expected a string")
        implementation_note = ""

    return Objective(
        id=objective_id,
        name=name,
        description=description,
        domain_id=domain_id,
        category_id=category_id,
        status=status,
        applies_to=applies_to,
        required_capabilities=required_capabilities,
        evidence=evidence,
        verification_categories=verification_categories,
        finding_families=finding_families,
        finding_types=finding_types,
        finding_sources=finding_sources,
        frameworks=framework_refs,
        deprecated=deprecated,
        replaced_by=replaced_by,
        implementation_note=implementation_note,
    )


def _parse_evidence(raw: Any, where: str, errors: list[str]) -> tuple[EvidenceRequirement, ...]:
    if not isinstance(raw, list) or not raw:
        errors.append(f"{where}.evidence: at least one evidence requirement is required")
        return ()
    requirements: list[EvidenceRequirement] = []
    seen: set[str] = set()
    for index, item in enumerate(raw):
        item_where = f"{where}.evidence[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{item_where}: expected a mapping")
            continue
        _check_keys(item, frozenset({"kind", "required", "description"}), item_where, errors)
        kind = _require_text(item.get("kind"), f"{item_where}.kind", errors)
        if kind and kind not in EVIDENCE_KINDS:
            errors.append(f"{item_where}.kind: {kind!r} is not a supported evidence kind")
        required = item.get("required", True)
        if not isinstance(required, bool):
            errors.append(f"{item_where}.required: expected a boolean")
            required = True
        description = item.get("description", "")
        if description and not isinstance(description, str):
            errors.append(f"{item_where}.description: expected a string")
            description = ""
        if kind in seen:
            errors.append(f"{item_where}.kind: duplicate evidence kind {kind!r}")
        seen.add(kind)
        requirements.append(
            EvidenceRequirement(kind=kind, required=required, description=description)
        )
    return tuple(requirements)


def _parse_framework_refs(
    raw: Any,
    where: str,
    frameworks: dict[str, Framework],
    errors: list[str],
) -> tuple[FrameworkRef, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        errors.append(f"{where}.frameworks: expected a list")
        return ()
    refs: list[FrameworkRef] = []
    seen: set[tuple[str, str]] = set()
    for index, item in enumerate(raw):
        item_where = f"{where}.frameworks[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{item_where}: expected a mapping")
            continue
        _check_keys(
            item,
            frozenset({"framework", "ref", "relationship", "confidence", "note"}),
            item_where,
            errors,
        )
        framework_id = _require_text(item.get("framework"), f"{item_where}.framework", errors)
        ref = _require_text(item.get("ref"), f"{item_where}.ref", errors)
        relationship = _require_text(
            item.get("relationship"), f"{item_where}.relationship", errors
        )
        confidence = _require_text(item.get("confidence"), f"{item_where}.confidence", errors)
        note = item.get("note", "")
        if note and not isinstance(note, str):
            errors.append(f"{item_where}.note: expected a string")
            note = ""
        framework = frameworks.get(framework_id)
        if framework is None:
            errors.append(
                f"{item_where}.framework: {framework_id!r} is not registered in "
                "frameworks.yaml"
            )
        else:
            if relationship and relationship not in framework.allowed_relationships:
                errors.append(
                    f"{item_where}.relationship: {relationship!r} is not allowed for "
                    f"{framework.kind} framework {framework_id!r}"
                )
        if confidence and confidence not in CONFIDENCES:
            errors.append(f"{item_where}.confidence: {confidence!r} is not high/medium/low")
        key = (framework_id, ref)
        if key in seen:
            errors.append(f"{item_where}: duplicate reference {framework_id}:{ref}")
        seen.add(key)
        refs.append(
            FrameworkRef(
                framework_id=framework_id,
                ref=ref,
                relationship=relationship,
                confidence=confidence,
                note=note,
            )
        )
    return tuple(refs)


def _validate_deprecations(objectives: dict[str, Objective], errors: list[str]) -> None:
    for objective in objectives.values():
        if not objective.deprecated:
            continue
        target = objective.replaced_by
        if not target:
            continue
        if target not in objectives:
            errors.append(
                f"{objective.id}.replaced_by: {target!r} does not exist in the taxonomy"
            )
            continue
        seen = {objective.id}
        current = objectives[target]
        while current.deprecated:
            if current.id in seen:
                errors.append(
                    f"{objective.id}.replaced_by: deprecation chain contains a cycle"
                )
                break
            seen.add(current.id)
            if not current.replaced_by:
                errors.append(
                    f"{objective.id}.replaced_by: chain ends at deprecated objective "
                    f"{current.id!r} with no replacement"
                )
                break
            nxt = objectives.get(current.replaced_by)
            if nxt is None:
                errors.append(
                    f"{current.id}.replaced_by: {current.replaced_by!r} does not exist"
                )
                break
            current = nxt
    for objective in objectives.values():
        if not objective.deprecated and objective.replaced_by:
            errors.append(f"{objective.id}: active objective must not set replaced_by")
