"""Capability mapping between Phase 8 tools and coverage objectives.

Two different questions are answered here and they are deliberately kept apart:

* **What does a tool declare?** — read from the Phase 8 YAML registry
  (``tools/definitions/*.yaml``), which is the single source of truth for
  capabilities. Nothing in Phase 9 restates a tool's capabilities.
* **How much does it contribute to an objective?** — read from the reviewed
  ``capability-mappings.yaml`` file and validated against both the taxonomy and
  the registry.

A mapping is never inferred, guessed or generated at runtime. The loader either
validates the reviewed file or refuses to produce a mapping at all, so a
reporting path cannot quietly fall back to "unknown tool, assume it covers
everything".
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from security_coverage.taxonomy import (
    DEFINITIONS_DIR,
    Taxonomy,
    TaxonomyValidationError,
    load_taxonomy,
)

TOOL_DEFINITIONS_DIR = Path(__file__).resolve().parents[1] / "tools" / "definitions"
MAPPINGS_FILENAME = "capability-mappings.yaml"

RELATIONSHIPS = frozenset({"primary", "contributing", "supporting"})
#: Higher rank wins when summarising how an objective is supported.
RELATIONSHIP_RANK = {"primary": 3, "contributing": 2, "supporting": 1}
PERMISSIONS = frozenset(
    {
        "none",
        "authenticated_session",
        "two_identities",
        "cloud_credentials",
        "write_access",
        "local_source",
        "high_risk_approval",
    }
)
EVIDENCE_TYPES = frozenset(
    {"execution", "finding", "request_response", "verification", "artifact"}
)

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

_MAPPING_KEYS = frozenset(
    {
        "objective",
        "capability",
        "relationship",
        "tools",
        "tests",
        "preconditions",
        "target_kinds",
        "permissions",
        "evidence_types",
        "limitations",
        "reviewed_at",
        "note",
    }
)


class MappingError(TaxonomyValidationError):
    """The reviewed capability mapping file is inconsistent."""


@dataclass(frozen=True, slots=True)
class ToolCapability:
    """A tool as the Phase 8 registry describes it."""

    name: str
    description: str
    capabilities: tuple[str, ...]
    phases: tuple[str, ...]
    risk_level: str
    signal_quality: str
    registered: bool


@dataclass(frozen=True, slots=True)
class ToolRegistry:
    """Read-only view of the Phase 8 registry plus runtime availability."""

    tools: dict[str, ToolCapability]
    capabilities: frozenset[str]
    _available: Callable[[str], bool | None] | None = dataclasses.field(
        default=None, repr=False, compare=False
    )
    _reason: Callable[[str], str | None] | None = dataclasses.field(
        default=None, repr=False, compare=False
    )

    def tools_for_capability(self, capability: str) -> tuple[str, ...]:
        return tuple(
            sorted(
                name
                for name, tool in self.tools.items()
                if capability in tool.capabilities
            )
        )

    def declares(self, tool_name: str, capability: str) -> bool:
        tool = self.tools.get(tool_name)
        return bool(tool and capability in tool.capabilities)

    def available(self, tool_name: str) -> bool | None:
        """True/False when the registry can tell, ``None`` when it cannot."""
        tool = self.tools.get(tool_name)
        if tool is None or not tool.registered:
            return None
        if self._available is None:
            return None
        try:
            return bool(self._available(tool_name))
        except Exception:  # noqa: BLE001 - availability must not break reporting
            return None

    def unavailability_reason(self, tool_name: str) -> str | None:
        if self._reason is None:
            return None
        try:
            return self._reason(tool_name)
        except Exception:  # noqa: BLE001
            return None


@dataclass(frozen=True, slots=True)
class MappingProvenance:
    source: str
    reviewed_at: str
    reviewed_by: str
    method: str


@dataclass(frozen=True, slots=True)
class Contribution:
    """One reviewed contribution of a capability to an objective."""

    objective_id: str
    capability: str
    relationship: str
    tools: tuple[str, ...]
    tests: str
    preconditions: tuple[str, ...]
    target_kinds: tuple[str, ...]
    permissions: tuple[str, ...]
    evidence_types: tuple[str, ...]
    limitations: tuple[str, ...]
    reviewed_at: str
    note: str = ""

    def applies_to_kind(self, kind: str) -> bool:
        return kind in self.target_kinds


@dataclass(frozen=True, slots=True)
class CapabilityMap:
    version: str
    taxonomy_version: str
    provenance: MappingProvenance
    contributions: tuple[Contribution, ...]

    def for_objective(self, objective_id: str) -> tuple[Contribution, ...]:
        return tuple(c for c in self.contributions if c.objective_id == objective_id)

    def for_capability(self, capability: str) -> tuple[Contribution, ...]:
        return tuple(c for c in self.contributions if c.capability == capability)

    def mapped_objectives(self) -> frozenset[str]:
        return frozenset(c.objective_id for c in self.contributions)


@dataclass(frozen=True, slots=True)
class Availability:
    """Derived capability availability for one objective.

    ``state`` is one of ``supported``, ``partial``, ``unsupported``, ``planned``
    or ``unknown``. It says what Argus *could* do, never what it did.
    """

    state: str
    reasons: tuple[str, ...]
    usable_tools: tuple[str, ...]
    unavailable_tools: tuple[str, ...]
    unknown_tools: tuple[str, ...]
    top_relationship: str | None

    @property
    def assessable(self) -> bool:
        return self.state in {"supported", "partial"}


def _yaml_files(directory: Path) -> list[Path]:
    return sorted(path for path in directory.glob("*.yaml") if path.is_file())


@lru_cache(maxsize=1)
def _default_registry() -> ToolRegistry:
    return load_tool_registry()


def load_tool_registry(*, tools_dir: Path | None = None) -> ToolRegistry:
    """Load tool capabilities from the Phase 8 YAML registry.

    ``tool_definitions.TOOLS`` is consulted for registration state and runtime
    availability only. Capabilities come from the YAML files because the
    declarative ``ToolDefinition`` dataclass does not carry them — the MCP
    server reads the same files.
    """
    directory = tools_dir or TOOL_DEFINITIONS_DIR
    tools: dict[str, ToolCapability] = {}
    for path in _yaml_files(directory):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            continue
        name = data.get("name")
        if not isinstance(name, str) or not name:
            continue
        declared = data.get("capabilities") or []
        if not isinstance(declared, list):
            declared = []
        tools[name] = ToolCapability(
            name=name,
            description=str(data.get("description") or ""),
            capabilities=tuple(str(cap) for cap in declared if isinstance(cap, str)),
            phases=tuple(str(phase) for phase in (data.get("phases") or [])),
            risk_level=str(data.get("risk_level") or ""),
            signal_quality=str(data.get("signal_quality") or ""),
            registered=False,
        )

    registered: set[str] = set()
    try:
        from tool_definitions import TOOLS
    except Exception:  # noqa: BLE001 - registry unavailable is reported, not fatal
        TOOLS = {}
    registered = set(TOOLS)

    tools = {
        name: dataclasses.replace(tool, registered=name in registered)
        for name, tool in tools.items()
    }
    capabilities = frozenset(
        capability for tool in tools.values() for capability in tool.capabilities
    )
    return ToolRegistry(tools=tools, capabilities=capabilities)


def default_availability(tool_name: str) -> bool | None:
    """Ask the Phase 8 registry whether *tool_name* can be dispatched now."""
    try:
        from tool_definitions import is_tool_available
    except Exception:  # noqa: BLE001
        return None
    try:
        return is_tool_available(tool_name)
    except Exception:  # noqa: BLE001
        return None


def default_unavailability_reason(tool_name: str) -> str | None:
    try:
        from tool_definitions import tool_unavailability_reason
    except Exception:  # noqa: BLE001
        return None
    try:
        return tool_unavailability_reason(tool_name)
    except Exception:  # noqa: BLE001
        return None


def _as_str_list(value: Any, where: str, errors: list[str]) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        errors.append(f"{where}: expected a list of strings")
        return ()
    return tuple(value)


def _text(value: Any, where: str, errors: list[str], *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value.strip()):
        errors.append(f"{where}: expected a{'n' if allow_empty else ' non-empty'} string")
        return ""
    return value.strip()


def load_mappings(
    *,
    taxonomy: Taxonomy,
    registry: ToolRegistry,
    path: Path | None = None,
) -> CapabilityMap:
    """Load and validate the reviewed capability mappings against *taxonomy*."""
    mapping_path = path or DEFINITIONS_DIR / MAPPINGS_FILENAME
    try:
        data = yaml.safe_load(mapping_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise MappingError([f"cannot read mappings: {exc}"], str(mapping_path)) from exc
    except yaml.YAMLError as exc:
        raise MappingError([f"YAML parse error: {exc}"], str(mapping_path)) from exc
    if not isinstance(data, dict):
        raise MappingError(["top level must be a mapping"], str(mapping_path))

    errors: list[str] = []
    unknown = sorted(
        set(data) - {"mapping_version", "taxonomy_version", "provenance", "mappings"}
    )
    if unknown:
        errors.append(f"mappings: unknown key(s) {', '.join(unknown)}")

    version = _text(data.get("mapping_version"), "mapping_version", errors)
    taxonomy_version = _text(data.get("taxonomy_version"), "taxonomy_version", errors)
    if taxonomy_version and taxonomy_version != taxonomy.version:
        errors.append(
            f"taxonomy_version: mappings target {taxonomy_version!r} but the "
            f"taxonomy is {taxonomy.version!r}; review the mappings for this release"
        )

    provenance_data = data.get("provenance")
    provenance = MappingProvenance("", "", "", "")
    if not isinstance(provenance_data, dict):
        errors.append("provenance: expected a mapping")
    else:
        allowed = {"source", "reviewed_at", "reviewed_by", "method"}
        unknown = sorted(set(provenance_data) - allowed)
        if unknown:
            errors.append(f"provenance: unknown key(s) {', '.join(unknown)}")
        source = _text(provenance_data.get("source"), "provenance.source", errors)
        reviewed_at = _text(provenance_data.get("reviewed_at"), "provenance.reviewed_at", errors)
        reviewed_by = _text(provenance_data.get("reviewed_by"), "provenance.reviewed_by", errors)
        method = _text(provenance_data.get("method"), "provenance.method", errors)
        if reviewed_at and not _DATE_RE.match(reviewed_at):
            errors.append("provenance.reviewed_at: expected YYYY-MM-DD")
        provenance = MappingProvenance(source, reviewed_at, reviewed_by, method)

    raw_entries = data.get("mappings")
    if not isinstance(raw_entries, list) or not raw_entries:
        errors.append("mappings: expected a non-empty list")
        raw_entries = []

    contributions: list[Contribution] = []
    seen: set[tuple[str, str, tuple[str, ...]]] = set()
    mapped_capabilities: dict[str, set[str]] = {}

    for index, entry in enumerate(raw_entries):
        where = f"mappings[{index}]"
        if not isinstance(entry, dict):
            errors.append(f"{where}: expected a mapping")
            continue
        unknown = sorted(set(entry) - _MAPPING_KEYS)
        if unknown:
            errors.append(f"{where}: unknown key(s) {', '.join(unknown)}")

        objective_id = _text(entry.get("objective"), f"{where}.objective", errors)
        objective = taxonomy.objective(objective_id) if objective_id else None
        if objective is None:
            errors.append(f"{where}.objective: unknown objective {objective_id!r}")
            continue
        if objective.deprecated:
            errors.append(
                f"{where}.objective: {objective_id!r} is deprecated; map its "
                f"replacement {objective.replaced_by!r} instead"
            )
            continue
        if objective.status != "supported":
            errors.append(
                f"{where}.objective: {objective_id!r} is {objective.status}; "
                "only supported objectives may have capability mappings"
            )
            continue

        capability = _text(entry.get("capability"), f"{where}.capability", errors)
        if capability and capability not in registry.capabilities:
            errors.append(
                f"{where}.capability: {capability!r} is not declared by any tool in "
                "the Phase 8 registry"
            )
        if capability and capability not in objective.required_capabilities:
            errors.append(
                f"{where}.capability: {capability!r} is not listed in the objective's "
                "required_capabilities"
            )

        relationship = _text(entry.get("relationship"), f"{where}.relationship", errors)
        if relationship and relationship not in RELATIONSHIPS:
            errors.append(
                f"{where}.relationship: {relationship!r} is not primary/contributing/supporting"
            )

        tools = _as_str_list(entry.get("tools"), f"{where}.tools", errors)
        for tool_name in tools:
            tool = registry.tools.get(tool_name)
            if tool is None:
                errors.append(
                    f"{where}.tools: {tool_name!r} is not a registered tool definition"
                )
                continue
            if not tool.registered:
                errors.append(
                    f"{where}.tools: {tool_name!r} has a YAML definition but is not "
                    "registered in tool_definitions.TOOLS"
                )
            if capability and capability not in tool.capabilities:
                errors.append(
                    f"{where}.tools: {tool_name!r} does not declare {capability!r}"
                )
        if capability:
            implied = set(tools) if tools else set(registry.tools_for_capability(capability))
            for tool_name in implied:
                if not registry.declares(tool_name, capability):
                    errors.append(
                        f"{where}: tool {tool_name!r} does not declare {capability!r}"
                    )
            if tools:
                fallback = registry.tools_for_capability(capability)
                if not any(name in fallback for name in tools):
                    errors.append(
                        f"{where}.tools: none of {sorted(tools)} declares {capability!r}"
                    )

        target_kinds = _as_str_list(entry.get("target_kinds"), f"{where}.target_kinds", errors)
        if not target_kinds:
            errors.append(f"{where}.target_kinds: at least one target kind is required")
        for kind in target_kinds:
            if kind not in objective.applies_to:
                errors.append(
                    f"{where}.target_kinds: {kind!r} is not in the objective's applies_to"
                )

        permissions = _as_str_list(entry.get("permissions"), f"{where}.permissions", errors)
        for permission in permissions:
            if permission not in PERMISSIONS:
                errors.append(f"{where}.permissions: {permission!r} is not a known permission")
        if "none" in permissions and len(permissions) > 1:
            errors.append(f"{where}.permissions: 'none' must not be combined with other permissions")

        evidence_types = _as_str_list(
            entry.get("evidence_types"), f"{where}.evidence_types", errors
        )
        if not evidence_types:
            errors.append(f"{where}.evidence_types: at least one evidence type is required")
        for evidence_type in evidence_types:
            if evidence_type not in EVIDENCE_TYPES:
                errors.append(
                    f"{where}.evidence_types: {evidence_type!r} is not a known evidence type"
                )

        tests = _text(entry.get("tests"), f"{where}.tests", errors)
        preconditions = _as_str_list(
            entry.get("preconditions"), f"{where}.preconditions", errors
        )
        limitations = _as_str_list(entry.get("limitations"), f"{where}.limitations", errors)
        reviewed_at = _text(
            entry.get("reviewed_at", provenance.reviewed_at),
            f"{where}.reviewed_at",
            errors,
        )
        if reviewed_at and not _DATE_RE.match(reviewed_at):
            errors.append(f"{where}.reviewed_at: expected YYYY-MM-DD")
        note = _text(entry.get("note", ""), f"{where}.note", errors, allow_empty=True)

        key = (objective_id, capability, tuple(sorted(tools)))
        if key in seen:
            errors.append(
                f"{where}: duplicate mapping for {objective_id!r} / {capability!r}"
            )
        seen.add(key)
        if capability:
            mapped_capabilities.setdefault(objective_id, set()).add(capability)

        contributions.append(
            Contribution(
                objective_id=objective_id,
                capability=capability,
                relationship=relationship,
                tools=tools,
                tests=tests,
                preconditions=preconditions,
                target_kinds=target_kinds,
                permissions=permissions,
                evidence_types=evidence_types,
                limitations=limitations,
                reviewed_at=reviewed_at,
                note=note,
            )
        )

    # Every supported objective must be mapped, and every declared required
    # capability must actually be covered by a contribution. A supported
    # objective with no reachable capability is a taxonomy lie.
    for objective in taxonomy.active_objectives():
        if objective.status != "supported":
            if objective.id in mapped_capabilities:
                errors.append(
                    f"{objective.id}: {objective.status} objective has capability mappings"
                )
            continue
        found = mapped_capabilities.get(objective.id)
        if not found:
            errors.append(
                f"{objective.id}: supported objective has no capability mapping"
            )
            continue
        missing = sorted(set(objective.required_capabilities) - found)
        if missing:
            errors.append(
                f"{objective.id}: required capabilities without a mapping: "
                + ", ".join(missing)
            )
        extra = sorted(found - set(objective.required_capabilities))
        if extra:
            errors.append(
                f"{objective.id}: mapped capabilities not declared as required: "
                + ", ".join(extra)
            )

    # Finding attribution is a whitelist of tool names; a typo would silently
    # disable evidence attribution, so validate it against the registry.
    for objective in taxonomy.objectives.values():
        for source in objective.finding_sources:
            if source not in registry.tools:
                errors.append(
                    f"{objective.id}.finding_sources: {source!r} is not a tool "
                    "definition in the Phase 8 registry"
                )

    if errors:
        raise MappingError(errors, str(mapping_path))

    return CapabilityMap(
        version=version,
        taxonomy_version=taxonomy_version,
        provenance=provenance,
        contributions=tuple(contributions),
    )


def evaluate_availability(
    objective,
    *,
    registry: ToolRegistry,
    mappings: CapabilityMap,
) -> Availability:
    """Derive capability availability for one objective.

    Availability answers only "does Argus hold an applicable capability?".
    It never looks at an assessment, which is why it is safe to compute for
    every target before anything runs.
    """
    if objective.status == "unsupported":
        return Availability("unsupported", ("objective_declared_unsupported",), (), (), (), None)
    if objective.status == "planned":
        return Availability("planned", ("objective_declared_planned",), (), (), (), None)

    contributions = mappings.for_objective(objective.id)
    if not contributions:
        return Availability("unknown", ("no_capability_mapping",), (), (), (), None)

    usable: set[str] = set()
    unavailable: set[str] = set()
    unknown: set[str] = set()
    reasons: list[str] = []
    top_relationship: str | None = None
    top_rank = 0

    for contribution in contributions:
        candidates = (
            contribution.tools
            if contribution.tools
            else registry.tools_for_capability(contribution.capability)
        )
        if not candidates:
            reasons.append(f"capability_not_provided:{contribution.capability}")
            continue
        contribution_usable = False
        for tool_name in candidates:
            state = registry.available(tool_name)
            if state is True:
                usable.add(tool_name)
                contribution_usable = True
            elif state is False:
                unavailable.add(tool_name)
                reason = registry.unavailability_reason(tool_name)
                reasons.append(
                    f"tool_unavailable:{tool_name}"
                    + (f":{reason}" if reason else "")
                )
            else:
                unknown.add(tool_name)
                reasons.append(f"tool_availability_unknown:{tool_name}")
        if contribution_usable:
            rank = RELATIONSHIP_RANK.get(contribution.relationship, 0)
            if rank > top_rank:
                top_rank = rank
                top_relationship = contribution.relationship

    if top_relationship == "primary":
        return Availability(
            "supported",
            tuple(dict.fromkeys(reasons)),
            tuple(sorted(usable)),
            tuple(sorted(unavailable)),
            tuple(sorted(unknown)),
            top_relationship,
        )
    if top_relationship in {"contributing", "supporting"}:
        reasons.insert(0, f"no_primary_capability:{top_relationship}_only")
        return Availability(
            "partial",
            tuple(dict.fromkeys(reasons)),
            tuple(sorted(usable)),
            tuple(sorted(unavailable)),
            tuple(sorted(unknown)),
            top_relationship,
        )
    if usable or unavailable:
        reasons.insert(0, "no_runnable_primary_capability")
        return Availability(
            "partial",
            tuple(dict.fromkeys(reasons)),
            tuple(sorted(usable)),
            tuple(sorted(unavailable)),
            tuple(sorted(unknown)),
            None,
        )
    reasons.insert(0, "mapped_capabilities_unresolved")
    return Availability(
        "unknown",
        tuple(dict.fromkeys(reasons)),
        (),
        tuple(sorted(unavailable)),
        tuple(sorted(unknown)),
        None,
    )


def load_capability_model(
    *,
    taxonomy_path: Path | None = None,
    frameworks_path: Path | None = None,
    mappings_path: Path | None = None,
    tools_dir: Path | None = None,
    availability: Callable[[str], bool | None] | None = None,
    unavailability_reason: Callable[[str], str | None] | None = None,
) -> tuple[Taxonomy, CapabilityMap, ToolRegistry]:
    """Load, validate and return the whole capability model.

    ``availability`` is injectable so tests and offline reporting can reason
    about a fixed tool state instead of the machine the code happens to run on.
    """
    taxonomy = load_taxonomy(taxonomy_path=taxonomy_path, frameworks_path=frameworks_path)
    base = load_tool_registry(tools_dir=tools_dir) if tools_dir else _default_registry()
    registry = dataclasses.replace(
        base,
        _available=availability or default_availability,
        _reason=unavailability_reason or default_unavailability_reason,
    )
    mappings = load_mappings(taxonomy=taxonomy, registry=registry, path=mappings_path)
    return taxonomy, mappings, registry
