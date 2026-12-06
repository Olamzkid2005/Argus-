"""Security coverage taxonomy and evidence-backed coverage for Argus.

Phase 9 introduces three deliberately separate layers:

``taxonomy`` + ``capabilities``
    Definitions: what security objectives exist, which external framework
    references describe them, and which Phase 8 tools contribute to them
    (capability availability).

``engine`` + ``aggregation``
    Measurement: what actually happened in one assessment, folded
    deterministically from persisted execution, finding and verification rows.

``repository`` + ``reporting`` + ``planner``
    Integration: read the existing Argus stores, render coverage without
    inventing a second evidence system, and give the planner descriptive
    intelligence that carries no execution authority.

Coverage is never a claim. A registered tool is capability availability; a
successful execution is execution coverage; a persisted artifact is
evidence-backed coverage; a reproduced verification attempt is verified
coverage. The four are reported separately.
"""

from security_coverage.capabilities import (
    Availability,
    CapabilityMap,
    Contribution,
    MappingError,
    ToolRegistry,
    evaluate_availability,
    load_capability_model,
    load_mappings,
    load_tool_registry,
)
from security_coverage.taxonomy import (
    Category,
    Domain,
    EvidenceRequirement,
    Framework,
    FrameworkRef,
    Objective,
    Taxonomy,
    TaxonomyError,
    TaxonomyValidationError,
    load_taxonomy,
)

__all__ = [
    "Availability",
    "CapabilityMap",
    "Category",
    "Contribution",
    "Domain",
    "EvidenceRequirement",
    "Framework",
    "FrameworkRef",
    "MappingError",
    "Objective",
    "Taxonomy",
    "TaxonomyError",
    "TaxonomyValidationError",
    "ToolRegistry",
    "evaluate_availability",
    "load_capability_model",
    "load_mappings",
    "load_taxonomy",
    "load_tool_registry",
]
