"""Application service for Phase 9 coverage.

The CLI, reports and planner consume this facade rather than assembling the
taxonomy, mappings, registry and engine themselves. Keeping one assembly point
means every consumer validates the same files and produces the same numbers.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from security_coverage.aggregation import (
    CoverageSummary,
    aggregate_result,
    aggregate_results,
)
from security_coverage.capabilities import (
    CapabilityMap,
    ToolRegistry,
    evaluate_availability,
    load_capability_model,
)
from security_coverage.engine import (
    CoverageResult,
    evaluate_coverage,
)
from security_coverage.evidence import CoverageEvidence
from security_coverage.scope import ensure_target_kinds, infer_target_kinds
from security_coverage.taxonomy import Taxonomy


@dataclass(frozen=True, slots=True)
class CoverageService:
    taxonomy: Taxonomy
    mappings: CapabilityMap
    registry: ToolRegistry

    @classmethod
    def load(
        cls,
        *,
        taxonomy_path: Path | None = None,
        frameworks_path: Path | None = None,
        mappings_path: Path | None = None,
        tools_dir: Path | None = None,
        availability: Callable[[str], bool | None] | None = None,
        unavailability_reason: Callable[[str], str | None] | None = None,
    ) -> CoverageService:
        taxonomy, mappings, registry = load_capability_model(
            taxonomy_path=taxonomy_path,
            frameworks_path=frameworks_path,
            mappings_path=mappings_path,
            tools_dir=tools_dir,
            availability=availability,
            unavailability_reason=unavailability_reason,
        )
        return cls(taxonomy=taxonomy, mappings=mappings, registry=registry)

    # -- capability availability (no assessment needed) ------------------
    def resolve_target_kinds(
        self, target: str, override: tuple[str, ...] | None = None
    ) -> tuple[str, ...]:
        if override:
            return ensure_target_kinds(override, allowed=self.taxonomy.target_kinds)
        return infer_target_kinds(target)

    def capability_snapshot(self, target_kinds: tuple[str, ...] | None = None) -> dict:
        """Taxonomy-wide capability view, independent of any assessment.

        This is the "what can Argus test?" report. It cannot answer "what did
        Argus test?" — that requires an engagement and the coverage engine.
        """
        kinds = tuple(target_kinds or ())
        objectives: list[dict] = []
        counts = {
            "supported": 0,
            "partial": 0,
            "unsupported": 0,
            "planned": 0,
            "unknown": 0,
        }
        domains: dict[str, dict[str, int]] = {}

        for domain in self.taxonomy.domains:
            domains[domain.id] = {
                "objectives": 0,
                "supported": 0,
                "partial": 0,
                "unsupported": 0,
                "planned": 0,
                "unknown": 0,
            }
            for category in domain.categories:
                for objective in category.objectives:
                    if objective.deprecated:
                        continue
                    availability = evaluate_availability(
                        objective, registry=self.registry, mappings=self.mappings
                    )
                    relevant = bool(
                        not kinds or set(objective.applies_to) & set(kinds)
                    )
                    counts[availability.state] += 1
                    domains[domain.id]["objectives"] += 1
                    domains[domain.id][availability.state] += 1
                    objectives.append(
                        {
                            "id": objective.id,
                            "name": objective.name,
                            "domain": domain.id,
                            "category": category.id,
                            "status": objective.status,
                            "availability": availability.state,
                            "relevant": relevant,
                            "applies_to": list(objective.applies_to),
                            "reasons": list(availability.reasons),
                            "mapped_tools": list(availability.usable_tools),
                        }
                    )

        return {
            "taxonomy_version": self.taxonomy.version,
            "mapping_version": self.mappings.version,
            "frameworks": {
                framework_id: {
                    "name": framework.name,
                    "version": framework.version,
                    "kind": framework.kind,
                    "url": framework.url,
                }
                for framework_id, framework in self.taxonomy.frameworks.items()
            },
            "tool_registry": {
                "tools": len(self.registry.tools),
                "capabilities": len(self.registry.capabilities),
            },
            "target_kinds": list(kinds) if kinds else None,
            "counts": counts,
            "domains": domains,
            "objectives": objectives,
        }

    # -- evidence-backed coverage ---------------------------------------
    def evaluate(self, evidence: CoverageEvidence) -> CoverageResult:
        return evaluate_coverage(
            taxonomy=self.taxonomy,
            mappings=self.mappings,
            registry=self.registry,
            evidence=evidence,
        )

    def summarise(self, result: CoverageResult) -> CoverageSummary:
        return aggregate_result(result, taxonomy=self.taxonomy)

    def summarise_many(self, results: list[CoverageResult]) -> CoverageSummary:
        summary = aggregate_results(results)
        return summary

    def engagement_summary(
        self,
        engagement_id: str,
        *,
        target: str = "",
        target_kinds: tuple[str, ...] | None = None,
        run_id: str = "",
    ) -> CoverageSummary:
        """Load one engagement's evidence and aggregate its coverage.

        Raises ``security_coverage.repository.CoverageUnavailable`` when there
        is no ledger to read; the caller reports the reason instead of printing
        zeros.
        """
        from security_coverage.repository import load_evidence

        kinds = self.resolve_target_kinds(target, target_kinds)
        evidence = load_evidence(
            engagement_id,
            target=target,
            target_kinds=kinds,
            run_id=run_id,
            taxonomy_version=self.taxonomy.version,
        )
        return self.summarise(self.evaluate(evidence))
