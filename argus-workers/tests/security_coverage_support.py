"""Shared fixtures for the Phase 9 security coverage tests.

Everything here is deterministic: availability is injected, timestamps are
fixed and no test reads the machine's installed binaries. A test that needs a
different tool state says so explicitly instead of inheriting one.
"""

from __future__ import annotations

from datetime import UTC, datetime

from security_coverage.capabilities import load_tool_registry
from security_coverage.evidence import (
    CoverageAnnotation,
    CoverageEvidence,
    FindingRecord,
    ToolExecution,
    VerificationRecord,
)
from security_coverage.service import CoverageService
from security_coverage.taxonomy import DEFINITIONS_DIR, load_taxonomy

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)

_service_cache: CoverageService | None = None


def service() -> CoverageService:
    """The shipped taxonomy/mappings with every tool treated as available."""
    global _service_cache
    if _service_cache is None:
        _service_cache = CoverageService.load(availability=lambda _name: True)
    return _service_cache


def service_with_availability(states: dict[str, bool | None]) -> CoverageService:
    return CoverageService.load(availability=lambda name: states.get(name, True))


def execution(tool_name: str, *, success: bool = True, duration_ms: int = 10) -> ToolExecution:
    return ToolExecution(
        tool_name=tool_name,
        success=success,
        duration_ms=duration_ms,
        created_at=NOW,
    )


def finding(
    finding_id: str,
    finding_type: str,
    *,
    source_tool: str = "sqlmap",
    evidence_present: bool = True,
) -> FindingRecord:
    return FindingRecord(
        id=finding_id,
        finding_type=finding_type,
        source_tool=source_tool,
        endpoint="/a?id=1",
        evidence_present=evidence_present,
        created_at=NOW,
    )


def verification(
    finding_id: str,
    *,
    contract_id: str = "sql-injection-differential-response",
    contract_version: str = "1",
    proof_status: str = "reproduced",
    evidence_refs: tuple[str, ...] = ("evidence/f1/request.txt",),
    artifact_paths: tuple[str, ...] = (),
) -> VerificationRecord:
    return VerificationRecord(
        finding_id=finding_id,
        contract_id=contract_id,
        contract_version=contract_version,
        proof_status=proof_status,
        evidence_refs=evidence_refs,
        artifact_paths=artifact_paths,
        created_at=NOW,
    )


def annotation(
    objective_id: str,
    state: str,
    *,
    reason: str = "explicitly declared for the test",
    taxonomy_version: str = "1.0.0",
) -> CoverageAnnotation:
    return CoverageAnnotation(
        objective_id=objective_id,
        state=state,
        reason=reason,
        taxonomy_version=taxonomy_version,
        recorded_at=NOW,
    )


def evidence(
    *,
    target: str = "https://example.com",
    target_kinds: tuple[str, ...] = ("web",),
    run_id: str = "",
    executions: tuple[ToolExecution, ...] = (),
    findings: tuple[FindingRecord, ...] = (),
    verifications: tuple[VerificationRecord, ...] = (),
    annotations: tuple[CoverageAnnotation, ...] = (),
    limitations: tuple[str, ...] = (),
) -> CoverageEvidence:
    return CoverageEvidence(
        engagement_id="ENG-coverage-test",
        target=target,
        target_kinds=target_kinds,
        run_id=run_id,
        tool_executions=executions,
        findings=findings,
        verifications=verifications,
        annotations=annotations,
        limitations=limitations,
    )


def minimal_taxonomy(objective: dict, *, version: str = "1.0.0") -> dict:
    """Build a one-objective taxonomy for validation tests."""
    return {
        "taxonomy_version": version,
        "released_at": "2026-12-06",
        "description": "test taxonomy",
        "target_kinds": ["web", "api"],
        "evidence_kinds": ["execution", "finding", "verification"],
        "domains": [
            {
                "id": "TEST",
                "name": "Test domain",
                "description": "test domain",
                "categories": [
                    {
                        "id": "TEST.CAT",
                        "name": "Test category",
                        "description": "test category",
                        "objectives": [objective],
                    }
                ],
            }
        ],
    }


def base_objective(**overrides) -> dict:
    objective = {
        "id": "TEST.CAT.OBJ",
        "name": "Test objective",
        "description": "test objective",
        "status": "supported",
        "applies_to": ["web"],
        "required_capabilities": ["web_recon"],
        "evidence": [{"kind": "execution", "required": True}],
        "frameworks": [],
    }
    objective.update(overrides)
    return objective


def write_yaml(path, data: dict) -> None:
    import yaml

    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def shipped_taxonomy():
    return load_taxonomy()


def shipped_registry():
    return load_tool_registry()


__all__ = [
    "DEFINITIONS_DIR",
    "NOW",
    "annotation",
    "base_objective",
    "evidence",
    "execution",
    "finding",
    "minimal_taxonomy",
    "service",
    "service_with_availability",
    "shipped_registry",
    "shipped_taxonomy",
    "verification",
    "write_yaml",
]
