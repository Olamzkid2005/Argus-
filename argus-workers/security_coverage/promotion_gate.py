"""Automated coverage promotion gate (W6.2).

A supported objective that requires verification evidence may only claim a
verification category when the shared catalogue names an implementation that
has a real verifier (a callable Python oracle or an existing TypeScript browser
verifier module). A catalogue entry naming an implementation without a real
verifier is also rejected.
"""

from __future__ import annotations

from typing import Any

from tools.verification.contracts import contracts as shipped_contracts
from tools.verification.verifier_registry import has_real_verifier


def validate_promotion_gate(
    *,
    taxonomy: Any = None,
    contract_catalogue: list[Any] | tuple[Any, ...] | None = None,
) -> list[str]:
    """Return gate violations; an empty list means every claim is backed."""
    from security_coverage.taxonomy import load_taxonomy

    taxonomy = taxonomy or load_taxonomy()
    catalogue = list(contract_catalogue) if contract_catalogue is not None else list(shipped_contracts())
    by_category: dict[str, list[Any]] = {}
    issues: list[str] = []
    for contract in catalogue:
        category = str(getattr(contract, "category", ""))
        by_category.setdefault(category, []).append(contract)
        for implementation in getattr(contract, "implementations", ()) or ():
            if not has_real_verifier(category, implementation):
                issues.append(
                    f"contract {getattr(contract, 'contract_id', '?')}: category {category!r} lists "
                    f"implementation {implementation!r} without a real verifier"
                )
    for objective in taxonomy.active_objectives():
        if objective.status != "supported":
            continue
        requires_verification = "verification" in objective.required_evidence
        if not requires_verification:
            continue
        if not objective.verification_categories:
            issues.append(
                f"{objective.id}: supported objective requires verification evidence but names no contract category"
            )
            continue
        for category in objective.verification_categories:
            if category not in by_category:
                issues.append(
                    f"{objective.id}: verification category {category!r} is not in the contract catalogue"
                )
                continue
            supported = any(
                has_real_verifier(category, impl)
                for contract in by_category[category]
                for impl in (getattr(contract, "implementations", ()) or ())
            )
            if not supported:
                issues.append(
                    f"{objective.id}: verification category {category!r} has no real verifier implementation"
                )
    return issues


def assert_promotion_gate(**kwargs: Any) -> None:
    issues = validate_promotion_gate(**kwargs)
    if issues:
        raise AssertionError("security coverage promotion gate failed:\n  - " + "\n  - ".join(issues))
