"""W6.2 automated gate: no taxonomy promotion without a real verifier."""

from __future__ import annotations

import dataclasses
from types import SimpleNamespace

import pytest

from security_coverage.promotion_gate import (
    assert_promotion_gate,
    validate_promotion_gate,
)
from security_coverage.taxonomy import EvidenceRequirement, Objective, load_taxonomy
from tools.verification import verifier_registry


def test_shipped_taxonomy_and_contracts_pass_the_promotion_gate():
    assert validate_promotion_gate(taxonomy=load_taxonomy()) == []
    assert_promotion_gate(taxonomy=load_taxonomy())


def test_gate_rejects_supported_objective_with_unbacked_category():
    taxonomy = load_taxonomy()
    ghost = Objective(
        id="TEST.CAT.GHOST_VERIFICATION",
        name="Ghost verification",
        description="claim without a verifier",
        domain_id="TEST",
        category_id="TEST.CAT",
        status="supported",
        applies_to=("code",),
        required_capabilities=("finding_verification",),
        evidence=(
            EvidenceRequirement(kind="execution", required=True),
            EvidenceRequirement(kind="verification", required=True),
        ),
        verification_categories=("no_such_category",),
        finding_families=(),
        finding_types=("GHOST",),
        finding_sources=(),
        frameworks=(),
        deprecated=False,
        replaced_by=None,
        implementation_note="",
    )
    patched = dataclasses.replace(taxonomy, objectives={**taxonomy.objectives, ghost.id: ghost})
    issues = validate_promotion_gate(taxonomy=patched)
    assert any("GHOST_VERIFICATION" in issue for issue in issues)
    with pytest.raises(AssertionError):
        assert_promotion_gate(taxonomy=patched)


def test_gate_rejects_contract_claiming_python_without_oracle():
    taxonomy = load_taxonomy()
    fake = SimpleNamespace(
        contract_id="fake-contract",
        category="fake_category",
        implementations=("python",),
    )
    issues = validate_promotion_gate(taxonomy=taxonomy, contract_catalogue=[fake])
    assert any("without a real verifier" in issue for issue in issues)


def test_graphql_ai_secrets_and_new_categories_have_real_verifiers():
    for category, implementation in {
        "graphql_authz": "python",
        "ai_prompt_injection": "python",
        "secrets": "typescript",
        "static_secret": "python",
        "bola": "python",
        "bopla": "python",
        "business_flow": "python",
        "session_lifecycle": "python",
        "upload": "python",
        "mass_assignment": "python",
        "rate_limit": "python",
    }.items():
        assert verifier_registry.has_real_verifier(category, implementation), category
