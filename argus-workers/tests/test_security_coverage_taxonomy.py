"""Taxonomy integrity: identifiers, hierarchy, versions and framework refs."""

from __future__ import annotations

import re

import pytest

from security_coverage.taxonomy import (
    CONFIDENCES,
    EVIDENCE_KINDS,
    RELATIONSHIPS,
    TaxonomyValidationError,
    load_taxonomy,
)
from tests.security_coverage_support import (
    DEFINITIONS_DIR,
    base_objective,
    minimal_taxonomy,
    shipped_taxonomy,
    write_yaml,
)

pytestmark = pytest.mark.unit

OBJECTIVE_ID = re.compile(r"^[A-Z][A-Z0-9_]*(?:\.[A-Z][A-Z0-9_]*){2}$")


def test_shipped_taxonomy_loads_and_declares_its_version() -> None:
    taxonomy = shipped_taxonomy()
    assert taxonomy.version == "1.0.0"
    assert len(taxonomy.domains) >= 10
    assert len(taxonomy.active_objectives()) >= 40
    assert taxonomy.released_at


def test_objective_ids_are_unique_and_stable_shaped() -> None:
    taxonomy = shipped_taxonomy()
    ids = [objective.id for objective in taxonomy.objectives.values()]
    assert len(ids) == len(set(ids))
    for objective in taxonomy.objectives.values():
        assert OBJECTIVE_ID.match(objective.id), objective.id
        assert objective.id.startswith(f"{objective.domain_id}.")
        assert objective.id.startswith(f"{objective.category_id}.")
        assert objective.name and objective.description


def test_hierarchy_is_intact_and_contains_every_objective() -> None:
    taxonomy = shipped_taxonomy()
    seen: list[str] = []
    for domain in taxonomy.domains:
        for category in domain.categories:
            assert category.id.startswith(f"{domain.id}.")
            for objective in category.objectives:
                assert taxonomy.objective(objective.id) is objective
                seen.append(objective.id)
    assert sorted(seen) == sorted(taxonomy.objectives)


def test_every_supported_objective_declares_execution_evidence() -> None:
    taxonomy = shipped_taxonomy()
    for objective in taxonomy.active_objectives():
        assert "execution" in objective.required_evidence, objective.id
        assert objective.evidence, objective.id
        for requirement in objective.evidence:
            assert requirement.kind in EVIDENCE_KINDS


def test_planned_and_unsupported_objectives_do_not_claim_capabilities() -> None:
    taxonomy = shipped_taxonomy()
    for objective in taxonomy.active_objectives():
        if objective.status in {"planned", "unsupported"}:
            assert objective.required_capabilities == (), objective.id


def test_framework_refs_are_registered_versioned_and_relationship_valid() -> None:
    taxonomy = shipped_taxonomy()
    for framework in taxonomy.frameworks.values():
        assert framework.version
        assert framework.provenance
        assert framework.url.startswith("https://")
        assert framework.allowed_relationships
        assert framework.allowed_relationships <= RELATIONSHIPS
    for objective in taxonomy.active_objectives():
        for ref in objective.frameworks:
            framework = taxonomy.frameworks[ref.framework_id]
            assert ref.ref
            assert ref.relationship in framework.allowed_relationships
            assert ref.confidence in CONFIDENCES


def test_finding_selectors_reference_canonical_families() -> None:
    from models.finding_types import TYPE_TO_FAMILY

    taxonomy = shipped_taxonomy()
    families = set(TYPE_TO_FAMILY.values())
    for objective in taxonomy.active_objectives():
        assert set(objective.finding_families) <= families, objective.id


def test_verification_categories_reference_the_shared_catalogue() -> None:
    from tools.verification.contracts import contracts

    categories = {contract.category for contract in contracts()}
    taxonomy = shipped_taxonomy()
    for objective in taxonomy.active_objectives():
        assert set(objective.verification_categories) <= categories, objective.id


def test_deprecated_objective_and_its_chain_remain_resolvable(tmp_path) -> None:
    old = base_objective(
        id="TEST.CAT.OLD",
        deprecated=True,
        replaced_by="TEST.CAT.NEW",
        required_capabilities=[],
        status="planned",
        evidence=[{"kind": "execution", "required": True}],
    )
    new = base_objective(id="TEST.CAT.NEW", name="New objective")
    data = minimal_taxonomy(old)
    data["domains"][0]["categories"][0]["objectives"].append(new)
    path = tmp_path / "taxonomy.yaml"
    write_yaml(path, data)

    taxonomy = load_taxonomy(taxonomy_path=path)
    resolved = taxonomy.resolve("TEST.CAT.OLD")
    assert resolved is not None
    objective, chain = resolved
    assert objective.id == "TEST.CAT.NEW"
    assert chain == ("TEST.CAT.OLD", "TEST.CAT.NEW")
    # A current id resolves to itself with a one-element chain.
    assert taxonomy.resolve("TEST.CAT.NEW")[1] == ("TEST.CAT.NEW",)


def test_unknown_replacement_is_rejected(tmp_path) -> None:
    objective = base_objective(
        id="TEST.CAT.OLD",
        deprecated=True,
        replaced_by="TEST.CAT.MISSING",
        required_capabilities=[],
        status="planned",
        evidence=[{"kind": "execution", "required": True}],
    )
    path = tmp_path / "taxonomy.yaml"
    write_yaml(path, minimal_taxonomy(objective))
    with pytest.raises(TaxonomyValidationError) as excinfo:
        load_taxonomy(taxonomy_path=path)
    assert any("does not exist" in error for error in excinfo.value.errors)


def test_deprecation_cycle_is_rejected(tmp_path) -> None:
    first = base_objective(
        id="TEST.CAT.OLD",
        deprecated=True,
        replaced_by="TEST.CAT.OTHER",
        required_capabilities=[],
        status="planned",
        evidence=[{"kind": "execution", "required": True}],
    )
    second = base_objective(
        id="TEST.CAT.OTHER",
        deprecated=True,
        replaced_by="TEST.CAT.OLD",
        required_capabilities=[],
        status="planned",
        evidence=[{"kind": "execution", "required": True}],
    )
    data = minimal_taxonomy(first)
    data["domains"][0]["categories"][0]["objectives"].append(second)
    path = tmp_path / "taxonomy.yaml"
    write_yaml(path, data)
    with pytest.raises(TaxonomyValidationError) as excinfo:
        load_taxonomy(taxonomy_path=path)
    assert any("cycle" in error for error in excinfo.value.errors)


def test_duplicate_objective_id_is_rejected(tmp_path) -> None:
    objective = base_objective()
    data = minimal_taxonomy(objective)
    data["domains"][0]["categories"][0]["objectives"].append(dict(objective))
    path = tmp_path / "taxonomy.yaml"
    write_yaml(path, data)
    with pytest.raises(TaxonomyValidationError) as excinfo:
        load_taxonomy(taxonomy_path=path)
    assert any("duplicate objective id" in error for error in excinfo.value.errors)


def test_bad_version_is_rejected(tmp_path) -> None:
    path = tmp_path / "taxonomy.yaml"
    write_yaml(path, minimal_taxonomy(base_objective(), version="1.0"))
    with pytest.raises(TaxonomyValidationError) as excinfo:
        load_taxonomy(taxonomy_path=path)
    assert any("semantic version" in error for error in excinfo.value.errors)


def test_unknown_framework_is_rejected(tmp_path) -> None:
    objective = base_objective(
        frameworks=[
            {
                "framework": "not-a-framework",
                "ref": "X-1",
                "relationship": "related",
                "confidence": "medium",
            }
        ]
    )
    path = tmp_path / "taxonomy.yaml"
    write_yaml(path, minimal_taxonomy(objective))
    with pytest.raises(TaxonomyValidationError) as excinfo:
        load_taxonomy(taxonomy_path=path)
    assert any("not registered" in error for error in excinfo.value.errors)


def test_relationship_must_be_allowed_for_framework_kind(tmp_path) -> None:
    objective = base_objective(
        frameworks=[
            {
                "framework": "cwe",
                "ref": "CWE-79",
                "relationship": "detects",  # ATT&CK vocabulary, not CWE's
                "confidence": "high",
            }
        ]
    )
    path = tmp_path / "taxonomy.yaml"
    write_yaml(path, minimal_taxonomy(objective))
    with pytest.raises(TaxonomyValidationError) as excinfo:
        load_taxonomy(taxonomy_path=path)
    assert any("not allowed" in error for error in excinfo.value.errors)


def test_unknown_finding_family_is_rejected(tmp_path) -> None:
    objective = base_objective(
        evidence=[
            {"kind": "execution", "required": True},
            {"kind": "finding", "required": True},
        ],
        finding_families=["NOT_A_FAMILY"],
    )
    path = tmp_path / "taxonomy.yaml"
    write_yaml(path, minimal_taxonomy(objective))
    with pytest.raises(TaxonomyValidationError) as excinfo:
        load_taxonomy(taxonomy_path=path)
    assert any("canonical finding family" in error for error in excinfo.value.errors)


def test_unknown_verification_category_is_rejected(tmp_path) -> None:
    objective = base_objective(verification_categories=["not-a-contract-category"])
    path = tmp_path / "taxonomy.yaml"
    write_yaml(path, minimal_taxonomy(objective))
    with pytest.raises(TaxonomyValidationError) as excinfo:
        load_taxonomy(taxonomy_path=path)
    assert any("shared verification contract catalogue" in error for error in excinfo.value.errors)


def test_supported_finding_objective_needs_a_selector(tmp_path) -> None:
    objective = base_objective(
        evidence=[
            {"kind": "execution", "required": True},
            {"kind": "finding", "required": True},
        ],
    )
    path = tmp_path / "taxonomy.yaml"
    write_yaml(path, minimal_taxonomy(objective))
    with pytest.raises(TaxonomyValidationError) as excinfo:
        load_taxonomy(taxonomy_path=path)
    assert any("declare finding_families" in error for error in excinfo.value.errors)


def test_planned_objective_must_not_declare_capabilities(tmp_path) -> None:
    objective = base_objective(status="planned")
    path = tmp_path / "taxonomy.yaml"
    write_yaml(path, minimal_taxonomy(objective))
    with pytest.raises(TaxonomyValidationError) as excinfo:
        load_taxonomy(taxonomy_path=path)
    assert any("must not declare" in error for error in excinfo.value.errors)


def test_unknown_target_kind_is_rejected(tmp_path) -> None:
    objective = base_objective(applies_to=["mobile"])
    path = tmp_path / "taxonomy.yaml"
    write_yaml(path, minimal_taxonomy(objective))
    with pytest.raises(TaxonomyValidationError) as excinfo:
        load_taxonomy(taxonomy_path=path)
    assert any("unknown target kind" in error for error in excinfo.value.errors)


def test_unknown_key_is_rejected_to_catch_typos(tmp_path) -> None:
    objective = base_objective(frameowrks=[])
    path = tmp_path / "taxonomy.yaml"
    write_yaml(path, minimal_taxonomy(objective))
    with pytest.raises(TaxonomyValidationError) as excinfo:
        load_taxonomy(taxonomy_path=path)
    assert any("unknown key" in error for error in excinfo.value.errors)


def test_missing_taxonomy_file_reports_a_clear_error(tmp_path) -> None:
    with pytest.raises(Exception) as excinfo:
        load_taxonomy(taxonomy_path=tmp_path / "missing.yaml")
    assert "cannot read taxonomy file" in str(excinfo.value)


def test_shipped_definitions_directory_contains_the_three_files() -> None:
    names = {path.name for path in DEFINITIONS_DIR.glob("*.yaml")}
    assert {
        "taxonomy.yaml",
        "frameworks.yaml",
        "capability-mappings.yaml",
    } <= names
