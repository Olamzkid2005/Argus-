"""Capability mapping integrity and derived availability."""

from __future__ import annotations

import pytest

from security_coverage.capabilities import (
    MappingError,
    evaluate_availability,
    load_mappings,
    load_tool_registry,
)
from security_coverage.taxonomy import load_taxonomy
from tests.security_coverage_support import (
    base_objective,
    minimal_taxonomy,
    service,
    service_with_availability,
    shipped_registry,
    shipped_taxonomy,
    write_yaml,
)

pytestmark = pytest.mark.unit

TAXONOMY_VERSION = "1.0.0"


def _valid_mapping() -> dict:
    return {
        "mapping_version": "1.0.0",
        "taxonomy_version": TAXONOMY_VERSION,
        "provenance": {
            "source": "test",
            "reviewed_at": "2026-12-06",
            "reviewed_by": "test",
            "method": "test",
        },
        "mappings": [
            {
                "objective": "TEST.CAT.OBJ",
                "capability": "web_recon",
                "relationship": "primary",
                "tools": ["subfinder"],
                "tests": "hostname enumeration",
                "preconditions": ["domain in scope"],
                "target_kinds": ["web"],
                "permissions": ["none"],
                "evidence_types": ["execution"],
                "limitations": ["wildcard DNS can produce false positives"],
                "reviewed_at": "2026-12-06",
            }
        ],
    }


def _load_temp(taxonomy_path, mappings_path, taxonomy=None):
    taxonomy = taxonomy or load_taxonomy(taxonomy_path=taxonomy_path)
    registry = load_tool_registry()
    return load_mappings(taxonomy=taxonomy, registry=registry, path=mappings_path)


def _temp_model(tmp_path, objective=None):
    taxonomy_path = tmp_path / "taxonomy.yaml"
    write_yaml(taxonomy_path, minimal_taxonomy(objective or base_objective()))
    return taxonomy_path


def test_shipped_mappings_validate_and_cover_every_supported_objective() -> None:
    taxonomy = shipped_taxonomy()
    registry = shipped_registry()
    mappings = load_mappings(taxonomy=taxonomy, registry=registry)
    mapped = mappings.mapped_objectives()
    for objective in taxonomy.active_objectives():
        if objective.status == "supported":
            assert objective.id in mapped, objective.id
        else:
            assert objective.id not in mapped, objective.id
    assert mappings.provenance.reviewed_at
    assert mappings.provenance.method


def test_every_contribution_states_what_it_tests_and_its_limits() -> None:
    taxonomy = shipped_taxonomy()
    mappings = load_mappings(taxonomy=taxonomy, registry=shipped_registry())
    for contribution in mappings.contributions:
        assert contribution.tests.strip()
        assert contribution.preconditions
        assert contribution.evidence_types
        assert contribution.limitations, contribution.objective_id
        assert contribution.reviewed_at


def test_one_tool_can_contribute_to_several_objectives() -> None:
    mappings = load_mappings(taxonomy=shipped_taxonomy(), registry=shipped_registry())
    objectives_for_web_scanner = {
        contribution.objective_id
        for contribution in mappings.contributions
        if not contribution.tools or "web_scanner" in contribution.tools
    }
    # web_scanner is pinned in several mappings; it must never be treated as
    # complete coverage of any single one of them.
    assert len(objectives_for_web_scanner) >= 3
    assert "WEB.INJECTION.SQL_INJECTION" in objectives_for_web_scanner
    assert "WEB.CONFIG.SECURITY_HEADERS" in objectives_for_web_scanner


def test_several_tools_can_contribute_to_one_objective() -> None:
    mappings = load_mappings(taxonomy=shipped_taxonomy(), registry=shipped_registry())
    sqli = [
        contribution
        for contribution in mappings.for_objective("WEB.INJECTION.SQL_INJECTION")
        if contribution.relationship == "primary"
    ]
    assert sqli
    tools = {tool for contribution in sqli for tool in contribution.tools}
    assert len(tools) >= 4
    assert "sqlmap" in tools


def test_unsupported_objectives_have_no_mapping() -> None:
    taxonomy = shipped_taxonomy()
    mappings = load_mappings(taxonomy=taxonomy, registry=shipped_registry())
    for objective in taxonomy.active_objectives():
        if objective.status != "supported":
            assert mappings.for_objective(objective.id) == (), objective.id


def test_availability_is_supported_for_a_primary_mapping() -> None:
    taxonomy, mappings, registry = (
        service().taxonomy,
        service().mappings,
        service().registry,
    )
    objective = taxonomy.objective("WEB.INJECTION.SQL_INJECTION")
    availability = evaluate_availability(objective, registry=registry, mappings=mappings)
    assert availability.state == "supported"
    assert availability.top_relationship == "primary"


def test_availability_is_partial_when_only_contributing_mappings_exist() -> None:
    taxonomy, mappings, registry = (
        service().taxonomy,
        service().mappings,
        service().registry,
    )
    objective = taxonomy.objective("AUTHN.CREDENTIALS.DEFAULT_CREDENTIALS")
    availability = evaluate_availability(objective, registry=registry, mappings=mappings)
    assert availability.state == "partial"
    assert availability.top_relationship == "contributing"
    assert any(reason.startswith("no_primary_capability") for reason in availability.reasons)


def test_availability_is_partial_when_the_mapped_tool_is_unavailable() -> None:
    unavailable = service_with_availability({"sqlmap": False, "sqli_polyglot": False})
    objective = unavailable.taxonomy.objective("WEB.INJECTION.SQL_INJECTION")
    availability = evaluate_availability(
        objective, registry=unavailable.registry, mappings=unavailable.mappings
    )
    # web_scanner and llm_polyglot are still assumed available by the default
    # stub, so the objective stays supported; make every primary tool fail.
    unavailable = service_with_availability(
        {
            "sqlmap": False,
            "sqli_polyglot": False,
            "web_scanner": False,
            "llm_polyglot": False,
        }
    )
    availability = evaluate_availability(
        objective, registry=unavailable.registry, mappings=unavailable.mappings
    )
    assert availability.state == "partial"
    assert "sqlmap" in availability.unavailable_tools


def test_unknown_tool_in_a_mapping_is_rejected(tmp_path) -> None:
    taxonomy_path = _temp_model(tmp_path)
    data = _valid_mapping()
    data["mappings"][0]["tools"] = ["not-a-real-tool"]
    mappings_path = tmp_path / "mappings.yaml"
    write_yaml(mappings_path, data)
    with pytest.raises(MappingError) as excinfo:
        _load_temp(taxonomy_path, mappings_path)
    assert any("not a registered tool definition" in error for error in excinfo.value.errors)


def test_tool_that_does_not_declare_the_capability_is_rejected(tmp_path) -> None:
    taxonomy_path = _temp_model(tmp_path)
    data = _valid_mapping()
    # wpscan does not declare web_recon.
    data["mappings"][0]["tools"] = ["wpscan"]
    mappings_path = tmp_path / "mappings.yaml"
    write_yaml(mappings_path, data)
    with pytest.raises(MappingError) as excinfo:
        _load_temp(taxonomy_path, mappings_path)
    assert any("does not declare 'web_recon'" in error for error in excinfo.value.errors)


def test_unknown_capability_is_rejected(tmp_path) -> None:
    taxonomy_path = _temp_model(tmp_path)
    data = _valid_mapping()
    data["mappings"][0]["capability"] = "made_up_capability"
    data["mappings"][0]["tools"] = []
    mappings_path = tmp_path / "mappings.yaml"
    write_yaml(mappings_path, data)
    with pytest.raises(MappingError) as excinfo:
        _load_temp(taxonomy_path, mappings_path)
    assert any("not declared by any tool" in error for error in excinfo.value.errors)


def test_mapping_cannot_widen_target_applicability(tmp_path) -> None:
    taxonomy_path = _temp_model(tmp_path)
    data = _valid_mapping()
    data["mappings"][0]["target_kinds"] = ["web", "cloud"]
    mappings_path = tmp_path / "mappings.yaml"
    write_yaml(mappings_path, data)
    with pytest.raises(MappingError) as excinfo:
        _load_temp(taxonomy_path, mappings_path)
    assert any("not in the objective's applies_to" in error for error in excinfo.value.errors)


def test_duplicate_mapping_is_rejected(tmp_path) -> None:
    taxonomy_path = _temp_model(tmp_path)
    data = _valid_mapping()
    data["mappings"].append(dict(data["mappings"][0]))
    mappings_path = tmp_path / "mappings.yaml"
    write_yaml(mappings_path, data)
    with pytest.raises(MappingError) as excinfo:
        _load_temp(taxonomy_path, mappings_path)
    assert any("duplicate mapping" in error for error in excinfo.value.errors)


def test_supported_objective_without_a_mapping_is_rejected(tmp_path) -> None:
    taxonomy_path = _temp_model(tmp_path)
    data = _valid_mapping()
    data["mappings"] = []
    mappings_path = tmp_path / "mappings.yaml"
    write_yaml(mappings_path, data)
    with pytest.raises(MappingError) as excinfo:
        _load_temp(taxonomy_path, mappings_path)
    assert any("no capability mapping" in error for error in excinfo.value.errors)


def test_mapping_capability_must_be_declared_as_required(tmp_path) -> None:
    taxonomy_path = _temp_model(tmp_path)
    data = _valid_mapping()
    data["mappings"][0]["capability"] = "http_probe"
    data["mappings"][0]["tools"] = ["httpx"]
    mappings_path = tmp_path / "mappings.yaml"
    write_yaml(mappings_path, data)
    with pytest.raises(MappingError) as excinfo:
        _load_temp(taxonomy_path, mappings_path)
    assert any("not listed in the objective's required_capabilities" in error for error in excinfo.value.errors)


def test_mapping_without_provenance_is_rejected(tmp_path) -> None:
    taxonomy_path = _temp_model(tmp_path)
    data = _valid_mapping()
    del data["provenance"]
    mappings_path = tmp_path / "mappings.yaml"
    write_yaml(mappings_path, data)
    with pytest.raises(MappingError) as excinfo:
        _load_temp(taxonomy_path, mappings_path)
    assert any("provenance" in error for error in excinfo.value.errors)


def test_taxonomy_version_mismatch_is_rejected(tmp_path) -> None:
    taxonomy_path = _temp_model(tmp_path)
    data = _valid_mapping()
    data["taxonomy_version"] = "9.9.9"
    mappings_path = tmp_path / "mappings.yaml"
    write_yaml(mappings_path, data)
    with pytest.raises(MappingError) as excinfo:
        _load_temp(taxonomy_path, mappings_path)
    assert any("review the mappings" in error for error in excinfo.value.errors)


def test_finding_source_must_be_a_registered_tool(tmp_path) -> None:
    objective = base_objective(
        evidence=[
            {"kind": "execution", "required": True},
            {"kind": "finding", "required": True},
        ],
        finding_sources=["ghost-tool"],
    )
    taxonomy_path = _temp_model(tmp_path, objective)
    data = _valid_mapping()
    mappings_path = tmp_path / "mappings.yaml"
    write_yaml(mappings_path, data)
    with pytest.raises(MappingError) as excinfo:
        _load_temp(taxonomy_path, mappings_path)
    assert any("finding_sources" in error for error in excinfo.value.errors)


def test_supporting_relationship_is_recorded_and_does_not_imply_support(tmp_path) -> None:
    taxonomy_path = _temp_model(tmp_path)
    data = _valid_mapping()
    data["mappings"][0]["relationship"] = "supporting"
    mappings_path = tmp_path / "mappings.yaml"
    write_yaml(mappings_path, data)
    taxonomy = load_taxonomy(taxonomy_path=taxonomy_path)
    mappings = load_mappings(
        taxonomy=taxonomy, registry=load_tool_registry(), path=mappings_path
    )
    assert mappings.contributions[0].relationship == "supporting"
    # Availability needs a runtime state; the all-available stub keeps this
    # test about the relationship, not about the machine.
    availability = evaluate_availability(
        taxonomy.objective("TEST.CAT.OBJ"),
        registry=service_with_availability({}).registry,
        mappings=mappings,
    )
    assert availability.state == "partial"
