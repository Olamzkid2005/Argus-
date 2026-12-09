"""Observation-to-technique associations (Phase 2 P2-1/P2-2)."""

from __future__ import annotations

from detection.mapping import map_observations
from detection.vocabulary import get_vocabulary


def test_endpoint_and_parameter_map_to_pinned_techniques():
    report = map_observations(
        [
            {
                "kind": "endpoint",
                "value": "https://api.test/admin",
                "source_tool": "httpx",
            },
            {
                "kind": "parameter",
                "value": "id",
                "source_tool": "ffuf",
            },
        ]
    )
    techniques = {item["technique_id"] for item in report["mappings"]}
    assert {"T1590", "T1592"} <= techniques
    vocabulary = get_vocabulary()
    for mapping in report["mappings"]:
        assert mapping["vocabulary_version"] == vocabulary.vocabulary_version
        assert mapping["attack_version"] == vocabulary.attack_version
        assert mapping["rule_id"]
        assert mapping["rule_version"]
        assert mapping["mapping_kind"] == "inferred"


def test_observation_is_observed_only_with_reproduced_contract_and_evidence():
    inferred = map_observations(
        [{"kind": "endpoint", "value": "https://api.test/a"}]
    )
    assert inferred["mappings"][0]["mapping_kind"] == "inferred"

    observed = map_observations(
        [
            {
                "kind": "endpoint",
                "value": "https://api.test/a",
                "proof_status": "reproduced",
                "contract_id": "sql-injection-differential-response",
                "evidence_refs": ["artifact:req", "artifact:res"],
            }
        ]
    )
    mapping = observed["mappings"][0]
    assert mapping["mapping_kind"] == "observed"
    assert mapping["contract_id"] == "sql-injection-differential-response"
    assert mapping["evidence_refs"] == ["artifact:req", "artifact:res"]


def test_association_deduplicates_and_keeps_every_source():
    report = map_observations(
        [
            {"kind": "endpoint", "value": "https://api.test/a", "source_tool": "httpx"},
            {"kind": "endpoint", "value": "https://api.test/a", "source_tool": "katana"},
        ]
    )
    assert len(report["mappings"]) == 1
    assert report["mappings"][0]["source_observation_ids"] == [
        "endpoint|https://api.test/a|||httpx",
        "endpoint|https://api.test/a|||katana",
    ]
    assert report["counts"]["observations_mapped"] == 2
