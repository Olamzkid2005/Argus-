"""Tests for detection.mapping — the observed versus inferred boundary.

A finding's existence, a CVE applicability match, a CVSS score, an EPSS score
and a KEV listing are all conditions an adversary could use. None of them may
become an observed technique, a proof flag or an instruction to act.
"""

import copy

from detection.mapping import map_finding, map_findings

_FORBIDDEN_KEYS = frozenset(
    {
        "verified",
        "detection_success",
        "exploit_instructions",
        "recommended_actions",
        "execute",
        "commands",
    }
)


def _finding(**overrides) -> dict:
    finding = {
        "type": "SQL_INJECTION",
        "endpoint": "https://example.test/search",
        "source_tool": "nuclei",
        "evidence": {},
    }
    finding.update(overrides)
    return finding


def _reproduced(**evidence_overrides) -> dict:
    evidence = {
        "proof_status": "reproduced",
        "contract_id": "sql-injection-differential-response",
        "request": {"url": "https://example.test/search?q=%27"},
        "response": {"status": 200, "body": "SQL syntax"},
        "control_request": {"url": "https://example.test/search?q=control"},
        "control_response": {"status": 200},
    }
    evidence.update(evidence_overrides)
    return _finding(evidence=evidence)


def _by_technique(mappings: list[dict]) -> dict[str, dict]:
    return {mapping["technique_id"]: mapping for mapping in mappings}


class TestObservedRequiresCapturedEvidence:
    """The same finding type is inferred or observed purely on evidence."""

    def test_unverified_finding_is_inferred(self):
        mappings = map_finding(_finding())
        assert len(mappings) == 1
        mapping = mappings[0]
        assert mapping["technique_id"] == "T1190"
        assert mapping["mapping_kind"] == "inferred"
        assert mapping["is_proof"] is False
        assert mapping["confidence"] == 0.4

    def test_reproduced_finding_is_observed(self):
        mapping = map_finding(_reproduced())[0]
        assert mapping["technique_id"] == "T1190"
        assert mapping["mapping_kind"] == "observed"
        assert mapping["is_proof"] is True

    def test_reproduced_without_captured_artifacts_is_inferred(self):
        evidence = {
            "proof_status": "reproduced",
            "contract_id": "sql-injection-differential-response",
            "control_request": {"url": "https://example.test/control"},
            "control_response": {"status": 200},
        }
        mapping = map_finding(_finding(evidence=evidence))[0]
        assert mapping["mapping_kind"] == "inferred"
        assert mapping["is_proof"] is False

    def test_reproduced_under_an_unrelated_contract_is_inferred(self):
        mapping = map_finding(_reproduced(contract_id="bola-object-access"))[0]
        assert mapping["mapping_kind"] == "inferred"

    def test_reproduced_status_on_a_non_contract_finding_is_inferred(self):
        evidence = {
            "proof_status": "reproduced",
            "request": {"url": "https://example.test/a"},
            "response": {"status": 200},
        }
        mapping = map_finding(_finding(evidence=evidence))[0]
        assert mapping["mapping_kind"] == "inferred"

    def test_observed_mapping_cites_only_resolvable_evidence(self):
        finding = _reproduced()
        mapping = map_finding(finding)[0]
        assert mapping["mapping_kind"] == "observed"
        for ref in mapping["evidence_refs"]:
            node = finding
            for part in ref.split("."):
                node = node[part]
            assert node


class TestVulnerabilityPresenceStaysInferred:
    def test_known_vulnerability_with_epss_and_kev_is_inferred(self):
        finding = _finding(
            type="KNOWN_VULNERABILITY",
            source_tool="vulnerability_knowledge_engine",
            evidence={
                "cve_id": "CVE-2021-44228",
                "applicability": "confirmed_version_match",
                "cvss_score": 10.0,
                "epss_score": 0.97,
                "cisa_kev_listed": True,
                "verification_status": "not_exploit_verified",
            },
        )
        mappings = map_finding(finding)
        techniques = _by_technique(mappings)
        assert techniques["T1190"]["mapping_kind"] == "inferred"
        assert techniques["T1190"]["is_proof"] is False
        assert techniques["T1592.002"]["mapping_kind"] == "inferred"
        assert all(mapping["mapping_kind"] == "inferred" for mapping in mappings)

    def test_command_injection_is_never_observed(self):
        evidence = {
            "proof_status": "reproduced",
            "contract_id": "sql-injection-differential-response",
            "request": {"url": "https://example.test/cmd"},
            "response": {"status": 200},
        }
        mappings = map_finding(_finding(type="COMMAND_INJECTION", evidence=evidence))
        assert mappings
        assert all(mapping["mapping_kind"] == "inferred" for mapping in mappings)

    def test_technology_fingerprint_is_inferred(self):
        finding = _finding(
            type="TECHNOLOGY_DETECTED",
            source_tool="whatweb",
            evidence={"plugins": {"Apache": "2.4.49"}},
        )
        mapping = map_finding(finding)[0]
        assert mapping["technique_id"] == "T1592.002"
        assert mapping["mapping_kind"] == "inferred"

    def test_open_service_is_inferred_from_the_recon_tool(self):
        finding = _finding(
            type="OPEN_PORT",
            source_tool="naabu",
            evidence={"port": 443, "service": "https"},
        )
        mapping = map_finding(finding)[0]
        assert mapping["technique_id"] == "T1046"
        assert mapping["mapping_kind"] == "inferred"


class TestMappingsAreInert:
    def test_no_mapping_claims_proof_or_carries_instructions(self):
        findings = [
            _finding(),
            _reproduced(),
            _finding(type="KNOWN_VULNERABILITY", evidence={"cve_id": "CVE-2021-44228"}),
            _finding(type="EXPOSED_SECRET", evidence={"match": "AKIA..."}),
        ]
        report = map_findings(findings)
        for mapping in report["mappings"]:
            assert _FORBIDDEN_KEYS.isdisjoint(mapping)
            assert isinstance(mapping["is_proof"], bool)

    def test_inferred_mapping_says_it_is_not_proof(self):
        mapping = map_finding(_finding())[0]
        assert "not proof" in mapping["note"].lower()

    def test_observed_mapping_says_what_it_rests_on(self):
        mapping = map_finding(_reproduced())[0]
        assert "reproduction evidence" in mapping["note"].lower()


class TestMappingEnvelope:
    def test_every_mapping_cites_rule_and_vocabulary_versions(self):
        report = map_findings([_reproduced()])
        mapping = report["mappings"][0]
        assert mapping["rule_id"] == (
            "argus.attack.rule.public-app-exploitation-reproduced"
        )
        assert mapping["rule_version"] == "1.0.0"
        assert mapping["vocabulary_version"] == report["vocabulary_version"]
        assert mapping["attack_version"] == report["attack_version"] == "20.1"

    def test_envelope_counts_observed_inferred_and_unmapped(self):
        report = map_findings(
            [
                _reproduced(),
                _finding(type="OPEN_PORT", source_tool="naabu", evidence={"port": 80}),
                _finding(type="CUSTOM_UNMAPPED_TYPE", evidence={}),
            ]
        )
        counts = report["counts"]
        assert counts["observed"] == 1
        assert counts["inferred"] == 1
        assert counts["findings_mapped"] == 2
        assert counts["findings_unmapped"] == 1

    def test_mapping_is_deterministic(self):
        findings = [
            _finding(),
            _reproduced(),
            _finding(type="KNOWN_VULNERABILITY", evidence={"cve_id": "CVE-2021-44228"}),
        ]
        first = map_findings(findings)
        second = map_findings(copy.deepcopy(findings))
        assert first == second

    def test_mapping_does_not_mutate_the_finding(self):
        finding = _reproduced()
        before = copy.deepcopy(finding)
        map_finding(finding)
        assert finding == before

    def test_empty_and_malformed_input(self):
        report = map_findings([None, "not a finding", 42])  # type: ignore[list-item]
        assert report["mappings"] == []
        assert report["counts"]["findings_unmapped"] == 0
        assert map_finding(None) == []  # type: ignore[arg-type]

    def test_envelope_states_that_mapping_is_not_coverage(self):
        report = map_findings([])
        limitations = " ".join(report["limitations"]).lower()
        assert "not detection coverage" in limitations
        assert "authorisation to act" in limitations
