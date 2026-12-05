"""Tests for detection.footprint — a report that claims only what it derived."""

import json

from detection.footprint import build_footprint, render_markdown

_FORBIDDEN_KEYS = frozenset(
    {
        "verified",
        "detection_success",
        "exploit_instructions",
        "recommended_actions",
        "execute",
        "commands",
        "proof",
    }
)


def _findings() -> list[dict]:
    return [
        {
            "id": "1",
            "type": "HTTP_ENDPOINT",
            "source_tool": "httpx",
            "endpoint": "https://app.example/",
            "evidence": {
                "status_code": 200,
                "technologies": ["Flask:2.0.1"],
                "webserver": "nginx/1.18.0",
            },
        },
        {
            "id": "2",
            "type": "TECHNOLOGY_DETECTED",
            "source_tool": "whatweb",
            "endpoint": "https://app.example/",
            "evidence": {"plugins": {"Apache": "2.4.49", "jQuery": ""}},
        },
        {
            "id": "3",
            "type": "SUBDOMAIN",
            "source_tool": "amass",
            "endpoint": "api.example",
            "evidence": {},
        },
        {
            "id": "4",
            "type": "OPEN_PORT",
            "source_tool": "naabu",
            "endpoint": "api.example",
            "evidence": {"port": 443, "service": "https", "protocol": "tcp"},
        },
        {
            "id": "5",
            "type": "HIDDEN_ENDPOINT",
            "source_tool": "katana",
            "endpoint": "https://app.example/login",
            "evidence": {},
        },
        {
            "id": "6",
            "type": "KNOWN_VULNERABILITY",
            "source_tool": "vulnerability_knowledge_engine",
            "endpoint": "https://app.example/",
            "evidence": {
                "cve_id": "CVE-2021-44228",
                "applicability": "confirmed_version_match",
                "cvss_score": 10.0,
                "epss_score": 0.97,
                "cisa_kev_listed": True,
                "verification_status": "not_exploit_verified",
            },
        },
        {
            "id": "7",
            "type": "SQL_INJECTION",
            "source_tool": "finding_verifier",
            "endpoint": "https://app.example/search",
            "evidence": {
                "proof_status": "reproduced",
                "contract_id": "sql-injection-differential-response",
                "request": {"url": "https://app.example/search?q=%27"},
                "response": {"status": 200},
            },
        },
        {
            "id": "8",
            "type": "CUSTOM_UNMAPPED_TYPE",
            "source_tool": "nuclei",
            "endpoint": "https://app.example/x",
            "evidence": {},
        },
    ]


def _walk_keys(value) -> set[str]:
    keys: set[str] = set()
    if isinstance(value, dict):
        keys.update(str(key) for key in value)
        for item in value.values():
            keys.update(_walk_keys(item))
    elif isinstance(value, list):
        for item in value:
            keys.update(_walk_keys(item))
    return keys


class TestFootprintDerivation:
    def test_reports_what_it_derived_and_from_which_sources(self):
        footprint = build_footprint("https://app.example/", _findings())
        assert footprint["target"] == "https://app.example/"
        assert footprint["derived_from"]["findings"] == 8
        assert footprint["derived_from"]["sources"]["httpx"] == 1
        assert footprint["derived_from"]["sources"]["amass"] == 1

    def test_dedupes_endpoints_and_keeps_versions(self):
        footprint = build_footprint("https://app.example/", _findings())
        endpoints = footprint["assets"]["endpoints"]
        assert len(endpoints) == len(set(endpoints))
        technologies = {
            product["product"]: product["version"]
            for product in footprint["assets"]["technologies"]
        }
        assert technologies["flask"] == "2.0.1"
        assert technologies["apache"] == "2.4.49"
        assert technologies["nginx"] == "1.18.0"

    def test_reports_services_and_surfaces_without_probing(self):
        footprint = build_footprint("https://app.example/", _findings())
        assert footprint["assets"]["open_services"][0]["port"] == 443
        assert footprint["surfaces"]["auth_endpoints"] == [
            "https://app.example/login"
        ]
        note = footprint["surfaces"]["discovery_note"].lower()
        assert "no login page was probed" in note

    def test_known_cve_keeps_applicability_and_no_exploitation_claim(self):
        footprint = build_footprint("https://app.example/", _findings())
        cve = footprint["vulnerabilities"]["known_cves"][0]
        assert cve["cve_id"] == "CVE-2021-44228"
        assert cve["applicability"] == "confirmed_version_match"
        assert cve["epss_score"] == 0.97
        assert cve["cisa_kev_listed"] is True
        assert cve["exploitation_evidence"] is False

    def test_footprint_separates_this_findings_match_from_the_cve_best_match(self):
        """A weak product match is reported as weak, with the CVE best alongside."""
        findings = _findings()
        findings[5]["evidence"]["threat_intel"] = {
            "cve_id": "CVE-2021-44228",
            "applicability": "potential",
            "applicability_basis": "product_match",
            "registry_applicability": "confirmed_version_match",
            "matched_product": "nginx",
            "matched_version": "1.18.0",
            "latest": {
                "cve_id": "CVE-2021-44228",
                "applicability": "potential",
                "applicability_basis": "product_match",
                "registry_applicability": "confirmed_version_match",
                "matched_product": "nginx",
                "matched_version": "1.18.0",
                "source": "nvd",
                "retrieved_at": "2026-12-05T00:00:00+00:00",
            },
        }

        cve = build_footprint("https://app.example/", findings)["vulnerabilities"][
            "known_cves"
        ][0]
        assert cve["applicability"] == "potential"
        assert cve["applicability_basis"] == "product_match"
        assert cve["registry_applicability"] == "confirmed_version_match"
        assert cve["matched_product"] == "nginx"
        assert cve["matched_version"] == "1.18.0"

    def test_latest_intelligence_wins_over_legacy_flat_fields(self):
        findings = _findings()
        findings[5]["evidence"]["threat_intel"] = {
            "latest": {
                "cve_id": "CVE-2021-44228",
                "applicability": "confirmed_version_match",
                "cvss": {
                    "version": "4.0",
                    "score": 9.8,
                    "severity": "CRITICAL",
                    "vector": "AV:N/AC:L",
                },
                "epss": {
                    "score": 0.5,
                    "percentile": 0.6,
                    "date": "2026-12-04",
                },
                "cisa_kev": {"listed": False},
                "source": "nvd",
                "retrieved_at": "2026-12-05T00:00:00+00:00",
            }
        }

        cve = build_footprint("https://app.example/", findings)["vulnerabilities"][
            "known_cves"
        ][0]
        assert cve["epss_score"] == 0.5
        assert cve["epss_percentile"] == 0.6
        assert cve["cvss_version"] == "4.0"
        assert cve["cisa_kev_listed"] is False
        assert cve["intelligence_source"] == "nvd"
        assert cve["intelligence_retrieved_at"] == "2026-12-05T00:00:00+00:00"
        assert cve["exploitation_evidence"] is False

    def test_every_cve_in_one_finding_is_exposed_with_its_own_intel(self):
        finding = {
            "type": "KNOWN_VULNERABILITY",
            "endpoint": "https://app.example/",
            "source_tool": "vulnerability_knowledge_engine",
            "evidence": {
                "cve_ids": ["CVE-2021-44228", "CVE-2021-45046"],
                "threat_intel": {
                    "cves": {
                        "CVE-2021-44228": {
                            "cve_id": "CVE-2021-44228",
                            "retrieved_at": "2026-12-05T00:00:00+00:00",
                            "latest": {
                                "cve_id": "CVE-2021-44228",
                                "applicability": "confirmed_version_match",
                                "epss": {"score": 0.97, "percentile": 0.99},
                                "source": "nvd",
                                "retrieved_at": "2026-12-05T00:00:00+00:00",
                            },
                        },
                        "CVE-2021-45046": {
                            "cve_id": "CVE-2021-45046",
                            "retrieved_at": "2026-12-04T00:00:00+00:00",
                            "latest": {
                                "cve_id": "CVE-2021-45046",
                                "applicability": "likely_applicable",
                                "epss": {"score": 0.42, "percentile": 0.6},
                                "source": "nvd",
                                "retrieved_at": "2026-12-04T00:00:00+00:00",
                            },
                        },
                    }
                },
            },
        }

        known = build_footprint("https://app.example/", [finding])["vulnerabilities"][
            "known_cves"
        ]

        assert [entry["cve_id"] for entry in known] == [
            "CVE-2021-44228",
            "CVE-2021-45046",
        ]
        assert {entry["cve_id"]: entry["epss_score"] for entry in known} == {
            "CVE-2021-44228": 0.97,
            "CVE-2021-45046": 0.42,
        }
        assert {entry["cve_id"]: entry["applicability"] for entry in known} == {
            "CVE-2021-44228": "confirmed_version_match",
            "CVE-2021-45046": "likely_applicable",
        }

    def test_reproduced_finding_becomes_an_observed_mapping(self):
        footprint = build_footprint("https://app.example/", _findings())
        assert footprint["vulnerabilities"]["reproduced_findings"] == 1
        observed = footprint["attack"]["observed"]
        assert [mapping["technique_id"] for mapping in observed] == ["T1190"]
        assert footprint["attack"]["inferred"]

    def test_no_action_or_proof_keys_anywhere(self):
        footprint = build_footprint("https://app.example/", _findings())
        assert _FORBIDDEN_KEYS.isdisjoint(_walk_keys(footprint))

    def test_output_is_json_serialisable(self):
        footprint = build_footprint("https://app.example/", _findings())
        assert json.loads(json.dumps(footprint)) == footprint


class TestFootprintCaveats:
    def test_unversioned_product_is_named_rather_than_ignored(self):
        footprint = build_footprint("https://app.example/", _findings())
        caveats = " ".join(footprint["unsupported_conclusions"]).lower()
        assert "no version" in caveats
        assert "unresolved" in caveats

    def test_states_what_it_does_not_claim(self):
        footprint = build_footprint("https://app.example/", _findings())
        caveats = " ".join(footprint["unsupported_conclusions"]).lower()
        assert "not proof" in caveats
        assert "not observed activity" in caveats
        assert "nothing was re-scanned" in caveats

    def test_empty_findings_does_not_claim_a_clean_result(self):
        footprint = build_footprint("https://app.example/", [])
        assert footprint["derived_from"]["findings"] == 0
        caveats = " ".join(footprint["unsupported_conclusions"]).lower()
        assert "no finding carries reproduced evidence" in caveats

    def test_attribution_is_carried_into_the_report(self):
        footprint = build_footprint("https://app.example/", _findings())
        assert "MITRE" in footprint["attribution"]


class TestMarkdownRender:
    def test_renders_sections_caveats_and_attribution(self):
        footprint = build_footprint("https://app.example/", _findings())
        markdown = render_markdown(footprint)
        assert markdown.startswith("# Threat footprint — https://app.example/")
        assert "## ATT&CK relevance" in markdown
        assert "## What this report does not claim" in markdown
        assert "T1190 Exploit Public-Facing Application" in markdown
        assert "observed" in markdown
        assert "inferred" in markdown
        assert "MITRE" in markdown
        assert "rule argus.attack.rule." in markdown

    def test_renders_an_empty_footprint_without_crashing(self):
        markdown = render_markdown(build_footprint("", []))
        assert "no CVE was reported" in markdown
        assert "none recorded" in markdown
        assert "What this report does not claim" in markdown
