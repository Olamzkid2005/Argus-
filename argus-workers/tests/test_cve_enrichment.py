"""Tests for detection.cve — opt-in enrichment that never verifies.

Every test injects a stub finder, so a normal unit run makes no external
request. The tests prove the opt-in gate, the external payload boundary, the
preserved evidence fields, the retained retrieval history and the rule that
intelligence cannot verify a CVE finding.
"""

import copy
import json
from datetime import datetime

import pytest

from detection.cve import (
    ENRICHMENT_ENV,
    EnrichmentOutcome,
    cve_evidence_for,
    cve_verification_allowed,
    enrich_findings,
    intel_is_fresh,
    is_enrichment_enabled,
    merge_blocks,
    merge_intel,
)
from detection.products import collect_products


def _vuln(**overrides) -> dict:
    vuln = {
        "cve_id": "CVE-2021-44228",
        "applicability": "confirmed_version_match",
        "cvss": {"version": "3.1", "score": 10.0, "severity": "CRITICAL", "vector": "AV:N"},
        "epss": {"score": 0.97, "percentile": 0.99, "date": "2026-12-01"},
        "cisa_kev": {"listed": True, "date_added": "2021-12-10", "due_date": "2021-12-24"},
        "sources": ["nvd", "epss", "cisa_kev"],
    }
    vuln.update(overrides)
    return vuln


def _report(
    *vulns: dict,
    status: str = "success",
    discovered: list[dict] | None = None,
) -> dict:
    report = {
        "lookup_status": {"nvd": status, "epss": status, "cisa_kev": status},
        "vulnerabilities": list(vulns),
    }
    if discovered is not None:
        report["discovered_products"] = discovered
    return report


class StubFinder:
    """Records the call and returns a canned report; never touches a network."""

    def __init__(self, report: dict | None = None, error: Exception | None = None):
        self.report = report or _report()
        self.error = error
        self.calls: list[dict] = []

    def find(self, target, products=None, cve_ids=None):
        self.calls.append(
            {"target": target, "products": products, "cve_ids": cve_ids}
        )
        if self.error is not None:
            raise self.error
        return self.report


def _cve_finding(**overrides) -> dict:
    finding = {
        "type": "KNOWN_VULNERABILITY",
        "severity": "HIGH",
        "endpoint": "https://example.test/",
        "source_tool": "vulnerability_knowledge_engine",
        "status": "PENDING",
        "verified": False,
        "evidence": {
            "cve_id": "CVE-2021-44228",
            "applicability": "confirmed_version_match",
            "cvss_score": 10.0,
            "verification_status": "not_exploit_verified",
            "evidence_strength": "high",
        },
    }
    finding.update(overrides)
    return finding


def _technology_finding(tool: str, evidence: dict) -> dict:
    return {
        "type": "TECHNOLOGY_DETECTED" if tool == "whatweb" else "TECH_DETECTED",
        "severity": "INFO",
        "endpoint": "https://secret.example/path?token=abc",
        "source_tool": tool,
        "evidence": evidence,
    }


class TestOptIn:
    """On by default, explicit falsy values turn it off, and never implicit."""

    def test_enabled_by_default_sends_the_lookup(self, monkeypatch):
        monkeypatch.delenv(ENRICHMENT_ENV, raising=False)
        finder = StubFinder(_report(_vuln()))
        finding = _cve_finding()
        outcome = enrich_findings([finding], finder=finder)
        assert isinstance(outcome, EnrichmentOutcome)
        assert outcome.enabled is True
        assert outcome.findings != [finding]
        assert outcome.applied
        assert finder.calls

    def test_falsy_flag_sends_nothing(self, monkeypatch):
        monkeypatch.setenv(ENRICHMENT_ENV, "0")
        finder = StubFinder()
        finding = _cve_finding()
        outcome = enrich_findings([finding], finder=finder)
        assert outcome.enabled is False
        assert outcome.findings == [finding]
        assert outcome.applied == []
        assert finder.calls == []
        assert outcome.external_data["sent"] == []
        assert "nothing was sent externally" in outcome.note

    def test_default_finder_is_never_built_when_disabled(self, monkeypatch):
        monkeypatch.delenv(ENRICHMENT_ENV, raising=False)

        def _explode():
            raise AssertionError("the default finder must not be built")

        monkeypatch.setattr("detection.cve._default_finder", _explode)
        outcome = enrich_findings([_cve_finding()], enabled=False)
        assert outcome.enabled is False

    @pytest.mark.parametrize("value", ["1", "true", "TRUE", "yes", "on"])
    def test_truthy_flag_values(self, monkeypatch, value):
        monkeypatch.setenv(ENRICHMENT_ENV, value)
        assert is_enrichment_enabled() is True

    @pytest.mark.parametrize("value", ["0", "false", "FALSE", "no", "off"])
    def test_falsy_flag_values_disable(self, monkeypatch, value):
        monkeypatch.setenv(ENRICHMENT_ENV, value)
        assert is_enrichment_enabled() is False

    @pytest.mark.parametrize("value", ["", "maybe"])
    def test_empty_and_unknown_values_keep_the_default_on(self, monkeypatch, value):
        monkeypatch.setenv(ENRICHMENT_ENV, value)
        assert is_enrichment_enabled() is True

    def test_absent_flag_keeps_the_default_on(self, monkeypatch):
        monkeypatch.delenv(ENRICHMENT_ENV, raising=False)
        assert is_enrichment_enabled() is True

    def test_explicit_flag_overrides_the_environment(self, monkeypatch):
        monkeypatch.delenv(ENRICHMENT_ENV, raising=False)
        finder = StubFinder(_report(_vuln()))
        outcome = enrich_findings([_cve_finding()], enabled=True, finder=finder)
        assert outcome.enabled is True
        assert finder.calls

    def test_explicit_false_overrides_the_default_on(self, monkeypatch):
        monkeypatch.delenv(ENRICHMENT_ENV, raising=False)
        finder = StubFinder()
        outcome = enrich_findings([_cve_finding()], enabled=False, finder=finder)
        assert outcome.enabled is False
        assert finder.calls == []


class TestExternalPayload:
    """Only CVE identifiers and vendor/product/version leave the process."""

    def test_products_exclude_the_endpoint_and_target(self):
        products = collect_products(
            [
                _technology_finding(
                    "whatweb", {"plugins": {"Apache": "2.4.49", "IP": "10.0.0.1"}}
                ),
                _technology_finding(
                    "httpx",
                    {"technologies": ["Flask:2.0.1"], "webserver": "nginx/1.18.0"},
                ),
            ]
        )
        dumped = json.dumps(products)
        assert "secret.example" not in dumped
        assert "10.0.0.1" not in dumped
        assert "token=abc" not in dumped
        assert {product["product"] for product in products} == {
            "apache",
            "flask",
            "nginx",
        }
        allowed = {
            "vendor",
            "product",
            "component",
            "version",
            "evidence_source",
            "vendor_hint",
        }
        assert all(set(product) <= allowed for product in products)

    def test_lookup_is_called_without_a_target(self):
        finder = StubFinder(_report(_vuln()))
        enrich_findings(
            [_cve_finding(), _technology_finding("httpx", {"tech": ["Flask:2.0.1"]})],
            enabled=True,
            finder=finder,
        )
        call = finder.calls[0]
        assert call["target"] == ""
        assert "example.test" not in json.dumps(call)

    def test_outcome_documents_what_is_sent(self):
        finder = StubFinder(_report(_vuln()))
        outcome = enrich_findings([_technology_finding("httpx", {"tech": ["Flask:2.0.1"]})], enabled=True, finder=finder)
        assert outcome.external_data["sent"] == [
            "cve_id",
            "vendor",
            "product",
            "component",
            "version",
        ]
        note = outcome.external_data["note"].lower()
        assert "no target" in note
        assert "endpoint" in note


class TestEvidenceMerge:
    def test_writes_under_evidence_threat_intel_and_preserves_other_evidence(self):
        finding = _cve_finding()
        before = copy.deepcopy(finding)
        finder = StubFinder(_report(_vuln()))
        outcome = enrich_findings([finding], enabled=True, finder=finder)

        enriched = outcome.findings[0]
        assert finding == before, "the input finding must not be mutated"
        assert enriched["evidence"]["evidence_strength"] == "high"
        assert enriched["evidence"]["cve_id"] == "CVE-2021-44228"
        block = enriched["evidence"]["threat_intel"]
        assert block["cve_id"] == "CVE-2021-44228"
        # The finding names the CVE but produced no product match of its own,
        # so its applicability is not stated as confirmed. The CVE's own best
        # match is carried separately, for context only.
        assert block["applicability"] == "unknown"
        assert block["applicability_basis"] == "explicit_cve_identifier"
        assert block["registry_applicability"] == "confirmed_version_match"
        assert block["match_confidence"] == 0.4
        assert block["source_url"].endswith("CVE-2021-44228")
        assert block["retrieved_at"]
        assert block["latest"]["epss"]["score"] == 0.97
        assert block["latest"]["cisa_kev"]["listed"] is True

    def test_severity_status_and_verification_do_not_change(self):
        finding = _cve_finding()
        finder = StubFinder(_report(_vuln()))
        enriched = enrich_findings(
            [finding], enabled=True, finder=finder, now="2026-12-05T00:00:00+00:00"
        ).findings[0]
        for key in ("severity", "status", "verified", "proof_status"):
            assert enriched.get(key) == finding.get(key)
        assert enriched["evidence"]["verification_status"] == (
            "not_exploit_verified"
        )
        block = enriched["evidence"]["threat_intel"]
        assert block["verification_effect"] == "none"
        assert "never change severity" in block["note"]

    def test_refresh_appends_history_and_keeps_the_first_retrieval(self):
        finding = _cve_finding()
        first = enrich_findings(
            [finding],
            enabled=True,
            finder=StubFinder(_report(_vuln(epss={"score": 0.5}))),
            now="2026-12-01T00:00:00+00:00",
        ).findings[0]
        second = enrich_findings(
            [first],
            enabled=True,
            finder=StubFinder(_report(_vuln())),
            now="2026-12-05T00:00:00+00:00",
        ).findings[0]

        block = second["evidence"]["threat_intel"]
        assert block["retrieval_count"] == 2
        assert block["first_retrieved_at"] == "2026-12-01T00:00:00+00:00"
        assert block["retrievals"][0]["epss"]["score"] == 0.5
        assert block["retrievals"][0]["retrieved_at"] == (
            "2026-12-01T00:00:00+00:00"
        )
        assert block["latest"]["epss"]["score"] == 0.97

    def test_merge_keeps_an_unrecognised_legacy_block(self):
        finding = _cve_finding(evidence={"cve_id": "CVE-2021-44228", "threat_intel": {"legacy_note": "keep me"}})
        merged = merge_intel(finding, "CVE-2021-44228", _vuln(), retrieved_at="2026-12-05T00:00:00+00:00")
        block = merged["evidence"]["threat_intel"]
        assert block["legacy_note"] == "keep me"
        assert block["retrieval_count"] == 1

    def test_duplicate_retrieval_is_not_recorded_twice(self):
        payload = _vuln()
        finding = _cve_finding()
        merged = merge_intel(finding, "CVE-2021-44228", payload, retrieved_at="2026-12-05T00:00:00+00:00")
        again = merge_intel(merged, "CVE-2021-44228", payload, retrieved_at="2026-12-05T00:00:00+00:00")
        assert again["evidence"]["threat_intel"]["retrieval_count"] == 1

    def test_lookup_failure_leaves_findings_unchanged(self):
        finding = _cve_finding()
        finder = StubFinder(error=RuntimeError("network down"))
        outcome = enrich_findings([finding], enabled=True, finder=finder)
        assert outcome.findings == [finding]
        assert outcome.errors == ["lookup failed: network down"]
        assert "threat_intel" not in outcome.findings[0]["evidence"]

    def test_degraded_source_is_reported(self):
        finder = StubFinder(_report(_vuln(), status="failed"))
        outcome = enrich_findings([_cve_finding()], enabled=True, finder=finder)
        assert "nvd lookup failed" in outcome.errors

    def test_nothing_to_look_up_skips_the_finder(self):
        finder = StubFinder()
        outcome = enrich_findings(
            [{"type": "CUSTOM_TYPE", "evidence": {}}], enabled=True, finder=finder
        )
        assert finder.calls == []
        assert "No technology version or CVE identifier" in outcome.note


CVE_CONTRACT_ID = "cve-2021-44228-reproduction"
CVE_VERIFIER_ID = "finding_verifier"


def _verified(*, with_association: bool = True, **overrides) -> dict:
    evidence = {
        "proof_status": "reproduced",
        "contract_id": CVE_CONTRACT_ID,
        "verification_contract_id": CVE_CONTRACT_ID,
        "verifier_id": CVE_VERIFIER_ID,
        "verifier_version": "1.0",
        "proof_evidence_refs": ["request", "response"],
        "proof_control_refs": [],
        "cve_id": "CVE-2021-44228",
        "request": {"url": "https://example.test/search?q=%27"},
        "response": {"status": 200},
    }
    if with_association:
        # A generic reproduction plus a scanner-supplied CVE identifier is the
        # thing the gate must reject; only this verifier-written association
        # ties the current captured artifacts to that CVE-specific contract.
        evidence["cve_evidence"] = [
            {
                "cve_id": "CVE-2021-44228",
                "contract_id": CVE_CONTRACT_ID,
                "verifier_id": CVE_VERIFIER_ID,
                "verifier_version": "1.0",
                "generated_by": CVE_VERIFIER_ID,
                "evidence_refs": ["request", "response"],
            }
        ]
    evidence.update(overrides)
    return {
        "type": "SQL_INJECTION",
        "severity": "HIGH",
        "endpoint": "https://example.test/search",
        "source_tool": "finding_verifier",
        "evidence": evidence,
    }


class TestCveVerificationGate:
    """Only reproduced evidence for that specific CVE may verify it."""

    def test_unverified_cve_finding_cannot_be_verified(self):
        allowed, reason = cve_verification_allowed(_cve_finding(), "CVE-2021-44228")
        assert allowed is False
        assert "no reproduced evidence" in reason

    def test_reproduced_evidence_for_another_cve_does_not_verify(self):
        allowed, reason = cve_verification_allowed(
            _verified(cve_id="CVE-2023-1111"), "CVE-2021-44228"
        )
        assert allowed is False
        assert "not associated" in reason

    def test_reproduced_evidence_without_artifacts_does_not_verify(self):
        allowed, reason = cve_verification_allowed(
            _verified(request=None), "CVE-2021-44228"
        )
        assert allowed is False
        assert "missing captured artifacts" in reason

    def test_a_well_formed_association_still_needs_a_catalogued_contract(self):
        """Every textual check can pass and the claim is still unverified.

        ``_verified()`` names a contract Argus does not ship, which is what a
        fabricated row looks like. Until a catalogue contract actually describes
        a CVE-specific procedure, no association can verify that CVE.
        """
        allowed, reason = cve_verification_allowed(_verified(), "CVE-2021-44228")
        assert allowed is False
        assert "not in the verification catalogue" in reason

    def test_high_epss_and_kev_never_verify(self):
        finding = merge_intel(
            _cve_finding(),
            "CVE-2021-44228",
            _vuln(epss={"score": 0.99}, cisa_kev={"listed": True}),
            retrieved_at="2026-12-05T00:00:00+00:00",
        )
        allowed, _reason = cve_verification_allowed(finding, "CVE-2021-44228")
        assert allowed is False

    def test_non_cve_identifier_is_refused(self):
        allowed, reason = cve_verification_allowed(_verified(), "not-a-cve")
        assert allowed is False
        assert "not a CVE identifier" in reason


class TestCveEvidenceAssociation:
    """Evidence may verify only the CVE it is explicitly associated with."""

    def test_generic_reproduction_plus_scanner_cve_does_not_verify(self):
        allowed, reason = cve_verification_allowed(
            _verified(with_association=False), "CVE-2021-44228"
        )
        assert allowed is False
        assert "no explicit evidence-to-CVE association" in reason

    def test_association_naming_another_contract_does_not_verify(self):
        allowed, reason = cve_verification_allowed(
            _verified(
                cve_evidence=[
                    {
                        "cve_id": "CVE-2021-44228",
                        "contract_id": "lfi-path-traversal-file-inclusion",
                        "evidence_refs": ["request"],
                    }
                ]
            ),
            "CVE-2021-44228",
        )
        assert allowed is False
        assert "names contract" in reason

    def test_association_not_generated_by_the_verifier_does_not_verify(self):
        allowed, reason = cve_verification_allowed(
            _verified(
                cve_evidence=[
                    {
                        "cve_id": "CVE-2021-44228",
                        "contract_id": CVE_CONTRACT_ID,
                        "generated_by": "scanner",
                        "evidence_refs": ["request", "response"],
                    }
                ]
            ),
            "CVE-2021-44228",
        )
        assert allowed is False
        assert "not generated by the verifier" in reason

    def test_generic_contract_cannot_verify_a_cve(self):
        allowed, reason = cve_verification_allowed(
            _verified(
                contract_id="sql-injection-differential-response",
                verification_contract_id="sql-injection-differential-response",
                cve_evidence=[
                    {
                        "cve_id": "CVE-2021-44228",
                        "contract_id": "sql-injection-differential-response",
                        "verifier_id": CVE_VERIFIER_ID,
                        "generated_by": CVE_VERIFIER_ID,
                        "evidence_refs": ["request", "response"],
                    }
                ],
            ),
            "CVE-2021-44228",
        )
        assert allowed is False
        assert "not a CVE-specific" in reason

    def test_association_naming_uncaptured_evidence_does_not_verify(self):
        allowed, reason = cve_verification_allowed(
            _verified(
                proof_evidence_refs=["request", "raw_response"],
                cve_evidence=[
                    {
                        "cve_id": "CVE-2021-44228",
                        "contract_id": CVE_CONTRACT_ID,
                        "verifier_id": CVE_VERIFIER_ID,
                        "generated_by": CVE_VERIFIER_ID,
                        "evidence_refs": ["request", "raw_response"],
                    }
                ],
            ),
            "CVE-2021-44228",
        )
        assert allowed is False
        assert "was not captured: raw_response" in reason

    def test_association_can_be_keyed_by_cve(self):
        finding = _verified(
            cve_evidence={
                "CVE-2021-44228": {
                    "contract_id": CVE_CONTRACT_ID,
                    "verifier_id": CVE_VERIFIER_ID,
                    "verifier_version": "1.0",
                    "generated_by": CVE_VERIFIER_ID,
                    "evidence_refs": ["request", "response"],
                }
            }
        )
        assert cve_evidence_for(finding, "CVE-2021-44228")["contract_id"] == (
            CVE_CONTRACT_ID
        )
        allowed, reason = cve_verification_allowed(finding, "CVE-2021-44228")
        assert allowed is False
        assert "not in the verification catalogue" in reason

    def test_no_association_is_reported_as_absent(self):
        finding = _verified(with_association=False)
        assert cve_evidence_for(finding, "CVE-2021-44228") is None
        assert cve_evidence_for(_verified(), "CVE-2021-44228") is not None


class TestRefreshWindow:
    """Fresh intelligence is reused; a value change adds one history entry."""

    @staticmethod
    def _first(epss_score: float = 0.97) -> dict:
        """A first scan whose intelligence already holds every field."""
        return enrich_findings(
            [_cve_finding()],
            enabled=True,
            finder=StubFinder(
                _report(
                    _vuln(
                        epss={
                            "score": epss_score,
                            "percentile": 0.99,
                            "date": "2026-12-01",
                        }
                    )
                )
            ),
            now="2026-12-01T00:00:00+00:00",
        ).findings[0]

    def test_fresh_intelligence_is_not_looked_up_again(self):
        first = self._first()
        finder = StubFinder()
        outcome = enrich_findings(
            [first],
            enabled=True,
            finder=finder,
            now="2026-12-01T01:00:00+00:00",
        )
        assert finder.calls == []
        assert outcome.findings == [first]
        assert "already fresh" in outcome.note

    def test_stale_intelligence_is_refreshed(self):
        first = self._first()
        finder = StubFinder(_report(_vuln()))
        outcome = enrich_findings(
            [first],
            enabled=True,
            finder=finder,
            now="2026-12-05T00:00:00+00:00",
        )
        assert finder.calls
        assert outcome.enriched_findings == 1

    def test_unchanged_values_do_not_grow_the_history(self):
        first = self._first()
        second = enrich_findings(
            [first],
            enabled=True,
            finder=StubFinder(_report(_vuln())),
            now="2026-12-05T00:00:00+00:00",
        ).findings[0]
        block = second["evidence"]["threat_intel"]
        assert block["retrieval_count"] == 1
        assert block["first_retrieved_at"] == "2026-12-01T00:00:00+00:00"
        assert block["retrieved_at"] == "2026-12-05T00:00:00+00:00"

    def test_one_fresh_cve_does_not_hide_another_stale_cve(self):
        finding = _cve_finding(
            evidence={
                "cve_id": "CVE-2021-44228",
                "cve_ids": ["CVE-2021-44228", "CVE-2021-45046"],
            }
        )
        first = merge_intel(
            finding,
            "CVE-2021-44228",
            _vuln(cve_id="CVE-2021-44228"),
            retrieved_at="2026-12-01T00:00:00+00:00",
        )
        second = merge_intel(
            first,
            "CVE-2021-45046",
            _vuln(cve_id="CVE-2021-45046"),
            retrieved_at="2026-12-05T00:00:00+00:00",
        )
        now = datetime.fromisoformat("2026-12-05T12:00:00+00:00")

        assert intel_is_fresh(second, now=now, refresh_after_s=86400) is False
        assert (
            intel_is_fresh(
                second,
                now=now,
                refresh_after_s=86400,
                cve_id="CVE-2021-45046",
            )
            is True
        )

    def test_explicit_window_can_force_a_refresh(self):
        first = self._first()
        finder = StubFinder(_report(_vuln()))
        outcome = enrich_findings(
            [first],
            enabled=True,
            finder=finder,
            now="2026-12-01T00:00:01+00:00",
            refresh_after_s=0,
        )
        assert finder.calls
        assert outcome.enriched_findings == 1

    @pytest.mark.parametrize(
        "overrides",
        [
            {"epss": {"score": 0.97, "percentile": 0.995, "date": "2026-12-01"}},
            {"epss": {"score": 0.97, "percentile": 0.99, "date": "2026-12-04"}},
            {
                "cisa_kev": {
                    "listed": True,
                    "date_added": "2021-12-11",
                    "due_date": "2021-12-24",
                }
            },
            {
                "cisa_kev": {
                    "listed": True,
                    "date_added": "2021-12-10",
                    "due_date": "2021-12-27",
                }
            },
            {
                "cvss": {
                    "version": "4.0",
                    "score": 10.0,
                    "severity": "CRITICAL",
                    "vector": "AV:N",
                }
            },
            {
                "cvss": {
                    "version": "3.1",
                    "score": 10.0,
                    "severity": "CRITICAL",
                    "vector": "AV:N/AC:L",
                }
            },
            {
                "cvss": {
                    "version": "3.1",
                    "score": 10.0,
                    "severity": "HIGH",
                    "vector": "AV:N",
                }
            },
            {"sources": ["nvd", "epss"]},
        ],
    )
    def test_each_material_field_change_adds_history(self, overrides):
        """A changed EPSS/KEV/CVSS/source value is a new retrieval."""
        first = self._first()
        second = enrich_findings(
            [first],
            enabled=True,
            finder=StubFinder(_report(_vuln(**overrides))),
            now="2026-12-05T00:00:00+00:00",
        ).findings[0]

        block = second["evidence"]["threat_intel"]
        assert block["retrieval_count"] == 2
        assert block["first_retrieved_at"] == "2026-12-01T00:00:00+00:00"
        assert len(block["retrievals"]) == 2


class TestProductDerivedCves:
    """A product-derived CVE belongs only to the finding that matched it."""

    @staticmethod
    def _report_with_product() -> dict:
        return _report(
            _vuln(),
            discovered=[
                {
                    "product": "log4j",
                    "detected_version": "2.14.1",
                    "cve_ids": ["CVE-2021-44228"],
                }
            ],
        )

    def test_technology_finding_gets_its_product_cve(self):
        finding = _technology_finding("httpx", {"technologies": ["log4j:2.14.1"]})
        outcome = enrich_findings(
            [finding], enabled=True, finder=StubFinder(self._report_with_product())
        )

        block = outcome.findings[0]["evidence"]["threat_intel"]
        assert block["cve_id"] == "CVE-2021-44228"
        # This report shape lists the CVE against the exact product/version but
        # carries no per-product applicability, so the finding gets the
        # association without a claim it cannot support.
        assert block["applicability"] == "unknown"
        assert block["applicability_basis"] == "legacy_product_listing"
        assert block["registry_applicability"] == "confirmed_version_match"
        assert block["latest"]["matched_product"] == "log4j"
        assert block["latest"]["matched_version"] == "2.14.1"
        assert "cve_id" not in finding["evidence"]

    def test_product_cve_is_not_widened_to_an_unrelated_finding(self):
        log4j = _technology_finding("httpx", {"technologies": ["log4j:2.14.1"]})
        nginx = _technology_finding("whatweb", {"plugins": {"nginx": "1.18.0"}})
        outcome = enrich_findings(
            [log4j, nginx], enabled=True, finder=StubFinder(self._report_with_product())
        )

        assert "threat_intel" in outcome.findings[0]["evidence"]
        assert "threat_intel" not in outcome.findings[1]["evidence"]
        assert [entry["finding_index"] for entry in outcome.applied] == [0]

    def test_explicit_cve_identifier_still_owns_its_intelligence(self):
        """An older report shape without per-product matches keeps working."""
        finding = _cve_finding()
        outcome = enrich_findings(
            [finding], enabled=True, finder=StubFinder(_report(_vuln()))
        )
        block = outcome.findings[0]["evidence"]["threat_intel"]
        assert block["cve_id"] == "CVE-2021-44228"

    def test_product_with_no_returned_record_is_left_alone(self):
        finding = _technology_finding("httpx", {"technologies": ["nginx:1.18.0"]})
        outcome = enrich_findings(
            [finding], enabled=True, finder=StubFinder(self._report_with_product())
        )
        assert "threat_intel" not in outcome.findings[0]["evidence"]

    @staticmethod
    def _version_report() -> dict:
        return _report(
            _vuln(),
            discovered=[
                {
                    "product": "log4j",
                    "detected_version": "2.14.1",
                    "cve_ids": ["CVE-2021-44228"],
                    "cve_matches": [
                        {
                            "cve_id": "CVE-2021-44228",
                            "product": "log4j",
                            "version": "2.14.1",
                            "applicability": "confirmed_version_match",
                            "affected_versions": ["versionEndExcluding=2.15.0"],
                        }
                    ],
                },
                {
                    "product": "log4j",
                    "detected_version": "2.17.0",
                    "cve_ids": [],
                    "cve_matches": [
                        {
                            "cve_id": "CVE-2021-44228",
                            "product": "log4j",
                            "version": "2.17.0",
                            "applicability": "not_applicable",
                            "affected_versions": ["versionEndExcluding=2.15.0"],
                        }
                    ],
                },
            ],
        )

    def test_only_the_affected_version_gets_the_product_cve(self):
        affected = _technology_finding("httpx", {"technologies": ["log4j:2.14.1"]})
        fixed = _technology_finding("httpx", {"technologies": ["log4j:2.17.0"]})
        outcome = enrich_findings(
            [affected, fixed],
            enabled=True,
            finder=StubFinder(self._version_report()),
        )

        assert "threat_intel" in outcome.findings[0]["evidence"]
        assert "threat_intel" not in outcome.findings[1]["evidence"]
        assert [entry["finding_index"] for entry in outcome.applied] == [0]

    def test_per_product_evidence_prevents_an_asset_fallback(self):
        fixed = _technology_finding("httpx", {"technologies": ["log4j:2.17.0"]})
        report = self._version_report()
        report["vulnerabilities"][0]["asset"] = "log4j"
        report["vulnerabilities"][0]["applicability"] = "confirmed_version_match"
        outcome = enrich_findings(
            [fixed], enabled=True, finder=StubFinder(report)
        )

        assert "threat_intel" not in outcome.findings[0]["evidence"]

    def test_two_products_keep_different_applicability_for_one_cve(self):
        log4j = _technology_finding("httpx", {"technologies": ["log4j:2.14.1"]})
        nginx = _technology_finding("httpx", {"technologies": ["nginx:1.18.0"]})
        report = _report(
            _vuln(),
            discovered=[
                {
                    "product": "log4j",
                    "detected_version": "2.14.1",
                    "cve_ids": ["CVE-2021-44228"],
                    "cve_matches": [
                        {
                            "cve_id": "CVE-2021-44228",
                            "product": "log4j",
                            "version": "2.14.1",
                            "applicability": "confirmed_version_match",
                            "affected_versions": [],
                        }
                    ],
                },
                {
                    "product": "nginx",
                    "detected_version": "1.18.0",
                    "cve_ids": [],
                    "cve_matches": [
                        {
                            "cve_id": "CVE-2021-44228",
                            "product": "nginx",
                            "version": "1.18.0",
                            "applicability": "not_applicable",
                            "affected_versions": [],
                        }
                    ],
                },
            ],
        )
        outcome = enrich_findings(
            [log4j, nginx], enabled=True, finder=StubFinder(report)
        )

        assert "threat_intel" in outcome.findings[0]["evidence"]
        assert "threat_intel" not in outcome.findings[1]["evidence"]

    def test_an_unknown_applicability_is_not_a_positive_match(self):
        finding = _technology_finding("httpx", {"technologies": ["log4j:2.14.1"]})
        report = _report(
            _vuln(applicability="unknown"),
            discovered=[
                {
                    "product": "log4j",
                    "detected_version": "2.14.1",
                    "cve_ids": [],
                    "cve_matches": [
                        {
                            "cve_id": "CVE-2021-44228",
                            "product": "log4j",
                            "version": "2.14.1",
                            "applicability": "unknown",
                            "affected_versions": [],
                        }
                    ],
                }
            ],
        )
        outcome = enrich_findings(
            [finding], enabled=True, finder=StubFinder(report)
        )

        assert "threat_intel" not in outcome.findings[0]["evidence"]

    def test_an_asset_name_alone_never_assigns_a_cve(self):
        """A product name cannot say which version is affected.

        A legacy report shape carries only the best match's ``asset`` name. That
        used to attach the CVE to every finding for the same product, including
        a fixed release. Ownership now needs the exact per-product match or an
        explicit CVE identifier on the finding, so nothing is attached here.
        """
        affected = _technology_finding("httpx", {"technologies": ["log4j:2.14.1"]})
        fixed = _technology_finding("httpx", {"technologies": ["log4j:2.17.0"]})
        report = _report(
            _vuln(
                asset="log4j",
                affected_versions=["versionEndExcluding=2.15.0"],
            ),
            discovered=[{"product": "log4j", "detected_version": "2.17.0"}],
        )

        outcome = enrich_findings(
            [affected, fixed], enabled=True, finder=StubFinder(report)
        )

        assert outcome.applied == []
        assert "threat_intel" not in outcome.findings[0]["evidence"]
        assert "threat_intel" not in outcome.findings[1]["evidence"]

    @staticmethod
    def _two_product_report(
        *, second_applicability: str = "potential",
        second_version: str = "1.18.0",
    ) -> dict:
        """One CVE matched by two products with deliberately different strength."""
        return _report(
            # The finder publishes only the best applicability for the CVE.
            _vuln(
                applicability="confirmed_version_match",
                affected_versions=["versionEndExcluding=2.15.0"],
            ),
            discovered=[
                {
                    "product": "log4j",
                    "detected_version": "2.14.1",
                    "cve_ids": ["CVE-2021-44228"],
                    "cve_matches": [
                        {
                            "cve_id": "CVE-2021-44228",
                            "product": "log4j",
                            "version": "2.14.1",
                            "applicability": "confirmed_version_match",
                            "affected_versions": ["versionEndExcluding=2.15.0"],
                        }
                    ],
                },
                {
                    "product": "nginx",
                    "detected_version": second_version,
                    "cve_ids": ["CVE-2021-44228"],
                    "cve_matches": [
                        {
                            "cve_id": "CVE-2021-44228",
                            "product": "nginx",
                            "version": second_version,
                            "applicability": second_applicability,
                            "affected_versions": ["versionStartIncluding=1.18.0"],
                        }
                    ],
                },
            ],
        )

    def test_each_product_keeps_its_own_applicability_for_one_cve(self):
        """A CVE matched by two products is not confirmed for both."""
        log4j = _technology_finding("httpx", {"technologies": ["log4j:2.14.1"]})
        nginx = _technology_finding("whatweb", {"plugins": {"nginx": "1.18.0"}})
        outcome = enrich_findings(
            [log4j, nginx],
            enabled=True,
            finder=StubFinder(self._two_product_report()),
            now="2026-12-01T00:00:00+00:00",
        )

        confirmed = outcome.findings[0]["evidence"]["threat_intel"]
        potential = outcome.findings[1]["evidence"]["threat_intel"]
        assert confirmed["applicability"] == "confirmed_version_match"
        assert potential["applicability"] == "potential"
        assert confirmed["latest"]["matched_product"] == "log4j"
        assert potential["latest"]["matched_product"] == "nginx"
        assert confirmed["affected_versions"] == ["versionEndExcluding=2.15.0"]
        assert potential["affected_versions"] == ["versionStartIncluding=1.18.0"]
        # Both still see the CVE's own best match, clearly separated.
        assert confirmed["registry_applicability"] == "confirmed_version_match"
        assert potential["registry_applicability"] == "confirmed_version_match"
        assert {entry["applicability"] for entry in outcome.applied} == {
            "confirmed_version_match",
            "potential",
        }

    def test_refreshing_one_product_does_not_change_another(self):
        log4j = _technology_finding("httpx", {"technologies": ["log4j:2.14.1"]})
        nginx = _technology_finding("whatweb", {"plugins": {"nginx": "1.18.0"}})
        first = enrich_findings(
            [log4j, nginx],
            enabled=True,
            finder=StubFinder(self._two_product_report()),
            now="2026-12-01T00:00:00+00:00",
        ).findings
        nginx_before = copy.deepcopy(first[1]["evidence"]["threat_intel"])

        # Refresh only the confirmed finding, after the window.
        refreshed_log4j = enrich_findings(
            [first[0]],
            enabled=True,
            finder=StubFinder(self._two_product_report()),
            now="2026-12-05T00:00:00+00:00",
            refresh_after_s=0,
        ).findings[0]

        assert (
            refreshed_log4j["evidence"]["threat_intel"]["latest"]["retrieved_at"]
            == "2026-12-05T00:00:00+00:00"
        )
        # The other product's record was never in the refresh, so neither its
        # applicability, its history nor its timestamps moved.
        assert first[1]["evidence"]["threat_intel"] == nginx_before
        assert nginx_before["applicability"] == "potential"
        assert nginx_before["retrieval_count"] == 1
        assert nginx_before["retrieved_at"] == "2026-12-01T00:00:00+00:00"

        # Re-reading both inside the refresh window must not touch either
        # record, so the second product keeps exactly what it had.
        merged = enrich_findings(
            [refreshed_log4j, first[1]],
            enabled=True,
            finder=StubFinder(self._two_product_report()),
            now="2026-12-05T00:00:00+00:00",
            refresh_after_s=10 * 86400,
        )
        assert merged.findings[1]["evidence"]["threat_intel"] == nginx_before
        assert merged.findings[0]["evidence"]["threat_intel"]["applicability"] == (
            "confirmed_version_match"
        )
        assert merged.applied == []

    def test_a_global_best_match_cannot_promote_another_product(self):
        """The finder's confirmed match belongs to log4j, not to nginx.

        nginx's own match is a weak ``potential``; copying the CVE's global
        best applicability onto it would claim a confirmed version match that
        nginx never produced.
        """
        nginx = _technology_finding("whatweb", {"plugins": {"nginx": "1.18.0"}})
        report = self._two_product_report()
        report["discovered_products"] = report["discovered_products"][1:]
        report["vulnerabilities"][0]["applicability"] = "confirmed_version_match"

        outcome = enrich_findings(
            [nginx], enabled=True, finder=StubFinder(report)
        )

        block = outcome.findings[0]["evidence"]["threat_intel"]
        assert block["applicability"] == "potential"
        assert block["match_confidence"] == 0.5
        assert block["registry_applicability"] == "confirmed_version_match"

    def test_two_cves_survive_a_single_cve_refresh(self):
        finding = _cve_finding(
            evidence={
                "cve_id": "CVE-2021-44228",
                "cve_ids": ["CVE-2021-44228", "CVE-2021-45046"],
            }
        )
        first = enrich_findings(
            [finding],
            enabled=True,
            finder=StubFinder(
                _report(
                    _vuln(cve_id="CVE-2021-44228"),
                    _vuln(cve_id="CVE-2021-45046", epss={"score": 0.4}),
                )
            ),
            now="2026-12-01T00:00:00+00:00",
        ).findings[0]
        block = first["evidence"]["threat_intel"]
        assert set(block["cves"]) == {"CVE-2021-44228", "CVE-2021-45046"}

        refreshed = enrich_findings(
            [first],
            enabled=True,
            finder=StubFinder(
                _report(_vuln(cve_id="CVE-2021-44228", epss={"score": 0.5}))
            ),
            now="2026-12-05T00:00:00+00:00",
        ).findings[0]

        records = refreshed["evidence"]["threat_intel"]["cves"]
        assert set(records) == {"CVE-2021-44228", "CVE-2021-45046"}
        # The untouched CVE keeps its own latest record, its history and its
        # retrieval time; only the refreshed CVE moved.
        untouched = records["CVE-2021-45046"]
        assert untouched["latest"]["epss"]["score"] == 0.4
        assert untouched["retrieval_count"] == 1
        assert untouched["retrieved_at"] == "2026-12-01T00:00:00+00:00"
        assert untouched["first_retrieved_at"] == "2026-12-01T00:00:00+00:00"
        assert records["CVE-2021-44228"]["retrieved_at"] == "2026-12-05T00:00:00+00:00"
        assert records["CVE-2021-44228"]["retrieval_count"] == 2
        assert records["CVE-2021-45046"]["retrieval_count"] == 1
        assert records["CVE-2021-44228"]["retrieval_count"] == 2


class TestBlockMerge:
    """The persistence transaction merges stored and incoming blocks."""

    @staticmethod
    def _enriched(epss_score: float = 0.97, retrieved_at: str = "2026-12-01T00:00:00+00:00") -> dict:
        return merge_intel(
            _cve_finding(),
            "CVE-2021-44228",
            _vuln(epss={"score": epss_score, "percentile": 0.99, "date": "2026-12-01"}),
            retrieved_at=retrieved_at,
        )["evidence"]["threat_intel"]

    def test_reemission_without_intel_keeps_the_stored_block(self):
        stored = self._enriched()
        assert merge_blocks(stored, None) == stored
        assert merge_blocks(stored, {}) == stored

    def test_changed_refresh_appends_to_the_stored_history(self):
        stored = self._enriched()
        incoming = self._enriched(
            epss_score=0.5, retrieved_at="2026-12-05T00:00:00+00:00"
        )
        merged = merge_blocks(stored, incoming)

        assert merged["retrieval_count"] == 2
        assert merged["first_retrieved_at"] == "2026-12-01T00:00:00+00:00"
        assert merged["retrievals"][0]["epss"]["score"] == 0.97
        assert merged["latest"]["epss"]["score"] == 0.5
        assert merged["latest"]["retrieved_at"] == "2026-12-05T00:00:00+00:00"

    def test_empty_stored_block_becomes_the_incoming_block(self):
        incoming = self._enriched()
        assert merge_blocks(None, incoming) == incoming

    def test_disabled_enrichment_keeps_existing_intelligence(self, monkeypatch):
        monkeypatch.setenv(ENRICHMENT_ENV, "0")
        finding = merge_intel(
            _cve_finding(),
            "CVE-2021-44228",
            _vuln(),
            retrieved_at="2026-12-01T00:00:00+00:00",
        )
        outcome = enrich_findings([finding])
        assert outcome.enabled is False
        assert outcome.findings == [finding]
