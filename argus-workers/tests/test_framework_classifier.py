"""Framework-grounded finding classification tests.

Severity must follow the CVSS v3.1 qualitative rating scale (FIRST) and
classification must use MITRE CWE and OWASP Top 10 2021 mappings.
"""

from __future__ import annotations

import pytest

from tools.framework_classifier import (
    classify_finding,
    cvss_rating,
    enrich_finding_classification,
    score_cvss31_vector,
)


@pytest.mark.parametrize(
    "score,expected",
    [
        (0.0, "INFO"),
        (0.1, "LOW"),
        (3.9, "LOW"),
        (4.0, "MEDIUM"),
        (6.9, "MEDIUM"),
        (7.0, "HIGH"),
        (8.9, "HIGH"),
        (9.0, "CRITICAL"),
        (10.0, "CRITICAL"),
    ],
)
def test_cvss_qualitative_rating_bands(score, expected):
    assert cvss_rating(score) == expected


def test_cvss31_vector_scoring_matches_first_formula():
    # AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H is the canonical 9.8 vector.
    assert score_cvss31_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    # XSS classic vector: 6.1 (Medium).
    assert score_cvss31_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert score_cvss31_vector("not-a-vector") is None


def test_explicit_nvd_score_wins_and_sets_severity():
    finding = {
        "type": "XSS",
        "severity": "LOW",
        "cve": "CVE-2024-0001",
        "cvss_score": 8.1,
    }
    result = enrich_finding_classification(finding)
    assert result["severity"] == "HIGH"
    assert result["cvss_score"] == 8.1
    assert result["severity_source"] == "nvd_cvss"


def test_type_reference_score_derives_severity_and_cwe_owasp():
    finding = {"type": "SQLI", "severity": "LOW"}
    classified = classify_finding(finding)
    assert classified["type"] == "SQL_INJECTION"
    assert classified["severity"] == "CRITICAL"
    assert classified["cvss_score"] == 9.8
    assert classified["cwe_id"] == "CWE-89"
    assert classified["owasp_category"] == "A03:2021-Injection"
    assert classified["severity_source"] == "cvss_v3.1_reference_type"
    assert classified["cvss_reference"] is True
    result = enrich_finding_classification(finding)
    assert result["severity"] == "CRITICAL"
    assert result["cwe_id"] == "CWE-89"
    assert result["cvss_score"] == 9.8
    assert result["severity_source"] == "cvss_v3.1_reference_type"


def test_cwe_fallback_used_when_type_has_no_reference_score():
    finding = {
        "type": "CUSTOM_WEAKNESS",
        "severity": "LOW",
        "cwe_id": "CWE-502",
    }
    result = enrich_finding_classification(finding)
    assert result["severity"] == "CRITICAL"  # CWE-502 reference score 9.8
    assert result["severity_source"] == "cvss_v3.1_reference_cwe"


def test_unknown_type_keeps_reported_severity_without_fabricating_cvss():
    finding = {"type": "CUSTOM_UNKNOWN_CHECK", "severity": "MEDIUM"}
    result = enrich_finding_classification(finding)
    assert result["severity"] == "MEDIUM"
    assert result["severity_source"] == "reported"
    assert result.get("cvss_score") is None


def test_explicit_cwe_and_owasp_are_preserved():
    finding = {
        "type": "XSS",
        "severity": "HIGH",
        "cwe_id": "CWE-80",
        "owasp_category": "A03:2021-Injection",
    }
    result = enrich_finding_classification(finding)
    assert result["cwe_id"] == "CWE-80"
    assert result["owasp_category"] == "A03:2021-Injection"
    # XSS reference 6.1 -> MEDIUM supersedes the reported HIGH label.
    assert result["severity"] == "MEDIUM"
