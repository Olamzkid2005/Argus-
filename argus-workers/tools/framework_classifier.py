"""Framework-grounded finding classification and severity.

Finding severity is not a free-form guess.  This module derives it from
published, widely used frameworks:

* **CVSS v3.1 (FIRST)** — the qualitative rating scale and the base-score
  equation for CVSS:3.1 vectors:
  https://www.first.org/cvss/specification-document
  Critical 9.0-10.0, High 7.0-8.9, Medium 4.0-6.9, Low 0.1-3.9, None 0.0.
* **MITRE CWE** — weakness identifiers and the CWE Top 25 mapping used to
  classify a finding when a scanner does not name its CWE.  The reference
  scores for common CWEs are typical CVSS v3.1 base scores observed in NVD
  for that weakness class; they are a fallback only and are marked as
  reference values.
* **OWASP Top 10 (2021)** — category mapping for each finding type.

When a finding supplies a real CVSS score or vector (for example from NVD),
that value wins.  Otherwise a CVSS v3.1 reference base score for the finding
type/CWE is used and the severity is the CVSS qualitative rating for that
score.  The classifier records ``severity_source`` and
``severity_framework`` so every consumer can tell where a severity came from.
An unclassifiable finding keeps its reported severity and is marked
``severity_source="reported"`` instead of inventing one.
"""

from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any

from cvss_calculator import TYPE_BASE_SCORES

SEVERITY_FRAMEWORK = "CVSS v3.1 (FIRST) + MITRE CWE + OWASP Top 10 2021"

#: FIRST CVSS v3.1 qualitative rating scale (section 5).
CVSS_RATING_BANDS: tuple[tuple[str, float, float], ...] = (
    ("CRITICAL", 9.0, 10.0),
    ("HIGH", 7.0, 8.9),
    ("MEDIUM", 4.0, 6.9),
    ("LOW", 0.1, 3.9),
)

#: MITRE CWE Top 25 weaknesses and common classes with a reference CVSS v3.1
#: base score (the typical NVD base score for that weakness class).  Used only
#: when neither an explicit CVSS value nor a type base score exists.
CWE_REFERENCE_CVSS: dict[str, float] = {
    "CWE-79": 6.1,    # Cross-site Scripting
    "CWE-89": 9.8,    # SQL Injection
    "CWE-78": 9.8,    # OS Command Injection
    "CWE-94": 9.8,    # Code Injection
    "CWE-22": 7.5,    # Path Traversal
    "CWE-352": 6.5,   # Cross-Site Request Forgery
    "CWE-434": 8.8,   # Unrestricted Upload of File with Dangerous Type
    "CWE-862": 8.1,   # Missing Authorization
    "CWE-863": 8.8,   # Incorrect Authorization
    "CWE-287": 9.8,   # Improper Authentication
    "CWE-306": 9.8,   # Missing Authentication for Critical Function
    "CWE-798": 9.8,   # Use of Hard-coded Credentials
    "CWE-918": 9.3,   # Server-Side Request Forgery
    "CWE-611": 8.2,   # Improper Restriction of XML External Entity Reference
    "CWE-502": 9.8,   # Deserialization of Untrusted Data
    "CWE-1321": 9.8,  # Prototype Pollution
    "CWE-416": 9.8,   # Use After Free
    "CWE-787": 9.8,   # Out-of-bounds Write
    "CWE-125": 7.5,   # Out-of-bounds Read
    "CWE-20": 7.5,    # Improper Input Validation
    "CWE-200": 5.3,   # Exposure of Sensitive Information
    "CWE-269": 8.8,   # Improper Privilege Management
    "CWE-276": 7.8,   # Incorrect Default Permissions
    "CWE-732": 7.8,   # Incorrect Permission Assignment for Critical Resource
    "CWE-639": 6.5,   # Authorization Bypass Through User-Controlled Key (IDOR)
    "CWE-444": 8.8,   # Inconsistent Interpretation of HTTP Requests (Smuggling)
    "CWE-327": 5.9,   # Use of a Broken or Risky Cryptographic Algorithm
    "CWE-295": 7.5,   # Improper Certificate Validation
    "CWE-601": 6.1,   # URL Redirection to Untrusted Site
    "CWE-693": 3.7,   # Protection Mechanism Failure
    "CWE-16": 5.3,    # Configuration
    "CWE-770": 5.3,   # Allocation of Resources Without Limits or Throttling
    "CWE-117": 5.3,   # Improper Output Neutralization for Logs
    "CWE-362": 6.5,   # Race Condition
    "CWE-915": 6.5,   # Mass Assignment
    "CWE-400": 5.3,   # Uncontrolled Resource Consumption
}

#: Scanner-emitted aliases → canonical vulnerability type.
TYPE_ALIASES: dict[str, str] = {
    "SQLI": "SQL_INJECTION",
    "BLIND_SQLI": "SQL_INJECTION",
    "TIME_BASED_SQLI": "SQL_INJECTION",
    "ERROR_SQLI": "SQL_INJECTION",
    "REFLECTED_XSS": "XSS",
    "STORED_XSS": "XSS",
    "DOM_XSS": "XSS",
    "DOM_BASED_XSS": "XSS",
    "BLIND_XSS": "XSS",
    "POST_REFLECTED_XSS": "XSS",
    "RCE": "REMOTE_CODE_EXECUTION",
    "LFI": "PATH_TRAVERSAL",
    "DIRECTORY_TRAVERSAL": "PATH_TRAVERSAL",
    "XXE": "XML_EXTERNAL_ENTITY",
    "BOLA": "IDOR",
    "API_BOLA": "IDOR",
    "BROKEN_ACCESS_CONTROL": "IDOR",
    "BROKEN_AUTHENTICATION": "AUTH_BYPASS",
    "MISSING_AUTH": "AUTH_BYPASS",
    "MISSING_AUTHENTICATION": "AUTH_BYPASS",
    "PRIVILEGE_ESCALATION": "AUTH_BYPASS",
    "INSECURE_CORS": "CORS_MISCONFIGURATION",
    "WILDCARD_CORS": "CORS_MISCONFIGURATION",
    "WILDCARD_CORS_API": "CORS_MISCONFIGURATION",
    "REFLECTED_ORIGIN_CORS": "CORS_MISCONFIGURATION",
    "NULL_ORIGIN_CORS": "CORS_MISCONFIGURATION",
    "SSL_CERTIFICATE_ERROR": "TLS_CERTIFICATE",
    "WEAK_SSL": "TLS_CERTIFICATE",
    "WEAK_TLS": "TLS_CERTIFICATE",
    "DEPRECATED_TLS": "TLS_CERTIFICATE",
    "INFO_DISCLOSURE": "INFORMATION_DISCLOSURE",
    "INFO_LEAKAGE": "INFORMATION_DISCLOSURE",
    "SENSITIVE_DATA_EXPOSURE": "INFORMATION_DISCLOSURE",
    "EXPOSED_ENV_FILE": "EXPOSED_SECRET",
    "EXPOSED_PRIVATE_KEY": "EXPOSED_SECRET",
    "EXPOSED_CONFIG_SECRET": "EXPOSED_SECRET",
    "SECRET_LEAK": "EXPOSED_SECRET",
    "HARDCODED_CREDENTIAL": "COMMITTED_SECRET",
    "SSTI": "SERVER_SIDE_TEMPLATE_INJECTION",
    "UNVALIDATED_REDIRECT": "OPEN_REDIRECT",
    "HTTP_REQUEST_SMUGGLING_CL_TE": "HTTP_REQUEST_SMUGGLING",
    "HTTP_REQUEST_SMUGGLING_TE_CL": "HTTP_REQUEST_SMUGGLING",
    "HTTP_REQUEST_SMUGGLING_TE_TE": "HTTP_REQUEST_SMUGGLING",
    "TIME_BASED_SQL_INJECTION": "SQL_INJECTION",
    "UNRESTRICTED_FILE_UPLOAD": "FILE_UPLOAD_VULNERABILITY",
    "FILE_UPLOAD": "FILE_UPLOAD_VULNERABILITY",
}

#: Built-in type → (OWASP 2021, CWE) fallback.  The YAML mapping file can
#: extend/override this table at import time.
_FALLBACK_TYPE_CLASSIFICATION: dict[str, dict[str, str]] = {
    "SQL_INJECTION": {"owasp_category": "A03:2021-Injection", "cwe_id": "CWE-89"},
    "XSS": {"owasp_category": "A03:2021-Injection", "cwe_id": "CWE-79"},
    "COMMAND_INJECTION": {"owasp_category": "A03:2021-Injection", "cwe_id": "CWE-78"},
    "REMOTE_CODE_EXECUTION": {"owasp_category": "A03:2021-Injection", "cwe_id": "CWE-78"},
    "CODE_INJECTION": {"owasp_category": "A03:2021-Injection", "cwe_id": "CWE-94"},
    "SERVER_SIDE_TEMPLATE_INJECTION": {"owasp_category": "A03:2021-Injection", "cwe_id": "CWE-94"},
    "XML_EXTERNAL_ENTITY": {"owasp_category": "A05:2021-Security Misconfiguration", "cwe_id": "CWE-611"},
    "SSRF": {"owasp_category": "A10:2021-Server-Side Request Forgery", "cwe_id": "CWE-918"},
    "IDOR": {"owasp_category": "A01:2021-Broken Access Control", "cwe_id": "CWE-639"},
    "PATH_TRAVERSAL": {"owasp_category": "A01:2021-Broken Access Control", "cwe_id": "CWE-22"},
    "AUTH_BYPASS": {"owasp_category": "A07:2021-Identification and Authentication Failures", "cwe_id": "CWE-287"},
    "CSRF": {"owasp_category": "A01:2021-Broken Access Control", "cwe_id": "CWE-352"},
    "OPEN_REDIRECT": {"owasp_category": "A01:2021-Broken Access Control", "cwe_id": "CWE-601"},
    "FILE_UPLOAD_VULNERABILITY": {"owasp_category": "A04:2021-Insecure Design", "cwe_id": "CWE-434"},
    "INSECURE_DESERIALIZATION": {"owasp_category": "A08:2021-Software and Data Integrity Failures", "cwe_id": "CWE-502"},
    "PROTOTYPE_POLLUTION": {"owasp_category": "A08:2021-Software and Data Integrity Failures", "cwe_id": "CWE-1321"},
    "COMMITTED_SECRET": {"owasp_category": "A07:2021-Identification and Authentication Failures", "cwe_id": "CWE-798"},
    "EXPOSED_SECRET": {"owasp_category": "A07:2021-Identification and Authentication Failures", "cwe_id": "CWE-798"},
    "HARDCODED_CREDENTIAL": {"owasp_category": "A07:2021-Identification and Authentication Failures", "cwe_id": "CWE-798"},
    "WEAK_CRYPTO": {"owasp_category": "A02:2021-Cryptographic Failures", "cwe_id": "CWE-327"},
    "WEAK_CRYPTOGRAPHY": {"owasp_category": "A02:2021-Cryptographic Failures", "cwe_id": "CWE-327"},
    "TLS_CERTIFICATE": {"owasp_category": "A02:2021-Cryptographic Failures", "cwe_id": "CWE-295"},
    "CLEARTEXT_TRANSMISSION": {"owasp_category": "A02:2021-Cryptographic Failures", "cwe_id": "CWE-319"},
    "SECURITY_MISCONFIGURATION": {"owasp_category": "A05:2021-Security Misconfiguration", "cwe_id": "CWE-16"},
    "MISCONFIGURATION": {"owasp_category": "A05:2021-Security Misconfiguration", "cwe_id": "CWE-16"},
    "MISSING_SECURITY_HEADERS": {"owasp_category": "A05:2021-Security Misconfiguration", "cwe_id": "CWE-693"},
    "MISSING_CSP": {"owasp_category": "A05:2021-Security Misconfiguration", "cwe_id": "CWE-693"},
    "CORS_MISCONFIGURATION": {"owasp_category": "A05:2021-Security Misconfiguration", "cwe_id": "CWE-942"},
    "INSECURE_COOKIE": {"owasp_category": "A05:2021-Security Misconfiguration", "cwe_id": "CWE-614"},
    "HTTP_REQUEST_SMUGGLING": {"owasp_category": "A05:2021-Security Misconfiguration", "cwe_id": "CWE-444"},
    "HOST_HEADER_INJECTION": {"owasp_category": "A03:2021-Injection", "cwe_id": "CWE-644"},
    "CACHE_POISONING": {"owasp_category": "A05:2021-Security Misconfiguration", "cwe_id": "CWE-444"},
    "MASS_ASSIGNMENT": {"owasp_category": "A01:2021-Broken Access Control", "cwe_id": "CWE-915"},
    "PRIVILEGE_ESCALATION": {"owasp_category": "A01:2021-Broken Access Control", "cwe_id": "CWE-269"},
    "INFORMATION_DISCLOSURE": {"owasp_category": "A01:2021-Broken Access Control", "cwe_id": "CWE-200"},
    "SENSITIVE_INFO_DISCLOSURE": {"owasp_category": "A01:2021-Broken Access Control", "cwe_id": "CWE-200"},
    "DEPENDENCY_VULNERABILITY": {"owasp_category": "A06:2021-Vulnerable and Outdated Components", "cwe_id": "CWE-1104"},
    "VULNERABLE_DEPENDENCY": {"owasp_category": "A06:2021-Vulnerable and Outdated Components", "cwe_id": "CWE-1104"},
    "OUTDATED_DEPENDENCY": {"owasp_category": "A06:2021-Vulnerable and Outdated Components", "cwe_id": "CWE-1104"},
    "MISSING_AUTHORIZATION": {"owasp_category": "A01:2021-Broken Access Control", "cwe_id": "CWE-862"},
    "INCORRECT_AUTHORIZATION": {"owasp_category": "A01:2021-Broken Access Control", "cwe_id": "CWE-863"},
    "RATE_LIMIT_MISSING": {"owasp_category": "A04:2021-Insecure Design", "cwe_id": "CWE-770"},
    "MISSING_RATE_LIMITING": {"owasp_category": "A04:2021-Insecure Design", "cwe_id": "CWE-770"},
    "LOG_FORGING": {"owasp_category": "A09:2021-Security Logging and Monitoring Failures", "cwe_id": "CWE-117"},
    "RACE_CONDITION": {"owasp_category": "A04:2021-Insecure Design", "cwe_id": "CWE-362"},
    "JWT_NONE_ALGORITHM": {"owasp_category": "A07:2021-Identification and Authentication Failures", "cwe_id": "CWE-347"},
    "JWT_ALGORITHM_CONFUSION": {"owasp_category": "A07:2021-Identification and Authentication Failures", "cwe_id": "CWE-347"},
    "JWT_VULNERABILITY": {"owasp_category": "A07:2021-Identification and Authentication Failures", "cwe_id": "CWE-347"},
    "DEFAULT_CREDENTIALS": {"owasp_category": "A07:2021-Identification and Authentication Failures", "cwe_id": "CWE-1392"},
    "SESSION_FIXATION": {"owasp_category": "A07:2021-Identification and Authentication Failures", "cwe_id": "CWE-384"},
    "USER_ENUMERATION": {"owasp_category": "A07:2021-Identification and Authentication Failures", "cwe_id": "CWE-204"},
}


def _load_yaml_classifications() -> dict[str, dict[str, str]]:
    """Load type → (OWASP, CWE) mappings from the shared YAML file."""
    mappings_file = Path(__file__).resolve().parent.parent / "config" / "cwe_owasp_mappings.yaml"
    try:
        import yaml

        with open(mappings_file, encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
        raw = data.get("type_classification_map") or {}
        out: dict[str, dict[str, str]] = {}
        for key, value in raw.items():
            if not isinstance(value, dict):
                continue
            entry: dict[str, str] = {}
            if value.get("owasp"):
                entry["owasp_category"] = str(value["owasp"])
            elif value.get("owasp_category"):
                entry["owasp_category"] = str(value["owasp_category"])
            if value.get("cwe"):
                entry["cwe_id"] = str(value["cwe"])
            elif value.get("cwe_id"):
                entry["cwe_id"] = str(value["cwe_id"])
            if entry:
                out[str(key).upper()] = entry
        return out
    except Exception:  # noqa: BLE001 - missing/invalid YAML falls back to built-ins
        return {}


TYPE_CLASSIFICATION: dict[str, dict[str, str]] = {
    **_FALLBACK_TYPE_CLASSIFICATION,
    **_load_yaml_classifications(),
}


def canonical_type(finding_type: Any) -> str:
    """Normalize a finding type and resolve known scanner aliases."""
    text = str(finding_type or "").strip().upper().replace(" ", "_").replace("-", "_")
    return TYPE_ALIASES.get(text, text)


def cvss_rating(score: float) -> str:
    """Map a CVSS v3.1 base score to the FIRST qualitative severity rating."""
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "INFO"
    if not math.isfinite(value) or value <= 0.0:
        return "INFO"
    if value > 10.0:
        value = 10.0
    for label, low, high in CVSS_RATING_BANDS:
        if low <= value <= high:
            return label
    return "INFO"


_CVSS31_METRICS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def score_cvss31_vector(vector: str) -> float | None:
    """Compute a CVSS v3.1 base score from a vector string (FIRST formula).

    Returns ``None`` when the vector is not a valid CVSS:3.1 base vector.
    """
    if not isinstance(vector, str) or not vector.strip():
        return None
    text = vector.strip()
    if text.upper().startswith("CVSS:3.1/"):
        body = text[len("CVSS:3.1/"):]
    elif text.upper().startswith("CVSS:3.0/"):
        body = text[len("CVSS:3.0/"):]
    else:
        return None
    metrics: dict[str, str] = {}
    for part in body.split("/"):
        match = re.fullmatch(r"([A-Z]+):([A-Z])", part.strip().upper())
        if match:
            metrics[match.group(1)] = match.group(2)
    try:
        av = _CVSS31_METRICS["AV"][metrics["AV"]]
        ac = _CVSS31_METRICS["AC"][metrics["AC"]]
        ui = _CVSS31_METRICS["UI"][metrics["UI"]]
        scope_changed = metrics["S"] == "C"
        if metrics["S"] not in ("U", "C"):
            return None
        pr_table = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
        pr = pr_table[metrics["S"]][metrics["PR"]]
        ci = _CVSS31_METRICS["C"][metrics["C"]]
        ii = _CVSS31_METRICS["I"][metrics["I"]]
        ai = _CVSS31_METRICS["A"][metrics["A"]]
    except (KeyError, TypeError):
        return None

    iss = 1.0 - (1.0 - ci) * (1.0 - ii) * (1.0 - ai)
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope_changed:
        raw = min(1.08 * (impact + exploitability), 10.0)
    else:
        raw = min(impact + exploitability, 10.0)
    # CVSS v3.1 roundup: ceiling to one decimal.
    return math.ceil(round(raw * 100000, 0) / 10000) / 10.0


def _coerce_score(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(score) or score < 0.0 or score > 10.0:
        return None
    return round(score, 1)


def _extract_cvss_from_finding(finding: dict[str, Any]) -> tuple[float | None, str]:
    """Find the best CVSS base score: explicit score, vector, or NVD nested."""
    score = _coerce_score(finding.get("cvss_score"))
    if score is not None:
        source = "nvd_cvss" if finding.get("cve") else "cvss_score"
        return score, source
    vector = finding.get("cvss_vector") or finding.get("cvss")
    if isinstance(vector, str):
        from_vector = score_cvss31_vector(vector)
        if from_vector is not None:
            return from_vector, "cvss_vector"
    evidence = finding.get("evidence")
    if isinstance(evidence, dict):
        for container in (
            evidence.get("cvss"),
            (evidence.get("threat_intel") or {}).get("cvss")
            if isinstance(evidence.get("threat_intel"), dict)
            else None,
        ):
            if isinstance(container, dict):
                nested = _coerce_score(container.get("score") or container.get("baseScore"))
                if nested is not None:
                    return nested, "evidence_cvss"
                nested_vec = container.get("vector")
                if isinstance(nested_vec, str):
                    parsed = score_cvss31_vector(nested_vec)
                    if parsed is not None:
                        return parsed, "evidence_cvss_vector"
    return None, ""


def _normalize_cwe(value: Any) -> str:
    text = str(value or "").strip().upper()
    if not text or text in ("N/A", "NONE"):
        return ""
    match = re.search(r"CWE[-_:]?(\d+)", text)
    if match:
        return f"CWE-{match.group(1)}"
    if text.isdigit():
        return f"CWE-{text}"
    return ""


def _cwe_from_finding(finding: dict[str, Any]) -> str:
    cwe = _normalize_cwe(finding.get("cwe_id") or finding.get("cwe"))
    if cwe:
        return cwe
    for container_key in ("evidence", "metadata"):
        container = finding.get(container_key)
        if not isinstance(container, dict):
            continue
        raw = container.get("cwe") or container.get("cwe_id")
        if isinstance(raw, list):
            raw = raw[0] if raw else ""
        cwe = _normalize_cwe(raw)
        if cwe:
            return cwe
    return ""


def classify_finding(
    finding: dict[str, Any],
    *,
    type_classifier=None,
) -> dict[str, Any]:
    """Return framework-grounded classification fields for *finding*.

    The result contains ``severity``, ``cvss_score``, ``cwe_id``,
    ``owasp_category``, ``severity_source``, ``severity_framework`` and
    ``cvss_reference``.  It never mutates the input.
    """
    raw_type = finding.get("type") or finding.get("subtype") or ""
    canonical = canonical_type(raw_type)
    mapping = dict(TYPE_CLASSIFICATION.get(canonical, {}))
    if not mapping and type_classifier is not None:
        try:
            supplied = type_classifier(str(raw_type))
            if isinstance(supplied, dict):
                if supplied.get("cwe_id") and supplied["cwe_id"] != "N/A":
                    mapping["cwe_id"] = str(supplied["cwe_id"])
                if supplied.get("owasp_category") and supplied["owasp_category"] != "N/A":
                    mapping["owasp_category"] = str(supplied["owasp_category"])
                if supplied.get("cwe") and supplied["cwe"] != "N/A":
                    mapping.setdefault("cwe_id", str(supplied["cwe"]))
                if supplied.get("owasp") and supplied["owasp"] != "N/A":
                    mapping.setdefault("owasp_category", str(supplied["owasp"]))
        except Exception:  # noqa: BLE001 - classifier metadata is optional
            pass

    cwe_id = _cwe_from_finding(finding) or _normalize_cwe(mapping.get("cwe_id"))
    owasp_category = str(
        finding.get("owasp_category")
        or finding.get("owasp")
        or mapping.get("owasp_category")
        or ""
    ).strip()
    if owasp_category.upper() in ("N/A", "NONE"):
        owasp_category = ""

    score, score_source = _extract_cvss_from_finding(finding)
    reference = False
    if score is None:
        base = TYPE_BASE_SCORES.get(canonical)
        if base is None and raw_type:
            base = TYPE_BASE_SCORES.get(str(raw_type).strip().upper())
        if base is not None:
            score = float(base)
            score_source = "cvss_v3.1_reference_type"
            reference = True
        elif cwe_id in CWE_REFERENCE_CVSS:
            score = float(CWE_REFERENCE_CVSS[cwe_id])
            score_source = "cvss_v3.1_reference_cwe"
            reference = True

    reported = str(finding.get("severity") or "").strip().upper()
    if reported in ("INFO", "INFORMATIONAL"):
        reported = "INFO" if reported else ""

    if score is not None:
        severity = cvss_rating(score)
        source = score_source
    elif reported in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        severity = reported
        source = "reported"
    else:
        severity = "INFO"
        source = "default_unclassified"

    return {
        "type": canonical,
        "severity": severity,
        "severity_reported": reported,
        "severity_source": source,
        "severity_framework": SEVERITY_FRAMEWORK,
        "cvss_score": score,
        "cvss_reference": reference,
        "cwe_id": cwe_id,
        "owasp_category": owasp_category,
    }


def enrich_finding_classification(
    finding: dict[str, Any],
    *,
    type_classifier=None,
) -> dict[str, Any]:
    """Apply :func:`classify_finding` to *finding* in place and return it.

    Explicit framework values supplied by the caller (CVSS score/vector, CWE,
    OWASP category) are preserved; the derived severity and provenance are
    written so persistence and reports never guess.
    """
    result = classify_finding(finding, type_classifier=type_classifier)
    reported = str(finding.get("severity") or "").strip().upper()
    if reported == "INFORMATIONAL":
        reported = "INFO"
    if result["severity_source"] == "default_unclassified" and reported in (
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "INFO",
    ):
        # No framework input exists for this finding: keep what the producer
        # reported, but mark the source honestly instead of inventing one.
        finding["severity"] = reported
        finding["severity_source"] = "reported"
    else:
        # Framework-derived severity (CVSS qualitative rating) supersedes a
        # scanner label whenever the type/CWE/CVSS is known.
        finding["severity"] = result["severity"]
        finding["severity_source"] = result["severity_source"]
    if result["cvss_score"] is not None and finding.get("cvss_score") is None:
        finding["cvss_score"] = result["cvss_score"]
    if result["cwe_id"] and not _normalize_cwe(finding.get("cwe_id")):
        finding["cwe_id"] = result["cwe_id"]
    if result["owasp_category"] and not str(finding.get("owasp_category") or "").strip():
        finding["owasp_category"] = result["owasp_category"]
    finding["severity_source"] = result["severity_source"]
    finding["severity_framework"] = result["severity_framework"]
    if result["cvss_reference"]:
        finding["cvss_reference"] = True
    return finding
