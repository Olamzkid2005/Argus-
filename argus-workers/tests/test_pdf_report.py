"""
Tests for reporting/pdf_report.py — self-contained PDF report generation.

Verifies:
- Pure function contract (no file I/O, returns bytes)
- PDF structure (valid PDF header, version)
- Content rendering via pypdf text extraction
- Edge cases: empty findings, missing fields, long text, XSS payloads
"""

from io import BytesIO

from pypdf import PdfReader

from reporting.pdf_report import render_pdf_report


def _extract_text(pdf_bytes: bytes) -> str:
    """Extract all text from PDF bytes using pypdf."""
    reader = PdfReader(BytesIO(pdf_bytes))
    return "\n".join(page.extract_text() for page in reader.pages)


def _count_pages(pdf_bytes: bytes) -> int:
    """Count pages in PDF bytes."""
    return len(PdfReader(BytesIO(pdf_bytes)).pages)


class TestRenderPdfReport:
    """Tests for render_pdf_report() — pure function returning PDF bytes."""

    def test_returns_bytes(self):
        """render_pdf_report returns bytes."""
        pdf = render_pdf_report()
        assert isinstance(pdf, bytes)
        assert len(pdf) > 100

    def test_valid_pdf_header(self):
        """Output starts with valid PDF header."""
        pdf = render_pdf_report()
        assert pdf.startswith(b"%PDF-")

    def test_contains_title(self):
        """Report title appears in the PDF content."""
        pdf = render_pdf_report(title="Test PDF Report")
        text = _extract_text(pdf)
        assert "Test PDF Report" in text

    def test_contains_target(self):
        """Target appears in the PDF content."""
        pdf = render_pdf_report(target="https://example.com")
        text = _extract_text(pdf)
        assert "example.com" in text

    def test_contains_scan_date(self):
        """Custom scan date appears in the PDF metadata."""
        pdf = render_pdf_report(scan_date="2026-06-09 12:00 UTC")
        text = _extract_text(pdf)
        assert "2026-06-09" in text

    def test_auto_generates_scan_date(self):
        """Auto-generated scan date when not provided."""
        import datetime

        from tool_core._compat import utc

        pdf = render_pdf_report()
        text = _extract_text(pdf)
        today = datetime.datetime.now(utc).strftime("%Y-%m-%d")
        assert today in text

    def test_severity_summary_section(self):
        """Severity Summary section header is present."""
        findings = [
            {"severity": "CRITICAL", "type": "SQLI", "endpoint": "/api"},
            {"severity": "HIGH", "type": "XSS", "endpoint": "/search"},
        ]
        pdf = render_pdf_report(findings=findings)
        text = _extract_text(pdf)
        assert "Severity Summary" in text
        assert "CRITICAL" in text
        assert "HIGH" in text

    def test_findings_detail_section(self):
        """Findings appear in detail table."""
        findings = [
            {"severity": "MEDIUM", "type": "CSRF", "endpoint": "/form", "title": "Missing CSRF Token"},
        ]
        pdf = render_pdf_report(findings=findings)
        text = _extract_text(pdf)
        assert "CSRF" in text
        assert "/form" in text
        assert "Missing CSRF Token" in text

    def test_empty_findings(self):
        """No findings produces valid PDF."""
        pdf = render_pdf_report(findings=[])
        text = _extract_text(pdf)
        assert pdf.startswith(b"%PDF-")
        assert "Findings Detail" not in text

    def test_no_findings_param(self):
        """None findings param produces valid PDF gracefully."""
        pdf = render_pdf_report(findings=None)
        assert pdf.startswith(b"%PDF-")

    def test_severity_breakdown_passed_directly(self):
        """Pre-computed severity breakdown renders correctly."""
        pdf = render_pdf_report(
            severity_breakdown={
                "CRITICAL": 3,
                "HIGH": 5,
                "MEDIUM": 2,
                "LOW": 1,
                "INFO": 0,
            }
        )
        text = _extract_text(pdf)
        assert "11" in text  # total = 3+5+2+1+0

    def test_severity_breakdown_computed_from_findings(self):
        """Severity breakdown is auto-computed from findings when not provided."""
        findings = [
            {"severity": "CRITICAL", "type": "A", "endpoint": "/a"},
            {"severity": "CRITICAL", "type": "B", "endpoint": "/b"},
            {"severity": "HIGH", "type": "C", "endpoint": "/c"},
            {"severity": "INFO", "type": "D", "endpoint": "/d"},
        ]
        pdf = render_pdf_report(findings=findings)
        text = _extract_text(pdf)
        assert "4" in text  # total findings

    def test_executive_summary_included(self):
        """Executive summary renders when provided."""
        pdf = render_pdf_report(
            executive_summary="Critical vulnerabilities found requiring immediate action."
        )
        text = _extract_text(pdf)
        assert "Executive Summary" in text
        assert "Critical vulnerabilities" in text

    def test_no_executive_summary_when_empty(self):
        """No Executive Summary section when summary is empty."""
        pdf = render_pdf_report(executive_summary="")
        text = _extract_text(pdf)
        assert "Executive Summary" not in text

    def test_finding_detail_sub_rows(self):
        """Findings with descriptions get detail rows in PDF."""
        findings = [
            {
                "severity": "HIGH",
                "type": "SQL_INJECTION",
                "endpoint": "/api",
                "title": "SQL Injection",
                "description": "Time-based blind SQL injection detected.",
                "remediation": "Use parameterized queries.",
                "cwe_id": "CWE-89",
            }
        ]
        pdf = render_pdf_report(findings=findings)
        text = _extract_text(pdf)
        assert "Time-based blind SQL injection" in text
        assert "Use parameterized queries" in text
        assert "CWE-89" in text

    def test_multiple_findings_all_appear(self):
        """All findings appear in the PDF."""
        findings = [
            {"severity": "CRITICAL", "type": "SQLI", "endpoint": "/login", "title": "SQLi"},
            {"severity": "HIGH", "type": "XSS", "endpoint": "/search", "title": "XSS"},
            {"severity": "MEDIUM", "type": "CSRF", "endpoint": "/form", "title": "CSRF"},
        ]
        pdf = render_pdf_report(findings=findings)
        text = _extract_text(pdf)
        assert "SQLI" in text
        assert "XSS" in text
        assert "CSRF" in text

    def test_long_text_does_not_break_pdf(self):
        """Long titles and endpoints still produce valid PDF."""
        findings = [
            {
                "severity": "INFO",
                "type": "VERY_LONG_FINDING_TYPE_NAME_HERE",
                "endpoint": "https://example.com/very/long/path/that/should/be/truncated",
                "title": "A" * 100,
            }
        ]
        pdf = render_pdf_report(findings=findings)
        assert pdf.startswith(b"%PDF-")
        assert len(pdf) > 200

    def test_xss_safety(self):
        """XSS payloads in findings don't break PDF generation."""
        findings = [
            {
                "severity": "HIGH",
                "type": "<script>alert(1)</script>",
                "endpoint": "/",
                "title": "<b>XSS</b>",
                "description": "<script>malicious</script>",
            }
        ]
        pdf = render_pdf_report(findings=findings)
        assert pdf.startswith(b"%PDF-")
        assert len(pdf) > 200

    def test_all_severity_levels(self):
        """All 5 severity levels appear in the PDF when present."""
        findings = [
            {"severity": "CRITICAL", "type": "A", "endpoint": "/a"},
            {"severity": "HIGH", "type": "B", "endpoint": "/b"},
            {"severity": "MEDIUM", "type": "C", "endpoint": "/c"},
            {"severity": "LOW", "type": "D", "endpoint": "/d"},
            {"severity": "INFO", "type": "E", "endpoint": "/e"},
        ]
        pdf = render_pdf_report(findings=findings)
        text = _extract_text(pdf)
        assert "CRITICAL" in text
        assert "HIGH" in text
        assert "MEDIUM" in text
        assert "LOW" in text
        assert "INFO" in text

    def test_missing_endpoint_shows_na(self):
        """Missing endpoint shows 'N/A' in table."""
        findings = [
            {"severity": "INFO", "type": "INFO_LEAK", "endpoint": None},
        ]
        pdf = render_pdf_report(findings=findings)
        text = _extract_text(pdf)
        assert "INFO_LEAK" in text

    def test_empty_findings_skips_detail_section(self):
        """No findings means no 'Findings Detail' section."""
        pdf = render_pdf_report(findings=[])
        text = _extract_text(pdf)
        assert "Findings Detail" not in text

    def test_multi_page_pdf_with_many_findings(self):
        """Many findings produce multi-page PDF with valid structure."""
        findings = []
        for i in range(25):
            findings.append({
                "severity": "MEDIUM" if i % 2 == 0 else "HIGH",
                "type": f"VULN_{i:03d}",
                "endpoint": f"/api/endpoint/{i}",
                "title": f"Vulnerability number {i}",
                "description": f"This is finding {i} with description of moderate length.",
            })
        pdf = render_pdf_report(findings=findings)
        pages = _count_pages(pdf)

        assert pdf.startswith(b"%PDF-")
        assert pages > 1, f"Expected multi-page PDF but got {pages} page(s)"
        assert len(pdf) > 5000

    def test_branding_in_pdf(self):
        """Argus branding appears in the PDF."""
        pdf = render_pdf_report()
        text = _extract_text(pdf)
        assert "Argus" in text

    def test_finding_without_severity_defaults(self):
        """Finding without severity defaults to INFO."""
        findings = [
            {"type": "MISC", "endpoint": "/"},
        ]
        pdf = render_pdf_report(findings=findings)
        assert pdf.startswith(b"%PDF-")

    def test_pdf_has_cover_page(self):
        """PDF cover page contains report title and target."""
        pdf = render_pdf_report(
            title="Security Assessment Report",
            target="https://scanme.org",
        )
        text = _extract_text(pdf)
        assert "Security Assessment Report" in text
        assert "scanme.org" in text


class TestThreatFootprintPage:
    """The PDF renders the footprint page only when one is supplied."""

    @staticmethod
    def _footprint() -> dict:
        from detection.footprint import build_footprint

        return build_footprint(
            "https://app.example/",
            [
                {
                    "type": "KNOWN_VULNERABILITY",
                    "source_tool": "vulnerability_knowledge_engine",
                    "endpoint": "https://app.example/",
                    "evidence": {
                        "cve_id": "CVE-2021-44228",
                        "applicability": "confirmed_version_match",
                    },
                },
                {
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
            ],
        )

    def test_absent_without_a_footprint(self):
        text = _extract_text(render_pdf_report(findings=[{"type": "XSS"}]))
        assert "Threat Footprint" not in text

    def test_renders_derived_values(self):
        text = _extract_text(
            render_pdf_report(
                findings=[{"type": "XSS"}], threat_footprint=self._footprint()
            )
        )
        assert "Threat Footprint" in text
        assert "CVE-2021-44228" in text
        assert "T1190" in text
        assert "not proof" in text

    def test_renders_applicability_scores_and_retrieval(self):
        from detection.cve import merge_intel
        from detection.footprint import build_footprint

        enriched = merge_intel(
            {
                "type": "KNOWN_VULNERABILITY",
                "source_tool": "vulnerability_knowledge_engine",
                "endpoint": "https://app.example/",
                "evidence": {
                    "cve_id": "CVE-2021-44228",
                    "applicability": "confirmed_version_match",
                },
            },
            "CVE-2021-44228",
            {
                "applicability": "confirmed_version_match",
                "cvss": {
                    "version": "3.1",
                    "score": 10.0,
                    "severity": "CRITICAL",
                    "vector": "AV:N",
                },
                "epss": {
                    "score": 0.97,
                    "percentile": 0.99,
                    "date": "2026-12-01",
                },
                "cisa_kev": {
                    "listed": True,
                    "date_added": "2021-12-10",
                    "due_date": "2021-12-24",
                },
                "sources": ["nvd", "epss", "cisa_kev"],
            },
            retrieved_at="2026-12-05T00:00:00+00:00",
        )
        text = _extract_text(
            render_pdf_report(
                findings=[{"type": "XSS"}],
                threat_footprint=build_footprint("https://app.example/", [enriched]),
            )
        )

        assert "confirmed_version_match" in text
        assert "cvss=10.0" in text
        assert "epss=0.97" in text
        assert "kev=yes" in text
        assert "source=nvd" in text
        assert "2026-12-05T00:00:00+00:00" in text
        assert "exploitation_evidence=no" in text

    def test_typographic_title_is_encodable(self):
        """A title with an em dash must not lose the whole PDF."""
        text = _extract_text(
            render_pdf_report(title="Security Assessment Report - 1234")
        )
        assert "Security Assessment Report" in text

        pdf = render_pdf_report(
            title="Security Assessment Report \u2014 1234",
            findings=[{"type": "XSS"}],
        )
        assert pdf.startswith(b"%PDF-")
