"""
PDF Report Generator — pure function for PDF security assessment reports.

Converts structured findings data into a professional PDF using fpdf2.
No file I/O — returns bytes. File writing lives in reporting/exporter.py.

Architecture (ADR-024):
    Rendering is pure (no I/O, no side effects).
    PDF bytes are written to disk by the exporter at the application boundary.

Usage:
    from reporting.pdf_report import render_pdf_report

    pdf_bytes = render_pdf_report(
        title="Security Assessment Report",
        target="https://example.com",
        findings=findings_list,
        severity_breakdown=sev_counts,
    )
    # Write to disk (in application boundary):
    Path("report.pdf").write_bytes(pdf_bytes)
"""

import datetime
import logging
from typing import Any

from tool_core._compat import utc

logger = logging.getLogger(__name__)

# Severity colors (matching html_report.py)
_SEVERITY_COLORS: dict[str, tuple[int, int, int]] = {
    "CRITICAL": (139, 0, 0),
    "HIGH": (215, 58, 74),
    "MEDIUM": (210, 153, 34),
    "LOW": (14, 138, 22),
    "INFO": (88, 166, 255),
}

_SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def render_pdf_report(
    title: str = "Security Assessment Report",
    target: str = "",
    findings: list[dict] | None = None,
    scan_date: str | None = None,
    severity_breakdown: dict | None = None,
    executive_summary: str = "",
    threat_footprint: dict | None = None,
    engagement_id: str = "",
) -> bytes:
    """Generate a professional PDF security assessment report.

    This is a PURE function:
    - No file I/O
    - No subprocess calls
    - No side effects
    - Returns bytes ready for writing to disk

    Uses fpdf2 (no LaTeX, no system deps, pure Python).

    Args:
        title: Report title.
        target: Target URL or description.
        findings: List of finding dicts. Each should have: severity, type/finding_type,
                  endpoint, title, description, remediation, cwe_id.
        scan_date: ISO-formatted date string. Auto-generated if None.
        severity_breakdown: Dict of severity -> count. Computed if None.
        executive_summary: Free-text executive summary.
        threat_footprint: Optional ``detection.footprint.build_footprint``
            result. The page is derived from the findings above and adds no
            new collection.

    Returns:
        PDF document as bytes.
    """
    # Lazily import fpdf2 so this module can be imported without the dependency
    try:
        from fpdf import FPDF
    except ImportError:
        logger.error(
            "fpdf2 is required for PDF report generation. "
            "Install it with: pip install fpdf2"
        )
        raise

    from reporting.verification_gate import gate_report_findings

    # Report-time verification gate: never render an unsupported claim as
    # confirmed. The gate checks the authoritative verification repository,
    # evidence availability and provenance (P0.2).
    findings = gate_report_findings(
        findings or [], engagement_id=engagement_id
    )
    title = _pdf_text(title)
    target = _pdf_text(target)
    executive_summary = _pdf_text(executive_summary)
    scan_date = _pdf_text(
        scan_date or datetime.datetime.now(utc).strftime("%Y-%m-%d %H:%M UTC")
    )

    if severity_breakdown is None:
        severity_breakdown = {}
        for sev in _SEVERITY_ORDER:
            severity_breakdown[sev] = 0
        for f in findings:
            sev = (f.get("severity") or "INFO").upper()
            if sev in severity_breakdown:
                severity_breakdown[sev] += 1

    total_findings = sum(severity_breakdown.values())

    # Create a subclass of FPDF with footer override
    class _ReportPDF(FPDF):
        def footer(self) -> None:
            self.set_y(-15)
            self.set_font("Helvetica", "I", 7)
            self.set_text_color(88, 166, 255)
            self.cell(0, 6, f"Argus Security Assessment Platform | Page {self.page_no()}/{{nb}}", align="C")

    pdf = _ReportPDF()
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=20)

    # ── Cover Page ──────────────────────────────────────────────
    pdf.add_page()
    _draw_cover_page(pdf, title, target, scan_date, total_findings)

    # ── Severity Summary ────────────────────────────────────────
    pdf.add_page()
    _draw_severity_summary(pdf, severity_breakdown, total_findings)

    # ── Executive Summary ───────────────────────────────────────
    if executive_summary:
        pdf.add_page()
        _draw_executive_summary(pdf, executive_summary)

    # ── Threat footprint ───────────────────────────────────────
    if threat_footprint:
        pdf.add_page()
        _draw_threat_footprint(pdf, threat_footprint)

    # ── Findings ────────────────────────────────────────────────
    if findings:
        pdf.add_page()
        _draw_findings_table(pdf, findings)

    return bytes(pdf.output())


#: Typographic characters the core fonts cannot encode, mapped to ASCII.
_PDF_TRANSLATION = {
    0x2014: "-",
    0x2013: "-",
    0x2018: "'",
    0x2019: "'",
    0x201C: '"',
    0x201D: '"',
    0x2026: "...",
}


def _pdf_text(value: Any) -> str:
    """Encode a value for the PDF core fonts, replacing unsupported chars.

    ``fpdf2`` raises on any character outside latin-1 for the core fonts, so a
    caller using a typographic dash used to lose the whole report. Known
    typography is translated and the rest is replaced rather than raising.
    """
    text = str(value if value is not None else "").translate(_PDF_TRANSLATION)
    return text.encode("latin-1", "replace").decode("latin-1")


def _draw_threat_footprint(pdf: Any, footprint: dict) -> None:
    """Draw the threat footprint from stored findings only.

    Every value is encoded for the core fonts, and the section repeats what it
    does not claim so an inferred technique is not read as proof. Each line
    resets x to the left margin: multi_cell leaves x at the right edge, where
    the next write would have no room.
    """
    derived = footprint.get("derived_from") or {}
    assets = footprint.get("assets") or {}
    vulns = footprint.get("vulnerabilities") or {}
    attack = footprint.get("attack") or {}

    def _heading(value: Any) -> None:
        pdf.ln(3)
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(230, 237, 243)
        pdf.cell(0, 8, _pdf_text(value), new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(200, 210, 220)

    def _line(value: Any) -> None:
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(0, 5, _pdf_text(value))
        pdf.set_x(pdf.l_margin)

    pdf.set_font("Helvetica", "B", 18)
    pdf.set_text_color(230, 237, 243)
    pdf.cell(0, 14, "Threat Footprint", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(139, 148, 158)
    _line(
        f"Derived from {int(derived.get('findings') or 0)} existing "
        "finding(s). Nothing was re-scanned, re-tested or verified for this "
        "section."
    )

    _heading("Technology")
    technologies = (assets.get("technologies") or [])[:20]
    for tech in technologies:
        _line(
            f"{tech.get('product')} {tech.get('version') or 'version unknown'} "
            f"({tech.get('evidence_source')})"
        )
    if not technologies:
        _line("No technology fingerprint recorded.")

    _heading("Known vulnerabilities")
    cves = (vulns.get("known_cves") or [])[:20]
    for cve in cves:
        kev = "yes" if cve.get("cisa_kev_listed") else "no"
        exploited = "yes" if cve.get("exploitation_evidence") else "no"
        _line(
            f"{cve.get('cve_id')} "
            f"applicability={cve.get('applicability') or 'unknown'} "
            f"cvss={cve.get('cvss_score')} epss={cve.get('epss_score')} "
            f"kev={kev} source={cve.get('intelligence_source') or 'unknown'} "
            f"retrieved={cve.get('intelligence_retrieved_at') or 'unknown'} "
            f"exploitation_evidence={exploited}"
        )
    if not cves:
        _line("No CVE was reported.")

    _heading("ATT&CK relevance")
    _line(
        f"Vocabulary {attack.get('vocabulary_version')} on ATT&CK "
        f"{attack.get('attack_version')}; observed "
        f"{len(attack.get('observed') or [])}, inferred "
        f"{len(attack.get('inferred') or [])}."
    )
    mappings = list(attack.get("observed") or []) + list(attack.get("inferred") or [])
    for mapping in mappings[:20]:
        _line(
            f"{mapping.get('technique_id')} {mapping.get('technique_name')} "
            f"({mapping.get('mapping_kind')}, confidence "
            f"{mapping.get('confidence')}, rule {mapping.get('rule_id')} "
            f"v{mapping.get('rule_version')})"
        )
    if not mappings:
        _line("No finding mapped to a technique.")

    _heading("What this section does not claim")
    for caveat in (footprint.get("unsupported_conclusions") or [])[:8]:
        _line(f"- {caveat}")

    attribution = str(footprint.get("attribution") or "").strip()
    if attribution:
        pdf.ln(3)
        pdf.set_font("Helvetica", "I", 8)
        pdf.set_text_color(88, 166, 255)
        _line(attribution)


def _draw_cover_page(
    pdf: Any, title: str, target: str, scan_date: str, total: int
) -> None:
    """Draw the cover page with title, target, and metadata."""
    # Dark header band
    pdf.set_fill_color(13, 17, 23)
    pdf.rect(0, 0, 210, 80, "F")

    pdf.set_y(25)
    pdf.set_font("Helvetica", "B", 28)
    pdf.set_text_color(230, 237, 243)
    pdf.cell(0, 14, title, align="C", new_x="LMARGIN", new_y="NEXT")

    # Subtitle / target
    pdf.set_font("Helvetica", "", 14)
    pdf.set_text_color(139, 148, 158)
    pdf.cell(0, 10, f"Target: {target}", align="C", new_x="LMARGIN", new_y="NEXT")

    # Separator line
    pdf.set_y(95)
    pdf.set_draw_color(48, 54, 61)
    pdf.set_line_width(0.5)
    pdf.line(30, pdf.get_y(), 180, pdf.get_y())

    # Metadata block
    pdf.set_y(110)
    pdf.set_font("Helvetica", "", 11)
    pdf.set_text_color(139, 148, 158)
    pdf.cell(0, 8, f"Generated: {scan_date}", align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 8, f"Total Findings: {total}", align="C", new_x="LMARGIN", new_y="NEXT")

    # Bottom branding
    pdf.set_y(250)
    pdf.set_font("Helvetica", "I", 9)
    pdf.set_text_color(88, 166, 255)
    pdf.cell(0, 6, "Argus Security Assessment Platform", align="C", new_x="LMARGIN", new_y="NEXT")


def _draw_severity_summary(
    pdf: Any, breakdown: dict, total: int
) -> None:
    """Draw severity summary cards."""
    pdf.set_font("Helvetica", "B", 18)
    pdf.set_text_color(230, 237, 243)
    pdf.cell(0, 14, "Severity Summary", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(6)

    # Total line
    pdf.set_font("Helvetica", "", 11)
    pdf.set_text_color(139, 148, 158)
    pdf.cell(0, 8, f"Total findings: {total}", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(6)

    # Severity cards — draw as bordered boxes
    card_w = 32
    card_h = 28
    gap = 4
    start_x = 18

    pdf.set_font("Helvetica", "B", 16)
    for i, sev in enumerate(_SEVERITY_ORDER):
        count = breakdown.get(sev, 0)
        x = start_x + i * (card_w + gap)
        y = pdf.get_y()

        # Card background
        r, g, b = _SEVERITY_COLORS.get(sev, (88, 166, 255))
        pdf.set_fill_color(r, g, b)
        pdf.set_draw_color(r, g, b)
        pdf.rect(x, y, card_w, card_h, "DF")

        # Count
        pdf.set_xy(x, y + 4)
        pdf.set_text_color(255, 255, 255)
        pdf.set_font("Helvetica", "B", 18)
        pdf.cell(card_w, 10, str(count), align="C")

        # Severity label
        pdf.set_xy(x, y + 16)
        pdf.set_font("Helvetica", "B", 7)
        pdf.cell(card_w, 6, sev, align="C")

    pdf.ln(40)


def _draw_executive_summary(pdf: Any, summary: str) -> None:
    """Draw executive summary section."""
    pdf.set_font("Helvetica", "B", 18)
    pdf.set_text_color(230, 237, 243)
    pdf.cell(0, 14, "Executive Summary", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(200, 210, 220)

    # Word-wrap the summary text
    pdf.multi_cell(0, 6, summary, align="L")


def _draw_findings_table(pdf: Any, findings: list[dict]) -> None:
    """Draw findings detail table."""
    pdf.set_font("Helvetica", "B", 18)
    pdf.set_text_color(230, 237, 243)
    pdf.cell(0, 14, "Findings Detail", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    # Table header
    col_widths = [15, 36, 32, 52, 45]
    headers = ["Sev", "Type", "Endpoint", "Title", "Verification"]

    pdf.set_font("Helvetica", "B", 8)
    pdf.set_fill_color(33, 38, 45)
    pdf.set_text_color(139, 148, 158)
    pdf.set_draw_color(48, 54, 61)

    for i, header in enumerate(headers):
        pdf.cell(col_widths[i], 8, header, border=1, fill=True, align="C")
    pdf.ln()

    # Table rows
    pdf.set_font("Helvetica", "", 7)
    pdf.set_text_color(230, 237, 243)

    for f in findings:
        sev = (f.get("severity") or "INFO").upper()
        finding_type = _pdf_text(f.get("finding_type") or f.get("type") or "Unknown")
        endpoint = _pdf_text(f.get("endpoint") or "N/A")
        title = _pdf_text(f.get("title") or finding_type)
        verification_label = _pdf_text(
            str(f.get("reported_status") or f.get("verification_state") or "unverified")
            .upper()
        )

        # Truncate long fields
        if len(title) > 28:
            title = title[:25] + "..."

        row_h = 7
        y_start = pdf.get_y()

        # Check if we need a page break
        if y_start + row_h > 270:
            pdf.add_page()
            y_start = pdf.get_y()

        # Severity cell with color
        r, g, b = _SEVERITY_COLORS.get(sev, (88, 166, 255))
        pdf.set_fill_color(r, g, b)
        pdf.set_text_color(255, 255, 255)
        pdf.cell(col_widths[0], row_h, sev[:4], border=1, fill=True, align="C")

        # Regular cells
        pdf.set_text_color(230, 237, 243)
        pdf.cell(col_widths[1], row_h, finding_type[:16], border=1)
        pdf.cell(col_widths[2], row_h, endpoint[:18], border=1)
        pdf.cell(col_widths[3], row_h, title[:28], border=1)
        pdf.cell(col_widths[4], row_h, verification_label[:18], border=1)
        pdf.ln()

        # Description and remediation as sub-row
        description = _pdf_text(f.get("description") or "")
        remediation = _pdf_text(f.get("remediation") or "")
        cwe = _pdf_text(f.get("cwe_id") or "")
        has_detail = bool(description or remediation or cwe)

        if has_detail:
            detail_text = ""
            if description:
                detail_text += f"Description: {description}  "
            if cwe:
                detail_text += f"CWE: {cwe}  "
            if remediation:
                detail_text += f"Remediation: {remediation}"

            if detail_text:
                pdf.set_font("Helvetica", "I", 6)
                pdf.set_text_color(139, 148, 158)
                pdf.set_fill_color(22, 27, 34)

                # Calculate how many lines the detail text needs
                # Use a narrower width since we indent
                indent = 4
                detail_width = sum(col_widths) - indent
                lines = pdf.multi_cell(detail_width, 5, detail_text, dry_run=True, output="LINES")  # type: ignore[call-overload]
                line_count = len(lines) if lines else 1

                # Draw background and write detail
                sub_row_h = max(6, line_count * 5 + 3)

                if pdf.get_y() + sub_row_h > 270:
                    pdf.add_page()

                # Fill background
                pdf.set_fill_color(22, 27, 34)
                pdf.rect(
                    pdf.l_margin + indent,
                    pdf.get_y(),
                    sum(col_widths) - indent,
                    sub_row_h,
                    "F",
                )

                pdf.set_xy(pdf.l_margin + indent + 1, pdf.get_y() + 1)
                pdf.multi_cell(detail_width - 2, 5, detail_text)

                # Reset font
                pdf.set_font("Helvetica", "", 7)
                pdf.set_text_color(230, 237, 243)

    # Summary footer after findings table
    pdf.ln(10)
    pdf.set_font("Helvetica", "I", 8)
    pdf.set_text_color(139, 148, 158)
    pdf.cell(0, 6, "End of findings report.", align="C", new_x="LMARGIN", new_y="NEXT")


# Footer is now handled by the _ReportPDF.footer() override above.
