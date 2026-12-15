"""Report command for the Argus CLI."""

from __future__ import annotations

import argparse
import json
import logging
import time

import cli._local_mode as local_mode

logger = logging.getLogger("cli.cmd")


def _display_coverage_report(coverage: dict) -> None:
    """Print the adaptive-plan coverage report in a readable format.

    Args:
        coverage: Coverage report dict from AdaptivePlanner.get_coverage_report()
            (coverage_gaps, activated, activated_count, skipped_count,
            total_phases, coverage_pct).
    """
    total = coverage.get("total_phases", 0)
    activated = coverage.get("activated", []) or []
    activated_count = coverage.get("activated_count", len(activated))
    skipped_count = coverage.get("skipped_count", 0)
    pct = coverage.get("coverage_pct", 0.0)
    gaps = coverage.get("coverage_gaps", []) or []

    print("\n  Phase Coverage Report")
    print(f"  {'=' * 54}")
    print(f"  Total phases:   {total}")
    print(f"  Activated:      {activated_count}")
    print(f"  Skipped:        {skipped_count}")
    print(f"  Coverage:       {pct * 100:.0f}%")
    # Execution coverage is only shown when outcomes were actually recorded;
    # the advisory plan does not observe the authoritative executor.
    exec_pct = coverage.get("execution_coverage_pct")
    if exec_pct is None:
        print("  Execution:      unavailable (advisory plan, no recorded outcomes)")
    else:
        print(
            f"  Execution:      {exec_pct * 100:.0f}% "
            f"({coverage.get('completed_count', 0)} completed, "
            f"{coverage.get('failed_count', 0)} failed)"
        )
    if activated:
        print("\n  Activated phases:")
        for name in activated:
            print(f"    - {name}")
    if gaps:
        print("\n  Coverage gaps (skipped phases):")
        for gap in gaps:
            print(f"    - {gap.get('name', 'unknown')}: {gap.get('reason', '')}")
    _display_pre_gate(coverage)
    print()


def _display_pre_gate(coverage: dict) -> None:
    """Print the pre-gate evaluation outcome, failures included (Phase 11 / P-I).

    A plan with no duplicate annotations used to be ambiguous: it could mean the
    recorded history was searched and found clean, or that the pre-gate never
    produced a usable answer. The outcome is printed either way so the two
    cannot be confused.
    """
    record = coverage.get("pre_gate")
    if not record:
        return
    status = record.get("status", "unknown")
    if record.get("degraded") or status in ("failed", "incomplete"):
        print("\n  Pre-gate evaluation: " + status.upper())
        print(f"    category: {record.get('category', '') or 'unknown'}")
        if record.get("detail"):
            print(f"    detail:   {record['detail']}")
        print(
            "    Duplicate-work context is unavailable: steps were not "
            "annotated as repeats of completed work."
        )
        return
    print("\n  Pre-gate evaluation: " + status)
    if status == "denied":
        print(f"    reason:   {record.get('reason', '') or 'not authorized'}")
    else:
        print(f"    duplicates: {record.get('duplicate_count', 0)}")


def _severity_counts(summary: dict | None) -> dict[str, int] | None:
    """Reduce the stored summary to the severity counts renderers expect.

    ``get_summary_by_engagement`` returns ``{severity: {count, avg_*}}``, while
    the HTML and PDF renderers expect ``{severity: count}``. Passing the raw
    summary crashed the renderer on ``sum(severity_breakdown.values())``, so no
    HTML or PDF report could be produced for an engagement with findings.
    """
    if not summary:
        return None
    counts: dict[str, int] = {}
    for severity, value in summary.items():
        key = str(severity).upper()
        if key not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            continue
        if isinstance(value, dict):
            counts[key] = int(value.get("count") or 0)
        elif isinstance(value, (int, float)):
            counts[key] = int(value)
    return counts or None


def _load_observations(engagement_id: str) -> list[dict] | None:
    """Observations recorded for this engagement, or None when there are none.

    The observation index is optional on purpose. A report must still render for
    an engagement assessed before the index existed, for one where it is empty,
    and on a host where it cannot be opened -- in all three cases the footprint
    falls back to findings alone, which is exactly its previous behaviour.
    """
    try:
        from agent.observation_index import get_observation_index

        entries = get_observation_index().entries(engagement_id)
    except Exception as exc:  # noqa: BLE001 - the report must survive this
        logger.debug("Observation index unavailable (non-fatal): %s", exc)
        return None
    return entries or None


def _threat_footprint(
    engagement_id: str, summary: dict | None, findings: list[dict]
) -> dict | None:
    """Build the footprint for a report, or None when it cannot be built.

    The footprint is a rearrangement of stored evidence, so a failure here must
    not cost the whole report; it is logged and the report renders without it.
    Observations are included when the index has them for this engagement and
    omitted otherwise, which keeps a findings-only report byte-identical to the
    one produced before observations were wired in.
    """
    try:
        from detection.footprint import build_footprint

        target = str((summary or {}).get("target_url") or engagement_id)
        return build_footprint(
            target, findings, observations=_load_observations(engagement_id)
        )
    except Exception as exc:
        logger.debug("Threat footprint unavailable (non-fatal): %s", exc)
        return None


def _mapping_entry(mapping: dict) -> dict:
    """One ATT&CK mapping in the JSON threat section.

    Observed and inferred entries keep their kind, so a reader cannot mistake
    an inferred mapping for proof. ``evidence_refs`` names stored evidence
    fields only; no payload or endpoint is added here.
    """
    tactics = [str(t) for t in (mapping.get("tactics") or []) if str(t)]
    return {
        "technique_id": mapping.get("technique_id", ""),
        "tactic": tactics[0] if tactics else "",
        "tactics": tactics,
        "mapping_kind": mapping.get("mapping_kind", ""),
        "rule_id": mapping.get("rule_id", ""),
        "rule_version": mapping.get("rule_version", ""),
        "vocabulary_version": mapping.get("vocabulary_version", ""),
        "evidence_refs": list(mapping.get("evidence_refs") or []),
    }


def _observation_mapping_entry(mapping: dict) -> dict:
    """One observation-derived mapping, with the provenance that supports it.

    ``source_observation_ids`` is what makes the claim checkable: it names the
    recorded observations the technique was derived from. It is kept out of
    ``_mapping_entry`` so the finding-derived entry shape is unchanged.
    """
    return {
        **_mapping_entry(mapping),
        "source_observation_ids": list(mapping.get("source_observation_ids") or []),
        "contract_id": mapping.get("contract_id", ""),
    }


def _threat_section(footprint: dict | None) -> dict | None:
    """The JSON ``threat`` block, built from the derived footprint only.

    ``observations`` holds only observed mappings and ``inferences`` only
    inferred ones, so the distinction survives serialisation. The block
    repeats what the footprint does not claim, so an inferred technique is
    never read as proof.

    ``from_observations`` carries reconnaissance-derived associations in their
    own key rather than appending them to the two lists above: those lists mean
    "derived from findings", and a consumer summing them must not silently
    start counting observations as findings.
    """
    if not isinstance(footprint, dict) or not footprint:
        return None
    attack = footprint.get("attack") or {}
    section = {
        "vocabulary_version": attack.get("vocabulary_version", ""),
        "attack_version": attack.get("attack_version", ""),
        "observations": [
            _mapping_entry(mapping)
            for mapping in attack.get("observed") or []
        ],
        "inferences": [
            _mapping_entry(mapping)
            for mapping in attack.get("inferred") or []
        ],
        "unsupported_conclusions": list(
            footprint.get("unsupported_conclusions") or []
        ),
    }
    from_observations = attack.get("from_observations")
    if from_observations is not None:
        section["from_observations"] = {
            "mappings": [
                _observation_mapping_entry(mapping)
                for mapping in from_observations.get("mappings") or []
            ],
            "counts": dict(from_observations.get("counts") or {}),
        }
    return section


def cmd_report(args: argparse.Namespace) -> int:
    """Generate a report from existing findings.

    Supports JSON (default), HTML, Markdown, and PDF output formats.
    Use --coverage to display phase coverage from the adaptive planner.
    """
    from database.sqlite_backend import SQLiteEngagementRepo, SQLiteFindingRepo

    db_path = local_mode._apply_local_mode(getattr(args, "local", False), getattr(args, "db", None))
    finding_repo = SQLiteFindingRepo(db_path)
    findings, total = finding_repo.get_findings_by_engagement(
        args.engagement_id, limit=1000
    )
    summary = finding_repo.get_summary_by_engagement(args.engagement_id)

    # ── Coverage report mode ────────────────────────────────────
    if getattr(args, "coverage", False):
        eng_repo = SQLiteEngagementRepo(db_path)
        eng = eng_repo.find_by_id(args.engagement_id)
        if eng and eng.get("metadata"):
            metadata = eng["metadata"]
            if isinstance(metadata, str):
                try:
                    metadata = json.loads(metadata)
                except Exception:
                    metadata = {}
            coverage = metadata.get("coverage_report")
            if coverage:
                _display_coverage_report(coverage)
                return 0
            else:
                logger.warning("No coverage report found for engagement %s", args.engagement_id[:8])
                logger.info("Run 'argus assess' first to generate a coverage report.")
                return 1
        else:
            logger.warning("Engagement %s not found", args.engagement_id[:8])
            return 1

    # ── Compliance report mode ────────────────────────────────
    compliance_standard = getattr(args, "compliance", None)
    if compliance_standard:
        try:
            from compliance_reporting import generate_compliance_report
            from reporting.exporter import save_report

            result = generate_compliance_report(
                standard=compliance_standard,
                engagement_id=args.engagement_id,
                findings=findings,
            )

            html = result["html"]
            output = save_report(
                html,
                path=args.output,
                fmt="html",
                target_slug=summary.get("target_url", "") if summary else args.engagement_id,
                open_browser=getattr(args, "open", False),
            )
            logger.info(
                "%s compliance report saved: %s (%d bytes)",
                compliance_standard.upper(), output.path, output.size_bytes,
            )

            # Print JSON summary to stdout unless output is going to a file
            json_data = result["report"]
            if not args.output:
                print(json.dumps(json_data, indent=2, default=str))
            return 0

        except ImportError as e:
            logger.error("Compliance reporting module not available: %s", e)
            logger.info(
                "Install jinja2: 'pip install jinja2' to enable compliance report rendering."
            )
            return 1
        except Exception as e:
            logger.error("Compliance report generation failed: %s", e)
            return 1

    # Report-time verification gate: every format below receives gated rows,
    # so no export path can present an unproven claim as confirmed (P0.2).
    from reporting.verification_gate import gate_report_findings
    from reporting.verification_gate import (
        verification_summary as _verification_summary,
    )

    findings = gate_report_findings(findings, engagement_id=args.engagement_id)
    verification_counts = _verification_summary(findings)

    fmt = (args.format or "json").lower()

    if fmt in ("html", "pdf"):
        # Build structured report data for rendering
        severity_breakdown = _severity_counts(summary)
        footprint = _threat_footprint(args.engagement_id, summary, findings)

        if fmt == "html":
            from reporting.html_report import render_html_report

            content = render_html_report(
                title=f"Security Assessment Report — {args.engagement_id[:8]}",
                target=summary.get("target_url", "") if summary else "",
                findings=findings,
                severity_breakdown=severity_breakdown,
                executive_summary=summary.get("executive_summary", "") if summary else "",
                threat_footprint=footprint,
                engagement_id=args.engagement_id,
            )
        else:  # pdf
            from reporting.pdf_report import render_pdf_report

            content = render_pdf_report(
                title=f"Security Assessment Report — {args.engagement_id[:8]}",
                target=summary.get("target_url", "") if summary else "",
                findings=findings,
                severity_breakdown=severity_breakdown,
                executive_summary=summary.get("executive_summary", "") if summary else "",
                threat_footprint=footprint,
                engagement_id=args.engagement_id,
            )

        from reporting.exporter import save_report

        result = save_report(
            content,
            path=args.output,
            fmt=fmt,  # type: ignore[arg-type]
            target_slug=summary.get("target_url", "") if summary else args.engagement_id,
            open_browser=getattr(args, "open", False),
        )
        logger.info(
            "%s report saved: %s (%d bytes)",
            fmt.upper(), result.path, result.size_bytes,
        )
    else:
        # Default: JSON or plain text output
        report = {
            "engagement_id": args.engagement_id,
            "generated_at": time.time(),
            "total_findings": total,
            "verification_summary": verification_counts,
            "summary": summary,
            "findings": findings,
        }
        threat = _threat_section(
            _threat_footprint(args.engagement_id, summary, findings)
        )
        if threat is not None:
            report["threat"] = threat

        if fmt == "markdown":
            from reporting.exporter import save_report

            md_lines = [
                f"# Security Assessment Report — {args.engagement_id[:8]}",
                "",
                f"**Total findings:** {total}",
                "",
                "## Findings",
                "",
            ]
            for i, f in enumerate(findings, 1):
                sev = (f.get("severity") or "INFO").upper()
                title = f.get("title") or f.get("finding_type") or "Unknown"
                endpoint = f.get("endpoint") or "N/A"
                desc = f.get("description") or ""
                state = str(f.get("reported_status") or "unverified").upper()
                md_lines.append(f"### {i}. [{sev}] {title}")
                md_lines.append(f"**Verification:** {state}")
                md_lines.append(f"**Endpoint:** {endpoint}")
                if desc:
                    md_lines.append(f"**Description:** {desc}")
                refs = f.get("verification_evidence_refs") or []
                if refs:
                    md_lines.append(
                        "**Evidence references:** " + ", ".join(str(r) for r in refs)
                    )
                md_lines.append("")

            content = "\n".join(md_lines)
            result = save_report(
                content,
                path=args.output,
                fmt="markdown",  # type: ignore[arg-type]
                target_slug=summary.get("target_url", "") if summary else args.engagement_id,
            )
            logger.info(
                "Markdown report saved: %s (%d bytes)",
                result.path, result.size_bytes,
            )
        else:
            # JSON output (default)
            report_json = json.dumps(report, indent=2, default=str)
            if args.output:
                with open(args.output, "w") as f:
                    f.write(report_json)
                logger.info("Report written to %s", args.output)
            else:
                print(report_json)

    return 0




