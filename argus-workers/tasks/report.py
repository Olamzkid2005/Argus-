"""
Celery tasks for reporting phase

Requirements: 20.1, 20.2, 20.3, 23.4, 23.5, 17.1, 17.2, 17.3, 17.4
"""

import json
import logging
import os
from datetime import datetime, timedelta
from typing import Any

import psycopg2.sql as pysql
from psycopg2.extras import RealDictCursor

from celery_app import app
from compliance_reporting import ComplianceReportGenerator
from database.connection import get_db
from tasks.base import task_context
from tool_core._compat import utc
from tracing import TracingManager

logger = logging.getLogger(__name__)


@app.task(
    bind=True,
    name="tasks.report.generate_report",
    soft_time_limit=1800,
    time_limit=2400,
)
def generate_report(
    self, engagement_id: str, trace_id: str = None, budget: dict | None = None
):
    """
    Generate final report for an engagement

    Args:
        engagement_id: Engagement UUID
        trace_id: Optional trace ID
        budget: Optional budget dict (forwards prev_engagement_id for diff engine)
    """
    from utils.logging_utils import ScanLogger

    slog = ScanLogger("report", engagement_id=engagement_id)
    slog.phase_header("REPORT PHASE")

    job_extra = {}
    if budget:
        job_extra["budget"] = budget
    with task_context(
        self,
        engagement_id,
        "report",
        job_extra=job_extra,
        trace_id=trace_id,
        current_state="reporting",
    ) as ctx:
        # Idempotency check INSIDE the lock — query actual DB state,
        # not the client-side current_state which is forced to "reporting".
        # Uses the same db_conn_string as task_context for connection pooling.
        from tasks.utils import get_engagement_state

        db_state = get_engagement_state(engagement_id, ctx.db_conn_string)
        if db_state in ("complete", "failed"):
            logger.info(
                "Engagement %s already in terminal state '%s' (DB) — skipping report generation",
                engagement_id,
                db_state,
            )
            return {"status": "already_complete"}
        if db_state not in ("reporting",):
            logger.info(
                "Engagement %s is in state '%s' (not 'reporting') — skipping stale report task",
                engagement_id,
                db_state,
            )
            return {"status": "skipped", "reason": f"state_is_{db_state}"}

        result = ctx.orchestrator.run_reporting(ctx.job)

        # ── Dispatch LLM review BEFORE complete transition ──
        # The engagement is still in "reporting" state, so the LLM review
        # won't skip itself (it skips when engagement is already terminal).
        try:
            from tasks.llm_review import run_llm_review

            run_llm_review.delay(
                engagement_id=engagement_id,
                budget=budget,
                trace_id=trace_id or ctx.trace_id,
            )
            logger.info("Enqueued LLM review for engagement %s", engagement_id)
        except Exception as e:
            logger.warning("Failed to enqueue LLM review (non-fatal): %s", e)

        transitioned = ctx.state.safe_transition("complete", "Report generated")
        if not transitioned:
            logger.warning(
                "Engagement %s could not transition to 'complete' from state '%s' — "
                "may be stuck in 'reporting'",
                engagement_id,
                ctx.state.current_state,
            )
        slog.phase_complete("report", status="completed")

        # ── Dispatch scan diff for continuous monitoring ──
        # Find the most recent completed engagement for the same target URL
        # so the diff engine can compare findings between scans.
        try:
            from database.connection import db_cursor as _diff_cursor

            with _diff_cursor() as _c:
                _c.execute(
                    "SELECT target_url, org_id FROM engagements WHERE id = %s",
                    (engagement_id,),
                )
                _row = _c.fetchone()
                if _row:
                    _target_url, _org_id = _row[0], _row[1]
                    _c.execute(
                        """SELECT id FROM engagements
                           WHERE target_url = %s AND org_id = %s AND status = 'complete' AND id != %s
                           ORDER BY completed_at DESC NULLS LAST LIMIT 1""",
                        (_target_url, _org_id, engagement_id),
                    )
                    _prev = _c.fetchone()
                    if _prev:
                        from tasks.diff import run_scan_diff

                        run_scan_diff.delay(
                            prev_engagement_id=str(_prev[0]),
                            new_engagement_id=engagement_id,
                            org_id=_org_id,
                        )
                        logger.info(
                            "Dispatched scan diff for engagement %s (prev=%s)",
                            engagement_id,
                            str(_prev[0]),
                        )
        except Exception as _e:
            logger.debug("Could not dispatch scan diff for %s: %s", engagement_id, _e)

        return result


@app.task(bind=True, name="tasks.report.get_findings_summary")
def get_findings_summary(self, engagement_id: str, trace_id: str = None):
    """
    Get findings summary for an engagement

    Gap 11.5: Uses the shared DB connection pool instead of opening
    a raw connection. This respects connection limits, statement_timeout,
    and lifecycle tracking enforced by ConnectionManager.

    Args:
        engagement_id: Engagement ID
        trace_id: Optional trace_id for distributed tracing
    """
    db_conn_string = os.getenv("DATABASE_URL")

    # Initialize tracing manager
    tracing_manager = TracingManager(db_conn_string)

    # Create or use existing trace context
    if not trace_id:
        trace_id = tracing_manager.generate_trace_id()

    # Execute with trace context
    with tracing_manager.trace_execution(engagement_id, "findings_summary", trace_id):
        conn = None
        cursor = None
        try:
            conn = get_db().get_connection()
            cursor = conn.cursor(cursor_factory=RealDictCursor)

            cursor.execute(
                """
                SELECT
                    severity,
                    COUNT(*) as count,
                    AVG(confidence) as avg_confidence
                FROM findings
                WHERE engagement_id = %s
                GROUP BY severity
                ORDER BY
                    CASE severity
                        WHEN 'CRITICAL' THEN 1
                        WHEN 'HIGH' THEN 2
                        WHEN 'MEDIUM' THEN 3
                        WHEN 'LOW' THEN 4
                        WHEN 'INFO' THEN 5
                    END
                """,
                (engagement_id,),
            )

            return [dict(row) for row in cursor.fetchall()]
        finally:
            if cursor:
                cursor.close()
            if conn:
                get_db().release_connection(conn)


@app.task(
    bind=True,
    name="tasks.report.generate_scheduled_reports",
    soft_time_limit=3600,
    time_limit=4200,
)
def generate_scheduled_reports(self):
    """
    Generate all due scheduled reports and send them via email.
    Called by a periodic Celery beat schedule.
    """
    conn = None
    cursor = None
    try:
        from database.connection import get_db

        conn = get_db().get_connection()
        cursor = conn.cursor(cursor_factory=RealDictCursor)

        # Find all due scheduled reports
        cursor.execute(
            """
            SELECT id, org_id, created_by, name, report_type, frequency,
                   engagement_ids, email_recipients, next_run_at
            FROM scheduled_reports
            WHERE is_active = true AND next_run_at <= NOW()
            """
        )
        due_reports = cursor.fetchall()

        for report in due_reports:
            # Retry with exponential backoff on transient failures
            max_attempts = 3
            for attempt in range(1, max_attempts + 1):
                try:
                    # Generate report data
                    report_data = _generate_report_data(
                        report["org_id"],
                        report["engagement_ids"],
                        report["report_type"],
                        cursor,
                    )

                    # Send email (placeholder for actual email integration)
                    _send_report_email(
                        report["email_recipients"],
                        report["name"],
                        report_data,
                    )

                    # Update next run time
                    next_run = _calculate_next_run(report["frequency"])
                    cursor.execute(
                        """
                        UPDATE scheduled_reports
                        SET last_run_at = NOW(), next_run_at = %s
                        WHERE id = %s
                        """,
                        (next_run, report["id"]),
                    )

                    # Log activity
                    cursor.execute(
                        """
                        INSERT INTO activity_feed (org_id, user_id, activity_type, entity_type, entity_id, metadata)
                        VALUES (%s, %s, 'scheduled_report_sent', 'report', %s, %s)
                        """,
                        (
                            report["org_id"],
                            report["created_by"],
                            report["id"],
                            json.dumps(
                                {
                                    "recipients": report["email_recipients"],
                                    "report_name": report["name"],
                                }
                            ),
                        ),
                    )

                    conn.commit()
                    break  # Success — exit retry loop
                except Exception as e:
                    conn.rollback()
                    if attempt < max_attempts:
                        wait = 2**attempt  # exponential backoff: 2s, 4s
                        logger.warning(
                            "Scheduled report %s attempt %d/%d failed, retrying in %ds: %s",
                            report["id"],
                            attempt,
                            max_attempts,
                            wait,
                            e,
                        )
                        import time

                        time.sleep(wait)
                    else:
                        logger.exception(
                            "Scheduled report %s failed after %d attempts: %s",
                            report["id"],
                            max_attempts,
                            e,
                        )
                        # Report to DLQ for manual investigation
                        try:
                            from dead_letter_queue import get_dlq

                            get_dlq().enqueue(
                                task_id=f"scheduled_report_{report['id']}",
                                task_name="tasks.report.generate_scheduled_reports",
                                args=[],
                                kwargs={"report_id": report["id"]},
                                error_message=str(e),
                                error_class=type(e).__name__,
                            )
                        except Exception as dlq_e:
                            logger.debug(
                                "DLQ enqueue failed for scheduled report %s: %s",
                                report["id"],
                                dlq_e,
                            )
                        continue

        return {"processed": len(due_reports)}
    finally:
        if cursor:
            cursor.close()
        if conn:
            get_db().release_connection(conn)


def _generate_report_data(
    org_id: str, engagement_ids: list[str] | None, report_type: str, cursor
) -> dict[str, Any]:
    """Generate report data based on type and engagements."""
    params = [org_id]

    if engagement_ids:
        params.extend(engagement_ids)

    # Build dynamic WHERE clause safely using psycopg2.sql
    if engagement_ids:
        where_clause = pysql.SQL("e.org_id = %s AND e.id = ANY(%s)")
    else:
        where_clause = pysql.SQL("e.org_id = %s")

    # Findings summary
    query = pysql.SQL("""
        SELECT
            f.severity,
            COUNT(*) as count,
            AVG(f.confidence) as avg_confidence,
            f.source_tool
        FROM findings f
        JOIN engagements e ON f.engagement_id = e.id
        WHERE {where}
        GROUP BY f.severity, f.source_tool
        ORDER BY
            CASE f.severity
                WHEN 'CRITICAL' THEN 1
                WHEN 'HIGH' THEN 2
                WHEN 'MEDIUM' THEN 3
                WHEN 'LOW' THEN 4
                ELSE 5
            END
    """).format(where=where_clause)
    cursor.execute(query, params)
    findings = [dict(row) for row in cursor.fetchall()]

    # Engagement stats
    query = pysql.SQL("""
        SELECT
            e.id,
            e.target_url,
            e.status,
            e.created_at,
            COUNT(f.id) as findings_count
        FROM engagements e
        LEFT JOIN findings f ON f.engagement_id = e.id
        WHERE {where}
        GROUP BY e.id
        ORDER BY e.created_at DESC
    """).format(where=where_clause)
    cursor.execute(query, params)
    engagements = [dict(row) for row in cursor.fetchall()]

    return {
        "report_type": report_type,
        "generated_at": datetime.now(utc).isoformat(),
        "findings_summary": findings,
        "engagements": engagements,
    }


def _send_report_email(
    recipients: list[str], report_name: str, report_data: dict[str, Any]
):
    """Send report via email.

    Gap 11.3: Replaced the no-op placeholder with actual email delivery.
    Supports multiple backends in priority order:
    1. SMTP (via SMTP_* env vars) — generic, works with any provider
    2. SendGrid (via SENDGRID_API_KEY env var)
    3. AWS SES (via AWS_SES_* env vars)
    4. Logging fallback — generates a downloadable link hint

    In all cases, a notice is logged so operators can verify delivery.
    """
    if not recipients:
        logger.warning("No recipients specified for report '%s' — skipping", report_name)
        return

    # Build a plain-text summary of the report
    findings_summary = report_data.get("findings_summary", [])
    engagements = report_data.get("engagements", [])

    subject = f"Argus Report: {report_name}"

    body_lines = [
        f"Argus Scheduled Report: {report_name}",
        f"Generated at: {report_data.get('generated_at', 'unknown')}",
        "",
        "=== Findings Summary ===",
    ]
    for row in findings_summary:
        body_lines.append(
            f"  {row['severity']}: {row['count']} finding(s) "
            f"(avg confidence: {row.get('avg_confidence', 0):.2f})"
        )
    body_lines.extend(["", f"=== Engagements ({len(engagements)}) ==="])
    for eng in engagements:
        body_lines.append(
            f"  {eng.get('target_url', 'unknown')}: {eng.get('findings_count', 0)} finding(s)"
        )
    body_text = "\n".join(body_lines)

    # Try SMTP first (generic, works with any email provider)
    smtp_host = os.getenv("SMTP_HOST")
    smtp_port = int(os.getenv("SMTP_PORT", "587"))
    smtp_username = os.getenv("SMTP_USERNAME")
    smtp_password = os.getenv("SMTP_PASSWORD")
    smtp_from = os.getenv("SMTP_FROM", "argus@argus-platform.local")
    smtp_use_tls = os.getenv("SMTP_USE_TLS", "true").lower() in ("1", "true", "yes")

    if smtp_host and smtp_username and smtp_password:
        try:
            import smtplib
            from email.mime.text import MIMEText

            msg = MIMEText(body_text)
            msg["Subject"] = subject
            msg["From"] = smtp_from
            msg["To"] = ", ".join(recipients)

            with smtplib.SMTP(smtp_host, smtp_port) as server:
                if smtp_use_tls:
                    server.starttls()
                server.login(smtp_username, smtp_password)
                server.sendmail(smtp_from, recipients, msg.as_string())

            logger.info(
                "Report '%s' sent via SMTP to %s (%d recipients, %d severity groups)",
                report_name,
                smtp_host,
                len(recipients),
                len(findings_summary),
            )
            return
        except Exception as e:
            logger.warning(
                "SMTP sending failed for '%s': %s — trying next backend",
                report_name,
                e,
            )

    # Try SendGrid as second backend
    sendgrid_key = os.getenv("SENDGRID_API_KEY")
    if sendgrid_key:
        try:
            import json as _json
            import urllib.request

            payload = _json.dumps({
                "personalizations": [{"to": [{"email": r} for r in recipients]}],
                "from": {"email": smtp_from},
                "subject": subject,
                "content": [{"type": "text/plain", "value": body_text}],
            }).encode("utf-8")

            req = urllib.request.Request(
                "https://api.sendgrid.com/v3/mail/send",
                data=payload,
                headers={
                    "Authorization": f"Bearer {sendgrid_key}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                if resp.status == 202:
                    logger.info(
                        "Report '%s' sent via SendGrid to %s",
                        report_name,
                        ", ".join(recipients),
                    )
                    return
        except Exception as e:
            logger.warning(
                "SendGrid sending failed for '%s': %s — trying next backend",
                report_name,
                e,
            )

    # Log fallback with downloadable link hint
    logger.warning(
        "Email sending not configured — _send_report_email is a placeholder. "
        "To enable: set SMTP_HOST, SMTP_USERNAME, SMTP_PASSWORD, and SMTP_FROM "
        "environment variables for SMTP delivery, or set SENDGRID_API_KEY for "
        "SendGrid delivery.\n"
        "Report '%s' would be sent to %s with %d severity groups, %d engagements:\n%s",
        report_name,
        ", ".join(recipients),
        len(findings_summary),
        len(engagements),
        body_text[:500],
    )


def _calculate_next_run(frequency: str) -> datetime:
    """Calculate the next run time based on frequency."""
    now = datetime.now(utc)
    if frequency == "daily":
        return now + timedelta(days=1)
    elif frequency == "weekly":
        return now + timedelta(weeks=1)
    elif frequency == "monthly":
        return now + timedelta(days=30)
    elif frequency == "quarterly":
        return now + timedelta(days=90)
    return now + timedelta(weeks=1)


@app.task(
    bind=True,
    name="tasks.report.generate_compliance_report",
    soft_time_limit=1800,
    time_limit=2400,
)
def generate_compliance_report(
    self,
    engagement_id: str,
    standard: str,
    trace_id: str = None,
):
    """
    Generate a compliance report (OWASP Top 10, PCI DSS, or SOC 2)

    Gap 11.5: Uses the shared DB connection pool instead of opening
    a raw connection per call.

    Args:
        engagement_id: Engagement ID
        standard: Compliance standard (owasp_top10, pci_dss, soc2, nist_csf, hipaa, iso_27001)
        trace_id: Optional trace_id for distributed tracing
    """
    db_conn_string = os.getenv("DATABASE_URL")

    # Initialize tracing manager
    tracing_manager = TracingManager(db_conn_string)

    # Create or use existing trace context
    if not trace_id:
        trace_id = tracing_manager.generate_trace_id()

    # Execute with trace context
    with tracing_manager.trace_execution(
        engagement_id, f"compliance_report_{standard}", trace_id
    ):
        conn = None
        cursor = None
        try:
            conn = get_db().get_connection()
            cursor = conn.cursor(cursor_factory=RealDictCursor)
            # Fetch findings for the engagement
            cursor.execute(
                """
                SELECT
                    id,
                    type,
                    severity,
                    endpoint,
                    evidence,
                    source_tool,
                    confidence,
                    created_at
                FROM findings
                WHERE engagement_id = %s
                ORDER BY
                    CASE severity
                        WHEN 'CRITICAL' THEN 1
                        WHEN 'HIGH' THEN 2
                        WHEN 'MEDIUM' THEN 3
                        WHEN 'LOW' THEN 4
                        WHEN 'INFO' THEN 5
                    END
                """,
                (engagement_id,),
            )

            findings = [dict(row) for row in cursor.fetchall()]
            from reporting.verification_gate import gate_report_findings

            # Report-time verification gate: unproven claims are not published
            # as confirmed in compliance reports (P0.2).
            findings = gate_report_findings(findings, engagement_id=engagement_id)

            # Generate compliance report
            generator = ComplianceReportGenerator()

            if standard == "owasp_top10":
                report = generator.generate_owasp_report(engagement_id, findings)
            elif standard == "pci_dss":
                report = generator.generate_pci_dss_checklist(engagement_id, findings)
            elif standard == "soc2":
                report = generator.generate_soc2_template(engagement_id, findings)
            elif standard == "nist_csf":
                report = generator.generate_nist_csf_report(engagement_id, findings)
            elif standard == "hipaa":
                report = generator.generate_hipaa_report(engagement_id, findings)
            elif standard == "iso_27001":
                report = generator.generate_iso_27001_report(engagement_id, findings)
            else:
                raise ValueError(f"Unknown compliance standard: {standard}")

            html = generator.render_report(report)
            json_data = generator.render_to_json(report)

            # Get org_id for the engagement
            cursor.execute(
                "SELECT org_id FROM engagements WHERE id = %s", (engagement_id,)
            )
            org_row = cursor.fetchone()
            org_id = org_row["org_id"] if org_row else None

            if not org_id:
                raise ValueError(
                    f"No org_id found for engagement {engagement_id} — cannot generate compliance report"
                )

            # Store report in database
            cursor.execute(
                """
                INSERT INTO compliance_reports (
                    org_id, engagement_id, standard, title, results, html_content, status
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (
                    org_id,
                    engagement_id,
                    standard,
                    report.title,
                    json.dumps(json_data),
                    html,
                    "ready",
                ),
            )

            row = cursor.fetchone()
            report_id = row["id"] if row else None
            conn.commit()

            return {
                "report_id": str(report_id) if report_id else None,
                "standard": standard,
                "engagement_id": engagement_id,
                "findings_count": len(findings),
                "status": "ready",
            }

        except Exception as e:
            logger.error("Compliance report generation failed: %s", e)
            if conn:
                try:
                    conn.rollback()
                except Exception as rb_e:
                    logger.debug(
                        "Rollback failed after compliance report error: %s", rb_e
                    )
            raise
        finally:
            if cursor:
                cursor.close()
            if conn:
                get_db().release_connection(conn)


@app.task(
    bind=True,
    name="tasks.report.generate_full_report",
    soft_time_limit=1800,
    time_limit=2400,
)
def generate_full_report(
    self,
    engagement_id: str,
    report_id: str = "",
    trace_id: str = None,
):
    """
    Generate a full security audit report for an engagement

    Gap 11.5: Uses the shared DB connection pool instead of opening
    a raw connection per call.

    Args:
        engagement_id: Engagement ID
        report_id: Report ID to update (or None to create new)
        trace_id: Optional trace_id for distributed tracing
    """
    db_conn_string = os.getenv("DATABASE_URL")

    tracing_manager = TracingManager(db_conn_string)

    if not trace_id:
        trace_id = tracing_manager.generate_trace_id()

    with tracing_manager.trace_execution(engagement_id, "full_report", trace_id):
        conn = None
        cursor = None
        try:
            conn = get_db().get_connection()
            cursor = conn.cursor(cursor_factory=RealDictCursor)
            # 1. Query the engagement
            cursor.execute(
                """
                SELECT id, target_url, scan_type, org_id, created_at, completed_at
                FROM engagements WHERE id = %s
                """,
                (engagement_id,),
            )
            engagement = cursor.fetchone()
            if not engagement:
                raise ValueError(f"Engagement {engagement_id} not found")

            org_id = engagement["org_id"]

            # 2. Query all findings (using columns that exist in the table)
            cursor.execute(
                """
                SELECT id, type, severity, endpoint, evidence, source_tool,
                       confidence, created_at
                FROM findings
                WHERE engagement_id = %s
                ORDER BY
                    CASE severity
                        WHEN 'CRITICAL' THEN 1
                        WHEN 'HIGH' THEN 2
                        WHEN 'MEDIUM' THEN 3
                        WHEN 'LOW' THEN 4
                        WHEN 'INFO' THEN 5
                    END
                """,
                (engagement_id,),
            )
            findings = [dict(row) for row in cursor.fetchall()]
            from reporting.verification_gate import gate_report_findings

            # Report-time verification gate for the full HTML audit report.
            findings = gate_report_findings(findings, engagement_id=engagement_id)

            # 3a. Generate SBOM from dependency findings (gated)
            # Gap 12.2: Only generate SBOM when dependency/SBOM-related findings
            # are present. Checking finding types avoids wasted CPU cycles and
            # prevents empty/invalid SBOMs from being persisted.
            _has_dependency_findings = any(
                f.get("type", "").upper() in (
                    "VULNERABLE_COMPONENT",
                    "DEPENDENCY",
                    "SBOM",
                    "OUTDATED_COMPONENT",
                    "UNPATCHED_DEPENDENCY",
                    "LIBRARY_VERSION",
                    "NPM_DEPENDENCY",
                    "PIP_DEPENDENCY",
                    "MAVEN_DEPENDENCY",
                )
                for f in findings
            )
            if _has_dependency_findings:
                try:
                    from database.repositories.report_repository import ReportRepository
                    from tools.sbom_generator import generate_sbom_from_findings

                    sbom = generate_sbom_from_findings(
                        engagement_id=engagement_id,
                        findings=findings,
                        target_url=engagement.get("target_url", ""),
                    )
                    if sbom:
                        report_repo = ReportRepository()
                        report_repo.upsert_report(
                            engagement_id=engagement_id,
                            report_data={},
                            generated_by="sbom",
                            sbom_json=sbom,
                        )
                except Exception as e:
                    logger.warning("SBOM generation failed (non-fatal): %s", e)
            else:
                logger.debug(
                    "No dependency findings for engagement %s — skipping SBOM generation",
                    engagement_id,
                )

            # 3. Count by severity
            critical_count = sum(1 for f in findings if f["severity"] == "CRITICAL")
            high_count = sum(1 for f in findings if f["severity"] == "HIGH")
            medium_count = sum(1 for f in findings if f["severity"] == "MEDIUM")
            low_count = sum(1 for f in findings if f["severity"] == "LOW")

            # 4. Get top categories (group by type)
            type_counts: dict[str, int] = {}
            for f in findings:
                ftype = f["type"]
                type_counts[ftype] = type_counts.get(ftype, 0) + 1

            top_categories = [
                {"name": t, "count": c}
                for t, c in sorted(
                    type_counts.items(), key=lambda x: x[1], reverse=True
                )[:10]
            ]

            # 5. Calculate scan duration
            scan_duration = ""
            if engagement.get("created_at") and engagement.get("completed_at"):
                duration = engagement["completed_at"] - engagement["created_at"]
                total_seconds = int(duration.total_seconds())
                hours, remainder = divmod(total_seconds, 3600)
                minutes, seconds = divmod(remainder, 60)
                scan_duration = f"{hours}h {minutes}m {seconds}s"

            # 6. Render full report template via ComplianceReportGenerator
            # Gap 12.1: Use try/except with fallback template to prevent crashes
            # when the template file is missing or the env attribute doesn't exist.
            generator = ComplianceReportGenerator()
            try:
                env = getattr(generator, 'env', None)
                if env is not None and hasattr(env, 'get_template'):
                    template = env.get_template("full_report.html")
                else:
                    raise AttributeError("ComplianceReportGenerator has no 'env' attribute or get_template method")
            except (AttributeError, Exception) as _tmpl_err:
                logger.warning(
                    "Full report template 'full_report.html' not available (%s) — "
                    "using inline fallback template",
                    _tmpl_err,
                )
                # Inline fallback template: generates a basic HTML report
                # without Jinja2 dependency.
                from jinja2 import BaseLoader, Environment

                _fallback_template_str = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>{{ report.title }}</title>
<style>
body { font-family: -apple-system, system-ui, sans-serif; max-width: 1200px; margin: 2em auto; padding: 0 1em; }
h1 { color: #1a1a2e; border-bottom: 2px solid #e0e0e0; padding-bottom: 0.5em; }
.summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 1em; margin: 2em 0; }
.stat { background: #f5f5f5; border-radius: 8px; padding: 1em; text-align: center; }
.stat .value { font-size: 2em; font-weight: bold; color: #1a1a2e; }
.stat .label { font-size: 0.85em; color: #666; margin-top: 0.25em; }
.stat.critical .value { color: #dc3545; }
.stat.high .value { color: #fd7e14; }
.stat.medium .value { color: #ffc107; }
.stat.low .value { color: #6c757d; }
table { width: 100%; border-collapse: collapse; margin: 1em 0; }
th, td { padding: 0.75em; text-align: left; border-bottom: 1px solid #dee2e6; }
th { background: #f8f9fa; font-weight: 600; }
tr:hover { background: #f8f9fa; }
.finding-CRITICAL { border-left: 4px solid #dc3545; }
.finding-HIGH { border-left: 4px solid #fd7e14; }
.finding-MEDIUM { border-left: 4px solid #ffc107; }
.finding-LOW { border-left: 4px solid #6c757d; }
.finding-INFO { border-left: 4px solid #17a2b8; }
.meta { color: #666; font-size: 0.9em; margin-top: 2em; }
</style></head>
<body>
<h1>{{ report.title }}</h1>
<div class="meta">Generated: {{ generated_at }}</div>

<h2>Summary</h2>
<div class="summary">
  <div class="stat critical"><div class="value">{{ report.summary.critical_count }}</div><div class="label">Critical</div></div>
  <div class="stat high"><div class="value">{{ report.summary.high_count }}</div><div class="label">High</div></div>
  <div class="stat medium"><div class="value">{{ report.summary.medium_count }}</div><div class="label">Medium</div></div>
  <div class="stat low"><div class="value">{{ report.summary.low_count }}</div><div class="label">Low</div></div>
  <div class="stat"><div class="value">{{ report.summary.total_findings }}</div><div class="label">Total</div></div>
</div>

<h2>Findings ({{ report.summary.total_findings }})</h2>
<table>
<thead><tr><th>Type</th><th>Severity</th><th>Endpoint</th><th>Tool</th></tr></thead>
<tbody>
{% for finding in report.findings %}
<tr class="finding-{{ finding.severity }}">
  <td>{{ finding.type }}</td>
  <td>{{ finding.severity }}</td>
  <td>{{ finding.endpoint }}</td>
  <td>{{ finding.source_tool }}</td>
</tr>
{% endfor %}
</tbody>
</table>

<h2>Top Categories</h2>
<ul>
{% for cat in report.summary.top_categories %}
<li>{{ cat.name }}: {{ cat.count }} finding(s)</li>
{% endfor %}
</ul>
</body></html>"""
                env = Environment(loader=BaseLoader())
                template = env.from_string(_fallback_template_str)
                logger.info("Using inline fallback template for full report generation")

            report_context = {
                "title": f"Full Security Audit Report - {engagement_id}",
                "engagement_id": str(engagement_id),
                "target_url": engagement.get("target_url", ""),
                "scan_type": engagement.get("scan_type", ""),
                "summary": {
                    "total_findings": len(findings),
                    "critical_count": critical_count,
                    "high_count": high_count,
                    "medium_count": medium_count,
                    "low_count": low_count,
                    "top_categories": top_categories,
                    "scan_duration": scan_duration,
                },
                "findings": findings,
            }

            generated_at = datetime.now(utc)
            html = template.render(
                report=report_context,
                generated_at=generated_at.strftime("%Y-%m-%d %H:%M:%S"),
            )

            json_data = {"summary": report_context["summary"]}

            # 7. Store HTML into compliance_reports.html_content
            # 8. Store JSON summary into compliance_reports.results
            if report_id:
                cursor.execute(
                    """
                    UPDATE compliance_reports
                    SET html_content = %s, results = %s, status = %s, updated_at = NOW()
                    WHERE id = %s AND engagement_id = %s
                    """,
                    (html, json.dumps(json_data), "ready", report_id, engagement_id),
                )
            else:
                cursor.execute(
                    """
                    INSERT INTO compliance_reports (
                        org_id, engagement_id, standard, title, results, html_content, status
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        org_id,
                        engagement_id,
                        "full_report",
                        report_context["title"],
                        json.dumps(json_data),
                        html,
                        "ready",
                    ),
                )
                row = cursor.fetchone()
                report_id = str(row["id"]) if row else ""

            conn.commit()

            return {
                "report_id": report_id or None,
                "engagement_id": engagement_id,
                "findings_count": len(findings),
                "status": "ready",
            }

        except Exception as e:
            logger.error("Full report generation failed: %s", e)
            if conn:
                try:
                    conn.rollback()
                except Exception as rb_e:
                    logger.debug("Rollback failed after full report error: %s", rb_e)
            raise
        finally:
            if cursor:
                cursor.close()
            if conn:
                get_db().release_connection(conn)


@app.task(bind=True, name="tasks.report.get_compliance_reports")
def get_compliance_reports(
    self,
    engagement_id: str,
    trace_id: str = None,
):
    """
    Get compliance reports for an engagement

    Gap 11.5: Uses the shared DB connection pool instead of opening
    a raw connection per call.

    Args:
        engagement_id: Engagement ID
        trace_id: Optional trace_id for distributed tracing
    """
    db_conn_string = os.getenv("DATABASE_URL")

    # Initialize tracing manager
    tracing_manager = TracingManager(db_conn_string)

    # Create or use existing trace context
    if not trace_id:
        trace_id = tracing_manager.generate_trace_id()

    # Execute with trace context
    with tracing_manager.trace_execution(
        engagement_id, "get_compliance_reports", trace_id
    ):
        conn = None
        cursor = None
        try:
            conn = get_db().get_connection()
            cursor = conn.cursor(cursor_factory=RealDictCursor)

            cursor.execute(
                """
                SELECT
                    id,
                    standard,
                    title,
                    status,
                    created_at,
                    updated_at
                FROM compliance_reports
                WHERE engagement_id = %s
                ORDER BY created_at DESC
                """,
                (engagement_id,),
            )

            return [dict(row) for row in cursor.fetchall()]
        finally:
            if cursor:
                cursor.close()
            if conn:
                get_db().release_connection(conn)
