"""Argus CLI — main entry point and argument parser."""

from __future__ import annotations

import argparse
import logging
import sys
import tempfile
from pathlib import Path

from cli.cmd import (
    assess,
    chain,
    coordination,
    coverage,
    dashboard,
    diff,
    flows,
    graph_coverage,
    health,
    init,
    lifecycle,
    memory_gc,
    recon,
    remember,
    report,
    resume,
    scan,
    scope,
    spec,
    supervision,
    surface,
    timeline,
    trends,
    triage,
    verify,
)
from cli.cmd import (
    list as list_cmd,
)

logger = logging.getLogger("cli")


def _positive_int(value: str) -> int:
    """argparse type for a read bound: reject zero and negative values.

    A negative SQLite ``LIMIT`` means "no limit", so ``--limit -1`` would remove
    the bound a caller believed they had set. Refusing it at parse time keeps the
    documented default meaningful.
    """
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"{value!r} is not an integer") from None
    if number < 1:
        raise argparse.ArgumentTypeError(
            f"{number} is not a valid limit; use a positive integer"
        )
    return number


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="argus",
        description="Argus — autonomous security assessment platform",
        epilog="Run 'argus <command> --help' for command-specific help.",
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # argus assess
    assess_parser = subparsers.add_parser(
        "assess", help="Run a full assessment (recon -> scan -> analyze -> report)"
    )
    assess_parser.add_argument("target", help="Target URL to assess")
    assess_parser.add_argument(
        "--aggressiveness", "-a",
        choices=["light", "moderate", "aggressive"],
        default="moderate",
        help="Scan aggressiveness level (default: moderate)",
    )
    # CLI always runs in local/SQLite mode — no Docker/Postgres needed.
    # The --local flag is implicit; remove DATABASE_URL to force offline mode.
    assess_parser.add_argument(
        "--local", action="store_true",
        help="Run in standalone mode (no Docker/Postgres/Redis required; uses SQLite)",
    )
    assess_parser.add_argument(
        "--db", "-d",
        default=None,
        help="SQLite database path (default: in-memory, ephemeral; with --local: ~/.argus/assessments/assessments.db)",
    )
    assess_parser.add_argument(
        "--output", "-o",
        default=None,
        help="Output results to file (JSON)",
    )
    assess_parser.add_argument(
        "--format", "-f",
        choices=["json", "markdown"],
        default="json",
        help="Output format (default: json)",
    )
    assess_parser.add_argument(
        "--llm-refine", action="store_true",
        help="Enable LLM-driven replanning between phases (requires LLM API key)",
    )
    assess_parser.add_argument(
        "--operator", default=None,
        help="Operator identity authorizing state-changing lab investigations",
    )
    assess_parser.add_argument(
        "--identities-json", default=None,
        help="JSON file with deterministic lab identities (role -> headers or identities map)",
    )
    assess_parser.add_argument(
        "--source-repo", default=None,
        help="Authorized local source checkout for source-level investigation strategies",
    )
    assess_parser.add_argument(
        "--source-allowed-root", action="append", default=None,
        help="Authorized root for source proof containment (repeatable)",
    )
    assess_parser.add_argument(
        "--coverage-max-strategies", type=int, default=None,
        help="Per-run cap on coverage strategies selected by the planner (default 3)",
    )
    assess_parser.add_argument(
        "--coverage-request-budget", type=int, default=None,
        help="Per-run request budget for planner-selected coverage strategies (default 120)",
    )
    assess_parser.add_argument(
        "--coverage-reset-lab", action="store_true",
        help="Reset the approved local lab (POST /api/reset) before each coverage strategy",
    )

    # argus scan
    scan_parser = subparsers.add_parser(
        "scan", help="Run scan phase only"
    )
    scan_parser.add_argument("target", help="Target URL to scan")
    scan_parser.add_argument(
        "--aggressiveness", "-a",
        choices=["light", "moderate", "aggressive"],
        default="moderate",
    )
    scan_parser.add_argument(
        "--local", action="store_true",
        help="Run in standalone mode (no Docker/Postgres/Redis required; uses SQLite)",
    )
    scan_parser.add_argument(
        "--db", "-d", default=None,
        help="SQLite database path",
    )
    scan_parser.add_argument(
        "--format", "-f",
        choices=["json", "text"],
        default="json",
        help="Output format (json is the machine-readable default)",
    )
    scan_parser.add_argument(
        "--no-cache",
        action="store_true",
        help=argparse.SUPPRESS,  # accepted for automation callers; scans always run fresh
    )

    # argus report
    report_parser = subparsers.add_parser(
        "report", help="Generate a report from existing findings"
    )
    report_parser.add_argument(
        "engagement_id", help="Engagement UUID"
    )
    report_parser.add_argument(
        "--output", "-o", default=None,
        help="Output file path",
    )
    report_parser.add_argument(
        "--format", "-f",
        choices=["json", "html", "pdf", "markdown", "sarif"],
        default="json",
        help="Report format (default: json)",
    )
    report_parser.add_argument(
        "--open", action="store_true",
        help="Open HTML report in browser after saving (HTML only)",
    )
    report_parser.add_argument(
        "--coverage", action="store_true",
        help="Show phase coverage report (planned vs executed phases)",
    )
    report_parser.add_argument(
        "--compliance", type=str, default=None,
        choices=["owasp_top10", "pci_dss", "soc2", "nist_csf", "hipaa", "iso_27001"],
        help="Generate a compliance-specific report (owasp_top10, pci_dss, soc2, nist_csf, hipaa, iso_27001)",
    )
    report_parser.add_argument(
        "--local", action="store_true",
        help="Use SQLite from local mode (reads from ~/.argus/assessments/assessments.db)",
    )
    report_parser.add_argument(
        "--db", "-d", default=None,
        help="SQLite database path",
    )

    # argus list
    list_parser = subparsers.add_parser(
        "list", help="List recent engagements"
    )
    list_parser.add_argument(
        "--limit", "-n", type=int, default=20,
        help="Max engagements to show (default: 20)",
    )
    list_parser.add_argument(
        "--local", action="store_true",
        help="List engagements from local SQLite database (~/.argus/assessments/assessments.db)",
    )
    list_parser.add_argument(
        "--db", "-d", default=None,
        help="SQLite database path",
    )

    # argus init
    init_parser = subparsers.add_parser(
        "init", help="Initialize Argus configuration (generate keys, create .env, run preflight)"
    )
    init_parser.add_argument(
        "--force", "-f", action="store_true",
        help="Overwrite existing .env file (creates backup)",
    )

    # argus health
    health_parser = subparsers.add_parser(
        "health", help="Check tool health and display status"
    )
    health_parser.add_argument(
        "--verbose", "-v", action="store_true",
        help="Show all tools including healthy ones (default: only degraded/unavailable)",
    )
    health_parser.add_argument(
        "--timeout", "-t", type=int, default=None,
        help="Probe timeout in seconds per tool (default: 10)",
    )

    # argus resume
    resume_parser = subparsers.add_parser(
        "resume", help="Resume a crashed assessment from its last checkpoint"
    )
    resume_parser.add_argument(
        "engagement_id", help="Engagement UUID to resume"
    )
    resume_parser.add_argument(
        "--local", action="store_true",
        help="Resume from local SQLite database (~/.argus/assessments/assessments.db)",
    )
    resume_parser.add_argument(
        "--db", "-d", default=None,
        help="SQLite database path",
    )
    resume_parser.add_argument(
        "--postgres", action="store_true",
        help="Resume a PostgreSQL-backed engagement using DATABASE_URL",
    )
    resume_parser.add_argument(
        "--output", "-o",
        default=None,
        help="Output results to file (JSON)",
    )
    resume_parser.add_argument(
        "--llm-refine", action="store_true",
        help="Enable LLM-driven replanning between phases (requires LLM API key)",
    )

    # argus verify
    verify_parser = subparsers.add_parser(
        "verify", help="Re-verify findings and produce remediation diff report"
    )
    verify_parser.add_argument(
        "engagement_id", help="Engagement UUID to verify"
    )
    verify_parser.add_argument(
        "--output", "-o", default=None,
        help="Output verification report to file (JSON)",
    )
    verify_parser.add_argument(
        "--local", action="store_true",
        help="Use SQLite from local mode (reads from ~/.argus/assessments/assessments.db)",
    )
    verify_parser.add_argument(
        "--db", "-d", default=None,
        help="SQLite database path",
    )

    # argus trends
    trends_parser = subparsers.add_parser(
        "trends", help="Show cross-engagement trend analysis"
    )
    trends_parser.add_argument(
        "--domain", type=str, default=None,
        help="Filter to engagements matching this domain",
    )
    trends_parser.add_argument(
        "--last-n-days", type=int, default=None,
        help="Only consider engagements from the last N days",
    )
    trends_parser.add_argument(
        "--min-severity", type=str, default=None,
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        help="Minimum severity to include (default: all)",
    )
    trends_parser.add_argument(
        "--verbose", "-v", action="store_true",
        help="Show additional detail (tools, findings over time)",
    )
    trends_parser.add_argument(
        "--local", action="store_true",
        help="Analyze local SQLite database (~/.argus/assessments/assessments.db)",
    )
    trends_parser.add_argument(
        "--db", "-d", default=None,
        help="SQLite database path",
    )

    # argus coverage
    coverage_parser = subparsers.add_parser(
        "coverage",
        help=(
            "Report security coverage: what Argus can test, what it actually "
            "tested, and what is evidenced or verified"
        ),
    )
    coverage_parser.add_argument(
        "--engagement",
        "-e",
        default=None,
        help="Engagement id (UUID, or a local engagement id for annotations)",
    )
    coverage_parser.add_argument(
        "--target",
        default="",
        help="Target used for applicability (default: read from the engagement)",
    )
    coverage_parser.add_argument(
        "--target-kind",
        action="append",
        choices=["web", "api", "host", "network", "code", "cloud"],
        help=(
            "Target kind for applicability; repeat for several. Overrides "
            "inference from --target"
        ),
    )
    coverage_parser.add_argument(
        "--run",
        default="",
        help=(
            "Run label. Scopes annotations; execution rows carry no run column "
            "(reported as a limitation)"
        ),
    )
    coverage_parser.add_argument(
        "--registry",
        action="store_true",
        help="Show taxonomy-wide capability availability (no engagement needed)",
    )
    coverage_parser.add_argument(
        "--objective",
        default=None,
        help="Objective id to annotate (with --state and --reason)",
    )
    coverage_parser.add_argument(
        "--state",
        choices=["planned", "blocked", "not_applicable", "inconclusive"],
        default=None,
        help="Annotation state; executed/verified are not declarable",
    )
    coverage_parser.add_argument(
        "--reason",
        default=None,
        help="Why the objective is in that state (required)",
    )
    coverage_parser.add_argument(
        "--recorded-by",
        default="",
        help="Who recorded the annotation",
    )
    coverage_parser.add_argument(
        "--json", action="store_true", help="Emit the full summary as JSON"
    )
    coverage_parser.add_argument(
        "--markdown", action="store_true", help="Emit a Markdown report"
    )
    coverage_parser.add_argument(
        "--fail-on-gaps",
        action="store_true",
        help="Exit 1 when assessable objectives are unassessed or lack evidence",
    )

    # argus graph-coverage
    graph_coverage_parser = subparsers.add_parser(
        "graph-coverage",
        help="Report graph asset coverage against the engagement's approved scope",
    )
    graph_coverage_parser.add_argument(
        "--engagement", "-e", required=True, help="Engagement UUID"
    )
    graph_coverage_parser.add_argument(
        "--json", action="store_true", help="Emit the full report as JSON"
    )
    graph_coverage_parser.add_argument(
        "--schedule",
        action="store_true",
        help="Create planner frontier/todo work for the reported gaps",
    )

    # argus lifecycle
    lifecycle_parser = subparsers.add_parser(
        "lifecycle",
        help="Inspect or close out an engagement's execution lifecycle",
    )
    lifecycle_sub = lifecycle_parser.add_subparsers(dest="lifecycle_action")

    lifecycle_status = lifecycle_sub.add_parser(
        "status", help="Show closeout state and stale executions (read-only)"
    )
    lifecycle_status.add_argument("engagement_id", help="Engagement id")
    lifecycle_status.add_argument(
        "--stale", action="store_true",
        help="Also report non-terminal worker sessions older than the staleness window",
    )
    lifecycle_status.add_argument(
        "--json", action="store_true", help="Emit the lifecycle view as JSON"
    )

    lifecycle_closeout = lifecycle_sub.add_parser(
        "closeout", help="Run engagement teardown and record the result"
    )
    lifecycle_closeout.add_argument("engagement_id", help="Engagement id")
    lifecycle_closeout.add_argument(
        "--outcome",
        choices=["completed", "failed", "cancelled", "interrupted", "unknown"],
        default="unknown",
        help="Execution outcome the teardown is closing out (default: unknown)",
    )
    lifecycle_closeout.add_argument(
        "--reason", default="", help="Why the engagement stopped"
    )
    lifecycle_closeout.add_argument(
        "--dry-run", action="store_true",
        help="Show the current state without running teardown",
    )
    lifecycle_closeout.add_argument(
        "--json", action="store_true", help="Emit the closeout record as JSON"
    )

    lifecycle_pre_gate = lifecycle_sub.add_parser(
        "pre-gate",
        help="Read-only pass over prior work and duplicate steps",
    )
    lifecycle_pre_gate.add_argument("engagement_id", help="Engagement id")
    lifecycle_pre_gate.add_argument(
        "--target", default="", help="Target the proposed steps apply to"
    )
    lifecycle_pre_gate.add_argument(
        "--step",
        action="append",
        default=[],
        metavar="TOOL:ENDPOINT",
        help="Proposed step (repeatable), e.g. sqlmap:/login",
    )
    lifecycle_pre_gate.add_argument(
        "--json", action="store_true", help="Emit the pre-gate report as JSON"
    )

    # argus scope
    scope_parser = subparsers.add_parser(
        "scope",
        help="Show the effective authorization for an engagement (read-only)",
    )
    scope_parser.add_argument(
        "engagement_id", nargs="?", default="",
        help="Engagement UUID (omit to show the environment-level scope)",
    )
    scope_parser.add_argument(
        "--check", action="append", default=[], metavar="TARGET",
        help="Ask the execution boundary whether TARGET would be authorized (repeatable)",
    )
    scope_parser.add_argument("--json", action="store_true", help="Emit the scope view as JSON")
    scope_parser.add_argument(
        "--local", action="store_true",
        help="Resolve in local mode (no PostgreSQL authority available)",
    )
    scope_parser.add_argument("--db", "-d", default=None, help="SQLite database path")

    # argus surface
    surface_parser = subparsers.add_parser(
        "surface", help="List the discovered surface of an engagement (read-only)"
    )
    surface_parser.add_argument("engagement_id", help="Engagement UUID")
    surface_parser.add_argument(
        "--min-severity", default=None,
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        help="Only include findings at or above this severity",
    )
    surface_parser.add_argument(
        "--limit", type=_positive_int, default=5000,
        help="Max findings to read (default: 5000)",
    )
    surface_parser.add_argument("--json", action="store_true", help="Emit the surface as JSON")
    surface_parser.add_argument(
        "--local", action="store_true",
        help="Read local SQLite (~/.argus/assessments/assessments.db)",
    )
    surface_parser.add_argument("--db", "-d", default=None, help="SQLite database path")

    # argus recon
    recon_parser = subparsers.add_parser(
        "recon", help="Run only the reconnaissance phase against a target"
    )
    recon_parser.add_argument("target", help="Target URL to recon")
    recon_parser.add_argument(
        "--aggressiveness", "-a",
        choices=["light", "moderate", "aggressive"],
        default="moderate",
        help="Recon aggressiveness level (default: moderate)",
    )
    recon_parser.add_argument(
        "--dry-run", action="store_true",
        help="List the registry's recon tools without creating an engagement or running one",
    )
    recon_parser.add_argument(
        "--format", "-f", choices=["json", "text"], default="text",
        help="Output format (default: text)",
    )
    recon_parser.add_argument(
        "--local", action="store_true",
        help="Run in standalone mode (no Docker/Postgres/Redis required; uses SQLite)",
    )
    recon_parser.add_argument("--db", "-d", default=None, help="SQLite database path")

    # argus chain
    chain_parser = subparsers.add_parser(
        "chain", help="Report attack chains and risk-ranked paths (read-only)"
    )
    chain_parser.add_argument("engagement_id", help="Engagement UUID")
    chain_parser.add_argument(
        "--limit", type=_positive_int, default=5000,
        help="Max findings to read (default: 5000)",
    )
    chain_parser.add_argument(
        "--paths", type=int, default=10, help="Max risk-ranked paths to show (default: 10)"
    )
    chain_parser.add_argument(
        "--min-risk", type=float, default=0.0, help="Drop paths below this risk score"
    )
    chain_parser.add_argument("--json", action="store_true", help="Emit the report as JSON")
    chain_parser.add_argument(
        "--local", action="store_true",
        help="Read local SQLite (~/.argus/assessments/assessments.db)",
    )
    chain_parser.add_argument("--db", "-d", default=None, help="SQLite database path")

    # argus diff
    diff_parser = subparsers.add_parser(
        "diff", help="Compare findings between two engagements"
    )
    diff_parser.add_argument("previous_engagement", help="Earlier engagement UUID")
    diff_parser.add_argument("current_engagement", help="Later engagement UUID")
    diff_parser.add_argument("--json", action="store_true", help="Emit the diff as JSON")
    diff_parser.add_argument(
        "--local", action="store_true",
        help="Read local SQLite (~/.argus/assessments/assessments.db)",
    )
    diff_parser.add_argument("--db", "-d", default=None, help="SQLite database path")

    # argus triage
    triage_parser = subparsers.add_parser(
        "triage", help="Rank an engagement's findings by confidence (read-only)"
    )
    triage_parser.add_argument("engagement_id", help="Engagement UUID")
    triage_parser.add_argument(
        "--top", type=int, default=0, help="Show only the top N findings (default: all)"
    )
    triage_parser.add_argument(
        "--min-confidence", type=float, default=0.0,
        help="Drop findings below this confidence score",
    )
    triage_parser.add_argument(
        "--limit", type=_positive_int, default=5000,
        help="Max findings to read (default: 5000)",
    )
    triage_parser.add_argument("--json", action="store_true", help="Emit the ranking as JSON")
    triage_parser.add_argument(
        "--local", action="store_true",
        help="Read local SQLite (~/.argus/assessments/assessments.db)",
    )
    triage_parser.add_argument("--db", "-d", default=None, help="SQLite database path")

    # argus remember
    remember_parser = subparsers.add_parser(
        "remember",
        help="Record an operator hypothesis or observation in the engagement journal",
    )
    remember_parser.add_argument("engagement_id", help="Engagement UUID")
    remember_parser.add_argument("text", help="The hypothesis or observation text")
    remember_parser.add_argument(
        "--status", choices=["active", "rejected"], default="active",
        help="Hypothesis status (default: active)",
    )
    remember_parser.add_argument(
        "--confidence", type=float, default=None,
        help="Hypothesis confidence between 0 and 1 (optional)",
    )
    remember_parser.add_argument(
        "--evidence", action="append", default=[], metavar="REF",
        help="Evidence reference to attach (repeatable); a pointer, not a proof",
    )
    remember_parser.add_argument(
        "--observation-kind",
        choices=["endpoint", "parameter", "auth", "failure"],
        default="",
        help=(
            "Record an observation of this kind instead of a hypothesis. "
            "Findings and verification are not declarable from the CLI"
        ),
    )
    remember_parser.add_argument(
        "--source-tool", default="", help="Tool credited with the observation (default: cli)"
    )
    remember_parser.add_argument("--json", action="store_true", help="Emit the result as JSON")
    remember_parser.add_argument(
        "--local", action="store_true",
        help="Use the local SQLite journal (~/.argus/assessments/assessments.db)",
    )
    remember_parser.add_argument("--db", "-d", default=None, help="SQLite database path")

    # argus memory-gc
    memory_gc_parser = subparsers.add_parser(
        "memory-gc",
        help="Report an engagement's memory state (collection requires Phase 3)",
    )
    memory_gc_parser.add_argument(
        "engagement_id", nargs="+", help="Engagement UUID (repeatable)"
    )
    memory_gc_parser.add_argument(
        "--apply", action="store_true",
        help=(
            "Prune verified superseded compaction snapshots (requires --confirm; "
            "journal events and memory entries are never deleted)"
        ),
    )
    memory_gc_parser.add_argument(
        "--confirm", action="store_true",
        help="Confirm destructive snapshot retention for --apply",
    )
    memory_gc_parser.add_argument("--json", action="store_true", help="Emit the report as JSON")
    memory_gc_parser.add_argument(
        "--local", action="store_true",
        help="Use the local SQLite journal (~/.argus/assessments/assessments.db)",
    )
    memory_gc_parser.add_argument("--db", "-d", default=None, help="SQLite database path")

    # argus timeline
    timeline_parser = subparsers.add_parser(
        "timeline",
        help=(
            "Reconstruct an engagement's recorded execution timeline "
            "(read-only; does not replay commands)"
        ),
    )
    timeline_parser.add_argument("engagement_id", help="Engagement UUID")
    timeline_parser.add_argument(
        "--json", action="store_true", help="Emit the full timeline document as JSON"
    )
    timeline_parser.add_argument(
        "--markdown", action="store_true", help="Emit the timeline as Markdown"
    )
    timeline_parser.add_argument(
        "--output", "-o", default=None, help="Write the export to this file"
    )
    timeline_parser.add_argument(
        "--local", action="store_true",
        help="Read the local SQLite continuity journal",
    )
    timeline_parser.add_argument(
        "--db", "-d", default=None, help="SQLite continuity journal path"
    )

    # argus coordination
    coordination_parser = subparsers.add_parser(
        "coordination",
        help=(
            "Show the shared-state agent coordination view for an engagement "
            "(read-only operator dashboard)"
        ),
    )
    coordination_parser.add_argument("engagement_id", help="Engagement id")
    coordination_parser.add_argument(
        "--json", action="store_true", help="Emit the coordination snapshot as JSON"
    )
    coordination_parser.add_argument(
        "--markdown", action="store_true", help="Emit the coordination view as Markdown"
    )
    coordination_parser.add_argument(
        "--output", "-o", default=None, help="Write the rendered view to this file"
    )
    coordination_parser.add_argument(
        "--db", "-d", default=None, help="SQLite coordination database path"
    )
    coordination_parser.add_argument(
        "--dsn", default=None, help="PostgreSQL DSN for the coordination database"
    )
    coordination_parser.add_argument(
        "--reconcile-tasks",
        metavar="ENGAGEMENT_DB",
        default=None,
        help=(
            "Compare the TUI SQLite assessment_tasks ledger in ENGAGEMENT_DB "
            "with coord_tasks and report divergence (F-15)"
        ),
    )

    # argus dashboard (F-16: source-controlled local-mode dashboard snapshot)
    dashboard_parser = subparsers.add_parser(
        "dashboard",
        help="Show real engagement/finding metrics from local SQLite and PG views",
    )
    dashboard_parser.add_argument(
        "--json", action="store_true", help="Emit the dashboard snapshot as JSON"
    )
    dashboard_parser.add_argument(
        "--limit", type=_positive_int, default=20, help="Recent engagements to include (default: 20)"
    )
    dashboard_parser.add_argument(
        "--db", "-d", default=None, help="Python local SQLite database path"
    )

    # argus supervision
    supervision_parser = subparsers.add_parser(
        "supervision",
        help=(
            "Run an investigation supervision bridge command "
            "(objectives, replan, skills, tool receipts)"
        ),
    )
    supervision_parser.add_argument(
        "supervision_command",
        help="Bridge command, e.g. state, objective-create, replan, capabilities",
    )
    supervision_parser.add_argument(
        "--payload", default="", help="JSON payload (default: read stdin)"
    )
    supervision_parser.add_argument(
        "--db", "-d", default=None, help="SQLite database path"
    )

    # argus spec
    spec_parser = subparsers.add_parser(
        "spec",
        help="Inspect the SPEC experience catalogue and run explicit recalls",
    )
    spec_sub = spec_parser.add_subparsers(dest="spec_command")

    spec_list = spec_sub.add_parser("list", help="List recorded experiences")
    spec_list.add_argument("--limit", type=_positive_int, default=50)
    spec_list.add_argument(
        "--kind", choices=["experience", "diagnostic", "intent"], default="",
        help="Only records of this kind",
    )
    spec_list.add_argument(
        "--state", default="",
        help="Only records in this state (verified, stale, attempted, ...)",
    )
    spec_list.add_argument("--json", action="store_true")
    spec_list.add_argument("--local", action="store_true")

    spec_show = spec_sub.add_parser("show", help="Show one experience")
    spec_show.add_argument("experience_id")
    spec_show.add_argument("--json", action="store_true")
    spec_show.add_argument("--local", action="store_true")

    spec_stats = spec_sub.add_parser("stats", help="Aggregate catalogue state")
    spec_stats.add_argument("--json", action="store_true")
    spec_stats.add_argument("--local", action="store_true")

    spec_recall = spec_sub.add_parser(
        "recall", help="Run a recall for an objective and print the packet"
    )
    spec_recall.add_argument("objective")
    spec_recall.add_argument("--category", default="")
    spec_recall.add_argument(
        "--engagement-id", default="",
        help="Current engagement, read only to apply its policy constraints",
    )
    spec_recall.add_argument("--limit", type=_positive_int, default=3)
    spec_recall.add_argument("--json", action="store_true")
    spec_recall.add_argument("--local", action="store_true")

    spec_audit = spec_sub.add_parser(
        "audit",
        help=(
            "List provenance mismatches, or with --reconcile audit/quarantine "
            "records citing dangling verification proofs"
        ),
    )
    spec_audit.add_argument("--json", action="store_true")
    spec_audit.add_argument("--local", action="store_true")
    spec_audit.add_argument(
        "--reconcile",
        action="store_true",
        help="Audit records citing missing/invalid verification results (dry-run unless --apply)",
    )
    spec_audit.add_argument(
        "--apply",
        action="store_true",
        help="With --reconcile, quarantine dangling-proof records instead of only reporting them",
    )

    spec_remember = spec_sub.add_parser(
        "remember",
        help=(
            "Record what one of the operator's phrases means (tenant knowledge, "
            "never an authorization)"
        ),
    )
    spec_remember.add_argument("--phrase", required=True, help="The words used")
    spec_remember.add_argument(
        "--meaning", required=True, help="What those words mean operationally"
    )
    spec_remember.add_argument(
        "--engagement-id", required=True, help="Engagement that owns the tenant"
    )
    spec_remember.add_argument("--json", action="store_true")
    spec_remember.add_argument("--local", action="store_true")

    for _spec_sub in (
        spec_list, spec_show, spec_stats, spec_recall, spec_audit, spec_remember
    ):
        _spec_sub.add_argument("--db", "-d", default=None, help="SQLite database path")
    for _spec_sub in (spec_list, spec_show, spec_stats, spec_audit):
        _spec_sub.add_argument(
            "--engagement-id", default="",
            help=(
                "Engagement whose tenant owns the records to read. Reads are "
                "never global; when omitted, the catalogue is read only if "
                "exactly one tenant owns records locally"
            ),
        )

    # argus business-flows — W2/W3/W4/W6 operator surface (flows, provisioning, gates)
    business_flows_parser = subparsers.add_parser(
        "business-flows",
        help="Business flow operations: flows, provisioning, approvals, gates",
    )
    flows_sub = business_flows_parser.add_subparsers(dest="flows_command")

    flows_list = flows_sub.add_parser("flows", help="List bundled flow templates")
    flows_list.add_argument("--json", action="store_true")
    flows_list.add_argument("--domain", default="", help="Only flows in this domain")
    flows_list.add_argument("--tag", default="", help="Only flows with this tag")

    flows_approve = flows_sub.add_parser(
        "flow-approve", help="Record operator approval for a business flow"
    )
    flows_approve.add_argument("engagement_id")
    flows_approve.add_argument("flow_id", help="Template id or JSON path")
    flows_approve.add_argument("--target", required=True)
    flows_approve.add_argument("--approved-by", required=True)
    flows_approve.add_argument("--reason", default="")

    flows_run = flows_sub.add_parser("flow-run", help="Run a business flow")
    flows_run.add_argument("engagement_id")
    flows_run.add_argument("flow_id", help="Template id or JSON path")
    flows_run.add_argument("--target", required=True)
    flows_run.add_argument(
        "--identities", default="", help="JSON role->headers mapping"
    )
    flows_run.add_argument("--dry-run", action="store_true")

    flows_lab = flows_sub.add_parser(
        "lab-approve", help="Approve a disposable lab target for flow runs"
    )
    flows_lab.add_argument("engagement_id")
    flows_lab.add_argument("--target", required=True)
    flows_lab.add_argument("--approved-by", required=True)
    flows_lab.add_argument("--reason", default="")

    flows_prov_enable = flows_sub.add_parser(
        "provision-enable", help="Opt an engagement into automatic account provisioning"
    )
    flows_prov_enable.add_argument("engagement_id")
    flows_prov_enable.add_argument("--disable", action="store_true")
    flows_prov_enable.add_argument("--retention-days", type=int, default=7)
    flows_prov_enable.add_argument("--max-accounts", type=int, default=2)

    flows_prov_approve = flows_sub.add_parser(
        "provision-approve", help="Approve privileged test-account creation"
    )
    flows_prov_approve.add_argument("engagement_id")
    flows_prov_approve.add_argument("--approved-by", required=True)
    flows_prov_approve.add_argument("--reason", default="")

    flows_rate = flows_sub.add_parser(
        "rate-limit-approve", help="Approve a controlled rate-limit burst"
    )
    flows_rate.add_argument("engagement_id")
    flows_rate.add_argument("endpoint_class")
    flows_rate.add_argument("--target", default="")
    flows_rate.add_argument("--approved-by", required=True)
    flows_rate.add_argument("--reason", default="")

    flows_gate = flows_sub.add_parser(
        "promotion-gate", help="Validate the W6.2 coverage promotion gate"
    )
    flows_gate.add_argument("--json", action="store_true")

    flows_health = flows_sub.add_parser(
        "health", help="Run the five-level tool health check"
    )
    flows_health.add_argument("--results", default="")
    flows_health.add_argument("--json", action="store_true")

    flows_regress = flows_sub.add_parser(
        "regression", help="Run the regression matrix"
    )
    flows_regress.add_argument("--target", required=True)
    flows_regress.add_argument("--checklist", default="")
    flows_regress.add_argument("--records", default="")
    flows_regress.add_argument("--engagement-id", default="")
    flows_regress.add_argument("--matrix", default="")
    flows_regress.add_argument("--health-records", default="")
    flows_regress.add_argument("--dry-run", action="store_true")
    flows_regress.add_argument("--json", action="store_true")

    return parser


def main() -> int:
    """Main entry point."""
    parser = build_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return 0

    # Set default database path (unless --local is used, which manages its own path).
    # `spec` resolves its catalogue from the engagement's tenant (and its own
    # default local database); injecting the generic CLI temp path here would
    # shadow that and point it at an unrelated, usually empty, SQLite file.
    if (
        getattr(args, "command", "") not in ("spec", "dashboard")
        and not getattr(args, "db", None)
        and not getattr(args, "local", False)
    ):
        # Default: a temp file that persists across commands
        db_dir = Path(tempfile.gettempdir()) / "argus-local"
        db_dir.mkdir(parents=True, exist_ok=True)
        args.db = str(db_dir / "argus.db")

    commands = {
        "assess": assess.cmd_assess,
        "scan": scan.cmd_scan,
        "report": report.cmd_report,
        "list": list_cmd.cmd_list,
        "health": health.cmd_health,
        "resume": resume.cmd_resume,
        "trends": trends.cmd_trends,
        "verify": verify.cmd_verify,
        "init": init.cmd_init,
        "graph-coverage": graph_coverage.cmd_graph_coverage,
        "coverage": coverage.cmd_coverage,
        "lifecycle": lifecycle.cmd_lifecycle,
        "scope": scope.cmd_scope,
        "surface": surface.cmd_surface,
        "recon": recon.cmd_recon,
        "chain": chain.cmd_chain,
        "diff": diff.cmd_diff,
        "triage": triage.cmd_triage,
        "remember": remember.cmd_remember,
        "memory-gc": memory_gc.cmd_memory_gc,
        "timeline": timeline.cmd_timeline,
        "coordination": coordination.cmd_coordination,
        "dashboard": dashboard.cmd_dashboard,
        "supervision": supervision.cmd_supervision,
        "spec": spec.cmd_spec,
        "business-flows": flows.cmd_flows,
    }

    cmd_fn = commands.get(args.command)
    if cmd_fn:
        return cmd_fn(args)

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
