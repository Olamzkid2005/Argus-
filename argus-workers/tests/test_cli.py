"""Tests for cli.py — standalone CLI argument parsing and command dispatch."""

from __future__ import annotations

import argparse
import json
import sys
from unittest.mock import patch

import pytest

from cli import build_parser, main

# ── Argument parsing tests ──────────────────────────────────────────────


class TestBuildParser:
    """Validate argument parser structure for all 7 commands."""

    def test_parser_returns_argument_parser(self):
        """build_parser() returns an ArgumentParser."""
        parser = build_parser()
        assert parser is not None
        assert parser.prog == "argus"

    def test_parser_has_all_subcommands(self):
        """Every command in main()'s dispatch table is registered as a subparser."""
        parser = build_parser()
        # Access subparsers via _subparsers internal (no public API for this)
        actions = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
        assert len(actions) == 1
        subparsers = actions[0].choices
        assert set(subparsers.keys()) == {
            "assess", "init", "scan", "report", "list", "health", "resume", "trends",
            "verify", "graph-coverage", "coverage", "lifecycle",
            # Phase 4 — command surface
            "scope", "surface", "recon", "chain", "diff", "triage", "remember",
            "memory-gc",
            # Execution timeline
            "timeline",
            # Shared-state coordination operator view
            "coordination",
            # Investigation supervision bridge
            "supervision",
            # SPEC experience catalogue
            "spec",
            # Business flow operator surface
            "business-flows",
            # Unified dashboard view
            "dashboard",
        }

    def test_main_no_command_prints_help(self):
        """main() with no args returns 0 (prints help)."""
        with patch.object(sys, "argv", ["argus"]):
            assert main() == 0

    # ── assess ───────────────────────────────────────────────────────

    def test_assess_parser_accepts_target(self):
        """assess subcommand parses target positional arg."""
        parser = build_parser()
        args = parser.parse_args(["assess", "https://example.com"])
        assert args.command == "assess"
        assert args.target == "https://example.com"

    def test_assess_parser_default_aggressiveness(self):
        """assess default aggressiveness is 'moderate'."""
        parser = build_parser()
        args = parser.parse_args(["assess", "https://example.com"])
        assert args.aggressiveness == "moderate"

    def test_assess_parser_accepts_aggressiveness_flag(self):
        """assess --aggressiveness flag is accepted."""
        parser = build_parser()
        args = parser.parse_args([
            "assess", "https://example.com", "--aggressiveness", "aggressive",
        ])
        assert args.aggressiveness == "aggressive"

    def test_assess_parser_accepts_local_flag(self):
        """assess --local flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["assess", "https://example.com", "--local"])
        assert args.local is True

    def test_assess_parser_accepts_db_flag(self):
        """assess --db flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["assess", "https://example.com", "--db", "test.db"])
        assert args.db == "test.db"

    def test_assess_parser_accepts_output_flag(self):
        """assess --output flag is accepted."""
        parser = build_parser()
        args = parser.parse_args([
            "assess", "https://example.com", "--output", "results.json",
        ])
        assert args.output == "results.json"

    def test_assess_parser_accepts_format_flag(self):
        """assess --format flag is accepted."""
        parser = build_parser()
        args = parser.parse_args([
            "assess", "https://example.com", "--format", "markdown",
        ])
        assert args.format == "markdown"

    def test_assess_parser_accepts_llm_refine_flag(self):
        """assess --llm-refine flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["assess", "https://example.com", "--llm-refine"])
        assert args.llm_refine is True

    # ── scan ─────────────────────────────────────────────────────────

    def test_scan_parser_accepts_target(self):
        """scan subcommand parses target positional arg."""
        parser = build_parser()
        args = parser.parse_args(["scan", "https://example.com"])
        assert args.command == "scan"
        assert args.target == "https://example.com"

    def test_scan_parser_accepts_aggressiveness_flag(self):
        """scan --aggressiveness flag is accepted."""
        parser = build_parser()
        args = parser.parse_args([
            "scan", "https://example.com", "-a", "light",
        ])
        assert args.aggressiveness == "light"

    def test_scan_parser_accepts_local_flag(self):
        """scan --local flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["scan", "https://example.com", "--local"])
        assert args.local is True

    # ── report ───────────────────────────────────────────────────────

    def test_report_parser_accepts_engagement_id(self):
        """report subcommand parses engagement_id positional arg."""
        parser = build_parser()
        args = parser.parse_args(["report", "eng-001"])
        assert args.command == "report"
        assert args.engagement_id == "eng-001"

    def test_report_parser_default_format(self):
        """report default format is 'json'."""
        parser = build_parser()
        args = parser.parse_args(["report", "eng-001"])
        assert args.format == "json"

    def test_report_parser_accepts_format_json(self):
        """report --format json is accepted."""
        parser = build_parser()
        args = parser.parse_args(["report", "eng-001", "--format", "json"])
        assert args.format == "json"

    def test_report_parser_accepts_format_html(self):
        """report --format html is accepted."""
        parser = build_parser()
        args = parser.parse_args(["report", "eng-001", "--format", "html"])
        assert args.format == "html"

    def test_report_parser_accepts_format_pdf(self):
        """report --format pdf is accepted."""
        parser = build_parser()
        args = parser.parse_args(["report", "eng-001", "--format", "pdf"])
        assert args.format == "pdf"

    def test_report_parser_accepts_format_markdown(self):
        """report --format markdown is accepted."""
        parser = build_parser()
        args = parser.parse_args(["report", "eng-001", "--format", "markdown"])
        assert args.format == "markdown"

    def test_report_parser_accepts_coverage_flag(self):
        """report --coverage flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["report", "eng-001", "--coverage"])
        assert args.coverage is True

    def test_report_parser_accepts_compliance_flag(self):
        """report --compliance flag is accepted with valid choices."""
        parser = build_parser()
        args = parser.parse_args([
            "report", "eng-001", "--compliance", "owasp_top10",
        ])
        assert args.compliance == "owasp_top10"

    def test_report_parser_accepts_all_compliance_standards(self):
        """report --compliance accepts all 6 standards."""
        parser = build_parser()
        for std in ("owasp_top10", "pci_dss", "soc2", "nist_csf", "hipaa", "iso_27001"):
            args = parser.parse_args(["report", "eng-001", "--compliance", std])
            assert args.compliance == std

    def test_report_parser_accepts_open_flag(self):
        """report --open flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["report", "eng-001", "--open"])
        assert args.open is True

    def test_report_parser_accepts_local_flag(self):
        """report --local flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["report", "eng-001", "--local"])
        assert args.local is True

    def test_report_parser_accepts_output_flag(self):
        """report --output flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["report", "eng-001", "-o", "report.html"])
        assert args.output == "report.html"

    # ── list ─────────────────────────────────────────────────────────

    def test_list_parser_default_limit(self):
        """list default limit is 20."""
        parser = build_parser()
        args = parser.parse_args(["list"])
        assert args.command == "list"
        assert args.limit == 20

    def test_list_parser_accepts_limit_flag(self):
        """list --limit flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["list", "--limit", "5"])
        assert args.limit == 5

    def test_list_parser_accepts_local_flag(self):
        """list --local flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["list", "--local"])
        assert args.local is True

    # ── health ───────────────────────────────────────────────────────

    def test_health_parser_default_not_verbose(self):
        """health default verbose is False."""
        parser = build_parser()
        args = parser.parse_args(["health"])
        assert args.command == "health"
        assert args.verbose is False

    def test_health_parser_accepts_verbose_flag(self):
        """health --verbose flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["health", "--verbose"])
        assert args.verbose is True

    def test_health_parser_accepts_timeout_flag(self):
        """health --timeout flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["health", "--timeout", "30"])
        assert args.timeout == 30

    # ── resume ───────────────────────────────────────────────────────

    def test_resume_parser_accepts_engagement_id(self):
        """resume subcommand parses engagement_id."""
        parser = build_parser()
        args = parser.parse_args(["resume", "eng-001"])
        assert args.command == "resume"
        assert args.engagement_id == "eng-001"

    def test_resume_parser_accepts_local_flag(self):
        """resume --local flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["resume", "eng-001", "--local"])
        assert args.local is True

    def test_resume_parser_accepts_db_flag(self):
        """resume --db flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["resume", "eng-001", "--db", "test.db"])
        assert args.db == "test.db"

    def test_resume_parser_accepts_output_flag(self):
        """resume --output flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["resume", "eng-001", "-o", "resume.json"])
        assert args.output == "resume.json"

    def test_resume_parser_accepts_llm_refine_flag(self):
        """resume --llm-refine flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["resume", "eng-001", "--llm-refine"])
        assert args.llm_refine is True

    # ── trends ───────────────────────────────────────────────────────

    def test_trends_parser_defaults(self):
        """trends subcommand has correct defaults."""
        parser = build_parser()
        args = parser.parse_args(["trends"])
        assert args.command == "trends"
        assert args.domain is None
        assert args.last_n_days is None
        assert args.min_severity is None
        assert args.verbose is False

    def test_trends_parser_accepts_domain_flag(self):
        """trends --domain flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["trends", "--domain", "example.com"])
        assert args.domain == "example.com"

    def test_trends_parser_accepts_last_n_days_flag(self):
        """trends --last-n-days flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["trends", "--last-n-days", "90"])
        assert args.last_n_days == 90

    def test_trends_parser_accepts_min_severity_flag(self):
        """trends --min-severity flag is accepted with valid choices."""
        parser = build_parser()
        args = parser.parse_args(["trends", "--min-severity", "HIGH"])
        assert args.min_severity == "HIGH"

    def test_trends_parser_rejects_invalid_min_severity(self):
        """trends --min-severity rejects invalid values."""
        parser = build_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(["trends", "--min-severity", "INVALID"])

    def test_trends_parser_accepts_verbose_flag(self):
        """trends --verbose flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["trends", "--verbose"])
        assert args.verbose is True

    def test_trends_parser_accepts_local_flag(self):
        """trends --local flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["trends", "--local"])
        assert args.local is True

    def test_trends_parser_accepts_db_flag(self):
        """trends --db flag is accepted."""
        parser = build_parser()
        args = parser.parse_args(["trends", "--db", "trends.db"])
        assert args.db == "trends.db"


# ── Command dispatch tests ──────────────────────────────────────────────


class TestMainDispatch:
    """Verify main() dispatches to the correct command handlers."""

    @patch("cli.cmd.assess.cmd_assess")
    def test_main_assess_calls_cmd_assess(self, mock_assess):
        """main() dispatches 'assess' to cmd_assess."""
        mock_assess.return_value = 0
        with patch.object(sys, "argv", ["argus", "assess", "https://example.com"]):
            assert main() == 0
        mock_assess.assert_called_once()

    @patch("cli.cmd.scan.cmd_scan")
    def test_main_scan_calls_cmd_scan(self, mock_scan):
        """main() dispatches 'scan' to cmd_scan."""
        mock_scan.return_value = 0
        with patch.object(sys, "argv", ["argus", "scan", "https://example.com"]):
            assert main() == 0
        mock_scan.assert_called_once()

    @patch("cli.cmd.report.cmd_report")
    def test_main_report_calls_cmd_report(self, mock_report):
        """main() dispatches 'report' to cmd_report."""
        mock_report.return_value = 0
        with patch.object(sys, "argv", ["argus", "report", "eng-001"]):
            assert main() == 0
        mock_report.assert_called_once()

    @patch("cli.cmd.list.cmd_list")
    def test_main_list_calls_cmd_list(self, mock_list):
        """main() dispatches 'list' to cmd_list."""
        mock_list.return_value = 0
        with patch.object(sys, "argv", ["argus", "list"]):
            assert main() == 0
        mock_list.assert_called_once()

    @patch("cli.cmd.health.cmd_health")
    def test_main_health_calls_cmd_health(self, mock_health):
        """main() dispatches 'health' to cmd_health."""
        mock_health.return_value = 0
        with patch.object(sys, "argv", ["argus", "health"]):
            assert main() == 0
        mock_health.assert_called_once()

    @patch("cli.cmd.resume.cmd_resume")
    def test_main_resume_calls_cmd_resume(self, mock_resume):
        """main() dispatches 'resume' to cmd_resume."""
        mock_resume.return_value = 0
        with patch.object(sys, "argv", ["argus", "resume", "eng-001"]):
            assert main() == 0
        mock_resume.assert_called_once()

    @patch("cli.cmd.trends.cmd_trends")
    def test_main_trends_calls_cmd_trends(self, mock_trends):
        """main() dispatches 'trends' to cmd_trends."""
        mock_trends.return_value = 0
        with patch.object(sys, "argv", ["argus", "trends"]):
            assert main() == 0
        mock_trends.assert_called_once()

    def test_main_unknown_command_prints_help(self):
        """main() with an unknown command prints help and returns 0."""
        with patch.object(sys, "argv", ["argus", "unknown"]):
            # Unknown command triggers argparse error which calls sys.exit
            with pytest.raises(SystemExit):
                main()

    def test_main_propagates_keyboard_interrupt(self):
        """main() propagates KeyboardInterrupt (to be caught by sys.exit wrapper)."""
        with patch.object(sys, "argv", ["argus", "assess", "https://example.com"]):
            with patch("cli.cmd.assess.cmd_assess", side_effect=KeyboardInterrupt):
                with pytest.raises(KeyboardInterrupt):
                    main()

    def test_main_propagates_exception(self):
        """main() propagates unexpected exceptions (to be caught by sys.exit wrapper)."""
        with patch.object(sys, "argv", ["argus", "assess", "https://example.com"]):
            with patch("cli.cmd.assess.cmd_assess", side_effect=Exception("Unexpected error")):
                with pytest.raises(Exception, match="Unexpected error"):
                    main()


# ── Edge cases ──────────────────────────────────────────────────────────


class TestCLIEdgeCases:
    """Edge cases for CLI argument parsing."""

    def test_short_flags_work(self):
        """Short flags (-a, -d, -o, -n, -v, -f, -t) are accepted."""
        parser = build_parser()
        args = parser.parse_args([
            "assess", "https://example.com", "-a", "light", "-d", "test.db", "-o", "out.json",
        ])
        assert args.aggressiveness == "light"
        assert args.db == "test.db"
        assert args.output == "out.json"

    def test_aggressiveness_valid_choices(self):
        """aggressiveness accepts only light, moderate, or aggressive."""
        parser = build_parser()
        for val in ("light", "moderate", "aggressive"):
            args = parser.parse_args(["assess", "https://example.com", "-a", val])
            assert args.aggressiveness == val

    def test_aggressiveness_rejects_invalid_choice(self):
        """aggressiveness rejects invalid values."""
        parser = build_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(["assess", "https://example.com", "-a", "extreme"])

    def test_report_format_valid_choices(self):
        """report --format accepts json, html, pdf, markdown."""
        parser = build_parser()
        for fmt in ("json", "html", "pdf", "markdown"):
            args = parser.parse_args(["report", "eng-001", "-f", fmt])
            assert args.format == fmt

    def test_report_format_rejects_invalid_choice(self):
        """report --format rejects invalid values."""
        parser = build_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(["report", "eng-001", "-f", "docx"])

    def test_help_shows_all_commands(self):
        """--help output includes all 7 commands."""
        parser = build_parser()
        help_text = parser.format_help()
        for cmd in ("assess", "scan", "report", "list", "health", "resume", "trends"):
            assert cmd in help_text

    def test_subcommand_help_shows_arguments(self):
        """Each subcommand's --help shows its arguments."""
        parser = build_parser()
        for cmd in ("assess", "report", "scan"):
            with pytest.raises(SystemExit):
                parser.parse_args([cmd, "--help"])

    def test_main_with_dash_dash(self):
        """-- separator before target works."""
        parser = build_parser()
        args = parser.parse_args(["assess", "--", "https://example.com"])
        assert args.target == "https://example.com"

    def test_local_implies_default_db(self):
        """When --local specified without --db, db is None (managed by cmd)."""
        parser = build_parser()
        args = parser.parse_args(["assess", "https://example.com", "--local"])
        assert args.local is True
        assert args.db is None  # cmd_assess will set the default path

    def test_db_without_local_still_accepted(self):
        """--db without --local is accepted (in-memory + file path)."""
        parser = build_parser()
        args = parser.parse_args(["assess", "https://example.com", "--db", "custom.db"])
        assert args.db == "custom.db"


class TestLocalRunReporting:
    """A finished local run must be readable from the CLI.

    Step 1 acceptance: findings land in SQLite and are retrievable via
    ``argus list`` / ``argus report``.
    """

    def _seed(self, db_path: str, findings: int = 3) -> str:
        from database.sqlite_backend import SQLiteEngagementRepo, SQLiteFindingRepo

        engagement = SQLiteEngagementRepo(db_path).create(
            {
                "target_url": "http://127.0.0.1:9",
                "org_id": "local",
                "status": "created",
                "scan_type": "url",
                "created_by": "cli",
            }
        )
        finding_repo = SQLiteFindingRepo(db_path)
        for i in range(findings):
            finding_repo.create_finding(
                engagement_id=engagement["id"],
                finding_type="OPEN_PORT",
                severity="MEDIUM",
                endpoint=f":{1000 + i}",
                evidence={},
                confidence=1.0,
                source_tool="naabu",
            )
        return engagement["id"]

    def test_list_counts_the_findings_it_reports(self, tmp_path, capsys):
        from cli.cmd.list import cmd_list

        db_path = str(tmp_path / "list.db")
        self._seed(db_path, findings=3)

        assert cmd_list(argparse.Namespace(local=False, db=db_path, limit=10)) == 0

        out = capsys.readouterr().out
        row = next(line for line in out.splitlines() if "127.0.0.1:9" in line)
        assert row.split()[-1] == "3"  # findings column

    def test_list_shows_zero_for_an_engagement_with_no_findings(
        self, tmp_path, capsys
    ):
        from cli.cmd.list import cmd_list

        db_path = str(tmp_path / "empty.db")
        self._seed(db_path, findings=0)

        assert cmd_list(argparse.Namespace(local=False, db=db_path, limit=10)) == 0
        row = next(
            line for line in capsys.readouterr().out.splitlines() if "127.0.0.1:9" in line
        )
        assert row.split()[-1] == "0"

    def test_assess_records_the_outcome_on_the_engagement(self, tmp_path):
        """`argus list` shows the status, so a finished run must set it."""
        from cli.cmd.assess import _set_status
        from database.sqlite_backend import SQLiteEngagementRepo

        db_path = str(tmp_path / "status.db")
        eng_repo = SQLiteEngagementRepo(db_path)
        engagement_id = self._seed(db_path)

        _set_status(eng_repo, engagement_id, "completed")

        assert eng_repo.find_by_id(engagement_id)["status"] == "completed"

    def test_status_update_failure_does_not_break_the_run(self):
        from cli.cmd.assess import _set_status

        class BrokenRepo:
            def update_by_id(self, engagement_id, updates):
                raise RuntimeError("database gone")

        _set_status(BrokenRepo(), "eng-1", "completed")  # must not raise


class TestSeverityCounts:
    """The report renderers receive counts, not the nested stored summary."""

    def test_reduces_nested_summary_to_counts(self):
        from cli.cmd.report import _severity_counts

        summary = {
            "HIGH": {"count": 2, "avg_confidence": 0.9, "avg_cvss": 8.0},
            "LOW": {"count": 1, "avg_confidence": 0.5, "avg_cvss": 2.0},
            "unexpected": {"count": 9},
        }
        assert _severity_counts(summary) == {"HIGH": 2, "LOW": 1}

    def test_accepts_flat_counts(self):
        from cli.cmd.report import _severity_counts

        assert _severity_counts({"CRITICAL": 1}) == {"CRITICAL": 1}

    def test_empty_summary_is_none(self):
        from cli.cmd.report import _severity_counts

        assert _severity_counts(None) is None
        assert _severity_counts({}) is None


class TestReportThreatSection:
    """argus report --json keeps observed mappings separate from inferences."""

    @staticmethod
    def _args(**overrides):
        args = argparse.Namespace(
            engagement_id="eng-001",
            format="json",
            output=None,
            open=False,
            local=False,
            db=":memory:",
            coverage=False,
            compliance=None,
        )
        for key, value in overrides.items():
            setattr(args, key, value)
        return args

    @staticmethod
    def _findings() -> list[dict]:
        return [
            {
                "type": "SQL_INJECTION",
                "severity": "HIGH",
                "endpoint": "https://secret.example/search?token=abc",
                "source_tool": "finding_verifier",
                "status": "CONFIRMED",
                "evidence": {
                    "proof_status": "reproduced",
                    "contract_id": "sql-injection-differential-response",
                    "request": {"url": "https://secret.example/search?token=abc"},
                    "response": {"status": 200},
                },
            },
            {
                "type": "TECHNOLOGY_DETECTED",
                "severity": "INFO",
                "endpoint": "https://secret.example/",
                "source_tool": "whatweb",
                "evidence": {"plugins": {"Apache": "2.4.49"}},
            },
        ]

    def _render(self, mock_repo, capsys) -> dict:
        from cli.cmd.report import cmd_report

        findings = self._findings()
        mock_repo.return_value.get_findings_by_engagement.return_value = (
            findings,
            len(findings),
        )
        mock_repo.return_value.get_summary_by_engagement.return_value = {}

        assert cmd_report(self._args()) == 0
        return json.loads(capsys.readouterr().out)

    @patch("database.sqlite_backend.SQLiteFindingRepo")
    def test_observed_and_inferred_mappings_are_distinguishable(
        self, mock_repo, capsys
    ):
        report = self._render(mock_repo, capsys)
        threat = report["threat"]

        assert threat["observations"]
        assert threat["inferences"]
        assert all(
            entry["mapping_kind"] == "observed" for entry in threat["observations"]
        )
        assert all(
            entry["mapping_kind"] == "inferred" for entry in threat["inferences"]
        )
        for entry in threat["observations"] + threat["inferences"]:
            assert set(entry) >= {
                "technique_id",
                "tactic",
                "mapping_kind",
                "rule_id",
                "rule_version",
                "vocabulary_version",
                "evidence_refs",
            }
            assert entry["technique_id"].startswith("T")
            assert isinstance(entry["evidence_refs"], list)

    @patch("database.sqlite_backend.SQLiteFindingRepo")
    def test_threat_section_repeats_no_payload_or_endpoint(self, mock_repo, capsys):
        report = self._render(mock_repo, capsys)
        dumped = json.dumps(report["threat"])

        assert "token=abc" not in dumped
        assert "secret.example" not in dumped
        assert "payload" not in dumped


if __name__ == "__main__":
    pytest.main([__file__])
