"""Tests for tools.run_agent_tool — Category: function"""

import pytest

from tools.run_agent_tool import (
    _STATIC_ALLOWED_TOOLS,
    _registry_agent_tools,
    main,
    resolve_tool_class,
)


class TestResolveToolClass:
    """Tests for the resolve_tool_class function."""

    def test_basic_execution(self):
        """Function requires arguments."""
        with pytest.raises(TypeError):
            resolve_tool_class()

    def test_returns_correct_type(self):
        """Function requires arguments."""
        with pytest.raises(TypeError):
            resolve_tool_class()


def test_static_allowlist_matches_registry():
    """The standalone fallback must mirror the YAML-derived registry set.

    The registry (tools/definitions/*.yaml via tool_definitions.TOOLS) is the
    canonical source; the static set exists only so the script stays runnable
    when the registry cannot be imported. Any drift fails here so the fallback
    is updated instead of silently diverging.
    """
    assert _registry_agent_tools() == _STATIC_ALLOWED_TOOLS


def test_every_allowed_tool_resolves_to_a_tool_class():
    """Every registry-derived launcher entry must map to an AbstractTool."""
    from tool_core.base import AbstractTool

    for name in sorted(_registry_agent_tools()):
        cls = resolve_tool_class(name)
        assert issubclass(cls, AbstractTool), name


def _isolate_store(tmp_path, monkeypatch):
    db = tmp_path / "assessments.db"
    for name in ("ARGUS_SPEC_DB", "ARGUS_CONTINUITY_DB", "ARGUS_LOCAL_DB", "ARGUS_RUN_DB"):
        monkeypatch.setenv(name, str(db))
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    return db


class TestMain:
    """Tests for the main function."""

    def test_basic_execution(self):
        """Function requires arguments (raises SystemExit)."""
        with pytest.raises(SystemExit):
            main()

    def test_returns_correct_type(self):
        """Function requires arguments (raises SystemExit)."""
        with pytest.raises(SystemExit):
            main()

    def test_stamps_the_claimed_intent_goal_on_findings(self, tmp_path, monkeypatch, capsys):
        """The intent worker's tool run attributes its findings to the goal."""
        import json

        _isolate_store(tmp_path, monkeypatch)
        from tool_core.base import AbstractTool
        from tool_core.result import ToolStatus, UnifiedToolResult

        class FakeTool(AbstractTool):
            tool_name = "fake_tool"

            def execute(self, ctx):
                result = UnifiedToolResult(tool_name=self.tool_name, target=ctx.target)
                result.findings = [
                    {
                        "type": "XSS",
                        "severity": "HIGH",
                        "endpoint": ctx.target,
                        "evidence": {"payload": "<script>"},
                        "confidence": 0.8,
                        "source_tool": self.tool_name,
                    }
                ]
                result.findings_count = 1
                result.status = ToolStatus.SUCCESS
                result.mark_finished()
                return result

        monkeypatch.setattr(
            "tools.run_agent_tool.resolve_tool_class", lambda _name: FakeTool
        )
        monkeypatch.setattr(
            "sys.argv",
            [
                "run_agent_tool.py",
                "fake_tool",
                "--target",
                "https://t.example.com",
                "--engagement-id",
                "eng-intent-1",
                "--goal-node-id",
                "goal-1",
                "--intent-node-id",
                "intent-1",
            ],
        )

        with pytest.raises(SystemExit) as exit_info:
            main()

        assert exit_info.value.code == 0
        payload = json.loads(capsys.readouterr().out)
        finding = payload["findings"][0]
        assert finding["goal_node_id"] == "goal-1"
        assert finding["intent_node_id"] == "intent-1"
        assert finding["evidence"]["goal_node_id"] == "goal-1"
        assert payload["goal_node_id"] == "goal-1"

    def test_attribution_can_arrive_in_extra(self, tmp_path, monkeypatch, capsys):
        """Callers that cannot add flags still attribute through --extra."""
        import json

        _isolate_store(tmp_path, monkeypatch)
        from tool_core.base import AbstractTool
        from tool_core.result import ToolStatus, UnifiedToolResult

        class FakeTool(AbstractTool):
            tool_name = "fake_tool"

            def execute(self, ctx):
                result = UnifiedToolResult(tool_name=self.tool_name, target=ctx.target)
                result.findings = [
                    {"type": "XSS", "severity": "LOW", "endpoint": ctx.target}
                ]
                result.findings_count = 1
                result.status = ToolStatus.SUCCESS
                result.mark_finished()
                return result

        monkeypatch.setattr(
            "tools.run_agent_tool.resolve_tool_class", lambda _name: FakeTool
        )
        monkeypatch.setattr(
            "sys.argv",
            [
                "run_agent_tool.py",
                "fake_tool",
                "--target",
                "https://t.example.com",
                "--engagement-id",
                "eng-intent-2",
                "--extra",
                json.dumps({"goal_node_id": "goal-2"}),
            ],
        )

        with pytest.raises(SystemExit):
            main()

        payload = json.loads(capsys.readouterr().out)
        assert payload["findings"][0]["goal_node_id"] == "goal-2"


class TestAttachesNativeToolFindings:
    """A native tool run with an engagement id records findings and evidence.

    The failure this pins: a native Tool class returned its findings to the
    caller only, so the engagement's store stayed empty and no evidence file
    was written even though ``--engagement-id`` was supplied.
    """

    @staticmethod
    def _fake_tool(findings):
        from tool_core.base import AbstractTool
        from tool_core.result import ToolStatus, UnifiedToolResult

        class FakeTool(AbstractTool):
            tool_name = "fake_tool"

            def execute(self, ctx):
                result = UnifiedToolResult(tool_name=self.tool_name, target=ctx.target)
                result.findings = [dict(f) for f in findings]
                result.findings_count = len(result.findings)
                result.status = ToolStatus.SUCCESS
                result.mark_finished()
                return result

        return FakeTool

    @staticmethod
    def _finding(**overrides):
        finding = {
            "type": "SCAN_RESULT",
            "severity": "HIGH",
            "endpoint": "https://t.example.com",
            "evidence": {"source": "test"},
            "confidence": 0.8,
            "source_tool": "fake_tool",
        }
        finding.update(overrides)
        return finding

    def _isolated_store(self, tmp_path, monkeypatch):
        db = tmp_path / "assessments.db"
        for name in ("ARGUS_SPEC_DB", "ARGUS_CONTINUITY_DB", "ARGUS_LOCAL_DB", "ARGUS_RUN_DB"):
            monkeypatch.setenv(name, str(db))
        monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
        return db

    def test_findings_and_evidence_are_written_to_the_engagement(
        self, tmp_path, monkeypatch, capsys
    ):
        import json
        import sqlite3
        from pathlib import Path

        db = self._isolated_store(tmp_path, monkeypatch)
        monkeypatch.setattr(
            "tools.run_agent_tool.resolve_tool_class",
            lambda _name: self._fake_tool([self._finding()]),
        )
        monkeypatch.setattr(
            "sys.argv",
            [
                "run_agent_tool.py",
                "fake_tool",
                "--target",
                "https://t.example.com",
                "--engagement-id",
                "eng-attach-1",
            ],
        )

        with pytest.raises(SystemExit) as exit_info:
            main()

        assert exit_info.value.code == 0
        payload = json.loads(capsys.readouterr().out)
        attachment = payload["engagement_attachment"]
        assert attachment["engagement_id"] == "eng-attach-1"
        assert attachment["findings"] == 1

        evidence_file = Path(attachment["evidence_file"])
        assert evidence_file.is_file()
        assert payload["findings"][0]["evidence"]["evidence_file"] == str(evidence_file)

        conn = sqlite3.connect(str(db))
        try:
            count = conn.execute(
                "SELECT COUNT(*) FROM findings WHERE engagement_id = ?",
                ("eng-attach-1",),
            ).fetchone()[0]
        finally:
            conn.close()
        assert count == 1

    def test_findings_already_carrying_an_evidence_file_are_not_attached_again(
        self, tmp_path, monkeypatch, capsys
    ):
        """A delegate shim already wrote its run; a second attach would add a
        second evidence file for the same findings."""
        import json

        db = self._isolated_store(tmp_path, monkeypatch)
        finding = self._finding(evidence={"evidence_file": "/already/there.json"})
        monkeypatch.setattr(
            "tools.run_agent_tool.resolve_tool_class",
            lambda _name: self._fake_tool([finding]),
        )
        monkeypatch.setattr(
            "sys.argv",
            [
                "run_agent_tool.py",
                "fake_tool",
                "--target",
                "https://t.example.com",
                "--engagement-id",
                "eng-attach-2",
            ],
        )

        with pytest.raises(SystemExit) as exit_info:
            main()

        assert exit_info.value.code == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["engagement_attachment"] is None
        assert not db.exists()

    def test_no_engagement_id_is_refused_before_running(self, tmp_path, monkeypatch, capsys):
        import json

        db = self._isolated_store(tmp_path, monkeypatch)
        monkeypatch.delenv("ARGUS_ENGAGEMENT_ID", raising=False)

        def must_not_run(_name):
            raise AssertionError("an unbound tool must not be resolved or executed")

        monkeypatch.setattr("tools.run_agent_tool.resolve_tool_class", must_not_run)
        monkeypatch.setattr(
            "sys.argv",
            ["run_agent_tool.py", "fake_tool", "--target", "https://t.example.com"],
        )

        with pytest.raises(SystemExit) as exit_info:
            main()

        assert exit_info.value.code == 2
        captured = capsys.readouterr()
        payload = json.loads(captured.out)
        assert payload["success"] is False
        assert "without an engagement id" in payload["error"]
        assert "refusing" in captured.err
        assert payload["engagement_attachment"] is None
        assert not db.exists()

    def test_an_attach_failure_is_reported_without_failing_the_tool(
        self, tmp_path, monkeypatch, capsys
    ):
        """The scan result stays a success; the persistence failure is visible."""
        import io
        import json

        # A directory where a SQLite file is expected: attach_run cannot open it.
        for name in ("ARGUS_SPEC_DB", "ARGUS_CONTINUITY_DB", "ARGUS_LOCAL_DB", "ARGUS_RUN_DB"):
            monkeypatch.setenv(name, str(tmp_path))
        monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
        monkeypatch.setattr(
            "tools.run_agent_tool.resolve_tool_class",
            lambda _name: self._fake_tool([self._finding()]),
        )
        monkeypatch.setattr(
            "sys.argv",
            [
                "run_agent_tool.py",
                "fake_tool",
                "--target",
                "https://t.example.com",
                "--engagement-id",
                "eng-attach-3",
            ],
        )
        err = io.StringIO()
        monkeypatch.setattr("sys.stderr", err)

        with pytest.raises(SystemExit) as exit_info:
            main()

        assert exit_info.value.code == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["success"] is True
        assert payload["engagement_attachment"]["error"]
        assert "could not attach the run" in err.getvalue()
