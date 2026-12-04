"""The MCP listing publishes the same heads-up warnings as docs/llms.txt.

The derivation lives in ``tool_definitions.ToolDefinition.heads_up_notes()``;
the MCP server copies its answer rather than growing a second set of rules.
These tests fail as soon as the two disagree, which is how the planner would
schedule a tool whose warnings it was never shown.
"""

import pytest

import mcp_server as ms
from tool_definitions import TOOLS


@pytest.fixture(scope="module")
def entries():
    # No tools_dir: an explicit one selects an isolated registry and skips the
    # declarative overlay, which is where the warnings come from.
    server = ms.MCPServer()
    return {entry["name"]: entry for entry in server.get_tools()}


@pytest.fixture()
def server():
    return ms.MCPServer()


class TestPublishedWarnings:
    def test_every_published_tool_matches_the_registry(self, entries):
        mismatched = {
            name: (
                tuple(entry.get("heads_up", [])),
                TOOLS[name].heads_up_notes(),
            )
            for name, entry in entries.items()
            if name in TOOLS
            and tuple(entry.get("heads_up", [])) != TOOLS[name].heads_up_notes()
        }
        assert mismatched == {}

    def test_a_tool_that_may_send_traffic_says_so(self, entries):
        warnings = entries["httpx"].get("heads_up", [])
        assert "may send network traffic to the target" in warnings

    def test_a_credentials_warning_only_appears_when_declared(self, entries):
        """A tool must not claim a credential requirement it never declared."""
        for name, entry in entries.items():
            claims = [
                warning
                for warning in entry.get("heads_up", [])
                if "requires credentials in the environment" in warning
            ]
            if not claims:
                continue
            assert name in TOOLS
            for variable in TOOLS[name].required_env:
                assert any(variable in claim for claim in claims)


class TestAuthoredWarnings:
    def test_authored_yaml_notes_reach_the_listing(self, entries):
        assert (
            "declares the database_exfiltration capability: treat any extracted "
            "data as sensitive evidence" in entries["sqlmap"]["heads_up"]
        )

    def test_authored_notes_survive_the_generated_registry(self):
        assert "raw sockets need root or CAP_NET_RAW" in TOOLS[
            "masscan"
        ].heads_up_notes()[0]

    def test_a_read_only_tool_says_it_sends_no_traffic(self, entries):
        assert "read-only: analyses local files and sends no traffic to the target host" in (
            entries["semgrep"]["heads_up"]
        )

    def test_a_tool_without_warnings_publishes_no_key(self, tmp_path, monkeypatch):
        """An empty warning list is omitted, not published as an empty array."""
        import yaml

        monkeypatch.setattr(ms.socket, "getaddrinfo", lambda *_a, **_kw: None)
        spec = {"name": "quiet-tool", "command": "quiet-tool"}
        (tmp_path / "quiet.yaml").write_text(yaml.safe_dump(spec), encoding="utf-8")

        server = ms.MCPServer(tools_dir=str(tmp_path))
        entry = {e["name"]: e for e in server.get_tools()}["quiet-tool"]

        assert entry["disabled"] is False
        assert "heads_up" not in entry


class TestReRegistration:
    def test_a_bare_re_registration_keeps_the_warnings(self, server):
        before = list(server._tools["sqlmap"].heads_up)
        assert before, "sqlmap should carry authored warnings"

        server.register_tool(ms.ToolDefinition(name="sqlmap", command="python3"))

        assert list(server._tools["sqlmap"].heads_up) == before

    def test_a_bare_yaml_registration_keeps_the_warnings_it_declares(self, tmp_path, monkeypatch):
        import yaml

        monkeypatch.setattr(ms.socket, "getaddrinfo", lambda *_a, **_kw: None)
        spec = {
            "name": "warned-tool",
            "command": "warned-tool",
            "heads_up": ["requires human approval"],
        }
        (tmp_path / "warned.yaml").write_text(yaml.safe_dump(spec), encoding="utf-8")

        server = ms.MCPServer(tools_dir=str(tmp_path))

        assert list(server._tools["warned-tool"].heads_up) == ["requires human approval"]
