"""Phase 7 MCP surface: pre-gate, closeout and lifecycle methods.

The handlers are thin by design, so these tests check the contract rather than
the implementation: a missing engagement id is an explicit error, a read-only
pre-gate can never report active testing, and closeout/lifecycle call the
runtime modules instead of re-implementing them.
"""

from __future__ import annotations

import pytest

from mcp_server import MCPServer


@pytest.fixture()
def server():
    return MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")


def test_pre_gate_requires_an_engagement(server):
    result = server.handle_engagement_pre_gate({})
    assert result["error"] == "engagement_id is required"
    assert result["read_only"] is True


def test_pre_gate_returns_a_read_only_report(server, monkeypatch):
    import runtime.pre_gate as pre_gate

    class Report:
        def to_dict(self):
            return {
                "engagement_id": "ENG-1",
                "read_only": True,
                "active_testing_performed": False,
                "authorized": False,
                "duplicate_count": 0,
            }

    monkeypatch.setattr(pre_gate, "run_pre_gate", lambda *a, **k: Report())
    result = server.handle_engagement_pre_gate(
        {"engagement_id": "ENG-1", "proposed_steps": [{"tool": "nmap"}]}
    )
    assert result["read_only"] is True
    assert result["active_testing_performed"] is False


def test_pre_gate_failure_is_reported_not_hidden(server, monkeypatch):
    import runtime.pre_gate as pre_gate

    def boom(*_args, **_kwargs):
        raise RuntimeError("store unreachable")

    monkeypatch.setattr(pre_gate, "run_pre_gate", boom)
    result = server.handle_engagement_pre_gate({"engagement_id": "ENG-1"})
    assert "pre-gate failed" in result["error"]
    assert result["active_testing_performed"] is False


def test_closeout_requires_an_engagement(server):
    assert "error" in server.handle_engagement_closeout({})


def test_closeout_delegates_to_the_runtime(server, monkeypatch):
    import runtime.closeout as closeout

    class Result:
        def to_dict(self):
            return {"engagement_id": "ENG-1", "outcome": "cancelled", "status": "completed"}

    monkeypatch.setattr(
        closeout.EngagementCloseout, "run", lambda self, *a, **k: Result()
    )
    result = server.handle_engagement_closeout(
        {"engagement_id": "ENG-1", "outcome": "cancelled", "reason": "operator"}
    )
    assert result["outcome"] == "cancelled"
    assert result["status"] == "completed"


def test_closeout_rejects_an_unknown_outcome(server):
    result = server.handle_engagement_closeout(
        {"engagement_id": "ENG-1", "outcome": "almost-done"}
    )
    assert "error" in result


def test_lifecycle_status_reports_pending_teardown(server, monkeypatch, tmp_path):
    import runtime.closeout as closeout
    from runtime.closeout_store import SQLiteCloseoutStore

    store = SQLiteCloseoutStore(str(tmp_path / "closeout.db"))
    monkeypatch.setattr(closeout, "get_closeout_store", lambda *a, **k: store)
    result = server.handle_engagement_lifecycle({"engagement_id": "ENG-1"})
    assert result["closed"] is False
    assert result["pending_teardown"] is True
    store.close()
