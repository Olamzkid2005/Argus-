"""Health/metrics tool-state counts.

`get_tools()` publishes deliberately disabled tools so the planner can plan
around them, which means `len(get_tools())` is the registered total rather than
the dispatchable one. These tests pin the three states the endpoints must keep
apart: registered, disabled, and actually available (not disabled and with its
executable present).
"""

from types import SimpleNamespace

import health_server
import mcp_server


class _FakeServer:
    CRITICAL_TOOLS: tuple[str, ...] = ()

    def __init__(self, tools: list[dict]) -> None:
        self._tools_payload = tools
        self._tools = {
            tool["name"]: SimpleNamespace(disabled=bool(tool.get("disabled")))
            for tool in tools
        }
        self.session_store = SimpleNamespace(_sessions={})

    def get_tools(self) -> list[dict]:
        return self._tools_payload

    def get_stats(self) -> dict:
        return {}


def _handler(monkeypatch, tools: list[dict]) -> health_server._MetricsHandler:
    server = _FakeServer(tools)
    monkeypatch.setattr(mcp_server, "get_mcp_server", lambda: server)
    monkeypatch.setattr(
        health_server._MetricsHandler, "_check_llm_available", staticmethod(lambda: True)
    )
    monkeypatch.setattr(
        health_server._MetricsHandler,
        "_check_celery_worker",
        staticmethod(lambda: {"alive": True}),
    )
    monkeypatch.setattr(
        health_server._MetricsHandler, "_get_preflight", lambda self: {}
    )
    # Bypass BaseHTTPRequestHandler.__init__, which needs a live socket.
    return object.__new__(health_server._MetricsHandler)


TOOLS = [
    {"name": "runnable", "disabled": False, "available": True},
    {"name": "missing-binary", "disabled": False, "available": False},
    {"name": "deliberately-off", "disabled": True, "available": True},
]


def test_health_counts_registered_disabled_and_available(monkeypatch):
    data = _handler(monkeypatch, TOOLS)._collect_liveness()

    assert data["tools"] == {
        "total": 3,
        "disabled": 1,
        "available": 1,
        "unavailable": 1,
    }
    assert data["status"] == "ok"


def test_metrics_counts_registered_disabled_and_available(monkeypatch):
    data = _handler(monkeypatch, TOOLS)._collect_metrics()

    assert data["tools"] == {
        "total": 3,
        "disabled": 1,
        "available": 1,
        "unavailable": 1,
    }
    assert data["status"] == "ok"


def test_all_tools_disabled_degrades_health(monkeypatch):
    tools = [
        {"name": "off-a", "disabled": True, "available": True},
        {"name": "off-b", "disabled": True, "available": False},
    ]
    data = _handler(monkeypatch, tools)._collect_liveness()

    assert data["tools"]["disabled"] == 2
    assert data["tools"]["available"] == 0
    assert data["status"] == "degraded"
