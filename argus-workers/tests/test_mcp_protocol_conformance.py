"""F-11/F-14: standard MCP lifecycle conformance and structured error tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_server import _collect_scope_targets
from mcp_transport import (
    ERROR_TYPE_BY_CODE,
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    JSONRPCError,
    MCPTransport,
)


def test_collect_scope_targets_covers_secondary_and_nested_urls():
    arguments = {
        "target": "https://allowed.example",
        "spec_url": "https://evil.example/openapi.json",
        "nested": {
            "js_url": "/app.js",
            "items": [{"callback_url": "https://evil.example/cb"}],
        },
        "payload": "redirect=https://evil.example/next",
        "limit": 10,
    }
    found = _collect_scope_targets(arguments, default_target="https://allowed.example")
    values = [value for _, value in found]
    assert "https://allowed.example" in values
    assert "https://evil.example/openapi.json" in values
    assert "https://allowed.example/app.js" in values
    assert "https://evil.example/cb" in values
    assert "https://evil.example/next" in values
    assert all(not value.endswith("10") for value in values)


def test_collect_scope_targets_ignores_non_url_text():
    assert _collect_scope_targets({"query": "1' OR '1'='1", "note": "hello"}, "https://a.example") == []


@pytest.fixture()
def transport():
    t = MCPTransport()
    t.register("bad_params", lambda _p: (_ for _ in ()).throw(JSONRPCError(INVALID_PARAMS, "name required")))
    t.register("worker_down", lambda _p: (_ for _ in ()).throw(
        JSONRPCError(INTERNAL_ERROR, "worker stopped", error_type="worker_unavailable")
    ))
    t.register("boom", lambda _p: (_ for _ in ()).throw(ValueError("unexpected")))
    return t


def test_structured_error_for_invalid_params(transport):
    resp = transport._process_request({"jsonrpc": "2.0", "id": 1, "method": "bad_params", "params": {}})
    error = resp["error"]
    assert error["code"] == INVALID_PARAMS
    assert error["data"]["error_type"] == "invalid_params"
    assert error["data"]["code"] == INVALID_PARAMS
    assert error["data"]["retryable"] is False


def test_structured_error_for_worker_unavailable_marks_retryable(transport):
    resp = transport._process_request({"jsonrpc": "2.0", "id": 2, "method": "worker_down"})
    error = resp["error"]
    assert error["code"] == INTERNAL_ERROR
    assert error["data"]["error_type"] == "worker_unavailable"
    assert error["data"]["retryable"] is True


def test_structured_errors_for_invalid_request_and_unknown_method(transport):
    invalid = transport._process_request(["not", "an", "object"])
    assert invalid["error"]["code"] == INVALID_REQUEST
    assert invalid["error"]["data"]["error_type"] == "invalid_request"
    missing = transport._process_request({"jsonrpc": "2.0", "id": 3, "method": "no_such_method"})
    assert missing["error"]["code"] == METHOD_NOT_FOUND
    assert missing["error"]["data"]["error_type"] == "method_not_found"
    assert missing["error"]["data"]["retryable"] is False
    malformed = transport._process_request({"jsonrpc": "2.0", "id": 4, "method": ""})
    assert malformed["error"]["data"]["error_type"] == "invalid_request"


def test_generic_handler_exception_is_structured_internal_error(transport):
    resp = transport._process_request({"jsonrpc": "2.0", "id": 5, "method": "boom"})
    assert resp["error"]["code"] == INTERNAL_ERROR
    assert resp["error"]["data"]["error_type"] == "internal_error"
    assert resp["error"]["data"]["retryable"] is True
    assert "unexpected" in resp["error"]["message"]


def test_every_jsonrpc_code_has_a_stable_error_type():
    assert ERROR_TYPE_BY_CODE == {
        PARSE_ERROR: "parse_error",
        INVALID_REQUEST: "invalid_request",
        METHOD_NOT_FOUND: "method_not_found",
        INVALID_PARAMS: "invalid_params",
        INTERNAL_ERROR: "internal_error",
    }
    resp = MCPTransport()._make_error(1, PARSE_ERROR, "bad json")
    assert resp["error"]["data"]["error_type"] == "parse_error"
    assert resp["error"]["data"]["retryable"] is False


def test_standard_mcp_lifecycle_over_stdio(tmp_path):
    """A real worker process: initialize, initialized, tools/list, tools/call, errors."""
    workers_dir = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env.update(
        {
            "DATABASE_URL": "",
            "ARGUS_LOCAL_MODE": "1",
            "ARGUS_DATA_DIR": str(tmp_path),
            "ARGUS_SCOPE_MODE": "allowlist",
            "ARGUS_ALLOWED_TARGETS": "example.com",
        }
    )
    messages = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "conformance-test", "version": "1"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "", "arguments": {}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "definitely-not-a-tool", "arguments": {}},
        },
        {"jsonrpc": "2.0", "id": 5, "method": "no/such/method"},
    ]
    payload = "".join(json.dumps(m) + "\n" for m in messages)
    proc = subprocess.run(
        [sys.executable, "mcp_server.py"],
        input=payload,
        text=True,
        capture_output=True,
        cwd=str(workers_dir),
        env=env,
        timeout=90,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    responses = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and "id" in obj:
            responses[obj["id"]] = obj

    # Notification produced no response: four replies for ids 1,2,3,4,5 minus notification.
    assert set(responses) == {1, 2, 3, 4, 5}
    init = responses[1]["result"]
    assert init["protocolVersion"] == "2025-06-18"
    assert init["capabilities"]["tools"]["listChanged"] is False
    assert init["serverInfo"]["name"] == "argus"

    tools = responses[2]["result"]["tools"]
    assert len(tools) > 50
    assert all(t["name"] and isinstance(t["inputSchema"], dict) for t in tools)
    assert all(t["inputSchema"].get("type") == "object" for t in tools)
    verifier = next(t for t in tools if t["name"] == "finding_verifier")
    assert "finding_id" in verifier["inputSchema"]["properties"]

    invalid = responses[3]["error"]
    assert invalid["code"] == INVALID_PARAMS
    assert invalid["data"]["error_type"] == "invalid_params"

    unknown_tool = responses[4]
    assert unknown_tool.get("result", {}).get("isError") is True

    unknown_method = responses[5]["error"]
    assert unknown_method["code"] == METHOD_NOT_FOUND
    assert unknown_method["data"]["error_type"] == "method_not_found"
