"""Tool-execution tests for the single-request access-control probe."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agent.access_control import BoundaryInvestigator, state_change_flow
from security_verification.flows import approve_flow
from tests.estate_fixture import ENGAGEMENT_ID, EstateService
from tool_core.base import ToolContext
from tool_core.result import ToolStatus
from tools.http_request import HttpRequestTool


def _execute(target: str, **kwargs):
    ctx = ToolContext(target=target, engagement_id=ENGAGEMENT_ID, timeout=10)
    ctx._method = kwargs.get("method", "GET")
    ctx._headers = kwargs.get("headers")
    ctx._body = kwargs.get("body")
    return HttpRequestTool().execute(ctx)


def test_http_request_probe_returns_structured_observation_with_redaction():
    with EstateService() as estate:
        result = _execute(
            estate.endpoint("/configuration"),
            headers={
                "X-Estate-Peer": "peer-known",
                "Authorization": "Bearer super-secret-token",
                "Cookie": "session=top-secret-cookie",
                "X-Api-Key": "api-key-value",
            },
        )
        assert result.status == ToolStatus.SUCCESS
        assert result.findings == [] and getattr(result, "findings_count", 0) == 0
        output = result.stdout
        assert "super-secret-token" not in output
        assert "top-secret-cookie" not in output
        assert "api-key-value" not in output
        payload = json.loads(output)
        assert payload["status"] == 403
        assert payload["url"].endswith("/configuration")
        assert payload["method"] == "GET"
        assert payload["response_body"] or payload["body"]
        assert payload["request"]["headers"]["X-Estate-Peer"] == "peer-known"
        assert payload["redirect_followed"] is False
        # One governed call performs exactly one request.
        assert len(estate.state.requests) == 1
        assert estate.state.requests[0]["headers"]["x-estate-peer"] == "peer-known"


def test_http_request_probe_does_not_follow_redirects():
    state = EstateService().state

    class RedirectHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            state.record({"method": "GET", "path": self.path})
            if self.path == "/start":
                body = b"redirecting"
                self.send_response(302)
                self.send_header("Location", "/redirect-target")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = b"should-not-be-requested"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        result = _execute(f"http://{host}:{port}/start")
        assert result.status == ToolStatus.SUCCESS
        payload = json.loads(result.stdout)
        assert payload["status"] == 302
        assert payload["redirect_followed"] is False
        assert payload["redirects"] == [
            {"status": 302, "location": "/redirect-target"}
        ]
        assert [request["path"] for request in state.requests] == ["/start"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_http_request_probe_rejects_malformed_targets_and_methods():
    bad_target = _execute("ftp://example.test/file")
    assert bad_target.status != ToolStatus.SUCCESS
    assert bad_target.error_message or bad_target.stderr
    bad_method = _execute("http://127.0.0.1:9/", method="GET POST")
    assert bad_method.status != ToolStatus.SUCCESS


def test_state_changing_request_denied_by_engagement_policy_even_with_approval(
    tmp_path, monkeypatch
):
    from runtime.engagement_policy import clear_policy_cache

    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(
        "runtime.engagement_policy._read_policy_document",
        lambda _engagement_id: {
            "schema_version": 1,
            "targets": {"authorized_domains": ["127.0.0.1"]},
            "prohibited_methods": ["vulnerability_scanning"],
        },
    )
    clear_policy_cache()
    try:
        inv = BoundaryInvestigator(ENGAGEMENT_ID, target="http://127.0.0.1:1234")
        inv.observe_response(
            tool="http_request",
            resource="http://127.0.0.1:1234/configuration",
            method="GET",
            status=403,
            request_headers={"X-Estate-Peer": "peer-known"},
            response_body={"error": "peer_not_enrolled"},
        )
        boundary = inv.boundaries()[0]
        url = "http://127.0.0.1:1234/configuration/enrolment"
        flow = state_change_flow(ENGAGEMENT_ID, boundary.boundary_id, "POST", url)
        approve_flow(
            ENGAGEMENT_ID,
            flow["id"],
            approved_by="operator",
            target=url,
            reason="operator approved enrolment",
            flow=flow,
        )
        decision = inv.state_change_decision(
            boundary_id=boundary.boundary_id,
            tool="http_request",
            method="POST",
            url=url,
        )
        assert decision["allowed"] is False
        assert "policy" in decision["reason"].lower()
        test = inv.record_test(
            resource=url,
            tool="http_request",
            method="POST",
            url=url,
            request_headers={"X-Estate-Peer": "peer-known"},
            request_body='{"enrol": true}',
            expected_result="approved enrolment",
            observed_result="not executed",
            state_changing=True,
        )
        assert test["blocked"] is True
        assert test["verified"] is False
        assert "policy" in test["execution_policy_decision"].lower()
        blocked = inv.blocked_attempts()
        assert blocked and blocked[-1]["action"] == "deny_policy"
    finally:
        clear_policy_cache()
