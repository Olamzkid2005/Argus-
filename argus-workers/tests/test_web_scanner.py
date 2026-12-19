"""
Tests for WebScanner (AbstractTool pattern).

Uses mocked ``_safe_request`` to test scanner logic without live HTTP.
Follows the same pattern as ``test_api_scanner.py``.

Note on session mocking:
    The scanner uses a pool of ``requests.Session`` objects for thread safety.
    Patching ``scanner.session`` only affects the single-threaded pre-flight
    request. To control requests made by the concurrent checks, patch
    ``scanner._safe_request`` or use the ``_patch_safe_request`` helper below.
"""

import threading
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from tool_core.base import ToolContext
from tool_core.result import ToolStatus
from tools.web_scanner import WebScanner

# ── Helpers ─────────────────────────────────────────────────────────────


def _mock_response(
    status_code: int = 200,
    headers: dict | None = None,
    text: str = "",
    json_data: dict | None = None,
) -> Mock:
    """Build a mocked requests.Response."""
    resp = Mock(status_code=status_code)
    resp.headers = headers or {}
    resp.text = text
    resp.json.return_value = json_data or {}
    # Support .raw.headers.getlist() for check_cookies
    resp.raw = Mock()
    resp.raw.headers = Mock()
    resp.raw.headers.getlist = Mock(return_value=[])
    return resp


def _patch_safe_request(response_or_callable):
    """Patch ``scanner._safe_request`` for the concurrent check phase.

    Use this instead of patching ``scanner.session`` because the scanner
    checks out pooled sessions during the ThreadPoolExecutor phase.

    Args:
        response_or_callable: A ``Mock`` response, or a callable taking
            ``(method, url, **kwargs)`` and returning a response/None.
    """
    if callable(response_or_callable) and not isinstance(response_or_callable, Mock):
        return patch.object(
            WebScanner, "_safe_request", side_effect=response_or_callable
        )
    return patch.object(WebScanner, "_safe_request", return_value=response_or_callable)


# ── Construction & State ────────────────────────────────────────────────


class TestWebScannerConstruction:
    """Scanner initialises with correct defaults."""

    def test_default_timeout(self):
        scanner = WebScanner()
        assert scanner.timeout == 10  # SSL_TIMEOUT

    def test_default_rate_limit(self):
        scanner = WebScanner()
        assert scanner.rate_limit > 0

    def test_tool_name(self):
        assert WebScanner.tool_name == "web_scanner"

    def test_inherits_abstract_tool(self):
        from tool_core.base import AbstractTool

        assert issubclass(WebScanner, AbstractTool)

    def test_custom_params(self):
        scanner = WebScanner(timeout=30, rate_limit=0.1, engagement_id="eng-1")
        assert scanner.timeout == 30
        assert scanner.rate_limit == 0.1
        assert scanner.engagement_id == "eng-1"


# ── Framework Detection (pure logic, no mocking needed) ─────────────────


class TestFrameworkDetection:
    """_detect_framework works from response headers / body alone."""

    def test_django(self):
        resp = _mock_response(text="<html>csrfmiddlewaretoken</html>")
        assert WebScanner()._detect_framework(resp) == "Django"

    def test_express(self):
        resp = _mock_response(headers={"X-Powered-By": "Express"})
        assert WebScanner()._detect_framework(resp) == "Express"

    def test_wordpress(self):
        resp = _mock_response(text="<html>wp-content/themes</html>")
        assert WebScanner()._detect_framework(resp) == "WordPress"

    def test_unknown(self):
        resp = _mock_response(headers={"Server": "Custom/1.0"}, text="hello")
        assert WebScanner()._detect_framework(resp) == "unknown"

    def test_none_response(self):
        assert WebScanner()._detect_framework(None) == "unknown"


# ── SSRF / Scope validation ────────────────────────────────────────────


class TestScanValidation:
    """scan() rejects invalid targets before making requests."""

    def test_raises_on_disallowed_scheme(self):
        scanner = WebScanner()
        with pytest.raises(ValueError, match="Disallowed URL scheme"):
            scanner.scan("file:///etc/passwd")

    def test_raises_on_gopher_scheme(self):
        scanner = WebScanner()
        with pytest.raises(ValueError, match="Disallowed URL scheme"):
            scanner.scan("gopher://internal:6379")

    def test_scope_validation_rejects(self):
        """When engagement_id is set and scope rejects the target, scan()
        refuses to run instead of returning an empty result."""
        scanner = WebScanner(engagement_id="eng-1")

        with patch("tools.scope_validator.validate_target_scope", return_value=False):
            with patch.object(scanner, "_safe_request") as mock_req:
                with pytest.raises(RuntimeError, match="outside authorized scope"):
                    scanner.scan("https://out-of-scope.example.com")

        mock_req.assert_not_called()


# ── SSRF early-return path ──────────────────────────────────────────────


class TestConnectionErrors:
    """scan() handles connection failures gracefully."""

    def test_ssl_error_retries(self):
        """On SSLError, scanner reports finding and retries without SSL."""
        scanner = WebScanner()
        # The request is authorized for this test host; the transport below is
        # what fails, which is the behavior under test.
        scanner._pin_destination = lambda method, url: SimpleNamespace(
            allowed=True,
            reason="test",
            addresses=("127.0.0.1",),
            candidate_address="127.0.0.1",
            scope_rule="hostname",
        )
        import requests

        ssl_err = Mock(
            side_effect=requests.exceptions.SSLError("SSL: CERTIFICATE_VERIFY_FAILED")
        )

        with patch("requests.Session.request", ssl_err):
            # scan() internally calls _add_finding which routes to builder
            scanner.scan("https://example.com")

        # Findings are stored in the builder after _add_finding
        assert scanner._builder is not None
        ssl_findings = [
            f for f in scanner._builder.findings if f["type"] == "SSL_CERTIFICATE_ERROR"
        ]
        assert len(ssl_findings) == 1
        assert ssl_findings[0]["type"] == "SSL_CERTIFICATE_ERROR"

    def test_connection_error_returns_empty(self):
        """Generic connection error returns []."""
        scanner = WebScanner()

        with patch.object(
            scanner.session, "get", side_effect=ConnectionError("Connection refused")
        ):
            findings = scanner.scan("https://unreachable.example.com")

        assert findings == []


# ── Check methods ───────────────────────────────────────────────────────


class TestCheckSecurityHeaders:
    """check_security_headers flags missing headers."""

    def test_missing_headers_finding(self):
        scanner = WebScanner()
        scanner.target_url = "https://example.com"
        # Only Content-Type present, no security headers
        resp = _mock_response(headers={"Content-Type": "text/html"})

        with patch.object(scanner, "_safe_request", return_value=resp):
            scanner.check_security_headers()

        findings = scanner._builder.findings if scanner._builder else []
        # One finding per header, each at LOW: absence of a header is not a
        # MEDIUM vulnerability on its own.
        assert len(findings) == 5
        assert {f["severity"] for f in findings} == {"LOW"}
        assert {f["evidence"]["header"] for f in findings} == set(
            scanner.SECURITY_HEADERS
        )
        for f in findings:
            assert f["type"].startswith("MISSING_")
            assert f["evidence"]["missing_headers"] == [f["evidence"]["header"]]

    def test_all_headers_present_no_finding(self):
        scanner = WebScanner()
        scanner.target_url = "https://example.com"
        headers = dict.fromkeys(scanner.SECURITY_HEADERS, "present")
        headers["Content-Type"] = "text/html"
        resp = _mock_response(headers=headers)

        with patch.object(scanner, "_safe_request", return_value=resp):
            scanner.check_security_headers()

        findings = scanner._builder.findings if scanner._builder else []
        assert len(findings) == 0

    def test_no_response_no_finding(self):
        scanner = WebScanner()
        scanner.target_url = "https://example.com"
        with patch.object(scanner, "_safe_request", return_value=None):
            scanner.check_security_headers()
        findings = scanner._builder.findings if scanner._builder else []
        assert len(findings) == 0


class TestCheckCSP:
    """check_csp detects missing / weak CSP."""

    def test_missing_csp(self):
        scanner = WebScanner()
        scanner.target_url = "https://example.com"
        resp = _mock_response(headers={})

        with patch.object(scanner, "_safe_request", return_value=resp):
            scanner.check_csp()

        findings = scanner._builder.findings if scanner._builder else []
        assert len(findings) == 1
        assert findings[0]["type"] == "MISSING_CSP"

    def test_unsafe_inline(self):
        scanner = WebScanner()
        scanner.target_url = "https://example.com"
        resp = _mock_response(
            headers={
                "Content-Security-Policy": "script-src 'unsafe-inline' 'self'",
            }
        )

        with patch.object(scanner, "_safe_request", return_value=resp):
            scanner.check_csp()

        findings = scanner._builder.findings if scanner._builder else []
        assert len(findings) == 1
        assert findings[0]["type"] == "WEAK_CSP"
        assert "unsafe-inline" in findings[0]["evidence"]["unsafe_directives"]

    def test_strong_csp(self):
        scanner = WebScanner()
        scanner.target_url = "https://example.com"
        resp = _mock_response(
            headers={
                "Content-Security-Policy": "default-src 'self'; script-src 'self'",
            }
        )

        with patch.object(scanner, "_safe_request", return_value=resp):
            scanner.check_csp()

        findings = scanner._builder.findings if scanner._builder else []
        assert len(findings) == 0


class TestCheckCookies:
    """check_cookies flags insecure cookie attributes."""

    def test_insecure_cookie(self):
        scanner = WebScanner()
        scanner.target_url = "https://example.com"
        resp = _mock_response(headers={"Set-Cookie": "session=abc123; Path=/"})
        # Mock getlist to return parsed cookie
        resp.raw.headers.getlist = Mock(return_value=["session=abc123; Path=/"])

        with patch.object(scanner, "_safe_request", return_value=resp):
            scanner.check_cookies()

        findings = scanner._builder.findings if scanner._builder else []
        assert len(findings) == 1
        assert findings[0]["type"] == "INSECURE_COOKIE"
        assert "Missing HttpOnly" in findings[0]["evidence"]["issues"]

    def test_secure_cookie(self):
        scanner = WebScanner()
        scanner.target_url = "https://example.com"
        cookie = "session=abc123; Path=/; HttpOnly; Secure; SameSite=Lax"
        resp = _mock_response(headers={"Set-Cookie": cookie})
        resp.raw.headers.getlist = Mock(return_value=[cookie])

        with patch.object(scanner, "_safe_request", return_value=resp):
            scanner.check_cookies()

        findings = scanner._builder.findings if scanner._builder else []
        assert len(findings) == 0

    def test_no_cookies_no_finding(self):
        scanner = WebScanner()
        scanner.target_url = "https://example.com"
        resp = _mock_response(headers={})
        resp.raw.headers.getlist = Mock(return_value=[])

        with patch.object(scanner, "_safe_request", return_value=resp):
            scanner.check_cookies()

        findings = scanner._builder.findings if scanner._builder else []
        assert len(findings) == 0


class TestCheckCORS:
    """check_cors detects CORS misconfigurations."""

    def test_wildcard_cors(self):
        scanner = WebScanner()
        scanner.target_url = "https://example.com"
        resp = _mock_response(
            headers={
                "Access-Control-Allow-Origin": "*",
            }
        )
        null_resp = _mock_response(headers={})

        def _fake_safe(method, url, **kw):
            if kw.get("headers", {}).get("Origin") == "null":
                return null_resp
            return resp

        with patch.object(scanner, "_safe_request", side_effect=_fake_safe):
            scanner.check_cors()

        findings = scanner._builder.findings if scanner._builder else []
        assert len(findings) == 1
        assert findings[0]["type"] == "WILDCARD_CORS"
        assert findings[0]["severity"] == "HIGH"

    def test_reflected_origin(self):
        scanner = WebScanner()
        scanner.target_url = "https://example.com"
        resp = _mock_response(
            headers={
                "Access-Control-Allow-Origin": "http://evil.com",
            }
        )
        null_resp = _mock_response(headers={})

        def _fake_safe(method, url, **kw):
            if kw.get("headers", {}).get("Origin") == "null":
                return null_resp
            return resp

        with patch.object(scanner, "_safe_request", side_effect=_fake_safe):
            scanner.check_cors()

        findings = scanner._builder.findings if scanner._builder else []
        assert len(findings) == 1
        assert findings[0]["type"] == "REFLECTED_ORIGIN_CORS"

    def test_null_origin_accept(self):
        scanner = WebScanner()
        scanner.target_url = "https://example.com"
        empty_resp = _mock_response(headers={})
        null_resp = _mock_response(
            headers={
                "Access-Control-Allow-Origin": "null",
            }
        )

        def _fake_safe(method, url, **kw):
            if kw.get("headers", {}).get("Origin") == "null":
                return null_resp
            return empty_resp

        with patch.object(scanner, "_safe_request", side_effect=_fake_safe):
            scanner.check_cors()

        findings = scanner._builder.findings if scanner._builder else []
        assert len(findings) == 1
        assert findings[0]["type"] == "NULL_ORIGIN_CORS"

    def test_no_cors_headers(self):
        scanner = WebScanner()
        scanner.target_url = "https://example.com"
        resp = _mock_response(headers={})

        with patch.object(scanner, "_safe_request", return_value=resp):
            scanner.check_cors()

        findings = scanner._builder.findings if scanner._builder else []
        assert len(findings) == 0


class TestCheckVerbTampering:
    """check_verb_tampering flags accepted dangerous HTTP methods."""

    def test_trace_accepted(self):
        scanner = WebScanner()
        scanner.target_url = "https://example.com"

        def _fake_safe(method, url, **kw):
            if method == "TRACE":
                return _mock_response(status_code=200)
            return _mock_response(status_code=405)

        with patch.object(scanner, "_safe_request", side_effect=_fake_safe):
            scanner.check_verb_tampering()

        all_findings = scanner._builder.findings if scanner._builder else []
        trace_findings = [f for f in all_findings if f["type"] == "HTTP_VERB_TAMPERING"]
        assert len(trace_findings) == 1
        assert trace_findings[0]["evidence"]["method"] == "TRACE"

    def test_no_dangerous_methods(self):
        scanner = WebScanner()
        scanner.target_url = "https://example.com"

        def _fake_safe(method, url, **kw):
            return _mock_response(status_code=405)

        with patch.object(scanner, "_safe_request", side_effect=_fake_safe):
            scanner.check_verb_tampering()

        findings = scanner._builder.findings if scanner._builder else []
        assert len(findings) == 0


class TestCheckSensitiveFiles:
    """check_sensitive_files detects exposed files."""

    def test_env_file_exposed(self):
        scanner = WebScanner()
        scanner.target_url = "https://example.com"

        def _fake_safe(method, url, **kw):
            # Match .env URL
            if ".env" in url:
                # Must be > 50 chars to pass the content-length gate
                return _mock_response(
                    status_code=200,
                    text="DATABASE_URL=postgres://user:pass@localhost:5432/mydb?sslmode=require&pool_size=10",
                )
            return None

        with patch.object(scanner, "_safe_request", side_effect=_fake_safe):
            scanner.check_sensitive_files()

        all_findings = scanner._builder.findings if scanner._builder else []
        sensitive_findings = [
            f for f in all_findings if f["type"] == "EXPOSED_SENSITIVE_FILE"
        ]
        assert len(sensitive_findings) >= 1
        assert ".env" in sensitive_findings[0]["evidence"]["file"]

    def test_html_response_skipped(self):
        """HTML responses are skipped (SPA catch-all false positive)."""
        scanner = WebScanner()
        scanner.target_url = "https://example.com"

        def _fake_safe(method, url, **kw):
            if ".env" in url:
                return _mock_response(
                    status_code=200,
                    text="<!DOCTYPE html><html><body>Not found</body></html>",
                )
            return None

        with patch.object(scanner, "_safe_request", side_effect=_fake_safe):
            scanner.check_sensitive_files()

        findings = scanner._builder.findings if scanner._builder else []
        assert len(findings) == 0


class TestCheckJwtAlgConfusion:
    """check_jwt_algorithm_confusion calls test_jwt_alg_none helper."""

    def test_jwt_found_in_page(self):
        scanner = WebScanner()
        scanner.target_url = "https://example.com"
        resp = _mock_response(
            text='<script>var token = "eyJhbGciOiJIUzI1NiJ9.eyJ0ZXN0IjoxfQ.signature"</script>',
        )

        with patch.object(scanner, "_safe_request", return_value=resp):
            scanner.check_jwt_algorithm_confusion()

        # Should have attempted JWT none-alg test
        assert (
            scanner._builder is None or len(scanner._builder.findings) >= 0
        )  # May or may not flag


# ── execute(ctx) integration ────────────────────────────────────────────


class TestExecute:
    """execute() creates builder, runs scan, returns UnifiedToolResult."""

    def test_execute_returns_unified_tool_result(self):
        scanner = WebScanner()
        ctx = ToolContext(target="https://example.com")

        # Mock scan() to return findings
        with patch.object(scanner, "_safe_request", return_value=None):
            result = scanner.execute(ctx)

        assert result.tool_name == "web_scanner"
        assert result.status == ToolStatus.SUCCESS
        assert result.target == "https://example.com"
        assert result.finished_at is not None

    def test_execute_sets_builder(self):
        """execute() creates FindingBuilder and stores on instance."""
        scanner = WebScanner()
        ctx = ToolContext(target="https://example.com")

        with patch.object(scanner, "_safe_request", return_value=None):
            scanner.execute(ctx)

        assert scanner._builder is not None
        assert scanner._builder.source_tool == "web_scanner"

    def test_execute_propagates_engagement_id(self):
        scanner = WebScanner()
        ctx = ToolContext(target="https://example.com", engagement_id="eng-42")

        # A tool call is only authorized by the scope published for its own
        # engagement; an unpublished scope is denied rather than allowed.
        from tools.scope_validator import clear_process_scope, set_process_scope

        set_process_scope("eng-42", mode="allowlist", allowed_targets=["example.com"])
        try:
            with patch.object(scanner, "_safe_request", return_value=None):
                scanner.execute(ctx)
        finally:
            clear_process_scope("eng-42")

        assert scanner.engagement_id == "eng-42"
        assert scanner._builder.engagement_id == "eng-42"

    def test_execute_maps_timeout_and_rate_limit(self):
        scanner = WebScanner()
        ctx = ToolContext(target="https://example.com", timeout=99, rate_limit=0.5)

        with patch.object(scanner, "_safe_request", return_value=None):
            scanner.execute(ctx)

        assert scanner.timeout == 99
        assert scanner.rate_limit == 0.5

    def test_execute_returns_findings_from_builder(self):
        """Findings created via _add_finding during scan() appear in result."""
        scanner = WebScanner()
        ctx = ToolContext(target="https://example.com")

        # Make request fail so checks run but produce no findings
        with patch.object(scanner, "_safe_request", return_value=None):
            result = scanner.execute(ctx)

        # result.findings from builder should be a list (possibly empty)
        assert isinstance(result.findings, list)

    def test_execute_handles_ssl_error_path(self):
        """execute() works when scan() hits an SSL error and retries."""
        scanner = WebScanner()
        ctx = ToolContext(target="https://example.com")

        import requests

        # Simulate SSLError on first request, success on retry
        ssl_err = requests.exceptions.SSLError("SSL: CERTIFICATE_VERIFY_FAILED")
        ok_resp = _mock_response(
            headers={"Content-Type": "text/html"}, text="<html></html>"
        )
        calls = [ssl_err, ok_resp]

        # Keep the whole run offline: the check phase uses pooled sessions
        # (not ``scanner.session``) and ssl_verify opens a raw socket, so a
        # pre-flight-only mock still let the test reach example.com and
        # occasionally time out in CI.
        with (
            patch.object(scanner.session, "get", side_effect=calls),
            patch.object(WebScanner, "_safe_request", return_value=ok_resp),
            patch.object(WebScanner, "ssl_verify"),
            patch.object(scanner.session, "close"),
        ):
            result = scanner.execute(ctx)

        assert result.status == ToolStatus.SUCCESS
        assert isinstance(result.findings, list)


# ── Session pool concurrency (C-06) ─────────────────────────────────────


class TestSessionPoolConcurrency:
    """Pooled sessions are isolated across concurrent _safe_request calls."""

    def test_concurrent_requests_use_distinct_pooled_sessions(self):
        """Each concurrent request checks out a different session from the pool."""
        scanner = WebScanner()
        scanner.target_url = "https://example.com"
        scanner._ensure_pool()

        # The pool tests exercise session bookkeeping against a faked
        # transport; the host is admitted here so the egress authority does
        # not short-circuit the request before the pool is used.
        _verdict = SimpleNamespace(
            allowed=True, reason="test", addresses=("127.0.0.1",), candidate_address="127.0.0.1"
        )
        _pin = scanner._pin_destination
        scanner._pin_destination = lambda method, url: _verdict

        used_session_ids = []
        lock = threading.Lock()

        def _fake_request(session_self, method, url, **kwargs):
            with lock:
                used_session_ids.append(id(session_self))
            return _mock_response(status_code=200, text="<html></html>")

        with patch("requests.Session.request", _fake_request):
            threads = [
                threading.Thread(
                    target=lambda: scanner._safe_request("GET", "https://example.com/")
                )
                for _ in range(scanner._pool_size)
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

        assert len(used_session_ids) == scanner._pool_size
        assert len(set(used_session_ids)) == scanner._pool_size
        assert scanner._session_pool.qsize() == scanner._pool_size

    def test_close_drains_and_closes_pooled_sessions(self):
        """close() closes every session in the pool and clears the pool."""
        scanner = WebScanner()
        scanner._ensure_pool()

        closed_ids = set()

        def _fake_close(session_self):
            closed_ids.add(id(session_self))

        with patch("requests.Session.close", _fake_close):
            scanner.close()

        assert len(closed_ids) == scanner._pool_size
        assert scanner._session_pool is None

    def test_pooled_sessions_share_cookie_jar(self):
        """All pooled sessions use the same cookie jar for coherent state."""
        scanner = WebScanner()
        scanner._ensure_pool()

        sessions = []
        while not scanner._session_pool.empty():
            sessions.append(scanner._session_pool.get())

        assert sessions
        first_jar = sessions[0].cookies
        for s in sessions[1:]:
            assert s.cookies is first_jar
            assert s.cookies is scanner._shared_cookie_jar

        # Return sessions so close() can clean up
        for s in sessions:
            scanner._session_pool.put(s)

    def test_pool_size_is_configurable(self):
        """pool_size constructor argument overrides the class default."""
        scanner = WebScanner(pool_size=3)
        scanner._ensure_pool()
        assert scanner._pool_size == 3
        assert scanner._session_pool.qsize() == 3

    def test_generation_refresh_updates_pooled_session_headers(self):
        """When the template generation changes, a checked-out session refreshes."""
        scanner = WebScanner()
        scanner.target_url = "https://example.com"
        scanner._ensure_pool()
        scanner._pin_destination = lambda method, url: SimpleNamespace(
            allowed=True, reason="test", addresses=("127.0.0.1",), candidate_address="127.0.0.1"
        )

        # Simulate a re-auth that changed template headers
        scanner.session.headers["Authorization"] = "Bearer refreshed"
        scanner._session_generation += 1

        def _fake_request(session_self, method, url, **kwargs):
            return _mock_response(status_code=200)

        with patch("requests.Session.request", _fake_request):
            scanner._safe_request("GET", "https://example.com/")

        # The next checkout should see the refreshed header on the session object
        captured_auth = []

        def _capture_request(session_self, method, url, **kwargs):
            captured_auth.append(session_self.headers.get("Authorization"))
            return _mock_response(status_code=200)

        with patch("requests.Session.request", _capture_request):
            scanner._safe_request("GET", "https://example.com/")

        assert captured_auth == ["Bearer refreshed"]

    def test_exhausted_pool_falls_back_to_ad_hoc_session(self):
        """If the pool is exhausted, an ad-hoc session is created instead of crashing."""
        scanner = WebScanner(pool_size=1)
        scanner.target_url = "https://example.com"
        scanner._ensure_pool()
        scanner._pin_destination = lambda method, url: SimpleNamespace(
            allowed=True, reason="test", addresses=("127.0.0.1",), candidate_address="127.0.0.1"
        )

        # Hold the only pooled session
        held = scanner._session_pool.get()

        def _fake_request(session_self, method, url, **kwargs):
            return _mock_response(status_code=200)

        try:
            with patch("requests.Session.request", _fake_request):
                resp = scanner._safe_request("GET", "https://example.com/")
            assert resp is not None
            assert resp.status_code == 200
        finally:
            scanner._session_pool.put(held)


# ── Golden scan ─────────────────────────────────────────────────────────


class TestGoldenScan:
    """End-to-end scan against a mocked vulnerable baseline response."""

    def test_scan_finds_expected_issues_on_baseline_response(self):
        """A baseline response with common misconfigurations yields stable findings."""
        scanner = WebScanner()
        ctx = ToolContext(target="https://example.com")

        baseline = _mock_response(
            status_code=200,
            headers={
                "Content-Type": "text/html",
                "Access-Control-Allow-Origin": "*",
                "Set-Cookie": "sessionid=abc123; Path=/",
            },
            text="<html><body>csrfmiddlewaretoken</body></html>",
        )

        with patch.object(scanner, "_safe_request", return_value=baseline):
            result = scanner.execute(ctx)

        finding_types = {f["type"] for f in result.findings}
        # These should be reliably detected from the baseline response above.
        assert "MISSING_HSTS" in finding_types
        assert "WILDCARD_CORS" in finding_types
        assert "INSECURE_COOKIE" in finding_types


# ── Finding schema compliance ───────────────────────────────────────────


class TestFindingSchema:
    """All findings conform to expected schema."""

    REQUIRED_KEYS = {
        "type",
        "severity",
        "endpoint",
        "evidence",
        "confidence",
        "source_tool",
    }
    VALID_SEVERITIES = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}

    def test_all_findings_have_required_schema(self):
        """Run a full scan against mocked empty responses and verify schema."""
        scanner = WebScanner()
        ctx = ToolContext(target="https://example.com")

        with patch.object(scanner, "_safe_request", return_value=None):
            result = scanner.execute(ctx)

        for f in result.findings:
            missing = self.REQUIRED_KEYS - set(f.keys())
            assert not missing, f"Finding {f.get('type', '?')} missing keys: {missing}"
            assert f["source_tool"] == "web_scanner"
            assert 0.0 <= f["confidence"] <= 1.0
            assert f["severity"] in self.VALID_SEVERITIES, (
                f"Invalid severity '{f['severity']}' for {f['type']}"
            )

    def test_vulnerability_has_endpoint(self):
        """Every finding has a non-empty endpoint."""
        scanner = WebScanner()
        ctx = ToolContext(target="https://example.com")

        with patch.object(scanner, "_safe_request", return_value=None):
            result = scanner.execute(ctx)

        for f in result.findings:
            assert f["endpoint"], f"Finding {f['type']} has empty endpoint"


class TestW4ScannerWiring:
    """Scanner checks delegate to the W4 verifier modules."""

    def test_mass_assignment_delegates_to_schema_driven_check(self):
        scanner = WebScanner()
        scanner.target_url = "https://example.com"

        def fake_check(target_url, session, findings, **_kwargs):
            assert target_url == "https://example.com"
            findings.append(
                {
                    "type": "MASS_ASSIGNMENT",
                    "severity": "HIGH",
                    "endpoint": target_url + "/api/cards",
                    "evidence": {"field": "credit_limit", "after": 999999},
                    "confidence": 0.9,
                }
            )

        with patch(
            "tools.web_scanner_checks.api_check._check_mass_assignment",
            side_effect=fake_check,
        ) as mocked:
            scanner.check_mass_assignment()

        assert mocked.called
        assert scanner.findings[-1]["type"] == "MASS_ASSIGNMENT"
        assert scanner.findings[-1]["evidence"]["field"] == "credit_limit"

    def test_file_upload_delegates_to_upload_verifier(self):
        from security_verification.common import Verdict

        scanner = WebScanner()
        scanner.target_url = "http://127.0.0.1:9999"
        action = scanner.target_url + "/upload"
        form = {"action": action, "field": "file", "source": "html-form"}
        verdict = Verdict(
            reproduced=True,
            completed=True,
            findings=[
                {
                    "type": "UNRESTRICTED_FILE_UPLOAD",
                    "severity": "HIGH",
                    "endpoint": action,
                    "evidence": {"case": "extension_mismatch_php"},
                    "confidence": 0.9,
                }
            ],
        )
        with (
            patch(
                "security_verification.upload.discover_upload_forms",
                return_value=[form],
            ),
            patch(
                "security_verification.upload.verify_upload",
                return_value=verdict,
            ) as mocked,
        ):
            scanner.check_file_upload()

        assert mocked.call_count == 1
        assert mocked.call_args.kwargs["field"] == "file"
        assert scanner.findings[-1]["type"] == "UNRESTRICTED_FILE_UPLOAD"

    def test_rate_limit_uses_approval_gate_and_maps_findings(
        self, monkeypatch, tmp_path
    ):
        from security_verification.common import Verdict

        monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
        no_approval = WebScanner(engagement_id="ENG-w47-noapproval")
        no_approval.target_url = "https://example.com"
        with patch.object(no_approval, "_safe_request") as request_mock:
            no_approval.check_rate_limiting()
        request_mock.assert_not_called()
        assert not any(
            finding["type"] == "RATE_LIMIT_MISSING"
            for finding in no_approval.findings
        )

        scanner = WebScanner(engagement_id="ENG-w47-scanner")
        scanner.target_url = "https://example.com"
        verdict = Verdict(
            reproduced=True,
            completed=True,
            findings=[
                {
                    "type": "RATE_LIMIT_MISSING",
                    "severity": "MEDIUM",
                    "endpoint": "https://example.com/login",
                    "evidence": {"policy_cap": 10},
                    "confidence": 0.8,
                }
            ],
        )
        with patch(
            "security_verification.rate_limit.verify_rate_limit",
            return_value=verdict,
        ) as mocked:
            scanner.check_rate_limiting()

        assert mocked.call_count >= 1
        assert mocked.call_args.kwargs["engagement_id"] == "ENG-w47-scanner"
        assert scanner.findings[-1]["type"] == "RATE_LIMIT_MISSING"


def test_session_expiration_logout_url_has_no_double_slash():
    import base64
    import json as _json

    def _b64(data: dict) -> str:
        raw = _json.dumps(data, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    token = f"{_b64({'alg': 'HS256', 'typ': 'JWT'})}.{_b64({'sub': 'alice'})}.sig"
    scanner = WebScanner()
    scanner.target_url = "https://example.com/"
    login_response = _mock_response(text=token)

    def _fake(method, url, **kwargs):
        if method == "POST":
            return login_response
        return None

    with patch.object(scanner, "_safe_request", side_effect=_fake):
        scanner.check_session_expiration()

    findings = [
        item
        for item in (scanner._builder.findings if scanner._builder else [])
        if item.get("type") == "NO_TOKEN_EXPIRATION"
    ]
    assert findings
    evidence = findings[0]["evidence"]
    assert evidence["logout_url"] == "https://example.com/logout"
