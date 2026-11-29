"""Credential-boundary and experiment-outcome tests.

Covers the P1 review findings:
- one authenticated transport (GET included) for every shim probe
- per-identity auth environments, never process-global os.environ
- redirects stay on-origin, TLS verification is on by default
- a failed execution can never decay hypothesis confidence
"""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agent import auth_env  # noqa: E402
from agent.react_agent import classify_experiment  # noqa: E402
from tools import tool_runner as tool_runner_mod  # noqa: E402
from tools.scripts import request_surface as rs  # noqa: E402


class _Result:
    def __init__(self, success=True, findings=None, output="", error=""):
        self.success = success
        self.findings = findings or []
        self.output = output
        self.error = error


@pytest.fixture(autouse=True)
def _clean_registry():
    auth_env.clear()
    yield
    auth_env.clear()


# ── Identity isolation ────────────────────────────────────────────────────


def test_identities_keep_separate_auth_environments():
    auth_env.register_identity("alice@example.com", cookies={"session": "alice"})
    auth_env.register_identity("bob@example.com", cookies={"session": "bob"})

    assert json.loads(auth_env.env_for("alice@example.com")["ARGUS_AUTH_COOKIES"]) == {
        "session": "alice"
    }
    assert json.loads(auth_env.env_for("bob@example.com")["ARGUS_AUTH_COOKIES"]) == {
        "session": "bob"
    }


def test_second_login_does_not_overwrite_first():
    auth_env.register_identity("alice@example.com", headers={"Cookie": "s=alice"})
    auth_env.register_identity("bob@example.com", headers={"Cookie": "s=bob"})
    # Alice's environment is still hers after Bob logs in.
    assert json.loads(auth_env.env_for("alice@example.com")["ARGUS_AUTH_HEADERS"]) == {
        "Cookie": "s=alice"
    }


def test_unknown_identity_gets_no_credentials():
    auth_env.register_identity("alice@example.com", cookies={"session": "alice"})
    assert auth_env.env_for("") == {}
    assert auth_env.env_for("carol@example.com") == {}


def test_registry_never_writes_process_environment():
    os.environ.pop("ARGUS_AUTH_HEADERS", None)
    auth_env.register_identity(
        "alice@example.com", headers={"Cookie": "s=alice"}, csrf_token="tok-123"
    )
    assert "ARGUS_AUTH_HEADERS" not in os.environ
    assert auth_env.env_for("alice@example.com")["ARGUS_CSRF_TOKEN"] == "tok-123"


_AUTH_VARS = (
    "ARGUS_AUTH_HEADERS",
    "ARGUS_AUTH_COOKIES",
    "ARGUS_AUTH_BEARER",
    "ARGUS_CSRF_TOKEN",
    "ARGUS_API_AUTH_HEADER",
)


def test_tool_runner_does_not_inherit_auth_from_parent_env(monkeypatch, tmp_path):
    """Old-style exports in the parent must not reach any child, not even an
    auth-consuming tool's baseline env (that comes from the overlay only)."""
    for var in _AUTH_VARS:
        monkeypatch.setenv(var, '{"Cookie": "leak=1"}' if "HEADERS" in var else "leak")
    runner = tool_runner_mod.ToolRunner(sandbox_dir=tmp_path)
    for tool in ("nuclei", "semgrep", "llm_polyglot", "sqli_polyglot"):
        env = runner._locked_env(tool)
        for var in _AUTH_VARS:
            assert var not in env, f"{var} leaked into {tool}'s environment"


def test_same_identity_in_two_engagements_keeps_two_sessions():
    """The same user logged into two engagements has two session cookies, and
    neither registration may overwrite the other."""
    auth_env.register_identity(
        "user@example.com", cookies={"sid": "engagement-a"}, engagement_id="eng-a"
    )
    auth_env.register_identity(
        "user@example.com", cookies={"sid": "engagement-b"}, engagement_id="eng-b"
    )

    a = json.loads(
        auth_env.env_for("user@example.com", "eng-a")["ARGUS_AUTH_COOKIES"]
    )
    b = json.loads(
        auth_env.env_for("user@example.com", "eng-b")["ARGUS_AUTH_COOKIES"]
    )
    assert a == {"sid": "engagement-a"}
    assert b == {"sid": "engagement-b"}
    # Without the engagement the session is ambiguous: hand out nothing.
    assert auth_env.env_for("user@example.com") == {}
    # A tool call in eng-a can never receive eng-b's cookie.
    assert auth_env.env_for_invocation("user@example.com", "eng-a") == {
        "ARGUS_AUTH_COOKIES": '{"sid": "engagement-a"}'
    }


def test_explicit_engagement_never_falls_back_to_unscoped_credentials():
    """An engagement-scoped tool call resolves only its own pair.

    Falling back to a registration without an engagement would let a call in
    one engagement run with credentials stored for another context.
    """
    auth_env.register_identity("user@example.com", cookies={"sid": "unscoped"})
    auth_env.register_identity(
        "user@example.com", cookies={"sid": "engagement-a"}, engagement_id="eng-a"
    )

    assert auth_env.env_for("user@example.com", "eng-missing") == {}
    assert json.loads(
        auth_env.env_for("user@example.com", "eng-a")["ARGUS_AUTH_COOKIES"]
    ) == {"sid": "engagement-a"}


def test_unscoped_lookup_still_works_without_an_engagement():
    auth_env.register_identity("solo@example.com", cookies={"sid": "solo"})
    assert json.loads(
        auth_env.env_for("solo@example.com")["ARGUS_AUTH_COOKIES"]
    ) == {"sid": "solo"}


def test_two_identities_never_share_credentials_on_the_wire(monkeypatch):
    """End-to-end: identity registry -> isolated child env -> HTTP request.

    The fixture echoes the Cookie header it received. Each identity's overlay
    is applied on its own (exactly what a child process gets), so Alice's
    request must carry only Alice's session even after Bob logs in.
    """
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    seen: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            seen.append(self.headers.get("Cookie", ""))
            raw = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/profile"
        auth_env.register_identity("alice@example.com", cookies={"sid": "alice-session"})
        auth_env.register_identity("bob@example.com", cookies={"sid": "bob-session"})

        for identity in ("alice@example.com", "bob@example.com", "alice@example.com"):
            monkeypatch.setenv(
                "ARGUS_AUTH_COOKIES",
                auth_env.env_for(identity)["ARGUS_AUTH_COOKIES"],
            )
            rs.send({"kind": "get", "url": url, "fields": {}}, {})

        assert seen == [
            "sid=alice-session",
            "sid=bob-session",
            "sid=alice-session",
        ]
    finally:
        server.shutdown()


def test_only_auth_consuming_tools_receive_credentials():
    assert auth_env.tool_accepts_auth("llm_polyglot")
    assert auth_env.tool_accepts_auth("sqli_polyglot")
    assert not auth_env.tool_accepts_auth("nmap")
    assert not auth_env.tool_accepts_auth("semgrep")


# ── Redirects and TLS ─────────────────────────────────────────────────────


def _redirect_handler():
    return rs._ScopedRedirectHandler()


def _request(url):
    import urllib.request

    return urllib.request.Request(url)


def test_cross_origin_redirect_is_not_followed():
    handler = _redirect_handler()
    req = _request("https://in-scope.example/app")
    out = handler.redirect_request(
        req, None, 302, "Found", {}, "https://evil.example/collect"
    )
    assert out is None


def test_same_origin_redirect_is_followed():
    handler = _redirect_handler()
    req = _request("https://in-scope.example/app")
    out = handler.redirect_request(req, None, 302, "Found", {}, "/next")
    assert out is not None


def test_tls_verification_on_by_default(monkeypatch):
    import ssl

    monkeypatch.delenv("ARGUS_INSECURE_TLS", raising=False)
    assert rs._ctx().verify_mode == ssl.CERT_REQUIRED
    assert rs._ctx().check_hostname is True


def test_tls_verification_opt_out_is_explicit(monkeypatch):
    import ssl

    monkeypatch.setenv("ARGUS_INSECURE_TLS", "1")
    assert rs._ctx().verify_mode == ssl.CERT_NONE


# ── Experiment outcomes ───────────────────────────────────────────────────


def test_success_with_findings_is_hit():
    assert classify_experiment(_Result(findings=[{"id": "f1"}])) == "HIT"


def test_explicit_negative_is_clean():
    assert classify_experiment(
        _Result(output="sqlmap: 2 parameterised URL(s) tested — Clean negative.")
    ) == "CLEAN"


def test_success_without_statement_is_inconclusive():
    assert classify_experiment(_Result(output="")) == "INCONCLUSIVE"


@pytest.mark.parametrize(
    "error",
    [
        "tool not installed",
        "invalid arguments: --mode",
        "Traceback (most recent call last): parser exploded",
        "invocation rejected by policy",
    ],
)
def test_execution_failures_are_never_clean(error):
    # Even a nominally successful process must not be read as a negative
    # result when its own output says the run failed.
    assert classify_experiment(_Result(success=True, output=error)) == "FAILED"


@pytest.mark.parametrize(
    "error",
    ["connection refused", "timed out", "dns failure", "blocked by scope"],
)
def test_transport_failures_are_inconclusive(error):
    assert classify_experiment(_Result(success=False, error=error)) == "INCONCLUSIVE"


def test_plain_failure_is_failed_not_clean():
    assert classify_experiment(_Result(success=False, error="segfault")) == "FAILED"


def test_no_outcome_is_ever_clean_by_default():
    # Exhaustive: nothing except an explicit negative produces CLEAN.
    for result in (
        _Result(success=True, output="some unrelated output"),
        _Result(success=False, error=""),
        _Result(success=True, findings=[], output="no"),
    ):
        assert classify_experiment(result) != "CLEAN"
