"""End-to-end request-surface tests against a live fixture HTTP server.

Spins up a stdlib HTTP server with GET/SQLi, POST form, POST JSON and
GraphQL endpoints, then verifies discovery, differentials and the coverage
ledger across all four request kinds - no mocks on the transport path.
"""

import json
import os
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from tools.scripts import request_surface as rs  # noqa: E402
from tools.scripts import sqli_polyglot_shim as sqli  # noqa: E402

BASE_PAGE = (
    "<html><body>"
    '<a href="/search?q=1">search</a>'
    '<a href="/api/data">api</a>'
    '<form method="post" action="/login">'
    '<input type="hidden" name="csrf_token" value="real-token-123">'
    '<input name="email" value=""><input name="password" value="">'
    "<input type=submit>"
    "</form>"
    '<form method="post" action="/api/submit">'
    '<input name="q" value="">'
    "<input type=submit>"
    "</form></body></html>"
)

BASE_LEN_BODY = "<html><body><h1>results for ITEM</h1><p>aaa</p></body></html>"


def _sqli_differential(value):
    """(body, status) for a value on a fake SQL-backed parameter."""
    if "SLEEP(" in value.upper():
        time.sleep(2)
        return "<html><body><h1>results</h1><p>aaa</p></body></html>", 200
    if "1'='1" in value:
        return BASE_LEN_BODY.replace("ITEM", value), 200
    if "1'='2" in value:
        return "<html><body><h1>no results</h1></body></html>", 200
    if "'" in value or '"' in value:
        return "you have an error in your sql syntax", 500
    return BASE_LEN_BODY.replace("ITEM", value), 200


GRAPHQL_SCHEMA = {
    "data": {
        "__schema": {
            "queryType": {
                "fields": [
                    {
                        "name": "search",
                        "args": [
                            {
                                "name": "q",
                                "type": {"kind": "SCALAR", "name": "String"},
                            }
                        ],
                        "type": {"kind": "SCALAR", "name": "String"},
                    }
                ]
            },
            # A mutation with a numeric argument and one argument shaped as
            # an input object: the first must be tested, the second recorded
            # as SKIPPED rather than guessed.
            "mutationType": {
                "fields": [
                    {
                        "name": "updateName",
                        "args": [
                            {
                                "name": "id",
                                "type": {
                                    "kind": "NON_NULL",
                                    "ofType": {"kind": "SCALAR", "name": "Int"},
                                },
                            },
                            {
                                "name": "input",
                                "type": {
                                    "kind": "NON_NULL",
                                    "ofType": {
                                        "kind": "INPUT_OBJECT",
                                        "name": "NameInput",
                                    },
                                },
                            },
                        ],
                        "type": {"kind": "SCALAR", "name": "Boolean"},
                    }
                ]
            },
        }
    }
}


class _Handler(BaseHTTPRequestHandler):
    seen_cookie = ""
    last_gql = ""
    csrf_header = ""

    def log_message(self, *a):
        pass

    def _send(self, body, status=200, ctype="text/html"):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        type(self).seen_cookie = self.headers.get("Cookie", "")
        type(self).csrf_header = self.headers.get("X-CSRF-Token", "")
        split = urllib.parse.urlsplit(self.path)
        if split.path == "/":
            return self._send(BASE_PAGE)
        if split.path == "/locked":
            # Session/CSRF gate: refused before any application logic runs.
            return self._send("forbidden", 403)
        if split.path == "/search":
            q = urllib.parse.parse_qs(split.query).get("q", [""])[0]
            body, status = _sqli_differential(q)
            return self._send(body, status)
        return self._send("not found", 404)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(length).decode("utf-8", "replace")

    def do_POST(self):
        raw = self._read_body()
        ctype = self.headers.get("Content-Type", "")
        type(self).seen_cookie = self.headers.get("Cookie", "")
        if self.path == "/login":
            fields = urllib.parse.parse_qs(raw) if "urlencoded" in ctype else {}
            email = fields.get("email", [""])[0]
            body, status = _sqli_differential(email)
            return self._send(body, status)
        if self.path in ("/api/data", "/api/submit"):
            try:
                payload = json.loads(raw) if "json" in ctype else {}
            except ValueError:
                payload = {}
            value = str(payload.get("q", ""))
            body, status = _sqli_differential(value)
            return self._send(body, status, "application/json")
        if self.path in ("/graphql", "/api/graphql"):
            try:
                payload = json.loads(raw or "{}")
            except ValueError:
                payload = {}
            query = str(payload.get("query", ""))
            type(self).last_gql = query
            if query.lstrip().startswith("mutation"):
                return self._send(
                    '{"data":{"probe":true}}', 200, "application/json"
                )
            if "__schema" in query:
                return self._send(
                    json.dumps(GRAPHQL_SCHEMA), 200, "application/json"
                )
            if "__typename" in query and "search" not in query:
                return self._send(
                    '{"data":{"__typename":"Query"}}', 200, "application/json"
                )
            if "search" in query:
                parts = query.split('"')
                value = parts[1] if len(parts) > 1 else ""
                body, status = _sqli_differential(value)
                if status == 500:
                    return self._send(
                        '{"errors":[{"message":"syntax error"}]}',
                        200,
                        "application/json",
                    )
                return self._send(
                    json.dumps({"data": {"probe": body[:40]}}),
                    200,
                    "application/json",
                )
            return self._send(
                '{"errors":[{"message":"bad query"}]}', 400, "application/json"
            )
        return self._send("not found", 404)


@pytest.fixture(scope="module")
def target():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()


def test_discovery_covers_all_kinds(target):
    templates = rs.discover_templates(target, budget=12)
    kinds = {t["kind"] for t in templates}
    assert {"get", "post_form", "post_json", "graphql"} <= kinds


def test_form_method_respected(target):
    templates = rs.discover_templates(target, budget=12)
    login_posts = [t for t in templates if t["url"].endswith("/login")]
    assert login_posts
    assert all(t["kind"] == "post_form" for t in login_posts)


def test_sqli_error_differential_post_form(target):
    tpl = {
        "kind": "post_form",
        "url": f"{target}/login",
        "fields": {"email": "1", "password": "1"},
    }
    hits = sqli._test_template(tpl, list(sqli.FALLBACK_PAYLOADS))
    assert any(h["technique"] == "SQL_INJECTION_ERROR" for h in hits)


def test_sqli_boolean_differential_post_json(target):
    tpl = {
        "kind": "post_json",
        "url": f"{target}/api/data",
        "fields": {"q": "1"},
    }
    hits = sqli._test_template(tpl, list(sqli.FALLBACK_PAYLOADS))
    techniques = {h["technique"] for h in hits}
    assert techniques & {"SQL_INJECTION_BOOLEAN_BLIND", "SQL_INJECTION_ERROR"}


def test_sqli_graphql_template_detected(target):
    templates = rs.discover_templates(target, budget=12)
    gql = [t for t in templates if t["kind"] == "graphql"]
    assert gql and gql[0]["fields"] == {"search.q": "1"}
    hits = sqli._test_template(gql[0], list(sqli.FALLBACK_PAYLOADS))
    assert hits, "expected a GraphQL differential hit"


def test_auth_headers_propagate(target, monkeypatch):
    monkeypatch.setenv("ARGUS_AUTH_COOKIES", json.dumps({"session": "abc123"}))
    tpl = {"kind": "get", "url": f"{target}/search?q=1", "fields": {"q": "1"}}
    assert rs.send(tpl, {}) is not None
    assert _Handler.seen_cookie == "session=abc123"


def test_get_shim_probe_is_authenticated(target, monkeypatch):
    """GET mutations must go through the authenticated transport, not a
    shim-private fetch. Before this fix only POST/JSON/GraphQL carried the
    session, so authenticated query-parameter testing ran anonymously."""
    monkeypatch.setenv("ARGUS_AUTH_COOKIES", json.dumps({"session": "get-session"}))
    tpl = {"kind": "get", "url": f"{target}/search?q=1", "fields": {"q": "1"}}
    result = sqli._probe(tpl, "q", "1'")
    assert result is not None
    assert _Handler.seen_cookie == "session=get-session"


def test_graphql_mutation_and_scalar_args_are_tested(target, monkeypatch, tmp_path):
    monkeypatch.setenv("ARGUS_COVERAGE_FILE", str(tmp_path / "cov.jsonl"))
    templates = rs.discover_templates(target, budget=20)
    meta = [t.get("meta", {}) for t in templates if t["kind"] == "graphql"]
    mutations = [m for m in meta if m.get("operation") == "mutation"]
    assert mutations, "mutation fields must be probed, not just queries"
    assert any(m.get("arg_type") == "Int" for m in mutations)
    rows = [json.loads(line) for line in (tmp_path / "cov.jsonl").read_text().splitlines()]
    skipped = [r["reason"] for r in rows if r["verdict"] == "SKIPPED"]
    assert any("INPUT_OBJECT" in reason for reason in skipped), skipped


def test_hidden_csrf_value_is_preserved_in_discovery(target):
    templates = rs.discover_templates(target, budget=12)
    login = next(t for t in templates if t["url"].endswith("/login"))
    assert login["fields"]["csrf_token"] == "real-token-123"
    assert login["fields"]["email"] == "1"


def test_csrf_token_is_sent_as_header(target, monkeypatch):
    monkeypatch.setenv("ARGUS_CSRF_TOKEN", "header-token-456")
    tpl = {"kind": "get", "url": f"{target}/search?q=1", "fields": {"q": "1"}}
    assert rs.send(tpl, {}) is not None
    assert _Handler.csrf_header == "header-token-456"


def test_rejected_probe_is_inconclusive_not_clean(target, monkeypatch, tmp_path):
    """A 403 baseline tested nothing. The shim must not ledger CLEAN."""
    coverage = tmp_path / "cov.jsonl"
    monkeypatch.setenv("ARGUS_COVERAGE_FILE", str(coverage))
    tpl = {"kind": "get", "url": f"{target}/locked?q=1", "fields": {"q": "1"}}
    sqli._test_template(tpl, list(sqli.FALLBACK_PAYLOADS))
    rows = [json.loads(line) for line in coverage.read_text().splitlines()]
    assert rows, "the rejected unit must be recorded"
    assert all(r["verdict"] == "INCONCLUSIVE" for r in rows), rows
    assert any("403" in r["reason"] for r in rows), rows


def test_graphql_mutation_is_executed_as_a_mutation(target):
    """meta[operation] must reach the query builder: sending it as a query
    fails GraphQL validation, so the mutation was never actually tested."""
    tpl = {
        "kind": "graphql",
        "url": f"{target}/graphql",
        "fields": {"updateName.id": "1"},
        "meta": {
            "operation": "mutation",
            "field": "updateName",
            "arg": "id",
            "needs_typename": False,
            "arg_type": "Int",
        },
    }
    _Handler.last_gql = ""
    assert rs.send(tpl, {}) is not None
    assert _Handler.last_gql.lstrip().startswith("mutation"), _Handler.last_gql
    assert "updateName(id: 1)" in _Handler.last_gql


def test_unbuildable_scalar_probe_is_skipped(target, monkeypatch, tmp_path):
    """An Int argument cannot carry a SQL payload; that is SKIPPED, not CLEAN."""
    assert rs.unsupported_reason(
        {
            "kind": "graphql",
            "fields": {"updateName.id": "1"},
            "meta": {"arg_type": "Int"},
        },
        {"updateName.id": "1' AND '1'='1"},
    )
    coverage = tmp_path / "cov.jsonl"
    monkeypatch.setenv("ARGUS_COVERAGE_FILE", str(coverage))
    tpl = {
        "kind": "graphql",
        "url": f"{target}/graphql",
        "fields": {"updateName.id": "1"},
        "meta": {"operation": "mutation", "field": "updateName",
                 "arg": "id", "arg_type": "Int"},
    }
    sqli._test_template(tpl, list(sqli.FALLBACK_PAYLOADS))
    rows = [json.loads(line) for line in coverage.read_text().splitlines()]
    assert rows and all(r["verdict"] == "SKIPPED" for r in rows), rows


def test_budget_overflow_reported_as_skipped(target, monkeypatch, tmp_path):
    ledger_file = tmp_path / "cov.jsonl"
    monkeypatch.setenv("ARGUS_COVERAGE_FILE", str(ledger_file))
    rs.discover_templates(target, budget=1)
    rows = [json.loads(line) for line in ledger_file.read_text().splitlines()]
    skipped = [r for r in rows if r["verdict"] == "SKIPPED"]
    assert skipped, "overflow templates must be reported, not dropped"
