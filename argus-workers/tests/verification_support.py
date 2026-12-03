"""Controlled local HTTP fixtures for P6 verification tests.

The verifier must exercise its real request path — authorization, redirect
revalidation, evidence capture — so these fixtures are small real HTTP servers
on loopback, not mocks of the engine. Loopback is allowed through an explicit
``allow_internal=True`` opt-in that production code never sets.
"""

from __future__ import annotations

import contextlib
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class _QuietHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # noqa: D401 - silence test output
        pass


@contextlib.contextmanager
def serve(handler_factory) -> Iterator[str]:
    """Start a real HTTP server and yield its base URL."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_factory)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _query_value(path: str, key: str = "q") -> str:
    values = parse_qs(urlsplit(path).query, keep_blank_values=True)
    return (values.get(key) or [""])[0]


def vulnerable_sqli_handler():
    """Returns a SQL error only for an injection payload, never for benign."""

    class Handler(_QuietHandler):
        def do_GET(self):
            value = _query_value(self.path)
            injection = "'" in value or '"' in value or "--" in value
            if injection:
                body = b"<html>You have an error in your SQL syntax; check the manual</html>"
                self.send_response(500)
            else:
                body = b"<html><p>welcome</p></html>"
                self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def safe_handler():
    """Never emits an SQL marker, whatever the payload."""

    class Handler(_QuietHandler):
        def do_GET(self):
            body = b"<html><p>welcome</p></html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def ambiguous_sqli_handler():
    """Always emits a marker, so the differential cannot confirm anything."""

    class Handler(_QuietHandler):
        def do_GET(self):
            body = b"<html>SQL syntax error near the input</html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def redirect_handler(seen: list[str] | None = None):
    """302s to the declared ``next`` value; ``/`` is a same-origin control."""

    class Handler(_QuietHandler):
        def do_GET(self):
            if seen is not None:
                seen.append(self.path)
            values = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
            nxt = (values.get("next") or [""])[0]
            if urlsplit(self.path).path == "/go" and nxt and nxt.startswith("http"):
                self.send_response(302)
                self.send_header("Location", nxt)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = b"<html>landing</html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def sink_handler(seen: list[str]):
    """Records every request path and returns 200."""

    class Handler(_QuietHandler):
        def do_GET(self):
            seen.append(self.path)
            body = b"<html>sink</html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def sqli_finding(endpoint: str, **overrides) -> dict:
    finding = {
        "id": "f-p6-sqli",
        "type": "SQL_INJECTION",
        "severity": "HIGH",
        "endpoint": endpoint,
        "parameter": "q",
        "payload": "' OR '1'='1",
        "confidence": 0.4,
        "source_tool": "nuclei",
    }
    finding.update(overrides)
    return finding
