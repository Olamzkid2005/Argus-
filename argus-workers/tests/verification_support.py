"""Controlled local HTTP fixtures for P6 verification tests.

The verifier must exercise its real request path — authorization, redirect
revalidation, evidence capture — so these fixtures are small real HTTP servers
on loopback, not mocks of the engine. Loopback is allowed through an explicit
``allow_internal=True`` opt-in that production code never sets.
"""

from __future__ import annotations

import base64
import contextlib
import json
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


def vulnerable_lfi_handler():
    """Returns /etc/passwd content only for a traversal payload, never benign."""

    class Handler(_QuietHandler):
        def do_GET(self):
            value = _query_value(self.path, "file")
            if ".." in value and "passwd" in value:
                body = (
                    b"<html>root:x:0:0:root:/root:/bin/bash\n"
                    b"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin</html>"
                )
                self.send_response(200)
            else:
                body = b"<html><p>welcome</p></html>"
                self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def safe_lfi_handler():
    """Never returns file content, whatever the parameter."""

    class Handler(_QuietHandler):
        def do_GET(self):
            body = b"<html><p>welcome</p></html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def ambiguous_lfi_handler():
    """Always prints file-like markers, so the differential cannot confirm."""

    class Handler(_QuietHandler):
        def do_GET(self):
            body = b"<html>root:x:0:0:root:/root:/bin/bash</html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def jwt_handler(mode: str = "vulnerable"):
    """A protected endpoint with a known JWT policy.

    ``vulnerable`` accepts alg:none tokens and rejects invalid signatures;
    ``secure`` rejects both; ``permissive`` accepts any Authorization header.
    """

    class Handler(_QuietHandler):
        def do_GET(self):
            auth = self.headers.get("Authorization", "")
            token = auth.removeprefix("Bearer ").strip()
            parts = token.split(".")
            accepted = False
            if mode == "permissive":
                accepted = bool(token)
            elif mode == "vulnerable" and len(parts) == 3 and parts[2] == "":
                try:
                    header = json.loads(
                        base64.urlsafe_b64decode(parts[0] + "==")
                    )
                except Exception:
                    header = {}
                accepted = header.get("alg") == "none"
            body = (
                b'<html><body>{"admin": true, "secret": "flag"}</body></html>'
                if accepted
                else b"<html><body>401 Unauthorized</body></html>"
            )
            self.send_response(200 if accepted else 401)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def csrf_handler(mode: str = "vulnerable", token_field: str = "csrf"):
    """A state-changing endpoint with a known CSRF token policy.

    ``vulnerable`` accepts a tokenless request and rejects an invalid token;
    ``secure`` rejects both; ``permissive`` accepts anything.
    """

    class Handler(_QuietHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            values = parse_qs(raw, keep_blank_values=True)
            supplied = (values.get(token_field) or [""])[0]
            if mode == "permissive":
                accepted = True
            elif mode == "secure":
                accepted = supplied == "valid-token"
            else:  # vulnerable: no token required, but invalid tokens rejected
                accepted = supplied in ("", "valid-token")
            body = (
                b"<html>profile updated</html>"
                if accepted
                else b"<html>403 invalid csrf token</html>"
            )
            self.send_response(200 if accepted else 403)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def lfi_finding(endpoint: str, **overrides) -> dict:
    finding = {
        "id": "f-p6-lfi",
        "type": "LFI",
        "severity": "HIGH",
        "endpoint": endpoint,
        "parameter": "file",
        "evidence": {"payload": "../../../../etc/passwd"},
        "confidence": 0.4,
        "source_tool": "nuclei",
    }
    finding.update(overrides)
    return finding


def jwt_finding(endpoint: str, **overrides) -> dict:
    finding = {
        "id": "f-p6-jwt",
        "type": "JWT",
        "severity": "HIGH",
        "endpoint": endpoint,
        "evidence": {
            "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiJ1c2VyIn0.c2lnbmF0dXJl"
        },
        "confidence": 0.4,
        "source_tool": "nuclei",
    }
    finding.update(overrides)
    return finding


def csrf_finding(endpoint: str, **overrides) -> dict:
    finding = {
        "id": "f-p6-csrf",
        "type": "CSRF",
        "severity": "HIGH",
        "endpoint": endpoint,
        "method": "POST",
        "csrf_parameter": "csrf",
        "evidence": {
            "form": {"display_name": "argus"},
            "success_marker": "profile updated",
        },
        "confidence": 0.4,
        "source_tool": "nuclei",
    }
    finding.update(overrides)
    return finding
