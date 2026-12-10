"""The HTTP transport dials the validated address, not a fresh resolution.

Every test uses a local server and an unresolvable logical hostname, so the
request can only succeed if the socket really goes to the pinned address.
"""

from __future__ import annotations

import http.server
import socketserver
import ssl
import threading

import pytest
import requests

from tools.verification.pinned_transport import PinnedHTTPAdapter

LOGICAL_HOST = "logical.example.test"


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - stdlib hook
        self.server.seen_host = self.headers.get("Host", "")
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *_args):
        pass


def _server(tls_context: ssl.SSLContext | None = None):
    server = socketserver.TCPServer(("127.0.0.1", 0), _Handler)
    if tls_context is not None:
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_pinned_adapter_reaches_the_pinned_address_for_an_unresolvable_host():
    server = _server()
    try:
        session = requests.Session()
        session.mount("http://", PinnedHTTPAdapter("127.0.0.1"))
        response = session.get(
            f"http://{LOGICAL_HOST}:{server.server_address[1]}/x", timeout=5
        )
    finally:
        server.shutdown()
        server.server_close()

    assert response.status_code == 200
    # The logical hostname is preserved for virtual hosting.
    assert server.seen_host.startswith(LOGICAL_HOST)


def test_pinned_adapter_does_not_dial_a_different_resolution(monkeypatch):
    """A hostile resolution of the logical name must not be used."""
    import socket

    real_getaddrinfo = socket.getaddrinfo

    def hostile(host, *args, **kwargs):
        if host == LOGICAL_HOST:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.99", 0))]
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", hostile)
    server = _server()
    try:
        session = requests.Session()
        session.mount("http://", PinnedHTTPAdapter("127.0.0.1"))
        response = session.get(
            f"http://{LOGICAL_HOST}:{server.server_address[1]}/x", timeout=5
        )
    finally:
        server.shutdown()
        server.server_close()

    assert response.status_code == 200


def test_pinned_adapter_preserves_tls_sni(tmp_path):
    """HTTPS keeps the logical hostname for SNI even while dialing the pinned IP."""
    openssl = __import__("shutil").which("openssl")
    if not openssl:
        pytest.skip("openssl is not available to create a test certificate")
    key = tmp_path / "key.pem"
    cert = tmp_path / "cert.pem"
    result = __import__("subprocess").run(
        [
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "1",
            "-subj", f"/CN={LOGICAL_HOST}",
            "-addext", f"subjectAltName=DNS:{LOGICAL_HOST}",
        ],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        pytest.skip("openssl could not create a certificate")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server = _server(context)
    try:
        session = requests.Session()
        session.mount("https://", PinnedHTTPAdapter("127.0.0.1"))
        response = session.get(
            f"https://{LOGICAL_HOST}:{server.server_address[1]}/x",
            timeout=5,
            verify=str(cert),
        )
    finally:
        server.shutdown()
        server.server_close()

    # Certificate verification succeeded against a cert issued for the logical
    # hostname, so SNI and the hostname check were preserved through the pin.
    assert response.status_code == 200
