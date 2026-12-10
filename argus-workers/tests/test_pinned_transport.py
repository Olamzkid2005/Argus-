"""The HTTP transport dials the validated address, not a fresh resolution.

Every test uses local servers and unresolvable logical hostnames, so a request
can only succeed if the socket really goes to the pinned address. The pin is
per request, not per scheme mount: two origins never share or overwrite one
another's destination.
"""

from __future__ import annotations

import http.server
import socketserver
import ssl
import threading

import pytest
import requests

from tools.verification.pinned_transport import (
    pinned_adapter,
    pinned_connection_scope,
)

LOGICAL_HOST = "logical.example.test"
OTHER_HOST = "other.example.test"


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - stdlib hook
        self.server.seen_host = self.headers.get("Host", "")
        self.server.peer = self.client_address[0]
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *_args):
        pass


def _server(tls_context: ssl.SSLContext | None = None, address: str = "127.0.0.1"):
    server = socketserver.TCPServer((address, 0), _Handler)
    if tls_context is not None:
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _session() -> requests.Session:
    session = requests.Session()
    for scheme in ("http", "https"):
        session.mount(f"{scheme}://", pinned_adapter())
    return session


def _get(session, url, host, address, **kwargs):
    with pinned_connection_scope(host, kwargs.pop("port"), address):
        return session.get(url, timeout=5, **kwargs)


def test_unresolvable_host_is_reached_through_the_pinned_address():
    server = _server()
    port = server.server_address[1]
    try:
        response = _get(
            _session(), f"http://{LOGICAL_HOST}:{port}/x", LOGICAL_HOST, "127.0.0.1", port=port
        )
    finally:
        server.shutdown()
        server.server_close()

    assert response.status_code == 200
    # The logical hostname is preserved for virtual hosting.
    assert server.seen_host.startswith(LOGICAL_HOST)
    assert server.peer == "127.0.0.1"


def test_no_pin_means_no_override(monkeypatch):
    """Without a pin the connection uses the logical host, not a stale address."""
    calls = []

    def recording_create_connection(address, *args, **kwargs):
        calls.append(address)
        raise OSError("stop before dialing")

    import urllib3.util.connection as connection

    monkeypatch.setattr(connection, "create_connection", recording_create_connection)
    with pytest.raises(Exception):
        _session().get(f"http://{LOGICAL_HOST}:9/x", timeout=2)

    assert calls and calls[0][0] == LOGICAL_HOST


def test_two_origins_use_their_own_pinned_addresses():
    first = _server()
    second = _server()
    session = _session()
    try:
        response_a = _get(
            session,
            f"http://{LOGICAL_HOST}:{first.server_address[1]}/x",
            LOGICAL_HOST,
            "127.0.0.1",
            port=first.server_address[1],
        )
        response_b = _get(
            session,
            f"http://{OTHER_HOST}:{second.server_address[1]}/x",
            OTHER_HOST,
            "127.0.0.1",
            port=second.server_address[1],
        )
    finally:
        first.shutdown()
        second.shutdown()
        first.server_close()
        second.server_close()

    assert response_a.status_code == 200
    assert response_b.status_code == 200
    assert first.seen_host.startswith(LOGICAL_HOST)
    assert second.seen_host.startswith(OTHER_HOST)


def test_concurrent_requests_to_different_origins_do_not_cross():
    first = _server()
    second = _server()
    session = _session()
    results = {}
    errors = []

    def fetch(name, server, host):
        try:
            response = _get(
                session,
                f"http://{host}:{server.server_address[1]}/x",
                host,
                "127.0.0.1",
                port=server.server_address[1],
            )
            results[name] = response.status_code
        except Exception as exc:  # noqa: BLE001 - reported below
            errors.append(exc)

    threads = [
        threading.Thread(target=fetch, args=("a", first, LOGICAL_HOST)),
        threading.Thread(target=fetch, args=("b", second, OTHER_HOST)),
    ]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
    finally:
        first.shutdown()
        second.shutdown()
        first.server_close()
        second.server_close()

    assert errors == []
    assert results == {"a": 200, "b": 200}
    assert first.seen_host.startswith(LOGICAL_HOST)
    assert second.seen_host.startswith(OTHER_HOST)


def test_a_pin_for_one_origin_does_not_apply_to_another():
    server = _server()
    session = _session()
    try:
        with pytest.raises(Exception):
            # The pin names a different origin than the request, so it must
            # not be used: the logical host cannot resolve.
            _get(
                session,
                f"http://{LOGICAL_HOST}:{server.server_address[1]}/x",
                OTHER_HOST,
                "127.0.0.1",
                port=server.server_address[1],
            )
    finally:
        server.shutdown()
        server.server_close()


def test_explicit_session_is_pinned_too():
    server = _server()
    session = _session()
    try:
        with pinned_connection_scope(LOGICAL_HOST, server.server_address[1], "127.0.0.1"):
            response = session.get(
                f"http://{LOGICAL_HOST}:{server.server_address[1]}/x", timeout=5
            )
    finally:
        server.shutdown()
        server.server_close()

    assert response.status_code == 200


def test_pinned_adapter_preserves_tls_sni(tmp_path):
    """HTTPS keeps the logical hostname for SNI while dialing the pinned IP."""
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
    port = server.server_address[1]
    try:
        response = _get(
            _session(),
            f"https://{LOGICAL_HOST}:{port}/x",
            LOGICAL_HOST,
            "127.0.0.1",
            port=port,
            verify=str(cert),
        )
    finally:
        server.shutdown()
        server.server_close()

    # Certificate verification succeeded against a cert issued for the logical
    # hostname, so SNI and the hostname check were preserved through the pin.
    assert response.status_code == 200
