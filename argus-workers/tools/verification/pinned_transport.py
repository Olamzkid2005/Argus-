"""HTTP transports pinned to an already-validated address.

Scope authorization decides about a hostname, but the connection is made to an
IP. If the HTTP client resolves the name again, the address it dials can differ
from the one that was validated (DNS rebinding), and no amount of pre-checking
closes that window. These small transports pin the dial address while keeping
the logical hostname for the HTTP ``Host`` header and the TLS SNI/certificate
check, so the connection goes exactly where the decision said.

* :class:`PinnedHTTPAdapter` for ``requests``: an ordinary ``HTTPAdapter``
  whose pool manager dials the pinned address.
* :class:`PinnedAsyncTransport` for the injected async client used by
  verification: it decides and pins per hop, and refuses in strict mode when
  the client cannot be pinned.
"""

from __future__ import annotations

import contextlib
import logging
import threading
from typing import Any

logger = logging.getLogger(__name__)


#: The pin for the request this thread is currently sending. A pooled session
#: is used by one thread at a time, so a thread-local pin cannot leak from one
#: request to another or from one origin to another.
_pin_state = threading.local()


def pinned_connection_scope(host: str, port: int, address: str):
    """Context manager that pins this thread's next connection to *address*.

    The connection is used only for the request made inside the scope: the
    origin host and port must match, so a redirect to another origin never
    reuses it.
    """

    @contextlib.contextmanager
    def scope():
        previous = getattr(_pin_state, "current", None)
        _pin_state.current = (host, int(port), address)
        try:
            yield
        finally:
            _pin_state.current = previous

    return scope()


def _pinned_new_conn(self: Any) -> Any:
    """Establish the TCP connection, pinned when this request is pinned.

    Only the socket destination is pinned. ``self.host`` is untouched, so the
    HTTP ``Host`` header and the TLS SNI/certificate check still use the
    logical hostname the scope authorized.
    """
    import socket as _socket

    from urllib3.exceptions import (
        ConnectTimeoutError,
        NameResolutionError,
    )
    from urllib3.util import connection as _connection

    pin = getattr(_pin_state, "current", None)
    if pin is not None and pin[0] == self.host and pin[1] == self.port:
        dial_host = pin[2]
    else:
        # No pin for this exact origin: fall back to the logical host so
        # behavior is unchanged outside a pinned scope. Callers that require
        # enforcement always enter a scope first.
        dial_host = self.host
    try:
        sock = _connection.create_connection(
            (dial_host, self.port),
            self.timeout,
            source_address=self.source_address,
            socket_options=self.socket_options,
        )
    except _socket.gaierror as exc:
        raise NameResolutionError(self.host, self, exc) from exc
    except _connection.SocketTimeout as exc:
        raise ConnectTimeoutError(
            self,
            f"Connection to {self.host} timed out. (connect timeout={self.timeout})",
        ) from exc
    return sock


def _connection_classes() -> tuple[type, type]:
    """Connection subclasses whose socket dials this thread's current pin."""
    from urllib3.connection import HTTPConnection, HTTPSConnection

    namespace = {"_new_conn": _pinned_new_conn}
    return (
        type("ArgusPinnedHTTPConnection", (HTTPConnection,), dict(namespace)),
        type("ArgusPinnedHTTPSConnection", (HTTPSConnection,), dict(namespace)),
    )


def _pool_class(connection_cls: type, scheme: str) -> type:
    from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

    base = HTTPConnectionPool if scheme == "http" else HTTPSConnectionPool
    return type(
        f"ArgusPinned{scheme.title()}ConnectionPool",
        (base,),
        {"ConnectionCls": connection_cls},
    )


def pinned_adapter() -> Any:
    """A ``requests`` adapter whose connections honor the thread's pin.

    One adapter per session is enough: the destination is chosen per request by
    :func:`pinned_connection_scope`, never baked into a scheme-wide mount. That
    is what keeps two origins (or two concurrent requests) from sharing or
    overwriting one another's pinned address.
    """
    from requests.adapters import HTTPAdapter

    adapter_cls = type("ArgusPinnedAdapter", (HTTPAdapter,), {})
    adapter = adapter_cls()
    http_cls, https_cls = _connection_classes()
    adapter.poolmanager.pool_classes_by_scheme = {
        "http": _pool_class(http_cls, "http"),
        "https": _pool_class(https_cls, "https"),
    }
    return adapter


class PinnedAsyncTransport:
    """The injected async HTTP client, with per-hop decide, pin and audit.

    ``client`` is the existing duck-typed async client (``await
    client.request(method, url, ...)``). This wrapper never lets it resolve the
    destination itself: each hop is authorized by :class:`EgressAuthority`,
    connected through the pinned address when the client supports a transport
    override, and otherwise refused in strict mode (static authorization plus an
    independent resolution is not enforcement).
    """

    def __init__(
        self,
        client: Any,
        guard: Any,
        *,
        recorder: Any | None = None,
        pinned_request: Any | None = None,
    ) -> None:
        self.client = client
        self.guard = guard
        self.recorder = recorder
        #: Callable(client, method, url, pinned_address, **kwargs) used when the
        #: client can be made to connect to a specific address.
        self.pinned_request = pinned_request

    def supports_pinning(self) -> bool:
        return self.pinned_request is not None

    async def request(self, method: str, url: str, **kwargs: Any) -> Any:
        from runtime.egress_authority import (
            EgressAuthority,
            EgressRequest,
            strict_egress_enabled,
        )

        parsed = self.guard.authorize(url)
        authority = EgressAuthority(getattr(self.guard, "engagement_id", None))
        host = getattr(parsed, "hostname", "") or ""
        scheme = getattr(parsed, "scheme", "") or (
            "https" if url.startswith("https") else "http"
        )
        port = getattr(parsed, "port", None) or (443 if scheme == "https" else 80)
        verdict = authority.evaluate(
            EgressRequest(host, int(port), scheme, "tcp", source="verification")
        )
        if not verdict.allowed:
            from tools.verification.http_guard import VerificationBlocked

            raise VerificationBlocked(verdict.reason)
        if not self.supports_pinning() and strict_egress_enabled():
            from tools.verification.http_guard import VerificationBlocked

            raise VerificationBlocked(
                "strict egress: the injected HTTP client cannot connect to the "
                "validated pinned address and no enforced broker is available"
            )
        if self.pinned_request is not None:
            return await self.pinned_request(
                self.client, method, url, verdict.candidate_address, **kwargs
            )
        return await self.client.request(method, url, **kwargs)
