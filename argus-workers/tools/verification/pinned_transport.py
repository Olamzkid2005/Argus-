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
import contextvars
import logging
import threading
from typing import Any

logger = logging.getLogger(__name__)


#: The pin for the request this thread is currently sending. A pooled session
#: is used by one thread at a time, so a thread-local pin cannot leak from one
#: request to another or from one origin to another.
_pin_state = threading.local()

#: The address the current async task may dial instead of resolving the host.
#: A context variable keeps concurrent requests on one client from sharing a pin.
_pinned_dial_address: contextvars.ContextVar[str] = contextvars.ContextVar(
    "argus_pinned_dial_address", default=""
)


def _wrap_network_backend(backend: Any) -> Any:
    """Wrap an httpcore backend so ``connect_tcp`` dials the pinned address."""
    import httpcore

    class _PinnedAsyncNetworkBackend(httpcore.AsyncNetworkBackend):
        def __init__(self, wrapped: Any) -> None:
            self._wrapped = wrapped

        async def connect_tcp(
            self,
            host: str,
            port: int,
            timeout: float | None = None,
            local_address: str | None = None,
            socket_options: Any = None,
        ) -> Any:
            pinned = _pinned_dial_address.get()
            dial_host = pinned or host
            return await self._wrapped.connect_tcp(
                dial_host,
                port,
                timeout=timeout,
                local_address=local_address,
                socket_options=socket_options,
            )

        async def connect_unix_socket(
            self, path: str, timeout: float | None = None, socket_options: Any = None
        ) -> Any:
            return await self._wrapped.connect_unix_socket(
                path, timeout=timeout, socket_options=socket_options
            )

        async def sleep(self, seconds: float) -> None:
            return await self._wrapped.sleep(seconds)

    return _PinnedAsyncNetworkBackend(backend)


def pinned_async_client(*, timeout: float = 10.0, verify: Any = True) -> Any:
    """Return an ``httpx.AsyncClient`` whose connections honor the current pin."""
    import httpx

    client = httpx.AsyncClient(timeout=timeout, verify=verify)
    transport = getattr(client, "_transport", None)
    pool = getattr(transport, "_pool", None)
    backend = getattr(pool, "_network_backend", None)
    if backend is None:
        raise RuntimeError(
            "the HTTP client transport does not expose a network backend to pin"
        )
    pool._network_backend = _wrap_network_backend(backend)
    return client


async def pinned_httpx_request(
    client: Any, method: str, url: str, pinned_address: str, **kwargs: Any
) -> Any:
    """Send one request with its TCP connection pinned to *pinned_address*."""
    token = _pinned_dial_address.set(str(pinned_address or ""))
    try:
        return await client.request(method, url, **kwargs)
    finally:
        _pinned_dial_address.reset(token)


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

    #: This transport records the observed result of each attempt itself.
    records_lifecycle = True
    #: It accepts an explicit address to dial, so it can honor a pin.
    supports_pinned_connect = True

    def supports_pinning(self) -> bool:
        return self.pinned_request is not None

    async def aclose(self) -> None:
        close = getattr(self.client, "aclose", None)
        if callable(close):
            await close()

    async def request(self, method: str, url: str, **kwargs: Any) -> Any:
        from runtime.egress_audit import new_network_request_id
        from runtime.egress_authority import (
            EgressAuthority,
            EgressRequest,
            EgressVerdict,
            strict_egress_enabled,
        )
        from tools.verification.http_guard import VerificationBlocked

        parsed = self.guard.authorize(url)
        if parsed is None:
            from urllib.parse import urlsplit

            parsed = urlsplit(url)
        authority = EgressAuthority(
            getattr(self.guard, "engagement_id", None),
            mode=getattr(self.guard, "mode", "allowlist"),
            allowed_targets=getattr(self.guard, "allowed_targets", None),
            blocked_targets=getattr(self.guard, "blocked_targets", None),
            allow_internal=bool(getattr(self.guard, "allow_internal", False)),
        )
        host = getattr(parsed, "hostname", "") or ""
        scheme = getattr(parsed, "scheme", "") or (
            "https" if url.startswith("https") else "http"
        )
        port = getattr(parsed, "port", None) or (443 if scheme == "https" else 80)
        # One identity per actual connection attempt. The guard passes the
        # identity it already recorded lifecycle events under for this hop, so
        # both sides describe the same attempt instead of inventing two.
        request_id = str(kwargs.pop("_network_request_id", "") or "") or (
            new_network_request_id()
        )
        # The caller authorized this hop already; its chosen candidate is the
        # address this attempt must dial.
        required_address = str(kwargs.pop("_pinned_address", "") or "")
        strict = strict_egress_enabled()
        recorder = self.recorder
        verdict = authority.evaluate(
            EgressRequest(host, int(port), scheme, "tcp", source="verification")
        )
        engagement_id = getattr(self.guard, "engagement_id", None)
        allow_internal = bool(getattr(self.guard, "allow_internal", False))
        if not verdict.allowed and not engagement_id and allow_internal:
            # Without an engagement the guard's explicit allowlist and its
            # internal-target opt-in are the authority (the same rule
            # guarded_request applies). Resolve one snapshot for pinning and
            # still refuse cloud metadata endpoints.
            from runtime.egress_authority import (
                METADATA_ADDRESSES,
                normalize_address,
                resolve_snapshot,
            )
            from tools.scope_validator import ScopeValidator

            addresses = tuple(
                normalize_address(address)
                for address in resolve_snapshot(host, int(port))
            )
            if not addresses:
                raise VerificationBlocked(verdict.reason)
            for address in addresses:
                if address in METADATA_ADDRESSES or ScopeValidator.is_always_blocked_target(
                    host, address
                ):
                    raise VerificationBlocked(
                        f"resolved address {address} is a cloud metadata endpoint "
                        "and is never target scope"
                    )
            verdict = EgressVerdict(
                True,
                "destination authorized by the verification guard",
                "hostname+address",
                addresses=addresses,
                candidate_address=addresses[0],
            )
        if not verdict.allowed:
            raise VerificationBlocked(verdict.reason)
        if required_address and required_address not in verdict.addresses:
            raise VerificationBlocked(
                f"the pinned address {required_address} is not in the validated "
                "address set for this destination"
            )
        connect_address = required_address or verdict.candidate_address
        if not self.supports_pinning() and strict:
            raise VerificationBlocked(
                "strict egress: the injected HTTP client cannot connect to the "
                "validated pinned address and no enforced broker is available"
            )
        try:
            if self.pinned_request is not None:
                response = await self.pinned_request(
                    self.client, method, url, connect_address, **kwargs
                )
            else:
                response = await self.client.request(method, url, **kwargs)
        except Exception as exc:
            if recorder is not None:
                recorder.result(
                    request_id,
                    outcome="request_failed",
                    host=host,
                    port=int(port),
                    enforcement_source="verification_pinned_transport",
                    error=exc,
                    required=False,
                )
            raise
        if recorder is not None:
            content = getattr(response, "content", None)
            recorder.result(
                request_id,
                outcome="response_received",
                status_code=getattr(response, "status_code", None),
                bytes_count=(
                    len(content) if isinstance(content, (bytes, bytearray, str)) else None
                ),
                host=host,
                port=int(port),
                peer_address=connect_address if self.supports_pinning() else "",
                enforcement_source="verification_pinned_transport",
                required=False,
            )
        return response
