"""Bounded, same-origin HTTP retrieval for source-map assets.

This is not a general downloader. Every URL is authorized through Argus's
canonical ``authorize_target`` path, which applies engagement scope and the
internal/cloud-metadata policy. The fetch then resolves the hostname once,
validates every resolved address against the same policy, and connects to a
validated IP literal. The original hostname is preserved for the HTTP ``Host``
header and TLS SNI, so a DNS answer cannot change between the check and the
connection (DNS rebinding).

Redirects are not followed implicitly. Each hop is authorized again and the
connection is pinned to the IP validated for that hop. Query strings and
fragments are kept for retrieval but are stripped from returned metadata.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .models import FetchedResource
from .urls import origin_of, redact_text_urls, url_without_query

_USER_AGENT = "Mozilla/5.0 (Argus source-map extractor)"
_DEFAULT_MAX_BYTES = 5 * 1024 * 1024
_DEFAULT_TIMEOUT = 10.0
_DEFAULT_MAX_REDIRECTS = 3


class ScopeRejected(Exception):
    """The URL is not authorized for this source-map extraction."""


@dataclass(frozen=True)
class _Resolution:
    """A hostname resolved to addresses that all passed the SSRF policy."""

    hostname: str
    port: int
    addresses: tuple[str, ...]


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection that dials a validated IP, not a fresh DNS answer."""

    def __init__(self, host: str, port: int, *, connect_ip: str, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._connect_ip = connect_ip

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._connect_ip, self.port), self.timeout, self.source_address
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned to a validated IP while verifying the real host."""

    def __init__(self, host: str, port: int, *, connect_ip: str, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._connect_ip = connect_ip

    def connect(self) -> None:
        sock = socket.create_connection(
            (self._connect_ip, self.port), self.timeout, self.source_address
        )
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _decision(decision: Any) -> tuple[bool, str]:
    """Read a canonical authorization decision without assuming its shape."""
    if isinstance(decision, bool):
        return decision, ""
    return bool(getattr(decision, "authorized", False)), str(
        getattr(decision, "reason", "not authorized")
    )


class ScopedFetcher:
    """Retrieve resources from exactly one authorized origin."""

    def __init__(
        self,
        target: str,
        *,
        timeout: float = _DEFAULT_TIMEOUT,
        max_bytes: int = _DEFAULT_MAX_BYTES,
        max_redirects: int = _DEFAULT_MAX_REDIRECTS,
        engagement_id: str = "",
        authorizer: Callable[[str], Any] | None = None,
    ) -> None:
        self.target = target
        self.origin = origin_of(target)
        self.timeout = max(1.0, float(timeout))
        self.max_bytes = max(1024, int(max_bytes))
        self.max_redirects = max(0, int(max_redirects))
        self.engagement_id = (engagement_id or "").strip()
        self._authorizer = authorizer or self._canonical_authorizer()

    def _canonical_authorizer(self) -> Callable[[str], Any]:
        """Use the one scope authority for every URL, not a local string test."""

        def authorize(url: str) -> Any:
            from tools.scope_validator import authorize_target

            return authorize_target(
                url,
                self.engagement_id or None,
                # Same-origin is the only fallback when there is no engagement
                # scope. With an engagement, the canonical scope decides.
                allow_origin=self.target,
                reject_internal=True,
            )

        return authorize

    def _resolve(self, url: str) -> _Resolution:
        parsed = urllib.parse.urlsplit(url)
        host = (parsed.hostname or "").rstrip(".").lower()
        try:
            explicit_port = parsed.port
        except ValueError as exc:
            raise ScopeRejected(
                f"invalid port in source-map asset {url_without_query(url)}"
            ) from exc
        port = explicit_port or (443 if parsed.scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (socket.gaierror, OSError) as exc:
            raise ScopeRejected(f"could not resolve source-map host {host!r}: {exc}") from exc

        addresses: list[str] = []
        for _family, _socktype, _proto, _canonname, sockaddr in infos:
            address = str(sockaddr[0]).split("%", 1)[0]
            if address and address not in addresses:
                addresses.append(address)
        if not addresses:
            raise ScopeRejected(f"source-map host {host!r} resolved to no addresses")

        from tools.scope_validator import ScopeValidator

        for address in addresses:
            if ScopeValidator.is_always_blocked_target(host, address):
                raise ScopeRejected(
                    f"source-map asset {host!r} resolves to an always-blocked "
                    f"cloud-metadata/link-local address ({address})"
                )
            if ScopeValidator.is_blocked_internal_target(
                host, address, authorized=True
            ):
                # ``authorized=True`` is the caller's canonical decision. The
                # policy still requires the operator's internal-target opt-in
                # and still refuses metadata addresses above.
                raise ScopeRejected(
                    f"source-map asset {host!r} resolves to a blocked internal "
                    f"address ({address})"
                )
        return _Resolution(hostname=host, port=port, addresses=tuple(addresses))

    def validate(self, url: str) -> _Resolution:
        """Authorize, resolve and SSRF-check one URL before any connection."""
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in ("http", "https"):
            raise ScopeRejected(
                f"unsupported scheme for source-map asset: {parsed.scheme!r}"
            )
        if parsed.username or parsed.password:
            raise ScopeRejected("source-map asset URL must not contain credentials")
        try:
            same_origin = origin_of(url) == self.origin
        except ValueError as exc:
            raise ScopeRejected(
                f"invalid source-map asset URL {url_without_query(url)}: {exc}"
            ) from exc
        if not same_origin:
            raise ScopeRejected(
                f"source-map asset {url_without_query(url)} is outside the "
                f"authorized target origin {self.origin[1]}"
            )

        try:
            decision = self._authorizer(url)
        except Exception as exc:  # noqa: BLE001 - authorization failure must deny
            raise ScopeRejected(
                f"source-map asset {url_without_query(url)} could not be "
                f"authorized: {type(exc).__name__}: {exc}"
            ) from exc
        authorized, reason = _decision(decision)
        if not authorized:
            raise ScopeRejected(
                f"source-map asset {url_without_query(url)} is not authorized: "
                f"{reason or 'not in authorized scope'}"
            )
        return self._resolve(url)

    def _request_once(
        self, url: str, resolution: _Resolution
    ) -> tuple[int, str, bytes, bool, str, int]:
        """One direct, pinned GET. Returns status, type, body, truncated, location."""
        parsed = urllib.parse.urlsplit(url)
        request_target = parsed.path or "/"
        if parsed.query:
            request_target += "?" + parsed.query
        connect_ip = resolution.addresses[0]

        if parsed.scheme == "https":
            connection: http.client.HTTPConnection = _PinnedHTTPSConnection(
                resolution.hostname,
                resolution.port,
                connect_ip=connect_ip,
                timeout=self.timeout,
            )
        else:
            connection = _PinnedHTTPConnection(
                resolution.hostname,
                resolution.port,
                connect_ip=connect_ip,
                timeout=self.timeout,
            )

        started = time.monotonic()
        try:
            connection.request(
                "GET",
                request_target,
                headers={
                    "User-Agent": _USER_AGENT,
                    "Accept": "*/*",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            body = response.read(self.max_bytes + 1)
            location = response.getheader("Location", "") or ""
            return (
                int(response.status),
                response.getheader("Content-Type", "") or "",
                body[: self.max_bytes],
                len(body) > self.max_bytes,
                location,
                int((time.monotonic() - started) * 1000),
            )
        finally:
            connection.close()

    def fetch(self, url: str) -> FetchedResource:
        started = time.monotonic()
        current = url
        try:
            for hop in range(self.max_redirects + 1):
                resolution = self.validate(current)
                try:
                    status, content_type, body, truncated, location, _elapsed = (
                        self._request_once(current, resolution)
                    )
                except ValueError:
                    # Do not echo an invalid request target here: http.client
                    # includes the target (and therefore any query secret) in
                    # some of its ValueError messages.
                    return FetchedResource(
                        url=url_without_query(current),
                        error="ValueError: invalid HTTP request target",
                        elapsed_ms=int((time.monotonic() - started) * 1000),
                    )
                except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
                    return FetchedResource(
                        url=url_without_query(current),
                        error=redact_text_urls(f"{type(exc).__name__}: {exc}"),
                        elapsed_ms=int((time.monotonic() - started) * 1000),
                    )

                if status in (301, 302, 303, 307, 308) and location:
                    if hop >= self.max_redirects:
                        return FetchedResource(
                            url=url_without_query(current),
                            status=status,
                            error=f"redirect chain exceeded {self.max_redirects} hops",
                            elapsed_ms=int((time.monotonic() - started) * 1000),
                        )
                    current = urllib.parse.urljoin(current, location)
                    continue

                return FetchedResource(
                    url=url_without_query(current),
                    status=status,
                    content_type=content_type,
                    body=body,
                    truncated=truncated,
                    elapsed_ms=int((time.monotonic() - started) * 1000),
                )
        except ScopeRejected as exc:
            return FetchedResource(
                url=url_without_query(current),
                error=str(exc),
                status=0,
                elapsed_ms=int((time.monotonic() - started) * 1000),
            )
        return FetchedResource(
            url=url_without_query(current),
            error=f"redirect chain exceeded {self.max_redirects} hops",
            elapsed_ms=int((time.monotonic() - started) * 1000),
        )
