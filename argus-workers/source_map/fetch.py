"""Bounded, same-origin HTTP retrieval for source-map assets.

This is not a general downloader. It refuses a URL outside the authorized
target's origin, refuses embedded credentials, caps the response size and
never follows a cross-origin redirect (which would carry headers and the
request itself off-scope). The shim additionally consults the engagement
scope validator for every URL when an engagement id is present.
"""

from __future__ import annotations

import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable

from .models import FetchedResource
from .urls import origin_of

_USER_AGENT = "Mozilla/5.0 (Argus source-map extractor)"
_DEFAULT_MAX_BYTES = 5 * 1024 * 1024
_DEFAULT_TIMEOUT = 10.0


class ScopeRejected(Exception):
    """The URL is not on the authorized target origin."""


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects only while they stay on the original origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: N802
        absolute = urllib.parse.urljoin(req.full_url, newurl)
        if origin_of(absolute) != origin_of(req.full_url):
            return None
        return super().redirect_request(req, fp, code, msg, headers, absolute)


class ScopedFetcher:
    """Retrieve resources from exactly one authorized origin."""

    def __init__(
        self,
        target: str,
        *,
        timeout: float = _DEFAULT_TIMEOUT,
        max_bytes: int = _DEFAULT_MAX_BYTES,
        scope_check: Callable[[str], bool] | None = None,
    ) -> None:
        self.target = target
        self.origin = origin_of(target)
        self.timeout = max(1.0, float(timeout))
        self.max_bytes = max(1024, int(max_bytes))
        self.scope_check = scope_check
        self._opener = urllib.request.build_opener(
            _SameOriginRedirectHandler,
            urllib.request.HTTPSHandler(context=None),
        )

    def validate(self, url: str) -> None:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in ("http", "https"):
            raise ScopeRejected(
                f"unsupported scheme for source-map asset: {parsed.scheme!r}"
            )
        if parsed.username or parsed.password:
            raise ScopeRejected("source-map asset URL must not contain credentials")
        if origin_of(url) != self.origin:
            raise ScopeRejected(
                f"source-map asset {url} is outside the authorized target origin "
                f"{self.origin[1]}"
            )
        if self.scope_check is not None and not self.scope_check(url):
            raise ScopeRejected(
                f"source-map asset {url} is outside the engagement scope"
            )

    def fetch(self, url: str) -> FetchedResource:
        try:
            self.validate(url)
        except ScopeRejected as exc:
            return FetchedResource(url=url, error=str(exc), status=0)

        request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
        started = time.monotonic()
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                body = response.read(self.max_bytes + 1)
                return FetchedResource(
                    url=url,
                    status=getattr(response, "status", 0) or 200,
                    content_type=response.headers.get("Content-Type", ""),
                    body=body[: self.max_bytes],
                    truncated=len(body) > self.max_bytes,
                    elapsed_ms=int((time.monotonic() - started) * 1000),
                )
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(self.max_bytes + 1)
            except Exception:  # noqa: BLE001 - the status is the result
                body = b""
            return FetchedResource(
                url=url,
                status=exc.code,
                content_type=(exc.headers or {}).get("Content-Type", ""),
                body=body[: self.max_bytes],
                truncated=len(body) > self.max_bytes,
                elapsed_ms=int((time.monotonic() - started) * 1000),
            )
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return FetchedResource(
                url=url,
                error=f"{type(exc).__name__}: {exc}",
                elapsed_ms=int((time.monotonic() - started) * 1000),
            )
