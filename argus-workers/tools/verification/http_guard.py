"""Authorization, egress and redirect guard for verification traffic (P6).

An external tool makes its own connections, but Argus's own verifiers do not:
they build requests, so every destination is a decision Argus makes. This module
is the one decision point for verification HTTP traffic:

* the target is authorized against the engagement's effective scope before a
  request is built (``tools.scope_validator.authorize_target`` — the single
  scope authority);
* private, loopback, link-local, multicast and cloud-metadata hosts are refused
  even when scope says otherwise, because a finding's endpoint is untrusted
  data and must never become an SSRF primitive;
* redirects are not followed implicitly. Each ``Location`` hop is authorized
  again before it is requested, so a 302 cannot walk the verifier out of scope;
* captured evidence is redacted on the way out: a verification must never
  persist a session cookie, bearer token, password, private key or API key.

The guard returns a *block reason* rather than raising from
``VerificationBlocked`` where a caller needs to map it onto a proof status. A
blocked verification is ``BLOCKED``; it is never a negative and never absent.
"""

from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

logger = logging.getLogger(__name__)

#: Hosts that are never a scan target. A finding's endpoint is untrusted input;
#: these are refused before scope matching so no scope entry can widen them.
BLOCKED_METADATA_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "[::1]",
        "::1",
        "169.254.169.254",  # AWS/GCP/Azure metadata
        "metadata.google.internal",  # GCP
        "metadata",  # GCP short name
        "instance-data",  # AWS short name
        "instance-data.us-east-1.compute.internal",  # AWS regional
        "100.100.100.200",  # Alibaba Cloud
    }
)

#: Headers whose values are secrets. They are dropped from captured evidence.
REDACTED_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "proxy-authorization",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
    }
)

#: Query/body parameter names whose values are secrets in captured URLs.
SECRET_PARAM_MARKERS: tuple[str, ...] = (
    "token",
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "session",
    "sid",
    "auth",
    "key",
    "sig",
    "signature",
)

REDACTED = "[redacted]"


class VerificationBlocked(Exception):
    """Verification could not proceed because of scope/authorization/policy."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _is_secret_param(name: str) -> bool:
    lowered = (name or "").lower()
    return any(marker in lowered for marker in SECRET_PARAM_MARKERS)


def redact_url(url: str) -> str:
    """Return *url* with userinfo and secret-bearing values replaced.

    Credentials in userinfo and tokens in the query or the fragment are removed
    before the URL can reach a log or an audit record.
    """
    try:
        parts = urlsplit(url)
    except ValueError:
        return REDACTED
    netloc = parts.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    query = parts.query
    if query:
        pairs = [
            (key, REDACTED if _is_secret_param(key) else value)
            for key, value in parse_qsl(query, keep_blank_values=True)
        ]
        query = urlencode(pairs, doseq=True)
    fragment = REDACTED if parts.fragment else ""
    return urlunsplit((parts.scheme, netloc, parts.path, query, fragment))


def redact_headers(headers: Any) -> dict[str, str]:
    """Copy headers with secret-bearing ones redacted."""
    cleaned: dict[str, str] = {}
    try:
        items = headers.items()
    except AttributeError:
        return cleaned
    for name, value in items:
        cleaned[str(name)] = REDACTED if str(name).lower() in REDACTED_HEADERS else str(value)
    return cleaned


def redact_body(body: str, *, limit: int = 4000) -> str:
    """Bound and redact a captured body.

    Bodies legitimately contain attack strings ("password=' OR 1=1"), so this
    does not try to rewrite arbitrary text. It bounds the artifact and only
    redacts values that are unambiguously assigned secrets.
    """
    import re

    bounded = (body or "")[:limit]
    for pattern in (
        r"(?i)(authorization\s*:\s*bearer\s+)\S+",
        r"(?i)((?:session|sessionid|sid|phpsessid|jsessionid)\s*[=:]\s*)[^\s;&\"']+",
        r"(?i)((?:password|passwd|pwd)\s*[=:]\s*)[^\s&\"']+",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        r"\bAKIA[0-9A-Z]{16}\b",
        r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+",
    ):
        bounded = re.sub(pattern, lambda m: f"{m.group(1)}{REDACTED}" if m.groups() else REDACTED, bounded, flags=re.S)
    return bounded


def _origin_key(url: str) -> tuple[str, str, int] | None:
    """Return the (scheme, host, port) origin of *url*, or ``None``."""
    try:
        parts = urlsplit(url)
        port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    except ValueError:
        return None
    return (parts.scheme.lower(), (parts.hostname or "").lower(), port)


def _headers_for_redirect(
    headers: dict[str, str], source_url: str, target_url: str
) -> dict[str, str]:
    """Drop secret headers when a redirect changes origin.

    A redirect to another origin is a new destination; the credentials and
    cookies meant for the first origin must not travel with the request.
    """
    source = _origin_key(source_url)
    target = _origin_key(target_url)
    if source is not None and source == target:
        return headers
    return {
        name: value
        for name, value in headers.items()
        if name.lower() not in REDACTED_HEADERS
    }


def _literal_host_blocked(hostname: str) -> str | None:
    """Refuse internal/cloud-metadata hosts before scope matching."""
    if not hostname:
        return "target has no host"
    host = hostname.strip().strip("[]").lower()
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
            return f"Blocked internal IP: {hostname}"
        if ip.is_reserved or ip.is_unspecified:
            return f"Blocked reserved/unspecified IP: {hostname}"
        return None
    if host in {h.strip("[]") for h in BLOCKED_METADATA_HOSTNAMES}:
        return f"Blocked metadata/internal hostname: {hostname}"
    return None


@dataclass(frozen=True)
class GuardedResponse:
    """A response captured with the destination and redirect history it used."""

    url: str
    status_code: int
    headers: dict[str, str]
    body: str
    history: tuple[str, ...] = field(default_factory=tuple)
    request_url: str = ""


class VerificationTargetGuard:
    """Decide whether verification traffic may reach a destination."""

    def __init__(
        self,
        *,
        engagement_id: str | None = None,
        mode: str = "allowlist",
        allowed_targets: list[str] | None = None,
        blocked_targets: list[str] | None = None,
        authorizer: Any | None = None,
        allow_internal: bool = False,
    ) -> None:
        self.engagement_id = engagement_id or None
        self.mode = mode
        self.allowed_targets = allowed_targets
        self.blocked_targets = blocked_targets
        self.allow_internal = allow_internal
        # Injectable for tests and alternate scope sources. It must implement
        # ``authorize_target``'s return shape (authorized, reason, parsed).
        self._authorizer = authorizer

    def authorize(self, url: str) -> Any:
        """Authorize *url* or raise :class:`VerificationBlocked`.

        Returns the parsed target (opaque to callers) so a request builder can
        reuse the parsed destination and never re-parse untrusted text.
        """
        try:
            parts = urlsplit(url)
        except ValueError as exc:
            raise VerificationBlocked(f"Invalid or missing hostname in endpoint {url!r}: {exc}") from exc
        if parts.scheme not in ("http", "https"):
            raise VerificationBlocked(
                f"Blocked protocol {parts.scheme!r}: verification is HTTP(S) only"
            )
        literal = _literal_host_blocked(parts.hostname or "")
        if literal and not self.allow_internal:
            raise VerificationBlocked(literal)

        # The run's own infrastructure (model API, Redis, worker, PostgreSQL)
        # is approved separately from target scope. A finding that names one is
        # a misdirected request, not a scan target.
        try:
            from tools.egress_policy import infrastructure_endpoints

            port = parts.port or (443 if parts.scheme == "https" else 80)
            for (host, infra_port), purpose in infrastructure_endpoints().items():
                if host == (parts.hostname or "") and infra_port in (None, port):
                    raise VerificationBlocked(
                        f"destination is the run's own infrastructure ({purpose})"
                    )
        except VerificationBlocked:
            raise
        except Exception:
            # An unreadable egress policy must not silently widen scope; the
            # target is refused rather than treated as approved.
            raise VerificationBlocked("egress policy could not be evaluated")

        if self._authorizer is not None:
            decision = self._authorizer(url)
        else:
            from tools.scope_validator import authorize_target

            decision = authorize_target(
                url,
                self.engagement_id,
                mode=self.mode,
                allowed_targets=self.allowed_targets,
                blocked_targets=self.blocked_targets,
                reject_internal=not self.allow_internal,
            )
        authorized = bool(getattr(decision, "authorized", decision))
        if not authorized:
            reason = getattr(decision, "reason", "not in authorized scope")
            raise VerificationBlocked(reason)
        return getattr(decision, "target", None)


def is_blocked(url: str, *, authorizer: Any | None = None) -> str | None:
    """Return the block reason for *url* or ``None`` when it may be requested."""
    try:
        VerificationTargetGuard(authorizer=authorizer).authorize(url)
    except VerificationBlocked as exc:
        return exc.reason
    return None


def _request_identity() -> str:
    """One identity per outbound attempt, independent of the action id."""
    import uuid

    return str(uuid.uuid4())


async def guarded_request(
    client: Any,
    guard: VerificationTargetGuard,
    method: str,
    url: str,
    *,
    max_redirects: int = 3,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    data: Any | None = None,
    timeout: float = 10.0,
    audit: Any | None = None,
) -> GuardedResponse:
    """Send one request, authorizing the destination and every redirect hop.

    ``follow_redirects`` is deliberately off: the only redirects this code
    follows are the ones it has authorized itself. A blocked hop raises
    :class:`VerificationBlocked`, which the caller reports as ``BLOCKED`` — never
    as a negative.

    ``audit`` is an optional :class:`runtime.egress_audit.NetworkAuditRecorder`.
    When given, each hop's attempt, decision and outcome is written to the
    continuity journal under its own request identity; a hop that cannot be
    recorded is refused in strict mode rather than proceeding unaudited.
    """
    current = url
    history: list[str] = []
    request_method = method.upper()
    request_headers = dict(headers or {})
    request_params = params
    request_data = data

    for _hop in range(max_redirects + 1):
        request_id = _request_identity()
        host, port = _host_and_port(current)
        scheme = urlsplit(current).scheme
        if audit is not None:
            audit.attempted(
                request_id,
                host=host,
                port=port,
                scheme=scheme,
                enforcement_source="verification_http_guard",
                visibility="http_metadata",
            )
        try:
            guard.authorize(current)
            hop_verdict = None
            engagement_id = getattr(guard, "engagement_id", None)
            if engagement_id:
                # With an engagement, the same authority that decides every
                # other path also decides this hop, and names the address to
                # pin. Without one, the guard's own scope is the authority
                # (it already applied the target-origin rule).
                from runtime.egress_authority import EgressAuthority, EgressRequest

                hop_verdict = EgressAuthority(
                    engagement_id,
                    mode=getattr(guard, "mode", "allowlist"),
                    allowed_targets=getattr(guard, "allowed_targets", None),
                    blocked_targets=getattr(guard, "blocked_targets", None),
                    # The guard's own allow_internal decision is the opt-in;
                    # the authority still validates every address and refuses
                    # metadata, but does not require a second opt-in.
                    allow_internal=bool(getattr(guard, "allow_internal", False)),
                ).evaluate(
                    EgressRequest(host, port, scheme, "tcp", source="verification")
                )
                if not hop_verdict.allowed:
                    raise VerificationBlocked(hop_verdict.reason)
        except VerificationBlocked as exc:
            if audit is not None:
                audit.decision(
                    request_id,
                    allowed=False,
                    reason=exc.reason,
                    host=host,
                    port=port,
                    scheme=scheme,
                    enforcement_source="verification_http_guard",
                    visibility="http_metadata",
                )
            raise
        if audit is not None:
            audit.decision(
                request_id,
                allowed=True,
                reason="destination authorized by the engagement scope",
                host=host,
                port=port,
                scheme=scheme,
                enforcement_source="verification_http_guard",
                visibility="http_metadata",
            )
        # The client that actually connects gets the hop identity and the exact
        # validated candidate, so it dials that address and its records describe
        # this attempt rather than a second, fabricated one.
        client_records_lifecycle = bool(
            getattr(client, "records_lifecycle", False)
        )
        supports_pin = bool(getattr(client, "supports_pinned_connect", False))
        if not supports_pin:
            from runtime.egress_authority import strict_egress_enabled

            if strict_egress_enabled():
                # A generic client resolves the destination itself, so the
                # authorized address and the connected one could differ. Only
                # a client that can be told which address to dial qualifies.
                raise VerificationBlocked(
                    "strict egress: the HTTP client does not support connecting "
                    "to the validated pinned address and no enforced broker is "
                    "available"
                )
        request_kwargs: dict[str, Any] = {
            "headers": request_headers,
            "params": request_params,
            "data": request_data,
            "follow_redirects": False,
            "timeout": timeout,
        }
        if supports_pin:
            # Only a pinning client understands these; a generic client would
            # reject them, so they are never sent to one.
            request_kwargs["_network_request_id"] = request_id
            request_kwargs["_pinned_address"] = (
                hop_verdict.candidate_address if hop_verdict is not None else ""
            )
        try:
            response = await client.request(request_method, current, **request_kwargs)
        except Exception as exc:  # noqa: BLE001 - recorded, then re-raised
            if audit is not None:
                audit.result(
                    request_id,
                    outcome="request_failed",
                    host=host,
                    port=port,
                    enforcement_source="verification_http_guard",
                    visibility="http_metadata",
                    error=exc,
                )
            raise
        if audit is not None and not client_records_lifecycle:
            # A client that cannot pin also cannot tell us what it connected
            # to; the guard records only what it authorized, and the
            # capability report says the path is not connection-enforced.
            content = getattr(response, "content", None)
            audit.result(
                request_id,
                outcome="response_received",
                status_code=int(response.status_code),
                bytes_count=(
                    len(content) if isinstance(content, (bytes, bytearray, str)) else None
                ),
                host=host,
                port=port,
                enforcement_source="verification_http_guard",
                visibility="http_response_completed",
            )
        # A redirect is followed only after the next hop is authorized. The
        # request body is dropped on 301/302/303 exactly as a browser does.
        location = response.headers.get("location")
        if response.status_code in (301, 302, 303, 307, 308) and location:
            target = urljoin(current, location)
            history.append(current)
            guard.authorize(target)  # raises VerificationBlocked before following
            request_headers = _headers_for_redirect(
                request_headers, current, target
            )
            if response.status_code == 303 or (
                response.status_code in (301, 302) and request_method not in ("GET", "HEAD")
            ):
                request_method = "GET"
                request_data = None
                request_params = None
            current = target
            request_params = None
            continue
        body = getattr(response, "text", "")
        return GuardedResponse(
            url=str(getattr(response, "url", current)),
            status_code=int(response.status_code),
            headers=redact_headers(response.headers),
            body=redact_body(body),
            history=tuple(history),
            request_url=redact_url(current),
        )

    raise VerificationBlocked(
        f"redirect chain exceeded {max_redirects} hops"
    )


def _host_and_port(url: str) -> tuple[str, int]:
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return parts.hostname or "", int(port)
