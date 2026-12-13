"""One authorization decision for an outbound network destination.

Every enforcing path in Argus (AEE broker, first-party HTTP, confined
scanners) asks this module the same question: may this connection reach this
destination? The answer is built from the existing authority, never from a
second scope engine:

* the hostname, scheme and port go through ``tools.scope_validator`` and the
  Phase 6 engagement policy (the same decision ``authorize_target`` makes);
* the address set is the single DNS snapshot taken for this attempt. Every
  address in it is validated for cloud-metadata, private/loopback/link-local
  and rebinding policy before any of them is dialed;
* the connection is pinned to an address from that exact snapshot, so a
  second resolution cannot redirect it.

The public IPs of an authorized hostname do not need their own allowlist
entry: the hostname grant is the authorization, and the address checks are
safety validation on top of it. Internal addresses additionally need an
explicit scope grant for the address itself and the operator's internal-target
opt-in, exactly as the existing SSRF guard requires.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from tools.scope_validator import ScopeValidator, authorize_target

logger = logging.getLogger(__name__)

#: Cloud metadata endpoints are never target scope, even when private ranges
#: are explicitly authorized. Kept in sync with ``aee.target_egress``.
METADATA_ADDRESSES = frozenset(
    {
        "169.254.169.254",  # AWS/GCP/Azure IMDS
        "100.100.100.200",  # Alibaba Cloud
        "fd00:ec2::254",  # AWS IPv6 IMDS
    }
)

#: The schemes a brokered connection can carry. Anything else is not a
#: destination this authority knows how to reason about.
SUPPORTED_SCHEMES = frozenset({"http", "https", "tcp", "udp"})

#: Visibility levels an audit record can claim, from weakest to strongest.
VISIBILITY_LEVELS = ("invocation", "connection", "http_metadata", "http_response_completed")


def strict_egress_enabled() -> bool:
    """Whether this run demands an enforceable boundary plus a durable sink.

    Strict mode is an operator decision, never something an agent or a tool
    argument can set: it is read from the environment (and the existing
    feature-flag override) only.
    """
    value = os.environ.get("ARGUS_STRICT_EGRESS", "").strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    try:
        from feature_flags import is_feature_enabled

        return bool(is_feature_enabled("STRICT_EGRESS"))
    except Exception:  # noqa: BLE001 - no flag system means no strict mode
        return False


def normalize_host(host: str) -> str:
    """Canonical hostname: lowercased, no trailing dot, IDNA (punycode) form.

    IP literals are returned in their canonical textual form (brackets
    removed); everything else is converted to its ASCII form so two spellings
    of one name cannot authorize differently.
    """
    text = (host or "").strip().rstrip(".").lower()
    if not text:
        return ""
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    try:
        return text.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return text


def normalize_address(value: str) -> str:
    """Canonical address text, folding IPv4-mapped IPv6 into IPv4."""
    text = str(value or "").strip().strip("[]").split("%", 1)[0]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return text
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return str(address.ipv4_mapped)
    return str(address)


def _host_for_url(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def _url_for(scheme: str, host: str, port: int) -> str:
    scheme = scheme if scheme in ("http", "https") else "http"
    return f"{scheme}://{_host_for_url(host)}:{int(port)}"


def resolve_snapshot(
    host: str,
    port: int,
    resolver: Callable[..., Any] | None = None,
) -> tuple[str, ...]:
    """Exactly one DNS resolution for this attempt, deduplicated, IPv4+IPv6.

    An IP literal is its own snapshot. The result is the only address set this
    attempt may validate, pin and connect to.
    """
    normalized = normalize_host(host)
    if not normalized:
        return ()
    try:
        literal = ipaddress.ip_address(normalized)
    except ValueError:
        literal = None
    if literal is not None:
        return (str(literal),)
    resolve = resolver or socket.getaddrinfo
    try:
        infos = resolve(normalized, int(port), 0, socket.SOCK_STREAM)
    except (OSError, socket.gaierror):
        return ()
    addresses: list[str] = []
    for info in infos:
        try:
            address = normalize_address(str(info[4][0]))
        except (IndexError, TypeError):
            continue
        if address and address not in addresses:
            addresses.append(address)
    return tuple(addresses)


@dataclass(frozen=True)
class EgressRequest:
    """One outbound connection attempt about to be authorized.

    ``addresses`` is the full resolved address set when the caller already has
    the snapshot; an empty tuple means the authority takes the snapshot itself.
    There is deliberately no singular ``resolved_ip``: a decision made about
    one address while another is dialed is exactly the rebinding hole this
    closes.
    """

    host: str
    port: int
    scheme: str = "https"
    protocol: str = "tcp"
    addresses: tuple[str, ...] = ()
    source: str = ""
    tool: str = ""
    engagement_id: str = ""
    invocation_id: str = ""
    network_request_id: str = ""
    #: A CONNECT tunnel is opaque: neither its payload scheme nor its protocol
    #: can be established from the destination port. The authority therefore
    #: only accepts a scheme-agnostic (host) grant for it.
    tunnel: bool = False


@dataclass(frozen=True)
class EgressVerdict:
    """The decision for one request, with what it was made about."""

    allowed: bool
    reason: str
    scope_rule: str = ""
    addresses: tuple[str, ...] = ()
    candidate_address: str = ""
    visibility: str = "connection"
    enforcement_source: str = ""


class EgressAuthority:
    """The shared hostname-first authorization decision."""

    def __init__(
        self,
        engagement_id: str | None = None,
        *,
        mode: str = "allowlist",
        allowed_targets: list[str] | None = None,
        blocked_targets: list[str] | None = None,
        resolver: Callable[..., Any] | None = None,
        allow_internal: bool | None = None,
    ) -> None:
        self.engagement_id = engagement_id or ""
        self.mode = mode
        self.allowed_targets = allowed_targets
        self.blocked_targets = blocked_targets
        self._resolver = resolver
        # Internal destinations are permitted only with the operator opt-in
        # *and* an explicit address grant. A caller that has already made its
        # own opt-in decision (the verification engine's test-environment
        # flag) states it here; otherwise the process-wide setting applies.
        self.allow_internal_override = allow_internal

    def _tunnel_eligible(self) -> list[str] | None:
        """The scope entries that may authorize an opaque tunnel.

        A typed origin/path grant names one scheme, which a CONNECT tunnel
        cannot promise to carry, so it is excluded. Host entries and explicit
        operator globs state scheme-agnostic intent and remain.
        """
        entries = self.allowed_targets
        if entries is None:
            # No typed entries to filter: the grant (if any) came from the
            # engagement record and cannot be shown to be scheme-agnostic.
            return None
        from tools.scope_validator import parse_scope_entry

        eligible: list[str] = []
        for entry in entries:
            try:
                permission = parse_scope_entry(entry)
            except Exception:  # noqa: BLE001 - an unparseable entry authorizes nothing
                continue
            if permission is None or permission.kind == "host":
                eligible.append(entry)
        return eligible

    def _scheme_bound_entries_for(self, host: str, port: int) -> list[str]:
        """Entries that would match this tunnel destination but name a scheme."""
        entries = self.allowed_targets or []
        if not entries:
            return []
        from tools.scope_validator import _host_matches_permission, parse_scope_entry

        matches: list[str] = []
        for entry in entries:
            try:
                permission = parse_scope_entry(entry)
            except Exception:  # noqa: BLE001 - an unparseable entry authorizes nothing
                continue
            if permission is None or permission.kind not in ("origin", "path"):
                continue
            if not _host_matches_permission(permission.hostname, host):
                continue
            if permission.port is not None and permission.port != int(port):
                continue
            matches.append(entry)
        return matches

    def _authorize_hostname(
        self, host: str, port: int, scheme: str, *, tunnel: bool = False
    ):
        target = _url_for(scheme, host, port) if scheme in ("http", "https") else f"{_host_for_url(host)}:{int(port)}"
        allowed_targets = self.allowed_targets
        if tunnel:
            allowed_targets = self._tunnel_eligible()
            if allowed_targets is None:
                return authorize_target(
                    target,
                    self.engagement_id or None,
                    mode=self.mode,
                    allowed_targets=[],
                    blocked_targets=self.blocked_targets,
                    reject_internal=False,
                )
        return authorize_target(
            target,
            self.engagement_id or None,
            mode=self.mode,
            allowed_targets=allowed_targets,
            blocked_targets=self.blocked_targets,
            # Address policy is applied below against the one snapshot. Asking
            # scope_validator to check internals here would resolve the name a
            # second time, and that second answer could differ from the one
            # that is pinned.
            reject_internal=False,
        )

    def _address_reason(
        self,
        host: str,
        address: str,
        port: int,
        scheme: str,
    ) -> str:
        """Why this address violates policy, or "" when it may be dialed."""
        normalized = normalize_address(address)
        if normalized in METADATA_ADDRESSES or ScopeValidator.is_always_blocked_target(
            host, normalized
        ):
            return (
                f"resolved address {normalized} is a cloud metadata endpoint "
                "and is never target scope"
            )
        if not ScopeValidator.is_internal_address(host, normalized):
            return ""
        # Internal destinations need the exact address to be explicitly in
        # scope as well as the operator opt-in; the existing SSRF policy
        # encodes both conditions.
        if self.engagement_id:
            ip_decision = authorize_target(
                _url_for(scheme, normalized, port),
                self.engagement_id,
                mode=self.mode,
                allowed_targets=self.allowed_targets,
                blocked_targets=self.blocked_targets,
                reject_internal=False,
            )
            authorized = bool(ip_decision.authorized)
        else:
            authorized = False
        if self.allow_internal_override is not None:
            # A caller that made its own explicit opt-in decision: the address
            # still needs its scope grant, and metadata was already refused
            # above, but the process-wide setting is not consulted twice.
            blocked = not (authorized and self.allow_internal_override)
        else:
            blocked = ScopeValidator.is_blocked_internal_target(
                host, normalized, authorized=authorized
            )
        if blocked:
            reason = (
                f"resolved address {normalized} is loopback/private/link-local "
                "and is not explicitly authorized by scope plus the "
                "internal-target opt-in"
            )
            if normalized in METADATA_ADDRESSES:
                reason = (
                    f"resolved address {normalized} is a cloud metadata "
                    "endpoint and is never target scope"
                )
            return reason
        return ""

    def evaluate(self, request: EgressRequest) -> EgressVerdict:
        host = normalize_host(request.host)
        port = int(request.port or 0)
        scheme = (request.scheme or "https").lower()
        if not host:
            return EgressVerdict(False, "the destination has no host", "parse")
        if not 1 <= port <= 65535:
            return EgressVerdict(False, "the destination port is outside 1-65535", "parse")
        if scheme not in SUPPORTED_SCHEMES:
            return EgressVerdict(
                False, f"unsupported destination scheme {scheme!r}", "parse"
            )

        # Hostname first, and before any DNS lookup: an out-of-scope name is
        # refused without ever being resolved.
        hostname_decision = self._authorize_hostname(
            host, port, scheme, tunnel=request.tunnel
        )
        if not hostname_decision.authorized:
            reason = hostname_decision.reason or "not in authorized scope"
            if request.tunnel and self._scheme_bound_entries_for(host, port):
                # Explain the tunnel-specific rule instead of a bare denial.
                reason = (
                    "a scheme-bound scope entry cannot authorize an opaque "
                    "CONNECT tunnel; a scheme-agnostic host entry "
                    f"({host}:{int(port)}) is required"
                )
            return EgressVerdict(False, reason, "hostname")
        scope_rule = "hostname"

        addresses = tuple(request.addresses) or resolve_snapshot(
            host, port, self._resolver
        )
        if not addresses:
            return EgressVerdict(
                False,
                "the destination name did not resolve",
                scope_rule,
            )

        validated: list[str] = []
        for address in addresses:
            reason = self._address_reason(host, address, port, scheme)
            if reason:
                # One bad address rejects the whole answer: connecting to any
                # of the others would mean the decision and the dial disagree.
                return EgressVerdict(
                    False,
                    reason,
                    f"{scope_rule}+address",
                    addresses=tuple(normalize_address(a) for a in addresses),
                )
            normalized = normalize_address(address)
            if normalized not in validated:
                validated.append(normalized)

        return EgressVerdict(
            True,
            "destination authorized by the engagement scope",
            scope_rule,
            addresses=tuple(validated),
            candidate_address=validated[0],
        )


def connect_pinned(
    addresses: Sequence[str],
    port: int,
    *,
    timeout: float | None = None,
    connector: Callable[..., socket.socket] | None = None,
) -> tuple[socket.socket, str] | None:
    """Connect to one of exactly these addresses, returning the peer used.

    The address list is the validated snapshot; nothing is re-resolved here.
    """
    dial = connector or socket.create_connection
    for address in addresses:
        try:
            sock = dial((address, int(port)), timeout)
        except OSError:
            continue
        try:
            peer_name = sock.getpeername()
            peer = normalize_address(
                str(peer_name[0] if isinstance(peer_name, tuple) else peer_name)
            )
        except (OSError, IndexError, TypeError):
            # A connector may hand back a non-IP socket (tests, local
            # transports); the validated address is then the honest peer.
            peer = normalize_address(address)
        return sock, peer
    return None
