"""Deterministic target-kind inference for coverage applicability.

Applicability decides the coverage denominator, so it must never depend on an
LLM's reading of the target. The inference here is deliberately conservative
and overridable: when it cannot tell, it chooses the narrower set rather than
claiming an objective applies and then reporting it as unassessed.

This module never authorizes anything. It answers "which objective families are
relevant to this target kind?", not "may this target be tested?". Scope
validation and engagement policy remain the only authorities for that.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

WEB = "web"
API = "api"
HOST = "host"
NETWORK = "network"
CODE = "code"
CLOUD = "cloud"

_API_HOST_PREFIXES = ("api.", "graphql.", "rest.")
_API_PATH_SEGMENTS = {"api", "graphql", "rest", "v1", "v2", "v3"}


def ensure_target_kinds(
    target_kinds: tuple[str, ...] | None,
    *,
    allowed: tuple[str, ...],
) -> tuple[str, ...]:
    """Validate an explicit target-kind list; empty/None means infer later."""
    if not target_kinds:
        return ()
    unknown = sorted(set(target_kinds) - set(allowed))
    if unknown:
        raise ValueError(
            f"unknown target kind(s) {', '.join(unknown)}; expected one of "
            f"{', '.join(sorted(allowed))}"
        )
    return tuple(dict.fromkeys(target_kinds))


def infer_target_kinds(target: str) -> tuple[str, ...]:
    """Infer the target kinds for *target*, conservatively.

    * ``https://api.example.com/v1`` -> web, api
    * ``https://example.com``        -> web
    * ``example.com`` / ``10.0.0.5`` -> web, host, network
    * ``10.0.0.0/24``                -> network, host
    * a git URL or path-shaped value -> code

    Cloud objectives are never inferred: they require an explicit
    ``--target-kind cloud`` because a hostname alone does not establish that a
    cloud provider API is in scope.
    """
    value = (target or "").strip()
    if not value:
        return (WEB,)

    lowered = value.lower()

    # A CIDR, not a URL path. urlsplit cannot tell them apart reliably.
    if "/" in value and "://" not in value:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            network = None
        if network is not None:
            return (NETWORK, HOST)

    if lowered.startswith(("git@", "git://", "ssh://")) or lowered.endswith(".git"):
        return (CODE,)

    has_scheme = "://" in value
    parsed = urlparse(value if has_scheme else f"//{value}")
    if has_scheme and parsed.scheme.lower() in {"http", "https"}:
        kinds = [WEB]
        host = (parsed.hostname or "").lower()
        segments = [segment for segment in parsed.path.split("/") if segment]
        if host.startswith(_API_HOST_PREFIXES) or (
            segments and segments[0].lower() in _API_PATH_SEGMENTS
        ):
            kinds.append(API)
        return tuple(kinds)

    # No scheme: a path-shaped value is source, anything else is a host shape.
    # This deliberately does not consult the filesystem: coverage applicability
    # must be the same on every worker, not depend on whether a directory with
    # the target's name happens to exist next to the process.
    if value.startswith((".", "/", "~")):
        return (CODE,)

    return (WEB, HOST, NETWORK)
