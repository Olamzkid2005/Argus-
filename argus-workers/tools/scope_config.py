"""Parsing for the declared environment allowlist.

This module answers one question: *what did the operator declare*? It does not
answer "is this target authorized" — that decision belongs to the scope
validator, which compares a target against the parsed entries. Keeping the two
apart matters because a parser that quietly resolved a hostname, or treated an
unreadable entry as a match, would widen authorization without anyone deciding
to.

The allowlist is honoured only in ``ARGUS_SCOPE_MODE=allowlist`` (or
``enforce``): in any other mode the environment declares nothing, so a local run
that never configured a scope stays fail-closed instead of scanning whatever a
stale variable happens to contain.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
from typing import Any
from urllib.parse import urlsplit

#: Modes in which ``ARGUS_ALLOWED_TARGETS`` is read at all.
ALLOWLIST_MODES = frozenset({"allowlist", "enforce"})

#: A network block entry, e.g. ``10.0.0.0/24`` or ``2001:db8::/32``.
_CIDR_ENTRY = re.compile(r"^\[?[0-9A-Fa-f:.]+\]?/\d{1,3}$")


def normalize_scope(scope: Any) -> dict:
    """Canonical form of a declared scope.

    Lowercased, stripped, deduplicated and sorted, and IP ranges reduced to
    their network address, so the same declaration always parses the same way
    regardless of how it was written.
    """
    if isinstance(scope, str):
        try:
            scope = json.loads(scope)
        except (TypeError, ValueError):
            scope = {}
    if not isinstance(scope, dict):
        scope = {}
    domains = sorted(
        {
            str(item).strip().lower()
            for item in scope.get("domains", []) or []
            if str(item).strip()
        }
    )
    ip_ranges: list[str] = []
    for item in scope.get("ipRanges", []) or []:
        value = str(item).strip()
        if not value:
            continue
        try:
            ip_ranges.append(str(ipaddress.ip_network(value, strict=False)))
        except ValueError:
            # Left as declared rather than dropped: an entry that cannot be
            # normalized must still be visible to a human reading the scope.
            ip_ranges.append(value)
    return {"domains": domains, "ipRanges": sorted(set(ip_ranges))}


def parse_environment_allowlist() -> dict:
    """The declared ``ARGUS_ALLOWED_TARGETS`` allowlist, normalized.

    Accepts comma- or whitespace-separated entries, with or without a scheme,
    path or port. CIDR blocks and bare IPs become ``ipRanges``; everything else
    is a domain, and a leading ``*.`` wildcard is preserved because the validator
    understands it.

    **Ports are intentionally ignored.** An entry authorizes a host, not a
    ``host:port`` pair: ``example.com:8443`` declares ``example.com`` and every
    port on it. This is the existing contract of the allowlist and of the
    engagement scope it mirrors; it is documented here so an entry cannot be
    mistaken for port-level authorization. A port is stripped deliberately, not
    as a side effect of parsing.

    Hostnames are never resolved: DNS would turn an entry the operator wrote
    (``app.example.com``) into an address the operator never authorized, and it
    would make the result depend on which resolver answered.
    """
    mode = os.environ.get("ARGUS_SCOPE_MODE", "").lower()
    if mode not in ALLOWLIST_MODES:
        return {"domains": [], "ipRanges": []}

    raw = os.environ.get("ARGUS_ALLOWED_TARGETS", "")
    domains: list[str] = []
    ip_ranges: list[str] = []
    for entry in re.split(r"[,\s]+", raw):
        entry = entry.strip()
        if not entry:
            continue
        value = entry.split("://", 1)[-1]
        if _CIDR_ENTRY.match(value):
            ip_ranges.append(value)
            continue
        try:
            # A bare address is not a URL: "2001:db8::1" would otherwise be read
            # as host "2001" with port "db8::1".
            ipaddress.ip_address(value.strip("[]"))
        except ValueError:
            pass
        else:
            ip_ranges.append(value.strip("[]"))
            continue
        # urlsplit strips scheme, port and path together, and handles bracketed
        # IPv6 ("[2001:db8::1]:443"). Splitting on the first ":" instead turned
        # every IPv6 entry into a domain named "2001", and a host:port pair into
        # the bare host — an entry the operator never declared.
        host = (urlsplit("//" + value).hostname or "").strip().rstrip(".")
        if not host:
            continue
        try:
            ipaddress.ip_address(host)
        except ValueError:
            domains.append(host)
        else:
            ip_ranges.append(host)
    return normalize_scope({"domains": domains, "ipRanges": ip_ranges})
