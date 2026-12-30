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
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

#: Modes in which ``ARGUS_ALLOWED_TARGETS`` is read at all.
ALLOWLIST_MODES = frozenset({"allowlist", "enforce"})

#: A network block entry, e.g. ``10.0.0.0/24`` or ``2001:db8::/32``.
_CIDR_ENTRY = re.compile(r"^\[?[0-9A-Fa-f:.]+\]?/\d{1,3}$")

# ── the persisted authorization record ────────────────────────────────
#
# "No scope recorded" and "the recorded scope is unusable" are different
# answers. Collapsing them into one ``None`` is what let a corrupt record fall
# through to the environment allowlist / ``ARGUS_ALLOW_UNSCOPED`` and authorize
# a target the engagement had already restricted. The four states below are the
# only answers a reader may give, and only ``MISSING`` permits another source.

SCOPE_MISSING = "missing"
SCOPE_VALID = "valid"
SCOPE_INVALID = "invalid"
SCOPE_UNAVAILABLE = "unavailable"


def _scope_payload(value: Any) -> tuple[dict | None, str]:
    """Return ``(payload, error)`` for a raw persisted value.

    ``None`` with an empty error means the value authorizes nothing (absent);
    ``None`` with an error means it is non-empty but unusable (corrupt).
    """
    if value is None or value == "":
        return None, ""
    if isinstance(value, (bytes, bytearray)):
        try:
            value = value.decode("utf-8")
        except UnicodeDecodeError:
            return None, "the recorded scope is not valid UTF-8"
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            return None, "the recorded scope is not valid JSON"
    if isinstance(value, dict):
        if not value:
            return None, ""
        if "domains" not in value and "ipRanges" not in value:
            # Non-empty content that names no scope key is not a scope we
            # understand. Refusing it is fail-closed; the alternative is
            # treating unknown content as "no restriction recorded".
            return None, "the recorded scope object has no domains/ipRanges key"
        domains = value.get("domains")
        ip_ranges = value.get("ipRanges")
        for entry in (domains, ip_ranges):
            if entry is not None and not isinstance(entry, (list, tuple)):
                return None, "a recorded scope entry is not a list"
        if not (domains or ip_ranges):
            return None, ""
        return value, ""
    if isinstance(value, list):
        if not value:
            # ``[]`` is the column default: no scope recorded.
            return None, ""
        # Migration 022 documents a legacy *list of allowed targets*.
        domains = [item for item in value if isinstance(item, str) and item.strip()]
        if not domains:
            return None, "the recorded scope list contains no usable target"
        return {"domains": domains, "ipRanges": []}, ""
    return None, f"the recorded scope has unsupported type {type(value).__name__}"


@dataclass(frozen=True)
class PersistedScope:
    """Typed answer to "what did the engagement record authorize?".

    ``missing``
        No record, or a record that authorizes nothing (``NULL``/``[]``/empty
        object). Another source may legitimately apply.
    ``valid``
        A usable scope. This is the authoritative answer and it outranks every
        environment source.
    ``invalid``
        A non-empty value that cannot be read as a scope. Corruption, not
        absence: callers must deny. See :attr:`denies`.
    ``unavailable``
        The record could not be read at all (database outage). Deny as well.
    """

    status: str
    scope: dict = field(default_factory=dict)
    error: str = ""

    @property
    def missing(self) -> bool:
        return self.status == SCOPE_MISSING

    @property
    def valid(self) -> bool:
        return self.status == SCOPE_VALID

    @property
    def invalid(self) -> bool:
        return self.status == SCOPE_INVALID

    @property
    def unavailable(self) -> bool:
        return self.status == SCOPE_UNAVAILABLE

    @property
    def denies(self) -> bool:
        """Whether this answer forbids every target regardless of overrides."""
        return self.status in (SCOPE_INVALID, SCOPE_UNAVAILABLE)

    def as_scope(self) -> dict | None:
        """The scope for a ``valid`` answer, else ``None``.

        Never returns a value for an invalid/unavailable record: a caller that
        only wants an optional scope must deny when this is ``None`` *and*
        :attr:`denies` is set.
        """
        return self.scope if self.status == SCOPE_VALID else None


MISSING_SCOPE = PersistedScope(SCOPE_MISSING)


def parse_persisted_scope(value: Any) -> PersistedScope:
    """Classify one raw persisted ``authorized_scope`` value.

    The single parser for the column and both legacy metadata keys, so every
    reader reaches the same answer. An empty value is ``missing``; a non-empty
    value that cannot be interpreted is ``invalid`` and must deny.
    """
    payload, error = _scope_payload(value)
    if payload is not None:
        return PersistedScope(SCOPE_VALID, payload)
    if error:
        return PersistedScope(SCOPE_INVALID, error=error)
    return MISSING_SCOPE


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


def unscoped_override_allowed() -> bool:
    """Whether ``ARGUS_ALLOW_UNSCOPED=1`` may authorize an empty scope.

    F-01: the development override is honoured only when no mandatory
    enforcement applies. An explicit allowlist/enforce scope mode, autonomous
    execution, or a production environment always wins: the override can never
    reopen a deny-all policy in those cases.
    """
    raw = os.environ.get("ARGUS_ALLOW_UNSCOPED", "").strip().lower()
    if raw not in ("1", "true", "yes"):
        return False
    mode = os.environ.get("ARGUS_SCOPE_MODE", "").strip().lower()
    if mode in ALLOWLIST_MODES:
        return False
    if os.environ.get("ARGUS_ENFORCE_SCOPE", "").strip().lower() in ("1", "true", "yes"):
        return False
    if os.environ.get("ARGUS_AUTONOMOUS", "").strip().lower() in ("1", "true", "yes"):
        return False
    environment = (
        os.environ.get("ARGUS_ENV")
        or os.environ.get("ARGUS_ENVIRONMENT")
        or os.environ.get("ENVIRONMENT")
        or ""
    ).strip().lower()
    if environment in ("prod", "production"):
        return False
    return True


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
