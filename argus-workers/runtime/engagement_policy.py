"""The structured engagement policy a run is allowed to operate under (Phase 6).

Phase 6's requirement is that programme rules become *enforceable data* rather
than prose. Argus already had one authoritative scope decision
(``tools.scope_validator.authorize_target``), one execution boundary
(``aee.manager``), one preflight (``runtime.preflight``) and one budget/rate
limiter. This module adds the missing policy half without duplicating any of
them:

* it never decides scope — it can only *narrow* an existing scope decision, and
  every target it is asked about has already been authorized by the scope
  validator;
* it never starts a tool — it can only refuse one that the existing registries,
  approvals and egress policy would otherwise have allowed.

Resolution is fail-closed and versioned, mirroring ``tools.effective_scope``:

1. ``engagement_record`` — ``engagements.metadata->'engagement_policy'`` holds a
   valid policy (``schema_version`` 1).
2. ``legacy_scope`` — no explicit policy, but the engagement carries an
   authoritative ``authorized_scope``. The policy is derived from *only* that
   scope: same target authorization, no extra restrictions, nothing invented.
3. ``deny_all`` — nothing usable is recorded. This is the legacy default:
   the policy layer adds no refusal, and the existing scope authority remains
   the only authorization decision. It is *not* the same thing as a recorded
   policy that refuses everything.
4. ``invalid`` — a policy exists but is malformed or from an unsupported
   version. It is **not** reinterpreted and **not** ignored in favour of the
   scope: the engagement is refused, because a policy that cannot be understood
   must not become a permissive default.
5. ``unavailable`` — the record could not be read. Fails closed like an
   unreadable scope authority.

Times are timezone-aware UTC and compared against one clock. An expired policy,
an expired or not-yet-open window, and an unparseable window all deny: nothing
in this module treats "unknown time" as "allowed".

Nothing here stores or accepts a credential. The authentication rule names a
context and its prerequisites; the credential itself stays in the existing
session/credential systems.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

__all__ = [
    "AUTH_CONTEXT_FAILURE_REASONS",
    "METHOD_CATEGORIES",
    "POLICY_METADATA_KEY",
    "POLICY_SCHEMA_VERSION",
    "AuthenticationRule",
    "DataHandling",
    "EngagementPolicy",
    "EvidenceRetention",
    "PolicyAuthorityUnavailable",
    "PolicyDecision",
    "PolicyDenied",
    "PolicyValidationError",
    "RateLimits",
    "ResolvedPolicy",
    "TestingWindow",
    "ENFORCEMENT",
    "clear_auth_registries",
    "clear_policy_cache",
    "evaluate_execution_gate",
    "load_authentication_state",
    "record_policy_decision",
    "register_auth_sessions",
    "resolve_engagement_policy",
]

logger = logging.getLogger(__name__)

POLICY_SCHEMA_VERSION = 1

#: Key inside ``engagements.metadata`` (the same JSONB column that already holds
#: ``authorized_scope``), so no migration is needed to store a policy.
POLICY_METADATA_KEY = "engagement_policy"

#: The testing-method vocabulary. These are policy categories: a permitted
#: category never authorizes a tool, and a prohibited category only refuses a
#: tool when the registry already records that tool in a matching category.
#: The nine the programme brief names are listed first; the rest are categories
#: Argus already authors on tools (``ToolDefinition.exploit_categories``), so a
#: policy can name them rather than having to approximate them.
METHOD_CATEGORIES = frozenset(
    {
        "reconnaissance",
        "passive_information_gathering",
        "vulnerability_scanning",
        "authenticated_testing",
        "exploit_verification",
        "proof_of_concept",
        "destructive_testing",
        "denial_of_service",
        "data_extraction",
        # Authored in the tool registry today.
        "cloud_metadata_access",
        "credential_access",
        "lateral_movement",
        "post_exploitation",
    }
)

#: A category that is prohibited refuses a tool only when the *authored* registry
#: data places that tool in it. Two authored signals exist today:
#: ``ToolDefinition.phases`` and ``ToolDefinition.exploit_categories``. A
#: category absent from this map is declared but not tool-enforced, and
#: ``EngagementPolicy.unenforced_categories`` says so instead of implying
#: coverage that does not exist.
#: Authored tool phase names, as ``ToolDefinition.phases`` records them.
_CATEGORY_PHASES: dict[str, frozenset[str]] = {
    "reconnaissance": frozenset({"recon"}),
    "vulnerability_scanning": frozenset({"scan", "deep_scan", "scanning"}),
    "post_exploitation": frozenset({"post_exploitation"}),
}

_CATEGORY_EXPLOIT_SIGNALS: dict[str, frozenset[str]] = {
    "authenticated_testing": frozenset({"auth"}),
    "exploit_verification": frozenset({"post_exploitation", "privilege_escalation"}),
    "proof_of_concept": frozenset({"post_exploitation", "privilege_escalation"}),
    "data_extraction": frozenset(
        {"credential_disclosure", "credential_replay", "internal_discovery"}
    ),
    "destructive_testing": frozenset({"post_exploitation", "privilege_escalation"}),
    "denial_of_service": frozenset({"internal_discovery"}),
    "lateral_movement": frozenset({"lateral_movement", "internal_discovery"}),
    "credential_access": frozenset({"credential_disclosure", "credential_replay", "auth"}),
    "cloud_metadata_access": frozenset({"cloud_metadata"}),
}

#: Reasons the authentication check can give. Kept as a constant so callers and
#: tests assert on a stable string rather than on prose.
AUTH_CONTEXT_FAILURE_REASONS = {
    "authentication.required": "this engagement requires an authenticated session before testing",
    "authentication.context": "the supplied authentication context is not the one the policy permits",
    "authentication.prerequisites": "authentication prerequisites are not satisfied",
    "authentication.expired": "the authentication session is expired",
    "authentication.missing": "no authentication state was supplied",
}


class PolicyValidationError(ValueError):
    """A policy document is malformed, unsupported or self-contradictory."""


class PolicyAuthorityUnavailable(RuntimeError):
    """The engagement record exists but cannot be read right now."""


class PolicyDenied(PermissionError):
    """A deterministic policy decision refused an action."""

    def __init__(self, decision: PolicyDecision) -> None:
        super().__init__(decision.reason)
        self.decision = decision


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _parse_datetime(value: Any, field_name: str) -> datetime:
    """Parse an ISO-8601 timestamp into an aware UTC datetime.

    A naive timestamp is refused rather than assumed to be UTC: guessing a zone
    is how a closed window silently becomes an open one.
    """
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError as exc:
            raise PolicyValidationError(f"{field_name} is not an ISO-8601 timestamp: {value!r}") from exc
    else:
        raise PolicyValidationError(f"{field_name} must be an ISO-8601 timestamp string")
    if parsed.tzinfo is None:
        raise PolicyValidationError(
            f"{field_name} must carry a timezone offset (an ambiguous time is not a permission)"
        )
    return parsed.astimezone(UTC)


def _string_list(raw: Any, field_name: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)):
        raise PolicyValidationError(f"{field_name} must be a list of strings")
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise PolicyValidationError(f"{field_name} must contain only strings")
        text = item.strip()
        if text:
            out.append(text)
    return tuple(out)


def _optional_bool(raw: Any, field_name: str, default: bool) -> bool:
    if raw is None:
        return default
    if not isinstance(raw, bool):
        raise PolicyValidationError(f"{field_name} must be true or false")
    return raw


def _optional_number(raw: Any, field_name: str) -> float | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise PolicyValidationError(f"{field_name} must be a number")
    if raw < 0:
        raise PolicyValidationError(f"{field_name} cannot be negative")
    return float(raw)


#: Ports a scheme implies when a target does not name one. Used so an
#: ``allowed_ports`` restriction applies to a normal URL instead of being evaded
#: by an implicitly-defaulting port, and so a bare host with no scheme has no
#: known port at all.
_DEFAULT_SCHEME_PORTS = {"http": 80, "https": 443, "ftp": 21}


@dataclass(frozen=True)
class PolicyDecision:
    """One deterministic policy verdict, with the rule that produced it."""

    allowed: bool
    rule: str
    reason: str

    def as_dict(self) -> dict:
        return {"allowed": self.allowed, "rule": self.rule, "reason": self.reason}


def _allow(rule: str = "policy.allowed") -> PolicyDecision:
    return PolicyDecision(True, rule, "policy permits this action")


def _deny(rule: str, reason: str) -> PolicyDecision:
    return PolicyDecision(False, rule, reason)


@dataclass(frozen=True)
class TestingWindow:
    """A permitted testing period, optionally recurring weekly."""

    #: Not a pytest test class, despite the name.
    __test__ = False

    start: datetime
    end: datetime
    timezone: str = "UTC"
    #: ISO weekday numbers (1 = Monday) for a recurring window. Empty = one-off.
    weekdays: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if self.end <= self.start:
            raise PolicyValidationError("a testing window must end after it starts")
        for day in self.weekdays:
            if not 1 <= int(day) <= 7:
                raise PolicyValidationError("window weekdays must be 1-7 (ISO weekdays)")

    def covers(self, now: datetime) -> tuple[bool, str]:
        """Whether ``now`` falls inside this window, with the reason either way."""
        moment = now.astimezone(UTC)
        if self.weekdays:
            # Recurring: match the local wall-clock time-of-day inside the zone.
            try:
                from zoneinfo import ZoneInfo
            except ImportError:  # pragma: no cover - Python 3.9+
                return False, "the policy names a timezone this Python cannot resolve"
            try:
                zone = ZoneInfo(self.timezone)
            except Exception:
                return False, f"unknown timezone {self.timezone!r}"
            local = moment.astimezone(zone)
            if local.isoweekday() not in {int(day) for day in self.weekdays}:
                return False, f"{local.isoweekday()} is not a permitted weekday"
            start_local = self.start.astimezone(zone).timetz()
            end_local = self.end.astimezone(zone).timetz()
            clock = local.timetz()
            if start_local <= end_local:
                inside = start_local <= clock <= end_local
            else:  # window crosses midnight
                inside = clock >= start_local or clock <= end_local
            return (inside, "inside the recurring window" if inside else "outside the recurring window")
        inside = self.start <= moment <= self.end
        return (
            inside,
            "inside the testing window" if inside else "outside the testing window",
        )

    def to_dict(self) -> dict:
        return {
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "timezone": self.timezone,
            "weekdays": list(self.weekdays),
        }

    @classmethod
    def from_dict(cls, raw: Any) -> TestingWindow:
        if not isinstance(raw, dict):
            raise PolicyValidationError("each testing window must be an object")
        start = _parse_datetime(raw.get("start"), "window.start")
        end = _parse_datetime(raw.get("end"), "window.end")
        timezone = raw.get("timezone") or "UTC"
        if not isinstance(timezone, str):
            raise PolicyValidationError("window.timezone must be a string")
        weekdays_raw = raw.get("weekdays") or ()
        weekdays = _string_list(weekdays_raw, "window.weekdays") if not isinstance(
            weekdays_raw, (list, tuple)
        ) else tuple(str(item) for item in weekdays_raw)
        try:
            days = tuple(int(day) for day in weekdays)
        except (TypeError, ValueError) as exc:
            raise PolicyValidationError("window.weekdays must be integers") from exc
        return cls(start=start, end=end, timezone=timezone, weekdays=days)


@dataclass(frozen=True)
class AuthenticationRule:
    """What authentication the engagement requires, never the credential."""

    required: bool = False
    context: str | None = None
    prerequisites: tuple[str, ...] = ()
    max_session_minutes: int | None = None
    requires_authenticated: bool = False

    def check(self, state: dict | None, *, now: datetime | None = None) -> PolicyDecision:
        """Decide whether testing may proceed with the supplied session state.

        ``state`` is the existing session/authentication description, not a
        credential: ``{"context": name, "authenticated": bool,
        "satisfied": [prereq, ...], "started_at": iso, "expires_at": iso}``.
        """
        if not (self.required or self.requires_authenticated):
            return _allow("authentication.not_required")
        if not state:
            return _deny("authentication.missing", AUTH_CONTEXT_FAILURE_REASONS["authentication.missing"])
        if self.context:
            supplied = str(state.get("context") or "")
            if supplied != self.context:
                return _deny(
                    "authentication.context",
                    f"{AUTH_CONTEXT_FAILURE_REASONS['authentication.context']} "
                    f"(expected {self.context!r})",
                )
        missing = [p for p in self.prerequisites if p not in set(state.get("satisfied") or ())]
        if missing:
            return _deny(
                "authentication.prerequisites",
                f"{AUTH_CONTEXT_FAILURE_REASONS['authentication.prerequisites']}: "
                + ", ".join(sorted(missing)),
            )
        if state.get("expired"):
            return _deny("authentication.expired", AUTH_CONTEXT_FAILURE_REASONS["authentication.expired"])
        moment = now or _utc_now()
        expires_raw = state.get("expires_at")
        if expires_raw:
            try:
                expires = _parse_datetime(expires_raw, "authentication state expires_at")
            except PolicyValidationError as exc:
                return _deny("authentication.expired", str(exc))
            if expires <= moment:
                return _deny("authentication.expired", AUTH_CONTEXT_FAILURE_REASONS["authentication.expired"])

        # The maximum session age is its own limit. It used to be checked only
        # inside the ``expires_at`` branch, so an old session with no recorded
        # expiry escaped it entirely.
        if self.max_session_minutes is not None:
            started_raw = state.get("started_at") or state.get("established_at")
            if not started_raw:
                return _deny(
                    "authentication.expired",
                    "the authentication session has no recorded start time, so the "
                    "policy's maximum session age cannot be verified",
                )
            try:
                started = _parse_datetime(started_raw, "authentication state started_at")
            except PolicyValidationError as exc:
                return _deny("authentication.expired", str(exc))
            if moment - started > timedelta(minutes=self.max_session_minutes):
                return _deny(
                    "authentication.expired",
                    "the authentication session is older than the policy allows",
                )

        if self.requires_authenticated and not state.get("authenticated"):
            return _deny("authentication.missing", AUTH_CONTEXT_FAILURE_REASONS["authentication.missing"])
        return _allow("authentication.satisfied")

    def to_dict(self) -> dict:
        return {
            "required": self.required,
            "context": self.context,
            "prerequisites": list(self.prerequisites),
            "max_session_minutes": self.max_session_minutes,
            "requires_authenticated": self.requires_authenticated,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> AuthenticationRule:
        if raw is None:
            return cls()
        if not isinstance(raw, dict):
            raise PolicyValidationError("authentication must be an object")
        context = raw.get("context")
        if context is not None and not isinstance(context, str):
            raise PolicyValidationError("authentication.context must be a string")
        max_minutes = raw.get("max_session_minutes")
        if max_minutes is not None and (
            isinstance(max_minutes, bool) or not isinstance(max_minutes, int) or max_minutes <= 0
        ):
            raise PolicyValidationError("authentication.max_session_minutes must be a positive integer")
        return cls(
            required=_optional_bool(raw.get("required"), "authentication.required", False),
            context=context.strip() if isinstance(context, str) and context.strip() else None,
            prerequisites=_string_list(raw.get("prerequisites"), "authentication.prerequisites"),
            max_session_minutes=max_minutes,
            requires_authenticated=_optional_bool(
                raw.get("requires_authenticated"),
                "authentication.requires_authenticated",
                False,
            ),
        )


@dataclass(frozen=True)
class RateLimits:
    """Engagement rate limits, expressed for the existing limiter and budget."""

    requests_per_second: float | None = None
    max_requests_per_engagement: int | None = None

    def clamps(self) -> dict:
        """Limits to apply to the existing limiter — never values that loosen it."""
        out: dict = {}
        if self.requests_per_second is not None:
            out["requests_per_second"] = self.requests_per_second
        if self.max_requests_per_engagement is not None:
            out["max_requests_per_engagement"] = self.max_requests_per_engagement
        return out

    def to_dict(self) -> dict:
        return {
            "requests_per_second": self.requests_per_second,
            "max_requests_per_engagement": self.max_requests_per_engagement,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> RateLimits:
        if raw is None:
            return cls()
        if not isinstance(raw, dict):
            raise PolicyValidationError("rate_limits must be an object")
        rps = _optional_number(raw.get("requests_per_second"), "rate_limits.requests_per_second")
        if rps is not None and (rps < 1 or not float(rps).is_integer()):
            # The limiter's window is measured in whole requests per second: it
            # compares a count against ``int(effective_rps)``. A sub-1 rate
            # would silently become one and a fractional rate would be truncated
            # while the document claimed a limit nobody enforced. Refuse both
            # rather than pretending to honour them.
            raise PolicyValidationError(
                "rate_limits.requests_per_second must be a whole number of requests "
                "per second (at least 1); fractional and sub-1 rates are not "
                "enforceable by the sliding-window limiter"
            )
        max_requests = raw.get("max_requests_per_engagement")
        if max_requests is not None and (
            isinstance(max_requests, bool) or not isinstance(max_requests, int) or max_requests <= 0
        ):
            raise PolicyValidationError(
                "rate_limits.max_requests_per_engagement must be a positive integer"
            )
        return cls(requests_per_second=rps, max_requests_per_engagement=max_requests)


@dataclass(frozen=True)
class DataHandling:
    """Which data may be collected, stored, transmitted and reported."""

    prohibited_data_classes: tuple[str, ...] = ()
    external_transmission_allowed: bool = True
    redaction_required: bool = False
    storage_allowed: bool = True
    reporting_allowed: bool = True

    def check_external_transmission(self, purpose: str = "") -> PolicyDecision:
        if self.external_transmission_allowed:
            return _allow("data_handling.external_allowed")
        return _deny(
            "data_handling.external_transmission",
            "this engagement forbids sending assessment data to external services"
            + (f" ({purpose})" if purpose else ""),
        )

    def check_data_class(self, data_class: str) -> PolicyDecision:
        if data_class and data_class in self.prohibited_data_classes:
            return _deny(
                "data_handling.prohibited_class",
                f"the engagement forbids collecting {data_class!r} data",
            )
        return _allow("data_handling.class_allowed")

    def to_dict(self) -> dict:
        return {
            "prohibited_data_classes": list(self.prohibited_data_classes),
            "external_transmission_allowed": self.external_transmission_allowed,
            "redaction_required": self.redaction_required,
            "storage_allowed": self.storage_allowed,
            "reporting_allowed": self.reporting_allowed,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> DataHandling:
        if raw is None:
            return cls()
        if not isinstance(raw, dict):
            raise PolicyValidationError("data_handling must be an object")
        return cls(
            prohibited_data_classes=_string_list(
                raw.get("prohibited_data_classes"), "data_handling.prohibited_data_classes"
            ),
            external_transmission_allowed=_optional_bool(
                raw.get("external_transmission_allowed"),
                "data_handling.external_transmission_allowed",
                True,
            ),
            redaction_required=_optional_bool(
                raw.get("redaction_required"), "data_handling.redaction_required", False
            ),
            storage_allowed=_optional_bool(
                raw.get("storage_allowed"), "data_handling.storage_allowed", True
            ),
            reporting_allowed=_optional_bool(
                raw.get("reporting_allowed"), "data_handling.reporting_allowed", True
            ),
        )


@dataclass(frozen=True)
class EvidenceRetention:
    """How long evidence must be kept and when it may be removed."""

    retention_days: int | None = None
    preserve_until: datetime | None = None
    cleanup_allowed: bool = True
    require_audit_record: bool = True

    def check_removal(self, *, now: datetime | None = None, evidence_age_days: float | None = None) -> PolicyDecision:
        """Decide whether stored evidence may be removed.

        A policy that says nothing (`cleanup_allowed` default) keeps today's
        behaviour; anything it does say can only preserve evidence longer.
        """
        if not self.cleanup_allowed:
            return _deny(
                "evidence_retention.cleanup_forbidden",
                "this engagement forbids removing stored evidence",
            )
        moment = now or _utc_now()
        if self.preserve_until is not None:
            if moment < self.preserve_until:
                return _deny(
                    "evidence_retention.preserve_until",
                    f"evidence must be preserved until {self.preserve_until.isoformat()}",
                )
            return _allow("evidence_retention.preserved_until_passed")
        if (
            self.retention_days is not None
            and evidence_age_days is not None
            and evidence_age_days < self.retention_days
        ):
            return _deny(
                "evidence_retention.within_retention",
                f"evidence is inside the {self.retention_days}-day retention period",
            )
        return _allow("evidence_retention.removal_allowed")

    def to_dict(self) -> dict:
        return {
            "retention_days": self.retention_days,
            "preserve_until": self.preserve_until.isoformat() if self.preserve_until else None,
            "cleanup_allowed": self.cleanup_allowed,
            "require_audit_record": self.require_audit_record,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> EvidenceRetention:
        if raw is None:
            return cls()
        if not isinstance(raw, dict):
            raise PolicyValidationError("evidence_retention must be an object")
        days = raw.get("retention_days")
        if days is not None and (
            isinstance(days, bool) or not isinstance(days, int) or days < 0
        ):
            raise PolicyValidationError(
                "evidence_retention.retention_days must be a non-negative integer"
            )
        preserve_raw = raw.get("preserve_until")
        preserve = _parse_datetime(preserve_raw, "evidence_retention.preserve_until") if preserve_raw else None
        return cls(
            retention_days=days,
            preserve_until=preserve,
            cleanup_allowed=_optional_bool(
                raw.get("cleanup_allowed"), "evidence_retention.cleanup_allowed", True
            ),
            require_audit_record=_optional_bool(
                raw.get("require_audit_record"), "evidence_retention.require_audit_record", True
            ),
        )


@dataclass(frozen=True)
class EngagementPolicy:
    """The whole engagement policy, versioned and validated once."""

    schema_version: int = POLICY_SCHEMA_VERSION
    authorized_domains: tuple[str, ...] = ()
    authorized_ip_ranges: tuple[str, ...] = ()
    #: Whether the document supplied a target allowlist at all. A supplied but
    #: empty allowlist is an explicit deny-all, not "no restriction".
    targets_allowlist_supplied: bool = False
    excluded_domains: tuple[str, ...] = ()
    excluded_ip_ranges: tuple[str, ...] = ()
    allowed_ports: tuple[int, ...] = ()
    allowed_protocols: tuple[str, ...] = ()
    allow_redirects: bool = True
    allow_dns_resolution: bool = True
    permitted_methods: tuple[str, ...] = ()
    prohibited_methods: tuple[str, ...] = ()
    windows: tuple[TestingWindow, ...] = ()
    expires_at: datetime | None = None
    authentication: AuthenticationRule = field(default_factory=AuthenticationRule)
    rate_limits: RateLimits = field(default_factory=RateLimits)
    data_handling: DataHandling = field(default_factory=DataHandling)
    evidence_retention: EvidenceRetention = field(default_factory=EvidenceRetention)

    # ── construction ───────────────────────────────────────────────────────

    def __post_init__(self) -> None:
        if self.schema_version != POLICY_SCHEMA_VERSION:
            raise PolicyValidationError(
                f"unsupported policy schema_version {self.schema_version!r} "
                f"(this Argus understands {POLICY_SCHEMA_VERSION})"
            )
        overlap = set(self.permitted_methods) & set(self.prohibited_methods)
        if overlap:
            raise PolicyValidationError(
                "the same method cannot be both permitted and prohibited: "
                + ", ".join(sorted(overlap))
            )
        unknown = (set(self.permitted_methods) | set(self.prohibited_methods)) - METHOD_CATEGORIES
        if unknown:
            raise PolicyValidationError(
                "unknown testing method categories: " + ", ".join(sorted(unknown))
            )

    @classmethod
    def from_dict(cls, raw: Any) -> EngagementPolicy:
        """Validate a stored policy document. Raises ``PolicyValidationError``."""
        if not isinstance(raw, dict):
            raise PolicyValidationError("an engagement policy must be a JSON object")
        if not raw:
            # An empty object is a recorded policy that says nothing. Treating it
            # as "no policy" would fall through to the legacy scope and silently
            # relax an engagement someone deliberately wrote a document for.
            raise PolicyValidationError(
                "an empty engagement policy document states nothing; remove the key "
                "to fall back to the recorded authorized_scope, or declare a policy"
            )
        version = raw.get("schema_version", POLICY_SCHEMA_VERSION)
        if isinstance(version, bool) or not isinstance(version, int):
            raise PolicyValidationError("schema_version must be an integer")
        if version != POLICY_SCHEMA_VERSION:
            raise PolicyValidationError(
                f"unsupported policy schema_version {version!r} "
                f"(this Argus understands {POLICY_SCHEMA_VERSION})"
            )
        targets = raw.get("targets") or {}
        if not isinstance(targets, dict):
            raise PolicyValidationError("targets must be an object")
        ports_raw = targets.get("ports") or ()
        if not isinstance(ports_raw, (list, tuple)):
            raise PolicyValidationError("targets.ports must be a list")
        ports: list[int] = []
        for port in ports_raw:
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise PolicyValidationError("targets.ports must contain integers 1-65535")
            ports.append(port)
        protocols = _string_list(targets.get("protocols"), "targets.protocols")
        bad_protocols = {p.lower() for p in protocols} - {"http", "https", "tcp", "udp", "tls"}
        if bad_protocols:
            raise PolicyValidationError(
                "targets.protocols must be http, https, tcp, udp or tls: "
                + ", ".join(sorted(bad_protocols))
            )
        windows_raw = raw.get("windows") or ()
        if not isinstance(windows_raw, (list, tuple)):
            raise PolicyValidationError("windows must be a list")
        _reject_unsupported_restrictions(raw)
        expires_raw = raw.get("expires_at")
        return cls(
            schema_version=version,
            authorized_domains=_string_list(targets.get("authorized_domains"), "targets.authorized_domains"),
            authorized_ip_ranges=_string_list(targets.get("authorized_ip_ranges"), "targets.authorized_ip_ranges"),
            targets_allowlist_supplied=bool(targets.get("allowlist_supplied"))
            or "authorized_domains" in targets
            or "authorized_ip_ranges" in targets,
            excluded_domains=_string_list(targets.get("excluded_domains"), "targets.excluded_domains"),
            excluded_ip_ranges=_string_list(targets.get("excluded_ip_ranges"), "targets.excluded_ip_ranges"),
            allowed_ports=tuple(ports),
            allowed_protocols=tuple(p.lower() for p in protocols),
            allow_redirects=_optional_bool(targets.get("allow_redirects"), "targets.allow_redirects", True),
            allow_dns_resolution=_optional_bool(
                targets.get("allow_dns_resolution"), "targets.allow_dns_resolution", True
            ),
            permitted_methods=_string_list(raw.get("permitted_methods"), "permitted_methods"),
            prohibited_methods=_string_list(raw.get("prohibited_methods"), "prohibited_methods"),
            windows=tuple(TestingWindow.from_dict(item) for item in windows_raw),
            expires_at=_parse_datetime(expires_raw, "expires_at") if expires_raw else None,
            authentication=AuthenticationRule.from_dict(raw.get("authentication")),
            rate_limits=RateLimits.from_dict(raw.get("rate_limits")),
            data_handling=DataHandling.from_dict(raw.get("data_handling")),
            evidence_retention=EvidenceRetention.from_dict(raw.get("evidence_retention")),
        )

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "targets": {
                "allowlist_supplied": self.targets_allowlist_supplied,
                "authorized_domains": list(self.authorized_domains),
                "authorized_ip_ranges": list(self.authorized_ip_ranges),
                "excluded_domains": list(self.excluded_domains),
                "excluded_ip_ranges": list(self.excluded_ip_ranges),
                "ports": list(self.allowed_ports),
                "protocols": list(self.allowed_protocols),
                "allow_redirects": self.allow_redirects,
                "allow_dns_resolution": self.allow_dns_resolution,
            },
            "permitted_methods": list(self.permitted_methods),
            "prohibited_methods": list(self.prohibited_methods),
            "windows": [window.to_dict() for window in self.windows],
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "authentication": self.authentication.to_dict(),
            "rate_limits": self.rate_limits.to_dict(),
            "data_handling": self.data_handling.to_dict(),
            "evidence_retention": self.evidence_retention.to_dict(),
        }

    # ── decisions ──────────────────────────────────────────────────────────

    def fingerprint(self) -> str:
        canonical = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def unenforced_categories(self) -> tuple[str, ...]:
        """Declared categories that no authored registry signal can enforce."""
        declared = set(self.permitted_methods) | set(self.prohibited_methods)
        mapped = set(_CATEGORY_PHASES) | set(_CATEGORY_EXPLOIT_SIGNALS)
        return tuple(sorted(declared - mapped))

    def enforcement_report(self) -> dict[str, str]:
        """Machine-readable status of every v1 field.

        ``enforced`` means every dispatch path consults the field before the
        action starts. ``partial`` means a named subset of paths consults it, or
        that the guarantee stops at dispatch: a process already running is not
        interrupted by a closing window, an expiry or an aged-out authentication
        session. ``unsupported`` means no runtime seam consults the field at all,
        and a restrictive value is refused at load time — so this map never
        describes a policy that believes it is protected when it is not.
        """
        return {field: details["status"] for field, details in ENFORCEMENT.items()}

    def enforcement_detail(self) -> dict[str, dict[str, str]]:
        """The same report with the seam and the exact limit for each field."""
        return {field: dict(details) for field, details in ENFORCEMENT.items()}

    def check_expiry(self, now: datetime | None = None) -> PolicyDecision:
        moment = now or _utc_now()
        if self.expires_at is not None and moment >= self.expires_at:
            return _deny(
                "policy.expired",
                f"the engagement policy expired at {self.expires_at.isoformat()}",
            )
        return _allow("policy.not_expired")

    def check_window(self, now: datetime | None = None) -> PolicyDecision:
        moment = now or _utc_now()
        if not self.windows:
            return _allow("window.unrestricted")
        reasons = []
        for window in self.windows:
            inside, reason = window.covers(moment)
            if inside:
                return _allow("window.open")
            reasons.append(reason)
        return _deny(
            "window.closed",
            "the current time is outside every permitted testing window ("
            + "; ".join(sorted(set(reasons)))
            + ")",
        )

    def check_target(self, hostname: str | None, *, port: int | None = None, scheme: str | None = None) -> PolicyDecision:
        """Narrow an already-authorized target. This never authorizes anything."""
        host = (hostname or "").strip().lower().rstrip(".")
        if not host:
            return _deny("target.unparseable", "the target has no host to check against the policy")
        for excluded in self.excluded_domains:
            if _host_matches(host, excluded):
                return _deny(
                    "target.excluded",
                    f"the engagement policy excludes {excluded!r}",
                )
        for excluded in self.excluded_ip_ranges:
            if _host_matches(host, excluded):
                return _deny(
                    "target.excluded_ip",
                    f"the engagement policy excludes {excluded!r}",
                )

        # An allowlist on the policy narrows the engagement's scope; it never
        # replaces it (the scope validator has already authorized this target).
        # A list that was *supplied and left empty* is an explicit deny-all, not
        # the same thing as a policy that never mentioned targets.
        if self.targets_allowlist_supplied and not (self.authorized_domains or self.authorized_ip_ranges):
            return _deny(
                "target.empty_policy_allowlist",
                "the engagement policy supplies an empty target allowlist, which authorizes nothing",
            )
        if self.authorized_domains or self.authorized_ip_ranges:
            allowed = any(_host_matches(host, entry) for entry in self.authorized_domains) or any(
                _host_matches(host, entry) for entry in self.authorized_ip_ranges
            )
            if not allowed:
                return _deny(
                    "target.not_in_policy_allowlist",
                    "the target is outside the hosts this engagement policy authorizes",
                )

        if not self.allow_dns_resolution and not _is_ip_literal(host):
            return _deny(
                "target.dns_forbidden",
                "this engagement policy forbids DNS resolution, so only literal IP targets are permitted",
            )

        if self.allowed_ports:
            effective_port = port
            if effective_port is None:
                effective_port = _DEFAULT_SCHEME_PORTS.get((scheme or "").strip().lower())
            if effective_port is None:
                # A bare host has no known port; guessing one would be the bypass
                # this check exists to stop.
                return _deny(
                    "target.port_unknown",
                    "the engagement permits only specific ports and this target does not name one",
                )
            if int(effective_port) not in self.allowed_ports:
                return _deny(
                    "target.port",
                    f"port {effective_port} is not among the ports the engagement permits",
                )
        normalized_scheme = (scheme or "").strip().lower()
        if self.allowed_protocols:
            if not normalized_scheme:
                # A bare hostname has no protocol to compare; assuming one would
                # be the bypass the restriction exists to stop.
                return _deny(
                    "target.protocol_unknown",
                    "the engagement permits only specific protocols and this target "
                    "does not name one",
                )
            if normalized_scheme not in self.allowed_protocols:
                return _deny(
                    "target.protocol",
                    f"protocol {normalized_scheme!r} is not among the protocols the engagement permits",
                )
        return _allow("target.permitted")

    def check_method(self, category: str) -> PolicyDecision:
        if category in self.prohibited_methods:
            return _deny(
                "method.prohibited",
                f"the engagement forbids {category!r} testing",
            )
        if self.permitted_methods and category not in self.permitted_methods:
            return _deny(
                "method.not_permitted",
                f"the engagement permits only {', '.join(sorted(self.permitted_methods))} testing",
            )
        return _allow("method.permitted")

    def check_tool(self, tool_name: str) -> PolicyDecision:
        """Decide a tool against the policy's method categories.

        Only authored registry data is consulted: ``ToolDefinition.phases`` and
        ``ToolDefinition.exploit_categories``.

        * A **prohibited** category refuses a tool recorded in it.
        * When ``permitted_methods`` is set it is a real allowlist: a tool whose
          authored categories do not intersect it is refused, and a tool the
          registry cannot place in any category is refused too — an unmapped
          tool is not evidence that it is permitted.

        With no method policy at all this is an allow, and scope, approvals and
        egress remain authoritative. With a method policy set, an unreadable
        tool registry is a refusal: the policy cannot be evaluated, so it is not
        satisfied.
        """
        if not (self.prohibited_methods or self.permitted_methods):
            return _allow("method.unrestricted")
        try:
            from tool_definitions import (
                TOOLS,  # local import: keep this module import-light
            )
        except Exception as exc:  # registry unavailable
            # A method policy that cannot be evaluated is not satisfied. This
            # used to allow, which made an unimportable registry a bypass of
            # every permitted/prohibited rule.
            return _deny(
                "method.registry_unavailable",
                "the tool registry is unavailable, so the engagement's method "
                f"restrictions cannot be evaluated ({exc})",
            )
        definition = TOOLS.get(tool_name)
        if definition is None:
            if self.permitted_methods:
                return _deny(
                    "method.unmapped_tool",
                    "the engagement permits only "
                    f"{', '.join(sorted(self.permitted_methods))} testing, and "
                    f"{tool_name!r} is not in the tool registry, so it cannot be "
                    "classified as permitted",
                )
            return _allow("method.unknown_tool")
        phases = {str(phase) for phase in (getattr(definition, "phases", None) or ())}
        exploit = {str(cat) for cat in (getattr(definition, "exploit_categories", None) or ())}

        for category in sorted(self.prohibited_methods):
            if exploit & _CATEGORY_EXPLOIT_SIGNALS.get(category, frozenset()):
                return _deny(
                    "method.prohibited",
                    f"the engagement forbids {category!r} testing and {tool_name!r} is recorded in it",
                )
            if phases & _CATEGORY_PHASES.get(category, frozenset()):
                return _deny(
                    "method.prohibited",
                    f"the engagement forbids {category!r} testing and {tool_name!r} belongs to that phase",
                )

        if self.permitted_methods:
            permitted = set(self.permitted_methods)
            recorded: set[str] = {
                category
                for category, category_phases in _CATEGORY_PHASES.items()
                if phases & category_phases
            } | {
                category
                for category, signals in _CATEGORY_EXPLOIT_SIGNALS.items()
                if exploit & signals
            }
            if not recorded:
                return _deny(
                    "method.unmapped_tool",
                    f"the engagement permits only {', '.join(sorted(permitted))} testing, "
                    f"and the registry records no testing category for {tool_name!r}",
                )
            if not (recorded & permitted):
                return _deny(
                    "method.not_permitted",
                    f"the engagement permits only {', '.join(sorted(permitted))} testing, "
                    f"and {tool_name!r} is recorded as {', '.join(sorted(recorded))}",
                )
        return _allow("method.permitted")


def _reject_unsupported_restrictions(raw: dict) -> None:
    """Refuse a restrictive value that nothing in v1 would enforce.

    Accepting ``storage_allowed: false`` and then writing evidence anyway would
    be a policy that lies. The alternative — silently ignoring it — is worse, so
    the document is invalid and the engagement is denied until the restriction is
    implementable or removed.
    """
    checks = (
        ("data_handling", "storage_allowed", False),
        ("data_handling", "reporting_allowed", False),
        ("data_handling", "redaction_required", True),
    )
    for section, key, restrictive in checks:
        block = raw.get(section)
        if not isinstance(block, dict) or key not in block:
            continue
        if block[key] is restrictive:
            raise PolicyValidationError(
                f"{section}.{key}={restrictive!r} is not enforceable by this Argus "
                "(schema_version 1); remove the field or keep its default instead of "
                "declaring a restriction that would not be applied"
            )


class _HostMatcher:
    """Suffix/exact/wildcard host matching, same shape as the scope allowlist."""

    __slots__ = ("pattern",)

    def __init__(self, pattern: str) -> None:
        self.pattern = pattern.strip().lower().rstrip(".")


def _is_ip_literal(host: str) -> bool:
    """Whether a host is an IP address, so no DNS resolution is implied."""
    try:
        import ipaddress

        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _host_matches(host: str, pattern: str) -> bool:
    """Whether ``host`` matches a policy entry.

    Supports an exact host, a leading-wildcard suffix (``*.example.com``), a
    bare suffix (``example.com`` matching subdomains, like the scope allowlist)
    and a CIDR range for IP entries.
    """
    entry = pattern.strip().lower().rstrip(".")
    if not entry:
        return False
    if "/" in entry:
        try:
            import ipaddress

            return ipaddress.ip_address(host) in ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return False
    if entry.startswith("*."):
        entry = entry[2:]
    return host == entry or host.endswith("." + entry)


@dataclass(frozen=True)
class ResolvedPolicy:
    """The effective policy for one engagement, plus where it came from."""

    engagement_id: str
    policy: EngagementPolicy
    source: str
    fingerprint: str = ""
    error: str = ""

    #: Sources that carry an explicit, understood policy. ``deny_all`` is not
    #: here because there is no policy document to consult — not because
    #: execution is refused; the scope authority still decides, exactly as it
    #: did before Phase 6.
    _AUTHORIZED = ("engagement_record", "legacy_scope")

    @property
    def authorized(self) -> bool:
        return self.source in self._AUTHORIZED

    @property
    def denied(self) -> bool:
        return not self.authorized

    @property
    def unavailable(self) -> bool:
        return self.source == "unavailable"

    @property
    def invalid(self) -> bool:
        return self.source == "invalid"

    def reference(self) -> dict:
        return {
            "schema_version": POLICY_SCHEMA_VERSION,
            "engagement_id": self.engagement_id,
            "source": self.source,
            "fingerprint": self.fingerprint,
        }

    def check_target(
        self, hostname: str | None, *, port: int | None = None, scheme: str | None = None
    ) -> PolicyDecision:
        """Policy verdict for one already-scope-authorized target.

        With nothing recorded (``deny_all``) this returns an allow and leaves the
        decision where it has always been: the scope validator. An *unreadable*
        or *unintelligible* policy is different — it exists and cannot be
        honoured, so it denies.
        """
        if self.invalid:
            return _deny(
                "policy.invalid",
                f"the engagement policy cannot be understood: {self.error or 'invalid policy'}",
            )
        if self.unavailable:
            return _deny(
                "policy.unavailable",
                f"the engagement policy could not be read: {self.error or 'authority unavailable'}",
            )
        if self.source == SOURCE_DENY_ALL:
            return _allow("policy.unrecorded")
        return self.policy.check_target(hostname, port=port, scheme=scheme)

    def check_execution(
        self,
        *,
        now: datetime | None = None,
        tool: str | None = None,
        auth_state: dict | None = None,
    ) -> PolicyDecision:
        """Policy verdict for starting work: resolvable, unexpired, in window,
        authenticated as required, and (when a tool is named) method-permitted.

        ``auth_state`` is the safe session description from
        :func:`load_authentication_state` — never a credential.
        """
        if self.invalid:
            return _deny(
                "policy.invalid",
                f"the engagement policy cannot be understood: {self.error or 'invalid policy'}",
            )
        if self.unavailable:
            return _deny(
                "policy.unavailable",
                f"the engagement policy could not be read: {self.error or 'authority unavailable'}",
            )
        if self.source == SOURCE_DENY_ALL:
            return _allow("policy.unrecorded")
        for decision in (
            self.policy.check_expiry(now),
            self.policy.check_window(now),
            self.policy.authentication.check(auth_state, now=now),
        ):
            if not decision.allowed:
                return decision
        if tool:
            return self.policy.check_tool(tool)
        return _allow("policy.execution_permitted")


SOURCE_RECORD = "engagement_record"
SOURCE_LEGACY = "legacy_scope"
SOURCE_DENY_ALL = "deny_all"
SOURCE_INVALID = "invalid"
SOURCE_UNAVAILABLE = "unavailable"

_POLICY_CACHE: dict[str, tuple[float, ResolvedPolicy]] = {}
_CACHE_SECONDS = 30.0


def _cache_seconds() -> float:
    raw = os.environ.get("ARGUS_POLICY_CACHE_SECONDS")
    if not raw:
        return _CACHE_SECONDS
    try:
        return max(0.0, float(raw))
    except ValueError:
        return _CACHE_SECONDS


def clear_policy_cache() -> None:
    """Drop the in-process cache. Tests and resumed runs call this."""
    _POLICY_CACHE.clear()


def _read_policy_document(engagement_id: str) -> dict | None:
    """Read ``metadata->'engagement_policy'`` from the engagement record.

    Returns None when the engagement genuinely has no policy recorded and raises
    :class:`PolicyAuthorityUnavailable` when the record cannot be read: a read
    failure must never be mistaken for "no policy", which would fall back to a
    weaker source.
    """
    import uuid

    from database.connection import LocalModeError, db_cursor, local_mode_active

    if local_mode_active() or not os.getenv("DATABASE_URL"):
        return None
    try:
        uuid.UUID(str(engagement_id))
    except (ValueError, AttributeError, TypeError):
        return None
    try:
        with db_cursor() as cursor:
            cursor.execute(
                "SELECT metadata->'engagement_policy' FROM engagements WHERE id = %s",
                (engagement_id,),
            )
            row = cursor.fetchone()
    except LocalModeError:
        return None
    except Exception as exc:  # noqa: BLE001 - an unreadable authority is fatal
        if getattr(exc, "pgcode", "") == "22P02":
            return None
        raise PolicyAuthorityUnavailable(
            f"could not read the engagement policy for {engagement_id}: {exc}"
        ) from exc
    if not row or row[0] in (None, ""):
        return None
    value = row[0]
    if isinstance(value, dict):
        return dict(value)
    try:
        return json.loads(value)
    except (TypeError, ValueError) as exc:
        raise PolicyValidationError(
            f"the recorded engagement policy for {engagement_id} is not valid JSON"
        ) from exc


def _load_recorded_scope(engagement_id: str) -> dict | None:
    """Reuse the one authoritative scope lookup (no second implementation).

    The resolved record is typed. A corrupt or unreadable one raises so the
    caller's existing "unreadable authority denies" branch installs a deny-all
    policy, instead of the policy layer retrying the environment sources the
    scope resolver already refused.
    """
    from tools.effective_scope import _load_recorded_scope as load_scope

    record = load_scope(engagement_id)
    if record.denies:
        raise PolicyValidationError(
            record.error or f"the recorded engagement authorization is {record.status}"
        )
    return record.as_scope()


def _legacy_policy_from_scope(scope: dict | None) -> EngagementPolicy:
    """Derive a policy from an existing engagement's authoritative scope.

    Only target authorization is carried over. Nothing is invented: no window,
    no method restriction, no authentication requirement. That keeps a legacy
    engagement running exactly as it does today, and says so in ``source``.
    """
    normalized = scope or {}
    domains = tuple(str(item) for item in (normalized.get("domains") or ()))
    ranges = tuple(str(item) for item in (normalized.get("ipRanges") or ()))
    return EngagementPolicy(
        authorized_domains=domains,
        authorized_ip_ranges=ranges,
        targets_allowlist_supplied=True,
    )


def resolve_engagement_policy(
    engagement_id: str,
    *,
    loader: Any = None,
    scope_loader: Any = None,
    now: datetime | None = None,
    use_cache: bool = True,
) -> ResolvedPolicy:
    """Resolve one engagement's effective policy, failing closed.

    Args:
        engagement_id: Engagement whose policy is being resolved.
        loader: Optional override for the policy-document loader (tests).
        scope_loader: Optional override for the legacy scope loader (tests).
        now: Clock override (tests).
        use_cache: Whether the process-wide cache may answer.
    """
    engagement_id = str(engagement_id or "")
    key = engagement_id
    if use_cache and key:
        cached = _POLICY_CACHE.get(key)
        if cached is not None and (time.monotonic() - cached[0]) < _cache_seconds():
            return cached[1]

    resolved = _resolve_uncached(
        engagement_id, loader=loader, scope_loader=scope_loader, now=now
    )
    if use_cache and key:
        _POLICY_CACHE[key] = (time.monotonic(), resolved)
    return resolved


def _resolve_uncached(
    engagement_id: str,
    *,
    loader: Any,
    scope_loader: Any,
    now: datetime | None,
) -> ResolvedPolicy:
    deny = EngagementPolicy()
    read_policy = loader if loader is not None else _read_policy_document
    read_scope = scope_loader if scope_loader is not None else _load_recorded_scope

    document: dict | None = None
    if engagement_id:
        try:
            document = read_policy(engagement_id)
        except PolicyValidationError as exc:
            return ResolvedPolicy(
                engagement_id=engagement_id,
                policy=deny,
                source=SOURCE_INVALID,
                fingerprint=deny.fingerprint(),
                error=str(exc),
            )
        except Exception as exc:  # noqa: BLE001 - any read failure denies
            return ResolvedPolicy(
                engagement_id=engagement_id,
                policy=deny,
                source=SOURCE_UNAVAILABLE,
                fingerprint=deny.fingerprint(),
                error=str(exc),
            )

    # ``is not None``, not truthiness: an explicitly recorded empty document is a
    # policy that exists, and it is rejected rather than treated as absent and
    # allowed to fall through to the legacy scope.
    if document is not None:
        try:
            policy = EngagementPolicy.from_dict(document)
        except PolicyValidationError as exc:
            return ResolvedPolicy(
                engagement_id=engagement_id,
                policy=deny,
                source=SOURCE_INVALID,
                fingerprint=deny.fingerprint(),
                error=str(exc),
            )
        return ResolvedPolicy(
            engagement_id=engagement_id,
            policy=policy,
            source=SOURCE_RECORD,
            fingerprint=policy.fingerprint(),
        )

    scope: dict | None = None
    if engagement_id:
        try:
            scope = read_scope(engagement_id)
        except Exception as exc:  # noqa: BLE001 - unreadable authority denies
            return ResolvedPolicy(
                engagement_id=engagement_id,
                policy=deny,
                source=SOURCE_UNAVAILABLE,
                fingerprint=deny.fingerprint(),
                error=str(exc),
            )
    if scope:
        policy = _legacy_policy_from_scope(scope)
        return ResolvedPolicy(
            engagement_id=engagement_id,
            policy=policy,
            source=SOURCE_LEGACY,
            fingerprint=policy.fingerprint(),
        )

    return ResolvedPolicy(
        engagement_id=engagement_id,
        policy=deny,
        source=SOURCE_DENY_ALL,
        fingerprint=deny.fingerprint(),
    )


# ── audit trail ────────────────────────────────────────────────────────────


def record_policy_decision(
    engagement_id: str,
    decision: PolicyDecision,
    *,
    scope: str,
    tool: str | None = None,
    target: str | None = None,
) -> None:
    """Record a refusal in the existing ``audit_log`` table.

    Best-effort and secret-free: the row carries the rule id, the decision, the
    enforcement point and — when there is one — the tool and target *host*, never
    an argument list, header, token or payload. A failure to write must never
    change the decision, so it is logged and swallowed.
    """
    if not engagement_id:
        return
    try:
        import uuid

        from database.connection import db_cursor, local_mode_active

        if local_mode_active() or not os.getenv("DATABASE_URL"):
            logger.warning(
                "engagement policy refused %s at %s: %s",
                decision.rule,
                scope,
                decision.reason,
            )
            return
        try:
            uuid.UUID(str(engagement_id))
        except (ValueError, AttributeError, TypeError):
            logger.warning(
                "engagement policy refused %s at %s: %s",
                decision.rule,
                scope,
                decision.reason,
            )
            return
        payload = {
            "decision": decision.as_dict(),
            "enforcement_point": scope,
            "tool": tool,
            "target_host": target,
        }
        with db_cursor() as cursor:
            cursor.execute(
                "INSERT INTO audit_log (engagement_id, event_type, message, metadata) "
                "VALUES (%s, %s, %s, %s::jsonb)",
                (
                    engagement_id,
                    "engagement_policy.refused",
                    decision.reason[:500],
                    json.dumps(payload),
                ),
            )
    except Exception as exc:  # noqa: BLE001 - auditing must not change the verdict
        logger.debug("could not record the engagement policy refusal: %s", exc)


# ── authentication state (never credentials) ───────────────────────────────

#: Auth-session registries the running process has published, so the policy
#: evaluator can read a *safe snapshot* of the existing session state without
#: owning a second credential store. The registry itself stays the authority.
_AUTH_REGISTRIES: dict[str, Any] = {}


def register_auth_sessions(engagement_id: str, registry: Any) -> None:
    """Publish the engagement's existing auth-session registry for policy checks.

    The agent creates ``EngagementAuthSessions`` and hands it here; the policy
    evaluator only ever calls ``identities()``/``get()`` and ``snapshot()``, so
    no cookie, token or header reaches a policy decision.
    """
    engagement_id = str(engagement_id or "")
    if engagement_id and registry is not None:
        _AUTH_REGISTRIES[engagement_id] = registry


def clear_auth_registries() -> None:
    """Drop the published registries. Tests and ended engagements call this."""
    _AUTH_REGISTRIES.clear()


def _state_from_registry(engagement_id: str, registry: Any, *, now: datetime) -> dict | None:
    """Build the safe authentication description from the existing sessions."""
    try:
        identities = registry.identities(engagement_id)
    except Exception:  # pragma: no cover - defensive
        return None
    for identity in identities or ():
        try:
            session = registry.get(engagement_id, identity)
        except Exception:  # pragma: no cover - defensive
            continue
        if session is None:
            continue
        # snapshot() is the safe view: identity and timing, never tokens.
        snapshot = session.snapshot() if hasattr(session, "snapshot") else {}
        state = {
            "context": identity,
            "authenticated": not bool(snapshot.get("expired", False)),
            "satisfied": [],
            "established_at": snapshot.get("established_at") or "",
            "last_verified_at": snapshot.get("last_verified_at") or "",
            "expired": bool(snapshot.get("expired", False)),
        }
        started = state["established_at"] or state["last_verified_at"]
        if started:
            state["started_at"] = started
        if snapshot.get("expires_at"):
            state["expires_at"] = snapshot["expires_at"]
        return state
    return None


def load_authentication_state(
    engagement_id: str, *, sessions: Any = None, now: datetime | None = None
) -> dict | None:
    """The engagement's current authentication state, or None when unknown.

    Returns a description only — ``context``, ``authenticated``,
    ``satisfied``, ``started_at``, ``expires_at``, ``expired``. A policy that
    requires authentication and finds no state here refuses, which is the
    fail-closed answer.
    """
    if not engagement_id:
        return None
    registry = sessions if sessions is not None else _AUTH_REGISTRIES.get(str(engagement_id))
    if registry is None:
        return None
    return _state_from_registry(str(engagement_id), registry, now=now or _utc_now())


# ── the one dispatch gate ──────────────────────────────────────────────────


def evaluate_execution_gate(
    engagement_id: str,
    *,
    tool: str | None = None,
    scope: str,
    now: datetime | None = None,
    use_cache: bool = True,
) -> tuple[ResolvedPolicy, PolicyDecision]:
    """The single pre-execution decision every dispatch path must take.

    Resolves the engagement's policy, clamps the one existing rate limiter,
    evaluates expiry, testing windows, authentication and — when ``tool`` is
    named — the permitted/prohibited method policy, and records a refusal in the
    audit log. ``scope`` names the enforcement point for that row.

    This function never raises: an unreadable or unintelligible policy becomes a
    deny (:class:`ResolvedPolicy` with source ``unavailable``), so a caller
    cannot turn an enforcement failure into an allow. Callers that need the
    resolved policy (the AEE, for its target comparison) get it back alongside
    the decision; callers that only need the verdict can ignore it.

    The same function is used by ``ToolRunner``, ``MCPServer.call_tool`` and the
    ``AEEManager``. There is deliberately no per-caller variant: a second,
    slightly different check is how one route becomes the bypass.
    """
    resolved: ResolvedPolicy
    try:
        resolved = resolve_engagement_policy(
            engagement_id, now=now, use_cache=use_cache
        )
        from runtime.rate_limiter import apply_policy_clamp

        # Reuse the one limiter; the policy can only lower its rate.
        apply_policy_clamp(resolved)
        decision = resolved.check_execution(
            now=now,
            tool=tool,
            auth_state=load_authentication_state(engagement_id, now=now),
        )
    except Exception as exc:  # noqa: BLE001 - an unevaluable policy denies
        resolved = ResolvedPolicy(
            engagement_id=str(engagement_id or ""),
            policy=EngagementPolicy(),
            source=SOURCE_UNAVAILABLE,
            error=str(exc),
        )
        decision = _deny(
            "policy.unavailable",
            f"the engagement policy could not be evaluated: {exc}",
        )

    if not decision.allowed:
        record_policy_decision(engagement_id, decision, scope=scope, tool=tool)
    return resolved, decision


# ── enforcement status (what a v1 policy actually governs) ─────────────────

#: Per-field enforcement status for the v1 contract. ``True`` means a value in
#: this field changes a runtime decision at a named seam; a field that is only
#: contract data is reported here rather than silently accepted as active.
ENFORCEMENT: dict[str, dict[str, str]] = {
    "targets.authorized_domains": {
        "enforced": "tools/scope_validator.authorize_target",
        "status": "enforced",
        "note": "every dispatch path resolves targets through the one scope validator",
    },
    "targets.authorized_ip_ranges": {
        "enforced": "tools/scope_validator.authorize_target",
        "status": "enforced",
        "note": "every dispatch path resolves targets through the one scope validator",
    },
    "targets.excluded_domains": {
        "enforced": "tools/scope_validator.authorize_target",
        "status": "enforced",
        "note": "an exclusion always wins over an allowlist",
    },
    "targets.excluded_ip_ranges": {
        "enforced": "tools/scope_validator.authorize_target",
        "status": "enforced",
        "note": "an exclusion always wins over an allowlist",
    },
    "targets.ports": {
        "enforced": "runtime.engagement_policy.check_target via scope_validator",
        "status": "enforced",
        "note": (
            "a target that names no port is refused while the engagement permits "
            "only specific ports, rather than guessed at"
        ),
    },
    "targets.protocols": {
        "enforced": "runtime.engagement_policy.check_target via scope_validator",
        "status": "enforced",
        "note": (
            "a target that names no scheme is refused while the engagement permits "
            "only specific protocols"
        ),
    },
    "targets.allow_dns_resolution": {
        "enforced": "runtime.engagement_policy.check_target",
        "status": "enforced",
        "note": "false permits only literal IP targets; host names are refused",
    },
    "targets.allow_redirects": {
        # Governs the web scanner's redirect-chain guard. Other clients that
        # follow redirects (browser engine, verification HTTP guard) are not
        # consulted here, so this is a partial guarantee, not a global one.
        "enforced": "tools/web_scanner._validate_redirect_chain",
        "status": "partial",
        "note": (
            "the web scanner's redirect chain only; the browser engine and the "
            "verification guard follow their own scope-checked paths"
        ),
    },
    "permitted_methods": {
        "enforced": (
            "runtime.engagement_policy.evaluate_execution_gate via "
            "mcp_server.call_tool, tools/tool_runner._policy_block, "
            "aee.manager.execute_script"
        ),
        "status": "enforced",
        "note": (
            "classification comes from authored registry data (phases, exploit "
            "categories); a tool or AEE script that cannot be classified is refused "
            "while this list is set"
        ),
    },
    "prohibited_methods": {
        "enforced": (
            "runtime.engagement_policy.evaluate_execution_gate via "
            "mcp_server.call_tool, tools/tool_runner._policy_block, "
            "aee.manager.execute_script"
        ),
        "status": "enforced",
        "note": "same classification source as permitted_methods",
    },
    "windows": {
        "enforced": (
            "runtime.engagement_policy.evaluate_execution_gate via "
            "mcp_server.call_tool, tools/tool_runner._policy_block, "
            "aee.manager.execute_script"
        ),
        "status": "enforced",
        "note": (
            "checked before every dispatch, including after the rate-limit wait; a "
            "process that is already running is not interrupted when the window "
            "closes"
        ),
    },
    "expires_at": {
        "enforced": (
            "runtime.engagement_policy.evaluate_execution_gate via "
            "mcp_server.call_tool, tools/tool_runner._policy_block, "
            "aee.manager.execute_script"
        ),
        "status": "enforced",
        "note": "checked before every dispatch; a running process is not interrupted",
    },
    "authentication": {
        "enforced": (
            "runtime.engagement_policy.evaluate_execution_gate via "
            "mcp_server.call_tool, tools/tool_runner._policy_block, "
            "aee.manager.execute_script (via load_authentication_state)"
        ),
        "status": "enforced",
        "note": (
            "the current authentication registry is read at every dispatch, so an "
            "expired or too-old session stops the next action, not the running one"
        ),
    },
    "rate_limits.requests_per_second": {
        # Applied on the one existing limiter. ToolRunner acquires a slot per
        # tool dispatch and the AEE path acquires one slot per *script
        # execution*, which bounds dispatch frequency, not the requests a script
        # makes internally.
        "enforced": "runtime/rate_limiter.apply_policy_clamp + acquire_for_execution",
        "status": "partial",
        "note": (
            "one slot per tool dispatch and one per AEE script execution, not per "
            "outbound request inside a script"
        ),
    },
    "rate_limits.max_requests_per_engagement": {
        "enforced": "",
        "status": "unsupported",
        "note": (
            "no runtime seam counts requests per engagement; the value is parsed "
            "and reported here, but it is not enforced"
        ),
    },
    "data_handling.external_transmission_allowed": {
        # Governs CVE enrichment's outbound lookup. Model-provider calls and
        # other integrations do not consult the policy, so this is partial.
        "enforced": "detection/cve.enrich_findings",
        "status": "partial",
        "note": (
            "CVE enrichment only; model-provider calls and other integrations are "
            "not routed through this seam"
        ),
    },
    "data_handling.prohibited_data_classes": {
        "enforced": "",
        "status": "unsupported",
        "note": "request and response bodies are not intercepted for classification",
    },
    "data_handling.storage_allowed": {
        "enforced": "",
        "status": "unsupported",
        "note": "false is rejected at load time",
    },
    "data_handling.reporting_allowed": {
        "enforced": "",
        "status": "unsupported",
        "note": "false is rejected at load time",
    },
    "data_handling.redaction_required": {
        "enforced": "",
        "status": "unsupported",
        "note": "true is rejected at load time",
    },
    "evidence_retention": {
        "enforced": "tasks/maintenance.py",
        "status": "enforced",
        "note": (
            "applied on every retention deletion path; an unreadable policy or a "
            "failed required audit record keeps the evidence"
        ),
    },
}
