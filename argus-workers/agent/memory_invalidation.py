"""Deterministic memory invalidation: when recorded knowledge stops being true.

Phase 3 (S5). ``continuity_memory.py`` rebuilds what the agent knew from the
journal, and ``continuity_context.py`` renders it. Neither asks whether what was
recorded is still *valid* — a finding confirmed at sequence 10 is rendered as
``[confirmed]`` a week later, even when a later verification attempt says it was
not reproducible. This module supplies that answer.

Three properties make it safe to put between the record and a decision:

**Pure and deterministic.** ``MemoryInvalidator.evaluate`` is a function of the
memory, the journal clock, the authorization and the verification rows. No I/O,
no model, no hidden state. The same inputs produce the same decisions, so a
decision can be re-derived and audited later.

**Closed vocabulary.** Every state and every reason is a constant in this
module. Nothing can invent "probably still fine"; an entry is ``valid`` only
when a rule positively establishes it, and ``unverifiable`` when validity cannot
be established at all.

**First match wins, in a fixed order.** Cheap, structural rules run before
evidence rules, so a denial or an unreadable authorization is never masked by a
later "evidence looks fine" check.

Order of evaluation for one entry:

1. ``UNVERIFIABLE``  — authorization is deny-all/unavailable, or the entry's
   recording time cannot be resolved while an expiry policy applies.
2. ``EXPIRED``       — age at or beyond the class lifetime (inclusive boundary).
3. ``AUTHORIZATION_CHANGED`` — the entry names a host the current authorization
   no longer covers.
4. ``DISPROVED``     — authoritative evidence recorded at or after this entry
   says it was not reproducible.
5. ``SUPERSEDED``    — a newer authoritative reproduction exists for the same
   finding; this entry's evidence, not the finding, is out of date.
6. ``EVIDENCE_MISSING`` — the entry claims confirmation and no verification row
   backs it.
7. ``VALID``         — none of the above.

The model never deletes anything. It returns decisions; the store keeps them
append-only, the renderer excludes non-valid entries from the trusted sections,
and ``usable_memory`` produces a filtered *view*.
"""

from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import logging
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

logger = logging.getLogger(__name__)

__all__ = [
    "DEFAULT_POLICY",
    "ENTRY_FINDING",
    "ENTRY_HYPOTHESIS",
    "ENTRY_OBSERVATION",
    "INVALIDATION_SCHEMA_VERSION",
    "INVALIDATION_REASONS",
    "InvalidationDecision",
    "InvalidationPolicy",
    "InvalidationReport",
    "MemoryEntry",
    "MemoryInvalidator",
    "PROVENANCE_ONLY_POLICY",
    "REASON_AUTHORIZATION_CHANGED",
    "REASON_DISPROVED",
    "REASON_EVIDENCE_MISSING",
    "REASON_EXPIRED",
    "REASON_SUPERSEDED",
    "REASON_UNVERIFIABLE",
    "STATE_INVALIDATED",
    "STATE_SUPERSEDED",
    "STATE_UNVERIFIABLE",
    "STATE_VALID",
    "USABLE_STATES",
    "TRUSTED_STATES",
    "entry_key",
    "scope_covers_host",
    "scope_covers_target",
]

INVALIDATION_SCHEMA_VERSION = 1

# --- states ---------------------------------------------------------------

STATE_VALID = "valid"
STATE_INVALIDATED = "invalidated"
STATE_SUPERSEDED = "superseded"
STATE_UNVERIFIABLE = "unverifiable"

#: States a consumer may treat as established knowledge. Deliberately a
#: one-element set: everything else needs re-verification before it can drive a
#: decision.
TRUSTED_STATES = frozenset({STATE_VALID})

#: States that may stay in the usable view.
#:
#: ``superseded`` is here on purpose. It means "this entry is not the newest
#: evidence for the claim" — the claim itself may still hold, and dropping the
#: entry would lose a real finding from a resumed run. It stays *visible* but is
#: never *asserted*: the renderer moves it out of the trusted sections and names
#: the replacement, so nothing stale reads as confirmed while nothing true
#: disappears.
USABLE_STATES = frozenset({STATE_VALID, STATE_SUPERSEDED})

# --- reasons --------------------------------------------------------------

REASON_EXPIRED = "expired"
REASON_AUTHORIZATION_CHANGED = "authorization_changed"
REASON_DISPROVED = "disproved"
REASON_SUPERSEDED = "superseded"
REASON_EVIDENCE_MISSING = "evidence_missing"
REASON_UNVERIFIABLE = "unverifiable"

INVALIDATION_REASONS = frozenset(
    {
        REASON_EXPIRED,
        REASON_AUTHORIZATION_CHANGED,
        REASON_DISPROVED,
        REASON_SUPERSEDED,
        REASON_EVIDENCE_MISSING,
        REASON_UNVERIFIABLE,
    }
)

# --- entry kinds ----------------------------------------------------------

ENTRY_FINDING = "finding"
ENTRY_HYPOTHESIS = "hypothesis"
ENTRY_OBSERVATION = "observation"

ENTRY_KINDS = (ENTRY_FINDING, ENTRY_HYPOTHESIS, ENTRY_OBSERVATION)

#: Proof statuses that contradict a recorded finding. `inconclusive`, `blocked`,
#: `unsupported` and `suspected` say nothing about whether the finding is real,
#: so they must never invalidate one.
DISPROVING_PROOF_STATUSES = frozenset({"not_reproduced"})

#: Proof statuses that re-establish a finding by newer evidence.
SUPERSEDING_PROOF_STATUSES = frozenset({"reproduced"})


class InvalidationError(RuntimeError):
    """A policy or a decision record cannot be used as given."""


# --- policy ---------------------------------------------------------------


@dataclass(frozen=True)
class InvalidationPolicy:
    """How long each class of knowledge stays valid, and what counts as proof.

    A lifetime of ``None`` disables expiry for that class. That default is
    deliberate for the resume path (see :data:`PROVENANCE_ONLY_POLICY`): expiry
    needs the journal clock, and a resume must not pay for rules it was not
    asked to apply.
    """

    finding_ttl: timedelta | None = None
    hypothesis_ttl: timedelta | None = None
    observation_ttl: timedelta | None = None
    #: A finding that claims confirmation must be backed by a verification row.
    require_evidence_for_confirmed: bool = True
    #: Check that the entry's host is still inside the current authorization.
    check_authorization: bool = True

    def __post_init__(self) -> None:
        for name in ("finding_ttl", "hypothesis_ttl", "observation_ttl"):
            value = getattr(self, name)
            if value is None:
                continue
            if not isinstance(value, timedelta):
                raise InvalidationError(
                    f"{name} must be a timedelta or None, not {type(value).__name__}"
                )
            if value <= timedelta(0):
                raise InvalidationError(f"{name} must be positive")

    def ttl_for(self, kind: str) -> timedelta | None:
        return {
            ENTRY_FINDING: self.finding_ttl,
            ENTRY_HYPOTHESIS: self.hypothesis_ttl,
            ENTRY_OBSERVATION: self.observation_ttl,
        }.get(kind)

    @property
    def expires_anything(self) -> bool:
        return any(self.ttl_for(kind) is not None for kind in ENTRY_KINDS)

    def fingerprint(self) -> str:
        """Stable id of this policy, recorded with every decision."""
        canonical = json.dumps(
            {
                "schema_version": INVALIDATION_SCHEMA_VERSION,
                "finding_ttl": _seconds(self.finding_ttl),
                "hypothesis_ttl": _seconds(self.hypothesis_ttl),
                "observation_ttl": _seconds(self.observation_ttl),
                "require_evidence_for_confirmed": self.require_evidence_for_confirmed,
                "check_authorization": self.check_authorization,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _seconds(value: timedelta | None) -> int | None:
    return None if value is None else int(value.total_seconds())


#: The full model: ages every class, demands evidence for confirmations and
#: re-checks authorization. Used by the cold reader and by retention.
DEFAULT_POLICY = InvalidationPolicy(
    finding_ttl=timedelta(days=30),
    hypothesis_ttl=timedelta(days=14),
    observation_ttl=timedelta(days=7),
    require_evidence_for_confirmed=True,
    check_authorization=True,
)

#: The resume path's policy: structure only. It cannot expire anything (that
#: needs the journal clock, which a resume does not read in full) and it does
#: not require verification rows (local mode has no such table, and a missing
#: table must not silently mark every confirmed finding unverifiable).
PROVENANCE_ONLY_POLICY = InvalidationPolicy(
    require_evidence_for_confirmed=False,
    check_authorization=True,
)


# --- entries --------------------------------------------------------------


@dataclass(frozen=True)
class MemoryEntry:
    """One piece of recorded knowledge, in the shape the rules need."""

    kind: str
    key: str
    sequence: int
    recorded_at: str
    confirmed: bool
    host: str
    finding_id: str
    #: Scheme and port, when the entry named them. Coverage is port-sensitive:
    #: `example.com:8443` is not covered by an origin entry for
    #: `https://example.com`, and losing that distinction would keep memory that
    #: was never authorized on that port.
    scheme: str = ""
    port: int | None = None
    evidence_refs: tuple[str, ...] = ()
    raw: Mapping[str, object] = field(default_factory=dict, compare=False)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "key": self.key,
            "sequence": self.sequence,
            "recorded_at": self.recorded_at,
            "confirmed": self.confirmed,
            "host": self.host,
            "finding_id": self.finding_id,
            "evidence_refs": list(self.evidence_refs),
        }


@dataclass(frozen=True)
class InvalidationDecision:
    """The verdict on one entry, with what it was based on."""

    kind: str
    key: str
    state: str
    reason: str
    detail: str
    sequence: int = 0
    finding_id: str = ""
    evidence_refs: tuple[str, ...] = ()
    superseded_by: str = ""
    recorded_at: str = ""
    policy_fingerprint: str = ""

    def __post_init__(self) -> None:
        if self.state not in {
            STATE_VALID,
            STATE_INVALIDATED,
            STATE_SUPERSEDED,
            STATE_UNVERIFIABLE,
        }:
            raise InvalidationError(f"unknown invalidation state {self.state!r}")
        if self.reason and self.reason not in INVALIDATION_REASONS:
            raise InvalidationError(f"unknown invalidation reason {self.reason!r}")
        if self.state == STATE_VALID and self.reason:
            raise InvalidationError("a valid decision must not carry a reason")

    @property
    def trusted(self) -> bool:
        return self.state in TRUSTED_STATES

    def digest(self) -> str:
        """Deterministic identity of this decision, for idempotent recording.

        Deliberately excludes ``detail``: two evaluations of the same entry
        under the same evidence must not append a second row just because the
        explanation was worded differently.
        """
        canonical = json.dumps(
            {
                "schema_version": INVALIDATION_SCHEMA_VERSION,
                "kind": self.kind,
                "key": self.key,
                "state": self.state,
                "reason": self.reason,
                "sequence": self.sequence,
                "finding_id": self.finding_id,
                "evidence_refs": list(self.evidence_refs),
                "superseded_by": self.superseded_by,
                "policy_fingerprint": self.policy_fingerprint,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "key": self.key,
            "state": self.state,
            "reason": self.reason,
            "detail": self.detail,
            "sequence": self.sequence,
            "finding_id": self.finding_id,
            "evidence_refs": list(self.evidence_refs),
            "superseded_by": self.superseded_by,
            "recorded_at": self.recorded_at,
            "policy_fingerprint": self.policy_fingerprint,
            "digest": self.digest(),
        }


@dataclass
class InvalidationReport:
    """Every decision for one engagement, plus the view that follows from it."""

    engagement_id: str
    policy_fingerprint: str
    decisions: list[InvalidationDecision] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    inspection_complete: bool = True
    evaluated_at: str = ""
    authority_source: str = ""
    authority_fingerprint: str = ""
    #: The normalized scope used for the coverage rule. Kept in memory only:
    #: ``summary()`` deliberately does not serialize it, because the recorded
    #: authorization reference is an identity and not the authorization itself.
    authority_scope: Mapping[str, object] = field(
        default_factory=dict, repr=False, compare=False
    )

    def by_state(self, state: str) -> list[InvalidationDecision]:
        return [item for item in self.decisions if item.state == state]

    @property
    def invalidated(self) -> list[InvalidationDecision]:
        return self.by_state(STATE_INVALIDATED)

    @property
    def unverifiable(self) -> list[InvalidationDecision]:
        return self.by_state(STATE_UNVERIFIABLE)

    @property
    def superseded(self) -> list[InvalidationDecision]:
        return self.by_state(STATE_SUPERSEDED)

    @property
    def valid(self) -> list[InvalidationDecision]:
        return self.by_state(STATE_VALID)

    def untrusted_keys(self) -> set[tuple[str, str]]:
        return {
            (item.kind, item.key) for item in self.decisions if not item.trusted
        }

    def usable_memory(self, memory):
        """A filtered *copy* of the memory that contains only trusted entries.

        The stored record is never modified: invalidation is an interpretation
        of history, and deleting from the snapshot would destroy the audit trail
        that makes the decision checkable later.
        """
        from agent.continuity_memory import EngagementMemory

        view = EngagementMemory.from_dict(copy.deepcopy(memory.to_dict()))
        blocked = {
            (item.kind, item.key)
            for item in self.decisions
            if item.state not in USABLE_STATES
        }
        view.findings = [
            item
            for item in view.findings
            if (ENTRY_FINDING, entry_key(ENTRY_FINDING, item)) not in blocked
        ]
        view.active_hypotheses = [
            item
            for item in view.active_hypotheses
            if (ENTRY_HYPOTHESIS, entry_key(ENTRY_HYPOTHESIS, item)) not in blocked
        ]
        view.observations = [
            item
            for item in view.observations
            if (ENTRY_OBSERVATION, entry_key(ENTRY_OBSERVATION, item)) not in blocked
        ]
        return view

    def summary(self) -> dict:
        return {
            "engagement_id": self.engagement_id,
            "evaluated_at": self.evaluated_at,
            "inspection_complete": self.inspection_complete,
            "policy_fingerprint": self.policy_fingerprint,
            "authority_source": self.authority_source,
            "authority_fingerprint": self.authority_fingerprint,
            "counts": {
                STATE_VALID: len(self.valid),
                STATE_INVALIDATED: len(self.invalidated),
                STATE_SUPERSEDED: len(self.superseded),
                STATE_UNVERIFIABLE: len(self.unverifiable),
            },
            "problems": list(self.problems),
            "decisions": [item.to_dict() for item in self.decisions],
        }


# --- entry extraction -----------------------------------------------------


def _text(value: object) -> str:
    return str(value or "").strip()


def _unidentified_finding_key(item: Mapping[str, object]) -> str:
    parts = [
        _text(item.get("type") or item.get("title")).lower(),
        _text(item.get("endpoint")).lower(),
        _text(item.get("parameter")).lower(),
        _text(item.get("source_tool")).lower(),
    ]
    return "unidentified:" + "|".join(parts)


def entry_key(kind: str, item: Mapping[str, object]) -> str:
    """The stable identity of one memory entry.

    Mirrors ``continuity_memory._finding_key`` for findings so the invalidation
    model and the reducer cannot disagree about what "the same finding" means.
    """
    if kind == ENTRY_FINDING:
        finding_id = _text(item.get("finding_id") or item.get("id"))
        return f"id:{finding_id}" if finding_id else _unidentified_finding_key(item)
    if kind == ENTRY_HYPOTHESIS:
        return _text(item.get("hypothesis")).lower()
    if kind == ENTRY_OBSERVATION:
        return f"{_text(item.get('kind'))}:{_text(item.get('value'))}"
    raise InvalidationError(f"unknown entry kind {kind!r}")


def _entry_target(kind: str, item: Mapping[str, object]) -> tuple[str, str, int | None]:
    """The ``(host, scheme, port)`` an entry is about, or empty when none.

    Only fields that genuinely name a target are read. An endpoint, a target or
    an ``endpoint``-kind observation value names one; a parameter name does not,
    and treating it as one would invalidate memory for an unrelated change.
    """
    candidates: list[str] = []
    if kind == ENTRY_FINDING:
        candidates = [str(item.get("endpoint") or "")]
    elif kind == ENTRY_HYPOTHESIS:
        candidates = [str(item.get("endpoint") or item.get("target") or "")]
    else:
        if _text(item.get("kind")) == "endpoint":
            candidates = [_text(item.get("value"))]
    for candidate in candidates:
        target = _target_parts(candidate)
        if target[0]:
            return target
    return "", "", None


def _target_parts(value: str) -> tuple[str, str, int | None]:
    """Split a host, URL or ``host:port`` string into ``(host, scheme, port)``."""
    text = _text(value)
    if not text:
        return "", "", None
    text = text.split("?", 1)[0].split("#", 1)[0]
    scheme = ""
    if "://" in text:
        scheme, text = text.split("://", 1)
        scheme = scheme.strip().lower()
    text = text.split("/", 1)[0]
    port: int | None = None
    if text.startswith("["):  # bracketed IPv6, possibly with an explicit port
        host_part, _, remainder = text.partition("]")
        host_part = host_part.lstrip("[").strip().lower()
        remainder = remainder.strip()
        if remainder.startswith(":") and remainder[1:].isdigit():
            port = int(remainder[1:])
        return host_part, scheme, port
    if text.count(":") == 1:
        host_part, _, port_part = text.partition(":")
        if port_part.isdigit():
            text, port = host_part, int(port_part)
    return text.strip().lower().rstrip("."), scheme, port


def _hostname(value: str) -> str:
    return _target_parts(value)[0]


def _evidence_refs(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,) if value.strip() else ()
    if isinstance(value, Iterable):
        return tuple(str(item) for item in value if str(item).strip())
    return ()


def entries_from_memory(memory) -> list[MemoryEntry]:
    """Project an ``EngagementMemory`` into the entries the rules evaluate."""
    entries: list[MemoryEntry] = []
    for item in memory.findings:
        host, scheme, port = _entry_target(ENTRY_FINDING, item)
        entries.append(
            MemoryEntry(
                kind=ENTRY_FINDING,
                key=entry_key(ENTRY_FINDING, item),
                sequence=int(item.get("sequence") or 0),
                recorded_at=_text(item.get("recorded_at")),
                confirmed=bool(item.get("confirmed")),
                host=host,
                finding_id=_text(item.get("finding_id") or item.get("id")),
                scheme=scheme,
                port=port,
                evidence_refs=_evidence_refs(item.get("evidence_refs")),
                raw=item,
            )
        )
    for item in memory.active_hypotheses:
        host, scheme, port = _entry_target(ENTRY_HYPOTHESIS, item)
        entries.append(
            MemoryEntry(
                kind=ENTRY_HYPOTHESIS,
                key=entry_key(ENTRY_HYPOTHESIS, item),
                sequence=int(item.get("sequence") or 0),
                recorded_at=_text(item.get("recorded_at")),
                confirmed=False,
                host=host,
                finding_id="",
                scheme=scheme,
                port=port,
                evidence_refs=_evidence_refs(item.get("evidence")),
                raw=item,
            )
        )
    for item in memory.observations:
        host, scheme, port = _entry_target(ENTRY_OBSERVATION, item)
        entry = MemoryEntry(
            kind=ENTRY_OBSERVATION,
            key=entry_key(ENTRY_OBSERVATION, item),
            sequence=int(item.get("sequence") or 0),
            recorded_at=_text(item.get("recorded_at")),
            confirmed=False,
            host=host,
            finding_id="",
            scheme=scheme,
            port=port,
            evidence_refs=_evidence_refs(item.get("evidence_refs")),
            raw=item,
        )
        # Two entries can share a key only if the reducer merged them already;
        # per-entry decisions would then be ambiguous, so keep one.
        if any(
            existing.kind == entry.kind and existing.key == entry.key
            for existing in entries
        ):
            continue
        entries.append(entry)
    return entries


# --- authorization --------------------------------------------------------


def scope_covers_host(scope_mapping: Mapping[str, object], host: str) -> bool:
    """Whether a normalized scope covers one bare host."""
    return scope_covers_target(scope_mapping, host)


def scope_covers_target(
    scope_mapping: Mapping[str, object],
    host: str,
    *,
    scheme: str = "",
    port: int | None = None,
) -> bool:
    """Whether a normalized scope covers one target (host, optionally scheme+port).

    Uses the same typed-entry matcher the execution path uses
    (:func:`tools.scope_validator.permission_authorizes`) so "still in scope for
    memory" and "in scope for a request" cannot drift apart. An entry the parser
    cannot read is a glob; it is matched as a glob, never skipped.

    The scheme and port are passed through when the entry named them: a finding
    on ``example.com:8443`` is not covered by an origin entry for
    ``https://example.com``, and collapsing them would keep memory that was
    never authorized on that port.
    """
    if not host:
        return True
    # An IPv6 literal is only an authority when it is bracketed. Rebuilding it
    # as `2001:db8::1:8443` produces a target the parser rejects, which would
    # classify an authorized finding as no longer authorized.
    host_text = f"[{host}]" if ":" in host else host
    target_text = f"{host_text}:{port}" if port else host_text
    if scheme:
        target_text = f"{scheme}://{target_text}"
    domains = scope_mapping.get("domains") or []
    for entry in domains:
        text = _text(entry)
        if not text:
            continue
        try:
            from tools.scope_validator import (
                TargetParseError,
                parse_scope_entry,
                parse_target,
                permission_authorizes,
            )

            permission = parse_scope_entry(text)
            target = parse_target(target_text, require_http_scheme=False)
            if permission is None:
                if _glob_matches(text, host):
                    return True
                continue
            if permission_authorizes(permission, target):
                return True
        except (TargetParseError, ValueError):
            if _glob_matches(text, host):
                return True
            continue
        except Exception as exc:  # noqa: BLE001 - a parser bug is not a grant
            logger.warning("could not evaluate scope entry for memory validity: %s", exc)
            continue
    for entry in scope_mapping.get("ipRanges") or []:
        try:
            network = ipaddress.ip_network(_text(entry), strict=False)
        except ValueError:
            continue
        try:
            if ipaddress.ip_address(host) in network:
                return True
        except ValueError:
            continue
    return False


def _glob_matches(pattern: str, host: str) -> bool:
    text = pattern.strip().lower()
    if not text:
        return False
    if text.startswith("*.") and "*" not in text[2:]:
        suffix = text[1:]
        return host.endswith(suffix) and host != suffix.lstrip(".")
    if "*" in text or "?" in text:
        import fnmatch

        return fnmatch.fnmatchcase(host, text)
    return host == text.rstrip(".")


# --- timestamps -----------------------------------------------------------


def parse_instant(value: object) -> datetime | None:
    """Parse an ISO-8601 instant, or return None.

    Only timezone-aware values are accepted. A naive timestamp is ambiguous —
    the journal writes UTC and SQLite stores ``+00:00`` — and pretending a naive
    value is UTC would silently shift an expiry boundary. ``None`` makes the
    caller report the entry unverifiable instead.
    """
    text = _text(value)
    if not text:
        return None
    candidate = text.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)


# --- evaluator ------------------------------------------------------------


class MemoryInvalidator:
    """Applies one :class:`InvalidationPolicy` to one engagement's memory."""

    def __init__(self, policy: InvalidationPolicy = DEFAULT_POLICY) -> None:
        if not isinstance(policy, InvalidationPolicy):
            raise InvalidationError("policy must be an InvalidationPolicy")
        self.policy = policy

    def evaluate(
        self,
        memory,
        *,
        scope=None,
        clock: Mapping[int, str] | None = None,
        evidence: Sequence[Mapping[str, object]] | None = None,
        now: datetime | None = None,
    ) -> InvalidationReport:
        """Decide every entry. Never mutates ``memory``.

        Args:
            memory: the reconstructed ``EngagementMemory``.
            scope: ``EffectiveScope`` (or None when authorization was not
                resolved). ``None`` means the authorization rule cannot run and
                the report says so rather than assuming valid.
            clock: journal sequence → ``recorded_at``. Required for expiry; a
                missing mapping only matters when a TTL is configured.
            evidence: ``verification_results`` rows. ``None`` means the store
                could not be read — distinct from ``[]``, which means it was
                read and holds nothing.
            now: evaluation instant; defaults to ``datetime.now(UTC)``.
        """
        evaluated_at = (now or datetime.now(UTC)).astimezone(UTC)
        report = InvalidationReport(
            engagement_id=_text(getattr(memory, "engagement_id", "")),
            policy_fingerprint=self.policy.fingerprint(),
            evaluated_at=evaluated_at.isoformat(),
            authority_source=_text(getattr(scope, "source", "")),
            authority_fingerprint=_text(getattr(scope, "fingerprint", "")),
            authority_scope=dict(getattr(scope, "scope", {}) or {}),
        )

        authority = self._authority(memory, scope, report)
        index = _evidence_index(evidence, report) if evidence is not None else None
        if evidence is None and self.policy.require_evidence_for_confirmed:
            report.problems.append(
                "verification evidence was not supplied: confirmations cannot be "
                "checked, and an unchecked confirmation is not treated as valid"
            )

        for entry in entries_from_memory(memory):
            decision = self._decide(
                entry,
                authority=authority,
                clock=clock,
                index=index,
                now=evaluated_at,
                report=report,
            )
            report.decisions.append(decision)
        return report

    # -- rules ------------------------------------------------------------

    def _authority(self, memory, scope, report: InvalidationReport) -> str:
        """Classify the authorization state once, for every entry.

        Returns one of ``"authorized"``, ``"unscoped"``, ``"denied"``,
        ``"unavailable"`` or ``"unknown"``. Only ``authorized``/``unscoped`` let
        the per-entry coverage rule run.
        """
        if scope is None:
            if self.policy.check_authorization:
                report.problems.append(
                    "authorization was not resolved: memory about a target cannot "
                    "be confirmed as still authorized"
                )
            return "unknown"
        if getattr(scope, "unavailable", False):
            report.problems.append(
                f"authorization authority unavailable: {getattr(scope, 'error', '') or 'unknown error'}"
            )
            return "unavailable"
        source = _text(getattr(scope, "source", ""))
        if source == "explicit_unscoped_override":
            return "unscoped"
        if not getattr(scope, "authorized", False):
            return "denied"
        return "authorized"

    def _decide(
        self,
        entry: MemoryEntry,
        *,
        authority: str,
        clock: Mapping[int, str] | None,
        index: Mapping[str, list[Mapping[str, object]]] | None,
        now: datetime,
        report: InvalidationReport,
    ) -> InvalidationDecision:
        fingerprint = self.policy.fingerprint()

        def decision(state: str, reason: str, detail: str, **extra) -> InvalidationDecision:
            values = {
                "kind": entry.kind,
                "key": entry.key,
                "state": state,
                "reason": reason,
                "detail": detail,
                "sequence": entry.sequence,
                "finding_id": entry.finding_id,
                "evidence_refs": entry.evidence_refs,
                "recorded_at": entry.recorded_at,
                "policy_fingerprint": fingerprint,
            }
            values.update(extra)
            return InvalidationDecision(**values)

        # 1 — a bound target whose authorization is not positive.
        if (
            self.policy.check_authorization
            and entry.host
            and authority in ("denied", "unavailable", "unknown")
        ):
            reason = (
                "authorization is unavailable"
                if authority in ("unavailable", "unknown")
                else "engagement authorization is deny-all"
            )
            return decision(
                STATE_UNVERIFIABLE,
                REASON_UNVERIFIABLE,
                f"cannot establish that {entry.host} is still authorized: {reason}",
            )

        # 2 — expiry, resolved through the journal clock, never a wall-clock guess.
        ttl = self.policy.ttl_for(entry.kind)
        if ttl is not None:
            recorded_at = parse_instant(
                entry.recorded_at
                or (clock.get(entry.sequence) if clock and entry.sequence else "")
            )
            if recorded_at is None:
                return decision(
                    STATE_UNVERIFIABLE,
                    REASON_UNVERIFIABLE,
                    "recording time is missing or not a timezone-aware instant, so "
                    "expiry cannot be evaluated",
                )
            age = now - recorded_at
            if age >= ttl:
                return decision(
                    STATE_INVALIDATED,
                    REASON_EXPIRED,
                    f"recorded {recorded_at.isoformat()} and older than the "
                    f"{ttl.days}d {entry.kind} lifetime",
                )

        # 3 — the entry names a host the current authorization no longer covers.
        if (
            self.policy.check_authorization
            and entry.host
            and authority == "authorized"
            and not scope_covers_target(
                report.authority_scope,
                entry.host,
                scheme=entry.scheme,
                port=entry.port,
            )
        ):
            return decision(
                STATE_INVALIDATED,
                REASON_AUTHORIZATION_CHANGED,
                f"{entry.host} is no longer covered by the engagement's "
                "authorization",
            )

        # 4/5/6 — evidence rules, findings only.
        if entry.kind == ENTRY_FINDING:
            rows = list((index or {}).get(entry.finding_id, [])) if entry.finding_id else []
            if (
                index is None
                and self.policy.require_evidence_for_confirmed
                and entry.confirmed
            ):
                return decision(
                    STATE_UNVERIFIABLE,
                    REASON_UNVERIFIABLE,
                    "confirmation cannot be checked: verification evidence is "
                    "unavailable",
                )
            elif self.policy.require_evidence_for_confirmed:
                recorded = parse_instant(entry.recorded_at)
                clock_instant = (
                    parse_instant(clock.get(entry.sequence, ""))
                    if clock and entry.sequence
                    else None
                )
                sighting = recorded or clock_instant
                if rows and sighting is None:
                    # Evidence exists but the entry has no resolvable recording
                    # time, so "newer than this entry" cannot be established.
                    # Guessing would either invalidate on stale evidence or
                    # keep a finding that later evidence already overturned.
                    return decision(
                        STATE_UNVERIFIABLE,
                        REASON_UNVERIFIABLE,
                        "verification evidence exists but this entry has no "
                        "recording time, so precedence cannot be established",
                    )

                disproof = _latest_status(
                    rows, DISPROVING_PROOF_STATUSES, at_or_after=sighting
                )
                if disproof is not None:
                    return decision(
                        STATE_INVALIDATED,
                        REASON_DISPROVED,
                        f"a later authoritative attempt ({_attempt_id(disproof)}, "
                        f"verifier {_text(disproof.get('verifier_id')) or 'unnamed'}) "
                        "could not reproduce this finding",
                        evidence_refs=_evidence_refs(disproof.get("evidence_refs"))
                        or entry.evidence_refs,
                        superseded_by=_attempt_id(disproof),
                    )

                newer = _latest_status(
                    rows, SUPERSEDING_PROOF_STATUSES, after=sighting
                )
                recorded_status = _text(entry.raw.get("proof_status")).lower()
                if newer is not None and _text(newer.get("proof_status")).lower() != recorded_status:
                    # Supersession is about a *changed* claim. A newer attempt
                    # that reaches the same conclusion is the entry's own
                    # evidence arriving late, not a replacement: treating that
                    # as supersession would mark every confirmed finding stale
                    # the moment it was re-verified.
                    return decision(
                        STATE_SUPERSEDED,
                        REASON_SUPERSEDED,
                        f"this entry's own evidence ({recorded_status or 'none recorded'}) "
                        f"was replaced by a newer attempt ({_attempt_id(newer)}, "
                        f"verifier {_text(newer.get('verifier_id')) or 'unnamed'}); "
                        "read the verification record, not this entry",
                        evidence_refs=_evidence_refs(newer.get("evidence_refs"))
                        or entry.evidence_refs,
                        superseded_by=_attempt_id(newer),
                    )

                if entry.confirmed and not rows:
                    return decision(
                        STATE_INVALIDATED,
                        REASON_EVIDENCE_MISSING,
                        "entry claims confirmation but no verification record "
                        "exists for this finding",
                    )

        # 7 — nothing contradicted it and nothing established that it cannot be
        # trusted.
        return decision(STATE_VALID, "", "no expiry, contradiction or supersession applies")


# --- evidence helpers -----------------------------------------------------


def _attempt_id(row: Mapping[str, object]) -> str:
    for name in ("id", "attempt_id", "verification_id"):
        value = _text(row.get(name))
        if value:
            return value
    return ""


def _evidence_index(
    rows: Sequence[Mapping[str, object]], report: InvalidationReport
) -> dict[str, list[Mapping[str, object]]]:
    """Group verification attempts by finding id, newest last.

    Only rows that can actually testify are indexed: a row with no proof status
    or no verifier identity cannot disprove or supersede anything, and a row
    recorded as incomplete cannot either.
    """
    index: dict[str, list[Mapping[str, object]]] = {}
    skipped = 0
    for row in rows:
        finding_id = _text(row.get("finding_id"))
        status = _text(row.get("proof_status"))
        verifier = _text(row.get("verifier_id"))
        completed = row.get("completed")
        # Only an explicit True testifies. A missing completion flag is not a
        # completed attempt, and accepting it would let an interrupted
        # verification invalidate or supersede recorded memory.
        if not finding_id or not status or not verifier or completed is not True:
            skipped += 1
            continue
        index.setdefault(finding_id, []).append(row)
    for items in index.values():
        items.sort(key=lambda item: _text(item.get("created_at")))
    if skipped:
        report.problems.append(
            f"{skipped} verification row(s) carried no finding id, proof status, "
            "verifier identity or were recorded incomplete; they were not treated "
            "as evidence"
        )
    return index


def _latest_status(
    rows: Sequence[Mapping[str, object]],
    statuses: frozenset[str],
    *,
    at_or_after: datetime | None = None,
    after: datetime | None = None,
) -> Mapping[str, object] | None:
    """Newest row in ``statuses`` satisfying the time relation, or None."""
    best: Mapping[str, object] | None = None
    best_at: datetime | None = None
    for row in rows:
        if _text(row.get("proof_status")) not in statuses:
            continue
        created = parse_instant(row.get("created_at"))
        if at_or_after is not None and (created is None or created < at_or_after):
            continue
        if after is not None and (created is None or created <= after):
            continue
        if best_at is None or (created is not None and created >= best_at):
            best, best_at = row, created
    return best

