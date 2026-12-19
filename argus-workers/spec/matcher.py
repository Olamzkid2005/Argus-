"""Prerequisite-aware matching of stored experiences against the current case.

Two stages, deliberately not one score:

1. **Hard filters.** A record that fails any of them is excluded, not ranked
   low. A high similarity can never compensate for an incompatible environment
   or a missing prerequisite, so the filters run first and their verdicts are
   reported with a reason an operator can read.
2. **Ranking.** Only survivors are scored, on evidence-backed signals:
   objective overlap, environment overlap, the number of independent verified
   environments, recency, and the stored applicability confidence.

The output is a :class:`RecallMatch` per candidate that keeps the verdict, the
reasons and the query terms, so the recall packet can explain *why* a procedure
was recalled and what differs from the current environment.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime

from spec.models import EnvironmentProfile, ExperienceRecord

#: Words that carry no matching signal in an objective description.
_STOP_WORDS = frozenset(
    {
        "a", "an", "and", "the", "to", "of", "for", "in", "on", "with", "via",
        "by", "from", "into", "against", "using", "use", "target", "host",
        "server", "service", "test", "testing", "check", "attempt", "try",
        "find", "discover", "identify",
    }
)


def _terms(text: str) -> set[str]:
    tokens = re.findall(r"[a-z0-9][a-z0-9._-]*", str(text or "").lower())
    return {token for token in tokens if token not in _STOP_WORDS and len(token) > 1}


@dataclass
class RecallQuery:
    """What the agent is trying to do right now, and where."""

    objective: str = ""
    category: str = ""
    environment: EnvironmentProfile | None = None
    #: Tools this engagement can actually run. Empty means "not declared", which
    #: does not filter; a non-empty list is a real constraint.
    available_tools: list[str] = field(default_factory=list)
    #: Method categories the engagement policy prohibits, read from the
    #: already-resolved policy. SPEC never re-decides authorization: this is a
    #: read-only input so a recalled procedure cannot even be *recommended* when
    #: the current engagement forbids its method.
    prohibited_methods: tuple[str, ...] = ()
    limit: int = 3
    now: datetime | None = None


@dataclass
class RecallMatch:
    """One candidate with its verdict and the reasoning behind it."""

    record: ExperienceRecord
    applicable: bool
    score: float
    exclusion_reasons: list[str] = field(default_factory=list)
    compatibility: list[str] = field(default_factory=list)
    differences: list[str] = field(default_factory=list)
    #: Freshness of the record's verification (kept apart from environment
    #: compatibility, which is about the current target, not the record's age).
    freshness: str = ""

    def to_dict(self) -> dict:
        return {
            "experience_id": self.record.experience_id,
            "category": self.record.category,
            "objective": self.record.objective,
            "applicable": self.applicable,
            "score": round(self.score, 4),
            "state": self.record.state,
            "exclusion_reasons": list(self.exclusion_reasons),
            "compatibility": list(self.compatibility),
            "differences": list(self.differences),
            "freshness": self.freshness,
            "verified_environment_count": self.record.verified_environment_count,
            "evidence_refs": list(self.record.evidence_refs),
        }


def _declared(value: str) -> bool:
    return bool(str(value or "").strip())


def _environment_verdicts(
    stored: EnvironmentProfile, current: EnvironmentProfile
) -> tuple[list[str], list[str], list[str]]:
    """Compare two profiles.

    Returns ``(exclusions, compatibility, differences)``.

    * A stored platform/OS/service that is set and differs from a *declared*
      current value is an incompatibility (hard filter).
    * A stored required privilege the current access level does not name is an
      exclusion.
    * A stored property the current environment does not declare is a
      *difference* to report, not a match and not an exclusion: unknown is
      unknown.
    """
    exclusions: list[str] = []
    compatibility: list[str] = []
    differences: list[str] = []

    for label, stored_value, current_value in (
        ("platform", stored.platform, current.platform),
        ("operating system", stored.operating_system, current.operating_system),
        ("service", stored.service, current.service),
    ):
        stored_text = str(stored_value or "").strip().lower()
        current_text = str(current_value or "").strip().lower()
        if not stored_text:
            continue
        if not current_text:
            differences.append(f"the current environment does not declare its {label}")
            continue
        if stored_text != current_text and stored_text not in current_text and current_text not in stored_text:
            exclusions.append(
                f"the experience was verified on {label} {stored_text!r}, "
                f"not {current_text!r}"
            )
            continue
        compatibility.append(f"{label} matches ({current_text})")

    stored_version = str(stored.service_version or "").strip().lower()
    current_version = str(current.service_version or "").strip().lower()
    if stored_version:
        if not current_version:
            differences.append("the current service version is unknown")
        elif stored_version == current_version:
            compatibility.append(f"service version matches ({current_version})")
        else:
            exclusions.append(
                f"the experience was verified on version {stored_version!r}, "
                f"not {current_version!r}"
            )

    current_privileges = {p.strip().lower() for p in current.privileges if p}
    current_access = str(current.initial_access or "").strip().lower()
    if current_access:
        current_privileges.add(current_access)
    for privilege in stored.privileges:
        wanted = str(privilege or "").strip().lower()
        if not wanted:
            continue
        if not current_privileges:
            differences.append(
                f"the experience required {wanted!r}; the current access level is unknown"
            )
        elif wanted not in current_privileges:
            exclusions.append(f"required privilege {wanted!r} is not available")
        else:
            compatibility.append(f"privilege available ({wanted})")

    stored_tools = {t.strip().lower() for t in stored.available_tools if t}
    current_tools = {t.strip().lower() for t in current.available_tools if t}
    if stored_tools and current_tools:
        missing = stored_tools - current_tools
        if missing:
            exclusions.append(
                "required tool(s) unavailable: " + ", ".join(sorted(missing))
            )
        else:
            compatibility.append("all required tools are available")

    # Essential prerequisites are hard constraints. A prerequisite the current
    # environment cannot confirm is not a match: unknown is not satisfied.
    current_facts = {
        str(item).strip().lower()
        for item in (
            *current.prerequisites,
            *current.configuration_assumptions,
            current.initial_access,
            *current.privileges,
        )
        if str(item or "").strip()
    }
    for prerequisite in stored.prerequisites:
        wanted = str(prerequisite or "").strip()
        if not wanted:
            continue
        if not current_facts:
            exclusions.append(
                f"essential prerequisite {wanted!r} cannot be confirmed: the "
                "current environment declares nothing about it"
            )
        elif wanted.lower() in current_facts:
            compatibility.append(f"prerequisite satisfied ({wanted})")
        else:
            exclusions.append(f"essential prerequisite {wanted!r} is not satisfied")

    # Stored configuration assumptions are only constraints when they are
    # explicitly essential. A descriptive note ("the app used an ORM") must not
    # become an authorization or exclusion rule; it is reported as a difference
    # for the operator. An essential one ("required:debug mode enabled") is a
    # hard requirement, exactly like a prerequisite.
    for assumption in stored.configuration_assumptions:
        raw = str(assumption or "").strip()
        if not raw:
            continue
        lowered = raw.lower()
        essential = lowered.startswith(("required:", "essential:", "must:"))
        wanted = lowered.split(":", 1)[1].strip() if essential else lowered
        if not wanted:
            continue
        if not essential:
            differences.append(
                f"the experience recorded a configuration note: {raw!r}"
            )
            continue
        if wanted in current_facts:
            compatibility.append(f"configuration assumption satisfied ({wanted})")
        elif current_facts:
            exclusions.append(
                f"essential configuration assumption {wanted!r} is not satisfied"
            )
        else:
            differences.append(
                f"essential configuration assumption {wanted!r} is unknown in "
                "the current environment"
            )

    return exclusions, compatibility, differences


#: Same mapping the engagement policy applies to a tool: authored registry
#: phases and exploit categories, grouped into policy method categories. Kept
#: here as a read of the registry, never as a second policy implementation.
def method_categories_for_tools(tools: list[str]) -> set[str]:
    """Method categories the registry records for *tools*.

    An unknown tool contributes nothing: an unmapped tool is not evidence that
    it is permitted, but neither is it evidence that it is prohibited, and this
    filter is supplementary to the execution gate, which stays authoritative.
    """
    try:
        from runtime.engagement_policy import (
            _CATEGORY_EXPLOIT_SIGNALS,
            _CATEGORY_PHASES,
        )
        from tool_definitions import TOOLS
    except Exception:  # noqa: BLE001 - no registry means no extra filtering
        return set()

    found: set[str] = set()
    for tool in tools:
        definition = TOOLS.get(tool)
        if definition is None:
            continue
        phases = {str(p) for p in (getattr(definition, "phases", None) or ())}
        exploit = {
            str(c) for c in (getattr(definition, "exploit_categories", None) or ())
        }
        found |= {
            category
            for category, category_phases in _CATEGORY_PHASES.items()
            if phases & category_phases
        }
        found |= {
            category
            for category, signals in _CATEGORY_EXPLOIT_SIGNALS.items()
            if exploit & signals
        }
    return found


def match_experience(
    record: ExperienceRecord,
    query: RecallQuery,
) -> RecallMatch:
    """Filter and rank one candidate against the query."""
    exclusions: list[str] = []
    compatibility: list[str] = []
    differences: list[str] = []
    freshness: str = ""

    if record.is_diagnostic:
        exclusions.append("diagnostic history is never offered as a reusable baseline")
    if not record.is_reusable:
        exclusions.append(
            f"the experience is {record.state!r}, not a verified reusable procedure"
        )
    else:
        # Age is a hard filter, not a ranking nudge: an expired verification
        # must never be presented as currently verified and reusable.
        fresh, freshness_reason = record.is_fresh(query.now)
        freshness = freshness_reason if fresh else ""
        if not fresh:
            exclusions.append(f"stale verification: {freshness_reason}")
    if record.superseded_by:
        differences.append(
            f"a newer verified variant exists ({record.superseded_by})"
        )
    if query.category and record.category and record.category != query.category:
        exclusions.append(
            f"category differs: stored {record.category!r}, current {query.category!r}"
        )

    if query.environment is not None:
        env_exclusions, env_compatibility, env_differences = _environment_verdicts(
            record.environment, query.environment
        )
        exclusions.extend(env_exclusions)
        compatibility.extend(env_compatibility)
        differences.extend(env_differences)

    if query.available_tools:
        available = {t.strip().lower() for t in query.available_tools}
        needed = {t.strip().lower() for t in record.tool_sequence if t}
        missing = needed - available
        if missing:
            exclusions.append(
                "the experience used tool(s) this engagement cannot run: "
                + ", ".join(sorted(missing))
            )

    if query.prohibited_methods:
        # Map the procedure's tools to the policy's method categories through
        # the same registry metadata the engagement policy uses. Comparing a
        # raw tool name or SPEC category against a method category would match
        # unrelated strings.
        methods = method_categories_for_tools(record.tool_sequence)
        prohibited = {m.strip().lower() for m in query.prohibited_methods}
        blocked = sorted(methods & prohibited)
        if blocked:
            exclusions.append(
                "the current engagement policy prohibits "
                + ", ".join(blocked)
                + " testing"
            )

    # ── ranking ────────────────────────────────────────────────────────
    query_terms = _terms(query.objective) | _terms(query.category)
    record_terms = (
        _terms(record.objective)
        | _terms(record.category)
        | {t.lower() for t in record.tool_sequence if t}
    )
    overlap = (
        len(query_terms & record_terms) / len(query_terms) if query_terms else 0.0
    )

    now = query.now or datetime.now(UTC)
    recency = 0.5
    last = record.reusability.last_verified_at or record.verified_at
    if last:
        try:
            verified = datetime.fromisoformat(str(last).replace("Z", "+00:00"))
            if verified.tzinfo is None:
                verified = verified.replace(tzinfo=UTC)
            age_days = max(0.0, (now - verified).total_seconds() / 86400.0)
            window = max(1, int(record.reusability.revalidation_days or 180))
            recency = max(0.0, min(1.0, 1.0 - age_days / window))
        except ValueError:
            recency = 0.3

    environments = min(1.0, record.verified_environment_count / 3.0)
    applicability = max(0.0, min(1.0, float(record.reusability.applicability_confidence)))
    compatibility_bonus = min(1.0, len(compatibility) / 3.0)

    score = (
        0.35 * overlap
        + 0.20 * environments
        + 0.15 * recency
        + 0.15 * applicability
        + 0.15 * compatibility_bonus
    )
    if record.superseded_by:
        # A procedure with a newer verified variant stays recallable (it is
        # still valid knowledge) but ranks behind its successor, so a bounded
        # shortlist shows the improved version rather than three old ones.
        score *= 0.7
    if differences and not compatibility:
        # Everything about the environment is unknown, not matched: the entry
        # may still be shown, but never at the confidence of a confirmed match.
        score = min(score, 0.4)
    if exclusions:
        # Never outrank an applicable record, never becomes applicable.
        score = min(score, 0.25)

    return RecallMatch(
        record=record,
        applicable=not exclusions,
        score=score,
        exclusion_reasons=exclusions,
        compatibility=compatibility,
        differences=differences,
        freshness=freshness,
    )


def environment_verdicts(
    stored: EnvironmentProfile, current: EnvironmentProfile
) -> tuple[list[str], list[str], list[str]]:
    """Public wrapper over the one environment-compatibility implementation.

    Incremental Intelligence reuses SPEC's prerequisite-aware environment
    verdicts instead of maintaining a second compatibility rule set.
    """
    return _environment_verdicts(stored, current)


def objective_terms(text: str) -> set[str]:
    """Public wrapper over the canonical objective tokenizer."""
    return _terms(text)


def rank_experiences(
    records: list[ExperienceRecord],
    query: RecallQuery,
) -> list[RecallMatch]:
    """Match every candidate and return applicable matches first, best first."""
    matches = [match_experience(record, query) for record in records]
    matches.sort(
        key=lambda m: (
            1 if m.applicable else 0,
            m.score,
            m.record.verified_environment_count,
            # On an exact tie prefer the canonical parent over its recorded
            # instance/variant, so recall is independent of storage page order.
            1 if not m.record.variant_of else 0,
            # Final deterministic tiebreak independent of storage/input order.
            m.record.experience_id,
        ),
        reverse=True,
    )
    return matches
