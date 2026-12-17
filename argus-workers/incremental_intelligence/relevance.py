"""Context-aware relevance for Incremental Intelligence.

A high technology-name similarity can never compensate for an incompatible
environment or a materially different context. The evaluator therefore uses:

1. **Hard gates**: lifecycle/verification state, category, objective overlap,
   environment/prerequisite compatibility (reusing SPEC's matcher), required
   tools, engagement-policy prohibited methods, architecture/control/condition
   conflicts, and a requirement that *context beyond a technology name* is
   confirmed.
2. **Ranking**: only surviving verified angles are scored deterministically.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

from incremental_intelligence.models import (
    KIND_INEFFECTIVE_APPROACH,
    KIND_VERIFIED_ANGLE,
    STATE_CURRENT,
    VERIFICATION_DIAGNOSTIC,
    VERIFICATION_VERIFIED,
    ContextProfile,
    IntelligenceRecord,
)
from spec.matcher import (
    environment_verdicts,
    method_categories_for_tools,
    objective_terms,
)
from spec.models import EnvironmentProfile

_DEFAULT_WINDOW_DAYS = 180


@dataclass
class CandidateEvaluation:
    record: IntelligenceRecord
    applicable: bool = False
    score: float = 0.0
    exclusions: list[str] = field(default_factory=list)
    matched_context: list[str] = field(default_factory=list)
    differences: list[str] = field(default_factory=list)
    freshness: str = ""
    role: str = ""  # "recommendation" | "avoid" | ""


def _norm_list(values: list[str]) -> list[str]:
    return [str(item).strip().lower() for item in values if str(item or "").strip()]


def _overlap(a: list[str], b: list[str]) -> list[str]:
    left = set(_norm_list(a))
    right = set(_norm_list(b))
    return sorted(left & right)


def _ratio(overlap: int, denominator: int) -> float:
    if denominator <= 0:
        return 0.0
    return max(0.0, min(1.0, overlap / denominator))


def _parse_instant(value: str) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def _environment_meaningful_match(entry: str) -> bool:
    """Compatibility evidence beyond a bare service/technology name."""
    lowered = entry.lower()
    if lowered.startswith("service matches"):
        return False
    return lowered.startswith(
        (
            "platform matches",
            "operating system matches",
            "service version matches",
            "privilege available",
            "prerequisite satisfied",
            "configuration assumption satisfied",
        )
    )
    # Tool availability is an operational prerequisite, not evidence that two
    # target environments or architectures are similar.


def _recency(record: IntelligenceRecord, now: datetime) -> float:
    raw = record.authoritative_verified_at() or record.created_at
    parsed = _parse_instant(raw)
    if parsed is None:
        return 0.2
    age_days = max(0.0, (now - parsed).total_seconds() / 86400.0)
    return max(0.0, min(1.0, 1.0 - age_days / _DEFAULT_WINDOW_DAYS))


def _condition_matches(stored: list[str], context: ContextProfile) -> tuple[bool, str, bool]:
    """Compare stored environmental conditions with current context facts.

    Returns ``(matched, evidence, current_declared)``.
    """
    stored_items = _norm_list(stored)
    if not stored_items:
        return False, "", False
    facts: list[str] = list(_norm_list(context.conditions))
    for env in context.environment_profiles():
        facts.extend(_norm_list(env.prerequisites))
        facts.extend(_norm_list(env.configuration_assumptions))
        facts.extend(_norm_list(env.privileges))
        if env.initial_access:
            facts.append(env.initial_access.strip().lower())
    declared = bool(facts)
    if not declared:
        return False, "", False
    for wanted in stored_items:
        for fact in facts:
            if wanted == fact or wanted in fact or fact in wanted:
                return True, wanted, True
    return False, stored_items[0], True


def _profile_completeness(profile: EnvironmentProfile) -> int:
    """How many independent facts a current environment profile declares."""
    score = sum(
        1
        for value in (
            profile.platform,
            profile.operating_system,
            profile.service,
            profile.service_version,
            profile.initial_access,
        )
        if str(value or "").strip()
    )
    score += len(profile.privileges) + len(profile.prerequisites)
    score += len(profile.configuration_assumptions)
    score += len(profile.limitations) + len(profile.available_tools)
    return score


def _environment_assessment(
    record: IntelligenceRecord, context: ContextProfile
) -> tuple[list[str], list[str], list[str], bool]:
    """Evaluate all verified environment variants against the current context."""
    stored_profiles = record.applicability.environment_profiles()
    current_profiles = context.environment_profiles()
    # Pick the most complete current profile deterministically instead of
    # whichever entry happened to be appended first (explicit context and
    # engagement metadata may both contribute partial profiles).
    current = (
        max(current_profiles, key=_profile_completeness)
        if current_profiles
        else EnvironmentProfile()
    )
    if not stored_profiles:
        return [], [], [], False
    best: tuple[int, int, list[str], list[str], list[str]] | None = None
    for stored in stored_profiles:
        exclusions, compatibility, differences = environment_verdicts(stored, current)
        rank = (-len(exclusions), len(compatibility))
        if best is None or rank > (best[0], best[1]):
            best = (rank[0], rank[1], exclusions, compatibility, differences)
    if best is None:
        return [], [], [], False
    _neg, _compat_count, exclusions, compatibility, differences = best
    if exclusions:
        return list(exclusions), [], list(differences), False
    beyond_tech = any(_environment_meaningful_match(item) for item in compatibility)
    return [], list(compatibility), list(differences), beyond_tech


def _lifecycle_gate(
    record: IntelligenceRecord, now: datetime
) -> tuple[list[str], str]:
    exclusions: list[str] = []
    freshness = ""
    if record.kind == KIND_INEFFECTIVE_APPROACH:
        if record.state != STATE_CURRENT:
            exclusions.append(
                f"diagnostic intelligence is {record.state!r}; not current"
            )
        if record.verification_status != VERIFICATION_DIAGNOSTIC:
            exclusions.append(
                "ineffective-approach intelligence must remain an unverified "
                "diagnostic; it is not verified knowledge"
            )
        return exclusions, freshness

    if record.kind != KIND_VERIFIED_ANGLE:
        return ["unsupported intelligence kind"], freshness
    if record.state != STATE_CURRENT:
        exclusions.append(
            f"intelligence is {record.state!r}, not current verified knowledge"
        )
    if record.verification_status != VERIFICATION_VERIFIED:
        exclusions.append(
            "intelligence is not verified; unverified knowledge is never recommended"
        )
    if not record.has_verified_provenance:
        exclusions.append(
            "intelligence lacks complete verified provenance or supporting "
            "evidence references"
        )
    if not exclusions:
        fresh, reason = record.is_fresh(now)
        freshness = reason
        if not fresh:
            exclusions.append(f"stale knowledge: {reason}")
    return exclusions, freshness


def evaluate_record(
    record: IntelligenceRecord,
    *,
    context: ContextProfile,
    objective: str = "",
    category: str = "",
    available_tools: list[str] | None = None,
    prohibited_methods: tuple[str, ...] | list[str] = (),
    now: datetime | None = None,
) -> CandidateEvaluation:
    """Decide applicability and score one intelligence record."""
    moment = now or datetime.now(UTC)
    exclusions, freshness = _lifecycle_gate(record, moment)
    matched: list[str] = []
    differences: list[str] = []
    beyond_tech: list[str] = []

    # ── category and objective relevance ─────────────────────────────
    query_category = str(category or "").strip().lower()
    stored_category = str(record.category or "").strip().lower()
    if query_category and stored_category and query_category != stored_category:
        exclusions.append(
            f"category differs: stored {stored_category!r}, current {query_category!r}"
        )

    query_terms = objective_terms(objective) | objective_terms(category)
    record_terms = (
        objective_terms(record.objective)
        | objective_terms(record.category)
        | {tool.lower() for tool in record.tool_sequence if tool}
    )
    objective_overlap = _ratio(
        len(query_terms & record_terms), len(query_terms) if query_terms else 0
    )
    if str(objective or "").strip() and query_terms and not (query_terms & record_terms):
        exclusions.append("objective does not overlap with the current objective")

    # ── environment variants (reuses SPEC compatibility) ─────────────
    env_exclusions, env_compat, env_diffs, env_meaningful = _environment_assessment(
        record, context
    )
    exclusions.extend(env_exclusions)
    matched.extend(env_compat)
    differences.extend(env_diffs)
    if env_meaningful:
        beyond_tech.append("environment prerequisites and declared environment")

    # ── technologies ─────────────────────────────────────────────────
    stored_tech = record.applicability.technologies
    current_tech = context.technologies
    tech_overlap = _overlap(stored_tech, current_tech)
    if stored_tech and current_tech:
        if tech_overlap:
            matched.append("technology: " + ", ".join(tech_overlap[:4]))
        else:
            exclusions.append(
                "technology context differs: no engaged technology overlaps"
            )
    elif stored_tech and not current_tech:
        differences.append("the current engagement does not declare its technologies")
    elif current_tech and not stored_tech:
        differences.append("the intelligence record declares no technology context")

    # ── architecture ─────────────────────────────────────────────────
    arch_overlap = _overlap(
        record.applicability.architecture, context.architecture
    )
    if record.applicability.architecture and context.architecture:
        if arch_overlap:
            matched.append("architecture: " + ", ".join(arch_overlap[:4]))
            beyond_tech.append("architecture")
        else:
            exclusions.append(
                "architecture context differs: "
                f"stored {record.applicability.architecture[:3]} vs current "
                f"{context.architecture[:3]}"
            )
    elif record.applicability.architecture and not context.architecture:
        differences.append("the current engagement does not declare its architecture")

    # ── vulnerability classes (positive/soft: findings differ by engagement)
    vuln_stored = list(record.applicability.vulnerability_classes)
    if record.category:
        vuln_stored.append(record.category)
    vuln_current = list(context.vulnerability_classes)
    if category:
        vuln_current.append(category)
    vuln_overlap = _overlap(vuln_stored, vuln_current)
    if vuln_overlap:
        matched.append("vulnerability class: " + ", ".join(vuln_overlap[:4]))
        beyond_tech.append("vulnerability class")
    elif vuln_stored and vuln_current:
        differences.append("declared vulnerability classes differ")

    # ── security controls ────────────────────────────────────────────
    control_overlap = _overlap(
        record.applicability.security_controls, context.security_controls
    )
    if record.applicability.security_controls and context.security_controls:
        if control_overlap:
            matched.append("security control: " + ", ".join(control_overlap[:4]))
            beyond_tech.append("security control")
        else:
            exclusions.append(
                "security control context differs: stored "
                f"{record.applicability.security_controls[:3]} vs current "
                f"{context.security_controls[:3]}"
            )
    elif (
        record.applicability.security_controls
        and not context.security_controls
    ):
        differences.append(
            "the current engagement does not declare its security controls"
        )

    # ── environmental conditions ─────────────────────────────────────
    condition_match, condition_value, current_declared = _condition_matches(
        record.applicability.conditions, context
    )
    if record.applicability.conditions:
        if condition_match:
            matched.append(f"condition: {condition_value}")
            beyond_tech.append("environmental condition")
        elif current_declared:
            exclusions.append(
                "environmental conditions differ: required condition "
                f"{condition_value!r} is not present in the current engagement"
            )
        else:
            differences.append(
                "the current engagement does not declare its environmental conditions"
            )

    # ── infrastructure / asset relationships (soft supporting context) ─
    infra_overlap = _overlap(
        record.applicability.infrastructure, context.infrastructure
    )
    if infra_overlap:
        matched.append("infrastructure: " + ", ".join(infra_overlap[:4]))
        beyond_tech.append("infrastructure")
    elif record.applicability.infrastructure and context.infrastructure:
        differences.append("declared infrastructure differs")
    relation_overlap = _overlap(
        record.applicability.asset_relationships, context.asset_relationships
    )
    if relation_overlap:
        matched.append("asset relationship: " + ", ".join(relation_overlap[:4]))
        beyond_tech.append("asset relationship")
    elif record.applicability.asset_relationships and context.asset_relationships:
        differences.append("declared asset relationships differ")

    # ── tools and policy restrictions (read-only gates) ───────────────
    if available_tools:
        available = {str(tool).strip().lower() for tool in available_tools if tool}
        needed = {str(tool).strip().lower() for tool in record.tool_sequence if tool}
        missing = sorted(needed - available)
        if missing:
            exclusions.append(
                "the procedure uses tool(s) this engagement cannot run: "
                + ", ".join(missing)
            )
    if prohibited_methods:
        methods = method_categories_for_tools(record.tool_sequence)
        blocked = sorted(
            methods & {str(m).strip().lower() for m in prohibited_methods if m}
        )
        if blocked:
            exclusions.append(
                "the current engagement policy prohibits testing: "
                + ", ".join(blocked)
            )

    # ── context beyond a technology name must be confirmed ────────────
    if not beyond_tech:
        if tech_overlap:
            exclusions.append(
                "technology name alone is not enough context: no architecture, "
                "environment, control, condition or vulnerability class matched"
            )
        else:
            exclusions.append(
                "no contextual similarity confirmed (environment, architecture, "
                "security controls, conditions or vulnerability class)"
            )

    # ── deterministic ranking ──────────────────────────────────────────
    confidence = max(0.0, min(1.0, float(record.confidence)))
    recency = _recency(record, moment)
    tech_score = (
        _ratio(len(tech_overlap), len(_norm_list(stored_tech)))
        if stored_tech and current_tech
        else 0.0
    )
    env_score = min(1.0, len(env_compat) / 3.0)
    arch_score = (
        _ratio(len(arch_overlap), len(_norm_list(record.applicability.architecture)))
        if record.applicability.architecture and context.architecture
        else 0.0
    )
    vuln_score = (
        _ratio(len(vuln_overlap), len(_norm_list(vuln_stored))) if vuln_overlap else 0.0
    )
    control_score = (
        _ratio(
            len(control_overlap),
            len(_norm_list(record.applicability.security_controls)),
        )
        if control_overlap
        else 0.0
    )
    condition_score = 1.0 if condition_match else 0.0
    structural_score = _ratio(
        len(infra_overlap) + len(relation_overlap),
        max(
            1,
            len(record.applicability.infrastructure)
            + len(record.applicability.asset_relationships),
        ),
    ) if (infra_overlap or relation_overlap) else 0.0

    score = (
        0.25 * objective_overlap
        + 0.12 * tech_score
        + 0.18 * env_score
        + 0.10 * arch_score
        + 0.10 * vuln_score
        + 0.05 * control_score
        + 0.05 * condition_score
        + 0.05 * structural_score
        + 0.05 * confidence
        + 0.05 * recency
    )
    if exclusions:
        score = min(score, 0.25)
    applicable = not exclusions
    role = ""
    if applicable:
        role = "avoid" if record.kind == KIND_INEFFECTIVE_APPROACH else "recommendation"
    return CandidateEvaluation(
        record=record,
        applicable=applicable,
        score=round(max(0.0, min(1.0, score)), 6),
        exclusions=exclusions,
        matched_context=matched,
        differences=differences,
        freshness=freshness,
        role=role,
    )


__all__ = ["CandidateEvaluation", "evaluate_record"]
