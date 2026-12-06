"""Stage-scoped context selection for the ReAct continuity packet.

Phase 7, part A: *each stage sees only the context it needs*.

The continuity packet built by :mod:`agent.continuity_context` is assembled from
one durable journal per engagement. Before this module existed the same full
packet was rendered for every phase, which meant a reconnaissance decision was
told about findings that cannot exist yet and a reporting decision was told about
hypotheses it must not act on.

Two rules keep the narrowing safe:

**Narrowing is a whitelist of optional sections, never of recovery state.**
Unfinished actions, the intended next action, the rules block and the header are
mandatory in every stage: they are exactly the state that decides what it is safe
to do next. A stage that dropped them would look complete while hiding an
unresolved execution.

**Unknown phases are rejected, not widened.** A phase this module does not
recognise raises :class:`UnknownContextPhase`. The previous fallback — the full
engagement packet plus a warning — was the wrong answer for a least-privilege
boundary: a malformed or unforeseen phase identifier received every section the
packet can contain (findings, endpoints, hypotheses, history), which is exactly
the data a caller with an unrecognised phase has no demonstrated need for. A
caller that must still make a decision for an unrecognised phase has one
explicit, bounded option: :data:`FALLBACK_STAGE`, which renders *only* the
mandatory recovery state (unfinished actions, intended next action) plus the
engagement's identity header and the rules. It never carries findings,
endpoints, hypotheses, completed work or history. Rejection is the default;
the bounded fallback is requested by name, never granted implicitly.

The distinction between temporary execution context and durable, evidence-gated
memory is unchanged: this module selects *sections of the reconstructed journal
packet* only. It never reads or promotes evidence-backed memory, and it never
influences authorization.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

logger = logging.getLogger(__name__)

#: Canonical stage names. A stage is the *kind of decision* being made, which is
#: not always the phase name (``scanning`` and ``exploitation`` are both
#: analysis-stage decisions from the packet's point of view).
STAGES: tuple[str, ...] = (
    "recon",
    "analysis",
    "validation",
    "reporting",
    "recovery",
    "fallback",
)

#: The bounded render for a phase this module does not recognise. It is not a
#: decision stage: it exists so a caller that cannot reject the decision still
#: gets recovery state without the rest of the engagement's context.
FALLBACK_STAGE = "fallback"

#: Section titles the packet can contain. Kept as strings because the packet is
#: a rendered text block: a stage profile names the sections it may see.
SECTION_UNFINISHED = "UNFINISHED ACTIONS"
SECTION_INTENDED = "NEXT INTENDED ACTION"
SECTION_PAUSED = "PAUSED"
SECTION_CONFIRMED = "CONFIRMED FINDINGS"
SECTION_UNVERIFIED = "REPORTED FINDINGS (NOT YET VERIFIED)"
SECTION_HYPOTHESES = "ACTIVE HYPOTHESES"
SECTION_FAILED = "FAILED APPROACHES"
SECTION_ENDPOINTS = "DISCOVERED ENDPOINTS"
SECTION_COMPLETED = "COMPLETED WORK"
SECTION_COMPACTED = "COMPACTED HISTORY"
SECTION_RECENT = "RECENT EVENTS"
SECTION_BUDGET = "BUDGET"

#: Sections that are never removed by stage selection. Recovery state and the
#: rules are mandatory in every packet, whatever the stage asks for.
MANDATORY_SECTIONS: frozenset[str] = frozenset(
    {SECTION_UNFINISHED, SECTION_INTENDED}
)

ALL_SECTIONS: frozenset[str] = frozenset(
    {
        SECTION_UNFINISHED,
        SECTION_INTENDED,
        SECTION_PAUSED,
        SECTION_CONFIRMED,
        SECTION_UNVERIFIED,
        SECTION_HYPOTHESES,
        SECTION_FAILED,
        SECTION_ENDPOINTS,
        SECTION_COMPLETED,
        SECTION_COMPACTED,
        SECTION_RECENT,
        SECTION_BUDGET,
    }
)

#: Agent phase names mapped to the stage that decides what a decision needs.
#: Deliberately explicit: adding a phase without deciding its stage is an error
#: a reviewer should see, not a silent inheritance of another stage's context.
PHASE_TO_STAGE: dict[str, str] = {
    "recon": "recon",
    "reconnaissance": "recon",
    "source_analysis": "analysis",
    "repo_scan": "analysis",
    "scanning": "analysis",
    "scan": "analysis",
    "deep_scan": "analysis",
    "analyze": "analysis",
    "analysis": "analysis",
    "analyzing": "analysis",
    "exploitation": "validation",
    "post_exploitation": "validation",
    "pivot": "validation",
    "verification": "validation",
    "validate": "validation",
    "report": "reporting",
    "reporting": "reporting",
    "recovery": "recovery",
    "resume": "recovery",
}


@dataclass(frozen=True)
class StageContextProfile:
    """What one kind of decision is allowed to see, and how much of it."""

    name: str
    purpose: str
    max_chars: int
    recent_event_limit: int
    sections: frozenset[str]

    def allows(self, section: str) -> bool:
        if section in MANDATORY_SECTIONS:
            return True
        return section in self.sections


def _profile(
    name: str,
    purpose: str,
    max_chars: int,
    recent_event_limit: int,
    sections: set[str],
) -> StageContextProfile:
    allowed = frozenset(sections) | MANDATORY_SECTIONS
    unknown = allowed - ALL_SECTIONS
    if unknown:  # a typo in a profile must fail here, not silently drop a section
        raise ValueError(f"unknown context section(s) in {name!r}: {sorted(unknown)}")
    if max_chars < 500:
        raise ValueError(f"stage {name!r} needs a budget of at least 500 characters")
    return StageContextProfile(
        name=name,
        purpose=purpose,
        max_chars=max_chars,
        recent_event_limit=recent_event_limit,
        sections=allowed,
    )


#: The profiles. Budgets are the documented defaults; a caller may still pass an
#: explicit ``max_chars`` to override one for a specific model or provider.
STAGE_PROFILES: dict[str, StageContextProfile] = {
    "recon": _profile(
        "recon",
        "Discovery: what is already known about the target surface, and what "
        "failed, so reconnaissance extends coverage instead of repeating it.",
        5000,
        6,
        {
            SECTION_ENDPOINTS,
            SECTION_COMPLETED,
            SECTION_FAILED,
            SECTION_RECENT,
            SECTION_BUDGET,
            SECTION_PAUSED,
        },
    ),
    "analysis": _profile(
        "analysis",
        "Reasoning over observed behaviour: observations, hypotheses and the "
        "work already done, so an analysis step builds on evidence.",
        6000,
        8,
        {
            SECTION_ENDPOINTS,
            SECTION_HYPOTHESES,
            SECTION_FAILED,
            SECTION_COMPLETED,
            SECTION_CONFIRMED,
            SECTION_UNVERIFIED,
            SECTION_RECENT,
            SECTION_BUDGET,
            SECTION_PAUSED,
        },
    ),
    "validation": _profile(
        "validation",
        "Confirming or rejecting one suspected finding: the suspected finding, "
        "its evidence references and prior attempts, not the whole history.",
        4000,
        5,
        {
            SECTION_CONFIRMED,
            SECTION_UNVERIFIED,
            SECTION_FAILED,
            SECTION_COMPLETED,
            SECTION_RECENT,
            SECTION_BUDGET,
            SECTION_PAUSED,
        },
    ),
    "reporting": _profile(
        "reporting",
        "Reporting verified results and their evidence, not open hypotheses or "
        "abandoned approaches.",
        5000,
        4,
        {
            SECTION_CONFIRMED,
            SECTION_COMPACTED,
            SECTION_BUDGET,
            SECTION_PAUSED,
        },
    ),
    "recovery": _profile(
        "recovery",
        "Resuming after an interruption: every section, because the whole "
        "recorded state is what makes a resume safe.",
        6000,
        8,
        set(ALL_SECTIONS),
    ),
    "fallback": _profile(
        "fallback",
        "Unrecognised phase: execution identity and recovery state only. No "
        "findings, endpoints, hypotheses, completed work or history.",
        2000,
        0,
        set(),
    ),
}


class UnknownContextStage(ValueError):
    """A stage name outside :data:`STAGES` was requested explicitly."""


def stage_profile(stage: str | None) -> StageContextProfile | None:
    """Return the profile for a canonical stage name (``None`` → full packet)."""
    if stage is None:
        return None
    name = str(stage).strip().lower()
    profile = STAGE_PROFILES.get(name)
    if profile is None:
        raise UnknownContextStage(
            f"unknown context stage {stage!r}; expected one of {sorted(STAGES)}"
        )
    return profile


class UnknownContextPhase(ValueError):
    """A phase name outside :data:`PHASE_TO_STAGE` was used for context selection.

    Raised instead of widening the packet. A caller that has a legitimate reason
    to keep going must choose :data:`FALLBACK_STAGE` explicitly.
    """


def resolve_stage(phase: str | None) -> str:
    """Map an agent phase name to its stage, or raise ``UnknownContextPhase``.

    Missing, blank and unrecognised identifiers are all rejected: each of them
    means the caller cannot demonstrate that the decision needs the engagement's
    open work, and the previous behaviour (the full packet) gave them all of it.

    There is deliberately no "return None" path. ``ContextReconstructor()`` with
    no stage at all remains the full recovery render used by compaction and
    resume; that is a constructor choice, not a phase fallback.
    """
    if phase is None:
        raise UnknownContextPhase(
            "context selection requires a phase; pass an explicit stage "
            f"({sorted(STAGE_PROFILES)}) if the decision is not phase-driven"
        )
    name = str(phase).strip().lower()
    if not name:
        raise UnknownContextPhase(
            "context selection received a blank phase; the phase is required to "
            "choose a bounded packet"
        )
    stage = PHASE_TO_STAGE.get(name)
    if stage is None:
        raise UnknownContextPhase(
            f"unknown phase {phase!r}; expected one of {sorted(PHASE_TO_STAGE)}"
        )
    return stage


def stage_for_phase(phase: str | None, *, allow_fallback: bool = False) -> str:
    """Resolve a phase, optionally degrading to the bounded fallback.

    ``allow_fallback`` is opt-in and explicit. When it is set, an unrecognised
    phase gets :data:`FALLBACK_STAGE` (recovery state only) and a warning is
    logged; when it is not set the phase is rejected. Neither path can yield the
    full engagement packet.
    """
    try:
        return resolve_stage(phase)
    except UnknownContextPhase as exc:
        if not allow_fallback:
            raise
        logger.warning(
            "Unknown phase %r for context selection — using the bounded fallback "
            "packet (recovery state only): %s",
            phase,
            exc,
        )
        return FALLBACK_STAGE
