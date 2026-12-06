"""Phase 7: stage-scoped context packets and execution-scope boundaries.

What these tests promise:

* a stage narrows the *optional* sections of the packet and nothing else — the
  recovery state and the rules are in every packet, because dropping them would
  make an unfinished execution look finished;
* an unknown phase or stage does not silently borrow another stage's view;
* a packet is refused when it belongs to a different engagement or logical
  execution than the caller asked for;
* a boundary is identifiers only. It has no way to authorize anything.
"""

from __future__ import annotations

import logging

import pytest

from agent.context_boundary import ContextBoundary, ContextBoundaryError
from agent.context_stages import (
    ALL_SECTIONS,
    FALLBACK_STAGE,
    MANDATORY_SECTIONS,
    PHASE_TO_STAGE,
    SECTION_COMPACTED,
    SECTION_CONFIRMED,
    SECTION_ENDPOINTS,
    SECTION_FAILED,
    SECTION_HYPOTHESES,
    SECTION_RECENT,
    SECTION_UNVERIFIED,
    STAGE_PROFILES,
    STAGES,
    UnknownContextPhase,
    UnknownContextStage,
    resolve_stage,
    stage_for_phase,
    stage_profile,
)
from agent.continuity_context import (
    RULES,
    ContextBudgetExceeded,
    ContextReconstructor,
)
from agent.continuity_memory import EngagementMemory, ReconstructionResult

ENGAGEMENT = "ENG-7"


def build_memory(**overrides) -> EngagementMemory:
    memory = EngagementMemory(engagement_id=ENGAGEMENT)
    memory.objective = "Assess the authorized API."
    memory.current_phase = "scanning"
    memory.continuity_id = "RUN-7"
    memory.covered_through_sequence = 42
    memory.findings = [
        {"title": "SQL injection in /login", "sequence": 10,
         "source_tool": "sqlmap", "finding_id": "f-1", "confirmed": True},
        {"title": "Possible BOLA on /api/accounts", "sequence": 20,
         "confirmed": False},
    ]
    memory.active_hypotheses = [
        {"hypothesis": "Auth bypass via header", "status": "active",
         "confidence": 0.5, "sequence": 21}
    ]
    memory.failed_approaches = [
        {"tool": "nmap", "reason": "host unreachable", "sequence": 22}
    ]
    memory.discovered_endpoints = ["/login", "/api/accounts"]
    memory.completed_actions = [
        {"tool": "sqlmap", "action_id": "a-1", "sequence": 5, "success": True}
    ]
    memory.executed_tools = ["sqlmap"]
    memory.compaction_summaries = [
        {"covered_through_sequence": 8, "summary": "earlier recon"}
    ]
    memory.budget = {"tool_calls": 3}
    for key, value in overrides.items():
        setattr(memory, key, value)
    return memory


def build_result(memory: EngagementMemory | None = None) -> ReconstructionResult:
    memory = memory or build_memory()
    return ReconstructionResult(
        memory=memory,
        from_sequence=1,
        high_water_mark=memory.covered_through_sequence,
        events_applied=memory.covered_through_sequence,
        incomplete=False,
        problems=[],
        recent_events=[],
    )


# ── profiles ────────────────────────────────────────────────────────────


@pytest.mark.parametrize("stage", STAGES)
def test_every_stage_profile_is_usable(stage):
    profile = stage_profile(stage)
    assert profile is not None
    assert profile.max_chars >= 500
    assert profile.purpose
    for section in MANDATORY_SECTIONS:
        assert profile.allows(section), "recovery state must never be dropped"


def test_reporting_does_not_see_open_hypotheses_or_endpoints():
    profile = STAGE_PROFILES["reporting"]
    assert not profile.allows(SECTION_HYPOTHESES)
    assert not profile.allows(SECTION_ENDPOINTS)
    assert not profile.allows(SECTION_FAILED)
    assert profile.allows(SECTION_CONFIRMED)


def test_validation_sees_the_suspected_finding_and_prior_attempts():
    profile = STAGE_PROFILES["validation"]
    assert profile.allows(SECTION_UNVERIFIED)
    assert profile.allows(SECTION_CONFIRMED)
    assert profile.allows(SECTION_FAILED)
    # Validation is not asked to re-plan discovery.
    assert not profile.allows(SECTION_ENDPOINTS)


def test_recon_sees_surface_and_failures_but_not_findings():
    profile = STAGE_PROFILES["recon"]
    assert profile.allows(SECTION_ENDPOINTS)
    assert profile.allows(SECTION_FAILED)
    assert not profile.allows(SECTION_CONFIRMED)


def test_recovery_profile_is_the_full_packet():
    profile = STAGE_PROFILES["recovery"]
    assert profile.sections == ALL_SECTIONS


def test_unknown_stage_is_an_error_not_a_fallback():
    with pytest.raises(UnknownContextStage):
        stage_profile("not-a-stage")


def test_no_stage_means_no_narrowing():
    assert stage_profile(None) is None


@pytest.mark.parametrize("phase,stage", list(PHASE_TO_STAGE.items()))
def test_phase_mapping_is_explicit(phase, stage):
    assert resolve_stage(phase) == stage


def test_unknown_phase_is_rejected_not_widened():
    with pytest.raises(UnknownContextPhase) as excinfo:
        resolve_stage("brand-new-phase")
    assert "unknown phase" in str(excinfo.value)
    # The rejection names the phases that are recognised, so the gap is findable.
    assert "recon" in str(excinfo.value)


@pytest.mark.parametrize(
    "phase",
    ["", "   ", None, "Recon-Like-Typo", "recon2", "../reporting", "reporting; DROP"],
)
def test_malformed_and_missing_phases_are_rejected(phase):
    with pytest.raises(UnknownContextPhase):
        resolve_stage(phase)


def test_missing_phase_cannot_obtain_the_full_packet():
    """There is no path from an unknown phase to the all-sections packet."""
    with pytest.raises(UnknownContextPhase):
        ContextReconstructor.for_phase(None)
    with pytest.raises(UnknownContextPhase):
        ContextReconstructor.for_phase("brand-new-phase")


def test_explicit_fallback_is_bounded_and_says_so(caplog):
    with caplog.at_level(logging.WARNING):
        stage = stage_for_phase("brand-new-phase", allow_fallback=True)
    assert stage == FALLBACK_STAGE
    assert "bounded fallback" in caplog.text


def test_fallback_stage_cannot_be_reached_implicitly():
    with pytest.raises(UnknownContextPhase):
        stage_for_phase("brand-new-phase")
    assert stage_for_phase("brand-new-phase", allow_fallback=True) == FALLBACK_STAGE


def test_fallback_profile_is_recovery_state_only():
    profile = STAGE_PROFILES[FALLBACK_STAGE]
    assert profile.sections == frozenset(MANDATORY_SECTIONS)
    assert profile.max_chars == 2000
    for section in (
        SECTION_CONFIRMED,
        SECTION_UNVERIFIED,
        SECTION_HYPOTHESES,
        SECTION_ENDPOINTS,
        SECTION_FAILED,
        SECTION_COMPACTED,
        SECTION_RECENT,
    ):
        assert not profile.allows(section)


def test_fallback_packet_keeps_recovery_state_and_drops_engagement_context():
    memory = build_memory()
    memory.incomplete_actions = [
        {"tool": "nuclei", "action_id": "a-9", "sequence": 40}
    ]
    memory.next_intended_action = {"tool": "dalfox", "action_id": "a-10"}
    packet = ContextReconstructor.for_phase(
        "brand-new-phase", allow_fallback=True
    ).render(build_result(memory))

    assert "UNFINISHED ACTIONS" in packet
    assert "NEXT INTENDED ACTION" in packet
    assert "=== ENGAGEMENT CONTINUITY ===" in packet
    assert RULES in packet
    assert "STAGE: fallback" in packet
    for title in (
        "CONFIRMED FINDINGS",
        "REPORTED FINDINGS (NOT YET VERIFIED)",
        "ACTIVE HYPOTHESES",
        "DISCOVERED ENDPOINTS",
        "FAILED APPROACHES",
        "COMPLETED WORK",
        "COMPACTED HISTORY",
        "RECENT EVENTS",
        "BUDGET",
    ):
        assert title not in packet, f"{title} must not reach an unknown phase"


def test_recognised_phase_never_uses_the_fallback_profile():
    for phase in PHASE_TO_STAGE:
        assert resolve_stage(phase) != FALLBACK_STAGE


def test_for_phase_uses_the_stage_budget_and_boundary():
    reconstructor = ContextReconstructor.for_phase("recon")
    assert reconstructor.profile is not None
    assert reconstructor.profile.name == "recon"
    assert reconstructor.max_chars == STAGE_PROFILES["recon"].max_chars

    boundary = ContextBoundary(engagement_id="ENG-other")
    with pytest.raises(ContextBoundaryError):
        ContextReconstructor.for_phase("recon", boundary=boundary).render(
            build_result()
        )


def test_recovery_packet_stays_available_and_complete():
    packet = ContextReconstructor.for_phase("recovery").render(build_result())
    for title in (
        "CONFIRMED FINDINGS",
        "ACTIVE HYPOTHESES",
        "DISCOVERED ENDPOINTS",
        "COMPLETED WORK",
        "COMPACTED HISTORY",
        "BUDGET",
    ):
        assert title in packet


# ── rendering ───────────────────────────────────────────────────────────


def test_stage_packet_contains_only_its_sections_and_the_mandatory_state():
    memory = build_memory()
    memory.incomplete_actions = [
        {"tool": "nuclei", "action_id": "a-9", "sequence": 40}
    ]
    packet = ContextReconstructor(stage="reporting").render(build_result(memory))

    assert "=== ENGAGEMENT CONTINUITY ===" in packet
    assert "CONFIRMED FINDINGS" in packet
    assert "UNFINISHED ACTIONS" in packet
    assert "ACTIVE HYPOTHESES" not in packet
    assert "REPORTED FINDINGS (NOT YET VERIFIED)" not in packet
    assert "DISCOVERED ENDPOINTS" not in packet
    assert "FAILED APPROACHES" not in packet
    assert RULES in packet


def test_default_packet_is_unchanged_without_a_stage():
    packet = ContextReconstructor().render(build_result())
    for title in (
        "CONFIRMED FINDINGS",
        "REPORTED FINDINGS (NOT YET VERIFIED)",
        "ACTIVE HYPOTHESES",
        "FAILED APPROACHES",
        "DISCOVERED ENDPOINTS",
        "COMPLETED WORK",
        "COMPACTED HISTORY",
        "BUDGET",
    ):
        assert title in packet


def test_stage_packet_names_the_stage_for_observability():
    packet = ContextReconstructor(stage="validation").render(build_result())
    assert "STAGE: validation" in packet


def test_stage_budget_comes_from_the_profile():
    reconstructor = ContextReconstructor(stage="validation")
    assert reconstructor.max_chars == STAGE_PROFILES["validation"].max_chars
    # An explicit budget still wins, so one model can be sized differently.
    assert ContextReconstructor(stage="validation", max_chars=900).max_chars == 900


def test_too_small_a_budget_is_rejected():
    with pytest.raises(ValueError):
        ContextReconstructor(stage="validation", max_chars=100)


def test_mandatory_state_beyond_the_budget_fails_loudly():
    memory = build_memory()
    memory.incomplete_actions = [
        {"tool": "nuclei", "action_id": f"a-{index}", "sequence": index}
        for index in range(200)
    ]
    with pytest.raises(ContextBudgetExceeded):
        ContextReconstructor(stage="validation").render(build_result(memory))


def test_for_stage_helper_uses_the_profile_budget():
    reconstructor = ContextReconstructor.for_stage("recon")
    assert reconstructor.max_chars == STAGE_PROFILES["recon"].max_chars
    assert reconstructor.profile is not None
    assert reconstructor.profile.name == "recon"


# ── boundaries ──────────────────────────────────────────────────────────


def test_packet_from_another_engagement_is_refused():
    boundary = ContextBoundary(engagement_id="ENG-other", continuity_id="RUN-7")
    with pytest.raises(ContextBoundaryError) as excinfo:
        ContextReconstructor(boundary=boundary).render(build_result())
    assert excinfo.value.field == "engagement_id"
    assert "refusing to mix execution scopes" in str(excinfo.value)


def test_packet_from_another_logical_execution_is_refused():
    boundary = ContextBoundary(engagement_id=ENGAGEMENT, continuity_id="RUN-other")
    with pytest.raises(ContextBoundaryError) as excinfo:
        ContextReconstructor(boundary=boundary).render(build_result())
    assert excinfo.value.field == "continuity_id"


def test_matching_boundary_renders_normally():
    boundary = ContextBoundary(engagement_id=ENGAGEMENT, continuity_id="RUN-7")
    packet = ContextReconstructor(stage="recon", boundary=boundary).render(
        build_result()
    )
    assert "=== ENGAGEMENT CONTINUITY ===" in packet


def test_boundary_cannot_authorize_anything():
    boundary = ContextBoundary(engagement_id=ENGAGEMENT)
    # The boundary is identifiers only: there is no verdict to read and no way
    # to grant one. Authorization continues to come from the scope resolver.
    assert not hasattr(boundary, "authorized")
    assert not hasattr(boundary, "approve")
    assert not hasattr(boundary, "check_authorized")
    assert boundary.to_dict() == {
        "engagement_id": ENGAGEMENT,
        "continuity_id": "",
        "session_id": "",
        "task_id": "",
    }
