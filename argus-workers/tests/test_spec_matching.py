"""Environment and policy matching for SPEC recall.

The audit found that stored prerequisites were not hard constraints, that
missing environment information was treated as a match, and that policy
filtering compared tool names with method categories. Each case below pins the
corrected behaviour.
"""

from __future__ import annotations

import pytest

from spec.matcher import (
    RecallQuery,
    match_experience,
    method_categories_for_tools,
    rank_experiences,
)
from spec.models import EnvironmentProfile, ExperienceRecord, ReusabilityProfile


def _verified(**environment) -> ExperienceRecord:
    return ExperienceRecord(
        category="privilege-escalation",
        objective="escalate through a misconfigured service",
        tool_sequence=["nmap"],
        environment=EnvironmentProfile(**environment),
        state="verified",
        outcome="verified",
        independently_verified=True,
        evidence_refs=["evidence/x.json"],
        proof_status="reproduced",
        verified_environment_count=1,
        verified_environments=["env-1"],
        success_count=1,
        reusability=ReusabilityProfile(
            applicability_confidence=0.8,
            last_verified_at="2026-12-01T00:00:00+00:00",
        ),
    )


# ── Valid match ────────────────────────────────────────────────────────


def test_matching_environment_is_applicable():
    record = _verified(platform="linux", operating_system="debian")
    match = match_experience(
        record,
        RecallQuery(
            objective="escalate through a misconfigured service",
            environment=EnvironmentProfile(platform="linux", operating_system="debian"),
        ),
    )
    assert match.applicable
    assert any("platform matches" in c for c in match.compatibility)


# ── Conflicting environment ──────────────────────────────────────────


def test_conflicting_platform_is_excluded():
    record = _verified(platform="linux")
    match = match_experience(
        record,
        RecallQuery(
            objective="escalate",
            environment=EnvironmentProfile(platform="windows"),
        ),
    )
    assert not match.applicable
    assert any("platform" in r for r in match.exclusion_reasons)


# ── Unknown environment data ─────────────────────────────────────────


def test_unknown_environment_is_not_a_match():
    record = _verified(platform="linux", operating_system="debian")
    match = match_experience(
        record, RecallQuery(objective="escalate", environment=EnvironmentProfile())
    )
    assert match.applicable  # nothing contradicts it
    assert match.differences  # but nothing is confirmed either
    assert not match.compatibility
    # Unknown-everything can never rank like a confirmed match.
    assert match.score <= 0.4


# ── Missing prerequisites ────────────────────────────────────────────


def test_missing_essential_prerequisite_is_excluded():
    record = _verified(platform="linux", prerequisites=["writable /etc/passwd"])
    match = match_experience(
        record,
        RecallQuery(
            objective="escalate",
            environment=EnvironmentProfile(
                platform="linux", prerequisites=["read-only filesystem"]
            ),
        ),
    )
    assert not match.applicable
    assert any("prerequisite" in r for r in match.exclusion_reasons)


def test_unconfirmable_prerequisite_is_excluded():
    """Unknown is not satisfied: an essential prerequisite must be confirmed."""
    record = _verified(platform="linux", prerequisites=["kerberos ticket"])
    match = match_experience(
        record,
        RecallQuery(objective="escalate", environment=EnvironmentProfile(platform="linux")),
    )
    assert not match.applicable
    assert any("cannot be confirmed" in r for r in match.exclusion_reasons)


def test_satisfied_prerequisite_is_compatible():
    record = _verified(platform="linux", prerequisites=["local shell"])
    match = match_experience(
        record,
        RecallQuery(
            objective="escalate",
            environment=EnvironmentProfile(
                platform="linux", prerequisites=["local shell"]
            ),
        ),
    )
    assert match.applicable
    assert any("prerequisite satisfied" in c for c in match.compatibility)


# ── Policy prohibited methods ────────────────────────────────────────


def test_registry_method_categories_come_from_tool_metadata():
    # nmap is authored as a recon-phase tool; that is the policy vocabulary.
    assert "reconnaissance" in method_categories_for_tools(["nmap"])
    # An unknown tool maps to nothing, rather than to a guessed category.
    assert method_categories_for_tools(["not-a-real-tool"]) == set()


def test_prohibited_method_excludes_through_registry_mapping():
    record = _verified(platform="linux", available_tools=["nmap"])
    record.tool_sequence = ["nmap"]
    match = match_experience(
        record,
        RecallQuery(
            objective="enumerate the target",
            environment=EnvironmentProfile(platform="linux"),
            prohibited_methods=("reconnaissance",),
        ),
    )
    assert not match.applicable
    assert any("prohibits reconnaissance" in r for r in match.exclusion_reasons)


def test_unrelated_prohibited_method_does_not_exclude():
    record = _verified(platform="linux", available_tools=["nmap"])
    record.tool_sequence = ["nmap"]
    match = match_experience(
        record,
        RecallQuery(
            objective="enumerate the target",
            environment=EnvironmentProfile(platform="linux"),
            prohibited_methods=("denial_of_service",),
        ),
    )
    assert match.applicable


# ── Ranking ─────────────────────────────────────────────────────────


def test_applicable_records_rank_above_excluded_ones():
    good = _verified(platform="linux")
    bad = _verified(platform="windows")
    bad.state = "verified"
    ranked = rank_experiences(
        [bad, good],
        RecallQuery(objective="escalate", environment=EnvironmentProfile(platform="linux")),
    )
    assert ranked[0].record is good
    assert ranked[0].applicable
    assert not ranked[1].applicable
