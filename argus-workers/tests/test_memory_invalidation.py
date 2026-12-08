"""Tests for the Phase 3 memory invalidation model.

The model is a pure function of (memory, journal clock, authorization, evidence,
policy, now), so these tests exercise the real entry point
(``MemoryInvalidator.evaluate``) rather than private helpers. Each case states
the property that matters to a consumer: whether a recorded fact may still be
presented as established knowledge, and why not.

Every reason maps to a user-visible consequence, so a rule that fires too widely
is as much a bug as one that never fires — the "irrelevant change" and "unrelated
finding" cases pin the false-positive side.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from agent.continuity_memory import EngagementMemory
from agent.memory_invalidation import (
    DEFAULT_POLICY,
    ENTRY_FINDING,
    ENTRY_HYPOTHESIS,
    ENTRY_OBSERVATION,
    INVALIDATION_REASONS,
    PROVENANCE_ONLY_POLICY,
    REASON_AUTHORIZATION_CHANGED,
    REASON_DISPROVED,
    REASON_EVIDENCE_MISSING,
    REASON_EXPIRED,
    REASON_SUPERSEDED,
    REASON_UNVERIFIABLE,
    STATE_INVALIDATED,
    STATE_SUPERSEDED,
    STATE_UNVERIFIABLE,
    STATE_VALID,
    InvalidationDecision,
    InvalidationError,
    InvalidationPolicy,
    MemoryInvalidator,
    entries_from_memory,
    entry_key,
    parse_instant,
    scope_covers_host,
)
from agent.memory_invalidation_store import (
    InvalidationStoreUnavailable,
    get_invalidation_store,
    reset_invalidation_store,
)
from tools.effective_scope import (
    POLICY_ALLOWLIST,
    POLICY_DENY_ALL,
    SOURCE_DENY_ALL,
    SOURCE_POSTGRES,
    SOURCE_UNAVAILABLE,
    SOURCE_UNSCOPED,
    EffectiveScope,
    scope_fingerprint,
)

NOW = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
ENGAGEMENT = "ENG-phase3-invalidation"


# --- helpers --------------------------------------------------------------


def scope_for(
    domains=("example.com",),
    ip_ranges=(),
    *,
    source=SOURCE_POSTGRES,
    policy=POLICY_ALLOWLIST,
    unavailable=False,
) -> EffectiveScope:
    scope = {"domains": list(domains), "ipRanges": list(ip_ranges)}
    return EffectiveScope(
        engagement_id=ENGAGEMENT,
        policy=policy,
        source=SOURCE_UNAVAILABLE if unavailable else source,
        scope=scope,
        fingerprint=scope_fingerprint(policy, scope),
        error="database outage" if unavailable else "",
    )


def finding(
    *,
    finding_id="F-1",
    title="Reflected XSS",
    endpoint="https://example.com/search",
    confirmed=True,
    sequence=3,
    recorded_at=None,
    evidence_refs=("evidence://xss/1",),
    parameter="q",
    source_tool="dalfox",
    proof_status=None,
):
    proof = proof_status if proof_status is not None else ("REPRODUCED" if confirmed else "")
    return {
        "finding_id": finding_id,
        "title": title,
        "endpoint": endpoint,
        "parameter": parameter,
        "source_tool": source_tool,
        "confirmed": confirmed,
        "verification_status": "CONFIRMED" if confirmed else "",
        "proof_status": proof,
        "verifier": "finding_verifier" if confirmed else "",
        "evidence_refs": list(evidence_refs),
        "sequence": sequence,
        "recorded_at": (
            recorded_at
            if recorded_at is not None
            else (NOW - timedelta(hours=1)).isoformat()
        ),
    }


def hypothesis(text="The login form is vulnerable to CSRF", sequence=2, recorded_at=None):
    return {
        "hypothesis": text,
        "status": "active",
        "confidence": 0.4,
        "evidence": ["evidence://recon/1"],
        "sequence": sequence,
        "recorded_at": recorded_at or (NOW - timedelta(hours=2)).isoformat(),
    }


def observation(kind="endpoint", value="https://example.com/admin", sequence=1, recorded_at=None):
    return {
        "kind": kind,
        "value": value,
        "source_tool": "httpx",
        "sequence": sequence,
        "recorded_at": recorded_at or (NOW - timedelta(hours=3)).isoformat(),
    }


def memory_with(findings=(), hypotheses=(), observations=()) -> EngagementMemory:
    return EngagementMemory(
        engagement_id=ENGAGEMENT,
        findings=list(findings),
        active_hypotheses=list(hypotheses),
        observations=list(observations),
        covered_through_sequence=10,
    )


def verification(
    *,
    finding_id="F-1",
    proof_status="reproduced",
    verifier="finding_verifier",
    created_at=None,
    completed=True,
    evidence_refs=("evidence://verify/1",),
    attempt_id="",
):
    return {
        "id": attempt_id or f"attempt-{proof_status}-{finding_id}",
        "finding_id": finding_id,
        "proof_status": proof_status,
        "verifier_id": verifier,
        "completed": completed,
        "created_at": created_at or (NOW - timedelta(minutes=30)).isoformat(),
        "evidence_refs": list(evidence_refs),
    }


def decide(
    memory,
    *,
    policy=DEFAULT_POLICY,
    scope=None,
    evidence=(),
    clock=None,
    now=NOW,
):
    invalidator = MemoryInvalidator(policy)
    return invalidator.evaluate(
        memory,
        scope=scope if scope is not None else scope_for(),
        clock=clock,
        evidence=list(evidence),
        now=now,
    )


def verdict(report, kind, *, key=None):
    for decision in report.decisions:
        if decision.kind != kind:
            continue
        if key is None or decision.key == key:
            return decision
    raise AssertionError(f"no decision for {kind} {key!r} in {[d.to_dict() for d in report.decisions]}")


# --- expiry ---------------------------------------------------------------


def test_expiry_boundary_is_inclusive():
    just_under = finding(recorded_at=(NOW - timedelta(days=30) + timedelta(seconds=1)).isoformat())
    exactly = finding(recorded_at=(NOW - timedelta(days=30)).isoformat())

    report = decide(memory_with(findings=[just_under]), evidence=[verification()])
    assert verdict(report, ENTRY_FINDING).state == STATE_VALID

    report = decide(memory_with(findings=[exactly]), evidence=[verification()])
    decision = verdict(report, ENTRY_FINDING)
    assert decision.state == STATE_INVALIDATED
    assert decision.reason == REASON_EXPIRED


def test_expiry_is_off_when_the_policy_sets_no_lifetime():
    ancient = finding(recorded_at=(NOW - timedelta(days=3650)).isoformat())
    report = decide(
        memory_with(findings=[ancient]),
        policy=InvalidationPolicy(require_evidence_for_confirmed=False),
        evidence=[verification()],
    )
    assert verdict(report, ENTRY_FINDING).state == STATE_VALID


def test_expiry_uses_the_journal_clock_when_the_entry_has_no_timestamp():
    entry = finding(recorded_at="")
    clock = {3: (NOW - timedelta(days=31)).isoformat()}
    report = decide(memory_with(findings=[entry]), evidence=[verification()], clock=clock)
    assert verdict(report, ENTRY_FINDING).reason == REASON_EXPIRED


def test_a_legacy_entry_without_a_timestamp_is_unverifiable_not_guessed():
    # Records written before this phase carry no `recorded_at`. With a lifetime
    # configured they cannot be aged, and guessing "old" or "new" would each be
    # wrong in a different direction.
    entry = finding(recorded_at="", sequence=0)
    report = decide(memory_with(findings=[entry]), evidence=[verification()])
    decision = verdict(report, ENTRY_FINDING)
    assert decision.state == STATE_UNVERIFIABLE
    assert decision.reason == REASON_UNVERIFIABLE


def test_a_legacy_entry_stays_valid_under_a_policy_without_expiry():
    entry = finding(recorded_at="", sequence=0)
    report = decide(
        memory_with(findings=[entry]),
        policy=PROVENANCE_ONLY_POLICY,
        evidence=[verification()],
    )
    assert verdict(report, ENTRY_FINDING).state == STATE_VALID


def test_naive_timestamp_is_unverifiable_rather_than_assumed_utc():
    entry = finding(recorded_at="2026-12-07T11:00:00")  # no offset
    report = decide(memory_with(findings=[entry]), evidence=[verification()])
    decision = verdict(report, ENTRY_FINDING)
    assert decision.state == STATE_UNVERIFIABLE
    assert decision.reason == REASON_UNVERIFIABLE
    assert "timezone-aware" in decision.detail


def test_unparseable_timestamp_is_unverifiable():
    entry = hypothesis(recorded_at="last tuesday")
    report = decide(memory_with(hypotheses=[entry]))
    assert verdict(report, ENTRY_HYPOTHESIS).state == STATE_UNVERIFIABLE


def test_parse_instant_accepts_z_suffix_and_rejects_naive():
    assert parse_instant("2026-12-07T11:00:00Z") == datetime(2026, 12, 7, 11, 0, tzinfo=UTC)
    assert parse_instant("2026-12-07T11:00:00") is None
    assert parse_instant("") is None
    assert parse_instant(None) is None


def test_each_class_has_its_own_lifetime():
    policy = InvalidationPolicy(
        finding_ttl=timedelta(days=30),
        hypothesis_ttl=timedelta(days=14),
        observation_ttl=timedelta(days=7),
        require_evidence_for_confirmed=False,
    )
    old = (NOW - timedelta(days=10)).isoformat()
    report = decide(
        memory_with(
            findings=[finding(recorded_at=old)],
            hypotheses=[hypothesis(recorded_at=old)],
            observations=[observation(recorded_at=old)],
        ),
        policy=policy,
        evidence=[],
    )
    assert verdict(report, ENTRY_FINDING).state == STATE_VALID  # 10 < 30
    assert verdict(report, ENTRY_HYPOTHESIS).state == STATE_VALID  # 10 < 14
    assert verdict(report, ENTRY_OBSERVATION).reason == REASON_EXPIRED  # 10 >= 7


def test_policy_rejects_a_non_positive_lifetime():
    with pytest.raises(InvalidationError):
        InvalidationPolicy(finding_ttl=timedelta(0))
    with pytest.raises(InvalidationError):
        InvalidationPolicy(hypothesis_ttl=timedelta(days=-1))


# --- authorization / target configuration ---------------------------------


def test_finding_about_a_host_no_longer_authorized_is_invalidated():
    entry = finding(endpoint="https://old.example.com/search")
    report = decide(
        memory_with(findings=[entry]),
        scope=scope_for(domains=["new.example.com"]),
        evidence=[verification()],
    )
    decision = verdict(report, ENTRY_FINDING)
    assert decision.state == STATE_INVALIDATED
    assert decision.reason == REASON_AUTHORIZATION_CHANGED
    assert "old.example.com" in decision.detail


def test_an_irrelevant_scope_change_does_not_invalidate_unrelated_memory():
    kept = finding(finding_id="F-1", endpoint="https://kept.example.com/a")
    other = finding(finding_id="F-2", endpoint="https://dropped.example.com/b")
    report = decide(
        memory_with(findings=[kept, other]),
        # One host of a two-host engagement was removed.
        scope=scope_for(domains=["kept.example.com"]),
        evidence=[
            verification(finding_id="F-1"),
            verification(finding_id="F-2"),
        ],
    )
    assert verdict(report, ENTRY_FINDING, key="id:F-1").state == STATE_VALID
    assert verdict(report, ENTRY_FINDING, key="id:F-2").reason == REASON_AUTHORIZATION_CHANGED


def test_port_specific_authorization_is_respected():
    entry = finding(endpoint="https://example.com:8443/api")
    report = decide(
        memory_with(findings=[entry]),
        scope=scope_for(domains=["https://example.com"]),
        evidence=[verification()],
    )
    assert verdict(report, ENTRY_FINDING).reason == REASON_AUTHORIZATION_CHANGED


def test_wildcard_and_ip_scope_still_cover_memory():
    assert scope_covers_host({"domains": ["*.example.com"]}, "api.example.com")
    assert not scope_covers_host({"domains": ["*.example.com"]}, "a.b.example.com")
    assert scope_covers_host({"ipRanges": ["10.0.0.0/8"]}, "10.1.2.3")
    assert not scope_covers_host({"ipRanges": ["10.0.0.0/8"]}, "192.168.1.1")
    assert scope_covers_host({"domains": ["example.com"]}, "example.com")
    assert not scope_covers_host({"domains": ["example.com"]}, "notexample.com")
    # No host means no coverage question.
    assert scope_covers_host({"domains": []}, "")


def test_deny_all_authorization_makes_target_memory_unverifiable():
    report = decide(
        memory_with(findings=[finding()]),
        scope=scope_for(domains=[], policy=POLICY_DENY_ALL, source=SOURCE_DENY_ALL),
        evidence=[verification()],
    )
    decision = verdict(report, ENTRY_FINDING)
    assert decision.state == STATE_UNVERIFIABLE
    assert decision.reason == REASON_UNVERIFIABLE


def test_unavailable_authority_makes_target_memory_unverifiable():
    report = decide(
        memory_with(findings=[finding()]),
        scope=scope_for(unavailable=True),
        evidence=[verification()],
    )
    assert verdict(report, ENTRY_FINDING).state == STATE_UNVERIFIABLE


def test_unscoped_override_skips_the_coverage_rule():
    report = decide(
        memory_with(findings=[finding(endpoint="https://anything.test/x")]),
        scope=scope_for(
            domains=[], policy="unscoped_override", source=SOURCE_UNSCOPED
        ),
        evidence=[verification()],
    )
    assert verdict(report, ENTRY_FINDING).state == STATE_VALID


def test_memory_without_a_host_is_not_blocked_by_authorization():
    report = decide(
        memory_with(hypotheses=[hypothesis()]),
        scope=scope_for(domains=[], policy=POLICY_DENY_ALL, source=SOURCE_DENY_ALL),
    )
    assert verdict(report, ENTRY_HYPOTHESIS).state == STATE_VALID


def test_missing_authorization_is_reported_not_assumed():
    report = MemoryInvalidator(PROVENANCE_ONLY_POLICY).evaluate(
        memory_with(findings=[finding()]), scope=None, evidence=None, now=NOW
    )
    assert any("authorization was not resolved" in problem for problem in report.problems)
    assert verdict(report, ENTRY_FINDING).state == STATE_UNVERIFIABLE


# --- disproof -------------------------------------------------------------


def test_later_not_reproduced_invalidates_the_finding():
    report = decide(
        memory_with(findings=[finding()]),
        evidence=[
            verification(proof_status="not_reproduced", attempt_id="A-9"),
        ],
    )
    decision = verdict(report, ENTRY_FINDING)
    assert decision.state == STATE_INVALIDATED
    assert decision.reason == REASON_DISPROVED
    assert decision.superseded_by == "A-9"
    assert decision.evidence_refs == ("evidence://verify/1",)


@pytest.mark.parametrize(
    "status", ["inconclusive", "blocked", "unsupported", "suspected"]
)
def test_non_contradicting_attempts_never_invalidate(status):
    report = decide(
        memory_with(findings=[finding()]),
        evidence=[verification(proof_status=status)],
    )
    assert verdict(report, ENTRY_FINDING).state == STATE_VALID


def test_contradiction_older_than_the_sighting_does_not_invalidate():
    entry = finding(recorded_at=(NOW - timedelta(hours=1)).isoformat())
    stale = verification(
        proof_status="not_reproduced",
        created_at=(NOW - timedelta(days=2)).isoformat(),
    )
    report = decide(memory_with(findings=[entry]), evidence=[stale])
    assert verdict(report, ENTRY_FINDING).state == STATE_VALID


def test_incomplete_or_anonymous_attempts_are_not_evidence():
    """A row that cannot testify neither disproves nor proves."""
    report = decide(
        memory_with(findings=[finding(confirmed=False)]),
        evidence=[
            verification(proof_status="not_reproduced", completed=False),
            verification(proof_status="not_reproduced", verifier=""),
        ],
    )
    assert verdict(report, ENTRY_FINDING).state == STATE_VALID
    assert any("were not treated as evidence" in problem for problem in report.problems)


def test_missing_completion_flag_is_not_authoritative_evidence():
    """A row whose completion is unknown cannot testify, even if it has a status."""
    row = verification(proof_status="not_reproduced")
    row.pop("completed")
    report = decide(
        memory_with(findings=[finding(confirmed=False)]),
        evidence=[row],
    )
    assert verdict(report, ENTRY_FINDING).state == STATE_VALID
    assert any("were not treated as evidence" in p for p in report.problems)


def test_a_confirmation_backed_only_by_unusable_rows_is_evidence_missing():
    report = decide(
        memory_with(findings=[finding()]),
        evidence=[
            verification(proof_status="reproduced", completed=False),
            verification(proof_status="reproduced", verifier=""),
        ],
    )
    decision = verdict(report, ENTRY_FINDING)
    assert decision.state == STATE_INVALIDATED
    assert decision.reason == REASON_EVIDENCE_MISSING


def test_contradiction_only_affects_the_named_finding():
    a = finding(finding_id="F-1", endpoint="https://example.com/a")
    b = finding(finding_id="F-2", endpoint="https://example.com/b")
    report = decide(
        memory_with(findings=[a, b]),
        evidence=[
            verification(finding_id="F-1", proof_status="not_reproduced"),
            verification(finding_id="F-2", proof_status="reproduced"),
        ],
    )
    assert verdict(report, ENTRY_FINDING, key="id:F-1").reason == REASON_DISPROVED
    assert verdict(report, ENTRY_FINDING, key="id:F-2").state == STATE_VALID


def test_contradiction_without_a_recording_time_is_unverifiable():
    """Evidence exists, but "newer than this entry" cannot be established."""
    entry = finding(recorded_at="")
    report = decide(
        memory_with(findings=[entry]),
        # A policy without a lifetime, so the precedence rule is the one reached.
        policy=InvalidationPolicy(
            require_evidence_for_confirmed=True, check_authorization=True
        ),
        evidence=[verification(proof_status="not_reproduced")],
    )
    decision = verdict(report, ENTRY_FINDING)
    assert decision.state == STATE_UNVERIFIABLE
    assert "precedence" in decision.detail


# --- supersession ---------------------------------------------------------


def test_a_same_conclusion_reverification_does_not_supersede_the_entry():
    """A confirmed finding re-verified as reproduced is still the same claim."""
    report = decide(
        memory_with(findings=[finding()]),
        evidence=[
            verification(
                proof_status="reproduced",
                attempt_id="A-7",
                created_at=(NOW - timedelta(minutes=5)).isoformat(),
            )
        ],
    )
    assert verdict(report, ENTRY_FINDING).state == STATE_VALID


def test_a_changed_positive_claim_supersedes_the_entry_and_names_it():
    """Memory said "suspected"; newer authoritative evidence says reproduced."""
    report = decide(
        memory_with(findings=[finding(confirmed=False, proof_status="SUSPECTED")]),
        evidence=[
            verification(
                proof_status="reproduced",
                attempt_id="A-7",
                created_at=(NOW - timedelta(minutes=5)).isoformat(),
            )
        ],
    )
    decision = verdict(report, ENTRY_FINDING)
    assert decision.state == STATE_SUPERSEDED
    assert decision.reason == REASON_SUPERSEDED
    assert decision.superseded_by == "A-7"
    assert "replaced by a newer attempt" in decision.detail


def test_a_superseded_entry_stays_usable_but_is_never_asserted():
    memory = memory_with(findings=[finding(confirmed=False, proof_status="SUSPECTED")])
    report = decide(
        memory,
        evidence=[verification(proof_status="reproduced", attempt_id="A-7")],
    )
    # Visible: the claim was strengthened, not withdrawn.
    assert [item["finding_id"] for item in report.usable_memory(memory).findings] == ["F-1"]
    # Asserted: never, because this entry's own evidence is out of date.
    assert report.untrusted_keys() == {(ENTRY_FINDING, "id:F-1")}


def test_an_older_reproduction_does_not_supersede_a_later_sighting():
    entry = finding(confirmed=False, proof_status="SUSPECTED")
    older = verification(
        proof_status="reproduced", created_at=(NOW - timedelta(days=1)).isoformat()
    )
    report = decide(memory_with(findings=[entry]), evidence=[older])
    assert verdict(report, ENTRY_FINDING).state == STATE_VALID


def test_the_newest_contradiction_wins_over_an_older_reproduction():
    report = decide(
        memory_with(findings=[finding()]),
        evidence=[
            verification(
                proof_status="reproduced",
                attempt_id="A-1",
                created_at=(NOW - timedelta(hours=2)).isoformat(),
            ),
            verification(
                proof_status="not_reproduced",
                attempt_id="A-2",
                created_at=(NOW - timedelta(minutes=10)).isoformat(),
            ),
        ],
    )
    decision = verdict(report, ENTRY_FINDING)
    assert decision.state == STATE_INVALIDATED
    assert decision.reason == REASON_DISPROVED
    assert decision.superseded_by == "A-2"


def test_supersession_does_not_touch_a_different_finding():
    a = finding(finding_id="F-1", endpoint="https://example.com/a")
    b = finding(finding_id="F-2", endpoint="https://example.com/b")
    report = decide(
        memory_with(findings=[a, b]),
        evidence=[
            verification(finding_id="F-1", proof_status="reproduced"),
            verification(finding_id="F-2", proof_status="reproduced"),
        ],
        policy=InvalidationPolicy(require_evidence_for_confirmed=True),
    )
    assert verdict(report, ENTRY_FINDING, key="id:F-1").state == STATE_VALID
    assert verdict(report, ENTRY_FINDING, key="id:F-2").state == STATE_VALID


# --- evidence presence ----------------------------------------------------


def test_confirmed_finding_without_any_verification_record_is_not_trusted():
    report = decide(memory_with(findings=[finding()]), evidence=[])
    decision = verdict(report, ENTRY_FINDING)
    assert decision.state == STATE_INVALIDATED
    assert decision.reason == REASON_EVIDENCE_MISSING


def test_unconfirmed_finding_needs_no_evidence():
    report = decide(memory_with(findings=[finding(confirmed=False)]), evidence=[])
    assert verdict(report, ENTRY_FINDING).state == STATE_VALID


def test_unreadable_evidence_store_makes_confirmations_unverifiable():
    report = MemoryInvalidator(DEFAULT_POLICY).evaluate(
        memory_with(findings=[finding()]),
        scope=scope_for(),
        evidence=None,
        now=NOW,
    )
    decision = verdict(report, ENTRY_FINDING)
    assert decision.state == STATE_UNVERIFIABLE
    assert "verification evidence" in decision.detail
    assert any("verification evidence was not supplied" in p for p in report.problems)


def test_provenance_only_policy_does_not_require_evidence():
    report = decide(
        memory_with(findings=[finding()]),
        policy=PROVENANCE_ONLY_POLICY,
        evidence=[],
    )
    assert verdict(report, ENTRY_FINDING).state == STATE_VALID


# --- entries and keys -----------------------------------------------------


def test_finding_key_matches_the_reducer_identity():
    assert entry_key(ENTRY_FINDING, {"finding_id": "F-1"}) == "id:F-1"
    assert (
        entry_key(
            ENTRY_FINDING,
            {"title": "XSS", "endpoint": "HTTPS://Example.com/x", "parameter": "q"},
        )
        == entry_key(
            ENTRY_FINDING,
            {"title": "xss", "endpoint": "https://example.com/x", "parameter": "q"},
        )
    )
    assert entry_key(ENTRY_HYPOTHESIS, {"hypothesis": " Maybe "}) == "maybe"
    assert entry_key(ENTRY_OBSERVATION, {"kind": "endpoint", "value": "/a"}) == "endpoint:/a"


def test_entry_projection_deduplicates_identical_observations():
    memory = memory_with(
        observations=[observation(), observation(), observation(kind="parameter", value="q")]
    )
    entries = entries_from_memory(memory)
    assert len([e for e in entries if e.kind == ENTRY_OBSERVATION]) == 2


def test_host_is_not_extracted_from_a_parameter_name():
    memory = memory_with(observations=[observation(kind="parameter", value="redirect_url")])
    entry = next(e for e in entries_from_memory(memory) if e.kind == ENTRY_OBSERVATION)
    assert entry.host == ""


def test_host_is_extracted_from_a_url_with_port_and_path():
    memory = memory_with(observations=[observation(value="https://API.Example.com:8443/a?b=1")])
    entry = next(e for e in entries_from_memory(memory) if e.kind == ENTRY_OBSERVATION)
    assert entry.host == "api.example.com"


def test_a_bracketed_ipv6_target_keeps_its_explicit_port():
    memory = memory_with(
        observations=[observation(value="https://[2001:db8::1]:8443/api")]
    )
    entry = next(e for e in entries_from_memory(memory) if e.kind == ENTRY_OBSERVATION)
    assert entry.host == "2001:db8::1"
    assert entry.scheme == "https"
    assert entry.port == 8443


def test_a_bracketed_ipv6_target_stays_authorized_end_to_end():
    """Extraction is not the verdict: the scope matcher must accept the target.

    The authority has to be rebuilt as ``https://[2001:db8::1]:8443``; the
    unbracketed form is rejected by the parser and would invalidate a finding
    that is still explicitly authorized.
    """
    entry = finding(endpoint="https://[2001:db8::1]:8443/api")
    report = decide(
        memory_with(findings=[entry]),
        scope=scope_for(domains=["https://[2001:db8::1]:8443"]),
        evidence=[verification()],
    )
    assert verdict(report, ENTRY_FINDING).state == STATE_VALID

    # A bare bracketed host with a port is a host grant (any scheme, that port).
    report = decide(
        memory_with(findings=[entry]),
        scope=scope_for(domains=["[2001:db8::1]:8443"]),
        evidence=[verification()],
    )
    assert verdict(report, ENTRY_FINDING).state == STATE_VALID


def test_an_ipv6_origin_does_not_cover_another_port():
    """Brackets must not collapse the port distinction the rule exists for."""
    entry = finding(endpoint="https://[2001:db8::1]:8443/api")
    report = decide(
        memory_with(findings=[entry]),
        # The origin entry names the default port (443), not 8443.
        scope=scope_for(domains=["https://[2001:db8::1]"]),
        evidence=[verification()],
    )
    decision = verdict(report, ENTRY_FINDING)
    assert decision.state == STATE_INVALIDATED
    assert decision.reason == REASON_AUTHORIZATION_CHANGED


# --- report / decisions ---------------------------------------------------


def test_usable_memory_drops_only_untrusted_entries_and_keeps_the_original():
    trusted = finding(finding_id="F-1", endpoint="https://example.com/a")
    dropped = finding(finding_id="F-2", endpoint="https://example.com/b")
    memory = memory_with(findings=[trusted, dropped])
    report = decide(
        memory,
        evidence=[
            verification(finding_id="F-1", proof_status="reproduced"),
            verification(finding_id="F-2", proof_status="not_reproduced"),
        ],
    )
    view = report.usable_memory(memory)
    assert [item["finding_id"] for item in view.findings] == ["F-1"]
    # The record itself is untouched: invalidation is an interpretation.
    assert [item["finding_id"] for item in memory.findings] == ["F-1", "F-2"]
    assert report.untrusted_keys() == {(ENTRY_FINDING, "id:F-2")}


def test_a_valid_decision_cannot_carry_a_reason():
    with pytest.raises(InvalidationError):
        InvalidationDecision(
            kind=ENTRY_FINDING,
            key="id:F-1",
            state=STATE_VALID,
            reason=REASON_EXPIRED,
            detail="",
        )
    with pytest.raises(InvalidationError):
        InvalidationDecision(
            kind=ENTRY_FINDING, key="id:F-1", state="fine", reason="", detail=""
        )
    with pytest.raises(InvalidationError):
        InvalidationDecision(
            kind=ENTRY_FINDING, key="id:F-1", state=STATE_INVALIDATED, reason="nope", detail=""
        )


def test_every_reason_is_in_the_closed_vocabulary():
    assert REASON_EXPIRED in INVALIDATION_REASONS
    assert REASON_AUTHORIZATION_CHANGED in INVALIDATION_REASONS
    assert REASON_DISPROVED in INVALIDATION_REASONS
    assert REASON_SUPERSEDED in INVALIDATION_REASONS
    assert REASON_EVIDENCE_MISSING in INVALIDATION_REASONS
    assert REASON_UNVERIFIABLE in INVALIDATION_REASONS


def test_digest_is_stable_and_changes_with_the_verdict():
    base = InvalidationDecision(
        kind=ENTRY_FINDING,
        key="id:F-1",
        state=STATE_INVALIDATED,
        reason=REASON_DISPROVED,
        detail="first wording",
        superseded_by="A-1",
        policy_fingerprint=DEFAULT_POLICY.fingerprint(),
    )
    restated = InvalidationDecision(
        kind=ENTRY_FINDING,
        key="id:F-1",
        state=STATE_INVALIDATED,
        reason=REASON_DISPROVED,
        detail="different wording, same verdict",
        superseded_by="A-1",
        policy_fingerprint=DEFAULT_POLICY.fingerprint(),
    )
    changed = InvalidationDecision(
        kind=ENTRY_FINDING,
        key="id:F-1",
        state=STATE_INVALIDATED,
        reason=REASON_DISPROVED,
        detail="first wording",
        superseded_by="A-2",
        policy_fingerprint=DEFAULT_POLICY.fingerprint(),
    )
    assert base.digest() == restated.digest()
    assert base.digest() != changed.digest()


def test_evaluation_is_deterministic():
    memory = memory_with(findings=[finding()], hypotheses=[hypothesis()])
    evidence = [verification(proof_status="not_reproduced")]
    first = decide(memory, evidence=evidence)
    second = decide(memory, evidence=evidence)
    assert [d.digest() for d in first.decisions] == [d.digest() for d in second.decisions]


def test_summary_reports_counts_and_never_the_scope_itself():
    report = decide(
        memory_with(findings=[finding()]), evidence=[verification(proof_status="not_reproduced")]
    )
    summary = report.summary()
    assert summary["counts"][STATE_INVALIDATED] == 1
    assert summary["authority_source"] == SOURCE_POSTGRES
    assert "authority_scope" not in summary
    assert "example.com" not in str(summary["authority_fingerprint"])


# --- store ----------------------------------------------------------------


@pytest.fixture()
def invalidation_store(tmp_path):
    store = get_invalidation_store(str(tmp_path / "inv.db"), force_backend="sqlite")
    yield store
    store.close()
    reset_invalidation_store()


def test_recording_the_same_verdict_twice_inserts_one_row(invalidation_store):
    report = decide(memory_with(findings=[finding()]), evidence=[])
    first = invalidation_store.record(
        ENGAGEMENT, report.decisions, decided_by="test"
    )
    second = invalidation_store.record(
        ENGAGEMENT, report.decisions, decided_by="test"
    )
    assert first == len(report.decisions)
    assert second == 0
    latest, truncated = invalidation_store.latest_with_status(ENGAGEMENT)
    assert not truncated
    assert len(latest) == len(report.decisions)


def test_a_changed_verdict_is_kept_beside_the_old_one(invalidation_store):
    old = InvalidationDecision(
        kind=ENTRY_FINDING,
        key="id:F-1",
        state=STATE_VALID,
        reason="",
        detail="nothing contradicted it",
        policy_fingerprint=DEFAULT_POLICY.fingerprint(),
    )
    new = InvalidationDecision(
        kind=ENTRY_FINDING,
        key="id:F-1",
        state=STATE_INVALIDATED,
        reason=REASON_DISPROVED,
        detail="a later attempt could not reproduce it",
        policy_fingerprint=DEFAULT_POLICY.fingerprint(),
    )
    invalidation_store.record(ENGAGEMENT, [old], decided_by="test")
    invalidation_store.record(ENGAGEMENT, [new], decided_by="test")

    latest, _ = invalidation_store.latest_with_status(ENGAGEMENT)
    assert [item.state for item in latest] == [STATE_INVALIDATED]
    history = invalidation_store.history(ENGAGEMENT, kind=ENTRY_FINDING, key="id:F-1")
    assert {item["state"] for item in history} == {STATE_VALID, STATE_INVALIDATED}


def test_store_rejects_an_anonymous_decision(invalidation_store):
    report = decide(memory_with(findings=[finding()]), evidence=[])
    with pytest.raises(InvalidationError):
        invalidation_store.record(ENGAGEMENT, report.decisions, decided_by="")
    with pytest.raises(InvalidationError):
        invalidation_store.record("", report.decisions, decided_by="test")


@pytest.mark.requires_db
def test_postgres_store_is_append_only(pg_dsn):
    """The migration's triggers are database behaviour, not Python behaviour.

    Uses fresh identifiers so the check can run repeatedly against the same
    database: the rows it writes cannot be removed (that is the property under
    test), so a fixed key would make the second run fail on the primary key.
    """
    import uuid

    import psycopg2

    engagement_id = f"{ENGAGEMENT}-{uuid.uuid4().hex}"
    digest = uuid.uuid4().hex
    retention_id = uuid.uuid4().hex

    with psycopg2.connect(pg_dsn) as conn, conn.cursor() as cursor:
        cursor.execute(
            "SELECT to_regclass('agent_memory_invalidations'),"
            " to_regclass('agent_memory_retention')"
        )
        if not all(cursor.fetchone()):
            pytest.skip("Phase 3 migration has not been applied to this database")
        cursor.execute(
            "INSERT INTO agent_memory_invalidations"
            " (engagement_id, digest, entry_kind, entry_key, state, reason,"
            "  decided_at) VALUES (%s, %s, 'finding', 'id:F-1', 'invalidated',"
            " 'disproved', '2026-12-07T12:00:00+00:00')",
            (engagement_id, digest),
        )
        cursor.execute(
            "INSERT INTO agent_memory_retention"
            " (id, engagement_id, action, deleted, reason, decided_at)"
            " VALUES (%s, %s, 'prune', 1, 'test', '2026-12-07T12:00:00+00:00')",
            (retention_id, engagement_id),
        )
        conn.commit()

        for statement, params in (
            (
                "UPDATE agent_memory_invalidations SET state = 'valid'"
                " WHERE engagement_id = %s AND digest = %s",
                (engagement_id, digest),
            ),
            (
                "DELETE FROM agent_memory_invalidations"
                " WHERE engagement_id = %s AND digest = %s",
                (engagement_id, digest),
            ),
            (
                "UPDATE agent_memory_retention SET deleted = 99 WHERE id = %s",
                (retention_id,),
            ),
            (
                "DELETE FROM agent_memory_retention WHERE id = %s",
                (retention_id,),
            ),
        ):
            with pytest.raises(psycopg2.errors.RaiseException):
                with conn.cursor() as inner:
                    inner.execute(statement, params)
            conn.rollback()


def test_sqlite_records_refuse_direct_update_and_delete(invalidation_store):
    """Append-only is a database property in local mode too, not a Python habit."""
    report = decide(memory_with(findings=[finding()]), evidence=[])
    invalidation_store.record(ENGAGEMENT, report.decisions, decided_by="test")
    retention_id = invalidation_store.record_retention(
        ENGAGEMENT,
        action="prune",
        deleted=1,
        kept_sequences=[10],
        pruned_sequences=[9],
        reason="test",
        decided_by="test",
    )

    connection = sqlite3.connect(invalidation_store.db_path)
    try:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute("UPDATE agent_memory_invalidations SET state = 'valid'")
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute("DELETE FROM agent_memory_invalidations")
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "UPDATE agent_memory_retention SET deleted = 99 WHERE id = ?",
                (retention_id,),
            )
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "DELETE FROM agent_memory_retention WHERE id = ?",
                (retention_id,),
            )
        connection.rollback()
    finally:
        connection.close()


def test_sqlite_replace_cannot_overwrite_a_stored_verdict(invalidation_store):
    """REPLACE deletes implicitly, and that delete does not fire DELETE triggers.

    A duplicate-key BEFORE INSERT guard is therefore required for the append-only
    claim to hold against ``INSERT OR REPLACE``; testing only UPDATE and DELETE
    left exactly this bypass open.
    """
    report = decide(memory_with(findings=[finding()]), evidence=[])
    invalidation_store.record(ENGAGEMENT, report.decisions, decided_by="test")
    digest = report.decisions[0].digest()
    original = invalidation_store.history(
        ENGAGEMENT, kind=ENTRY_FINDING, key=report.decisions[0].key
    )[0]["state"]

    connection = sqlite3.connect(invalidation_store.db_path)
    try:
        # Rewrite the verdict to `valid` while keeping the same primary key.
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "INSERT OR REPLACE INTO agent_memory_invalidations"
                " (engagement_id, digest, entry_kind, entry_key, state, reason,"
                "  detail, sequence, finding_id, evidence_refs, superseded_by,"
                "  recorded_at, policy_fingerprint, decided_by, decided_at, created_at)"
                " SELECT engagement_id, digest, entry_kind, entry_key, 'valid', '',"
                " detail, sequence, finding_id, evidence_refs, superseded_by,"
                " recorded_at, policy_fingerprint, decided_by, decided_at, created_at"
                " FROM agent_memory_invalidations"
                " WHERE engagement_id = ? AND digest = ?",
                (ENGAGEMENT, digest),
            )
        connection.rollback()
    finally:
        connection.close()

    history = invalidation_store.history(
        ENGAGEMENT, kind=ENTRY_FINDING, key=report.decisions[0].key
    )
    assert history[0]["state"] == original


def test_sqlite_replace_cannot_overwrite_a_retention_record(invalidation_store):
    retention_id = invalidation_store.record_retention(
        ENGAGEMENT,
        action="prune",
        deleted=2,
        kept_sequences=[10],
        pruned_sequences=[8, 9],
        reason="test",
        decided_by="test",
    )

    connection = sqlite3.connect(invalidation_store.db_path)
    try:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "INSERT OR REPLACE INTO agent_memory_retention"
                " (id, engagement_id, action, deleted, kept_sequences,"
                "  pruned_sequences, reason, decided_by, decided_at, created_at)"
                " SELECT id, engagement_id, 'plan', 0, kept_sequences,"
                " pruned_sequences, reason, decided_by, decided_at, created_at"
                " FROM agent_memory_retention WHERE id = ?",
                (retention_id,),
            )
        connection.rollback()
    finally:
        connection.close()

    record = invalidation_store.retention_history(ENGAGEMENT)[0]
    assert record["action"] == "prune"
    assert record["deleted"] == 2


def test_store_read_failure_is_not_reported_as_no_invalidations(tmp_path):
    store = get_invalidation_store(str(tmp_path / "inv.db"), force_backend="sqlite")
    store.close()
    with pytest.raises(InvalidationStoreUnavailable):
        store.latest_with_status(ENGAGEMENT)
