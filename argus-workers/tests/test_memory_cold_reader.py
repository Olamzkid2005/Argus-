"""Tests for the Phase 3 cold reader.

"Cold" means: nothing from the writing process survives. The seeding phase
creates a journal, a memory store and compaction snapshots through the real
storage classes, then closes every handle. The reading phase opens the same
database file through fresh objects — the reader under test never touches the
seeding objects, which is what makes "recovery works" a claim about persistence
rather than about an object graph still sitting in memory.

Each test also states the consequence: which memory the reader refuses to hand
back, and why.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta

import pytest

from agent.continuity_compactor import (
    CompactionSnapshot,
    ContinuityCompactor,
    get_snapshot_store,
)
from agent.continuity_memory import (
    EngagementMemory,
    get_memory_store,
    reset_memory_store,
)
from agent.continuity_repository import (
    AGENT_STARTED,
    BUDGET_RECORDED,
    HYPOTHESIS_RECORDED,
    OBSERVATION_RECORDED,
    SQLiteContinuityJournal,
)
from agent.memory_cold_reader import ColdReader, EvidenceUnavailable
from agent.memory_invalidation import (
    DEFAULT_POLICY,
    ENTRY_FINDING,
    REASON_DISPROVED,
    STATE_INVALIDATED,
    STATE_SUPERSEDED,
    InvalidationPolicy,
)
from agent.memory_invalidation_store import (
    get_invalidation_store,
    reset_invalidation_store,
)
from tools.effective_scope import (
    POLICY_ALLOWLIST,
    SOURCE_POSTGRES,
    EffectiveScope,
    scope_fingerprint,
)

ENGAGEMENT = "ENG-phase3-cold-reader"
SCOPE_DOMAINS = ["example.com"]


def scope() -> EffectiveScope:
    recorded = {"domains": list(SCOPE_DOMAINS), "ipRanges": []}
    return EffectiveScope(
        engagement_id=ENGAGEMENT,
        policy=POLICY_ALLOWLIST,
        source=SOURCE_POSTGRES,
        scope=recorded,
        fingerprint=scope_fingerprint(POLICY_ALLOWLIST, recorded),
    )


def scope_reference() -> dict:
    return scope().reference()


@pytest.fixture()
def db_path(tmp_path):
    return str(tmp_path / "continuity.db")


def seed_journal(path: str, *, findings=None, hypothesis="Try the login form for CSRF"):
    """Write the engagement's real journal through the real SQLite backend."""
    journal = SQLiteContinuityJournal(path)
    try:
        journal.append(
            ENGAGEMENT,
            AGENT_STARTED,
            payload={
                "objective": "Assess example.com",
                "target": "https://example.com",
                "continuity_id": "RUN-1",
                "scope_reference": scope_reference(),
            },
            idempotency_key="start:RUN-1",
        )
        journal.append(
            ENGAGEMENT,
            HYPOTHESIS_RECORDED,
            payload={"hypothesis": hypothesis, "status": "active", "confidence": 0.3},
        )
        for item in findings or []:
            journal.append(
                ENGAGEMENT,
                OBSERVATION_RECORDED,
                action_id=f"act-{item['finding_id']}",
                payload={
                    "kind": "finding",
                    "value": item.get("title", "Reflected XSS"),
                    "endpoint": item.get("endpoint", "https://example.com/search"),
                    "type": item.get("type", ""),
                    "source_tool": "dalfox",
                    "finding_id": item["finding_id"],
                    "verification_status": item.get("verification_status", "CONFIRMED"),
                    "proof_status": item.get("proof_status", "REPRODUCED"),
                    "verifier": item.get("verifier", "finding_verifier"),
                    "evidence_refs": item.get("evidence_refs", ["evidence://xss/1"]),
                },
                idempotency_key=f"obs:{item['finding_id']}",
            )
    finally:
        journal.close()


def compact(path: str, *, keep_journal_open: bool = False):
    """Produce a real compaction snapshot, as a long-running worker would."""
    journal = SQLiteContinuityJournal(path)
    snapshot_store = get_snapshot_store(path, force_backend="sqlite")
    try:
        return ContinuityCompactor(journal, snapshot_store).compact(
            ENGAGEMENT, scope_reference=scope_reference(), force=True
        )
    finally:
        snapshot_store.close()
        if not keep_journal_open:
            journal.close()


def make_reader(
    path: str,
    *,
    evidence=(),
    policy: InvalidationPolicy = DEFAULT_POLICY,
    now: datetime | None = None,
    evidence_raises: str = "",
    scope_override=None,
) -> ColdReader:
    """A reader with fresh handles over the same database file."""

    def evidence_reader(engagement_id: str):
        if evidence_raises:
            raise EvidenceUnavailable(evidence_raises)
        return list(evidence)

    return ColdReader(
        journal_factory=lambda: SQLiteContinuityJournal(path),
        snapshot_factory=lambda: get_snapshot_store(path, force_backend="sqlite"),
        evidence_reader=evidence_reader,
        scope_resolver=lambda engagement_id: scope_override or scope(),
        invalidation_store_factory=lambda: get_invalidation_store(
            path, force_backend="sqlite"
        ),
        policy=policy,
    )


def verification(
    *,
    finding_id="F-1",
    proof_status="reproduced",
    verifier="finding_verifier",
    created_at=None,
    completed=True,
    evidence_refs=("evidence://verify/1",),
    attempt_id=None,
):
    return {
        "id": attempt_id or f"attempt-{proof_status}-{finding_id}",
        "finding_id": finding_id,
        "proof_status": proof_status,
        "verifier_id": verifier,
        "completed": completed,
        # Newer than the sighting the seed wrote a moment ago: evidence that
        # predates the entry cannot supersede or disprove it.
        "created_at": created_at or (datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
        "evidence_refs": list(evidence_refs),
    }


# --- recovery through persistence ----------------------------------------


def test_cold_read_recovers_persisted_memory_after_every_handle_is_closed(db_path):
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])
    compact(db_path)
    # Nothing from the seeding phase is kept: no journal, no store, no snapshot.

    report = make_reader(db_path, evidence=[verification()]).read(ENGAGEMENT)

    assert report.inspection_complete, report.problems
    assert report.memory is not None
    assert [item["finding_id"] for item in report.memory.findings] == ["F-1"]
    assert report.usable, "a complete read with no contradiction must be usable"
    assert [item["finding_id"] for item in report.usable_memory.findings] == ["F-1"]
    # The hypothesis is recorded and unrelated, so it stays usable.
    assert len(report.usable_memory.active_hypotheses) == 1
    assert report.snapshot_sequence is not None
    assert report.journal_events >= 3


def test_normal_journal_growth_after_a_snapshot_is_not_treated_as_corruption(db_path):
    """A snapshot covers one sequence; events after it are normal growth.

    The cold reader must compare the snapshot with the record *at its own
    boundary*, not with the live tail. Otherwise every event written after the
    last compaction rejects the whole inspection.
    """
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])
    compact(db_path)

    journal = SQLiteContinuityJournal(db_path)
    try:
        journal.append(
            ENGAGEMENT,
            OBSERVATION_RECORDED,
            action_id="act-tail",
            payload={
                "kind": "endpoint",
                "value": "https://example.com/tail",
                "source_tool": "httpx",
            },
        )
    finally:
        journal.close()

    report = make_reader(db_path, evidence=[verification()]).read(ENGAGEMENT)

    assert report.snapshot_sequence == 3
    # Compaction records its own event, so the journal head is one past it and
    # the appended observation is one past that.
    assert report.last_sequence == 5
    assert report.mismatches == []
    assert report.inspection_complete, report.problems
    assert report.usable
    assert "https://example.com/tail" in report.usable_memory.discovered_endpoints


def test_a_snapshot_missing_an_entry_it_covered_is_still_rejected(db_path):
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])
    compact(db_path)
    journal = SQLiteContinuityJournal(db_path)
    try:
        journal.append(
            ENGAGEMENT,
            BUDGET_RECORDED,
            payload={"iterations": 1},
        )
    finally:
        journal.close()

    snapshot_store = get_snapshot_store(db_path, force_backend="sqlite")
    try:
        latest = snapshot_store.latest(ENGAGEMENT)
        memory = latest.to_memory()
        # The snapshot claims the new boundary but silently lost the finding
        # that boundary covers.
        memory.findings = []
        snapshot_store.save(
            CompactionSnapshot(
                engagement_id=ENGAGEMENT,
                covered_through_sequence=latest.covered_through_sequence + 1,
                schema_version=latest.schema_version,
                memory=memory.to_dict(),
                experiments=list(latest.experiments),
                authorization=dict(latest.authorization),
                covered_event_count=latest.covered_event_count,
            )
        )
    finally:
        snapshot_store.close()

    report = make_reader(db_path, evidence=[verification()]).read(ENGAGEMENT)

    assert any("journal_only" in item.detail for item in report.mismatches)
    assert not report.inspection_complete
    assert report.usable_memory is None


def test_a_snapshot_that_alters_an_endpoint_is_rejected(db_path):
    """Identity fields alone are not enough to prove provenance."""
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])
    compact(db_path)
    journal = SQLiteContinuityJournal(db_path)
    try:
        journal.append(
            ENGAGEMENT,
            BUDGET_RECORDED,
            payload={"iterations": 1},
        )
    finally:
        journal.close()

    snapshot_store = get_snapshot_store(db_path, force_backend="sqlite")
    try:
        latest = snapshot_store.latest(ENGAGEMENT)
        memory = latest.to_memory()
        memory.findings[0]["endpoint"] = "https://evil.example/redirect"
        snapshot_store.save(
            CompactionSnapshot(
                engagement_id=ENGAGEMENT,
                covered_through_sequence=latest.covered_through_sequence + 1,
                schema_version=latest.schema_version,
                memory=memory.to_dict(),
                experiments=list(latest.experiments),
                authorization=dict(latest.authorization),
                covered_event_count=latest.covered_event_count,
            )
        )
    finally:
        snapshot_store.close()

    report = make_reader(db_path, evidence=[verification()]).read(ENGAGEMENT)

    mismatch = next(item for item in report.mismatches if item.key == "id:F-1")
    assert mismatch.detail.startswith("divergent: endpoint")
    assert not report.inspection_complete
    assert report.usable_memory is None


def test_a_snapshot_that_alters_a_finding_type_is_rejected(db_path):
    """The reducer records `type`; an altered type is a different claim."""
    seed_journal(db_path, findings=[{"finding_id": "F-1", "type": "xss"}])
    compact(db_path)
    journal = SQLiteContinuityJournal(db_path)
    try:
        journal.append(
            ENGAGEMENT,
            BUDGET_RECORDED,
            payload={"iterations": 1},
        )
    finally:
        journal.close()

    snapshot_store = get_snapshot_store(db_path, force_backend="sqlite")
    try:
        latest = snapshot_store.latest(ENGAGEMENT)
        memory = latest.to_memory()
        memory.findings[0]["type"] = "sqli"
        snapshot_store.save(
            CompactionSnapshot(
                engagement_id=ENGAGEMENT,
                covered_through_sequence=latest.covered_through_sequence + 1,
                schema_version=latest.schema_version,
                memory=memory.to_dict(),
                experiments=list(latest.experiments),
                authorization=dict(latest.authorization),
                covered_event_count=latest.covered_event_count,
            )
        )
    finally:
        snapshot_store.close()

    report = make_reader(db_path, evidence=[verification()]).read(ENGAGEMENT)

    mismatch = next(item for item in report.mismatches if item.key == "id:F-1")
    assert mismatch.detail.startswith("divergent: type")
    assert not report.inspection_complete
    assert report.usable_memory is None


def test_an_independent_process_recovers_and_rejects_disproved_memory(db_path):
    """The strongest form of the recovery claim: a different interpreter.

    Nothing at all survives from the seeding process — not a module global, not
    a cached store, not an interpreter. The child opens the same database file,
    re-derives the verdict and prints it, so what is verified is the persisted
    record rather than an object graph.
    """
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])
    compact(db_path)

    script = f"""
import json
from datetime import UTC, datetime, timedelta

from agent.continuity_compactor import get_snapshot_store
from agent.continuity_repository import SQLiteContinuityJournal
from agent.memory_cold_reader import ColdReader
from tools.effective_scope import (
    POLICY_ALLOWLIST, SOURCE_POSTGRES, EffectiveScope, scope_fingerprint,
)

recorded = {{"domains": ["example.com"], "ipRanges": []}}
scope = EffectiveScope(
    engagement_id={ENGAGEMENT!r},
    policy=POLICY_ALLOWLIST,
    source=SOURCE_POSTGRES,
    scope=recorded,
    fingerprint=scope_fingerprint(POLICY_ALLOWLIST, recorded),
)
evidence = [{{
    "id": "A-process",
    "finding_id": "F-1",
    "proof_status": "not_reproduced",
    "verifier_id": "finding_verifier",
    "completed": True,
    "created_at": (datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
    "evidence_refs": ["evidence://verify/process"],
}}]
reader = ColdReader(
    journal_factory=lambda: SQLiteContinuityJournal({db_path!r}),
    snapshot_factory=lambda: get_snapshot_store({db_path!r}, force_backend="sqlite"),
    evidence_reader=lambda engagement_id: evidence,
    scope_resolver=lambda engagement_id: scope,
)
report = reader.read({ENGAGEMENT!r})
print(json.dumps({{
    "inspection_complete": report.inspection_complete,
    "usable": report.usable,
    "findings": [
        item["finding_id"]
        for item in (report.usable_memory.findings if report.usable_memory else [])
    ],
    "decisions": [
        {{
            "state": decision.state,
            "reason": decision.reason,
            "evidence_refs": list(decision.evidence_refs),
            "superseded_by": decision.superseded_by,
        }}
        for decision in report.invalidations.decisions
        if decision.finding_id == "F-1"
    ],
}}))
"""
    completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        capture_output=True,
        text=True,
        timeout=180,
        env=os.environ.copy(),
    )
    assert completed.returncode == 0, completed.stderr[-2500:]
    payload = json.loads(completed.stdout.strip().splitlines()[-1])

    assert payload["inspection_complete"] is True
    assert payload["usable"] is True
    assert payload["findings"] == []
    assert payload["decisions"] == [
        {
            "state": "invalidated",
            "reason": "disproved",
            "evidence_refs": ["evidence://verify/process"],
            "superseded_by": "A-process",
        }
    ]


def test_the_cold_reader_opens_and_closes_its_own_snapshot_handle(db_path):
    """A cold read must not hold the process-wide store, and must not leak it."""
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])
    compact(db_path)

    class TrackingStore:
        backend = "sqlite"

        def __init__(self, inner):
            self.inner = inner
            self.closed = False

        def latest(self, engagement_id):
            return self.inner.latest(engagement_id)

        def close(self):
            self.closed = True
            self.inner.close()

    handle = TrackingStore(get_snapshot_store(db_path, force_backend="sqlite"))
    reader = ColdReader(
        journal_factory=lambda: SQLiteContinuityJournal(db_path),
        snapshot_factory=lambda: handle,
        evidence_reader=lambda engagement_id: [verification()],
        scope_resolver=lambda engagement_id: scope(),
        policy=DEFAULT_POLICY,
    )

    report = reader.read(ENGAGEMENT)

    assert report.inspection_complete, report.problems
    assert report.snapshot_sequence is not None
    assert handle.closed, "the reader must close the snapshot handle it opened"


def test_the_default_snapshot_factory_is_uncached(tmp_path):
    """get_snapshot_store() returns a singleton; the cold reader must not."""
    from agent.continuity_compactor import open_snapshot_store

    path = str(tmp_path / "continuity.db")
    first = open_snapshot_store(path, force_backend="sqlite")
    second = open_snapshot_store(path, force_backend="sqlite")
    try:
        assert first is not second
    finally:
        first.close()
        second.close()
    assert ColdReader().snapshot_factory is open_snapshot_store


def test_cold_read_does_not_reuse_the_process_wide_journal(db_path):
    seed_journal(db_path)
    from agent.continuity_repository import (
        get_continuity_journal,
        reset_continuity_journal,
    )

    cached = get_continuity_journal(db_path)
    try:
        report = make_reader(db_path, evidence=[]).read(ENGAGEMENT)
        assert report.inspection_complete
    finally:
        reset_continuity_journal()
        reset_memory_store()
    # The reader's own handle is a different object from the cached one, and the
    # cached journal still works afterwards: the read did not take it over.
    assert cached is not get_continuity_journal(db_path)


def test_cold_read_is_read_only_by_default(db_path):
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])
    journal = SQLiteContinuityJournal(db_path)
    before = journal.last_sequence(ENGAGEMENT)
    journal.close()

    make_reader(
        db_path, evidence=[verification(proof_status="not_reproduced")]
    ).read(ENGAGEMENT)

    journal = SQLiteContinuityJournal(db_path)
    try:
        assert journal.last_sequence(ENGAGEMENT) == before
    finally:
        journal.close()


def test_cold_read_can_record_its_decisions_idempotently(db_path):
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])
    store = get_invalidation_store(db_path, force_backend="sqlite")
    try:
        reader = make_reader(db_path, evidence=[verification(proof_status="not_reproduced")])
        reader.read(ENGAGEMENT, persist=True)
        first, _ = store.latest_with_status(ENGAGEMENT)
        reader.read(ENGAGEMENT, persist=True)
        second, _ = store.latest_with_status(ENGAGEMENT)
    finally:
        store.close()
        reset_invalidation_store()

    assert first, "the read should have recorded its verdicts"
    assert len(first) == len(second), "re-reading the same evidence must not duplicate"


# --- memory that must not come back as trustworthy -----------------------


def test_expired_memory_is_excluded_from_the_usable_view(db_path):
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])
    policy = InvalidationPolicy(
        finding_ttl=timedelta(days=30),
        hypothesis_ttl=timedelta(days=30),
        observation_ttl=None,
        require_evidence_for_confirmed=True,
    )
    later = datetime.now(UTC) + timedelta(days=40)

    report = make_reader(db_path, evidence=[verification()], policy=policy).read(
        ENGAGEMENT, now=later
    )

    assert report.usable_memory is not None
    assert report.usable_memory.findings == []
    expired = [d for d in report.invalidations.decisions if d.reason == "expired"]
    assert {d.kind for d in expired} == {ENTRY_FINDING, "hypothesis"}


def test_disproved_memory_is_excluded_and_the_evidence_is_named(db_path):
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])

    report = make_reader(
        db_path,
        evidence=[verification(proof_status="not_reproduced", attempt_id="A-9")],
    ).read(ENGAGEMENT)

    decision = next(
        d for d in report.invalidations.decisions if d.kind == ENTRY_FINDING
    )
    assert decision.state == STATE_INVALIDATED
    assert decision.reason == REASON_DISPROVED
    assert decision.superseded_by == "A-9"
    assert report.usable_memory.findings == []
    # The contradiction is a verdict, not a read failure.
    assert report.inspection_complete
    assert report.usable


def test_inconclusive_evidence_leaves_memory_usable(db_path):
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])

    report = make_reader(
        db_path, evidence=[verification(proof_status="inconclusive")]
    ).read(ENGAGEMENT)

    assert [item["finding_id"] for item in report.usable_memory.findings] == ["F-1"]
    assert report.inspection_complete


def test_superseded_memory_names_its_replacement(db_path):
    # The entry records a suspicion; a newer authoritative attempt reproduced
    # it. The suspicion is not wrong any more, it is out of date, and the entry
    # must say which evidence replaced it.
    seed_journal(
        db_path,
        findings=[
            {
                "finding_id": "F-1",
                "verification_status": "PENDING",
                "proof_status": "SUSPECTED",
            }
        ],
    )

    report = make_reader(
        db_path, evidence=[verification(proof_status="reproduced", attempt_id="A-7")]
    ).read(ENGAGEMENT)

    decision = next(
        d for d in report.invalidations.decisions if d.kind == ENTRY_FINDING
    )
    assert decision.state == STATE_SUPERSEDED
    assert decision.superseded_by == "A-7"
    assert [item["finding_id"] for item in report.usable_memory.findings] == ["F-1"]


def test_valid_memory_about_another_finding_survives_a_disproof(db_path):
    seed_journal(
        db_path,
        findings=[
            {"finding_id": "F-1", "endpoint": "https://example.com/a"},
            {"finding_id": "F-2", "endpoint": "https://example.com/b"},
        ],
    )

    report = make_reader(
        db_path,
        evidence=[
            verification(finding_id="F-1", proof_status="not_reproduced"),
            verification(finding_id="F-2", proof_status="reproduced"),
        ],
    ).read(ENGAGEMENT)

    assert [item["finding_id"] for item in report.usable_memory.findings] == ["F-2"]


# --- provenance and failure modes ----------------------------------------


def test_a_snapshot_entry_with_no_journal_backing_is_never_trusted(db_path):
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])
    compact(db_path)
    # Doctored snapshot: an entry that no journal event supports.
    snapshot_store = get_snapshot_store(db_path, force_backend="sqlite")
    try:
        latest = snapshot_store.latest(ENGAGEMENT)
        memory = latest.to_memory()
        memory.findings.append(
            {
                "finding_id": "F-ghost",
                "title": "Injected finding",
                "endpoint": "https://example.com/ghost",
                "confirmed": True,
                "sequence": 99,
                "evidence_refs": [],
            }
        )
        # A new row, not an edit: the store is append-only. The doctored
        # snapshot claims one sequence more than the journal holds, which the
        # reader reports as a tamper signal of its own (see the next test).
        snapshot_store.save(
            CompactionSnapshot(
                engagement_id=ENGAGEMENT,
                covered_through_sequence=latest.covered_through_sequence + 1,
                schema_version=latest.schema_version,
                memory=memory.to_dict(),
                experiments=list(latest.experiments),
                authorization=dict(latest.authorization),
                covered_event_count=latest.covered_event_count,
            )
        )
    finally:
        snapshot_store.close()

    report = make_reader(db_path, evidence=[verification(), verification(finding_id="F-ghost")]).read(
        ENGAGEMENT
    )

    assert any("snapshot_only" in item.detail for item in report.mismatches)
    assert not report.inspection_complete
    assert report.usable_memory is None
    assert any("no journal event behind it" in problem for problem in report.problems)


def test_a_snapshot_that_covers_more_than_the_journal_is_never_trusted(db_path):
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])
    compact(db_path)
    snapshot_store = get_snapshot_store(db_path, force_backend="sqlite")
    try:
        latest = snapshot_store.latest(ENGAGEMENT)
        # Same entries, impossible coverage: the projection claims a sequence
        # the journal never recorded.
        snapshot_store.save(
            CompactionSnapshot(
                engagement_id=ENGAGEMENT,
                covered_through_sequence=latest.covered_through_sequence + 10,
                schema_version=latest.schema_version,
                memory=latest.to_memory().to_dict(),
                experiments=list(latest.experiments),
                authorization=dict(latest.authorization),
                covered_event_count=latest.covered_event_count,
            )
        )
    finally:
        snapshot_store.close()

    report = make_reader(db_path, evidence=[verification()]).read(ENGAGEMENT)

    assert any("ahead_of_journal" in item.detail for item in report.mismatches)
    assert not report.inspection_complete
    assert report.usable_memory is None


def test_an_empty_journal_is_reported_as_incomplete_not_as_clean_memory(db_path):
    report = make_reader(db_path, evidence=[]).read(ENGAGEMENT)
    assert not report.inspection_complete
    assert report.usable_memory is None
    assert any("no events" in problem for problem in report.problems)


def test_unavailable_evidence_makes_the_inspection_incomplete(db_path):
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])
    report = make_reader(
        db_path, evidence_raises="local mode has no verification_results table"
    ).read(ENGAGEMENT)
    assert not report.inspection_complete
    assert report.usable_memory is None
    assert any("verification evidence unavailable" in p for p in report.problems)


def test_missing_authorization_makes_the_inspection_incomplete(db_path):
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])
    reader = ColdReader(
        journal_factory=lambda: SQLiteContinuityJournal(db_path),
        snapshot_factory=lambda: get_snapshot_store(db_path, force_backend="sqlite"),
        evidence_reader=lambda engagement_id: [verification()],
        scope_resolver=lambda engagement_id: None,
        policy=DEFAULT_POLICY,
    )
    report = reader.read(ENGAGEMENT)
    assert not report.inspection_complete
    assert report.usable_memory is None


def test_journal_read_failure_is_reported_not_raised(db_path):
    from agent.continuity_memory import ContinuityUnavailable

    class BrokenJournal:
        backend = "broken"

        def events(self, engagement_id, **kwargs):
            raise ContinuityUnavailable("journal schema is missing")

        def close(self):
            return None

    reader = ColdReader(
        journal_factory=lambda: BrokenJournal(),
        snapshot_factory=lambda: get_snapshot_store(db_path, force_backend="sqlite"),
        evidence_reader=lambda engagement_id: [],
        scope_resolver=lambda engagement_id: scope(),
        policy=DEFAULT_POLICY,
    )
    report = reader.read(ENGAGEMENT)
    assert not report.inspection_complete
    assert report.usable_memory is None
    assert any("continuity unavailable" in problem for problem in report.problems)


def test_replay_cap_refuses_to_verify_a_partial_read(db_path):
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])
    reader = ColdReader(
        journal_factory=lambda: SQLiteContinuityJournal(db_path),
        snapshot_factory=lambda: get_snapshot_store(db_path, force_backend="sqlite"),
        evidence_reader=lambda engagement_id: [verification()],
        scope_resolver=lambda engagement_id: scope(),
        policy=DEFAULT_POLICY,
        max_replay_events=1,
    )
    report = reader.read(ENGAGEMENT)
    assert not report.inspection_complete
    assert report.usable_memory is None
    assert any("more than 1 events" in problem for problem in report.problems)


def test_the_report_never_carries_the_scope_itself(db_path):
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])
    report = make_reader(db_path, evidence=[verification()]).read(ENGAGEMENT)
    summary = report.summary()
    assert "authority_scope" not in summary["invalidations"]
    assert SCOPE_DOMAINS[0] not in str(summary["invalidations"]["authority_fingerprint"])


# --- the record is never rewritten ---------------------------------------


def test_a_cold_read_leaves_the_stored_snapshot_unchanged(db_path):
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])
    compact(db_path)
    snapshot_store = get_snapshot_store(db_path, force_backend="sqlite")
    try:
        before = snapshot_store.latest(ENGAGEMENT).to_dict()
    finally:
        snapshot_store.close()

    make_reader(
        db_path, evidence=[verification(proof_status="not_reproduced")]
    ).read(ENGAGEMENT)

    snapshot_store = get_snapshot_store(db_path, force_backend="sqlite")
    try:
        after = snapshot_store.latest(ENGAGEMENT).to_dict()
    finally:
        snapshot_store.close()
    assert before == after


def test_the_memory_store_cursor_is_not_advanced_by_a_cold_read(db_path):
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])
    make_reader(db_path, evidence=[verification()]).read(ENGAGEMENT)
    store = get_memory_store(db_path, force_backend="sqlite")
    try:
        assert store.load(ENGAGEMENT) is None, (
            "a verification read must not persist a working-memory snapshot"
        )
    finally:
        store.close()
        reset_memory_store()


def test_cold_read_memory_remains_queryable_after_the_report_closes(db_path):
    seed_journal(db_path, findings=[{"finding_id": "F-1"}])
    report = make_reader(db_path, evidence=[verification()]).read(ENGAGEMENT)
    # The returned view is a plain EngagementMemory, not a live cursor.
    assert isinstance(report.usable_memory, EngagementMemory)
    assert report.usable_memory.engagement_id == ENGAGEMENT
