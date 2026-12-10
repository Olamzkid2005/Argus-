"""Tests for the Phase 10 failure-to-pass verification gate.

The gate exists to refuse two shortcuts, so most of these tests are negative:
a status change is not a fix, a blocked or inconclusive re-check is not a fix,
a different procedure is not a fix, and a replayed observation is not a fix.
The positive path is the narrow one: a completed ``not_reproduced`` recorded
after the claim, under the baseline's procedure, with something captured.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

import runtime.fix_gate as fix_gate
from runtime.fix_gate import (
    OBSTACLE_BLOCKED,
    OBSTACLE_DIFFERENT_PROCEDURE,
    OBSTACLE_DUPLICATE_OBSERVATION,
    OBSTACLE_INCOMPLETE,
    OBSTACLE_INCONCLUSIVE,
    OBSTACLE_NO_BASELINE,
    OBSTACLE_NO_EVIDENCE,
    OBSTACLE_NO_OBSERVATION,
    OBSTACLE_NO_PROCEDURE,
    OBSTACLE_NOT_RECORDED,
    OBSTACLE_SUSPECTED,
    OBSTACLE_UNSUPPORTED,
    FixBaseline,
    FixGateError,
    FixObservation,
    FixOutcome,
    RemediationClaim,
    evaluate,
)
from runtime.fix_gate_store import (
    FixGateUnavailable,
    SQLiteFixGateStore,
    gate_verdict_resolver,
    new_observation_id,
)

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
LATER = T0 + timedelta(minutes=30)


def make_claim(**overrides) -> RemediationClaim:
    values = {
        "engagement_id": "eng-1",
        "finding_id": "finding-1",
        "issue": "sqli",
        "corrective_action": "parameterised the query",
        "claimed_at": T0,
        "claimed_by": "operator",
    }
    values.update(overrides)
    return RemediationClaim(**values)


def make_baseline(**overrides) -> FixBaseline:
    values = {
        "attempt_id": "attempt-baseline",
        "contract_id": "sql-injection-differential-response",
        "contract_version": "1.0.0",
        "reproduced_at": T0 - timedelta(hours=1),
    }
    values.update(overrides)
    return FixBaseline(**values)


def make_observation(**overrides) -> FixObservation:
    values = {
        "observation_id": "observation-1",
        "observed_at": LATER,
        "proof_status": "not_reproduced",
        "reproduced": False,
        "completed": True,
        "contract_id": "sql-injection-differential-response",
        "contract_version": "1.0.0",
        "verifier_id": "finding_verifier",
        "verifier_version": "1.0.0",
        "control_refs": ("control:same-request-benign-value",),
    }
    values.update(overrides)
    return FixObservation(**values)


class TestFixGateRefusesUnprovenFixes:
    """Every way a "fixed" claim can fail to be one."""

    def test_a_status_change_is_not_a_fix(self):
        decision = evaluate(make_claim(), baseline=make_baseline(), observations=[])
        assert decision.outcome is FixOutcome.UNPROVEN
        assert decision.obstacle == OBSTACLE_NO_OBSERVATION
        assert decision.requires_re_execution is True

    def test_an_observation_before_the_claim_does_not_count(self):
        stale = make_observation(observed_at=T0 - timedelta(minutes=1))
        decision = evaluate(
            make_claim(), baseline=make_baseline(), observations=[stale]
        )
        assert decision.outcome is FixOutcome.UNPROVEN
        assert decision.obstacle == OBSTACLE_NO_OBSERVATION

    def test_an_observation_at_the_claim_instant_does_not_count(self):
        same_instant = make_observation(observed_at=T0)
        decision = evaluate(
            make_claim(), baseline=make_baseline(), observations=[same_instant]
        )
        assert decision.outcome is FixOutcome.UNPROVEN
        assert decision.obstacle == OBSTACLE_NO_OBSERVATION

    def test_no_baseline_means_the_issue_was_never_demonstrated(self):
        decision = evaluate(make_claim(), baseline=None, observations=[make_observation()])
        assert decision.outcome is FixOutcome.UNPROVEN
        assert decision.obstacle == OBSTACLE_NO_BASELINE

    def test_blocked_is_not_a_fix(self):
        decision = evaluate(
            make_claim(),
            baseline=make_baseline(),
            observations=[
                make_observation(
                    proof_status="blocked",
                    reproduced=None,
                    blocked_reason="policy forbids re-testing this host",
                    control_refs=(),
                )
            ],
        )
        assert decision.outcome is FixOutcome.UNPROVEN
        assert decision.obstacle == OBSTACLE_BLOCKED
        assert "policy forbids re-testing this host" in decision.reason
        assert decision.requires_re_execution is True

    def test_inconclusive_is_not_a_fix(self):
        decision = evaluate(
            make_claim(),
            baseline=make_baseline(),
            observations=[
                make_observation(proof_status="inconclusive", reproduced=None)
            ],
        )
        assert decision.outcome is FixOutcome.UNPROVEN
        assert decision.obstacle == OBSTACLE_INCONCLUSIVE

    def test_unsupported_is_not_a_fix(self):
        decision = evaluate(
            make_claim(),
            baseline=make_baseline(),
            observations=[
                make_observation(proof_status="unsupported", reproduced=None)
            ],
        )
        assert decision.outcome is FixOutcome.UNPROVEN
        assert decision.obstacle == OBSTACLE_UNSUPPORTED

    def test_suspected_is_not_a_fix(self):
        decision = evaluate(
            make_claim(),
            baseline=make_baseline(),
            observations=[make_observation(proof_status="suspected", reproduced=None)],
        )
        assert decision.outcome is FixOutcome.UNPROVEN
        assert decision.obstacle == OBSTACLE_SUSPECTED

    def test_an_incomplete_run_is_not_a_negative(self):
        decision = evaluate(
            make_claim(),
            baseline=make_baseline(),
            observations=[make_observation(completed=False, error="timeout")],
        )
        assert decision.outcome is FixOutcome.UNPROVEN
        assert decision.obstacle == OBSTACLE_INCOMPLETE

    def test_a_different_procedure_cannot_reverse_the_baseline(self):
        decision = evaluate(
            make_claim(),
            baseline=make_baseline(),
            observations=[
                make_observation(contract_id="xss-reflected-differential-marker")
            ],
        )
        assert decision.outcome is FixOutcome.UNPROVEN
        assert decision.obstacle == OBSTACLE_DIFFERENT_PROCEDURE

    def test_a_different_contract_version_is_a_different_procedure(self):
        decision = evaluate(
            make_claim(),
            baseline=make_baseline(),
            observations=[make_observation(contract_version="2.0.0")],
        )
        assert decision.outcome is FixOutcome.UNPROVEN
        assert decision.obstacle == OBSTACLE_DIFFERENT_PROCEDURE

    @pytest.mark.parametrize("field", ["contract_id", "contract_version"])
    def test_a_baseline_without_procedure_identity_is_not_fixable(self, field):
        decision = evaluate(
            make_claim(),
            baseline=make_baseline(**{field: ""}),
            observations=[make_observation()],
        )
        assert decision.outcome is FixOutcome.UNPROVEN
        assert decision.obstacle == OBSTACLE_NO_PROCEDURE

    @pytest.mark.parametrize("field", ["contract_id", "contract_version"])
    def test_an_observation_without_procedure_identity_is_not_a_fix(self, field):
        decision = evaluate(
            make_claim(),
            baseline=make_baseline(),
            observations=[make_observation(**{field: "   "})],
        )
        assert decision.outcome is FixOutcome.UNPROVEN
        assert decision.obstacle == OBSTACLE_NO_PROCEDURE

    def test_two_empty_procedure_identities_do_not_match(self):
        # The defect: two anonymous records compared equal, so a payload that
        # named no procedure could reverse a baseline that named none.
        decision = evaluate(
            make_claim(),
            baseline=make_baseline(contract_id="", contract_version=""),
            observations=[make_observation(contract_id="", contract_version="")],
        )
        assert decision.outcome is FixOutcome.UNPROVEN
        assert decision.obstacle == OBSTACLE_NO_PROCEDURE

    def test_a_legacy_negative_without_a_procedure_is_unproven(self):
        # A legacy verifier response carries `verified: false` and no contract
        # identity. Compatibility must not let it through the gate.
        from cli.cmd.verify import _observation_from_result

        legacy = _observation_from_result(
            {"verification": {"verified": False, "controls": ["control:x"]}},
            observed_at=LATER,
        )
        assert legacy.proof_status == "not_reproduced"
        decision = evaluate(
            make_claim(), baseline=make_baseline(), observations=[legacy]
        )
        assert decision.outcome is FixOutcome.UNPROVEN
        assert decision.obstacle == OBSTACLE_NO_PROCEDURE

    def test_an_unrecorded_negative_is_not_a_fix(self):
        decision = evaluate(
            make_claim(),
            baseline=make_baseline(),
            observations=[make_observation(control_refs=())],
        )
        assert decision.outcome is FixOutcome.UNPROVEN
        assert decision.obstacle == OBSTACLE_NO_EVIDENCE

    def test_a_replayed_observation_is_not_a_fix(self):
        # The row identity is the baseline's, only the instant moved: this is an
        # old attempt presented as a fresh one, not a new observation.
        replay = make_observation(
            observation_id="attempt-baseline",
            observed_at=LATER,
        )
        decision = evaluate(
            make_claim(), baseline=make_baseline(), observations=[replay]
        )
        assert decision.outcome is FixOutcome.UNPROVEN
        assert decision.obstacle == OBSTACLE_DUPLICATE_OBSERVATION


class TestFixGateConfirmsOnlyAnObservedFix:
    """The narrow positive path, and what outranks it."""

    def test_a_new_completed_negative_is_a_fix(self):
        decision = evaluate(
            make_claim(), baseline=make_baseline(), observations=[make_observation()]
        )
        assert decision.outcome is FixOutcome.FIXED
        assert decision.obstacle == fix_gate.OBSTACLE_NONE
        assert decision.observation_id == "observation-1"
        assert decision.requires_re_execution is False

    def test_a_reproduction_is_present_even_without_a_baseline(self):
        # A fresh reproduction is evidence the issue exists. Reporting it as
        # "unproven" because there was no earlier baseline would hide a finding.
        decision = evaluate(
            make_claim(),
            baseline=None,
            observations=[
                make_observation(proof_status="reproduced", reproduced=True)
            ],
        )
        assert decision.outcome is FixOutcome.STILL_PRESENT

    def test_a_reproduction_after_the_claim_is_still_present(self):
        decision = evaluate(
            make_claim(),
            baseline=make_baseline(),
            observations=[
                make_observation(proof_status="reproduced", reproduced=True)
            ],
        )
        assert decision.outcome is FixOutcome.STILL_PRESENT
        assert decision.requires_re_execution is False

    def test_the_latest_observation_decides(self):
        # The first re-check looked clean, the second reproduced the issue. A
        # later reproduction outranks an earlier negative.
        decision = evaluate(
            make_claim(),
            baseline=make_baseline(),
            observations=[
                make_observation(observation_id="observation-1"),
                make_observation(
                    observation_id="observation-2",
                    observed_at=LATER + timedelta(minutes=5),
                    proof_status="reproduced",
                    reproduced=True,
                ),
            ],
        )
        assert decision.outcome is FixOutcome.STILL_PRESENT

    def test_only_post_claim_observations_are_considered(self):
        decision = evaluate(
            make_claim(),
            baseline=make_baseline(),
            observations=[
                make_observation(
                    observation_id="pre-claim",
                    observed_at=T0 - timedelta(minutes=10),
                    proof_status="reproduced",
                    reproduced=True,
                ),
                make_observation(observation_id="post-claim"),
            ],
        )
        assert decision.outcome is FixOutcome.FIXED
        assert decision.observation_id == "post-claim"

    def test_evidence_refs_alone_are_comparable(self):
        decision = evaluate(
            make_claim(),
            baseline=make_baseline(),
            observations=[
                make_observation(
                    control_refs=(), evidence_refs=("artifacts/response.html",)
                )
            ],
        )
        assert decision.outcome is FixOutcome.FIXED


class TestFixGateFailsClosed:
    """Malformed input raises instead of degrading into a verdict."""

    def test_a_naive_claim_instant_is_refused(self):
        with pytest.raises(FixGateError, match="timezone-aware"):
            evaluate(
                make_claim(claimed_at=datetime(2026, 1, 1, 12, 0)),
                baseline=make_baseline(),
                observations=[make_observation()],
            )

    def test_a_naive_observation_instant_is_refused(self):
        with pytest.raises(FixGateError, match="timezone-aware"):
            evaluate(
                make_claim(),
                baseline=make_baseline(),
                observations=[
                    make_observation(observed_at=datetime(2026, 1, 1, 12, 30))
                ],
            )

    def test_an_unknown_proof_status_is_refused(self):
        with pytest.raises(FixGateError, match="unknown proof status"):
            evaluate(
                make_claim(),
                baseline=make_baseline(),
                observations=[make_observation(proof_status="probably-fine")],
            )

    def test_a_claim_without_a_finding_is_refused(self):
        with pytest.raises(FixGateError, match="finding id"):
            evaluate(
                make_claim(finding_id=""),
                baseline=make_baseline(),
                observations=[make_observation()],
            )

    def test_a_claim_without_an_instant_is_refused(self):
        with pytest.raises(FixGateError, match="instant"):
            evaluate(
                make_claim(claimed_at=None),
                baseline=make_baseline(),
                observations=[make_observation()],
            )

    def test_an_observation_without_an_id_is_refused(self):
        with pytest.raises(FixGateError, match="observation requires an id"):
            evaluate(
                make_claim(),
                baseline=make_baseline(),
                observations=[make_observation(observation_id="")],
            )

    def test_a_replayed_bad_record_is_not_skipped(self):
        # A malformed record must not be ignored because it sorts early or late.
        with pytest.raises(FixGateError):
            evaluate(
                make_claim(),
                baseline=make_baseline(),
                observations=[
                    make_observation(),
                    make_observation(observation_id="bad", proof_status=""),
                ],
            )


class TestFixGateNeverDecidesAuthorization:
    """Hard ordering constraint 1: the gate sits behind the scope check."""

    def test_the_scope_reference_is_echoed_not_interpreted(self):
        decision = evaluate(
            make_claim(),
            baseline=make_baseline(),
            observations=[make_observation()],
            scope_reference="pre-gate:engagement:eng-1",
        )
        assert decision.scope_reference == "pre-gate:engagement:eng-1"

    def test_a_blocked_check_is_not_a_fix_whatever_the_reference_says(self):
        decision = evaluate(
            make_claim(),
            baseline=make_baseline(),
            observations=[make_observation(proof_status="blocked", reproduced=None)],
            scope_reference="pre-gate:engagement:eng-1",
        )
        assert decision.outcome is FixOutcome.UNPROVEN

    def test_the_gate_imports_no_authorization_module(self):
        source = Path(fix_gate.__file__).read_text(encoding="utf-8")
        for forbidden in (
            "tools.scope_validator",
            "tools.effective_scope",
            "runtime.engagement_policy",
            "runtime.pre_gate",
            "aee.manager",
        ):
            assert forbidden not in source, (
                f"{forbidden} must not be imported by the fix gate: the gate "
                "decides whether to re-execute, never whether a request is allowed"
            )


class TestFixGateStore:
    """The append-only record the gate reads its verdict from."""

    @pytest.fixture()
    def store(self, tmp_path):
        store = SQLiteFixGateStore(str(tmp_path / "remediation.db"))
        yield store
        store.close()

    def _record(self, store, *, decided=True):
        claim = make_claim()
        stored = store.record_claim(claim, baseline=make_baseline())
        observation = make_observation()
        store.record_observation(
            stored.claim_id,
            observation,
            decision=evaluate(
                claim, baseline=make_baseline(), observations=[observation]
            )
            if decided
            else None,
        )
        return stored

    def test_a_recorded_attempt_reaches_fixed(self, store):
        stored = self._record(store)
        decision = store.evaluate(stored.claim_id)
        assert decision is not None
        assert decision.outcome is FixOutcome.FIXED

    def test_the_verdict_survives_reopening_the_store(self, tmp_path):
        path = str(tmp_path / "remediation.db")
        first = SQLiteFixGateStore(path)
        stored = self._record(first)
        first.close()

        second = SQLiteFixGateStore(path)
        try:
            decision = second.evaluate(stored.claim_id)
            assert decision is not None
            assert decision.outcome is FixOutcome.FIXED
            assert [obs.observation_id for obs in second.observations(stored.claim_id)] == [
                "observation-1"
            ]
        finally:
            second.close()

    def test_observations_cannot_be_updated(self, store):
        stored = self._record(store)
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            store._conn.execute(
                "UPDATE remediation_observations SET proof_status = 'reproduced' "
                "WHERE claim_id = ?",
                (stored.claim_id,),
            )

    def test_observations_cannot_be_deleted(self, store):
        stored = self._record(store)
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            store._conn.execute(
                "DELETE FROM remediation_observations WHERE claim_id = ?",
                (stored.claim_id,),
            )

    def test_claims_cannot_be_updated(self, store):
        self._record(store)
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            store._conn.execute(
                "UPDATE remediation_claims SET claimed_at = claimed_at"
            )

    def test_claims_cannot_be_deleted(self, store):
        stored = self._record(store)
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            store._conn.execute("DELETE FROM remediation_claims")
        assert store.get_claim(stored.claim_id) is not None

    def test_recursive_triggers_are_enabled(self, store):
        # REPLACE deletes the conflicting row before inserting; SQLite fires
        # delete triggers for that only with recursive triggers on.
        value = store._conn.execute("PRAGMA recursive_triggers").fetchone()[0]
        assert value == 1

    def test_a_claim_cannot_be_replaced(self, store):
        stored = self._record(store)
        before = store.get_claim(stored.claim_id)
        assert before is not None
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            store._conn.execute(
                "INSERT OR REPLACE INTO remediation_claims "
                "(id, engagement_id, finding_id, claimed_at, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    stored.claim_id,
                    "eng-1",
                    "finding-1",
                    T0.isoformat(),
                    "attacker-supplied",
                ),
            )
        after = store.get_claim(stored.claim_id)
        assert after is not None
        assert after.claim.corrective_action == before.claim.corrective_action
        assert after.claim.issue == before.claim.issue

    def test_an_observation_cannot_be_replaced(self, store):
        stored = self._record(store)
        before = store.observations(stored.claim_id)
        assert [observation.proof_status for observation in before] == [
            "not_reproduced"
        ]
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            store._conn.execute(
                "INSERT OR REPLACE INTO remediation_observations "
                "(id, claim_id, observed_at, proof_status, completed, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    "observation-1",
                    stored.claim_id,
                    (LATER + timedelta(minutes=5)).isoformat(),
                    "reproduced",
                    1,
                    "attacker-supplied",
                ),
            )
        after = store.observations(stored.claim_id)
        assert [observation.proof_status for observation in after] == [
            "not_reproduced"
        ]
        assert [observation.observed_at for observation in after] == [
            observation.observed_at for observation in before
        ]

    def test_a_replayed_observation_id_is_refused(self, store):
        stored = self._record(store)
        with pytest.raises(FixGateUnavailable):
            store.record_observation(
                stored.claim_id, make_observation(observed_at=LATER + timedelta(minutes=1))
            )

    def test_recording_the_same_claim_twice_is_idempotent(self, store):
        first = store.record_claim(make_claim(), baseline=make_baseline())
        second = store.record_claim(make_claim(), baseline=make_baseline())
        assert first.claim_id == second.claim_id
        assert len(store.history("eng-1", "finding-1")) == 1

    def test_history_is_newest_first(self, store):
        store.record_claim(make_claim(), baseline=make_baseline())
        store.record_claim(
            make_claim(claimed_at=T0 + timedelta(hours=1)), baseline=make_baseline()
        )
        history = store.history("eng-1", "finding-1")
        assert len(history) == 2
        assert history[0].claim.claimed_at > history[1].claim.claimed_at

    def test_latest_claim_is_the_most_recent(self, store):
        store.record_claim(make_claim(), baseline=make_baseline())
        store.record_claim(
            make_claim(claimed_at=T0 + timedelta(hours=1), corrective_action="second"),
            baseline=make_baseline(),
        )
        latest = store.latest_claim("eng-1", "finding-1")
        assert latest is not None
        assert latest.claim.corrective_action == "second"

    def test_history_orders_by_instant_not_by_offset_text(self, store):
        # 10:00+02:00 is 08:00 UTC, earlier than 08:30 UTC, but its timestamp
        # string sorts later. The store must normalise before writing, or
        # ``ORDER BY claimed_at`` picks the older claim as the latest.
        earlier = store.record_claim(
            make_claim(
                claimed_at=datetime(
                    2026, 1, 1, 10, 0, tzinfo=timezone(timedelta(hours=2))
                )
            ),
            baseline=make_baseline(),
        )
        later = store.record_claim(
            make_claim(claimed_at=datetime(2026, 1, 1, 8, 30, tzinfo=UTC)),
            baseline=make_baseline(),
        )

        stored_text = store._conn.execute(
            "SELECT claimed_at FROM remediation_claims WHERE id = ?",
            (earlier.claim_id,),
        ).fetchone()[0]
        assert stored_text == "2026-01-01T08:00:00+00:00"

        latest = store.latest_claim("eng-1", "finding-1")
        assert latest is not None
        assert latest.claim_id == later.claim_id
        assert [stored.claim_id for stored in store.history("eng-1", "finding-1")] == [
            later.claim_id,
            earlier.claim_id,
        ]

    def test_observations_are_ordered_by_instant_across_offsets(self, store):
        stored = self._record(store)  # observation-1 at LATER (12:30 UTC)
        store.record_observation(
            stored.claim_id,
            make_observation(
                observation_id="observation-offset",
                observed_at=datetime(
                    2026, 1, 1, 13, 15, tzinfo=timezone(timedelta(hours=2))
                ),  # 11:15 UTC, earlier than observation-1
            ),
        )

        assert [
            observation.observation_id
            for observation in store.observations(stored.claim_id)
        ] == ["observation-offset", "observation-1"]

    def test_a_missing_claim_evaluates_to_none(self, store):
        assert store.get_claim("does-not-exist") is None
        assert store.evaluate("does-not-exist") is None

    def test_a_naive_claim_timestamp_is_refused_before_writing(self, store):
        with pytest.raises(FixGateError, match="timezone-aware"):
            store.record_claim(
                make_claim(claimed_at=datetime(2026, 1, 1, 12, 0)),
                baseline=make_baseline(),
            )

    def test_observation_ids_are_fresh_per_attempt(self):
        assert new_observation_id() != new_observation_id()


class TestVerifyWiring:
    """The helpers ``argus verify`` uses to build a claim and observation."""

    def test_a_legacy_reproduction_is_a_baseline(self):
        """A historical reproduced row (with its verifier block) is a baseline."""
        from cli.cmd.verify import _baseline_from_finding

        baseline = _baseline_from_finding(
            {
                "id": "f-1",
                "evidence": {
                    "proof_status": "reproduced",
                    "proof_evidence_refs": ["evidence/request.txt"],
                    "verification_contract_id": "sql-injection-differential-response",
                    "verification_contract_version": "1.0.0",
                    "verifier_id": "finding_verifier.sqli_differential",
                    "verifier_version": "1.0.0",
                    "verification_timestamp": "2026-12-03T00:00:00+00:00",
                    "real_http": True,
                },
            }
        )
        assert baseline is not None
        assert baseline.attempt_id == "finding:f-1"

    def test_an_unattested_proof_is_not_a_new_baseline(self):
        """A proof shape without the real-HTTP attestation proves nothing new."""
        from cli.cmd.verify import _baseline_from_finding

        baseline = _baseline_from_finding(
            {
                "id": "f-1",
                "evidence": {
                    "proof_status": "reproduced",
                    "proof_evidence_refs": ["evidence/request.txt"],
                },
            }
        )
        assert baseline is None

    def test_a_scanner_claim_is_not_a_baseline(self):
        from cli.cmd.verify import _baseline_from_finding

        baseline = _baseline_from_finding(
            {
                "id": "f-1",
                "source_tool": "nuclei",
                "evidence": {"verification": {"verified": True}},
            }
        )
        assert baseline is None

    def test_a_negative_is_not_a_baseline(self):
        from cli.cmd.verify import _baseline_from_finding

        assert (
            _baseline_from_finding(
                {"id": "f-1", "evidence": {"verification": {"verified": False}}}
            )
            is None
        )

    def test_an_empty_evidence_block_is_not_a_baseline(self):
        from cli.cmd.verify import _baseline_from_finding

        assert _baseline_from_finding({"id": "f-1", "evidence": {}}) is None

    def test_a_legacy_payload_maps_conservatively(self):
        from cli.cmd.verify import _observation_from_result

        observation = _observation_from_result(
            {"verification": {"verified": False, "controls": ["control:x"]}},
            observed_at=LATER,
        )
        assert observation.proof_status == "not_reproduced"
        assert observation.control_refs == ("control:x",)

        silent = _observation_from_result(
            {"verification": {"verified": None}}, observed_at=LATER
        )
        assert silent.proof_status == "inconclusive"
        assert silent.reproduced is None

    def test_an_error_is_an_incomplete_observation(self):
        from cli.cmd.verify import _observation_from_result

        observation = _observation_from_result(
            {"verification": {"verified": False, "error": "connect timeout"}},
            observed_at=LATER,
        )
        assert observation.completed is False
        decision = evaluate(
            make_claim(), baseline=make_baseline(), observations=[observation]
        )
        assert decision.obstacle == OBSTACLE_INCOMPLETE

    def test_the_cli_records_before_it_reports_fixed(self, tmp_path):
        from cli.cmd.verify import _decide

        store = SQLiteFixGateStore(str(tmp_path / "remediation.db"))
        try:
            decision = _decide(
                store,
                claim=make_claim(),
                baseline=make_baseline(),
                observation=make_observation(),
            )
            assert decision.outcome is FixOutcome.FIXED
            stored = store.latest_claim("eng-1", "finding-1")
            assert stored is not None
            assert len(store.observations(stored.claim_id)) == 1
            # The audit note beside the attempt records what the gate concluded
            # from it; the verdict is still recomputed, never read from here.
            note = store._conn.execute(
                "SELECT decision_outcome, decision_obstacle, decision_reason "
                "FROM remediation_observations WHERE claim_id = ?",
                (stored.claim_id,),
            ).fetchone()
            assert note[0] == "fixed"
            assert note[1] == "none"
            assert "did not reproduce" in note[2]
        finally:
            store.close()

    def test_an_unrecorded_attempt_cannot_be_reported_fixed(self):
        from cli.cmd.verify import _decide

        decision = _decide(
            None,
            claim=make_claim(),
            baseline=make_baseline(),
            observation=make_observation(),
        )
        assert decision.outcome is FixOutcome.UNPROVEN
        assert decision.obstacle == OBSTACLE_NOT_RECORDED

    def test_a_finding_without_a_baseline_is_unproven_but_recorded(self, tmp_path):
        from cli.cmd.verify import _decide

        path = str(tmp_path / "remediation.db")
        store = SQLiteFixGateStore(path)
        try:
            decision = _decide(
                store,
                claim=make_claim(),
                baseline=None,
                observation=make_observation(),
            )
            assert decision.outcome is FixOutcome.UNPROVEN
            assert decision.obstacle == OBSTACLE_NO_BASELINE
            stored = store.latest_claim("eng-1", "finding-1")
            assert stored is not None
            assert stored.baseline is None
            assert [
                observation.observation_id
                for observation in store.observations(stored.claim_id)
            ] == ["observation-1"]
        finally:
            store.close()

        # The point of recording an attempt with no baseline is that the next
        # reader sees it: the claim and its observation survive a reopen.
        reopened = SQLiteFixGateStore(path)
        try:
            stored = reopened.latest_claim("eng-1", "finding-1")
            assert stored is not None
            assert stored.baseline is None
            assert [
                observation.observation_id
                for observation in reopened.observations(stored.claim_id)
            ] == ["observation-1"]
            decision = reopened.evaluate(stored.claim_id)
            assert decision is not None
            assert decision.outcome is FixOutcome.UNPROVEN
            assert decision.obstacle == OBSTACLE_NO_BASELINE
        finally:
            reopened.close()

    def test_a_failed_observation_write_cannot_produce_fixed(self, tmp_path):
        from cli.cmd.verify import _decide

        store = SQLiteFixGateStore(str(tmp_path / "remediation.db"))
        try:
            def boom(*args, **kwargs):
                raise FixGateUnavailable("disk full")

            store.record_observation = boom
            decision = _decide(
                store,
                claim=make_claim(),
                baseline=make_baseline(),
                observation=make_observation(),
            )
            assert decision.outcome is FixOutcome.UNPROVEN
            assert decision.obstacle == OBSTACLE_NOT_RECORDED
        finally:
            store.close()

    def test_an_unrecordable_attempt_without_a_baseline_is_not_recorded(self):
        from cli.cmd.verify import _decide

        decision = _decide(
            None,
            claim=make_claim(),
            baseline=None,
            observation=make_observation(),
        )
        assert decision.outcome is FixOutcome.UNPROVEN
        assert decision.obstacle == OBSTACLE_NOT_RECORDED


class TestFixGateVocabularyParity:
    """The gate mirrors the proof vocabulary instead of importing a higher layer."""

    def test_the_mirrored_vocabulary_matches_the_shared_one(self):
        from tools.verification.proof_status import ProofStatus

        assert tuple(str(status) for status in ProofStatus) == fix_gate.PROOF_STATUSES

    def test_the_gate_does_not_import_the_tools_layer(self):
        source = Path(fix_gate.__file__).read_text(encoding="utf-8")
        assert "from tools." not in source
        assert "import tools" not in source


class TestScanDiffAbsenceIsNotAFix:
    """The second producer of `fixed`: continuous-monitoring scan diff."""

    def test_an_absent_finding_without_a_verdict_is_not_observed(self):
        from scan_diff_engine import ScanDiffEngine

        assert (
            ScanDiffEngine.classify_absent_finding({"id": "f-1"}, None)
            == ScanDiffEngine.CAT_NOT_OBSERVED
        )

    def test_only_a_fixed_verdict_marks_a_finding_fixed(self):
        from scan_diff_engine import ScanDiffEngine

        assert (
            ScanDiffEngine.classify_absent_finding({"id": "f-1"}, {"f-1": "fixed"})
            == ScanDiffEngine.CAT_FIXED
        )
        for verdict in ("unproven", "still_present", "", "garbage"):
            assert (
                ScanDiffEngine.classify_absent_finding(
                    {"id": "f-1"}, {"f-1": verdict}
                )
                == ScanDiffEngine.CAT_NOT_OBSERVED
            )

    def test_the_first_scan_reports_an_empty_not_observed_bucket(self):
        from scan_diff_engine import ScanDiffEngine

        result = ScanDiffEngine(None).diff(None, "curr")
        assert result["not_observed"] == []
        assert result["summary"]["not_observed_count"] == 0

    def test_a_load_failure_reports_an_empty_not_observed_bucket(self):
        from scan_diff_engine import ScanDiffEngine

        empty = ScanDiffEngine._empty_diff()
        assert empty["not_observed"] == []
        assert empty["summary"]["not_observed_count"] == 0

    def test_a_resolver_callable_is_used_per_finding(self):
        from scan_diff_engine import ScanDiffEngine

        seen: list[str] = []

        def resolver(finding_id: str) -> str:
            seen.append(finding_id)
            return "fixed"

        assert (
            ScanDiffEngine.classify_absent_finding({"id": "f-1"}, resolver)
            == ScanDiffEngine.CAT_FIXED
        )
        assert seen == ["f-1"]

    def test_a_finding_without_an_id_is_never_fixed(self):
        from scan_diff_engine import ScanDiffEngine

        # Without an id a claim cannot be matched to the finding, so even a
        # `fixed` entry keyed by the empty string must not promote it.
        assert (
            ScanDiffEngine.classify_absent_finding({}, {"": "fixed"})
            == ScanDiffEngine.CAT_NOT_OBSERVED
        )
        assert (
            ScanDiffEngine.classify_absent_finding({}, {})
            == ScanDiffEngine.CAT_NOT_OBSERVED
        )


class TestGateVerdictResolver:
    """The resolver auto-close depends on must fail closed and pick the newest."""

    @pytest.fixture()
    def store(self, tmp_path):
        store = SQLiteFixGateStore(str(tmp_path / "remediation.db"))
        yield store
        store.close()

    @staticmethod
    def _record(store, *, engagement, claimed_at, status, observation_id):
        claim = make_claim(engagement_id=engagement, claimed_at=claimed_at)
        stored = store.record_claim(claim, baseline=make_baseline())
        store.record_observation(
            stored.claim_id,
            make_observation(
                observation_id=observation_id,
                observed_at=claimed_at + timedelta(minutes=5),
                proof_status=status,
                reproduced=status == "reproduced",
            ),
        )
        return stored

    def test_no_claim_resolves_to_empty(self, store):
        assert gate_verdict_resolver(("eng-1",), store=store)("finding-1") == ""

    def test_a_confirmed_fix_resolves_to_fixed(self, store):
        self._record(
            store,
            engagement="eng-1",
            claimed_at=T0,
            status="not_reproduced",
            observation_id="obs-1",
        )
        resolver = gate_verdict_resolver(("eng-1",), store=store)
        assert resolver("finding-1") == "fixed"

    def test_an_unproven_claim_does_not_resolve_to_fixed(self, store):
        store.record_claim(make_claim(), baseline=make_baseline())
        resolver = gate_verdict_resolver(("eng-1",), store=store)
        assert resolver("finding-1") == "unproven"

    def test_a_newer_fix_outranks_an_older_reproduction(self, store):
        # The older engagement says the issue was still present; the newer one
        # says it was fixed afterwards. Picking the first engagement would
        # return `still_present` and reopen a fixed finding.
        self._record(
            store,
            engagement="eng-old",
            claimed_at=T0,
            status="reproduced",
            observation_id="obs-old",
        )
        self._record(
            store,
            engagement="eng-new",
            claimed_at=T0 + timedelta(hours=1),
            status="not_reproduced",
            observation_id="obs-new",
        )
        resolver = gate_verdict_resolver(("eng-old", "eng-new"), store=store)
        assert resolver("finding-1") == "fixed"

    def test_a_newer_reproduction_outranks_an_older_fix(self, store):
        self._record(
            store,
            engagement="eng-old",
            claimed_at=T0,
            status="not_reproduced",
            observation_id="obs-old",
        )
        self._record(
            store,
            engagement="eng-new",
            claimed_at=T0 + timedelta(hours=1),
            status="reproduced",
            observation_id="obs-new",
        )
        resolver = gate_verdict_resolver(("eng-old", "eng-new"), store=store)
        assert resolver("finding-1") == "still_present"

    def test_a_claim_in_only_one_engagement_is_used(self, store):
        self._record(
            store,
            engagement="eng-prev",
            claimed_at=T0,
            status="not_reproduced",
            observation_id="obs-1",
        )
        resolver = gate_verdict_resolver(("eng-current", "eng-prev"), store=store)
        assert resolver("finding-1") == "fixed"

    def test_equal_instants_are_broken_deterministically(self, store):
        first = self._record(
            store,
            engagement="eng-a",
            claimed_at=T0,
            status="reproduced",
            observation_id="obs-a",
        )
        second = self._record(
            store,
            engagement="eng-b",
            claimed_at=T0,
            status="not_reproduced",
            observation_id="obs-b",
        )
        winner = max((first, second), key=lambda stored: stored.claim_id)
        expected = "fixed" if winner.claim_id == second.claim_id else "still_present"
        forward = gate_verdict_resolver(("eng-a", "eng-b"), store=store)(
            "finding-1"
        )
        backward = gate_verdict_resolver(("eng-b", "eng-a"), store=store)(
            "finding-1"
        )
        assert forward == backward == expected

    def test_an_unreadable_engagement_resolves_to_empty(self, store):
        self._record(
            store,
            engagement="eng-1",
            claimed_at=T0,
            status="not_reproduced",
            observation_id="obs-1",
        )

        def latest(engagement, finding):
            if engagement == "eng-broken":
                raise FixGateUnavailable("database is down")
            return store.latest_claim(engagement, finding)

        stub = SimpleNamespace(latest_claim=latest, evaluate=store.evaluate)
        assert gate_verdict_resolver(("eng-1", "eng-broken"), store=stub)(
            "finding-1"
        ) == ""

    def test_a_claim_without_an_instant_cannot_be_chosen(self):
        stub = SimpleNamespace(
            latest_claim=lambda engagement, finding: SimpleNamespace(
                claim_id="c-1", claim=SimpleNamespace(claimed_at=None)
            )
        )
        assert gate_verdict_resolver(("eng-1",), store=stub)("finding-1") == ""

    def test_a_verdict_read_failure_resolves_to_empty(self, store):
        self._record(
            store,
            engagement="eng-1",
            claimed_at=T0,
            status="not_reproduced",
            observation_id="obs-1",
        )

        def boom(claim_id):
            raise FixGateUnavailable("record disappeared")

        stub = SimpleNamespace(latest_claim=store.latest_claim, evaluate=boom)
        assert gate_verdict_resolver(("eng-1",), store=stub)("finding-1") == ""
