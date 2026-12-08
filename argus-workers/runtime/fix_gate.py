"""The failure-to-pass verification gate (Phase 10, S12 VDH/VVS).

A finding is reported fixed when a *new observation* shows the issue no longer
reproduces. Nothing weaker counts. The chain a fix has to establish is:

    failure (baseline) -> identified issue -> corrective action
        -> re-execution -> new evidence -> status

This module is that rule, and only that rule. It is deterministic: no model
call, no heuristic confidence, no "the scanner didn't see it again so it must be
gone". The two shortcuts it exists to refuse are:

* **Absence is not a fix.** ``inconclusive``, ``blocked``, ``unsupported`` and
  ``suspected`` never establish that an issue is gone. ``blocked`` in particular
  means the check was not allowed to run, which is the opposite of evidence.
* **An anonymous negative is not a negative.** Both the baseline and the
  re-execution must name the same non-empty contract id and version. Two
  records that both omit the procedure are not "the same procedure", so a
  legacy ``verified: false`` payload cannot establish a fix.

A status edit is not an observation either: a caller cannot reach ``FIXED`` by
relabelling a row. It needs an observation recorded after the claim, under the
same named procedure that demonstrated the issue, carrying something to compare.

The append-only store in :mod:`runtime.fix_gate_store` is what makes "new" mean
new: every attempt is its own row, and a replayed result reuses its row instead
of moving a timestamp, so replaying old evidence cannot manufacture a pass.

Deliberately not here
---------------------

This module never evaluates authorization. The fix gate decides whether to
re-execute; the re-execution must still run behind the deterministic scope
check (Phase 6) and the read-only pre-gate (Phase 7). ``scope_reference`` is
echoed into the decision so the caller cannot drop the reference, but it is
never read as permission and no scope or policy module is imported. Phase 7's
contract is explicit that a duplicate decision is not authorization; the same
holds for a fix decision.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

logger = logging.getLogger(__name__)

#: The canonical proof vocabulary, mirrored from
#: ``tools.verification.proof_status.ProofStatus`` rather than imported: ``runtime``
#: is a lower layer than ``tools``, and a test pins the two lists equal so they
#: cannot drift. A value outside this set is a malformed record, not a weaker
#: negative, so it raises rather than degrading into "unproven".
PROOF_STATUSES: tuple[str, ...] = (
    "suspected",
    "reproduced",
    "not_reproduced",
    "inconclusive",
    "unsupported",
    "blocked",
)

ACCEPTED_STATUSES: frozenset[str] = frozenset(PROOF_STATUSES)

#: Why a ``fixed`` claim was not established. Stable strings: a report, a test
#: or an operator runbook can select on them, so they must not be reworded
#: casually.
OBSTACLE_NONE = "none"
OBSTACLE_NO_BASELINE = "no_reproduced_baseline"
OBSTACLE_NO_OBSERVATION = "no_post_claim_observation"
OBSTACLE_DUPLICATE_OBSERVATION = "replayed_observation"
OBSTACLE_INCOMPLETE = "observation_incomplete"
OBSTACLE_BLOCKED = "observation_blocked"
OBSTACLE_UNSUPPORTED = "observation_unsupported"
OBSTACLE_SUSPECTED = "observation_suspected"
OBSTACLE_INCONCLUSIVE = "observation_inconclusive"
OBSTACLE_DIFFERENT_PROCEDURE = "different_procedure"
OBSTACLE_NO_PROCEDURE = "missing_procedure_identity"
OBSTACLE_NO_EVIDENCE = "no_captured_evidence"
OBSTACLE_NOT_RECORDED = "observation_not_recorded"

OBSTACLES: frozenset[str] = frozenset(
    {
        OBSTACLE_NONE,
        OBSTACLE_NO_BASELINE,
        OBSTACLE_NO_OBSERVATION,
        OBSTACLE_DUPLICATE_OBSERVATION,
        OBSTACLE_INCOMPLETE,
        OBSTACLE_BLOCKED,
        OBSTACLE_UNSUPPORTED,
        OBSTACLE_SUSPECTED,
        OBSTACLE_INCONCLUSIVE,
        OBSTACLE_DIFFERENT_PROCEDURE,
        OBSTACLE_NO_PROCEDURE,
        OBSTACLE_NO_EVIDENCE,
        OBSTACLE_NOT_RECORDED,
    }
)


class FixGateError(ValueError):
    """A claim or observation cannot be evaluated; the gate fails closed."""


class FixOutcome(StrEnum):
    """What the gate established about a fix claim."""

    FIXED = "fixed"
    STILL_PRESENT = "still_present"
    UNPROVEN = "unproven"


def _as_aware(value: Any, *, field_name: str) -> datetime:
    """Return *value* as an aware datetime or raise.

    A naive timestamp cannot be ordered against a claim without guessing a
    timezone, and guessing is how a stale observation becomes a fresh one.
    """
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError as exc:
            raise FixGateError(
                f"{field_name} is not an ISO-8601 instant: {value!r}"
            ) from exc
    if not isinstance(value, datetime):
        raise FixGateError(f"{field_name} is not a datetime: {value!r}")
    if value.tzinfo is None or value.utcoffset() is None:
        raise FixGateError(f"{field_name} must be timezone-aware: {value!r}")
    return value


def _text(value: Any) -> str:
    return str(value or "").strip()


def _refs(values: Iterable[Any] | None) -> tuple[str, ...]:
    return tuple(str(value) for value in (values or ()) if str(value or "").strip())


@dataclass(frozen=True)
class RemediationClaim:
    """An assertion that an issue was remediated, and by what action.

    The claim is the *before* half of the chain. It carries no verdict: it
    exists so a later reader can tell which re-executions happened after it and
    which procedure had to be repeated.
    """

    engagement_id: str
    finding_id: str
    issue: str = ""
    corrective_action: str = ""
    claimed_at: datetime | None = None
    claimed_by: str = ""

    @property
    def claim_id(self) -> str:
        """Stable id for the (engagement, finding, instant) claim.

        Derived rather than random so re-recording the same claim is idempotent
        in the store instead of appending a duplicate audit trail.
        """
        instant = ""
        if self.claimed_at is not None:
            instant = _as_aware(self.claimed_at, field_name="claimed_at").astimezone(
                UTC
            ).isoformat()
        material = "\x1f".join(
            (_text(self.engagement_id), _text(self.finding_id), instant)
        )
        return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "engagement_id": self.engagement_id,
            "finding_id": self.finding_id,
            "issue": self.issue,
            "corrective_action": self.corrective_action,
            "claimed_at": (
                _as_aware(self.claimed_at, field_name="claimed_at").isoformat()
                if self.claimed_at is not None
                else ""
            ),
            "claimed_by": self.claimed_by,
        }


@dataclass(frozen=True)
class FixBaseline:
    """The reproduced observation that established the issue in the first place.

    Without one, "fixed" is not a meaningful word: an issue that was never
    demonstrated cannot be shown to have gone away.
    """

    attempt_id: str
    contract_id: str = ""
    contract_version: str = ""
    reproduced_at: datetime | None = None
    evidence_refs: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempt_id": self.attempt_id,
            "contract_id": self.contract_id,
            "contract_version": self.contract_version,
            "reproduced_at": (
                _as_aware(self.reproduced_at, field_name="reproduced_at").isoformat()
                if self.reproduced_at is not None
                else ""
            ),
            "evidence_refs": list(self.evidence_refs),
        }


@dataclass(frozen=True)
class FixObservation:
    """One re-execution attempt and what it captured.

    This mirrors a row of ``remediation_observations``. ``observation_id`` is
    the row identity: the gate uses it to detect a replayed attempt presented as
    a fresh one.
    """

    observation_id: str
    observed_at: datetime | None
    proof_status: str
    reproduced: bool | None = None
    completed: bool = True
    contract_id: str = ""
    contract_version: str = ""
    verifier_id: str = ""
    verifier_version: str = ""
    evidence_refs: tuple[str, ...] = ()
    control_refs: tuple[str, ...] = ()
    artifacts: tuple[str, ...] = ()
    error: str | None = None
    blocked_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "observation_id": self.observation_id,
            "observed_at": (
                _as_aware(self.observed_at, field_name="observed_at").isoformat()
                if self.observed_at is not None
                else ""
            ),
            "proof_status": self.proof_status,
            "reproduced": self.reproduced,
            "completed": self.completed,
            "contract_id": self.contract_id,
            "contract_version": self.contract_version,
            "verifier_id": self.verifier_id,
            "verifier_version": self.verifier_version,
            "evidence_refs": list(self.evidence_refs),
            "control_refs": list(self.control_refs),
            "artifacts": list(self.artifacts),
            "error": self.error,
            "blocked_reason": self.blocked_reason,
        }


@dataclass(frozen=True)
class FixDecision:
    """The gate's verdict, with the reason a reader needs to audit it."""

    outcome: FixOutcome
    reason: str
    obstacle: str = OBSTACLE_NONE
    observation_id: str = ""
    contract_id: str = ""
    requires_re_execution: bool = False
    scope_reference: str = ""

    @property
    def fixed(self) -> bool:
        return self.outcome is FixOutcome.FIXED

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": str(self.outcome),
            "obstacle": self.obstacle,
            "reason": self.reason,
            "observation_id": self.observation_id,
            "contract_id": self.contract_id,
            "requires_re_execution": self.requires_re_execution,
            "scope_reference": self.scope_reference,
        }


def _validate_claim(claim: RemediationClaim) -> None:
    if not _text(claim.engagement_id):
        raise FixGateError("a remediation claim requires an engagement id")
    if not _text(claim.finding_id):
        raise FixGateError("a remediation claim requires a finding id")
    if claim.claimed_at is None:
        raise FixGateError("a remediation claim requires the instant it was made")
    _as_aware(claim.claimed_at, field_name="claimed_at")


def _validate_observation(observation: FixObservation) -> str:
    """Return the normalised proof status, or raise for a malformed record."""
    if not _text(observation.observation_id):
        raise FixGateError("an observation requires an id")
    if observation.observed_at is None:
        raise FixGateError(
            f"observation {observation.observation_id!r} has no observation instant"
        )
    _as_aware(observation.observed_at, field_name="observed_at")
    status = _text(observation.proof_status).lower()
    if status not in ACCEPTED_STATUSES:
        raise FixGateError(
            f"observation {observation.observation_id!r} has unknown proof status "
            f"{observation.proof_status!r}; expected one of {sorted(ACCEPTED_STATUSES)}"
        )
    return status


def _unproven(
    reason: str,
    obstacle: str,
    *,
    observation: FixObservation | None = None,
    reexecute: bool = True,
    scope_reference: str = "",
) -> FixDecision:
    if obstacle not in OBSTACLES:  # pragma: no cover - guards the constants above
        raise FixGateError(f"unknown fix-gate obstacle {obstacle!r}")
    return FixDecision(
        outcome=FixOutcome.UNPROVEN,
        reason=reason,
        obstacle=obstacle,
        observation_id=observation.observation_id if observation else "",
        contract_id=observation.contract_id if observation else "",
        requires_re_execution=reexecute,
        scope_reference=scope_reference,
    )


def _has_comparable_evidence(observation: FixObservation) -> bool:
    return bool(
        observation.evidence_refs or observation.control_refs or observation.artifacts
    )


def evaluate(
    claim: RemediationClaim,
    *,
    baseline: FixBaseline | None,
    observations: Sequence[FixObservation] = (),
    scope_reference: str = "",
) -> FixDecision:
    """Decide whether *claim* may be reported fixed.

    Args:
        claim: The remediation assertion being tested.
        baseline: The reproduced observation that established the issue. ``None``
            means the issue was never demonstrated, so it cannot be reported
            fixed.
        observations: Every recorded re-execution attempt for the finding. The
            gate selects the ones recorded strictly after ``claim.claimed_at``;
            a caller cannot choose which attempt counts.
        scope_reference: The authorization reference the caller obtained from the
            deterministic scope check. Echoed into the decision, never
            interpreted.

    Returns:
        A :class:`FixDecision`. ``FIXED`` is returned only for a completed
        ``not_reproduced`` observation recorded after the claim, under the
        baseline's procedure, with something captured to compare.

    Raises:
        FixGateError: The claim or an observation is malformed. The gate fails
            closed rather than guessing.
    """
    _validate_claim(claim)
    claimed_at = _as_aware(claim.claimed_at, field_name="claimed_at")

    # Normalise and validate every observation first: an unreadable record must
    # not be skipped just because it happens to sort late.
    checked: list[tuple[FixObservation, str]] = []
    for observation in observations:
        status = _validate_observation(observation)
        checked.append((observation, status))

    pre_claim_ids: set[str] = set()
    if baseline is not None:
        pre_claim_ids.add(_text(baseline.attempt_id))
    post_claim: list[tuple[FixObservation, str]] = []
    for observation, status in checked:
        observed_at = _as_aware(observation.observed_at, field_name="observed_at")
        if observed_at > claimed_at:
            post_claim.append((observation, status))
        else:
            pre_claim_ids.add(_text(observation.observation_id))

    if not post_claim:
        # Without a baseline there was nothing to fix, so that is the more
        # precise answer; a baseline with no re-execution is the status edit
        # this gate exists to refuse.
        if baseline is None:
            return _unproven(
                "no reproduced baseline: the issue was never demonstrated, so it "
                "cannot be reported fixed",
                OBSTACLE_NO_BASELINE,
                scope_reference=scope_reference,
            )
        return _unproven(
            "no observation was recorded after the claim: a fixed report needs a "
            "re-execution, not a status change",
            OBSTACLE_NO_OBSERVATION,
            scope_reference=scope_reference,
        )

    # Deterministic selection: the latest attempt by instant, then by id, so two
    # attempts in the same instant cannot make the verdict depend on input order.
    post_claim.sort(
        key=lambda item: (
            _as_aware(item[0].observed_at, field_name="observed_at"),
            item[0].observation_id,
        )
    )
    latest, status = post_claim[-1]

    if _text(latest.observation_id) in pre_claim_ids:
        return _unproven(
            "the observation was already recorded before the claim: a replayed "
            "attempt is not new evidence",
            OBSTACLE_DUPLICATE_OBSERVATION,
            observation=latest,
            scope_reference=scope_reference,
        )

    if not latest.completed:
        return _unproven(
            "the re-execution did not complete: a failed attempt is not a negative",
            OBSTACLE_INCOMPLETE,
            observation=latest,
            scope_reference=scope_reference,
        )

    if status == "reproduced":
        # A fresh reproduction is evidence the issue is present whether or not
        # there was an earlier baseline; hiding it behind "unproven" would lose
        # a confirmed finding.
        return FixDecision(
            outcome=FixOutcome.STILL_PRESENT,
            reason="the issue reproduced again after the claimed fix",
            obstacle=OBSTACLE_NONE,
            observation_id=latest.observation_id,
            contract_id=latest.contract_id,
            requires_re_execution=False,
            scope_reference=scope_reference,
        )

    if baseline is None:
        return _unproven(
            "no reproduced baseline: the issue was never demonstrated, so it "
            "cannot be reported fixed",
            OBSTACLE_NO_BASELINE,
            observation=latest,
            scope_reference=scope_reference,
        )

    if status == "blocked":
        detail = _text(latest.blocked_reason) or "no reason was recorded"
        return _unproven(
            f"the re-execution was blocked ({detail}): being unable to ask is "
            "not evidence the issue is gone",
            OBSTACLE_BLOCKED,
            observation=latest,
            scope_reference=scope_reference,
        )

    if status == "unsupported":
        return _unproven(
            "no verifier exists for this issue type: nothing was observed",
            OBSTACLE_UNSUPPORTED,
            observation=latest,
            scope_reference=scope_reference,
        )

    if status == "suspected":
        return _unproven(
            "the re-execution produced no reproduction signal: a suspicion is "
            "not an observation",
            OBSTACLE_SUSPECTED,
            observation=latest,
            scope_reference=scope_reference,
        )

    if status == "inconclusive":
        detail = _text(latest.error)
        suffix = f" ({detail})" if detail else ""
        return _unproven(
            f"the re-execution was inconclusive{suffix}: that is not a negative",
            OBSTACLE_INCONCLUSIVE,
            observation=latest,
            scope_reference=scope_reference,
        )

    # Only `not_reproduced` remains: a completed negative. It still has to be
    # the same procedure that demonstrated the issue, on evidence of its own.
    #
    # Identity is mandatory on both sides. Two records that both omit the
    # contract would otherwise compare equal, and an anonymous negative would
    # reverse an anonymous baseline — which is exactly the legacy verifier
    # payload (``verified: false`` and no contract) the gate must not accept.
    baseline_contract_id = _text(baseline.contract_id)
    baseline_contract_version = _text(baseline.contract_version)
    observation_contract_id = _text(latest.contract_id)
    observation_contract_version = _text(latest.contract_version)
    if not baseline_contract_id or not baseline_contract_version:
        return _unproven(
            "the baseline names no complete procedure: a fix has to repeat the "
            "contract id and version that demonstrated the issue, and this "
            "baseline has "
            f"{baseline_contract_id or '(no id)'} "
            f"v{baseline_contract_version or '(no version)'}",
            OBSTACLE_NO_PROCEDURE,
            observation=latest,
            scope_reference=scope_reference,
        )
    if not observation_contract_id or not observation_contract_version:
        return _unproven(
            "the re-execution does not name the procedure that ran: a negative "
            "with no contract id and version cannot be matched to the baseline",
            OBSTACLE_NO_PROCEDURE,
            observation=latest,
            scope_reference=scope_reference,
        )
    if (
        observation_contract_id != baseline_contract_id
        or observation_contract_version != baseline_contract_version
    ):
        return _unproven(
            "the re-execution used a different procedure: "
            f"{observation_contract_id} v{observation_contract_version} "
            f"cannot reverse {baseline_contract_id} v{baseline_contract_version}",
            OBSTACLE_DIFFERENT_PROCEDURE,
            observation=latest,
            scope_reference=scope_reference,
        )

    if not _has_comparable_evidence(latest):
        return _unproven(
            "the re-execution captured no evidence or control to compare: an "
            "unrecorded negative cannot be audited",
            OBSTACLE_NO_EVIDENCE,
            observation=latest,
            scope_reference=scope_reference,
        )

    return FixDecision(
        outcome=FixOutcome.FIXED,
        reason=(
            f"the issue did not reproduce under {latest.contract_id or 'the same procedure'} "
            f"v{latest.contract_version or '(none)'} after the claimed fix"
        ),
        obstacle=OBSTACLE_NONE,
        observation_id=latest.observation_id,
        contract_id=latest.contract_id,
        requires_re_execution=False,
        scope_reference=scope_reference,
    )
