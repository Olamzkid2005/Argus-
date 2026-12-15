"""Durable identity and lifecycle state for one logical ReAct execution.

Stage 3's orchestration layer, kept free of MCP-server imports so it can be
tested without a transport.

Three identities, deliberately separate:

* ``engagement_id`` — owns the assessment and its evidence. Many runs can share
  it over time.
* ``continuity_id`` — one logical ReAct execution. It survives worker restarts;
  a resumed worker adopts the recorded id instead of inventing a new one, and a
  different id under the same engagement is refused rather than merged.
* ``session_id`` — the worker process's ephemeral session. It is recreated on
  every restart and is never persisted in the journal.
* ``action_id`` — one tool action. It is derived from (continuity, plan, step),
  so the same logical step has the same id across restarts and a retried
  `agent_next` cannot mint a second one.

The module owns what the MCP handlers must get right: writing the decision
before returning an action, writing the completion before acknowledging it, and
refusing to re-execute an action whose outcome is unknown.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field, replace
from typing import Any

from agent.continuity_compactor import (
    CompactionNotNeeded,
    CompactionResult,
    CompactionSnapshotStore,
    ContinuityCompactor,
    get_snapshot_store,
)
from agent.continuity_context import ContextReconstructor
from agent.continuity_memory import (
    ContinuityMemory,
    ContinuityUnavailable,
    EngagementMemory,
    ReconstructionResult,
)
from agent.continuity_repository import (
    ACTION_AMBIGUOUS,
    AGENT_COMPLETED,
    AGENT_PAUSED,
    AGENT_RESUMED,
    AGENT_STARTED,
    CONTEXT_RECORDED,
    LLM_DECISION,
    MAX_TEXT_LENGTH,
    OBSERVATION_RECORDED,
    PLAN_RECORDED,
    PLAN_STEP_SKIPPED,
    TOOL_COMPLETED,
    TOOL_STARTED,
    ContinuityEvent,
    ContinuityJournal,
)
from agent.memory_invalidation import (
    PROVENANCE_ONLY_POLICY,
    MemoryInvalidator,
)
from tools.effective_scope import (
    EffectiveScope,
    compare_scope_reference,
    resolve_effective_scope,
)

logger = logging.getLogger(__name__)


class ContinuityConflict(RuntimeError):
    """The requested logical execution cannot own this engagement's history."""


class AmbiguousAction(RuntimeError):
    """An action was issued but its outcome is unknown; do not re-execute it."""


@dataclass(frozen=True)
class ContinuityIdentity:
    """A stable logical execution id, separate from any process session."""

    engagement_id: str
    continuity_id: str

    @property
    def key(self) -> str:
        return f"{self.engagement_id}:{self.continuity_id}"


def default_continuity_id(engagement_id: str) -> str:
    """Deterministic fallback id for callers that do not supply one.

    Derived from the engagement so an old driver (no continuityId) still gets a
    stable identity across restarts instead of a new one per process.
    """
    digest = hashlib.sha256(str(engagement_id).encode("utf-8")).hexdigest()[:12]
    return f"RUN-{digest}"


def resolve_identity(engagement_id: str, requested: str = "") -> ContinuityIdentity:
    """Validate (or derive) the continuity identity for this run."""
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        raise ValueError("continuity requires an engagement id")
    requested = str(requested or "").strip()
    continuity_id = requested or default_continuity_id(engagement_id)
    if len(continuity_id) > 128:
        raise ValueError("continuity_id is longer than 128 characters")
    if any(ch.isspace() for ch in continuity_id):
        raise ValueError("continuity_id must not contain whitespace")
    return ContinuityIdentity(engagement_id=engagement_id, continuity_id=continuity_id)


@dataclass
class IssuedAction:
    """One action handed to the driver, with the identity it keeps forever."""

    action_id: str
    tool: str
    arguments: dict
    plan_id: str
    step_index: int
    provenance: str
    status: str = "issued"  # "issued" | "ambiguous" | "replayed"
    sequence: int = 0

    def to_dict(self) -> dict:
        return {
            "action_id": self.action_id,
            "tool": self.tool,
            "arguments": self.arguments,
            "plan_id": self.plan_id,
            "step_index": self.step_index,
            "provenance": self.provenance,
            "status": self.status,
            "sequence": self.sequence,
        }


@dataclass
class RecoveryOutcome:
    """What a fresh worker inherited from durable continuity."""

    identity: ContinuityIdentity
    recovered: bool
    incomplete: bool
    reason: str
    memory: EngagementMemory
    result: ReconstructionResult | None
    scope: EffectiveScope
    authorization_ok: bool
    authorization_reason: str
    problems: list[str] = field(default_factory=list)
    plan: dict | None = None
    outstanding_action: dict | None = None
    identity_conflict: bool = False
    #: Every non-trusted entry the resume-time invalidation pass rejected, with
    #: its state, reason and evidence. Reported rather than applied silently.
    invalidations: list[dict] = field(default_factory=list)
    #: The reconstructed memory minus the entries that pass rejected. ``memory``
    #: stays the complete record for audit; a consumer that renders knowledge
    #: into the next decision must render from this view.
    usable_memory: EngagementMemory | None = None
    #: The rendered, filtered continuity packet a model may receive. ``None``
    #: means no filtered packet could be established; callers must not fall back
    #: to the raw ``memory``.
    memory_context: str | None = None
    #: False when the persisted snapshot failed its journal-boundary check and
    #: recovery came from the journal instead.
    snapshot_verified: bool = True
    snapshot_problems: list[str] = field(default_factory=list)
    #: False when invalidation could not complete. The context is then ``None``.
    invalidation_complete: bool = True

    @property
    def has_invalidations(self) -> bool:
        return bool(self.invalidations)

    def to_dict(self) -> dict:
        return {
            "engagement_id": self.identity.engagement_id,
            "continuity_id": self.identity.continuity_id,
            "recovered": self.recovered,
            "incomplete": self.incomplete,
            "reason": self.reason,
            "authorization_ok": self.authorization_ok,
            "authorization_reason": self.authorization_reason,
            "scope_source": self.scope.source,
            "problems": list(self.problems),
            "plan": self.plan,
            "outstanding_action": self.outstanding_action,
            "covered_through_sequence": self.memory.covered_through_sequence,
            "invalidations": list(self.invalidations),
            "memory_context": self.memory_context,
            "memory_context_available": self.memory_context is not None,
            "snapshot_verified": self.snapshot_verified,
            "snapshot_problems": list(self.snapshot_problems),
            "invalidation_complete": self.invalidation_complete,
            "usable_counts": (
                None
                if self.usable_memory is None
                else {
                    "findings": len(self.usable_memory.findings),
                    "hypotheses": len(self.usable_memory.active_hypotheses),
                    "observations": len(self.usable_memory.observations),
                }
            ),
        }


def action_id_for(identity: ContinuityIdentity, plan_id: str, step_index: int) -> str:
    """The stable id of one plan step.

    Deterministic on purpose: a retried `agent_next` for the same step produces
    the same id, so the driver, the dispatch journal and the observation can all
    name the same action without a shared counter that a restart would reset.
    """
    raw = f"{identity.continuity_id}|{plan_id}|{int(step_index)}"
    return "act-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


class ContinuitySession:
    """Durable lifecycle operations for one logical ReAct execution."""

    def __init__(
        self,
        identity: ContinuityIdentity,
        journal: ContinuityJournal,
        snapshot_store: CompactionSnapshotStore | None = None,
        scope: EffectiveScope | None = None,
        invalidator: MemoryInvalidator | None = None,
    ) -> None:
        self.identity = identity
        self.journal = journal
        self.snapshot_store = snapshot_store or get_snapshot_store()
        self.compactor = ContinuityCompactor(journal, self.snapshot_store)
        self._scope = scope
        # Phase 3: what a resumed run may trust. The default policy applies the
        # rules that cost nothing extra — authorization coverage and structural
        # provenance — because a resume must not pay for a verification-table
        # read it did not ask for. Expiry and contradiction belong to the cold
        # reader, which is an explicit, auditable pass. Pass ``None`` to skip.
        self.invalidator = (
            invalidator
            if invalidator is not None
            else MemoryInvalidator(PROVENANCE_ONLY_POLICY)
        )

    # -- authorization --

    @property
    def scope(self) -> EffectiveScope:
        if self._scope is None:
            self._scope = resolve_effective_scope(self.identity.engagement_id)
        return self._scope

    def scope_reference(self) -> dict:
        return self.scope.reference()

    # -- recovery --

    def recover(self, *, phase: str | None = None) -> RecoveryOutcome:
        """Rebuild memory (latest snapshot + tail) and check authorization.

        Returns an outcome instead of raising for conditions the caller must
        report precisely: an incomplete history and a changed authorization are
        different answers, and neither is "a fresh engagement".

        ``phase`` selects the Phase 7 stage profile for the rendered packet.
        An unknown phase uses the bounded fallback profile; it never becomes a
        full-context render.
        """
        problems: list[str] = []
        snapshot_problems: list[str] = []
        snapshot_verified = True
        latest = self.snapshot_store.latest(self.identity.engagement_id)
        try:
            if latest is not None:
                snapshot_verified, snapshot_problems = self.compactor.verify_snapshot(latest)
                if snapshot_verified:
                    result = self.compactor.reconstruct_from_snapshot(latest)
                else:
                    # Never trust a questionable projection. Fall back to the
                    # record itself; the caller still gets an explicit report
                    # that the snapshot was not used.
                    result = ContinuityMemory(self.journal, None).reconstruct(
                        self.identity.engagement_id
                    )
            else:
                result = ContinuityMemory(self.journal, None).reconstruct(
                    self.identity.engagement_id
                )
        except ContinuityUnavailable as exc:
            return RecoveryOutcome(
                identity=self.identity,
                recovered=False,
                incomplete=True,
                reason=f"continuity unavailable: {exc}",
                memory=EngagementMemory(engagement_id=self.identity.engagement_id),
                result=None,
                scope=self.scope,
                authorization_ok=False,
                authorization_reason="continuity unavailable",
                problems=[str(exc)],
                snapshot_verified=False,
                snapshot_problems=snapshot_problems,
            )

        memory = result.memory
        recovered = result.covered_through_sequence > 0
        problems.extend(result.problems)

        # A different logical execution must not inherit this history.
        if memory.continuity_id and memory.continuity_id != self.identity.continuity_id:
            return RecoveryOutcome(
                identity=self.identity,
                recovered=recovered,
                incomplete=True,
                reason=(
                    f"engagement {self.identity.engagement_id} already belongs to "
                    f"continuity {memory.continuity_id}; refusing to merge "
                    f"{self.identity.continuity_id} into it"
                ),
                memory=memory,
                result=result,
                scope=self.scope,
                authorization_ok=False,
                authorization_reason="continuity identity conflict",
                problems=problems + [f"recorded continuity {memory.continuity_id}"],
                identity_conflict=True,
            )

        same, reason = compare_scope_reference(memory.scope_reference, self.scope)
        if not recovered:
            # Nothing recorded yet: this is a first start, so there is no saved
            # authorization to contradict. Execution still requires authorization.
            same, reason = (self.scope.authorized, "no recorded authorization yet")

        outstanding = memory.incomplete_actions[0] if memory.incomplete_actions else None
        if outstanding is None and memory.last_decision:
            # A decision with no dispatch and no completion is also outstanding:
            # the driver may never have received it. Returning it keeps a retried
            # request from consuming the next plan step.
            decision_id = str(memory.last_decision.get("action_id") or "")
            if decision_id and decision_id not in self.completed_action_ids():
                outstanding = {
                    "action_id": decision_id,
                    "tool": memory.last_decision.get("tool", ""),
                    "arguments": memory.last_decision.get("arguments", {}),
                    "status": "issued",
                    "plan_id": (memory.plan or {}).get("plan_id", ""),
                    "step_index": (memory.plan or {}).get("next_index", 0),
                }

        invalidations: list[dict] = []
        usable_memory: EngagementMemory | None = None
        memory_context: str | None = None
        invalidation_complete = True
        if recovered and self.invalidator is not None:
            try:
                report = self.invalidator.evaluate(memory, scope=self.scope)
                invalidations = [
                    item.to_dict() for item in report.decisions if not item.trusted
                ]
                invalidation_complete = bool(
                    getattr(report, "inspection_complete", True)
                )
                if invalidation_complete:
                    usable_memory = report.usable_memory(memory)
                    # Render from the filtered copy and require a completed
                    # invalidation report. No path below falls back to memory.
                    reconstructor = (
                        ContextReconstructor.for_phase(
                            phase, allow_fallback=True
                        )
                        if phase
                        else ContextReconstructor()
                    )
                    memory_context = reconstructor.render(
                        replace(result, memory=usable_memory),
                        invalidations=report,
                        require_filtered=True,
                    )
                else:
                    problems.append(
                        "memory invalidation inspection was incomplete; the "
                        "reconstructed memory is not usable for model context"
                    )
            except Exception as exc:  # noqa: BLE001 - a resume must not hinge on this
                invalidation_complete = False
                usable_memory = None
                memory_context = None
                problems.append(
                    f"memory invalidation could not be evaluated: {exc}; the "
                    "reconstructed memory is not usable for model context"
                )

        return RecoveryOutcome(
            identity=self.identity,
            recovered=recovered,
            incomplete=result.incomplete,
            reason=result.problems[0] if result.problems else "ready",
            memory=memory,
            result=result,
            scope=self.scope,
            authorization_ok=same,
            authorization_reason=reason,
            problems=problems,
            plan=memory.plan,
            outstanding_action=outstanding,
            invalidations=invalidations,
            usable_memory=usable_memory,
            memory_context=memory_context,
            snapshot_verified=snapshot_verified,
            snapshot_problems=snapshot_problems,
            invalidation_complete=invalidation_complete,
        )

    def maybe_compact(
        self,
        *,
        scope_reference: dict | None = None,
        force: bool = False,
    ) -> CompactionResult | None:
        """Compact the journal automatically once its threshold is reached.

        Called after durable lifecycle writes. Returns None when there is
        nothing to compact yet; persistence/validation failures propagate so
        the caller cannot mistake a failed compaction for success.
        """
        engagement_id = self.identity.engagement_id
        if not force and not self.compactor.should_compact(engagement_id):
            return None
        if scope_reference is None:
            try:
                scope_reference = self.scope_reference()
            except Exception:
                scope_reference = None
        try:
            return self.compactor.compact(
                engagement_id,
                scope_reference=scope_reference,
                force=force,
            )
        except CompactionNotNeeded:
            return None

    # -- lifecycle writes --

    def record_start(
        self,
        *,
        objective: str,
        phase: str,
        target: str,
        session_id: str,
    ) -> ContinuityEvent:
        """Record (once) that this logical execution began.

        The payload carries the authorization *reference* and the derived
        identity; the idempotency key means a restarted worker resumes the same
        start event instead of appending a second one.
        """
        return self.journal.append(
            self.identity.engagement_id,
            AGENT_STARTED,
            phase=phase,
            session_id=session_id,
            payload={
                "objective": objective,
                "phase": phase,
                "target": target,
                "continuity_id": self.identity.continuity_id,
                "scope_reference": self.scope_reference(),
            },
            idempotency_key=f"start:{self.identity.continuity_id}",
        )

    def record_plan(
        self,
        *,
        plan_id: str,
        steps: list[dict],
        step_index: int = 0,
        provenance: str = "",
        phase: str = "",
    ) -> ContinuityEvent:
        """Persist the complete ordered plan before any step is issued."""
        return self.journal.append(
            self.identity.engagement_id,
            PLAN_RECORDED,
            phase=phase,
            payload={
                "plan_id": plan_id,
                "steps": steps,
                "step_index": int(step_index),
                "provenance": provenance,
                "continuity_id": self.identity.continuity_id,
            },
            idempotency_key=f"plan:{self.identity.continuity_id}:{plan_id}",
        )

    def record_plan_step_skipped(
        self, *, plan_id: str, step_index: int, reason: str
    ) -> ContinuityEvent:
        return self.journal.append(
            self.identity.engagement_id,
            PLAN_STEP_SKIPPED,
            payload={
                "plan_id": plan_id,
                "step_index": int(step_index),
                "reason": reason,
                "continuity_id": self.identity.continuity_id,
            },
            idempotency_key=(
                f"skip:{self.identity.continuity_id}:{plan_id}:{int(step_index)}"
            ),
        )

    def issue_action(
        self,
        *,
        plan_id: str,
        step_index: int,
        tool: str,
        arguments: dict,
        provenance: str,
        phase: str = "",
        reasoning: str = "plan step",
    ) -> IssuedAction:
        """Persist the decision, then return the action the driver may run.

        Written before the action reaches the driver, so a crash after issuance
        still leaves a durable record of what was chosen. The idempotency key is
        the action id, which makes a retried `agent_next` a no-op on the journal.
        """
        action_id = action_id_for(self.identity, plan_id, step_index)
        event = self.journal.append(
            self.identity.engagement_id,
            LLM_DECISION,
            phase=phase,
            action_id=action_id,
            tool=tool,
            payload={
                "reasoning": reasoning,
                "arguments": arguments,
                "source": provenance,
                "plan_id": plan_id,
                "step_index": int(step_index),
                "continuity_id": self.identity.continuity_id,
            },
            idempotency_key=f"decision:{action_id}",
        )
        return IssuedAction(
            action_id=action_id,
            tool=tool,
            arguments=dict(arguments),
            plan_id=plan_id,
            step_index=int(step_index),
            provenance=provenance,
            sequence=event.sequence,
        )

    def record_tool_started(
        self, action: IssuedAction, *, phase: str = ""
    ) -> ContinuityEvent:
        """Record actual dispatch (not selection) of an action."""
        return self.journal.append(
            self.identity.engagement_id,
            TOOL_STARTED,
            phase=phase,
            action_id=action.action_id,
            tool=action.tool,
            payload={
                "arguments": action.arguments,
                "plan_id": action.plan_id,
                "step_index": action.step_index,
                "continuity_id": self.identity.continuity_id,
            },
            idempotency_key=f"started:{action.action_id}",
        )

    def record_tool_completed(
        self,
        *,
        action_id: str,
        tool: str,
        success: bool,
        summary: str,
        finding_count: int = 0,
        outcome: str = "",
        phase: str = "",
        verification: dict | None = None,
        duration_ms: int | None = None,
        exit_code: int | None = None,
        timed_out: bool = False,
        error: str = "",
        evidence_refs: list[dict] | None = None,
        execution_id: str = "",
        secrets: list[str] | tuple[str, ...] | None = None,
    ) -> ContinuityEvent:
        """Record the execution outcome before anyone acknowledges it."""
        if timed_out:
            # A timeout is never a success, even when the caller passed True by
            # default. The timeline derives its status from this flag first.
            success = False
        payload: dict[str, Any] = {
            "success": bool(success),
            "summary": summary,
            "finding_count": int(finding_count or 0),
            "continuity_id": self.identity.continuity_id,
        }
        if outcome:
            payload["outcome"] = outcome
        if verification:
            payload["verification"] = verification
        # Execution facts the timeline needs. Only values the caller actually
        # observed are recorded: a missing duration is not "0 ms".
        if duration_ms is not None:
            payload["duration_ms"] = int(duration_ms)
        if exit_code is not None:
            payload["exit_code"] = int(exit_code)
        if timed_out:
            payload["timed_out"] = True
        if error:
            payload["error"] = str(error)[:MAX_TEXT_LENGTH]
        if evidence_refs:
            payload["evidence_refs"] = list(evidence_refs)
        if execution_id:
            payload["execution_id"] = str(execution_id)
        return self.journal.append(
            self.identity.engagement_id,
            TOOL_COMPLETED,
            phase=phase,
            action_id=action_id,
            tool=tool,
            payload=payload,
            secrets=secrets,
            idempotency_key=f"completed:{action_id}",
        )

    def record_ambiguous(
        self, *, action_id: str, tool: str, reason: str, phase: str = ""
    ) -> ContinuityEvent:
        """Record an action whose outcome is unknown.

        Deliberately not `tool_completed`: a completion means the tool ran and
        produced an outcome. This says nobody recorded what happened, so the
        action stays unresolved instead of becoming a "failed" attempt.
        """
        return self.journal.append(
            self.identity.engagement_id,
            ACTION_AMBIGUOUS,
            phase=phase,
            action_id=action_id,
            tool=tool,
            payload={
                "reason": reason,
                "continuity_id": self.identity.continuity_id,
            },
            idempotency_key=f"ambiguous:{action_id}",
        )

    def record_observations(
        self, action_id: str, observations: list[dict], *, phase: str = ""
    ) -> int:
        """Record structured observations with per-observation idempotency."""
        written = 0
        for observation in observations:
            payload = dict(observation)
            payload["continuity_id"] = self.identity.continuity_id
            # A retried observe must dedupe, but two different observation
            # batches for one action must not: keying only by index made the
            # second batch collide with the first and disappear. The identity
            # excludes the volatile timestamp and envelopes, so a retry with a
            # fresh observed_at still matches the original observation.
            volatile = {"observed_at", "created_at", "continuity_id", "id"}
            identity = {
                key: value
                for key, value in payload.items()
                if key not in volatile
            }
            digest = hashlib.sha256(
                json.dumps(identity, sort_keys=True, default=str).encode("utf-8")
            ).hexdigest()[:20]
            event = self.journal.append(
                self.identity.engagement_id,
                OBSERVATION_RECORDED,
                phase=phase,
                action_id=action_id,
                payload=payload,
                idempotency_key=f"obs:{action_id}:{digest}",
            )
            # The journal is the canonical record. The index is a rebuildable
            # lookup projection, so a failure here is reported and does not
            # undo the observation the journal already accepted.
            try:
                from agent.observation_index import get_observation_index

                get_observation_index().record(
                    self.identity.engagement_id,
                    kind=str(payload.get("kind") or ""),
                    value=str(payload.get("value") or ""),
                    source_tool=str(payload.get("source_tool") or ""),
                    action_id=action_id,
                    pass_id=self.identity.continuity_id,
                    sequence=event.sequence,
                    observed_at=str(payload.get("observed_at") or ""),
                    detail=str(payload.get("detail") or ""),
                    endpoint=str(payload.get("endpoint") or ""),
                    method=str(payload.get("method") or ""),
                    parameter=str(payload.get("parameter") or ""),
                    finding_type=str(payload.get("finding_type") or ""),
                    contract_id=str(payload.get("contract_id") or ""),
                    target=str(payload.get("endpoint") or ""),
                )
            except Exception as exc:  # noqa: BLE001 - projection, not the record
                logger.warning(
                    "Observation index could not record %s/%s: %s",
                    payload.get("kind"),
                    payload.get("value"),
                    exc,
                )
            written += 1
        return written

    def record_end(
        self,
        *,
        outcome: str,
        reason: str = "",
        phase: str = "",
        evidence_refs: list[dict] | None = None,
        closeout_id: str = "",
    ) -> ContinuityEvent:
        """Record that this logical execution ended, and how.

        A journal that simply stops is interrupted, not completed; only this
        event turns the run into a finished one. The outcome is recorded as the
        caller stated it (``completed``, ``failed``, ``cancelled``,
        ``interrupted``, ``unknown``) and is never promoted to success.

        ``closeout_id`` scopes idempotency to one closeout record. Retrying that
        record dedupes, while a later closeout (a new run key) can record its
        own end instead of being silently collapsed into the earlier one.
        """
        payload: dict[str, Any] = {
            "outcome": str(outcome or "unknown"),
            "reason": str(reason or ""),
            "continuity_id": self.identity.continuity_id,
        }
        if evidence_refs:
            payload["evidence_refs"] = list(evidence_refs)
        return self.journal.append(
            self.identity.engagement_id,
            AGENT_COMPLETED,
            phase=phase,
            payload=payload,
            idempotency_key=f"end:{closeout_id or self.identity.continuity_id}",
        )

    def record_paused(
        self,
        *,
        reason: str,
        action_id: str = "",
        phase: str = "",
        tool: str = "",
    ) -> ContinuityEvent:
        """Record an operator/worker pause. Resuming clears it in memory."""
        return self.journal.append(
            self.identity.engagement_id,
            AGENT_PAUSED,
            phase=phase,
            action_id=action_id or "",
            tool=tool or "",
            payload={
                "reason": str(reason or "paused"),
                "continuity_id": self.identity.continuity_id,
            },
            idempotency_key=(
                f"paused:{self.identity.continuity_id}:"
                f"{action_id or phase or 'run'}"
            ),
        )

    def record_resumed(
        self,
        *,
        covered_through_sequence: int,
        session_id: str = "",
        phase: str = "",
        reason: str = "recovered from the durable journal",
    ) -> ContinuityEvent:
        """Record that a fresh worker adopted this execution's recorded state."""
        return self.journal.append(
            self.identity.engagement_id,
            AGENT_RESUMED,
            phase=phase,
            session_id=session_id,
            payload={
                "covered_through_sequence": int(covered_through_sequence),
                "reason": str(reason),
                "continuity_id": self.identity.continuity_id,
            },
            idempotency_key=(
                f"resumed:{self.identity.continuity_id}:"
                f"{int(covered_through_sequence)}"
            ),
        )

    def record_context(
        self,
        *,
        context_digest: str,
        context_chars: int,
        model: str,
        provider: str,
        prompt_version: str,
        phase: str = "",
        action_id: str = "",
    ) -> ContinuityEvent:
        """Record what the model was given, so a recovery can prove it matches."""
        return self.journal.append(
            self.identity.engagement_id,
            CONTEXT_RECORDED,
            phase=phase,
            action_id=action_id,
            payload={
                "context_digest": context_digest,
                "context_chars": int(context_chars),
                "model": model,
                "provider": provider,
                "prompt_version": prompt_version,
                "continuity_id": self.identity.continuity_id,
            },
            idempotency_key=f"context:{self.identity.continuity_id}:{context_digest}",
        )

    # -- queries --

    def completed_action_ids(self) -> set[str]:
        """Actions already completed, so a recovery never repeats them."""
        events = self.journal.events(
            self.identity.engagement_id, event_types=[TOOL_COMPLETED]
        )
        return {event.action_id for event in events if event.action_id}

    def started_action_ids(self) -> dict[str, ContinuityEvent]:
        events = self.journal.events(
            self.identity.engagement_id, event_types=[TOOL_STARTED]
        )
        return {event.action_id: event for event in events if event.action_id}

    def ambiguous_actions(self) -> list[dict]:
        """Actions dispatched but never completed: outcome unknown.

        These are the ones a resumed run must reconcile with the driver before
        it is allowed to do anything else — re-running them would repeat an
        action whose effect nobody has recorded.
        """
        started = self.started_action_ids()
        completed = self.completed_action_ids()
        ambiguous: list[dict] = []
        for action_id, event in started.items():
            if action_id in completed:
                continue
            ambiguous.append(
                {
                    "action_id": action_id,
                    "tool": event.tool,
                    "arguments": event.payload.get("arguments", {}),
                    "plan_id": event.payload.get("plan_id", ""),
                    "step_index": event.payload.get("step_index"),
                    "started_sequence": event.sequence,
                }
            )
        return ambiguous


def record_engagement_end(
    engagement_id: str,
    *,
    outcome: str,
    reason: str = "",
    closeout_id: str = "",
    journal: ContinuityJournal | None = None,
) -> ContinuityEvent | None:
    """Append an end event for an engagement that already has history.

    Closeout is the producer. An engagement with no journal events never
    started a ReAct run, so inventing an ``agent_completed`` row for it would
    create a history that did not happen. The continuity id comes from the
    recorded start, not from a new identity.
    """
    from agent.continuity_repository import open_continuity_journal

    owned = journal is None
    journal = journal or open_continuity_journal()
    try:
        if int(journal.last_sequence(engagement_id)) == 0:
            return None
        starts = journal.events(engagement_id, event_types=[AGENT_STARTED])
        continuity_id = ""
        if starts:
            # A closeout ends the most recent run, not the first one from an
            # earlier restart under the same engagement.
            continuity_id = str((starts[-1].payload or {}).get("continuity_id", ""))
        identity = resolve_identity(
            engagement_id, continuity_id or default_continuity_id(engagement_id)
        )
        return ContinuitySession(identity, journal).record_end(
            outcome=outcome, reason=reason, closeout_id=closeout_id
        )
    finally:
        if owned:
            try:
                journal.close()
            except Exception:  # pragma: no cover - best-effort cleanup
                pass
