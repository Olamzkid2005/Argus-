"""Reconstructed ReAct working memory, rebuilt from the continuity journal.

Stage 2. The journal (``agent/continuity_repository.py``) records what the
agent did; this module turns that record back into the state the agent needs to
continue: objective, phase, what finished, what is still running, what was
discovered, what was confirmed, what is only a hypothesis, what failed and why,
plus the sequence position the memory actually covers.

Three rules make recovery safe, and each is enforced here rather than by
convention at the call site:

**The cursor follows incorporation, never a fetch.** ``covered_through_sequence``
advances only after an event has been reduced into the memory. An event that
cannot be reduced stops reconstruction at the previous sequence, so a repeated
pass sees it again instead of silently skipping it forever.

**Each pass reads up to a captured high-water mark.** ``last_sequence`` is read
once at the start; events appended while reconstruction runs belong to the next
pass. Without that, a pass could chase a moving tail and either loop or lose
the boundary it was trying to report.

**Memory and cursor are stored together.** ``ContinuityMemoryStore.save`` writes
the snapshot and the sequence it covers in one statement, and refuses to move
the cursor backwards. A crash can therefore lose work but cannot leave a cursor
that claims more than the snapshot holds.

The memory is intentionally deterministic: sets and lists, deduplicated by
identity, no summarisation model. Stage 3 can add compaction on top; recovery
must not depend on a model being reachable.
"""

from __future__ import annotations

import copy
import json
import logging
import sqlite3
import threading
from dataclasses import asdict, dataclass, field
from typing import Any

from agent.continuity_repository import (
    ACTION_AMBIGUOUS,
    AGENT_COMPLETED,
    AGENT_PAUSED,
    AGENT_RESUMED,
    AGENT_STARTED,
    BUDGET_RECORDED,
    CONTEXT_COMPACTED,
    CONTEXT_RECORDED,
    CONTEXT_SUBMITTED,
    EGRESS_DECISION,
    HYPOTHESIS_RECORDED,
    LLM_DECISION,
    OBSERVATION_RECORDED,
    PLAN_RECORDED,
    PLAN_STEP_SKIPPED,
    TOOL_COMPLETED,
    TOOL_STARTED,
    ContinuityEvent,
    ContinuityJournal,
    ContinuityUnavailable,
    default_local_journal_path,
    postgres_available,
)

logger = logging.getLogger(__name__)

#: List caps. Recovery needs the shape of the history, not every byte of it: a
#: long engagement keeps the most recent entries and a count of the rest.
MAX_COMPLETED_ACTIONS = 200
MAX_INCOMPLETE_ACTIONS = 50
MAX_OBSERVATIONS = 200
MAX_FINDINGS = 200
MAX_HYPOTHESES = 100
MAX_FAILURES = 100
MAX_SUMMARIES = 20
MAX_RECENT_EVENTS = 20

MEMORY_TABLE = "agent_continuity_memory"


class ContinuityMemoryError(RuntimeError):
    """Raised when a memory snapshot would contradict its own cursor."""


# --- Memory snapshot --------------------------------------------------------


@dataclass
class EngagementMemory:
    """What the agent knew at one point in the engagement's journal."""

    engagement_id: str
    covered_through_sequence: int = 0
    objective: str = ""
    current_phase: str = ""
    # The logical ReAct execution this memory belongs to. It survives worker
    # restarts; the worker's session id does not.
    continuity_id: str = ""
    # Authorization reference recorded when the run started. A resumed run
    # compares this with its own resolved scope; it is a reference, not the
    # authorization itself.
    scope_reference: dict = field(default_factory=dict)
    session_id: str = ""
    executions: int = 0
    executed_tools: list[str] = field(default_factory=list)
    completed_actions: list[dict] = field(default_factory=list)
    incomplete_actions: list[dict] = field(default_factory=list)
    last_decision: dict | None = None
    next_intended_action: dict | None = None
    observations: list[dict] = field(default_factory=list)
    discovered_endpoints: list[str] = field(default_factory=list)
    discovered_parameters: list[str] = field(default_factory=list)
    auth_identities: list[str] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    active_hypotheses: list[dict] = field(default_factory=list)
    rejected_hypotheses: list[dict] = field(default_factory=list)
    failed_approaches: list[dict] = field(default_factory=list)
    # Actions dispatched without a recorded outcome. They stay in
    # incomplete_actions: ambiguous is not failed, and not clean.
    ambiguous_actions: list[dict] = field(default_factory=list)
    verification_results: list[dict] = field(default_factory=list)
    unresolved_questions: list[str] = field(default_factory=list)
    compaction_summaries: list[dict] = field(default_factory=list)
    budget: dict = field(default_factory=dict)
    paused: dict | None = None
    # Durable plan: {plan_id, steps: [{tool, arguments, source, action_id}],
    # next_index, provenance}. Restoring it is what makes a resumed run continue
    # the original plan instead of replanning over it.
    plan: dict | None = None
    plan_history: list[dict] = field(default_factory=list)
    # Digests of the context packets the model was given, in order.
    context_references: list[dict] = field(default_factory=list)
    last_event_sequence: int = 0

    # -- derived views used by the context reconstructor --

    @property
    def confirmed_findings(self) -> list[dict]:
        return [item for item in self.findings if item.get("confirmed")]

    @property
    def unverified_findings(self) -> list[dict]:
        return [item for item in self.findings if not item.get("confirmed")]

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> EngagementMemory:
        """Build a memory from stored data, owning its mutable values.

        The deep copy is not cosmetic: replaying a journal tail onto a restored
        memory mutates lists in place, and a shallow copy would write those
        mutations back into the snapshot that was restored from — quietly
        turning a snapshot of sequence 20 into a snapshot that contains 21.
        """
        known = set(cls.__dataclass_fields__)
        return cls(
            **{
                key: copy.deepcopy(value)
                for key, value in (data or {}).items()
                if key in known
            }
        )


# --- Event reduction --------------------------------------------------------


def _action_key(action: dict) -> str:
    """Stable identity for one tool action, used for deduplication."""
    return str(action.get("action_id") or f"{action.get('tool')}@{action.get('sequence')}")


def _append_capped(items: list, item: Any, cap: int) -> None:
    items.append(item)
    if len(items) > cap:
        del items[0 : len(items) - cap]


def _finding_key(finding: dict) -> tuple:
    """Identity of a finding in memory.

    The canonical finding id when the event carries one. Title and endpoint are
    *not* an identity: two different vulnerabilities can share both while
    differing in parameter, type or authorization condition, and merging them
    would let one report's proof stand for the other's.

    Events with no id fall back to the structured facts a finding actually
    differs by, and are flagged as unidentified rather than silently merged.
    """
    finding_id = str(finding.get("finding_id") or finding.get("id") or "").strip()
    if finding_id:
        return ("id", finding_id)
    return (
        "unidentified",
        str(finding.get("type") or finding.get("title") or "").strip().lower(),
        str(finding.get("endpoint") or "").strip().lower(),
        str(finding.get("parameter") or "").strip().lower(),
        str(finding.get("source_tool") or "").strip().lower(),
    )


def _finding_proof_fields(payload: dict) -> dict:
    """The proof a finding event may carry, and what counts as confirmed.

    An observation is a report, not a proof. `verified: true` used to be enough
    to store a finding as confirmed, which made the journal a second, weaker
    proof authority than the finding records. Confirmation now requires the
    verification contract itself: an explicit CONFIRMED status, a reproduced
    proof status and a named verifier. Anything less is carried as reported and
    stays unconfirmed.
    """
    verification = payload.get("verification")
    if not isinstance(verification, dict):
        verification = {}
    status = str(
        payload.get("verification_status") or verification.get("status") or ""
    ).strip().upper()
    proof = str(
        payload.get("proof_status") or verification.get("proof_status") or ""
    ).strip().upper()
    verifier = str(
        payload.get("verifier") or verification.get("verifier") or ""
    ).strip()
    evidence_refs = payload.get("evidence_refs") or verification.get("evidence_refs") or []
    if not isinstance(evidence_refs, list):
        evidence_refs = [evidence_refs]
    confirmed = status == "CONFIRMED" and proof == "REPRODUCED" and bool(verifier)
    return {
        "finding_id": str(payload.get("finding_id") or payload.get("id") or ""),
        "type": str(payload.get("type") or ""),
        "parameter": str(payload.get("parameter") or ""),
        "verification_status": status,
        "proof_status": proof,
        "verifier": verifier,
        "evidence_refs": [str(ref) for ref in evidence_refs if str(ref)],
        "confirmed": confirmed,
    }


def _record_finding(memory: EngagementMemory, finding: dict) -> None:
    key = _finding_key(finding)
    for existing in memory.findings:
        if _finding_key(existing) == key:
            # Replay or a second report of the same finding: keep the first
            # sighting (and its evidence) instead of duplicating the entry.
            existing["reports"] = int(existing.get("reports", 1)) + 1
            # A later report may carry the verification the first one lacked;
            # never let it clear a confirmation that is already established.
            if finding.get("confirmed") and not existing.get("confirmed"):
                for field_name in (
                    "confirmed",
                    "verification_status",
                    "proof_status",
                    "verifier",
                    "evidence_refs",
                ):
                    if finding.get(field_name):
                        existing[field_name] = finding[field_name]
            return
    _append_capped(memory.findings, finding, MAX_FINDINGS)


def _record_hypothesis(memory: EngagementMemory, hypothesis: dict) -> None:
    text = str(hypothesis.get("hypothesis", "")).strip()
    status = str(hypothesis.get("status", "active")).lower()
    target = memory.rejected_hypotheses if status == "rejected" else memory.active_hypotheses
    other = memory.active_hypotheses if target is memory.rejected_hypotheses else memory.rejected_hypotheses
    other[:] = [item for item in other if item.get("hypothesis") != text]
    for existing in target:
        if existing.get("hypothesis") == text:
            existing.update(hypothesis)
            return
    _append_capped(target, hypothesis, MAX_HYPOTHESES)


def _reduce_agent_started(memory: EngagementMemory, event: ContinuityEvent) -> None:
    memory.objective = str(event.payload.get("objective", "")) or memory.objective
    memory.current_phase = event.phase or memory.current_phase
    memory.session_id = event.session_id or memory.session_id
    memory.continuity_id = str(event.payload.get("continuity_id", "")) or memory.continuity_id
    reference = event.payload.get("scope_reference")
    if isinstance(reference, dict) and reference:
        memory.scope_reference = dict(reference)
    if event.payload.get("engagement_id"):
        memory.engagement_id = str(event.payload["engagement_id"])


def _reduce_plan_recorded(memory: EngagementMemory, event: ContinuityEvent) -> None:
    plan = {
        "plan_id": str(event.payload.get("plan_id", "")),
        "steps": list(event.payload.get("steps") or []),
        "next_index": int(event.payload.get("step_index", 0) or 0),
        "provenance": str(event.payload.get("provenance", "")),
        "phase": event.phase or "",
        "sequence": event.sequence,
    }
    if memory.plan and memory.plan.get("plan_id") != plan["plan_id"]:
        # A replan is a new recorded plan; the previous one stays in history so a
        # recovery can explain why the plan changed.
        _append_capped(memory.plan_history, memory.plan, MAX_SUMMARIES)
    memory.plan = plan


def _reduce_plan_step_skipped(memory: EngagementMemory, event: ContinuityEvent) -> None:
    if not memory.plan or memory.plan.get("plan_id") != event.payload.get("plan_id"):
        return
    index = int(event.payload.get("step_index", 0) or 0)
    memory.plan["next_index"] = max(memory.plan.get("next_index", 0), index + 1)
    _append_capped(
        memory.plan.setdefault("skipped", []),
        {"step_index": index, "reason": event.payload.get("reason", "")},
        MAX_FAILURES,
    )


def _reduce_context_recorded(memory: EngagementMemory, event: ContinuityEvent) -> None:
    reference = {
        "context_digest": str(event.payload.get("context_digest", "")),
        "context_chars": event.payload.get("context_chars", 0),
        "model": event.payload.get("model", ""),
        "provider": event.payload.get("provider", ""),
        "prompt_version": event.payload.get("prompt_version", ""),
        "sequence": event.sequence,
    }
    if not any(
        item.get("context_digest") == reference["context_digest"]
        for item in memory.context_references
    ):
        _append_capped(memory.context_references, reference, MAX_OBSERVATIONS)


def _reduce_context_submitted(memory: EngagementMemory, event: ContinuityEvent) -> None:
    # The context itself is regenerated from the journal; only the fact that a
    # decision pass happened is memory.
    memory.executions = max(memory.executions, int(event.payload.get("iteration", 0) or 0))


def _reduce_llm_decision(memory: EngagementMemory, event: ContinuityEvent) -> None:
    decision = {
        "tool": event.tool,
        "action_id": event.action_id,
        "sequence": event.sequence,
        "reasoning": event.payload.get("reasoning", ""),
        "arguments": event.payload.get("arguments", {}),
        "source": event.payload.get("source", "llm"),
    }
    memory.last_decision = decision
    memory.next_intended_action = {
        "tool": event.tool,
        "arguments": event.payload.get("arguments", {}),
        "action_id": event.action_id,
    }
    memory.current_phase = event.phase or memory.current_phase


def _advance_plan_position(memory: EngagementMemory, event: ContinuityEvent) -> None:
    """Move the durable plan cursor past a step that was dispatched or completed.

    Only steps belonging to the recorded plan move it: a decision from another
    plan (a replan, or the next phase) must not advance this one.
    """
    plan = memory.plan
    if not plan:
        return
    if str(event.payload.get("plan_id", "")) not in ("", plan.get("plan_id")):
        return
    step_index = event.payload.get("step_index")
    if not isinstance(step_index, int) or isinstance(step_index, bool):
        return
    plan["next_index"] = max(int(plan.get("next_index", 0)), step_index + 1)


def _reduce_tool_started(memory: EngagementMemory, event: ContinuityEvent) -> None:
    _advance_plan_position(memory, event)
    action = {
        "action_id": event.action_id,
        "tool": event.tool,
        "sequence": event.sequence,
        "phase": event.phase,
        "arguments": event.payload.get("arguments", {}),
    }
    key = _action_key(action)
    if any(_action_key(item) == key for item in memory.incomplete_actions):
        return
    _append_capped(memory.incomplete_actions, action, MAX_INCOMPLETE_ACTIONS)
    if event.tool and event.tool not in memory.executed_tools:
        _append_capped(memory.executed_tools, event.tool, MAX_COMPLETED_ACTIONS)
    memory.current_phase = event.phase or memory.current_phase


def _reduce_tool_completed(memory: EngagementMemory, event: ContinuityEvent) -> None:
    _advance_plan_position(memory, event)
    action = {
        "action_id": event.action_id,
        "tool": event.tool,
        "sequence": event.sequence,
        "phase": event.phase,
    }
    key = _action_key(action)
    memory.incomplete_actions[:] = [
        item for item in memory.incomplete_actions if _action_key(item) != key
    ]
    # Three states, not two. `success: null` and a missing `success` both mean
    # the outcome is unknown — a killed worker, a crashed driver, a completion
    # the tool never reported. Coercing those to False or True turned an
    # unfinished execution into a clean result, and compaction then summarised
    # it as one. Only a real boolean is an outcome.
    raw_success = event.payload.get("success")
    success_recorded = isinstance(raw_success, bool)
    completed = {
        **action,
        "success": raw_success if success_recorded else None,
        "success_recorded": success_recorded,
        # Explicit experiment classification, when the tool/report supplied one.
        # Compaction reads it and never reclassifies an inconclusive result.
        "outcome": str(event.payload.get("outcome", "") or ""),
        "summary": event.payload.get("summary", ""),
        "finding_count": event.payload.get("finding_count", 0),
    }
    if not any(_action_key(item) == key for item in memory.completed_actions):
        _append_capped(memory.completed_actions, completed, MAX_COMPLETED_ACTIONS)
    if event.tool and event.tool not in memory.executed_tools:
        _append_capped(memory.executed_tools, event.tool, MAX_COMPLETED_ACTIONS)
    if success_recorded and completed["success"] is False:
        _append_capped(
            memory.failed_approaches,
            {
                "tool": event.tool,
                "reason": str(event.payload.get("summary", "")) or "failed",
                "sequence": event.sequence,
            },
            MAX_FAILURES,
        )
    verification = event.payload.get("verification")
    if isinstance(verification, dict) and verification:
        _append_capped(
            memory.verification_results,
            {"tool": event.tool, "sequence": event.sequence, **verification},
            MAX_FAILURES,
        )
    if isinstance(event.payload.get("checkpoint"), dict):
        memory.budget["last_checkpoint"] = event.payload["checkpoint"]
    if memory.next_intended_action and _action_key(
        {
            "action_id": memory.next_intended_action.get("action_id"),
            "tool": memory.next_intended_action.get("tool"),
            "sequence": event.sequence,
        }
    ) == key:
        # The intended action ran; it is no longer "next".
        memory.next_intended_action = None
    memory.current_phase = event.phase or memory.current_phase


def _reduce_observation_recorded(memory: EngagementMemory, event: ContinuityEvent) -> None:
    kind = str(event.payload.get("kind", ""))
    value = str(event.payload.get("value", ""))
    observation = {
        "kind": kind,
        "value": value,
        "source_tool": event.payload.get("source_tool", event.tool),
        "sequence": event.sequence,
    }
    existing = next(
        (
            item
            for item in memory.observations
            if item.get("kind") == kind and item.get("value") == value
        ),
        None,
    )
    if existing is None:
        _append_capped(memory.observations, observation, MAX_OBSERVATIONS)
    else:
        # Keep the first record and add the later source. A duplicate is
        # evidence that another tool/pass saw the same thing, not a reason to
        # erase where it was first seen.
        sources = list(existing.get("sources") or [])
        first = {
            "source_tool": existing.get("source_tool", ""),
            "sequence": existing.get("sequence"),
        }
        if not sources:
            sources.append(first)
        candidate = {
            "source_tool": observation.get("source_tool", ""),
            "sequence": observation.get("sequence"),
        }
        if candidate not in sources:
            sources.append(candidate)
        existing["sources"] = sources
    if kind == "endpoint" and value not in memory.discovered_endpoints:
        _append_capped(memory.discovered_endpoints, value, MAX_OBSERVATIONS)
    elif kind == "parameter" and value not in memory.discovered_parameters:
        _append_capped(memory.discovered_parameters, value, MAX_OBSERVATIONS)
    elif kind == "auth" and value not in memory.auth_identities:
        _append_capped(memory.auth_identities, value, MAX_OBSERVATIONS)
    elif kind == "finding":
        _record_finding(
            memory,
            {
                "title": value,
                "endpoint": event.payload.get("endpoint", ""),
                "severity": event.payload.get("severity", ""),
                "source_tool": event.payload.get("source_tool", event.tool),
                "action_id": event.action_id,
                "sequence": event.sequence,
                **_finding_proof_fields(event.payload),
            },
        )
    elif kind == "failure":
        _append_capped(
            memory.failed_approaches,
            {"tool": event.payload.get("source_tool", event.tool), "reason": value, "sequence": event.sequence},
            MAX_FAILURES,
        )
    elif kind == "verification":
        # The driver's verdict on an execution arrives after dispatch; it is
        # state, so it must survive a restart even though the completion event
        # was written earlier.
        _append_capped(
            memory.verification_results,
            {
                "tool": event.payload.get("source_tool", event.tool),
                "action_id": event.action_id,
                "value": value,
                "sequence": event.sequence,
            },
            MAX_FAILURES,
        )


def _reduce_hypothesis_recorded(memory: EngagementMemory, event: ContinuityEvent) -> None:
    _record_hypothesis(
        memory,
        {
            "hypothesis": str(event.payload.get("hypothesis", "")),
            "status": event.payload.get("status", "active"),
            "confidence": event.payload.get("confidence"),
            "evidence": event.payload.get("evidence", []),
            "sequence": event.sequence,
        },
    )


def _reduce_budget_recorded(memory: EngagementMemory, event: ContinuityEvent) -> None:
    for key, value in event.payload.items():
        if key in ("iteration", "sequence"):
            continue
        memory.budget[key] = value


def _reduce_action_ambiguous(memory: EngagementMemory, event: ContinuityEvent) -> None:
    record = {
        "action_id": event.action_id,
        "tool": event.tool,
        "reason": str(event.payload.get("reason", "")),
        "sequence": event.sequence,
    }
    if not any(
        item.get("action_id") == record["action_id"]
        for item in memory.ambiguous_actions
    ):
        _append_capped(memory.ambiguous_actions, record, MAX_FAILURES)
    # The action stays unfinished: its outcome is unknown, so it must not be
    # removed from the state that blocks re-execution.
    for action in memory.incomplete_actions:
        if action.get("action_id") == event.action_id:
            action["ambiguous"] = True
    if memory.plan:
        _advance_plan_position(memory, event)


def _reduce_agent_paused(memory: EngagementMemory, event: ContinuityEvent) -> None:
    memory.paused = {
        "reason": str(event.payload.get("reason", "")),
        "sequence": event.sequence,
        "action_id": event.action_id,
        "tool": event.tool,
    }


def _reduce_agent_resumed(memory: EngagementMemory, event: ContinuityEvent) -> None:
    memory.paused = None
    memory.current_phase = event.phase or memory.current_phase


def _reduce_agent_completed(memory: EngagementMemory, event: ContinuityEvent) -> None:
    # The end is journal state, not working memory: a finished run has no pause
    # to restore. The outcome stays in the event so recovery never has to guess
    # success from the absence of later events.
    memory.paused = None


def _reduce_egress_decision(memory: EngagementMemory, event: ContinuityEvent) -> None:
    # Broker verdicts are execution evidence, read from the journal by the
    # timeline. They do not change what the agent knows about the target, and
    # replaying this reducer must not make a denied attempt look like a fact.
    return None


def _reduce_context_compacted(memory: EngagementMemory, event: ContinuityEvent) -> None:
    summary = {
        "summary": str(event.payload.get("summary", "")),
        "covered_through_sequence": int(event.payload.get("covered_through_sequence", 0)),
        "sequence": event.sequence,
    }
    if not any(
        item.get("covered_through_sequence") == summary["covered_through_sequence"]
        and item.get("summary") == summary["summary"]
        for item in memory.compaction_summaries
    ):
        _append_capped(memory.compaction_summaries, summary, MAX_SUMMARIES)


#: Reducers must be total functions of one event: no I/O, no clocks, no model.
#: That is what makes replaying a journal produce the same memory twice.
_REDUCERS = {
    AGENT_STARTED: _reduce_agent_started,
    CONTEXT_SUBMITTED: _reduce_context_submitted,
    LLM_DECISION: _reduce_llm_decision,
    TOOL_STARTED: _reduce_tool_started,
    TOOL_COMPLETED: _reduce_tool_completed,
    OBSERVATION_RECORDED: _reduce_observation_recorded,
    AGENT_PAUSED: _reduce_agent_paused,
    AGENT_RESUMED: _reduce_agent_resumed,
    AGENT_COMPLETED: _reduce_agent_completed,
    EGRESS_DECISION: _reduce_egress_decision,
    CONTEXT_COMPACTED: _reduce_context_compacted,
    HYPOTHESIS_RECORDED: _reduce_hypothesis_recorded,
    BUDGET_RECORDED: _reduce_budget_recorded,
    ACTION_AMBIGUOUS: _reduce_action_ambiguous,
    PLAN_RECORDED: _reduce_plan_recorded,
    PLAN_STEP_SKIPPED: _reduce_plan_step_skipped,
    CONTEXT_RECORDED: _reduce_context_recorded,
}


def apply_event(memory: EngagementMemory, event: ContinuityEvent) -> str | None:
    """Reduce one event into the memory. Returns a problem string, or None.

    A returned problem is not an exception: the caller decides what to do, and
    ``reconstruct`` treats it as "stop here and report an incomplete recovery"
    rather than "skip and carry on".
    """
    reducer = _REDUCERS.get(event.event_type)
    if reducer is None:
        return f"sequence {event.sequence}: unrecognised event type '{event.event_type}'"
    try:
        reducer(memory, event)
    except (TypeError, ValueError, KeyError) as exc:
        return f"sequence {event.sequence}: could not reduce '{event.event_type}': {exc}"
    return None


# --- Reconstruction result --------------------------------------------------


@dataclass
class ReconstructionResult:
    """Outcome of one reconstruction pass."""

    memory: EngagementMemory
    from_sequence: int
    high_water_mark: int
    events_applied: int
    incomplete: bool
    problems: list[str] = field(default_factory=list)
    recent_events: list[ContinuityEvent] = field(default_factory=list)

    @property
    def covered_through_sequence(self) -> int:
        return self.memory.covered_through_sequence

    def summary(self) -> dict:
        return {
            "engagement_id": self.memory.engagement_id,
            "from_sequence": self.from_sequence,
            "covered_through_sequence": self.covered_through_sequence,
            "high_water_mark": self.high_water_mark,
            "events_applied": self.events_applied,
            "incomplete": self.incomplete,
            "problems": list(self.problems),
        }


# --- Memory store -----------------------------------------------------------


class ContinuityMemoryStore:
    """Durable snapshot of reconstructed memory, one row per engagement.

    The snapshot and ``covered_through_sequence`` are written by one statement,
    so the cursor cannot run ahead of the memory it describes, and the upsert
    refuses to move the cursor backwards.
    """

    backend = "abstract"

    def load(self, engagement_id: str) -> EngagementMemory | None:
        raise NotImplementedError

    def save(self, memory: EngagementMemory) -> None:
        """Persist the snapshot and its cursor together."""
        if not memory.engagement_id:
            raise ContinuityMemoryError("memory must belong to an engagement")
        if memory.covered_through_sequence < 0:
            raise ContinuityMemoryError("covered_through_sequence cannot be negative")
        self._save(memory)

    def _save(self, memory: EngagementMemory) -> None:
        raise NotImplementedError


class _PostgresMemoryStore(ContinuityMemoryStore):
    backend = "postgres"

    def load(self, engagement_id: str) -> EngagementMemory | None:
        from database.connection import db_cursor

        try:
            with db_cursor() as cursor:
                cursor.execute(
                    f"SELECT snapshot, covered_through_sequence FROM {MEMORY_TABLE} "
                    "WHERE engagement_id = %s",
                    (engagement_id,),
                )
                row = cursor.fetchone()
        except ContinuityUnavailable:
            raise
        except Exception as exc:
            raise _store_unavailable("read", exc) from exc
        if not row:
            return None
        return _memory_from_row(engagement_id, row[0], row[1])

    def _save(self, memory: EngagementMemory) -> None:
        from database.connection import db_cursor

        snapshot = json.dumps(memory.to_dict())
        try:
            with db_cursor() as cursor:
                cursor.execute(
                    f"""
                    INSERT INTO {MEMORY_TABLE}
                        (engagement_id, covered_through_sequence, snapshot, updated_at)
                    VALUES (%s, %s, %s::jsonb, NOW())
                    ON CONFLICT (engagement_id) DO UPDATE
                        SET snapshot = EXCLUDED.snapshot,
                            covered_through_sequence = EXCLUDED.covered_through_sequence,
                            updated_at = NOW()
                        WHERE {MEMORY_TABLE}.covered_through_sequence
                              <= EXCLUDED.covered_through_sequence
                    RETURNING covered_through_sequence
                    """,
                    (memory.engagement_id, memory.covered_through_sequence, snapshot),
                )
                row = cursor.fetchone()
        except ContinuityUnavailable:
            raise
        except Exception as exc:
            raise _store_unavailable("write", exc) from exc
        if not row:
            raise ContinuityMemoryError(
                f"refusing to move the continuity cursor for "
                f"{memory.engagement_id} backwards to "
                f"sequence {memory.covered_through_sequence}"
            )


_SQLITE_MEMORY_SCHEMA = f"""
    CREATE TABLE IF NOT EXISTS {MEMORY_TABLE} (
        engagement_id TEXT PRIMARY KEY,
        covered_through_sequence INTEGER NOT NULL DEFAULT 0,
        snapshot TEXT NOT NULL DEFAULT '{{}}',
        updated_at TEXT NOT NULL
    );
"""


class _SQLiteMemoryStore(ContinuityMemoryStore):
    backend = "sqlite"

    def __init__(self, db_path: str | None = None) -> None:
        self.db_path = db_path or default_local_journal_path()
        self._lock = threading.Lock()
        try:
            self._conn = sqlite3.connect(
                self.db_path, check_same_thread=False, isolation_level=None
            )
            with self._lock:
                self._conn.executescript(_SQLITE_MEMORY_SCHEMA)
        except sqlite3.Error as exc:
            raise ContinuityUnavailable(
                f"could not open the local continuity memory at {self.db_path}: {exc}"
            ) from exc

    def load(self, engagement_id: str) -> EngagementMemory | None:
        with self._lock:
            try:
                row = self._conn.execute(
                    f"SELECT snapshot, covered_through_sequence FROM {MEMORY_TABLE} "
                    "WHERE engagement_id = ?",
                    (engagement_id,),
                ).fetchone()
            except sqlite3.Error as exc:
                raise ContinuityUnavailable(
                    f"could not read the local continuity memory at {self.db_path}: {exc}"
                ) from exc
        if not row:
            return None
        return _memory_from_row(engagement_id, row[0], row[1])

    def _save(self, memory: EngagementMemory) -> None:
        now = _now()
        snapshot = json.dumps(memory.to_dict())
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                cursor = self._conn.execute(
                    f"""
                    INSERT INTO {MEMORY_TABLE}
                        (engagement_id, covered_through_sequence, snapshot, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT (engagement_id) DO UPDATE
                        SET snapshot = excluded.snapshot,
                            covered_through_sequence = excluded.covered_through_sequence,
                            updated_at = excluded.updated_at
                        WHERE {MEMORY_TABLE}.covered_through_sequence
                              <= excluded.covered_through_sequence
                    """,
                    (
                        memory.engagement_id,
                        memory.covered_through_sequence,
                        snapshot,
                        now,
                    ),
                )
                self._conn.execute("COMMIT")
            except sqlite3.Error as exc:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise ContinuityUnavailable(
                    f"could not write the local continuity memory at "
                    f"{self.db_path}: {exc}"
                ) from exc
        if cursor.rowcount == 0:
            raise ContinuityMemoryError(
                f"refusing to move the continuity cursor for "
                f"{memory.engagement_id} backwards to "
                f"sequence {memory.covered_through_sequence}"
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def _now() -> str:
    from datetime import UTC, datetime

    return datetime.now(UTC).isoformat()


def _memory_from_row(engagement_id: str, snapshot: Any, covered: Any) -> EngagementMemory:
    if isinstance(snapshot, str):
        try:
            snapshot = json.loads(snapshot)
        except ValueError:
            snapshot = {}
    memory = EngagementMemory.from_dict(snapshot or {})
    memory.engagement_id = memory.engagement_id or engagement_id
    memory.covered_through_sequence = int(covered or 0)
    return memory


def _store_unavailable(operation: str, exc: BaseException) -> ContinuityUnavailable:
    pgcode = getattr(exc, "pgcode", "") or ""
    if pgcode in ("42P01", "3F000", "42703"):
        return ContinuityUnavailable(
            "the agent continuity memory table is missing; apply "
            f"database/migrations/045_agent_continuity_memory.sql ({operation} failed: {exc})"
        )
    return ContinuityUnavailable(
        f"could not {operation} the agent continuity memory: {exc}"
    )


_memory_store: ContinuityMemoryStore | None = None
_memory_store_lock = threading.Lock()


def get_memory_store(
    db_path: str | None = None, *, force_backend: str | None = None
) -> ContinuityMemoryStore:
    """Return the memory store matching the journal's backend choice."""
    backend = force_backend or ("postgres" if postgres_available() else "sqlite")
    if db_path is not None or force_backend is not None:
        if backend == "postgres":
            return _PostgresMemoryStore()
        return _SQLiteMemoryStore(db_path)
    global _memory_store
    with _memory_store_lock:
        if _memory_store is None:
            _memory_store = (
                _PostgresMemoryStore()
                if backend == "postgres"
                else _SQLiteMemoryStore()
            )
        return _memory_store


def reset_memory_store() -> None:
    """Drop the process-wide store (tests, or switching backend)."""
    global _memory_store
    with _memory_store_lock:
        if _memory_store is not None and _memory_store.backend == "sqlite":
            try:
                _memory_store.close()  # type: ignore[attr-defined]
            except Exception:  # pragma: no cover - best-effort cleanup
                pass
        _memory_store = None


# --- Reconstruction ---------------------------------------------------------


class ContinuityMemory:
    """Rebuilds an engagement's working memory from its journal."""

    def __init__(
        self,
        journal: ContinuityJournal,
        store: ContinuityMemoryStore | None = None,
        *,
        max_events_per_pass: int | None = None,
        allow_unknown_events: bool = False,
    ) -> None:
        self.journal = journal
        self.store = store
        self.max_events_per_pass = max_events_per_pass
        # Default is strict: an event the reducer does not understand stops the
        # cursor, so a newer writer's events are surfaced instead of skipped.
        self.allow_unknown_events = allow_unknown_events

    def reconstruct(
        self,
        engagement_id: str,
        *,
        up_to_sequence: int | None = None,
        start_memory: EngagementMemory | None = None,
    ) -> ReconstructionResult:
        """Apply every journal event not yet incorporated into the memory.

        Args:
            engagement_id: Engagement whose journal is replayed.
            up_to_sequence: Stop at this sequence even if the journal is longer.
                Compaction uses it to rebuild exactly the state its snapshot
                covers, without absorbing events written after the boundary it
                captured.
            start_memory: Begin from this state instead of the stored snapshot.
                Restoring a compaction snapshot supplies it, which keeps
                reconstruction one implementation rather than a second copy of
                the reducer loop.
        """
        if not engagement_id:
            raise ValueError("reconstruction needs an engagement")

        # Capture the boundary before reading: events appended while this pass
        # runs belong to the next one, and the result can say so honestly.
        high_water_mark = self.journal.last_sequence(engagement_id)
        if up_to_sequence is not None:
            high_water_mark = min(high_water_mark, int(up_to_sequence))
        memory = start_memory if start_memory is not None else self._load(engagement_id)
        from_sequence = memory.covered_through_sequence
        problems: list[str] = []

        if high_water_mark == 0 or high_water_mark <= from_sequence:
            if high_water_mark == 0:
                problems.append(
                    "no journal events exist for this engagement; continuity is incomplete"
                )
            return ReconstructionResult(
                memory=memory,
                from_sequence=from_sequence,
                high_water_mark=high_water_mark,
                events_applied=0,
                incomplete=high_water_mark == 0,
                problems=problems,
            )

        events = self.journal.events(engagement_id, after_sequence=from_sequence)
        applied = 0
        recent: list[ContinuityEvent] = []
        for event in events:
            if event.sequence > high_water_mark:
                break  # appended mid-pass; the next pass owns it
            if self.max_events_per_pass and applied >= self.max_events_per_pass:
                problems.append(
                    f"stopped at sequence {memory.covered_through_sequence}: pass limit "
                    f"of {self.max_events_per_pass} events reached"
                )
                break
            problem = apply_event(memory, event)
            if problem is not None:
                if self.allow_unknown_events and problem.startswith("sequence") and "unrecognised" in problem:
                    # Explicitly opted in: record the gap, keep going.
                    _append_capped(problems, problem, MAX_FAILURES)
                    memory.covered_through_sequence = event.sequence
                    memory.last_event_sequence = event.sequence
                    applied += 1
                    continue
                # Never skip: the cursor stops before the event that failed.
                problems.append(problem)
                break
            memory.covered_through_sequence = event.sequence
            memory.last_event_sequence = event.sequence
            applied += 1
            _append_capped(recent, event, MAX_RECENT_EVENTS)

        if self.store is not None and applied:
            # Snapshot and cursor are written together, and only after the
            # events they cover were successfully reduced.
            self.store.save(memory)

        return ReconstructionResult(
            memory=memory,
            from_sequence=from_sequence,
            high_water_mark=high_water_mark,
            events_applied=applied,
            incomplete=bool(problems) or memory.covered_through_sequence < high_water_mark,
            problems=problems,
            recent_events=recent,
        )

    def _load(self, engagement_id: str) -> EngagementMemory:
        stored = self.store.load(engagement_id) if self.store is not None else None
        if stored is not None:
            return stored
        return EngagementMemory(engagement_id=engagement_id)
