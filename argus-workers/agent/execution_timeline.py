"""Replayable execution timeline reconstructed from the continuity journal.

This is an *inspection* view. It reads ``agent_continuity_events`` in sequence
order and renders what was recorded; it never re-executes a tool, repeats a
command or synthesizes an outcome. ``replay_performed`` is therefore always
false in the exported document.

The journal already records agent decisions, dispatches, completions,
observations, pauses, resumes and ambiguity. This module adds no event store. It
adds one missing event type (``agent_completed``) and one execution-boundary
event (``egress_decision``) at their real producers, then derives a stable view:

* every event keeps its ``(engagement, sequence)`` identity and exposes a
  derived ``event_id`` that is stable across re-reads and worker restarts;
* actions are grouped by their deterministic ``action_id`` (or by the
  ``execution_id`` carried by an AEE egress decision);
* an action whose start has no recorded completion is **inconclusive**, not
  failed and never successful;
* ordering is the journal's sequence, and a gap reports the history as
  incomplete instead of silently closing it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from agent.continuity_repository import (
    ACTION_AMBIGUOUS,
    AGENT_COMPLETED,
    AGENT_PAUSED,
    AGENT_RESUMED,
    AGENT_STARTED,
    EGRESS_DECISION,
    LLM_DECISION,
    NETWORK_REQUEST,
    OBSERVATION_RECORDED,
    TOOL_COMPLETED,
    TOOL_STARTED,
    ContinuityEvent,
    ContinuityJournal,
    ContinuityUnavailable,
    get_continuity_journal,
)

SCHEMA_VERSION = 1

#: Statuses an action can be in. `inconclusive` is a first-class answer: it
#: means the journal does not contain enough evidence to say what happened.
SUCCEEDED = "succeeded"
FAILED = "failed"
TIMED_OUT = "timed_out"
INCONCLUSIVE = "inconclusive"
NOT_DISPATCHED = "not_dispatched"

_STATUS_LABELS = {
    SUCCEEDED: "succeeded",
    FAILED: "failed",
    TIMED_OUT: "timed out",
    INCONCLUSIVE: "inconclusive",
    NOT_DISPATCHED: "not dispatched",
}


def _event_dict(event: ContinuityEvent) -> dict[str, Any]:
    return {
        "event_id": event.event_id,
        "sequence": event.sequence,
        "recorded_at": event.recorded_at,
        "event_type": event.event_type,
        "phase": event.phase,
        "session_id": event.session_id,
        "action_id": event.action_id,
        "tool": event.tool,
        "payload": event.payload,
        "idempotency_key": event.idempotency_key,
    }


@dataclass
class ActionTimeline:
    """One logical tool action and everything the journal recorded about it."""

    action_id: str
    tool: str = ""
    phase: str = ""
    decision: dict[str, Any] | None = None
    started: dict[str, Any] | None = None
    completion: dict[str, Any] | None = None
    ambiguous: dict[str, Any] | None = None
    egress: list[dict[str, Any]] = field(default_factory=list)
    observations: list[dict[str, Any]] = field(default_factory=list)
    verification: list[dict[str, Any]] = field(default_factory=list)
    evidence_refs: list[Any] = field(default_factory=list)
    execution_ids: list[str] = field(default_factory=list)
    sequences: list[int] = field(default_factory=list)

    @property
    def status(self) -> str:
        if self.completion is not None:
            payload = self.completion.get("payload") or {}
            success = payload.get("success")
            if not isinstance(success, bool):
                # A completion without a real boolean is not an outcome.
                return INCONCLUSIVE
            if payload.get("timed_out") is True or payload.get("outcome") == "timed_out":
                return TIMED_OUT
            if success:
                return SUCCEEDED
            return FAILED
        if self.ambiguous is not None:
            return INCONCLUSIVE
        if self.started is not None:
            return INCONCLUSIVE
        if self.decision is not None:
            return NOT_DISPATCHED
        return INCONCLUSIVE

    @property
    def status_reason(self) -> str:
        status = self.status
        if status == INCONCLUSIVE:
            if self.ambiguous is not None:
                return str(
                    (self.ambiguous.get("payload") or {}).get("reason")
                    or "the outcome was recorded as unknown"
                )
            if self.started is not None and self.completion is None:
                return (
                    "dispatch was recorded without a completion; the action may "
                    "have run, and is not re-executed by this view"
                )
            if self.completion is not None:
                return "completion did not record a boolean outcome"
            return "no dispatch or completion was recorded"
        if status == FAILED:
            payload = self.completion.get("payload") if self.completion else {}
            return str((payload or {}).get("error") or (payload or {}).get("summary") or "failed")
        if status == TIMED_OUT:
            payload = self.completion.get("payload") if self.completion else {}
            return str((payload or {}).get("error") or "execution timed out")
        if status == NOT_DISPATCHED:
            return "the decision was recorded, but no dispatch followed"
        return ""

    def to_dict(self) -> dict[str, Any]:
        payload = self.completion.get("payload") if self.completion else {}
        return {
            "action_id": self.action_id,
            "tool": self.tool,
            "phase": self.phase,
            "status": self.status,
            "status_label": _STATUS_LABELS.get(self.status, self.status),
            "status_reason": self.status_reason,
            "sequences": list(self.sequences),
            "decision": self.decision,
            "started": self.started,
            "completion": self.completion,
            "ambiguous": self.ambiguous,
            "egress": list(self.egress),
            "observations": list(self.observations),
            "verification": list(self.verification),
            "evidence_refs": list(self.evidence_refs),
            "execution_ids": list(self.execution_ids),
            "duration_ms": payload.get("duration_ms") if payload else None,
            "exit_code": payload.get("exit_code") if payload else None,
            "timed_out": bool(payload.get("timed_out")) if payload else False,
        }


@dataclass
class ExecutionTimeline:
    """Ordered, read-only reconstruction of one engagement's execution."""

    engagement_id: str
    events: list[dict[str, Any]]
    actions: list[ActionTimeline]
    pauses: list[dict[str, Any]] = field(default_factory=list)
    resumes: list[dict[str, Any]] = field(default_factory=list)
    unattributed_egress: list[dict[str, Any]] = field(default_factory=list)
    start: dict[str, Any] | None = None
    end: dict[str, Any] | None = None
    history_complete: bool = True
    ordering_verified: bool = True
    problems: list[str] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    verification: list[dict[str, Any]] = field(default_factory=list)
    #: One entry per network request identity, in first-seen order. A lifecycle
    #: without a terminal phase is ``INCONCLUSIVE``, never successful.
    network_requests: list[dict[str, Any]] = field(default_factory=list)

    @property
    def engagement_status(self) -> str:
        if self.end is not None:
            return str((self.end.get("payload") or {}).get("outcome") or "unknown")
        if not self.events:
            return "no_events"
        return "open"

    @property
    def summary(self) -> dict[str, Any]:
        statuses = [action.status for action in self.actions]
        egress = [item for action in self.actions for item in action.egress]
        egress.extend(self.unattributed_egress)
        # One logical connection can record several lifecycle steps (decision,
        # result, revocation) under one network identity. Count connections by
        # their first verdict, not records, so an allowed connection is never
        # reported twice. Legacy records without an identity count once each.
        verdicts: dict[str, str] = {}
        for item in egress:
            payload = item.get("payload") or {}
            identity = str(
                payload.get("network_request_id") or item.get("event_id") or ""
            )
            verdicts.setdefault(identity, str(payload.get("decision") or ""))
        network_statuses = [item["status"] for item in self.network_requests]
        return {
            "events": len(self.events),
            "actions": len(self.actions),
            "succeeded": statuses.count(SUCCEEDED),
            "failed": statuses.count(FAILED),
            "timed_out": statuses.count(TIMED_OUT),
            "inconclusive": statuses.count(INCONCLUSIVE),
            "not_dispatched": statuses.count(NOT_DISPATCHED),
            "egress_decisions": len(verdicts),
            "egress_allowed": sum(1 for verdict in verdicts.values() if verdict == "allow"),
            "egress_denied": sum(1 for verdict in verdicts.values() if verdict == "deny"),
            "network_requests": len(self.network_requests),
            "network_denied": network_statuses.count("denied"),
            "network_incomplete": network_statuses.count(INCONCLUSIVE),
            "findings": len(self.findings),
            "verification_records": len(self.verification),
            "history_complete": self.history_complete,
            "ordering_verified": self.ordering_verified,
            "engagement_status": self.engagement_status,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "read_only": True,
            "replay_performed": False,
            "note": (
                "Inspection only. This document reconstructs recorded events; "
                "it does not execute or replay any command."
            ),
            "engagement": {
                "engagement_id": self.engagement_id,
                "status": self.engagement_status,
                "start": self.start,
                "end": self.end,
            },
            "ordering": {
                "source": "agent_continuity_events.sequence",
                "verified": self.ordering_verified,
            },
            "history_complete": self.history_complete,
            "problems": list(self.problems),
            "summary": self.summary,
            "actions": [action.to_dict() for action in self.actions],
            "pauses": list(self.pauses),
            "resumes": list(self.resumes),
            "unattributed_egress": list(self.unattributed_egress),
            "network_requests": list(self.network_requests),
            "findings": list(self.findings),
            "verification": list(self.verification),
            "events": list(self.events),
        }

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)

    def to_markdown(self) -> str:
        summary = self.summary
        lines = [
            f"# Execution timeline — {self.engagement_id}",
            "",
            "> Inspection only. This view does not replay or re-execute any command.",
            "",
            f"- Status: **{self.engagement_status}**",
            f"- History complete: **{'yes' if self.history_complete else 'no'}**",
            f"- Ordering verified: **{'yes' if self.ordering_verified else 'no'}**",
            f"- Events: {summary['events']} | Actions: {summary['actions']} | "
            f"Succeeded: {summary['succeeded']} | Failed: {summary['failed']} | "
            f"Inconclusive: {summary['inconclusive']} | Not dispatched: {summary['not_dispatched']}",
            f"- Egress: {summary['egress_allowed']} allowed, "
            f"{summary['egress_denied']} denied",
            f"- Findings: {summary['findings']} | Verification records: "
            f"{summary['verification_records']}",
        ]
        if not self.history_complete:
            lines.extend(["", "**History is incomplete.** The journal does not cover every sequence."])
            for problem in self.problems:
                lines.append(f"- {problem}")
        if self.start:
            payload = self.start.get("payload") or {}
            lines.extend(
                [
                    "",
                    "## Engagement",
                    f"- Started: {self.start.get('recorded_at', '')} "
                    f"(event {self.start.get('event_id', '')}, sequence {self.start.get('sequence')})",
                    f"- Objective: {payload.get('objective', '')}",
                    f"- Target: {payload.get('target', '')}",
                    f"- Phase: {payload.get('phase', self.start.get('phase', ''))}",
                ]
            )
        if self.end:
            payload = self.end.get("payload") or {}
            lines.extend(
                [
                    f"- Ended: {self.end.get('recorded_at', '')} "
                    f"(outcome **{payload.get('outcome', 'unknown')}**)",
                    f"- End reason: {payload.get('reason', '')}",
                ]
            )
        else:
            lines.append("- End: not recorded (the run is open or was interrupted)")

        lines.extend(["", "## Actions", ""])
        if not self.actions:
            lines.append("No actions were recorded.")
        else:
            lines.append("| # | Action | Tool | Status | Detail | Egress |")
            lines.append("|---|--------|------|--------|--------|--------|")
            for index, action in enumerate(self.actions, start=1):
                egress = (
                    f"{sum(1 for e in action.egress if (e.get('payload') or {}).get('decision') == 'allow')}"
                    " allowed / "
                    f"{sum(1 for e in action.egress if (e.get('payload') or {}).get('decision') == 'deny')} denied"
                )
                lines.append(
                    f"| {index} | `{_md(action.action_id)}` | {_md(action.tool)} | "
                    f"{action.status} | {_md(action.status_reason)} | {egress} |"
                )

        lines.extend(["", "## Chronological events", ""])
        if not self.events:
            lines.append("No events were recorded for this engagement.")
        else:
            lines.append("| Sequence | Event ID | Recorded at | Type | Tool | Detail |")
            lines.append("|---:|---|---|---|---|---|")
            for event in self.events:
                lines.append(
                    f"| {event['sequence']} | `{event['event_id']}` | "
                    f"{_md(event['recorded_at'])} | {event['event_type']} | "
                    f"{_md(event['tool'])} | {_md(_event_detail(event))} |"
                )

        if self.findings:
            lines.extend(["", "## Findings", ""])
            for finding in self.findings:
                lines.append(
                    f"- **{_md(finding.get('severity', ''))}** "
                    f"{_md(finding.get('value', ''))} "
                    f"(action {_md(finding.get('action_id', ''))}, "
                    f"endpoint {_md(finding.get('endpoint', ''))})"
                )
        if self.verification:
            lines.extend(["", "## Verification decisions", ""])
            for record in self.verification:
                lines.append(
                    f"- action {_md(record.get('action_id', ''))}: "
                    f"{_md(json.dumps(record.get('verification', record), default=str))}"
                )
        return "\n".join(lines) + "\n"


def _md(value: Any) -> str:
    text = str(value if value is not None else "").replace("|", "\\|")
    return text.replace("\n", " ").strip()


def _event_detail(event: dict[str, Any]) -> str:
    payload = event.get("payload") or {}
    event_type = event.get("event_type")
    if event_type == LLM_DECISION:
        return str(payload.get("reasoning") or payload.get("tool") or "decision")
    if event_type == TOOL_STARTED:
        return f"dispatched with {len(payload.get('arguments') or {})} argument(s)"
    if event_type == TOOL_COMPLETED:
        success = payload.get("success")
        if not isinstance(success, bool):
            return "completion recorded without a boolean outcome"
        return (
            f"{'succeeded' if success else 'failed'}"
            f", exit={payload.get('exit_code', 'n/a')}"
            f", duration={payload.get('duration_ms', 'n/a')}ms"
        )
    if event_type == EGRESS_DECISION:
        return (
            f"{payload.get('decision', '?')} {payload.get('host', '')}:"
            f"{payload.get('port', '')} ({payload.get('protocol', '')}) — "
            f"{payload.get('reason', '')}"
        )
    if event_type == OBSERVATION_RECORDED:
        return f"{payload.get('kind', '')}: {payload.get('value', '')}"
    if event_type == ACTION_AMBIGUOUS:
        return f"outcome unknown — {payload.get('reason', '')}"
    if event_type == AGENT_PAUSED:
        return f"paused — {payload.get('reason', '')}"
    if event_type == AGENT_RESUMED:
        return f"resumed through sequence {payload.get('covered_through_sequence', '')}"
    if event_type == AGENT_COMPLETED:
        return f"ended — {payload.get('outcome', 'unknown')}"
    if event_type == AGENT_STARTED:
        return str(payload.get("objective", ""))
    return ""


def _deduplicate_legacy_egress(
    actions: dict[str, ActionTimeline],
    unattributed: list[dict[str, Any]],
    identities: set[str],
) -> None:
    """Drop legacy egress verdicts that are already in the network view.

    Legacy events without an identity are untouched: they are the only record
    of that connection and must stay visible.
    """
    for action in actions.values():
        action.egress = [
            record
            for record in action.egress
            if str((record.get("payload") or {}).get("network_request_id") or "")
            not in identities
        ]
    unattributed[:] = [
        record
        for record in unattributed
        if str((record.get("payload") or {}).get("network_request_id") or "")
        not in identities
    ]


def _network_request_view(
    identity: str, steps: list[dict[str, Any]]
) -> dict[str, Any]:
    """Collapse one request's lifecycle into what is actually known.

    Only a recorded terminal step is an outcome. An attempt or an allow without
    one is ``inconclusive``: the connection may have happened and its result
    was never written, which must never read as success.
    """
    phases = [str(step.get("phase") or "") for step in steps]
    decision = ""
    for step in steps:
        value = (step.get("payload") or {}).get("decision")
        if value in ("allow", "deny"):
            decision = str(value)
            break
    if "denied" in phases:
        status = "denied"
    elif "completed" in phases:
        status = "completed"
    elif "failed" in phases:
        status = "failed"
    else:
        status = INCONCLUSIVE
    last = steps[-1] if steps else {}
    payload = last.get("payload") or {}
    first_payload = (steps[0].get("payload") or {}) if steps else {}
    return {
        "network_request_id": identity,
        "status": status,
        "phases": phases,
        "decision": decision,
        "host": first_payload.get("host", ""),
        "port": first_payload.get("port"),
        "visibility": first_payload.get("visibility", ""),
        "enforcement_source": first_payload.get("enforcement_source", ""),
        "outcome": payload.get("outcome", ""),
        "status_code": payload.get("status_code"),
        "peer_address": payload.get("peer_address", ""),
        "last_sequence": max((int(step.get("sequence") or 0) for step in steps), default=0),
    }


def _ensure_action(actions: dict[str, ActionTimeline], action_id: str) -> ActionTimeline:
    action = actions.get(action_id)
    if action is None:
        action = ActionTimeline(action_id=action_id)
        actions[action_id] = action
    return action


def build_execution_timeline(
    engagement_id: str, journal: ContinuityJournal | None = None
) -> ExecutionTimeline:
    """Rebuild one engagement's timeline from durable storage.

    Raises :class:`ContinuityUnavailable` when the journal cannot be read: a
    read failure must not be rendered as "no history".
    """
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        raise ValueError("an engagement id is required to build a timeline")
    journal = journal or get_continuity_journal()
    try:
        last_sequence = int(journal.last_sequence(engagement_id))
        events = journal.events(engagement_id)
    except ContinuityUnavailable:
        raise

    sequences = [event.sequence for event in events]
    ordering_verified = sequences == sorted(sequences) and len(set(sequences)) == len(sequences)
    if not ordering_verified:
        events = sorted(events, key=lambda event: event.sequence)
        sequences = [event.sequence for event in events]

    problems: list[str] = []
    expected = list(range(1, last_sequence + 1))
    history_complete = sequences == expected
    if not history_complete:
        if not events and last_sequence:
            problems.append(
                f"the journal reports {last_sequence} sequence(s) but no readable events"
            )
        else:
            missing = sorted(set(expected) - set(sequences))
            problems.append(
                "the journal is missing sequence(s): "
                + ", ".join(str(item) for item in missing[:20])
            )

    actions: dict[str, ActionTimeline] = {}
    normalized_events: list[dict[str, Any]] = []
    pauses: list[dict[str, Any]] = []
    resumes: list[dict[str, Any]] = []
    unattributed_egress: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    verification: list[dict[str, Any]] = []
    start: dict[str, Any] | None = None
    end: dict[str, Any] | None = None
    network_steps: dict[str, list[dict[str, Any]]] = {}

    for event in events:
        record = _event_dict(event)
        normalized_events.append(record)
        event_type = event.event_type

        if event_type == AGENT_STARTED:
            start = record
            continue
        if event_type == AGENT_COMPLETED:
            end = record
            continue
        if event_type == AGENT_PAUSED:
            pauses.append(record)
            continue
        if event_type == AGENT_RESUMED:
            resumes.append(record)
            continue

        if event_type == NETWORK_REQUEST:
            identity = str((event.payload or {}).get("network_request_id") or "")
            if identity:
                network_steps.setdefault(identity, []).append(record)
            continue

        if event_type == EGRESS_DECISION:
            # A legacy verdict that shares an identity with a network_request
            # record is the same logical connection. The counterpart may
            # appear later in the journal, so the decision is deferred to
            # _deduplicate_legacy_egress after the loop.
            execution_id = str((event.payload or {}).get("execution_id", "") or "")
            if event.action_id:
                action = _ensure_action(actions, event.action_id)
                action.egress.append(record)
                action.sequences.append(event.sequence)
                if execution_id and execution_id not in action.execution_ids:
                    action.execution_ids.append(execution_id)
            else:
                unattributed_egress.append(record)
            continue

        if not event.action_id:
            continue
        action = _ensure_action(actions, event.action_id)
        action.sequences.append(event.sequence)
        if event.tool and not action.tool:
            action.tool = event.tool
        if event.phase and not action.phase:
            action.phase = event.phase

        if event_type == LLM_DECISION:
            action.decision = record
        elif event_type == TOOL_STARTED:
            action.started = record
            arguments = (event.payload or {}).get("arguments")
            if isinstance(arguments, dict):
                execution_ids = arguments.get("execution_id")
                if isinstance(execution_ids, str) and execution_ids:
                    action.execution_ids.append(execution_ids)
        elif event_type == TOOL_COMPLETED:
            action.completion = record
            payload = event.payload or {}
            if isinstance(payload.get("execution_id"), str) and payload["execution_id"]:
                action.execution_ids.append(str(payload["execution_id"]))
            refs = payload.get("evidence_refs")
            if isinstance(refs, list):
                action.evidence_refs.extend(refs)
            if isinstance(payload.get("verification"), dict) and payload["verification"]:
                action.verification.append(
                    {
                        "action_id": event.action_id,
                        "tool": event.tool,
                        "sequence": event.sequence,
                        "verification": payload["verification"],
                    }
                )
                verification.append(
                    {
                        "action_id": event.action_id,
                        "tool": event.tool,
                        "source": "tool_completed",
                        "verification": payload["verification"],
                    }
                )
        elif event_type == ACTION_AMBIGUOUS:
            action.ambiguous = record
        elif event_type == OBSERVATION_RECORDED:
            action.observations.append(record)
            payload = event.payload or {}
            kind = str(payload.get("kind", ""))
            if kind == "verification":
                record_verification = {
                    "action_id": event.action_id,
                    "tool": event.tool,
                    "source": "observation",
                    "verification": payload.get("value", ""),
                }
                action.verification.append(record_verification)
                verification.append(record_verification)
            elif kind == "finding":
                finding = {
                    "action_id": event.action_id,
                    "tool": event.tool,
                    "sequence": event.sequence,
                    "value": payload.get("value", ""),
                    "endpoint": payload.get("endpoint", ""),
                    "severity": payload.get("severity", ""),
                    "evidence_refs": payload.get("evidence_refs", []),
                }
                findings.append(finding)
            elif kind == "execution_ref":
                value = str(payload.get("value", "") or "")
                if value and value not in action.execution_ids:
                    action.execution_ids.append(value)
            refs = payload.get("evidence_refs")
            if isinstance(refs, list):
                action.evidence_refs.extend(refs)

    # AEE egress events may have no action id. Correlate them by the execution
    # id the manager attached, which the observation also carries.
    if unattributed_egress:
        by_execution = {
            execution_id: action
            for action in actions.values()
            for execution_id in action.execution_ids
        }
        remaining: list[dict[str, Any]] = []
        for record in unattributed_egress:
            execution_id = str((record.get("payload") or {}).get("execution_id", "") or "")
            matched = by_execution.get(execution_id)
            if matched is None:
                remaining.append(record)
            else:
                matched.egress.append(record)
                matched.sequences.append(int(record["sequence"]))
        unattributed_egress = remaining

    if network_steps:
        _deduplicate_legacy_egress(actions, unattributed_egress, set(network_steps))

    ordered_actions = sorted(
        actions.values(), key=lambda action: min(action.sequences or [0])
    )
    for action in ordered_actions:
        action.sequences.sort()

    network_requests = [
        _network_request_view(identity, steps)
        for identity, steps in network_steps.items()
    ]

    return ExecutionTimeline(
        engagement_id=engagement_id,
        events=normalized_events,
        actions=ordered_actions,
        pauses=pauses,
        resumes=resumes,
        unattributed_egress=unattributed_egress,
        start=start,
        end=end,
        history_complete=history_complete,
        ordering_verified=ordering_verified,
        problems=problems,
        findings=findings,
        verification=verification,
        network_requests=network_requests,
    )
