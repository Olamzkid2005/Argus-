"""Durable, redacted observability for Blitz execution.

Every relevant event is emitted through one path:

* the existing ``[BLITZ_EVENT]`` JSON log line (operators and live-fire
  harnesses keep working), and
* the existing per-engagement continuity journal
  (:mod:`agent.continuity_repository`), which already has SQLite and
  PostgreSQL backends, ordered replay and payload redaction. Blitz adds one
  event type (``blitz_event``) rather than a second event store.

The timeline and analysis documents are rebuilt only from recorded events.
They never invent an execution id, a duration or a verification claim.

Secrets, credentials, cookies, authorization headers and tokens are redacted
with the canonical :func:`utils.logging_utils.redact_value` before either
channel sees the payload. Raw tool output is never stored in telemetry: a tool
event carries the execution id, status, duration, finding count and bounded
failure reason only.
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import events as blitz_events

TELEMETRY_SCHEMA_VERSION = 1
BLITZ_JOURNAL_EVENT = "blitz_event"

try:  # pragma: no cover - exercised through the canonical helper in tests
    from utils.logging_utils import redact_value as _redact_value
except Exception:  # pragma: no cover - fail closed, never return raw values

    def _redact_value(value: Any) -> Any:
        raise RuntimeError("canonical redaction is unavailable")


#: Fields every persisted event carries, even when empty, so a reader never
#: has to guess whether a missing key means "not applicable" or "lost".
_ATTRIBUTION_KEYS = (
    "engagement_id",
    "phase",
    "agent_id",
    "wave",
    "timestamp",
    "event",
    "execution_id",
    "evidence_refs",
)


def _iso_timestamp(epoch: float) -> str:
    try:
        return datetime.fromtimestamp(float(epoch), tz=UTC).isoformat()
    except (OverflowError, OSError, ValueError):
        return str(epoch)


def _bounded(value: Any, limit: int = 1200) -> Any:
    """Bound free text and nested containers so one event cannot flood storage."""
    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + "…"
    if isinstance(value, dict):
        return {
            str(key): _bounded(item, limit)
            for key, item in list(value.items())[:40]
        }
    if isinstance(value, (list, tuple)):
        return [_bounded(item, limit) for item in list(value)[:40]]
    return value


def _try_redact(value: Any) -> tuple[bool, Any]:
    """Return (ok, redacted). Failure is never treated as a successful pass."""
    try:
        return True, _redact_value(value)
    except Exception:  # pragma: no cover - redaction must never leak data
        return False, None


class BlitzTelemetry:
    """Records redacted Blitz events to the log and the durable journal."""

    def __init__(
        self,
        engagement_id: str,
        phase: str,
        *,
        journal: Any = None,
        clock: Any = None,
        emit_log: bool = True,
        persist: bool = True,
    ) -> None:
        self.engagement_id = str(engagement_id or "")
        self.phase = str(phase or "")
        self._journal = journal
        self._journal_resolved = journal is not None
        self._journals_disabled = not persist
        self._clock = clock or time.time
        self._emit_log = emit_log
        self._lock = threading.Lock()
        self._local_events: list[dict[str, Any]] = []
        self.persistence_error = ""
        self.persisted_count = 0
        self.local_only_count = 0
        self.redaction_failed_count = 0

    # ── recording ─────────────────────────────────────────────────────────

    def record(
        self,
        event: str,
        *,
        agent_id: str = "",
        wave: int | None = None,
        execution_id: str = "",
        evidence_refs: list[str] | tuple[str, ...] = (),
        tool: str = "",
        timestamp: float | None = None,
        **fields: Any,
    ) -> dict[str, Any]:
        """Record one structured event; returns the redacted event dict."""
        now = float(self._clock() if timestamp is None else timestamp)
        evidence = [str(ref) for ref in evidence_refs if str(ref).strip()]
        extra_ok, extra = _try_redact(
            _bounded(
                {
                    key: value
                    for key, value in fields.items()
                    if value is not None
                }
            )
        )
        if not extra_ok:
            return self._omit_unredactable_event(event, now)
        payload: dict[str, Any] = {
            "engagement_id": self.engagement_id,
            "phase": self.phase,
            "agent_id": str(agent_id or ""),
            "wave": wave,
            "timestamp": _iso_timestamp(now),
            "ts": now,
            "event": str(event),
            "execution_id": str(execution_id or ""),
            "evidence_refs": evidence,
            "tool": str(tool or ""),
            **(extra if isinstance(extra, dict) else {}),
        }
        payload_ok, redacted_payload = _try_redact(payload)
        if not payload_ok or not isinstance(redacted_payload, dict):
            return self._omit_unredactable_event(event, now)
        payload = redacted_payload

        with self._lock:
            self._local_events.append(payload)

        if self._emit_log:
            log_fields = {
                key: value
                for key, value in payload.items()
                if key not in ("engagement_id", "phase", "event")
            }
            blitz_events.emit_blitz_event(
                self.engagement_id, self.phase, payload["event"], **log_fields
            )
        self._emit_swarm(payload)

        self._persist(payload, tool=tool, execution_id=execution_id)
        return payload

    def _omit_unredactable_event(
        self, event: str, now: float
    ) -> dict[str, Any]:
        """Fail closed: omit payload fields and refuse to log or persist."""
        minimal = {
            "engagement_id": self.engagement_id,
            "phase": self.phase,
            "timestamp": _iso_timestamp(now),
            "ts": now,
            "event": str(event),
            "redaction_failed": True,
        }
        with self._lock:
            self._local_events.append(minimal)
            self.redaction_failed_count += 1
        self.persistence_error = "event omitted: redaction unavailable"
        return minimal

    def _emit_swarm(self, payload: dict[str, Any]) -> None:
        """Reuse the existing TUI swarm display helpers (best effort)."""
        try:
            from streaming import (
                emit_swarm_agent_action,
                emit_swarm_agent_complete,
                emit_swarm_agent_started,
                emit_swarm_merge_complete,
            )

            event = payload.get("event")
            role = str(payload.get("role") or payload.get("source_role") or "agent")
            if event == "agent_started":
                emit_swarm_agent_started(self.engagement_id, blitz_events.domain_for(role))
            elif event == "agent_action_selected":
                tool = str(payload.get("tool") or "")
                emit_swarm_agent_action(
                    self.engagement_id,
                    blitz_events.domain_for(role),
                    tool,
                    reasoning=str(payload.get("reasoning") or f"{payload.get('agent_id', '')} selected {tool}"),
                    iteration=int(payload.get("iteration") or 0),
                )
            elif event in ("agent_completed", "agent_failed"):
                emit_swarm_agent_complete(
                    self.engagement_id,
                    blitz_events.domain_for(role),
                    int(payload.get("findings") or 0),
                )
            elif event == "synthesis":
                emit_swarm_merge_complete(
                    self.engagement_id,
                    int(payload.get("findings_total") or payload.get("findings") or 0),
                    int(payload.get("duplicates_removed") or 0),
                )
        except Exception:  # noqa: BLE001 - display events are best effort
            pass

    def _resolve_journal(self) -> Any:
        if self._journal is not None or self._journals_disabled:
            return self._journal
        self._journal_resolved = True
        try:
            from agent.continuity_repository import get_continuity_journal

            self._journal = get_continuity_journal()
        except Exception as exc:  # noqa: BLE001 - observability is best effort
            self.persistence_error = f"continuity journal unavailable: {exc}"
            self._journal = None
        return self._journal

    def _persist(self, payload: dict[str, Any], *, tool: str, execution_id: str) -> None:
        """Append the event to the durable journal. Never raises."""
        journal = self._journal
        if journal is None and not self._journal_resolved and not self._journals_disabled:
            journal = self._resolve_journal()
        if journal is None:
            with self._lock:
                self.local_only_count += 1
            return
        try:
            journal_payload = {
                key: value
                for key, value in payload.items()
                if key not in ("engagement_id", "phase")
            }
            journal.append(
                self.engagement_id,
                BLITZ_JOURNAL_EVENT,
                phase=self.phase,
                action_id=str(execution_id or ""),
                tool=str(tool or ""),
                payload=journal_payload,
            )
            with self._lock:
                self.persisted_count += 1
        except Exception as exc:  # noqa: BLE001 - telemetry must not fail a run
            self.persistence_error = f"event persistence failed: {exc}"
            with self._lock:
                self.local_only_count += 1

    def events(self) -> list[dict[str, Any]]:
        """In-memory events recorded by this telemetry instance."""
        with self._lock:
            return [dict(item) for item in self._local_events]

    def as_dict(self) -> dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "phase": self.phase,
            "persisted_events": self.persisted_count,
            "local_only_events": self.local_only_count,
            "redaction_failed_events": self.redaction_failed_count,
            "persistence_error": self.persistence_error,
        }

    def timeline(self) -> dict[str, Any]:
        """Authoritative timeline from the journal (or honest memory fallback)."""
        return build_execution_timeline(
            self.engagement_id,
            phase=self.phase,
            journal=self._journal,
            fallback_events=self.events(),
            use_journal=not self._journals_disabled,
        )

    # ── artifacts ─────────────────────────────────────────────────────────

    def write_artifacts(
        self,
        directory: str | Path | None = None,
        *,
        journal: Any = None,
        timeline: dict[str, Any] | None = None,
    ) -> dict[str, str]:
        """Write ``execution-timeline.json`` and ``execution-analysis.md``."""
        target = Path(
            directory
            or default_artifact_dir(self.engagement_id, self.phase)
        )
        target.mkdir(parents=True, exist_ok=True)
        document = timeline or build_execution_timeline(
            self.engagement_id,
            phase=self.phase,
            journal=journal if journal is not None else self._journal,
            fallback_events=self.events(),
            use_journal=not self._journals_disabled or journal is not None,
        )
        timeline_path = target / "execution-timeline.json"
        analysis_path = target / "execution-analysis.md"
        timeline_path.write_text(
            json.dumps(document, indent=2, sort_keys=True, default=str),
            encoding="utf-8",
        )
        analysis_path.write_text(render_execution_analysis(document), encoding="utf-8")
        return {
            "timeline": str(timeline_path),
            "analysis": str(analysis_path),
        }


def _safe_path_component(value: Any, fallback: str) -> str:
    """Return a single safe path segment (never a separator or traversal)."""
    text = str(value or "").replace("\\", "_").replace("/", "_").strip()
    text = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in text)
    if text in ("", ".", ".."):
        return fallback
    return text


def default_artifact_dir(engagement_id: str, phase: str) -> Path:
    """Directory for Blitz execution artefacts, mirroring the AEE tree."""
    base = Path(
        os.getenv("ARGUS_BLITZ_ARTIFACT_DIR")
        or Path.home() / ".argus" / "artifacts"
    )
    safe_engagement = _safe_path_component(engagement_id, "unknown")
    safe_phase = _safe_path_component(phase, "phase")
    return base / "engagements" / safe_engagement / "blitz" / safe_phase


# ── timeline reconstruction ───────────────────────────────────────────────


def _event_from_journal(event: Any) -> dict[str, Any] | None:
    """Convert one continuity journal row into a Blitz event dict."""
    if getattr(event, "event_type", "") != BLITZ_JOURNAL_EVENT:
        return None
    payload = dict(getattr(event, "payload", {}) or {})
    record = {
        **payload,
        "engagement_id": getattr(event, "engagement_id", ""),
        "phase": getattr(event, "phase", "") or payload.get("phase", ""),
        "event": str(payload.get("event") or ""),
        "timestamp": payload.get("timestamp") or getattr(event, "recorded_at", ""),
        "journal_sequence": getattr(event, "sequence", None),
        "journal_event_id": getattr(event, "event_id", ""),
    }
    # Attribution fields come from the journal's first-class columns when the
    # payload did not carry them.
    if not record.get("tool"):
        record["tool"] = getattr(event, "tool", "") or ""
    if not record.get("execution_id"):
        record["execution_id"] = getattr(event, "action_id", "") or ""
    record.setdefault("agent_id", "")
    record.setdefault("wave", None)
    record.setdefault("evidence_refs", [])
    return record


def load_events(
    engagement_id: str,
    *,
    phase: str | None = None,
    journal: Any = None,
    use_journal: bool = True,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Read recorded Blitz events for one engagement from the journal."""
    meta: dict[str, Any] = {
        "source": "continuity_journal",
        "journal_backend": "",
        "available": True,
        "error": "",
    }
    if not use_journal:
        meta["available"] = False
        meta["error"] = "durable persistence disabled for this telemetry instance"
        return [], meta
    if journal is None:
        try:
            from agent.continuity_repository import get_continuity_journal

            journal = get_continuity_journal()
        except Exception as exc:  # noqa: BLE001 - report unavailability honestly
            meta["available"] = False
            meta["error"] = str(exc)
            return [], meta
    meta["journal_backend"] = str(getattr(journal, "backend", "") or "")
    try:
        rows = journal.events(
            engagement_id, event_types=[BLITZ_JOURNAL_EVENT]
        )
    except Exception as exc:  # noqa: BLE001
        meta["available"] = False
        meta["error"] = str(exc)
        return [], meta
    events: list[dict[str, Any]] = []
    for row in rows:
        record = _event_from_journal(row)
        if record is None or not record.get("event"):
            continue
        if phase is not None and record.get("phase") != phase:
            continue
        events.append(record)
    events.sort(
        key=lambda item: (
            float(item.get("ts") or 0.0),
            int(item.get("journal_sequence") or 0),
        )
    )
    return events, meta


def _unique_tools(events: list[dict[str, Any]], event_name: str) -> list[str]:
    seen: list[str] = []
    for event in events:
        if event.get("event") != event_name:
            continue
        tool = str(event.get("tool") or "")
        if tool and tool not in seen:
            seen.append(tool)
    return seen


def _analyze(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Deterministic summary derived only from recorded events."""
    by_type = Counter(str(item.get("event") or "") for item in events)
    tools_selected = _unique_tools(events, "tool_selected")
    tools_executed = _unique_tools(events, "tool_execution_completed")
    tools_failed = _unique_tools(events, "tool_execution_failed")
    eligibility = next(
        (item for item in reversed(events) if item.get("event") == "tool_eligibility"),
        {},
    )
    eligible = list(eligibility.get("eligible_tools") or ())
    available = list(eligibility.get("available_tools") or ())
    registered = list(eligibility.get("registered_tools") or ())

    tool_events = [
        item
        for item in events
        if item.get("event") == "tool_execution_completed"
    ]
    tool_fingerprints = [
        str(item.get("fingerprint") or item.get("execution_id") or "")
        for item in tool_events
    ]
    present_fingerprints = [fp for fp in tool_fingerprints if fp]
    repeated = sum(
        count - 1
        for count in Counter(present_fingerprints).values()
        if count > 1
    )
    duplicate_rate = (
        repeated / len(present_fingerprints)
        if present_fingerprints
        else 0.0
    )

    findings_total = by_type.get("finding_accepted", 0)
    # A verification_recorded event is not automatically "reproduced"; count
    # only events that explicitly state a reproduced result.
    verified_findings = sum(
        1
        for item in events
        if item.get("event") == "verification_recorded"
        and str(item.get("result") or item.get("proof_status") or "").lower()
        in ("reproduced", "confirmed", "verified")
    )
    first_ts = next(
        (float(item.get("ts")) for item in events if item.get("ts") is not None),
        None,
    )
    last_ts = next(
        (
            float(item.get("ts"))
            for item in reversed(events)
            if item.get("ts") is not None
        ),
        None,
    )
    duration_seconds = (
        max(last_ts - first_ts, 0.0)
        if first_ts is not None and last_ts is not None
        else 0.0
    )

    discovery_ts = next(
        (
            float(item.get("ts"))
            for item in events
            if item.get("event")
            in (
                "endpoint_discovered",
                "asset_discovered",
                "hypothesis_introduced",
                "finding_accepted",
            )
        ),
        None,
    )
    verified_ts = next(
        (
            float(item.get("ts"))
            for item in events
            if item.get("event") == "verification_recorded"
            and str(item.get("result") or item.get("proof_status") or "").lower()
            in ("reproduced", "confirmed", "verified")
        ),
        None,
    )

    agent_ids = sorted(
        {
            str(item.get("agent_id") or "")
            for item in events
            if item.get("agent_id")
        }
    )
    agent_stats: dict[str, dict[str, Any]] = {}
    for agent_id in agent_ids:
        agent_events = [item for item in events if item.get("agent_id") == agent_id]
        agent_tool_events = [
            item
            for item in agent_events
            if item.get("event") == "tool_execution_completed"
        ]
        agent_stats[agent_id] = {
            "events": len(agent_events),
            "actions_selected": sum(
                1 for item in agent_events if item.get("event") == "agent_action_selected"
            ),
            "tools_executed": len(agent_tool_events),
            "tools_failed": sum(1 for item in agent_tool_events if item.get("success") is False),
            "findings": sum(
                1 for item in agent_events if item.get("event") == "finding_accepted"
            ),
            "progress_updates": sum(
                1 for item in agent_events if item.get("event") == "agent_progress"
            ),
            "meaningful_progress": sum(
                1
                for item in agent_events
                if item.get("event") == "agent_progress"
                and item.get("meaningful") is True
            ),
            "stalled": any(
                item.get("event") in ("agent_stalled", "stagnation_intervention")
                for item in agent_events
            ),
            "replanned": any(
                item.get("event") == "agent_replanned" for item in agent_events
            ),
            "final_state": next(
                (
                    str(item.get("state") or "")
                    for item in reversed(agent_events)
                    if item.get("event")
                    in ("agent_completed", "agent_failed", "agent_interrupted")
                ),
                "",
            ),
            "productivity": (
                round(
                    (
                        sum(1 for item in agent_events if item.get("event") == "finding_accepted")
                        + sum(
                            1
                            for item in agent_events
                            if item.get("event") == "agent_progress"
                            and item.get("meaningful") is True
                        )
                    )
                    / max(len(agent_events), 1),
                    4,
                )
            ),
        }

    eligible_executed = [tool for tool in tools_executed if tool in eligible] if eligible else tools_executed
    skipped: list[dict[str, Any]] = []
    if eligibility:
        skipped = list(eligibility.get("skipped_tools") or ())

    errors = [
        {
            "event": item.get("event"),
            "agent_id": item.get("agent_id", ""),
            "tool": item.get("tool", ""),
            "error": item.get("error") or item.get("reason") or "",
        }
        for item in events
        if item.get("event")
        in ("agent_failed", "tool_execution_failed", "blitz_failed", "blitz_degraded", "replan_rejected")
        or (item.get("event") == "blitz_interrupted")
    ]

    objective_completed = by_type.get("objective_completed", 0)
    objective_blocked = by_type.get("objective_blocked", 0)
    objective_started = by_type.get("agent_created", 0)
    objectives_closed = objective_completed + objective_blocked

    replans_generated = by_type.get("replan_generated", 0)
    replan_rejected = by_type.get("replan_rejected", 0)
    replan_recovered = sum(
        1
        for item in events
        if item.get("event") == "replan_generated" and item.get("recovered") is True
    )

    repeated_actions = [
        {"fingerprint": fp, "count": count}
        for fp, count in Counter(fp for fp in tool_fingerprints if fp).items()
        if count > 1
    ]

    return {
        "duration_seconds": round(duration_seconds, 3),
        "event_counts": dict(sorted(by_type.items())),
        "agents": agent_stats,
        "tools": {
            "registered": registered,
            "available": available,
            "eligible": eligible,
            "selected": tools_selected,
            "executed": tools_executed,
            "failed": tools_failed,
            "eligible_executed": eligible_executed,
            "utilization": (
                len(eligible_executed) / len(eligible) if eligible else None
            ),
            "skipped": skipped,
        },
        "productivity": {
            "agents": len(agent_ids),
            "tool_executions": sum(1 for item in events if item.get("event") == "tool_execution_completed"),
            "findings_accepted": findings_total,
            "verified_discoveries": verified_findings,
            "objectives_started": objective_started,
            "objectives_closed": objectives_closed,
            "objective_completion_rate": (
                objective_completed / objective_started if objective_started else None
            ),
            "verified_discoveries_per_minute": round(
                verified_findings / (duration_seconds / 60.0), 4
            )
            if duration_seconds > 0 and verified_findings > 0
            else None,
            "time_to_first_discovery_seconds": (
                round(discovery_ts - first_ts, 3)
                if discovery_ts is not None and first_ts is not None
                else None
            ),
            "time_to_first_verified_finding_seconds": (
                round(verified_ts - first_ts, 3)
                if verified_ts is not None and first_ts is not None
                else None
            ),
        },
        "repeated_actions": repeated_actions,
        "repeated_executions": repeated,
        "duplicate_execution_rate": round(duplicate_rate, 4),
        "stagnation": {
            "reviews": by_type.get("stagnation_review", 0),
            "interventions": by_type.get("stagnation_intervention", 0),
            "stalled_agents": sorted(
                {
                    str(item.get("agent_id") or "")
                    for item in events
                    if item.get("event") in ("agent_stalled", "stagnation_intervention")
                    and item.get("agent_id")
                }
            ),
        },
        "replanning": {
            "generated": replans_generated,
            "rejected": replan_rejected,
            "recovered": replan_recovered,
            "recovery_rate": (
                replan_recovered / replans_generated if replans_generated else None
            ),
        },
        "errors": errors,
        "unresolved_objectives": [
            {
                "agent_id": item.get("agent_id", ""),
                "objective": item.get("objective", ""),
                "state": item.get("state", ""),
            }
            for item in events
            if item.get("event") == "objective_unresolved"
        ],
        "limits_reached": [
            str(item.get("limit") or "")
            for item in events
            if item.get("event") == "limit_reached" and item.get("limit")
        ],
        "evidence": {
            "tool_events_with_execution_id": sum(
                1
                for item in tool_events
                if str(item.get("execution_id") or "").strip()
                and not str(item.get("execution_id")).startswith("unattributed-")
            ),
            "tool_execution_events": len(tool_events),
            "attributed_execution_ids": sorted(
                {
                    str(item.get("execution_id"))
                    for item in events
                    if item.get("execution_id")
                    and not str(item.get("execution_id")).startswith("unattributed-")
                }
            ),
            "unattributed_execution_ids": sorted(
                {
                    str(item.get("execution_id"))
                    for item in events
                    if str(item.get("execution_id") or "").startswith("unattributed-")
                }
            ),
            "findings": findings_total,
            "verified_findings": verified_findings,
            "completeness": (
                round(
                    sum(
                        1
                        for item in tool_events
                        if str(item.get("execution_id") or "").strip()
                        and not str(item.get("execution_id")).startswith(
                            "unattributed-"
                        )
                    )
                    / len(tool_events),
                    4,
                )
                if tool_events
                else None
            ),
        },
        "usage": next(
            (
                dict(item.get("usage") or {})
                for item in reversed(events)
                if item.get("event") in ("blitz_completed", "blitz_interrupted")
                and item.get("usage")
            ),
            {},
        ),
    }


def build_execution_timeline(
    engagement_id: str,
    *,
    phase: str | None = None,
    journal: Any = None,
    fallback_events: list[dict[str, Any]] | None = None,
    use_journal: bool = True,
) -> dict[str, Any]:
    """Build the authoritative timeline document for one engagement/phase."""
    events, meta = load_events(
        engagement_id, phase=phase, journal=journal, use_journal=use_journal
    )
    source = "continuity_journal"
    if not events and fallback_events:
        # The journal was unavailable (or disabled in a unit test): use the
        # events this telemetry instance recorded in memory, and say so. The
        # document never pretends these survived a process restart.
        events = [
            dict(item)
            for item in fallback_events
            if phase is None or item.get("phase") == phase
        ]
        events.sort(key=lambda item: float(item.get("ts") or 0.0))
        source = "memory_fallback"
    return {
        "schema_version": TELEMETRY_SCHEMA_VERSION,
        "read_only": True,
        "replay_performed": False,
        "note": (
            "Reconstructed only from recorded Blitz events. It does not execute "
            "or replay any tool and never invents an execution id."
        ),
        "source": source,
        "persistence": meta,
        "engagement_id": str(engagement_id or ""),
        "phase": phase,
        "event_count": len(events),
        "events": events,
        "analysis": _analyze(events),
    }


def _md(value: Any) -> str:
    text = str(value if value is not None else "").replace("|", "\\|")
    return text.replace("\n", " ").strip()


def render_execution_analysis(timeline: dict[str, Any]) -> str:
    """Markdown analysis of execution duration, productivity and gaps."""
    analysis = timeline.get("analysis") or {}
    tools = analysis.get("tools") or {}
    productivity = analysis.get("productivity") or {}
    stagnation = analysis.get("stagnation") or {}
    replanning = analysis.get("replanning") or {}
    evidence = analysis.get("evidence") or {}
    usage = analysis.get("usage") or {}
    lines = [
        f"# Execution analysis — {timeline.get('engagement_id', '')}",
        "",
        f"- Phase: `{timeline.get('phase') or 'all'}`",
        f"- Source: `{timeline.get('source', '')}`"
        + (
            " (in-memory fallback; events did not survive a restart)"
            if timeline.get("source") == "memory_fallback"
            else " (durable journal; events survive a restart)"
        ),
        f"- Duration: {analysis.get('duration_seconds', 0)} seconds",
        f"- Events recorded: {timeline.get('event_count', 0)}",
        f"- Agents: {productivity.get('agents', 0)}",
        f"- Tool executions: {productivity.get('tool_executions', 0)}",
        f"- Findings accepted: {productivity.get('findings_accepted', 0)}",
        f"- Verified discoveries: {productivity.get('verified_discoveries', 0)}",
        "- Verified discoveries per minute: "
        f"{productivity.get('verified_discoveries_per_minute')}",
        "- Time to first discovery (seconds): "
        f"{productivity.get('time_to_first_discovery_seconds')}",
        "- Time to first verified finding (seconds): "
        f"{productivity.get('time_to_first_verified_finding_seconds')}",
        "- Objective completion rate: "
        f"{productivity.get('objective_completion_rate')}",
        "",
        "## Tool utilization",
        "",
        f"- Registered tools: {len(tools.get('registered') or [])}",
        f"- Operationally available: {len(tools.get('available') or [])}",
        f"- Eligible for this objective: {len(tools.get('eligible') or [])}",
        f"- Selected: {', '.join(tools.get('selected') or []) or 'none'}",
        f"- Actually executed: {', '.join(tools.get('executed') or []) or 'none'}",
        f"- Failed: {', '.join(tools.get('failed') or []) or 'none'}",
        f"- Eligible-tool utilization: {tools.get('utilization')}",
    ]
    skipped = tools.get("skipped") or []
    if skipped:
        lines.append("- Relevant tools skipped:")
        for entry in skipped[:20]:
            if isinstance(entry, dict):
                lines.append(
                    f"  - `{_md(entry.get('tool', ''))}`: {_md(entry.get('reason', ''))}"
                )
    lines.extend(["", "## Agent productivity", ""])
    agents = analysis.get("agents") or {}
    if not agents:
        lines.append("No agent events were recorded.")
    else:
        lines.append(
            "| Agent | State | Actions | Tools | Failed | Findings | Meaningful progress | Stalled | Replanned |"
        )
        lines.append("|---|---|---:|---:|---:|---:|---:|---|---|")
        for agent_id, stats in agents.items():
            lines.append(
                f"| `{_md(agent_id)}` | {_md(stats.get('final_state', ''))} | "
                f"{stats.get('actions_selected', 0)} | {stats.get('tools_executed', 0)} | "
                f"{stats.get('tools_failed', 0)} | {stats.get('findings', 0)} | "
                f"{stats.get('meaningful_progress', stats.get('progress_updates', 0))} | "
                f"{'yes' if stats.get('stalled') else 'no'} | "
                f"{'yes' if stats.get('replanned') else 'no'} |"
            )
    lines.extend(
        [
            "",
            "## Repeated actions",
            "",
            f"- Repeated executions: {analysis.get('repeated_executions', 0)}",
            f"- Duplicate execution rate: {analysis.get('duplicate_execution_rate', 0)}",
        ]
    )
    for entry in (analysis.get("repeated_actions") or [])[:10]:
        lines.append(
            f"  - `{_md(entry.get('fingerprint', ''))}` repeated {entry.get('count')} time(s)"
        )
    lines.extend(
        [
            "",
            "## Stagnation and replanning",
            "",
            f"- Stagnation reviews: {stagnation.get('reviews', 0)}",
            f"- Stagnation interventions: {stagnation.get('interventions', 0)}",
            f"- Stalled agents: {', '.join(stagnation.get('stalled_agents') or []) or 'none'}",
            f"- Replans generated: {replanning.get('generated', 0)}",
            f"- Replans rejected (not materially different): {replanning.get('rejected', 0)}",
            f"- Replan recovery rate: {replanning.get('recovery_rate')}",
            "",
            "## Errors and limits",
            "",
        ]
    )
    errors = analysis.get("errors") or []
    if not errors:
        lines.append("- No recorded errors.")
    for entry in errors[:25]:
        lines.append(
            f"- {_md(entry.get('event'))} "
            f"({_md(entry.get('agent_id') or 'n/a')}, {_md(entry.get('tool') or 'n/a')}): "
            f"{_md(entry.get('error'))}"
        )
    limits = analysis.get("limits_reached") or []
    if limits:
        lines.append(f"- Limits reached: {', '.join(limits)}")
    lines.extend(["", "## Unresolved objectives", ""])
    unresolved = analysis.get("unresolved_objectives") or []
    if not unresolved:
        lines.append("- None recorded.")
    for entry in unresolved:
        lines.append(
            f"- {_md(entry.get('agent_id'))}: {_md(entry.get('objective'))} "
            f"({_md(entry.get('state'))})"
        )
    lines.extend(
        [
            "",
            "## Evidence and usage",
            "",
            f"- Tool executions with a real execution id: "
            f"{evidence.get('tool_events_with_execution_id', 0)}/"
            f"{evidence.get('tool_execution_events', 0)}"
            f"- Unattributed execution ids: "
            f"{len(evidence.get('unattributed_execution_ids') or [])}",
            f"- Findings: {evidence.get('findings', 0)} | Verified: "
            f"{evidence.get('verified_findings', 0)}",
        ]
    )
    if usage:
        lines.append(f"- Token usage: {usage.get('tokens_used', 'n/a')}")
    return "\n".join(lines) + "\n"
