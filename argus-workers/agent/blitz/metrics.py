"""Investigation productivity and quality metrics for Blitz assessments.

Metrics are computed from recorded execution events (the durable timeline) and
never from a model's self-report. Verified discoveries per minute is exposed
as one efficiency indicator; raw finding count is deliberately not the primary
quality measure. An unavailable value stays ``None`` with a reason instead of
being reported as zero.
"""

from __future__ import annotations

from typing import Any


def _seconds_between(first: Any, last: Any) -> float | None:
    try:
        return max(float(last) - float(first), 0.0)
    except (TypeError, ValueError):
        return None


def compute_investigation_metrics(
    events: list[dict[str, Any]],
    *,
    duration_seconds: float | None = None,
    tokens_used: int | None = None,
    cost_usd: float | None = None,
) -> dict[str, Any]:
    """Compute the required investigation metrics from recorded events."""
    ordered = sorted(
        [dict(item) for item in events or () if isinstance(item, dict)],
        key=lambda item: float(item.get("ts") or 0.0),
    )
    timestamps = [
        float(item["ts"])
        for item in ordered
        if item.get("ts") is not None
    ]
    first_ts = timestamps[0] if timestamps else None
    last_ts = timestamps[-1] if timestamps else None
    if duration_seconds is None:
        duration = (
            _seconds_between(first_ts, last_ts)
            if first_ts is not None and last_ts is not None
            else None
        )
    else:
        duration = max(float(duration_seconds), 0.0)

    def first_event_time(names: tuple[str, ...], predicate=None) -> float | None:
        for item in ordered:
            if item.get("event") not in names:
                continue
            if predicate is not None and not predicate(item):
                continue
            if item.get("ts") is not None:
                return float(item["ts"])
        return None

    discovery_ts = first_event_time(
        (
            "endpoint_discovered",
            "asset_discovered",
            "hypothesis_introduced",
            "finding_accepted",
        )
    )
    verified_ts = first_event_time(
        ("verification_recorded",),
        lambda item: str(item.get("result") or item.get("proof_status") or "").lower()
        in ("reproduced", "confirmed", "verified"),
    )

    tool_completed = [
        item for item in ordered if item.get("event") == "tool_execution_completed"
    ]
    tool_failed = [
        item
        for item in tool_completed
        if item.get("success") is False
    ]
    fingerprints = [
        str(item.get("fingerprint") or item.get("execution_id") or "")
        for item in tool_completed
    ]
    seen: set[str] = set()
    duplicates = 0
    for fingerprint in fingerprints:
        if not fingerprint:
            continue
        if fingerprint in seen:
            duplicates += 1
        seen.add(fingerprint)
    duplicate_rate = duplicates / len(fingerprints) if fingerprints else None

    eligibility = next(
        (item for item in reversed(ordered) if item.get("event") == "tool_eligibility"),
        {},
    )
    eligible = set(eligibility.get("eligible_tools") or ())
    executed = {
        str(item.get("tool"))
        for item in tool_completed
        if item.get("tool")
    }
    eligible_executed = eligible & executed

    agents_created = len(
        {str(item.get("agent_id")) for item in ordered if item.get("event") == "agent_created" and item.get("agent_id")}
    )
    findings_accepted = sum(
        1 for item in ordered if item.get("event") == "finding_accepted"
    )
    verified_findings = sum(
        1
        for item in ordered
        if item.get("event") == "verification_recorded"
        and str(item.get("result") or item.get("proof_status") or "").lower()
        in ("reproduced", "confirmed", "verified")
    )
    objectives_started = sum(
        1 for item in ordered if item.get("event") == "agent_created"
    )
    objectives_completed = sum(
        1 for item in ordered if item.get("event") == "objective_completed"
    )
    objectives_blocked = sum(
        1 for item in ordered if item.get("event") == "objective_blocked"
    )
    objectives_unresolved = sum(
        1 for item in ordered if item.get("event") == "objective_unresolved"
    )
    objectives_untested = len(
        {
            str(item.get("agent_id"))
            for item in ordered
            if item.get("event") == "objective_untested" and item.get("agent_id")
        }
    )
    objectives_known = (
        objectives_completed
        + objectives_blocked
        + objectives_unresolved
        + objectives_untested
    )
    investigation_coverage = (
        (objectives_completed + objectives_blocked + objectives_unresolved + objectives_untested)
        / objectives_started
        if objectives_started
        else None
    )

    stagnation_reviews = sum(
        1 for item in ordered if item.get("event") == "stagnation_review"
    )
    stagnation_interventions = sum(
        1 for item in ordered if item.get("event") == "stagnation_intervention"
    )
    replans_generated = sum(
        1 for item in ordered if item.get("event") == "replan_generated"
    )
    replans_rejected = sum(
        1 for item in ordered if item.get("event") == "replan_rejected"
    )
    replans_recovered = sum(
        1
        for item in ordered
        if item.get("event") == "replan_generated" and item.get("recovered") is True
    )

    tool_events_with_execution_id = sum(
        1
        for item in tool_completed
        if str(item.get("execution_id") or "").strip()
        and not str(item.get("execution_id")).startswith("unattributed-")
    )
    tool_event_total = len(tool_completed)
    evidence_completeness = (
        tool_events_with_execution_id / tool_event_total
        if tool_event_total
        else None
    )

    productive_agents = {
        str(item.get("agent_id"))
        for item in ordered
        if item.get("event") in ("finding_accepted", "agent_progress")
        and (
            item.get("event") == "finding_accepted" or item.get("meaningful") is True
        )
        and item.get("agent_id")
    }
    agent_calls = sum(
        1 for item in ordered if item.get("event") == "agent_action_selected"
    )

    per_minute = (
        verified_findings / (duration / 60.0)
        if duration and duration > 0 and verified_findings > 0
        else None
    )

    def metric(value: Any, *, unit: str = "count", reason: str = "") -> dict[str, Any]:
        return {
            "value": value,
            "unit": unit,
            "available": value is not None,
            "reason": "" if value is not None else reason or "not_measured",
        }

    return {
        "time_to_first_discovery_seconds": metric(
            _seconds_between(first_ts, discovery_ts)
            if first_ts is not None and discovery_ts is not None
            else None,
            unit="seconds",
            reason="no_discovery_event",
        ),
        "time_to_first_verified_finding_seconds": metric(
            _seconds_between(first_ts, verified_ts)
            if first_ts is not None and verified_ts is not None
            else None,
            unit="seconds",
            reason="no_verified_finding",
        ),
        "objective_completion_rate": metric(
            objectives_completed / objectives_started if objectives_started else None,
            unit="ratio",
            reason="no_objectives",
        ),
        "investigation_coverage": metric(
            investigation_coverage,
            unit="ratio",
            reason="no_objectives",
        ),
        "eligible_vs_executed_tool_utilization": metric(
            len(eligible_executed) / len(eligible) if eligible else None,
            unit="ratio",
            reason="no_eligible_tools_recorded",
        ),
        "eligible_tools_executed": metric(len(eligible_executed)),
        "eligible_tools_total": metric(len(eligible) if eligible else None),
        "agent_productivity": metric(
            round(productive_agents.__len__() / agents_created, 4)
            if agents_created
            else None,
            unit="ratio",
            reason="no_agents",
        ),
        "productive_agents": metric(len(productive_agents)),
        "agent_action_selections": metric(agent_calls),
        "stagnation_frequency": metric(
            round(
                len(
                    {
                        str(item.get("agent_id"))
                        for item in ordered
                        if item.get("event") in ("stagnation_intervention", "agent_stalled")
                        and item.get("agent_id")
                    }
                )
                / agents_created,
                4,
            )
            if agents_created
            else None,
            unit="ratio",
            reason="no_agents",
        ),
        "stagnation_reviews": metric(stagnation_reviews),
        "stagnation_interventions": metric(stagnation_interventions),
        "replan_recovery_rate": metric(
            replans_recovered / replans_generated if replans_generated else None,
            unit="ratio",
            reason="no_replans",
        ),
        "replans_generated": metric(replans_generated),
        "replans_rejected": metric(replans_rejected),
        "duplicate_execution_rate": metric(
            duplicate_rate, unit="ratio", reason="no_tool_executions"
        ),
        "evidence_completeness": metric(
            evidence_completeness,
            unit="ratio",
            reason="no_tool_events",
        ),
        "verified_discoveries": metric(verified_findings),
        "findings_accepted": metric(findings_accepted),
        "verified_discoveries_per_minute": metric(
            per_minute,
            unit="discoveries_per_minute",
            reason="no_duration_or_verified_findings",
        ),
        "tokens_used": metric(tokens_used, unit="tokens", reason="provider_usage_unavailable"),
        "cost_usd": metric(cost_usd, unit="usd", reason="cost_unavailable"),
        "execution_duration_seconds": metric(
            duration, unit="seconds", reason="no_events"
        ),
        "objectives": {
            "started": objectives_started,
            "completed": objectives_completed,
            "blocked": objectives_blocked,
            "unresolved": objectives_unresolved,
            "untested": objectives_untested,
            "known": objectives_known,
        },
        "tool_executions": len(tool_completed),
        "tool_failures": len(tool_failed),
    }


def metric_values(metrics: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Flatten the metric entries that carry the ``MetricValue`` shape."""
    return {
        key: value
        for key, value in metrics.items()
        if isinstance(value, dict) and "available" in value and "value" in value
    }
