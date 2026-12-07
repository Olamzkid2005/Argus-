"""``argus surface`` — the discovered attack surface of one engagement.

Phase 4. Recon discovers hosts, endpoints and parameters, and those
observations are already persisted as findings; there was no command to read
them back as a surface.

The report is derived from stored findings only. It says so, because it cannot
claim exhaustive discovery: a host that appeared in a tool's stdout but was
never stored is not in this view. When the configured limit truncates the
read, the output says it is truncated instead of printing a smaller number as
if it were the whole surface.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from typing import Any

from cli.cmd._findings import (
    EngagementNotFound,
    endpoint_of,
    finding_evidence,
    host_of,
    local_engagement,
    severity_rank,
)

DEFAULT_LIMIT = 5000

#: Evidence keys a parser may use for a discovered parameter.
_PARAMETER_KEYS = ("parameter", "param", "parameter_name", "name")


def build_surface(
    engagement: dict[str, Any],
    findings: list[dict[str, Any]],
    *,
    min_severity: str | None = None,
) -> dict[str, Any]:
    """Fold stored findings into a surface view.

    Args:
        engagement: The engagement row (used for the target).
        findings: Findings for that engagement.
        min_severity: Drop findings below this severity (endpoints that only
            carry lower-severity findings then disappear from the surface).
    """
    floor = severity_rank(min_severity) if min_severity else 0
    endpoints: dict[str, dict[str, Any]] = {}
    hosts: set[str] = set()
    parameters: Counter[str] = Counter()
    by_type: Counter[str] = Counter()
    affected: dict[str, set[str]] = defaultdict(set)

    target_host = host_of(str(engagement.get("target_url") or engagement.get("target") or ""))
    if target_host:
        hosts.add(target_host)

    kept = 0
    for finding in findings:
        severity = str(finding.get("severity") or "").upper()
        if floor and severity_rank(severity) < floor:
            continue
        kept += 1
        endpoint = endpoint_of(finding)
        if not endpoint:
            continue
        host = host_of(endpoint)
        if host:
            hosts.add(host)
        slot = endpoints.setdefault(
            endpoint,
            {
                "endpoint": endpoint,
                "host": host,
                "findings": 0,
                "severities": Counter(),
                "types": Counter(),
            },
        )
        slot["findings"] += 1
        slot["severities"][severity or "UNKNOWN"] += 1
        finding_type = str(finding.get("type") or "UNKNOWN").upper()
        slot["types"][finding_type] += 1
        by_type[finding_type] += 1
        evidence = finding_evidence(finding)
        for key in _PARAMETER_KEYS:
            value = evidence.get(key)
            if isinstance(value, str) and value.strip():
                parameters[value.strip()] += 1
                affected[value.strip()].add(endpoint)
                break

    rows = []
    for slot in endpoints.values():
        worst = max(slot["severities"], key=severity_rank, default="UNKNOWN")
        rows.append(
            {
                "endpoint": slot["endpoint"],
                "host": slot["host"],
                "findings": slot["findings"],
                "highest_severity": worst,
                "severities": dict(slot["severities"]),
                "types": dict(slot["types"]),
            }
        )
    rows.sort(key=lambda row: (-severity_rank(row["highest_severity"]), row["endpoint"]))

    return {
        "engagement_id": engagement.get("id", ""),
        "target": str(engagement.get("target_url") or engagement.get("target") or ""),
        "findings_read": len(findings),
        "findings_considered": kept,
        "findings_total": len(findings),
        "excluded_by_filter": len(findings) - kept,
        "hosts": sorted(hosts),
        "endpoints": rows,
        "parameters": [
            {"name": name, "findings": count, "endpoints": sorted(affected[name])}
            for name, count in sorted(parameters.items())
        ],
        "finding_types": dict(by_type),
        "basis": "derived from stored findings; not an exhaustive discovery claim",
    }


def _print_surface(payload: dict) -> None:
    print(f"Engagement : {payload['engagement_id']}")
    print(f"Target     : {payload['target'] or '—'}")
    print(f"Basis      : {payload['basis']}")
    print(f"Findings   : {payload['findings_considered']} considered")
    if payload["excluded_by_filter"]:
        print(
            f"Filtered   : {payload['excluded_by_filter']} finding(s) below "
            "the requested severity are excluded from this view"
        )
    # Truncation is about the read, not the filter: a severity filter is a
    # deliberate view, a short read is partial data.
    if payload["findings_read"] < payload["findings_total"]:
        print(
            f"TRUNCATED  : read {payload['findings_read']} of "
            f"{payload['findings_total']} findings; the surface below is partial"
        )
    print(f"Hosts      : {len(payload['hosts'])}")
    for host in payload["hosts"]:
        print(f"  · {host}")
    print(f"Endpoints  : {len(payload['endpoints'])}")
    for row in payload["endpoints"]:
        types = ", ".join(sorted(row["types"]))
        print(
            f"  · [{row['highest_severity']:<8}] {row['endpoint']} "
            f"— {row['findings']} finding(s): {types}"
        )
    print(f"Parameters : {len(payload['parameters'])}")
    for entry in payload["parameters"]:
        print(f"  · {entry['name']} ({entry['findings']} finding(s))")


def cmd_surface(args: argparse.Namespace) -> int:
    """Report the engagement's discovered surface from stored findings."""
    engagement_id = str(getattr(args, "engagement_id", "") or "")
    if not engagement_id:
        print("error: an engagement id is required")
        return 2
    limit = getattr(args, "limit", None)
    limit = DEFAULT_LIMIT if limit is None else int(limit)
    if limit < 1:
        # A negative SQLite LIMIT means "no limit"; the bound must be real.
        print("error: --limit must be a positive integer")
        return 2

    try:
        with local_engagement(args, engagement_id, limit=limit) as (
            engagement,
            findings,
            total,
        ):
            payload = build_surface(
                engagement,
                findings,
                min_severity=getattr(args, "min_severity", None),
            )
            # The engagement row does not carry a total; the repo does. Keep the
            # two apart so the truncation notice is about the read, not the view.
            payload["findings_total"] = total
    except EngagementNotFound:
        print(f"error: engagement {engagement_id} not found")
        return 2
    except Exception as exc:  # noqa: BLE001 — reported, not hidden
        print(f"error: could not read the surface: {exc}")
        return 2

    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, default=str))
    else:
        _print_surface(payload)
    return 0
