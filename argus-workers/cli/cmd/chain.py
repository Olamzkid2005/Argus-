"""``argus chain`` — attack chains and risk-ranked paths for one engagement.

Phase 4. `attack_graph.py` already models chain templates and risk-ranked paths
from findings; there was no command that ran it for an engagement.

The graph is rebuilt from the engagement's stored findings. Nothing is
persisted and nothing is executed: this is a reading of the record, not a new
proof. The output states that, because a chain is a hypothesis about how two
findings could combine — the individual findings still need their own
verification before anything is claimed as exploitable.
"""

from __future__ import annotations

import argparse
import json
from typing import Any

from cli.cmd._findings import (
    EngagementNotFound,
    endpoint_of,
    finding_evidence,
    local_engagement,
)

DEFAULT_LIMIT = 5000

_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def _coerce_severity(value: Any) -> str:
    text = str(value or "").upper()
    return text if text in _SEVERITIES else "INFO"


def _coerce_confidence(value: Any) -> float:
    try:
        confidence = float(value)
    except (TypeError, ValueError):
        return 0.5
    return max(0.0, min(1.0, confidence))


def build_graph(engagement_id: str, findings: list[dict[str, Any]]) -> tuple[Any, int]:
    """Add stored findings to an :class:`AttackGraph`.

    Returns ``(graph, skipped)``. A finding that cannot be represented is
    counted and reported, never silently dropped.
    """
    from attack_graph import AttackGraph
    from models.finding import VulnerabilityFinding

    graph = AttackGraph(engagement_id)
    skipped = 0
    for finding in findings:
        try:
            graph.add_finding(
                VulnerabilityFinding(
                    type=str(finding.get("type") or "UNKNOWN"),
                    severity=_coerce_severity(finding.get("severity")),
                    confidence=_coerce_confidence(finding.get("confidence")),
                    endpoint=endpoint_of(finding) or "UNKNOWN",
                    evidence=finding_evidence(finding),
                    source_tool=str(finding.get("source_tool") or "unknown"),
                    cvss_score=finding.get("cvss_score"),
                    engagement_id=engagement_id,
                )
            )
        except Exception:  # noqa: BLE001 — one bad row must not hide the others
            skipped += 1
    return graph, skipped


def _node_summary(node: dict[str, Any]) -> dict[str, Any]:
    data = node.get("data") or {}
    return {
        "id": node.get("id", ""),
        "type": data.get("type", node.get("type", "")),
        "severity": data.get("severity", ""),
        "endpoint": data.get("endpoint", ""),
    }


def build_chain_report(
    engagement_id: str,
    findings: list[dict[str, Any]],
    *,
    limit: int = 10,
    min_risk: float = 0.0,
) -> dict[str, Any]:
    graph, skipped = build_graph(engagement_id, findings)
    chains = [
        {
            "chain_id": chain.get("chain_id", ""),
            "name": chain.get("name", ""),
            "severity": chain.get("severity", ""),
            "correlation_factor": chain.get("correlation_factor"),
            "description": chain.get("description", ""),
            "from": _node_summary({"id": chain["prereq_node"].id, "data": chain["prereq_node"].data}),
            "to": _node_summary({"id": chain["chain_node"].id, "data": chain["chain_node"].data}),
        }
        for chain in graph.find_chains()
    ]
    paths = []
    for entry in graph.get_highest_risk_paths(limit=max(limit, 1)):
        risk = float(entry.get("risk_score") or 0.0)
        if risk < min_risk:
            continue
        paths.append(
            {
                "risk_score": round(risk, 4),
                "nodes": [_node_summary(node) for node in entry.get("nodes", [])],
            }
        )
    return {
        "engagement_id": engagement_id,
        "findings": len(findings),
        "findings_skipped": skipped,
        "chains": chains,
        "paths": paths,
        "basis": (
            "computed from stored findings; a chain is a hypothesis about "
            "combination, not proof that either finding is exploitable"
        ),
    }


def _print_report(payload: dict) -> None:
    print(f"Engagement : {payload['engagement_id']}")
    print(f"Findings   : {payload['findings']} in the graph")
    if payload["findings_skipped"]:
        print(
            f"SKIPPED    : {payload['findings_skipped']} finding(s) could not be "
            "represented in the graph"
        )
    print(f"Basis      : {payload['basis']}")
    chains = payload["chains"]
    print(f"Chains     : {len(chains)}")
    for chain in chains:
        print(f"  · {chain['name']} ({chain['chain_id']}) — severity {chain['severity']}")
        print(
            f"      {chain['from']['type']} @ {chain['from']['endpoint']} "
            f"-> {chain['to']['type']} @ {chain['to']['endpoint']}"
        )
        if chain["description"]:
            print(f"      {chain['description']}")
    print(f"Risk paths : {len(payload['paths'])}")
    for index, path in enumerate(payload["paths"], 1):
        steps = " -> ".join(
            f"{node['type']}({node['severity'] or '—'})" for node in path["nodes"]
        )
        print(f"  {index}. risk {path['risk_score']:.3f}  {steps}")


def cmd_chain(args: argparse.Namespace) -> int:
    """Report chains and risk-ranked paths for one engagement."""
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
            payload = build_chain_report(
                engagement_id,
                findings,
                limit=max(1, int(getattr(args, "paths", 10) or 10)),
                min_risk=float(getattr(args, "min_risk", 0.0) or 0.0),
            )
            payload["findings_total"] = total
    except EngagementNotFound:
        print(f"error: engagement {engagement_id} not found")
        return 2
    except Exception as exc:  # noqa: BLE001 — reported, not hidden
        print(f"error: could not build attack chains: {exc}")
        return 2

    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, default=str))
    else:
        _print_report(payload)
        if payload["findings"] < payload["findings_total"]:
            print(
                f"\nTRUNCATED: read {payload['findings']} of "
                f"{payload['findings_total']} findings; raise --limit for the full graph"
            )
    return 0
