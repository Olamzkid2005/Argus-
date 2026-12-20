#!/usr/bin/env python3
"""VulnBank regression checklist benchmark runner.

Uses VulnBank's existing regression checklist
(``live-testing/vulnbank-gap-checklist.json``) unchanged: the same item ids,
the same classes and the same required evidence vocabulary. Nothing in this
script invents expected vulnerabilities or renames checklist items.

For every checklist item it records:

* whether the item was selected for investigation,
* whether the required preconditions were established,
* whether a flow/tool executed,
* whether evidence was collected,
* whether verification succeeded,
* whether it was missed, blocked or not assessable, and the reason.

The matrix itself is computed only through the existing
``tools.regression_matrix`` module from stored records — chat output is never
an input. The script works on a baseline checkout too: planner/governor/telemetry
features are detected and reported as unavailable rather than assumed.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_WORKERS_DIR = Path(__file__).resolve().parent.parent
_PROJECT_ROOT = _WORKERS_DIR.parent
for _path in (str(_WORKERS_DIR), str(_WORKERS_DIR / "tools")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import run_engagement  # noqa: E402
from security_verification import flows  # noqa: E402
from security_verification.common import build_guard  # noqa: E402
from tools import regression_matrix  # noqa: E402

DEFAULT_CHECKLIST = _PROJECT_ROOT / "live-testing" / "vulnbank-gap-checklist.json"
FLOW_TEMPLATE_ROOT = _WORKERS_DIR / "flows" / "templates"


def _has(name: str, attribute: str | None = None) -> bool:
    if importlib.util.find_spec(name) is None:
        return False
    if attribute is None:
        return True
    try:
        module = importlib.import_module(name)
    except Exception:  # noqa: BLE001 - an unimportable module is unavailable
        return False
    return hasattr(module, attribute)


def _feature_flags() -> dict[str, bool]:
    return {
        "planner_integration": _has(
            "orchestrator_pkg.planning.business_flow_planning",
            "investigate_business_flows",
        ),
        "application_model": _has("security_verification.application_model"),
        "flow_generation": _has("security_verification.flow_generation"),
        "target_governor": _has("runtime.rate_limiter", "classify_tool_output"),
        "time_accounting": _has("agent.blitz.telemetry", "account_time"),
    }


def _templates_for_items() -> dict[str, list[dict[str, Any]]]:
    mapping: dict[str, list[dict[str, Any]]] = {}
    if not FLOW_TEMPLATE_ROOT.exists():
        return mapping
    for path in sorted(FLOW_TEMPLATE_ROOT.rglob("*.json")):
        try:
            flow = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(flow, dict):
            continue
        item_id = str(flow.get("regression_item_id") or "").strip()
        if not item_id:
            continue
        mapping.setdefault(item_id, []).append({"path": str(path), "flow": flow})
    return mapping


def _identity_headers(flow: dict[str, Any], supplied: dict[str, Any] | None) -> dict[str, Any]:
    supplied = supplied or {}
    roles = list((flow.get("identities") or {}).keys())
    resolved: dict[str, Any] = {}
    for role in roles:
        if role in supplied:
            resolved[role] = supplied[role]
        else:
            # Local lab fixtures authenticate through headers already present
            # in the flow identity mapping; an empty header set is explicit.
            resolved[role] = {}
    return resolved


def _governor_events() -> list[dict[str, Any]]:
    try:
        from runtime.rate_limiter import PER_HOST_LIMITER

        if hasattr(PER_HOST_LIMITER, "recent_events"):
            return list(PER_HOST_LIMITER.recent_events(clear=True))
    except Exception:  # noqa: BLE001 - baseline has no event buffer
        return []
    return []


def _copy_evidence_into_root(
    result: dict[str, Any], evidence_root: Path
) -> list[dict[str, str]]:
    """Copy the flow's evidence artifact under the engagement evidence root.

    ``regression_matrix`` only accepts hashes of files inside the engagement
    evidence directory, so the artifact is copied there and its SHA-256 is
    recomputed from the copy.
    """
    import hashlib

    evidence_file = str(result.get("evidence_file") or "")
    if not evidence_file:
        return []
    source = Path(evidence_file)
    if not source.is_file():
        return []
    target_dir = evidence_root / "flows"
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / source.name
    shutil.copy2(source, target)
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    return [{"path": str(target), "sha256": digest}]


def run_benchmark(
    *,
    target: str,
    engagement_id: str,
    checklist_path: Path,
    operator: str | None,
    identities: dict[str, Any] | None,
    out_path: Path,
    markdown_path: Path | None,
    lab_reset_path: str | None = None,
) -> dict[str, Any]:
    checklist, resolved_checklist = regression_matrix.load_checklist(checklist_path)
    flags = _feature_flags()
    template_map = _templates_for_items()

    run_engagement.ensure_engagement(engagement_id, target)
    data_dir = run_engagement.data_dir()
    evidence_root = data_dir / "evidence" / engagement_id
    evidence_root.mkdir(parents=True, exist_ok=True)

    approvals: list[dict[str, Any]] = []
    if operator:
        try:
            approvals.append(
                flows.approve_lab_target(
                    engagement_id,
                    target,
                    approved_by=operator,
                    reason="authorized VulnBank regression benchmark target",
                )
            )
        except Exception as exc:  # noqa: BLE001 - recorded, not hidden
            approvals.append({"error": str(exc)})

    start_clock = time.monotonic()
    records: list[dict[str, Any]] = []
    item_metrics: dict[str, dict[str, Any]] = {}
    rate_limit_events: list[dict[str, Any]] = []
    _governor_events()  # start from a clean event buffer

    for item in checklist["items"]:
        item_id = str(item["id"])
        templates = template_map.get(item_id) or []
        metric: dict[str, Any] = {
            "item_id": item_id,
            "class": item.get("class"),
            "title": item.get("title"),
            "selected_for_investigation": bool(templates),
            "conditions_established": False,
            "tools_or_flows_executed": [],
            "evidence_collected": False,
            "verification_succeeded": False,
            "missed": False,
            "blocked": False,
            "inconclusive": False,
            "reason": "",
            "duration_seconds": 0.0,
            "requests_made": 0,
        }
        if not templates:
            metric["reason"] = (
                "no executable flow or tool template in this environment maps to "
                "the item; it was not investigated by this benchmark run"
            )
            records.append(
                {
                    "item_id": item_id,
                    "engagement_id": engagement_id,
                    "scope_decision": "allowed",
                    "executed": False,
                    "reason": metric["reason"],
                }
            )
            item_metrics[item_id] = metric
            continue
        if not operator:
            metric["blocked"] = True
            metric["reason"] = (
                "state-changing flows require an explicit operator approval; no "
                "--operator was supplied so nothing was executed"
            )
            records.append(
                {
                    "item_id": item_id,
                    "engagement_id": engagement_id,
                    "scope_decision": "allowed",
                    "executed": False,
                    "reason": metric["reason"],
                }
            )
            item_metrics[item_id] = metric
            continue

        if lab_reset_path:
            # The operator asked for the authorized lab to be reset between
            # items so item outcomes are not order-dependent.
            try:
                import requests

                requests.post(f"{target.rstrip('/')}{lab_reset_path}", timeout=5)
            except Exception:  # noqa: BLE001 - a reset failure is recorded, not hidden
                metric["reason"] = "lab reset request failed before this item"
        started = time.monotonic()
        item_records: list[dict[str, Any]] = []
        for entry in templates:
            flow = entry["flow"]
            try:
                validate_info = flows.validate_flow(flow)
                metric["conditions_established"] = True
            except Exception as exc:  # noqa: BLE001 - invalid template is reported
                metric["blocked"] = True
                metric["reason"] = f"flow validation failed: {exc}"
                continue
            try:
                flows.approve_flow(
                    engagement_id,
                    flow,
                    approved_by=operator,
                    target=target,
                    reason="authorized VulnBank regression benchmark flow",
                    flow=flow,
                )
            except Exception as exc:  # noqa: BLE001
                metric["blocked"] = True
                metric["reason"] = f"approval could not be recorded: {exc}"
                continue
            try:
                result = flows.run_flow(
                    flow,
                    target=target,
                    identities=_identity_headers(flow, identities),
                    guard=build_guard(
                        engagement_id=engagement_id, allowed_targets=[target]
                    ),
                    engagement_id=engagement_id,
                    persist_evidence=True,
                )
            except Exception as exc:  # noqa: BLE001 - reported per item
                metric["blocked"] = True
                metric["reason"] = f"flow execution raised {type(exc).__name__}: {exc}"
                continue
            metric["tools_or_flows_executed"].append(
                f"flow:{flow.get('id')}"
            )
            metric["requests_made"] += int(result.get("requests_made") or 0)
            evidence_hashes = _copy_evidence_into_root(result, evidence_root)
            if evidence_hashes:
                metric["evidence_collected"] = True
            if result.get("blocked_reason"):
                metric["blocked"] = True
                metric["reason"] = str(result["blocked_reason"])
            record = flows.flow_result_to_regression_record(result)
            record["engagement_id"] = engagement_id
            record["item_id"] = item_id
            if evidence_hashes:
                record["evidence_hashes"] = evidence_hashes
            verdict = flows.verify_flow_result(result)
            if verdict.reproduced is True:
                metric["verification_succeeded"] = True
            elif verdict.inconclusive:
                metric["inconclusive"] = True
            elif not result.get("blocked_reason"):
                metric["missed"] = True
            item_records.append(record)
        metric["duration_seconds"] = round(time.monotonic() - started, 3)
        if metric["verification_succeeded"]:
            # A second variant template for the same item did not reproduce;
            # the item's outcome is the verified one.
            metric["missed"] = False
        if not metric["reason"]:
            if metric["verification_succeeded"]:
                metric["reason"] = "verified proof collected by the flow engine"
            elif metric["blocked"]:
                metric["reason"] = "blocked by scope, approval or policy"
            elif metric["inconclusive"]:
                metric["reason"] = "flow inconclusive: state could not be read back"
            elif metric["missed"]:
                metric["reason"] = "flow executed; the known flaw was not reproduced"
            else:
                metric["reason"] = "no conclusive outcome recorded"
        rate_limit_events.extend(_governor_events())
        # One stored record per item; a second template for the same item is
        # not allowed by the matrix (duplicates become not_assessable), so the
        # strongest record is kept.
        if item_records:
            best = max(
                item_records,
                key=lambda rec: (
                    1 if rec.get("verifier_result") == "reproduced" else 0,
                    1 if rec.get("verifier_result") == "inconclusive" else 0,
                ),
            )
            records.append(best)
        item_metrics[item_id] = metric

    matrix_path = out_path.with_suffix(".matrix.md")
    summary = regression_matrix.run_regression(
        target,
        checklist_path=resolved_checklist,
        records=records,
        engagement_id=engagement_id,
        matrix_path=matrix_path if markdown_path is None else None,
    )
    wall_clock = round(time.monotonic() - start_clock, 3)

    rate_limited_items = [
        event for event in rate_limit_events if event.get("event") == "rate_limit_observed"
    ]
    verified_items = [
        result["item_id"]
        for result in summary["items"]
        if result["coverage_status"] == "verified"
    ]
    detected_items = [
        result["item_id"]
        for result in summary["items"]
        if result["coverage_status"] == "detected_unverified"
    ]
    missed_items = [
        result["item_id"]
        for result in summary["items"]
        if result["coverage_status"] == "missed"
    ]
    not_executed = [
        result["item_id"]
        for result in summary["items"]
        if result["coverage_status"] == "not_executed"
    ]
    not_assessable = [
        result["item_id"]
        for result in summary["items"]
        if result["coverage_status"] == "not_assessable"
    ]
    inconclusive = [
        result["item_id"]
        for result in summary["items"]
        if result["coverage_status"] == "inconclusive"
    ]

    document = {
        "programme": "ARGUS-REGRESSION-BENCHMARK",
        "generated_at": datetime.now(UTC).isoformat(),
        "target": target,
        "engagement_id": engagement_id,
        "checklist": summary["checklist"],
        "feature_flags": flags,
        "operator_approval": operator or "",
        "approvals": approvals,
        "design": {
            "planner_integration": flags["planner_integration"],
            "note": (
                "The checklist is executed through the existing flow DSL engine "
                "and stored-record matrix. Planner-selected generated flows are "
                "measured separately by the Gate A feature-usage run."
            ),
        },
        "metrics": {
            "wall_clock_seconds": wall_clock,
            "total_requests_made": sum(
                metric["requests_made"] for metric in item_metrics.values()
            ),
            "rate_limit_incidents": len(rate_limited_items),
            "rate_limit_events": rate_limited_items[:20],
            "verified_items": verified_items,
            "detected_unverified_items": detected_items,
            "missed_items": missed_items,
            "not_executed_items": not_executed,
            "not_assessable_items": not_assessable,
            "inconclusive_items": inconclusive,
            "counts": summary["counts"],
        },
        "items": [item_metrics[item["id"]] for item in checklist["items"]],
        "matrix": summary,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(document, indent=2, sort_keys=True, default=str), encoding="utf-8")

    if markdown_path is not None:
        markdown_path.parent.mkdir(parents=True, exist_ok=True)
        markdown_path.write_text(render_report(document), encoding="utf-8")
    return document


def render_report(document: dict[str, Any]) -> str:
    metrics = document["metrics"]
    flags = document["feature_flags"]
    lines = [
        f"# VulnBank checklist benchmark — {document['engagement_id']}",
        "",
        f"- Target: `{document['target']}`",
        f"- Checklist: `{document['checklist']['path']}` (sha256 `{document['checklist']['sha256'][:16]}…`)",
        f"- Operator approval: `{document['operator_approval'] or 'none'}`",
        f"- Generated: {document['generated_at']}",
        f"- Feature flags: {json.dumps(flags, sort_keys=True)}",
        "",
        "## Matrix counts",
        "",
        "| Outcome | Count |",
        "|---|---:|",
    ]
    for outcome, count in metrics["counts"]["matrix"].items():
        lines.append(f"| {outcome} | {count} |")
    lines.extend(
        [
            "",
            f"- Verified items: {', '.join(metrics['verified_items']) or 'none'}",
            f"- Detected but unverified: {', '.join(metrics['detected_unverified_items']) or 'none'}",
            f"- Missed: {', '.join(metrics['missed_items']) or 'none'}",
            f"- Not executed: {len(metrics['not_executed_items'])} item(s)",
            f"- Not assessable: {', '.join(metrics['not_assessable_items']) or 'none'}",
            f"- Inconclusive: {', '.join(metrics['inconclusive_items']) or 'none'}",
            f"- Requests made: {metrics['total_requests_made']}",
            f"- Rate-limit incidents: {metrics['rate_limit_incidents']}",
            f"- Wall-clock: {metrics['wall_clock_seconds']}s",
            "",
            "## Checklist by checklist",
            "",
            "| Item | Class | Selected | Executed | Evidence | Verified | Outcome | Reason |",
            "|---|---|---|---|---|---|---|---|",
        ]
    )
    matrix_items = {item["item_id"]: item for item in document["matrix"]["items"]}
    for metric in document["items"]:
        matrix = matrix_items.get(metric["item_id"], {})
        lines.append(
            "| {id} | {cls} | {sel} | {executed} | {ev} | {ver} | {out} | {reason} |".format(
                id=metric["item_id"],
                cls=metric["class"],
                sel="yes" if metric["selected_for_investigation"] else "no",
                executed="yes" if metric["tools_or_flows_executed"] else "no",
                ev="yes" if metric["evidence_collected"] else "no",
                ver="yes" if metric["verification_succeeded"] else "no",
                out=matrix.get("coverage_status", "unknown"),
                reason=str(metric["reason"]).replace("|", "\\|")[:160],
            )
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--engagement-id", required=True)
    parser.add_argument("--checklist", default=str(DEFAULT_CHECKLIST))
    parser.add_argument("--operator", default=None, help="operator identity approving lab flows")
    parser.add_argument("--identities-json", default=None, help="JSON file: role -> headers mapping")
    parser.add_argument("--out", required=True)
    parser.add_argument("--markdown", default=None)
    parser.add_argument(
        "--lab-reset-path",
        default=None,
        help="optional POST path that resets the authorized lab before each item",
    )
    args = parser.parse_args(argv)

    identities = None
    if args.identities_json:
        identities = json.loads(Path(args.identities_json).read_text(encoding="utf-8"))
    document = run_benchmark(
        target=args.target,
        engagement_id=args.engagement_id,
        checklist_path=Path(args.checklist),
        operator=args.operator,
        identities=identities,
        out_path=Path(args.out),
        markdown_path=Path(args.markdown) if args.markdown else None,
        lab_reset_path=args.lab_reset_path,
    )
    print(
        json.dumps(
            {
                "target": document["target"],
                "counts": document["metrics"]["counts"],
                "verified": document["metrics"]["verified_items"],
                "missed": document["metrics"]["missed_items"],
                "blocked_or_not_executed": len(document["metrics"]["not_executed_items"])
                + len(document["metrics"]["not_assessable_items"]),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
