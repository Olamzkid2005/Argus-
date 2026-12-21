#!/usr/bin/env python3
"""VulnBank 51-item coverage benchmark runner (local lab only).

The checklist is always ``live-testing/vulnbank-gap-checklist.json`` unchanged:
the same 51 item ids, the same 14 classes, and the same required evidence
vocabulary. The runner has two explicit modes:

* ``deterministic`` (Mode A) - drives the 51 registered investigation
  strategies in checklist order through the governed
  :class:`InvestigationExecutor`, resetting the local lab before each item.
* ``autonomous`` (Mode B) - launches the ordinary CLI assessment
  (``python3 -m cli.main assess ...``) as a subprocess and reads the persisted
  ``coverage-plan.json`` and shared hypothesis history. Nothing in Mode B
  iterates the checklist: the application-model planner selects strategies
  from observed OpenAPI endpoints, identities, approvals, SPEC, backpressure
  and budget.

The benchmark only accepts an explicit loopback target. It never uses a
remote target and never bypasses scope, approvals, the shared target
governor, strategy budgets or evidence persistence. The matrix is computed
only through the existing ``tools.regression_matrix`` module from stored
records.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import subprocess
import sys
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_WORKERS_DIR = Path(__file__).resolve().parent.parent
_PROJECT_ROOT = _WORKERS_DIR.parent
for _path in (str(_WORKERS_DIR), str(_WORKERS_DIR / "tools")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from security_verification.common import build_guard  # noqa: E402
from security_verification.investigation_executor import (  # noqa: E402
    InvestigationContext,
    InvestigationExecutor,
    reset_lab,
)
from security_verification.investigation_registry import get_strategy  # noqa: E402
from tools import regression_matrix  # noqa: E402

DEFAULT_CHECKLIST = _PROJECT_ROOT / "live-testing" / "vulnbank-gap-checklist.json"
DEFAULT_IDENTITIES = _WORKERS_DIR / "test_fixtures" / "banking-lab" / "identities.json"
DEFAULT_SOURCE_REPO = _WORKERS_DIR / "test_fixtures" / "source-lab" / "repo"
DEFAULT_SOURCE_ROOT = _WORKERS_DIR / "test_fixtures" / "source-lab"
DEFAULT_BASELINE = (
    _PROJECT_ROOT / "docs" / "benchmarks" / "vulnbank-benchmark-baseline-lab.json"
)
DEFAULT_RESET_PATH = "/api/reset"
PROGRAMME = "ARGUS-VULNBANK-COVERAGE-EXPANSION"


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require_loopback_target(target: str) -> None:
    """Reject every non-loopback benchmark target before any traffic is sent."""
    parsed = urlsplit(str(target or "").strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(
            "benchmark target must be an explicit http(s) loopback URL such as "
            "http://127.0.0.1:5011"
        )
    host = parsed.hostname.strip().lower()
    if host == "localhost":
        return
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(
            f"benchmark only runs against an explicit loopback local lab target; "
            f"refusing host {host!r}"
        ) from exc
    if not address.is_loopback:
        raise ValueError(
            f"benchmark only runs against an explicit loopback local lab target; "
            f"refusing {host!r}"
        )


def _load_identities(path: Path | None) -> dict[str, Any]:
    if path is None:
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, dict) and isinstance(raw.get("identities"), dict):
        raw = raw["identities"]
    if not isinstance(raw, dict):
        return {}
    return {
        str(role): entry
        for role, entry in raw.items()
        if isinstance(entry, (dict, str))
    }


def _prepare_environment(target: str, data_dir: Path) -> dict[str, str]:
    """Set the local-lab environment for this process and child assessments."""
    parsed = urlsplit(target)
    host = parsed.hostname or "127.0.0.1"
    data_dir.mkdir(parents=True, exist_ok=True)
    db_path = data_dir / "assessments.db"
    env = {
        "ARGUS_DATA_DIR": str(data_dir),
        "ARGUS_LOCAL_MODE": "1",
        "ARGUS_VERIFICATION_TEST_ENV": "1",
        "ARGUS_SCOPE_MODE": "allowlist",
        "ARGUS_ALLOWED_TARGETS": host,
        "ARGUS_ALLOW_INTERNAL_TARGETS": "1",
        "ARGUS_SPEC_DB": str(db_path),
        "ARGUS_LOCAL_DB": str(db_path),
        "ARGUS_RUN_DB": str(db_path),
        "ARGUS_BLITZ_ARTIFACT_DIR": str(data_dir / "artifacts"),
    }
    os.environ.update(env)
    return env


def _require_fresh_data_dir(data_dir: Path) -> None:
    if data_dir.exists():
        if not data_dir.is_dir():
            raise ValueError(f"data dir is not a directory: {data_dir}")
        if any(data_dir.iterdir()):
            raise ValueError(
                f"benchmark data dir must be fresh (empty): {data_dir}; "
                "remove it or pass a new --data-dir"
            )
    data_dir.mkdir(parents=True, exist_ok=True)


def _feature_flags() -> dict[str, bool]:
    return {
        "investigation_registry": True,
        "coverage_checks": True,
        "coverage_planner": True,
        "application_model": True,
        "target_governor": True,
        "time_accounting": True,
    }


def _strategy_fields(strategy: Any) -> dict[str, Any]:
    if strategy is None:
        return {
            "mapping_status": "unmapped",
            "required_capabilities": [],
            "preconditions": [],
            "identities_used": [],
            "strategy_id": "",
            "tool_or_flow_ids": [],
            "endpoint_hints": [],
            "approval_requirements": "",
        }
    return {
        "mapping_status": "mapped",
        "required_capabilities": list(strategy.required_capabilities),
        "preconditions": list(strategy.preconditions),
        "identities_used": list(strategy.required_identities),
        "strategy_id": strategy.strategy_id,
        "tool_or_flow_ids": list(strategy.tool_or_flow_ids),
        "endpoint_hints": list(strategy.endpoint_hints),
        "approval_requirements": strategy.approval_requirements,
    }


def _evidence_status(hashes: Any) -> str:
    return "collected" if isinstance(hashes, list) and hashes else "not_collected"


def _execution_status(executed: Any, blocked: Any) -> str:
    if executed:
        return "executed"
    if blocked:
        return "blocked"
    return "not_executed"


def _verification_status(result: dict[str, Any]) -> str:
    coverage = str(result.get("coverage_status") or "").strip()
    if coverage:
        return coverage
    verifier_result = str(result.get("verifier_result") or "").strip()
    if verifier_result == "reproduced":
        return "verified"
    return verifier_result or "not_executed"


def _item_payload(
    *,
    item: dict[str, Any],
    strategy: Any,
    selected: bool,
    result: dict[str, Any] | None,
    reason: str,
    skip_reason_code: str = "",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    strategy_part = _strategy_fields(strategy)
    result = result or {}
    record = result.get("record") if isinstance(result.get("record"), dict) else {}
    finding_ids = list(result.get("finding_ids") or record.get("finding_refs") or [])
    evidence_hashes = list(
        result.get("evidence_hashes") or record.get("evidence_hashes") or []
    )
    executed = bool(result.get("executed"))
    blocked = bool(result.get("blocked")) or (
        result.get("coverage_status") == "not_assessable" and not executed
    )
    payload: dict[str, Any] = {
        "item_id": str(item["id"]),
        "title": item.get("title", ""),
        "vulnerability_class": item.get("class"),
        "class": item.get("class"),
        "mapping_status": strategy_part["mapping_status"],
        "required_capabilities": strategy_part["required_capabilities"],
        "preconditions": strategy_part["preconditions"],
        "identities_used": strategy_part["identities_used"],
        "required_evidence": list(item.get("required_evidence") or []),
        "strategy_id": strategy_part["strategy_id"],
        "tool_or_flow_ids": strategy_part["tool_or_flow_ids"],
        "endpoint_hints": strategy_part["endpoint_hints"],
        "approval_requirements": strategy_part["approval_requirements"],
        "selected_for_investigation": bool(selected),
        "execution_status": _execution_status(executed, blocked),
        "evidence_status": _evidence_status(evidence_hashes),
        "verification_status": _verification_status(result) if result else "not_executed",
        "verifier_result": str(result.get("verifier_result") or "not_executed"),
        "negative_control_status": str(
            result.get("negative_control_status") or "not_executed"
        ),
        "coverage_status": str(result.get("coverage_status") or "not_executed"),
        "scope_decision": str(
            result.get("scope_decision") or record.get("scope_decision") or ""
        ),
        "requests_made": int(result.get("requests_made") or 0),
        "duration_seconds": round(float(result.get("duration_seconds") or 0.0), 3),
        "reason": str(reason or result.get("reason") or ""),
        "finding_ids": finding_ids,
        "evidence_hashes": evidence_hashes,
    }
    if skip_reason_code:
        payload["skip_reason_code"] = skip_reason_code
    if extra:
        payload.update(extra)
    return payload


def _baseline_comparison(
    baseline_path: Path | None,
    *,
    verified_items: list[str],
    metrics: dict[str, Any],
) -> dict[str, Any]:
    if baseline_path is None or not baseline_path.is_file():
        return {"available": False, "reason": "baseline JSON not found"}
    try:
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"available": False, "reason": f"baseline unreadable: {exc}"}
    base_metrics = baseline.get("metrics") or {}
    base_verified = list(base_metrics.get("verified_items") or [])
    base_counts = (base_metrics.get("counts") or {}).get("coverage_status") or {}
    base_requests = int(base_metrics.get("total_requests_made") or 0)
    base_wall = float(base_metrics.get("wall_clock_seconds") or 0.0)
    current_requests = int(metrics.get("total_requests_made") or 0)
    current_wall = float(metrics.get("wall_clock_seconds") or 0.0)
    return {
        "available": True,
        "baseline_path": str(baseline_path),
        "baseline_generated_at": baseline.get("generated_at"),
        "baseline_engagement_id": baseline.get("engagement_id"),
        "baseline_verified_count": len(base_verified),
        "baseline_not_executed_count": len(
            base_metrics.get("not_executed_items") or []
        ),
        "baseline_total_requests_made": base_requests,
        "baseline_wall_clock_seconds": base_wall,
        "baseline_counts": base_counts,
        "verified_delta": len(verified_items) - len(base_verified),
        "newly_verified_items": sorted(set(verified_items) - set(base_verified)),
        "regressed_items": sorted(set(base_verified) - set(verified_items)),
        "requests_delta": current_requests - base_requests,
        "requests_ratio": round(current_requests / base_requests, 3)
        if base_requests
        else None,
        "wall_clock_delta_seconds": round(current_wall - base_wall, 3),
        "wall_clock_ratio": round(current_wall / base_wall, 3) if base_wall else None,
    }


def _summary_metrics(summary: dict[str, Any], items: list[dict[str, Any]], wall_clock: float) -> dict[str, Any]:
    verified_items = [
        row["item_id"]
        for row in summary["items"]
        if row.get("coverage_status") == "verified"
    ]
    by_status: dict[str, list[str]] = {}
    for row in summary["items"]:
        by_status.setdefault(str(row.get("coverage_status")), []).append(row["item_id"])
    investigation_requests = sum(int(item["requests_made"]) for item in items)
    return {
        "wall_clock_seconds": round(wall_clock, 3),
        "total_requests_made": investigation_requests,
        "investigation_requests_made": investigation_requests,
        "rate_limit_incidents": 0,
        "verified_count": len(verified_items),
        "verified_items": verified_items,
        "detected_unverified_items": by_status.get("detected_unverified", []),
        "missed_items": by_status.get("missed", []),
        "not_executed_items": by_status.get("not_executed", []),
        "not_assessable_items": by_status.get("not_assessable", []),
        "inconclusive_items": by_status.get("inconclusive", []),
        "counts": summary["counts"],
        "selected_count": sum(1 for item in items if item["selected_for_investigation"]),
        "executed_count": sum(1 for item in items if item["execution_status"] == "executed"),
        "negative_controls_passed": sum(
            1 for item in items if item["negative_control_status"] == "passed"
        ),
    }


def _matrix_for(
    *,
    target: str,
    checklist_path: Path,
    records: list[dict[str, Any]],
    engagement_id: str,
    data_dir: Path,
    matrix_path: Path | None,
) -> dict[str, Any]:
    return regression_matrix.run_regression(
        target,
        checklist_path=checklist_path,
        records=records,
        engagement_id=engagement_id,
        data_dir=data_dir,
        matrix_path=matrix_path,
    )


def _write_outputs(
    *,
    document: dict[str, Any],
    out_path: Path,
    markdown_path: Path | None,
) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(document, indent=2, sort_keys=True, default=str) + "\n",
        encoding="utf-8",
    )
    if markdown_path is not None:
        markdown_path.parent.mkdir(parents=True, exist_ok=True)
        markdown_path.write_text(render_report(document), encoding="utf-8")


def _base_document(
    *,
    mode: str,
    target: str,
    engagement_id: str,
    checklist: dict[str, Any],
    resolved_checklist: Path,
    data_dir: Path,
    operator: str | None,
    flags: dict[str, bool],
    baseline_path: Path | None,
) -> dict[str, Any]:
    return {
        "programme": PROGRAMME,
        "mode": mode,
        "generated_at": _now_iso(),
        "target": target,
        "engagement_id": engagement_id,
        "checklist": {
            "path": str(resolved_checklist),
            "schema_version": checklist["schema_version"],
            "sha256": _sha256_file(resolved_checklist),
            "item_count": len(checklist["items"]),
        },
        "feature_flags": flags,
        "operator_approval": operator or "",
        "lab": {
            "loopback_enforced": True,
            "local_only": True,
            "data_dir": str(data_dir),
        },
        "design": {
            "mode": mode,
            "checklist_immutable": True,
            "baseline_path": str(baseline_path) if baseline_path else "",
        },
    }


def run_deterministic_benchmark(
    *,
    target: str,
    engagement_id: str,
    checklist_path: Path,
    operator: str | None,
    identities: dict[str, Any],
    data_dir: Path,
    out_path: Path,
    markdown_path: Path | None,
    lab_reset_path: str | None = DEFAULT_RESET_PATH,
    source_repo: str | None = None,
    source_allowed_roots: list[str] | None = None,
    baseline_path: Path | None = None,
) -> dict[str, Any]:
    require_loopback_target(target)
    if not operator:
        raise ValueError(
            "--operator is required for deterministic Mode A: state-changing flows "
            "need explicit approval"
        )
    checklist, resolved_checklist = regression_matrix.load_checklist(checklist_path)
    _require_fresh_data_dir(data_dir)
    _prepare_environment(target, data_dir)
    flags = _feature_flags()

    identities_file = identities
    guard = build_guard(engagement_id=engagement_id, allowed_targets=[target])
    ctx = InvestigationContext(
        target=target,
        engagement_id=engagement_id,
        operator=operator,
        guard=guard,
        identities=identities_file,
        source_repo=str(Path(source_repo).resolve()) if source_repo else None,
        source_allowed_roots=[
            str(Path(root).resolve()) for root in (source_allowed_roots or [])
        ],
        data_dir=data_dir,
    )
    executor = InvestigationExecutor(ctx)
    items: list[dict[str, Any]] = []
    records: list[dict[str, Any]] = []
    reset_requests = 0
    resets: list[dict[str, Any]] = []
    start_clock = time.monotonic()

    for item in checklist["items"]:
        item_id = str(item["id"])
        strategy = get_strategy(item_id)
        if strategy is None:
            items.append(
                _item_payload(
                    item=item,
                    strategy=None,
                    selected=False,
                    result=None,
                    reason="no investigation strategy is registered for this checklist item",
                )
            )
            continue
        reset_info: dict[str, Any] = {"status": "disabled"}
        if lab_reset_path:
            ctx._strategy_limit = None
            before_requests = ctx.request_count
            reset_info = reset_lab(ctx, path=lab_reset_path)
            reset_requests += max(0, ctx.request_count - before_requests)
            reset_info["path"] = lab_reset_path
            resets.append({"item_id": item_id, **reset_info})
        result = executor.execute(strategy)
        records.append(
            {
                **dict(result.get("record") or {}),
                "engagement_id": engagement_id,
                "item_id": item_id,
            }
        )
        reason = str(result.get("reason") or "")
        if reset_info.get("status") not in {"reset", "disabled"}:
            reason = f"{reason} [lab reset: {reset_info.get('status')}]".strip()
        items.append(
            _item_payload(
                item=item,
                strategy=strategy,
                selected=True,
                result=result,
                reason=reason,
                extra={"lab_reset_status": reset_info.get("status")},
            )
        )

    wall_clock = time.monotonic() - start_clock
    summary = _matrix_for(
        target=target,
        checklist_path=resolved_checklist,
        records=records,
        engagement_id=engagement_id,
        data_dir=data_dir,
        matrix_path=out_path.with_suffix(".matrix.md")
        if markdown_path is None
        else None,
    )
    metrics = _summary_metrics(summary, items, wall_clock)
    metrics["total_requests_made"] = (
        metrics["investigation_requests_made"] + reset_requests
    )
    metrics["lab_reset_requests_made"] = reset_requests
    metrics["lab_resets"] = len([row for row in resets if row.get("status") == "reset"])
    metrics["lab_reset_failures"] = len(
        [row for row in resets if row.get("status") not in {"reset", "disabled"}]
    )
    document = _base_document(
        mode="deterministic",
        target=target,
        engagement_id=engagement_id,
        checklist=checklist,
        resolved_checklist=resolved_checklist,
        data_dir=data_dir,
        operator=operator,
        flags=flags,
        baseline_path=baseline_path,
    )
    document.update(
        {
            "lab": {
                **document["lab"],
                "reset_path": lab_reset_path or "",
                "resets": resets,
            },
            "metrics": metrics,
            "items": items,
            "matrix": summary,
            "baseline_comparison": _baseline_comparison(
                baseline_path,
                verified_items=metrics["verified_items"],
                metrics=metrics,
            ),
        }
    )
    _write_outputs(document=document, out_path=out_path, markdown_path=markdown_path)
    return document


def _find_plan(data_dir: Path) -> tuple[Path, str]:
    plans = sorted(
        (data_dir / "engagements").glob("*/coverage-plan.json"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    if not plans:
        raise RuntimeError(
            f"no coverage-plan.json was written under {data_dir / 'engagements'}"
        )
    plan_path = plans[0]
    return plan_path, plan_path.parent.name


def _read_history(data_dir: Path, engagement_id: str) -> dict[str, Any]:
    path = data_dir / "engagements" / engagement_id / "business-flow-history.json"
    if not path.is_file():
        return {"path": str(path), "present": False, "entries": 0, "by_status": {}}
    try:
        entries = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "path": str(path),
            "present": True,
            "entries": 0,
            "by_status": {},
            "error": str(exc),
        }
    if not isinstance(entries, list):
        entries = []
    statuses = Counter(str(entry.get("status") or "unknown") for entry in entries if isinstance(entry, dict))
    return {
        "path": str(path),
        "present": True,
        "entries": len(entries),
        "by_status": dict(statuses),
    }


def run_autonomous_benchmark(
    *,
    target: str,
    engagement_label: str,
    checklist_path: Path,
    operator: str | None,
    identities_path: Path | None,
    data_dir: Path,
    out_path: Path,
    markdown_path: Path | None,
    source_repo: str | None = None,
    source_allowed_roots: list[str] | None = None,
    baseline_path: Path | None = None,
    max_strategies: int = 64,
    request_budget: int = 1200,
    assess_timeout: int = 900,
) -> dict[str, Any]:
    require_loopback_target(target)
    checklist, resolved_checklist = regression_matrix.load_checklist(checklist_path)
    _require_fresh_data_dir(data_dir)
    env = os.environ.copy()
    env.update(_prepare_environment(target, data_dir))
    assess_output = out_path.with_suffix(".assess-output.json")
    assess_log = out_path.with_suffix(".assess.log")
    db_path = data_dir / "assessments.db"
    command = [
        sys.executable,
        "-m",
        "cli.main",
        "assess",
        target,
        "--local",
        "--db",
        str(db_path),
        "--output",
        str(assess_output),
        "--aggressiveness",
        "light",
        "--coverage-max-strategies",
        str(max_strategies),
        "--coverage-request-budget",
        str(request_budget),
        "--coverage-reset-lab",
    ]
    if operator:
        command += ["--operator", operator]
    if identities_path:
        command += ["--identities-json", str(identities_path)]
    if source_repo:
        command += ["--source-repo", str(Path(source_repo).resolve())]
    for root in source_allowed_roots or []:
        command += ["--source-allowed-root", str(Path(root).resolve())]

    started = time.monotonic()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with assess_log.open("w", encoding="utf-8") as log_handle:
        try:
            completed = subprocess.run(
                command,
                cwd=str(_WORKERS_DIR),
                env=env,
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                timeout=assess_timeout,
                check=False,
            )
            assess_exit_code = completed.returncode
            timed_out = False
        except subprocess.TimeoutExpired:
            assess_exit_code = -1
            timed_out = True
    wall_clock = time.monotonic() - started
    plan_path, child_engagement = _find_plan(data_dir)
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    engagement_id = str(plan.get("engagement_id") or child_engagement)
    history = _read_history(data_dir, engagement_id)
    flags = _feature_flags()

    decision = plan.get("decision") or {}
    selected_ids = [str(item) for item in (decision.get("selected") or [])]
    selected_set = set(selected_ids)
    skipped_map = {
        str(entry.get("item_id")): entry
        for entry in (decision.get("skipped") or [])
        if isinstance(entry, dict)
    }
    results_map = {
        str(entry.get("item_id")): entry
        for entry in (plan.get("results") or [])
        if isinstance(entry, dict)
    }
    items: list[dict[str, Any]] = []
    records: list[dict[str, Any]] = []
    for item in checklist["items"]:
        item_id = str(item["id"])
        strategy = get_strategy(item_id)
        result = results_map.get(item_id)
        skipped = skipped_map.get(item_id)
        if item_id in selected_set and result is not None:
            record = result.get("record")
            if isinstance(record, dict) and record:
                records.append(
                    {**record, "engagement_id": engagement_id, "item_id": item_id}
                )
            items.append(
                _item_payload(
                    item=item,
                    strategy=strategy,
                    selected=True,
                    result=result,
                    reason=str(result.get("reason") or ""),
                    extra={"planner_status": "selected"},
                )
            )
        elif item_id in selected_set:
            items.append(
                _item_payload(
                    item=item,
                    strategy=strategy,
                    selected=True,
                    result=None,
                    reason="selected by planner but no execution result was persisted",
                    extra={"planner_status": "selected_missing_result"},
                )
            )
        else:
            skip_code = str((skipped or {}).get("reason_code") or "")
            skip_reason = str((skipped or {}).get("reason") or "")
            if not skip_code and not skip_reason:
                skip_code = "not_selected"
                skip_reason = "not selected by the autonomous planner"
            items.append(
                _item_payload(
                    item=item,
                    strategy=strategy,
                    selected=False,
                    result=None,
                    reason=skip_reason,
                    skip_reason_code=skip_code,
                    extra={
                        "planner_status": "skipped",
                        "matched_endpoints": list(
                            (skipped or {}).get("matched_endpoints") or []
                        ),
                    },
                )
            )

    summary = _matrix_for(
        target=target,
        checklist_path=resolved_checklist,
        records=records,
        engagement_id=engagement_id,
        data_dir=data_dir,
        matrix_path=out_path.with_suffix(".matrix.md")
        if markdown_path is None
        else None,
    )
    metrics = _summary_metrics(summary, items, wall_clock)
    lab_reset = decision.get("lab_reset") or {}
    reset_requests = int(lab_reset.get("requests_made") or 0)
    metrics["lab_reset_requests_made"] = reset_requests
    metrics["lab_resets"] = int(lab_reset.get("resets") or 0)
    metrics["lab_reset_failures"] = int(lab_reset.get("failures") or 0)
    metrics["total_requests_made"] = (
        metrics["investigation_requests_made"] + reset_requests
    )
    metrics["assess_exit_code"] = assess_exit_code
    metrics["assess_timed_out"] = timed_out
    metrics["planner_selected_count"] = len(selected_ids)
    metrics["planner_skipped_count"] = len(skipped_map)
    metrics["rate_limit_events"] = len(
        [event for event in (decision.get("backpressure") or {}).items() if event]
    )
    document = _base_document(
        mode="autonomous",
        target=target,
        engagement_id=engagement_id,
        checklist=checklist,
        resolved_checklist=resolved_checklist,
        data_dir=data_dir,
        operator=operator,
        flags=flags,
        baseline_path=baseline_path,
    )
    document.update(
        {
            "benchmark_run_label": engagement_label,
            "lab": {
                **document["lab"],
                "assess_command": command,
                "assess_log": str(assess_log),
                "assess_output": str(assess_output),
            },
            "autonomous": {
                "planner": "coverage_planning.investigate_coverage_strategies",
                "subprocess_outer_cli": "python3 -m cli.main assess",
                "coverage_plan_path": str(plan_path),
                "coverage_plan_sha256": _sha256_file(plan_path),
                "selected": selected_ids,
                "selected_count": len(selected_ids),
                "skipped_count": len(skipped_map),
                "observed_paths": list(decision.get("observed_paths") or []),
                "openapi": decision.get("openapi") or {},
                "reason": str(decision.get("reason") or ""),
                "run_budget": decision.get("run_budget") or {
                    "max_strategies": max_strategies,
                    "max_requests": request_budget,
                },
                "lab_reset": lab_reset,
                "history": history,
                "max_strategies": max_strategies,
                "request_budget": request_budget,
            },
            "metrics": metrics,
            "items": items,
            "matrix": summary,
            "baseline_comparison": _baseline_comparison(
                baseline_path,
                verified_items=metrics["verified_items"],
                metrics=metrics,
            ),
        }
    )
    _write_outputs(document=document, out_path=out_path, markdown_path=markdown_path)
    return document


def render_report(document: dict[str, Any]) -> str:
    metrics = document["metrics"]
    flags = document.get("feature_flags") or {}
    comparison = document.get("baseline_comparison") or {}
    lines = [
        f"# VulnBank 51-item coverage benchmark — {document['mode']} mode",
        "",
        f"- Target: `{document['target']}` (loopback local lab enforced)",
        f"- Engagement: `{document['engagement_id']}`",
        f"- Checklist: `{document['checklist']['path']}` "
        f"({document['checklist']['item_count']} items, sha256 "
        f"`{document['checklist']['sha256'][:16]}…`)",
        f"- Operator approval: `{document.get('operator_approval') or 'none'}`",
        f"- Generated: {document['generated_at']}",
        f"- Data directory: `{document['lab'].get('data_dir', '')}`",
        f"- Feature flags: {json.dumps(flags, sort_keys=True)}",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Verified items | {metrics['verified_count']} / 51 |",
        f"| Selected for investigation | {metrics['selected_count']} |",
        f"| Executed | {metrics['executed_count']} |",
        f"| Negative controls passed | {metrics['negative_controls_passed']} |",
        f"| Missed | {len(metrics['missed_items'])} |",
        f"| Inconclusive | {len(metrics['inconclusive_items'])} |",
        f"| Not executed | {len(metrics['not_executed_items'])} |",
        f"| Not assessable | {len(metrics['not_assessable_items'])} |",
        f"| Requests made | {metrics['total_requests_made']} |",
        f"| Wall-clock seconds | {metrics['wall_clock_seconds']} |",
    ]
    if document["mode"] == "autonomous":
        autonomous = document.get("autonomous") or {}
        lines.extend(
            [
                f"| Planner selected | {autonomous.get('selected_count', 0)} |",
                f"| Planner skipped | {autonomous.get('skipped_count', 0)} |",
                f"| Outer assess exit code | {metrics.get('assess_exit_code')} |",
                f"| Outer assess timed out | {metrics.get('assess_timed_out')} |",
                f"| History entries | {(autonomous.get('history') or {}).get('entries', 0)} |",
            ]
        )
    if comparison.get("available"):
        lines.extend(
            [
                "",
                "## Baseline comparison",
                "",
                f"- Baseline: `{comparison['baseline_path']}`",
                f"- Verified: {comparison['baseline_verified_count']} → "
                f"{metrics['verified_count']} (delta "
                f"{comparison['verified_delta']:+d})",
                f"- Newly verified: {len(comparison['newly_verified_items'])} item(s)",
                f"- Regressed: {', '.join(comparison['regressed_items']) or 'none'}",
                f"- Requests: {comparison['baseline_total_requests_made']} → "
                f"{metrics['total_requests_made']} "
                f"(ratio {comparison['requests_ratio']})",
                f"- Wall-clock seconds: {comparison['baseline_wall_clock_seconds']} → "
                f"{metrics['wall_clock_seconds']} "
                f"(ratio {comparison['wall_clock_ratio']})",
            ]
        )
    lines.extend(
        [
            "",
            "## Matrix counts",
            "",
            "| Outcome | Count |",
            "|---|---:|",
        ]
    )
    for outcome, count in metrics["counts"]["matrix"].items():
        lines.append(f"| {outcome} | {count} |")
    lines.extend(
        [
            "",
            "## Per-item results",
            "",
            "| Item | Class | Mapping | Selected | Execution | Evidence | Verification | Negative control | Reqs | Reason |",
            "|---|---|---|---|---|---|---|---|---:|---|",
        ]
    )
    for item in document["items"]:
        reason = str(item.get("reason") or "").replace("|", "\\|").replace("\n", " ")[:120]
        lines.append(
            "| {id} | {cls} | {mapping} | {selected} | {execution} | {evidence} | "
            "{verification} | {negative} | {requests} | {reason} |".format(
                id=item["item_id"],
                cls=item["vulnerability_class"],
                mapping=item["mapping_status"],
                selected="yes" if item["selected_for_investigation"] else "no",
                execution=item["execution_status"],
                evidence=item["evidence_status"],
                verification=item["verification_status"],
                negative=item["negative_control_status"],
                requests=item["requests_made"],
                reason=reason,
            )
        )
    lines.append("")
    return "\n".join(lines)


def _resolve_path(value: str | None) -> Path | None:
    if not value:
        return None
    return Path(value).expanduser().resolve()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode",
        choices=("deterministic", "autonomous"),
        default="deterministic",
        help="deterministic = Mode A forced 51 registry run; autonomous = Mode B outer argus assess",
    )
    parser.add_argument("--target", required=True)
    parser.add_argument("--engagement-id", required=True)
    parser.add_argument("--checklist", default=str(DEFAULT_CHECKLIST))
    parser.add_argument("--operator", default=None, help="operator approving lab actions")
    parser.add_argument("--identities-json", default=str(DEFAULT_IDENTITIES))
    parser.add_argument("--data-dir", required=True, help="fresh empty run data directory")
    parser.add_argument("--out", required=True, help="benchmark JSON output path")
    parser.add_argument("--markdown", default=None, help="optional markdown output path")
    parser.add_argument("--source-repo", default=str(DEFAULT_SOURCE_REPO))
    parser.add_argument(
        "--source-allowed-root",
        action="append",
        default=None,
        help="allowed source root (repeatable; default test fixture root)",
    )
    parser.add_argument(
        "--lab-reset-path",
        default=DEFAULT_RESET_PATH,
        help="POST reset path used before each deterministic item; empty disables resets",
    )
    parser.add_argument(
        "--max-strategies",
        type=int,
        default=64,
        help="autonomous mode planner per-run strategy cap (normal default in CLI is 3)",
    )
    parser.add_argument(
        "--request-budget",
        type=int,
        default=1200,
        help="autonomous mode planner per-run request budget (normal default in CLI is 120)",
    )
    parser.add_argument("--assess-timeout", type=int, default=900)
    parser.add_argument(
        "--baseline-json",
        default=str(DEFAULT_BASELINE),
        help="baseline benchmark JSON for comparison (read-only)",
    )
    args = parser.parse_args(argv)

    target = args.target
    require_loopback_target(target)
    out_path = Path(args.out).resolve()
    markdown_path = Path(args.markdown).resolve() if args.markdown else None
    data_dir = Path(args.data_dir).resolve()
    checklist_path = Path(args.checklist).resolve()
    baseline_path = _resolve_path(args.baseline_json)
    identities_path = _resolve_path(args.identities_json)
    identities = _load_identities(identities_path)
    source_repo = args.source_repo
    source_roots = args.source_allowed_root or (
        [str(DEFAULT_SOURCE_ROOT)] if source_repo else []
    )

    if args.mode == "deterministic":
        document = run_deterministic_benchmark(
            target=target,
            engagement_id=args.engagement_id,
            checklist_path=checklist_path,
            operator=args.operator,
            identities=identities,
            data_dir=data_dir,
            out_path=out_path,
            markdown_path=markdown_path,
            lab_reset_path=args.lab_reset_path or None,
            source_repo=source_repo,
            source_allowed_roots=source_roots,
            baseline_path=baseline_path,
        )
    else:
        document = run_autonomous_benchmark(
            target=target,
            engagement_label=args.engagement_id,
            checklist_path=checklist_path,
            operator=args.operator,
            identities_path=identities_path,
            data_dir=data_dir,
            out_path=out_path,
            markdown_path=markdown_path,
            source_repo=source_repo,
            source_allowed_roots=source_roots,
            baseline_path=baseline_path,
            max_strategies=args.max_strategies,
            request_budget=args.request_budget,
            assess_timeout=args.assess_timeout,
        )
    print(
        json.dumps(
            {
                "mode": document["mode"],
                "target": document["target"],
                "engagement_id": document["engagement_id"],
                "counts": document["metrics"]["counts"],
                "verified": document["metrics"]["verified_count"],
                "selected": document["metrics"]["selected_count"],
                "executed": document["metrics"]["executed_count"],
                "negative_controls_passed": document["metrics"]["negative_controls_passed"],
                "requests_made": document["metrics"]["total_requests_made"],
                "wall_clock_seconds": document["metrics"]["wall_clock_seconds"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
