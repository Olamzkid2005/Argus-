"""Planner integration for cross-class coverage investigation strategies.

This extends the existing business-flow planner integration without replacing
it. During a normal assessment the planner:

1. refreshes the engagement's application behaviour model from recon,
   object-map, findings and any observed OpenAPI document (fetched once
   through the scope guard and shared target governor);
2. matches registry strategies to endpoints actually present in the model and
   checks required identities, approval state, SPEC experience, target
   backpressure, remaining budget and shared hypothesis history;
3. records a decision with a reason for every selected or skipped strategy;
4. executes the selected strategies through the governed
   ``InvestigationExecutor`` (existing flow DSL / existing verifiers);
5. records outcomes in the existing shared ``business-flow-history.json``
   hypothesis history so later waves do not repeat the same objective without
   materially new evidence.

Nothing here hardcodes the 51-item checklist into an ordinary assessment: an
item is selectable only when its declared endpoint hints are observed in the
application model, its identities exist and its approval precondition is
satisfied. Deterministic 51-item regression coverage lives in the benchmark
runner, which drives the same registry and executor explicitly.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from orchestrator_pkg.planning.business_flow_planning import (
    load_flow_history,
    record_flow_history,
)
from security_verification.application_model import (
    ApplicationModel,
    build_application_model,
    engagement_dir,
)
from security_verification.investigation_executor import (
    InvestigationContext,
    InvestigationExecutor,
    reset_lab,
)
from security_verification.investigation_registry import (
    InvestigationStrategy,
    all_strategies,
)

ENGINE_NAME = "coverage_strategy"
OPENAPI_PATHS = ("/openapi.json", "/swagger.json", "/api-docs")
DEFAULT_MAX_STRATEGIES = 3
DEFAULT_REQUEST_BUDGET = 120
_COMPLETED_STATUSES = frozenset({"verified", "missed", "no_violation", "rejected"})
_SKIPPED_REASON_CODES = (
    "no_observed_endpoint",
    "missing_identity",
    "approval_unavailable",
    "already_investigated_same_evidence",
    "target_backpressure",
    "run_budget",
    "spec_experience_unavailable",
)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _norm_path(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        text = urlsplit(text).path or "/"
    text = text.split("?", 1)[0].strip()
    text = re.sub(r"\{[^}]+\}", "*", text)
    text = re.sub(r"<[^>]+>", "*", text)
    text = re.sub(r"/(?:\d+)(?=/|$)", "/*", text)
    text = re.sub(r"/(?:alice|bob|admin)(?=/|$)", "/*", text)
    return text.rstrip("/") or "/"


def _observed_paths(model: ApplicationModel) -> set[str]:
    paths: set[str] = set()
    for operation in model.operations.values():
        normalized = _norm_path(operation.path or operation.endpoint)
        if normalized:
            paths.add(normalized)
    return paths


def _hint_matches(hint: str, observed: set[str]) -> bool:
    normalized = _norm_path(hint)
    if not normalized:
        return False
    if normalized in observed:
        return True
    # A trailing wildcard declaration also matches concrete observed paths.
    prefix = normalized.rstrip("/*")
    if prefix and normalized.endswith("/*"):
        return any(item.startswith(prefix + "/") for item in observed)
    return False


def _discover_openapi(
    target: str, guard: Any, engagement_id: str, emit: Any
) -> dict[str, Any]:
    """Fetch an OpenAPI declaration once through scope + governor."""
    import requests

    from runtime.rate_limiter import PER_HOST_LIMITER, extract_host

    base = target.rstrip("/")
    attempts: list[dict[str, Any]] = []
    for path in OPENAPI_PATHS:
        url = base + path
        try:
            guard.authorize(url)
        except Exception as exc:  # noqa: BLE001 - out-of-scope candidate is recorded
            attempts.append(
                {"path": path, "status": "blocked", "reason": type(exc).__name__}
            )
            continue
        host = extract_host(url)
        route = path
        try:
            if host:
                PER_HOST_LIMITER.acquire(host, route=route)
            response = requests.get(
                url, timeout=5, allow_redirects=False, headers={"Accept": "application/json"}
            )
            retry_after = None
            header = response.headers.get("Retry-After") if response.headers else None
            if header:
                try:
                    retry_after = float(str(header).strip())
                except (TypeError, ValueError):
                    retry_after = None
            if host:
                PER_HOST_LIMITER.classify_response(
                    host,
                    status_code=response.status_code,
                    route=route,
                    retry_after=retry_after,
                    engagement_id=engagement_id,
                )
        except Exception as exc:  # noqa: BLE001 - discovery is non-fatal
            attempts.append(
                {"path": path, "status": "error", "reason": f"{type(exc).__name__}: {exc}"[:200]}
            )
            continue
        status = int(getattr(response, "status_code", 0) or 0)
        if status == 200:
            try:
                spec = response.json()
            except Exception:  # noqa: BLE001
                spec = None
            if isinstance(spec, dict) and isinstance(spec.get("paths"), dict):
                attempts.append(
                    {"path": path, "status": "observed", "status_code": status, "paths": len(spec["paths"])}
                )
                return {
                    "status": "observed",
                    "url": url,
                    "path": path,
                    "spec": spec,
                    "attempts": attempts,
                }
            attempts.append({"path": path, "status": "not_openapi", "status_code": status})
        else:
            attempts.append({"path": path, "status": "not_found_or_denied", "status_code": status})
    return {"status": "unavailable", "url": "", "path": "", "spec": None, "attempts": attempts}


def _spec_signal(objective: str, engagement_id: str) -> dict[str, Any]:
    """Consult the existing SPEC service for relevant verified experience."""
    try:
        from spec.service import get_spec_service, spec_enabled

        if not spec_enabled():
            return {"checked": False, "applicable": 0, "reason": "SPEC disabled"}
        result = get_spec_service().recall_for_objective(
            objective,
            engagement_id=engagement_id,
            limit=1,
        )
        return {
            "checked": True,
            "applicable": len(result.applicable),
            "reason": str(result.reason or "")[:200],
            "experience_ids": [
                str(match.record.experience_id if hasattr(match, "record") else "")
                for match in result.applicable[:3]
            ],
        }
    except Exception as exc:  # noqa: BLE001 - SPEC is advisory here
        return {"checked": False, "applicable": 0, "reason": type(exc).__name__}


def _identities_available(
    strategy: InvestigationStrategy,
    identity_headers: dict[str, Any],
    source_repo: str | None,
) -> tuple[bool, list[str]]:
    missing: list[str] = []
    for role in strategy.required_identities:
        if role == "source-repository":
            if not source_repo:
                missing.append(role)
            continue
        if role not in identity_headers:
            missing.append(role)
    return not missing, missing


def evidence_signature(
    strategy: InvestigationStrategy,
    observed_paths: set[str],
    model: ApplicationModel,
    identities: dict[str, Any],
    operator: str | None,
    source_repo: str | None,
) -> str:
    matched = sorted(
        hint
        for hint in strategy.endpoint_hints
        if any(_hint_matches(hint, {path}) for path in observed_paths)
    )
    identity_state = {
        role: (role in identities) or (role == "source-repository" and bool(source_repo))
        for role in strategy.required_identities
    }
    payload = {
        "item_id": strategy.item_id,
        "contract": strategy.verification_contract,
        "verifier_id": strategy.verifier_id,
        "matched_endpoints": matched,
        "model_operation_count": len(model.operations),
        "model_resource_count": len(model.resources),
        "identities": identity_state,
        "approval": bool(operator) or strategy.approval_requirements == "none",
        "source_repo": bool(source_repo) if strategy.approval_requirements == "source_authorization" else False,
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:16]


def _history_index(engagement_id: str) -> dict[str, list[dict[str, Any]]]:
    index: dict[str, list[dict[str, Any]]] = {}
    for entry in load_flow_history(engagement_id):
        key = str(entry.get("objective_key") or "")
        if key.startswith("strategy:"):
            index.setdefault(key, []).append(entry)
    return index


def _backpressure_active(target: str) -> dict[str, Any]:
    try:
        from runtime.rate_limiter import PER_HOST_LIMITER, extract_host

        host = extract_host(target)
        wait = float(PER_HOST_LIMITER.wait_seconds(host)) if host else 0.0
        return {"host": host or "", "wait_seconds": round(wait, 3), "active": wait > 0.5}
    except Exception:  # noqa: BLE001 - missing governor state is not backpressure
        return {"host": "", "wait_seconds": 0.0, "active": False}


def _notify_skipped(emit: Any, skipped: list[dict[str, Any]]) -> None:
    for item in skipped[:60]:
        emit(
            "strategy_skipped",
            engine=ENGINE_NAME,
            item_id=item.get("item_id", ""),
            strategy_id=item.get("strategy_id", ""),
            reason_code=item.get("reason_code", ""),
            reason=item.get("reason", ""),
        )




def _write_plan_artifact(engagement_id: str, document: dict[str, Any]) -> str:
    """Persist the planner decision and results beside the application model."""
    try:
        directory = engagement_dir(engagement_id)
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / "coverage-plan.json"
        path.write_text(
            json.dumps(
                {"engagement_id": engagement_id, "generated_at": _now_iso(), **document},
                indent=2,
                sort_keys=True,
                default=str,
            ),
            encoding="utf-8",
        )
        return str(path)
    except Exception:  # noqa: BLE001 - artifact write is reported by the path
        return ""

def investigate_coverage_strategies(
    *,
    engagement_id: str,
    target: str,
    recon: dict[str, Any] | None = None,
    findings: list[dict[str, Any]] | None = None,
    object_map: Any = None,
    guard: Any = None,
    telemetry: Any = None,
    operator: str | None = None,
    identity_headers: dict[str, Any] | None = None,
    source_repo: str | None = None,
    source_allowed_roots: list[str] | None = None,
    max_strategies: int = DEFAULT_MAX_STRATEGIES,
    max_requests: int = DEFAULT_REQUEST_BUDGET,
    data_dir: Any = None,
    intelligence: Any = None,
    reset_lab_between_items: bool = False,
    lab_reset_path: str = "/api/reset",
    finding_repo: Any = None,
) -> dict[str, Any]:
    """Plan and execute a bounded set of observed, authorized strategies."""

    def emit(event: str, **fields: Any) -> None:
        if telemetry is None:
            return
        try:
            telemetry.record(event, **fields)
        except Exception:  # noqa: BLE001 - telemetry is never fatal
            pass

    if guard is None:
        return {
            "decision": {
                "engine": ENGINE_NAME,
                "selected": [],
                "skipped": [],
                "reason": "no scope guard available; nothing planned",
            },
            "findings": [],
            "strategies": [],
            "model_summary": {},
        }
    identity_headers = dict(identity_headers or {})

    # ── 1. Application model refresh + observed OpenAPI ──────────────────
    model = build_application_model(
        engagement_id,
        target,
        recon=recon,
        object_map=object_map,
        findings=findings,
    )
    openapi = _discover_openapi(target, guard, engagement_id, emit)
    if openapi.get("spec"):
        model.derive_from_openapi(openapi["spec"], source_url=openapi.get("url", ""))
    model_path = ""
    try:
        model_path = str(model.save())
    except Exception:  # noqa: BLE001 - persistence is reported by caller
        model_path = ""
    summary = model.planner_summary()
    emit(
        "application_model_updated",
        engine=ENGINE_NAME,
        sources=summary.get("sources", []),
        counts=summary.get("counts", {}),
        openapi_status=openapi.get("status"),
        openapi_path=openapi.get("path", ""),
        model_path=model_path,
    )
    emit(
        "coverage_openapi_discovered",
        engine=ENGINE_NAME,
        status=openapi.get("status"),
        url=openapi.get("url", ""),
        declared_paths=len((openapi.get("spec") or {}).get("paths") or {}),
        attempts=openapi.get("attempts", []),
    )

    observed = _observed_paths(model)
    history = _history_index(engagement_id)
    backpressure = _backpressure_active(target)
    strategies = all_strategies()
    spec_enabled_probe = _spec_signal("", engagement_id) if strategies else {"checked": False}

    eligible: list[tuple[tuple[Any, ...], InvestigationStrategy, dict[str, Any]]] = []
    skipped: list[dict[str, Any]] = []
    considered_entries: list[dict[str, Any]] = []

    def record_rejected(
        strategy: InvestigationStrategy,
        entry: dict[str, Any],
        signature: str,
        code: str,
        reason: str,
    ) -> None:
        key = f"strategy:{strategy.item_id}"
        history.setdefault(key, []).append(
            {
                "flow_id": strategy.strategy_id,
                "objective_id": strategy.coverage_objective or strategy.item_id,
                "objective_key": key,
                "evidence_signature": signature,
                "status": "rejected",
                "reason_code": code,
                "reason": reason,
            }
        )
        record_flow_history(
            engagement_id,
            {
                "flow_id": strategy.strategy_id,
                "objective_id": strategy.coverage_objective or strategy.item_id,
                "objective_key": key,
                "evidence_signature": signature,
                "status": "rejected",
                "reason_code": code,
                "reason": reason,
            },
        )

    for order, strategy in enumerate(strategies):
        matched = [
            hint
            for hint in strategy.endpoint_hints
            if _hint_matches(hint, observed)
        ]
        signature = evidence_signature(
            strategy, observed, model, identity_headers, operator, source_repo
        )
        entry: dict[str, Any] = {
            "item_id": strategy.item_id,
            "strategy_id": strategy.strategy_id,
            "class": strategy.vulnerability_class,
            "matched_endpoints": matched,
            "approval_requirements": strategy.approval_requirements,
            "observed_paths_count": len(observed),
            "evidence_signature": signature,
        }
        prior = history.get(f"strategy:{strategy.item_id}") or []
        duplicate = next(
            (
                item
                for item in reversed(prior)
                if str(item.get("evidence_signature") or "") == signature
                and str(item.get("status") or "").lower() in _COMPLETED_STATUSES
            ),
            None,
        )
        if duplicate is not None:
            reason = (
                f"objective already investigated with the same evidence signature "
                f"({signature}) and outcome '{duplicate.get('status')}'; "
                "not repeated without materially new evidence"
            )
            skipped.append(
                {
                    **entry,
                    "reason_code": "already_investigated_same_evidence",
                    "reason": reason,
                }
            )
            continue
        if (strategy.endpoint_hints and not matched) or (
            not strategy.endpoint_hints
            and strategy.approval_requirements != "source_authorization"
        ):
            reason = (
                "no observed application-model endpoint matches declared hints "
                + json.dumps(list(strategy.endpoint_hints), default=str)[:200]
                if strategy.endpoint_hints
                else "strategy declares no observable HTTP endpoint hints"
            )
            skipped.append({**entry, "reason_code": "no_observed_endpoint", "reason": reason})
            record_rejected(strategy, entry, signature, "no_observed_endpoint", reason)
            continue
        identities_ok, missing_roles = _identities_available(
            strategy, identity_headers, source_repo
        )
        if not identities_ok:
            reason = (
                "required identity/authorization unavailable: " + ", ".join(missing_roles)
            )
            skipped.append({**entry, "reason_code": "missing_identity", "reason": reason})
            record_rejected(strategy, entry, signature, "missing_identity", reason)
            continue
        approval_required = strategy.approval_requirements not in ("none", "source_authorization")
        if approval_required and not (operator or "").strip():
            reason = (
                f"approval requirement '{strategy.approval_requirements}' is not satisfied; "
                "no operator approval was supplied"
            )
            skipped.append({**entry, "reason_code": "approval_unavailable", "reason": reason})
            record_rejected(strategy, entry, signature, "approval_unavailable", reason)
            continue
        if backpressure.get("active"):
            reason = (
                f"target backpressure active on {backpressure.get('host')} "
                f"({backpressure.get('wait_seconds')}s pause); deferred"
            )
            skipped.append(
                {**entry, "reason_code": "target_backpressure", "reason": reason}
            )
            continue
        spec_signal = (
            _spec_signal(strategy.coverage_objective, engagement_id)
            if strategy.coverage_objective
            else {"checked": False, "applicable": 0}
        )
        entry["spec_experience"] = spec_signal
        approval_cost = 0 if strategy.approval_requirements in ("none", "source_authorization") else 1
        spec_rank = 0 if int(spec_signal.get("applicable") or 0) > 0 else 1
        requested_budget = int(strategy.request_budget or 0)
        eligible.append(
            ((spec_rank, approval_cost, order, requested_budget), strategy, entry)
        )
        considered_entries.append(entry)

    eligible.sort(key=lambda item: item[0])
    selected: list[InvestigationStrategy] = []
    selected_entries: list[dict[str, Any]] = []
    selected_budget = 0
    for _, strategy, entry in eligible:
        if len(selected) >= max(1, int(max_strategies or DEFAULT_MAX_STRATEGIES)):
            skipped.append(
                {
                    **entry,
                    "reason_code": "run_budget",
                    "reason": (
                        f"per-run strategy budget ({max_strategies}) reached; deferred"
                    ),
                }
            )
            continue
        cost = int(strategy.request_budget or 0)
        if selected and selected_budget + cost > int(max_requests or DEFAULT_REQUEST_BUDGET):
            skipped.append(
                {
                    **entry,
                    "reason_code": "run_budget",
                    "reason": (
                        f"remaining engagement request budget ({max_requests}) would be "
                        f"exceeded by {cost} requests; deferred"
                    ),
                }
            )
            continue
        selected.append(strategy)
        selected_entries.append(entry)
        selected_budget += cost

    reason = (
        f"application model has {len(observed)} observed path(s) and "
        f"{len(model.operations)} operation(s); selected {len(selected)} strategy(ies) "
        f"from {len(strategies)} registered: "
        + (", ".join(item.item_id for item in selected) or "none")
    )
    if openapi.get("status") != "observed":
        reason += f" (openapi {openapi.get('status')})"
    emit(
        "planner_decision",
        engine=ENGINE_NAME,
        considered=len(strategies),
        selected=[item.item_id for item in selected],
        reason=reason,
        skipped=[{k: item.get(k) for k in ("item_id", "reason_code", "reason")} for item in skipped[:12]],
        observed_paths=len(observed),
        model_counts=summary.get("counts", {}),
        openapi_status=openapi.get("status"),
        backpressure=backpressure,
        spec_experience_checked=bool(spec_enabled_probe.get("checked")),
        run_budget={"max_strategies": max_strategies, "max_requests": max_requests},
    )
    emit(
        "coverage_strategy_selected" if selected else "coverage_strategy_not_selected",
        engine=ENGINE_NAME,
        selected=[item.item_id for item in selected],
        skipped_count=len(skipped),
        reason=reason[:400],
    )
    _notify_skipped(emit, skipped)
    for entry in selected_entries:
        emit(
            "strategy_selected",
            engine=ENGINE_NAME,
            item_id=entry.get("item_id"),
            strategy_id=entry.get("strategy_id"),
            matched_endpoints=entry.get("matched_endpoints", []),
            evidence_signature=entry.get("evidence_signature", ""),
            spec_experience=entry.get("spec_experience", {}),
        )

    if not selected:
        decision_payload = {
            "engine": ENGINE_NAME,
            "considered": len(strategies),
            "selected": [],
            "selected_detail": [],
            "skipped": skipped,
            "reason": reason,
            "observed_paths": sorted(observed),
            "openapi": {k: v for k, v in openapi.items() if k != "spec"},
            "backpressure": backpressure,
            "spec_experience": spec_enabled_probe,
            "model_summary": summary,
        }
        _write_plan_artifact(
            engagement_id,
            {
                "decision": decision_payload,
                "results": [],
                "findings": [],
                "model_path": model_path,
            },
        )
        return {
            "decision": decision_payload,
            "findings": [],
            "strategies": [],
            "model_summary": summary,
            "model_path": model_path,
            "openapi": {k: v for k, v in openapi.items() if k != "spec"},
        }

    # ── 2. Governed execution through the registry executor ──────────────
    ctx = InvestigationContext(
        target=target,
        engagement_id=engagement_id,
        operator=operator,
        guard=guard,
        identities=identity_headers,
        source_repo=source_repo,
        source_allowed_roots=list(source_allowed_roots or []),
        data_dir=data_dir,
        finding_repo=finding_repo,
    )
    executor = InvestigationExecutor(ctx)
    executed: list[dict[str, Any]] = []
    emitted_findings: list[dict[str, Any]] = []
    reset_stats = {
        "enabled": bool(reset_lab_between_items),
        "path": lab_reset_path,
        "resets": 0,
        "failures": 0,
        "requests_made": 0,
    }
    for strategy in selected:
        if reset_lab_between_items:
            ctx._strategy_limit = None
            before_reset = ctx.request_count
            reset_info = reset_lab(ctx, path=lab_reset_path)
            reset_stats["requests_made"] += max(0, ctx.request_count - before_reset)
            if str(reset_info.get("status") or "") == "reset":
                reset_stats["resets"] += 1
            else:
                reset_stats["failures"] += 1
        result = executor.execute(strategy)
        executed.append(result)
        status_map = {
            "verified": "verified",
            "missed": "missed",
            "inconclusive": "inconclusive",
            "detected_unverified": "missed",
            "not_assessable": "rejected" if result.get("negative_control_status") == "failed" else "blocked",
        }
        history_status = status_map.get(str(result.get("coverage_status")), "inconclusive")
        if result.get("negative_control_status") == "failed":
            history_status = "rejected"
        record_flow_history(
            engagement_id,
            {
                "flow_id": strategy.strategy_id,
                "objective_id": strategy.coverage_objective or strategy.item_id,
                "objective_key": f"strategy:{strategy.item_id}",
                "evidence_signature": next(
                    (
                        item.get("evidence_signature", "")
                        for item in selected_entries
                        if item.get("item_id") == strategy.item_id
                    ),
                    "",
                ),
                "status": history_status,
                "reason": result.get("reason", ""),
                "evidence_file": result.get("evidence_file", ""),
                "evidence_sha256": result.get("evidence_sha256", ""),
                "finding_ids": result.get("finding_ids", []),
                "requests_made": result.get("requests_made", 0),
                "duration_seconds": result.get("duration_seconds", 0),
                "verification_contract": strategy.verification_contract,
                "verifier_id": strategy.verifier_id,
                "negative_control_status": result.get("negative_control_status", ""),
            },
        )
        emit(
            "strategy_executed",
            engine=ENGINE_NAME,
            item_id=strategy.item_id,
            strategy_id=strategy.strategy_id,
            execution_id=f"strategy:{strategy.strategy_id}",
            status=result.get("coverage_status"),
            verifier_result=result.get("verifier_result"),
            negative_control_status=result.get("negative_control_status"),
            requests_made=result.get("requests_made", 0),
            duration_seconds=result.get("duration_seconds", 0),
            evidence_file=result.get("evidence_file", ""),
            evidence_sha256=result.get("evidence_sha256", ""),
            finding_ids=result.get("finding_ids", []),
            reason=str(result.get("reason", ""))[:300],
        )
        if result.get("evidence_file"):
            emit(
                "evidence_captured",
                engine=ENGINE_NAME,
                item_id=strategy.item_id,
                execution_id=f"strategy:{strategy.strategy_id}",
                evidence_file=result.get("evidence_file", ""),
                evidence_sha256=result.get("evidence_sha256", ""),
                evidence_hashes=result.get("evidence_hashes", []),
            )
        emit(
            "verification_recorded",
            engine=ENGINE_NAME,
            item_id=strategy.item_id,
            execution_id=f"strategy:{strategy.strategy_id}",
            result=result.get("verifier_result"),
            verification_contract_id=strategy.verification_contract,
            verifier_id=strategy.verifier_id,
            finding_ids=result.get("finding_ids", []),
            negative_control_status=result.get("negative_control_status"),
        )
        result_record = result.get("record") or {}
        if result.get("coverage_status") != "verified":
            continue
        if str(result_record.get("verification_status") or "") != "verified":
            continue
        evidence_file = str(result.get("evidence_file") or "")
        source_tool = str(
            result.get("source_tool") or f"coverage:{strategy.strategy_id}"[:80]
        )
        result_ids = result_record.get("verification_result_ids") or {}
        for finding_id in result.get("finding_ids") or []:
            finding = next(
                (
                    item
                    for item in (result.get("findings") or [])
                    if isinstance(item, dict) and str(item.get("finding_id")) == str(finding_id)
                ),
                None,
            )
            if finding is None:
                finding = _finding_from_record(
                    engagement_id, strategy, result, str(finding_id), evidence_file
                )
            else:
                verification_result_id = str(
                    finding.get("verification_result_id")
                    or (
                        result_ids.get(str(finding_id))
                        if isinstance(result_ids, dict)
                        else ""
                    )
                    or ""
                )
                if not verification_result_id:
                    continue
                finding = dict(finding)
                finding.update(
                    {
                        "id": str(finding_id),
                        "finding_id": str(finding_id),
                        "engagement_id": engagement_id,
                        "source_agent": ENGINE_NAME,
                        "source_tool": source_tool,
                        "strategy_id": strategy.strategy_id,
                        "item_id": strategy.item_id,
                        "objective_id": strategy.coverage_objective,
                        "verification_contract_id": finding.get(
                            "verification_contract_id"
                        )
                        or strategy.verification_contract,
                        "verification_contract_version": finding.get(
                            "verification_contract_version", ""
                        ),
                        "verifier_id": finding.get("verifier_id")
                        or strategy.verifier_id,
                        "verifier_version": finding.get("verifier_version", ""),
                        "verification_timestamp": finding.get(
                            "verification_timestamp", ""
                        ),
                        "real_http": finding.get("real_http") is True,
                        "proof_status": finding.get("proof_status", ""),
                        "proof_evidence_refs": list(
                            finding.get("proof_evidence_refs") or []
                        ),
                        "proof_control_refs": list(
                            finding.get("proof_control_refs") or []
                        ),
                        "verification_status": "CONFIRMED",
                        "verification_result": "reproduced",
                        "status": "CONFIRMED",
                        "status_authoritative": True,
                        "verification_result_id": verification_result_id,
                        "negative_control_status": result.get("negative_control_status", ""),
                        "evidence_refs": list(
                            (result_record.get("request_response_refs") or {}).get("evidence_refs")
                            or []
                        ),
                    }
                )
                evidence = finding.get("evidence")
                evidence = dict(evidence) if isinstance(evidence, dict) else {}
                evidence.setdefault("evidence_file", evidence_file)
                evidence.setdefault("evidence_sha256", result.get("evidence_sha256", ""))
                evidence.setdefault(
                    "strategy_evidence_file", result.get("evidence_file", "")
                )
                for key in (
                    "proof_status",
                    "proof_evidence_refs",
                    "proof_control_refs",
                    "verification_contract_id",
                    "verification_contract_version",
                    "verifier_id",
                    "verifier_version",
                    "verification_timestamp",
                    "real_http",
                    "verification_result_id",
                    "negative_control_status",
                ):
                    if finding.get(key) not in (None, "", []):
                        evidence.setdefault(key, finding.get(key))
                finding["evidence"] = evidence
            emitted_findings.append(finding)

    # ── 3. Existing engagement intelligence / SPEC hand-off ──────────────
    learning: dict[str, Any] = {}
    if intelligence is not None and emitted_findings:
        try:
            report = intelligence.record_investigation_outcomes(
                findings=emitted_findings,
                objective="coverage strategy investigations",
                synchronous=False,
            )
            learning = report.to_dict() if hasattr(report, "to_dict") else {"report": str(report)}
            emit(
                "spec_learning_submitted",
                engine=ENGINE_NAME,
                attempted=learning.get("attempted"),
                submitted=learning.get("submitted"),
                accepted=learning.get("accepted"),
                reason=learning.get("reason", ""),
            )
        except Exception as exc:  # noqa: BLE001 - learning is never fatal
            learning = {"error": f"{type(exc).__name__}: {exc}"}
            emit("spec_learning_error", engine=ENGINE_NAME, reason=str(exc)[:200])

    decision_payload = {
        "engine": ENGINE_NAME,
        "considered": len(strategies),
        "selected": [item.item_id for item in selected],
        "selected_detail": selected_entries,
        "skipped": skipped,
        "reason": reason,
        "observed_paths": sorted(observed),
        "openapi": {k: v for k, v in openapi.items() if k != "spec"},
        "backpressure": backpressure,
        "run_budget": {
            "max_strategies": max_strategies,
            "max_requests": max_requests,
            "selected_request_budget": selected_budget,
        },
        "lab_reset": reset_stats,
        "spec_experience": spec_enabled_probe,
        "model_summary": summary,
    }
    _write_plan_artifact(
        engagement_id,
        {
            "decision": decision_payload,
            "results": [
                {
                    "item_id": item.get("item_id"),
                    "strategy_id": item.get("strategy_id"),
                    "coverage_status": item.get("coverage_status"),
                    "verifier_result": item.get("verifier_result"),
                    "negative_control_status": item.get("negative_control_status"),
                    "requests_made": item.get("requests_made"),
                    "duration_seconds": item.get("duration_seconds"),
                    "finding_ids": item.get("finding_ids", []),
                    "evidence_hashes": item.get("evidence_hashes", []),
                    "evidence_file": item.get("evidence_file", ""),
                    "evidence_sha256": item.get("evidence_sha256", ""),
                    "reason": item.get("reason", ""),
                    "executed": item.get("executed"),
                    "scope_decision": item.get("scope_decision"),
                    "blocked": item.get("blocked"),
                    "inconclusive": item.get("inconclusive"),
                    "record": item.get("record", {}),
                }
                for item in executed
            ],
            "findings": [
                {
                    "finding_id": item.get("finding_id"),
                    "item_id": item.get("item_id"),
                    "type": item.get("type"),
                    "title": item.get("title"),
                    "endpoint": item.get("endpoint"),
                    "strategy_id": item.get("strategy_id"),
                }
                for item in emitted_findings
            ],
            "model_path": model_path,
            "learning": learning,
        },
    )
    return {
        "decision": decision_payload,
        "findings": emitted_findings,
        "strategies": executed,
        "model_summary": summary,
        "model_path": model_path,
        "openapi": {k: v for k, v in openapi.items() if k != "spec"},
        "learning": learning,
    }


def _finding_from_record(
    engagement_id: str,
    strategy: InvestigationStrategy,
    result: dict[str, Any],
    finding_id: str,
    evidence_file: str,
) -> dict[str, Any]:
    record = result.get("record") or {}
    source_tool = str(
        result.get("source_tool") or f"coverage:{strategy.strategy_id}"[:80]
    )
    evidence = {
        "item_id": strategy.item_id,
        "strategy_id": strategy.strategy_id,
        "evidence_file": evidence_file,
        "evidence_sha256": result.get("evidence_sha256", ""),
        "negative_control_status": result.get("negative_control_status", ""),
        "source_refs": record.get("source_refs", []),
    }
    # Never invent proof for a finding the executor did not map to a
    # verification row. It stays unverified until a real proof record exists.
    return {
        "record_kind": "finding",
        "id": finding_id,
        "finding_id": finding_id,
        "engagement_id": engagement_id,
        "type": f"COVERAGE_{strategy.vulnerability_class.upper().replace(' ', '_')}",
        "title": strategy.title,
        "severity": "HIGH",
        "endpoint": record.get("endpoint") or "",
        "source_agent": ENGINE_NAME,
        "source_tool": source_tool,
        "strategy_id": strategy.strategy_id,
        "item_id": strategy.item_id,
        "objective_id": strategy.coverage_objective,
        "verification_contract_id": "",
        "verification_contract_version": "",
        "verifier_id": "",
        "verifier_version": "",
        "verification_timestamp": "",
        "real_http": False,
        "proof_status": "suspected",
        "verification_status": "",
        "verification_result": "",
        "status": "PENDING",
        "status_authoritative": False,
        "verification_result_id": "",
        "evidence_refs": list((record.get("request_response_refs") or {}).get("evidence_refs") or []),
        "evidence": evidence,
        "negative_control_status": result.get("negative_control_status", ""),
        "requests_made": result.get("requests_made", 0),
    }


__all__ = [
    "DEFAULT_MAX_STRATEGIES",
    "DEFAULT_REQUEST_BUDGET",
    "ENGINE_NAME",
    "evidence_signature",
    "investigate_coverage_strategies",
]
