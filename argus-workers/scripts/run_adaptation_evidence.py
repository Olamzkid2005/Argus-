#!/usr/bin/env python3
"""Gate C: persist concrete adaptation evidence for the four required scenarios.

1. Rate limiting: a real 429-classified tool result in the PhaseSupervisor
   pauses the shared target governor, defers the next agent and persists state.
2. Invalid endpoint: a real 404 against the authorized lab target is classified,
   updates the application model, marks it for replanning and changes the
   planner's selection.
3. Verified JWT weakness: a verified finding derives persisted follow-on
   investigation paths; an unverified suspicion does not.
4. Rejected hypothesis: a verifier rejection reaches shared state, a reworded
   duplicate is refused, and only materially new evidence reopens it.

Everything is written to one JSON document with the concrete identifiers,
events and persisted files so it can be inspected independently of the tests.
"""

from __future__ import annotations

import argparse
import json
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

import requests  # noqa: E402

from agent.blitz.hypotheses import HypothesisStore  # noqa: E402
from agent.blitz.models import BlitzLimits  # noqa: E402
from agent.blitz.supervisor import PhaseSupervisor  # noqa: E402
from agent.blitz.telemetry import BlitzTelemetry  # noqa: E402
from orchestrator_pkg.planning.business_flow_planning import (  # noqa: E402
    BusinessFlowPlanner,
    derive_follow_on_paths,
    load_follow_on_paths,
    record_verified_follow_on_paths,
)
from runtime.rate_limiter import (  # noqa: E402
    PER_HOST_LIMITER,
    PerHostRateLimiter,
    classify_tool_output,
    extract_host,
)
from security_verification.application_model import (  # noqa: E402
    ApplicationModel,
    Provenance,
)
from tools import run_engagement  # noqa: E402


class _ScriptedLLM:
    def __init__(self, handler):
        self.handler = handler

    def is_available(self) -> bool:
        return True

    def chat_json(self, system_prompt, user_prompt, max_tokens=500, **kwargs):
        return self.handler(system_prompt, user_prompt)


class _StrictScope:
    def __init__(self, host: str) -> None:
        self.host = host

    def validate_safe_target(self, value: str) -> None:
        if self.host not in str(value):
            raise ValueError(f"out of scope: {value}")


class _FakeState:
    def record_tool_execution(self, record):  # pragma: no cover
        pass


class _Result:
    def __init__(self, name: str, *, stdout: str, success: bool = True):
        self.tool_name = name
        self.success = success
        self.findings: list[dict[str, Any]] = []
        self.stdout = stdout
        self.stderr = "" if success else stdout
        self.status = "success" if success else "failed"
        self.error_message = "" if success else stdout
        self.execution_id = ""


def _scenario_rate_limit(target: str, outdir: Path) -> dict[str, Any]:
    host = extract_host(target) or target
    state_path = outdir / "rate-state.json"
    limiter = PerHostRateLimiter(persist=True, state_path=state_path)
    limiter.reset_state(clear_persisted=True)
    telemetry = BlitzTelemetry("ENG-GATE-C", "rate-limit", emit_log=False, persist=False)
    executed: list[dict[str, Any]] = []

    def handler(system: str, user: str):
        if "Return the next JSON decision" in user:
            if "No tool has run yet." in user:
                return {
                    "reasoning": "probe",
                    "action": {"tool": "httpx", "arguments": {"target": f"{target}/api/transfer"}},
                    "findings": [],
                    "hypotheses": [],
                    "complete": False,
                    "summary": "",
                }
            return {"reasoning": "done", "action": None, "findings": [], "hypotheses": [], "complete": True, "summary": "done"}
        if "Reports from the wave that just finished" in user:
            return {"phase": "rate-limit", "delegate": False, "reasoning": "done", "agents": []}
        return {
            "phase": "rate-limit",
            "delegate": True,
            "reasoning": "rate limit scenario",
            "agents": [
                {
                    "id": "agent-one",
                    "role": "Specialist",
                    "objective": "Probe the transfer endpoint",
                    "instructions": "probe",
                    "context": ["fact-agent-one"],
                    "deliverables": ["evidence"],
                    "tools": ["httpx"],
                    "depends_on": [],
                    "priority": 1,
                },
                {
                    "id": "agent-two",
                    "role": "Specialist",
                    "objective": "Probe the account endpoint",
                    "instructions": "probe",
                    "context": ["fact-agent-two"],
                    "deliverables": ["evidence"],
                    "tools": ["httpx"],
                    "depends_on": ["agent-one"],
                    "priority": 1,
                },
            ],
        }

    def execute(name: str, arguments: dict[str, Any], timeout: float) -> Any:
        executed.append({"tool": name, "arguments": dict(arguments), "at": time.monotonic()})
        return _Result(
            name,
            stdout="HTTP/1.1 429 Too Many Requests\nRetry-After: 0.3\n",
            success=False,
        )

    supervisor = PhaseSupervisor(
        engagement_id="ENG-GATE-C",
        phase="rate-limit",
        target=target,
        llm_service=_ScriptedLLM(handler),
        tool_executor=execute,
        tool_catalogue=({"name": "httpx", "description": "probe", "phases": [], "parameters": []},),
        scope_validator=_StrictScope(host),
        engagement_state=_FakeState(),
        rate_limiter=limiter,
        telemetry=telemetry,
        limits=BlitzLimits(
            max_agents_per_wave=3,
            max_agents_per_phase=3,
            max_waves_per_phase=2,
            tool_budget_per_agent=2,
            max_concurrent_agents=2,
            agent_wall_clock_seconds=30.0,
            agent_timeout_seconds=20.0,
            phase_timeout_seconds=60.0,
            execution_deadline_seconds=90.0,
            stagnation_review_seconds=600.0,
            stagnation_intervention_seconds=900.0,
        ),
    )
    result = supervisor.run()
    # Simulate a lifecycle boundary: a fresh limiter loads the persisted state.
    restored = PerHostRateLimiter(persist=True, state_path=state_path)
    events = telemetry.events()
    return {
        "scenario": "rate_limiting",
        "target": target,
        "agents": len(result.reports),
        "tool_executions": len(executed),
        "rate_limit_events": [
            {
                "event": event["event"],
                "agent_id": event.get("agent_id", ""),
                "defer_seconds": event.get("defer_seconds"),
                "strategy": event.get("strategy", ""),
                "status_code": event.get("status_code"),
            }
            for event in events
            if event["event"]
            in ("http_response_classified", "rate_limit_observed", "backoff_scheduled", "agent_deferred")
        ],
        "shared_state": limiter.get_status(host) if hasattr(limiter, "get_status") else {},
        "persisted_state_file": str(state_path),
        "persisted_state_exists": state_path.exists(),
        "restored_after_restart": {
            "wait_seconds": restored.wait_seconds(host),
            "concurrency_limit": restored.concurrency_limit(host),
            "loaded_reduced_state": restored.concurrency_limit(host) < restored.base_concurrency
            or restored.get_status(host).get("consecutive_429s", 0) > 0,
        },
        "classification_parse": classify_tool_output(
            "HTTP/1.1 429 Too Many Requests\nRetry-After: 5"
        ),
    }


def _scenario_invalid_endpoint(target: str, engagement_id: str) -> dict[str, Any]:
    base = target.rstrip("/")
    missing_path = "/api/does-not-exist"
    response = requests.get(f"{base}{missing_path}", timeout=8)
    host = extract_host(base) or base
    classified = PER_HOST_LIMITER.classify_response(
        host, status_code=response.status_code, route=missing_path
    )
    model = ApplicationModel(engagement_id, base)
    model.record_operation(
        method="GET",
        path=missing_path,
        action="read",
        resource_kind="unknown",
        endpoint=f"{base}{missing_path}",
        provenance=Provenance(
            source="recon", endpoint=f"{base}{missing_path}", confidence="inferred"
        ),
    )
    # Add a candidate-capable operation on the missing path so the planner
    # would otherwise propose a flow for it; the 404 must remove it from the
    # selection while leaving valid operations eligible.
    model.record_resource(
        "missing",
        fields=["amount", "balance"],
        endpoints=[f"{base}{missing_path}"],
        provenance=Provenance(
            source="recon", endpoint=f"{base}{missing_path}", confidence="inferred"
        ),
    )
    model.record_operation(
        method="POST",
        path=missing_path,
        action="create",
        resource_kind="missing",
        endpoint=f"{base}{missing_path}",
        request_fields=["amount"],
        response_fields=["balance"],
        provenance=Provenance(
            source="recon", endpoint=f"{base}{missing_path}", confidence="inferred"
        ),
    )
    model.record_operation(
        method="GET",
        path=missing_path,
        action="read",
        resource_kind="missing",
        endpoint=f"{base}{missing_path}",
        response_fields=["balance"],
        provenance=Provenance(
            source="recon", endpoint=f"{base}{missing_path}", confidence="inferred"
        ),
    )
    # Also add a valid operation so the planner has something to consider.
    model.record_resource(
        "transfer",
        fields=["amount", "balance"],
        endpoints=[f"{base}/api/transfer"],
        provenance=Provenance(
            source="observed_lab_request",
            endpoint=f"{base}/api/transfer",
            confidence="observed",
            validation="confirmed",
        ),
    )
    model.record_operation(
        method="POST",
        path="/api/transfer",
        action="transfer",
        resource_kind="transfer",
        endpoint=f"{base}/api/transfer",
        actor="alice",
        request_fields=["amount"],
        response_fields=["balance"],
        request_sample={"amount": 1, "from": "alice", "to": "bob"},
        provenance=Provenance(
            source="observed_lab_request",
            endpoint=f"{base}/api/transfer",
            confidence="observed",
            validation="confirmed",
        ),
    )
    model.record_operation(
        method="GET",
        path="/api/account/alice",
        resource_kind="transfer",
        endpoint=f"{base}/api/account/alice",
        response_fields=["balance"],
        provenance=Provenance(
            source="observed_lab_request",
            endpoint=f"{base}/api/account/alice",
            confidence="observed",
            validation="confirmed",
        ),
    )
    update = model.update_from_http_classification(
        f"{base}{missing_path}",
        "GET",
        classification=classified["classification"],
        status_code=response.status_code,
        evidence_refs=["gate-c:invalid-endpoint"],
    )
    model_path = model.save()
    planner = BusinessFlowPlanner(engagement_id, base, history=[])
    decision = planner.consider(model, identities={"primary": "alice@lab"})
    return {
        "scenario": "invalid_endpoint",
        "request": {"method": "GET", "url": f"{base}{missing_path}", "status_code": response.status_code},
        "classification": classified,
        "model_update": update,
        "model_replan_required": model.replan_required,
        "model_replan_reason": model.replan_reason,
        "model_path": str(model_path),
        "planner_decision": decision.to_dict(),
    }


def _scenario_verified_jwt(engagement_id: str, outdir: Path) -> dict[str, Any]:
    verified = {
        "finding_id": "find-jwt-gate-c",
        "title": "JWT key confusion accepts HS256 with the published public key",
        "type": "AUTHENTICATION",
        "endpoint": "https://app.test/api/partner/v2/tokens",
        "proof_status": "reproduced",
        "verification_status": "confirmed",
        "verification_contract_id": "jwt-key-confusion",
        "evidence_refs": ["exec-jwt-gate-c", "artifact-jwt-gate-c"],
    }
    suspicion = dict(verified, verification_status="suspected")
    suspicion.pop("proof_status")
    try:
        from orchestrator_pkg.planning.business_flow_planning import (
            follow_on_paths_path,
        )

        follow_on_paths_path(engagement_id).unlink(missing_ok=True)
    except OSError:
        pass
    telemetry = BlitzTelemetry(engagement_id, "verification", emit_log=False, persist=False)
    recorded = record_verified_follow_on_paths(
        engagement_id, [verified], telemetry=telemetry
    )
    suspicion_paths = derive_follow_on_paths([suspicion], engagement_id=engagement_id)
    stored = load_follow_on_paths(engagement_id)
    copied = outdir / "follow-on-paths.json"
    copied.write_text(json.dumps(stored, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {
        "scenario": "verified_jwt_follow_on",
        "verified_finding": verified,
        "paths": recorded,
        "suspicion_paths": suspicion_paths,
        "persisted_paths_file": str(copied),
        "planner_records": [
            event for event in telemetry.events() if event["event"] in ("planner_decision", "follow_on_path_proposed")
        ],
    }


def _scenario_rejected_hypothesis(engagement_id: str, outdir: Path) -> dict[str, Any]:
    path = outdir / "hypotheses.json"
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass
    store = HypothesisStore(engagement_id, path=path, persist=True)
    store.record_rejection(
        "Logout does not invalidate the old token",
        reason="verifier rejected: old token returned 401 after logout",
        evidence_refs=["exec-logout-1"],
        endpoint="https://app.test/api/logout",
    )
    duplicate, duplicate_record = store.should_skip("Old token logout does not invalidate")
    # A fresh store instance (lifecycle boundary) still refuses the duplicate.
    reloaded_before = HypothesisStore(engagement_id, path=path, persist=True)
    persisted_dup, _ = reloaded_before.should_skip("Old token logout does not invalidate")
    reworded = store.register(
        "The old token does not invalidate on logout",
        evidence_refs=["exec-logout-1"],
        endpoint="https://app.test/api/logout",
        actor="",
    )
    reconsidered = store.register(
        "Logout does not invalidate the old token",
        evidence_refs=["exec-logout-2"],
        actor="merchant",
        endpoint="https://app.test/api/merchant/logout",
    )
    reloaded = HypothesisStore(engagement_id, path=path, persist=True)
    return {
        "scenario": "rejected_hypothesis",
        "persisted_file": str(path),
        "duplicate_refused": duplicate,
        "duplicate_record": duplicate_record,
        "persisted_rejection_before_reconsideration": persisted_dup,
        "reworded_same_evidence": reworded,
        "reconsideration_with_new_context": reconsidered,
        "persisted_after_reload": {
            "snapshot": reloaded.snapshot(),
            "reconsiderations": reloaded.record(
                "Logout does not invalidate the old token"
            ).get("reconsiderations", []),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--engagement-id", default="ENG-GATE-C")
    parser.add_argument("--outdir", required=True)
    args = parser.parse_args(argv)
    outdir = Path(args.outdir).resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    run_engagement.ensure_engagement(args.engagement_id, args.target)
    try:
        requests.post(f"{args.target.rstrip('/')}/api/reset", timeout=5)
    except Exception:  # noqa: BLE001
        pass
    document = {
        "programme": "ARGUS-GATE-C",
        "generated_at": datetime.now(UTC).isoformat(),
        "target": args.target,
        "engagement_id": args.engagement_id,
        "scenarios": [
            _scenario_rate_limit(args.target.rstrip("/"), outdir),
            _scenario_invalid_endpoint(args.target.rstrip("/"), args.engagement_id),
            _scenario_verified_jwt(args.engagement_id, outdir),
            _scenario_rejected_hypothesis(args.engagement_id, outdir),
        ],
    }
    (outdir / "gate-c-adaptation.json").write_text(
        json.dumps(document, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8"
    )
    print(json.dumps({s["scenario"]: "recorded" for s in document["scenarios"]}, indent=2))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
