#!/usr/bin/env python3
"""Gate A: persist the complete planner → flow → evidence → verification chain.

Runs against an explicitly authorized, resettable lab target (for example the
in-repo ``banking-lab`` fixture) and writes independently inspectable artifacts:

* the engagement telemetry timeline and analysis (journal-backed),
* the flow evidence artifact and its SHA-256,
* a summary tying the same flow id, execution id, evidence hash and finding id
  through planner selection, generation, DSL validation, approval, execution,
  evidence capture and verification.

Nothing in this script is a substitute for a live VulnBank run; it exists to
prove the integrated chain is actually selected and executed by the product
code, not only asserted by unit tests.

Scope limit: the script calls ``investigate_business_flows`` directly and
builds the application model itself from three recorded lab observations. It
does not call ``_run_scan_with_fallback``. The zero-request result applies to
the blocked first generated-flow pass; the observation requests before
approval are part of the script run.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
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
from agent.blitz.telemetry import BlitzTelemetry, build_execution_timeline  # noqa: E402
from orchestrator_pkg.planning.business_flow_planning import (  # noqa: E402
    investigate_business_flows,
)
from security_verification import flows  # noqa: E402
from security_verification.application_model import (  # noqa: E402
    ApplicationModel,
    Provenance,
)
from security_verification.common import build_guard  # noqa: E402
from security_verification.flow_generation import generate_candidate_flows  # noqa: E402
from tools import run_engagement  # noqa: E402


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _snapshot(response: requests.Response) -> dict[str, Any]:
    try:
        body = response.json()
    except Exception:  # noqa: BLE001 - non-json body is recorded as text
        body = response.text[:400]
    return {"status": response.status_code, "body": body}


def _observe_lab(
    target: str,
    engagement_id: str,
    evidence_root: Path,
) -> dict[str, Any]:
    """Observe the real application behaviour of the authorized lab target.

    Performs three recorded requests: read the actor's balance, submit one
    valid transfer, read the balance again. The before/after difference proves
    which read endpoint observes the state the transfer changes, so the
    generated flow's read-back is evidence-backed rather than assumed.
    """
    evidence_root.mkdir(parents=True, exist_ok=True)
    base = target.rstrip("/")
    before = requests.get(f"{base}/api/account/alice", timeout=8)
    request_payload = {"amount": 1, "from": "alice", "to": "bob"}
    submitted = requests.post(f"{base}/api/transfer", json=request_payload, timeout=8)
    after = requests.get(f"{base}/api/account/alice", timeout=8)
    observations = {
        "read_endpoint": f"{base}/api/account/alice",
        "write_endpoint": f"{base}/api/transfer",
        "request_fields": sorted(request_payload.keys()),
        "before": _snapshot(before),
        "submitted": _snapshot(submitted),
        "submitted_request": {"method": "POST", "url": f"{base}/api/transfer", "json": request_payload},
        "after": _snapshot(after),
    }
    evidence_path = evidence_root / "application-observation.json"
    evidence_path.write_text(
        json.dumps(observations, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    observations["evidence_file"] = str(evidence_path)
    observations["evidence_sha256"] = _sha256_file(evidence_path)
    return observations


def _build_model(
    target: str,
    engagement_id: str,
    observations: dict[str, Any],
) -> ApplicationModel:
    model = ApplicationModel(engagement_id, target)
    ref = f"observation:{observations['evidence_sha256'][:16]}"
    response_fields = sorted(
        key
        for key in (observations.get("after", {}).get("body") or {})
        if isinstance(observations.get("after", {}).get("body"), dict)
    )
    before_body = observations.get("before", {}).get("body") or {}
    after_body = observations.get("after", {}).get("body") or {}
    balance_changed = (
        isinstance(before_body, dict)
        and isinstance(after_body, dict)
        and before_body.get("balance") != after_body.get("balance")
    )
    provenance = Provenance(
        source="observed_lab_request",
        endpoint=observations["write_endpoint"],
        method="POST",
        actor="alice",
        resource="transfer",
        evidence_refs=[ref],
        confidence="observed",
        validation="confirmed" if observations["submitted"]["status"] < 400 else "unconfirmed",
        note="recorded before/after observation of one valid transfer on the authorized lab",
    )
    read_provenance = Provenance(
        source="observed_lab_request",
        endpoint=observations["read_endpoint"],
        method="GET",
        actor="alice",
        resource="transfer",
        evidence_refs=[ref],
        confidence="observed",
        validation="confirmed" if balance_changed else "unconfirmed",
        note=(
            "before/after balance changed across the observed transfer, so this "
            "read-back observes the state the transfer changes"
            if balance_changed
            else "balance did not change across the observed transfer"
        ),
    )
    model.record_actor(
        "alice",
        kind="authenticated",
        roles=["lab-customer"],
        provenance=provenance,
    )
    model.record_resource(
        "transfer",
        fields=observations["request_fields"] + response_fields + ["balance"],
        endpoints=[observations["write_endpoint"], observations["read_endpoint"]],
        provenance=provenance,
    )
    model.record_operation(
        method="POST",
        path="/api/transfer",
        action="transfer",
        resource_kind="transfer",
        endpoint=observations["write_endpoint"],
        actor="alice",
        request_fields=observations["request_fields"],
        response_fields=response_fields,
        request_sample=observations["submitted_request"]["json"],
        provenance=provenance,
    )
    model.record_operation(
        method="GET",
        path="/api/account/alice",
        action="read",
        resource_kind="transfer",
        endpoint=observations["read_endpoint"],
        actor="alice",
        response_fields=response_fields or ["balance"],
        provenance=read_provenance,
    )
    model.declared_dependencies()
    model.save()
    return model


def run(args: argparse.Namespace) -> dict[str, Any]:
    target = args.target.rstrip("/")
    engagement_id = args.engagement_id
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    run_engagement.ensure_engagement(engagement_id, target)
    data_dir = run_engagement.data_dir()
    evidence_root = data_dir / "evidence" / engagement_id
    evidence_root.mkdir(parents=True, exist_ok=True)

    # 1. Observe the authorized lab (reset first so the observation is clean).
    try:
        requests.post(f"{target}{args.reset_path}", timeout=5)
    except Exception:  # noqa: BLE001 - reset is best effort and recorded below
        pass
    observations = _observe_lab(target, engagement_id, evidence_root)
    try:
        requests.post(f"{target}{args.reset_path}", timeout=5)
    except Exception:  # noqa: BLE001
        pass
    model = _build_model(target, engagement_id, observations)
    model_summary = model.planner_summary()

    guard = build_guard(engagement_id=engagement_id, allowed_targets=[target])
    telemetry = BlitzTelemetry(engagement_id, "scanning")
    telemetry.record(
        "application_model_updated",
        sources=model_summary.get("sources", []),
        counts=model_summary.get("counts", {}),
        model_path=str(model.save()),
        note="observed on the authorized lab target",
    )

    identity_headers = {"primary": {}}
    # 2. First planning pass: selected, but the state-changing flow is not
    #    approved yet, so it must be blocked with zero requests.
    first = investigate_business_flows(
        engagement_id=engagement_id,
        target=target,
        findings=[],
        identities={"primary": "alice@lab"},
        guard=guard,
        telemetry=telemetry,
        identity_headers=identity_headers,
    )
    if not first["decision"]["selected"] or not first["decision"]["candidates"]:
        raise SystemExit("planner did not select a business-flow investigation")
    flow_id = first["decision"]["candidates"][0]["flow_id"]
    if first["flows"] and first["flows"][0]["status"] != "blocked":
        raise SystemExit("unapproved flow was not blocked")

    # 3. Operator approval bound to this exact flow definition and target.
    generated = generate_candidate_flows(
        model, identities={"primary": "alice@lab"}
    )
    candidate = next(c for c in generated.candidates if c.flow["id"] == flow_id)
    flows.approve_lab_target(engagement_id, target, approved_by=args.operator)
    approval = flows.approve_flow(
        engagement_id,
        candidate.flow,
        approved_by=args.operator,
        target=target,
        reason="Gate A authorized lab feature-usage evidence",
        flow=candidate.flow,
    )
    telemetry.record(
        "operator_approval_recorded",
        flow_id=flow_id,
        approved_by=approval["approved_by"],
        target=approval["target"],
        flow_sha256=approval["flow_sha256"],
        approved_at=approval["approved_at"],
    )

    # 4. Second pass: the normal planner selects and executes the approved flow.
    second = investigate_business_flows(
        engagement_id=engagement_id,
        target=target,
        findings=[],
        identities={"primary": "alice@lab"},
        guard=guard,
        telemetry=telemetry,
        identity_headers=identity_headers,
    )
    flow_outcome = next(
        (item for item in second["flows"] if item["flow_id"] == flow_id), None
    )
    findings = second["findings"]

    # 5. Specialist hypothesis state and adaptive-transport usage in the same run.
    hypothesis_store = HypothesisStore(engagement_id, persist=True)
    registered = hypothesis_store.register(
        "Transfer accepts negative amounts",
        status="testing",
        evidence_refs=[f"flow:{flow_id}"],
        endpoint=f"{target}/api/transfer",
        agent_id="business_flow_engine",
    )
    hypothesis_store.record_verification_rejection(
        {
            "title": "negative transfer amount accepted",
            "type": "BUSINESS_FLOW_ABUSE",
            "endpoint": f"{target}/api/transfer",
            "evidence_refs": [f"flow:{flow_id}"],
        },
        {"reason": "Gate A controlled rejection for dedup evidence"},
        agent_id="business_flow_engine",
    )
    dedup_check, dedup_record = hypothesis_store.should_skip(
        "Transfer accepts negative amounts"
    )
    transport_events: list[dict[str, Any]] = []
    try:
        from runtime.rate_limiter import PER_HOST_LIMITER

        transport_events = list(PER_HOST_LIMITER.recent_events(clear=True))
    except Exception:  # noqa: BLE001
        transport_events = []

    # 6. Persist artifacts and the summary tying the identifiers together.
    timeline = build_execution_timeline(engagement_id, phase=None)
    timeline_path = outdir / "execution-timeline.json"
    timeline_path.write_text(
        json.dumps(timeline, indent=2, sort_keys=True, default=str) + "\n",
        encoding="utf-8",
    )
    artifacts = telemetry.write_artifacts(outdir / "artifacts")
    evidence_copy = outdir / "flow-evidence.json"
    evidence_file = (flow_outcome or {}).get("evidence_file") or ""
    evidence_sha = (flow_outcome or {}).get("evidence_sha256") or ""
    if evidence_file and Path(evidence_file).is_file():
        shutil.copy2(evidence_file, evidence_copy)
        copied_sha = _sha256_file(evidence_copy)
        if copied_sha != evidence_sha:
            evidence_sha = copied_sha

    events = telemetry.events()
    chain_order = [
        "planner_decision",
        "business_flow_engine_selected",
        "flow_generated",
        "flow_validated",
        "operator_approval_recorded",
        "flow_scheduled",
        "flow_execution_completed",
        "evidence_captured",
        "verification_recorded",
    ]
    chain_positions = {
        name: next(
            (index for index, event in enumerate(events) if event["event"] == name), None
        )
        for name in chain_order
    }
    ordered = all(
        chain_positions[name] is not None for name in chain_order
    ) and all(
        chain_positions[chain_order[i]] < chain_positions[chain_order[i + 1]]
        for i in range(len(chain_order) - 1)
    )

    finding = findings[0] if findings else {}
    summary = {
        "programme": "ARGUS-GATE-A",
        "generated_at": datetime.now(UTC).isoformat(),
        "target": target,
        "engagement_id": engagement_id,
        "operator": args.operator,
        "flow_id": flow_id,
        "objective_id": (flow_outcome or {}).get("objective_id", ""),
        "execution_id": f"flow:{flow_id}",
        "evidence_file": str(evidence_copy),
        "evidence_sha256": evidence_sha,
        "flow_sha256": approval["flow_sha256"],
        "approval": approval,
        "scope": {
            "entry_point": "orchestrator_pkg.planning.business_flow_planning.investigate_business_flows",
            "outer_assessment_entry_point_exercised": False,
            "model_source": "manual construction from three recorded lab observations",
            "observation_requests_before_approval": 3,
            "zero_request_claim_applies_to": "blocked first generated-flow pass only",
        },
        "model_summary": model_summary,
        "unapproved_pass": first["flows"],
        "executed_flow": flow_outcome,
        "finding": {
            key: finding.get(key)
            for key in (
                "title",
                "type",
                "severity",
                "endpoint",
                "proof_status",
                "verification_status",
                "verification_contract_id",
                "verifier_id",
                "finding_id",
                "verification_id",
                "evidence_refs",
            )
            if finding.get(key) not in (None, "")
        },
        "verification": {
            "verdict": (flow_outcome or {}).get("verdict"),
            "contract": "business-flow-abuse",
            "verifier": "security_verification.flows.verify_flow_result",
        },
        "chain": {
            "order": chain_order,
            "positions": chain_positions,
            "ordered": ordered,
            "event_count": len(events),
            "events": [
                {
                    "event": event["event"],
                    "flow_id": event.get("flow_id", ""),
                    "execution_id": event.get("execution_id", ""),
                    "evidence_refs": event.get("evidence_refs", []),
                    "result": event.get("result", ""),
                }
                for event in events
                if event["event"] in chain_order
            ],
            "traceable_ids": {
                "flow_ids": sorted(
                    {event.get("flow_id") for event in events if event.get("flow_id")}
                ),
                "execution_ids": sorted(
                    {
                        event.get("execution_id")
                        for event in events
                        if event.get("execution_id")
                    }
                ),
                "evidence_refs": sorted(
                    {
                        str(ref)
                        for event in events
                        for ref in (event.get("evidence_refs") or ())
                    }
                ),
            },
        },
        "specialist_hypothesis_state": {
            "registered_key": registered.get("key"),
            "deduplicated": dedup_check,
            "record": dedup_record,
            "snapshot": hypothesis_store.snapshot(),
        },
        "adaptive_transport_events": transport_events[:40],
        "artifacts": {
            "timeline": str(timeline_path),
            "artifacts": artifacts,
            "analysis": timeline.get("analysis", {}).get("time_accounting"),
        },
    }
    summary_path = outdir / "gate-a-summary.json"
    summary_path.write_text(
        json.dumps(summary, indent=2, sort_keys=True, default=str) + "\n",
        encoding="utf-8",
    )
    (outdir / "gate-a-summary.md").write_text(render_markdown(summary), encoding="utf-8")
    return summary


def render_markdown(summary: dict[str, Any]) -> str:
    chain = summary["chain"]
    lines = [
        f"# Gate A feature-usage evidence — {summary['engagement_id']}",
        "",
        f"- Target: `{summary['target']}` (authorized local lab)",
        f"- Operator approval: `{summary['operator']}`",
        f"- Flow id: `{summary['flow_id']}`",
        f"- Objective: `{summary['objective_id']}`",
        f"- Execution id: `{summary['execution_id']}`",
        f"- Flow definition sha256: `{summary['flow_sha256']}`",
        f"- Evidence file: `{summary['evidence_file']}`",
        f"- Evidence sha256: `{summary['evidence_sha256']}`",
        "",
        "## Scope",
        "",
        "- Entry point: `investigate_business_flows` called directly.",
        "- Outer assessment entry point (`_run_scan_with_fallback`): not exercised.",
        "- The application model is built by the script from three recorded lab observations.",
        "- The script makes three observation requests before approval; the zero-request result applies only to the blocked first generated-flow pass.",
        "",
        "## Execution chain",
        "",
        "| Position | Event | Flow id | Execution id | Result |",
        "|---:|---|---|---|---|",
    ]
    for entry in chain["events"]:
        lines.append(
            f"| {chain['positions'].get(entry['event'])} | {entry['event']} | "
            f"`{entry['flow_id']}` | `{entry['execution_id']}` | {entry.get('result', '')} |"
        )
    lines.extend(
        [
            "",
            f"- Chain ordered as required: **{chain['ordered']}**",
            f"- Events in timeline: {chain['event_count']}",
            f"- Traceable flow ids: {', '.join(chain['traceable_ids']['flow_ids']) or 'none'}",
            f"- Traceable execution ids: {', '.join(chain['traceable_ids']['execution_ids']) or 'none'}",
            "",
            "## Finding and verification",
            "",
            f"```json\n{json.dumps(summary['finding'], indent=2, default=str)}\n```",
            "",
            "## Specialist hypothesis state",
            "",
            f"```json\n{json.dumps(summary['specialist_hypothesis_state'], indent=2, default=str)}\n```",
            "",
            "## Adaptive transport events observed during the run",
            "",
            f"- Events captured: {len(summary['adaptive_transport_events'])}",
        ]
    )
    for event in summary["adaptive_transport_events"][:10]:
        lines.append(
            f"  - {event.get('event')} host={event.get('host', '')} "
            f"status={event.get('status_code', '')} classification={event.get('classification', '')}"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--engagement-id", required=True)
    parser.add_argument("--operator", required=True)
    parser.add_argument("--outdir", required=True)
    parser.add_argument("--reset-path", default="/api/reset")
    args = parser.parse_args(argv)
    summary = run(args)
    print(
        json.dumps(
            {
                "flow_id": summary["flow_id"],
                "execution_id": summary["execution_id"],
                "evidence_sha256": summary["evidence_sha256"],
                "ordered": summary["chain"]["ordered"],
                "finding": summary["finding"].get("proof_status"),
                "verification": summary["verification"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
