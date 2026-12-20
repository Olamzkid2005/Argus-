"""Stage C tests: capability-based tool selection and objective closure."""

from __future__ import annotations

from agent.blitz.models import (
    BlitzAgentReport,
    BlitzAgentSpec,
    BlitzLimits,
    BlitzToolExecution,
)
from agent.blitz.objectives import (
    ObjectiveTracker,
    apply_verification_result,
    submit_verified_experiences,
)
from agent.blitz.supervisor import PhaseSupervisor
from agent.blitz.tool_selection import (
    ToolSelector,
    discoverable_facts,
    relevant_tools_for,
)

# ── fakes ────────────────────────────────────────────────────────────────


class FakeState:
    def __init__(self) -> None:
        self.records: list = []

    def record_tool_execution(self, record) -> None:
        self.records.append(record)


class FakeScope:
    def validate_safe_target(self, value: str) -> None:
        if "target.test" not in value:
            raise ValueError(f"out of scope: {value}")


def tool_result(name, success=True):
    class Result:
        pass

    result = Result()
    result.tool_name = name
    result.success = success
    result.findings = []
    result.stdout = "ok"
    result.stderr = ""
    result.status = "success" if success else "failed"
    result.error_message = ""
    return result


def plan_payload(agents):
    return {"phase": "scan", "delegate": True, "reasoning": "probe", "agents": agents}


def agent_payload(agent_id, tools, objective="Investigate authentication"):
    return {
        "id": agent_id,
        "role": "Auth Analyst",
        "objective": objective,
        "instructions": "Probe the target within scope.",
        "context": ["target is a web app"],
        "deliverables": ["evidence"],
        "tools": list(tools),
        "depends_on": [],
        "priority": 1,
    }


def decision(action=None, complete=False):
    return {
        "reasoning": "next step",
        "action": action,
        "findings": [],
        "unresolved": [],
        "complete": complete,
        "summary": "done",
    }


class ScriptedLLM:
    def __init__(self, handler):
        self.handler = handler
        self.calls: list[tuple[str, str]] = []

    def is_available(self):
        return True

    def chat_json(self, system_prompt, user_prompt, max_tokens=500, **kwargs):
        self.calls.append((system_prompt, user_prompt))
        return self.handler(system_prompt, user_prompt)


def catalogue(*names):
    return tuple(
        {
            "name": name,
            "description": f"{name} tool",
            "parameters": [{"name": "target", "type": "string", "required": True}],
        }
        for name in names
    )


# ── capability-based tool selection ─────────────────────────────────────


def test_eligibility_exposes_relevant_available_tools_and_reports_skipped():
    selector = ToolSelector(
        {item["name"]: dict(item) for item in catalogue("httpx", "nuclei", "jwt_tool", "sqlmap", "ffuf")},
        capabilities=("vulnerability_scanning",),
        phase="scan",
    )
    eligibility = selector.build(objective="Scan for vulnerabilities")
    assert eligibility.basis == "capability_intersection"
    # Registered tools are reported from the existing registry + catalogue.
    assert {"httpx", "nuclei", "jwt_tool", "sqlmap"} <= set(eligibility.registered_tools)
    # Operationally available = the supplied phase/allowlist catalogue.
    assert set(eligibility.available_tools) == {"httpx", "nuclei", "jwt_tool", "sqlmap", "ffuf"}
    # Eligible: vulnerability_scanning + base helper capabilities, not every tool.
    assert "nuclei" in eligibility.eligible_tools
    assert "httpx" in eligibility.eligible_tools
    assert "ffuf" in eligibility.eligible_tools
    assert "jwt_tool" not in eligibility.eligible_tools
    assert "sqlmap" not in eligibility.eligible_tools
    skipped = {item["tool"]: item["reason"] for item in eligibility.skipped_tools}
    assert "capability_not_relevant" in skipped["jwt_tool"]
    assert "jwt_analysis" in skipped["jwt_tool"]
    assert "sqli_detection" in skipped["sqlmap"]
    assert eligibility.tool_capabilities["httpx"] == ["http_probe", "web_recon"]
    # Relevant tool lookup uses the registry capabilities, not duplicated data.
    assert relevant_tools_for(eligibility, "vulnerability_scanning") == ["nuclei"]


def test_objective_specific_eligibility_narrows_phase_capabilities():
    selector = ToolSelector(
        {
            item["name"]: dict(item)
            for item in catalogue(
                "httpx", "nuclei", "jwt_tool", "session_hijack", "api-spec", "sqlmap"
            )
        },
        capabilities=(
            "jwt_analysis",
            "session_hijack_attempt",
            "api_probing",
            "api_docs_analysis",
            "vulnerability_scanning",
        ),
        phase="scan",
    )
    auth = selector.build_for_objective(
        "Analyze JWT token handling on the login flow", role="Auth Analyst"
    )
    api = selector.build_for_objective(
        "Map API endpoints and discover routes", role="API Discovery"
    )
    assert "jwt_tool" in auth.eligible_tools
    assert "session_hijack" in auth.eligible_tools
    assert "api-spec" not in auth.eligible_tools
    assert "api-spec" in api.eligible_tools
    assert "jwt_tool" not in api.eligible_tools
    assert "session_hijack" not in api.eligible_tools
    # Base helper capabilities remain available to both objectives.
    assert "httpx" in auth.eligible_tools
    assert "httpx" in api.eligible_tools
    # Objective-specific eligibility never exceeds the phase capability ceiling.
    assert "nuclei" not in auth.eligible_tools
    assert "sqlmap" not in auth.eligible_tools
    assert "sqlmap" not in api.eligible_tools


def test_discovery_reconsiders_relevance_without_exposing_everything():
    selector = ToolSelector(
        {
            item["name"]: dict(item)
            for item in catalogue(
                "httpx", "nuclei", "jwt_tool", "session_hijack", "login", "sqlmap", "finding_verifier"
            )
        },
        capabilities=("vulnerability_scanning",),
        phase="scan",
    )
    before = selector.build()
    assert "jwt_tool" not in before.eligible_tools
    assert "session_hijack" not in before.eligible_tools
    assert "login" not in before.eligible_tools
    assert "sqlmap" not in before.eligible_tools

    added = selector.reconsider(
        {"endpoints": ["https://target.test/api/auth/login", "https://target.test/api/items"]}
    )
    assert "auth_detection" in added
    assert "jwt_analysis" in added
    assert "session_hijack_attempt" in added
    assert "api_probing" in added
    after = selector.build()
    assert "jwt_tool" in after.eligible_tools
    assert "session_hijack" in after.eligible_tools
    assert "login" in after.eligible_tools
    # Reconsideration broadened relevance, not to every registered tool.
    assert "sqlmap" not in after.eligible_tools
    assert selector.reconsidered and selector.reconsidered[0]["added_capabilities"]

    # A JWT discovery makes jwt_analysis relevant even before auth discovery.
    jwt_selector = ToolSelector(
        {item["name"]: dict(item) for item in catalogue("httpx", "jwt_tool")},
        capabilities=("vulnerability_scanning",),
    )
    assert "jwt_tool" not in jwt_selector.build().eligible_tools
    jwt_selector.reconsider(["https://target.test/?token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc"])
    assert "jwt_tool" in jwt_selector.build().eligible_tools


def test_missing_tools_are_reported_accurately():
    selector = ToolSelector(
        {item["name"]: dict(item) for item in catalogue("httpx")},
        capabilities=("jwt_analysis",),
        phase="scan",
    )
    eligibility = selector.build()
    missing = {item["tool"]: item["reason"] for item in eligibility.missing_tools}
    assert "jwt_tool" in eligibility.registered_tools
    assert "jwt_tool" not in eligibility.available_tools
    assert missing["jwt_tool"] == "not_in_phase_catalogue"
    # An empty capability set keeps Phase-8 catalogue behaviour (no filtering).
    unfiltered = ToolSelector({"httpx": {"name": "httpx"}}, capabilities=())
    built = unfiltered.build()
    assert built.basis == "phase_catalogue_no_capability_filter"
    assert built.eligible_tools == ["httpx"]


def test_ineligible_tool_cannot_execute_and_telemetry_matches_actual_execution():
    counts = {"agent": 0}

    def handler(system, user):
        if "You are the phase supervisor of Argus Blitz" in system and "One execution wave has finished" not in system:
            return plan_payload(
                [agent_payload("auth-agent", tools=("jwt_tool", "httpx"))]
            )
        if "One execution wave has finished" in system:
            return {"phase": "scan", "delegate": False, "reasoning": "done", "agents": []}
        counts["agent"] += 1
        if counts["agent"] == 1:
            return decision(action={"tool": "jwt_tool", "arguments": {"target": "https://target.test/login"}})
        if counts["agent"] == 2:
            return decision(action={"tool": "httpx", "arguments": {"target": "https://target.test/login"}})
        return decision(complete=True)

    executed: list[str] = []

    def execute(name, arguments, timeout):
        executed.append(name)
        return tool_result(name)

    supervisor = PhaseSupervisor(
        engagement_id="ENG-TOOLS",
        phase="scan",
        target="https://target.test",
        llm_service=ScriptedLLM(handler),
        tool_executor=execute,
        tool_catalogue=catalogue("httpx", "jwt_tool", "nuclei"),
        scope_validator=FakeScope(),
        engagement_state=FakeState(),
        capabilities=("vulnerability_scanning",),
        limits=BlitzLimits(
            max_concurrent_agents=1, tool_budget_per_agent=4, max_waves_per_phase=1
        ),
    )
    result = supervisor.run()
    assert executed == ["httpx"], "jwt_tool is not eligible and must not execute"
    report = result.reports[0]
    assert any("not eligible" in error for error in report.errors)
    assert report.eligible_tools == ["httpx"]
    assert report.tool_executions and report.tool_executions[0].tool == "httpx"

    events = supervisor._telemetry.events()
    created = next(e for e in events if e["event"] == "agent_created")
    assert created["ineligible_tools"] == ["jwt_tool"]
    assert created["eligible_tools"] == ["httpx"]
    refused = [e for e in events if e["event"] == "tool_ineligible_refused"]
    assert refused and refused[0]["tool"] == "jwt_tool"
    eligibility_events = [e for e in events if e["event"] == "tool_eligibility"]
    assert eligibility_events
    eligibility = eligibility_events[0]
    assert "jwt_tool" not in eligibility["eligible_tools"]
    assert "httpx" in eligibility["eligible_tools"]
    assert any(item["tool"] == "jwt_tool" for item in eligibility["skipped_tools"])

    analysis = supervisor._telemetry.timeline()["analysis"]
    assert analysis["tools"]["selected"] == ["jwt_tool", "httpx"]
    assert analysis["tools"]["executed"] == ["httpx"]
    assert analysis["tools"]["failed"] == []
    assert analysis["tools"]["eligible_executed"] == ["httpx"]
    # The execution log (authoritative side effect) matches telemetry exactly.
    assert executed == analysis["tools"]["executed"]


def test_discoverable_facts_are_bounded_and_classified():
    report = BlitzAgentReport(
        agent_id="a",
        role="r",
        phase="scan",
        objective="o",
        findings=[
            {"title": "Login", "endpoint": "https://target.test/api/auth/login?redirect=x"},
            {"title": "JWT", "type": "jwt", "endpoint": "https://target.test/api/me"},
        ],
        unresolved=["does GraphQL accept batching?"],
    )
    facts = discoverable_facts([report])
    assert "https://target.test/api/auth/login?redirect=x" in facts["endpoints"]
    assert facts["auth_endpoint"]
    assert facts["api_endpoint"]
    assert facts["parameter"]
    assert facts["jwt_token"]


# ── objective closure ───────────────────────────────────────────────────


def _spec(agent_id, objective="Investigate login"):
    return BlitzAgentSpec(
        id=agent_id,
        role="Analyst",
        objective=objective,
        instructions="Investigate",
        tools=("httpx",),
    )


def _execution(execution_id="exec-1", success=True, error=""):
    return BlitzToolExecution(
        execution_id=execution_id,
        tool="httpx",
        success=success,
        status="success" if success else "failed",
        error=error,
    )


def test_objective_tracker_distinguishes_finding_verification_and_completion():
    tracker = ObjectiveTracker()
    tracker.register_spec(_spec("obj-a", "Map exposed paths"), wave=0)
    tracker.register_spec(_spec("obj-b", "Check GraphQL depth"), wave=1)
    verified_finding = {
        "title": "SQL injection",
        "type": "SQLI",
        "endpoint": "https://target.test/login",
        "proof_status": "reproduced",
        "verification_result_id": "vr-9",
        "verification_contract_id": "sqli-error-http",
        "evidence_refs": ["exec-a"],
    }
    report_a = BlitzAgentReport(
        agent_id="obj-a",
        role="Analyst",
        phase="scan",
        objective="Map exposed paths",
        status="completed",
        findings=[verified_finding],
        evidence_refs=["exec-a"],
        tool_executions=[_execution("exec-a")],
        hypotheses=[
            {"claim": "Admin panel reachable", "status": "tested", "evidence_refs": ["exec-a"]},
            {"claim": "Debug endpoint exposed", "status": "ruled_out", "evidence_refs": ["exec-a"]},
        ],
        unresolved=["fuzzing wordlist too small"],
    )
    record_a = tracker.record_report(report_a, wave=0)
    assert record_a.status == "completed"
    assert record_a.completed is True
    assert record_a.endpoints == ["https://target.test/login"]
    assert "exec-a" in record_a.evidence_refs
    assert record_a.findings and record_a.findings[0]["title"] == "SQL injection"
    assert len(record_a.hypotheses) >= 2
    assert record_a.tested_hypotheses
    assert record_a.ruled_out_hypotheses
    assert record_a.verification_outcomes

    # The verified finding in obj-a does not complete the unrelated obj-b.
    record_b = tracker.record("obj-b")
    assert record_b is not None
    assert record_b.status == "untested"
    assert record_b.completed is False
    # Completing obj-b without any execution also stays untested (not clean).
    clean_claim = BlitzAgentReport(
        agent_id="obj-b",
        role="Analyst",
        phase="scan",
        objective="Check GraphQL depth",
        status="completed",
    )
    tracker.record_report(clean_claim, wave=1)
    assert tracker.record("obj-b").status == "untested"
    assert tracker.counts() == {"completed": 1, "blocked": 0, "incomplete": 0, "untested": 1}
    as_dict = tracker.record("obj-a").as_dict()
    for key in (
        "objective",
        "assets",
        "endpoints",
        "evidence_refs",
        "hypotheses",
        "tested_hypotheses",
        "ruled_out_hypotheses",
        "findings",
        "verification_outcomes",
        "blocked_paths",
        "unresolved",
        "status",
    ):
        assert key in as_dict


def test_new_negative_test_with_real_execution_completes_but_untested_and_unattributed_do_not():
    tracker = ObjectiveTracker()
    for agent_id in ("neg", "exec-only", "none", "unattributed", "blocked"):
        tracker.register_spec(_spec(agent_id, objective=agent_id))
    negative = BlitzAgentReport(
        agent_id="neg",
        role="Analyst",
        phase="scan",
        objective="neg",
        status="completed",
        tool_executions=[_execution("exec-neg")],
        hypotheses=[
            {
                "claim": "Admin path is exposed",
                "status": "ruled_out",
                "evidence_refs": ["exec-neg"],
            }
        ],
    )
    tracker.record_report(negative)
    assert tracker.record("neg").status == "completed"

    # A successful execution alone proves a tool ran, not that the objective
    # was settled. It stays incomplete without an objective-specific result.
    exec_only = BlitzAgentReport(
        agent_id="exec-only",
        role="Analyst",
        phase="scan",
        objective="exec-only",
        status="completed",
        tool_executions=[_execution("exec-only")],
    )
    tracker.record_report(exec_only)
    assert tracker.record("exec-only").status == "incomplete"
    assert "objective-specific result" in tracker.record("exec-only").completion_reason

    no_tool = BlitzAgentReport(
        agent_id="none", role="Analyst", phase="scan", objective="none", status="completed"
    )
    tracker.record_report(no_tool)
    assert tracker.record("none").status == "untested"

    unattributed = BlitzAgentReport(
        agent_id="unattributed",
        role="Analyst",
        phase="scan",
        objective="unattributed",
        status="completed",
        tool_executions=[_execution("unattributed-a-0-deadbeef")],
    )
    tracker.record_report(unattributed)
    assert tracker.record("unattributed").status == "incomplete"
    assert "attributable" in tracker.record("unattributed").completion_reason

    blocked = BlitzAgentReport(
        agent_id="blocked",
        role="Analyst",
        phase="scan",
        objective="blocked",
        status="failed",
        tool_executions=[_execution("exec-blocked", success=False, error="out of scope target")],
    )
    tracker.record_report(blocked)
    assert tracker.record("blocked").status == "blocked"
    assert tracker.record("blocked").blocked_paths


def test_replan_records_unresolved_and_replacement_linkage():
    tracker = ObjectiveTracker()
    tracker.register_spec(_spec("a1", "Probe login"))
    tracker.register_spec(_spec("a2", "Analyze JWT"), wave=1)
    tracker.mark_replanned("a1", "a2")
    assert tracker.record("a1").status == "incomplete"
    assert tracker.record("a1").replaced_by == "a2"
    assert tracker.record("a2").replanned_from == "a1"
    tracker.mark_unresolved("a1", "wave limit reached")
    assert tracker.record("a1").unresolved == ["wave limit reached"]
    tracker.mark_blocked("a2", "policy refused")
    assert tracker.record("a2").status == "blocked"


# ── verified-only SPEC learning ─────────────────────────────────────────


class FakeSpecService:
    def __init__(self, accept=True):
        self.accept = accept
        self.submitted: list[tuple[object, str]] = []

    def submit_outcome(self, submission, *, tenant_id=""):
        self.submitted.append((submission, tenant_id))
        return self.accept


def test_only_verified_findings_are_offered_to_spec_with_authoritative_tenant(monkeypatch):
    monkeypatch.setattr(
        "spec.tenancy.resolve_engagement_tenant",
        lambda engagement_id, require=True: "tenant-authoritative",
    )
    service = FakeSpecService()
    findings = [
        {"title": "Guess", "proof_status": "suspected", "verification_result_id": "vr-x"},
        {
            "title": "Claimed without persisted record",
            "proof_status": "reproduced",
            "verification_contract_id": "c-1",
        },
        {
            "title": "Verified SQLi",
            "type": "SQLI",
            "proof_status": "reproduced",
            "verification_result_id": "vr-100",
            "verification_contract_id": "sqli-error-http",
            "verification_contract_version": "1.0",
            "verifier_id": "sqli_oracle",
            "verifier_version": "1.0",
            "verification_timestamp": "2026-01-01T00:00:00+00:00",
            "evidence_refs": ["exec-proof-1"],
            "real_http": True,
            "source_tool": "finding_verifier",
        },
    ]
    outcome = submit_verified_experiences("ENG-SPEC", findings, service=service)
    assert outcome["reviewed"] == 3
    assert outcome["submitted"] == 1
    assert len(service.submitted) == 1
    submission, tenant_id = service.submitted[0]
    assert tenant_id == "tenant-authoritative"
    assert submission.engagement_id == "ENG-SPEC"
    assert submission.proof_status == "reproduced"
    assert submission.independently_verified is True
    assert submission.verification_result_id == "vr-100"
    assert submission.verification_contract_id == "sqli-error-http"
    assert submission.verifier_id == "sqli_oracle"
    assert submission.evidence_refs == ["exec-proof-1"]
    reasons = " | ".join(item["reason"] for item in outcome["skipped"])
    assert "not verified" in reasons
    assert "missing persisted verification record" in reasons


def test_verification_result_flows_back_only_with_persisted_provenance():
    finding = {
        "title": "Key confusion",
        "verification_status": "suspected",
        "evidence": {"observed": "x"},
    }
    assert apply_verification_result(finding, {"proof_status": "reproduced"}) is False
    assert "proof_status" not in finding
    assert (
        apply_verification_result(
            finding,
            {
                "proof_status": "suspected",
                "verification_result_id": "vr-1",
                "verification_contract_id": "c-1",
            },
        )
        is False
    )
    assert (
        apply_verification_result(
            finding,
            {
                "proof_status": "reproduced",
                "verification_result_id": "vr-1",
            },
        )
        is False
    )
    assert "proof_status" not in finding
    applied = apply_verification_result(
        finding,
        {
            "proof_status": "reproduced",
            "verification_result_id": "vr-1",
            "verification_contract_id": "jwt-asymmetric-to-hmac-key-confusion-http",
            "verification_contract_version": "1.0.0",
            "verifier_id": "finding_verifier.jwt_key_confusion",
            "verifier_version": "1.0.0",
            "verification_timestamp": "2026-12-20T00:00:00+00:00",
            "real_http": True,
            "evidence_refs": ["/tmp/proof.json"],
            "control_refs": ["control:invalid-key-hs256-token"],
        },
    )
    assert applied is True
    assert finding["proof_status"] == "reproduced"
    assert finding["verification_status"] == "confirmed"
    assert finding["verification_result_id"] == "vr-1"
    assert finding["proof_evidence_refs"] == ["/tmp/proof.json"]
    assert finding["proof_control_refs"] == ["control:invalid-key-hs256-token"]
    assert finding["evidence"]["proof_status"] == "reproduced"
    assert finding["evidence"]["observed"] == "x"


def test_spec_learning_fails_closed_without_authoritative_tenant(monkeypatch):
    def fail(engagement_id, require=True):
        raise RuntimeError("tenant unavailable")

    monkeypatch.setattr("spec.tenancy.resolve_engagement_tenant", fail)
    service = FakeSpecService()
    finding = {
        "title": "Verified",
        "proof_status": "reproduced",
        "verification_result_id": "vr-1",
        "verification_contract_id": "c-1",
    }
    outcome = submit_verified_experiences("ENG-NOTENANT", [finding], service=service)
    assert outcome["submitted"] == 0
    assert service.submitted == []
    assert any("tenant" in item["reason"] for item in outcome["skipped"])
    # A refused queue submission is also reported, not silently counted.
    monkeypatch.setattr(
        "spec.tenancy.resolve_engagement_tenant",
        lambda engagement_id, require=True: "tenant-1",
    )
    refused = FakeSpecService(accept=False)
    outcome2 = submit_verified_experiences("ENG-NOTENANT", [finding], service=refused)
    assert outcome2["submitted"] == 0
    assert any("SPEC refused" in item["reason"] for item in outcome2["skipped"])
