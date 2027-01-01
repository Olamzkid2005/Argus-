"""P5 repeatable benchmark and before/after controlled comparison."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from agent.blitz.metrics import compute_investigation_metrics
from agent.blitz.models import BlitzLimits
from agent.blitz.supervisor import PhaseSupervisor
from agent.blitz.telemetry import BlitzTelemetry
from metrics import compute_investigation_metrics as exposed_metrics
from tests.blitz_acceptance_fixture import (
    ControlledClock,
    ScriptedLLM,
    SqliteEngagementState,
    persist_findings,
    reload_findings,
    run_acceptance,
)
from tests.verification_support import (
    jwt_key_confusion_finding,
    jwt_key_confusion_handler,
    safe_handler,
    serve,
    sqli_finding,
    vulnerable_sqli_handler,
)
from tools.verification.finding_promoter import promote_finding
from tools.verification.proof_status import ProofStatus
from tools.verification.reproduction_engine import ReproductionEngine

MANIFEST_PATH = (
    Path(__file__).resolve().parents[2]
    / "docs"
    / "benchmarks"
    / "progress-aware-governor-manifest.json"
)

JWT_CONTRACT = "jwt-asymmetric-to-hmac-key-confusion-http"
SQLI_CONTRACT = "sql-injection-differential-response"


@pytest.fixture(autouse=True)
def _persisted_promotions(request, monkeypatch):
    from tests import spec_authority_support as support

    support.install(monkeypatch)
    support.wrap_promote_finding(monkeypatch, request.module)
    yield
    support.clear()


class LocalLoopbackScope:
    """Authorize only the local loopback benchmark fixture."""

    def validate_safe_target(self, value: str) -> None:
        host = (urlsplit(str(value)).hostname or "").lower()
        if host not in ("127.0.0.1", "localhost"):
            raise ValueError(f"out of scope: {value}")


def _load_manifest() -> dict:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def _agent_prompt(system: str) -> bool:
    return "one of several agents working in parallel" in system


def _initial_plan(system: str) -> bool:
    return (
        "You are the phase supervisor of Argus Blitz" in system
        and "One execution wave has finished" not in system
        and "One subagent stopped making meaningful" not in system
    )


def _review(system: str) -> bool:
    return "One execution wave has finished" in system


def _decision(action=None, findings=None, complete=False, summary=""):
    return {
        "reasoning": "deterministic benchmark decision",
        "action": action,
        "findings": findings or [],
        "unresolved": [],
        "complete": complete,
        "summary": summary,
    }


def _execution_id(user_prompt: str) -> str:
    match = re.search(r'"execution_id": "([^"]+)"', user_prompt)
    return match.group(1) if match else ""


def _tool_result(name: str, *, success: bool = True):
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


def test_benchmark_manifest_is_documented_and_detects_verifies_persists(tmp_path: Path):
    manifest = _load_manifest()
    assert manifest["expected_findings"]
    expected_by_id = {item["id"]: item for item in manifest["expected_findings"]}
    controls_by_id = {
        item["id"]: item for item in manifest["expected_negative_controls"]
    }
    assert expected_by_id["expected-jwt-key-confusion"]["expected_proof_status"] == "reproduced"
    assert expected_by_id["expected-sqli"]["expected_proof_status"] == "reproduced"
    assert controls_by_id["control-secure-jwt-key-confusion"]["expected_confirmed"] is False
    assert manifest["honesty_checks"]

    # Local HTTP fixture with real servers and real verification traffic.
    with serve(jwt_key_confusion_handler("vulnerable")) as jwt_base, serve(
        jwt_key_confusion_handler("secure")
    ) as secure_jwt_base, serve(vulnerable_sqli_handler()) as sqli_base, serve(
        safe_handler()
    ) as _safe_base:
        clock = ControlledClock()
        journal = BlitzTelemetry(
            "ENG-BENCH", "scan", clock=clock, persist=False, emit_log=False
        )
        state = SqliteEngagementState(tmp_path / "bench-state.db")
        executed: list[dict] = []

        def execute(name, arguments, timeout):
            target = str(arguments.get("target") or "")
            executed.append({"tool": name, "target": target})
            if target.startswith("http://127.0.0.1"):
                try:
                    with urllib.request.urlopen(target, timeout=5) as response:
                        response.read()
                except urllib.error.HTTPError as exc:
                    # A real HTTP answer (e.g. 401 from the protected fixture)
                    # is still an observed probe result, not a tool failure.
                    exc.read()
                return _tool_result(name, success=True)
            return _tool_result(name, success=False)

        def handler(system, user):
            if _initial_plan(system):
                return {
                    "phase": "scan",
                    "delegate": True,
                    "reasoning": "detect candidates on the local fixture",
                    "agents": [
                        {
                            "id": "web-detector",
                            "role": "Local Fixture Detector",
                            "objective": "Detect candidate vulnerabilities on the local fixture",
                            "instructions": "Probe only the authorized local fixture.",
                            "context": ["Authorized local fixture"],
                            "deliverables": ["candidate findings with evidence references"],
                            "tools": ["httpx", "nuclei"],
                            "depends_on": [],
                            "priority": 1,
                        },
                        {
                            "id": "untested-checker",
                            "role": "Cloud Checker",
                            "objective": "Assess unexecuted cloud storage checks",
                            "instructions": "Take no action in this fixture.",
                            "context": ["Authorized local fixture"],
                            "deliverables": ["explicit untested status"],
                            "tools": ["httpx"],
                            "depends_on": [],
                            "priority": 2,
                        },
                    ],
                }
            if _review(system):
                return {
                    "phase": "scan",
                    "delegate": False,
                    "reasoning": "local benchmark detection complete",
                    "agents": [],
                }
            if _agent_prompt(system) and "Detect candidate vulnerabilities" in system:
                observations = '"execution_id": "'
                if observations not in user and "No tool has run yet" in user:
                    clock.advance(10)
                    # Execute one real probe so the candidate is grounded.
                    return _decision(
                        action={
                            "tool": "httpx",
                            "arguments": {"target": f"{jwt_base}/admin"},
                        }
                    )
                if "Findings you have proposed so far: 0" in user:
                    exec_id = _execution_id(user)
                    clock.advance(5)
                    return _decision(
                        findings=[
                            {
                                "title": "Candidate JWT key confusion",
                                "type": "JWT_KEY_CONFUSION",
                                "severity": "HIGH",
                                "endpoint": f"{jwt_base}/admin",
                                "confidence": 0.5,
                                "evidence_refs": [exec_id] if exec_id else [],
                            },
                            {
                                "title": "Candidate SQL injection",
                                "type": "SQL_INJECTION",
                                "severity": "HIGH",
                                "endpoint": f"{sqli_base}/search?q=1",
                                "confidence": 0.5,
                                "evidence_refs": [exec_id] if exec_id else [],
                            },
                        ],
                        complete=True,
                        summary="Two candidates detected; neither is verified yet.",
                    )
                return _decision(complete=True, summary="Detection done.")
            if _agent_prompt(system) and "Assess unexecuted cloud storage" in system:
                clock.advance(2)
                return _decision(complete=True, summary="No assessment action taken")
            raise AssertionError("unexpected benchmark prompt")

        limits = BlitzLimits(
            max_concurrent_agents=1,
            max_agents_per_wave=2,
            max_agents_per_phase=2,
            max_waves_per_phase=1,
            tool_budget_per_agent=3,
            stagnation_review_seconds=300.0,
            stagnation_intervention_seconds=600.0,
        )
        supervisor = PhaseSupervisor(
            engagement_id="ENG-BENCH",
            phase="scan",
            target=f"{jwt_base}",
            llm_service=ScriptedLLM(handler),
            tool_executor=execute,
            tool_catalogue=tuple(
                {
                    "name": name,
                    "description": f"{name} tool",
                    "parameters": [
                        {"name": "target", "type": "string", "required": True}
                    ],
                }
                for name in ("httpx", "nuclei")
            ),
            scope_validator=LocalLoopbackScope(),
            engagement_state=state,
            capabilities=("vulnerability_scanning",),
            limits=limits,
            telemetry=journal,
            clock=clock,
        )
        result = supervisor.run()
        assert result.activated is True
        # Candidates are detected but stay suspected: no fabricated verification.
        assert len(result.findings) == 2
        assert all(
            finding["verification_status"] == "suspected"
            for finding in result.findings
        )
        assert result.synthesis["confirmed"] == 0
        assert result.governor["metrics"]["verified_discoveries"]["value"] == 0
        # The unexecuted objective stayed untested, never clean.
        objectives = {item["objective_id"]: item for item in result.objectives}
        assert objectives["web-detector"]["status"] == "completed"
        assert objectives["untested-checker"]["status"] == "untested"
        assert objectives["untested-checker"]["evidence_refs"] == []
        assert result.governor["metrics"]["objectives"]["untested"] == 1
        # Tool selection and execution telemetry agree.
        analysis = journal.timeline()["analysis"]
        assert executed and executed[0]["tool"] == "httpx"
        assert analysis["tools"]["executed"] == ["httpx"]
        assert analysis["tools"]["eligible"] == ["httpx", "nuclei"]
        assert analysis["tools"]["utilization"] == 0.5
        stored = state.reload_executions()
        assert all(
            event["execution_id"] in stored
            for event in journal.timeline()["events"]
            if event["event"] == "tool_execution_completed"
        )

        # Verification step: real HTTP verification with contract provenance.
        engine = ReproductionEngine(allow_internal=True)
        verification_cases = [
            (
                "expected-jwt-key-confusion",
                jwt_key_confusion_finding(f"{jwt_base}/admin", id="expected-jwt-key-confusion"),
                "127.0.0.1",
                JWT_CONTRACT,
                "reproduced",
                True,
            ),
            (
                "expected-sqli",
                sqli_finding(f"{sqli_base}/search?q=1", id="expected-sqli"),
                "127.0.0.1",
                SQLI_CONTRACT,
                "reproduced",
                True,
            ),
            (
                "control-secure-jwt-key-confusion",
                jwt_key_confusion_finding(
                    f"{secure_jwt_base}/admin",
                    id="control-secure-jwt-key-confusion",
                ),
                "127.0.0.1",
                JWT_CONTRACT,
                "not_reproduced",
                False,
            ),
        ]
        verified_events = list(journal.timeline()["events"])
        loaded = []
        for case_id, finding, allowed, contract_id, expected_status, expected_confirmed in verification_cases:
            clock.advance(20)
            outcome = engine.reproduce(
                finding,
                finding["endpoint"].rsplit("/", 1)[0],
                engagement_id="ENG-BENCH",
                allowed_targets=[allowed],
                mode="allowlist",
            )
            assert outcome["contract_id"] == contract_id
            assert outcome["proof_status"] == expected_status
            assert outcome["reproduced"] is expected_confirmed
            loaded.append((case_id, finding, outcome, expected_confirmed))
            verified_events.append(
                {
                    "engagement_id": "ENG-BENCH",
                    "phase": "scan",
                    "event": "verification_recorded",
                    "timestamp": "2026-12-20T00:00:00+00:00",
                    "ts": clock(),
                    "agent_id": "finding_verifier",
                    "execution_id": outcome.get("execution_id", "") or f"verify-{case_id}",
                    "evidence_refs": [f"verify-{case_id}"],
                    "result": outcome["proof_status"],
                    "proof_status": outcome["proof_status"],
                    "verification_contract_id": contract_id,
                    "tool": "finding_verifier",
                }
            )

        persisted_findings = []
        for case_id, finding, outcome, expected_confirmed in loaded:
            promoted = promote_finding(
                {
                    **finding,
                    "id": case_id,
                    "evidence": outcome["evidence"],
                },
                0.9,
                outcome["reproduced"],
                completed=outcome["completed"],
                supported=outcome["supported"],
                blocked=outcome["blocked"],
                inconclusive=outcome["inconclusive"],
                evidence_refs=[f"evidence/{case_id}/request.txt"],
                control_refs=outcome["control_refs"],
                contract=__import__(
                    "tools.verification.contracts", fromlist=["contract_by_id"]
                ).contract_by_id(outcome["contract_id"]),
                verifier_version=outcome["verifier_version"],
                real_http=outcome["evidence"]["real_http"],
            )
            assert promoted["status"] == ("CONFIRMED" if expected_confirmed else promoted["status"])
            if expected_confirmed:
                assert promoted["status"] == "CONFIRMED"
                assert promoted["proof_status"] == ProofStatus.REPRODUCED.value
            else:
                assert promoted["status"] != "CONFIRMED"
                assert promoted["proof_status"] == ProofStatus.NOT_REPRODUCED.value
            persisted_findings.extend([promoted])

        findings_db = tmp_path / "bench-findings.db"
        persist_findings(findings_db, "ENG-BENCH", persisted_findings)
        reloaded = reload_findings(findings_db)
        assert len(reloaded) == 3
        by_id = {row["id"]: row for row in reloaded}
        for expected in manifest["expected_findings"]:
            row = by_id[expected["id"]]
            assert row["status"] == "CONFIRMED"
            assert row["evidence_data"]["verification_contract_id"] == (
                JWT_CONTRACT if expected["type"] == "JWT_KEY_CONFUSION" else SQLI_CONTRACT
            )
        control = by_id["control-secure-jwt-key-confusion"]
        assert control["status"] != "CONFIRMED"
        assert control["status"] != "VERIFIED"
        assert control["evidence_data"]["proof_status"] == "not_reproduced"

        # Metrics from recorded events (with real verification events appended).
        metrics = compute_investigation_metrics(
            verified_events,
            duration_seconds=clock() - 1_700_000_000.0,
            tokens_used=None,
            cost_usd=None,
        )
        assert exposed_metrics is compute_investigation_metrics
        for required_key in (
            "time_to_first_discovery_seconds",
            "time_to_first_verified_finding_seconds",
            "objective_completion_rate",
            "investigation_coverage",
            "eligible_vs_executed_tool_utilization",
            "agent_productivity",
            "stagnation_frequency",
            "replan_recovery_rate",
            "duplicate_execution_rate",
            "evidence_completeness",
            "verified_discoveries_per_minute",
            "tokens_used",
            "cost_usd",
        ):
            assert required_key in metrics
        assert metrics["verified_discoveries"]["value"] == 2
        assert metrics["time_to_first_verified_finding_seconds"]["available"] is True
        assert metrics["time_to_first_verified_finding_seconds"]["value"] > 0
        assert metrics["verified_discoveries_per_minute"]["available"] is True
        assert metrics["verified_discoveries_per_minute"]["value"] > 0
        assert metrics["tokens_used"]["available"] is False
        assert metrics["tokens_used"]["reason"] == "provider_usage_unavailable"
        assert metrics["cost_usd"]["available"] is False
        assert metrics["cost_usd"]["reason"] == "cost_unavailable"
        assert "findings_accepted" in metrics
        assert "finding_count" not in metrics
        assert metrics["evidence_completeness"]["value"] == 1.0


def test_before_and_after_controlled_fixture_repeated_execution_and_replan(tmp_path: Path):
    """Comparable controlled runs: without governance vs with the governor."""
    before = run_acceptance(tmp_path / "before", governed=False)
    after = run_acceptance(tmp_path / "after", governed=True)

    def summary(data):
        result = data["result"]
        reports = {report.agent_id: report for report in result.reports}
        before_stalled = reports["stalled-prober"]
        metrics = result.governor["metrics"]
        repeated = list(
            data["supervisor"]._telemetry.timeline()["analysis"][
                "repeated_actions"
            ]
        )
        return {
            "agents": len(result.reports),
            "dispatched_tool_calls": len(data["executed_log"]),
            "stalled_agent_executions": len(before_stalled.tool_executions),
            "repeated_actions": sum(int(item["count"]) - 1 for item in repeated),
            "tool_execution_events": metrics["tool_executions"],
            "replans": len(result.replans),
            "recovered_replans": sum(
                1 for entry in result.replans if entry.get("recovered") is True
            ),
            "objectives_completed": metrics["objectives"]["completed"],
            "objectives_started": metrics["objectives"]["started"],
            "evidence_completeness": metrics["evidence_completeness"]["value"],
            "reports": reports,
            "result": result,
            "data": data,
        }

    b = summary(before)
    a = summary(after)
    # Before: repeating agent burns all five tool-budget executions, no replan.
    assert b["stalled_agent_executions"] == 5
    assert b["repeated_actions"] == 4
    assert b["replans"] == 0
    assert b["recovered_replans"] == 0
    assert b["objectives_completed"] == 1
    assert b["reports"]["stalled-prober"].status == "partial"
    # After: stopped at 3 executions, replan recovers, repeated calls reduced.
    assert a["stalled_agent_executions"] == 3
    assert a["repeated_actions"] == 2
    assert a["repeated_actions"] < b["repeated_actions"]
    assert a["dispatched_tool_calls"] == 6
    assert a["replans"] == 1
    assert a["recovered_replans"] == 1
    assert a["objectives_completed"] == 2
    assert a["reports"]["stalled-prober"].status == "stalled"
    assert a["reports"]["jwt-analyst"].status == "completed"
    assert b["evidence_completeness"] == 1.0
    assert a["evidence_completeness"] == 1.0
    assert a["tool_execution_events"] <= b["tool_execution_events"]
