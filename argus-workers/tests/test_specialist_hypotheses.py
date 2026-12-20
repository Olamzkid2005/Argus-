"""Workstream 6: bounded specialists with shared hypothesis state."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

WORKERS = Path(__file__).resolve().parent.parent
if str(WORKERS) not in sys.path:
    sys.path.insert(0, str(WORKERS))

from agent.blitz.hypotheses import (
    HypothesisStore,
    canonical_claim_key,
    material_context_hash,
)
from agent.blitz.models import BlitzLimits
from agent.blitz.supervisor import PhaseSupervisor
from agent.blitz.telemetry import BlitzTelemetry


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ARGUS_RUN_DB", str(tmp_path / "assessments.db"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    yield


def test_canonical_key_ignores_wording_punctuation_and_order():
    first = canonical_claim_key("Transfer accepts negative amounts")
    second = canonical_claim_key("negative amount transfer accepted?")
    third = canonical_claim_key("Is the transfer endpoint accepting NEGATIVE amounts")
    assert first == second == third
    other = canonical_claim_key("Card limit can be raised by a customer")
    assert other != first


def test_rejected_hypothesis_is_deduplicated_and_only_reconsidered_on_material_change():
    store = HypothesisStore("ENG-HYP", persist=False)
    store.record_rejection(
        "Transfer accepts negative amounts",
        reason="oracle rejected: transfer returned 422",
        evidence_refs=["exec-1"],
        endpoint="https://target.test/api/transfer",
    )
    skip, record = store.should_skip("negative transfer amounts accepted")
    assert skip is True
    assert record and record["status"] == "rejected"

    # Same claim, same evidence and same context: a duplicate.
    duplicate = store.register(
        "The transfer endpoint accepts negative amounts",
        evidence_refs=["exec-1"],
        endpoint="https://target.test/api/transfer",
    )
    assert duplicate["duplicate"] is True
    assert store.deduplicated_count >= 1

    # Materially new evidence reopens it as a reconsideration.
    reconsidered = store.register(
        "Transfer accepts negative amounts",
        evidence_refs=["exec-3"],
        actor="merchant",
        endpoint="https://target.test/api/v1/merchant/transfer",
    )
    assert reconsidered["reconsidered"] is True
    assert reconsidered["duplicate"] is False
    assert store.reconsidered_count == 1

    # A new actor/state alone is a material change too.
    store.record_rejection("Card limit can be raised by a customer", reason="denied")
    skip2, _ = store.should_skip("Card limit can be raised by a customer")
    assert skip2 is True
    skip3, _ = store.should_skip(
        "Card limit can be raised by a customer", state="card frozen"
    )
    assert skip3 is False


def test_hypothesis_state_persists_across_a_lifecycle_boundary(tmp_path):
    path = tmp_path / "hypotheses.json"
    first = HypothesisStore("ENG-HYP-P", path=path, persist=True)
    first.record_rejection(
        "Logout does not invalidate the old token",
        reason="old token was rejected",
        evidence_refs=["exec-7"],
        endpoint="https://target.test/api/logout",
    )
    second = HypothesisStore("ENG-HYP-P", path=path, persist=True)
    skip, record = second.should_skip("Old token logout does not invalidate")
    assert skip is True
    assert record and record["evidence_refs"] == ["exec-7"]


# ── supervisor integration ──────────────────────────────────────────────


class ScriptedLLM:
    def __init__(self, handler):
        self.handler = handler
        self.calls: list[tuple[str, str]] = []

    def is_available(self) -> bool:
        return True

    def chat_json(self, system_prompt, user_prompt, max_tokens=500, **kwargs):
        self.calls.append((system_prompt, user_prompt))
        return self.handler(system_prompt, user_prompt)


class StrictScope:
    def validate_safe_target(self, value: str) -> None:
        if "target.test" not in str(value):
            raise ValueError(f"out of scope: {value}")


class FakeState:
    def record_tool_execution(self, record):  # pragma: no cover
        pass


def _result(name: str, *, execution_id: str = "exec-1", findings=None):
    class Result:
        pass

    r = Result()
    r.tool_name = name
    r.success = True
    r.findings = findings or []
    r.stdout = "HTTP/1.1 200 OK"
    r.stderr = ""
    r.status = "success"
    r.error_message = ""
    r.execution_id = execution_id
    return r


def _agent(spec_id: str):
    return {
        "id": spec_id,
        "role": "Specialist",
        "objective": f"Objective for {spec_id}",
        "instructions": f"Investigate as {spec_id}.",
        "context": [f"fact-{spec_id}"],
        "deliverables": ["evidence"],
        "tools": ["httpx"],
        "depends_on": [],
        "priority": 1,
    }


def _make_supervisor(handler, executed, *, verifier=None, limits=None, agent_limit=2):
    telemetry = BlitzTelemetry("ENG-HYP-S", "recon", emit_log=False, persist=False)
    store = HypothesisStore("ENG-HYP-S", persist=False)

    def _execute(name, arguments, timeout):
        executed.append({"tool": name, "arguments": dict(arguments)})
        return _result(name, execution_id=f"exec-{len(executed)}")

    supervisor = PhaseSupervisor(
        engagement_id="ENG-HYP-S",
        phase="recon",
        target="https://target.test",
        llm_service=ScriptedLLM(handler),
        tool_executor=_execute,
        tool_catalogue=({"name": "httpx", "description": "probe", "phases": [], "parameters": []},),
        scope_validator=StrictScope(),
        engagement_state=FakeState(),
        telemetry=telemetry,
        hypotheses=store,
        finding_verifier=verifier,
        limits=limits
        or BlitzLimits(
            max_agents_per_wave=3,
            max_agents_per_phase=3,
            max_waves_per_phase=3,
            tool_budget_per_agent=agent_limit,
            max_concurrent_agents=2,
            agent_wall_clock_seconds=30.0,
            agent_timeout_seconds=20.0,
            phase_timeout_seconds=90.0,
            execution_deadline_seconds=120.0,
            stagnation_review_seconds=600.0,
            stagnation_intervention_seconds=900.0,
        ),
    )
    return supervisor, telemetry, store


def test_specialists_share_hypothesis_state_and_do_not_repeat_a_rejected_claim():
    executed: list[dict] = []
    waves = {"count": 0}

    def handler(system: str, user: str):
        if "Return the next JSON decision" in user:
            if "No tool has run yet." in user:
                return {
                    "reasoning": "probe transfer",
                    "action": {"tool": "httpx", "arguments": {"target": "https://target.test/api/transfer"}},
                    "findings": [],
                    "hypotheses": [],
                    "complete": False,
                    "summary": "",
                }
            import re as _re

            match = _re.search(r'"execution_id": "([^"]+)"', user)
            execution_id = match.group(1) if match else "missing"
            return {
                "reasoning": "claim it",
                "action": None,
                "findings": [
                    {
                        "title": "Transfer accepts negative amounts",
                        "type": "BUSINESS_FLOW_ABUSE",
                        "endpoint": "https://target.test/api/transfer",
                        "severity": "HIGH",
                        "evidence_refs": [execution_id],
                    }
                ],
                "hypotheses": [],
                "complete": True,
                "summary": "done",
            }
        if "Reports from the wave that just finished" in user:
            waves["count"] += 1
            if waves["count"] == 1:
                # A second agent rewords the same rejected hypothesis.
                return {
                    "phase": "recon",
                    "delegate": True,
                    "reasoning": "follow up",
                    "agents": [
                        {
                            **_agent("agent-two"),
                            "objective": "Check whether negative transfer amounts are accepted",
                        }
                    ],
                }
            return {"phase": "recon", "delegate": False, "reasoning": "done", "agents": []}
        return {
            "phase": "recon",
            "delegate": True,
            "reasoning": "first wave",
            "agents": [
                {
                    **_agent("agent-one"),
                    "objective": "Test whether transfer accepts negative amounts",
                }
            ],
        }

    def rejecting_verifier(finding, engagement_id):
        return {
            "verification": {
                "proof_status": "not_reproduced",
                "reason": "state oracle shows the transfer was rejected with 422",
            }
        }

    supervisor, telemetry, store = _make_supervisor(
        handler, executed, verifier=rejecting_verifier
    )
    result = supervisor.run()
    names = [event["event"] for event in telemetry.events()]

    assert "hypothesis_rejected" in names, "the verifier rejection must reach shared state"
    assert "hypothesis_duplicate_refused" in names, (
        "the reworded objective must be refused from the shared rejected state"
    )
    refused = next(
        event for event in telemetry.events() if event["event"] == "hypothesis_duplicate_refused"
    )
    assert refused["agent_id"] == "agent-two"
    assert refused["hypothesis_key"]
    # agent-two never ran: only agent-one's tool execution happened.
    assert len(executed) == 1
    assert all(report.agent_id != "agent-two" for report in result.reports)
    assert store.rejected()
    snapshot = result.governor.get("hypotheses") or {}
    assert snapshot.get("refused_dispatch", 0) >= 1
    assert snapshot.get("status_counts", {}).get("rejected", 0) >= 1


def test_specialist_budget_and_stopping_condition_are_bounded():
    executed: list[dict] = []

    def handler(system: str, user: str):
        if "Return the next JSON decision" in user:
            if "Reports from the wave" in user:
                return {"phase": "recon", "delegate": False, "reasoning": "x", "agents": []}
            # Always asks for another tool: the budget must stop it.
            return {
                "reasoning": "more probing",
                "action": {"tool": "httpx", "arguments": {"target": "https://target.test/a"}},
                "findings": [],
                "hypotheses": [],
                "complete": False,
                "summary": "",
            }
        if "Reports from the wave that just finished" in user:
            return {"phase": "recon", "delegate": False, "reasoning": "done", "agents": []}
        return {
            "phase": "recon",
            "delegate": True,
            "reasoning": "bounded specialist",
            "agents": [_agent("agent-bounded")],
        }

    supervisor, telemetry, _store = _make_supervisor(
        handler, executed, agent_limit=2
    )
    result = supervisor.run()
    assert len(executed) == 2, "the per-agent tool budget must bound execution"
    report = result.reports[0]
    assert report.status in ("partial", "completed")
    assert len(report.tool_executions) == 2
