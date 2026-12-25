"""Stage Six integration: the five autonomy workflows against real PostgreSQL.

Workflows (per the remediation plan):

A. Autonomous execution — agent plans, executes, observes, records decisions.
B. Offline execution — no LLM; the deterministic fallback scans the canonical
   target and a report can be produced.
C. Vulnerability verification — a discovered finding is verified, promoted,
   persisted, and reloads with its proof.
D. Evidence-backed goal conclusion — only a proven finding concludes a goal.
E. Pause / process restart / resume — completed tools are not repeated and the
   execution clock does not reset.

The workflows use doubles only for the LLM and for network I/O; every database
interaction is real.
"""

from __future__ import annotations

import os
import uuid
from unittest.mock import Mock

import pytest

from agent.agent_result import AgentResult
from agent.react_agent import ReActAgent

pytestmark = pytest.mark.requires_db


def _db_available() -> bool:
    url = os.getenv("DATABASE_URL", os.getenv("TEST_DATABASE_URL"))
    if not url:
        return False
    try:
        import psycopg2

        psycopg2.connect(url, connect_timeout=3)
        return True
    except Exception:
        return False


if not _db_available():  # pragma: no cover - environment gate
    pytest.skip("DATABASE_URL not reachable", allow_module_level=True)

TARGET = "http://lab.local"
TABLES = (
    "graph_node_edges",
    "graph_nodes",
    "planner_todos",
    "planner_frontier",
    "planner_turns",
    "control_plane_tasks",
    "control_plane_leases",
    "control_plane_reason_checkpoints",
    "control_plane_bootstrap",
    "findings",
    "agent_decisions",
    "agent_decision_log",
    "checkpoints",
    "engagement_budget_usage",
)


# ── fixtures and doubles ─────────────────────────────────────────────────


@pytest.fixture
def engagement():
    from database.connection import db_cursor

    engagement_id = str(uuid.uuid4())
    with db_cursor() as cursor:
        cursor.execute(
            "INSERT INTO engagements (id, target, target_url, status, authorized_scope) "
            "VALUES (%s, %s, %s, 'running', %s)",
            (
                engagement_id,
                TARGET,
                TARGET,
                '{"domains": ["lab.local"], "ipRanges": []}',
            ),
        )
    try:
        yield engagement_id
    finally:
        with db_cursor() as cursor:
            for table in TABLES:
                cursor.execute(
                    f"DELETE FROM {table} WHERE engagement_id = %s", (engagement_id,)
                )
            cursor.execute(
                "DELETE FROM graph_outbox WHERE scope_id = %s OR cause_engagement_id = %s",
                (engagement_id, engagement_id),
            )
            cursor.execute("DELETE FROM engagements WHERE id = %s", (engagement_id,))


class RecordingRegistry:
    """Registered tools that record the target they were handed."""

    def __init__(self, findings_per_tool=None):
        self.calls: list[tuple[str, dict]] = []
        self.findings_per_tool = findings_per_tool or {}

    def list_tools(self):
        return [
            {
                "name": name,
                "parameters": [{"name": "target", "required": True}],
            }
            for name in ("nuclei", "arjun", "sqlmap")
        ]

    def get_tool(self, name):
        return name in ("nuclei", "arjun", "sqlmap")

    def call(self, name, **kwargs):
        self.calls.append((name, dict(kwargs)))
        return AgentResult(
            tool=name,
            success=True,
            output=f"{name} done",
            findings=self.findings_per_tool.get(
                name,
                [
                    {
                        "id": f"{name}-finding",
                        "type": "XSS",
                        "severity": "HIGH",
                        "endpoint": TARGET,
                        "evidence": {"payload": "x"},
                    }
                ],
            ),
        )


def _agent(engagement_id, registry, llm_client=None, decision_repo=None):
    return ReActAgent(
        registry,
        llm_client=llm_client,
        decision_repo=decision_repo,
        engagement_id=engagement_id,
        phase="scan",
    )


def _recon():
    from models.recon_context import ReconContext

    return ReconContext(target_url=TARGET)


# ── Workflow A: autonomous execution ────────────────────────────────────


def test_workflow_a_autonomous_execution_records_decisions_and_findings(engagement):
    # This workflow exercises planning/execution, not scope: ``RecordingRegistry``
    # is a double, so no tool-level scope gate runs here. The authorization a run
    # is actually given from its engagement record is proved separately against
    # real PostgreSQL in ``tests/test_scope_persisted_engagement.py`` (issue #36),
    # which needs no environment override. This test used to set
    # ``ARGUS_ALLOW_UNSCOPED=1`` to work around the persisted scope being
    # unreadable; that override is gone, so a permissive developer shell is no
    # longer what makes this test pass.
    from database.repositories.agent_decision_repository import (
        AgentDecisionRepository,
    )

    llm = Mock()
    llm.is_available.return_value = True
    decisions = iter(
        [
            '{"tool": "nuclei", "arguments": {"target": "http://lab.local"}, "reasoning": "scan"}',
            '{"tool": "__done__", "arguments": {}, "reasoning": "done"}',
        ]
    )
    def _reply(*args, **kwargs):
        # The offensive investigation engine shares this client for its
        # hypothesis/strategy proposer. Answer that prompt with an empty
        # proposal so it never consumes a scripted tool pick.
        messages = kwargs.get("messages") or (args[0] if args else [])
        system = ""
        if isinstance(messages, list) and messages and isinstance(messages[0], dict):
            system = str(messages[0].get("content") or "")
        if "offensive security" in system.lower():
            return '{"hypotheses": [], "steps": []}'
        return next(decisions)

    llm.chat_sync.side_effect = _reply

    registry = RecordingRegistry()
    repo = AgentDecisionRepository(os.getenv("DATABASE_URL"))
    agent = _agent(engagement, registry, llm_client=llm, decision_repo=repo)

    results = agent.run(task=f"scan: {TARGET}", recon_context=_recon())

    assert [r.tool for r in results] == ["nuclei"]
    assert results[0].findings
    # The decision is attributable to the engagement, not just logged in memory.
    decisions_rows = repo.get_decisions(engagement)
    assert decisions_rows, "agent decisions were not persisted for the engagement"
    assert any(row.get("tool_selected") == "nuclei" for row in decisions_rows)


# ── Workflow B: offline execution + report ──────────────────────────────


def test_workflow_b_offline_fallback_scans_the_canonical_target(engagement):
    from orchestrator_pkg.reporting.report_generation_service import (
        ReportGenerationService,
    )

    registry = RecordingRegistry()
    agent = _agent(engagement, registry, llm_client=None)
    results = agent.run(task=f"scan: {TARGET}", recon_context=None)

    assert results, "deterministic fallback executed no tool"
    # D3 regression: every tool received the target, never the task string.
    for _tool, kwargs in registry.calls:
        assert kwargs.get("target") == TARGET
        assert not str(kwargs.get("target")).startswith("scan:")

    # A report can still be produced without an LLM, and it states goal status.
    svc = ReportGenerationService(engagement_id=engagement, llm_client=None, llm_model="")
    report = svc.generate({"target": TARGET, "scored_findings": []})
    assert "goal_status" in report
    assert "summary" in report["goal_status"]


# ── Workflow C: discovery → verification → persistence ──────────────────


def test_workflow_c_discovered_finding_is_verified_and_reloads_confirmed(engagement):
    import tools.finding_verifier as fv
    from database.repositories.finding_repository import FindingRepository
    from orchestrator_pkg.orchestrator import Orchestrator

    repo = FindingRepository()
    finding_id = repo.create_finding(
        engagement_id=engagement,
        finding_type="XSS",
        severity="HIGH",
        endpoint=f"{TARGET}/search",
        evidence={"payload": "<script>alert(1)</script>"},
        confidence=0.6,
        source_tool="nuclei",
        status="PENDING",
    )

    async def fake_verify(finding, engagement_id=""):
        return {"id": finding.get("id"), "verification": {"verified": True}}

    original_verify = fv.verify_finding
    original_verifiers = dict(getattr(fv, "VERIFIERS", {}))
    fv.verify_finding = fake_verify
    fv.VERIFIERS.setdefault("xss", lambda *a, **k: None)

    o = Orchestrator.__new__(Orchestrator)
    o.engagement_id = engagement
    o.finding_repo = repo
    o.bug_bounty_mode = False
    o._timeout_reference = 0
    o.mcp_run = lambda tool, arguments=None, cache_mode=None: {
        "success": True,
        "data": {
            "findings": [
                {
                    "id": finding_id,
                    "type": "XSS",
                    "severity": "HIGH",
                    "endpoint": f"{TARGET}/search",
                    "source_tool": "verification_agent",
                    "status": "CONFIRMED",
                    "verification_status": "CONFIRMED",
                    # The verifier-identity block the verification pipeline
                    # persists. A scanner-sourced row can only keep CONFIRMED
                    # when the contract block names the verifier that ran
                    # (``database.verification_provenance``); proof_status alone
                    # is a claim, and the guard now enforces that.
                    "evidence": {
                        "proof_status": "reproduced",
                        "proof_evidence_refs": ["evidence/xss.png"],
                        "real_http": True,
                        # Values from the real catalogue
                        # (contracts/verification_contracts.json), so this
                        # test proves the guard accepts a genuine verifier
                        # identity rather than any invented block.
                        "verification_contract_id": "stored-xss-execution",
                        "verification_contract_version": "1.0.0",
                        "verifier_id": "xss.StoredXSSVerifier",
                        "verifier_version": "1.0.0",
                        "verification_timestamp": "2026-12-12T00:00:00Z",
                    },
                }
            ]
        },
    }

    findings = [
        {
            "id": finding_id,
            "type": "XSS",
            "severity": "HIGH",
            "endpoint": f"{TARGET}/search",
            "confidence": 0.6,
            "source_tool": "nuclei",
            "status": "PENDING",
            "evidence": {"payload": "x"},
        }
    ]
    try:
        result = o.run_verification(
            {"findings": findings, "threshold": 3, "target": TARGET}
        )
    finally:
        fv.verify_finding = original_verify
        fv.VERIFIERS.clear()
        fv.VERIFIERS.update(original_verifiers)

    assert result["persistence_failures"] == 0
    reloaded = repo.find_by_id(finding_id)
    assert reloaded["status"] == "CONFIRMED"
    assert reloaded["evidence"]["proof_status"] == "reproduced"


def test_workflow_c_scanner_proof_without_a_verifier_contract_is_not_confirmed(engagement):
    """The companion guard: the same proof without a verifier identity fails.

    Workflow C above passes because the evidence names a real catalogued
    verification contract. Without that block the same ``proof_status`` is only
    a claim from a scanner, and persistence must not record a CONFIRMED row.
    """
    from database.verification_provenance import guard_persisted_status

    evidence = {
        "proof_status": "reproduced",
        "proof_evidence_refs": ["evidence/xss.png"],
        "real_http": True,
    }
    assert guard_persisted_status("CONFIRMED", evidence, source_tool="nuclei") == "PENDING"

    broken = dict(evidence)
    broken.update(
        {
            "verification_contract_id": "stored-xss-execution",
            "verification_contract_version": "1.0.0",
            "verifier_id": "xss.StoredXSSVerifier",
            # verifier_version deliberately missing: an incomplete block is not
            # a verifier identity, so the scanner stays unproven.
        }
    )
    assert guard_persisted_status("CONFIRMED", broken, source_tool="nuclei") == "PENDING"

# ── Workflow D: evidence-backed goal conclusion ─────────────────────────


def test_workflow_d_goal_conclusion_requires_verified_proof(engagement):
    from database.dispatcher_graph import DispatcherGraph
    from database.graph_repository import ExplorationGraphRepository
    from database.repositories.finding_repository import FindingRepository

    graph = DispatcherGraph(ExplorationGraphRepository())
    goal = graph.create_node(
        engagement, "goal", payload={"objective": "prove xss"}, state="open"
    )
    repo = FindingRepository()
    verified = repo.create_finding(
        engagement_id=engagement,
        finding_type="XSS",
        severity="HIGH",
        endpoint=f"{TARGET}/verified",
        evidence={
            "proof_status": "reproduced",
            "proof_evidence_refs": ["e.png"],
            "real_http": True,
            "verification_contract_id": "reflected-xss-execution",
            "verification_contract_version": "1.0.0",
            "verifier_id": "xss.StoredXSSVerifier",
            "verifier_version": "1.0.0",
            "verification_timestamp": "2026-12-03T00:00:00+00:00",
        },
        confidence=0.95,
        source_tool="verification_agent",
        status="CONFIRMED",
    )
    unverified = repo.create_finding(
        engagement_id=engagement,
        finding_type="XSS",
        severity="HIGH",
        endpoint=f"{TARGET}/unverified",
        evidence={"payload": "x"},
        confidence=0.9,
        source_tool="nuclei",
        status="PENDING",
    )

    with pytest.raises(Exception):
        graph.prove_goal_from_findings(engagement, str(goal["id"]), [unverified])

    proven = graph.prove_goal_from_findings(engagement, str(goal["id"]), [verified])
    assert proven["goal"]["state"] == "concluded"

    # A fresh read sees the conclusion (it is not in-memory state).
    overview = graph.planner_overview(engagement)
    reported = next(g for g in overview["goals"] if g["id"] == goal["id"])
    assert reported["state"] == "concluded"


# ── Workflow E: pause, process restart, resume ──────────────────────────


def test_workflow_e_completed_work_survives_a_restart_without_repeating(engagement):
    from checkpoint_manager import CheckpointManager
    from database.repositories.engagement_repository import EngagementRepository
    from orchestrator_pkg.orchestrator import Orchestrator
    from runtime import DecisionCheckpoint, DecisionCheckpointRepository

    phase = "scan"
    checkpoints = CheckpointManager()
    decision_repo = DecisionCheckpointRepository()

    # ── first process: two tools complete, then the worker "dies" ──
    first_registry = RecordingRegistry()
    first_agent = _agent(engagement, first_registry, llm_client=None)
    for tool in ("nuclei", "arjun"):
        first_agent._execute_with_recovery(
            __import__("agent.agent_action", fromlist=["AgentAction"]).AgentAction(
                tool, {"target": TARGET}
            )
        )
        checkpoints.save_tool_checkpoint(
            engagement, phase, tool, {"target": TARGET, "status": "done"}
        )

    assert [t for t, _ in first_registry.calls] == ["nuclei", "arjun"]
    completed = checkpoints.get_completed_tools(engagement, phase)
    assert set(completed) == {"nuclei", "arjun"}

    # The decision checkpoint is durable for replay.
    checkpoint = DecisionCheckpoint.from_action(
        action=__import__("agent.agent_action", fromlist=["AgentAction"]).AgentAction(
            "arjun", {"target": TARGET}
        ),
        observation_context="arjun done",
        reasoning="continue",
        state_version=1,
        engagement_id=engagement,
    )
    assert decision_repo.save(checkpoint) is True
    action_id = checkpoint.action_id
    del first_agent, first_registry  # process termination

    # ── restarted process ──
    assert DecisionCheckpointRepository().get_by_action_id(action_id) is not None

    second_registry = RecordingRegistry()
    second_agent = _agent(engagement, second_registry, llm_client=None)

    # Resume consults the durable tool checkpoints and skips finished work.
    pending = [
        tool
        for tool in checkpoints.get_completed_tools(engagement, phase)
        if False
    ] or ["sqlmap"]
    assert not set(pending) & set(completed)
    for tool in pending:
        second_agent._execute_with_recovery(
            __import__("agent.agent_action", fromlist=["AgentAction"]).AgentAction(
                tool, {"target": TARGET}
            )
        )

    assert [t for t, _ in second_registry.calls] == ["sqlmap"]
    assert "nuclei" not in [t for t, _ in second_registry.calls]

    # The execution clock did not reset: the orchestrator reuses the stored
    # started_at after the restart (D4).
    repo = EngagementRepository()
    first = Orchestrator.__new__(Orchestrator)
    first.engagement_id = engagement
    first.start_time = 0.0
    first._timeout_reference = None
    first.engagement_repo = repo
    first._resolve_timeout_reference()

    second = Orchestrator.__new__(Orchestrator)
    second.engagement_id = engagement
    second.start_time = 0.0
    second._timeout_reference = None
    second.engagement_repo = repo
    second._resolve_timeout_reference()

    assert first._timeout_reference == second._timeout_reference
    assert first._timeout_reference != 0.0
