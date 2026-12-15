"""D5 regression: operational completion and proof-backed conclusion (Option B).

A goal may be *finished* without being *proven*. Bootstrap completion and
reason → complete record an ``operational_complete`` fact and leave
``goal.state`` alone; only ``prove_goal_from_findings`` may conclude a goal,
and it keeps every existing proof requirement.
"""

from __future__ import annotations

import os
import uuid

import pytest

from control_plane.contracts import ReasonDecision
from control_plane.store import PostgresControlPlaneStore
from database.dispatcher_graph import DispatcherGraph
from database.graph_repository import ExplorationGraphRepository
from database.repositories.finding_repository import FindingRepository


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


DB_AVAILABLE = _db_available()
pytestmark = pytest.mark.skipif(not DB_AVAILABLE, reason="DATABASE_URL not reachable")

# Cleanup is limited to tables keyed by engagement_id. ``graph_assets``,
# ``graph_anchors`` and ``graph_anchor_scopes`` are canonical/shared and
# ``graph_outbox`` is keyed by scope, so none of them belong here.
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
)


@pytest.fixture
def engagement():
    """A running engagement with one open goal, cleaned up afterwards."""
    from database.connection import db_cursor

    engagement_id = str(uuid.uuid4())
    with db_cursor() as cursor:
        cursor.execute(
            "INSERT INTO engagements (id, target, target_url, status) "
            "VALUES (%s, %s, %s, 'running')",
            (engagement_id, "http://lab.local", "http://lab.local"),
        )
    try:
        yield engagement_id
    finally:
        with db_cursor() as cursor:
            for table in TABLES:
                cursor.execute(
                    f"DELETE FROM {table} WHERE engagement_id = %s", (engagement_id,)
                )
            # graph_outbox is keyed by scope/cause rather than engagement_id;
            # leaving queued wake events behind makes the planner drain process
            # a deleted engagement in later tests.
            cursor.execute(
                "DELETE FROM graph_outbox WHERE scope_id = %s OR cause_engagement_id = %s",
                (engagement_id, engagement_id),
            )
            cursor.execute("DELETE FROM engagements WHERE id = %s", (engagement_id,))


def _graph():
    return DispatcherGraph(ExplorationGraphRepository())


def _goal(engagement_id, objective="prove the lab objective"):
    return _graph().create_node(
        engagement_id, "goal", payload={"objective": objective}, state="open"
    )


def _store():
    return PostgresControlPlaneStore()


def _finish_bootstrap(engagement_id):
    store = _store()
    goal = store.open_goal(engagement_id)
    store.reserve_bootstrap(engagement_id)
    task = store.start_task(engagement_id, "bootstrap", "w-bootstrap", request={})
    store.bootstrap_execute_result(
        engagement_id,
        "recon found a login page",
        "objective met operationally",
        task_id=str(task["id"]),
    )
    return store, goal


def _proven_finding(engagement_id, goal_id):
    repo = FindingRepository()
    finding_id = repo.create_finding(
        engagement_id=engagement_id,
        finding_type="XSS",
        severity="HIGH",
        endpoint="http://lab.local/proven",
        evidence={
            "proof_status": "reproduced",
            "proof_evidence_refs": ["evidence/proof.png"],
            # ``database.verification_provenance`` only keeps a CONFIRMED row
            # when the evidence attests a real interaction and carries the
            # verifier-identity block P6 persists. The values come from the
            # real catalogue (contracts/verification_contracts.json).
            "real_http": True,
            "verification_contract_id": "stored-xss-execution",
            "verification_contract_version": "1.0.0",
            "verifier_id": "xss.StoredXSSVerifier",
            "verifier_version": "1.0.0",
            "verification_timestamp": "2026-12-12T00:00:00Z",
        },
        confidence=0.95,
        source_tool="verification_agent",
        status="CONFIRMED",
    )
    return finding_id


# ── 1 + 2: control-plane completion never concludes ──────────────────────


def test_bootstrap_completion_records_completion_and_leaves_the_goal_open(engagement):
    goal = _goal(engagement)
    store, _ = _finish_bootstrap(engagement)

    assert _graph().find_node_by_id(goal["id"])["state"] == "open"
    completion = store.operational_completion(engagement, str(goal["id"]))
    assert completion is not None
    assert completion["payload"]["source"] == "bootstrap"
    assert completion["payload"]["goal_node_id"] == str(goal["id"])
    assert completion["payload"]["completed_at"]

    overview = _graph().planner_overview(engagement)
    reported = next(g for g in overview["goals"] if g["id"] == goal["id"])
    assert reported["operational_complete"] is True
    assert reported["status"] == "operationally_complete"


def test_reason_complete_records_completion_and_leaves_the_goal_open(engagement):
    goal = _goal(engagement)
    store = _store()
    task = store.start_task(engagement, "reason", "w-reason", request={})
    result = store.apply_reason(
        engagement,
        ReasonDecision(kind="complete", description="all discovered work finished"),
        task_id=str(task["id"]),
    )

    assert result["kind"] == "complete"
    assert _graph().find_node_by_id(goal["id"])["state"] == "open"
    completion = store.operational_completion(engagement, str(goal["id"]))
    assert completion is not None
    assert completion["payload"]["source"] == "reason_complete"


# ── 3, 4, 5: the proof gate is still the only conclusion authority ───────


def test_a_self_declared_completion_cannot_conclude_a_goal(engagement):
    goal = _goal(engagement)
    _finish_bootstrap(engagement)

    # No finding exists, so there is nothing to prove the goal from.
    with pytest.raises(Exception) as excinfo:
        _graph().prove_goal_from_findings(
            engagement, str(goal["id"]), ["00000000-0000-0000-0000-000000000000"]
        )
    assert "not a finding of engagement" in str(excinfo.value)
    assert _graph().find_node_by_id(goal["id"])["state"] == "open"


def test_a_verifier_backed_finding_concludes_the_goal(engagement):
    goal = _goal(engagement)
    finding_id = _proven_finding(engagement, str(goal["id"]))
    proven = _graph().prove_goal_from_findings(engagement, str(goal["id"]), [finding_id])
    assert proven["goal"]["state"] == "concluded"


def test_an_unverified_finding_cannot_conclude_the_goal(engagement):
    goal = _goal(engagement)
    repo = FindingRepository()
    unproven_id = repo.create_finding(
        engagement_id=engagement,
        finding_type="XSS",
        severity="HIGH",
        endpoint="http://lab.local/unproven",
        evidence={"payload": "x"},
        confidence=0.9,
        source_tool="nuclei",
        status="PENDING",
    )
    with pytest.raises(Exception) as excinfo:
        _graph().prove_goal_from_findings(engagement, str(goal["id"]), [unproven_id])
    assert "not verified" in str(excinfo.value)
    assert _graph().find_node_by_id(goal["id"])["state"] == "open"


# ── 6 + 7: both facts survive a reload ───────────────────────────────────


def test_operational_completion_survives_a_reload(engagement):
    goal = _goal(engagement)
    _finish_bootstrap(engagement)

    fresh_store = _store()
    assert fresh_store.operational_completion(engagement, str(goal["id"])) is not None
    overview = _graph().planner_overview(engagement)
    reported = next(g for g in overview["goals"] if g["id"] == goal["id"])
    assert reported["status"] == "operationally_complete"
    assert reported["state"] == "open"


def test_proven_conclusion_survives_a_reload(engagement):
    goal = _goal(engagement)
    finding_id = _proven_finding(engagement, str(goal["id"]))
    _graph().prove_goal_from_findings(engagement, str(goal["id"]), [finding_id])

    overview = _graph().planner_overview(engagement)
    reported = next(g for g in overview["goals"] if g["id"] == goal["id"])
    assert reported["state"] == "concluded"
    assert reported["status"] == "concluded"


# ── 8: reports keep the two dimensions apart ─────────────────────────────


def test_reports_distinguish_finished_work_from_proven_objectives(engagement):
    from orchestrator_pkg.reporting.goal_status import goal_report
    from reporting.html_report import render_html_report

    finished = _goal(engagement, objective="objective A")
    proven = _goal(engagement, objective="objective B")
    _finish_bootstrap(engagement)
    finding_id = _proven_finding(engagement, str(proven["id"]))
    _graph().prove_goal_from_findings(engagement, str(proven["id"]), [finding_id])

    block = goal_report(engagement)
    assert block["concluded"] == 1
    assert block["operationally_complete_unproven"] == 1
    assert block["in_progress"] == 0
    assert "operationally complete but unproven" in block["summary"]

    statuses = {g["id"]: g["status"] for g in block["goals"]}
    assert statuses[finished["id"]] == "operationally_complete"
    assert statuses[proven["id"]] == "concluded"

    html = render_html_report(
        title="Report", target="http://lab.local", findings=[], goal_status=block
    )
    assert "Operationally complete — objective unproven" in html
    assert "Concluded — proof-backed" in html
    assert "objective A" in html and "objective B" in html


# ── 9 + 10: completion stops work, and is idempotent ─────────────────────


def test_completed_work_is_not_redispatch_or_replanned(engagement):
    from orchestrator_pkg.planning.exploration_planner import ExplorationPlanner

    # Bootstrap needs an open goal to reserve; creating it is the reason this
    # call exists, so it cannot be dropped as an "unused" local (86907734 did,
    # and the test then failed on "bootstrap is not reserved").
    _goal(engagement)
    store, _ = _finish_bootstrap(engagement)
    store.record_reason_checkpoint(engagement, "complete")

    overview = _graph().planner_overview(engagement)
    assert ExplorationPlanner().plan(overview) == []

    # Nothing left for the control plane to dispatch: bootstrap is done, the
    # checkpoint is current, and no intent is open.
    assert store.bootstrap_eligible(engagement) is False
    assert store.reason_trigger(engagement) is None
    dispatcher = __import__(
        "control_plane.dispatcher", fromlist=["ControlPlaneDispatcher"]
    ).ControlPlaneDispatcher(store, runner=type("R", (), {"supports": lambda s, t: True})())
    assert dispatcher.tick(engagement) is None


def test_repeated_completion_is_idempotent(engagement):
    goal = _goal(engagement)
    store, _ = _finish_bootstrap(engagement)

    first = store.operational_completion(engagement, str(goal["id"]))
    again = store.record_operational_completion(
        engagement,
        str(goal["id"]),
        source="reason_complete",
        summary="second completion attempt",
    )
    assert again["id"] == first["id"]

    from database.connection import db_cursor

    with db_cursor() as cursor:
        cursor.execute(
            "SELECT COUNT(*) FROM graph_nodes WHERE engagement_id = %s "
            "AND kind = 'fact' AND payload->>'operational_complete' = 'true'",
            (engagement,),
        )
        assert cursor.fetchone()[0] == 1
