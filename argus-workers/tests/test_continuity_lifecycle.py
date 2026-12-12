"""Stage 3: a restarted worker recovers the same logical ReAct execution.

Each test here is a failure mode that a persisted journal is supposed to
survive. The worker is "restarted" by building a new `MCPServer` (a new
in-memory session store) against the same continuity database, and one test uses
a genuinely separate Python process.

The rules under test:

* a restart is never mistaken for a new engagement;
* a selected action is durable before it is returned, and a dispatched action is
  durable before it is acknowledged;
* a retried request returns the same action instead of consuming another step;
* an action with an unknown outcome stays ambiguous and is never re-executed;
* authorization that changed, disappeared or cannot be verified stops the run.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from uuid import uuid4

import pytest

from agent.continuity_compactor import get_snapshot_store, reset_snapshot_store
from agent.continuity_memory import ContinuityMemory, reset_memory_store
from agent.continuity_repository import (
    AGENT_STARTED,
    LLM_DECISION,
    OBSERVATION_RECORDED,
    PLAN_RECORDED,
    TOOL_COMPLETED,
    get_continuity_journal,
    reset_continuity_journal,
)
from agent.continuity_session import resolve_identity
from mcp_server import MCPServer, ToolDefinition
from tests.continuity_support import TEST_ENGAGEMENT_PREFIX


@pytest.fixture()
def continuity_env(tmp_path, monkeypatch):
    """A local-mode continuity database and a declared allowlist scope."""
    db_path = tmp_path / "continuity.db"
    monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(db_path))
    monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "api.test")
    monkeypatch.delenv("ARGUS_ALLOW_UNSCOPED", raising=False)
    # Force the SQLite backend. Something in the import chain loads the repo's
    # .env, which can put DATABASE_URL back after a delenv — and continuity would
    # then silently journal into whatever database that URL names. A lifecycle
    # test must never write to a real engagement database.
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    reset_continuity_journal()
    reset_snapshot_store()
    reset_memory_store()
    yield db_path
    reset_continuity_journal()
    reset_snapshot_store()
    reset_memory_store()


def new_worker() -> MCPServer:
    """A fresh process-equivalent: empty session store, same durable stores."""
    server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
    for name in ("recon_tool", "scan_tool", "extra_tool"):
        server.register_tool(ToolDefinition(name=name, command=name))
    return server


def start(
    server: MCPServer,
    *,
    engagement_id: str,
    continuity_id: str,
    phase: str = "recon",
    tools: list[str] | None = None,
):
    pipeline = [{"tool": tool} for tool in (tools or ["recon_tool", "scan_tool"])]
    return server.handle_agent_init(
        {
            "engagementId": engagement_id,
            "continuityId": continuity_id,
            "target": "https://api.test",
            "phase": phase,
            "pipeline": pipeline,
            "objective": "assess the API",
        }
    )


def journal_events(engagement_id: str, event_type: str | None = None):
    journal = get_continuity_journal()
    return journal.events(engagement_id, event_types=[event_type] if event_type else None)


def engagement_id() -> str:
    return f"{TEST_ENGAGEMENT_PREFIX}{uuid4().hex}"


# --- 1. restart before any tool action --------------------------------------


def test_restart_before_any_action_recovers_the_plan(continuity_env):
    eid, cid = engagement_id(), "RUN-restart-1"
    first = start(new_worker(), engagement_id=eid, continuity_id=cid)
    assert first["recovered"] is False

    second = start(new_worker(), engagement_id=eid, continuity_id=cid)

    assert second["recovered"] is True
    assert second["continuity_id"] == cid
    assert second["plan"] == first["plan"]
    assert second["restored_plan"] is True
    assert second["plan_step"] == 0
    # The start is idempotent: one agent_started event, one plan event.
    assert len(journal_events(eid, AGENT_STARTED)) == 1
    assert len(journal_events(eid, PLAN_RECORDED)) == 1


# --- 2/3/4. restart at each lifecycle boundary ------------------------------


def test_restart_right_after_agent_next_returns_the_outstanding_action(continuity_env):
    eid, cid = engagement_id(), "RUN-restart-2"
    first_worker = new_worker()
    first_init = start(first_worker, engagement_id=eid, continuity_id=cid)
    issued = first_worker.handle_agent_next({"session_id": first_init["session_id"]})
    assert issued["action_id"]

    # A driver lost the response and a new worker starts.
    worker = new_worker()
    init = start(worker, engagement_id=eid, continuity_id=cid)
    assert init["outstanding_action"]["action_id"] == issued["action_id"]

    again = worker.handle_agent_next({"session_id": init["session_id"]})

    assert again["action_id"] == issued["action_id"]
    assert again["status"] == "ambiguous"
    assert again["requires_reconciliation"] is True
    # No second decision was written for the same step.
    assert len(journal_events(eid, LLM_DECISION)) == 1
    # And the interruption is not recorded as a success or a failure.
    assert journal_events(eid, TOOL_COMPLETED) == []


def test_restart_after_dispatch_does_not_re_execute_the_action(continuity_env):
    eid, cid = engagement_id(), "RUN-restart-3"
    start(new_worker(), engagement_id=eid, continuity_id=cid)
    worker = new_worker()
    init = start(worker, engagement_id=eid, continuity_id=cid)
    issued = worker.handle_agent_next({"session_id": init["session_id"]})

    # The tool actually ran (dispatch boundary written by call_tool).
    _record_dispatch(eid, cid, issued, success=True, summary="target responded 200")

    resumed = start(new_worker(), engagement_id=eid, continuity_id=cid)
    assert resumed["outstanding_action"] is None

    after = new_worker()
    init2 = start(after, engagement_id=eid, continuity_id=cid)
    nxt = after.handle_agent_next({"session_id": init2["session_id"]})

    assert nxt["action_id"] != issued["action_id"]
    assert nxt["step_index"] == 1
    assert len(journal_events(eid, LLM_DECISION)) == 2


def _record_dispatch(eid, cid, issued, *, success, summary):
    from agent.continuity_session import ContinuitySession, IssuedAction

    continuity = ContinuitySession(
        resolve_identity(eid, cid), get_continuity_journal(), get_snapshot_store()
    )
    action = IssuedAction(
        action_id=issued["action_id"],
        tool=issued["tool"],
        arguments=issued["arguments"],
        plan_id=issued["plan_id"],
        step_index=issued["step_index"],
        provenance="dispatch",
    )
    continuity.record_tool_started(action)
    continuity.record_tool_completed(
        action_id=action.action_id,
        tool=action.tool,
        success=success,
        summary=summary,
    )


def test_restart_after_observe_continues_with_the_next_step(continuity_env):
    eid, cid = engagement_id(), "RUN-restart-4"
    worker = new_worker()
    init = start(worker, engagement_id=eid, continuity_id=cid)
    issued = worker.handle_agent_next({"session_id": init["session_id"]})
    _record_dispatch(eid, cid, issued, success=True, summary="clean run")
    ack = worker.handle_agent_observe(
        {
            "session_id": init["session_id"],
            "action_id": issued["action_id"],
            "tool": issued["tool"],
            "arguments": issued["arguments"],
            "success": True,
            "summary": "clean run",
            "result": {"endpoints": ["https://api.test/api/users"]},
        }
    )
    assert ack["recorded"] is True

    resumed = new_worker()
    init2 = start(resumed, engagement_id=eid, continuity_id=cid)
    memory = ContinuityMemory(
        get_continuity_journal(), None
    ).reconstruct(eid).memory

    assert init2["recovered"] is True
    assert [action["action_id"] for action in memory.completed_actions] == [
        issued["action_id"]
    ]
    nxt = resumed.handle_agent_next({"session_id": init2["session_id"]})
    assert nxt["step_index"] == 1
    assert nxt["action_id"] != issued["action_id"]


# --- 5/6. duplicate RPCs after a lost response -----------------------------


def test_duplicate_agent_next_returns_the_same_action(continuity_env):
    eid, cid = engagement_id(), "RUN-retry-next"
    worker = new_worker()
    init = start(worker, engagement_id=eid, continuity_id=cid)
    first = worker.handle_agent_next({"session_id": init["session_id"]})

    retry = worker.handle_agent_next(
        {"session_id": init["session_id"], "last_action_id": first["action_id"]}
    )

    assert retry["action_id"] == first["action_id"]
    assert retry["replayed"] is True
    assert len(journal_events(eid, LLM_DECISION)) == 1


def test_duplicate_agent_observe_is_reconciled_without_duplicating_history(continuity_env):
    eid, cid = engagement_id(), "RUN-retry-observe"
    from agent.continuity_session import ContinuitySession

    worker = new_worker()
    init = start(worker, engagement_id=eid, continuity_id=cid)
    issued = worker.handle_agent_next({"session_id": init["session_id"]})
    continuity = ContinuitySession(
        resolve_identity(eid, cid), get_continuity_journal(), get_snapshot_store()
    )
    continuity.record_tool_started(
        __import__("agent.continuity_session", fromlist=["IssuedAction"]).IssuedAction(
            action_id=issued["action_id"],
            tool=issued["tool"],
            arguments=issued["arguments"],
            plan_id=issued["plan_id"],
            step_index=issued["step_index"],
            provenance="dispatch",
        )
    )
    observation = {
        "session_id": init["session_id"],
        "action_id": issued["action_id"],
        "tool": issued["tool"],
        "arguments": issued["arguments"],
        "success": True,
        "summary": "found an endpoint",
        "result": {"endpoints": ["https://api.test/api/users"]},
    }

    first = worker.handle_agent_observe(observation)
    after_first = len(journal_events(eid, OBSERVATION_RECORDED))
    second = worker.handle_agent_observe(observation)

    assert first["recorded"] is True and second["recorded"] is True
    assert second["reconciled"] is True
    # The duplicate is acknowledged, not recorded again: the completion and the
    # observation set are unchanged by the retry.
    assert len(journal_events(eid, TOOL_COMPLETED)) == 1
    assert len(journal_events(eid, OBSERVATION_RECORDED)) == after_first
    assert after_first >= 1


# --- 7/8/9. authorization and durability failures --------------------------


def test_changed_scope_stops_the_resume(continuity_env, monkeypatch):
    eid, cid = engagement_id(), "RUN-scope-changed"
    start(new_worker(), engagement_id=eid, continuity_id=cid)

    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "other.test")
    blocked = start(new_worker(), engagement_id=eid, continuity_id=cid)

    assert blocked["done"] is True
    assert blocked["authorization_changed"] is True
    assert "authorization changed" in blocked["error"]
    assert blocked["authorization"]["policy"] == "allowlist"


def test_unavailable_authority_stops_the_resume(continuity_env, monkeypatch):
    eid, cid = engagement_id(), "RUN-scope-unavailable"
    start(new_worker(), engagement_id=eid, continuity_id=cid)

    from orchestrator_pkg.engagement.engagement_service import EngagementService

    def broken(_engagement_id):
        raise RuntimeError("connection refused")

    # The record API is the authority every reader uses; patching the older
    # convenience wrapper would no longer reach the resume decision.
    monkeypatch.setattr(
        EngagementService, "load_authorized_scope_record", staticmethod(broken)
    )
    blocked = start(new_worker(), engagement_id=eid, continuity_id=cid)

    assert blocked["done"] is True
    assert blocked["authorization_changed"] is True
    assert "authority unavailable" in blocked["error"]


def test_unavailable_journal_is_not_reported_as_a_fresh_engagement(continuity_env, tmp_path, monkeypatch):
    eid, cid = engagement_id(), "RUN-journal-down"
    start(new_worker(), engagement_id=eid, continuity_id=cid)
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("x")
    reset_continuity_journal()
    monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(blocker / "continuity.db"))

    refused = start(new_worker(), engagement_id=eid, continuity_id=cid)

    assert refused["done"] is True
    assert refused["continuity_unavailable"] is True
    assert "refusing" in refused["error"]


# --- incomplete reconstruction, ambiguity, replan identity -----------------


def test_incomplete_reconstruction_refuses_to_resume(continuity_env):
    """A corrupt or newer event must stop the resume, not yield a stale plan."""
    import sqlite3

    eid, cid = engagement_id(), "RUN-incomplete"
    start(new_worker(), engagement_id=eid, continuity_id=cid)
    with sqlite3.connect(str(continuity_env)) as conn:
        sequence = conn.execute(
            "SELECT COALESCE(MAX(sequence), 0) + 1 FROM agent_continuity_events"
            " WHERE engagement_id = ?",
            (eid,),
        ).fetchone()[0]
        conn.execute(
            "INSERT INTO agent_continuity_events (engagement_id, sequence, event_type,"
            " phase, session_id, action_id, tool, payload, recorded_at)"
            " VALUES (?, ?, 'quantum_decision', '', '', '', '', '{}',"
            " '2026-01-01T00:00:00+00:00')",
            (eid, sequence),
        )

    refused = start(new_worker(), engagement_id=eid, continuity_id=cid)

    assert refused["done"] is True
    assert refused.get("continuity_incomplete") is True
    assert any("quantum_decision" in problem for problem in refused["problems"])
    # No session was restored to issue actions from a stale plan.
    assert "plan" not in refused


def test_ambiguous_action_stays_unresolved_and_is_not_a_failure(continuity_env):
    eid, cid = engagement_id(), "RUN-ambiguous"
    worker = new_worker()
    init = start(worker, engagement_id=eid, continuity_id=cid)
    issued = worker.handle_agent_next({"session_id": init["session_id"]})
    _record_dispatch_started_only(eid, cid, issued)

    resumed = new_worker()
    init2 = start(resumed, engagement_id=eid, continuity_id=cid)
    nxt = resumed.handle_agent_next({"session_id": init2["session_id"]})
    assert nxt["requires_reconciliation"] is True

    ack = resumed.handle_agent_observe(
        {
            "session_id": init2["session_id"],
            "action_id": issued["action_id"],
            "tool": issued["tool"],
            "arguments": issued["arguments"],
            "success": False,
            "ambiguous": True,
            "summary": "worker restarted before the result was recorded",
        }
    )

    memory = ContinuityMemory(get_continuity_journal(), None).reconstruct(eid).memory
    assert ack["recorded"] is True and ack["ambiguous"] is True
    # Still unfinished, flagged ambiguous, and NOT counted as a failed approach.
    assert [a["action_id"] for a in memory.incomplete_actions] == [issued["action_id"]]
    assert memory.incomplete_actions[0].get("ambiguous") is True
    assert [a["action_id"] for a in memory.ambiguous_actions] == [issued["action_id"]]
    assert memory.failed_approaches == []
    assert journal_events(eid, TOOL_COMPLETED) == []
    # And it is still not re-executed.
    again = resumed.handle_agent_next({"session_id": init2["session_id"]})
    assert again.get("requires_reconciliation") is True
    assert again["action_id"] == issued["action_id"]


def _record_dispatch_started_only(eid, cid, issued):
    from agent.continuity_session import ContinuitySession, IssuedAction

    continuity = ContinuitySession(
        resolve_identity(eid, cid), get_continuity_journal(), get_snapshot_store()
    )
    continuity.record_tool_started(
        IssuedAction(
            action_id=issued["action_id"],
            tool=issued["tool"],
            arguments=issued["arguments"],
            plan_id=issued["plan_id"],
            step_index=issued["step_index"],
            provenance="dispatch",
        )
    )


def test_replan_is_recorded_as_a_new_plan_and_survives_restart(continuity_env, monkeypatch):
    eid, cid = engagement_id(), "RUN-replan"
    worker = new_worker()
    init = start(worker, engagement_id=eid, continuity_id=cid, tools=["recon_tool"])
    first = worker.handle_agent_next({"session_id": init["session_id"]})
    worker.handle_agent_observe(
        {
            "session_id": init["session_id"],
            "action_id": first["action_id"],
            "tool": first["tool"],
            "arguments": first["arguments"],
            "success": True,
            "summary": "clean",
        }
    )
    assert worker.handle_agent_next({"session_id": init["session_id"]})["done"] is True

    # Exhausted plan + a replan trigger: the replacement plan gets its own identity.
    monkeypatch.setattr(
        worker,
        "_replan",
        lambda session: {
            "tool_order": ["scan_tool", "extra_tool"],
            "source": "deterministic",
            "arguments": [{}, {}],
            "reasoning": "replanned after recon",
        },
    )
    replanned = worker.handle_agent_next(
        {"session_id": init["session_id"], "trigger": "stuck"}
    )
    assert replanned["plan_id"] != first["plan_id"]
    assert replanned["step_index"] == 0
    assert replanned["action_id"] != first["action_id"]

    plans = journal_events(eid, PLAN_RECORDED)
    assert [p.payload["plan_id"] for p in plans] == [first["plan_id"], replanned["plan_id"]]
    assert [step["tool"] for step in plans[-1].payload["steps"]] == ["scan_tool", "extra_tool"]

    restored = start(new_worker(), engagement_id=eid, continuity_id=cid)
    assert restored["restored_plan"] is True
    assert restored["plan"] == ["scan_tool", "extra_tool"]


# --- 10/11. identity boundaries --------------------------------------------


def test_two_continuity_ids_cannot_share_one_engagement(continuity_env):
    eid = engagement_id()
    start(new_worker(), engagement_id=eid, continuity_id="RUN-owner")

    conflict = start(new_worker(), engagement_id=eid, continuity_id="RUN-intruder")

    assert conflict["done"] is True
    assert conflict["authorization_changed"] is True
    assert "refusing to merge" in conflict["error"]


def test_phases_of_one_run_share_continuity_and_keep_plan_history(continuity_env):
    eid, cid = engagement_id(), "RUN-phases"
    recon = start(new_worker(), engagement_id=eid, continuity_id=cid, phase="recon")
    scan = start(
        new_worker(),
        engagement_id=eid,
        continuity_id=cid,
        phase="scan",
        tools=["scan_tool", "extra_tool"],
    )

    assert recon["continuity_id"] == scan["continuity_id"] == cid
    assert scan["recovered"] is True
    assert scan["plan"] == ["scan_tool", "extra_tool"]
    memory = ContinuityMemory(get_continuity_journal(), None).reconstruct(eid).memory
    assert memory.plan["phase"] == "scan"
    assert [step["tool"] for step in memory.plan["steps"]] == ["scan_tool", "extra_tool"]
    assert memory.plan_history, "the recon plan should be preserved as history"
    assert [step["tool"] for step in memory.plan_history[-1]["steps"]] == recon["plan"]


# --- 12/13. compaction and a real second process ---------------------------


def test_resume_after_compaction_restores_the_same_state(continuity_env):
    from agent.continuity_compactor import ContinuityCompactor
    from agent.continuity_session import ContinuitySession, IssuedAction

    eid, cid = engagement_id(), "RUN-compacted"
    worker = new_worker()
    init = start(worker, engagement_id=eid, continuity_id=cid)
    issued = worker.handle_agent_next({"session_id": init["session_id"]})
    continuity = ContinuitySession(
        resolve_identity(eid, cid), get_continuity_journal(), get_snapshot_store()
    )
    continuity.record_tool_started(
        IssuedAction(
            action_id=issued["action_id"],
            tool=issued["tool"],
            arguments=issued["arguments"],
            plan_id=issued["plan_id"],
            step_index=issued["step_index"],
            provenance="dispatch",
        )
    )
    continuity.record_tool_completed(
        action_id=issued["action_id"], tool=issued["tool"], success=True, summary="ok"
    )
    compactor = ContinuityCompactor(
        get_continuity_journal(), get_snapshot_store()
    )
    pacompacted = compactor.compact(eid, force=True)
    before = ContinuityMemory(get_continuity_journal(), None).reconstruct(eid).memory

    resumed = new_worker()
    init2 = start(resumed, engagement_id=eid, continuity_id=cid)
    after = ContinuityMemory(get_continuity_journal(), None).reconstruct(eid).memory

    assert init2["recovered"] is True
    assert init2["restored_plan"] is True
    assert before.plan["next_index"] == after.plan["next_index"]
    assert [a["action_id"] for a in before.completed_actions] == [
        a["action_id"] for a in after.completed_actions
    ]
    nxt = resumed.handle_agent_next({"session_id": init2["session_id"]})
    assert nxt["step_index"] == 1
    assert pacompacted.snapshot.covered_through_sequence > 0


def test_a_completely_new_python_process_continues_the_same_session(continuity_env, tmp_path):
    eid, cid = engagement_id(), "RUN-fresh-process"
    worker = new_worker()
    init = start(worker, engagement_id=eid, continuity_id=cid)
    issued = worker.handle_agent_next({"session_id": init["session_id"]})

    script = f"""
import json
from mcp_server import MCPServer, ToolDefinition

server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")
for name in ("recon_tool", "scan_tool"):
    server.register_tool(ToolDefinition(name=name, command=name))
init = server.handle_agent_init({{
    "engagementId": {eid!r},
    "continuityId": {cid!r},
    "target": "https://api.test",
    "phase": "recon",
    "pipeline": [{{"tool": "recon_tool"}}, {{"tool": "scan_tool"}}],
    "objective": "assess the API",
}})
nxt = server.handle_agent_next({{"session_id": init["session_id"]}})
print(json.dumps({{
    "recovered": init["recovered"],
    "continuity_id": init["continuity_id"],
    "plan_step": init["plan_step"],
    "outstanding": (init["outstanding_action"] or {{}}).get("action_id"),
    "action_id": nxt.get("action_id"),
    "status": nxt.get("status"),
    "tool": nxt.get("tool"),
}}))
"""
    completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        capture_output=True,
        text=True,
        timeout=180,
        env=os.environ.copy(),
    )
    assert completed.returncode == 0, completed.stderr[-2500:]
    payload = json.loads(completed.stdout.strip().splitlines()[-1])

    assert payload["recovered"] is True
    assert payload["continuity_id"] == cid
    assert payload["outstanding"] == issued["action_id"]
    assert payload["action_id"] == issued["action_id"]
    assert payload["status"] == "ambiguous"
    assert payload["tool"] == issued["tool"]
    # The restarted process added nothing to the decision history.
    assert len(journal_events(eid, LLM_DECISION)) == 1
