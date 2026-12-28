"""Regression tests for the collaborative agents corrective audit.

These tests assert on runtime behaviour: the persisted authorization grant,
the result a ReAct model receives, non-blocking delegation, lifecycle
recovery, independent verification, journal wiring and the TUI helper.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from agent.collaboration.authority import (
    DelegationAuthority,
    DelegationDenied,
)
from agent.collaboration.runtime import CollaborativeRuntime
from agent.collaboration.store import (
    CollaborationStore,
    PostgresCollaborationStore,
    create_collaboration_store,
)
from agent.collaboration.tools import dispatch_collaboration_tool

WORKERS_DIR = Path(__file__).resolve().parent.parent


def _authority(tmp_path: Path, name: str = "collab.db") -> DelegationAuthority:
    return DelegationAuthority(store=CollaborationStore(tmp_path / name))


# ── A. Tool authorization (P0) ──────────────────────────────────────────


class TestToolAuthorization:
    def test_three_generation_tool_escalation_is_refused(self, tmp_path):
        auth = _authority(tmp_path)
        root = auth.create_root(
            "ENG-AUTHZ",
            role="Authority Coordinator",
            objective="root",
            tool_authorization=["httpx", "nmap"],
        )
        # Child requests no tools: it inherits the parent's exact grant and the
        # persisted row must store that effective grant, not [].
        child = auth.delegate(root["id"], objective="specialist work", reason="need help")
        assert child["tool_authorization"] == ["httpx", "nmap"]
        assert auth.is_tool_authorized(child["id"], "httpx") is True
        assert auth.is_tool_authorized(child["id"], "sqlmap") is False

        # Grandchild cannot request a tool outside the inherited grant.
        with pytest.raises(DelegationDenied) as excinfo:
            auth.delegate(
                child["id"],
                objective="grandchild escalation",
                reason="try extra tool",
                tool_authorization=["sqlmap"],
            )
        assert excinfo.value.reason == "tool_escape"

        # A grandchild that narrows is allowed; its own child inherits the
        # narrowed grant, not the root's original grant.
        grandchild = auth.delegate(
            child["id"],
            objective="grandchild narrowed",
            reason="narrow tools",
            tool_authorization=["httpx"],
        )
        assert grandchild["tool_authorization"] == ["httpx"]
        great = auth.delegate(
            grandchild["id"], objective="great-grandchild work", reason="inherit"
        )
        assert great["tool_authorization"] == ["httpx"]
        with pytest.raises(DelegationDenied) as excinfo:
            auth.delegate(
                great["id"],
                objective="level four",
                reason="depth cap",
            )
        assert excinfo.value.reason == "max_depth"
        assert auth.is_tool_authorized(great["id"], "nmap") is False
        assert auth.is_tool_authorized(great["id"], "httpx") is True

    def test_empty_parent_grant_fails_closed(self, tmp_path):
        auth = _authority(tmp_path)
        root = auth.create_root("ENG-DENY", role="Coordinator", objective="root")
        assert root["tool_authorization"] == []
        assert auth.is_tool_authorized(root["id"], "httpx") is False
        with pytest.raises(DelegationDenied) as excinfo:
            auth.delegate(
                root["id"],
                objective="child asks for tool",
                reason="x",
                tool_authorization=["httpx"],
            )
        assert excinfo.value.reason == "tool_escape"
        child = auth.delegate(root["id"], objective="child inherits none", reason="x")
        assert child["tool_authorization"] == []
        assert auth.is_tool_authorized(child["id"], "httpx") is False
        with pytest.raises(DelegationDenied) as excinfo:
            auth.authorize_tool(child["id"], "httpx")
        assert excinfo.value.reason == "tool_escape"

    def test_explicit_empty_grant_authorizes_no_tools(self, tmp_path):
        auth = _authority(tmp_path, "empty-grant.db")
        root = auth.create_root(
            "ENG-EMPTY",
            role="Coordinator",
            objective="root",
            tool_authorization=["*"],
        )
        # An explicit empty grant (what the TUI task tool sends when every
        # tool resolves to deny) must not fall back to inheriting the
        # parent's wildcard grant.
        child = auth.delegate(
            root["id"],
            objective="no tools allowed",
            reason="restricted child",
            tool_authorization=[],
        )
        assert child["tool_authorization"] == []
        assert auth.is_tool_authorized(child["id"], "httpx") is False
        grandchild = auth.delegate(
            child["id"],
            objective="no tools grandchild",
            reason="restricted grandchild",
            tool_authorization=[],
        )
        assert grandchild["tool_authorization"] == []
        assert auth.is_tool_authorized(grandchild["id"], "httpx") is False

    def test_wildcard_root_allows_narrowing_children(self, tmp_path):
        auth = _authority(tmp_path)
        root = auth.create_root(
            "ENG-WILD",
            role="Coordinator",
            objective="root",
            tool_authorization=["*"],
        )
        child = auth.delegate(
            root["id"],
            objective="child",
            reason="x",
            tool_authorization=["httpx"],
        )
        assert child["tool_authorization"] == ["httpx"]
        assert auth.is_tool_authorized(child["id"], "httpx") is True
        assert auth.is_tool_authorized(child["id"], "sqlmap") is False

    def test_react_execution_boundary_enforces_grant(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
        monkeypatch.setenv("ARGUS_COLLABORATION_DB", str(tmp_path / "exec.db"))
        from agent.react_agent import ReActAgent
        from agent.tool_registry import ToolRegistry

        auth = _authority(tmp_path, "exec-auth.db")
        root = auth.create_root(
            "ENG-EXEC",
            role="Coordinator",
            objective="root",
            tool_authorization=["httpx"],
        )
        child = auth.delegate(
            root["id"],
            objective="gated child",
            reason="inherit httpx",
        )
        child["status"] = "running"
        runtime = CollaborativeRuntime(authority=auth)
        handle = runtime.handle(child)
        agent = ReActAgent(
            ToolRegistry(),
            engagement_id="ENG-EXEC",
            phase="recon",
            collaboration_handle=handle,
        )
        agent.registry.register(
            "httpx",
            lambda **kwargs: "ok",
            {
                "name": "httpx",
                "description": "http",
                "parameters": [{"name": "target", "type": "string", "required": False}],
            },
        )
        agent.registry.register(
            "sqlmap",
            lambda **kwargs: "should not run",
            {
                "name": "sqlmap",
                "description": "sql",
                "parameters": [{"name": "target", "type": "string", "required": False}],
            },
        )
        from agent.agent_action import AgentAction

        denied = agent._execute_with_recovery(AgentAction(tool="sqlmap", arguments={}))
        assert denied.success is False
        assert "not authorized" in denied.error.lower()
        # A collaboration meta-tool is not blocked by the target-tool grant.
        tool_result = agent.registry.get_tool("collaboration_hierarchy")()
        assert tool_result.success is True


# ── B. ReAct tool wrapper returns results (P0) ──────────────────────────


def test_react_collaboration_wrappers_return_agent_results(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_COLLABORATION_DB", str(tmp_path / "wrapper.db"))
    from agent.agent_result import AgentResult
    from agent.react_agent import ReActAgent
    from agent.tool_registry import ToolRegistry

    auth = _authority(tmp_path, "wrapper-auth.db")
    runtime = CollaborativeRuntime(authority=auth)
    handle = runtime.create_root(
        "ENG-WRAP",
        role="Coordinator",
        objective="root",
        tool_authorization=["*"],
        executor_factory=lambda record, child_handle: (
            lambda rec, h: {"status": "completed", "summary": "child done"}
        ),
    )
    agent = ReActAgent(
        ToolRegistry(),
        engagement_id="ENG-WRAP",
        phase="recon",
        collaboration_handle=handle,
    )
    for name in ("delegate_agent", "query_discoveries", "read_agent_messages", "collaboration_hierarchy"):
        result = agent.registry.get_tool(name)(
            **(
                {"objective": "child", "reason": "work", "wait": "true"}
                if name == "delegate_agent"
                else {}
            )
        )
        assert isinstance(result, AgentResult)
        assert result.success is True
        assert result.output not in (None, "", "None")
        json.loads(result.output)


# ── C. Non-blocking delegation ──────────────────────────────────────────


def test_delegate_tool_is_non_blocking_and_result_is_collectable(tmp_path):
    auth = _authority(tmp_path)
    runtime = CollaborativeRuntime(authority=auth)
    started = threading.Event()
    release = threading.Event()

    def executor(record, handle):
        started.set()
        assert release.wait(5)
        return {
            "status": "completed",
            "summary": "slow child finished",
            "findings": [{"title": "found", "evidence_refs": ["ev-child-1"]}],
            "evidence_refs": ["ev-child-1"],
        }

    root = runtime.create_root(
        "ENG-ASYNC",
        role="Authority Coordinator",
        objective="coordinate",
        session_id="s",
        tool_authorization=["*"],
        executor_factory=lambda record, handle: executor,
    )
    try:
        started_at = time.monotonic()
        outcome = dispatch_collaboration_tool(
            root,
            "delegate_agent",
            {"objective": "slow child work", "role": "Specialist", "reason": "parallel work"},
        )
        elapsed = time.monotonic() - started_at
        assert outcome["success"] is True
        payload = json.loads(outcome["output"])
        assert payload["status"] == "running"
        assert elapsed < 1.0
        child_id = payload["agent_id"]
        assert started.wait(2), "child executor did not start"

        # The parent is free while the child runs: it can publish and query
        # shared intelligence and send the child a message.
        published = dispatch_collaboration_tool(
            root,
            "publish_discovery",
            {"discovery_type": "endpoint", "summary": "/while-child-runs"},
        )
        assert published["success"] is True
        queried = dispatch_collaboration_tool(
            root, "query_discoveries", {"query": "while-child-runs"}
        )
        assert json.loads(queried["output"])["discoveries"]
        sent = dispatch_collaboration_tool(
            root,
            "send_agent_message",
            {
                "recipient_id": child_id,
                "message_type": "INFORMATION",
                "payload": json.dumps({"hint": "check orders"}),
            },
        )
        assert sent["success"] is True
        assert root.record["id"] != child_id
    finally:
        release.set()

    collected = dispatch_collaboration_tool(root, "wait_for_agent", {"agent_id": child_id})
    assert collected["success"] is True
    result = json.loads(collected["output"])
    assert result["status"] == "completed"
    assert result["summary"] == "slow child finished"
    child_row = auth.get_agent(child_id)
    assert child_row["status"] == "completed"


# ── D. Lifecycle recovery ───────────────────────────────────────────────


class TestLifecycleRecovery:
    def test_completed_root_is_reused_and_orphans_reconciled(self, tmp_path):
        auth = _authority(tmp_path)
        runtime = CollaborativeRuntime(authority=auth)
        root = runtime.root_for_session(
            "ENG-RESUME",
            session_key="session-a",
            objective="phase coordination",
            execution_mode="blitz",
            tool_authorization=["*"],
        )
        orphan = auth.delegate(
            root.agent_id,
            objective="orphaned investigation",
            reason="started before crash",
        )
        auth.update_status(orphan["id"], "running", progress="in progress")
        root.authority.send_message(
            orphan["id"],
            root.agent_id,
            "STATUS_UPDATE",
            payload={"progress": 50},
        )
        discovery = root.publish_discovery("endpoint", "/orphan-preserved")
        root.complete("phase finished")

        # A fresh runtime simulates a restarted process.
        restarted = CollaborativeRuntime(authority=auth)
        resumed = restarted.root_for_session(
            "ENG-RESUME",
            session_key="session-a",
            objective="phase coordination",
            execution_mode="blitz",
            tool_authorization=["*"],
        )
        assert resumed.agent_id == root.agent_id
        assert resumed.refresh()["status"] == "running"
        assert resumed.refresh()["completed_at"] == ""
        reconciled = auth.get_agent(orphan["id"])
        assert reconciled["status"] == "failed"
        assert "orphaned" in reconciled["error"]
        # Hierarchy, messages and discoveries survive the interruption.
        hierarchy = resumed.hierarchy()
        assert hierarchy["children"][0]["id"] == orphan["id"]
        assert hierarchy["children"][0]["parent_agent_id"] == root.agent_id
        assert any(
            "/orphan-preserved" in str(row.get("summary"))
            for row in auth.query_discoveries(root.agent_id)
        )
        assert discovery["id"]
        inbox = auth.list_messages(root.agent_id)
        assert any(m["message_type"] == "BLOCKER" for m in inbox)
        events = auth.store.list_events("ENG-RESUME")
        assert any(e["event_type"] == "agent_reconciled" for e in events)
        # The resumed root can delegate again (orphan does not hold the slot).
        fresh = auth.delegate(
            root.agent_id, objective="new work after resume", reason="continue"
        )
        assert fresh["depth"] == 1

    def test_duplicate_objective_unblocked_after_orphan_reconcile(self, tmp_path):
        auth = _authority(tmp_path)
        runtime = CollaborativeRuntime(authority=auth)
        root = runtime.create_root(
            "ENG-UNBLOCK",
            role="Coordinator",
            objective="root",
            tool_authorization=["*"],
        )
        orphan = auth.delegate(
            root.agent_id,
            objective="stuck objective",
            reason="crashed worker",
        )
        auth.update_status(orphan["id"], "running")
        runtime.reconcile("ENG-UNBLOCK", keep_agent_ids={root.agent_id})
        again = auth.delegate(
            root.agent_id, objective="stuck objective", reason="retry after reconcile"
        )
        assert again["id"] != orphan["id"]
        assert auth.get_agent(orphan["id"])["status"] == "failed"

    def test_root_for_session_reconciles_only_selected_hierarchy(self, tmp_path):
        auth = _authority(tmp_path)
        runtime = CollaborativeRuntime(authority=auth)
        root_a = runtime.root_for_session(
            "ENG-SCOPED",
            session_key="session-a",
            objective="phase a",
            tool_authorization=["*"],
        )
        root_b = runtime.root_for_session(
            "ENG-SCOPED",
            session_key="session-b",
            objective="phase b",
            tool_authorization=["*"],
        )
        child_a = auth.delegate(
            root_a.agent_id, objective="child a", reason="worker a"
        )
        child_b = auth.delegate(
            root_b.agent_id, objective="child b", reason="worker b"
        )
        auth.update_status(child_a["id"], "running")
        auth.update_status(child_b["id"], "running")

        restarted = CollaborativeRuntime(authority=auth)
        resumed = restarted.root_for_session(
            "ENG-SCOPED",
            session_key="session-a",
            objective="phase a",
            tool_authorization=["*"],
        )
        assert resumed.agent_id == root_a.agent_id
        # The selected hierarchy is reconciled, while another active root in
        # the same engagement is left untouched.
        assert auth.get_agent(child_a["id"])["status"] == "failed"
        assert "orphaned" in auth.get_agent(child_a["id"])["error"]
        assert auth.get_agent(root_b.agent_id)["status"] == "running"
        assert auth.get_agent(child_b["id"])["status"] == "running"
        assert auth.get_agent(child_b["id"]).get("error", "") == ""

    def test_persisted_lease_protects_live_worker_and_expired_lease_fails(self, tmp_path):
        auth = _authority(tmp_path)
        runtime = CollaborativeRuntime(authority=auth)
        root = runtime.create_root(
            "ENG-LEASE",
            role="Coordinator",
            objective="root",
            tool_authorization=["*"],
        )
        live = auth.delegate(root.agent_id, objective="live worker", reason="x")
        dead = auth.delegate(root.agent_id, objective="dead worker", reason="x")
        auth.update_status(live["id"], "running")
        auth.update_status(dead["id"], "running")
        auth.store.set_lease(live["id"], "ENG-LEASE", "other-live-worker", 60.0)
        auth.store.set_lease(dead["id"], "ENG-LEASE", "dead-worker", 0.1)
        expired = (datetime.now(UTC) - timedelta(seconds=5)).isoformat()
        with auth.store.transaction() as conn:
            conn.execute(
                "UPDATE collab_agent_leases SET expires_at = ? WHERE agent_id = ?",
                (expired, dead["id"]),
            )

        # A separate runtime must trust persisted leases, not process-local
        # live-agent memory: only the expired lease is reconciled.
        restarted = CollaborativeRuntime(authority=auth)
        reconciled = restarted.reconcile(
            "ENG-LEASE", root_agent_id=root.agent_id, keep_agent_ids={root.agent_id}
        )
        reconciled_ids = {row["id"] for row in reconciled}
        assert live["id"] not in reconciled_ids
        assert dead["id"] in reconciled_ids
        assert auth.get_agent(live["id"])["status"] == "running"
        assert auth.get_agent(dead["id"])["status"] == "failed"
        assert auth.store.get_lease(live["id"]) is not None
        assert auth.store.get_lease(dead["id"]) is None

        # Once the live lease expires the same worker is stale and reconciled.
        with auth.store.transaction() as conn:
            conn.execute(
                "UPDATE collab_agent_leases SET expires_at = ? WHERE agent_id = ?",
                (expired, live["id"]),
            )
        reconciled_after = restarted.reconcile(
            "ENG-LEASE", root_agent_id=root.agent_id, keep_agent_ids={root.agent_id}
        )
        assert live["id"] in {row["id"] for row in reconciled_after}
        assert auth.get_agent(live["id"])["status"] == "failed"
        assert auth.store.get_lease(live["id"]) is None


# ── E. Challenge and independent verification workflow ──────────────────


class TestChallengeVerification:
    def test_challenge_launches_independent_verifier_and_tracks_result(self, tmp_path):
        auth = _authority(tmp_path)
        runtime = CollaborativeRuntime(authority=auth)
        root_handle = runtime.create_root(
            "ENG-CHALLENGE",
            role="Authority Coordinator",
            objective="coordinate",
            session_id="s",
            tool_authorization=["*"],
        )
        origin = auth.delegate(
            root_handle.agent_id,
            objective="discover public orders endpoint",
            reason="specialist",
            tool_authorization=["httpx"],
        )
        challenger = auth.delegate(
            root_handle.agent_id,
            objective="check peer findings",
            reason="independent review",
            tool_authorization=["httpx"],
        )
        origin_handle = runtime.handle(origin["id"])
        challenger_handle = runtime.handle(challenger["id"])
        discovery = origin_handle.publish_discovery(
            "endpoint",
            "/api/orders is public",
            evidence_refs=["ev-origin-1"],
        )

        with pytest.raises(DelegationDenied) as excinfo:
            origin_handle.challenge_discovery(
                discovery["id"], "own claim", executor=lambda *_: {}
            )
        assert excinfo.value.reason == "self_verification"

        def verifier_executor(record, handle):
            # The independent child receives the verification request message.
            inbox = handle.receive(unacknowledged=False)
            assert any(
                m["message_type"] == "VERIFICATION_REQUEST"
                and m["correlation_id"] == discovery["id"]
                for m in inbox
            )
            assert handle.depth == 2
            return {
                "status": "completed",
                "summary": "could not reproduce the exposure",
                "verification_outcome": "disproved",
                "evidence_refs": ["ev-verify-1"],
            }

        result = challenger_handle.challenge_discovery(
            discovery["id"],
            "claim does not reproduce",
            execute=True,
            wait=True,
            executor=verifier_executor,
        )
        assert result["status"] == "completed"
        assert result["verification"]["verification_status"] == "disproved"
        verifier_id = result["verifier_agent_id"]
        verifier_row = auth.get_agent(verifier_id)
        assert verifier_row["role"] == "Verification Agent"
        assert verifier_row["task_type"] == "verification"
        assert verifier_row["depth"] == 2
        assert verifier_row["parent_agent_id"] == challenger["id"]

        updated = auth.store.get_discovery(discovery["id"])
        assert updated["status"] == "disproved"
        assert "ev-verify-1" in updated["evidence_refs"]
        assert "ev-origin-1" in updated["evidence_refs"]

        # Challenge went to the origin; verification result returned to the
        # challenger with the same correlation id.
        origin_messages = auth.list_messages(origin["id"])
        assert any(
            m["message_type"] == "CHALLENGE"
            and m["correlation_id"] == discovery["id"]
            and m["sender_id"] == challenger["id"]
            for m in origin_messages
        )
        challenger_messages = auth.list_messages(challenger["id"])
        result_msg = next(
            m
            for m in challenger_messages
            if m["message_type"] == "VERIFICATION_RESULT"
            and m["correlation_id"] == discovery["id"]
        )
        assert result_msg["sender_id"] == verifier_id
        assert result_msg["payload"]["verification_status"] == "disproved"
        assert result_msg["evidence_refs"] == ["ev-verify-1"]

        # The discovery origin cannot verify its own claim.
        with pytest.raises(DelegationDenied) as excinfo:
            auth.record_verification_result(
                origin["id"], discovery["id"], "verified", evidence_refs=["forged"]
            )
        assert excinfo.value.reason == "self_verification"

    def test_challenge_tool_surface_returns_result_and_verifies(self, tmp_path):
        auth = _authority(tmp_path)
        runtime = CollaborativeRuntime(authority=auth)
        root_handle = runtime.create_root(
            "ENG-TOOL-VERIFY",
            role="Coordinator",
            objective="coordinate",
            session_id="s",
            tool_authorization=["*"],
        )
        origin = auth.delegate(root_handle.agent_id, objective="origin work", reason="x")
        challenger = auth.delegate(root_handle.agent_id, objective="challenger work", reason="x")
        origin_handle = runtime.handle(origin["id"])

        def verifier_executor(record, handle):
            return {
                "status": "completed",
                "summary": "confirmed independently",
                "verification_outcome": "verified",
                "evidence_refs": ["ev-verify-tool"],
            }

        challenger_handle = runtime.handle(
            challenger["id"],
            executor_factory=lambda record, handle: verifier_executor,
        )
        discovery = origin_handle.publish_discovery(
            "hypothesis", "admin route is exposed", evidence_refs=["ev-1"]
        )
        result = dispatch_collaboration_tool(
            challenger_handle,
            "challenge_discovery",
            {"discovery_id": discovery["id"], "reason": "needs independent proof"},
        )
        assert result["success"] is True
        payload = json.loads(result["output"])
        assert payload["status"] == "running"
        verifier_id = payload["verification_agent_id"]
        assert verifier_id
        collected = dispatch_collaboration_tool(
            challenger_handle, "wait_for_agent", {"agent_id": verifier_id}
        )
        assert collected["success"] is True
        verification = json.loads(collected["output"])["result"].get("verification") or {}
        assert verification.get("verification_status") == "verified"
        assert auth.store.get_discovery(discovery["id"])["status"] == "verified"

    def test_verification_request_selects_independent_peer(self, tmp_path):
        auth = _authority(tmp_path)
        root = auth.create_root(
            "ENG-REQVER",
            role="Coordinator",
            objective="root",
            tool_authorization=["*"],
        )
        origin = auth.delegate(root["id"], objective="origin", reason="x")
        peer = auth.delegate(
            root["id"],
            objective="peer",
            reason="x",
        )
        discovery = auth.publish_discovery(
            origin["id"], "endpoint", "/claimed", evidence_refs=["ev-1"]
        )
        outcome = auth.request_verification(
            origin["id"], discovery["id"], reason="please verify"
        )
        assert outcome["verifier_agent_id"] == peer["id"]
        inbox = auth.read_messages(peer["id"])
        assert inbox[0]["message_type"] == "VERIFICATION_REQUEST"
        assert inbox[0]["correlation_id"] == discovery["id"]
        verified = auth.record_verification_result(
            peer["id"],
            discovery["id"],
            "verified",
            evidence_refs=["ev-peer-1"],
        )
        assert verified["verification_status"] == "verified"
        assert auth.store.get_discovery(discovery["id"])["status"] == "verified"

    def test_unassigned_same_engagement_verifier_is_rejected_before_discovery_change(
        self, tmp_path
    ):
        auth = _authority(tmp_path)
        root = auth.create_root(
            "ENG-VERIFY-AUTH",
            role="Coordinator",
            objective="root",
            tool_authorization=["*"],
        )
        origin = auth.delegate(root["id"], objective="origin claim", reason="x")
        assigned = auth.delegate(root["id"], objective="assigned peer", reason="x")
        other_root = auth.create_root(
            "ENG-VERIFY-AUTH",
            role="Coordinator",
            objective="other root",
            tool_authorization=["*"],
        )
        unassigned = auth.delegate(
            other_root["id"], objective="unassigned verifier", reason="x"
        )
        discovery = auth.publish_discovery(
            origin["id"], "endpoint", "/claimed", evidence_refs=["ev-1"]
        )

        # Same engagement and active, but no pending assignment: rejected
        # before any discovery status or evidence is changed.
        with pytest.raises(DelegationDenied) as excinfo:
            auth.record_verification_result(
                unassigned["id"],
                discovery["id"],
                "verified",
                evidence_refs=["forged-ev"],
            )
        assert excinfo.value.reason == "verification_not_assigned"
        unchanged = auth.store.get_discovery(discovery["id"])
        assert unchanged["status"] == "observed"
        assert "forged-ev" not in unchanged["evidence_refs"]

        with pytest.raises(DelegationDenied) as excinfo:
            auth.record_verification_result(
                assigned["id"],
                discovery["id"],
                "verified",
                evidence_refs=["forged-ev"],
            )
        assert excinfo.value.reason == "verification_not_assigned"
        unchanged = auth.store.get_discovery(discovery["id"])
        assert unchanged["status"] == "observed"
        assert "forged-ev" not in unchanged["evidence_refs"]

    def test_verification_assignment_requires_evidence_and_is_consumed_once(
        self, tmp_path
    ):
        auth = _authority(tmp_path)
        root = auth.create_root(
            "ENG-VERIFY-ONCE",
            role="Coordinator",
            objective="root",
            tool_authorization=["*"],
        )
        origin = auth.delegate(root["id"], objective="origin claim", reason="x")
        peer = auth.delegate(root["id"], objective="peer verifier", reason="x")
        inactive = auth.delegate(
            root["id"], objective="inactive verifier", reason="x"
        )
        discovery = auth.publish_discovery(
            origin["id"], "endpoint", "/claimed", evidence_refs=["ev-origin"]
        )
        requested = auth.request_verification(
            origin["id"],
            discovery["id"],
            verifier_agent_id=peer["id"],
            reason="verify independently",
        )
        assert requested["verifier_agent_id"] == peer["id"]
        assignments = auth.store.list_verification_assignments("ENG-VERIFY-ONCE")
        assert len(assignments) == 1
        assert assignments[0]["status"] == "pending"
        assert assignments[0]["verifier_agent_id"] == peer["id"]

        # Missing evidence is rejected and leaves the assignment pending.
        with pytest.raises(DelegationDenied) as excinfo:
            auth.record_verification_result(
                peer["id"], discovery["id"], "verified", evidence_refs=[]
            )
        assert excinfo.value.reason == "missing_evidence"
        assert (
            auth.store.list_verification_assignments("ENG-VERIFY-ONCE")[0]["status"]
            == "pending"
        )
        assert auth.store.get_discovery(discovery["id"])["status"] == "observed"

        # An assignment for one discovery cannot be reused for another claim.
        other_discovery = auth.publish_discovery(
            origin["id"], "endpoint", "/other", evidence_refs=["ev-origin-2"]
        )
        with pytest.raises(DelegationDenied) as excinfo:
            auth.record_verification_result(
                peer["id"],
                other_discovery["id"],
                "verified",
                evidence_refs=["ev-wrong-claim"],
            )
        assert excinfo.value.reason == "verification_not_assigned"
        assert (
            auth.store.get_discovery(other_discovery["id"])["status"]
            == "observed"
        )

        result = auth.record_verification_result(
            peer["id"],
            discovery["id"],
            "verified",
            evidence_refs=["ev-peer-1"],
            notes="reproduced",
        )
        assert result["verification_status"] == "verified"
        updated = auth.store.get_discovery(discovery["id"])
        assert updated["status"] == "verified"
        assert "ev-peer-1" in updated["evidence_refs"]
        consumed = auth.store.list_verification_assignments("ENG-VERIFY-ONCE")[0]
        assert consumed["status"] == "completed"
        assert consumed["consumed_at"]

        # The consumed assignment cannot be reused by a second submission.
        with pytest.raises(DelegationDenied) as excinfo:
            auth.record_verification_result(
                peer["id"],
                discovery["id"],
                "disproved",
                evidence_refs=["ev-reuse"],
            )
        assert excinfo.value.reason == "verification_not_assigned"
        assert auth.store.get_discovery(discovery["id"])["status"] == "verified"
        assert "ev-reuse" not in auth.store.get_discovery(discovery["id"])["evidence_refs"]

        # An inactive verifier cannot consume its assignment either.
        inactive_request = auth.request_verification(
            origin["id"],
            other_discovery["id"],
            verifier_agent_id=inactive["id"],
            reason="verify other claim",
        )
        assert inactive_request["assignment_id"]
        auth.update_status(inactive["id"], "cancelled")
        with pytest.raises(DelegationDenied) as excinfo:
            auth.record_verification_result(
                inactive["id"],
                other_discovery["id"],
                "verified",
                evidence_refs=["ev-inactive"],
            )
        assert excinfo.value.reason == "verifier_inactive"
        pending = [
            row
            for row in auth.store.list_verification_assignments("ENG-VERIFY-ONCE")
            if row["verifier_agent_id"] == inactive["id"]
        ]
        assert pending and pending[0]["status"] == "pending"
        assert auth.store.get_discovery(other_discovery["id"])["status"] == "observed"


# ── F. Continuity journal wiring ────────────────────────────────────────


class _FakeJournal:
    def __init__(self):
        self.calls = []

    def append(self, engagement_id, event_type, **kwargs):
        self.calls.append((engagement_id, event_type, kwargs))
        return {"id": "evt"}


class TestJournalIntegration:
    def test_default_authority_wires_the_continuity_journal(self, tmp_path, monkeypatch):
        # The journal is a process-wide singleton: a test that ran earlier in
        # this shard with DATABASE_URL set can leave a Postgres journal cached,
        # which then fails once the URL is gone. Force a fresh SQLite journal
        # for this test, as the rest of the suite does.
        from agent.continuity_repository import reset_continuity_journal

        monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(tmp_path / "journal.db"))
        monkeypatch.delenv("DATABASE_URL", raising=False)
        reset_continuity_journal()
        try:
            auth = _authority(tmp_path)
            assert auth.journal is not None
            root = auth.create_root(
                "ENG-JOURNAL-DEFAULT",
                role="Coordinator",
                objective="root",
                tool_authorization=["*"],
            )
            auth.delegate(root["id"], objective="journal child", reason="x")
            events = auth.journal.events("ENG-JOURNAL-DEFAULT")
            kinds = [
                str((getattr(event, "payload", {}) or {}).get("kind") or "")
                for event in events
            ]
            assert any(kind == "collaboration.agent_created" for kind in kinds)
            assert any(kind == "collaboration.agent_spawned" for kind in kinds)
        finally:
            reset_continuity_journal()

    def test_explicit_journal_receives_collaboration_events(self, tmp_path):
        journal = _FakeJournal()
        auth = DelegationAuthority(
            store=CollaborationStore(tmp_path / "journal.db"), journal=journal
        )
        root = auth.create_root(
            "ENG-JOURNAL",
            role="Coordinator",
            objective="root",
            tool_authorization=["*"],
        )
        child = auth.delegate(root["id"], objective="child", reason="x")
        auth.publish_discovery(child["id"], "endpoint", "/journal", evidence_refs=["ev-1"])
        kinds = [
            call[2].get("payload", {}).get("kind")
            for call in journal.calls
        ]
        assert "collaboration.agent_created" in kinds
        assert "collaboration.agent_spawned" in kinds
        assert "collaboration.discovery_published" in kinds


# ── G. Backend selection ────────────────────────────────────────────────


class TestStoreBackendSelection:
    def test_database_url_selects_postgres_unless_local_mode(self, tmp_path, monkeypatch):
        monkeypatch.setenv("DATABASE_URL", "postgresql://user:pw@localhost:5432/argus_test")
        monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
        store = create_collaboration_store()
        assert isinstance(store, PostgresCollaborationStore)
        assert store.backend == "postgres"
        monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
        local_store = create_collaboration_store()
        assert isinstance(local_store, CollaborationStore)
        assert not isinstance(local_store, PostgresCollaborationStore)
        assert isinstance(
            create_collaboration_store(tmp_path / "explicit.db"), CollaborationStore
        )


# ── H. TUI collaboration helper ─────────────────────────────────────────


def test_tui_collaboration_helper_publishes_and_queries(tmp_path):
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(tmp_path / "home"),
        "ARGUS_LOCAL_MODE": "1",
        "ARGUS_COLLABORATION_DB": str(tmp_path / "tui-collab.db"),
        "ARGUS_CONTINUITY_DB": str(tmp_path / "tui-journal.db"),
        "ARGUS_DELEGATION_CONFIG": str(tmp_path / "none.yaml"),
    }
    script = WORKERS_DIR / "tools" / "collaboration_tool.py"
    publish = subprocess.run(
        [
            sys.executable,
            str(script),
            "--engagement-id",
            "ENG-TUI",
            "--session-id",
            "session-main",
            "--tool",
            "publish_discovery",
            "--arguments",
            json.dumps(
                {
                    "discovery_type": "endpoint",
                    "summary": "/tui/discovered",
                    "evidence_refs": "ev-tui-1",
                }
            ),
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(WORKERS_DIR),
        timeout=30,
    )
    assert publish.returncode == 0, publish.stderr
    published = json.loads(publish.stdout)
    assert published["success"] is True

    query = subprocess.run(
        [
            sys.executable,
            str(script),
            "--engagement-id",
            "ENG-TUI",
            "--session-id",
            "session-main",
            "--tool",
            "query_discoveries",
            "--arguments",
            json.dumps({"query": "tui"}),
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(WORKERS_DIR),
        timeout=30,
    )
    assert query.returncode == 0, query.stderr
    payload = json.loads(query.stdout)
    assert payload["success"] is True
    rows = json.loads(payload["output"])["discoveries"]
    assert rows[0]["summary"] == "/tui/discovered"
    assert rows[0]["evidence_refs"] == ["ev-tui-1"]

    # Subagent session maps to a child of the parent session's collaboration
    # agent, so hierarchy/children reflect the TUI delegation tree.
    child_send = subprocess.run(
        [
            sys.executable,
            str(script),
            "--engagement-id",
            "ENG-TUI",
            "--session-id",
            "session-child",
            "--parent-session-id",
            "session-main",
            "--tool",
            "collaboration_hierarchy",
            "--arguments",
            "{}",
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(WORKERS_DIR),
        timeout=30,
    )
    assert child_send.returncode == 0, child_send.stderr
    hierarchy = json.loads(json.loads(child_send.stdout)["output"])["hierarchy"]
    assert len(hierarchy["children"]) == 1
    assert hierarchy["children"][0]["depth"] == 1

    # A second child session under the same parent stays a sibling; inherited
    # session_id values must not nest it under the first child.
    second_child = subprocess.run(
        [
            sys.executable,
            str(script),
            "--engagement-id",
            "ENG-TUI",
            "--session-id",
            "session-child-2",
            "--parent-session-id",
            "session-main",
            "--tool",
            "collaboration_hierarchy",
            "--arguments",
            "{}",
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(WORKERS_DIR),
        timeout=30,
    )
    assert second_child.returncode == 0, second_child.stderr
    hierarchy = json.loads(json.loads(second_child.stdout)["output"])["hierarchy"]
    assert hierarchy["id"] == "session-main"
    child_ids = {child["id"] for child in hierarchy["children"]}
    assert child_ids == {"session-child", "session-child-2"}
    assert all(child["depth"] == 1 for child in hierarchy["children"])

    # Execution-requiring collaboration tools are refused honestly: the TUI
    # helper has no executor, and the task tool owns subagent execution.
    refused = subprocess.run(
        [
            sys.executable,
            str(script),
            "--engagement-id",
            "ENG-TUI",
            "--session-id",
            "session-main",
            "--tool",
            "delegate_agent",
            "--arguments",
            json.dumps({"objective": "escape", "reason": "none"}),
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(WORKERS_DIR),
        timeout=30,
    )
    assert refused.returncode == 0, refused.stderr
    refused_payload = json.loads(refused.stdout)
    assert refused_payload["success"] is False
    assert "no agent executor" in refused_payload["error"]


def test_tui_lifecycle_bridge_keeps_single_record_and_ignores_late_running(tmp_path):
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(tmp_path / "home"),
        "ARGUS_LOCAL_MODE": "1",
        "ARGUS_COLLABORATION_DB": str(tmp_path / "tui-lifecycle.db"),
        "ARGUS_CONTINUITY_DB": str(tmp_path / "tui-lifecycle-journal.db"),
        "ARGUS_DELEGATION_CONFIG": str(tmp_path / "none.yaml"),
    }
    script = WORKERS_DIR / "tools" / "collaboration_tool.py"

    def lifecycle(command: str, payload: dict) -> dict:
        completed = subprocess.run(
            [
                sys.executable,
                str(script),
                "--engagement-id",
                "ENG-TUI-LIFECYCLE",
                "--lifecycle-command",
                command,
                "--arguments",
                json.dumps(payload),
            ],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(WORKERS_DIR),
            timeout=30,
        )
        assert completed.returncode == 0, completed.stderr
        return json.loads(completed.stdout)

    task_id = "session-task"
    registered = lifecycle(
        "register",
        {
            "engagement_id": "ENG-TUI-LIFECYCLE",
            "session_id": task_id,
            "parent_session_id": "session-main",
            "objective": "Inspect the TUI lifecycle record",
            "reason": "task launch",
            "execution_mode": "tui",
            "agent": "general",
            "task_type": "tui_task",
        },
    )
    assert registered["success"] is True
    assert registered["created"] is True
    assert registered["agent"]["id"] == task_id
    assert registered["agent"]["parent_agent_id"] == "session-main"

    running = lifecycle(
        "running",
        {
            "engagement_id": "ENG-TUI-LIFECYCLE",
            "session_id": task_id,
            "progress": "working",
        },
    )
    assert running["status"] == "running"
    assert running["agent"]["progress"] == "working"

    completed = lifecycle(
        "completed",
        {
            "engagement_id": "ENG-TUI-LIFECYCLE",
            "session_id": task_id,
            "summary": "task finished",
            "result": {"output": "done"},
        },
    )
    assert completed["status"] == "completed"
    assert completed["agent"]["result"]["summary"] == "task finished"

    # Relaunching the same native session resumes the same record, not a new one.
    resumed = lifecycle(
        "register",
        {
            "engagement_id": "ENG-TUI-LIFECYCLE",
            "session_id": task_id,
            "parent_session_id": "session-main",
            "objective": "Inspect the TUI lifecycle record",
            "reason": "task resumed",
            "execution_mode": "tui",
            "agent": "general",
            "task_type": "tui_task",
        },
    )
    assert resumed["success"] is True
    assert resumed["created"] is False
    assert resumed["agent_id"] == task_id
    assert resumed["status"] == "running"

    cancelled = lifecycle(
        "cancelled",
        {
            "engagement_id": "ENG-TUI-LIFECYCLE",
            "session_id": task_id,
            "reason": "operator stop",
        },
    )
    assert cancelled["status"] == "cancelled"
    # A late running event racing a cancellation must not resurrect the record.
    late = lifecycle(
        "running",
        {
            "engagement_id": "ENG-TUI-LIFECYCLE",
            "session_id": task_id,
            "progress": "late update",
        },
    )
    assert late["ignored"] is True
    assert late["status"] == "cancelled"
    looked_up = lifecycle(
        "lookup",
        {"engagement_id": "ENG-TUI-LIFECYCLE", "session_id": task_id},
    )
    assert looked_up["agent_id"] == task_id
    assert looked_up["status"] == "cancelled"


# ── I. Terminal-state and replacement race regressions ───────────────


class TestLifecycleRaceRegressions:
    def test_terminal_state_is_immutable_and_late_progress_is_ignored(self, tmp_path):
        auth = _authority(tmp_path)
        root = auth.create_root(
            "ENG-TERMINAL",
            role="Coordinator",
            objective="root",
            tool_authorization=["*"],
        )
        child = auth.delegate(root["id"], objective="terminal child", reason="x")
        auth.update_status(child["id"], "running")
        auth.cancel_agent(child["id"], reason="operator stop")
        cancelled = auth.get_agent(child["id"])
        assert cancelled["status"] == "cancelled"
        completed_at = cancelled["completed_at"]

        assert auth.update_status(child["id"], "running")["status"] == "cancelled"
        assert auth.update_status(child["id"], "completed")["status"] == "cancelled"
        assert auth.fail_agent(child["id"], "late failure")["status"] == "cancelled"
        assert auth.record_progress(child["id"], "late progress")["status"] == "cancelled"
        final = auth.get_agent(child["id"])
        assert final["status"] == "cancelled"
        assert final["error"] == "operator stop"
        assert final["progress"] == ""
        assert final["completed_at"] == completed_at

    def test_run_child_cancellation_wins_and_pre_cancelled_never_executes(self, tmp_path):
        auth = _authority(tmp_path)
        runtime = CollaborativeRuntime(authority=auth)
        root = runtime.create_root(
            "ENG-CANCEL-RACE",
            role="Coordinator",
            objective="root",
            tool_authorization=["*"],
        )
        child = auth.delegate(root.agent_id, objective="running child", reason="x")
        started = threading.Event()
        release = threading.Event()

        def executor(_record, _handle):
            started.set()
            release.wait(timeout=5)
            return {"status": "completed", "summary": "late executor result"}

        outcome = runtime.run_child(
            runtime.handle(child["id"]), wait=False, executor=executor
        )
        assert started.wait(timeout=3)
        assert auth.cancel_agent(child["id"], reason="operator stop") == [child["id"]]
        release.set()
        result = outcome["future"].result(timeout=5)
        assert result["status"] == "cancelled"
        final = auth.get_agent(child["id"])
        assert final["status"] == "cancelled"
        assert final["error"] == "operator stop"

        pre_cancelled = auth.delegate(
            root.agent_id, objective="pre-cancelled child", reason="x"
        )
        auth.cancel_agent(pre_cancelled["id"], reason="stop before start")
        executed = []

        def must_not_run(_record, _handle):
            executed.append(True)
            return {"status": "completed", "summary": "should not run"}

        pre_result = runtime.run_child(
            runtime.handle(pre_cancelled["id"]), wait=True, executor=must_not_run
        )
        assert executed == []
        assert pre_result["status"] == "cancelled"
        assert auth.get_agent(pre_cancelled["id"])["status"] == "cancelled"
        runtime.shutdown()

    def test_replacement_excludes_only_target_and_keeps_child_limit(self, tmp_path):
        from agent.collaboration.config import validate_limits

        auth = _authority(tmp_path, "replace.db")
        root = auth.create_root(
            "ENG-REPLACE",
            role="Coordinator",
            objective="root",
            tool_authorization=["*"],
        )
        other_root = auth.create_root(
            "ENG-REPLACE",
            role="Coordinator",
            objective="other root",
            tool_authorization=["*"],
        )
        old = auth.delegate(root["id"], objective="same objective", reason="initial")
        replacement = auth.delegate(
            root["id"],
            objective="same objective",
            reason="replace old child",
            replace_agent_id=old["id"],
        )
        assert replacement["id"] != old["id"]
        assert auth.get_agent(old["id"])["status"] == "created"

        with pytest.raises(DelegationDenied) as excinfo:
            auth.delegate(root["id"], objective="same objective", reason="duplicate")
        assert excinfo.value.reason == "duplicate_objective"

        with pytest.raises(DelegationDenied) as excinfo:
            auth.delegate(
                other_root["id"],
                objective="same objective",
                reason="wrong parent replace",
                replace_agent_id=old["id"],
            )
        assert excinfo.value.reason == "invalid_replacement"

        limited_config = validate_limits(3, 1, source="test")
        limited = DelegationAuthority(
            store=CollaborationStore(tmp_path / "limited.db"),
            config_loader=lambda: limited_config,
            journal=None,
        )
        limited_root = limited.create_root(
            "ENG-LIMIT",
            role="Coordinator",
            objective="root",
            tool_authorization=["*"],
        )
        only_child = limited.delegate(
            limited_root["id"], objective="replace limit", reason="initial"
        )
        with pytest.raises(DelegationDenied) as excinfo:
            limited.delegate(
                limited_root["id"],
                objective="replace limit",
                reason="blocked replacement",
                replace_agent_id=only_child["id"],
            )
        assert excinfo.value.reason == "max_children"
        assert limited.get_agent(only_child["id"])["status"] == "created"

    def test_lifecycle_register_replacement_target_and_duplicate_guard(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
        monkeypatch.setenv("ARGUS_COLLABORATION_DB", str(tmp_path / "lifecycle.db"))
        monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(tmp_path / "journal.db"))
        monkeypatch.setenv("ARGUS_DELEGATION_CONFIG", str(tmp_path / "none.yaml"))
        from tools.collaboration_tool import run_lifecycle_command

        engagement = "ENG-LIFECYCLE-REPLACE"
        common = {
            "engagement_id": engagement,
            "parent_session_id": "parent",
            "objective": "shared objective",
            "reason": "validation",
            "execution_mode": "tui",
            "agent": "general",
            "task_type": "tui_task",
        }
        old = run_lifecycle_command(
            engagement_id=engagement,
            command="register",
            payload={**common, "session_id": "old-task"},
        )
        assert old["success"] is True
        replacement = run_lifecycle_command(
            engagement_id=engagement,
            command="register",
            payload={
                **common,
                "session_id": "new-task",
                "replace_agent_id": "old-task",
            },
        )
        assert replacement["success"] is True
        assert replacement["created"] is True
        duplicate = run_lifecycle_command(
            engagement_id=engagement,
            command="register",
            payload={**common, "session_id": "third-task"},
        )
        assert duplicate["success"] is False
        assert duplicate.get("reason") == "duplicate_objective"
        cancelled = run_lifecycle_command(
            engagement_id=engagement,
            command="cancelled",
            payload={
                "engagement_id": engagement,
                "session_id": "old-task",
                "reason": "replaced",
            },
        )
        assert cancelled["status"] == "cancelled"
        assert cancelled["success"] is True

    def test_lifecycle_capacity_reports_authority_limits_and_child_count(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
        monkeypatch.setenv("ARGUS_COLLABORATION_DB", str(tmp_path / "capacity.db"))
        monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(tmp_path / "capacity-journal.db"))
        monkeypatch.setenv("ARGUS_DELEGATION_CONFIG", str(tmp_path / "none.yaml"))
        monkeypatch.setenv("ARGUS_DELEGATION_MAX_DEPTH", "4")
        monkeypatch.setenv("ARGUS_DELEGATION_MAX_DIRECT_CHILDREN", "2")
        from tools.collaboration_tool import run_lifecycle_command

        engagement = "ENG-LIFECYCLE-CAPACITY"
        parent_session = "capacity-parent"
        common = {
            "engagement_id": engagement,
            "parent_session_id": "capacity-root",
            "objective": "capacity probe",
            "reason": "validation",
            "execution_mode": "tui",
            "agent": "general",
            "task_type": "tui_task",
        }
        registered = run_lifecycle_command(
            engagement_id=engagement,
            command="register",
            payload={**common, "session_id": parent_session},
        )
        assert registered["success"] is True
        # A fresh parent has no children and sees the configured limits.
        first = run_lifecycle_command(
            engagement_id=engagement,
            command="capacity",
            payload={"engagement_id": engagement, "session_id": parent_session},
        )
        assert first["success"] is True
        assert first["max_depth"] == 4
        assert first["max_direct_children"] == 2
        assert first["current_children"] == 0
        assert first["remaining_direct_children"] == 2
        # The authority's persisted depth (the value it adds 1 to at admission)
        # is reported, and the remaining depth budget is derived from it.
        assert first["record_found"] is True
        assert first["depth"] == 1
        assert first["remaining_depth"] == 3
        # Two children fill the direct-child capacity from the same count the
        # admission check reads (collab_agents), so capacity reports zero left.
        for index in range(2):
            child = run_lifecycle_command(
                engagement_id=engagement,
                command="register",
                payload={
                    **common,
                    "parent_session_id": parent_session,
                    "objective": f"capacity child {index}",
                    "session_id": f"capacity-child-{index}",
                },
            )
            assert child["success"] is True
        second = run_lifecycle_command(
            engagement_id=engagement,
            command="capacity",
            payload={"engagement_id": engagement, "session_id": parent_session},
        )
        assert second["current_children"] == 2
        assert second["remaining_direct_children"] == 0

    def test_concurrent_lifecycle_running_cannot_resurrect_cancelled(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
        monkeypatch.setenv("ARGUS_COLLABORATION_DB", str(tmp_path / "race.db"))
        monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(tmp_path / "race-journal.db"))
        monkeypatch.setenv("ARGUS_DELEGATION_CONFIG", str(tmp_path / "none.yaml"))
        from tools.collaboration_tool import run_lifecycle_command

        previous_interval = sys.getswitchinterval()
        sys.setswitchinterval(1e-6)
        try:
            for index in range(60):
                engagement = f"ENG-LIFECYCLE-RACE-{index}"
                session_id = f"task-race-{index}"
                parent_id = f"main-race-{index}"
                registered = run_lifecycle_command(
                    engagement_id=engagement,
                    command="register",
                    payload={
                        "engagement_id": engagement,
                        "session_id": session_id,
                        "parent_session_id": parent_id,
                        "objective": "race validation",
                        "reason": "validation",
                        "execution_mode": "tui",
                        "agent": "general",
                        "task_type": "tui_task",
                    },
                )
                assert registered["success"] is True
                barrier = threading.Barrier(2)
                outcomes = []

                def call(command: str):
                    barrier.wait()
                    outcomes.append(
                        (
                            command,
                            run_lifecycle_command(
                                engagement_id=engagement,
                                command=command,
                                payload={
                                    "engagement_id": engagement,
                                    "session_id": session_id,
                                    **({"progress": "racing"} if command == "running" else {"reason": "racing cancel"}),
                                },
                            ),
                        )
                    )

                threads = [
                    threading.Thread(target=call, args=("running",)),
                    threading.Thread(target=call, args=("cancelled",)),
                ]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(timeout=10)
                final = run_lifecycle_command(
                    engagement_id=engagement,
                    command="lookup",
                    payload={"engagement_id": engagement, "session_id": session_id},
                )
                assert final["status"] == "cancelled", (index, outcomes, final)
        finally:
            sys.setswitchinterval(previous_interval)

    def test_concurrent_root_for_session_is_idempotent(self, tmp_path):
        db = tmp_path / "roots.db"
        attempts = 8
        barrier = threading.Barrier(attempts)
        results = []
        lock = threading.Lock()

        def worker(index: int):
            auth = DelegationAuthority(store=CollaborationStore(db), journal=None)
            runtime = CollaborativeRuntime(authority=auth)
            barrier.wait()
            try:
                handle = runtime.root_for_session(
                    "ENG-CONCURRENT-ROOT",
                    session_key="tui:parent-session",
                    objective="coordination",
                    execution_mode="tui",
                    tool_authorization=["*"],
                    agent_id="parent-session",
                )
                with lock:
                    results.append(("ok", handle.agent_id))
            except Exception as exc:  # noqa: BLE001
                with lock:
                    results.append(("error", repr(exc)))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(attempts)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        assert all(item[0] == "ok" for item in results), results
        assert {item[1] for item in results} == {"parent-session"}
        check = DelegationAuthority(store=CollaborationStore(db), journal=None)
        rows = check.store.list_agents(engagement_id="ENG-CONCURRENT-ROOT")
        assert [row["id"] for row in rows] == ["parent-session"]
