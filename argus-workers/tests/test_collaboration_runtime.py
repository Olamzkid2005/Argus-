"""Runtime tests for the unified collaborative recursive agent architecture."""

from __future__ import annotations

import threading
from pathlib import Path

import pytest

from agent.collaboration.authority import (
    DelegationAuthority,
    DelegationDenied,
    DuplicateObjectiveError,
)
from agent.collaboration.config import (
    DelegationConfig,
    DelegationConfigError,
    get_delegation_config,
    validate_limits,
)
from agent.collaboration.runtime import CollaborativeRuntime
from agent.collaboration.store import CollaborationStore
from agent.swarm_memory import SwarmMemory


def _authority(tmp_path: Path, name: str = "collab.db") -> DelegationAuthority:
    return DelegationAuthority(store=CollaborationStore(tmp_path / name))


def _root(authority: DelegationAuthority, engagement: str = "ENG-COLLAB"):
    return authority.create_root(
        engagement,
        role="Authority Coordinator",
        objective="Coordinate engagement",
        session_id="session-1",
        scope=["*.target.test"],
        target="https://app.target.test",
    )


# ── A. Delegation limits ────────────────────────────────────────────────


class TestDelegationLimits:
    def test_three_levels_allowed_fourth_denied(self, tmp_path):
        auth = _authority(tmp_path)
        root = _root(auth)
        child = auth.delegate(
            root["id"], objective="specialized attack", reason="needs specialist"
        )
        grandchild = auth.delegate(
            child["id"], objective="reconnaissance", reason="needs recon"
        )
        great = auth.delegate(
            grandchild["id"], objective="api discovery", reason="needs api detail"
        )
        assert (child["depth"], grandchild["depth"], great["depth"]) == (1, 2, 3)
        with pytest.raises(DelegationDenied) as excinfo:
            auth.delegate(
                great["id"], objective="level four", reason="should be denied"
            )
        assert excinfo.value.reason == "max_depth"

    def test_five_direct_children_then_sixth_rejected(self, tmp_path):
        auth = _authority(tmp_path)
        root = _root(auth)
        for index in range(5):
            child = auth.delegate(
                root["id"],
                objective=f"task {index}",
                reason="parallel work",
            )
            assert child["depth"] == 1
        with pytest.raises(DelegationDenied) as excinfo:
            auth.delegate(root["id"], objective="task 5", reason="one too many")
        assert excinfo.value.reason == "max_children"
        # The cap is per agent: a child still has its own five slots.
        first_child = auth.list_children(root["id"])[0]
        for index in range(5):
            auth.delegate(
                first_child["id"], objective=f"sub {index}", reason="child work"
            )
        with pytest.raises(DelegationDenied):
            auth.delegate(
                first_child["id"], objective="sub 5", reason="one too many"
            )

    def test_caller_supplied_depth_and_children_are_ignored(self, tmp_path):
        auth = _authority(tmp_path)
        root = _root(auth)
        child = auth.delegate(
            root["id"], objective="depth test", reason="x", depth=0, direct_children=0
        )
        assert child["depth"] == 1
        for index in range(4):
            auth.delegate(root["id"], objective=f"fill {index}", reason="x")
        with pytest.raises(DelegationDenied):
            auth.delegate(
                root["id"],
                objective="bypass",
                reason="x",
                direct_children=0,
                depth=0,
            )

    def test_lowering_configured_depth_is_enforced_without_destroying_agents(
        self, tmp_path
    ):
        current = {"config": DelegationConfig(max_depth=3, max_direct_children=5)}
        auth = DelegationAuthority(
            store=CollaborationStore(tmp_path / "lower.db"),
            config_loader=lambda: current["config"],
        )
        root = _root(auth)
        child = auth.delegate(root["id"], objective="level one", reason="work")
        grandchild = auth.delegate(child["id"], objective="level two", reason="work")
        current["config"] = DelegationConfig(max_depth=1, max_direct_children=5)
        with pytest.raises(DelegationDenied) as excinfo:
            auth.delegate(child["id"], objective="after lowering", reason="work")
        assert excinfo.value.reason == "max_depth"
        assert auth.get_agent(child["id"])["status"] == "created"
        assert auth.get_agent(grandchild["id"])["status"] == "created"

    def test_duplicate_active_objective_is_rejected(self, tmp_path):
        auth = _authority(tmp_path)
        root = _root(auth)
        first = auth.delegate(root["id"], objective="map admin API", reason="work")
        with pytest.raises(DuplicateObjectiveError) as excinfo:
            auth.delegate(root["id"], objective="  Map   Admin API ", reason="work")
        assert excinfo.value.existing_agent_id == first["id"]

    def test_scope_and_tool_authorization_cannot_escape_parent(self, tmp_path):
        auth = _authority(tmp_path)
        root = auth.create_root(
            "ENG-SCOPE",
            role="Coordinator",
            objective="root",
            scope=["app.target.test"],
            tool_authorization=["httpx"],
        )
        with pytest.raises(DelegationDenied) as excinfo:
            auth.delegate(
                root["id"],
                objective="outside scope",
                reason="x",
                scope=["other.example.com"],
            )
        assert excinfo.value.reason == "scope_escape"
        with pytest.raises(DelegationDenied) as excinfo:
            auth.delegate(
                root["id"],
                objective="extra tool",
                reason="x",
                tool_authorization=["sqlmap"],
            )
        assert excinfo.value.reason == "tool_escape"
        child = auth.delegate(
            root["id"],
            objective="narrow",
            reason="x",
            scope=["app.target.test"],
            tool_authorization=["httpx"],
        )
        assert child["scope"] == ["app.target.test"]
        assert child["tool_authorization"] == ["httpx"]

    def test_budget_is_reserved_atomically_from_parent(self, tmp_path):
        auth = _authority(tmp_path)
        root = auth.create_root(
            "ENG-BUDGET",
            role="Coordinator",
            objective="root",
            resource_budget={"tool_calls": 10},
        )
        auth.delegate(
            root["id"],
            objective="uses six",
            reason="x",
            resource_budget={"tool_calls": 6},
        )
        with pytest.raises(DelegationDenied) as excinfo:
            auth.delegate(
                root["id"],
                objective="uses five",
                reason="x",
                resource_budget={"tool_calls": 5},
            )
        assert excinfo.value.reason == "budget_exhausted"
        remaining = auth.get_agent(root["id"])["budget_remaining"]
        assert remaining["tool_calls"] == 4

    def test_concurrent_spawn_attempts_cannot_bypass_child_limit(self, tmp_path):
        db = tmp_path / "concurrent.db"
        seed = DelegationAuthority(store=CollaborationStore(db))
        root = _root(seed)
        results: list[tuple[str, str]] = []
        lock = threading.Lock()
        barrier = threading.Barrier(8)

        def worker(index: int):
            authority = DelegationAuthority(store=CollaborationStore(db))
            barrier.wait()
            try:
                age = authority.delegate(
                    root["id"],
                    objective=f"concurrent objective {index}",
                    reason="race test",
                )
                with lock:
                    results.append(("ok", age["id"]))
            except DelegationDenied as exc:
                with lock:
                    results.append(("denied", exc.reason))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        successes = [r for r in results if r[0] == "ok"]
        denials = [r for r in results if r[0] == "denied"]
        assert len(successes) == 5
        assert len(denials) == 3
        assert len(seed.list_children(root["id"])) == 5

    def test_parent_identity_and_engagement_are_validated(self, tmp_path):
        auth = _authority(tmp_path)
        root = _root(auth)
        with pytest.raises(DelegationDenied) as excinfo:
            auth.delegate("missing-agent", objective="x", reason="x")
        assert excinfo.value.reason == "unknown_parent"
        with pytest.raises(DelegationDenied) as excinfo:
            auth.delegate(
                root["id"], objective="x", reason="x", engagement_id="ENG-OTHER"
            )
        assert excinfo.value.reason == "engagement_mismatch"
        with pytest.raises(DelegationDenied) as excinfo:
            auth.delegate(root["id"], objective="x", reason="x", session_id="wrong")
        assert excinfo.value.reason == "session_mismatch"
        auth.complete_agent(root["id"])
        with pytest.raises(DelegationDenied) as excinfo:
            auth.delegate(root["id"], objective="y", reason="x")
        assert excinfo.value.reason == "parent_inactive"

    def test_cancellation_propagates_through_descendants(self, tmp_path):
        auth = _authority(tmp_path)
        root = _root(auth)
        child = auth.delegate(root["id"], objective="child", reason="x")
        grandchild = auth.delegate(child["id"], objective="grandchild", reason="x")
        cancelled = auth.cancel_agent(root["id"], reason="operator stop")
        assert set(cancelled) == {root["id"], child["id"], grandchild["id"]}
        assert auth.get_agent(grandchild["id"])["status"] == "cancelled"


# ── B. Communication ────────────────────────────────────────────────────


class TestCommunication:
    def _hierarchy(self, tmp_path):
        auth = _authority(tmp_path)
        root = _root(auth)
        child_a = auth.delegate(root["id"], objective="auth", reason="x")
        child_b = auth.delegate(root["id"], objective="api", reason="x")
        grandchild = auth.delegate(child_a["id"], objective="recon", reason="x")
        return auth, root, child_a, child_b, grandchild

    def test_parent_child_sibling_and_descendant_messages(self, tmp_path):
        auth, root, child_a, child_b, grandchild = self._hierarchy(tmp_path)
        parent_msg = auth.send_message(
            root["id"],
            child_a["id"],
            "TASK_REQUEST",
            payload={"objective": "check auth"},
            correlation_id="task-1",
            evidence_refs=["ev-1"],
        )
        assert parent_msg["sender_id"] == root["id"]
        assert parent_msg["recipient_id"] == child_a["id"]
        reply = auth.send_message(
            child_a["id"],
            root["id"],
            "STATUS_UPDATE",
            payload={"progress": 50},
        )
        sibling = auth.send_message(
            child_a["id"],
            child_b["id"],
            "ASSISTANCE_REQUEST",
            payload={"need": "endpoint list"},
        )
        descendant = auth.send_message(
            grandchild["id"],
            child_b["id"],
            "VERIFICATION_REQUEST",
            payload={"finding": "idor"},
        )
        challenge = auth.send_message(
            child_b["id"],
            grandchild["id"],
            "CHALLENGE",
            payload={"hypothesis": "idor"},
        )
        assert {reply["message_type"], sibling["message_type"]} == {
            "STATUS_UPDATE",
            "ASSISTANCE_REQUEST",
        }
        assert descendant["message_type"] == "VERIFICATION_REQUEST"
        assert challenge["message_type"] == "CHALLENGE"
        inbox = auth.read_messages(child_a["id"])
        assert [m["message_type"] for m in inbox] == ["TASK_REQUEST"]
        stored = inbox[0]
        assert stored["sender_id"] == root["id"]
        assert stored["payload"] == {"objective": "check auth"}
        assert stored["evidence_refs"] == ["ev-1"]
        assert stored["correlation_id"] == "task-1"
        assert stored["created_at"]

    def test_interrupted_worker_does_not_lose_accepted_messages(self, tmp_path):
        auth, root, child_a, child_b, grandchild = self._hierarchy(tmp_path)
        auth.send_message(
            child_b["id"], child_a["id"], "DISCOVERY", payload={"endpoint": "/admin"}
        )
        # Worker dies after the message was accepted, before acknowledging.
        auth.fail_agent(child_a["id"], "worker interrupted")
        pending = auth.read_messages(child_a["id"])
        assert len(pending) == 1
        assert pending[0]["status"] in ("queued", "delivered")
        # Re-reading still exposes the unacknowledged message.
        assert len(auth.read_messages(child_a["id"])) == 1
        auth.acknowledge_messages(child_a["id"], [pending[0]["id"]])
        assert auth.read_messages(child_a["id"]) == []

    def test_cross_engagement_messaging_is_refused(self, tmp_path):
        auth = _authority(tmp_path)
        root_a = _root(auth, "ENG-A")
        root_b = _root(auth, "ENG-B")
        with pytest.raises(DelegationDenied):
            auth.send_message(root_a["id"], root_b["id"], "INFORMATION")
        assert auth.read_messages(root_a["id"]) == []

    def test_invalid_message_type_is_refused(self, tmp_path):
        auth, root, child_a, child_b, grandchild = self._hierarchy(tmp_path)
        with pytest.raises(DelegationDenied):
            auth.send_message(root["id"], child_a["id"], "NOT_A_TYPE")


# ── C. Shared memory ────────────────────────────────────────────────────


class TestSharedMemory:
    def test_discovery_publish_query_and_provenance(self, tmp_path):
        auth = _authority(tmp_path)
        root = _root(auth)
        child = auth.delegate(root["id"], objective="api", reason="x")
        memory = SwarmMemory(engagement_id="ENG-COLLAB", store=auth.store, authority=auth)
        published = memory.publish_discovery(
            child["id"],
            "endpoint",
            "Discovered /api/v1/users",
            payload={"method": "GET"},
            confidence=0.85,
            evidence_refs=["exec-1"],
        )
        assert published["id"]
        assert published["status"] == "observed"
        assert published["provenance"]["origin_agent_id"] == child["id"]
        assert published["provenance"]["engagement_id"] == "ENG-COLLAB"
        rows = memory.query_discoveries(root["id"], query="users")
        assert len(rows) == 1
        row = rows[0]
        assert row["evidence_refs"] == ["exec-1"]
        assert row["confidence"] == 0.85
        assert row["origin_agent_id"] == child["id"]
        assert row["created_at"]

    def test_dedupe_conflict_and_status_transitions(self, tmp_path):
        auth = _authority(tmp_path)
        root = _root(auth)
        child = auth.delegate(root["id"], objective="api", reason="x")
        first = auth.publish_discovery(
            child["id"], "endpoint", "/api/users", payload={"method": "GET"}
        )
        duplicate = auth.publish_discovery(
            child["id"], "endpoint", "/api/users", payload={"method": "GET"}
        )
        assert duplicate["deduplicated"] is True
        assert duplicate["id"] == first["id"]
        conflicting = auth.publish_discovery(
            child["id"], "endpoint", "/api/users", payload={"method": "POST"}
        )
        assert conflicting["conflict"] is True
        assert conflicting["conflict_of"] == first["id"]
        conflicts = auth.discovery_conflicts(root["id"])
        assert len(conflicts) == 1
        verified = auth.update_discovery_status(
            first["id"],
            "verified",
            actor_agent_id=root["id"],
            evidence_refs=["exec-verified"],
        )
        assert verified["status"] == "verified"
        assert "exec-verified" in verified["evidence_refs"]
        superseded = auth.update_discovery_status(
            first["id"],
            "superseded",
            actor_agent_id=root["id"],
            superseded_by=conflicting["id"],
        )
        assert superseded["superseded_by"] == conflicting["id"]

    def test_cross_engagement_isolation(self, tmp_path):
        auth = _authority(tmp_path)
        root_a = _root(auth, "ENG-A")
        root_b = _root(auth, "ENG-B")
        auth.publish_discovery(
            root_a["id"], "endpoint", "/secret-a", evidence_refs=["ev-a"]
        )
        assert auth.query_discoveries(root_b["id"]) == []
        assert auth.query_discoveries(root_a["id"])[0]["summary"] == "/secret-a"

    def test_memory_survives_store_reopen(self, tmp_path):
        db = tmp_path / "durable.db"
        auth = DelegationAuthority(store=CollaborationStore(db))
        root = _root(auth)
        child = auth.delegate(root["id"], objective="durable", reason="x")
        published = auth.publish_discovery(
            child["id"], "technology", "Express 4", evidence_refs=["ev-tech"]
        )
        # Simulate a process restart with a fresh store over the same file.
        reopened = DelegationAuthority(store=CollaborationStore(db))
        rows = reopened.query_discoveries(root["id"], query="express")
        assert len(rows) == 1
        assert rows[0]["id"] == published["id"]
        assert rows[0]["evidence_refs"] == ["ev-tech"]
        # Hierarchy and messages also survive.
        reopened.send_message(child["id"], root["id"], "COMPLETION", payload={"ok": True})
        assert reopened.read_messages(root["id"])[0]["payload"] == {"ok": True}


# ── D. Recursive delegation integration ─────────────────────────────────


class TestRecursiveRuntime:
    def test_four_level_recursive_hierarchy_end_to_end(self, tmp_path):
        auth = _authority(tmp_path, "recursive.db")
        runtime = CollaborativeRuntime(authority=auth)
        observed: dict[str, object] = {}

        def make_executor():
            def execute(record, handle):
                if record["role"] == "Specialized Attacker":
                    # The attacker recognizes its own gap and launches recon.
                    child = handle.delegate(
                        "Recon the target perimeter",
                        role="Recon Agent",
                        reason="need asset inventory before testing auth",
                        deliverables=["endpoints"],
                        executor=make_executor(),
                    )
                    observed["attacker_child"] = child
                    # Resume original investigation and include child evidence.
                    handle.send(
                        recipient_id=record["parent_agent_id"],
                        message_type="STATUS_UPDATE",
                        payload={"resumed": True, "child": child["agent_id"]},
                    )
                    handle.update_progress("resumed original auth investigation")
                    return {
                        "status": "completed",
                        "summary": "attacker resumed after recon",
                        "findings": child.get("findings", []),
                        "evidence_refs": child.get("evidence_refs", []),
                    }
                if record["role"] == "Recon Agent":
                    child = handle.delegate(
                        "Discover API endpoints",
                        role="API Discovery Agent",
                        reason="need API surface inventory",
                        deliverables=["api endpoints"],
                        executor=make_executor(),
                    )
                    observed["recon_child"] = child
                    discoveries = handle.query_discoveries(query="api")
                    observed["recon_discoveries"] = discoveries
                    if discoveries:
                        handle.send(
                            recipient_id=record["parent_agent_id"],
                            message_type="DISCOVERY",
                            payload={"summary": discoveries[0]["summary"]},
                            evidence_refs=discoveries[0]["evidence_refs"],
                        )
                    return {
                        "status": "completed",
                        "summary": "recon collected api discovery",
                        "findings": child.get("findings", []),
                        "evidence_refs": child.get("evidence_refs", []),
                    }
                if record["role"] == "API Discovery Agent":
                    discovery = handle.publish_discovery(
                        "endpoint",
                        "Discovered /api/v2/orders",
                        payload={"method": "GET"},
                        confidence=0.9,
                        evidence_refs=["exec-api-1"],
                    )
                    observed["api_discovery"] = discovery
                    return {
                        "status": "completed",
                        "summary": "api discovery published",
                        "findings": [
                            {
                                "title": "unauthenticated orders endpoint",
                                "evidence_refs": ["exec-api-1"],
                            }
                        ],
                        "evidence_refs": ["exec-api-1"],
                    }
                return {"status": "completed", "summary": "done"}

            return execute

        root = runtime.create_root(
            "ENG-RECURSIVE",
            role="Authority Coordinator",
            objective="Coordinate engagement",
            execution_mode="blitz",
            target="https://app.target.test",
        )
        result = root.delegate(
            "Investigate authentication boundary",
            role="Specialized Attacker",
            reason="authentication specialist required",
            deliverables=["auth findings"],
            executor=make_executor(),
        )
        assert result["status"] == "completed"
        hierarchy = root.hierarchy()
        attacker = hierarchy["children"][0]
        recon = attacker["children"][0]
        api = recon["children"][0]
        assert attacker["role"] == "Specialized Attacker"
        assert recon["role"] == "Recon Agent"
        assert api["role"] == "API Discovery Agent"
        assert (attacker["depth"], recon["depth"], api["depth"]) == (1, 2, 3)
        assert api["parent_agent_id"] == recon["id"]
        assert recon["parent_agent_id"] == attacker["id"]
        assert observed["recon_discoveries"][0]["summary"] == "Discovered /api/v2/orders"
        discovery = observed["api_discovery"]
        assert discovery["summary"] == "Discovered /api/v2/orders"
        assert discovery["evidence_refs"] == ["exec-api-1"]
        # Recon's return message includes the discovery evidence.
        attacker_handle = runtime.handle(attacker["id"])
        attacker_messages = attacker_handle.receive()
        assert any(m["message_type"] == "DISCOVERY" for m in attacker_messages)
        discovery_msg = next(
            m for m in attacker_messages if m["message_type"] == "DISCOVERY"
        )
        assert discovery_msg["evidence_refs"] == ["exec-api-1"]
        # Attacker sent a status update back to the root; root also got COMPLETION.
        root_messages = root.receive()
        kinds = {m["message_type"] for m in root_messages}
        assert "COMPLETION" in kinds
        assert "STATUS_UPDATE" in kinds
        # Evidence provenance survived in shared memory and result payload.
        root_discoveries = root.query_discoveries(query="orders")
        assert root_discoveries[0]["provenance"]["origin_agent_id"] == api["id"]
        assert result["findings"][0]["evidence_refs"] == ["exec-api-1"]


# ── Configuration validation ────────────────────────────────────────────


class TestDelegationConfig:
    def test_defaults_are_three_and_five(self, monkeypatch, tmp_path):
        for name in (
            "ARGUS_DELEGATION_MAX_DEPTH",
            "ARGUS_DELEGATION_MAX_DIRECT_CHILDREN",
            "ARGUS_DELEGATION_CONFIG",
        ):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path))
        config = validate_limits(3, 5)
        assert config.max_depth == 3
        assert config.max_direct_children == 5
        assert DelegationConfig().max_depth == 3
        assert DelegationConfig().max_direct_children == 5

    def test_yaml_configuration_is_read_and_validated(self, monkeypatch, tmp_path):
        path = tmp_path / "delegation.yaml"
        path.write_text("delegation:\n  max_depth: 2\n  max_direct_children: 4\n")
        monkeypatch.setenv("ARGUS_DELEGATION_CONFIG", str(path))
        monkeypatch.delenv("ARGUS_DELEGATION_MAX_DEPTH", raising=False)
        monkeypatch.delenv("ARGUS_DELEGATION_MAX_DIRECT_CHILDREN", raising=False)
        config = get_delegation_config()
        assert config.max_depth == 2
        assert config.max_direct_children == 4

    def test_env_override_wins(self, monkeypatch, tmp_path):
        path = tmp_path / "delegation.yaml"
        path.write_text("delegation:\n  max_depth: 2\n  max_direct_children: 4\n")
        monkeypatch.setenv("ARGUS_DELEGATION_CONFIG", str(path))
        monkeypatch.setenv("ARGUS_DELEGATION_MAX_DEPTH", "1")
        monkeypatch.setenv("ARGUS_DELEGATION_MAX_DIRECT_CHILDREN", "2")
        config = get_delegation_config()
        assert (config.max_depth, config.max_direct_children) == (1, 2)

    @pytest.mark.parametrize(
        "depth,children",
        [(-1, 5), (3, 0), (3, -2), ("bad", 5), (99, 5), (3, 999)],
    )
    def test_invalid_configuration_rejected(self, depth, children):
        with pytest.raises(DelegationConfigError):
            validate_limits(depth, children)


def test_collaboration_tools_are_advertised_over_mcp_list_tools():
    """The 15 collaboration tools must be discoverable via MCP tools/list.

    They are dispatched by name interception in call_tool, not the subprocess
    registry, so without an explicit advertisement a model/planner cannot see
    them. Assert every name is present and each entry is a well-formed schema.
    """
    from agent.collaboration.tools import (
        COLLABORATION_TOOL_NAMES,
        collaboration_tool_definitions,
    )
    from mcp_server import get_mcp_server

    definitions = collaboration_tool_definitions()
    assert {d["name"] for d in definitions} == set(COLLABORATION_TOOL_NAMES)
    for entry in definitions:
        assert entry["description"]
        assert entry["inputSchema"]["type"] == "object"
        assert "required" in entry["inputSchema"]
        assert entry["capabilities"] == ["collaboration"]

    advertised = {t["name"] for t in get_mcp_server().get_tools()}
    assert set(COLLABORATION_TOOL_NAMES) <= advertised


# ── Delegation policy: empty parent scope defers to the engagement gate ──
# A real root is created without an explicit scope (react_agent, blitz, TUI,
# MCP all pass scope=None), so an empty parent scope must not veto a child that
# narrows scope or moves to another in-scope target. Regression guard for the
# PR #108 hardening that flipped this to fail-closed and rejected legitimate
# sub-target delegation.
class TestEmptyParentScopeDelegation:
    def test_pure_policy_defers_empty_parent(self):
        from agent.collaboration.policy import scope_covered, target_covered

        assert scope_covered(["app.target.test"], []) is True
        assert (
            target_covered("https://app.target.test/api", "https://app.target.test", [])
            is True
        )

    def test_pure_policy_still_rejects_escape_when_scoped(self):
        from agent.collaboration.policy import scope_covered, target_covered

        assert scope_covered(["other.example.com"], ["app.target.test"]) is False
        assert (
            target_covered(
                "https://evil.example.com",
                "https://app.target.test",
                ["app.target.test"],
            )
            is False
        )

    def test_root_without_scope_allows_child_target_change(self, tmp_path):
        auth = _authority(tmp_path)
        root = auth.create_root(
            "ENG-NOSCOPE",
            role="Authority Coordinator",
            objective="root without explicit scope",
            target="https://app.target.test",
        )
        child = auth.delegate(
            root["id"],
            objective="probe the admin API",
            reason="delegated",
            target="https://app.target.test/api/admin",
        )
        assert child["target"] == "https://app.target.test/api/admin"

    def test_root_with_scope_still_blocks_out_of_scope_target(self, tmp_path):
        auth = _authority(tmp_path)
        root = auth.create_root(
            "ENG-SCOPED",
            role="Authority Coordinator",
            objective="root with explicit scope",
            scope=["app.target.test"],
            target="https://app.target.test",
        )
        with pytest.raises(DelegationDenied) as excinfo:
            auth.delegate(
                root["id"],
                objective="pivot elsewhere",
                reason="delegated",
                target="https://evil.example.com",
            )
        assert excinfo.value.reason == "target_escape"
