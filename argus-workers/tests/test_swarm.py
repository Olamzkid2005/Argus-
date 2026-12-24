"""Tests for the multi-agent swarm system."""

import threading
import time

from agent import swarm as swarm_module
from agent.swarm import APIAgent, AuthAgent, IDORAgent, SwarmOrchestrator
from models.recon_context import ReconContext


class TestSpecialistAgentActivation:
    def test_idor_agent_activates_when_api_present(self):
        rc = ReconContext(
            has_api=True,
            api_endpoints=["/api/v1/users", "/api/v1/orders"],
            parameter_bearing_urls=["/search?q="],
        )
        agent = IDORAgent(None, None, rc, "test-id")
        assert agent.should_activate() is True

    def test_idor_agent_skips_when_no_signals(self):
        rc = ReconContext(has_api=False, api_endpoints=[])
        agent = IDORAgent(None, None, rc, "test-id")
        assert agent.should_activate() is False

    def test_auth_agent_activates_when_login_page_exists(self):
        rc = ReconContext(has_login_page=True, auth_endpoints=["/login"])
        agent = AuthAgent(None, None, rc, "test-id")
        assert agent.should_activate() is True

    def test_auth_agent_skips_when_no_auth_signals(self):
        rc = ReconContext(has_login_page=False, auth_endpoints=[], has_api=False)
        agent = AuthAgent(None, None, rc, "test-id")
        assert agent.should_activate() is False

    def test_api_agent_activates_when_many_endpoints(self):
        rc = ReconContext(
            has_api=True,
            api_endpoints=[f"/api/v{x}" for x in range(10)],
        )
        agent = APIAgent(None, None, rc, "test-id")
        assert agent.should_activate() is True

    def test_api_agent_skips_when_few_endpoints(self):
        rc = ReconContext(has_api=True, api_endpoints=["/api/v1/health"])
        agent = APIAgent(None, None, rc, "test-id")
        assert agent.should_activate() is False


class TestSwarmDedup:
    def test_deduplicates_by_type_and_endpoint(self):
        findings = [
            {
                "type": "XSS",
                "endpoint": "http://ex.com/search",
                "confidence": 0.8,
                "evidence": {"payload": "<script>alert(1)</script>"},
            },
            {
                "type": "XSS",
                "endpoint": "http://ex.com/search",
                "confidence": 0.9,
                "evidence": {"payload": "<script>alert(1)</script>"},
            },
        ]
        result = SwarmOrchestrator._deduplicate(findings)
        assert len(result) == 1
        assert result[0]["confidence"] == 0.9

    def test_different_types_kept_separate(self):
        findings = [
            {
                "type": "XSS",
                "endpoint": "http://ex.com/search",
                "confidence": 0.8,
            },
            {
                "type": "SQLI",
                "endpoint": "http://ex.com/search",
                "confidence": 0.9,
            },
        ]
        result = SwarmOrchestrator._deduplicate(findings)
        assert len(result) == 2

    def test_same_confidence_richer_evidence_wins(self):
        findings = [
            {
                "type": "XSS",
                "endpoint": "http://ex.com/search",
                "confidence": 0.8,
                "evidence": {"payload": "x"},
            },
            {
                "type": "XSS",
                "endpoint": "http://ex.com/search",
                "confidence": 0.8,
                "evidence": {
                    "request": "GET ...",
                    "response": "200 ... <script>...</script>",
                    "payload": "<script>alert(document.cookie)</script>",
                },
            },
        ]
        result = SwarmOrchestrator._deduplicate(findings)
        assert len(result) == 1
        assert len(str(result[0]["evidence"])) > 50


class TestSwarmPerAgentTimeout:
    def test_slow_agent_times_out_while_fast_agent_finishes(self, monkeypatch):
        monkeypatch.setattr(swarm_module, "MIN_PER_AGENT_TIMEOUT_SECONDS", 0.2)
        for name in (
            "emit_swarm_agent_started",
            "emit_swarm_merge_complete",
            "emit_swarm_metrics",
        ):
            monkeypatch.setattr(swarm_module, name, lambda *a, **k: None)
        completions = []
        monkeypatch.setattr(
            swarm_module,
            "_agent_complete",
            lambda engagement_id, domain, *, status, **kw: completions.append(
                (domain, status)
            ),
        )

        release = threading.Event()

        class FakeAgent:
            def __init__(self, domain, findings, wait_for_release=False):
                self.DOMAIN = domain
                self.engagement_id = "eng-1"
                self.recon_context = None
                self.findings = findings
                self.wait_for_release = wait_for_release
                self.tools_attempted = {f"{domain}_tool"}
                self.tools_executed = {f"{domain}_tool"}

            def should_activate(self):
                return True

            def run(self):
                if self.wait_for_release:
                    release.wait(timeout=5)
                    return []
                time.sleep(0.01)
                return self.findings

        fast = FakeAgent(
            "fast", [{"type": "XSS", "endpoint": "http://example.com/1"}]
        )
        slow = FakeAgent("slow", [], wait_for_release=True)

        orch = SwarmOrchestrator.__new__(SwarmOrchestrator)
        orch.agents = [fast, slow]
        orch.auth_config = {}
        orch.bug_bounty_mode = False
        orch.objective_id = "obj-1"
        orch.swarm_memory = None

        started = time.monotonic()
        try:
            findings, _tools = orch.run(timeout=0.4)
        finally:
            release.set()
        elapsed = time.monotonic() - started

        # Per-agent timeout (0.2s) must fire well before the global 0.4s budget.
        assert elapsed < 0.35
        assert len(findings) == 1
        assert dict(completions) == {"fast": "completed", "slow": "timeout"}


class TestDeepCopy:
    def test_agents_get_independent_contexts(self):
        """Verify deep copy prevents shared state mutation."""
        rc = ReconContext(has_api=True, api_endpoints=["/api/v1/users"])
        agent1 = IDORAgent(None, None, rc, "test-id")
        agent2 = AuthAgent(None, None, rc, "test-id")

        # Mutate agent1's context
        if agent1.recon_context:
            agent1.recon_context.has_api = False

        # Agent2 should have the original value
        assert agent2.recon_context.has_api is True
