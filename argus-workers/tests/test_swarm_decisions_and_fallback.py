"""D6 + D9 regression: swarm decisions persist; covered targets are not rescanned.

D6 — `_run_swarm_specialists` passed `getattr(self, "decision_repo", None)`, but
the orchestrator only had a local variable, so every specialist decision was
silently dropped.

D9 — when the agent raised, the outer fallback ran `DeterministicRuntime` over
the full target list, re-scanning targets the inner per-target fallback had
already covered.
"""

from __future__ import annotations

import os
import uuid

import pytest

from orchestrator_pkg.orchestrator import Orchestrator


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


def _orchestrator(targets=None):
    o = Orchestrator.__new__(Orchestrator)
    o.engagement_id = "eng-d6d9"
    o.findings = None
    o._timeout_reference = 0
    o._agent_fallback_targets = set(targets or ())
    o._agent_tried_tools_by_target = {}
    return o


# ── D9: outer fallback only processes incomplete work ───────────────────


class _FallbackHarness:
    def __init__(self, monkeypatch, orchestrator, boom=True):
        import orchestrator_pkg.orchestrator as om
        import runtime as runtime_mod

        self.seen: dict = {}
        harness = self

        class FakeDR:
            def __init__(self, *args, **kwargs):
                pass

            def run(self, **kwargs):
                harness.seen["targets"] = list(kwargs.get("targets") or [])
                return [{"type": "INFO", "severity": "INFO", "endpoint": "x"}]

        monkeypatch.setattr(runtime_mod, "DeterministicRuntime", FakeDR)
        monkeypatch.setattr(om, "_emit_scan_metrics", lambda **kwargs: None)

        if boom:

            def explode(*args, **kwargs):
                raise RuntimeError("agent raised")

            monkeypatch.setattr(orchestrator, "run_scan_with_agent", explode)

        self.calls: list[str] = []
        orchestrator._run_swarm_specialists = (
            lambda *a, **k: self.calls.append("swarm") or []
        )
        self.swarm_calls = self.calls


def _run_fallback(o):
    return o._run_scan_with_fallback(
        ["http://t1", "http://t2"],
        recon_context=None,
        budget={},
        aggressiveness="medium",
        auth_config={},
    )


def test_outer_fallback_ignores_targets_the_inner_fallback_covered(monkeypatch):
    o = _orchestrator(targets={"http://t1"})
    harness = _FallbackHarness(monkeypatch, o)
    _run_fallback(o)
    assert harness.seen["targets"] == ["http://t2"]
    # The swarm is part of the scan contract and still runs.
    assert harness.swarm_calls == ["swarm"]


def test_outer_fallback_skips_the_rescan_when_everything_was_covered(monkeypatch):
    o = _orchestrator(targets={"http://t1", "http://t2"})
    harness = _FallbackHarness(monkeypatch, o)
    result = _run_fallback(o)
    assert "targets" not in harness.seen, "a covered target was rescanned"
    assert harness.swarm_calls == ["swarm"]
    assert isinstance(result, list)


def test_outer_fallback_scans_everything_when_nothing_is_covered(monkeypatch):
    o = _orchestrator(targets=set())
    harness = _FallbackHarness(monkeypatch, o)
    _run_fallback(o)
    assert harness.seen["targets"] == ["http://t1", "http://t2"]


# ── D6: the swarm receives the orchestrator's decision repository ────────


def test_swarm_receives_the_orchestrators_decision_repository(monkeypatch):
    import agent.swarm as swarm_mod
    import feature_flags

    captured: dict = {}

    class FakeSwarm:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        def run(self, timeout=600):
            return [], []

    class FakeLlm:
        def is_available(self):
            return True

    monkeypatch.setattr(swarm_mod, "SwarmOrchestrator", FakeSwarm)
    monkeypatch.setattr(feature_flags, "is_enabled", lambda *a, **k: True)

    o = _orchestrator()
    o.tool_runner = object()
    o.llm_client = FakeLlm()
    sentinel = object()
    o.decision_repo = sentinel

    o._run_swarm_specialists(object(), "high")
    assert captured["decision_repo"] is sentinel


def test_swarm_without_a_repository_is_safe(monkeypatch):
    import agent.swarm as swarm_mod
    import feature_flags

    captured: dict = {}

    class FakeSwarm:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        def run(self, timeout=600):
            return [], []

    monkeypatch.setattr(swarm_mod, "SwarmOrchestrator", FakeSwarm)
    monkeypatch.setattr(feature_flags, "is_enabled", lambda *a, **k: True)

    o = _orchestrator()
    o.tool_runner = object()
    o.llm_client = type("L", (), {"is_available": lambda self: True})()
    o.decision_repo = None
    assert o._run_swarm_specialists(object(), "high") == []
    assert captured["decision_repo"] is None


@pytest.mark.skipif(not DB_AVAILABLE, reason="DATABASE_URL not reachable")
def test_specialist_decisions_are_retrievable_by_engagement(monkeypatch):
    import agent.swarm as swarm_mod
    import feature_flags
    from database.repositories.agent_decision_repository import (
        AgentDecisionRepository,
    )

    class FakeSwarm:
        """Stands in for the specialist run and logs through the real repo."""

        def __init__(self, **kwargs):
            self.decision_repo = kwargs["decision_repo"]

        def run(self, timeout=600):
            assert self.decision_repo is not None
            self.decision_repo.log_decision(
                engagement_id=ENGAGEMENT,
                phase="swarm_auth",
                iteration=0,
                tool_selected="arjun",
                arguments={"args": ["-u", "http://lab.local"]},
                reasoning="specialist decision",
                was_fallback=False,
            )
            return [], []

    monkeypatch.setattr(swarm_mod, "SwarmOrchestrator", FakeSwarm)
    monkeypatch.setattr(feature_flags, "is_enabled", lambda *a, **k: True)

    from database.connection import db_cursor

    global ENGAGEMENT
    ENGAGEMENT = str(uuid.uuid4())
    with db_cursor() as cursor:
        cursor.execute(
            "INSERT INTO engagements (id, target, target_url, status) "
            "VALUES (%s, %s, %s, 'running')",
            (ENGAGEMENT, "http://lab.local", "http://lab.local"),
        )
    try:
        o = _orchestrator()
        o.engagement_id = ENGAGEMENT
        o.tool_runner = object()
        o.llm_client = type("L", (), {"is_available": lambda self: True})()
        o.decision_repo = AgentDecisionRepository(os.getenv("DATABASE_URL"))
        o._run_swarm_specialists(object(), "high")
        rows = o.decision_repo.get_decisions(ENGAGEMENT)
        assert rows, "the specialist decision was not persisted"
    finally:
        with db_cursor() as cursor:
            cursor.execute(
                "DELETE FROM agent_decisions WHERE engagement_id = %s", (ENGAGEMENT,)
            )
            cursor.execute("DELETE FROM engagements WHERE id = %s", (ENGAGEMENT,))
