"""Decision-checkpoint replay read path in the normal agent/resume workflow."""

from __future__ import annotations

import time

import pytest


def _agent(registry=None, engagement_id="ENG-REPLAY"):
    from agent.react_agent import ReActAgent
    from agent.tool_registry import ToolRegistry

    if registry is None:
        registry = ToolRegistry()
        registry.register(
            "nuclei",
            lambda **_kwargs: {"success": True},
            {
                "name": "nuclei",
                "description": "scan",
                "parameters": [{"name": "target", "required": True}],
            },
        )
    return ReActAgent(registry, engagement_id=engagement_id, phase="scan")


class TestSQLiteDecisionCheckpointStore:
    def test_save_get_mark_and_latest_use_local_sqlite(self, tmp_path, monkeypatch):
        from runtime.decision_checkpoint import (
            DecisionCheckpoint,
            DecisionCheckpointRepository,
        )

        monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
        monkeypatch.setenv("ARGUS_LOCAL_DB", str(tmp_path / "local.db"))
        repo = DecisionCheckpointRepository()
        cp = DecisionCheckpoint(
            action_id="00000000-0000-0000-0000-000000000001",
            observation_hash="obs",
            reasoning_hash="why",
            selected_tool="nuclei",
            arguments={"target": "http://lab.local"},
            timestamp=time.time(),
            state_version=0,
            engagement_id="ENG-LOCAL",
        )
        assert repo.save(cp) is True
        loaded = repo.get_by_action_id(cp.action_id)
        assert loaded is not None
        assert loaded.checkpoint_id == cp.checkpoint_id
        assert loaded.selected_tool == "nuclei"
        assert loaded.arguments == {"target": "http://lab.local"}

        assert repo.mark_execution_result(cp.checkpoint_id, False, "timeout") is True
        reloaded = repo.get_by_action_id(cp.action_id)
        assert reloaded.execution_success is False
        assert reloaded.execution_error == "timeout"
        assert [item.action_id for item in repo.get_latest_for_engagement("ENG-LOCAL")] == [
            cp.action_id
        ]

    def test_local_mode_without_db_path_disables_without_postgres_fallback(self, monkeypatch):
        from runtime.decision_checkpoint import DecisionCheckpointRepository

        monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
        monkeypatch.delenv("ARGUS_LOCAL_DB", raising=False)
        repo = DecisionCheckpointRepository()
        assert repo.get_by_action_id("missing") is None
        assert repo.get_latest_for_engagement("ENG-LOCAL") == []


class TestAgentDecisionReplay:
    def test_interrupted_decision_is_replayed_without_llm_call(self, tmp_path, monkeypatch):
        from agent.agent_action import AgentAction
        from runtime.decision_checkpoint import DecisionCheckpoint

        monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
        monkeypatch.setenv("ARGUS_LOCAL_DB", str(tmp_path / "replay.db"))
        agent = _agent()
        task = "scan: http://lab.local"
        context = agent.get_context()
        action_id = agent._decision_action_id(task, context, 0)

        cp = DecisionCheckpoint.from_action(
            action=AgentAction(
                "nuclei",
                {"target": "http://lab.local"},
                "persisted choice",
                action_id=action_id,
            ),
            observation_context=context,
            reasoning="persisted choice",
            state_version=0,
            engagement_id="ENG-REPLAY",
        )
        assert agent._decision_checkpoints().save(cp) is True

        replayed = agent._replay_decision_checkpoint(action_id)
        assert replayed is not None
        action, checkpoint_id = replayed
        assert action.tool == "nuclei"
        assert action.arguments == {"target": "http://lab.local"}
        assert action.action_id == action_id
        assert checkpoint_id == cp.checkpoint_id

        # A succeeded checkpoint is never replayed again.
        agent._decision_checkpoints().mark_execution_result(cp.checkpoint_id, True)
        assert agent._replay_decision_checkpoint(action_id) is None

    def test_failed_decision_is_replayed_and_result_updated(self, tmp_path, monkeypatch):
        from agent.agent_action import AgentAction
        from runtime.decision_checkpoint import DecisionCheckpoint

        monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
        monkeypatch.setenv("ARGUS_LOCAL_DB", str(tmp_path / "replay.db"))
        agent = _agent()
        task = "scan: http://lab.local"
        context = agent.get_context()
        action_id = agent._decision_action_id(task, context, 0)
        cp = DecisionCheckpoint.from_action(
            action=AgentAction("nuclei", {"target": "http://lab.local"}, "choice", action_id=action_id),
            observation_context=context,
            reasoning="choice",
            state_version=0,
            engagement_id="ENG-REPLAY",
        )
        repo = agent._decision_checkpoints()
        assert repo.save(cp) is True
        assert repo.mark_execution_result(cp.checkpoint_id, False, "tool crashed") is True

        replayed = agent._replay_decision_checkpoint(action_id)
        assert replayed is not None
        assert replayed[0].tool == "nuclei"


def test_cmd_resume_auto_selects_postgres_when_database_url_is_set(monkeypatch):
    from types import SimpleNamespace

    from cli.cmd import resume as resume_cmd

    calls = []
    monkeypatch.setenv("DATABASE_URL", "postgresql://test/db")
    monkeypatch.setattr(
        resume_cmd, "_cmd_resume_postgres", lambda args: calls.append(args) or 0
    )
    args = SimpleNamespace(
        engagement_id="eng-1", postgres=False, local=False, db=None
    )
    assert resume_cmd.cmd_resume(args) == 0
    assert calls == [args]

    # Explicit local selection still wins over an ambient DATABASE_URL.
    monkeypatch.setattr(resume_cmd.local_mode, "_apply_local_mode", lambda *a: ":memory:")
    monkeypatch.setattr(
        resume_cmd, "_cmd_resume_postgres", lambda args: pytest.fail("postgres selected")
    )
    # No checkpoint in :memory: exits after reporting missing checkpoint.
    assert resume_cmd.cmd_resume(
        SimpleNamespace(engagement_id="eng-1", postgres=False, local=True, db=None)
    ) == 1


def test_run_replays_interrupted_checkpoint_without_calling_llm(tmp_path, monkeypatch):
    from agent.agent_action import AgentAction
    from agent.tool_registry import ToolRegistry
    from models.recon_context import ReconContext
    from runtime.decision_checkpoint import DecisionCheckpoint

    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_LOCAL_DB", str(tmp_path / "run-replay.db"))
    monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
    monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "lab.local")
    monkeypatch.setenv("ARGUS_ALLOW_INTERNAL_TARGETS", "1")

    executed = []
    registry = ToolRegistry()
    registry.register(
        "nuclei",
        lambda **kwargs: executed.append(kwargs) or {"success": True},
        {
            "name": "nuclei",
            "description": "scan",
            "parameters": [{"name": "target", "required": True}],
        },
    )

    class _FailIfCalledLLM:
        model = "test-model"

        def is_available(self):
            return True

        def chat_sync(self, *_args, **_kwargs):
            raise AssertionError("LLM must not be called for a replayed decision")

    agent = _agent(registry)
    agent.llm_client = _FailIfCalledLLM()
    task = "scan: http://lab.local"
    context = agent.get_context()
    action_id = agent._decision_action_id(task, context, 0)
    cp = DecisionCheckpoint.from_action(
        action=AgentAction("nuclei", {"target": "http://lab.local"}, "choice", action_id=action_id),
        observation_context=context,
        reasoning="choice",
        state_version=0,
        engagement_id="ENG-REPLAY",
    )
    assert agent._decision_checkpoints().save(cp) is True

    recon = ReconContext(target_url="http://lab.local")
    results = agent.run(task, recon_context=recon)

    assert len(executed) == 1
    assert results and results[0].tool == "nuclei"
    stored = agent._decision_checkpoints().get_by_action_id(action_id)
    assert stored is not None
    assert stored.execution_success is True
