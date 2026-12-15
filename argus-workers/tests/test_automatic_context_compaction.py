"""P2.2 — automatic context compaction preserves critical engagement state."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from agent.context_compaction import (
    CONTEXT_COMPACTION_SCHEMA_VERSION,
    ContextCompactionError,
    ContextCompactionManager,
)
from agent.continuity_session import ContinuitySession
from agent.react_agent import ReActAgent


def _state(**overrides):
    state = {
        "objective": "Assess https://example.test for exposure",
        "authorized_scope": {
            "engagement_id": "eng-1",
            "allowed_targets": ["https://example.test"],
            "mode": "allowlist",
        },
        "policy_constraints": {
            "policy": "engagement_policy",
            "approval_required": True,
            "allowed_methods": ["GET"],
        },
        "current_task": {"id": "task-7", "tool": "nuclei"},
        "current_state": "scanning",
        "completed_objectives": [{"id": "obj-1", "status": "completed"}],
        "outstanding_objectives": [{"id": "obj-2", "status": "pending"}],
        "decisions": [{"action_id": "a1", "tool": "httpx"}],
        "successful_approaches": [{"tool": "httpx", "why": "resolved hosts"}],
        "failed_approaches": [{"tool": "ffuf", "why": "tool missing"}],
        "evidence_refs": ["artifact:/tmp/ev-1.json", "evidence:req-1"],
        "outstanding_questions": ["is /admin exposed?"],
        "dependencies": [{"task": "task-8", "depends_on": "task-7"}],
        "spec": {
            "objective_ids": ["WEB-01"],
            "status": {"WEB-01": "in_progress"},
        },
        "asset_graph": {
            "nodes": [{"id": "asset-1", "type": "host", "value": "example.test"}],
            "edges": [{"from": "host:example.test", "to": "asset-1"}],
        },
        "investigation_graph": {
            "nodes": [{"id": "hyp-1", "status": "unverified"}],
            "edges": [{"from": "hyp-1", "to": "asset-1"}],
        },
        "findings": [
            {
                "finding_id": "f-verified",
                "title": "SQL injection",
                "confirmed": True,
                "verification_status": "CONFIRMED",
                "proof_status": "REPRODUCED",
                "verifier": "sqlmap",
                "evidence_refs": ["evidence:req-1"],
            },
            {
                "finding_id": "f-unverified",
                "title": "Possible XSS",
                "confirmed": False,
                "verification_status": "UNVERIFIED",
                "evidence_refs": ["evidence:req-2"],
            },
            {
                "finding_id": "f-failed",
                "title": "Claimed RCE",
                "verified": True,
                "confirmed": True,
                "verification_status": "FAILED",
                "proof_status": "NOT_REPRODUCED",
                "verifier": "",
            },
        ],
    }
    state.update(overrides)
    return state


def test_threshold_uses_provider_specific_usable_window(tmp_path):
    # gpt-4o window 128k -> usable 96k, 75% threshold 72k tokens.
    gpt4o = ContextCompactionManager("eng-1", model="gpt-4o", store_dir=tmp_path)
    assert gpt4o.budget_for().window == 128_000
    assert gpt4o.effective_limit() == 96_000
    below = "word " * 50_000  # 250k chars, ~62.5k tokens, below 72k
    assert gpt4o.should_compact(below) is False
    above = "word " * 80_000  # 400k chars, ~100k tokens, above 72k
    assert gpt4o.should_compact(above) is True

    # gpt-4.1 has a ~1M window; the same text is not near its threshold.
    gpt41 = ContextCompactionManager(
        "eng-1", model="gpt-4.1", store_dir=tmp_path
    )
    assert gpt41.effective_limit() == gpt41.budget_for().usable
    assert gpt41.effective_limit() > gpt4o.effective_limit()
    assert gpt41.should_compact(above) is False

    # A configured agent cap is tighter than the provider window.
    strict = ContextCompactionManager(
        "eng-1", model="gpt-4.1", max_context_tokens=1000, store_dir=tmp_path
    )
    assert strict.effective_limit() == 1000
    assert strict.should_compact("word " * 900) is True
    assert strict.should_compact("word " * 100) is False


def test_compaction_preserves_structured_state_and_verification_semantics(tmp_path):
    manager = ContextCompactionManager("eng-1", store_dir=tmp_path)
    state = _state()
    outcome = manager.compact(["turn one"], state, force=True)
    ctx = outcome.context
    assert ctx.engagement_id == "eng-1"
    assert ctx.schema_version == CONTEXT_COMPACTION_SCHEMA_VERSION
    assert ctx.objective == state["objective"]
    assert ctx.authorized_scope == state["authorized_scope"]
    assert ctx.policy_constraints == state["policy_constraints"]
    assert ctx.current_task == state["current_task"]
    assert ctx.current_state == "scanning"
    assert ctx.completed_objectives == state["completed_objectives"]
    assert ctx.outstanding_objectives == state["outstanding_objectives"]
    assert ctx.decisions == state["decisions"]
    assert ctx.evidence_refs == state["evidence_refs"]
    assert ctx.failed_approaches == state["failed_approaches"]
    assert ctx.successful_approaches == state["successful_approaches"]
    assert ctx.spec == state["spec"]
    assert ctx.asset_graph == state["asset_graph"]
    assert ctx.investigation_graph == state["investigation_graph"]
    assert ctx.outstanding_questions == state["outstanding_questions"]
    assert ctx.dependencies == state["dependencies"]

    # Only the strictly confirmed finding is verified.
    assert [f["finding_id"] for f in ctx.verified_findings] == ["f-verified"]
    assert {f["finding_id"] for f in ctx.unverified_findings} == {
        "f-unverified",
        "f-failed",
    }
    failed = next(f for f in ctx.unverified_findings if f["finding_id"] == "f-failed")
    # The original (contradictory) fields are preserved verbatim, not rewritten.
    assert failed["verification_status"] == "FAILED"
    assert failed["proof_status"] == "NOT_REPRODUCED"
    summary = outcome.summary_text
    assert state["objective"] in summary
    assert "f-failed" in summary
    assert "NOT REPRODUCED" not in summary  # no fabricated rewrite of status
    assert json.dumps(state["authorized_scope"], sort_keys=True) in summary
    assert state["investigation_graph"]["nodes"][0]["status"] == "unverified"


def test_large_tool_outputs_are_summarized_with_references_not_copied(tmp_path):
    manager = ContextCompactionManager(
        "eng-1", store_dir=tmp_path, max_tool_result_chars=60
    )
    huge = "A" * 5000
    state = _state(
        tool_results=[
            {
                "tool": "nuclei",
                "output": huge,
                "evidence_refs": ["artifact:/tmp/huge.json"],
            }
        ]
    )
    outcome = manager.compact(["turn"], state, force=True)
    result = outcome.context.tool_results[0]
    assert result["output_summary"] == "A" * 60
    assert result["output_chars"] == 5000
    assert result["truncated"] is True
    assert len(result["output_digest"]) == 16
    assert result["evidence_refs"] == ["artifact:/tmp/huge.json"]
    assert huge not in outcome.summary_text
    assert len(outcome.summary_text) < 6000


def test_repeated_compaction_and_restart_reconstruct_outstanding_work(tmp_path):
    manager = ContextCompactionManager("eng-1", store_dir=tmp_path)
    first = manager.compact(
        ["turn 1"], _state(), force=True
    )
    assert first.context.compaction_count == 1
    assert first.context.previous_digest == ""

    second = manager.compact(
        ["turn 2"],
        _state(
            completed_objectives=[
                {"id": "obj-1", "status": "completed"},
                {"id": "obj-2", "status": "completed"},
            ],
            outstanding_objectives=[{"id": "obj-3", "status": "pending"}],
            evidence_refs=["artifact:/tmp/ev-2.json"],
        ),
        force=True,
    )
    assert second.context.compaction_count == 2
    assert second.context.previous_digest == first.context.digest()
    assert second.context.outstanding_objectives == [
        {"id": "obj-3", "status": "pending"}
    ]

    # Simulate a fresh process: a new manager loads the persisted snapshot.
    restarted = ContextCompactionManager("eng-1", store_dir=tmp_path)
    loaded = restarted.load()
    assert loaded is not None
    assert loaded.digest() == second.context.digest()
    assert loaded.compaction_count == 2
    assert loaded.outstanding_objectives == [{"id": "obj-3", "status": "pending"}]
    assert loaded.authorized_scope == _state()["authorized_scope"]
    rebuilt = restarted.reconstruct()
    assert rebuilt is not None
    assert "obj-3" in rebuilt
    assert "objective" in rebuilt


def test_compaction_without_objective_is_rejected(tmp_path):
    manager = ContextCompactionManager("eng-1", store_dir=tmp_path)
    with pytest.raises(ContextCompactionError, match="objective"):
        manager.compact(["turn"], _state(objective=""), force=True)
    assert manager.load() is None


def test_compaction_persistence_failure_is_explicit_and_keeps_previous(
    tmp_path, monkeypatch
):
    manager = ContextCompactionManager("eng-1", store_dir=tmp_path)
    first = manager.compact(["turn 1"], _state(), force=True)
    path = manager._path()
    before = path.read_bytes()

    monkeypatch.setattr(
        "agent.context_compaction.os.replace",
        lambda src, dst: (_ for _ in ()).throw(OSError("disk full")),
    )
    with pytest.raises(ContextCompactionError, match="could not persist"):
        manager.compact(
            ["turn 2"], _state(objective="changed objective"), force=True
        )
    # Existing snapshot is intact; failed compaction is not reported as success.
    assert path.read_bytes() == before
    loaded = manager.load()
    assert loaded is not None
    assert loaded.digest() == first.context.digest()

    # Corrupted snapshots fail explicitly instead of silently resetting state.
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ContextCompactionError, match="could not read"):
        manager.load()


def test_maybe_compact_only_writes_when_threshold_is_reached(tmp_path):
    manager = ContextCompactionManager(
        "eng-1", max_context_tokens=1000, trigger_ratio=0.75, store_dir=tmp_path
    )
    below = manager.maybe_compact("small context", _state())
    assert below is None
    assert manager.load() is None

    forced = manager.maybe_compact("small context", _state(), force=True)
    assert forced is not None
    assert forced.context.compaction_count == 1

    above = manager.maybe_compact("word " * 1500, _state())
    assert above is not None
    assert above.context.compaction_count == 2


def test_react_agent_automatically_compacts_before_window_limit(tmp_path):
    agent = object.__new__(ReActAgent)
    agent.engagement_id = "eng-react"
    agent.history = [
        {"role": "observation", "content": "A" * 2000, "data": {}}
        for _ in range(10)
    ]
    agent.engagement_state = None
    agent.continuity_context = ""
    agent._phase = "scanning"
    agent._task_objective = "Assess target"
    agent._compaction_state = {
        "authorized_scope": {"allowed_targets": ["https://example.test"]},
        "policy_constraints": {"approval_required": True},
        "outstanding_objectives": [{"id": "obj-2", "status": "pending"}],
        "spec": {"objective_ids": ["WEB-01"]},
        "asset_graph": {"nodes": [{"id": "asset-1"}]},
        "investigation_graph": {"nodes": [{"id": "hyp-1", "status": "unverified"}]},
        "evidence_refs": ["evidence:req-1"],
    }
    agent._context_compaction_manager = ContextCompactionManager(
        "eng-react",
        max_context_tokens=1000,
        trigger_ratio=0.5,
        store_dir=tmp_path,
    )
    agent._compacted_context_summary = ""
    agent._last_compaction_error = ""

    did_compact = agent._maybe_compact_context("Assess target")
    assert did_compact is True
    assert len(agent.history) == 1
    assert agent.history[0]["data"]["compacted"] is True
    assert "outstanding_objectives" in agent._compacted_context_summary
    assert "hyp-1" in agent._compacted_context_summary
    persisted = agent._context_compaction_manager.load()
    assert persisted is not None
    assert persisted.compaction_count == 1
    assert persisted.objective == "Assess target"


def test_repeated_compaction_with_engagement_state_reads_new_observations(
    tmp_path, monkeypatch
):
    import agent.react_agent as react_agent_module

    monkeypatch.setattr(
        react_agent_module,
        "_ff_enabled",
        lambda name, default=False: name == "ENGAGEMENT_STATE",
    )
    observations = [
        {
            "role": "observation",
            "content": f"old observation {i} " + "A" * 1800,
            "data": {},
            "timestamp": float(i),
        }
        for i in range(3)
    ]
    state = SimpleNamespace(observations=observations, findings=[])

    agent = object.__new__(ReActAgent)
    agent.engagement_id = "eng-react-state"
    agent.history = []
    agent.engagement_state = state
    agent.continuity_context = ""
    agent._phase = "scanning"
    agent._task_objective = "Assess target"
    agent._compaction_state = {
        "authorized_scope": {"allowed_targets": ["https://example.test"]},
        "policy_constraints": {"approval_required": True},
    }
    agent._context_compaction_manager = ContextCompactionManager(
        "eng-react-state",
        max_context_tokens=500,
        trigger_ratio=0.75,
        store_dir=tmp_path,
    )
    agent._compacted_context_summary = ""
    agent._last_compaction_error = ""

    assert agent._maybe_compact_context("Assess target") is True
    assert agent._context_compaction_manager.load().compaction_count == 1
    first_summary = agent._compacted_context_summary
    assert len(agent.history) == 1

    marker = "NEW-CANONICAL-OBSERVATION: port 8443 exposed after compaction"
    state.observations.append(
        {
            "role": "observation",
            "content": marker + " " + "B" * 500,
            "data": {},
            "timestamp": 99.0,
        }
    )

    assert agent._maybe_compact_context("Assess target") is True
    second_summary = agent._compacted_context_summary
    persisted = agent._context_compaction_manager.load()
    assert persisted.compaction_count == 2
    assert first_summary != second_summary
    assert marker in second_summary
    assert marker not in first_summary
    assert persisted.tool_results
    assert any(
        marker in str(item.get("content_summary", ""))
        for item in persisted.tool_results
        if isinstance(item, dict)
    )
    assert agent.history[0]["data"]["compaction_count"] == 2


def test_react_agent_compaction_failure_is_recorded_and_history_kept(
    tmp_path, monkeypatch
):
    agent = object.__new__(ReActAgent)
    agent.engagement_id = "eng-react"
    original_history = [
        {"role": "observation", "content": "A" * 2000, "data": {}}
        for _ in range(5)
    ]
    agent.history = list(original_history)
    agent.engagement_state = None
    agent.continuity_context = ""
    agent._phase = "scanning"
    agent._task_objective = "Assess target"
    agent._compaction_state = {"authorized_scope": {"allowed_targets": []}}
    agent._context_compaction_manager = ContextCompactionManager(
        "eng-react",
        max_context_tokens=100,
        trigger_ratio=0.5,
        store_dir=tmp_path,
    )
    agent._compacted_context_summary = ""
    agent._last_compaction_error = ""
    monkeypatch.setattr(
        "agent.context_compaction.os.replace",
        lambda src, dst: (_ for _ in ()).throw(OSError("read-only")),
    )

    assert agent._maybe_compact_context("Assess target") is False
    assert agent._last_compaction_error
    assert agent.history == original_history
    assert agent._compacted_context_summary == ""
    assert agent._context_compaction_manager.load() is None


def test_continuity_session_maybe_compact_threshold_and_failure_propagation():
    calls = []

    class CompactorStub:
        def __init__(self, ready, fail=False):
            self.ready = ready
            self.fail = fail

        def should_compact(self, engagement_id):
            assert engagement_id == "eng-1"
            return self.ready

        def compact(self, engagement_id, *, scope_reference=None, force=False):
            calls.append((engagement_id, scope_reference, force))
            if self.fail:
                raise RuntimeError("compaction write failed")
            return "compacted"

    session = object.__new__(ContinuitySession)
    session.identity = SimpleNamespace(engagement_id="eng-1")
    session.compactor = CompactorStub(ready=False)
    assert session.maybe_compact(scope_reference={"scope": "x"}) is None
    assert calls == []

    session.compactor = CompactorStub(ready=True)
    assert session.maybe_compact(scope_reference={"scope": "x"}) == "compacted"
    assert calls == [("eng-1", {"scope": "x"}, False)]

    session.compactor = CompactorStub(ready=False)
    assert session.maybe_compact(scope_reference={"scope": "x"}, force=True) == "compacted"
    assert calls[-1] == ("eng-1", {"scope": "x"}, True)

    session.compactor = CompactorStub(ready=True, fail=True)
    with pytest.raises(RuntimeError, match="compaction write failed"):
        session.maybe_compact(scope_reference={"scope": "x"})
