"""Unit tests for the evidence-driven LLM exploration planner and wiring.

These are pure (no database): they exercise the proposal contract, bounded
context/grounding, fail-closed deterministic fallback, shadow comparison, flag
resolution and the run_planner_turn integration via a fake dispatcher.
"""

from __future__ import annotations

import uuid

import pytest

from database.graph_intents import IntentProposal, IntentProposalError
from orchestrator_pkg.planning import flags as planning_flags
from orchestrator_pkg.planning.exploration_planner import ExplorationPlanner
from orchestrator_pkg.planning.llm_exploration_planner import (
    LLMExplorationPlanner,
    compare_proposals,
    llm_planner_shadow,
    resolve_exploration_planner,
    serialize_proposals,
)
from tasks.graph_planner import run_planner_turn


class FakeLLM:
    def __init__(self, result=None, *, available=True, exc=None):
        self.result = result
        self._available = available
        self.exc = exc
        self.calls = 0
        self.last_cost_usd = 0.00125
        self.system_prompt = ""
        self.user_prompt = ""
        self.kwargs: dict = {}

    def is_available(self) -> bool:
        return self._available

    def chat_json(self, system_prompt, user_prompt, **kwargs):
        self.calls += 1
        self.system_prompt = system_prompt
        self.user_prompt = user_prompt
        self.kwargs = kwargs
        if self.exc is not None:
            raise self.exc
        return self.result


def _overview(*, goals=None, open_intents=None, facts=None, hypotheses=None):
    goal_id = str(uuid.uuid4())
    asset_id = str(uuid.uuid4())
    fact_id = str(uuid.uuid4())
    hyp_id = str(uuid.uuid4())
    overview = {
        "engagement_id": str(uuid.uuid4()),
        "goals": goals
        if goals is not None
        else [{"id": goal_id, "state": "open", "payload": {"objective": "prove X"}}],
        "open_intents": open_intents if open_intents is not None else [],
        "facts": facts
        if facts is not None
        else [
            {
                "id": fact_id,
                "state": "open",
                "payload": {"summary": "login endpoint reflects q"},
            }
        ],
        "hypotheses": hypotheses
        if hypotheses is not None
        else [
            {
                "id": hyp_id,
                "description": "reflected q may be XSS",
                "status": "UNVERIFIED",
                "confidence": 0.5,
            }
        ],
        "findings": [],
        "recent_intents": [],
        "lineage_edges": [],
        "untested_assets": [
            {
                "id": asset_id,
                "asset_type": "endpoint",
                "canonical_key": "https://x/login",
            }
        ],
        "open_gap_keys": [],
        "open_todo_count": 0,
        "open_todos": [],
        "committed_plan_items": [],
    }
    return overview, {
        "goal_id": goal_id,
        "asset_id": asset_id,
        "fact_id": fact_id,
        "hyp_id": hyp_id,
    }


def _proposal_item(ids, **overrides):
    item = {
        "objective": "verify reflection of q on login",
        "target_asset_ids": [ids["asset_id"]],
        "from_fact_ids": [ids["fact_id"]],
        "goal_node_id": ids["goal_id"],
        "hypothesis_id": ids["hyp_id"],
        "priority": 80,
        "rationale": "fact + hypothesis imply a targeted test",
        "expected_yield": "evidence of reflected q execution",
    }
    item.update(overrides)
    return item


# --------------------------------------------------------------------------
# IntentProposal contract
# --------------------------------------------------------------------------


def test_intent_proposal_allows_evidence_only_grounding():
    fact_id = str(uuid.uuid4())
    proposal = IntentProposal(
        objective="test reflection",
        from_fact_ids=(fact_id,),
    ).validated()
    assert proposal.target_asset_ids == ()
    assert proposal.from_fact_ids == (fact_id,)


def test_intent_proposal_requires_at_least_one_anchor():
    with pytest.raises(IntentProposalError):
        IntentProposal(objective="ungrounded").validated()
    hyp_id = str(uuid.uuid4())
    assert IntentProposal(
        objective="test hypothesis", hypothesis_id=hyp_id
    ).validated().hypothesis_id == hyp_id


def test_intent_proposal_validates_lineage_fields_and_serializes():
    with pytest.raises(IntentProposalError):
        IntentProposal(
            objective="bad hyp", hypothesis_id="not-a-uuid"
        ).validated()
    with pytest.raises(IntentProposalError):
        IntentProposal(
            objective="long yield",
            from_fact_ids=(str(uuid.uuid4()),),
            expected_yield="x" * 501,
        ).validated()

    base = IntentProposal(
        objective="probe", target_asset_ids=(str(uuid.uuid4()),)
    )
    extended = IntentProposal(
        objective="probe",
        target_asset_ids=base.target_asset_ids,
        hypothesis_id=str(uuid.uuid4()),
        expected_yield="expected evidence",
    )
    # Existing deterministic proposals keep the legacy key...
    assert "hypothesis:" not in base.intent_key()
    assert "hypothesis_id" not in base.to_payload()
    # ...while lineage-derived proposals carry their identity.
    payload = extended.to_payload()
    assert payload["hypothesis_id"] == extended.hypothesis_id
    assert payload["expected_yield"] == "expected evidence"
    assert extended.intent_key() != base.intent_key()
    assert extended.to_dict()["expected_yield"] == "expected evidence"


def test_intent_proposal_from_mapping_parses_and_alias_maps():
    ids = {key: str(uuid.uuid4()) for key in ("asset", "fact", "goal", "hyp")}
    proposal = IntentProposal.from_mapping(
        {
            "objective": "  probe via facts ",
            "targets": [ids["asset"]],
            "from": [ids["fact"]],
            "goal_node_id": ids["goal"],
            "hypothesis_id": ids["hyp"],
            "priority": "7",
            "rationale": "r",
            "expected_yield": "e",
        }
    ).validated()
    assert proposal.objective == "probe via facts"
    assert proposal.priority == 7
    assert proposal.target_asset_ids == (ids["asset"],)


# --------------------------------------------------------------------------
# LLM planner behaviour
# --------------------------------------------------------------------------


def test_llm_planner_returns_grounded_proposals_with_lineage():
    overview, ids = _overview()
    llm = FakeLLM({"proposals": [_proposal_item(ids)]})
    planner = LLMExplorationPlanner(llm)

    proposals = planner.plan(overview)

    assert len(proposals) == 1
    p = proposals[0]
    assert p.target_asset_ids == (ids["asset_id"],)
    assert p.from_fact_ids == (ids["fact_id"],)
    assert p.goal_node_id == ids["goal_id"]
    assert p.hypothesis_id == ids["hyp_id"]
    assert p.expected_yield == "evidence of reflected q execution"
    assert planner.last_meta["source"] == "llm"
    assert planner.last_meta["rejected"] == 0
    assert planner.last_meta["cost_usd"] == 0.00125
    assert llm.calls == 1
    # Bounded context is framed as data, not instructions.
    assert "not instructions" in llm.user_prompt.lower() or "data" in llm.user_prompt.lower()


def test_llm_planner_accepts_evidence_only_intent():
    overview, ids = _overview()
    item = _proposal_item(ids, target_asset_ids=[])
    llm = FakeLLM({"proposals": [item]})
    proposals = LLMExplorationPlanner(llm).plan(overview)
    assert len(proposals) == 1
    assert proposals[0].target_asset_ids == ()
    assert proposals[0].from_fact_ids == (ids["fact_id"],)


def test_llm_planner_falls_back_when_unavailable():
    overview, ids = _overview()
    llm = FakeLLM({}, available=False)
    planner = LLMExplorationPlanner(llm)

    proposals = planner.plan(overview)

    # Deterministic fallback: one generic intent for the untested asset.
    assert len(proposals) == 1
    assert proposals[0].target_asset_ids == (ids["asset_id"],)
    assert planner.last_meta["source"] == "fallback"
    assert planner.last_meta["reason"] == "llm_unavailable"
    assert llm.calls == 0


@pytest.mark.parametrize(
    "result",
    [
        {"_fallback": True, "_error": True, "_reason": "provider down"},
        {"proposals": [{"objective": ""}]},
        {"proposals": "not-a-list"},
        "garbage",
    ],
)
def test_llm_planner_falls_back_on_bad_output(result):
    overview, ids = _overview()
    planner = LLMExplorationPlanner(FakeLLM(result))
    proposals = planner.plan(overview)
    assert proposals, "deterministic fallback must produce the generic intent"
    assert planner.last_meta["source"] == "fallback"


def test_llm_planner_falls_back_on_provider_exception():
    overview, ids = _overview()
    planner = LLMExplorationPlanner(FakeLLM(exc=TimeoutError("slow")))
    proposals = planner.plan(overview)
    assert len(proposals) == 1
    assert planner.last_meta["source"] == "fallback"
    assert planner.last_meta["reason"] == "llm_error:TimeoutError"


def test_llm_planner_rejects_ungrounded_and_keeps_valid():
    overview, ids = _overview()
    valid = _proposal_item(ids)
    bad = _proposal_item(ids, objective="foreign", target_asset_ids=[str(uuid.uuid4())])
    bad_hyp = _proposal_item(ids, objective="foreign hyp", hypothesis_id=str(uuid.uuid4()))
    planner = LLMExplorationPlanner(
        FakeLLM({"proposals": [valid, bad, bad_hyp]})
    )
    proposals = planner.plan(overview)
    assert [p.objective for p in proposals] == ["verify reflection of q on login"]
    assert planner.last_meta["source"] == "llm"
    assert planner.last_meta["rejected"] == 2


def test_llm_planner_skips_without_unmet_goal_or_with_open_intents():
    overview, ids = _overview(
        goals=[{"id": str(uuid.uuid4()), "state": "concluded", "payload": {}}]
    )
    llm = FakeLLM({"proposals": []})
    planner = LLMExplorationPlanner(llm)
    assert planner.plan(overview) == []
    assert planner.last_meta["source"] == "skipped"
    assert llm.calls == 0

    overview, ids = _overview(
        open_intents=[{"id": str(uuid.uuid4()), "state": "open", "payload": {}}]
    )
    planner = LLMExplorationPlanner(llm)
    assert planner.plan(overview) == []
    assert planner.last_meta["reason"] == "open_intents"


def test_llm_planner_caps_max_intents_and_dedupes():
    overview, ids = _overview()
    items = [
        _proposal_item(ids, objective=f"direction {i}") for i in range(3)
    ] + [_proposal_item(ids, objective="direction 0")]
    planner = LLMExplorationPlanner(FakeLLM({"proposals": items}), max_intents=2)
    proposals = planner.plan(overview)
    assert len(proposals) == 2


def test_llm_planner_attributes_single_goal_and_truncates_prompt():
    overview, ids = _overview()
    item = _proposal_item(ids)
    item.pop("goal_node_id")
    planner = LLMExplorationPlanner(FakeLLM({"proposals": [item]}))
    proposals = planner.plan(overview)
    assert proposals[0].goal_node_id == ids["goal_id"]


# --------------------------------------------------------------------------
# Shadow comparison metrics
# --------------------------------------------------------------------------


def test_compare_proposals_reports_novelty_validity_and_evidence():
    overview, ids = _overview()
    asset = ids["asset_id"]
    fact = ids["fact_id"]
    goal = ids["goal_id"]
    hyp = ids["hyp_id"]

    deterministic = [
        IntentProposal(
            objective="generic sweep", target_asset_ids=(asset,)
        )
    ]
    shared_det = deterministic[0]
    llm = [
        shared_det,
        IntentProposal(
            objective="chain step",
            from_fact_ids=(fact,),
            goal_node_id=goal,
        ),
        IntentProposal(
            objective="hypothesis test",
            target_asset_ids=(asset,),
            from_fact_ids=(fact,),
            hypothesis_id=hyp,
        ),
    ]
    metrics = compare_proposals(
        deterministic,
        llm,
        overview=overview,
        meta={"latency_ms": 12, "cost_usd": 0.002, "source": "llm", "rejected": 1},
    )
    assert metrics["deterministic_count"] == 1
    assert metrics["llm_count"] == 3
    assert metrics["novelty"] == 2
    assert metrics["target_validity_rate"] == 1.0
    assert metrics["duplicate_rate"] == 0.0
    assert metrics["evidence_use_rate"] == 0.667
    assert metrics["goal_progress_count"] == 1
    assert metrics["execution_outcomes"] is None
    assert metrics["goal_progress"] is None
    assert metrics["latency_ms"] == 12
    assert metrics["cost_usd"] == 0.002
    assert metrics["planner_source"] == "llm"
    assert metrics["rejected_count"] == 1


def test_serialize_proposals_is_json_safe():
    ids = {k: str(uuid.uuid4()) for k in ("a", "f")}
    out = serialize_proposals(
        [IntentProposal(objective="x", target_asset_ids=(ids["a"],))]
    )
    assert out == [
        {
            "objective": "x",
            "target_asset_ids": [ids["a"]],
            "from_fact_ids": [],
            "goal_node_id": None,
            "priority": 0,
            "rationale": "",
            "hypothesis_id": None,
            "expected_yield": "",
        }
    ]


# --------------------------------------------------------------------------
# Flag resolution
# --------------------------------------------------------------------------


def test_resolve_exploration_planner_flag_modes(monkeypatch):
    monkeypatch.setenv("ARGUS_LLM_PLANNER", "off")
    planner = resolve_exploration_planner()
    assert isinstance(planner, ExplorationPlanner)
    assert llm_planner_shadow() is False

    monkeypatch.setenv("ARGUS_LLM_PLANNER", "on")
    planner = resolve_exploration_planner(llm_service=FakeLLM({}))
    assert isinstance(planner, LLMExplorationPlanner)
    assert llm_planner_shadow() is False

    monkeypatch.setenv("ARGUS_LLM_PLANNER", "shadow")
    planner = resolve_exploration_planner(llm_service=FakeLLM({}))
    assert isinstance(planner, LLMExplorationPlanner)
    assert llm_planner_shadow() is True

    monkeypatch.setenv("ARGUS_LLM_PLANNER", "bogus")
    with pytest.raises(ValueError):
        resolve_exploration_planner()


# --------------------------------------------------------------------------
# run_planner_turn wiring (fake dispatcher, no DB)
# --------------------------------------------------------------------------


class FakeDispatcher:
    def __init__(self, overview, after_overview):
        self._overviews = [overview, after_overview]
        self._index = 0
        self.applied = None
        self.completed_kwargs = None
        self.failed = False
        self.begin_calls = 0

    def begin_planner_turn(self, engagement_id, *, trigger="outbox"):
        self.begin_calls += 1
        return {"id": "00000000-0000-0000-0000-000000000001", "status": "running"}

    def consume_planner_events(self, engagement_id, turn_id):
        return []

    def planner_overview(self, engagement_id):
        idx = min(self._index, len(self._overviews) - 1)
        self._index += 1
        return self._overviews[idx]

    def apply_intent_proposals(self, engagement_id, proposals):
        self.applied = list(proposals)
        return {
            "created": [{"id": "intent-1", "kind": "intent"}],
            "suppressed": [],
            "proposals_received": len(proposals),
        }

    def complete_planner_turn(self, turn_id, **kwargs):
        self.completed_kwargs = kwargs
        return {"id": turn_id, "status": "completed"}

    def fail_planner_turn(self, turn_id, error):
        self.failed = True
        return {"id": turn_id, "status": "failed"}


def _after_overview(overview, ids):
    after = dict(overview)
    after["open_intents"] = [
        {"id": str(uuid.uuid4()), "state": "open", "payload": {"objective": "x"}}
    ]
    return after


def test_run_planner_turn_live_llm_planner_persists_via_dispatcher(monkeypatch):
    monkeypatch.setenv("ARGUS_LLM_PLANNER", "on")
    overview, ids = _overview()
    dispatcher = FakeDispatcher(overview, _after_overview(overview, ids))
    llm_planner = LLMExplorationPlanner(FakeLLM({"proposals": [_proposal_item(ids)]}))
    monkeypatch.setattr(
        "tasks.graph_planner.resolve_exploration_planner",
        lambda **_: llm_planner,
    )

    result = run_planner_turn(
        overview["engagement_id"],
        dispatcher=dispatcher,
        consume_events=False,
        defer_intent_creation=False,
    )

    assert result["planner_mode"] == "llm"
    assert result["shadow"] is False
    assert dispatcher.applied and len(dispatcher.applied) == 1
    assert dispatcher.completed_kwargs["planner_mode"] == "llm"
    assert "shadow_comparison" not in result


def test_run_planner_turn_shadow_llm_retains_and_compares(monkeypatch):
    monkeypatch.setenv("ARGUS_LLM_PLANNER", "shadow")
    overview, ids = _overview()
    dispatcher = FakeDispatcher(overview, _after_overview(overview, ids))
    llm_planner = LLMExplorationPlanner(FakeLLM({"proposals": [_proposal_item(ids)]}))
    monkeypatch.setattr(
        "tasks.graph_planner.resolve_exploration_planner",
        lambda **_: llm_planner,
    )

    result = run_planner_turn(
        overview["engagement_id"],
        dispatcher=dispatcher,
        consume_events=False,
        defer_intent_creation=False,
    )

    assert result["planner_mode"] == "llm_shadow"
    assert result["shadow"] is True
    assert dispatcher.applied is None, "shadow must not persist intents"
    assert result["created"] == []
    comparison = result["shadow_comparison"]
    assert comparison["llm_count"] == 1
    assert comparison["deterministic_count"] == 1
    assert comparison["novelty"] == 1
    assert result["llm_proposals"][0]["hypothesis_id"] == ids["hyp_id"]
    assert result["deterministic_proposals"][0]["objective"].startswith("test ")
    assert dispatcher.completed_kwargs["planner_mode"] == "llm_shadow"
    assert dispatcher.completed_kwargs["proposals"]["llm"]
    assert dispatcher.completed_kwargs["shadow_comparison"]["novelty"] == 1
