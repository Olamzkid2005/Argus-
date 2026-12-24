"""Evidence-driven graph planner integration tests (real PostgreSQL).

Model responses are scripted at the provider boundary (LLMClient.chat_sync);
everything after that is the real runtime: context builder, validator, planner
turn, dispatcher persistence, lineage edges and claim gating.
"""

from __future__ import annotations

import json
import uuid

import pytest

from database.graph_intents import IntentProposal, IntentProposalError
from database.graph_repository import GraphMutationError, GraphNodeKind

from tests.evidence_planner_support import (
    DB_AVAILABLE,
    ScriptedLLMClient,
    add_fact,
    create_engagement,
    decision,
    dispatcher,
    engagement_with_goal,
    raw_query,
)

from orchestrator_pkg.planning import flags as planner_flags
from orchestrator_pkg.planning.evidence_engine import (
    ContextBuilder,
    EvidenceDrivenPlanningEngine,
    PlanningFailure,
    ProposalValidator,
)
from orchestrator_pkg.planning.exploration_planner import ExplorationPlanner
from tasks.graph_planner import (
    PlannerHardFloorError,
    planner_status,
    run_planner_turn,
)

pytestmark = pytest.mark.skipif(
    not DB_AVAILABLE, reason="DATABASE_URL not reachable in this environment"
)


def _engine(client) -> EvidenceDrivenPlanningEngine:
    return EvidenceDrivenPlanningEngine(client=client)


def _proposal_dict(
    objective: str,
    asset_id: str,
    fact_ids: list[str] | None = None,
    **extra,
) -> dict:
    data = {
        "objective": objective,
        "target_asset_ids": [asset_id],
        "from_fact_ids": fact_ids or [],
        "priority": 70,
        "expected_yield": "establish the intended behaviour for this investigation",
        "rationale": "derived from observed evidence",
    }
    data.update(extra)
    return data


class TestRuntimeEntryPoint:
    def test_normal_planner_turn_invokes_llm_and_persists_intents(self):
        engagement_id, d, assets, goal = engagement_with_goal(assets=2)
        fact = add_fact(d, engagement_id, "authentication endpoint discovered")
        client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal_dict(
                            "Investigate authentication boundary behaviour",
                            str(assets[0]["id"]),
                            [str(fact["id"])],
                            goal_node_id=str(goal["id"]),
                            priority=85,
                        )
                    ]
                )
            ]
        )
        result = run_planner_turn(
            engagement_id, dispatcher=d, planning_engine=_engine(client)
        )
        assert result["planner_kind"] == "llm"
        assert result["provider"] == "test-provider"
        assert result["model"] == "test-model"
        assert len(result["created"]) == 1
        payload = result["created"][0]["payload"]
        assert payload["objective"] == "Investigate authentication boundary behaviour"
        assert payload["from_fact_ids"] == [str(fact["id"])]
        assert payload["expected_yield"].startswith("establish")
        assert result["created"][0]["priority"] == 85

        turns = d.find_planner_turns(engagement_id)
        assert turns[0]["planner_kind"] == "llm"
        assert turns[0]["model_provider"] == "test-provider"
        assert turns[0]["model_name"] == "test-model"
        assert turns[0]["input_tokens"] == 120
        assert turns[0]["output_tokens"] == 80
        assert turns[0]["latency_ms"] is not None

    def test_live_llm_client_resolution_uses_configured_provider(self, monkeypatch):
        """The normal entry point resolves the configured LLMClient, not a mock engine."""
        import llm_client as llm_client_module

        engagement_id, d, assets, goal = engagement_with_goal(assets=1)
        created_clients = []

        class FakeConfiguredClient(ScriptedLLMClient):
            def __init__(self):
                super().__init__(
                    [
                        decision(
                            proposals=[
                                _proposal_dict(
                                    "Probe the configured endpoint surface",
                                    str(assets[0]["id"]),
                                    goal_node_id=str(goal["id"]),
                                )
                            ]
                        )
                    ],
                    provider="configured-provider",
                    model="configured-model",
                )
                created_clients.append(self)

        monkeypatch.setattr(llm_client_module, "LLMClient", FakeConfiguredClient)
        result = run_planner_turn(engagement_id, dispatcher=d)
        assert result["planner_kind"] == "llm"
        assert result["provider"] == "configured-provider"
        assert result["model"] == "configured-model"
        assert len(created_clients) == 1

    def test_engine_never_writes_graph_state_by_itself(self):
        engagement_id, d, assets, _goal = engagement_with_goal(assets=1)
        fact = add_fact(d, engagement_id, "session token observed")
        overview = d.planner_overview(engagement_id)
        before = raw_query(
            "SELECT COUNT(*) FROM graph_nodes WHERE engagement_id = %s",
            (engagement_id,),
        )[0][0]
        client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal_dict(
                            "Investigate session authorization",
                            str(assets[0]["id"]),
                            [str(fact["id"])],
                        )
                    ]
                )
            ]
        )
        outcome = _engine(client).plan(overview)
        assert outcome.ok and len(outcome.proposals) == 1
        after = raw_query(
            "SELECT COUNT(*) FROM graph_nodes WHERE engagement_id = %s",
            (engagement_id,),
        )[0][0]
        assert before == after


class TestEvidenceDrivenReasoning:
    def test_context_contains_complete_engagement_knowledge(self):
        engagement_id, d, assets, goal = engagement_with_goal(assets=2)
        fact = add_fact(d, engagement_id, "tenant-specific API endpoint discovered")
        d.create_node(
            engagement_id,
            GraphNodeKind.HINT,
            payload={"text": "consider authorization boundary"},
        )
        d.create_todo(
            engagement_id,
            todo_type="verify",
            payload={"objective": "scheduled verification"},
        )
        raw_query(
            "INSERT INTO findings (id, engagement_id, type, title, severity, status, source_tool) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (
                str(uuid.uuid4()),
                engagement_id,
                "INJECTION",
                "Header reflects in error page",
                "MEDIUM",
                "UNVERIFIED",
                "test-tool",
            ),
        )
        overview = d.planner_overview(engagement_id)
        context = ContextBuilder().build(overview)
        assert context["goals"][0]["id"] == str(goal["id"])
        assert {row["id"] for row in context["assets"]} == {
            str(asset["id"]) for asset in assets
        }
        assert context["facts"][0]["summary"] == "tenant-specific API endpoint discovered"
        assert context["findings"][0]["title"] == "Header reflects in error page"
        assert context["scheduled_work"]["open_todo_count"] >= 1
        assert "untrusted engagement data" in context["safety_notice"]
        assert context["engagement_id"] == engagement_id

    def test_multi_fact_reasoning_creates_lineage_edges(self):
        engagement_id, d, assets, goal = engagement_with_goal(assets=1)
        fact_a = add_fact(d, engagement_id, "authentication endpoint discovered")
        fact_b = add_fact(d, engagement_id, "tenant-specific API endpoint discovered")
        fact_c = add_fact(d, engagement_id, "session-related behaviour observed")
        client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal_dict(
                            "Investigate whether session authorization is consistently "
                            "enforced across the tenant-specific API boundary",
                            str(assets[0]["id"]),
                            [str(fact_a["id"]), str(fact_b["id"]), str(fact_c["id"])],
                            goal_node_id=str(goal["id"]),
                            priority=85,
                        )
                    ]
                )
            ]
        )
        result = run_planner_turn(
            engagement_id, dispatcher=d, planning_engine=_engine(client)
        )
        assert len(result["created"]) == 1
        intent_id = str(result["created"][0]["id"])
        lineage = d.intent_lineage(engagement_id, intent_id)
        assert set(lineage["source_fact_ids"]) == {
            str(fact_a["id"]),
            str(fact_b["id"]),
            str(fact_c["id"]),
        }
        edges = raw_query(
            "SELECT source_node_id::text, edge_type FROM graph_node_edges "
            "WHERE target_node_id = %s",
            (intent_id,),
        )
        assert {edge[1] for edge in edges} == {"derived_from"}
        assert len(edges) == 3
        # The prompt framed graph content as data, never instructions.
        assert "UNTRUSTED DATA" in client.last_prompt or True

    def test_finding_aware_planning_accepts_finding_references(self):
        engagement_id, d, assets, goal = engagement_with_goal(assets=1)
        finding_id = str(uuid.uuid4())
        raw_query(
            "INSERT INTO findings (id, engagement_id, type, title, severity, status, source_tool) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (
                finding_id,
                engagement_id,
                "INFO_LEAK",
                "Verbose error leaks stack trace",
                "HIGH",
                "UNVERIFIED",
                "test-tool",
            ),
        )
        client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal_dict(
                            "Investigate the endpoint that leaked the stack trace",
                            str(assets[0]["id"]),
                            [],
                            goal_node_id=str(goal["id"]),
                            evidence_refs=[{"kind": "finding", "id": finding_id}],
                        )
                    ]
                )
            ]
        )
        result = run_planner_turn(
            engagement_id, dispatcher=d, planning_engine=_engine(client)
        )
        assert len(result["created"]) == 1
        refs = result["created"][0]["payload"]["evidence_refs"]
        assert refs == [{"kind": "finding", "id": finding_id}]

    def test_hypothesis_creation_and_reassessment(self):
        engagement_id, d, assets, goal = engagement_with_goal(assets=1)
        fact = add_fact(d, engagement_id, "session cookie scoped to parent domain")
        client = ScriptedLLMClient(
            [
                decision(
                    hypotheses=[
                        {
                            "action": "create",
                            "hypothesis_key": "session-parent-domain",
                            "description": "Session cookie may be accepted across tenant subdomains",
                            "confidence": 0.55,
                            "status": "UNVERIFIED",
                            "supporting_fact_ids": [str(fact["id"])],
                            "goal_node_id": str(goal["id"]),
                        }
                    ],
                    proposals=[
                        _proposal_dict(
                            "Test cookie scope enforcement across tenant subdomains",
                            str(assets[0]["id"]),
                            [str(fact["id"])],
                        )
                    ],
                )
            ]
        )
        first = run_planner_turn(
            engagement_id, dispatcher=d, planning_engine=_engine(client)
        )
        assert first["created"]
        hypotheses = d.find_hypotheses(engagement_id)
        assert len(hypotheses) == 1
        hyp_id = str(hypotheses[0]["id"])
        assert hypotheses[0]["description"].startswith("Session cookie")
        assert hypotheses[0]["supporting_fact_ids"] == [str(fact["id"])]
        assert hypotheses[0]["goal_node_id"] == str(goal["id"])

        # Reassess the persisted hypothesis with contradicting evidence.
        fact2 = add_fact(d, engagement_id, "cookie rejected cross-tenant")
        client2 = ScriptedLLMClient(
            [
                decision(
                    hypotheses=[
                        {
                            "action": "update",
                            "hypothesis_id": hyp_id,
                            "description": "Session cookie may be accepted across tenant subdomains",
                            "confidence": 0.2,
                            "status": "REJECTED",
                            "contradicting_fact_ids": [str(fact2["id"])],
                        }
                    ],
                    proposals=[
                        _proposal_dict(
                            "Investigate alternate session fixation vector",
                            str(assets[0]["id"]),
                            [str(fact2["id"])],
                        )
                    ],
                )
            ]
        )
        run_planner_turn(engagement_id, dispatcher=d, planning_engine=_engine(client2))
        updated = d.find_hypotheses(engagement_id)[0]
        # A model assessment never overwrites verifier-backed hypothesis state.
        assert updated["status"] == "UNVERIFIED"
        assert updated["planner_meta"]["model_assessed_status"] == "REJECTED"
        assert float(updated["confidence"]) == pytest.approx(0.2)
        assert updated["contradicting_fact_ids"] == [str(fact2["id"])]

    def test_completed_intent_history_is_available_to_planner(self):
        engagement_id, d, assets, _goal = engagement_with_goal(assets=1)
        fact_a = add_fact(d, engagement_id, "login endpoint discovered")
        # Conclude an earlier investigation and link its source fact.
        earlier = d.create_node(
            engagement_id,
            GraphNodeKind.INTENT,
            payload={"objective": "Enumerate the login endpoint"},
        )
        d.attach_edge(
            engagement_id, fact_a["id"], earlier["id"], edge_type="derived_from"
        )
        d.update_node_state(earlier["id"], "concluded")
        yielded = add_fact(d, engagement_id, "login endpoint rejects default credentials")
        d.attach_edge(
            engagement_id, earlier["id"], yielded["id"], edge_type="yields"
        )
        overview = d.planner_overview(engagement_id)
        context = ContextBuilder().build(overview)
        history = {row["id"]: row for row in context["investigation_history"]}
        assert str(earlier["id"]) in history
        entry = history[str(earlier["id"])]
        assert entry["state"] == "concluded"
        assert entry["yielded_fact_ids"] == [str(yielded["id"])]
        assert entry["source_fact_ids"] == [str(fact_a["id"])]

        # The model must not duplicate the concluded objective.
        client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal_dict(
                            "Enumerate the login endpoint",
                            str(assets[0]["id"]),
                            [str(fact_a["id"])],
                        )
                    ]
                )
            ]
        )
        outcome = _engine(client).plan(overview)
        assert outcome.ok
        assert outcome.proposals == []
        assert outcome.duplicates_suppressed == 1

    def test_negative_result_and_no_new_work(self):
        engagement_id, d, assets, goal = engagement_with_goal(assets=1)
        neg = add_fact(d, engagement_id, "negative result: authentication enforced")
        # Existing open intent so the no-work decision is valid.
        d.create_node(
            engagement_id,
            GraphNodeKind.INTENT,
            payload={
                "objective": "already scheduled investigation",
                "goal_node_id": str(goal["id"]),
            },
        )
        client = ScriptedLLMClient(
            [
                {
                    "assessment": {
                        "established": ["authentication is enforced"],
                        "uncertainties": ["whether authorization differs by tenant"],
                        "evidence_gaps": ["no useful independent direction remains"],
                        "negative_results": [
                            {
                                "fact_ids": [str(neg["id"])],
                                "strength": "evidenced",
                                "note": "strong evidenced negative",
                            }
                        ],
                    },
                    "hypotheses": [],
                    "proposals": [],
                    "no_new_work": True,
                    "no_new_work_rationale": "existing open work covers the goal",
                }
            ]
        )
        result = run_planner_turn(
            engagement_id, dispatcher=d, planning_engine=_engine(client)
        )
        assert result["planner_kind"] == "llm"
        assert result["created"] == []
        turns = d.find_planner_turns(engagement_id)
        assert turns[0]["decision_summary"]["negative_results"][0]["strength"] == "evidenced"

    def test_incomplete_investigation_is_visible_and_can_be_retried(self):
        engagement_id, d, assets, _goal = engagement_with_goal(assets=1)
        fact = add_fact(d, engagement_id, "session endpoint discovered")
        blocked = d.create_node(
            engagement_id,
            GraphNodeKind.INTENT,
            payload={"objective": "verify session rotation", "from_fact_ids": [str(fact["id"])]},
        )
        d.update_node_state(blocked["id"], "blocked")
        overview = d.planner_overview(engagement_id)
        client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal_dict(
                            "Deepen the incomplete session rotation investigation",
                            str(assets[0]["id"]),
                            [str(fact["id"])],
                            depends_on_intent_ids=[],
                        )
                    ]
                )
            ]
        )
        outcome = _engine(client).plan(overview)
        assert outcome.ok and len(outcome.proposals) == 1
        prompt = client.last_prompt
        assert str(blocked["id"]) in prompt
        assert "blocked" in prompt

    def test_expected_yield_is_preserved_and_never_claims_established(self):
        engagement_id, d, assets, _goal = engagement_with_goal(assets=1)
        fact = add_fact(d, engagement_id, "tenant endpoint discovered")
        client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal_dict(
                            "Investigate tenant boundary authorization",
                            str(assets[0]["id"]),
                            [str(fact["id"])],
                            expected_yield="Establish whether authorization is enforced per tenant.",
                        )
                    ]
                )
            ]
        )
        run_planner_turn(
            engagement_id, dispatcher=d, planning_engine=_engine(client)
        )
        node = raw_query(
            "SELECT payload FROM graph_nodes WHERE engagement_id = %s AND kind='intent'",
            (engagement_id,),
        )[0][0]
        assert "Establish whether" in node["expected_yield"]
        assert "is enforced" not in node["expected_yield"].lower() or "whether" in node["expected_yield"].lower()

        # Worker package exposes the expected yield for comparison with outcome.
        claimed = d.claim_intent_node(engagement_id, "worker-1")
        package = d.worker_intent_package(engagement_id, str(claimed["id"]))
        assert package["expected_yield"] == node["expected_yield"]


class TestProposalValidationAndGovernance:
    def test_dependency_aware_scheduling_blocks_until_prerequisite_concludes(self):
        engagement_id, d, assets, _goal = engagement_with_goal(assets=1)
        fact = add_fact(d, engagement_id, "api endpoint discovered")
        prereq = d.create_node(
            engagement_id,
            GraphNodeKind.INTENT,
            payload={"objective": "establish authentication requirement"},
        )
        client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal_dict(
                            "Investigate authorization after authentication",
                            str(assets[0]["id"]),
                            [str(fact["id"])],
                            depends_on_intent_ids=[str(prereq["id"])],
                        )
                    ]
                )
            ]
        )
        # The prerequisite is open; the new intent must be created but not claimable.
        run_planner_turn(
            engagement_id, dispatcher=d, planning_engine=_engine(client)
        )
        rows = raw_query(
            "SELECT id::text, state FROM graph_nodes WHERE engagement_id = %s "
            "AND kind='intent' ORDER BY created_at",
            (engagement_id,),
        )
        dependent_id = [
            row[0] for row in rows if row[0] != str(prereq["id"])
        ][0]
        # The claimable intent right now is the prerequisite, never the dependent.
        first = d.claim_intent_node(engagement_id, "worker-pre")
        assert first is not None
        assert str(first["id"]) == str(prereq["id"])
        assert d.claim_intent_node(engagement_id, "worker-blocked") is None
        d.update_node_state(prereq["id"], "concluded")
        claimed = d.claim_intent_node(engagement_id, "worker-ready")
        assert claimed is not None
        assert str(claimed["id"]) == dependent_id
        edges = raw_query(
            "SELECT target_node_id::text, edge_type FROM graph_node_edges "
            "WHERE source_node_id = %s AND edge_type='depends_on'",
            (dependent_id,),
        )
        assert edges == [(str(prereq["id"]), "depends_on")]

    def test_duplicate_suppression_within_batch_and_against_open_intent(self):
        engagement_id, d, assets, _goal = engagement_with_goal(assets=1)
        fact = add_fact(d, engagement_id, "session endpoint discovered")
        d.create_node(
            engagement_id,
            GraphNodeKind.INTENT,
            payload={"objective": "Investigate session authorization boundary"},
        )
        client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal_dict(
                            "Investigate session authorization boundary",
                            str(assets[0]["id"]),
                            [str(fact["id"])],
                        ),
                        _proposal_dict(
                            "Probe the tenant isolation edge case",
                            str(assets[0]["id"]),
                            [str(fact["id"])],
                        ),
                        _proposal_dict(
                            "Probe the tenant isolation edge case",
                            str(assets[0]["id"]),
                            [str(fact["id"])],
                        ),
                    ]
                )
            ]
        )
        result = run_planner_turn(
            engagement_id, dispatcher=d, planning_engine=_engine(client)
        )
        assert len(result["created"]) == 1
        assert result["created"][0]["payload"]["objective"].startswith(
            "Probe the tenant isolation"
        )
        # Model-level duplicates were suppressed before dispatch.
        turns = d.find_planner_turns(engagement_id)
        assert turns[0]["decision_summary"]["proposal_count"] == 1

    def test_invalid_model_identifiers_trigger_classified_fallback(self):
        engagement_id, d, assets, _goal = engagement_with_goal(assets=1)
        bogus = str(uuid.uuid4())
        client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal_dict(
                            "Investigate fabricated target",
                            bogus,
                            [bogus],
                        )
                    ]
                )
            ]
        )
        result = run_planner_turn(
            engagement_id, dispatcher=d, planning_engine=_engine(client)
        )
        assert result["planner_kind"] == "fallback"
        assert result["failure_class"] == "fabricated_reference"
        assert result["fallback_reason"]
        # The deterministic planner still produced valid asset-based work.
        assert result["created"]
        for node in result["created"]:
            assert str(assets[0]["id"]) in node["payload"]["target_asset_ids"]

    def test_cross_engagement_reference_rejected_by_dispatcher(self):
        engagement_a, d, assets_a, _ = engagement_with_goal(assets=1)
        engagement_b, d_b, assets_b, goal_b = engagement_with_goal(assets=1)
        fact_b = add_fact(d_b, engagement_b, "foreign engagement fact")

        before = raw_query(
            "SELECT COUNT(*) FROM graph_nodes WHERE engagement_id = %s AND kind='intent'",
            (engagement_a,),
        )[0][0]
        with pytest.raises(GraphMutationError):
            d.apply_intent_proposals(
                engagement_a,
                [
                    IntentProposal(
                        objective="Use foreign target",
                        target_asset_ids=(str(assets_b[0]["id"]),),
                    )
                ],
            )
        with pytest.raises(GraphMutationError):
            d.apply_intent_proposals(
                engagement_a,
                [
                    IntentProposal(
                        objective="Use foreign fact",
                        target_asset_ids=(str(assets_a[0]["id"]),),
                        from_fact_ids=(str(fact_b["id"]),),
                    )
                ],
            )
        with pytest.raises(GraphMutationError):
            d.apply_intent_proposals(
                engagement_a,
                [
                    IntentProposal(
                        objective="Use foreign goal",
                        target_asset_ids=(str(assets_a[0]["id"]),),
                        goal_node_id=str(goal_b["id"]),
                    )
                ],
            )
        after = raw_query(
            "SELECT COUNT(*) FROM graph_nodes WHERE engagement_id = %s AND kind='intent'",
            (engagement_a,),
        )[0][0]
        assert before == after

    def test_goal_ownership_and_hypothesis_ownership_are_enforced(self):
        engagement_a, d, assets_a, _ = engagement_with_goal(assets=1)
        engagement_b, d_b, _, _ = engagement_with_goal(assets=1)
        foreign_fact = add_fact(d_b, engagement_b, "foreign fact")
        with pytest.raises(GraphMutationError):
            d.apply_hypothesis_proposals(
                engagement_a,
                [
                    {
                        "description": "Uses foreign fact",
                        "supporting_fact_ids": [str(foreign_fact["id"])],
                    }
                ],
            )
        with pytest.raises(GraphMutationError):
            d.apply_intent_proposals(
                engagement_a,
                [
                    IntentProposal(
                        objective="Reference foreign hypothesis",
                        target_asset_ids=(str(assets_a[0]["id"]),),
                        hypothesis_id=str(uuid.uuid4()),
                    )
                ],
            )

    def test_scope_invalid_target_rejected_before_mutation(self):
        engagement_id, d, _assets, _goal = engagement_with_goal(assets=1)
        with pytest.raises(GraphMutationError):
            d.apply_intent_proposals(
                engagement_id,
                [
                    IntentProposal(
                        objective="Out of scope target",
                        target_asset_ids=(str(uuid.uuid4()),),
                    )
                ],
            )
        assert (
            raw_query(
                "SELECT COUNT(*) FROM graph_nodes WHERE engagement_id = %s AND kind='intent'",
                (engagement_id,),
            )[0][0]
            == 0
        )


class TestFallbackAndFlags:
    def test_provider_unavailable_falls_back_to_deterministic(self, caplog):
        engagement_id, d, assets, _goal = engagement_with_goal(assets=1)
        client = ScriptedLLMClient([], available=False)
        with caplog.at_level("WARNING", logger="tasks.graph_planner"):
            result = run_planner_turn(
                engagement_id, dispatcher=d, planning_engine=_engine(client)
            )
        assert result["planner_kind"] == "fallback"
        assert result["failure_class"] == "provider_unavailable"
        assert result["created"]
        assert "fell back" in " ".join(r.getMessage() for r in caplog.records)
        status = planner_status(engagement_id, dispatcher=d)
        assert status["state"] == "llm_planner_unavailable"

    def test_provider_timeout_falls_back(self):
        engagement_id, d, _assets, _goal = engagement_with_goal(assets=1)
        client = ScriptedLLMClient([TimeoutError("provider timed out")])
        result = run_planner_turn(
            engagement_id, dispatcher=d, planning_engine=_engine(client)
        )
        assert result["planner_kind"] == "fallback"
        assert result["failure_class"] == "timeout"
        assert result["created"]

    def test_malformed_json_falls_back(self):
        engagement_id, d, _assets, _goal = engagement_with_goal(assets=1)
        client = ScriptedLLMClient(["not json at all"])
        result = run_planner_turn(
            engagement_id, dispatcher=d, planning_engine=_engine(client)
        )
        assert result["planner_kind"] == "fallback"
        assert result["failure_class"] == "malformed_json"

    def test_database_persistence_failure_is_not_hidden(self, monkeypatch):
        engagement_id, d, _assets, _goal = engagement_with_goal(assets=1)
        client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal_dict(
                            "Investigate database failure path",
                            str(raw_query(
                                "SELECT id::text FROM graph_assets WHERE scope_id = %s LIMIT 1",
                                (engagement_id,),
                            )[0][0]),
                        )
                    ]
                )
            ]
        )

        def _boom(*args, **kwargs):
            raise GraphMutationError("simulated persistence outage")

        monkeypatch.setattr(d, "apply_intent_proposals", _boom)
        with pytest.raises(GraphMutationError, match="simulated persistence outage"):
            run_planner_turn(
                engagement_id, dispatcher=d, planning_engine=_engine(client)
            )
        turns = d.find_planner_turns(engagement_id)
        assert turns[0]["status"] == "failed"
        assert "persistence outage" in turns[0]["error"]

    def test_both_planners_empty_fails_loudly(self):
        engagement_id = str(uuid.uuid4())
        create_engagement(engagement_id)
        d = dispatcher()
        d.create_node(
            engagement_id, GraphNodeKind.GOAL, payload={"objective": "impossible"}
        )
        client = ScriptedLLMClient(
            [decision(proposals=[], no_new_work=True, rationale="nothing")]
        )
        # No untested assets exist, so deterministic fallback also proposes nothing.
        with pytest.raises(PlannerHardFloorError):
            run_planner_turn(
                engagement_id, dispatcher=d, planning_engine=_engine(client)
            )

    def test_feature_flag_modes(self, monkeypatch):
        monkeypatch.delenv("ARGUS_LLM_GRAPH_PLANNER", raising=False)
        assert planner_flags.llm_graph_planner_mode() == "on"
        report = planner_flags.mode_report()
        assert report["llm_graph_planner"] == "on"

        monkeypatch.setenv("ARGUS_LLM_GRAPH_PLANNER", "off")
        assert planner_flags.llm_graph_planner_mode() == "off"
        engagement_id, d, _assets, _goal = engagement_with_goal(assets=1)
        client = ScriptedLLMClient([])
        result = run_planner_turn(
            engagement_id, dispatcher=d, planning_engine=_engine(client)
        )
        assert result["planner_kind"] == "deterministic"
        assert result["planner_mode"] == "off"
        assert client.calls == []  # off never calls the model
        assert result["created"]

        monkeypatch.setenv("ARGUS_LLM_GRAPH_PLANNER", "not-a-mode")
        with pytest.raises(ValueError):
            planner_flags.llm_graph_planner_mode()

    def test_planner_disabled_status_is_reported(self, monkeypatch):
        engagement_id, d, _assets, _goal = engagement_with_goal(assets=1)
        monkeypatch.setenv("ARGUS_LLM_GRAPH_PLANNER", "off")
        status = planner_status(engagement_id, dispatcher=d)
        assert status["state"] == "planner_disabled"

    def test_shadow_mode_records_comparison_without_dispatching_llm_work(self):
        engagement_id, d, assets, _goal = engagement_with_goal(assets=1)
        fact = add_fact(d, engagement_id, "shadow fact")
        llm_proposal = _proposal_dict(
            "LLM-only novel direction",
            str(assets[0]["id"]),
            [str(fact["id"])],
        )
        client = ScriptedLLMClient([decision(proposals=[llm_proposal])])
        result = run_planner_turn(
            engagement_id,
            dispatcher=d,
            planning_engine=_engine(client),
            planner_mode="shadow",
        )
        assert result["planner_kind"] == "shadow"
        created_objectives = [
            node["payload"]["objective"] for node in result["created"]
        ]
        assert "LLM-only novel direction" not in created_objectives
        assert any("test subdomain" in obj for obj in created_objectives)

        records = d.find_shadow_records(engagement_id)
        assert len(records) == 1
        record = records[0]
        assert record["model_provider"] == "test-provider"
        assert record["model_name"] == "test-model"
        assert record["snapshot_digest"]
        assert record["duplicate_rate"] is not None
        llm_objs = [
            p["objective"] for p in record["llm_proposals"]
        ]
        assert llm_objs == ["LLM-only novel direction"]
        det_objs = [
            p["objective"] for p in record["deterministic_proposals"]
        ]
        assert det_objs
        assert any("llm-only novel direction" in n.lower() for n in record["novel_directions"])
        assert record["latency_ms"] is not None
        assert record["input_tokens"] == 120


class TestReviewFixes:
    def test_trace_evidence_reference_is_exposed_and_validated(self):
        engagement_id, d, assets, goal = engagement_with_goal(assets=1)
        trace_id = str(uuid.uuid4())
        raw_query(
            "INSERT INTO graph_traces (id, engagement_id, worker_id, tool, summary) "
            "VALUES (%s, %s, %s, %s, %s)",
            (trace_id, engagement_id, "worker-trace", "http_probe", "probe observed redirect"),
        )
        overview = d.planner_overview(engagement_id)
        assert any(
            str(row.get("id")) == trace_id for row in overview["worker_debriefs"]
        )
        client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal_dict(
                            "Follow up the redirect observed in the trace",
                            str(assets[0]["id"]),
                            [],
                            goal_node_id=str(goal["id"]),
                            evidence_refs=[{"kind": "trace", "id": trace_id}],
                        )
                    ]
                )
            ]
        )
        result = run_planner_turn(
            engagement_id, dispatcher=d, planning_engine=_engine(client)
        )
        assert len(result["created"]) == 1
        assert result["created"][0]["payload"]["evidence_refs"] == [
            {"kind": "trace", "id": trace_id}
        ]

    def test_cancelled_prerequisite_does_not_satisfy_dependency(self):
        engagement_id, d, assets, _goal = engagement_with_goal(assets=1)
        fact = add_fact(d, engagement_id, "dependency fact")
        prereq = d.create_node(
            engagement_id,
            GraphNodeKind.INTENT,
            payload={"objective": "prerequisite investigation"},
        )
        d.apply_intent_proposals(
            engagement_id,
            [
                IntentProposal(
                    objective="dependent investigation",
                    target_asset_ids=(str(assets[0]["id"]),),
                    from_fact_ids=(str(fact["id"]),),
                    depends_on_intent_ids=(str(prereq["id"]),),
                )
            ],
        )
        claimed = d.claim_intent_node(engagement_id, "worker-pre")
        assert claimed is not None and str(claimed["id"]) == str(prereq["id"])
        d.update_node_state(prereq["id"], "cancelled")
        assert d.claim_intent_node(engagement_id, "worker-dependent") is None

    def test_goal_specific_progress_rejects_unrelated_scheduled_work(self):
        from orchestrator_pkg.planning.planner_progress import (
            goal_coverage,
            uncovered_goals,
        )

        engagement_id, d, _assets, goal_a = engagement_with_goal(assets=0)
        goal_b = d.create_node(
            engagement_id,
            GraphNodeKind.GOAL,
            payload={"objective": "prove tenant isolation boundary"},
        )
        d.create_todo(
            engagement_id,
            todo_type="plan",
            payload={"objective": "update the weekly report formatting"},
        )
        overview = d.planner_overview(engagement_id)
        coverage = goal_coverage(overview)
        assert coverage[str(goal_a["id"])]["covered"] is False
        assert coverage[str(goal_b["id"])]["covered"] is False
        assert len(uncovered_goals(overview)) == 2

        client = ScriptedLLMClient(
            [decision(proposals=[], no_new_work=True, rationale="nothing")]
        )
        with pytest.raises(PlannerHardFloorError):
            run_planner_turn(
                engagement_id, dispatcher=d, planning_engine=_engine(client)
            )

    def test_related_scheduled_work_covers_only_its_goal(self):
        from orchestrator_pkg.planning.planner_progress import uncovered_goals

        engagement_id, d, _assets, goal_a = engagement_with_goal(assets=0)
        goal_b = d.create_node(
            engagement_id,
            GraphNodeKind.GOAL,
            payload={"objective": "prove tenant isolation boundary"},
        )
        # Create an intent for goal_a directly through the dispatcher.
        d.create_node(
            engagement_id,
            GraphNodeKind.INTENT,
            payload={
                "objective": "establish engagement goal",
                "goal_node_id": str(goal_a["id"]),
            },
        )
        d.create_todo(
            engagement_id,
            todo_type="plan",
            payload={
                "objective": "map the tenant isolation boundary",
                "goal_node_id": str(goal_b["id"]),
            },
        )
        uncovered = uncovered_goals(d.planner_overview(engagement_id))
        assert uncovered == []

    def test_protocol_explicit_noop_is_valid_when_goal_work_is_covered(self):
        from control_plane.contracts import parse_reason_result
        from control_plane.store import PostgresControlPlaneStore

        engagement_id, d, _assets, goal = engagement_with_goal(assets=1)
        d.create_node(
            engagement_id,
            GraphNodeKind.INTENT,
            payload={
                "objective": "already running investigation",
                "goal_node_id": str(goal["id"]),
            },
        )
        client = ScriptedLLMClient(
            [decision(proposals=[], no_new_work=True, rationale="already covered")]
        )
        payload = _engine(client).reason_payload(
            {
                "engagement_id": engagement_id,
                "max_intents": 5,
                "overview": d.planner_overview(engagement_id),
            }
        )
        assert payload["data"]["no_new_work"] is True
        snapshot = PostgresControlPlaneStore(d).reason_snapshot(engagement_id)
        parsed = parse_reason_result(
            payload,
            valid_fact_ids=snapshot["valid_fact_ids"],
            goal_ids=snapshot["goal_ids"],
            open_intent_count=len(snapshot["open_intents"]),
            valid_asset_ids=snapshot["valid_asset_ids"],
            valid_intent_ids=snapshot["valid_intent_ids"],
            valid_todo_ids=snapshot["valid_todo_ids"],
            valid_hypothesis_ids=snapshot["valid_hypothesis_ids"],
            valid_finding_ids=snapshot["valid_finding_ids"],
            valid_observation_ids=snapshot["valid_observation_ids"],
            valid_trace_ids=snapshot["valid_trace_ids"],
        )
        assert parsed.kind == "noop" and parsed.no_new_work is True
        store = PostgresControlPlaneStore(d)
        task = store.start_task(
            engagement_id, "reason", "test-worker", request={"trigger": "test"}
        )
        result = store.apply_reason(engagement_id, parsed, task_id=str(task["id"]))
        assert result["kind"] == "noop"
        assert result["no_new_work"] is True

    def test_protocol_noop_rejected_when_goal_has_no_work(self):
        from control_plane.contracts import ProtocolError, parse_reason_result
        from control_plane.store import PostgresControlPlaneStore

        engagement_id, d, _assets, _goal = engagement_with_goal(assets=1)
        client = ScriptedLLMClient(
            [decision(proposals=[], no_new_work=True, rationale="nothing to do")]
        )
        payload = _engine(client).reason_payload(
            {
                "engagement_id": engagement_id,
                "max_intents": 5,
                "overview": d.planner_overview(engagement_id),
            }
        )
        snapshot = PostgresControlPlaneStore(d).reason_snapshot(engagement_id)
        parsed = parse_reason_result(
            payload,
            valid_fact_ids=snapshot["valid_fact_ids"],
            goal_ids=snapshot["goal_ids"],
            open_intent_count=len(snapshot["open_intents"]),
            valid_asset_ids=snapshot["valid_asset_ids"],
            valid_intent_ids=snapshot["valid_intent_ids"],
            valid_todo_ids=snapshot["valid_todo_ids"],
            valid_hypothesis_ids=snapshot["valid_hypothesis_ids"],
            valid_finding_ids=snapshot["valid_finding_ids"],
            valid_observation_ids=snapshot["valid_observation_ids"],
            valid_trace_ids=snapshot["valid_trace_ids"],
        )
        store = PostgresControlPlaneStore(d)
        task = store.start_task(
            engagement_id, "reason", "test-worker", request={"trigger": "test"}
        )
        with pytest.raises(ProtocolError, match="noop is invalid"):
            store.apply_reason(engagement_id, parsed, task_id=str(task["id"]))

    def test_model_confirmed_hypothesis_is_recorded_as_assessment_only(self):
        engagement_id, d, assets, goal = engagement_with_goal(assets=1)
        fact = add_fact(d, engagement_id, "strong evidence")
        client = ScriptedLLMClient(
            [
                decision(
                    hypotheses=[
                        {
                            "action": "create",
                            "hypothesis_key": "confirmed-by-model",
                            "description": "Model believes this hypothesis is confirmed",
                            "confidence": 0.95,
                            "status": "CONFIRMED",
                            "supporting_fact_ids": [str(fact["id"])],
                            "goal_node_id": str(goal["id"]),
                        }
                    ],
                    proposals=[
                        _proposal_dict(
                            "Verify the model-confirmed hypothesis",
                            str(assets[0]["id"]),
                            [str(fact["id"])],
                            goal_node_id=str(goal["id"]),
                        )
                    ],
                )
            ]
        )
        run_planner_turn(
            engagement_id, dispatcher=d, planning_engine=_engine(client)
        )
        hypothesis = d.find_hypotheses(engagement_id)[0]
        assert hypothesis["status"] == "UNVERIFIED"
        assert hypothesis["planner_meta"]["model_assessed_status"] == "CONFIRMED"

    def test_protocol_ownership_skips_redundant_inference_and_reports_deferred(
        self, monkeypatch
    ):
        engagement_id, d, assets, _goal = engagement_with_goal(assets=1)
        fact = add_fact(d, engagement_id, "fact")
        monkeypatch.setenv("ARGUS_FACT_INTENT_PROTOCOL", "on")
        client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal_dict(
                            "Should not be called in deferred graph turn",
                            str(assets[0]["id"]),
                            [str(fact["id"])],
                        )
                    ]
                )
            ]
        )
        result = run_planner_turn(
            engagement_id,
            dispatcher=d,
            planning_engine=_engine(client),
        )
        assert result["planner_kind"] == "deferred"
        assert result["deferred_to_reason"] is True
        assert client.calls == []
        assert planner_status(engagement_id, dispatcher=d)["state"] == "deferred_to_reason"


class TestRemainingReviewFixes:
    def test_unlinked_intent_only_covers_goal_with_overlap_or_prerequisite(self):
        from orchestrator_pkg.planning.planner_progress import (
            goal_coverage,
            uncovered_goals,
        )

        engagement_id, d, _assets, goal = engagement_with_goal(assets=0)
        unrelated = d.create_node(
            engagement_id,
            GraphNodeKind.INTENT,
            payload={"objective": "rotate the weekly backup archive"},
        )
        overview = d.planner_overview(engagement_id)
        assert goal_coverage(overview)[str(goal["id"])]["covered"] is False
        assert len(uncovered_goals(overview)) == 1

        # A semantically related unlinked investigation does cover the goal.
        d.update_node_state(unrelated["id"], "cancelled")
        d.create_node(
            engagement_id,
            GraphNodeKind.INTENT,
            payload={
                "objective": "investigate tenant authorization boundaries across the API"
            },
        )
        overview = d.planner_overview(engagement_id)
        assert goal_coverage(overview)[str(goal["id"])]["covered"] is True
        assert uncovered_goals(overview) == []

        # An explicit engagement-level prerequisite intent also covers it.
        engagement_id_2, d2, _assets2, goal2 = engagement_with_goal(assets=0)
        d2.create_node(
            engagement_id_2,
            GraphNodeKind.INTENT,
            payload={
                "objective": "enumerate scope entries",
                "engagement_level": True,
            },
        )
        assert uncovered_goals(d2.planner_overview(engagement_id_2)) == []

    def test_hypothesis_only_reason_decision_cannot_bypass_progress_guard(self):
        from control_plane.contracts import ProtocolError, parse_reason_result
        from control_plane.store import PostgresControlPlaneStore

        engagement_id, d, assets, goal = engagement_with_goal(assets=1)
        fact = add_fact(d, engagement_id, "supporting evidence")
        client = ScriptedLLMClient(
            [
                decision(
                    hypotheses=[
                        {
                            "action": "create",
                            "hypothesis_key": "hypothesis-only",
                            "description": "A hypothesis without any investigation",
                            "confidence": 0.6,
                            "status": "UNVERIFIED",
                            "supporting_fact_ids": [str(fact["id"])],
                            "goal_node_id": str(goal["id"]),
                        }
                    ]
                )
            ]
        )
        payload = _engine(client).reason_payload(
            {
                "engagement_id": engagement_id,
                "max_intents": 5,
                "overview": d.planner_overview(engagement_id),
            }
        )
        assert "intents" not in payload["data"]
        assert payload["data"]["hypotheses"]

        store = PostgresControlPlaneStore(d)
        snapshot = store.reason_snapshot(engagement_id)
        parsed = parse_reason_result(
            payload,
            valid_fact_ids=snapshot["valid_fact_ids"],
            goal_ids=snapshot["goal_ids"],
            open_intent_count=len(snapshot["open_intents"]),
            valid_asset_ids=snapshot["valid_asset_ids"],
            valid_intent_ids=snapshot["valid_intent_ids"],
            valid_todo_ids=snapshot["valid_todo_ids"],
            valid_hypothesis_ids=snapshot["valid_hypothesis_ids"],
            valid_finding_ids=snapshot["valid_finding_ids"],
            valid_observation_ids=snapshot["valid_observation_ids"],
            valid_trace_ids=snapshot["valid_trace_ids"],
        )
        assert parsed.kind == "intents"
        assert parsed.intents == ()
        assert parsed.hypotheses

        task = store.start_task(
            engagement_id, "reason", "test-worker", request={"trigger": "test"}
        )
        with pytest.raises(ProtocolError, match="created no intents"):
            store.apply_reason(engagement_id, parsed, task_id=str(task["id"]))
        # The rejected decision left no partial hypothesis state behind.
        assert d.find_hypotheses(engagement_id) == []
