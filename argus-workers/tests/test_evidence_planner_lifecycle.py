"""Full lifecycle, restart, protocol integration and replay tests."""

from __future__ import annotations

import pytest

from control_plane.contracts import parse_reason_result
from control_plane.store import PostgresControlPlaneStore
from database.dispatcher_graph import DispatcherGraph
from database.graph_repository import (
    ExplorationGraphRepository,
)
from orchestrator_pkg.planning.evidence_engine import EvidenceDrivenPlanningEngine
from tasks.graph_planner import (
    planner_status,
    run_planner_turn,
)
from tests.evidence_planner_support import (
    DB_AVAILABLE,
    ScriptedLLMClient,
    add_fact,
    decision,
    engagement_with_goal,
    raw_query,
)

pytestmark = pytest.mark.skipif(
    not DB_AVAILABLE, reason="DATABASE_URL not reachable in this environment"
)


def _proposal(objective, asset_id, fact_ids=None, **extra):
    data = {
        "objective": objective,
        "target_asset_ids": [asset_id],
        "from_fact_ids": fact_ids or [],
        "priority": 80,
        "expected_yield": "establish the behavior implied by the cited evidence",
        "rationale": "derived from engagement evidence",
    }
    data.update(extra)
    return data


class TestRestartAndPersistence:
    def test_state_survives_a_new_repository_and_process(self):
        engagement_id, d, assets, goal = engagement_with_goal(assets=1)
        fact = add_fact(d, engagement_id, "login endpoint discovered")
        client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal(
                            "Investigate login boundary",
                            str(assets[0]["id"]),
                            [str(fact["id"])],
                            goal_node_id=str(goal["id"]),
                        )
                    ],
                    hypotheses=[
                        {
                            "action": "create",
                            "hypothesis_key": "login-boundary",
                            "description": "login boundary may be inconsistent",
                            "confidence": 0.4,
                            "status": "UNVERIFIED",
                            "supporting_fact_ids": [str(fact["id"])],
                        }
                    ],
                )
            ]
        )
        run_planner_turn(
            engagement_id,
            dispatcher=d,
            planning_engine=EvidenceDrivenPlanningEngine(client=client),
        )

        # Simulate a process restart: brand-new repository/dispatcher objects.
        fresh = DispatcherGraph(ExplorationGraphRepository())
        overview = fresh.planner_overview(engagement_id)
        assert overview["open_intents"]
        assert overview["hypotheses"]
        assert overview["lineage"]
        assert fresh.find_planner_turns(engagement_id)

        # A new planning turn still sees the persisted state and can plan again.
        fact2 = add_fact(fresh, engagement_id, "logout endpoint lacks CSRF token")
        client2 = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal(
                            "Investigate logout CSRF enforcement",
                            str(assets[0]["id"]),
                            [str(fact2["id"])],
                        )
                    ]
                )
            ]
        )
        result = run_planner_turn(
            engagement_id,
            dispatcher=fresh,
            planning_engine=EvidenceDrivenPlanningEngine(client=client2),
        )
        assert result["planner_kind"] == "llm"
        assert result["created"]
        assert "logout CSRF enforcement" in result["created"][0]["payload"]["objective"]
        status = planner_status(engagement_id, dispatcher=fresh)
        assert status["state"] == "llm_planner_active"


class TestFactIntentProtocolIntegration:
    def _reason_job(self, d, engagement_id):
        return {
            "engagement_id": engagement_id,
            "max_intents": 5,
            "overview": d.planner_overview(engagement_id),
        }

    def test_shared_engine_reason_payload_validates_and_applies(self):
        engagement_id, d, assets, goal = engagement_with_goal(assets=1)
        fact = add_fact(d, engagement_id, "session token observed")
        client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal(
                            "Investigate session token binding",
                            str(assets[0]["id"]),
                            [str(fact["id"])],
                            goal_node_id=str(goal["id"]),
                        )
                    ]
                )
            ]
        )
        engine = EvidenceDrivenPlanningEngine(client=client)
        payload = engine.reason_payload(self._reason_job(d, engagement_id))
        assert payload["accepted"] is True
        assert payload["planner"]["status"] == "llm"
        assert payload["data"]["intents"]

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
        assert len(parsed.intents) == 1
        assert parsed.intents[0].target_asset_ids == (str(assets[0]["id"]),)

        task = store.start_task(
            engagement_id, "reason", "test-worker", request={"trigger": "test"}
        )
        result = store.apply_reason(engagement_id, parsed, task_id=str(task["id"]))
        assert result["kind"] == "intents"
        assert len(result["created"]) == 1
        node = result["created"][0]
        assert node["priority"] == 80
        anchors = raw_query(
            "SELECT asset_id::text FROM graph_anchors WHERE node_id = %s "
            "AND role='targets'",
            (str(node["id"]),),
        )
        assert anchors == [(str(assets[0]["id"]),)]
        edges = raw_query(
            "SELECT source_node_id::text, edge_type FROM graph_node_edges "
            "WHERE target_node_id = %s",
            (str(node["id"]),),
        )
        assert (str(fact["id"]), "derived_from") in edges
        store.complete_task_for_test = None  # no-op attribute guard

    def test_protocol_owner_defers_graph_planner_without_disabling_reasoning(
        self, monkeypatch
    ):
        engagement_id, d, assets, _goal = engagement_with_goal(assets=1)
        fact = add_fact(d, engagement_id, "api endpoint discovered")
        monkeypatch.setenv("ARGUS_FACT_INTENT_PROTOCOL", "on")
        client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal(
                            "Investigate API boundary authorization",
                            str(assets[0]["id"]),
                            [str(fact["id"])],
                        )
                    ]
                )
            ]
        )
        graph_result = run_planner_turn(
            engagement_id,
            dispatcher=d,
            planning_engine=EvidenceDrivenPlanningEngine(client=client),
        )
        assert graph_result["deferred_to_reason"] is True
        assert graph_result["created"] == []
        # The protocol-owned reason path is the single authoritative caller of
        # the shared engine, so the deferred graph turn does not spend a second
        # model call on the same state.
        assert graph_result["planner_kind"] == "deferred"
        assert client.calls == []
        assert (
            raw_query(
                "SELECT COUNT(*) FROM graph_nodes WHERE engagement_id=%s AND kind='intent'",
                (engagement_id,),
            )[0][0]
            == 0
        )

        # The reason path is the single authoritative writer and uses the same engine.
        client2 = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal(
                            "Investigate API boundary authorization",
                            str(assets[0]["id"]),
                            [str(fact["id"])],
                        )
                    ]
                )
            ]
        )
        payload = EvidenceDrivenPlanningEngine(client=client2).reason_payload(
            {
                "engagement_id": engagement_id,
                "max_intents": 5,
                "overview": d.planner_overview(engagement_id),
            }
        )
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
        task = store.start_task(
            engagement_id, "reason", "test-worker", request={"trigger": "test"}
        )
        store.apply_reason(engagement_id, parsed, task_id=str(task["id"]))
        count = raw_query(
            "SELECT COUNT(*) FROM graph_nodes WHERE engagement_id=%s AND kind='intent'",
            (engagement_id,),
        )[0][0]
        assert count == 1

        # A second reason round with the same direction is suppressed (no double dispatch).
        payload2 = EvidenceDrivenPlanningEngine(
            client=ScriptedLLMClient(
                [
                    decision(
                        proposals=[
                            _proposal(
                                "Investigate API boundary authorization",
                                str(assets[0]["id"]),
                                [str(fact["id"])],
                            )
                        ]
                    )
                ]
            )
        ).reason_payload(
            {
                "engagement_id": engagement_id,
                "max_intents": 5,
                "overview": d.planner_overview(engagement_id),
            }
        )
        snapshot2 = store.reason_snapshot(engagement_id)
        parsed2 = parse_reason_result(
            payload2,
            valid_fact_ids=snapshot2["valid_fact_ids"],
            goal_ids=snapshot2["goal_ids"],
            open_intent_count=len(snapshot2["open_intents"]),
            valid_asset_ids=snapshot2["valid_asset_ids"],
            valid_intent_ids=snapshot2["valid_intent_ids"],
            valid_todo_ids=snapshot2["valid_todo_ids"],
            valid_hypothesis_ids=snapshot2["valid_hypothesis_ids"],
            valid_finding_ids=snapshot2["valid_finding_ids"],
            valid_observation_ids=snapshot2["valid_observation_ids"],
            valid_trace_ids=snapshot2["valid_trace_ids"],
        )
        task2 = store.start_task(
            engagement_id, "reason", "test-worker", request={"trigger": "test"}
        )
        store.apply_reason(engagement_id, parsed2, task_id=str(task2["id"]))
        count2 = raw_query(
            "SELECT COUNT(*) FROM graph_nodes WHERE engagement_id=%s AND kind='intent'",
            (engagement_id,),
        )[0][0]
        assert count2 == 1


class TestFullLifecycle:
    def test_planner_to_worker_to_evidence_to_replanner(self):
        """Acceptance Test 7: model reasoning -> intent -> worker -> fact ->
        automatic replanning, including a genuinely new multi-fact direction."""
        engagement_id, d, assets, goal = engagement_with_goal(assets=2)
        fact_a = add_fact(d, engagement_id, "authentication endpoint discovered")
        fact_c = add_fact(d, engagement_id, "session-related behaviour observed")

        # ----- Turn 1: model decides the first investigation from evidence -----
        first_client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal(
                            "Investigate session authorization on the authentication path",
                            str(assets[0]["id"]),
                            [str(fact_a["id"])],
                            goal_node_id=str(goal["id"]),
                            expected_yield="Establish whether session authorization is enforced.",
                        )
                    ]
                )
            ]
        )
        turn1 = run_planner_turn(
            engagement_id,
            dispatcher=d,
            planning_engine=EvidenceDrivenPlanningEngine(client=first_client),
        )
        assert turn1["planner_kind"] == "llm"
        assert len(turn1["created"]) == 1
        intent_id = str(turn1["created"][0]["id"])

        # ----- Worker claims the intent and receives lineage/expected yield -----
        claimed = d.claim_intent_node(engagement_id, "worker-e2e")
        assert claimed is not None and str(claimed["id"]) == intent_id
        package = d.worker_intent_package(engagement_id, intent_id)
        assert package["expected_yield"].startswith("Establish whether")
        assert [str(f["id"]) for f in package["prerequisite_facts"]] == [
            str(fact_a["id"])
        ]
        assert str(fact_a["id"]) in package["lineage"]["source_fact_ids"]

        # ----- Worker executes and persists new evidence (fact + yields edge) -----
        completed = d.complete_intent_node(
            engagement_id,
            intent_id,
            claim_token=claimed['claim_token'],
            fact_description="tenant-specific API endpoint discovered",
        )
        new_fact_id = str(completed["fact"]["id"])
        assert d.count_queued_outbox(engagement_id) >= 1

        # ----- Turn 2: automatic replanning uses the NEW fact with prior facts -----
        second_client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal(
                            "Investigate whether session authorization is consistently "
                            "enforced across the identified tenant-specific API boundary",
                            str(assets[1]["id"]),
                            [str(fact_a["id"]), new_fact_id, str(fact_c["id"])],
                            goal_node_id=str(goal["id"]),
                            priority=85,
                        )
                    ]
                )
            ]
        )
        turn2 = run_planner_turn(
            engagement_id,
            dispatcher=d,
            planning_engine=EvidenceDrivenPlanningEngine(client=second_client),
        )
        assert turn2["planner_kind"] == "llm"
        assert len(turn2["created"]) == 1
        new_intent = turn2["created"][0]
        assert "tenant-specific API boundary" in new_intent["payload"]["objective"]
        assert set(new_intent["payload"]["from_fact_ids"]) == {
            str(fact_a["id"]),
            new_fact_id,
            str(fact_c["id"]),
        }
        # The new direction is NOT a generic untested-asset objective.
        assert not new_intent["payload"]["objective"].lower().startswith("test ")

        # The replanner prompt included the completed investigation and its fact.
        prompt = second_client.last_prompt
        assert new_fact_id in prompt
        assert intent_id in prompt

        # Lineage chain is traceable: fact_a -> intent1 -> new_fact -> intent2.
        chain = d.intent_lineage(engagement_id, str(new_intent["id"]))
        assert set(chain["source_fact_ids"]) == {
            str(fact_a["id"]),
            new_fact_id,
            str(fact_c["id"]),
        }
        first_chain = d.intent_lineage(engagement_id, intent_id)
        assert first_chain["yielded_fact_ids"] == [new_fact_id]

        # The planner remembers what was already explored and does not repeat it.
        third_client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal(
                            "Investigate session authorization on the authentication path",
                            str(assets[0]["id"]),
                            [str(fact_a["id"])],
                        )
                    ]
                )
            ]
        )
        # A graph change staged for the next turn: the model is asked to
        # plan against the now-explored state and must not repeat the intent.
        d.enqueue_outbox(
            event_type="graph_changed",
            scope_id=engagement_id,
            payload={"reason": "lifecycle retest"},
        )
        turn3 = run_planner_turn(
            engagement_id,
            dispatcher=d,
            planning_engine=EvidenceDrivenPlanningEngine(client=third_client),
        )
        assert turn3["planner_kind"] == "llm"
        assert turn3["created"] == []

    def test_worker_claim_history_prevents_redundant_dispatch(self):
        """Investigation memory: a concluded intent cannot be re-claimed."""
        engagement_id, d, assets, _goal = engagement_with_goal(assets=1)
        client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal(
                            "Investigate endpoint headers",
                            str(assets[0]["id"]),
                        )
                    ]
                )
            ]
        )
        turn = run_planner_turn(
            engagement_id,
            dispatcher=d,
            planning_engine=EvidenceDrivenPlanningEngine(client=client),
        )
        intent_id = str(turn["created"][0]["id"])
        claimed = d.claim_intent_node(engagement_id, "worker-mem")
        assert claimed is not None
        d.complete_intent_node(
            engagement_id,
            intent_id,
            claim_token=claimed['claim_token'],
            fact_description="headers do not leak sensitive data",
        )
        assert d.claim_intent_node(engagement_id, "worker-mem-2") is None


class TestFullLifecycleRetained:
    def test_model_reasoning_to_evidence_to_automatic_replanning(self):
        engagement_id, d, assets, goal = engagement_with_goal(assets=2)
        seed = add_fact(d, engagement_id, "authentication endpoint discovered")

        # 1. Model reasoning -> evidence-derived intent -> dispatcher validation.
        planner_client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal(
                            "Investigate whether authentication behaves consistently",
                            str(assets[0]["id"]),
                            [str(seed["id"])],
                            goal_node_id=str(goal["id"]),
                        )
                    ]
                )
            ]
        )
        first = run_planner_turn(
            engagement_id,
            dispatcher=d,
            planning_engine=EvidenceDrivenPlanningEngine(client=planner_client),
        )
        assert first["planner_kind"] == "llm"
        assert len(first["created"]) == 1
        intent = first["created"][0]

        # 2. Existing worker claims the intent and receives lineage + expected yield.
        claimed = d.claim_intent_node(engagement_id, "worker-lifecycle")
        assert claimed is not None and str(claimed["id"]) == str(intent["id"])
        package = d.worker_intent_package(engagement_id, str(intent["id"]))
        assert package["goal_node_id"] == str(goal["id"])
        assert package["prerequisite_facts"][0]["id"] == seed["id"]
        assert package["expected_yield"]

        # 3. Worker executes and persists new evidence (fact + yields edge + wake).
        completed = d.complete_intent_node(
            engagement_id,
            str(intent["id"]),
            claim_token=claimed['claim_token'],
            fact_description="session authorization enforced inconsistently across tenant boundary",
        )
        new_fact = completed["fact"]
        assert completed["intent"]["state"] == "concluded"
        assert d.count_queued_outbox(engagement_id) >= 1

        # 4. Automatic replanning consumes the wake and derives a NEW direction
        # from MULTIPLE existing facts (not an untested-asset selection).
        second_client = ScriptedLLMClient(
            [
                decision(
                    proposals=[
                        _proposal(
                            "Investigate tenant boundary session authorization consistency",
                            str(assets[1]["id"]),
                            [str(seed["id"]), str(new_fact["id"])],
                            goal_node_id=str(goal["id"]),
                            priority=90,
                        )
                    ]
                )
            ]
        )
        second = run_planner_turn(
            engagement_id,
            dispatcher=d,
            planning_engine=EvidenceDrivenPlanningEngine(client=second_client),
        )
        assert second["planner_kind"] == "llm"
        assert second["events_consumed"] >= 1
        assert len(second["created"]) == 1
        next_intent = second["created"][0]
        assert set(next_intent["payload"]["from_fact_ids"]) == {
            str(seed["id"]),
            str(new_fact["id"]),
        }
        lineage = d.intent_lineage(engagement_id, str(next_intent["id"]))
        assert set(lineage["source_fact_ids"]) == {
            str(seed["id"]),
            str(new_fact["id"]),
        }
        # The replanning prompt saw the completed investigation and its new evidence.
        prompt = second_client.last_prompt
        assert "session authorization enforced inconsistently" in prompt
        assert str(intent["id"]) in prompt
        assert "concluded" in prompt

        # 5. The new direction is genuinely evidence-derived, not an asset test.
        objective = next_intent["payload"]["objective"]
        assert "test subdomain" not in objective
        assert "session authorization" in objective.lower()
        # The first investigation is not duplicated.
        assert objective != intent["payload"]["objective"]
