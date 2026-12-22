"""Mandatory end-to-end multi-path investigation lab."""

from __future__ import annotations

from database.investigation_repository import InvestigationRepository
from investigation_intelligence.lab import lab_summary, run_multi_path_lab


def _by_sequence(paths):
    return {tuple(path["node_sequence"]): path for path in paths}


def test_multi_path_lab_full_e2e_scenario(tmp_path):
    result = run_multi_path_lab(tmp_path, tool_delay=0.02)
    repo = result["repo"]
    engagement_id = result["engagement_id"]
    nodes = result["nodes"]
    keys = result["keys"]
    summary = lab_summary(result)

    # Topology and sensitive boundary.
    assert result["discovered_count"] == 5
    boundary = repo.get_node(engagement_id, nodes["boundary"].node_id)
    assert boundary is not None
    assert boundary["canonical_key"] == "boundary:protected-b"
    assert repo.get_node(engagement_id, nodes["resource_b"].node_id)["metadata"]["sensitive"] is True
    controls = [
        rel
        for rel in repo.list_relationships(engagement_id)
        if rel.get("source_node") == nodes["boundary"].node_id
    ]
    assert any(
        rel["relationship_type"] == "CONTROLS" and rel["state"] == "OBSERVED"
        for rel in controls
    )

    # Initial conditions: unknown permission A/B, inferred edge, blocked route.
    initial = _by_sequence(result["initial_paths"])
    seq_a = (
        nodes["entry"].node_id,
        nodes["app_a"].node_id,
        nodes["ident_a"].node_id,
        nodes["db_a"].node_id,
        nodes["resource_b"].node_id,
    )
    seq_b = (
        nodes["entry"].node_id,
        nodes["app_b"].node_id,
        nodes["ident_b"].node_id,
        nodes["resource_b"].node_id,
    )
    seq_m = (
        nodes["entry"].node_id,
        nodes["app_a"].node_id,
        nodes["resource_b"].node_id,
    )
    seq_d = (
        nodes["entry"].node_id,
        nodes["app_b"].node_id,
        nodes["ident_b"].node_id,
        nodes["db_a"].node_id,
        nodes["resource_b"].node_id,
    )
    seq_c = (
        nodes["entry"].node_id,
        nodes["app_b"].node_id,
        nodes["db_a"].node_id,
        nodes["resource_b"].node_id,
    )
    assert initial[seq_a]["feasibility_state"] == "PARTIALLY_SUPPORTED"
    assert keys["a_access"] in {
        c["details"].get("missing_fact_key") for c in initial[seq_a]["conditions"]
    }
    assert keys["b_access"] in {
        c["details"].get("missing_fact_key") for c in initial[seq_b]["conditions"]
    }
    assert keys["a_identity"] in {
        c["details"].get("missing_fact_key") for c in initial[seq_a]["conditions"]
    }
    assert initial[seq_m]["feasibility_state"] == "PARTIALLY_SUPPORTED"
    assert initial[seq_c]["feasibility_state"] == "PARTIALLY_SUPPORTED"
    assert initial[seq_d]["feasibility_state"] == "BLOCKED"
    assert "ACCESS_DENIED" in initial[seq_d]["blocked_reasons"]

    # Final path states.
    assert result["paths"]["a"]["feasibility_state"] == "VERIFIED"
    assert result["paths"]["b"]["feasibility_state"] == "VERIFIED"
    assert result["paths"]["misleading"]["feasibility_state"] == "CONTRADICTED"
    assert result["paths"]["contradicted"]["feasibility_state"] == "CONTRADICTED"
    assert result["paths"]["inaccessible"]["feasibility_state"] == "BLOCKED"
    assert "ACCESS_DENIED" in result["paths"]["inaccessible"]["blocked_reasons"]
    assert len(result["verified_path_ids"]) == 2

    # Objective outcomes: completed, superseded, failed-then-recovered.
    objectives = result["objectives_by_key"]
    a_identity = objectives[keys["a_identity"]]
    a_access = objectives[keys["a_access"]]
    b_access = objectives[keys["b_access"]]
    misleading = objectives[keys["misleading"]]
    contradicted = objectives[keys["contradicted"]]
    assert a_identity["status"] == "COMPLETED"
    assert a_access["status"] == "COMPLETED"
    assert b_access["status"] == "COMPLETED"
    assert misleading["status"] == "SUPERSEDED"
    assert contradicted["status"] == "SUPERSEDED"
    assert summary["objectives_completed"] == 3
    assert summary["objectives_superseded"] == 2
    # No objective exists for the blocked route.
    assert not any(key.endswith("->") for key in objectives)
    denied_key = f"access_authorization:{nodes['ident_b'].node_id}->{nodes['db_a'].node_id}"
    assert denied_key not in objectives

    # Dependency ordering: A-access objective waits for A-identity objective.
    assert a_access["dependencies"] == [a_identity["objective_id"]]
    claim_round = {}
    completed_round = {}
    for record in result["rounds"]:
        for claim in record["claims"]:
            claim_round[claim["objective_id"]] = record["round"]
        for item in record["results"]:
            if item["status"] == "completed":
                completed_round[item["objective_id"]] = record["round"]
    assert claim_round[a_identity["objective_id"]] < claim_round[a_access["objective_id"]]
    assert completed_round[a_identity["objective_id"]] < claim_round[a_access["objective_id"]]
    a_access_claims = [
        record["round"]
        for record in result["rounds"]
        if any(claim["objective_id"] == a_access["objective_id"] for claim in record["claims"])
    ]
    assert a_access_claims == [claim_round[a_access["objective_id"]]]
    assert summary["a_identity_completed_before_a_access_claim"] is True

    # Concurrent independent objectives with overlapping wall timestamps.
    assert summary["concurrency_rounds"], "expected at least one concurrent round"
    concurrent = next(
        record
        for record in result["rounds"]
        if record["round"] == summary["concurrency_rounds"][0]
    )
    ordered = sorted(concurrent["results"], key=lambda item: item["wall_started_at"])
    assert len(ordered) >= 2
    assert ordered[0]["objective_id"] != ordered[1]["objective_id"]
    assert ordered[1]["wall_started_at"] < ordered[0]["wall_finished_at"]
    assert all(item["started_at"] and item["finished_at"] for item in ordered)

    # Controlled agent failure: B-access attempt 1 fails, attempt 2 succeeds.
    b_attempts = result["attempts"][b_access["objective_id"]]
    assert b_attempts[0]["attempt_number"] == 1
    assert b_attempts[0]["result_classification"] == "failed"
    assert not b_attempts[0]["verification_result"] or (
        b_attempts[0]["verification_result"].get("satisfied") is False
    )
    assert b_attempts[0]["errors"]
    assert b_attempts[1]["attempt_number"] == 2
    assert b_attempts[1]["result_classification"] == "completed"
    assert b_attempts[1]["verification_result"]["satisfied"] is True
    assert summary["attempts_b_access"] == ["failed", "completed"]
    assert any(
        record["supervision"]["recovered"]
        for record in result["rounds"]
    )
    recovery_decisions = [
        d for d in result["decisions"] if d["trigger_event"] == "supervision"
    ]
    assert recovery_decisions

    # Evidence-driven direction changes without operator-prescribed targets.
    supersede_decisions = [
        d
        for d in repo.list_decisions(engagement_id)
        if (d.get("selected") or {}).get("superseded")
    ]
    assert supersede_decisions
    assert all(d["evidence_refs"] for d in supersede_decisions)
    assert all(
        any(ref.startswith("ev:lab:") for ref in d["evidence_refs"])
        for d in supersede_decisions
    )
    superseded_ids = {
        oid
        for decision in supersede_decisions
        for oid in (decision.get("selected") or {}).get("superseded", [])
    }
    assert misleading["objective_id"] in superseded_ids
    assert contradicted["objective_id"] in superseded_ids
    # Supersession is evidence-triggered: negative observation refs drive it.
    assert any(
        any("negative" in ref for ref in d["evidence_refs"])
        for d in supersede_decisions
    )
    # Superseded objectives are never claimed again after contradiction.
    for oid in superseded_ids:
        claim_rounds = [
            record["round"]
            for record in result["rounds"]
            if any(claim["objective_id"] == oid for claim in record["claims"])
        ]
        result_rounds = [
            record["round"]
            for record in result["rounds"]
            if any(item["objective_id"] == oid for item in record["results"])
        ]
        assert all(round_index <= max(result_rounds) for round_index in claim_rounds)
    # Evidence round decisions exist and carry evidence references.
    lab_decisions = [
        d for d in repo.list_decisions(engagement_id) if d["trigger_event"] == "lab_round"
    ]
    assert any(d["evidence_refs"] for d in lab_decisions)
    assert result["final_assessment"]["decision"]["trigger_event"] == "lab_final"
    # Next decision changed: A-identity evidence made dependent A-access executable.
    a1_evidence = [
        ev
        for ev in repo.list_evidence(engagement_id, objective_id=a_identity["objective_id"])
        if ev["verification_status"] == "verified"
    ]
    assert a1_evidence
    assert a1_evidence[0]["evidence_id"]

    # Verification authority and policy gates on every completed objective.
    assert summary["policy_gate_calls"] > 0
    completed_rows = [a_identity, a_access, b_access]
    for row in completed_rows:
        oid = row["objective_id"]
        attempts = result["attempts"][oid]
        last = attempts[-1]
        assert last["result_classification"] == "completed"
        assert last["verification_result"]["satisfied"] is True
        assert last["policy_decisions"]
        evidence = repo.list_evidence(engagement_id, objective_id=oid)
        assert evidence
        for ev in evidence:
            assert ev["verification_status"] == "verified"
            assert ev["provenance"]["verifier_id"] == "lab-independent-verifier"
            assert ev["policy_decision"]["allowed"] is True
            assert ev["attempt_id"] == last["attempt_id"]
    # Append-only attempt history: only B retried.
    assert len(result["attempts"][a_identity["objective_id"]]) == 1
    assert len(result["attempts"][a_access["objective_id"]]) == 1
    assert len(result["attempts"][b_access["objective_id"]]) == 2

    # Traceability chain for completed objectives.
    chain = result["explain_chains"][keys["a_access"]]
    assert chain["security_objective"][0]["canonical_key"] == "resource:protected-b"
    assert chain["security_objective"][0]["impact"] == 1.0
    assert chain["candidate_paths"]
    assert chain["unresolved_conditions"]
    for section in (
        "investigation_objective",
        "evidence_and_verification",
        "updated_intelligence_and_next_decision",
        "chain",
    ):
        assert section in chain
    assert chain["chain"]

    # Persistence across restart: reopen the same DB file.
    db_path = result["db_path"]
    repo.close()
    reopened = InvestigationRepository(db_path=db_path)
    restored_objectives = {
        row["objective_id"]: row["status"] for row in reopened.list_objectives(engagement_id)
    }
    assert restored_objectives[a_identity["objective_id"]] == "COMPLETED"
    assert restored_objectives[a_access["objective_id"]] == "COMPLETED"
    assert restored_objectives[b_access["objective_id"]] == "COMPLETED"
    assert restored_objectives[misleading["objective_id"]] == "SUPERSEDED"
    assert restored_objectives[contradicted["objective_id"]] == "SUPERSEDED"
    assert len(reopened.list_attempts(engagement_id, b_access["objective_id"])) == 2
    assert len(reopened.list_evidence(engagement_id)) >= 3
    assert reopened.list_decisions(engagement_id)
    assert reopened.list_events(engagement_id)
    reopened.close()


def test_multi_path_lab_is_deterministic(tmp_path):
    first = run_multi_path_lab(tmp_path / "one", tool_delay=0.01)
    second = run_multi_path_lab(tmp_path / "two", tool_delay=0.01)
    first_summary = lab_summary(first)
    second_summary = lab_summary(second)
    stable_keys = (
        "candidate_paths",
        "final_path_states",
        "objective_statuses",
        "objectives_completed",
        "objectives_superseded",
        "rounds",
        "tool_calls",
        "verified_paths",
        "attempts_b_access",
        "a_identity_completed_before_a_access_claim",
        "misleading_superseded",
        "contradicted_superseded",
    )
    for key in stable_keys:
        assert first_summary[key] == second_summary[key], key
    assert first_summary["concurrency_rounds"] and second_summary["concurrency_rounds"]
    assert first["keys"] == second["keys"]
    first["repo"].close()
    second["repo"].close()
