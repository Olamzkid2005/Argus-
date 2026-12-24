"""Deterministic multi-path investigation lab.

Synthetic topology, explicit synthetic authorization, one controlled agent
failure, multiple candidate routes, a misleading inferred edge, a later
contradicted edge, an inaccessible route guarded by an authorization boundary
and an initially unknown permission. No operator prescribes the next objective:
the commander chooses claims from current evidence and path state.
"""

from __future__ import annotations

import copy
import tempfile
import time
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from database.investigation_repository import InvestigationRepository
from investigation_intelligence.attack_paths import AttackPathAnalysisService
from investigation_intelligence.commander import InvestigationCommander
from investigation_intelligence.objective_service import ObjectiveContractService
from investigation_intelligence.relationship_graph import (
    NodeType,
    RelationshipGraph,
    RelationshipState,
    relationship_id_for,
)
from investigation_intelligence.runtime_bridge import (
    AdaptiveObjectiveExecutor,
    ObjectiveRuntime,
)
from investigation_intelligence.scheduler import ObjectiveScheduler

DEFAULT_ENGAGEMENT = "lab-engagement-1"


def build_lab_topology(repo: InvestigationRepository, engagement_id: str):
    """Build the synthetic lab topology. Returns graph, nodes, edges, context."""
    graph = RelationshipGraph(engagement_id, repository=repo)
    entry = graph.add_node(NodeType.ENTRY_POINT, "entry:public-web", label="External entry")
    app_a = graph.add_node(NodeType.APPLICATION, "application:a", label="Application A")
    app_b = graph.add_node(NodeType.APPLICATION, "application:b", label="Application B")
    ident_a = graph.add_node(NodeType.IDENTITY, "identity:a", label="Identity A")
    ident_b = graph.add_node(NodeType.IDENTITY, "identity:b", label="Identity B")
    db_a = graph.add_node(
        NodeType.RESOURCE, "resource:database-a", label="Database A", metadata={"impact": 0.85}
    )
    boundary = graph.add_node(
        NodeType.SECURITY_BOUNDARY,
        "boundary:protected-b",
        label="Protected Resource B boundary",
        metadata={"impact": 0.9},
    )
    resource_b = graph.add_node(
        NodeType.RESOURCE,
        "resource:protected-b",
        label="Protected Resource B",
        metadata={"impact": 1.0, "boundary": boundary.node_id, "sensitive": True},
    )
    nodes = {
        "entry": entry,
        "app_a": app_a,
        "app_b": app_b,
        "ident_a": ident_a,
        "ident_b": ident_b,
        "db_a": db_a,
        "boundary": boundary,
        "resource_b": resource_b,
    }

    def obs(source, rel_type, target, ev_id):
        return graph.add_relationship(
            source.node_id,
            rel_type,
            target.node_id,
            state=RelationshipState.OBSERVED.value,
            evidence_refs=[ev_id],
            origin="lab-topology",
            confidence=0.85,
        )

    def inferred(source, rel_type, target):
        return graph.add_relationship(
            source.node_id,
            rel_type,
            target.node_id,
            state=RelationshipState.INFERRED.value,
            confidence=0.6,
            origin="lab-misleading-inference",
        )

    edges = {}
    edges["e1"] = obs(entry, "EXPOSES", app_a, "ev:lab:expose-a")
    edges["e2"] = inferred(app_a, "RUNS_AS", ident_a)
    edges["e3"] = obs(ident_a, "HAS_PERMISSION", db_a, "ev:lab:perm-a-db")
    edges["e4"] = obs(db_a, "CONTAINS", resource_b, "ev:lab:db-contains-b")
    edges["e5"] = obs(entry, "EXPOSES", app_b, "ev:lab:expose-b")
    edges["e6"] = obs(app_b, "RUNS_AS", ident_b, "ev:lab:runs-as-b")
    edges["e7"] = obs(ident_b, "HAS_PERMISSION", resource_b, "ev:lab:perm-b-res")
    edges["e8"] = inferred(app_a, "CAN_ACCESS", resource_b)
    edges["e9"] = obs(app_b, "CONNECTS_TO", db_a, "ev:lab:connect-b-db-a")
    edges["e10"] = obs(ident_b, "CONNECTS_TO", db_a, "ev:lab:connect-ident-b-db-a")
    edges["e11"] = obs(boundary, "CONTROLS", resource_b, "ev:lab:boundary-controls-b")
    context = {
        # The protected resource boundary denies Identity B direct database access.
        "access_denials": [f"{ident_b.node_id}->{db_a.node_id}"],
    }
    return graph, nodes, edges, context


def _edge_for_run(analyzer: AttackPathAnalysisService, graph, nodes):
    observed = analyzer.discover_and_persist(
        graph,
        sources=[nodes["entry"].node_id],
        targets=[nodes["resource_b"].node_id],
    )
    by_nodes = {}
    for path in observed["paths"]:
        by_nodes.setdefault(tuple(path["node_sequence"]), path)
    return by_nodes


def run_multi_path_lab(
    workdir: str | Path | None = None,
    *,
    engagement_id: str = DEFAULT_ENGAGEMENT,
    tool_delay: float = 0.05,
    max_rounds: int = 12,
    agents: tuple[str, ...] = ("agent-a", "agent-b"),
) -> dict[str, Any]:
    if workdir is None:
        workdir = tempfile.mkdtemp(prefix="argus-investigation-lab-")
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    repo = InvestigationRepository(db_path=str(workdir / "lab.db"))
    clock_state = [1000.0]
    clock = lambda: clock_state[0]
    graph, nodes, edges, lab_context = build_lab_topology(repo, engagement_id)
    analyzer = AttackPathAnalysisService(repo, engagement_id=engagement_id, clock=clock)
    discovered = analyzer.discover_and_persist(
        graph,
        sources=[nodes["entry"].node_id],
        targets=[nodes["resource_b"].node_id],
        context=lab_context,
    )
    gate = {"calls": 0, "allowed": 0}

    def policy_gate(objective, targets):
        gate["calls"] += 1
        gate["allowed"] += 1
        return True, "explicit synthetic lab authorization"

    scheduler = ObjectiveScheduler(
        repo,
        engagement_id=engagement_id,
        capabilities_by_agent={agent: {"*"} for agent in agents},
        policy_gate=policy_gate,
        scope_check=lambda target: True,
        clock=clock,
        lease_seconds=600,
    )
    commander = InvestigationCommander(
        repo,
        engagement_id,
        graph=graph,
        clock=clock,
        capabilities_by_agent={agent: {"*"} for agent in agents},
        policy_gate=policy_gate,
        scope_check=lambda target: True,
        scheduler=scheduler,
        max_replans=12,
    )
    edge_ids = {name: rel.relationship_id for name, rel in edges.items()}
    pair_a = f"{nodes['ident_a'].node_id}->{nodes['db_a'].node_id}"
    pair_b = f"{nodes['ident_b'].node_id}->{nodes['resource_b'].node_id}"
    pair_c = f"{nodes['app_b'].node_id}->{nodes['db_a'].node_id}"
    key_a_identity = f"relationship:{edge_ids['e2']}"
    key_a_access = f"resource_access_validation:{pair_a}"
    key_b_access = f"resource_access_validation:{pair_b}"
    key_misleading = f"relationship:{edge_ids['e8']}"
    key_contradicted = f"access_authorization:{pair_c}"

    trace: list[dict[str, Any]] = []
    world_calls: dict[str, int] = {}

    def tool_runner(context, tool_name="", args=None):
        objective_id = context["objective_id"]
        provenance = (context.get("objective_contract") or {}).get("provenance") or {}
        key = str(provenance.get("missing_fact_key") or "")
        required = provenance.get("required_evidence") or []
        evidence_type = str(required[0]) if required else "relationship_observation"
        target_ref = (context.get("targets") or [nodes["resource_b"].node_id])[0]
        started = time.time()
        time.sleep(tool_delay)
        finished = time.time()
        world_calls[key] = world_calls.get(key, 0) + 1
        call_no = world_calls[key]
        trace.append(
            {
                "objective_id": objective_id,
                "missing_fact_key": key,
                "call_no": call_no,
                "started": started,
                "finished": finished,
            }
        )
        if key == key_b_access and call_no == 1:
            return {
                "status": "failed",
                "result_classification": "failed",
                "errors": ["controlled transient agent failure"],
                "wall_started_at": started,
                "wall_finished_at": finished,
            }
        if key in {key_misleading, key_contradicted}:
            return {
                "status": "failed",
                "result_classification": "failed",
                "errors": ["observation contradicted the assumed relationship"],
                "evidence": [
                    {
                        "evidence_id": f"ev:lab:negative:{call_no}:{key}",
                        "evidence_type": evidence_type,
                        "source": "lab-probe",
                        "target_ref": target_ref,
                        "content": "negative lab observation",
                    }
                ],
                "wall_started_at": started,
                "wall_finished_at": finished,
            }
        proof = {
            "verifier_id": "lab-independent-verifier",
            "contract_id": f"contract:{key}",
            "proof_status": "verified",
        }
        return {
            "status": "completed",
            "evidence": [
                {
                    "evidence_id": f"ev:lab:success:{len(trace)}:{key}",
                    "evidence_type": evidence_type,
                    "source": "lab-probe",
                    "target_ref": target_ref,
                    "content": f"verified lab observation for {key}",
                    "provenance": proof,
                }
            ],
            "wall_started_at": started,
            "wall_finished_at": finished,
        }

    def lab_verification_authority(raw, evidence_id):
        """Synthetic lab verification authority: verifies only positive lab probes."""
        provenance = raw.get("provenance") or {}
        if not isinstance(provenance, Mapping):
            return None
        if raw.get("source") != "lab-probe":
            return None
        if not str(evidence_id).startswith("ev:lab:success:"):
            return None
        if provenance.get("verifier_id") != "lab-independent-verifier":
            return None
        if provenance.get("proof_status") != "verified":
            return None
        contract = str(provenance.get("contract_id") or "")
        if not contract:
            return None
        return {
            "verifier_id": "lab-independent-verifier",
            "contract_id": contract,
            "proof_status": "verified",
            "evidence_refs": [str(evidence_id)],
        }

    runtime = ObjectiveRuntime(
        repo,
        engagement_id,
        scheduler=scheduler,
        executor=AdaptiveObjectiveExecutor(tool_runner),
        clock=clock,
        lease_seconds=600,
        verification_authority=lab_verification_authority,
    )

    def apply_success(key: str, evidence_rows: list[dict[str, Any]], changed: set[str], ev_refs: set[str]):
        for ev in evidence_rows:
            ev_id = str(ev.get("evidence_id") or "")
            if not ev_id:
                continue
            if key.startswith("relationship:"):
                edge_id = key.split(":", 1)[1]
                rel = graph.get_relationship(edge_id)
                if rel is not None and rel.state == RelationshipState.INFERRED.value:
                    graph.observe(edge_id, evidence_refs=[ev_id], origin="lab-executor")
                    changed.add(edge_id)
                    ev_refs.add(ev_id)
            elif key.startswith("resource_access_validation:"):
                pair = key.split(":", 1)[1]
                if "->" not in pair:
                    continue
                source, target = pair.split("->", 1)
                existing = graph.find_relationship(source, "CAN_ACCESS", target)
                proof = ev.get("provenance") or {}
                if existing is None:
                    rel = graph.add_relationship(
                        source,
                        "CAN_ACCESS",
                        target,
                        state="CONFIRMED",
                        evidence_refs=[ev_id],
                        origin="lab-executor",
                        confidence=0.95,
                        verification_proof=proof,
                    )
                else:
                    rel = graph.confirm(
                        existing.relationship_id,
                        verification_proof=proof,
                        evidence_refs=[ev_id],
                    )
                changed.add(rel.relationship_id)
                ev_refs.add(ev_id)

    def apply_negative(key: str, objective_id: str, evidence_rows: list[dict[str, Any]], changed: set[str], ev_refs: set[str]):
        refs = [str(ev.get("evidence_id")) for ev in evidence_rows if ev.get("evidence_id")]
        ev_refs.update(refs)
        if key == key_misleading:
            edge_id = key.split(":", 1)[1]
            rel = graph.get_relationship(edge_id)
            if rel is not None and rel.state != RelationshipState.CONTRADICTED.value:
                graph.contradict(
                    edge_id,
                    contradiction_ref=f"lab-contradiction:{objective_id}",
                    evidence_refs=refs,
                    reason="lab observation did not support the inferred relationship",
                )
                changed.add(edge_id)
        elif key == key_contradicted:
            pair = key.split(":", 1)[1]
            if "->" in pair:
                source, target = pair.split("->", 1)
                for rel in list(graph.relationships.values()):
                    if (
                        rel.source_node == source
                        and rel.target_node == target
                        and rel.relationship_type in {"CONNECTS_TO", "CAN_ACCESS"}
                        and rel.state != RelationshipState.CONTRADICTED.value
                    ):
                        graph.contradict(
                            rel.relationship_id,
                            contradiction_ref=f"lab-contradiction:{objective_id}",
                            evidence_refs=refs,
                            reason="authorization observation contradicted the assumed connection",
                        )
                        changed.add(rel.relationship_id)

    rounds: list[dict[str, Any]] = []
    deadline_rounds = max(1, int(max_rounds))
    for round_index in range(1, deadline_rounds + 1):
        record: dict[str, Any] = {
            "round": round_index,
            "claims": [],
            "results": [],
            "changed_relationship_ids": [],
            "evidence_refs": [],
        }
        delegation = commander.delegate(agents, max_per_agent=1, context=lab_context)
        claims = delegation["claims"]
        record["claims"] = [
            {
                "objective_id": claim["objective_id"],
                "agent_id": claim.get("assigned_agent_id"),
                "priority": claim.get("priority"),
            }
            for claim in claims
        ]
        changed: set[str] = set()
        ev_refs: set[str] = set()
        results: list[dict[str, Any]] = []
        if claims:
            if len(claims) > 1:
                with ThreadPoolExecutor(max_workers=len(claims)) as pool:
                    results = list(
                        pool.map(
                            lambda claim: runtime.execute_claim(claim, context=lab_context),
                            claims,
                        )
                    )
            else:
                results = [runtime.execute_claim(claims[0], context=lab_context)]
            for result in results:
                objective_id = result.get("objective_id", "")
                row = repo.get_objective(engagement_id, objective_id) or {}
                key = str((row.get("provenance") or {}).get("missing_fact_key") or "")
                status = result.get("status")
                evidence_rows = list(result.get("evidence") or [])
                if status == "completed":
                    apply_success(key, evidence_rows, changed, ev_refs)
                elif status in {"failed", "stalled"}:
                    apply_negative(key, objective_id, evidence_rows, changed, ev_refs)
            record["results"] = [
                {
                    "objective_id": item.get("objective_id"),
                    "status": item.get("status"),
                    "attempt_number": item.get("attempt_number"),
                    "started_at": item.get("wall_started_at") or item.get("started_at"),
                    "finished_at": item.get("wall_finished_at") or item.get("finished_at"),
                    "wall_started_at": item.get("wall_started_at"),
                    "wall_finished_at": item.get("wall_finished_at"),
                    "errors": list(item.get("errors") or []),
                }
                for item in results
            ]
        reassessment = commander.reassess(
            "lab_round",
            graph=graph,
            changed_relationship_ids=sorted(changed),
            evidence_refs=sorted(ev_refs),
            context=lab_context,
            sources=[nodes["entry"].node_id],
            targets=[nodes["resource_b"].node_id],
        )
        supervision = commander.supervise()
        record["changed_relationship_ids"] = sorted(changed)
        record["evidence_refs"] = sorted(ev_refs)
        plan_summary = reassessment.get("plan") or {}
        record["plan_action"] = plan_summary.get("plan_action", "unchanged")
        record["superseded"] = (reassessment.get("decision") or {}).get(
            "selected", {}
        ).get("superseded", [])
        supervision = supervision or {}
        record["supervision"] = {
            "stalled": list(supervision.get("stalled") or []),
            "recovered": list(supervision.get("recovered") or []),
            "bounded": bool(supervision.get("bounded")),
        }
        record["decision_id"] = reassessment["decision"]["decision_id"]
        record["decision_trigger"] = reassessment["decision"]["trigger_event"]
        rounds.append(record)
        objectives = repo.list_objectives(engagement_id)
        active = [
            row
            for row in objectives
            if row["status"]
            not in {"COMPLETED", "SUPERSEDED", "CANCELLED"}
        ]
        if not claims and not active:
            break

    # Path-level independent verification of the two established routes.
    final_paths = repo.list_attack_paths(engagement_id)
    verified_path_ids: list[str] = []
    for path in sorted(final_paths, key=lambda item: item["path_id"]):
        if path.get("feasibility_state") != "FEASIBLE_FOR_VALIDATION":
            continue
        evidence_refs = list(path.get("evidence_refs") or [])
        verified = analyzer.apply_path_verification(
            engagement_id,
            path["path_id"],
            {
                "verifier_id": "lab-independent-verifier",
                "contract_id": "contract:path-verification",
                "proof_status": "verified",
                "path_id": path["path_id"],
                "evidence_refs": evidence_refs,
            },
        )
        verified_path_ids.append(verified["path_id"])
    final_assessment = commander.reassess(
        "lab_final",
        graph=graph,
        changed_relationship_ids=[],
        evidence_refs=[],
        context=lab_context,
        sources=[nodes["entry"].node_id],
        targets=[nodes["resource_b"].node_id],
    )

    objectives = repo.list_objectives(engagement_id)
    objectives_by_key: dict[str, dict[str, Any]] = {}
    for row in objectives:
        key = str((row.get("provenance") or {}).get("missing_fact_key") or "")
        objectives_by_key.setdefault(key, row)
    paths = repo.list_attack_paths(engagement_id)
    paths_by_sequence = {tuple(path["node_sequence"]): path for path in paths}
    path_a = paths_by_sequence.get(
        (
            nodes["entry"].node_id,
            nodes["app_a"].node_id,
            nodes["ident_a"].node_id,
            nodes["db_a"].node_id,
            nodes["resource_b"].node_id,
        )
    )
    path_b = paths_by_sequence.get(
        (
            nodes["entry"].node_id,
            nodes["app_b"].node_id,
            nodes["ident_b"].node_id,
            nodes["resource_b"].node_id,
        )
    )
    path_misleading = paths_by_sequence.get(
        (
            nodes["entry"].node_id,
            nodes["app_a"].node_id,
            nodes["resource_b"].node_id,
        )
    )
    path_inaccessible = paths_by_sequence.get(
        (
            nodes["entry"].node_id,
            nodes["app_b"].node_id,
            nodes["ident_b"].node_id,
            nodes["db_a"].node_id,
            nodes["resource_b"].node_id,
        )
    )
    path_contradicted = paths_by_sequence.get(
        (
            nodes["entry"].node_id,
            nodes["app_b"].node_id,
            nodes["db_a"].node_id,
            nodes["resource_b"].node_id,
        )
    )
    attempts = {
        row["objective_id"]: repo.list_attempts(engagement_id, row["objective_id"])
        for row in objectives
    }
    concurrency_rounds = [
        record["round"]
        for record in rounds
        if len(record["results"]) >= 2
        and all(
            item.get("wall_started_at") is not None
            and item.get("wall_finished_at") is not None
            for item in record["results"]
        )
        and min(item["wall_started_at"] for item in record["results"])
        < max(item["wall_finished_at"] for item in record["results"])
        and len(
            sorted(
                record["results"],
                key=lambda item: item["wall_started_at"],
            )
        )
        >= 2
        and sorted(record["results"], key=lambda item: item["wall_started_at"])[1][
            "wall_started_at"
        ]
        < sorted(record["results"], key=lambda item: item["wall_started_at"])[0][
            "wall_finished_at"
        ]
    ]
    claim_order = [
        (record["round"], claim["objective_id"]) for record in rounds for claim in record["claims"]
    ]
    completed_order = [
        trace_item
        for trace_item in sorted(trace, key=lambda item: item["finished"])
        if trace_item["objective_id"]
        in {
            row["objective_id"]
            for row in objectives
            if row["status"] == "COMPLETED"
        }
    ]
    decision_rows = repo.list_decisions(engagement_id)
    explain_chains = {}
    for key in (key_a_identity, key_a_access, key_b_access):
        row = objectives_by_key.get(key)
        if row is not None:
            explain_chains[key] = commander.explain_objective(row["objective_id"])
    independent = repo.list_decisions(engagement_id)
    return {
        "engagement_id": engagement_id,
        "repo": repo,
        "graph": graph,
        "nodes": nodes,
        "edges": edges,
        "analyzer": analyzer,
        "commander": commander,
        "runtime": runtime,
        "context": lab_context,
        "keys": {
            "a_identity": key_a_identity,
            "a_access": key_a_access,
            "b_access": key_b_access,
            "misleading": key_misleading,
            "contradicted": key_contradicted,
        },
        "paths": {
            "a": path_a,
            "b": path_b,
            "misleading": path_misleading,
            "inaccessible": path_inaccessible,
            "contradicted": path_contradicted,
        },
        "objectives_by_key": objectives_by_key,
        "rounds": rounds,
        "trace": trace,
        "attempts": attempts,
        "decisions": decision_rows,
        "explain_chains": explain_chains,
        "claim_order": claim_order,
        "completed_trace": completed_order,
        "concurrency_rounds": concurrency_rounds,
        "verified_path_ids": verified_path_ids,
        "gate": gate,
        "final_assessment": final_assessment,
        "db_path": str(workdir / "lab.db"),
        "discovered_count": len(discovered["paths"]),
        "initial_paths": copy.deepcopy(discovered["paths"]),
    }


def lab_summary(result: dict[str, Any]) -> dict[str, Any]:
    objectives = list(result["objectives_by_key"].values())
    keys = result["keys"]
    paths = result["paths"]
    key_by_objective = {}

    def find_claim_round(objective_id: str) -> int | None:
        for record in result["rounds"]:
            if any(claim["objective_id"] == objective_id for claim in record["claims"]):
                return record["round"]
        return None

    a_identity = result["objectives_by_key"].get(keys["a_identity"])
    a_access = result["objectives_by_key"].get(keys["a_access"])
    b_access = result["objectives_by_key"].get(keys["b_access"])
    misleading = result["objectives_by_key"].get(keys["misleading"])
    contradicted = result["objectives_by_key"].get(keys["contradicted"])
    first_evidence = min((item["finished"] for item in result["trace"]), default=None)
    first_success = next(
        (
            item
            for item in sorted(result["trace"], key=lambda row: row["finished"])
            if item["missing_fact_key"] not in {keys["misleading"], keys["contradicted"]}
            and not (
                item["missing_fact_key"] == keys["b_access"] and item["call_no"] == 1
            )
        ),
        None,
    )
    return {
        "engagement_id": result["engagement_id"],
        "candidate_paths": result["discovered_count"],
        "final_path_states": {name: (p or {}).get("feasibility_state") for name, p in paths.items()},
        "objective_statuses": {
            row["provenance"].get("missing_fact_key", row["objective_id"]): row["status"]
            for row in objectives
        },
        "objectives_completed": sum(1 for row in objectives if row["status"] == "COMPLETED"),
        "objectives_superseded": sum(1 for row in objectives if row["status"] == "SUPERSEDED"),
        "rounds": len(result["rounds"]),
        "tool_calls": len(result["trace"]),
        "concurrency_rounds": result["concurrency_rounds"],
        "verified_paths": len(result["verified_path_ids"]),
        "policy_gate_calls": result["gate"]["calls"],
        "attempts_b_access": [a["result_classification"] for a in result["attempts"].get(b_access["objective_id"], [])] if b_access else [],
        "a_identity_completed_before_a_access_claim": (
            find_claim_round(a_identity["objective_id"]) is not None
            and find_claim_round(a_access["objective_id"]) is not None
            and find_claim_round(a_identity["objective_id"]) < find_claim_round(a_access["objective_id"])
        ) if a_identity and a_access else False,
        "misleading_superseded": bool(misleading and misleading["status"] == "SUPERSEDED"),
        "contradicted_superseded": bool(contradicted and contradicted["status"] == "SUPERSEDED"),
        "first_evidence_wall": first_evidence,
        "first_success_wall": first_success["finished"] if first_success else None,
        "wall_start": min((item["started"] for item in result["trace"]), default=None),
        "wall_end": max((item["finished"] for item in result["trace"]), default=None),
        "decisions": len(result["decisions"]),
    }


__all__ = ["build_lab_topology", "lab_summary", "run_multi_path_lab"]
