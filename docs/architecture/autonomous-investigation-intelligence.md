# Autonomous Investigation Intelligence — Architecture

**Date:** 2026-12-22
**Branch:** `feat/autonomous-investigation-planning-attack-path-intelligence`
**Status:** Implemented in `argus-workers/investigation_intelligence/`, migration `065_investigation_intelligence.sql`, SQLite bootstrap in `argus-workers/database/investigation_repository.py`.

## 1. Purpose

Argus must know why it is investigating something. This programme adds an evidence-driven planning and reasoning layer that turns security objectives and candidate attack paths into persistent investigation objectives, schedules them as a dependency-aware DAG, executes them through the existing adaptive executor, and changes direction when evidence arrives.

Mandatory traceability chain:

```text
security objective
  -> candidate attack path
  -> unresolved condition(s)
  -> investigation objective (with completion + evidence contract)
  -> attempt + evidence link + authoritative verification
  -> updated relationship/path intelligence
  -> commander decision + next objective
```

`InvestigationCommander.explain_objective()` returns this chain for any objective (`security_objective`, `candidate_paths`, `unresolved_conditions`, `investigation_objective`, `evidence_and_verification`, `updated_intelligence_and_next_decision`, `chain`).

## 2. Authority boundaries preserved

| Authority | Existing owner (unchanged) | How this programme uses it |
|---|---|---|
| Infrastructure / canonical graph | `graph_assets`, `database/graph_repository.py` | Typed planning nodes carry canonical keys and target refs; no asset store is replaced |
| Investigation graph | `graph_nodes` / `graph_node_edges` | New typed relationship layer is a planning/intelligence view with provenance, state, freshness and contradiction history; it does not replace graph nodes |
| Execution planning | `AdaptiveWorkflowPlanner`, `WorkflowPlan`, `TestingPhase`, `ToolTask`, `AdaptivePlanExecutor` | Runtime bridge compiles a claimed objective into one phase and executes it through the existing executor |
| SPEC / Incremental Intelligence | SPEC activation and experience stores | Inputs only; treated as advisory context, never authoritative authorization |
| Commander | New `InvestigationCommander` | Orchestrates observe/analyze/prioritize/plan/delegate/supervise/verify/reassess; no second planner replaces existing ones |
| Policy and scope | `tools/scope_validator.authorize_target`, `runtime/engagement_policy.evaluate_execution_gate` | Injected `policy_gate`/`scope_check` hooks at claim, pre-execution, executor task and post-execution; fail-closed hard gate |
| Verification | `verification_results` and verifier provenance | Completion contract checks authoritative verification records (verifier id, contract id, proof status); runtime accepts verification only from an injected trusted `verification_authority` callback, never from tool-supplied provenance; generated contracts require verified evidence; tool exit success never completes an objective |
| Evidence repository | Findings/evidence and verification stores | `objective_evidence` links objective + attempt + evidence ref + digest + provenance metadata only; no second evidence store |
| Tenant isolation | Engagement/tenant ownership | Every repository read/write is scoped by `engagement_id`; cross-engagement access raises `NotFoundError` |

No second authorization mechanism, job-claim protocol, evidence repository or merged infrastructure/execution graph is added.

## 3. Components

| Module (`argus-workers/investigation_intelligence/`) | Responsibility |
|---|---|
| `contracts.py` | Objective contract, lifecycle statuses/transition guards, DAG validation (Kahn + cycle rejection), completion-condition evaluators |
| `events.py` | Transactional event envelope (`make_event`) with idempotency, correlation, causation and provenance |
| `objective_service.py` | Create/read/transition objectives, readiness blockers, attempts, evidence links, evidence context, completion verification |
| `plan_service.py` | Versioned plan commit/replan, DAG validation before persistence, plan state |
| `scheduler.py` | Ready frontier, promotion, capability matching, dependency/lease reclaim, rate budget, claim/takeover, policy/scope revalidation |
| `relationship_graph.py` | Typed nodes/relationships, states (inferred/observed/confirmed/contradicted/stale), provenance, freshness, contradiction history, idempotent observations, persistence |
| `attack_paths.py` | Bounded cycle-safe candidate path search, deterministic path IDs, per-condition status, feasibility states, blocked reasons, missing-evidence analysis, incremental recalculation, path verification |
| `prioritization.py` | Configurable weighted scoring with policy hard gate, separate path/investigation/readiness rankings |
| `objective_generation.py` | Path→objective proposals, capability mapping, evidence/completion contracts, dependency chaining, duplicate suppression, retry revision, invalidation supersession, traceability links |
| `commander.py` | Coherent decision loop, decision audit, explain chain, bounded replanning, stall detection/recovery, relationship-change handling |
| `runtime_bridge.py` | `AdaptiveObjectiveExecutor` and `ObjectiveRuntime`: claims, pre/post policy+scope+fencing checks, `AdaptivePlanExecutor` execution, attempt/evidence persistence, completion gating, concurrent ready execution |
| `lab.py` | Deterministic multi-path lab with controlled world outcomes and evidence appliers |
| `benchmark.py` | Controlled baseline-vs-new benchmark on the lab |
| `tests/test_investigation_*.py` | Acceptance tests keyed to objective, DAG, graph, path, priority, bridge, commander, persistence, security, lab and benchmark IDs |

## 4. Persistence and data model

PostgreSQL migration `argus-workers/database/migrations/065_investigation_intelligence.sql` and the SQLite bootstrap in `InvestigationRepository` create the same portable schema (`TEXT`/`INTEGER`/`REAL`):

`investigation_plans`, `investigation_objectives`, `objective_dependencies`, `objective_attempts`, `objective_evidence`, `infrastructure_nodes`, `infrastructure_relationships`, `infrastructure_relationship_history`, `attack_path_candidates`, `attack_path_conditions`, `attack_path_objectives`, `investigation_decisions`, `investigation_events`.

Key persistence rules:

- Plan revisions are immutable; the latest plan is selected by revision number. Optimistic concurrency rejects stale plan writes (`expected_previous_plan_id`).
- Objectives carry optimistic `version`, claim token, lease and heartbeat timestamps; stale-write and stale-claim attempts raise `OptimisticConcurrencyError` or `ClaimLostError`.
- Attempts are append-only and numbered inside the write transaction; retries add attempts and keep previous ones.
- Evidence rows link `objective_id` + `attempt_id` + evidence ref/digest + provenance + verification status + policy decision.
- Events are transactional outbox rows with idempotency keys; duplicate append returns the existing event, `mark_event_processed` is idempotent, and queued events survive restart.
- Completed and superseded objectives are preserved across replanning; supersession points to the replacement plan/evidence.

## 5. Objective lifecycle and DAG semantics

Statuses: `PROPOSED`, `BLOCKED`, `READY`, `ASSIGNED`, `RUNNING`, `AWAITING_VERIFICATION`, `COMPLETED`, `FAILED`, `STALLED`, `SUPERSEDED`, `CANCELLED`.

Guards include: completion only from `AWAITING_VERIFICATION` with `completion_verified`; `STALLED -> READY` needs a recovery decision; `FAILED -> READY` needs recovery decision and retry allowance; superseded objectives cannot execute. DAG validation rejects cycles, self-dependencies, duplicate IDs and unknown dependencies before persistence. Prerequisite groups support `all`, `any` and conditional semantics; blocked objectives cannot be claimed. Claims are capability-matched, lease-bound, rate-budgeted and policy/scope-checked; expired claims are reclaimable. Independent objectives can be claimed and executed concurrently.

## 6. Typed relationships and non-equivalence

Typed nodes include asset, service, identity, application, endpoint, resource, security boundary, entry point, objective. Typed relationships include `EXPOSES`, `HOSTS`, `RUNS_ON`, `CONNECTS_TO`, `AUTHENTICATES_TO`, `TRUSTS`, `RUNS_AS`, `HAS_PERMISSION`, `CAN_ACCESS`, `DEPENDS_ON`, `CONTAINS`, `CONTROLS`, `MEMBER_OF`, `REACHABLE_FROM`.

Non-equivalence is enforced:

- `CONNECTS_TO` requires an explicit authorization/access condition (`access_authorization`); connectivity alone is not access.
- `HAS_PERMISSION` requires independent resource-access validation (`resource_access_validation`); a permission record is not verified access. A fresh, evidence-backed, independently verified `CAN_ACCESS` relationship satisfies this condition; an inferred or merely observed edge does not.
- `AUTHENTICATES_TO` requires effective permission evidence.
- Inferred relationships never auto-confirm; contradictory evidence is appended to history and invalidates affected paths.

## 7. Candidate paths and feasibility

`AttackPathAnalysisService` performs bounded, deterministic, cycle-safe search from entry points to targets. Each candidate path has a deterministic ID, ordered node/edge sequence, conditions (`OBSERVED`, `INFERRED`, `UNKNOWN`, `CONFIRMED`, `CONTRADICTED`, `BLOCKED`, `STALE`), feasibility state (`FEASIBLE_FOR_VALIDATION`, `FEASIBLE_FOR_VERIFICATION`/`VERIFIED`, `PARTIALLY_SUPPORTED`, `UNSUPPORTED`, `BLOCKED`, `CONTRADICTED`), explainable blocked reasons, unknown conditions and missing-evidence opportunities. Budgets cap depth, visited state and candidate count; truncation is reported. Recalculation updates affected paths incrementally on relationship changes. Only authoritative path verification proof moves a path to `VERIFIED`, and only when feasibility is `FEASIBLE_FOR_VALIDATION`/`VERIFIED` and no required condition remains unresolved (STALE included). Rediscovery and unrelated recalculation preserve a verified path's proof and proof evidence refs while conditions remain supported; `blocked_conditions` and condition `created_at` timestamps are persisted.

## 8. Prioritization

Configurable weights (default `0.25*impact + 0.20*feasibility + 0.15*readiness + 0.15*confidence + 0.15*investigation_value - 0.10*cost`) produce explainable scores and three separate rankings: path priority, investigation value (uncertainty reduction and shared prerequisites) and execution readiness. Policy eligibility is a hard gate: ineligible paths are reported as ineligible and never ranked as executable. Policy-checker exceptions and unsupported/truthy non-decision results fail closed. STALE conditions count as unresolved work in investigation value. Rankings are reproducible for identical inputs.

## 9. Path-to-objective bridge and commander

`generate_for_paths` maps missing conditions to objective types, required capabilities, evidence requirements and completion contracts; deduplicates/suppresses duplicates by canonical missing-fact key (`path-condition:{type}:{fact}`); chains dependent conditions; links provenance back to paths/conditions; preserves failed objectives needing new evidence; and supersedes objectives on invalidated paths while preserving completed work. Evidence updates recalculate originating paths (feedback loop).

`InvestigationCommander` runs observe → analyze → prioritize → plan → delegate → supervise → verify → reassess. Reassessment is triggered by verification results, relationship changes, contradictions, stalls and policy changes. It records every decision (trigger, candidates, ranks/scores, selected/rejected, policy decisions, priority calculation, evidence refs, plan id), persists them, bounds replanning (`max_replans`), and recovers stalled/failed objectives within retry limits. Recovery counts are reconstructed from persisted supervision decisions, so limits survive restart; relationship-contradiction supersession consumes replan budget; verification receives the reassessment evidence context. Replanning never bypasses policy gates.

## 10. Runtime bridge and dispatch gates

`ObjectiveRuntime.execute_claim()` / `execute_ready()`:

1. Scheduler authorizes the claim (capability, dependency, lease, rate budget, policy, scope); every non-empty target ref, including canonical node/asset IDs (union with configured policy targets), is scope-checked. Frontier concurrency checks consider every capable agent, and unsupported policy-gate return values fail closed.
2. Runtime transitions to `RUNNING` and wraps the objective in a one-phase `WorkflowPlan` executed by `AdaptivePlanExecutor` via `AdaptiveObjectiveExecutor`.
3. Policy and scope are revalidated before execution, again inside the executor before each tool task, and again after execution before any evidence/status commit; a mid-execution policy denial records a failed attempt and `FAILED`, committing no evidence. Claim fencing (`heartbeat_objective`) runs before and after execution and again inside the commit transaction while holding the row lock; evidence and status commit atomically only with a live token. Stale takeover returns `claim_lost` and commits no evidence or state (an append-only attempt row may remain if takeover lands after the post-execution fence). A pre-execution policy denial on a reclaimed RUNNING objective records a failed attempt and FAILED; an ASSIGNED claim is released to READY.
4. Tool output is untrusted data. Extra keys such as `objective_patch`, `scope` or `new_targets` are ignored; tool output cannot change objective contracts, policy, scope, plans, graph nodes or edges. Tool-supplied verification provenance is ignored; only the injected trusted verification authority can mark evidence verified.
5. Attempt and evidence are persisted append-only. Tool success alone never completes an objective: generated contracts require verified evidence and the completion contract is pre-evaluated; missing/unverified/wrong evidence leaves `AWAITING_VERIFICATION`, and the commander's verification step fails it and triggers a bounded replan. Authoritative verification allows `COMPLETED`.
6. Controlled failures record a failed attempt; supervisor recovery makes the objective `READY` again and a new attempt succeeds while old attempts remain.
7. Persistence errors return `persistence_error`; the objective is not marked `COMPLETED`.

Historical and graph intelligence are advisory inputs with explicit "advisory only / never authorizes execution" notices; only the injected authoritative policy/scope gates authorize dispatch.

## 11. Lab and benchmark

`lab.py` builds a deterministic topology with two viable routes (one with a blocked dependent prerequisite), a misleading inferred edge, a later contradicted edge, a boundary-guarded denied route (sensitive resource), an initially unknown permission, concurrent independent objectives, a controlled transient agent failure and evidence-driven supersession/replanning. The commander selects all next objectives without operator prescriptions.

`benchmark.py` runs the real lab configuration and a deterministic simulation of legacy flat planning in the same synthetic world (sequential probes, no dedup/DAG/feasibility/verification). The baseline is a controlled simulation, not production Argus. Full methodology and results are in `docs/benchmarks/autonomous-investigation-intelligence-benchmark.md`.

## 12. Known limits

- Live PostgreSQL execution of migration 065/parity is not verified in this environment: no `DATABASE_URL` and no `pgserver`. The PG parity test is skipped; SQLite execution and static schema parity pass.
- Lab executor, policy gate and scope callback are synthetic and explicitly authorized for the lab; production wiring to real tools would inject production `evaluate_execution_gate` / `authorize_target` callbacks through the same interfaces.
- The benchmark baseline is a simulated legacy policy; results describe the controlled lab only.
