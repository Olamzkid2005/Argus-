# Autonomous Investigation Intelligence — Repository Audit (Stage 0)

**Date:** 2026-12-22
**Branch:** `feat/autonomous-investigation-planning-attack-path-intelligence`
**Worktree:** `.worktrees/autonomous-investigation-planning-attack-path-intelligence`
**Base SHA:** `deb7fa31f6404aabfc1d7e345826e5f274ef3499` (`origin/master`, "docs: archive Ferrymoor run 08 with all 4 flags and logs")
**Audit scope:** existing investigation planning, execution, graph, attack-path, policy, evidence and persistence components.

## 1. Isolation report

| Check | Result |
|---|---|
| Current branch in main checkout | `master` at `deb7fa31` |
| `origin/master` | `deb7fa31f6404aabfc1d7e345826e5f274ef3499` (matches local `master`) |
| Existing worktrees | 60+ existing worktrees (none named for this programme) |
| Target worktree before start | absent |
| Target branch before start | absent |
| Uncommitted work in main checkout | 3 modified files, left untouched: `Argus-Tui/packages/opencode/src/tool/argus-intelligence.ts`, `Argus-Tui/packages/opencode/test/argus/unit/argus-intelligence.test.ts`, `argus-workers/tools/run_intel_brief.py` |
| New branch | `feat/autonomous-investigation-planning-attack-path-intelligence` |
| New worktree | `.worktrees/autonomous-investigation-planning-attack-path-intelligence` (clean, detached from the main checkout) |

`master` was not modified, no uncommitted file was overwritten, and no other branch or worktree was reused.

## 2. Baseline architecture (as found)

Argus already has the following foundations:

1. **Canonical asset + exploration graph** (`database/graph_repository.py`, `database/dispatcher_graph.py`, migrations 033/035/036/037). One dispatcher owns writes (`graph_ownership.py`, enforced by `scripts/check_graph_import_boundary.py`). It stores `graph_assets`, `graph_nodes` (goal/intent/fact/finding/hint), `graph_anchors`, `graph_node_edges`, `graph_anchor_scopes`, `planner_frontier`, `planner_todos`, `graph_outbox`.
2. **Todo-driven stage plans** (migration 061; `orchestrator_pkg/todo_orchestration/`). `stage_plans` is a versioned plan store per engagement/stage/phase; `planner_todos` carries item contracts, dependencies (`planner_todo_dependencies`), evidence refs, supersession pointers and claim lease/fencing columns; `stage_gate_events` is the audit trail.
3. **Adaptive workflow planner/executor** (`orchestrator_pkg/planning/adaptive_planner.py`, `adaptive_executor.py`). `AdaptiveWorkflowPlanner` builds advisory `WorkflowPlan`/`TestingPhase`/`ToolTask` from recon signals; `AdaptivePlanExecutor` executes tasks with per-task scope + policy checks, budgets, fencing hook, evidence recorder, follow-up replanning and an optional todo stage gate.
4. **Graph exploration planner** (`orchestrator_pkg/planning/exploration_planner.py`, `tasks/graph_planner.py`). Proposal-only `ExplorationPlanner` returns typed `IntentProposal`s. The dispatcher validates, suppresses duplicates, records turns and enforces a hard floor when an unmet goal has no scheduled work. Recon todos are claimed with lease/fencing (`claim_recon_todo`).
5. **Goal proof** (`database/graph_goals.py`, `orchestrator_pkg/persistence/goal_proof.py`). Goals are concluded only from verifier-proven findings with provenance; a goal is never concluded by a mere tool success.
6. **SPEC + dual-graph activation** (`orchestrator_pkg/planning/spec_graph_activation.py`). `SpecActivation` turns evidence-backed SPEC objectives into `WorkflowPlan` phases with `objective_id`; `DualGraphActivator` links canonical assets, investigation nodes, hypotheses, findings and evidence relations. Relationships already carry evidence refs and stale/missing-evidence checks exist.
7. **Verification-triggered replanning** (`orchestrator_pkg/planning/verification_replanning.py`). Maps confirmed/failed/contradictory/inconclusive verification outcomes to bounded alternative phase plans; revised plans still run through `AdaptivePlanExecutor` policy/scope checks; `VerificationEvent`/`ReplanDecision` are auditable.
8. **Application behaviour model** (`security_verification/application_model.py`). Per-engagement JSON model of actors, resources, operations and dependencies with provenance and validation state; inferred relationships are kept distinct from confirmed ones.
9. **Attack-path generator** (`attack_graph.py`, `attack_graph_db.py`, `tools/attack_path_generator.py`, `tools/attack_paths/`). Builds a node/edge graph from findings, finds paths from entry points to crown jewels, scores risk, renders text/Mermaid and persists full-replace snapshots to `attack_paths` (PostgreSQL only; local mode keeps them in memory).
10. **Policy and scope authority** (`runtime/engagement_policy.py`, `tools/scope_validator.py`). `authorize_target` is the one scope gate; `resolve_engagement_policy` + `evaluate_execution_gate` resolve fail-closed policy; `AdaptivePlanExecutor` and `AEEManager`/`ToolRunner` use the same gate.
11. **Evidence and verification** (`migrations/048_verification_contracts.sql`, `database/repositories/finding_repository.py`, `security_coverage/evidence.py`). Findings carry immutable evidence/provenance; `verification_results` stores contract/verifier-attributed verification attempts; artifacts live on disk under the engagement evidence directory.
12. **Persistence** (`database/connection.py`, `database/migrations/runner.py`, `database/sqlite_backend.py`). PostgreSQL uses a pooled connection manager and a filename-sorted SQL/Python migration runner tracked in `_migrations`. Local mode uses SQLite (`~/.argus/assessments.db`) via `sqlite_backend.py`, which bootstraps its own tables (it does not run the Postgres migration runner). Migrations 064 uses portable `TEXT` columns for local-mode-compatible tables.

## 3. Existing graph schemas relevant to this programme

| Table | Owner | Purpose | Gap for this programme |
|---|---|---|---|
| `graph_assets` | Infrastructure/asset graph | Canonical asset identity (`canonical_key`, `asset_type`, metadata) | No typed node role (identity/resource/boundary), no typed edge provenance |
| `graph_nodes` | Investigation graph | Engagement-scoped goal/intent/fact/finding/hint nodes | No objective contract/execution state |
| `graph_node_edges` | Investigation graph | Untyped (`edge_type`) node-to-node edges | No relationship state/provenance/freshness/contradiction store |
| `graph_anchors` / `graph_anchor_scopes` | Both graphs | Node↔asset links with coverage state | Reusable for target refs; not an objective contract |
| `planner_todos` / `planner_todo_dependencies` | Execution planning | Recon/stage todo contracts, deps, claim leases | Todo-level, not objective DAG; PostgreSQL-only claim SQL |
| `stage_plans` | Execution planning | Immutable committed plan revisions per stage/phase | Stage-plan scoped; no objective-level plan revision diff or dependency DAG |
| `attack_paths` | Legacy attack graph | Persisted full-replace path snapshots (JSONB) | No candidate path identity, conditions, feasibility state, provenance or objective links; Postgres-only |
| `verification_results` | Verification | Contract/verifier-attributed verification attempts | No link to an objective or attempt; must remain the only verification evidence store |
| `_migrations` | Migration runner | Applied migration filenames/status | Postgres only; SQLite bootstraps tables in code |

## 4. Existing planner, scheduler and recovery behavior

- `AdaptiveWorkflowPlanner.build_plan` activates phases from recon signals; `_order_phases` runs Kahn topological sort but silently appends cycles at the end instead of rejecting them. `AdaptivePlanExecutor.validate_plan` rejects missing dependency names and cycles before execution.
- `AdaptivePlanExecutor.run` executes phases in order, recomputes task order by priority/dependencies, checks scope + policy immediately before each task, records outcomes/evidence, calls `fencing_check` before running and before recording, and enforces task/time/token budgets. It is sequential inside one plan.
- `planner_todos` claims use database-clock leases and generated UUID fencing tokens (`graph_claims.py`); stale workers fail via `GraphClaimLostError`. There is no objective-level claim protocol.
- `ExplorationPlanner` returns at most 5 proposals; application duplicate suppression uses open intents, scheduled gap keys and existing scheduled work.
- Recovery exists in worker supervisor code and `fencing_check` hooks, but there is no objective attempt history or replacement assignment logic for investigation objectives.
- Stagnation detection exists as advisory progress fingerprints in the TypeScript agent runtime (`progress-aware-governor`); there is no durable, evidence-aware stagnation state machine for the investigation DAG.

## 5. Existing attack-path capabilities and limits

What exists:
- `AttackGraph` nodes/edges represent findings and endpoints, with `RelationshipType` (`causes`, `amplifies`, `enables`, `depends_on`, `mitigates`, `independent`) and chain templates.
- `tools/attack_path_generator.py` builds an asset graph from findings, finds BFS paths from entry types to crown-jewel types, ranks by severity/length, renders text/Mermaid and generates narratives.
- `AttackGraphRepository` persists/loads snapshots in `attack_paths` with engagement scoping; local mode skips persistence.

What is missing:
- Typed infrastructure entities (`ASSET`, `SERVICE`, `IDENTITY`, `APPLICATION`, `ENDPOINT`, `RESOURCE`, `SECURITY_BOUNDARY`, `ENTRY_POINT`, `OBJECTIVE`).
- Typed directed relationships (`EXPOSES`, `HOSTS`, `RUNS_ON`, `CONNECTS_TO`, `AUTHENTICATES_TO`, `TRUSTS`, `RUNS_AS`, `HAS_PERMISSION`, `CAN_ACCESS`, `DEPENDS_ON`, `CONTAINS`, `CONTROLS`, `MEMBER_OF`, `REACHABLE_FROM`) with explicit non-equivalence (`CONNECTS_TO ≠ CAN_ACCESS`, etc.).
- Relationship provenance, verification state, freshness, contradiction/invalidation history and idempotent duplicate handling.
- Candidate path identity, required/confirmed/unknown/contradicted conditions, feasibility states, explainable blocked reasons, bounded traversal budgets, incremental recomputation and truncation reporting.
- Separate impact/feasibility/confidence/investigation-value/cost scoring and the three commander rankings (path priority, investigation value, execution readiness).

## 6. Policy, verification and evidence boundaries found

- **Authorization authority:** `tools/scope_validator.authorize_target` plus `runtime/engagement_policy.evaluate_execution_gate`/`resolve_engagement_policy`. No second authorization mechanism may be added.
- **Verification authority:** `verification_results` rows with contract + verifier provenance (`database/verification_provenance.py`); `prove_goal_from_findings` requires verifier provenance. New code must consume verification records, not invent a new verification store.
- **Evidence repository:** findings/evidence rows, `verification_results`, and on-disk engagement evidence artifacts. New objective evidence must link to these existing references (`objective_evidence` link table, not a second evidence repository).
- **Untrusted data:** `database/graph_repository.sanitize_untrusted_text` and `control_plane/intelligence_submission.py` show the existing pattern for treating tool/graph text as data. New path/objective generation must treat tool output and historical intelligence as untrusted planning hints only.
- **Tenant isolation:** graph repository resolves tenant/scope from engagement records (`DispatcherGraph._resolve_tenant`); new tables must scope every read/write by `engagement_id` and validate engagement ownership.

## 7. Existing migrations (relevant subset)

- 029 `attack_paths`; 033 graph tables; 035 graph tenant boundary; 036 planner event loop; 037 graph production loop; 040 control plane; 047 shared intelligence; 048 verification contracts; 049 coverage objective states; 055 SPEC experiences; 059 incremental intelligence; 061 stage plans/dependencies/gate events; 063 investigation progress; 064 investigation integrity gaps (portable `TEXT` columns).
- Migration runner: `database/migrations/runner.py` applies `.sql`/`.py` in filename order inside a transaction, tracked in `_migrations`; PostgreSQL only. SQLite local mode uses `sqlite_backend._ensure_tables` — new local tables must be created there or by the new repository.

## 8. Implementation inventory and classification

| Capability | File / class | Classification | Runtime caller | Persistence | Existing tests | Missing behavior / required modification | Acceptance evidence |
|---|---|---|---|---|---|---|---|
| Adaptive plan generation | `orchestrator_pkg/planning/adaptive_planner.py` (`AdaptiveWorkflowPlanner`, `WorkflowPlan`, `TestingPhase`, `ToolTask`) | `EXISTS_AND_VERIFIED` | `orchestrator_pkg/orchestrator.py`, `tools/run_intel_brief.py` | In-memory plan; no objective persistence | `tests/test_adaptive_planner_execution.py` | Reuse unchanged; map objectives to phases/tasks in bridge | Existing tests + bridge tests |
| Adaptive plan execution | `orchestrator_pkg/planning/adaptive_executor.py` (`AdaptivePlanExecutor`) | `EXISTS_AND_VERIFIED` | `orchestrator.py`, `verification_replanning.py` | `AdaptiveExecutionResult` in memory; evidence via recorder | `tests/test_adaptive_planner_execution.py`, `tests/test_verification_replanning.py` | Reuse policy/scope checks and fencing hook; add objective bridge | Runtime integration tests |
| Verification replanning | `orchestrator_pkg/planning/verification_replanning.py` (`VerificationReplanController`) | `EXISTS_AND_VERIFIED` | orchestrator verification path | Event/decision in memory | `tests/test_verification_replanning.py` | Reuse classification vocabulary; commander consumes verification outcomes | Commander tests |
| Exploration planner | `exploration_planner.py` (`ExplorationPlanner`) | `EXISTS_AND_VERIFIED` | `tasks/graph_planner.py` | Graph overview via dispatcher | `tests/test_graph_planner.py` (skips without DB) | Reuse overview data as observation input; extend not replace | Commander integration tests |
| Graph claim leases/fencing | `database/graph_claims.py`, `graph_repository.py` (`claim_recon_todo`) | `EXISTS_AND_VERIFIED` | `tasks/graph_planner.py` | `planner_todos` / `graph_nodes` (Postgres) | `tests/test_graph_claims.py`, `test_graph_repository.py` | Mirror lease/fencing semantics for objectives with SQLite + Postgres; do not add a competing todo claim protocol | Fencing and stale-worker tests |
| Goal proof | `persistence/goal_proof.py`, `graph_repository.prove_goal_from_findings` | `EXISTS_AND_VERIFIED` | finding save path | `graph_nodes` goals | `tests/test_graph_repository.py`, integrity tests | Attribute objective completion to goal refs; never weaken provenance | Objective/goal integration test |
| SPEC activation / coverage | `spec_graph_activation.py` (`SpecActivation`, `SpecEvidenceTracker`, `DualGraphActivator`) | `EXISTS_BUT_NOT_INTEGRATED` (with objective DAG) | orchestrator planner | Coverage/findings/verification stores; dual graph | `tests/test_spec_activation*.py` etc. | Consume SPEC objectives as objective proposals; retain coverage authority | Bridge/commander tests |
| Application model | `security_verification/application_model.py` (`ApplicationModel`) | `EXISTS_AND_VERIFIED` | orchestrator/planner summary | JSON file per engagement | `tests/test_progress_and_app_model.py` etc. | Import relationships as OBSERVED/INFERRED typed edges; do not replace the model | Graph/lab integration tests |
| Legacy attack-path generator | `attack_graph.py`, `tools/attack_paths/*`, `tools/attack_path_generator.py` | `EXISTS_BUT_INCOMPLETE` | orchestrator tool call | In-memory; `attack_paths` snapshot | `tests/test_attack_graph*.py`, `test_path_*.py`, `test_asset_graph_builder.py` | Preserve existing tool; add typed relationship graph, feasibility and ranking in new service using canonical asset IDs | New graph/path tests + existing tests |
| Attack-path persistence | `attack_graph_db.py` (`AttackGraphRepository`) | `EXISTS_BUT_INCOMPLETE` | `intelligence_engine.py`, `llm_batch_service.py` | `attack_paths` (Postgres, full replace) | `tests/test_attack_graph_db.py` | Keep legacy table; add candidate path tables with conditions/provenance/feasibility, SQLite + Postgres | Persistence tests |
| Objective contracts + lifecycle | — | `MISSING` | — | — | — | New package `investigation_intelligence/contracts.py`, migration 065 + SQLite schema | Unit + restart tests |
| Dependency-aware DAG planner/scheduler | — | `MISSING` | — | — | — | New DAG validator, plan revisions, scheduler with concurrency/budget/policy gates | DAG tests |
| Typed relationship graph + lifecycle | partial in `DualGraphActivator`, application model | `MISSING` (authoritative typed store) | — | — | — | New typed relationship model + persistence; evidence-backed states; no automatic confirmation | GRAPH tests |
| Path discovery/feasibility/missing evidence | partial BFS in `tools/attack_paths/path_finder.py` | `EXISTS_BUT_INCOMPLETE` for infrastructure paths | `attack_path_generator` only | — | `test_path_finder.py` | New bounded typed traversal + feasibility + missing-evidence analysis | PATH tests |
| Prioritization + three rankings | — | `MISSING` | — | — | — | New explainable prioritization service with policy hard gate | PRIORITY tests |
| Path-to-objective generation | — | `MISSING` | — | — | — | New proposal generator with duplicate suppression and traceability | BRIDGE tests |
| Commander/replanning/audit | partial (`VerificationReplanController`) | `MISSING` (integrated commander) | — | — | — | New commander decision cycle, triggers, decision audit, stagnation detection | CMD / security tests |
| Durable investigation events | `graph_outbox` exists for graph only | `MISSING` (investigation event contract) | — | — | — | New `investigation_events` transactional outbox with idempotency keys | PERSIST tests |
| Local SQLite persistence for new state | `sqlite_backend.py` covers core repos only | `MISSING` | — | SQLite schema bootstrap | — | New repository creates the new tables on SQLite and supports Postgres via migration 065 | SQLite + optional PG parity tests |
| Multi-path lab + effectiveness benchmark | — | `MISSING` | — | — | — | Deterministic lab fixture, end-to-end scenario, baseline-vs-new benchmark script | Lab tests + benchmark report |

## 9. Duplicate implementation risks and how they are avoided

1. **Second graph:** the new relationship graph is a typed planning/intelligence layer. Nodes reference canonical `graph_assets` IDs/canonical keys; it does not replace `graph_assets` or `graph_nodes`. Persisted typed relationships are a distinct structure because existing graph edges have no relationship type/provenance/state/freshness contract.
2. **Second evidence repository:** `objective_evidence` stores links and provenance metadata only; immutable evidence and artifacts remain in the existing findings/evidence and verification stores. Evidence records use existing evidence reference IDs and content digests.
3. **Second authorization mechanism:** the scheduler and bridge accept an injected `policy_gate`/`scope_check`; default implementation calls the existing `evaluate_execution_gate` and `authorize_target`. Policy eligibility is a hard gate, never a score component.
4. **Second job-claim protocol:** objective claims use the same concepts as `graph_claims.py` (token generated at claim time, lease expiry, live-token predicate, heartbeat, stale-write refusal). They are stored on objective/attempt rows because objectives are a different entity; there is no competing todo claim path.
5. **Second verification authority:** completion evaluation reads verification records/evidence references supplied to it; only an authoritative verification record with verifier provenance can satisfy `verification_record_exists` / `finding_independently_verified`. The commander never verifies by tool exit code.
6. **Overwriting historical work:** plan revisions and attempts are append-only; repository offers no update/delete for attempts; superseded/completed objectives are preserved.

## 10. Minimal-change implementation strategy

1. Add `argus-workers/investigation_intelligence/` with pure contracts, relationship graph, path feasibility, prioritization, objective generation, commander and runtime bridge.
2. Add `argus-workers/database/investigation_repository.py` with one SQLite/PostgreSQL implementation and `database/migrations/065_investigation_intelligence.sql` for PostgreSQL; bootstrap identical tables on SQLite.
3. Reuse `AdaptiveWorkflowPlanner`/`AdaptivePlanExecutor`, existing policy/scope gates, `verify` contracts, canonical asset IDs and the application model. No existing planner, executor, graph repository or attack-path tool is replaced.
4. Extend existing attack-path tooling only by adding a new typed service; legacy `AttackGraph`/`attack_paths` remain intact.
5. Add focused tests for every acceptance ID, a deterministic lab and a reproducible baseline-vs-new benchmark.

**Stage 0 gate:** PASS. Existing implementations to extend are identified, boundaries are preserved, and no duplicate storage, evidence, authorization or claim mechanism is introduced.
