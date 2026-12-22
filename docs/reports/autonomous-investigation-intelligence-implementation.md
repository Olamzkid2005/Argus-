# Autonomous Investigation Intelligence — Implementation Report

**Date:** 2026-12-22
**Branch:** `feat/autonomous-investigation-planning-attack-path-intelligence`
**Worktree:** `.worktrees/autonomous-investigation-planning-attack-path-intelligence`
**Base:** `deb7fa31` (`origin/master`). No merge or push was performed. Main checkout and its 3 pre-existing modified files were left untouched.

## 1. Stage and commit summary

| Stage | Commit | Delivered |
|---|---|---|
| 0 — Audit | `6f86e593` | `docs/architecture/autonomous-investigation-intelligence-audit.md`: isolation, baseline architecture, inventories, boundaries, duplicate-risk avoidance |
| 1 — Objectives | `d15f40f6` | `contracts.py`, `events.py`, `objective_service.py`, `database/investigation_repository.py`, migration `065_investigation_intelligence.sql`, SQLite bootstrap, `tests/test_investigation_objectives.py` |
| 2 — DAG and scheduler | `075c17ee` | `plan_service.py`, `scheduler.py`, plan DAG validation, claim leases/fencing, rate budgets, capability matching, policy/scope revalidation, `tests/test_investigation_dag.py` |
| 3 — Typed relationships | `cd32b088` | `relationship_graph.py` typed nodes/relationships, provenance, states, freshness, contradiction history, idempotent observations, tenant scoping; graph tests |
| 4 — Path feasibility | `b95ddbed` | `attack_paths.py` bounded cycle-safe search, deterministic IDs, conditions, feasibility states, blocked reasons, missing evidence, incremental recalculation, path verification; path tests |
| 5 — Prioritization | `9954dd7c` | `prioritization.py` configurable multi-factor scoring, policy hard gate, three separate rankings, reproducibility; priority tests |
| 6 — Bridge and commander | `12fac794` | `objective_generation.py`, `commander.py`, path→objective proposals, dependency chaining, duplicate suppression, invalidation supersession, evidence feedback loop, respawn/replan decisions, decision audit, explain chain; bridge and commander tests |
| 7 — Runtime bridge | `340e4066` | `runtime_bridge.py` (`AdaptiveObjectiveExecutor`, `ObjectiveRuntime`), scheduler `authorize_dispatch` and pre-dispatch denial audit; execution through existing `AdaptivePlanExecutor`, pre/post policy+scope+fencing checks, append-only attempts/evidence, verification-gated completion, concurrency; runtime/persistence/security tests |
| 8 — Multi-path lab | `67e60c17` | `lab.py` deterministic multi-path topology and autonomous end-to-end scenario; `confirmed_access_pairs` handling in `attack_paths.py`; 2 lab tests |
| 9 — Benchmark | `08ec5a68` | `benchmark.py`, `scripts/benchmark_investigation_intelligence.py`, `tests/test_investigation_benchmark.py`, `docs/benchmarks/autonomous-investigation-intelligence-benchmark.json`, benchmark report |
| 10 — Documentation | this commit | Architecture, implementation report, acceptance report, benchmark report |

## 2. Files added or changed (in worktree)

New package `argus-workers/investigation_intelligence/`:

- `__init__.py`, `contracts.py`, `events.py`, `objective_service.py`, `plan_service.py`, `scheduler.py`
- `relationship_graph.py`, `attack_paths.py`, `prioritization.py`, `objective_generation.py`, `commander.py`, `runtime_bridge.py`
- `lab.py`, `benchmark.py`

Other additions:

- `argus-workers/database/investigation_repository.py` (single SQLite + PostgreSQL repository; thread-safe SQLite, transactions, optimistic concurrency, append-only attempts, outbox events, tenant scoping)
- `argus-workers/database/migrations/065_investigation_intelligence.sql` (13 portable tables + indexes)
- `argus-workers/scripts/benchmark_investigation_intelligence.py`
- `argus-workers/tests/test_investigation_objectives.py`, `test_investigation_dag.py`, `test_investigation_graph_paths.py`, `test_investigation_prioritization.py`, `test_investigation_bridge.py`, `test_investigation_commander.py`, `test_investigation_runtime.py`, `test_investigation_lab.py`, `test_investigation_benchmark.py`
- `argus-workers/tests/grouping.py` updated with explicit groups for every new test module
- Docs: `docs/architecture/autonomous-investigation-intelligence.md`, `docs/reports/autonomous-investigation-intelligence-implementation.md`, `docs/reports/autonomous-investigation-intelligence-acceptance.md`, `docs/benchmarks/autonomous-investigation-intelligence-benchmark.md`, `docs/benchmarks/autonomous-investigation-intelligence-benchmark.json`

Existing files changed only by additive hooks: `argus-workers/tests/grouping.py`, `argus-workers/investigation_intelligence/attack_paths.py` (confirmed access pair check), `argus-workers/investigation_intelligence/scheduler.py` (public `authorize_dispatch` and frontier denial decision). Existing planner/executor, graph, attack-path tools, policy, verification and evidence code was not replaced.

## 3. Design decisions and behavior

1. **One repository, two backends.** `InvestigationRepository` owns all new tables. SQLite creates the same portable schema in code; PostgreSQL uses migration 065. Attempts have no update/delete API; plan revisions are append-only and CAS-guarded.
2. **Reuse existing execution authority.** `runtime_bridge.py` wraps a claimed objective into one `TestingPhase`/`ToolTask` and runs it through `AdaptivePlanExecutor`. The executor's own policy/scope/fencing checks remain active; the runtime adds pre-execution and pre/post-commit checks.
3. **Verification gate.** Completion contracts are evaluated from persisted evidence context. `verification_record_exists` and `finding_independently_verified` require verifier provenance; tool success with missing or wrong evidence leaves `AWAITING_VERIFICATION`, then commander `verify_awaiting` fails and replans.
4. **Resource access semantics.** A permission edge creates `resource_access_validation`. A fresh `CAN_ACCESS` edge satisfies `CONNECTS_TO` authorization when evidence-backed, while `HAS_PERMISSION` additionally requires independent validation via verified access context or a fresh `CONFIRMED` `CAN_ACCESS` edge with authoritative verification proof.
5. **Deduplication and invalidation.** Objectives are keyed by canonical missing-fact key. Contradictions trigger path recalculation; active objectives on contradicted paths are superseded with evidence refs; completed objectives stay preserved.
6. **Bounds.** Path search has depth/node/candidate budgets; commander replans are bounded by `max_replans`; retries/recovery and rate budgets are bounded; stagnation recovery records decisions.
7. **Untrusted data.** Executor outcomes are coerced into a fixed `ExecutionOutcome`; arbitrary fields (`objective_patch`, `scope`, `new_targets`, `plan_revision`) are ignored. Historical intelligence is passed only as advisory input with explicit notices.
8. **Fencing.** Heartbeats require the live claim token and live lease. A stale worker returning after takeover gets `claim_lost`; the runtime writes no attempt, evidence or status change.
9. **Events.** Plan/objective/attempt/evidence/decision actions emit idempotent events; processing is idempotent; queued events survive reopen.
10. **Lab and benchmark.** Lab world outcomes are deterministic by missing-fact key. Benchmark baseline is an explicit deterministic simulation of legacy flat planning, documented as not being production Argus behavior.

## 4. Verification actually run

Command (from worktree `argus-workers`, using the main checkout interpreter because this worktree has no `.venv`):

```bash
/Users/mac/Documents/Argus-/argus-workers/.venv/bin/python -m pytest \
  tests/test_investigation_*.py tests/test_test_grouping.py -q -p no:randomly --no-header
```

Result: **140 passed, 1 skipped** in ~30s.

- The single skipped test is `tests/test_investigation_objectives.py::Test...::test_obj10_postgres_parity_when_database_is_reachable` (no reachable PostgreSQL DSN / no `pgserver` in this environment). Live PostgreSQL execution of migration 065 remains **unverified**.
- Earlier in the run, Graph/Path + Bridge tests (29), runtime tests (12), lab tests (2) and benchmark tests (2) each passed after fixes.
- Benchmark script executed and wrote the committed JSON report.

## 5. Limitations and deviations

- PostgreSQL live migration/parity test skipped; static schema parity and SQLite-only execution verified.
- The lab uses an explicit synthetic policy gate, scope callback and tool runner; no real target was scanned, no real user/tenant database was exercised, and no production agent workflow was modified to call the new layer yet.
- Benchmark baseline is a simulated legacy flat planner in the same synthetic lab, not a measurement of the pre-change production system. Timing is logical (one second per tool call; parallel waves for independent claims), with actual wall time recorded separately (~1.09 s here).
- The repository does not contain an external programme plan document defining gates G0–G12; the acceptance report states the gate mapping used and cites concrete test evidence.
