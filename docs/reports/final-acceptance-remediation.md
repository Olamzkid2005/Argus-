# Final acceptance report — remediation review findings and Master CI

Date: 2026-12-29
Repository: `Olamzkid2005/Argus` (local branch `master`, base commit `e9a23774`)
Scope: close the six findings from the review of the merged remediation
programme (PR #113) and make the master CI workflow green.

## 1. Findings and resolution

| # | Review finding | Resolution | Files / evidence |
| --- | --- | --- | --- |
| 1 | Milestone 8 observability/history absent; prompt version/fingerprint/skills written but never read | Added read-only history reader, `/history` TUI command, `argus-history` agent tool, capability snapshot persistence, repair activity/verdicts, Python `execution-history` bridge, redacted export; added AC8 report and tests | `src/argus/observability/history.ts`, `src/argus/commands/history.ts`, `src/tool/argus-history.ts`, `src/session/prompt.ts`, `argus-workers/tools/investigation_supervision.py`, `test/argus/unit/history.test.ts`, `tests/test_m8_execution_history.py`, `docs/milestones/milestone-8-observability.md` |
| 2 | Autonomous repair not wired into TUI runtime; model lookup ignored project config; results/notices unused; env docs missing | TUI worker now calls `installProductionRepairRunner()`; repair model resolves env → cwd/project/repo `.opencode` config → user config; repair start/verified/failed notices emitted; outcomes and approval persisted; `/repairs` lists/details/approves/rejects without merging; `argus-repair` exposes failure reporting/status; env documented | `src/cli/cmd/tui/worker.ts`, `src/argus/repair/production-runner.ts`, `src/argus/repair/autonomous.ts`, `src/argus/repair/workflow.ts`, `src/tool/argus-repair.ts`, `.env.example`, `argus-workers/.env.example`, `argus.config.yaml`, `start-argus.sh`, `test/argus/unit/repair-wiring.test.ts` |
| 3 | Authority Coordinator not default in clean checkout; build contract mismatch | Argus mode (`ARGUS_MODE=1`) now defaults to `authority-coordinator` in Agent layer and TUI local context; build role has explicit `task: allow` matching runtime | `src/agent/agent.ts`, `src/cli/cmd/tui/context/local.tsx`, `test/agent/agent.test.ts` |
| 4 | `/blitz` and scan route did not bind session engagement | `/blitz` now uses the assessment interception path that creates a session and binds the engagement; command handlers pass binding context; scan retry binds the owning session with the correct source | `src/cli/cmd/tui/component/prompt/index.tsx`, `src/argus/tui-commands.ts`, `src/argus/tui/routes/scan.tsx`, `test/argus/unit/tui-commands-blitz.test.ts` |
| 5 | No agent-facing failure-report tool/full contract | Added `argus-repair` tool with `report`/`status`; complete failure report carries ID, engagement/session/task IDs, agent/tool/component, error type/message, input/output, reproduction steps, expected/actual, logs, source location, blocking flag; secrets redacted; security roles and prompt contracts updated | `src/argus/self-maintenance/{types,index,coordinator}.ts`, `src/tool/argus-repair.ts`, `src/argus/capabilities/catalog.ts`, `src/argus/agents/security-roles.ts`, `src/argus/prompt/{contract,freeform}.ts`, `src/tool/registry.ts`, `test/argus/unit/repair-wiring.test.ts` |
| 6 | Acceptance evidence/docs incomplete; PostgreSQL 079 unverified; stale review statuses | Added M8 report and this final report; updated M1–M7 docs with final integration/merge status while keeping historical review evidence; CI PostgreSQL job now verifies `freeflow_tasks` table and all three migration-079 indexes | `docs/milestones/*`, `.github/workflows/lint.yml` |
| CI | Master CI would fail because the committed `argus.config.yaml` changed scope to `allowlist` with arena targets, while existing unit/integration tests expect the committed safe default (`warn`, empty allowlist) and use `example.com` test targets; doctor role-surface expectations and Zword tests were also stale | Restored committed `argus.config.yaml` to `mode: warn` with `allowed_targets: []`; updated doctor expectations for `argus-history`/`argus-repair`/`skill`; updated Zword tests to pass a validated `ENG-*-*` engagement binding | `argus.config.yaml`, `test/argus/unit/commands/doctor.test.ts`, `test/argus/unit/tool/zword-native-propagation.test.ts`, `test/argus/unit/shared/scope-resolution.test.ts` |
| Review hardening | Final self-review found and fixed history/repair boundary and evidence gaps | `argus-history` exports are confined to `ARGUS data dir/history/` and reads are engagement-scoped; bridge errors are surfaced instead of treated as success; `argus-repair` status is engagement-scoped with redacted output and truthful `started`; coordinator and production repair do not double-dispatch or overwrite the original `failureId`; verified/outcome records preserve verifier evidence and redact text; only verified repairs can be approved/rejected; `sessionId` evidence survives redaction; assessment/scan retry refuse to run unbound when session creation or owner lookup fails; Python history read paths open stores read-only and never create schema | `src/argus/observability/history.ts`, `src/tool/{argus-history,argus-repair}.ts`, `src/argus/repair/autonomous.ts`, `src/argus/self-maintenance/{coordinator,index,types}.ts`, `src/argus/tui-commands.ts`, `src/cli/cmd/tui/component/prompt/index.tsx`, `src/argus/tui/routes/scan.tsx`, `argus-workers/supervision/{store,progress,capabilities,discoveries,freeflow_tasks}.py`, `argus-workers/agent/collaboration/store.py`, `argus-workers/tools/investigation_supervision.py` |
| CI tests | Two hosted failures were stale SPEC tests that still expected cross-engagement lineage or recall from engagement A into engagement B, plus stale test inventory; local `evidence-restart` also hit the 30s test limit under parallel load | Updated the two tests to the documented engagement-scoped SPEC boundary (B keeps its own SPEC seed while Incremental Intelligence remains the cross-engagement path); regenerated `docs/testing/test-inventory.md`; added explicit 120s timeout to `evidence-restart` matching its child-process budget | `argus-workers/tests/test_incremental_intelligence_e2e.py`, `argus-workers/tests/test_offensive_investigation_strategy_engine.py`, `docs/testing/test-inventory.md`, `Argus-Tui/packages/opencode/test/argus/integration/evidence-restart.test.ts` |

## 2. Tests executed

Commands were run in the local working tree on 2026-12-29.

### Focused checks

- `cd Argus-Tui/packages/opencode && bun run typecheck` — **PASS** (exit 0).
- `cd Argus-Tui && bun lint` — **PASS** (oxlint: 0 errors, 6164 warnings).
- `bun test test/argus/unit/history.test.ts test/argus/unit/repair-wiring.test.ts test/argus/unit/tui-commands-blitz.test.ts test/agent/agent.test.ts` — **PASS** (61 pass, 0 fail).
- Updated history/repair tests cover export-path confinement, failure-id preservation, verifier evidence mapping, redaction, and approval only for verified records.
- `cd argus-workers && ruff check . --output-format=concise` — **PASS**.
- `python -m pytest tests/test_m8_execution_history.py tests/test_work_discoveries.py -q` — **PASS** (11 pass).
- `python -m pytest tests/test_incremental_intelligence_e2e.py::test_a_to_b_to_c_learning_cycle tests/test_offensive_investigation_strategy_engine.py::test_09_spec_and_incremental_intelligence_influence_strategy tests/test_test_tooling.py::test_published_inventory_is_current -q` — **PASS** (3 pass).
- `python ../scripts/livefire/validate-scope-threading.py` — **PASS** (3 passed, 0 failed).
- Tool generation/alignment checks (`generate_tool_defs.py --check`, `generate_argus_tools_ts.py --check`, `validate_tool_alignment.py --check`, `generate_llms_txt.py --check`) — **PASS**.
- `argus-workers/tests/test_fixture_e2e_smoke.py -m smoke` — **PASS** (20 pass).
- Fixture full matrix (`test_fixture_comprehensive.py`, `test_fixture_pipeline.py`, `test_fixture_e2e_smoke.py -m "full or smoke"`) — **PASS** (71 pass, 13 deselected).
- `bun test --timeout 30000` in `packages/llm`, `packages/effect-drizzle-sqlite`, `packages/http-recorder` — **PASS** (233 pass/28 skip, 7 pass, 20 pass).

### Acceptance suites

- Coordination acceptance C1 (`tests/test_coordination_*.py`) — **PASS** (199 pass).
- Coordination PostgreSQL C2 (`tests/test_coordination_postgres.py`) — **PASS** (10 pass).
- Coordination C5–C8 (`test_graph_claims.py`, `test_sqlite_backend.py`, `test_migration*.py`, `test_test_grouping.py`, `test_incremental_intelligence_persistence.py`, `test_spec_verification_provenance.py`, `test_spec_tenant_isolation.py`, `test_llms_txt.py`, `test_cli_compliance.py`, `test_cli.py`, `test_control_plane.py`, `test_todo_stage_gate.py`, `test_coordination_simulation.py`) — **PASS** (283 pass, 32 skipped; PostgreSQL-gated tests skipped locally because `DATABASE_URL` was unreachable in that isolated run).
- Progress governor and M7/M8 acceptance (`test_progress_governor_acceptance.py`, `test_progress_governor_benchmark.py`, `test_m7_adaptive_freeflow.py`, `test_m8_execution_history.py`) — **PASS** (10 pass).

### Full local suites

- CI-equivalent `argus-unit` (all `test/argus/unit`, `test/argus/regression`, smoke, non-browser integration, e2e, self-maintenance, task-supervision) — **2925 pass, 2 skip, 1 timeout** in `test/argus/integration/evidence-restart.test.ts` while the Python full suite was also running. The test has a 120-second child-process budget but inherited the 30-second test limit; it was given an explicit 120-second timeout and then **passed alone** (1 pass, 21.98s).
- Python lint-job equivalent (`pytest tests/ -m "not requires_db and not requires_redis and not e2e and not docker"`) — **11,257 passed, 271 skipped, 190 deselected, 14 xfailed, 7 failed** under parallel CPU load. Rerun of the 7 failures: 5 timing-sensitive tests passed together in 7-run isolation; `test_full_agent_scan_calls_llm_selected_tools` passed alone; the PostgreSQL parity test skipped alone because no reachable DSN was present, whereas the full run had inherited a local `.env` database with an existing `obj-pg` row. These failures were not reproduced outside the piped/local-environment run.
- Hosted CI on the pushed commit is the final authority for the PostgreSQL-only jobs, the separate Python full-suite workflow (Redis/E2E), and a fresh clean-run confirmation.

## 3. Live runtime check

**Final live runtime check 8: NOT RUN in this environment.** The full normal
TUI + real provider flow (free-flow engagement, Recon/Attacker hierarchy,
shared discovery, verification, controlled internal failure, repair +
independent Verifier verdict, SPEC outcome/replan, completion, TUI history,
restart and history recheck) was not executed here because this environment
does not provide an interactive TUI/model session. The unit and bridge tests
exercise the real data paths, but they are not a substitute for the required
live check. Run it in an isolated engagement before treating the live
acceptance as complete.

## 4. CI status and local limitations

- Local focused checks, acceptance suites, fixture checks and typecheck/lint
  passed. Full local JS/Python runs found only contention/environment-sensitive
  failures; each failed test passed or skipped when rerun alone as described
  in §2. The one JS timeout was fixed with an explicit test timeout and the
  file passed alone.
- **PostgreSQL migration 079 was not executed locally against a dedicated
  PostgreSQL server**: the isolated C2 coordination tests passed, but the
  graph-repository CI job's migration application and index assertions still
  need hosted CI confirmation. That job applies every migration and fails if
  `freeflow_tasks` or any of its three indexes (`idx_freeflow_tasks_dedupe`,
  `idx_freeflow_tasks_engagement`, `idx_freeflow_tasks_session`) is missing.
- The hosted CI run on the pushed commit runs the full JS unit command, the
  lint workflow Python non-DB suite with PostgreSQL service jobs, and the
  separate Python full-suite workflow with Redis and E2E enabled. Check the
  commit's Actions status for final hosted confirmation.
- The hosted `unit (linux)` command reached the old 900-second command timeout
  during `capabilities.test.ts`, so the workflow command timeout was raised to
  3000 seconds and the job timeout to 60 minutes; the suite is allowed to
  finish instead of being killed mid-test. Its remaining failure was a
  test-only assertion that required `nmap` to be executable on a runner without
  the binary; the test now accepts the correct `unavailable` state while still
  requiring `nmap` to be allowed by policy.

## 5. Remaining limitations

1. Final live TUI/model check 8 was not run here.
2. Fresh independent Verifier review of the final integration was not run here.
3. Migration 079 PostgreSQL execution and the hosted Redis/E2E/PostgreSQL
   jobs are confirmed by hosted CI, not by a local PostgreSQL service.

## 6. Final verdict

**IMPLEMENTATION COMPLETE; MERGED PROGRAMME PLUS FINAL INTEGRATION CHANGES
PUSHED FOR FINAL CI — ACCEPTED WITH EXPLICIT LIMITATIONS.** All six review
findings have code and test coverage, and the final self-review hardening fixes
are included. Local typecheck, lint, focused unit tests, acceptance suites,
Python tests, ruff, fixture checks and smoke checks are recorded above. The
required final live runtime check, fresh independent review, and hosted
PostgreSQL/Redis/E2E confirmation remain as stated above.
