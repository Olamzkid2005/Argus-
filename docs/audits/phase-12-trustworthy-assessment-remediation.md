# Phase 12 — Trustworthy Assessment Remediation

Date: 2026-12-14. Branch: `phase-12/trustworthy-assessment`.
Base: `master` at `c67024c5` (unchanged; all Phase 12 work is in the
separate worktree `.worktrees/phase-12-trustworthy-assessment`).

This report records what Phase 12 changed, what it proved with tests, and what
is still open. It does not rewrite the baseline audit in
`docs/audits/argus-validation-baseline/`.

## 1. Defects reproduced and status

| Defect | Status in Phase 12 | Evidence |
|---|---|---|
| DEF-001 LLM failure reported as completed | **Fixed (Python CLI path)** | `assessment_outcome.py` records every `LLMService._fallback`; `assess`/`resume` compute the outcome and return exit 2 for `DEGRADED`. Test: `test_non_retryable_llm_failure_degrades_the_run`, `test_llm_service_fallback_records_degradation`. |
| DEF-002 Missed weaknesses not coverage gaps | **Partially fixed** | Output now lists `unsupported_finding_types` and unverified candidates in `limitations`/`coverage`. The deterministic CLI phase list still has no app-logic phase for SQLi/IDOR/XSS/open redirect/CORS/`/.env`. |
| DEF-003 Unverified observations shown as findings | **Fixed (Python output)** | `_output_results` splits `verified_findings`, `candidates`, `rejected_findings`; each row carries `verification_state`. Tests: `test_output_results_separates_verified_and_candidates`, `test_pending_findings_are_candidates_and_yield_gaps`. |
| DEF-005 Scope command and assessment disagree | **Fixed (CLI local path)** | `_run_phases` calls `_authorization_gate` (same `resolve_effective_scope` + `authorize_target` as `argus scope`), stores the scope fingerprint, refuses deny-all/out-of-scope with exit 2, and revalidates the fingerprint on resume. Tests: `test_deny_all_scope_refuses_execution`, `test_out_of_scope_target_is_rejected`, `test_resume_rejects_a_changed_or_corrupt_scope_reference`, `test_run_phases_refuses_without_calling_the_orchestrator`. |
| DEF-006 Host scope reaches unrelated ports | **Not fixed** | Port/host granularity and the authorization journal for expanded destinations are unchanged. |
| DEF-007 Missing tools do not degrade coverage | **Partially fixed** | Missing critical tools from the startup probe are recorded as a `missing_tool` limitation in the outcome and output. Full `argus health` availability is not yet mapped to phase objectives. |
| DEF-008 Non-TTY auto-approves | **Fixed (TS)** | `ApprovalService.requestApproval` and `confirmDestructiveTool` fail closed (`non-tty-refused`) without `ARGUS_AUTO_APPROVE=1`; decisions now carry the bound engagement id. Tests updated/added in `approval.test.ts`. |
| DEF-014 Python suite not green | **Not fixed** | The baseline 29 failures / 3 errors were not addressed in this pass. |
| DEF-015 Verifier called without required argument | **Fixed (TS dispatch guard)** | `executor.executeTool` no longer calls `finding_verifier` with only a target; per-candidate verification with `finding_type`, `endpoint` and `payload` remains in `workflow-runner.mcpVerifyFindings`. Live end-to-end verification was not re-run. |
| DEF-016 Interrupted run loses persistence | **Partially fixed** | A persistence error now sets `FAILED` and writes `RUN_OUTCOME`; the completion gate replaces the old status logic. The closed-database root cause and the interrupt/resume integration test are not done. |
| DEF-017 Deterministic mode waits for LLM per phase | **Fixed (TS)** | `workflow-runner` skips `bridge.phaseComplete` when `useLLM` is false and records `PHASE_COMPLETE_SKIPPED`. |
| DEF-018 Tests depend on host environment | **Fixed** | `conftest.py` clears `ARGUS_ALLOW_UNSCOPED`, `ARGUS_SCOPE_MODE`, `ARGUS_ALLOWED_TARGETS` unconditionally; `commands-spec.test.ts` pins env/HOME per test. Verified with the variables exported. |
| DEF-019 COMPLETED with zero evidence/verified/unproven goal | **Fixed (TS)** | New `engagement/completion-gate.ts`; workflow runner and resume use it. PENDING findings, unconfirmed verification, unproven goal or degraded steps produce `COMPLETED_WITH_GAPS` (or `DEGRADED`/`PARTIAL`). Tests: `completion-gate.test.ts` (9 cases) and updated crash-window/resume expectations. |

Untouched baseline defects: DEF-004 (SPEC on the deterministic path), DEF-009
(stale counts), DEF-010 (skipped evidence test), DEF-011 (environment skips),
DEF-012 (`UNKNOWN` endpoint), DEF-013 (cross-tool duplicates).

## 2. Files changed

Python (`argus-workers/`):
- `assessment_outcome.py` (new): outcome vocabulary, LLM degradation recorder,
  finding classification, `decide_outcome`.
- `llm_service.py`: `_fallback` records the degradation.
- `cli/_local_mode.py`: authorization gate, scope fingerprint persistence,
  outcome metadata, verification split in `_output_results`, startup probe
  returns missing tools.
- `cli/cmd/assess.py`: uses the gate and outcome; exits 2 on `DEGRADED`.
- `cli/cmd/resume.py`: revalidates the saved scope reference and uses the gate.
- `tests/test_phase12_outcome_contract.py` (new).
- `tests/conftest.py`: unconditional scope-env isolation.

TypeScript (`Argus-Tui/packages/opencode/`):
- `src/argus/engagement/completion-gate.ts` (new).
- `src/argus/engagement/types.ts`: `COMPLETED_WITH_GAPS` and `DEGRADED`.
- `src/argus/workflow-runner.ts`: completion gate, `RUN_OUTCOME` audit, explicit
  FAILED on persistence error, deterministic mode skips `phaseComplete`.
- `src/argus/commands/resume.ts`: completion gate.
- `src/argus/planner/executor.ts`: `finding_verifier` dispatch guard, binds the
  engagement to approval decisions.
- `src/argus/workflows/approval.ts`: non-TTY fails closed; decisions include
  engagement.
- `test/argus/unit/engagement/completion-gate.test.ts` (new).
- `test/argus/unit/workflows/approval.test.ts`,
  `test/argus/unit/engagement/replan-crash-window.test.ts`,
  `replan-llm-crash-window.test.ts`,
  `test/argus/integration/restart-resume-durability.test.ts`,
  `test/argus/unit/commands-spec.test.ts`.

## 3. Architectural decisions

1. One outcome vocabulary (`COMPLETED`, `COMPLETED_WITH_GAPS`, `DEGRADED`,
   `FAILED`, `INTERRUPTED`) in both runtimes; existing statuses are reused
   (`PARTIAL` stays in TS for unfinished phases).
2. Outcome is computed from facts (phases, LLM fallback recorder, finding
   states, missing tools), not from reaching the end of the phase list.
3. LLM fallback reporting is process-wide and recorded at the single
   `LLMService._fallback` funnel.
4. Authorization for the local CLI path uses the same resolver and target
   authorizer as `argus scope`; the fingerprint is stored on the engagement and
   revalidated on resume.
5. Verification of candidates stays in the runner's MCP verification stage
   (which has finding data); the executor refuses an argument-incomplete call.
6. Non-interactive approval requires an explicit policy (`ARGUS_AUTO_APPROVE=1`
   or TUI operator); no inferred default.

## 4. Commands executed and actual results

Python (`argus-workers/`, venv from the main checkout via symlink):
- `pytest tests/test_phase12_outcome_contract.py -q` → **10 passed**.
- `pytest tests/test_cli.py tests/test_review_failclosed.py tests/test_effective_scope.py tests/test_phase4_cli_scope_memory_commands.py -q` → **136 passed**.
- `pytest tests/test_phase11_pregate_visibility.py tests/test_scope_persisted_engagement.py tests/test_persisted_scope_parser.py tests/test_scope_shared_parser.py -q` → **67 passed, 1 skipped** (`DATABASE_URL not reachable`).
- `pytest tests/test_finding_verifier.py tests/test_tool_finding_verifier.py tests/test_orchestrator_verification.py tests/test_assessment_orchestrator.py -q` → **52 passed**.
- `ARGUS_ALLOW_UNSCOPED=1 pytest tests/test_run_scope_publication.py -q` → **28 passed** (DEF-018).

TypeScript (`Argus-Tui/packages/opencode/`):
- `bun run typecheck` (tsgo --noEmit) → **exit 0**.
- `bun test test/argus/unit/engagement/completion-gate.test.ts test/argus/unit/workflows/approval.test.ts` → **33 pass, 0 fail**.
- `bun test test/argus/unit/workflows test/argus/unit/planner/executor.test.ts` → **212 pass, 0 fail**.
- `bun test --timeout 30000 test/argus/unit/engagement test/argus/integration/restart-resume-durability.test.ts test/argus/integration/resume-flow.test.ts test/argus/unit/z-mocked/resume.test.ts` → **214 pass, 0 fail**.
- `DATABASE_URL=postgresql://example/argus bun test test/argus/unit/commands-spec.test.ts` → **12 pass, 0 fail** (and 12 pass without it).

Not executed in this pass:
- Full Python suite (baseline already fails: DEF-014; not re-run).
- Full TypeScript suite.
- Real-Chromium egress suite.
- Live Acme end-to-end assessment (requires the LLM endpoint and full worker
  run); Scenario H is therefore not re-proven here.
- Linux browser isolation (host is macOS).

## 5. Remaining P0/P1/P2 issues

P0:
- DEF-016 root cause: the interrupted run still closes the engagement database
  during teardown; the new FAILED outcome makes it visible but does not stop
  it. The interrupt/resume integration scenario (Scenario G) is not written.
- DEF-015 live proof: the guard prevents the broken call, but a successful
  per-candidate verification run (Scenarios C/D) has not been executed
  end-to-end.

P1:
- DEF-002: no app-logic detection phase; Acme weaknesses still need coverage
  records per objective.
- DEF-006: port/host scope granularity and authorization-journal entries.
- DEF-007: full tool-health → coverage mapping.
- DEF-014: 29 Python failures / 3 errors remain.

P2:
- DEF-004, DEF-009, DEF-010, DEF-011, DEF-012, DEF-013 unchanged.

## 6. Security implications

- Local CLI assessments now fail closed when the effective scope denies the
  target or when the saved scope reference changed/corrupted on resume.
- Non-TTY approval is no longer implicit consent.
- No authorization test was weakened; the changed approval test now asserts
  refusal instead of auto-approve.
- The `finding_verifier` dispatch guard removes a call that always failed; it
  does not add authority.

## 7. Suitability

Argus is suitable for supervised controlled assessments of the local synthetic
fixture with the new outcome labels, but it is not yet suitable for unattended
or client-facing reporting: the app-logic coverage gap (DEF-002), persistence
teardown (DEF-016) and Python suite health (DEF-014) remain open.

## 8. Recommended next phase

Phase 13 should finish the persistence lifecycle (DEF-016 + Scenario G), prove
per-candidate verification end-to-end (Scenarios C/D), then add the explicit
app-logic coverage phase (DEF-002) and port-level scope semantics (DEF-006).

---

# Phase 12.1 — Outcome integrity, recovery and completion-gate remediation

Date: 2026-12-14. Branch: `phase-12/trustworthy-assessment`. Base: `master` at
`c67024c5` (unchanged). Code commit: `ad310b18`.

This phase closes the implementation gaps found in the Phase 12 review. It does
not add detection features and does not change scope authority.

## 9.1 Defect-by-defect status

| Review item | Status | Root cause and fix | Regression proof |
|---|---|---|---|
| P0 resume teardown (DEF-016) | **FIXED** | `finally` wrote the checkpoint, status, audit log and findings one after another; the first throw skipped `bridge.disconnect()`, and the catch-block audit write could throw too. Every teardown write now goes through one guarded helper, a failed write is a persistence failure, the outcome is recomputed as `FAILED`, and disconnect runs last in its own `try/catch`. Original execution errors are kept. | `test/argus/integration/resume-teardown.test.ts`: 8 tests (normal, checkpoint, status, findings, audit, closed DB, original error, multiple failures). Each asserts the disconnect count. |
| P0 closed-database teardown (DEF-016 Scenario G) | **FIXED** | The engagement database can close during a phase; the old code threw out of the loop. The loop error is now recorded, all final writes are guarded, and teardown still runs. The existing real-process crash-window suite (`replan-crash-window`, `replan-llm-crash-window`) covers kill-then-resume in new processes. | `resume-teardown.test.ts` closed-DB case; `test/argus/unit/engagement` 213 pass (includes both crash-window suites). |
| P1 partial goal proof (DEF-019) | **FIXED** | The gate only added a goal gap when zero goals were proven. It now compares proven with created and reports `X of Y goal(s) not proven`; zero created with findings is an incomplete ledger. Missing goal or verification evidence is a gap, not a zero. | `completion-gate.test.ts`: 3/3, 3/2, 3/0, 0/0, no findings/no goals, missing goal evidence, missing verification evidence, persistence error. 18 gate tests pass. |
| P1 resume uses fresh-run evidence | **PARTIALLY FIXED** | Resume now derives verification and goal counts from the persisted findings with the same predicates as the fresh run (`verificationAccounting`, `goalConclusionForFinding`), so it cannot substitute zero. A real restart with previously verified findings and proven goals was not exercised end to end; that integration proof is still missing. | Gate-level and teardown tests only. No test proves a verified finding plus proven goal survives a real process restart without double counting. |
| P1 real LLM fallback reaches the gate | **FIXED** | The runner logged `phaseCompleteResult.fallback` but never added it to `degradations`. It now records `llm: ...`, which the gate classifies as critical. Deterministic mode still skips `phaseComplete` and records no LLM degradation. | `workflow-runner-self-healing.test.ts`: real mocked bridge fallback gives `DEGRADED`, `RUN_OUTCOME` audit and an `llm:` degradation; deterministic mode gives `COMPLETED` and never calls `phaseComplete`. |
| P1 Python phase coverage (DEF-019) | **FIXED (CLI)** | The coverage gate `break` left later phases unrecorded. `_run_phases` now takes `expected_phases`, records every blocked phase as `skipped` with a reason, still runs `report`, and accounts for expected phases absent from a resumed schedule. `decide_outcome` checks expected phases, missing phases and unknown statuses. A zero-finding stop becomes `COMPLETED_WITH_GAPS`. | `tests/test_phase121_outcome_integrity.py`: missing report, missing scan, skipped phase, unknown status, coverage-gate stop runs report, resumed schedule. |
| P1 Python persistence failures (DEF-016) | **FIXED** | `_record_outcome` and the new `_set_status` returned nothing and only debug-logged. Both now return a boolean; `_finalize_outcome` turns any failed outcome/status/coverage write into `FAILED` with a `persistence_failed` limitation and exit code 4, keeping the original outcome as `original_outcome`. `_store_coverage_report` returns a boolean. | `test_phase121_outcome_integrity.py`: metadata success/failure, status failure, coverage failure, closed store, exit codes. |
| P1 Python resume finalisation | **FIXED (unit)** | `cmd_resume` returned immediately on a non-zero run. Both paths now compute the outcome, persist it through `_finalize_outcome`, write the final status and return the outcome exit code. Refusal is a distinct failure (`authorization_denied`, exit 3). Changed/corrupt/deny-all/out-of-scope checks remain in `_authorization_gate`. | Existing `test_phase12_outcome_contract.py` gate tests; new refusal finalisation and resume phase-failure tests. Not exercised through a full `cmd_resume` process. |
| P2 Python exit-code contract | **FIXED** | `assess` could return the raw `_run_phases` code. Both commands now return the computed outcome code. Documented contract: 0 clean/gaps, 1 failed, 2 degraded, 3 authorization refused, 4 persistence failed, 130 interrupted. | Parametrised exit-code table test. |
| Cross-runtime semantics | **DOCUMENTED** | See 9.2. | Same gate/decision code in both runtimes. |
| DEF-014 Python suite health | **NOT FIXED** | Pre-existing failures. The full suite was started in this pass but did not finish (see 9.3). | Baseline remains 29 failed / 3 errors from Phase 12. |
| DEF-002, DEF-006, DEF-007 | **NOT FIXED** | Outside this remediation scope (no app-logic engine, no port-level scope change, no full health mapping). | — |

## 9.2 Cross-runtime outcome contract

Both runtimes use the same meanings:

- `COMPLETED` — every expected phase reached a terminal success, no
  unverified candidate remains, verification/goal evidence is present and all
  required writes succeeded.
- `COMPLETED_WITH_GAPS` — the run finished, but explicit limitations remain
  (skipped/partial phases, candidates, unproven or unavailable goal evidence,
  unsupported finding types). Exit 0 in Python, a non-clean status in TS.
- `DEGRADED` — a critical analysis dependency fell back (LLM or verification)
  or a phase failed. Python exit 2.
- `FAILED` — no valid result: authorization refused, execution failed, or a
  required persistence write failed. Python exit 1 (3 for refusal, 4 for
  persistence).
- `INTERRUPTED` — an operator stop before completion. Python exit 130.
- `PARTIAL` — TypeScript only: at least one phase is not terminal.

No runtime treats skipped required work, unverified candidates, missing
verification or goal evidence, or failed required persistence as clean
completion. There are no status aliases.

## 9.3 Commands executed and actual results

Python (`argus-workers/`):

- `pytest tests/test_phase121_outcome_integrity.py tests/test_phase12_outcome_contract.py -q` → **32 passed**.
- `pytest tests/test_phase121_outcome_integrity.py tests/test_phase12_outcome_contract.py tests/test_cli.py tests/test_resume_scope_authorization.py tests/test_checkpoint_manager.py tests/test_sqlite_checkpoint.py tests/test_coverage_cli.py tests/test_review_failclosed.py tests/test_effective_scope.py -q` → **185 passed**.
- Full suite `pytest tests -q` was started; the terminal broker failed and killed it at **73%**. No summary exists, so no full-suite result is claimed. Baseline remains the Phase 12 audit result: 9,894 passed / 29 failed / 3 errors / 102 skipped / 14 xfailed.

TypeScript (`Argus-Tui/packages/opencode/`):

- `bun run typecheck` → **exit 0**.
- `bun test --timeout 30000 test/argus/unit/engagement/completion-gate.test.ts test/argus/unit/workflow-runner-self-healing.test.ts test/argus/integration/resume-teardown.test.ts test/argus/integration/restart-resume-durability.test.ts test/argus/integration/resume-flow.test.ts test/argus/unit/z-mocked/resume.test.ts test/argus/unit/workflows test/argus/unit/planner/executor.test.ts` → **289 pass, 1 skip, 0 fail**.
- `bun test --timeout 30000 test/argus/unit/engagement test/argus/unit/workflows/approval.test.ts test/argus/unit/commands-spec.test.ts` → **213 pass, 0 fail**.
- `bun test --timeout 30000 test/argus/integration/resume-teardown.test.ts` → **8 pass, 0 fail**.
- Full suite `bun test test` was started; the terminal broker failed and killed it mid-run. No summary exists, so no full-suite result is claimed. Baseline remains 2,445 pass / 2 skip from Phase 12.

## 9.4 Remaining limitations

- Resume evidence equivalence is implemented but not proven across a real
  process restart with verified findings and proven goals; double counting is
  prevented by finding identity, not by a dedicated restart test.
- The Python resume tests exercise `_authorization_gate` and
  `_finalize_outcome`, not a full `cmd_resume` process against a real SQLite
  database.
- Python final findings are written by the repository/orchestrator during the
  run; the CLI finaliser checks outcome, status and coverage writes, not a
  separate final findings write.
- Full Python and TypeScript suites did not complete in this pass, so DEF-014
  and any new cross-suite regressions are unknown.
- Live Acme/LLM end-to-end runs remain blocked by the provider HTTP 403 on this
  host. No integration scenario was claimed from a mocked-only test.

## 9.5 Git state and merge recommendation

- Branch: `phase-12/trustworthy-assessment`.
- Base: `c67024c5` (`master`, unchanged).
- Final code commit: `ad310b18`; this documentation is a follow-up commit.
- Working tree: clean after the documentation commit (`argus-workers/venv` is a
  symlink and remains untracked).
- Merge recommendation: **READY FOR REVIEW** — the P0 teardown defect and the
  P1 outcome/coverage/persistence defects have direct regression tests, but the
  full suites and the real-restart evidence proof are still outstanding.

---

# Phase 12.2 — Final outcome consistency and evidence accounting

Date: 2026-12-15. Branch: `phase-12.2/outcome-consistency`, created from the
reviewed Phase 12.1 HEAD `e0151f2b`. Base remains `master` at `c67024c5`
(unchanged). Phase 12 and Phase 12.1 history above is kept intact.

## 10.1 Finding-by-finding status

| Review defect | Status | Root cause and fix | Regression proof |
|---|---|---|---|
| P1 planner-dropped phases, fresh TS | **FIXED** | `WorkflowRunner` logged `PHASE_SKIPPED` for `plan.degradations` but never added them to run degradations; resume did. The fresh runner now records each dropped phase as `capability-missing: <exact planner reason>`. The gate treats it as a non-critical coverage limitation, keeps the reason in `RUN_OUTCOME` and gaps, and returns `COMPLETED_WITH_GAPS` (never `DEGRADED`, never `COMPLETED`). Resume also writes the same `PHASE_SKIPPED` audit. | `workflow-runner-self-healing.test.ts`: dropped required capability gives `COMPLETED_WITH_GAPS`, exact reason in result degradations, `RUN_DEGRADED`, `PHASE_SKIPPED` and `RUN_OUTCOME`; clean plan still `COMPLETED`. `resume-outcome-consistency.test.ts`: resume of the same plan records the same limitation and outcome. |
| P1 TypeScript goal accounting | **FIXED** | Fresh set `goalsCreated = 1` for an open assessment goal and never concluded it; each proven finding incremented both counters, so a verified run stayed `1 + N` created vs `N` proven. Resume copied `1 + goalsProven`. New `goalLedgerForFindings()` in `goal-conclusion.ts` is the single contract: finding goals exist only for open HIGH+ findings with a valid proof transition (proven when proof exists; closed REJECTED/DISMISSED and low severity create none); the assessment goal is concluded only when every observed finding is terminal and every finding goal is proven. Fresh and resume both derive the same ledger from persisted findings, and fresh writes the assessment `GOAL_PROVEN` audit when it concludes. | `goal-conclusion.test.ts` (8 ledger cases: no findings, 1 verified HIGH, several, pending candidate, rejected/dismissed, partial goals, low candidate, duplicate rows); `workflow-runner-self-healing.test.ts` runs the real runner accounting path (fully verified finding → `COMPLETED`, 2/2 goals; pending HIGH → open assessment goal; rejected/dismissed → clean); `resume-outcome-consistency.test.ts` proves resume of stored verified evidence → `COMPLETED` with no goal gap. |
| Evidence lost on persistence (found during real-restart work) | **FIXED** | The SQLite store schema had no columns for `verificationResult` or `evidence`, so `saveFindings` dropped the proof. After a restart a previously CONFIRMED finding had no verification result, no confirmed accounting and no proven goal. Added `verification_result` and `evidence` JSON columns to the findings schema, raw per-engagement table, and `ALTER TABLE` migrations for existing databases; mapped in `toFindingRow` and `toNormalizedFinding`. | `evidence-restart.test.ts` opens the database after the first process dies and asserts `status=CONFIRMED`, `proofStatus=reproduced`, one control; the resumed process reconstructs confirmation and goals. |
| P1 stale status after disconnect / late audit failure | **FIXED** | Fresh persisted `COMPLETED` before `bridge.disconnect()`; resume wrote `RESUME_COMPLETE` after attempting the failed-status correction, so that failure could leave `COMPLETED`. Both teardown paths now: write evidence (findings, checkpoint), disconnect (guarded, exactly once), derive the outcome with any disconnect failure as a failure, persist status and outcome/completion audit, and on any late failure recompute `FAILED` and persist corrected status plus failure audit when the store is available. Fresh uses a true outer `try/finally` around evidence calculation, persistence and reporting; resume uses the same outer guard inside its teardown. Original execution errors are kept first; disconnect/persistence details are appended to audit evidence and returned failure text. | Fresh: `workflow-runner-self-healing.test.ts` covers success, disconnect throws, completion audit throws, final status write fails, findings write fails, multiple failures, execution+disconnect, persistence+disconnect (assert disconnect once, status/audit, original error). Resume: `resume-outcome-consistency.test.ts` covers the same 8 cases against the real store; existing `resume-teardown.test.ts` still passes. |
| P2 denied required Python phase | **FIXED** | `denied` was in `KNOWN_PHASE_STATUSES` but not classified as a limitation. Phase-level denials now produce a `phase_denied` limitation with phase names and refusal reasons and status `DEGRADED` (exit 2), never `COMPLETED`. The whole-run authorization gate keeps `FAILED` / `authorization_denied` / exit 3. `_run_phases` now preserves a phase result's `reason`/`error`/`detail` and records the authorization refusal reason. | `tests/test_phase122_outcome_consistency.py`: expected phase denied, unexpected phase denied, all complete except one denied, whole-run refusal distinct, resume remaining phase denied with reason. |
| P1 real-restart evidence test | **FIXED / PROVEN** | Added `test/argus/integration/evidence-restart.test.ts` with fixture `fixtures/evidence-restart-child.ts`. The test uses the real SQLite `EngagementStore`, starts separate `bun` child processes, runs the real `WorkflowRunner` in process 1 (verified HIGH finding persisted at the phase boundary), kills it hard during the next phase, starts a new process that runs `resumeCommand`, and compares the reconstructed verification/goal ledger with an uninterrupted run of the same workflow. The worker/executor are test doubles because no live scanner is available; persistence and process boundaries are real. The test exposed and drove the fix for lost verification evidence above. | `bun test --timeout 60000 test/argus/integration/evidence-restart.test.ts`: **1 pass, 0 fail** (20 expect calls). Both runs: `COMPLETED`, 1 finding, attempted/confirmed 1/1, assessment goal proven, finding goals 1/1, total goals 2/2; no `COMPLETED_WITH_GAPS` audit. |

## 10.2 Commands executed and actual results (focused)

Python (`argus-workers/`):

- `pytest tests/test_phase122_outcome_consistency.py tests/test_phase121_outcome_integrity.py tests/test_phase12_outcome_contract.py tests/test_cli.py tests/test_resume_scope_authorization.py tests/test_checkpoint_manager.py tests/test_sqlite_checkpoint.py tests/test_coverage_cli.py tests/test_review_failclosed.py tests/test_effective_scope.py -q` → **190 passed** (new file: 5 passed).

TypeScript (`Argus-Tui/packages/opencode/`):

- `bun run typecheck` → **exit 0**.
- `bun test --timeout 60000 test/argus/unit/engagement test/argus/unit/workflow-runner-self-healing.test.ts test/argus/unit/workflow-runner.test.ts test/argus/integration/resume-teardown.test.ts test/argus/integration/resume-outcome-consistency.test.ts test/argus/integration/evidence-restart.test.ts test/argus/integration/restart-resume-durability.test.ts test/argus/integration/resume-flow.test.ts test/argus/integration/store.test.ts test/argus/unit/planner/planner.test.ts test/argus/unit/z-mocked/resume.test.ts test/argus/unit/workflows/approval.test.ts test/argus/unit/commands-spec.test.ts` → **420 pass, 1 skip, 0 fail** across 24 files.
- `bun test --timeout 30000 test/argus/integration/resume-outcome-consistency.test.ts` → **11 pass, 0 fail**.
- `bun test --timeout 60000 test/argus/integration/evidence-restart.test.ts` → **1 pass, 0 fail**.

## 10.3 Full-suite validation

Both full suites were started in this pass through the terminal background runner:

- Python: `venv/bin/python -m pytest tests -q -p no:cacheprovider --timeout=120`
  reached **7%** after about seven minutes with no summary yet.
- TypeScript: `bun test --timeout 60000 test` was still running when stopped.

They were stopped to keep the session bounded. No full-suite summary exists,
so this report does not claim one. The Phase 12 baseline remains: Python 9,894
passed / 29 failed / 3 errors / 102 skipped / 14 xfailed (DEF-014), TypeScript
2,445 pass / 2 skip. Full-suite regressions outside the focused 24-file set are
unknown.

## 10.4 Remaining limitations

- The real-restart test uses the real store, real runner, real resume and
  separate processes, but the scanner worker/executor are test doubles. Live
  tool execution and LLM calls remain blocked on this host (HTTP 403 provider).
- Resume setup writes before the phase loop (phase save, RUNNING status) are not
  inside the outer teardown guard; a store failure at that point can still
  surface before the guarded teardown begins. The guarded teardown covers phase
  execution, evidence calculation, persistence and reporting.
- Evidence packages are persisted as the finding's `evidence` JSON column; the
  separate normalized `evidence_packages`/`artifacts` tables are unchanged.
- DEF-002, DEF-006, DEF-007 and DEF-014 remain open (unchanged scope).
- A phase-level denial is `DEGRADED` (exit 2), not the whole-run authorization
  refusal status/exit 3; the operator sees the denied phase name and reason.

## 10.5 Git state and merge recommendation

- Branch: `phase-12.2/outcome-consistency`, created from reviewed HEAD `e0151f2b`.
- Base: `master` at `c67024c5` (unchanged).
- Code and test commit: `dd97ecbb`.
- This documentation is a follow-up commit on the same branch.
- Working tree: clean after the documentation commit, except the untracked
  `argus-workers/venv` symlink.
- Merge recommendation: **READY FOR REVIEW** — all focused regression suites
  and typecheck pass, and the real-restart evidence test passes with real
  persistence and separate processes. It is not `READY FOR MERGE` because the
  full Python and TypeScript suites did not complete in this pass (DEF-014
  remains open), the real-restart fixture uses a test-double worker/executor
  (no live scanner), and resume setup writes before the guarded teardown are
  still unguarded.

---

# Phase 12.3 — Resume integrity and durable degradation history

Date: 2026-12-15. Branch: `phase-12.3/resume-integrity`, created from the
reviewed Phase 12.2 HEAD `8b00aa2ba6361dbb1b243e1bcd4564fdbe59681c`. Base
`master` remains `c67024c59b3a7bf353d172df21e8c835361a5518` (unchanged). Phase
12/12.1/12.2 history above is kept intact.

## 11.1 Defect-by-defect status

| Review item | Status | Root cause and fix | Regression proof |
|---|---|---|---|
| P0 Python fresh-run assumption after restart | **FIXED** | `reset_llm_degradation()` cleared all historical degradation signal at the start of `cmd_resume`. `assessment_outcome.py` now keeps a durable structured ledger with deterministic `deg-<sha256>` ids, explicit canonical categories/criticality (`llm` and `verification` critical; capability omission, missing tools, skipped/partial phases and ledger issues non-critical), explicit `start_degradation_ledger()` / `restore_degradation_ledger()`, and record functions for LLM fallback, verification degradation, tool unavailability, capability omission and failed/denied/skipped/partial phases. The ledger is saved in Python checkpoints after auto-verify and adaptive-plan omission recording. `cmd_assess` starts a fresh ledger scoped to the new engagement; `cmd_resume` restores the checkpoint ledger and adds current missing tools without deleting history. `decide_outcome(degradation_ledger=...)` uses the stored reason and criticality; a restored LLM snapshot is rebuilt from the LLM ledger entries so fresh and resumed outcomes are identical. `reset_llm_degradation()` remains as a legacy clearing entry point for existing tests. | `tests/test_phase123_resume_integrity.py`: cross-process LLM fallback (A), verification degradation (B), capability omission (C), checkpoint contains ledger, dedupe/criticality/reason preservation, fresh-vs-resumed outcome equality, missing/corrupt state limitations. `tests/test_phase122_outcome_consistency.py`, `test_phase121_outcome_integrity.py`, `test_phase12_outcome_contract.py` still pass. |
| P0 Python verification degradation not recorded | **FIXED** | `_auto_verify_findings` now records a critical `verification` entry when the verifier raises for a candidate (and when verification is unavailable/fails), retaining the exception text. `_run_phases` moves the completed-phase checkpoint write after auto-verify, adaptive-plan capability-omission recording and hypothesis post-processing, so a hard crash after the phase cannot lose those entries. Adaptive-plan coverage gaps become `capability-missing` entries with the original reason. | Scenario B child process: after a hard crash and real SQLite reopen, the checkpoint has one critical verification entry and the resumed engagement is `DEGRADED` (exit 2) with `verification_degraded`. Scenario C: capability omission remains `COMPLETED_WITH_GAPS`, exit 0, with the exact capability reason. |
| P0 TypeScript durable degradation history | **FIXED** | New `src/argus/engagement/degradation-ledger.ts` defines structured entries with deterministic ids, canonical classification, dedupe without critical downgrade/escalation, restoration that salvages valid entries, and explicit non-critical `degradation-ledger-missing` / `degradation-ledger-corrupt` limitation entries for absent or corrupt state. `checkpoint.ts` persists `degradationLedger` (default `[]` for new checkpoints so non-ledger fixtures stay clean). `workflow-runner.ts` records structured entries for planner omissions, pre-flight/phase failures, blitz, LLM fallback, verification-stage failure and partial/skipped phases, and writes the ledger at phase boundaries. `completion-gate.ts` classifies criticality from the structured ledger first. `commands/resume.ts` restores and audits the ledger, passes it to the gate, and persists it at replan and final boundaries. | `test/argus/integration/degradation-restart.test.ts` (A/B/C across real SQLite and separate Bun processes), `test/argus/unit/engagement/degradation-ledger.test.ts` (missing/corrupt/dedupe/no downgrade or escalation/reason preservation), and new `resume-outcome-consistency.test.ts` cases for legacy missing and corrupt ledgers. |
| P0 TypeScript resume cleanup guard | **FIXED** | `commands/resume.ts` now has one outer `try/catch/finally` and one authoritative `disconnectOnce()` covering connect (including partial connect failure), worker tool discovery, executor construction/`loadGates`, store reads/writes, `RESUME_START`, `RUNNING` status transition, phase-record persistence, execution, finalization and the `startIndex === -1` path. Original execution errors are kept ahead of cleanup/persistence errors; the engagement is persisted `FAILED` when the store is available; the already-completed path reports disconnect failure rather than claiming success. | `test/argus/integration/resume-setup-cleanup.test.ts` (11 tests): every setup failure point disconnects exactly once, keeps the original error visible, and records `FAILED`; already-completed disconnect failure reports failure. Existing `resume-teardown.test.ts`, `resume-flow.test.ts`, `resume-readonly-retry.test.ts`, `resume-outcome-consistency.test.ts` pass. |
| P2 old-schema SQLite migration | **FIXED / PROVEN** | Added a realistic raw pre-Phase-12.2 SQLite fixture (root engagements row with `storage_version=2`; per-engagement `findings` without `verification_result`/`evidence`; `phases` without `continuity_id`). Opening it through the real `EngagementStore` runs the additive column migrations; existing row IDs and fields remain unchanged. A legacy finding is updated with verification proof and evidence, closed and reopened: migration runs again safely and the proof survives. | `test/argus/integration/legacy-schema-migration.test.ts`: columns added, rows/IDs/fields unchanged, legacy finding accepts proof, close/reopen retains proof, repeated migration safe. |

### Scenarios A–E

- **A — LLM fallback survives restart:** proven in Python and TypeScript with separate processes and real SQLite; resumed outcome is `DEGRADED` with `llm_unavailable`/`llm: ...` and the original HTTP 403 reason, not `COMPLETED`.
- **B — verification degradation survives restart:** proven in Python and TypeScript; the pre-crash checkpoint carries the critical verification entry and the resumed outcome is `DEGRADED`.
- **C — capability omission stays `COMPLETED_WITH_GAPS`:** proven in Python and TypeScript; one non-critical `capability-missing` entry keeps the original reason and the outcome is `COMPLETED_WITH_GAPS` (Python exit 0), never `DEGRADED` or `COMPLETED`.
- **D — resume setup failure disconnects once:** proven by the 11 TypeScript setup-cleanup tests and existing teardown tests; every failure path disconnects exactly once and reports the original failure.
- **E — legacy DB upgrade:** proven by the real old-schema SQLite migration test above.

## 11.2 Files changed

Python (`argus-workers/`):
- `assessment_outcome.py`: durable structured degradation ledger, canonical
  classification, restore/missing/corrupt evidence limitations, record APIs,
  ledger-aware `decide_outcome`.
- `cli/_local_mode.py`: records capability omissions, phase failures/skips/
  denials/partial status and verification degradation; persists the ledger in
  checkpoints after post-phase processing.
- `cli/cmd/assess.py`: starts a fresh engagement-scoped ledger and records
  missing startup tools.
- `cli/cmd/resume.py`: restores the checkpoint ledger (missing/corrupt becomes
  a limitation), adds current missing tools, and passes the ledger to both
  outcome decisions.
- `tests/test_phase123_resume_integrity.py` (new), `tests/fixtures/degradation_restart_child.py` (new).

TypeScript (`Argus-Tui/packages/opencode/`):
- `src/argus/engagement/degradation-ledger.ts` (new).
- `src/argus/engagement/checkpoint.ts` (optional durable ledger field; new
  checkpoints default to `[]`).
- `src/argus/engagement/completion-gate.ts` (structured criticality and gaps).
- `src/argus/workflow-runner.ts` (structured recording and phase-boundary
  checkpoint persistence, including verification-stage failure).
- `src/argus/commands/resume.ts` (ledger restore/persistence and the single
  outer cleanup guard).
- `test/argus/integration/degradation-restart.test.ts` (new),
  `test/argus/integration/fixtures/degradation-restart-child.ts` (new),
  `test/argus/integration/resume-setup-cleanup.test.ts` (new),
  `test/argus/integration/legacy-schema-migration.test.ts` (new),
  `test/argus/unit/engagement/degradation-ledger.test.ts` (new),
  `test/argus/integration/resume-outcome-consistency.test.ts` (missing/corrupt
  ledger limitation cases).

## 11.3 Commands executed and actual results

Python (`argus-workers/`, venv via the existing untracked symlink):

- `venv/bin/python -m pytest tests/test_phase123_resume_integrity.py -q -p no:cacheprovider --timeout=120` → **7 passed**.
- `venv/bin/python -m pytest tests/test_phase12_outcome_contract.py tests/test_phase121_outcome_integrity.py tests/test_phase122_outcome_consistency.py tests/test_checkpoint_manager.py tests/test_sqlite_checkpoint.py tests/test_source_validation_integrity.py tests/test_phase123_resume_integrity.py -q -p no:cacheprovider --timeout=120` → **118 passed**.
- `venv/bin/python -m pytest tests/test_resume_scope_authorization.py tests/test_cli.py tests/test_cli_integration.py tests/test_lifecycle_cli.py tests/test_sqlite_backend.py tests/test_finding_repository.py tests/test_phase122_outcome_consistency.py tests/test_phase121_outcome_integrity.py tests/test_phase12_outcome_contract.py -q -p no:cacheprovider --timeout=120` → **187 passed, 1 skipped** (the existing destructive `.env` test), exit 0.

TypeScript (`Argus-Tui/packages/opencode/`):

- `bun run typecheck` → **exit 0**.
- `bun test --timeout 60000 test/argus/unit/engagement test/argus/unit/workflow-runner-self-healing.test.ts test/argus/unit/workflow-runner.test.ts test/argus/integration/resume-setup-cleanup.test.ts test/argus/integration/degradation-restart.test.ts test/argus/integration/legacy-schema-migration.test.ts test/argus/integration/resume-outcome-consistency.test.ts test/argus/integration/resume-teardown.test.ts test/argus/integration/resume-flow.test.ts test/argus/integration/resume-readonly-retry.test.ts test/argus/integration/restart-resume-durability.test.ts test/argus/integration/evidence-restart.test.ts test/argus/unit/z-mocked/resume.test.ts` → **354 pass, 1 skip, 0 fail**, 1,076 expects across 25 files, exit 0.
- The focused 4-file degradation/ledger/migration/setup run also passed: **20 pass, 0 fail**, 146 expects.

Full suites:

- Python full suite `venv/bin/python -m pytest -q -p no:cacheprovider --timeout=120` was started in the background with a 1,200 s bound; after about 5.5 minutes it was stopped at about 5% progress (the log showed three pre-existing `F` markers before the stop). No final summary was produced; exit `-15` (stopped), not a pass or fail count.
- TypeScript full suite `bun test --timeout 60000` was started in the background with a 1,200 s bound; after about 5.5 minutes it had logged **110 pass, 0 fail, 1 skip** and was still running when stopped. No final summary was produced; exit `-15` (stopped).
- No full-suite summary exists, so no full-suite pass count is claimed here. The focused suites above are the regression evidence for this phase; DEF-014 remains open.

## 11.4 Remaining limitations

- No live scanner worker or LLM provider is available on this host. The
  cross-process tests use real SQLite, real CLI/runner/resume code and separate
  processes, but the scanner/executor/LLM provider are test doubles. This proves
  persistence, classification and restart semantics, not live tool accuracy.
- Full Python and TypeScript suites remain incomplete in this pass; known
  pre-existing Python failures (DEF-014) and any regressions outside the
  focused 25-file TypeScript set are not proven clean.
- Python verification degradation is recorded when the verifier is unavailable
  or raises; no live successful verification target was available.
- DEF-002 (app-logic coverage), DEF-006 (port/host scope), DEF-007 (full
  tool-health mapping) and DEF-014 remain open and unchanged in scope.
- The migration proof is for SQLite (the required local store); PostgreSQL
  migrations were not exercised.

## 11.5 Git state and merge recommendation

- Branch: `phase-12.3/resume-integrity`, created from the reviewed Phase 12.2
  HEAD `8b00aa2ba6361dbb1b243e1bcd4564fdbe59681c`.
- Base: `master` at `c67024c59b3a7bf353d172df21e8c835361a5518` (unchanged).
- Code and test commit: `5c52c609`.
- This documentation is a follow-up commit on the same branch; the branch was
  pushed after the final checks.
- Working tree: clean after the commits, except the untracked
  `argus-workers/venv` symlink.
- Merge recommendation: **READY FOR REVIEW** — durable degradation history
  across restarts and the resume cleanup lifecycle are proven by focused
  real-process/real-store tests, and typecheck plus focused Python/TypeScript
  suites pass. It is not `READY FOR MERGE` because the full Python and
  TypeScript suites did not complete in this pass (DEF-014 remains open) and
  the cross-process fixtures use test-double workers/LLM providers rather than
  live scanners.

---

# Phase 12.4 — Resume finalization and crash-safe degradation persistence

Date: 2026-12-15. Branch: `phase-12.4/completion-finalization`.
Base: Phase 12.3 HEAD `f4fd0916` on `phase-12.3/resume-integrity`.
`master` at `c67024c5` is unchanged.

Independent review of Phase 12.3 found one P1 defect and one P2 durability gap.
This phase closes exactly those two, without adding scanners, agents, detection
classes, host/port behaviour or scope enforcement.

## 12.1 Findings closed

### P1 — a resume with no remaining phase never finalized

`resume.ts` short-circuited when every plan phase was already terminal: it set
`alreadyCompleted`, disconnected the worker and returned
"All phases already completed". It never restored the checkpoint degradation
ledger, never populated the phase records the completion gate reads, never
computed the outcome and never persisted it. A run that crashed after its last
phase but before the final status write therefore stayed `INTERRUPTED` while
`argus resume` reported success.

### P2 — degradation entries could be lost between checkpoints

The structured ledger was written only at phase boundaries. Entries recorded
after one checkpoint and before the next were in-memory only: a hard
termination lost them, and the restarted run read a clean history. Python's
failed/denied/skipped/early-return phase paths recorded an entry without
persisting a checkpoint that contained it at all.

## 12.2 Correction

### One shared finalizer (P1)

`resumeCommand` now builds the phase records and restores the checkpoint ledger
before branching, so both paths share the same facts:

- the phase-record construction (exact id, then name fallback) and
  `restoreLedgerFromCheckpoint()` run for every resume, including one with no
  remaining phase;
- the checkpoint writer (`writeResumeCheckpoint`) and the planner-degradation
  restoration (`recordPlanDegradations`) are extracted and used by both paths;
- the `alreadyCompleted` branch persists the final checkpoint plus findings,
  disconnects exactly once, and then runs the *same* teardown as an ordinary
  resume: `decideRunOutcome` over the restored ledger, the goal ledger and
  verification accounting, followed by the status/audit writes and the
  late-failure recomputation.

Outcomes for a run with all phases terminal:

| Input | Persisted status |
|---|---|
| All phases complete, all goals proven, no degradation | `COMPLETED` |
| All phases complete, capability omission / non-critical gap / legacy checkpoint with no ledger | `COMPLETED_WITH_GAPS` |
| All phases complete, restored critical LLM or verification degradation | `DEGRADED` |
| Terminal `PARTIAL` phase | `COMPLETED_WITH_GAPS` |
| Disconnect failure | `FAILED` |
| Required status or audit persistence failure | `FAILED` |

Any phase that needs re-execution still takes the ordinary path; the shared
finalizer does not change it.

### Immediate ledger durability (P2)

- **TypeScript** (`workflow-runner.ts`): `recordDegradation` now flushes the
  ledger through the existing checkpoint writer *before* it emits or audits
  anything. The flush records the phase that is still executing the way the
  previous checkpoint did (not started), so a restart retries it instead of
  treating it as an ambiguous interrupted state-changing action. A first-phase
  entry, recorded before any checkpoint exists, travels with that phase's
  checkpoint. A failed required flush goes through the existing persistence
  contract: `PERSISTENCE_FAILED` is audited, the final outcome is `FAILED`, and
  the original degradation reason stays in the ledger and the audit log. The
  persistence state (`persistenceFailed`, `persistenceErrors`, `persistError`,
  `recordPersistenceFailure`) moved to run scope so the flush and the teardown
  share one contract.
- **Python** (`cli/_local_mode.py`): `_persist_phase_checkpoint` (backed by
  `_checkpoint_payload`) writes the current phase results and ledger, and is
  called on every failure boundary — authorization refusal, coverage-gate
  skip, the in-loop skip, the executor exception (before the recon early return
  or the `continue`), a returned `failed`/`denied`/`skipped`/`partial` status,
  and the terminal expected-phase accounting rows. `required=True` on those
  boundaries records a write failure in an optional `persistence_failures` sink;
  `cmd_assess`/`cmd_resume` turn that sink into `persistence_ok=False` plus a
  `degradation_ledger_persistence_failed` limitation via
  `_mark_persistence_failure`, so the run exits as a persistence failure
  (`FAILED`, exit 4) without replacing the original exception reason.

Checkpoint writes stay append-only through the existing store interfaces;
ledger ids are unchanged, so dedup, original reasons and canonical criticality
are preserved (the existing dedup/non-downgrade tests still pass).

## 12.3 Files changed

TypeScript (`Argus-Tui/packages/opencode/`):
- `src/argus/commands/resume.ts`: shared finalizer, hoisted phase records and
  ledger restore, extracted checkpoint writer and plan-degradation restoration,
  `finalStatus` in the completed-path message.
- `src/argus/workflow-runner.ts`: run-scoped persistence state and
  `flushDegradationLedger`, called by `recordDegradation`.
- `test/argus/integration/resume-finalization.test.ts` (new).
- `test/argus/integration/degradation-crash-window.test.ts` (new).
- `test/argus/integration/fixtures/degradation-crash-window-child.ts` (new).

Python (`argus-workers/`):
- `cli/_local_mode.py`: `_checkpoint_payload`, `_persist_phase_checkpoint`,
  `_mark_persistence_failure`, the `persistence_failures` sink, and the
  failure-boundary checkpoint calls.
- `cli/cmd/assess.py`, `cli/cmd/resume.py`: pass the sink and apply
  `persistence_ok` / the persistence-failure limitation.
- `tests/test_phase124_completion_finalization.py` (new).
- `tests/fixtures/crash_window_child.py` (new).

## 12.4 Tests

`resume-finalization.test.ts` seeds an `INTERRUPTED` engagement whose saved
phases are already terminal, then reads the status back through a second store
over the same database file (durability, not memory). Cases: clean `COMPLETED`;
never left `INTERRUPTED`; persisted critical LLM fallback → `DEGRADED` with its
original reason; capability omission → `COMPLETED_WITH_GAPS`; terminal `PARTIAL`
→ `COMPLETED_WITH_GAPS`; legacy checkpoint with no ledger →
`COMPLETED_WITH_GAPS` plus the persisted missing-ledger entry; disconnect
failure → `FAILED`; final status write failure → never `COMPLETED`, `FAILED`
recorded; `RUN_OUTCOME` audit write failure → `FAILED`. It also asserts the
executor is never called for a plan with no remaining phase.

`degradation-crash-window.test.ts` uses separate Bun processes over real SQLite.
The first process is terminated through the store's `RUN_DEGRADED` audit line —
immediately after the entry is recorded and flushed, before the next
phase-boundary checkpoint — for (a) an LLM fallback recorded after the phase
checkpoint and (b) a verification degradation before the next checkpoint. The
second process resumes and the test asserts the restored entry keeps the exact
id, category, `critical` criticality, `affectsFinalConfidence` and original
reason, and that the outcome is `DEGRADED`. A third, in-process test fails the
checkpoint write that carries an LLM entry and asserts the run finalizes
`FAILED`, audits `PERSISTENCE_FAILED` with the write error, and keeps the
original HTTP 403 degradation reason.

`test_phase124_completion_finalization.py` uses real separate processes and real
SQLite through the real CLI: a phase exception (scan), an exception in recon
that returns early, and a phase that returns `failed`. The first process is
terminated by the checkpoint wrapper right after the ledger-carrying checkpoint
is written; the second resumes and the test asserts the restored `phase-failed`
entry (exact id, `critical`, original reason) and the `DEGRADED` outcome. It
also covers a required ledger write failure surfacing through
`persistence_failures`, a non-critical omission staying `COMPLETED_WITH_GAPS`
after restore, and deterministic `phase-failed` dedup.

Both languages' restart tests were checked against a disabled flush: the TS
LLM/verification windows and the Python exception window fail without the fix
and pass with it (verified by temporarily short-circuiting the flush; the
temporary change was reverted).

## 12.5 Commands executed and actual results

Working tree: `.worktrees/phase-12.4-completion-finalization`. Python used the
existing venv at `/Users/mac/Documents/Argus-/argus-workers/.venv` because the
worktree has no venv of its own; TypeScript used the main worktree's
`node_modules` through a symlink (both disclosed below).

New focused tests:

- `bun test test/argus/integration/resume-finalization.test.ts --timeout 60000` → **9 pass, 0 fail**, 37 expects.
- `bun test test/argus/integration/degradation-crash-window.test.ts --timeout 120000` → **3 pass, 0 fail**, 30 expects.
- `pytest tests/test_phase124_completion_finalization.py -q -p no:randomly` → **6 passed**, exit 0.

Phase 12.1–12.3 focused regression (TypeScript, one command):

- `bun test test/argus/integration/resume-finalization.test.ts test/argus/integration/resume-setup-cleanup.test.ts test/argus/integration/resume-teardown.test.ts test/argus/integration/resume-outcome-consistency.test.ts test/argus/integration/resume-flow.test.ts test/argus/integration/resume-readonly-retry.test.ts test/argus/integration/restart-resume-durability.test.ts test/argus/integration/degradation-restart.test.ts test/argus/integration/evidence-restart.test.ts test/argus/integration/legacy-schema-migration.test.ts test/argus/unit/engagement/completion-gate.test.ts test/argus/unit/engagement/degradation-ledger.test.ts test/argus/unit/engagement/goal-conclusion.test.ts test/argus/unit/engagement/replan-crash-window.test.ts test/argus/unit/engagement/replan-llm-crash-window.test.ts test/argus/unit/workflow-runner-self-healing.test.ts test/argus/unit/workflows/approval.test.ts test/argus/unit/commands-spec.test.ts test/argus/integration/degradation-crash-window.test.ts --timeout 120000` → **186 pass, 0 fail**, 672 expects, 19 files.

Phase 12.1–12.3 focused regression (Python, one command):

- `pytest tests/test_phase121_outcome_integrity.py tests/test_phase122_outcome_consistency.py tests/test_phase123_resume_integrity.py tests/test_phase12_outcome_contract.py -q -p no:randomly` → **44 passed**, exit 0.

Typecheck:

- `bun run typecheck` (`tsgo --noEmit`) → **exit 0**.

Full Python suite (`pytest tests/ -q --tb=short`, excluding the same heavyweight
files the Makefile excludes, `-p no:randomly`) → **9 failed, 8712 passed, 390
skipped, 14 xfailed** in 1530.75 s, exit 1. All 9 failures reproduce on the
untouched Phase 12.3 base worktree at `f4fd0916` with the same command on those
files (`test_zword_backend.py`, `test_zword_resolution.py`,
`test_test_tooling.py` → 9 failed, 64 passed): they are pre-existing
binary/availability and test-inventory failures, not Phase 12.4 regressions.

Full TypeScript suite (`bun test --timeout 60000`) was started in the
background and stopped at **58 min 07 s** with **430 of 435 test files**
processed (per-file headers in the log), observing **5626 pass, 30 fail** and no
final summary; termination reason: time bound, not a pass/fail verdict. The
failures are outside this phase (WorkersBridge signal forwarding, TUI/terminal
rendering, shell completion/queue, image attachment, `cf-ai-gateway` provider
transform, `HttpApi`, non-interactive subprocess and bare-terminal e2e). Sampled
files reproduce the same failures on the untouched `master` worktree
(`mcp-client.test.ts`, `session/llm.test.ts`, `cli/run/run-process.test.ts`, and
the image/httpapi/cf-ai-gateway files → the same failing cases). No full-suite
pass count is claimed for TypeScript.

## 12.6 Remaining limitations

- No live scanner worker, LLM provider or browser exists on this host. The
  crash-window tests use real separate processes and real SQLite but
  test-double workers/executors/providers (each fixture says so in its header).
  They prove persistence, classification and restart semantics — not live tool
  accuracy.
- The TypeScript full suite did not complete (stopped at a time bound); the
  Python full suite completed with 9 pre-existing failures. DEF-014
  (pre-existing full-suite failures) remains open.
- `resume.ts` records plan-dropped capability entries before the finalizer; they
  are re-derived from the checkpoint plan on the next resume, so a crash between
  recording and the final checkpoint loses no information (they are not a lost
  crash window, unlike phase failures).
- DEF-002 (app-logic coverage), DEF-006 (port/host scope), DEF-007 (full
  tool-health mapping) are unchanged, as required by this phase's non-goals.

## 12.7 Git state and merge recommendation

- Branch: `phase-12.4/completion-finalization`, created from Phase 12.3 HEAD
  `f4fd0916969b2bd7a382d0e6ba7b3a53f1c15e85`.
- Base: `master` at `c67024c59b3a7bf353d172df21e8c835361a5518` (unchanged).
- Implementation and tests are committed separately from this documentation.
- Working tree: clean after the commits (`git status --porcelain
  --untracked-files=all` is empty). Environment artifacts only: this worktree
  has no `argus-workers/venv`; the TypeScript suite ran through two gitignored
  symlinks created for it — `Argus-Tui/node_modules` and
  `Argus-Tui/packages/opencode/node_modules` — both pointing at the main
  worktree's installed modules. They are ignored by `Argus-Tui/.gitignore` and
  are not part of either commit.
- Merge recommendation: **READY FOR REVIEW**. Both review findings are closed
  and proven by focused real-process/real-store tests, typecheck passes, and the
  Phase 12.1–12.3 focused regressions pass. It is not `READY FOR MERGE`: the
  TypeScript full suite did not finish and DEF-014 remains open.

## 12.8 Follow-up: the resume path's own degradation recorder (same phase)

Section 12.5 was written before review caught one more instance of the P2
window: `commands/resume.ts` has a second `recordDegradation` helper (the
resume loop does not go through `workflow-runner`). It only mutated the
in-memory ledger, emitted progress and appended `RUN_DEGRADED`; the entry became
durable at the *next* phase-boundary persist. A termination between the two — a
partial phase whose `part-ial` entry was recorded, then killed before
`persistResumeCheckpoint()` — left the phase `PARTIAL` in the store with its
degradation reason gone.

Correction: `resume.ts` now flushes through `persistResumeCheckpoint()`
immediately after a new entry is added and *before* the progress/audit lines.
`recordPersistenceFailure` moved to function scope so this flush and the final
teardown share one contract; a failed flush is a `PERSISTENCE_FAILED` audit and
a `FAILED` outcome. Entries recorded before the writer exists (tool health at
setup) still travel with the first checkpoint, and planner-dropped omissions are
re-derived from the checkpoint plan on the next resume, so neither is a lost
window.

Evidence:

- `bun test test/argus/integration/degradation-crash-window.test.ts --timeout 120000` → **4 pass, 0 fail**, 37 expects (the third new case is the resume window; the earlier run had 3 cases).
- `bun run typecheck` → **exit 0**.
- Resume/regression subset: `bun test test/argus/integration/degradation-crash-window.test.ts test/argus/integration/resume-finalization.test.ts test/argus/integration/resume-teardown.test.ts --timeout 120000` → **21 pass, 0 fail**.
- Negative control: with the resume flush temporarily short-circuited, the new resume-partial case fails (`resume child did not crash on the degradation audit`); it passes with the flush. The temporary change was reverted.

## 12.9 Closing DEF-014 (full Python suite green)

DEF-014 recorded that the full Python suite was not green on the audit host. By
the end of Phase 12.3 nine failures remained, and they reproduced unchanged on
the Phase 12.3 base worktree, so they were not Phase 12.4 regressions. Two
distinct causes, both test-side:

1. **Non-hermetic Zword tests (8).** `tests/test_zword_resolution.py` and
   `tests/test_zword_backend.py` assert "zword is not installed" after clearing
   the Zword environment variables. The worker's real search path
   (`tools.tool_utils.get_augmented_path`) deliberately appends host install
   locations — `~/.local/bin`, the venv's `bin`, Homebrew, `/usr/bin` — and this
   host has a real native `~/.local/bin/zword` that is also on `PATH`. The
   resolver correctly found it, so "missing" was a host fact, not a test fact.
   The new `tests/helpers/tool_search_path.py::isolate_tool_search_path`
   narrows the search path to the directories the test controls (`PATH` plus
   `ARGUS_EXTRA_PATH`); the backend fixture also pins `PATH` to `/usr/bin:/bin`.
   Resolution logic — ordering, the native-binary-over-console-script rule and
   the `ARGUS_ZWORD_BIN` override — is unchanged and still exercised.
2. **Stale test inventory (1).** `docs/testing/test-inventory.md` was generated
   before Phases 12.1–12.3 added their test modules (602 modules vs 607 on
   disk). It is regenerated with
   `python scripts/test_inventory.py --write-doc`. (On `master` the document is
   current; the drift was introduced by the phase branches.)

Evidence (this worktree, venv at `/Users/mac/Documents/Argus-/argus-workers/.venv`):

- `pytest tests/test_zword_backend.py tests/test_zword_resolution.py tests/test_test_tooling.py -q -p no:randomly` → **73 passed**, exit 0.
- Full suite, same exclusions as the Makefile target (`test_fixture_comprehensive.py` and the five heavyweight tool-verification files), `pytest tests/ -q --tb=short -p no:randomly` → **8720 passed, 391 skipped, 14 xfailed, 0 failed** in 1210.52 s (20:10), exit 0.

That closes DEF-014. The only part of the full-suite picture still unproven is
the TypeScript suite (§12.5): it did not complete within this pass, and its
observed failures reproduce on `master` in files this phase never touches.

No production code changed for this fix: only two test modules, one test
helper, and the generated inventory document.
