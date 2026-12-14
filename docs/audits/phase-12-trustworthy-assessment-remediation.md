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
