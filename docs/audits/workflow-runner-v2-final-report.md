# Workflow Runner 2.0 — Final Report

## Verdict

**REQUESTED CHANGES ADDRESSED — READY FOR RE-REVIEW, NOT FOR MERGE**

The earlier report's `FULLY IMPLEMENTED` verdict was withdrawn after an independent source review found correctness defects. This report covers the focused remediation on branch `feat/workflow-runner-orchestration-v2` (not merged). The verdict is deliberately not `FULLY IMPLEMENTED`: the fixes need re-review, and the recorded limitations below still stand.

## Base and branch

- Base commit: `4949a57c9c041ed63e47091bbed4eff549449d0f`.
- Branch: `feat/workflow-runner-orchestration-v2` in `.worktrees/workflow-runner-orchestration-v2`.
- Prior commits: `a9269ee0`, `e3cc6f46`, `736f3d4a`, `1465caef`.
- Remediation is committed locally on the same branch; not merged.

## What changed in the remediation

### Correctness invariants (P1)

1. **Ownership before mutation:** `WorkflowRunner.run()` acquires the engagement lease before saving phases, reconciling tasks or creating tasks. A competing runner is refused before it can alter the active owner's rows.
2. **Unknown outcomes:** `TaskExecutionRecord` now persists `sideEffecting`. Reconciliation scans every `IN_FLIGHT` attempt, including orphan attempts whose task is not `RUNNING`. Side-effecting unknown outcomes stay `UNKNOWN_OUTCOME` with `reconcile`, and their task is `BLOCKED`; only read-only work is automatically re-queued. `recordReconciliation()` is the explicit API that records a successful reconciliation and unlocks a new attempt.
3. **Recovery controls runtime retries:** the runtime loop calls `decideRecovery()` with the side-effect classification and only retries when the decision permits it (`retry: true`, no human or reconciliation requirement). Policy/scope/input/permanent failures stop immediately. Reconciliation and approval blocks stop and mark the task honestly.
4. **Fail closed on persistence failure:** task queue initialization/recovery failure, dynamic admission persistence failure, scheduler/ledger start failure and failed-attempt recording now stop the run before dispatch instead of falling back to execution.
5. **Atomic execution start:** `EngagementStore.beginTaskExecutionAtomic()` inserts the `IN_FLIGHT` attempt and moves the task in one SQLite transaction. Test doubles without it keep the previous fallback.
6. **Confirmed proof required:** verification-required contracts reject a bare `verified: true` without an explicit confirmed `proofStatus`.
7. **Explicit resume retry identity:** a retry of completed work uses a stable generation key (`phase:<id>:retry:<checkpoint.createdAt>`), so the same request deduplicates while a new retry can execute.
8. **Lease renewal and fencing:** `acquireEngagementLease()` renews on a heartbeat. The ownership row keeps a monotonic fencing token; renewal requires the current token, and ownership checks stop stale dispatch after takeover or expiry.

### State consistency (P2)

- `RUNNING -> SKIPPED` is a valid task transition; a returned skipped phase records the task and attempt as `SKIPPED`.
- A degraded LLM-driven skip records the phase and task as `SKIPPED`.
- Dynamic recommendation targets are persisted on the task and used by the materialized phase.
- Unknown recommendation `phaseId` associations are rejected; unplanned associated tasks become `BLOCKED`.
- Dynamic phase linking is persisted before plan mutation; a save failure leaves no runnable phase.
- The runner selects the next eligible phase from the scheduler and provides budget, unavailable capabilities, per-cycle cap and starvation settings. Resume provides budget and starvation settings.
- Task outcome summaries feed the final status and gaps. A clean phase outcome is downgraded when the task summary is partial or failed.
- The evidence-reference contract is documented: finding IDs, captured evidence package IDs and verification result IDs are evidence references; verification still requires explicit proof status.
- Task granularity is stated accurately: the runtime currently creates one task per planned phase.

## Verification actually run

```bash
bun run typecheck
# exit 0

bun test \
  test/argus/integration/orchestration \
  test/argus/unit/orchestration \
  test/argus/integration/resume-flow.test.ts \
  test/argus/integration/resume-outcome-consistency.test.ts \
  test/argus/integration/resume-readonly-retry.test.ts \
  test/argus/integration/resume-finalization.test.ts \
  test/argus/integration/resume-setup-cleanup.test.ts \
  test/argus/integration/resume-teardown.test.ts \
  test/argus/unit/workflow-runner-self-healing.test.ts \
  --timeout 60000
# 150 pass, 0 fail, 622 expect() calls (13 files)
```

Details and the fix-to-test map are in `docs/testing/workflow-runner-v2-validation.md`.

## What was not verified

- The full `test/argus/unit/workflow-runner.test.ts` file (about 5 minutes) was not rerun after remediation. It passed 58/58 before remediation.
- No live test kills a Python worker during a side-effecting tool call. Interrupted and orphan reconciliation are proven deterministically against the real SQLite store.
- No live two-process overlapping assessment run was added; lease renewal, fencing and ownership refusal are covered by store and integration tests.
- No per-row optimistic locking was added; concurrency control is still the single-owner lease plus fencing checks and ownership checks at phase boundaries.
- Report rendering does not yet show task-level summaries; task outcomes affect final status and gaps.
- Existing bridge/supervisor/executor regression (117/117) passed earlier and was not rerun because those modules were not changed.

## Remaining limitations

1. A live worker-kill side-effecting test remains future work.
2. Per-row optimistic locking remains future work.
3. Reporting integration for task summaries remains future work.
4. Live LLM/provider calls were not made.
5. Excluded programmes and existing verification/policy/planner/executor authority were not modified.

## Branch state

- Not merged.
- Remediation commit made locally on `feat/workflow-runner-orchestration-v2`; not pushed.
- Original worktree and `master` were not modified.
