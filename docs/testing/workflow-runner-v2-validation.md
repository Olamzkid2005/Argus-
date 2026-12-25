# Workflow Runner 2.0 — Validation Evidence

All commands run from `.worktrees/workflow-runner-orchestration-v2/Argus-Tui/packages/opencode` with Bun 1.3.14. No Docker. Tests use real temporary SQLite databases, real child processes for the ownership race, and existing in-process test doubles for worker execution. Node modules were symlinked from the main checkout; no dependency versions changed.

## Review remediation — verified results

This section records the correctness remediation made in response to the independent source review. The earlier stage results remain below for history; where they differ, the remediation results are authoritative.

### Typecheck

```bash
bun run typecheck
# tsgo --noEmit — exit 0, no errors
```

### Remediation suite (13 files)

```bash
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

The orchestration files alone (`test/argus/integration/orchestration` + `test/argus/unit/orchestration`) gave **64 pass, 0 fail, 327 expect() calls (6 files)**.

Not rerun after remediation: the full `test/argus/unit/workflow-runner.test.ts` file (about 5 minutes). It had passed 58/58 before this remediation; the focused self-healing and resume suites listed above passed after it.

### Fix-to-test map

| Review finding | Fix | Test evidence |
|---|---|---|
| 1. Ownership acquired too late | Lease acquisition moved before phase/task persistence and reconciliation | `runtime-integration.test.ts` > `a competing runner cannot alter the active owner's running task` |
| 2. Uncertain execution falsely marked reconciled | Side-effect classification persisted; interrupted side-effecting attempts become `UNKNOWN_OUTCOME` + task `BLOCKED` with `reconcile`; only read-only work is re-queued; explicit `recordReconciliation()` unlocks retry | `task-ledger.test.ts` > interrupted/orphan reconciliation test; `runtime-integration.test.ts` resume test |
| 3. Recovery decisions did not control retries | Runtime loop now retries only when `decideRecovery()` returns `retry: true` without human/reconcile requirements; otherwise it breaks with honest state | `runtime-integration.test.ts` > `autonomous policy rejection stops without retry`, `side-effecting worker failure records UNKNOWN_OUTCOME and blocks the task`; self-healing tests |
| 4. Persistence failures failed open | Task queue init/recovery failures and scheduler/ledger start failures now throw before dispatch | `runtime-integration.test.ts` > `a persistence failure before dispatch stops the run and never calls the executor`; `task-ledger.test.ts` > dynamic admission failure test |
| 5. Execution start not atomic | `beginTaskExecutionAtomic()` inserts the attempt and moves the task in one SQLite transaction; fallback remains for test doubles; reconciliation scans orphan `IN_FLIGHT` attempts | `task-ledger.test.ts` > atomic rollback test and orphan reconciliation test |
| 6. Verification accepted missing proof status | `proofStatus` must be present and in the confirmed set | `task-ledger.test.ts` > `verification failure cannot satisfy a verification-required contract` (added missing-status assertion) |
| 7. Explicit resume retry reused completed key | Retry key includes a stable checkpoint generation (`phase:<id>:retry:<checkpoint.createdAt>`) | `runtime-integration.test.ts` > `explicit resume retry of completed work uses a new execution identity and executes` |
| 8. Lease expiry without renewal/fencing | Lease heartbeat renews before expiry; store keeps a monotonic fencing token and old tokens cannot renew after takeover; ownership checks stop stale dispatch | `isolation-ownership.test.ts` > `lease renewal keeps ownership and a stale fencing token cannot renew after takeover` |
| P2 skipped phase left task running | Lifecycle allows `RUNNING -> SKIPPED`; returned skipped phase records task/attempt `SKIPPED` | `runtime-integration.test.ts` > `a returned skipped phase leaves task and execution skipped, not running` |
| P2 degraded LLM skip left state pending | Degraded skip records phase and task `SKIPPED` | `runtime-integration.test.ts` > `a degraded LLM-driven skip updates phase and task to SKIPPED` |
| P2 dynamic recommendation target discarded | `target` persisted on task and used to materialize the phase | `runtime-integration.test.ts` > `dynamic recommendation target is persisted and used by the materialized phase` |
| P2 recommendation phase association orphaned | Unknown `phaseId` rejected; unplanned associated tasks become `BLOCKED` | `recommendations.test.ts` > persisted target / invalid phase association |
| P2 dynamic phase persistence error swallowed | Task phase link is saved before plan mutation; failure leaves no runnable phase | `task-ledger.test.ts` > dynamic admission persistence failure |
| P2 scheduler only gated plan loop / under-configured | Runner selects the next eligible phase from the scheduler and supplies budget, capability availability, per-cycle cap and starvation threshold; resume supplies budget and starvation threshold | Existing instrumented scheduler test + suite |
| P2 task summary not authoritative | Final status appends task gaps and a clean phase outcome is downgraded/fails when task summary is partial/failed | `runtime-integration.test.ts` > missing evidence contract test; resume finalization tests |

### Scope clarifications recorded from the review

- **Task granularity:** the runtime currently creates one task per planned phase (`ensurePhaseTasks`). Multiple independently scheduled tasks inside one phase are not claimed.
- **Evidence counting:** a task evidence reference is a retained finding id, captured evidence package id, or verification result id attached to that task. A finding id counts toward `requiredEvidenceCount` as a reference to the retained finding. `verificationRequired` independently requires explicit confirmed proof status.
- **Ownership fencing scope:** lease renewal and fencing-token checks stop stale dispatch at phase and attempt boundaries and reject stale renewal. Per-row version checks on every engagement-store write are still not implemented; a single owner is enforced by the lease.

No test was skipped or weakened; three pre-existing tests were updated because they asserted the old unsafe behavior (automatic side-effecting retry, side-effecting failure as `FAILED`, and clean engagement status when a task contract failed).

## Earlier stage results (before review remediation)

- New behavioural suite (earlier): 59 pass, 0 fail, 301 expect() calls (7 files).
- Follow-up runtime orchestration integration (earlier): 101 pass across 10 files; full `workflow-runner.test.ts` 58 pass.
- Timing-sensitive test `does not wait on the worker ledger before committing the post-replan checkpoint` now synchronizes on the explicit `phase_start` event and is isolated from network auto-provisioning (`ARGUS_AUTO_PROVISION_CREDENTIALS=0` only for that test); its assertion is unchanged.
- Bridge/supervisor/executor regression (earlier, unchanged code): 117 pass, 0 fail.

## Remaining limitations

1. No live two-process overlapping assessment run with a killed Python worker during a side-effecting call. The interrupted/orphan paths are proven deterministically against the real SQLite store, and lease renewal/fencing is proven at the store and integration-test level.
2. Per-row optimistic locking on phase/task tables was not added; concurrency is controlled by the single-owner lease and fencing checks.
3. Report generation still does not render task-level summaries; task outcomes now affect the final status and gaps.
4. Live LLM/provider calls were not made; replan suggestions were stubbed in tests.
5. Existing verification authority, policy layer, planner, executor concurrency model, MCP bridge and excluded programmes were not modified.

## Final verdict

**REQUESTED CHANGES ADDRESSED — READY FOR RE-REVIEW, NOT FOR MERGE**

The independent review's P1 correctness and state-consistency findings have code fixes and focused behavioural tests. The branch remains unmerged pending re-review. The limitations above are recorded; live worker-kill and per-row locking remain out of this remediation.
