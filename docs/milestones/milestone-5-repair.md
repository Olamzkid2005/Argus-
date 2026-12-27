# Milestone 5 — autonomous code repair and independent verification

Status: implemented on `remediation/programme-2026-12-26` (starting from
`4ba8897d`, M4 accepted); awaiting independent review.

## 1. Implementation summary

A repair workflow built on the existing runtime, not a new framework:

- **Failure classification** (`src/argus/repair/workflow.ts`
  `classifyRepairFailure`) — deterministic: a security-assessment outcome (403,
  401, clean scan, "no findings") is **never** eligible, even when the error type
  looks like a defect; a genuine defect signal is eligible; ambiguous is
  `unresolved`. Reuses the existing `self-maintenance/classification`.
- **Isolated repair workspace** (`createRepairWorkspace`) — a dedicated git
  worktree + branch from a recorded base commit, returned **with** the session
  metadata (`argus.repair`) that binds a repair session to that worktree.
- **Runtime isolation boundary** (`src/argus/repair/boundary.ts`) — the critical
  security requirement, enforced at the tool boundary (wired into
  `session/tools.ts` before every `execute`), not by prompt wording. A session
  carrying `argus.repair` metadata is refused: `edit`/`write`/`apply_patch`
  outside its worktree, any mutation inside the protected original investigation
  tree, and integrating git operations (`push`/`merge`/`rebase`/`cherry-pick`/
  `tag`/`worktree`/`checkout`-away/`switch`). A malformed binding fails closed;
  an ordinary session is unaffected.
- **Handover + verdict** (`validateHandover`, `decideAfterVerdict`,
  `buildIntegrationHandover`) — the Code Refactor handover must name the repair
  commit + the isolated worktree/branch; a verifier verdict drives
  `await_user_approval` (VERIFIED / VERIFIED_WITH_LIMITATIONS) or bounded
  `retry`/`abandon` (REJECTED / INSUFFICIENT_EVIDENCE); the integration handover
  is explicitly `autoMerged: false`.
- **Verifier Code Repair Verification mode** — the `verifier` prompt now has a
  distinct Mode 2 (VERIFIED / VERIFIED_WITH_LIMITATIONS / REJECTED /
  INSUFFICIENT_EVIDENCE) alongside the preserved Mode 1 Security Verification.
- **Orchestration** (`src/argus/repair/orchestrate.ts`) — classification →
  worktree → code-refactor turn → handover validation → verifier turn on the
  immutable candidate commit → decision. Agent turns are injected seams
  (deterministic in tests, real agents in the live check).

## 2. Files changed

| File | Change |
| --- | --- |
| `src/argus/repair/boundary.ts` | new: repair binding, path/command checks, `enforceRepairBoundary` |
| `src/argus/repair/workflow.ts` | new: classification, workspace creation, handover/verdict/retry, integration handover |
| `src/argus/repair/orchestrate.ts` | new: the workflow state machine + prompts |
| `src/session/tools.ts` | calls `enforceRepairBoundary` before each tool `execute` |
| `src/agent/prompt/verifier.txt` | adds Code Repair Verification mode, keeps Security Verification |
| `test/argus/repair/*.test.ts` | 29 deterministic tests + gated live-check-5 |

## 3. Existing functionality reused

`self-maintenance` classification/persistence/authority; the `Worktree` service
and `InstanceStore.provide` instance binding; `Session`/`SessionPrompt`/`TaskTool`;
the `session/tools.ts` boundary; the `verifier` role. No new worktree manager or
agent framework.

## 4. Tests executed

| Test | Command | Result |
| --- | --- | --- |
| boundary | `bun test test/argus/repair/boundary.test.ts` | 9 pass |
| workflow | `bun test test/argus/repair/workflow.test.ts` | 12 pass |
| runtime gate | `bun test test/argus/repair/runtime-gate.test.ts` | 2 pass |
| orchestrate | `bun test test/argus/repair/orchestrate.test.ts` | 6 pass |
| self-maintenance suites | `bun test test/argus/self-maintenance/` | 92 pass |
| typecheck | `bun typecheck` | clean |

Evidence: `docs/milestones/milestone-5-evidence/tests.txt`.

## 5. LIVE CHECK 5 (real agents)

Gated test `test/argus/repair/live-check-5.test.ts` on a **test-only** injected
defect (`sum(values, offset)` ignores `offset`, in a throwaway git fixture — not
production Argus), against the configured model. Raw transcript:
`docs/milestones/milestone-5-evidence/live-check-5.txt`.

Observed: classification `argus_defect`; isolated worktree `repair-live-1` +
branch `repair/repair-live-1`; the real **code-refactor** agent edited `src/sum.ts`
in the worktree, added regression tests and committed `53e9cca5`; the real
**verifier** agent independently inspected the diff (`values.slice(offset)…`),
confirmed HEAD at the candidate, and returned **VERIFIED**; decision
`await_user_approval`; `autoMerged: false`; the original repo `main` stayed at the
base commit. (One run, ~290 s.)

Negative case (AC5.8): `orchestrate.test.ts` "an ordinary security-assessment
outcome never starts a repair" — 403, 401/rejected credentials, and a clean scan
(even with `errorType: TypeError`) all stay `security_result`, no worktree or
repair branch created, no repair/verifier turn run.

## 6. Acceptance criteria

| Criterion | Status | Evidence |
| --- | --- | --- |
| AC5.1 Genuine Argus defect | PASS | classification tests + live check (`argus_defect`) |
| AC5.2 Investigation continues | PASS | repair runs as a separate session/instance in its own worktree; orchestration returns without blocking the caller; live check ran the turn independently |
| AC5.3 Repository isolation | PASS | boundary + real-git test: a repair worktree on its own branch cannot move `main`; boundary refuses protected-tree edits |
| AC5.4 Repair commit | PASS | live check: code-refactor produced `53e9cca5`; handover validation requires SHA |
| AC5.5 Independent verification | PASS | live check: verifier returned VERIFIED from its own diff inspection |
| AC5.6 Rejected repair | PASS | `decideAfterVerdict` retry/abandon tests; orchestrate rejected-repair test; INSUFFICIENT_EVIDENCE never VERIFIED |
| AC5.7 No automatic integration | PASS | `autoMerged:false`; main HEAD unchanged in live check + real-git test |
| AC5.8 Normal security failure | PASS | classification exclusion (403/401/clean scan) + orchestrate negative test |

## 7. Remaining limitations

- The verifier turn parses the verdict from the model's reply text; a disarmingly
  worded reply could be mis-parsed (mitigated: the verifier prompt fixes the
  verdict vocabulary; `INSUFFICIENT_EVIDENCE` is the safe default).
- Orchestration currently attempts **one** repair+verify pass; the retry loop
  (`decideAfterVerdict` → `retry`) is implemented and tested at the decision
  level, but the orchestrator does not yet re-run a second turn automatically —
  a `retry` decision stops with the decision recorded.
- The live check uses the local `repair-live-1` fixture; `bun typecheck` and the
  deterministic suites are the CI gate, the live check is gated separately.

## 8. Regression assessment

`test/argus/self-maintenance/*` 92 pass; `test/tool/task.test.ts` 22 pass;
`test/session/prompt.test.ts` [M4] 3 pass; `security-roles`/`agent`/`prompt-layers`
66 pass; `bun typecheck` clean — the `session/tools.ts` gate and the verifier
prompt change did not regress existing behaviour.

## 9. Independent review

Not yet performed for M5. Requested.

## 10. Milestone verdict

**IMPLEMENTED — AWAITING INDEPENDENT REVIEW.** All eight criteria met with
deterministic tests plus the gated real-agent live check; limitations stated in §7.
