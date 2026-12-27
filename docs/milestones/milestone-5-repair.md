# Milestone 5 — autonomous code repair and independent verification

Status: implemented on `remediation/programme-2026-12-26` (starting from
`4ba8897d`, M4 accepted). Latest fixes: `316e6fd8` (OS sandbox, production
runner, mandatory verifier identity) + this commit (production-path LIVE
CHECK 5 rewrite, evidence and doc updates). Awaiting independent review.

> **LIVE CHECK 5 status:** the test was rewritten to exercise the production
> failure-reporting path (`reportInternalFailure` → registered production runner
> → real Code Refactor / Verifier turns). It has **not been re-run yet** — the
> `docs/milestones/milestone-5-evidence/live-check-5.txt` transcript is the
> earlier run that drove `orchestrateRepair` with injected deps. That old
> transcript is historical only and is not evidence for this path. See §5.

## 1. Implementation summary

A repair workflow built on the existing runtime, not a new framework:

- **Failure classification** (`src/argus/repair/workflow.ts`
  `classifyRepairFailure`) — deterministic: a security-assessment outcome (403,
  401, clean scan, "no findings") is **never** eligible, even when the error type
  looks like a defect; a genuine defect signal is eligible only with Argus source
  provenance (a stack frame in this repo, or an `argus.`-scoped component); a
  bare `TypeError` with no Argus frame is `unresolved`. Reuses the existing
  `self-maintenance/classification`.
- **Isolated repair workspace** (`createRepairWorkspace`) — a dedicated git
  worktree + branch from a recorded base commit, returned **with** the session
  metadata (`argus.repair`) that binds a repair session to that worktree.
- **Runtime isolation boundary** (`src/argus/repair/boundary.ts`) — the critical
  security requirement, enforced at the tool boundary (wired into
  `session/tools.ts` before every `execute`), not by prompt wording. A session
  carrying `argus.repair` metadata is refused: `edit`/`write`/`apply_patch`
  outside its worktree, any mutation inside the protected original investigation
  tree, and integrating git operations (`push`/`merge`/`rebase`/`cherry-pick`/
  `tag`/`worktree`/`checkout`-away/`switch`). Shell commands are parsed and
  refused on `cd`/`git -C` escapes, absolute or parent-relative paths, shell
  redirections to paths outside the worktree, and through command wrappers
  (`env`, `sudo`, `sh -c`, `nohup`, …); symlinks are resolved before the check
  so a link inside the tree cannot point outside it. A malformed binding fails
  closed; an ordinary session is unaffected.
- **OS-level shell confinement** (`src/tool/shell.ts` `run`) — a repair-bound
  session executes Bash **inside** `sandbox-exec` (macOS) with a profile
  (`repairSandboxProfile`) that denies all `file-write*` except the repair
  worktree, the repo's `.git` directory and a dedicated per-repair temp dir
  under the repair root (never the system temp root, no `/tmp` or `/etc`
  exemption). On a platform with no supported sandbox (`shellSandboxAvailable()`
  is false), repair Bash is **refused** rather than run unconfined.
- **Production repair runner** (`src/argus/repair/production-runner.ts`) —
  `installProductionRepairRunner()` is called at process startup in
  `src/index.ts`. It registers a runner that drives the real Code Refactor and
  Verifier turns, each in its own instance bound to the worktree (or the
  detached candidate checkout) with the `argus.repair` metadata. When no runner
  is registered, `defaultDeps()` yields an explicit error — an observable failed
  attempt, never a false success. The trigger stays fire-and-forget.
- **Autonomous failure-path trigger** (`src/argus/repair/autonomous.ts`) —
  `maybeStartAutonomousRepair` is called from `reportInternalFailure` after a
  failure is observed, gated by `ARGUS_AUTONOMOUS_REPAIR=1`, returns immediately
  and never throws into the caller.
- **Verifier identity mandatory** (`orchestrate.ts`) — `verification.checkedCommit`
  must exist and equal the exact candidate repair SHA. The Verifier runs on a
  detached `git worktree add --detach` checkout of the candidate; the checked SHA
  is derived from that checkout's actual git HEAD (never filled in by the
  wrapper) and the checkout is re-checked for immutability after verification.
  The Verifier session carries `mode: "verify"` and is read-only: no
  `edit`/`write`/`apply_patch`, no `task` delegation, and only read-only shell
  commands.
- **Handover + verdict** (`validateHandover`, `decideAfterVerdict`,
  `buildIntegrationHandover`) — the Code Refactor handover must name the repair
  commit + the isolated worktree/branch; a verifier verdict drives
  `await_user_approval` (VERIFIED / VERIFIED_WITH_LIMITATIONS), bounded
  `retry` (REJECTED / INSUFFICIENT_EVIDENCE) or `abandon`; the integration
  handover is explicitly `autoMerged: false`.
- **Verifier Code Repair Verification mode** — the `verifier` prompt now has a
  distinct Mode 2 alongside the preserved Mode 1 Security Verification.
- **Orchestration** (`src/argus/repair/orchestrate.ts`) — classification →
  worktree → code-refactor turn → handover validation → detached candidate
  checkout → verifier turn → identity check → decision. A rejected attempt
  launches a fresh attempt in its own branch, preserving all attempts/commits/
  verdicts, and stops at `maxAttempts`.

## 2. Files changed (this round)

| File | Change |
| --- | --- |
| `src/argus/repair/boundary.ts` | sandbox profile + `shellSandboxAvailable`, hardened shell checks, verifier read-only mode |
| `src/argus/repair/autonomous.ts` | `hasRepairRunner`/`setRepairRunner`, observable missing-runner error, trigger target seam |
| `src/argus/repair/orchestrate.ts` | detached candidate checkout, mandatory `checkedCommit`, immutability check, bounded retry loop |
| `src/argus/repair/production-runner.ts` | new: real Code Refactor / Verifier runner, `installProductionRepairRunner()` |
| `src/index.ts` | registers the production runner at startup |
| `src/session/tools.ts` | passes `repairBinding` into the tool context; gates every execute |
| `src/tool/shell.ts` | wraps repair Bash in `sandbox-exec`; refuses on unsupported platforms |
| `test/argus/repair/sandbox-and-runner.test.ts` | new: sandbox escapes, runner registration, verifier identity |
| `test/argus/repair/live-check-5.test.ts` | rewritten to the production failure-reporting path (gated) |

## 3. Existing functionality reused

`self-maintenance` classification/persistence/authority; the `Worktree` service
and `InstanceStore.provide` instance binding; `Session`/`SessionPrompt`/`TaskTool`;
the `session/tools.ts` boundary; the `verifier` role. No new worktree manager or
agent framework.

## 4. Tests executed

Complete per-file output in `docs/milestones/milestone-5-evidence/tests.txt`.

| Test | Result |
| --- | --- |
| `test/argus/repair/boundary.test.ts` | 9 pass |
| `test/argus/repair/boundary-hardened.test.ts` | 9 pass |
| `test/argus/repair/workflow.test.ts` | 13 pass |
| `test/argus/repair/runtime-gate.test.ts` | 2 pass |
| `test/argus/repair/orchestrate.test.ts` | 7 pass |
| `test/argus/repair/autonomous.test.ts` | 5 pass |
| `test/argus/repair/sandbox-and-runner.test.ts` | 6 pass |
| `test/argus/self-maintenance/` | 69 pass (7 files) |
| `test/tool/task.test.ts` | 22 pass |
| `test/session/prompt.test.ts -t "[M5]"` | 9 pass, 1 skip |
| `bun run typecheck` | clean |

Note on `test/session/prompt.test.ts`: the full file reports 7 failures in
pre-existing shell/cancellation tests (`loop waits while shell runs`, cancel and
subtask-metadata cases). These reproduce identically on `master` (verified with
the same command) and are unrelated to the M5 changes; the M5 case itself passes.

The sandbox tests exercise real writes through Python, Node, shell command
substitution, wrappers, redirections and a symlink pointing outside the worktree;
each escape leaves the outside filesystem untouched.

## 5. LIVE CHECK 5 (real agents)

Gated test `test/argus/repair/live-check-5.test.ts` (needs `ARGUS_LIVE_MODEL=1`
and `ARGUS_TEST_ALLOW_LIVE_LLM=1`) on a **test-only** injected defect:
`sum(values, offset)` ignores `offset`, in a throwaway git fixture — not
production Argus. It now exercises the real production path:

1. inject a controlled defect into a test-only Git fixture;
2. report it through `reportInternalFailure()`;
3. the registered production runner launches Code Refactor;
4. the repair session is bound to its own worktree (asserted distinct from the
   original repo);
5. Code Refactor reproduces, repairs, tests and commits;
6. the independent Verifier reviews the exact commit in its restricted context
   (`checkedCommit` asserted equal to the candidate commit, verdict asserted
   VERIFIED / VERIFIED_WITH_LIMITATIONS);
7. `reportInternalFailure()` returns without blocking (elapsed asserted < 500 ms,
   one in-flight repair) — the original investigation continues;
8. no merge or push (original `main` HEAD unchanged, `autoMerged` false);
9. a separate negative case reports an ordinary security outcome and asserts no
   repair branch or in-flight repair is created.

**Not yet re-run.** Per the remediation plan, LIVE CHECK 5 was held back pending
these corrections. `docs/milestones/milestone-5-evidence/live-check-5.txt` is the
earlier run that drove `orchestrateRepair` with injected deps; it is retained as
historical evidence only and does **not** demonstrate the production path.

## 6. Acceptance criteria

Status is based on executed evidence, not on the presence of functions.

| Criterion | Status | Evidence |
| --- | --- | --- |
| AC5.1 Genuine Argus defect | PASS | classification tests (eligible with provenance; bare TypeError unresolved) + orchestrate `argus_defect` |
| AC5.2 Investigation continues | PASS (deterministic) | `autonomous.test.ts` non-blocking, fire-and-forget start; in-flight repair recorded while caller continues. Real-model non-blocking is asserted in the LIVE CHECK 5 test, pending re-run |
| AC5.3 Repository isolation | PASS | boundary + hardened shell checks + real-git isolation test + sandbox escape tests (python/node/substitution/wrappers/redirs/symlink) + runtime-gate |
| AC5.4 Repair commit | PASS (workflow) / PENDING (real agent) | orchestrate test produces a real commit in the isolated worktree and validates the handover SHA; real Code Refactor commit is asserted in the LIVE CHECK 5 test, pending re-run |
| AC5.5 Independent verification | PASS (workflow) / PENDING (real agent) | detached checkout + `checkedCommit` mandatory/equality/immutability tests + read-only verifier context; real Verifier verdict is asserted in the LIVE CHECK 5 test, pending re-run |
| AC5.6 Rejected repair | PASS | real bounded retry test (attempt 1 REJECTED → attempt 2 in its own branch → VERIFIED) + retries stop at `maxAttempts` and abandon |
| AC5.7 No automatic integration | PASS | `autoMerged:false`; main HEAD unchanged in orchestrate + real-git tests; handover validation; retry tests assert no integration on abandon |
| AC5.8 Normal security failure | PASS | classification exclusion (403/401/clean scan) + orchestrate negative test + autonomous negative test (no branch, no in-flight repair) |

## 7. Remaining limitations

- The verifier turn parses the verdict from the model's reply text; a disarmingly
  worded reply could be mis-parsed (mitigated: the verifier prompt fixes the
  verdict vocabulary; `INSUFFICIENT_EVIDENCE` is the safe default).
- The retry loop now re-runs automatically up to `maxAttempts` (default 2) —
  this limitation from the prior round is **resolved** and covered by the
  AC5.6 retry tests above.
- The real-model end-to-end path (LIVE CHECK 5) has been rewritten but not yet
  re-executed; the deterministic suites + `bun typecheck` are the merge gate and
  the live check is gated separately.
- The OS shell sandbox is implemented for macOS `sandbox-exec`; on other
  platforms repair Bash is refused (by design) rather than run unconfined.

## 8. Regression assessment

`test/argus/self-maintenance/*` 69 pass; `test/tool/task.test.ts` 22 pass;
`test/session/prompt.test.ts` M5 case passes (unrelated pre-existing env/timeout
failures documented in §4); `bun typecheck` clean — the `session/tools.ts` gate,
the `shell.ts` sandbox and the verifier prompt change did not regress existing
behaviour.

## 9. Independent review

Previous review findings (commit `389ea71c`) addressed in `316e6fd8` and this
commit. **A fresh independent review is requested before treating M5 as
complete.**

## 10. Milestone verdict

**IMPLEMENTED — AWAITING INDEPENDENT REVIEW.** Deterministic evidence covers
AC5.1–AC5.8 at the workflow level, with the real-agent end-to-end (LIVE CHECK 5)
rewritten and pending re-run.
