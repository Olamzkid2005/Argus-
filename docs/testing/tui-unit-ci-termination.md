# `unit (linux)` exit 143 — investigation record

The Argus-TUI job `unit (linux)` (`.github/workflows/lint.yml`, job `argus-unit`)
intermittently ends with **exit code 143 (SIGTERM)** and no failing assertion.
This note records what was measured, what was ruled out, and how to triage the
next occurrence.

## Symptom

- The `Run argus unit tests` step exits 143; the job conclusion is `failure`.
- The log stops at an arbitrary test-file boundary. In every failure inspected
  it ended inside `test/argus/unit/cli.test.ts`, the slowest file in the suite
  (it spawns real Python MCP workers).
- No `(fail)` line and no Bun summary are printed.
- 110–135 seconds after the last line, the runner reports the termination.

## Evidence

| Run | Commit | Job | Result | Log at termination |
| --- | --- | --- | --- | --- |
| `47072789500` (AEE PR #38) | `6e7e9c72` | `144136512062` | exit 143 | stops after `tools handler` pass |
| `47061606362` (push to `master`) | `d2a56385` | `144098529478` | exit 143 | stops after `workflows handler` pass |
| `46918958904` (push to `master`) | pre-AEE | `143595230869` | exit 143 | stops after `workflows handler` pass |
| `47083554809` (dispatch, same tree) | `d2a56385` | `144173913438` | **success (3m15s)** | full suite, JUnit report published |
| `47986320982` (push to `master`) | `d9d63a2f` | `147207822820` | exit 1, **one real failure** | `edge-cases.test.ts` “enters degraded mode …” timed out at its 10s budget |
| `47987842100` (push to `master`) | `af45ccb2` | `147212812621` | exit 143 | stops at the end of the `Run argus unit tests` step; no `(fail)`, no JUnit report |
| `48091960407` (dispatch, same tree) | `af45ccb2` | `147568189856` | exit 1, **one real failure** | `evidence-flow.test.ts` “EvidenceCollector saves response artifact to disk” timed out (details below) |
| `48100875167` (push to `master`) | `71378783` | `147600188953` | exit 1, **two failures** | `edge-cases.test.ts` “enters degraded mode …” timed out at 10s, reported at 130s; `handler-deadline.test.ts` “reports timeout at its own deadline” measured 1093.5ms against a 1000ms bound |

Two of the failures contain the runner's own message:

> The runner has received a shutdown signal. This can happen when the runner
> service is stopped, or a manually started run is canceled.

That message is emitted by the Actions runner, not by Bun or the test suite.
The job was not cancelled (`conclusion: failure`, `Complete job: success`), and
the next run of the *same tree* passed.

## Two distinct failure modes (2026-12-08)

The 2026-12-08 occurrences on `master` separate this into two problems that must not be
conflated.

**1. A real test hang, fixed.** `d9d63a2f` failed `unit (linux)` with exit 1 and a genuine
failure: `test/argus/regression/edge-cases.test.ts` → “enters degraded mode after the maximum
failed restart attempts” hit its 10s budget. Entering degraded mode schedules a real 60s recovery
cooldown, and each failed recovery reschedules another, so the test's async resources stayed open
long after its assertions finished in milliseconds. `af45ccb2` sets
`ARGUS_DEGRADED_RECOVERY_COOLDOWN_MS=1000` (the supervisor's minimum) for that case and restores
the previous value afterwards; the case now passes locally in ~4 ms and no longer appears in any
CI log.

**2. A delayed timeout, not yet explained.** The exit-143 run on `af45ccb2` was followed by a
`workflow_dispatch` of the *same tree* ([`48091960407`](https://github.com/Olamzkid2005/Argus-/actions/runs/48091960407)),
which failed on a different test:

```
15:20:29.164  (pass) … saves request artifact to disk [39.74ms]
15:22:23.261  (fail) … saves response artifact to disk [114091.75ms]
              ^ this test timed out after 30000ms.
15:22:23.261  (pass) … captures screenshot to disk [3.82ms]
```

Measured from the job log rather than inferred:

| Measurement | Value |
|---|---|
| Tests in the job | 2,105 |
| Tests slower than 5s | 4 — the four reporter lines of that one failure |
| Slowest passing test | 3.12s (LLM report batching, concurrency-limited) |
| Test that ran immediately after the failure | 3.82ms |
| Wall time from the previous test to the failure being reported | 114.10s |
| Bun's configured per-test timeout | 30s |

So one operation stalled for ~114s while every other test in the same process ran at normal
speed, and Bun's own 30s timeout was reported 84s late. `saveResponse` is a
`checkStorageLimit` → `mkdir` → `writeFile` sequence on a freshly created temp directory with no
synchronous work in it, so the code does not explain the stall; a process that is frozen and then
rescheduled does explain both the late timer *and* the fast tests around it. That remains a
hypothesis, not a measurement — the runner's own scheduling is not visible from the job log. The
lever it points at is `bun test` running all 146 files in parallel on a shared runner
(`--concurrency` is not set), which no local run reproduces.

**What this changes about the runbook.** Step 4 previously said “a pass on an unchanged tree is
the expected signature of a preempted/recycled runner”. That no longer holds: two consecutive runs
of `af45ccb2` both failed, on two different tests, both timeout-shaped. A re-dispatch now
separates a code failure (same test fails again) from an environment failure (a different test
times out), but it no longer proves the tree is green.

**Third occurrence, and one real defect it exposed.** `71378783` failed with two entries. The
stall repeated: the degraded-mode case, whose own budget is 10s, was reported at 130,339ms — the
same freeze signature, in a different test, in a file whose remediation had already landed. The
second entry was a genuine test defect worth fixing rather than blaming on the runner:
`settleWithin > reports timeout at its own deadline` gives the helper a 25ms deadline and then
required the whole round trip to finish inside **1000ms**; on a loaded runner it took 1093.5ms and
failed. A 75ms margin on a scheduler-dependent bound measures the runner, not the helper, so the
bound is now half the enclosing 5s test timeout (2500ms): still well inside the boundary the test
exists to protect, no longer a lottery.

**Net effect on the two modes.** Mode 1 (real test hang) is fixed twice over. Mode 2 (delayed
timeout) has now been seen at 114s and 130s on two different tests, in three consecutive red runs,
with no repository change reproducing it locally. Treat it as environment until a run shows the
same *test* stalling twice.

## What was ruled out

- **A failing test.** No `(fail)` line exists in any exit-143 log. Runs that do
  contain failures (`47068213787`: `checkNativeScope`,
  `runRegistryInvocation`) fail with exit 1 and a normal summary instead.
- **A job timeout.** No `timeout-minutes` is configured for the job or the
  workflow; the kill happens ~2.5 minutes in, not at a configured boundary.
- **Docker.** The runner has the Docker CLI, but `docker compose up` for
  `juice-shop`/`dvwa` fails. `targets.test.ts` catches that in `beforeAll`,
  leaves `targetsStarted = false`, and every Docker-dependent test returns
  early. The suite continues past the Docker errors and the tests pass.
- **A missing worker dependency.** Python dependencies are installed by the
  workflow, and the worker-driven CLI tests in `cli.test.ts` pass before the
  termination in the runs where they are reached.
- **A leaked child keeping Bun alive.** Standing alone, `bun test` exits even
  with a spawned child still running (checked with `node:child_process` and
  piped stdio on Bun 1.3.14), and the local suite exits normally.

## Repo-side hazard fixed alongside

`cli.test.ts`'s `tools handler` smoke test raced the handler against a **30s**
deadline while declaring a **15s** test timeout. A slow worker therefore made
Bun's timeout fire first, with `getTools()` still pending; Bun then kills the
test and the worker it spawned mid-cleanup instead of letting the test report
`timeout`. The other handler smoke tests already had their deadline below the
test timeout.

The race is now the shared `settleWithin` helper, with every deadline strictly
below its test timeout (5s/10s against 20s), and the helper attaches a rejection
handler to the losing promise. `test/argus/unit/handler-deadline.test.ts`
covers the helper directly (completed, caught, deadline, and late rejection).

This removes the only reproducible way the suite itself could hand Bun a
live-worker timeout. It does **not** explain the external runner shutdown
message above, and it is not claimed to.

## Triage runbook

1. Open the failing job's annotations first; they do not require an
   authenticated session.
   `gh api repos/<owner>/<repo>/check-runs/<job-id>/annotations`
2. Search the log for `shutdown signal` and for `(fail)`.
3. Compare against `master` at the same commit range. If `master` shows the same
   exit 143 with no failing test, treat it as runner infrastructure, not a
   regression in the branch.
4. Re-dispatch the workflow on the same SHA
   (`gh workflow run lint.yml --ref <branch>`) and compare. A pass on an
   unchanged tree is the expected signature of a preempted/recycled runner.
5. To get the runner's own diagnostics, set the repository variable
   `ACTIONS_RUNNER_DEBUG=true` before re-running; the log archive then contains
   `runner-diagnostic-logs/` with the shutdown reason.

## Remaining limitation

The termination could not be reproduced locally: the full suite (122 files,
1,895 tests) completes under `CI=true` on Bun 1.3.14. The evidence available
from the hosted runner points to an external shutdown; no repository change can
prevent a VM-level termination. The deadline fix above is the only code-level
contributor that could be reproduced and removed.

Re-measured 2026-12-08 on this workstation, the whole suite ran 2,158 tests across 146 files in
654s with 3 failures, all of them terminal-spawning e2e cases that are environment-gated
(`launcher.test.ts` skips under `CI=true`; `cli-doctor.test.ts` is not gated and hangs for 150s on
macOS, which is a separate local-only finding). No 100s-scale stall appeared locally in any run, so
the delayed-timeout mode above is still only observable on the hosted runner.
