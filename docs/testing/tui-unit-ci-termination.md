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

Two of the failures contain the runner's own message:

> The runner has received a shutdown signal. This can happen when the runner
> service is stopped, or a manually started run is canceled.

That message is emitted by the Actions runner, not by Bun or the test suite.
The job was not cancelled (`conclusion: failure`, `Complete job: success`), and
the next run of the *same tree* passed.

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
