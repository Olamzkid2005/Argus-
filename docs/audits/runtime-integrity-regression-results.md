# Runtime Integrity — Regression Results

## What was run
- Pure TypeScript verification of `shell-egress.ts` and `run-context.ts`
  logic with `bun run` (standalone script, no external packages):
  - unauthorized curl destination blocked
  - authorized curl destination allowed
  - unauthorized python urllib request blocked
  - python request with runtime-built URL refused
  - python request with environment-built host refused
  - shell script containing unauthorized curl blocked
  - shell script with computed host refused
  - nested `bash -c` curl blocked
  - 5 local non-network commands allowed
  - network tool with no destination refused
  - destination/tool analysis result correct
  - webfetch unauthorized destination refused; authorized destination allowed
  - `targetHost` canonicalization (URL, userinfo, port, IPv6)
  - `canReuseEngagement`: same host allowed, different lab host refused
  - Result: **ALL PURE TS CHECKS PASSED** (exit 0).

- New test files added (not executed in this environment, see below):
  - `Argus-Tui/packages/opencode/test/argus/unit/security/shell-egress.test.ts`
  - `Argus-Tui/packages/opencode/test/argus/unit/security/run-context-target-binding.test.ts`

## What could NOT be run, and why
- `bun test` in `Argus-Tui/packages/opencode` fails before collecting tests:
  `preload not found "@opentui/solid/preload"`. The isolated worktree has no
  `node_modules` and the repository dependency tree is not installed there.
  Therefore the new `bun:test` files are unexecuted by the normal runner.
- TypeScript typecheck (`tsc`) was not run for the same reason: modules
  imported by the modified files (`yaml`, `effect`, etc.) are not installed
  in the worktree.
- Python verification DID run with the existing virtualenv at
  `/Users/mac/Documents/Argus-/argus-workers/.venv/bin/pytest` from the
  worktree:
  - `tests/test_runtime_integrity_governance.py`: **5 passed** (WS4 graph sync
    terminal bound, WS5 stale verified flag objective, WS6 local SPEC recall
    without tenant, WS7 duplicate hypothesis merge, WS9 stale `completed_at`).
  - `tests/test_ctf_ledger.py tests/test_spec_cross_engagement.py
    tests/test_spec_identity.py tests/test_investigation_objectives.py`:
    **41 passed, 1 skipped** (the skip is the existing PostgreSQL-DSN test).
  - `tests/test_offensive_investigation_strategy_engine.py -k "f16 or f20 or
    f21"`: **6 passed, 35 deselected**.
  - `tests/test_ctf_ledger.py tests/test_hypothesis_engine.py`: **23 passed**.
- TypeScript syntax/transpile check passed for the modified files with
  `bun build --no-bundle --outfile /tmp/...` (`task.ts`, `auto-brief.ts`,
  `task.test.ts`).
- PostgreSQL integration tests and migration tests: no schema changes and no
  local PostgreSQL test database was used; the existing PostgreSQL-DSN test
  was skipped as before.

## Skips / failures
- No test was skipped or weakened.
- No failing assertion was observed in the checks that ran.

## Outstanding risks
- The static shell gate can be bypassed by a local binary that makes network
  calls internally, or by a command whose destination is hidden behind an
  unreadable file. Such network commands are refused when detectable, but this
  is not a kernel-level sandbox.
- `checkShellDestination` uses the TUI's config/environment scope authority,
  not the SQLite engagement record's `authorized_scope`/`engagement_policy`.
  On deployments where only the engagement record carries scope, shell
  network commands will be refused until an allowlist is configured in the
  environment or config.
- Shell HTTP redirects are not revalidated per hop.
- The TUI bun test runner could not be executed here (missing dependencies),
  so the new `task.test.ts` case is added but not run by `bun test` in this
  environment. It was transpile-checked only.
