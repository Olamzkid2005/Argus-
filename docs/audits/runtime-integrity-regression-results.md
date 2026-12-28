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
- Full Python pytest suites were not run. Only static inspection of the Python
  files was done; no Python files were changed.
- PostgreSQL integration tests and migration tests: no schema changes and no
  local PostgreSQL test database was used.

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
- Workstreams 4-9 remain open as listed in the remediation report.
