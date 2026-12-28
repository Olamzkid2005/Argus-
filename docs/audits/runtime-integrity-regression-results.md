# Runtime Integrity — Regression Results

All commands below were run from the isolated worktree
`.worktrees/fix-runtime-integrity-investigation-governance` on branch
`fix/runtime-integrity-investigation-governance`. No test was skipped or
weakened to make a change pass.

## What was run

### Python (pytest)
The existing virtualenv at
`/Users/mac/Documents/Argus-/argus-workers/.venv/bin/pytest` was used from the
worktree's `argus-workers` directory.

- `tests/test_runtime_integrity_governance.py`: **5 passed**.
  Covers WS4 graph-sync terminal bound, WS5 stale verified flag objective,
  WS6 local SPEC recall without tenant, WS7 duplicate hypothesis merge, and
  WS9 stale `completed_at`.
- `tests/test_ctf_ledger.py tests/test_spec_cross_engagement.py
  tests/test_spec_identity.py tests/test_investigation_objectives.py`:
  **41 passed, 1 skipped** (the existing PostgreSQL-DSN test skips because no
  local PostgreSQL is configured).
- `tests/test_offensive_investigation_strategy_engine.py -k "f16 or f20 or
  f21"`: **6 passed, 35 deselected**.
- `tests/test_ctf_ledger.py tests/test_hypothesis_engine.py`: **23 passed**.
- `tests/test_autonomous_supervision.py -k "c4_02 or c4_03 or c4_04"`:
  **3 passed, 22 deselected** (after the WS5 terminal-status guard).
- `tests/test_run_intel_brief.py tests/test_autonomous_supervision.py
  tests/test_engagement_closeout.py`: **71 passed, 2 skipped** (existing
  PostgreSQL/pgserver skips).
- `tests/test_hypothesis_engine.py tests/test_hypothesis_pipeline.py
  tests/test_hypothesis_repository.py tests/test_hypothesis_e2e_integration.py
  tests/test_spec_cross_engagement.py tests/test_spec_experience.py`:
  **92 passed, 19 skipped** (existing PostgreSQL/DSN skips).

### TypeScript (bun:test)
TUI dependencies were linked read-only from the original tree
(`Argus-Tui/node_modules` and `Argus-Tui/packages/opencode/node_modules`) into
the worktree for the duration of the test run; the links were removed after.

- `bun test --timeout 20000 test/argus/unit/auto-brief.test.ts
  test/argus/unit/security/ test/tool/task.test.ts
  test/argus/unit/reporting/generator.test.ts
  test/argus/unit/engagement/reconciliation.test.ts`: **97 passed, 0 failed,
  375 expect() calls** across 7 files. Covers WS1 shell/webfetch egress
  decisions (including wrappers, grouping, heredocs, piped code and single `&`),
  WS2 target-host binding (including bare host:port targets), WS8 bare
  `retrieve=true` + `task_id`, the auto-brief graph-hypotheses fallback, and
  existing reporting and reconciliation suites.
- During the first combined run, the existing test `description hides denied
  subagents for the caller` timed out at 5s under load. It passed when run
  alone and in the final run with `--timeout 20000`.
- TypeScript syntax/transpile check passed with
  `bun build --no-bundle --outfile /tmp/...` for `task.ts`, `auto-brief.ts`,
  `task.test.ts`, `shell-egress.ts`, `shell-egress-runtime.ts`,
  `runtime-telemetry.ts`, and `run-context.ts`.

### Earlier standalone pure-logic checks
A standalone `bun run` script (no external packages) verified the WS1/WS2
logic before the committed bun tests were run: unauthorized and authorized
curl, python network requests, script files, nested `bash -c`, local commands,
unresolvable destinations, webfetch allow/deny, `targetHost` canonicalization
and `canReuseEngagement`. Result: **ALL PURE TS CHECKS PASSED**.

## PostgreSQL run (after merge to master)

PostgreSQL 15 was available locally. The Python 3.11 venv with `pgserver` was
used for the database suites. Migrations were run against the app database
(`argus_pentest`) and the test database (`argus_audit`); both had no pending
migrations. `argus_audit` has one historical failed row for the old filename
`065_investigation_intelligence.sql` (now `065b_...`), which is not a current
migration and had no pending replacement.

- `pytest -m requires_db`: **150 passed, 0 failed, 0 skipped** (against
  `argus_audit`).
- Graph/delegation/control-plane group from CI: **281 passed**.
- Continuity, SPEC live/PostgreSQL, resume, trust-chain and intelligence
  group: **317 passed**.
- SQLite coordination suite: **199 passed**.
- `estate_peer_bridge.py --selfcheck` (untracked assessment script): all
  fixture checks passed.

Two PostgreSQL failures were found and fixed:
- `coordination/store.py`: `result_validated` was written as an integer
  `0`/`1` into the Boolean PostgreSQL column added by migration 068. It now
  passes a Boolean, which still maps to `0`/`1` in SQLite.
- `tests/test_shared_intelligence_pg.py`: the `_record_subtask` helper passed
  no canonical objective id, so the delegation store rejected it. The helper
  now creates an `investigation_objectives` row for the engagement and passes
  its id.

## What could NOT be run

- The full TUI `bun test` suite: only the targeted files above were run, not
  the whole repository test tree.
- TypeScript typecheck (`tsc`): the worktree has no installed type packages
  of its own; only transpile checks were done.
- The full Python test suite (thousands of tests) and PostgreSQL integration
  tests: no PostgreSQL test DSN was used. No schema changes were made.
- Browser / end-to-end flows against a live target.

## Skips / failures

- No failing assertion remains in the checks that were run.
- One pre-existing PostgreSQL-DSN test is skipped because no DSN is configured.
- No test assertion was removed or weakened. New assertions were added to
  `shell-egress.test.ts`, `run-context-target-binding.test.ts`,
  `task.test.ts`, and `test_runtime_integrity_governance.py`.

## Review fixes made after the first test run

- `splitSegments` in `shell-egress.ts` split on `;` inside quotes, so
  `python3 -c "import urllib.request; ...('https://literal/api')"` lost its
  literal destination and was refused as unverifiable. It now splits only
  outside single and double quotes; a regression test was added. The
  `allowTarget` test helper now supports `*.domain` patterns like production.
- `webfetch` allowed decisions now fail closed if the audit record cannot be
  written, and emit an activity event like shell decisions.
- Activity payloads now include `unsuccessful`, matching
  `evaluate_investigation`'s input contract.
- The WS5 refresh no longer attempts the illegal `verified -> blocked`
  transition when a refreshed proof is invalid; the objective audit reports
  the mismatch and blocks completion.
- Second review: the WS5 stale-proof check compared only the first stored
  evidence reference, so a refreshed proof kept re-verifying on every seed
  once old references were retained. It now checks whether the ledger reference
  is already in the stored references; a test asserts an unchanged ledger does
  not emit another `objective.verified` event. A test was added for the
  auto-brief `graph.hypotheses` fallback.
- Line-by-line review (third pass): closed shell egress bypasses through a
  single `&`, wrapper commands, grouping/negation, `eval`, bundled shell `-c`
  options, unreadable interpreter scripts, heredoc bodies and code piped to an
  interpreter; fixed bare `host:port` targets being treated as local paths in
  engagement reuse. Regression tests were added for each case; the combined
  TUI run is now 97 passed, 0 failed.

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
- Native TUI findings/evidence are still not written directly into the Python
  canonical investigation graph; the graph reconciles the Python engine's
  persisted observations, hypotheses and objectives.
