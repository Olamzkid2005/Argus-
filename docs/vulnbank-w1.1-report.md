# W1.1 workstream report — engagement binding and strict assessment boundary

- Date: 2026-12-17
- Branch: `feat/vulnbank-gap-closure`
- Worktree: `.worktrees/vulnbank-gap-closure` (base `master` at `6ee84d93`)
- Workstream: W1.1
- Status: implementation and focused checks complete; independent code review completed 2026-12-18 (see the post-review section); live lab check still pending. Committed on the branch; not pushed.

## Reuse audit

- `argus-workers/tools/run_engagement.py` remains the single engagement and evidence writer. No second store or evidence writer was added.
- `Argus-Tui/packages/opencode/src/argus/engagement/run-context.ts` already opened the engagement in the Python store. It now keeps one engagement for the whole run/process instead of one per target.
- `Argus-Tui/packages/opencode/src/tool/argus-tools.ts` already had a binding helper. It now binds every native tool, including path tools, and fails closed before spawn when no engagement exists.
- `argus-workers/tools/run_agent_tool.py` and `argus-workers/tools/scripts/delegate_shim.py` already attached findings through `attach_run`. Both now refuse unbound calls before tool execution.
- `argus-workers/mcp_server.py` already had engagement policy and scope checks when an engagement is present. The JSON-RPC `call_tool` transport now refuses calls with no engagement.
- Browser tools use the same native runner or `/verify`, which resolves the engagement from the finding store. Subagents use the same TUI process and registry, so they inherit the one run engagement.
- `/scan` was an alias of `/assess`. It was removed from the command registry, classifier slash list, and home-screen hints so `/assess`, `/recon`, and `/blitz` are the only pipeline starters.

## Changes

### TUI native runner

- `run-context.ts`: reuse the first engagement for every tool and target in a run; `ARGUS_ENGAGEMENT_ID` still wins and is never replaced.
- `argus-tools.ts`: require an engagement for all tools (including `targetKind: "path"`). Pass `ARGUS_ENGAGEMENT_ID` to every child. Add `--engagement-id` for launchers, delegate shims, and tools with an `engagement_id` parameter. Strip model-supplied `--engagement-id` so the run binding is authoritative. Refuse before spawn when no engagement is bound.

### Strict assessment boundary

- `tui-commands.ts`: `/assess` has only the `assess` slash alias.
- `intent-classifier.ts`: `scan` removed from `SLASH_COMMANDS`.
- `home.tsx`, `flag-strip.ts`, `tui-command-registry.tsx`: update hints and comments from `/scan` to `/assess`.
- Existing free-form chat test still verifies that an assessment-sounding chat message stays a conversation.

### Python wrappers, MCP, and workflow runner

- `run_agent_tool.py`: empty `--engagement-id` and empty `ARGUS_ENGAGEMENT_ID` now print a clear refusal and exit 2 before tool resolution. Output is a failure JSON envelope with no findings or evidence.
- `delegate_shim.py`: missing engagement prints a clear refusal and exits 2 before running any delegate. Known-tool validation still runs first, so an unknown delegate still reports `no delegate`.
- `mcp_server.py`: JSON-RPC `handle_call_tool` refuses calls without `engagement_id`. Unknown and disabled tools keep their existing results first.
- `workflow-runner.ts`: the `finding_verifier` bridge call now passes `engagementId` as the top-level call argument, matching the other MCP tool calls.

## Entry-path audit

- TUI chat tools: native runner fails closed without engagement; one run engagement is cached for all calls.
- Wrapper scripts and delegate shims: refuse unbound calls before execution; bound runs write findings and raw output through `attach_run`.
- MCP transport: external JSON-RPC `call_tool` refuses unbound calls. In-process `MCPServer.call_tool` stays an internal API used by the pipeline and unit fixtures; all production pipeline callers pass an engagement, and unbound wrapper/shim execution is now refused at the child process.
- Browser tools: native registry browser tools are bound by the native runner; `/verify` resolves the engagement from the finding and the managed browser session is scoped to that engagement.
- Subagents: share the TUI process and command-only registry filter; they reuse the same cached engagement. `ToolRunner`, the worker-side delegation path, forwards its own `engagement_id` as `ARGUS_ENGAGEMENT_ID` to child shims so subagent tool runs stay bound.
- Evidence: `attach_run` writes the evidence file before finding rows and adds `evidence_file` to each row. Launcher and shim paths call it. Binary native tools return raw stdout to the caller but do not create finding rows; their raw stdout is not persisted through `attach_run` in this workstream.

## Checks run

- `python3 -m ruff check` on modified Python files → all checks passed.
- `python3 scripts/test_inventory.py --check` → inventory up to date.
- `python3 -m pytest tests/test_run_engagement.py tests/test_assessment_orchestrator.py tests/test_run_agent_tool.py tests/test_cve_finder.py tests/test_mcp_server_integration.py -q` → 60 passed.
- `bun run typecheck` in `Argus-Tui/packages/opencode` → passed.
- `bun test` on the 8 changed TUI test files (`argus-tools`, `argus-slash-command`, `tui-commands`, `tui-commands-assessment`, `intent-classifier`, `flag-flow-integration`, `zword-native-propagation`, `workflow-runner`) → 250 passed.

## Post-review verification (2026-12-18)

Independent review against the plan's acceptance criteria found one production
path that the new unbound refusal broke:

- `tools/tool_runner.py` is the production dispatch path for delegation and
  `repo_scan` specialists. It ran `delegate_shim.py` (eslint, gosec, phpcs,
  bandit, brakeman, spotbugs, pip-audit, wpscan, ai-surface) with no engagement
  binding, so the new refusal exited 2 and the scans produced nothing.
- Fix: `ToolRunner._locked_env` now sets `ARGUS_ENGAGEMENT_ID` from the
  runner's own `engagement_id` (never from the parent environment), and
  `delegate_shim` exit 3 (scan complete, attach failed) is treated as a success
  with a visible persistence warning, matching the MCP and native runners.
- `tools/tool_health_check.py` no longer raises when a test leaves a stub
  module without `__spec__` in `sys.modules` (randomized-order crash).
- `tests/tool_verification_specs.py` now binds each live tool verification run
  to a throwaway engagement in an isolated store, and judges a JSON stdout
  contract before combined stderr logs.

Additional checks on the rebased branch (onto `master` at `48b3549c`):

- `tests/test_all_tool_verification.py` (all generated tools) → passed after
  the harness fix (previously 23 failures from the unbound refusal).
- `tests/test_stage4_real_boundary.py` against a disposable PostgreSQL test
  database → 24 passed (previously 3 failures: eslint findings missing because
  ToolRunner called the shim unbound).
- `tests/test_tool_runner.py tests/test_async_tool_runner_policy.py` → 79 passed.
- Focused W0/W1 batches (327 tests) → passed; 5 skipped only for no reachable
  PostgreSQL in the clean worktree.
- Full Python suite on the clean rebased worktree
  (`pytest tests/ -m "not requires_db and not requires_redis and not e2e and not docker" -q`)
  → **9842 passed, 391 skipped, 14 xfailed, 0 failed** (the earlier run's 23 tool
  verification failures and the randomized-order health-check crash are gone;
  DB-only suites skip as they do in CI without `DATABASE_URL`).
- `tests/test_verification_persistence_p6_pg.py tests/test_verification_persistence.py`
  against a real PostgreSQL test database → 11 passed (covers the new browser
  proof persistence row).
- Rebased branch Bun checks: `bun run typecheck` passed, `bun lint` 0 errors,
  branch-relevant suites (browser unit, workflow-runner, verify-flow,
  argus-tools, tui-commands, intent-classifier, config, mcp-client,
  flag-flow) → 728 passed, 0 failed. Earlier full Bun suite on the branch →
  2653 passed, 2 skipped, 0 failed.

## Open items

- Independent code review: completed 2026-12-18 against the plan's acceptance
  criteria (see the post-review section).
- Live lab check was not run. No authorized lab target or operator identity set was used, so the live acceptance item is unverified.
- Non-launcher native binary raw stdout persistence remains a follow-up decision.
- `engagementForRun` caches one engagement per process; a long-lived TUI
  process reuses the first engagement for later free-form targets by design.
- Pushed to `origin` only when the operator asks.
