# W1.1 workstream report — engagement binding and strict assessment boundary

- Date: 2026-12-17
- Branch: `feat/vulnbank-gap-closure`
- Worktree: `.worktrees/vulnbank-gap-closure` (base `master` at `6ee84d93`)
- Workstream: W1.1
- Status: implementation and focused checks complete, pending independent code review and live lab check. No commit or push.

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
- Subagents: share the TUI process and command-only registry filter; they reuse the same cached engagement.
- Evidence: `attach_run` writes the evidence file before finding rows and adds `evidence_file` to each row. Launcher and shim paths call it. Binary native tools return raw stdout to the caller but do not create finding rows; their raw stdout is not persisted through `attach_run` in this workstream.

## Checks run

- `python3 -m ruff check` on modified Python files → all checks passed.
- `python3 scripts/test_inventory.py --check` → inventory up to date.
- `python3 -m pytest tests/test_run_engagement.py tests/test_assessment_orchestrator.py tests/test_run_agent_tool.py tests/test_cve_finder.py tests/test_mcp_server_integration.py -q` → 60 passed.
- `bun run typecheck` in `Argus-Tui/packages/opencode` → passed.
- `bun test` on the 8 changed TUI test files (`argus-tools`, `argus-slash-command`, `tui-commands`, `tui-commands-assessment`, `intent-classifier`, `flag-flow-integration`, `zword-native-propagation`, `workflow-runner`) → 250 passed.

## Open items

- Independent code review is required before merge.
- Live lab check was not run. No authorized lab target or operator identity set was used, so the live acceptance item is unverified.
- Non-launcher native binary raw stdout persistence remains a follow-up decision.
- No commit or push was made.
