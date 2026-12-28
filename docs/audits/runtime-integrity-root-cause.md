# Runtime Integrity — Root-Cause Report (Tarnblisset, 2026-12-28)

Baseline: `master` @ `58b5fabf7db9848ee7977512f8fdf1b672eb3e2e`.
Scope of this report: problems that were traced to concrete code during this
investigation. Items that were not traced to code are marked as open, not as
defects.

## 1. Execution governance bypass through the TUI shell and webfetch tools

**Observed problem:** the engagement reported `grants_execution: false`, a
`deny_all` policy, and an empty scope/target. The agent then used the `bash`
tool with `curl` and `python3` for state-changing requests.

**Affected components:**
- `Argus-Tui/packages/opencode/src/tool/shell.ts` (`ShellTool.execute`)
- `Argus-Tui/packages/opencode/src/tool/webfetch.ts` (`WebFetchTool.execute`)
- `Argus-Tui/packages/opencode/src/tool/argus-tools.ts` (scope gate exists for
  registry tools) and the Python gates in `mcp_server.call_tool`,
  `tools/tool_runner.py`, `aee/manager.py`.

**Root cause (severity: critical):** the registry/MCP tool paths call
`checkNativeScope` / `evaluate_execution_gate` before a tool runs. The native
`shell` tool executed an arbitrary command with no scope, policy or egress
check at all. `webfetch` likewise made an HTTP request after only a permission
prompt. `argus.config.yaml` had `scope.mode: warn` with an empty
`allowed_targets`, and `runtime/engagement_policy.py` treats `deny_all` as
legacy "adds no refusal" (it delegates to the scope authority). With no scope
authority applied to shell, every destination was reachable.

**Evidence:** transcript lines 286-352 show the model choosing bash because
`http-request POST` required policy approval, then running `curl` against the
lab host and generating `api.sh`. `shell.ts` execute path contained no scope
check; `argus-tools.ts` contains `checkNativeScope` only for registry tools.

**Required correction:** one destination check for every network-capable
command in shell/webfetch, fail-closed when the destination cannot be
determined or no explicit allowlist scope is active, and an audit record for
each decision.

## 2. Engagement identity reused across different targets

**Observed problem:** the assessment started for Gablewrick, reported
`goal_change_refused: true`, empty target/scope fields, and continued against
Tarnblisset (and a restarted lab hostname) without a rebind.

**Affected components:**
- `Argus-Tui/packages/opencode/src/argus/engagement/run-context.ts`
  (`engagementForRun`)
- `argus-workers/supervision/objectives.py` (`set_original_goal` guard)
- `argus-workers/tools/run_intel_brief.py` (surface of `goal_change_refused`)

**Root cause (severity: high):** `engagementForRun` cached the first
engagement in `current` and returned `current.engagementId` for every later
call, including calls with a different target. The code comment stated this
was intentional ("calls against another target reuses the same id"). The
Python goal guard correctly refuses an unauthorized goal change, but the TUI
shell/registry path never consulted the goal and reused the old engagement id
and target. A hostname change after a lab restart therefore inherited the old
engagement authorization.

**Required correction:** bind an engagement to one canonical host; refuse to
reuse it for another host; require an explicit binding for a new target. The
Python goal guard should stay authoritative and its refusal must be shown to
the planner.

## 3. Runtime activity did not reach investigation intelligence

**Observed problem:** extensive CLI work was performed while
`evaluate_investigation` reported `activity_count: 0` and
`material_progress_count: 0`.

**Affected components:**
- `argus-workers/supervision/progress.py` (`record_activity`,
  `evaluate_investigation`)
- `argus-workers/tools/investigation_supervision.py` (activity CLI)
- `Argus-Tui/packages/opencode/src/tool/shell.ts` and
  `argus-tools.ts` (native execution path)

**Root cause (severity: high):** `investigation_activity` rows are written
only by Python paths (`record_activity`, `record_tool_call`,
`tools/run_engagement.py`). The TUI `shell` tool and native registry tool
invocations run in the Node/Bun process and wrote no rows. `evaluate_investigation`
reads an empty table and returns the empty result with zero activity. The
duplicate-test and repetition detection in `progress.py` depends on these
rows, so it could not trigger either (this explains repeated equivalent
authorization tests).

**Required correction:** record engagement-bound activity for every native
execution and egress decision; keep "activity" separate from "material
progress" and "verified outcome".

## 4. Items not traced to a code defect in this pass (open)

- **Investigation graph:** the dual asset/investigation graph was not
  reconciled in this pass. No claim is made that it is fixed.
- **Verification / CTF ledger:** `submit_deterministic_outcome` and
  `spec/verification_authority.validate_record` were read briefly; the
  flag-captured-but-outcome-blocked disconnect was not reproduced in a test
  fixture. Open.
- **SPEC / Incremental Intelligence:** no change made. Existing modules were
  not modified.
- **Hypothesis management:** existing dedupe and stagnation logic depends on
  activity rows; it becomes effective only after workstream 3 emits events for
  all execution paths.
- **Subagent governance and completion reporting:** not modified in this
  pass.
