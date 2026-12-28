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

**Follow-up defect found in self-review:** `splitSegments` in
`shell-egress.ts` split on quoted separators (`;`, `|`, `&&`, newlines), so a
literal destination inside `python3 -c "import urllib.request; ...('https://...')"`
or a quoted script body was torn apart and reported as no destination. The
gate still refused the command (fail closed) but could not report or evaluate
the literal destination. Segmentation is now quote-aware.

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

## 4. Investigation graph sync retries after the attempt ceiling

**Affected component:** `argus-workers/investigation_intelligence/offensive_engine.py`
(`process_due_graph_sync`).

**Root cause (severity: medium):** a worker that claimed a graph-sync row and
then crashed leaves a `processing` row whose lease expires. When it is claimed
again at the attempt ceiling, `process_due_graph_sync` compared
`attempts > graph_sync_max_attempts`, but the claim already incremented
`attempts`. An entity at exactly the ceiling got one extra attempt (or was
marked synced when its record was gone) instead of being closed as terminal.

**Evidence:** `claim_due_graph_sync` increments `attempts` in the claiming
UPDATE; the recovery guard used strict `>` while `_sync_entity` used `>=`.

**Required correction:** treat `attempts >= graph_sync_max_attempts` on lease
recovery as terminal.

## 5. Changed flag proof did not update a verified CTF objective

**Affected component:** `argus-workers/supervision/objectives.py`
(`seed_ctf_objectives`).

**Root cause (severity: high):** a flag objective was only re-evaluated when it
was not already `verified`. If the CTF ledger capture was corrected (value or
evidence reference changed), the verified objective kept the old value; the
objective audit then reported a ledger/objective mismatch and blocked
completion even though the ledger held valid proof.

**Required correction:** re-verify a verified flag objective when the ledger
proof differs from the stored value or evidence reference.

## 6. Local SPEC recall could fall through to the default store

**Affected component:** `argus-workers/tools/run_intel_brief.py`
(`_spec_recall_block`).

**Root cause (severity: medium):** in local SQLite mode, an engagement with a
blank `org_id` gave no tenant and no local service, and the code then built the
default `SpecService()` (PostgreSQL/global configuration) instead of refusing
recall. A local engagement without an owning tenant must fail closed.

**Required correction:** return an explicit unavailable result when the local
engagement has no owning tenant.

## 7. Duplicate hypothesis drafts dropped supporting evidence

**Affected component:** `argus-workers/investigation_intelligence/offensive_hypotheses.py`
(`_dedupe_drafts`).

**Root cause (severity: medium):** drafts with the same security question,
target and family were deduplicated by discarding later drafts. The second
draft's observations, evidence references and criteria were lost, so a
hypothesis could not accumulate support or refutation from multiple
observations.

**Required correction:** merge the duplicate's observations, evidence,
criteria, uncertainty and confidence into the first draft.

## 8. Subagent result retrieval required fields for starting a new task

**Affected component:** `Argus-Tui/packages/opencode/src/tool/task.ts`.

**Root cause (severity: medium):** the schema documents `task_id` + `retrieve:
true` as reading a durable result without sending another prompt. The execute
path checked `description`, `prompt` and `subagent_type` before handling
retrieve and failed with `description, prompt and subagent_type are required
when action is not set`. The December 28 transcript shows this exact failure
when the model tried to retrieve running subagent results.

**Required correction:** treat `retrieve=true` with a `task_id` as a read-only
retrieval: do not require new-task fields, do not ask for start permission, and
fail clearly when no durable record exists.

## 9. Blocked finalization kept a stale completion timestamp

**Affected component:** `argus-workers/supervision/objectives.py`
(`finalize_engagement`).

**Root cause (severity: medium):** when a previously completed engagement
failed the objective audit, finalization changed the status back to
`in_progress` but did not clear `completed_at`. Reports and queries could still
show the engagement as having completed.

**Required correction:** clear `completed_at` whenever completion is withdrawn.

## 10. TUI auto-brief never showed outstanding hypotheses

**Affected component:** `Argus-Tui/packages/opencode/src/argus/prompt/auto-brief.ts`.

**Root cause (severity: low):** the brief returns hypotheses under
`graph.hypotheses`, while the formatter read only top-level `brief.hypotheses`.
The "Outstanding hypotheses" section was never rendered, so the native agent
did not see persisted hypotheses in its automatic brief.

**Required correction:** fall back to `graph.hypotheses` when no top-level list
is present.
