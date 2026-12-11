# Subagent Depth Cap — Phase 4 architecture investigation and implementation proposal

- **Branch:** `feat/subagent-depth-cap`
- **Worktree:** `/Users/mac/Documents/Argus-/.worktrees/subagent-depth-cap`
- **Base:** `573552bdd1aa25432f1c53ef5ad2de41702e10b0` (`origin/master`)
- **Mode:** read-only source investigation plus one in-process structural probe. No application
  code was changed. No provider was called.
- **Status:** implementation deliberately **not started**. The validation gate in
  `subagent-depth-cap-validation-gate.md` is not satisfied (provider-backed run not authorized).

---

## 1. Method and files inspected

Read in this worktree at the base commit:

| Area | Files |
|---|---|
| Task execution | `src/tool/task.ts`, `src/tool/task.txt`, `src/tool/tool.ts`, `src/tool/registry.ts` |
| Prompt / tool loop | `src/session/prompt.ts` (tool-call path and `handleSubtask`) |
| Sessions | `src/session/session.ts`, `packages/core/src/session/sql.ts`, `packages/core/src/v1/session` |
| Agents / permissions | `src/agent/agent.ts`, `src/agent/subagent-permissions.ts`, `src/permission/index.ts`, `src/argus/agents/security-roles.ts` |
| Background | `src/background/job.ts`, `src/background/journal.ts`, `src/background/sql.ts` |
| Configuration | `src/config/config.ts`, `src/config/parse.ts`, `packages/core/src/v1/config/config.ts`, `packages/core/src/config.ts`, `script/schema.ts`, `packages/web/src/content/docs/config.mdx` |
| Tests | `test/tool/task.test.ts`, `test/permission-task.test.ts`, `test/background/*.test.ts`, `test/session/*` |
| Baseline | `docs/reports/opencode-v1-v2-baseline-master-57346390.md`, `docs/reports/durable-job-journal.md` |

The structural probe used the real task tool with an in-process `promptOps` stub. Its method and
limits are in `subagent-depth-cap-validation-gate.md`.

---

## 2. Current task lifecycle (verified by reading the code)

### 2.1 Model-facing tool registration

- `SessionTools.resolve()` is called in the agent loop (`src/session/prompt.ts:1390`) with the
  resolved agent, session, messages and `promptOps` (`prompt.ts:1388`).
- A normal model tool call executes the `task` tool with `ctx.sessionID` = the calling session and
  `ctx.messageID` = the assistant message that owns the tool part.
- The `subtask` part path (`handleSubtask`, `prompt.ts:308-437`) calls the same tool with
  `extra: { bypassAgentCheck: true, promptOps }` (`prompt.ts:378`). Both paths reach the same
  enforcement point.

### 2.2 `task` tool, foreground

`src/tool/task.ts`:

1. Read config; reject background mode unless
   `OPENCODE_EXPERIMENTAL_BACKGROUND_SUBAGENTS=true` (`task.ts:119-126`).
2. `ctx.ask({ permission: "task", patterns: [subagent_type] })` (`task.ts:128`). This is the
   existing tool-level approval gate.
3. `agent.get(subagent_type)` resolves the child agent (`task.ts:137`).
4. If `task_id` is present, `sessions.get(task_id)` loads that session **without checking that it
   belongs to the caller** (`task.ts:144`). A missing id becomes `undefined`.
5. `sessions.get(ctx.sessionID)` loads the parent session (`task.ts:147`). Its permission ruleset
   and agent are used for derivation.
6. If there is no resumed session, `sessions.create({ parentID: ctx.sessionID, … })` creates the
   child (`task.ts:151-166`). The child session inherits the deny and external-directory rules from
   the parent session, the parent agent's edit denies, and a `task`/`todowrite` deny when the child
   agent has no explicit rule for them (`agent/subagent-permissions.ts:22-34`).
7. The model is resolved, metadata is written, and `runTask` calls `ops.prompt` for the child
   session (`task.ts:195-213`).
8. Foreground completes in the same turn. Abort wiring cancels the child (`task.ts:283-322`).
9. `runTask` also builds the child's tool map: `task: false` when the child agent has no explicit
   `task` rule (`task.ts:201-205`).

**Important baseline fact.** Native agents inherit `"*": "allow"` from the defaults
(`agent.ts:110-126`), which is a wildcard rule, not an explicit `task` rule. Therefore a `general`,
`explore` or security-role subagent gets `task: false` in its own tool map and a `task` deny in its
session ruleset. Nested task creation is therefore **possible only for a subagent whose agent
configuration contains an explicit `task` rule** (for example the `reviewer` agent in
`test/tool/task.test.ts`). When it is possible, there is no depth limit at all. This is why G7 says
"no depth limit exists" and not "nesting is impossible".

### 2.3 `task` tool, background

1. Same path up to and including child-session creation and `runTask` construction.
2. `background.extend({ id: nextSession.id, run })` is tried first (`task.ts:240`). If the id is
   already a known job, the new prompt is added to the running job instead of starting a new one.
3. Otherwise `background.start({ id: nextSession.id, type: "task", parentId: ctx.sessionID,
   metadata, run })` registers and starts the job (`task.ts:253-261`). `BackgroundJob.start` creates
   the durable row and claims it with `markRunning` **before** forking the run
   (`background/job.ts:331-377`).
4. A `background.wait` observer injects the completion message into the parent session
   (`task.ts:262-274`).
5. The job's execution effect is `runTask`, which runs in the child session. The child's session id
   **is** the job id.

Background registration happens only after the child session exists. Therefore a depth check placed
before `sessions.create` covers the background path too.

### 2.4 `task_id` resume

- A resume reuses the existing session (`task.ts:144-166`) and runs a new prompt in it.
- It does **not** consult `session.parentID`, the caller, the original agent, or any depth.
- A `task_id` that does not exist is treated as "create a new child" (asserted by
  `task.test.ts:344`), so the requested id is not authoritative metadata.
- A `task_id` that does exist is used even when it belongs to a different parent. This is a real
  escape path for a depth cap and must be closed by checking `session.parentID === ctx.sessionID`
  before the session is used.
- A resumed background job (`BackgroundJob.resume`) takes a caller-supplied run effect; the model
  cannot call it. Any future caller must re-apply the same boundary before dispatch.

### 2.5 Session storage

- `SessionTable` (`packages/core/src/session/sql.ts`) has `parent_id`, indexed by
  `session_parent_idx`. `Session.create` writes it from `input.parentID` (`session.ts:743-765`).
- `Session.children(parentID)` reads the same column (`session.ts:662-670`).
- `Session.fork` creates a session with **no** `parentID` (`session.ts:767-775`), so a fork is a
  new root. This is an operator action, not a model action.
- The session service exposes no setter for `parent_id`. `Session.patch` spreads the current info
  and only the specific setter field is replaced, so title/metadata/permission changes preserve the
  parent link. There is no task-tool or model-facing reparent path.
- Only `tool/task.ts` creates a session with `parentID` in product code; all other
  `sessions.create` calls in the tree are root sessions in tests or UI flows.
- Residual trust note: a process that can publish a forged `Session.Updated` event or write the
  database directly is outside the trust model. The cap defends against model input and task
  metadata, not against a local attacker with database access.

---

## 3. Answers to the nine required investigation questions

| # | Question | Answer |
|---|---|---|
| 1 | Where can task depth be established reliably? | From the persisted session ancestry: walk `session.parentID` from the calling session. The column is written at child creation, indexed, and has no service setter. Depth must not be stored in task metadata or prompts. |
| 2 | Where must it be propagated? | It does not need to be copied. Setting `parentID` on child creation already propagates it implicitly. The only extra propagation is passing the **session id** to the background journal (`sessionId`, `parentSessionId`), which Phase 3 already does through task metadata. |
| 3 | Where must it be enforced? | In `TaskTool.run`, before `sessions.get(task_id)` is used, before `sessions.create`, before `background.extend/start`, and therefore before any provider execution in the child. |
| 4 | How are parent-child relationships represented now? | Durable `session.parent_id`; durable `durable_job.session_id` and `parent_session_id`; job `parent_id` (not populated for task-launched jobs, see the dependency report). Task ids in prompts are untrusted input. |
| 5 | How do background jobs preserve ancestry? | They persist the child session id as the job id and `parentSessionId` in metadata; the child session row carries the real ancestry. The job runs `runTask` in that session, so depth is unchanged by backgrounding. |
| 6 | How do resumed tasks recover ancestry? | `task_id` selects a persisted session; its `parent_id` chain is the ancestry. Today no validation is done; a resumed session at any depth can be used. The cap must validate the caller-parent link before reuse. |
| 7 | How do concurrent nested calls behave? | Every call computes depth from immutable parent rows. There is no shared counter, so concurrent siblings all see the same parent depth. A check-then-create race cannot exceed the cap because the parent's depth cannot change. Two concurrent calls at the limit are both refused. |
| 8 | Which existing tests protect these paths? | Section 5. The task suite is not in the CI workflows, which run `test/argus/` only; this is a coverage gap for the new tests to close. |
| 9 | What cannot yet be verified? | Provider-backed G7, model-initiated recursion, and the behaviour of a real provider/tool-selection loop. The structural probe does not replace them. |

---

## 4. Depth model

Semantics (from the brief, adopted without change):

- Root session = depth 0.
- Direct child = depth 1. Grandchild = depth 2. Each nested subagent adds exactly one.
- `subagent_depth = N` permits creating a child at depth `N` from a parent at depth `N-1`, and
  refuses creation at depth `N+1` from a parent at depth `N`.
- `subagent_depth = 0` refuses every child creation from a root.

Depth is computed for the **calling** session. The proposed check is:

```text
max = cfg.subagent_depth ?? 3
depth = sessionDepth(sessions, ctx.sessionID, max)
if depth >= max: refuse with (current depth, max, reason)
```

`sessionDepth` walks up until `parentID` is null:

```text
depth = 0; current = sessionID; seen = {}
loop:
  reject circular if current in seen
  seen += current
  row = sessions.get(current)        // reject when the row is missing
  if row.parentID is null: return depth
  if depth >= max: return depth      // already at/over the limit; deeper is refused
  current = row.parentID; depth += 1
```

The bounded walk means at most `max + 1` indexed reads (9 at the proposed maximum of 8). It never
needs the full tree and never reads every session.

### 4.1 Proposed configuration

| Property | Proposal |
|---|---|
| Key | `subagent_depth` (top-level, not under `experimental`) |
| Type | integer |
| Default | `3` when omitted |
| Supported range | `0 .. 8` inclusive |
| Validation | Effect Schema `NonNegativeInt` plus `isLessThanOrEqualTo(8)` in `ConfigV1.Info` and the v2 `Config.Info`; `ConfigParse.schema` already rejects unknown top-level keys and malformed values |
| Reload | read from `Config.Service` on every task call; no cached copy and no stale enforcement state |
| Compatibility | optional key; existing files without it keep loading; a value is never accepted from an environment variable, task argument, prompt, session title or job payload |

Rationale for the key and values:

- Argus already has top-level resource limits (`tool_output`, `compaction`) and an `experimental`
  block for unstable flags. A non-bypassable resource boundary does not belong in the
  experimental block. Upstream v2 uses `experimental.subagent_depth` with default 1; Argus should
  not copy that placement or silently reinterpret another key.
- Default 3 preserves useful assessment trees (root → phase → specialist → verifier) while bounding
  runaway recursion. It is finite and documented.
- Maximum 8 bounds the walk and the tree depth. The cap controls **nesting**, not fan-out; it does
  not introduce a global concurrency limit.

Example configuration:

```jsonc
{
  "subagent_depth": 3
}
```

### 4.2 Refusal error

The error is model-facing, contains no secrets and is not retried:

```text
Subagent depth limit reached: the calling session is at depth 2 and the configured maximum is 2.
A child at depth 3 was refused. No child session and no background job were created.
```

### 4.3 Enforcement placement (proposal, not implemented)

1. Immediately after the background-flag check and before `ctx.ask`, compute and enforce the
   calling session's depth. A refused task must not prompt for approval, create a session, register
   a job, or call a provider.
2. After `sessions.get(task_id)`, reject a resumed session whose `parentID` is not
   `ctx.sessionID` (including a root session or a session from another branch). The rejection is
   before `runTask`, `background.extend` and `background.start`.
3. Keep the existing permission ask, agent resolution, permission derivation, metadata and output
   formatting unchanged.
4. Do not gate ordinary tools. A subagent at the limit still runs its own prompt, filesystem tools
   and approvals normally; only another `task` call is refused.
5. Add the same guard to any future trusted resume dispatcher; `BackgroundJob.resume` itself is not
   model-facing today.

### 4.4 Ancestry failure handling

| Case | Proposed behaviour |
|---|---|
| Root session (no parent) | depth 0, allowed to spawn up to the maximum |
| Missing parent row for the caller | refuse with "ancestry cannot be established"; never assume 0 |
| Missing ancestor row mid-walk | refuse with the missing id and the reason |
| Circular parent chain | refuse; the walk tracks visited ids |
| Parent-child mismatch on `task_id` | refuse; the resumed session must be a direct child of the caller |
| Orphaned background job | the job is not a new nesting attempt; it runs in its recorded session. If its session's ancestry is broken, the next task call from it fails safely |
| Recovered job metadata inconsistent | recovery never replays; a trusted resume must re-validate the session and caller before dispatch |

A legitimate root session with no parent remains depth 0. Unknown nested ancestry never becomes 0.

---

## 5. Existing tests that protect these paths

Observed in this worktree at the base commit:

```
bun test --timeout 30000 test/tool/task.test.ts test/permission-task.test.ts test/background/
73 pass, 0 fail, 419 expect() calls, 4 files
```

| Area | Tests |
|---|---|
| Task creation, resume, abort, permissions | `test/tool/task.test.ts`: 16 tests, including "execute resumes an existing task session from task_id", "execute creates a child when task_id does not exist", "execute shapes child permissions for task, todowrite, and primary tools", "execute cancels child session when abort signal fires" |
| Background start, extend, wait, cancellation cascade | `test/tool/task.test.ts` background/`it` tests, including "execute launches background tasks without waiting for completion", "background task completion waits for running updates", "cancelling a parent run recursively cancels descendant background tasks" |
| Permission rules for `task` | `test/permission-task.test.ts`: 21 tests |
| Durable job journal and recovery | `test/background/durable-job-journal.test.ts` (14) and `job.test.ts` (9) |
| Session persistence | `test/session/session.test.ts`; `test/session/schema-decoding.test.ts` includes `parentID` |
| Session recovery / restart | durable-journal child-process SIGKILL fixture and recovery tests |

Gaps relevant to Phase 4:

- No test asserts depth, a maximum, or a refusal.
- No test rejects a mismatched `task_id` parent.
- No test covers circular or missing ancestry.
- The task suite is **not** part of `.github/workflows` (CI runs `test/argus/`). Phase 4's
  deterministic tests must be run explicitly and recorded; CI inclusion is a separate decision.

---

## 6. Required test matrix — planned verification

All tests must assert persisted state and side effects (session rows, job rows, prompt calls), not
only error strings. None may mock away the enforcement boundary.

### A. Depth semantics

| # | Test | How |
|---|---|---|
| 1 | Root depth is zero | create a root, walk ancestry, assert 0 |
| 2 | Direct child depth is one | invoke task, read child `parentID` |
| 3 | Grandchild depth is two | recurse once from the child |
| 4 | Each nested child increments once | chain of N, assert depths 1..N |
| 5 | Maximum depth is permitted | max 3, create through depth 3 |
| 6 | Creation beyond maximum is refused | max 3, parent depth 3, assert refusal |
| 7 | Max zero rejects all children | max 0, root attempt refuses; 0 sessions |
| 8 | Finite default when key absent | omit key, assert default 3 and refusal at depth 3 |

### B. Configuration

| # | Test | How |
|---|---|---|
| 9 | Valid values accepted | 0..8 decode and take effect |
| 10 | Negative rejected | config load fails with a validation error |
| 11 | Fractional rejected | `1.5` rejected |
| 12 | String / malformed rejected | `"3"`, `true`, `{}` rejected |
| 13 | Above maximum rejected | `9` rejected |
| 14 | Existing files without the key still work | load a config with no key; default applies |
| 15 | Reload leaves no stale state | change config between two task calls; second call uses the new value |

### C. Execution modes

| # | Test | How |
|---|---|---|
| 16 | Foreground child respects cap | call at max, assert refusal before prompt |
| 17 | Background child respects cap | `background: true` at max, assert refusal and 0 jobs |
| 18 | Nested background respects cap | background child at max-1 tries another, refused |
| 19 | Background cannot reset depth | job runs in the same child session; depth unchanged |
| 20 | Failed task leaves no partial child | refusal after/to-be test: 0 sessions, 0 jobs, 0 prompts |

### D. Resume and recovery

| # | Test | How |
|---|---|---|
| 21 | Resuming a child preserves depth | resume at depth 1; no new session; depth still 1 |
| 22 | Resumed task cannot attach to another parent | pass a sibling/root id; assert refusal before prompt |
| 23 | Restart recovery preserves ancestry | reopen DB, read `parent_id` chain |
| 24 | Interrupted jobs cannot reset depth | recovery marks interrupted; no replay; depth unchanged |
| 25 | Recovery cannot create a child beyond the limit | resume path at max refuses |
| 26 | Missing ancestry fails safely | delete/omit parent row; assert refusal, no session |
| 27 | Circular ancestry fails safely | inject A→B→A; assert refusal, bounded walk |

### E. Concurrency

| # | Test | How |
|---|---|---|
| 28 | Concurrent attempts at the boundary cannot bypass | two fibers at max; both refused; 0 sessions |
| 29 | Concurrent siblings preserve parents | two calls at max-1; both children have the same parent |
| 30 | Duplicate task ids cannot produce inconsistent ancestry | two resumes of the same child; one session, one parent |
| 31 | Registration and enforcement prevent partial creation | failure injection at job create; assert no orphan session/job |

### F. Security and regressions

| # | Test | How |
|---|---|---|
| 32 | Child permissions no broader than authorized | reuse the existing permission-shaping test |
| 33 | Engagement isolation intact | existing engagement/scope suites, unmodified |
| 34 | Scope checks still run | existing worker suites, unmodified |
| 35 | Approval requirements still run | task ask test + permission suite |
| 36 | Egress unchanged | G8 suite |
| 37 | Ordinary task execution works | task suite |
| 38 | Existing resumption works | task resume test |
| 39 | Background completion notifications work | background task tests |
| 40 | Cancellation works | abort and descendant-cancel tests |

---

## 7. Performance plan

- Measure ordinary task creation, nested task creation, background registration and the depth walk
  separately, using the prepared probe and repeatable runs; record load average.
- Proposed design adds **no new table, no new process and no new worker**. The walk is at most
  `max + 1` indexed reads. No ancestry cache is proposed: correctness first, and a cache would need
  invalidation on session deletion and recovery for a saving of a few indexed reads.
- Worker count must stay at the existing eight-worker baseline for the same workload; the cap adds
  no worker.
- Any cache added later must key on the session id and be invalidated when a session is removed or
  its parent link changes (currently there is no reparent path).

---

## 8. Security preservation

- The depth cap is a resource boundary. It does not replace permission, approval, scope, engagement
  or egress controls.
- The following files are untouched and must remain untouched:
  `engagement_policy.py`, `scope_validator.py`, `egress_policy.py`, `aee/manager.py`.
- Child permission derivation stays exactly as it is today
  (`agent/subagent-permissions.ts`). The cap runs before it, and cannot grant a broader ruleset.
- The cap is enforced by the runtime, not by prompt text. A model that ignores instructions still
  hits the check.
- Refusals create no child session, no job row and no provider execution.
- No secret is included in the refusal; it contains only the calling session's depth and the
  configured maximum.

Observation (out of scope): `deriveSubagentSessionPermission` appends a `task` deny at every level
when the child agent has no explicit rule, so a deep chain's session permission array grows with
duplicate denies. The probe output shows this. It is existing behaviour and is not changed by the
cap.

---

## 9. Bypass analysis

| Attempt | Current behaviour | With the proposed cap |
|---|---|---|
| Model asks for another subagent at the limit | Allowed if the child agent has an explicit `task` rule | Refused before session creation |
| Model passes a `task_id` of a root or unrelated session | Allowed; runs in that session with its permissions | Refused: `session.parentID` must equal the caller |
| Model supplies a `task_id` that does not exist | A new child is created | New child is created only if the depth check passes |
| Background task at the limit | Allowed | Refused; no job registered |
| Resume an interrupted background job | No model-facing path; trusted internal API only | Any future caller must re-check; depth unchanged by resume |
| Concurrent calls at the limit | All create children | Both refused; no shared counter to race |
| Process restart | Sessions persist; jobs are marked interrupted and not replayed | Same; ancestry is read from persisted rows |
| Fork a deep session | Fork becomes a new root (operator action) | Same; documented. A fork is a new root, not a model escape |
| Environment variable or task argument | No depth input exists | Ignored; only validated config is read |
| Circular / missing ancestry | No check | Refused with an auditable error |

---

## 10. Explicitly not verified / not in scope

1. Provider-backed G7: **BLOCKED**, not authorized in this task. See the gate report.
2. Model-initiated recursion: the probe calls the tool directly; it does not prove what a model
   chooses to do or that provider tool selection reaches the same path.
3. Implementation and its deterministic tests: deliberately not written before the gate.
4. Fan-out/width limiting: a depth cap does not bound the number of siblings. A concurrency cap is
   a different feature and was not added.
5. Fork behaviour: a fork of a subagent session is a new root. This is deliberate in the current
   product; changing it is out of scope for Phase 4.
6. CI inclusion of the task tool suite: not changed.
