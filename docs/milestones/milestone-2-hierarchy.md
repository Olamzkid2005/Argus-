# Milestone 2 — Subagent Hierarchy, Autonomy and Communication

Date: 2026-12-26
Programme: ARGUS — Master Remediation, Agent Intelligence & Autonomous Execution Programme
Milestone: 2 (subagent hierarchy, autonomy and communication)
Base: `remediation/programme-2026-12-26` @ `892a2f5a` (Milestone 1 third corrective pass)

> **Final integration status (2026-12-29):** merged into `master` in PR #113
> (`e9a23774`). Final integration fixed the clean-checkout default agent
> (`authority-coordinator` in Argus mode) and the build role's delegation
> contract, and added regression tests. A fresh independent Verifier live
> review was not run in this environment; the historical BLOCKED notes below
> are kept as evidence, not as the current integration state. See
> `docs/reports/final-acceptance-remediation.md`.

> Note: independent Verifier review was **not** performed. Launching the
> Verifier subagent is gated by the harness credit restriction in this
> environment (same limitation as Milestones 0 and 1). That review is
> **BLOCKED** and is required before final acceptance, because this milestone
> changes delegation and permission behaviour.

---

## 1. Implementation summary

The task/collaboration/supervision paths already existed (child registration
through `DelegationAuthority`, shared discoveries, supervision actions,
durable results). This milestone repaired the connections that were wrong and
made best-effort failures observable. It did not rebuild any service.

### 1.1 Defect found and fixed: a child role could not use its delegation right

The delegation decision was made by a **literal** rule lookup (`rule.permission === "task"`) in three places:

- `deriveSubagentSessionPermission()` (builds the child session ruleset),
- the `tools: { task: false }` toggles passed to the child prompt,
- `effectiveCanDelegate()` (the coordination note).

The `attacker` role granted `"*": "allow"` but no literal `task` rule. So every
attacker child received a derived `task: deny` and could not create a
grandchild, even though its role was meant to be unrestricted. AC2.2 was not
satisfiable.

Fix: the delegation right is now an **explicit grant** in the role roster
(`src/argus/agents/security-roles.ts`), and the literal lookup is kept as the
single rule used by all three places. A wildcard no longer implies delegation,
and a role that keeps `"*": "deny"` (recon, verifier, reporter) still cannot
delegate.

Reproduced before the fix and passing after: the AC2.2 test fails with
`Expected: not "deny"` when the `task: "allow"` line is removed, and passes with
it. This was verified in this session (see §4, "defect reproduction").

### 1.2 A rejected experiment was not carried forward

The working tree contained an uncommitted `task.ts` change (`roleMayDelegate`)
from an interrupted attempt. It evaluated `task` with `Permission.evaluate`
against the *role* ruleset. That would have enabled delegation for `general`
children (whose ruleset inherits the default `"*": "allow"`), contradicting the
existing behaviour that only an explicit grant delegates — and it would have
disagreed with `deriveSubagentSessionPermission`, which would still deny the
session. It was **replaced**, not accepted: the explicit grant in the role
roster is the fix, and the note, the toggle and the derived ruleset all read the
same rule again.

### 1.3 Silent supervision failures made visible

`bridgeBestEffort` and `collaborationBestEffort` in `src/tool/task.ts` swallowed
every error with `Effect.catch(() => Effect.succeed(undefined))`. A broken
supervision or collaboration store therefore looked exactly like "the child made
no progress" for the whole run. Both now log a structured warning
(`Log.Default.warn`, with channel, command, engagement id, session/task id and
error message) before degrading. Best-effort semantics are preserved: a
supervision failure still never fails or cancels the child.

### 1.4 Child coordination instructions completed

The note appended to a new child's first prompt (`coordinationNote`) now states:

- whether this role delegates, derived from the child's effective ruleset;
- how to publish a discovery and how to read other agents' discoveries;
- how parent messages arrive (`read_messages` / `acknowledge_messages`) and how
  to record progress (`update_progress`);
- that a tool failure must be reported as a failure and that no unobserved
  result may be claimed;
- the engagement id to use, when the child is engagement-bound.

---

## 2. Files changed

| File | Change | Reason |
|---|---|---|
| `Argus-Tui/packages/opencode/src/argus/agents/security-roles.ts` | +7 | Explicit `task: "allow"` delegation grant for `attacker`, with the reason. |
| `Argus-Tui/packages/opencode/src/tool/task.ts` | +40/−3 | Structured warnings for failed supervision/collaboration calls; richer child coordination note. |
| `Argus-Tui/packages/opencode/test/tool/task-hierarchy.test.ts` | **new** | AC2.1, AC2.2, AC2.3, AC2.7 and supervision-visibility tests against the real stores. |
| `Argus-Tui/packages/opencode/test/argus/unit/argus-collaboration-sharing.test.ts` | **new** | AC2.4 shared-discovery test through the real collaboration bridge. |
| `Argus-Tui/packages/opencode/test/agent/plan-mode-subagent-bypass.test.ts` | +50 | AC2.2/AC2.3/AC2.8 permission-intersection tests using the production derivation helper. |
| `Argus-Tui/packages/opencode/test/argus/unit/commands/doctor.test.ts` | 1 line | Attacker's derived surface now lists `task` (the doctor renders the real ruleset). |
| `docs/milestones/milestone-2-evidence/live-hierarchy.txt` | **new** | Captured output of the runtime check in §5. |

No Python change was needed: `DelegationAuthority`, the collaboration tool, the
supervision service and the discovery store were already correct and are reused
unchanged.

---

## 3. Existing functionality reused

- `agent/collaboration/authority.py` `DelegationAuthority.delegate` — atomic
  depth, direct-child, duplicate-objective, scope-subset and tool-subset checks,
  inside one engagement lock. Child registration in `task.ts` still calls it
  through `collaboration_tool.py --lifecycle-command register`; no new admission
  control was written.
- `tools/collaboration_tool.py` — `resolve_handle` (parent/root resolution and
  agent records), `publish_discovery`, `query_discoveries`, `hierarchy`,
  `children`, messaging, verification requests.
- `supervision/subagents.py` and `tools/subagent_supervision.py` — start,
  progress, state/list/history, redirect, checkpoint, terminate, replace,
  handover. Unchanged.
- `src/argus/engagement/subagent-supervision.ts` — progress snapshots, limit
  resolution, handover formatting. Unchanged.
- `src/argus/engagement/subagent-results.ts` — durable per-child result records.
- Session-tree ownership and engagement-authorisation gates added in
  Milestone 1 (`isSessionDescendant`, `authorizeExistingTask`) — unchanged and
  still the authority for who may supervise or read another session's task.
- `deriveSubagentSessionPermission` + `Permission.merge/evaluate` — unchanged;
  the role roster is the only place the delegation right is declared.

---

## 4. Tests executed

All runs in the isolated worktree
`.worktrees/programme-remediation` (branch `remediation/programme-2026-12-26`),
with `ARGUS_PYTHON` pointing at the main tree's worker interpreter.

| Test | Command | Result |
|---|---|---|
| Hierarchy / delegation / visibility | `bun test --timeout 60000 test/tool/task-hierarchy.test.ts` | **4 pass, 0 fail** |
| Discovery sharing (AC2.4) | `bun test --timeout 60000 test/argus/unit/argus-collaboration-sharing.test.ts` | **1 pass, 0 fail** |
| Permission intersection | `bun test --timeout 60000 test/agent/plan-mode-subagent-bypass.test.ts` | **9 pass, 0 fail** |
| Doctor permission surface | `bun test --timeout 60000 test/argus/unit/commands/doctor.test.ts` | **25 pass, 0 fail** |
| Task / supervision / binding regression batch | `bun test --timeout 60000 test/tool/task-supervision.test.ts test/tool/task-engagement-binding.test.ts test/tool/task.test.ts test/tool/task-hierarchy.test.ts test/argus/unit/argus-collaboration.test.ts test/argus/unit/argus-collaboration-sharing.test.ts test/agent/plan-mode-subagent-bypass.test.ts test/agent/agent.test.ts test/argus/unit/security-roles.test.ts` | **108 pass, 0 fail** (146 s) |
| Smoke | `bun test --timeout 30000 test/argus/smoke.test.ts` | **7 pass, 0 fail** |
| Typecheck | `bun typecheck` (`tsgo --noEmit`) | **exit 0** |

**Defect reproduction (before/after).** With `task: "allow"` removed from the
attacker role, `task-hierarchy.test.ts -t "AC2.1/AC2.2"` fails with
`Expected: not "deny"` (the attacker child's effective ruleset denied `task`);
with the grant restored it passes. The file was restored and
`git diff --stat` re-checked.

**Baseline note.** All M1 suites still pass: `task-supervision`,
`task-engagement-binding` and `task.test` were 41 pass / 0 fail before this
milestone's code change and remain green inside the 108-test batch. The suites
must be run with `--timeout 30000` or more (the project's own script); with
Bun's default 5 s one supervision test times out on Python start-up — a harness
timing artefact, not a code failure (same test passes at 5.6 s with a larger
timeout).

---

## 5. Live runtime check — LIVE CHECK 2

What was run: the real worker processes (`run_engagement.py`,
`collaboration_tool.py`, `subagent_supervision.py`) against a real SQLite
engagement store at `/tmp/m2-live/engagement.db`, and, separately, the real
`TaskTool` against the real session database in the tests above.

| Behaviour | Expected | Actual | Evidence | Result |
|---|---|---|---|---|
| Three-level hierarchy | root depth 0 → child depth 1 → grandchild depth 2, one root | `ses_coordino` (0), `ses_attacker` (1, parent `ses_coordino`), `ses_grandchild` (2, parent `ses_attacker`), all `root_agent_id = ses_coordino` | `docs/milestones/milestone-2-evidence/live-hierarchy.txt`, persisted `collab_agents` rows | PASS |
| Child publishes a discovery | Stored with the engagement | `disc-113b…` by `ses_attacker` in `cb961f53…` | dump + `collab_discoveries` row | PASS |
| Sibling and coordinator read it | Both see the same discovery | both queries returned the summary | dump | PASS |
| Depth limit refuses extra delegation | Refused, nothing persisted | `delegation depth 3 exceeds configured maximum depth 2` (`max_depth`) | dump | PASS |
| Coordinator supervises the child | `start`/`list`/`state` show the child with its parent | `list` → `[('ses_attacker','running','ses_coordino')]`; `state.found = true` | dump | PASS |
| Child registered before it runs (TaskTool) | Record exists when the prompt is sent | `lookup()` inside the prompt stub returns the record with `parent_agent_id` = coordinator and `depth = 1` | `task-hierarchy.test.ts` AC2.1 | PASS |
| Attacker creates a grandchild (TaskTool) | Grandchild session registered under the attacker at depth 2 | grandchild `parent_agent_id` = attacker session, `depth = 2`, root = coordinator; attacker's prompt toggle `task` not disabled; grandchild's note says it does not delegate | `task-hierarchy.test.ts` AC2.2 | PASS |
| Unauthorised delegation | Refused, no orphan | recon child: `task` evaluates to `deny`, toggle `task: false`, note says "does not delegate", a forced `task` call fails, no child session created | `task-hierarchy.test.ts` AC2.3 | PASS |
| Supervision failure visibility | Logged, child still completes | child `state = completed`; log contains "call failed" with the caller's session id | `task-hierarchy.test.ts` visibility test | PASS |

### Limitation in the live check

The three-level hierarchy was **not** driven through the TUI with a real model
turn. No LLM provider is configured in this environment, and the harness cannot
launch subagents (the same restriction already recorded in Milestones 0 and 1).
The live check therefore used the real tool and worker processes with a scripted
prompt operation in place of a model response. The durable rows, the hierarchy,
the discovery flow, the depth refusal and the supervision records are real; the
model's own turn is not.

---

## 6. Acceptance criteria

| Criterion | Status | Evidence |
|---|---|---|
| AC2.1 Child registration before execution | PASS | `task-hierarchy.test.ts` AC2.1 (record read inside the prompt stub) |
| AC2.2 Hierarchical delegation (coordinator → attacker → grandchild) | PASS | `task-hierarchy.test.ts` AC2.2; persisted depth/parent rows; defect reproduced without the role grant |
| AC2.3 Restricted delegation refused | PASS | `task-hierarchy.test.ts` AC2.3; `plan-mode-subagent-bypass.test.ts` AC2.3/AC2.8 |
| AC2.4 Shared discoveries (child publishes, sibling + coordinator read, engagement-scoped) | PASS | `argus-collaboration-sharing.test.ts`; live dump |
| AC2.5 Parent supervision (list, inspect, progress, redirect, checkpoint, terminate, findings, history) | PASS | `task-supervision.test.ts` "lists, inspects, redirects, checkpoints and terminates a child through the Python store"; live `list`/`state` |
| AC2.6 Result persistence and parent retrieval | PASS | `task-supervision.test.ts` "normal task run records supervision start and final progress snapshot" (child prompt, progress, lifecycle `completed` with summary); durable result file store unchanged |
| AC2.7 Delegation limits | PASS | `task-hierarchy.test.ts` AC2.7 (depth 1 refuses the grandchild, no orphan session, coordinator's child kept); existing child-limit test still passes; live `max_depth` refusal |
| AC2.8 Parent permission inheritance / no escalation | PASS | `plan-mode-subagent-bypass.test.ts` AC2.8 (parent `sqlmap: deny` survives in the attacker child; recon keeps its own denies); existing R16/R20 `ask` tests |
| Requirement: supervision failures visible | PASS | `task.ts` warning path + visibility test (log content asserted) |
| Requirement: children know how to publish/query/supervise/communicate | PASS | `coordinationNote` content asserted in `task-hierarchy.test.ts` and `task-supervision.test.ts` |
| LIVE CHECK 2 | PASS with the model-turn limitation in §5 | §5 |
| Independent Verifier review | **BLOCKED** | harness credit restriction; must be performed before final acceptance |

---

## 7. Remaining limitations

- **Independent Verifier review is BLOCKED** (harness credit restriction). This
  milestone changes delegation and permission behaviour, so the review is
  mandatory before acceptance.
- **No real model turn.** The TUI three-level hierarchy with a live model was
  not executed (no provider configured). The tool path, the stores and the
  agents are real; the model response is stubbed.
- **The attacker grant is the only explicit delegation grant.** No other
  security role can delegate. If the programme later wants, for example,
  `vuln-scan` to fan out, that is a deliberate roster change, not a code change.
- A failed collaboration *registration* is a hard failure (the child is not
  spawned), while later lifecycle failures are logged warnings. That asymmetry
  is intentional (registration is admission control) but is not configurable.
- `recon`/`verifier`/`reporter` children are told they cannot delegate and their
  session ruleset denies `task`; the Language Model still sees a `task` tool in
  its tool list until Milestone 3 (capability discovery) filters tools per
  role. The runtime denial is already effective.
- Milestone 2 only. Capability discovery, prompt layering, autonomous repair,
  skills/SPEC integration, adaptive free-flow planning and observability are
  Milestones 3–8 and were not started.

---

## 8. Regression assessment

- All existing task, supervision, engagement-binding, agent and doctor suites
  pass (108 tests in the batch, 25 in the doctor file, 7 smoke).
- The only existing test that had to change is the doctor's rendered permission
  surface, which is derived from the role ruleset — it now correctly lists
  `task` for `attacker`. The expected string was updated for the attacker line
  only; `vuln-scan` and `verifier` were checked and deliberately left unchanged.
- Supervision and collaboration remain best effort; no child is failed or
  cancelled by a supervision error. The new warning path is additive.
- Existing OpenCode task semantics (resume by `task_id`, background subagents,
  replacement handover, cancellation) are untouched; the ownership and
  engagement gates from Milestone 1 still apply and still pass.
- Python services, the tool registry and the generated TypeScript tool surface
  were not modified.

---

## 9. Independent review

**BLOCKED** — see the note at the top and §7. Not performed by a separate
Verifier. Required before final acceptance because the change is
delegation-/permission-sensitive.

---

## 10. Milestone verdict

**IMPLEMENTATION COMPLETE — PENDING INDEPENDENT VERIFIER REVIEW.**

Every applicable criterion passes with the evidence in §4–§6 except the
independent review, which is BLOCKED by the harness credit restriction.
Milestone 2 is not marked ACCEPTED until the existing Verifier performs that
review.

Stop after Milestone 2 — Milestone 3 was not started.

---

## 11. Corrective work after independent review (2026-12-26)

The independent review of `fa1f7c36` rejected the milestone with findings
F1–F5. All five are fixed in the runtime with a regression test each. See
`docs/milestones/milestone-2-corrective.md` and the evidence in
`docs/milestones/milestone-2-evidence/corrective-tests.txt`.

The verdict in §10 is superseded by: **CORRECTIVE WORK COMPLETE — PENDING
INDEPENDENT RE-REVIEW.** Milestone 3 was not started.

### 11.1 Round 2 (2026-12-26)

A second independent review of `fd3ca6b2` accepted F2, F4 and F5 and kept F1
and F3 open. Both are fixed in the next commit; see §5 of
`docs/milestones/milestone-2-corrective.md` and
`docs/milestones/milestone-2-evidence/corrective-2-tests.txt`.

Verdict: **CORRECTIVE ROUND 2 COMPLETE — PENDING INDEPENDENT RE-REVIEW.**

### 11.2 Round 3 (2026-12-26)

A third review of `23eb16ec` kept F1 open for one edge case (a single named role
grant removed the parent's wildcard deny wholesale). Fixed as described in §6 of
`docs/milestones/milestone-2-corrective.md`; evidence in
`docs/milestones/milestone-2-evidence/corrective-3-tests.txt`.

Verdict: **CORRECTIVE ROUND 3 COMPLETE — PENDING INDEPENDENT RE-REVIEW.**

### 11.3 Round 4 (2026-12-26)

A fourth review of `6ae579cc` kept F1 open for two edge cases: a pattern-scoped
child grant cancelled a parent whole-tool deny (F1-A), and restated role
grants ignored later role deny/ask rules (F1-B). Fixed as described in §7 of
`docs/milestones/milestone-2-corrective.md`; evidence in
`docs/milestones/milestone-2-evidence/corrective-4-tests.txt`.

Verdict: **CORRECTIVE ROUND 4 COMPLETE — PENDING INDEPENDENT RE-REVIEW.**

### 11.4 Round 5 (2026-12-26)

A fifth review of `d30ecb7a` kept F1-B open for overlapping patterns: a
restated role allow could override a later, narrower role deny or ask (for
example `bash: { "git *": "allow", "git push *": "deny" }` under a parent
`bash: "deny"`). `roleRestatements` now replays the child role's applicable
rules in their original order for each affected tool, so the later role deny
or ask still wins. Fixed as described in §8 of
`docs/milestones/milestone-2-corrective.md`; evidence in
`docs/milestones/milestone-2-evidence/corrective-5-tests.txt`.

Verdict: **CORRECTIVE ROUND 5 COMPLETE — PENDING INDEPENDENT RE-REVIEW.**

### 11.5 Round 6 (2026-12-26)

A sixth review of `82841e5f` accepted the exact overlapping-pattern fix but kept
F1-B open for wildcard permission names: a role rule such as
`"ba*": { "git push *": "deny" }` matches `bash` through `Wildcard.match`, but
`roleRestatements` replayed only exact keys and `*`. Fixed as described in §9 of
`docs/milestones/milestone-2-corrective.md`; evidence in
`docs/milestones/milestone-2-evidence/corrective-6-tests.txt`.

Verdict: **CORRECTIVE ROUND 6 COMPLETE — PENDING INDEPENDENT RE-REVIEW.**
