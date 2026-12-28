# Milestone 0 — Baseline Preservation and Diff Review

Date: 2026-12-26
Programme: ARGUS — Master Remediation, Agent Intelligence & Autonomous Execution Programme

> Note: the `subagent` tool could not be used in this environment (all three modes —
> single, parallel, workflow — are gated by the harness notice "Subagents run on the
> free Particle model, or with credits"; purchased credits = 0). All recon below was
> performed directly rather than delegated.

---

## 1. Implementation summary

No source code was changed in this milestone. The repository state was recorded,
the four uncommitted files from the earlier repair attempt were reviewed
individually, the test baseline was run, the existing subsystems were inventoried,
and an isolated implementation worktree was created that carries a verbatim copy of
the earlier changes while the original working tree was left untouched.

### Exact repository state recorded

| Item | Value |
|---|---|
| Branch | `master` |
| HEAD | `166998e082f976b8eeb8e861aaecf6417d58397a` |
| Upstream | up to date with `origin/master` |
| Modified files | 4 |
| Untracked files | 5 (report files) |
| Diff | `4 files changed, 126 insertions(+), 14 deletions(-)` |

`git status --porcelain=v1`:

```
 M Argus-Tui/packages/opencode/src/argus/engagement/run-context.ts
 M Argus-Tui/packages/opencode/src/session/tools.ts
 M Argus-Tui/packages/opencode/src/tool/task.ts
 M Argus-Tui/packages/opencode/test/tool/task-supervision.test.ts
?? reports/engagement-log-export-b6e866fa-2026-12-25.md
?? reports/engagement-log-export-estate-ferrymoor-2026-12-25.md
?? reports/engagement-log-export-ferrymoor-32aa-2026-12-25.md
?? reports/ferrymoor-32aa-chat-log-2026-12-25.md
?? reports/ferrymoor-32aa-reconstructed-transcript-2026-12-25.md
```

This matches the historical audit snapshot exactly (branch master, commit 166998e0,
4 modified files, 5 untracked report files).

### Implementation worktree identity

| Item | Value |
|---|---|
| Worktree path | `.worktrees/programme-remediation` |
| Branch | `remediation/programme-2026-12-26` |
| HEAD | `166998e082f976b8eeb8e861aaecf6417d58397a` (same base as `master`) |
| Carry-over | `git apply` of the 4-file working-tree diff + copy of the 5 untracked report files |
| `node_modules` | symlinked to main tree (`Argus-Tui/node_modules`, `Argus-Tui/packages/opencode/node_modules`) so worktree tests run |
| Worktree working-tree state | identical to main working tree (4 modified + 5 untracked) |

The original working tree diff was exported to `/tmp/argus-m0-working.patch` and
re-applied into the worktree. The original working tree was **not** reset, stashed,
discarded, overwritten or absorbed.

---

## 2. Files changed

| File | Change | Reason |
|---|---|---|
| (none in original working tree) | no edits made in Milestone 0 | baseline preservation only |
| `.worktrees/programme-remediation/**` | new worktree carrying a copy of the 4 modified files + 5 untracked reports | isolated implementation baseline |
| `.worktrees/programme-remediation/docs/milestones/milestone-0-baseline.md` | this report | evidence |

### Earlier changes carried over and individually reviewed

| File | Earlier change | Verdict | Why |
|---|---|---|---|
| `src/argus/engagement/run-context.ts` | Added `rememberEngagement(engagementId, target?)` which mutates module-global `current`. | **REWORK** | Adds another process-global mutation entry point with no session scoping. This is the same stale-pointer class the programme requires eliminating (GAP 7 / AC1.4). The pre-existing module-global `current` + `~/.argus/run-engagement.json` are themselves the stale-pointer risk. |
| `src/session/tools.ts` | Injected `engagementId: currentRunContext()?.engagementId` into `extra` for **every** tool call of **every** session. | **REWORK / effectively REVERT** | `currentRunContext()` resolves from process-global `current`, then `ARGUS_ENGAGEMENT_ID`, then the on-disk `run-engagement.json`. Injecting it unconditionally attaches a previous/global engagement to ordinary conversations and to other sessions, violating AC1.1 and AC1.4. The programme explicitly warns: "Do not simply add `currentRunContext()?.engagementId` without proving that its value belongs to the active session." |
| `src/tool/task.ts` | Added `resolveEngagementId()`, `coordinationNote()`, `rememberEngagement()` calls, and appended the coordination note to new child prompts. | **REWORK (keep the propagation idea)** | `resolveEngagementId` ordering is plausible for supervision resume, but `rememberEngagement` mutates process-global state from any session. `coordinationNote` unconditionally says "You may spawn your own subagents with the task tool" for every child, even roles whose own permission denies `task` (recon, vuln-scan, verifier, reporter: `"*": "deny"` with no `task` allow) — a factual contradiction with effective permissions (AC2.3 / AC4.3). Coordination guidance should be permission-derived. |
| `test/tool/task-supervision.test.ts` | Added regression test covering env + `run-engagement.json` fallback and the coordination-note text. | **KEEP as baseline, expected to be reworked** | The test is valid code and passes, but it asserts behaviour of the unsafe global/disk fallback and the unconditional delegation text. It must be updated when engagement identity becomes session-bound. |

### Unsafe assumptions identified

1. `currentRunContext()` is assumed to belong to the active session. It does not:
   its sources are process-global `current`, `ARGUS_ENGAGEMENT_ID`, and a disk
   pointer (`~/.argus/run-engagement.json`) that survives restarts.
2. Multiple sessions share one process; `rememberEngagement` lets a task call in
   session B change what session A's `currentRunContext()` returns.
3. The coordination note assumes every child may delegate, ignoring effective
   permissions.
4. There is no session ↔ engagement binding in `Session.Info`
   (`src/session/session.ts:220-232` has no engagement field), so no authoritative
   per-session identity exists yet.

### Stale engagement pointer — confirmed locations

- `src/argus/engagement/run-context.ts`: module-global `current`, `dataDir()/run-engagement.json` reader/writer, `ARGUS_ENGAGEMENT_ID` env precedence.
- `src/session/tools.ts:54`: reads `currentRunContext()?.engagementId` for every tool context.
- `src/tool/argus-collaboration.ts:333-351`, `src/tool/argus-intelligence.ts:515-528`, `src/tool/argus-tools.ts:1104-1130`: free-form tools resolve engagement from the same global/disk/env chain.
- `src/argus/prompt/auto-brief.ts:157` and `src/argus/self-maintenance/coordinator.ts:610,803`: read the same global context.

---

## 3. Existing functionality reused

Nothing was rebuilt. Inventory of subsystems located for later milestones:

### Agent definitions and prompts

Registered in `Argus-Tui/packages/opencode/src/agent/agent.ts`:
- Built-ins: `build` (primary), `plan` (primary), `general` (subagent),
  `explore` (subagent, `prompt: PROMPT_EXPLORE` at line 203),
  `compaction`, `title`, `summary` (hidden primaries).
- Security roles: `recon`, `vuln-scan`, `attacker`, `verifier`, `reporter`
  (`mode: "all"`), built from `SECURITY_ROLES`
  (`src/argus/agents/security-roles.ts:124-233`) with prompts mapped at
  `agent.ts:258-269`.
- Config-defined agents merged at `agent.ts:291-310` (`item.prompt = value.prompt
  ?? item.prompt` at line 299).

Prompt files: `src/agent/prompt/{recon,vuln-scan,attacker,verifier,reporter,explore,compaction,title,summary}.txt`.

Prompt composition point: `src/session/llm/request.ts:58-78` — `agent.prompt`
becomes the system header, then `input.system`, then `user.system`, then the
`experimental.chat.system.transform` plugin hook. Layer 1 (Argus core), Layer 3
(runtime context) and Layer 4 (delegated task) from Part 3 are **not** implemented
here yet.

Out-of-repo user config (audit observation confirmed): `~/.config/opencode/agent/`
contains generic `authority-coordinator.md`, `code-refactor-agent.md`,
`precision-debugger.md`, `premium-ui-architect.md`, `security-guardian.md`; and
`~/.config/opencode/opencode.jsonc` overrides the `build` prompt. The
`authority-coordinator` and `code-refactor-agent` prompts are generic and carry no
Argus engagement/delegation/verification contract.

### Tools, permissions, roles

- Registry: 88 tools in `src/tool/argus-tools.specs.generated.ts` (1 `commandOnly`),
  generated definitions in `src/tool/argus-tools.generated.ts`; Python source of
  truth `argus-workers/tool_definitions.py` (`TOOLS` dict).
- Conversational filtering: `src/tool/registry.ts:347-374` (excludes
  `COMMAND_ONLY_TOOL_IDS` at line 356; task subagent list filtered by permission at
  line 338).
- Permission rulesets: `src/agent/agent.ts` defaults + `src/argus/agents/security-roles.ts`
  (risk/phase-derived allow lists; `attacker` unrestricted; `verifier` low/medium
  recon/scan/deep_scan; `recon` low-risk recon; `reporter` writes only evidence/reports).
- Subagent permission derivation: `src/agent/subagent-permissions.ts`
  (`deriveSubagentSessionPermission`).
- Runtime permission evaluation: `src/permission` and `Permission.evaluate`.
- No dedicated capability-discovery / health / preflight surface exists yet
  (Milestone 3).

### Collaboration, supervision, SPEC, skills, planner, workflow

- TS collaboration/supervision: `src/argus/engagement/collaboration-lifecycle.ts`,
  `subagent-supervision.ts`, `subagent-results.ts`, `src/tool/argus-collaboration.ts`,
  `src/tool/task.ts` (supervision actions + atomic registration via
  `callCollaboration`).
- Python services: `argus-workers/supervision/`, `argus-workers/coordination/`,
  `argus-workers/spec/` (`store.py`, `learner.py`, `recall.py`,
  `verification_authority.py`, `deterministic.py`, `tenancy.py`),
  `argus-workers/incremental_intelligence/`.
- Engagement store: `src/argus/engagement/store.ts` (128 KB), `schema.sql.ts`;
  Python `tools/run_engagement.py`, `database/sqlite_backend.py`.
- Skills: TS `src/argus/skills/` (discovery, loader, registry, planner-bridge) +
  OpenCode `src/skill/` and `src/tool/skill.ts`.
- Planner/workflow: `src/argus/planner/`, `src/argus/workflow-runner.ts`,
  `src/argus/workflows/*.yaml`, `src/argus/orchestration/`, `src/argus/commands/assess.ts`.
- Free-form path: `src/session/prompt.ts` → `src/session/tools.ts`, guidance in
  `src/argus/prompt/freeform.ts` and `auto-brief.ts`.
- Self-maintenance (repair) infrastructure already exists:
  `src/argus/self-maintenance/{authority,classification,coordinator,fixer,risk,persistence,...}.ts`.

### Known identifier-compatibility issues recorded (for Milestone 1)

- TS store mints `ENG-...` ids: `store.ts:1399-1400`.
- Python structured logging drops non-UUID ids:
  `argus-workers/tracing/__init__.py:165-179` validates `engagement_id` with
  `validate_uuid` (`utils/validation.py:38`) and returns early on `ENG-...`.
- `argus-workers/tools/effective_scope.py:126-141` treats non-UUID as a known
  absence in local mode (documented), and `celery_app.py:43-54` accepts both forms.

---

## 4. Tests executed

| Test | Command | Result | Evidence |
|---|---|---|---|
| Modified task-supervision test | `cd Argus-Tui/packages/opencode && bun test test/tool/task-supervision.test.ts --timeout 30000` | **8 pass, 0 fail** (112 expects, 57.21s) | tool output |
| Related TS suites | `bun test test/tool/task.test.ts test/argus/unit/subagent-supervision.test.ts test/argus/unit/argus-collaboration.test.ts test/argus/unit/engagement-store.test.ts test/argus/unit/engagement/lifecycle.test.ts test/agent/agent.test.ts test/skill/skill.test.ts --timeout 30000` | **152 pass, 0 fail** (569 expects, 143.98s) | tool output |
| TypeScript typecheck | `bun run typecheck` (`tsgo --noEmit`) | **exit 0** | tool output |
| Python baseline | `cd argus-workers && venv/bin/python -m pytest tests/test_run_engagement.py tests/test_effective_scope.py -q` | **31 passed** (6.93s) | tool output |
| Worktree smoke test | in `.worktrees/programme-remediation/Argus-Tui/packages/opencode`: `bun test test/argus/unit/engagement/lifecycle.test.ts --timeout 30000` | **8 pass, 0 fail** | tool output |

Pre-existing failures: none observed in the suites run above.

---

## 5. Live runtime check — LIVE CHECK 0

Goal: demonstrate that the implementation environment is isolated and that the
original working tree has not been modified or overwritten.

| Behaviour | Expected | Actual | Evidence | Result |
|---|---|---|---|---|
| Original tree status before vs after | identical | identical (`diff` of `git status --porcelain=v1` snapshots returned 0) | `/tmp/argus-m0-status-before.txt` vs `-after.txt` | PASS |
| Original tree HEAD/branch unchanged | `master` @ 166998e0 | `master` @ 166998e0 | `git branch --show-current`, `git rev-parse HEAD` | PASS |
| Isolated implementation worktree exists | separate path/branch | `.worktrees/programme-remediation` on `remediation/programme-2026-12-26` @ 166998e0 | `git worktree list` | PASS |
| Carried-over changes preserved | identical 4 modified + 5 untracked | identical | worktree `git status --porcelain=v1` | PASS |
| Worktree is runnable | tests execute in isolated tree | 8 pass with symlinked `node_modules` | worktree smoke test | PASS |

Tooling limitation: `timeout` is not installed on this macOS host; `bun test`'s
own `--timeout` was used instead.

---

## 6. Acceptance criteria

| Criterion | Status | Evidence reference |
|---|---|---|
| Exact current repository state documented | PASS | §1 state table + `git status` |
| Every existing modification preserved | PASS | main tree unchanged; worktree carries identical status |
| Earlier fixes individually reviewed | PASS | §2 verdict table (4 files) |
| Current tests and failures recorded | PASS | §4 (152+8 TS pass, typecheck exit 0, 31 Python pass) |
| Clear implementation baseline exists | PASS | §1 worktree identity |
| No original work lost | PASS | §5 LIVE CHECK 0 |

---

## 7. Remaining limitations

- Subagent delegation unavailable in this session due to the harness credit/model
  gate; independent review was not delegated.
- The four carried-over changes encode unsafe global-pointer behaviour and are
  expected to be reworked in Milestone 1 (they are preserved verbatim, not fixed).
- Session ↔ engagement binding does not exist in the session schema yet.
- Python structured logging rejects `ENG-...` ids (recorded for Milestone 1, AC1.7).
- Full TS/Python suites were not run (only targeted relevant suites).

---

## 8. Regression assessment

Baseline established before any Milestone 1 change: 152 TS tests across 7 related
files pass, the modified task-supervision file passes 8/8, typecheck is clean, and
31 targeted Python tests pass. No regressions exist at baseline.

---

## 9. Independent review

Not performed in this milestone (no security-sensitive code changed; subagents
gated). Mandatory independent review for Milestone 1 (context/permission changes)
is still required.

---

## 10. Milestone verdict

**ACCEPTED** — baseline preserved, reviewed, inventoried and isolated.

Proceed to **Milestone 1** only after user acceptance of this baseline.
