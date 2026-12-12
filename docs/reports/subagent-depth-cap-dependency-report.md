# Subagent Depth Cap — Phase 4 dependency and preflight report

- **Date:** 2026-12-11
- **Repository:** `Olamzkid2005/Argus-`
- **Checked by:** read-only git inspection, `gh`, and source review. No provider call, no credential read.
- **Scope:** Phase 4 preflight only. This report does not implement the cap.

## 1. Repository state

| Item | Value |
|---|---|
| Local `master` | `573552bdd1aa25432f1c53ef5ad2de41702e10b0` |
| `origin/master` | `573552bdd1aa25432f1c53ef5ad2de41702e10b0` (fetched immediately before this report) |
| Divergence | 0 ahead, 0 behind |
| Working tree | clean before the worktree was created; no tracked change |
| HEAD commit | `merge: durable job journal` |
| Existing worktrees | 39 pre-existing worktrees; none was modified (40 registered after this worktree was added) |
| Open pull requests | **none** (`gh pr list --state open`; `gh` authenticated as `Olamzkid2005`) |
| PR #88 | **MERGED**, branch `fix/encryption-key-persistence`; files are settings-key, preflight, init and test files. It does not touch task execution, sessions, background jobs or persistence schemas used by Phase 4 |

PR #88 was checked because the task names it. Its file list contains
`argus-workers/database/settings_repository.py`, `argus-workers/config/settings_key.py`,
`argus-workers/runtime/preflight.py` and tests — not
`Argus-Tui/packages/opencode/src/{tool/task,session,background,config}`.
No unmerged work was absorbed or modified.

## 2. Phase 4 branch and worktree

Created after the Phase 3 check below passed:

| Item | Value |
|---|---|
| Branch | `feat/subagent-depth-cap` |
| Worktree | `/Users/mac/Documents/Argus-/.worktrees/subagent-depth-cap` |
| Base SHA | `573552bdd1aa25432f1c53ef5ad2de41702e10b0` |
| Base command | `git worktree add .worktrees/subagent-depth-cap -b feat/subagent-depth-cap 573552bd` |

No implementation is placed on `master`. The branch is not merged and will not be force-pushed.

## 3. Phase 3 durable job journal verification

The brief requires proof that the durable journal exists in `origin/master`, not just that
Worker Supervisor or MCP listing-cache code exists. Those are different features.

| Required element | Evidence in `origin/master` | Result |
|---|---|---|
| Durable job records | `Argus-Tui/packages/opencode/src/background/sql.ts`: `DurableJobTable` (`durable_job`) with `id`, `type`, `title`, `status`, `owner_pid`, `owner_token`, `owner_start`, timestamps. Migration `Argus-Tui/packages/core/src/database/migration/20261211000000_durable_jobs.ts` (+ the later `owner_start` migration) creates the tables. | PRESENT |
| Persistent parent-child job relationships | `durable_job.parent_id` (indexed), `durable_job.session_id`, `durable_job.parent_session_id`. `journal.create` validates `parent_id` against an existing job row and clears it otherwise; `job.start` copies `sessionId`/`parentSessionId` from task metadata. | PRESENT, with one stated caveat below |
| Persisted lifecycle states | Closed vocabulary `queued \| running \| completed \| failed \| cancelled \| interrupted`; every transition is a conditional `UPDATE … WHERE status = <observed>` inside an immediate SQLite transaction, with an append-only `durable_job_event` row. | PRESENT |
| Restart recovery | `DurableJobJournal.recover()` runs when the job layer is built; `running` rows whose owner pid/token is gone become `interrupted`; recovery never executes work and never replays. | PRESENT |
| Duplicate-execution protection | Owner token (`crypto.randomUUID()` per service instance), guarded transitions, `markRunning` claim, `JobConflictError` fail-closed start for a journal-discovered row, once-only `deferred` events. | PRESENT |
| Recovery tests | `Argus-Tui/packages/opencode/test/background/durable-job-journal.test.ts` (14 tests incl. a SIGKILL child-process fixture) and `job.test.ts` (9 tests). Observed in this worktree: **73 pass, 0 fail** for `test/background/` + `test/tool/task.test.ts` + `test/permission-task.test.ts` (4 files, 419 expects). | PRESENT |

### 3.1 Stated caveat (does not block Phase 4)

`tool/task.ts` passes `parentId: ctx.sessionID` to `background.start`. That value is a **session**
id, and `journal.create` only accepts a `parent_id` that already exists in `durable_job`, so it is
cleared to `null` for task-launched jobs. Job-to-job ancestry is therefore not populated by the task
tool. The task tool does pass `metadata.sessionId` and `metadata.parentSessionId`, and those are
persisted in the journal.

Phase 4 does not need job-to-job ancestry. It derives depth from the durable **session** tree
(`session.parent_id`), which is written for every task-created child session. No second persistence
mechanism is created.

### 3.2 Worker Supervisor and MCP listing cache are not the journal

Both exist on `origin/master` (`src/argus/bridge/supervisor.ts`, the MCP listing cache work), but
neither stores job records, lifecycle states or restart recovery. They were not used as evidence
for Phase 3.

## 4. Dependency verdict

**Satisfied.** Phase 3 is merged and its required durable-record, lifecycle, recovery and
duplicate-protection behaviour is present with tests. Phase 4 may proceed to the architecture and
validation gate, which is what this branch contains.

The Phase 3 implementation was not modified. No competing persistence implementation was created
for Phase 4.
