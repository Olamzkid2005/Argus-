# Milestone 8 — observability, execution history and final integration

Date: 2026-12-29
Programme: ARGUS — Master Remediation, Agent Intelligence & Autonomous Execution Programme
Branch: `master` (merged programme commit `e9a23774` plus final integration changes)

## 1. Implementation summary

Milestone 8 connects the existing persistent stores into one navigable,
read-only execution history. It does not create a second database or a new
planner/storage layer.

- **History reader** (`src/argus/observability/history.ts`)
  - Reads session metadata: engagement binding (`argus.engagement`), parent
    session, prompt version (`argus.promptVersion`), prompt fingerprint
    (`argus.promptFingerprint`), skill activations (`argus.skillActivations`)
    and capability snapshot (`argus.capabilitySnapshot`).
  - Builds a timeline from stored messages: text, tool calls, inputs, outputs,
    errors, status, duration, retries and message errors.
  - Links engagement records from `EngagementStore`: phases, tasks, task
    executions, findings, evidence groups, audit log and repair records.
  - Reads persisted free-flow tasks, collaboration agents, shared discoveries,
    messages, events, verification assignments, investigation activity, replan
    decisions, discovery planner decisions, skill invocation receipts and tool
    invocations through the Python supervision bridge (`execution-history`).
  - Supports filters: engagement, session, agent, task, event/tool, free-text
    query, engagement/session/agent list filters.
  - Redacts credentials, session identifiers and secret-named fields before
    display or export.
- **Capability snapshot persistence** (`src/session/prompt.ts`, prompt
  `contract.ts`): in Argus mode the runtime writes the current role, counts,
  executable tools and denied/approval tools to session metadata, and history
  reads it. This uses the existing capability catalogue.
- **TUI command `/history`** (`src/argus/commands/history.ts`,
  `tui-commands.ts`, `prompt/index.tsx`): list sessions, open one session,
  open an engagement summary, search sessions/events, export redacted JSON.
  The provider uses the existing session API (`session.list`/`session.messages`);
  history survives restarts because it reads persistent stores only.
- **Agent tool `argus-history`** (`src/tool/argus-history.ts`): read-only
  actions `list_sessions`, `session`, `engagement`, `search`, `export`.
  Registered in the tool registry, built-in capability catalogue, security
  roles, Authority Coordinator permissions and prompt contracts.
- **Repair activity in history**: repair records and events are included,
  including verifier verdicts, handover decision, branch/commit and explicit
  `autoMerged: false`. `/repairs` shows and records user approval/rejection
  without merging or pushing.
- **Python bridge** (`argus-workers/tools/investigation_supervision.py`
  `execution-history`): aggregates existing SQLite stores; a missing store is
  returned as an explicit unavailable/error field, never a silent empty success.
- **Migration 079 verification**: the CI PostgreSQL job now asserts that
  `freeflow_tasks` and its three indexes exist after applying all migrations.

## 2. Files changed

| File | Change | Reason |
| --- | --- | --- |
| `Argus-Tui/packages/opencode/src/argus/observability/history.ts` | New history reader/formatter/export | Single M8 read-only aggregation over existing stores |
| `Argus-Tui/packages/opencode/src/argus/commands/history.ts` | New `/history` command | Operator navigation/search/export |
| `Argus-Tui/packages/opencode/src/tool/argus-history.ts` | New agent tool | Agent-facing history API |
| `Argus-Tui/packages/opencode/src/tool/registry.ts` | Register `argus-history` | Make tool callable at runtime |
| `Argus-Tui/packages/opencode/src/argus/capabilities/catalog.ts` | Add `argus-history` built-in | Capability discovery/listing |
| `Argus-Tui/packages/opencode/src/argus/agents/security-roles.ts` | Allow `argus-history` for all security roles | Read-only history for agents |
| `Argus-Tui/packages/opencode/src/agent/agent.ts` | Allow `argus-history` on Authority Coordinator | Coordinator history access |
| `Argus-Tui/packages/opencode/src/argus/prompt/contract.ts` | Add history surface/guidance, snapshot key | Prompt and runtime stay consistent |
| `Argus-Tui/packages/opencode/src/argus/prompt/freeform.ts` | Add history guidance | Agent knows the tool exists |
| `Argus-Tui/packages/opencode/src/session/prompt.ts` | Persist capability snapshot | Expose prompt version/fingerprint/skills/capabilities in history |
| `Argus-Tui/packages/opencode/src/argus/tui-commands.ts` | Register `/history`, `/repairs`; context history provider | TUI entry points |
| `Argus-Tui/packages/opencode/src/cli/cmd/tui/component/prompt/index.tsx` | Pass history provider and binding source | `/history` access and correct binding metadata |
| `argus-workers/tools/investigation_supervision.py` | Add `execution-history` command | Read persisted supervision/collaboration stores |
| `Argus-Tui/packages/opencode/test/argus/unit/history.test.ts` | New M8 tests | Metadata/timeline/filter/export command coverage |
| `argus-workers/tests/test_m8_execution_history.py` | New bridge tests | Persisted free-flow/collaboration aggregation and missing-store behavior |
| `.github/workflows/lint.yml` | Assert `freeflow_tasks` and indexes | Verify migration 079 in PostgreSQL CI |

Other final-integration changes for review findings 1–6 are listed in
`docs/reports/final-acceptance-remediation.md`.

## 3. Existing functionality reused

- OpenCode session list/messages store and `Session.Service`.
- `EngagementStore` (`argus.db`): engagements, phases, tasks, executions,
  findings, evidence, audit log and repair tables.
- Python `freeflow_tasks`, `CollaborationStore` (`collab.db`),
  `supervision.progress`, `supervision.capabilities`,
  `supervision.discoveries` and the existing `investigation_supervision.py`
  JSON bridge pattern.
- Existing prompt metadata keys and skill activation metadata.
- Existing repair records, events, coordinator/runtime integration and
  `GlobalBus` notices.
- Existing capability catalogue and permission evaluator.

## 4. Tests executed

| Test/command | Result | Evidence |
| --- | --- | --- |
| `cd Argus-Tui/packages/opencode && bun run typecheck` | PASS | exit 0 on 2026-12-29 |
| `cd Argus-Tui && bun lint` (oxlint) | PASS (0 errors; 6160 warnings) | exit 0 on 2026-12-29 |
| `bun test test/argus/unit/history.test.ts test/argus/unit/repair-wiring.test.ts` | PASS (10 pass, 0 fail) | direct run 2026-12-29 |
| `bun test test/agent/agent.test.ts --timeout 30000` | PASS (all agent tests) | direct run 2026-12-29 |
| `/blitz` binding test and TUI command tests | PASS | `tui-commands-blitz.test.ts` etc. |
| `python -m pytest tests/test_m8_execution_history.py -q` | PASS (2 pass) | direct run 2026-12-29 |
| `ruff check .` in `argus-workers` | PASS | direct run 2026-12-29 |
| `bun test --timeout 30000 test/argus/smoke.test.ts` | PASS (7 pass) | direct run 2026-12-29 |
| Full `argus-unit` command from CI | see final report | local run/CI |

## 5. Live runtime check

**FINAL LIVE CHECK 8: NOT RUN in this environment.** I did not launch the
normal TUI with a real provider/model and execute the full engagement flow
(free-flow start, Recon/Attacker delegation, controlled failure, repair,
verifier verdict, SPEC outcome, replan, completion, TUI history, restart and
re-check). This environment has no interactive TUI/model session available to
me. Do not treat unit tests as the final live check. The code paths are wired
to real stores and the TUI uses the real server session API, but the live
end-to-end result remains unverified until an operator runs it.

## 6. Acceptance criteria

| Criterion | Status | Evidence reference |
| --- | --- | --- |
| AC8.1 Engagement session discovery | BLOCKED (live) | Unit tests cover metadata binding and `/history` listing; live TUI discovery not run |
| AC8.2 Conversation retrieval | BLOCKED (live) | Timeline extraction tests pass; live TUI retrieval not run |
| AC8.3 Agent hierarchy | BLOCKED (live) | Parent/child summarisation and collaboration agents covered by tests; live hierarchy view not run |
| AC8.4 Task inspection | BLOCKED (live) | Task/execution/free-flow bridge returns persisted records in tests; live task view not run |
| AC8.5 Failure investigation | BLOCKED (live) | Tool errors/durations/retries, repairs and verdicts tested at unit/bridge level; live TUI view not run |
| AC8.6 Restart recovery | BLOCKED (live) | History reads persistent stores only; no live restart check was performed |
| AC8.7 Export | PASS (unit) | `/history export` test wrote redacted JSON and read it back; `argus-history` export uses the same exporter |

## 7. Remaining limitations

- The final live TUI/provider check was not run here.
- A fresh independent Verifier review of the final integration was not run here.
- Local PostgreSQL is unavailable on this machine (no `psql`, no Docker), so
  migration 079 was not executed locally. CI's `graph-repository-db` job now
  applies all migrations and fails if `freeflow_tasks` or its indexes are
  missing; this needs the hosted CI run to confirm.
- SPEC events are visible through persisted replan/activity/skill receipts and
  engagement audit data; there is no separate SPEC-event table in the existing
  stores, so history does not invent one.

## 8. Regression assessment

- Typecheck passed.
- Oxlint reported 0 errors.
- New M8 tests and repair-wiring tests passed.
- Existing agent default/role tests passed.
- TUI command tests (`/blitz`, `/assess`, `/recon`, `/help`) passed.
- Python M8 bridge tests and ruff passed.
- Smoke tests passed.
- Full CI-equivalent unit run and final report: see
  `docs/reports/final-acceptance-remediation.md`.

## 9. Independent review

Not performed in this final integration. The earlier milestone review history
is preserved in each milestone report.

## 10. Milestone verdict

**ACCEPTED WITH EXPLICIT LIMITATIONS.** Implementation, unit/bridge tests,
typecheck, lint and smoke checks are complete and passing. The final live TUI
check (AC8.1–AC8.6 live verification) and a fresh independent review are not
run in this environment; PostgreSQL execution of migration 079 is delegated to
the CI PostgreSQL job and not locally executed.
