# Phase 0 — Architecture Audit and Reuse Decisions

## Scope

Audited `argus-workers` and `Argus-Tui/packages/opencode` on branch
`feat/autonomous-investigation-supervision` before adding supervision. The design
adds one Python service package and extends existing entry points. It does not
create a second tool registry, skill library, scheduler, or engagement store.

## Existing systems reused

| Existing system | Location | How supervision uses it |
| --- | --- | --- |
| SQLite/PostgreSQL engagement store | `argus-workers/database/sqlite_backend.py`, `database/migrations/` | Additive tables created by `supervision/schema.py` and migration `066_autonomous_investigation_supervision.sql`; no existing table is replaced. |
| Durable background subagent jobs | `Argus-Tui/packages/opencode/src/tool/task.ts` (`BackgroundJob`) | Task tool actions inspect, redirect, checkpoint, terminate and replace the child session; normal runs record start and final snapshots. |
| Subagent result recorder | `argus-workers/tools/run_engagement.py::record_subagent_result` | Existing entry point now also calls `finish_from_result`, records tool receipts/activity and updates progress. |
| CTF ledger | `argus-workers/tools/ctf_ledger.py` | `apply_updates` seeds one tracked objective per declared flag; exact flag value plus evidence is required to verify. |
| Findings and hypotheses | existing `findings` / hypothesis tables | Objective verification checks accepted finding proof; hypotheses use a canonical fingerprint and rejection/reopen provenance. |
| Skill library | `Argus-Tui/packages/opencode/skills/library/argus-index.json` | Searched and loaded on demand with content hash; no copied skill list. |
| Tool registry and policy resolver | existing YAML registry and engagement policy resolver | Capability discovery reports tools filtered by policy; it never grants execution authority. |
| Shared rate budget | `argus-workers/runtime/engagement_rate.py::shared_engagement_budget` | HTTP 429 classification applies shared backpressure; no parallel limiter was added. |
| SPEC recall | existing SPEC experience store | Capability discovery reads recall; negative SPEC checks are diagnostic and do not write verified facts. |
| Auto brief | `Argus-Tui/packages/opencode/src/argus/prompt/auto-brief.ts`, `argus-workers/tools/run_intel_brief.py` | Formats goal, objectives, strategy, blocker, activation, capability map and supervision summary; suggested todos are added. |

## Additive data model

`supervision/schema.py` and migration `066_autonomous_investigation_supervision.sql` add:

- `engagement_goals`, `objectives`, `negative_results`, `objective_audit_events`
- `subagent_lifecycle`, `subagent_progress`, `subagent_progress_history`, `subagent_checkpoints`
- `investigation_activity`, `investigation_evaluations`, `replan_decisions`, `strategy_state`, `investigation_blockers`
- `hypotheses` extensions/provenance tables, `skill_invocations`, `tool_invocations`
- `supervision_events`

Tables are scoped by `engagement_id` and foreign keys where present. Secret-like
values are redacted with the shared helpers in `supervision/store.py` before
persistence in progress/checkpoint/activity payloads.

## Interfaces added

- Python services: `argus-workers/supervision/{subagents,progress,objectives,capabilities}.py`
- JSON CLI bridges: `argus-workers/tools/{subagent_supervision,investigation_supervision}.py`
- TypeScript bridge and handover formatter:
  `Argus-Tui/packages/opencode/src/argus/engagement/subagent-supervision.ts`
- Task tool actions: `list`, `inspect`, `progress`, `findings`, `history`,
  `redirect`, `checkpoint`, `terminate`, `replace`
- Brief output blocks: goal, objectives, strategy/replan/blocker, activation,
  capability map, supervision summary

## Default limits and precedence

Defaults: heartbeat 30 s, evaluation 60 s, soft runtime 10 min, stagnation 5 min,
checkpoint grace 30 s, hard runtime 15 min. Precedence is per-task override >
global environment override (`ARGUS_SUBAGENT_*_SECONDS` / `*_MS`) > default.
Replacement inherits the old task's stored authorization and limits unless an
explicit override is supplied.

## Constraint check

- No duplicate skill/tool registry was created.
- Capability selection returns `authorization.grants_execution = false`.
- Skill loading does not execute tools. Tool receipts are written from the
  governed execution path.
- `master` was not modified; work stays in the feature worktree.
