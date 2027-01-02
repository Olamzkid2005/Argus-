# Persistent Mission Mode (`/mission`)

`/mission` is a persistent orchestration and continuity layer over Argus's existing
Free-flow runtime. It keeps a mission alive across completed assistant turns and
eligible application restarts by repeating a durable execution cycle:

```
load durable state → re-check authorization/budget → retrieve intelligence →
reassess objectives → execute one normal Argus Free-flow turn → observe results →
verify evidence → update intelligence/learning → reconcile objectives/graph →
evaluate progress → check completion/blockers → checkpoint → replan and continue
```

It is **not** a new agent framework, model pipeline, planner, graph engine or
memory store. Every cycle is an ordinary Argus Free-flow assistant turn
dispatched through the session prompt endpoint, so the configured provider, tool
authorization, agent delegation, conversation history and the existing Free-flow
runtime gate stay in force.

Implementation: `src/argus/mission/` (runtime, store, state machine, objectives,
intelligence adapter, reports), `src/argus/commands/mission.ts` (command surface),
`test/argus/unit/mission/` (behavioural tests).

## Free-flow eligibility

`/mission` is available **only** inside an Argus Free-flow conversation. Eligibility
is derived from authoritative runtime/session state (`ARGUS_MODE=1` and the validated
`Session.metadata["argus.engagement"]` binding with `source: "freeform"`), never from
the command text.

An unbound Free-flow session can start with `/mission start <objective>` directly. When
the objective names a target URL or host, the command opens a free-flow engagement for
that target and binds it to the session through the session-binding authority. Eligibility
is then re-checked from the resulting session metadata. A session with no binding and no
target in the objective is still rejected.

Rejected with an explicit reason, with no mode conversion:

- `/assess` sessions (`source: "assess"`)
- ordinary OpenCode conversations (no engagement binding)
- inherited/child or other binding sources
- sessions whose metadata cannot be read (fail closed)

## Commands

| Command | Behaviour |
|---|---|
| `/mission` | Mission help or current mission status for this session |
| `/mission start <objective>` | Validate eligibility, create the durable record, acquire the lease, begin cycle 1 |
| `/mission status [id]` | Persisted state: status, cycle, objectives, progress, blockers, elapsed time, lease health |
| `/mission pause` | Stop scheduling new mission work; requests cooperative cancellation of the in-flight turn |
| `/mission resume` | Resume an eligible paused mission from persisted state (revalidates eligibility) |
| `/mission stop` | Terminal STOPPED state, lease release, partial report |
| `/mission steer <instruction>` | Append user guidance; preserved alongside existing objectives, evidence and context |
| `/mission report [id]` | Current or final report |

## Lifecycle and stop conditions

State machine (`state-machine.ts`): `CREATED → INITIALIZING → RUNNING`, with
`PAUSED`, `RECOVERING`, `BLOCKED`, `COMPLETED`, `TIMED_OUT`, `STOPPED`, `FAILED`.
Terminal states never return to `RUNNING`; invalid transitions throw.

Legitimate stops: all required objectives independently verified; user stop/pause;
mission deadline; authorization revoked; resource budget exhausted; unrecoverable
runtime failure; genuine stagnation (bounded replan attempts exhausted → `BLOCKED`).
A timeout or block is never reported as success.

## Duration and resource budgets

Resolved by `mission/config.ts` from (highest wins) env vars, `argus.config.yaml`
`mission:` section, then defaults:

| Setting | Env | Default |
|---|---|---|
| Mission duration | `ARGUS_MISSION_DURATION_SECONDS` | 3600 s (1 hour) |
| Max cycles | `ARGUS_MISSION_MAX_CYCLES` | 60 |
| Tool budget | `ARGUS_MISSION_TOOL_BUDGET` | 120 |
| Token budget | `ARGUS_MISSION_TOKEN_BUDGET` | 2,000,000 (estimated) |
| Max objectives | `ARGUS_MISSION_MAX_OBJECTIVES` | 25 |
| Max retries per action | `ARGUS_MISSION_MAX_RETRIES` | 2 |
| Stagnation threshold (cycles) | `ARGUS_MISSION_STAGNATION_THRESHOLD` | 3 |
| Cycle delay | `ARGUS_MISSION_CYCLE_DELAY_MS` | 250 |
| Lease TTL | `ARGUS_MISSION_LEASE_TTL_MS` | 60000 |

YAML keys mirror the env names in snake_case (`duration_seconds`, `max_cycles`, ...).

## Intelligence participation

`ProductionMissionIntelligence` calls the existing subsystems and reports each
source as `connected` / `unavailable` / `error`:

- **SPEC** — retrieved through the existing intelligence brief (`run_intel_brief.py`
  `spec_recall`); verified findings are submitted through the existing
  `argus spec remember` CLI path with allowlisted env (`recordVerifiedSpecNote` in
  `self-maintenance/knowledge.ts`); the brief's `spec_learning` sweep is recorded.
  Observations without evidence are never promoted.
- **Incremental Intelligence** — retrieved as the governed cross-engagement block
  from the same brief; unauthorized sources are reported unavailable. Verified findings
  are contributed through the existing governed accumulation hook
  (`runtime.closeout._step_incremental_intelligence` → `accumulate_for_engagement`),
  which enforces feature flags, read/share access and SPEC provenance; the mission
  never writes cross-engagement records directly, and a governed refusal/unavailability
  is recorded and reported.
- **Dual Graph** — asset/infrastructure graph and investigation graph data come
  from the brief (`graph`, `hypotheses`); graph discoveries in a cycle create
  linked child objectives idempotently, and out-of-scope discoveries are recorded
  separately without investigation.
- **Skill Intelligence** — `loadSkillGuidanceForPlanning` selects/loads skills for
  the current objective; newly relevant skills appear in later cycle briefs.
- **Runtime capability awareness** — `buildCapabilityCatalogue` reports executable,
  requires-approval, restricted, unavailable and denied tools; unavailable tools
  are never planned as executable.
- **Authority Coordinator / collaboration** — delegation happens inside the normal
  Free-flow turn (existing tools/supervision); the mission records assignments and
  never treats agent completion as objective completion.
- **Evidence and verification** — `verifyEvidence` checks persisted findings
  (`status` CONFIRMED/FINALIZED with authoritative reproduced proof) and evidence
  packages through `verifyPackage`. Completion requires verified evidence and an
  authoritative completion/verification brief.

## Objectives

Root objective is created from the user objective. Bounded objectives are derived
from unverified findings, outstanding engagement objectives and graph hypotheses.
Every objective has a stable id, optional parent, required/optional flag, status
(`PENDING`, `IN_PROGRESS`, `COMPLETED`, `BLOCKED`, `FAILED`, `UNTESTED`), priority,
creation source/reason, intelligence/task/evidence refs and verification state.
Completion is rejected without independent verification and persisted evidence.
Contradictory evidence reopens a previously completed objective.

## Pause, resume, steering

Pause stops scheduling and records a pause interval; the in-flight turn receives a
cooperative abort signal and the actual outcome is recorded honestly when the turn
ends. The execution lease is renewed on a heartbeat while a cycle turn is running so
a long model response is not reported as stale. Resume revalidates eligibility,
re-acquires the lease and continues from persisted state. Steering appends
instructions included in subsequent cycle briefs without discarding prior evidence or
decisions.

## Restart recovery

On TUI startup the mission host lists durable missions in `INITIALIZING` /
`RUNNING` / `RECOVERING` (paused missions stay paused; terminal missions are never
revived), re-acquires the lease (an expired lease, or a lease whose recorded host is
this machine and whose pid no longer exists, is reclaimed), revalidates session
eligibility and authorization, reconciles an interrupted in-flight cycle **without
replaying the ambiguous action** (records a recovery note and advances to a fresh
cycle), then resumes. `STOPPED`, `TIMED_OUT`, `COMPLETED`, `FAILED` and past-deadline
missions are not resumed. Terminal lifecycle events publish the final report into
the session transcript with bounded retries if the session is briefly busy.

## Report and elapsed-time semantics

A final report is generated automatically on every terminal state and can be shown
with `/mission report`. It contains: mission id, original objective, final status,
start/end timestamps, actual elapsed duration, active time, paused time, cycles,
objective summary, verified findings, evidence references, intelligence systems and
their actual status, graph discoveries, SPEC learning, Incremental Intelligence,
delegation activity, tools exercised, failed strategies, unresolved objectives,
limitations and the completion rationale.

Timestamps come from the injected/real clock. **Elapsed** = `endedAt - startedAt`
(wall clock, including downtime/recovery). **Paused** = sum of recorded pause
intervals. **Active** = elapsed − paused. Nothing is estimated or hardcoded.

## Known limitations

- Knowledge retrieval (SPEC, Incremental Intelligence, dual graph) and SPEC
  submission use the existing Python bridge (`run_intel_brief.py`, `argus spec
  remember`). If the bridge or its database is unavailable, those sources are
  reported `error`/`unavailable` rather than claimed as integrated.
- Capability awareness in the mission adapter is built from the role catalogue with
  an empty permission ruleset; authoritative per-tool authorization remains enforced
  by the Free-flow tool pipeline for every action.
- Mission lifecycle events are persisted in a durable mission event ledger
  (`<data>/missions/<id>.events.jsonl`) and surfaced through the session transcript;
  they are not duplicated into the separate AEE repair event store.
- In-flight cancellation is cooperative: a turn that cannot be interrupted finishes
  and its result is recorded (without scheduling more work) rather than falsely
  reported as cancelled.
- Automatic restart recovery runs when the Argus TUI prompt host mounts (or on the
  next `/mission` command); it requires a model/agent to be configured.
