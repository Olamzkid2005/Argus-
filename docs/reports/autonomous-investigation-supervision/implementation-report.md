# Implementation Report

Branch: `feat/autonomous-investigation-supervision` (uncommitted worktree changes
at the time of writing; final commit recorded in `git-delivery-report.md`).

## Implemented

### WS1 — Live subagent supervision

- Durable lifecycle, progress snapshots, progress history, checkpoints,
  redirects and termination in `argus-workers/supervision/subagents.py`.
- Cumulative progress lists with deduplication, material progress detection,
  redaction on persistence, and structured events.
- Soft runtime, stagnation, checkpoint grace and hard runtime evaluation.
- Replacement preparation with handover, duplicate-launch prevention,
  authorization/limit inheritance and `subagent.recovered`.
- Python CLI `subagent_supervision.py` and TypeScript task tool actions
  (`list`, `inspect`, `progress`, `findings`, `history`, `redirect`,
  `checkpoint`, `terminate`, `replace`).
- Normal task runs record start progress and final progress snapshots.
- Result recorder hook `record_subagent_result` syncs lifecycle, tool receipts,
  activity and progress; `run_engagement.py` calls `finish_from_result`.

### WS2 — Replanning, stagnation, hypotheses

- Deterministic evaluation with stable reasons and repeated-test/no-progress
  detection; legitimate `waiting` status is excluded.
- Distinct response classes for 401, 403, 404, 429, 5xx, timeout and tool failure.
- Shared rate budget backpressure applied on 429.
- Canonical hypothesis dedupe, rejection requiring rationale and evidence
  fingerprint, reopen requiring a new fingerprint, negative-result provenance.
- Bounded replanning with cooldown, consecutive/total budgets, strategy state,
  outcome recording, and explicit blocker objective/events when no option remains.
- Negative SPEC checks remain diagnostic and do not write verified SPEC facts.

### WS3 — Skill and tool activation

- Capability discovery from the real skill index, YAML tool registry, policy
  resolver, shared rate state and SPEC recall using `capabilities.py`.
- Context-driven skill search and activation with content hash, instructions,
  mapped tools, receipt reuse and fail-closed unknown-skill handling.
- Skill/tool receipt tables and events; skill execution is recorded only after a
  mapped tool execution receipt is present; unmapped tool completion is refused.
- Brief integration produces activation, capability map, suggested todos and
  supervision summary.

### WS4 — Goal and objective ledger

- Original goal creation, silent-change refusal with audit event, authorized
  change with reason and actor.
- Generic objective lifecycle with evidence gates and terminal `verified`.
- Four-flag CTF ledger with one objective per declared flag, exact flag value
  plus evidence reference, verified-finding-is-not-a-flag guard.
- Completion blocked while objectives remain unresolved; `engagement.completed`
  emitted only after audit is complete.
- Independent audit function detects incomplete/inconsistent CTF ledgers and can
  reconcile by re-seeding without losing verified flags.
- Canonical engagement state and handover preserve goals, objectives, findings,
  rejected hypotheses, evidence, negative results, loaded skills and checkpoints.

### Integration and tests

- Additive SQLite schema hook plus PostgreSQL migration 065 and README entry.
- Python tests `tests/test_autonomous_supervision.py` (24 tests incl. scenarios A–F).
- TS unit tests `test/argus/unit/subagent-supervision.test.ts` (6 tests).
- TS task integration tests `test/tool/task-supervision.test.ts` (3 tests).
- Evidence generator `argus-workers/tools/supervision_evidence.py`.

## Tested (final checks after deep audit fixes)

- `pytest -q tests/test_autonomous_supervision.py tests/test_run_intel_brief.py tests/test_integrity_gap_closure.py --disable-warnings` → **42 passed, 1 skipped**
  (24 supervision tests passed; skip is the PostgreSQL brief test because `pgserver` is unavailable).
- TS focused tests `test/argus/unit/subagent-supervision.test.ts`, `test/tool/task-supervision.test.ts`, `test/tool/task.test.ts`, `test/argus/unit/auto-brief.test.ts` → **32 passed** (202 expect() calls).
- `bun run typecheck` → exit 0.
- `python argus-workers/tools/supervision_evidence.py` → **6/6 scenarios passed**, evidence files regenerated from audited code.

## Deep audit fixes

Before commit, a deep audit found and fixed ten defects (see
`independent-review.md`): zeroed inherited limits, direct replacement-start
bypass, terminal progress status regression, unbounded progress lists,
checkpoint list loss, count-only CTF audit, non-idempotent completion event,
terminal redirect prompt, engagement-ID precedence and replan capability
failure without a blocker. Each fix has a regression assertion in the focused
suites above.

## Verified (behaviour directly observed in passing tests or evidence)

- Scenario A: progress snapshot, inspect, redirect, checkpoint, terminate; all
  eight related events present; evidence and checkpoint survive termination.
- Scenario B: stagnation asks for checkpoint, grace is respected, replace is
  recommended, handover keeps goal/evidence, old task becomes `replaced`,
  duplicate replace is blocked, `subagent.recovered` is emitted.
- Scenario C: deterministic stagnation, strategy switch (`auth_cross_endpoint_matrix`,
  tools `api-spec`, `arjun`, `finding_verifier`), outcome resets counter, budget
  exhaustion records explicit blocker `replan budget exhausted`.
- Scenario D: seven distinct response classes; 429 reduces effective RPS from
  10.0 to 5.0; canonical dedupe; rejection provenance; reopen only with a new
  fingerprint.
- Scenario E: capability map available with policy `deny_all`; real skill
  `mobile/mobile-api-auth-testing--testing-mobile-api-authentication` loaded with
  receipt; mapped tool `api-spec` selected and executed; skill receipt marked
  executed.
- Scenario F: four flag objectives plus whole goal (5 total); completion blocked
  before flags; verified finding does not satisfy flag; four captured flags with
  exact value+evidence; audit complete; `engagement.completed`.

## Not implemented

No requirement was intentionally left unimplemented in the four workstreams at
the service level. However, the following are not complete as end-to-end product
features and should not be read as done:

- No dedicated independent reviewer or external acceptance run.
- No production deployment, migration execution on PostgreSQL, or live HTTP
  harness for rate-governor enforcement.
- No OS process-tree kill supervision beyond calling the existing background-job
  cancel operation.
- No live timer test that waits the real 30 s/60 s/10 min/15 min defaults in a
  TypeScript session.
- No specialist-model selection assertion for replacement beyond passing the
  replacement parameters and agent type `general`.

## Not tested

- PostgreSQL schema/migration path (pgserver unavailable; test skipped).
- Multi-tenant isolation of the new tables (engagement scoping exists; cross-tenant
  enforcement test absent).
- Real timer-driven heartbeat/evaluation cadence and monitor race under long runs.
- Real governed tool execution through the TypeScript path (receipt functions and
  integration hooks tested; no real tool process run).
- Automatic replan trigger from the TypeScript monitor loop (replan service, CLI
  and brief summary tested; timer-driven invocation not tested).
- Specialist handover prompt with a non-`general` agent type.
- Browser/UI behavior (no UI change; no browser test run).

## Blocked

- **Independent review** cannot be claimed complete because no separate reviewer
  was available in this environment. `independent-review.md` states this limit.
- **PostgreSQL test** is blocked by unavailable `pgserver` in the test
  environment. Migration SQL is present but not executed against PostgreSQL here.
