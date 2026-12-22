# Review Record — AISIP-01

## Independence status

**Not independently reviewed.** No separate human or external reviewer was
available in this environment. This file is an internal self-review based on the
test results, scenario traces, performance data and source diff. It must not be
described as an independent acceptance review.

## Internal review checklist and findings

### Strengths

- Reuse is real: supervision reads the existing skill index, YAML tool registry,
  policy resolver, shared rate budget, CTF ledger and SPEC store. It does not
  create parallel registries.
- Capability discovery explicitly reports `authorization.grants_execution = false`;
  skill activation does not execute tools.
- Objective verification is evidence-gated, and CTF flags require exact value
  plus evidence reference. A verified vulnerability finding cannot satisfy a flag.
- Replacement is guarded against duplicate launch and keeps old authorization and
  limits. Progress lists merge monotonically, so a late/empty heartbeat cannot
  erase prior discoveries.
- Redaction is applied to progress/activity payloads; tests check bearer tokens
  and assignment secrets are absent from persisted views.

### Findings and risks

1. **Independent review missing (blocking for full acceptance).** A separate
   reviewer must inspect the diff and rerun the evidence generator.
2. **PostgreSQL path unproven.** Migration `065_autonomous_investigation_supervision.sql`
   exists, but PostgreSQL tests were skipped (`pgserver` unavailable). SQLite
   schema creation is what the tests exercised.
3. **Tenant isolation not tested.** New tables are keyed by `engagement_id`, and
   upstream tenant guards were not changed, but no cross-tenant test asserts that
   one tenant cannot read another tenant's supervision rows.
4. **Live runtime behavior partly unproven.** Timer-driven monitor cycles, OS
   process cancellation, live HTTP 429 backpressure in the real executor, and a
   real governed tool process through the TypeScript path were not exercised.
   Service-level behavior and tool-action wiring were tested.
5. **Replan latency risk.** Local benchmark median 9.2 s (2 samples, max 11.7 s)
   for `replan_investigation`; this is high for repeated automatic evaluation.
   Profile and cache before production use.
6. **Audit independence.** `objective_audit` is a separate function and checks
   CTF consistency, but it lives in the same module/process as the ledger writer.
   It is not an external auditor.
7. **Specialist replacement untested.** Replacement handover works with
   `general` agent in tests; a different specialist agent type is not asserted.
8. **TS task test runtime is high.** Integration tests spawn Python many times
   (tens of seconds per test). Keep them focused; do not add them to broad fast
   suites without a shared fixture/daemon.

## Deep audit pass (2026-12-22, before commit)

A second, deeper code audit checked security-sensitive paths, SQL construction,
transactions, redaction, limit handling, terminal-state guards, the TS/Python
contract and failure paths. No shell execution, dynamic SQL value interpolation
or unsafe deserialization was found in the new Python modules. Table/column
names passed to the small DB helper are internal constants; values use bound
parameters.

### Defects found and fixed

1. **Inherited limits could become 0 ms.** `limitsFromStoredLimits` parsed an
   absent or empty stored field as `Number("") == 0`, disabling the limit.
   Missing/empty fields now fall back to defaults. Unit regression added.
2. **Direct replacement start bypassed guards.** `start_subagent(replacement_of=...)`
   now blocks a missing old task, a completed old task, and a second
   active/successful replacement, matching `prepare_replacement`. Python
   regression assertions added.
3. **Terminal progress status could regress.** A late heartbeat/final snapshot
   after termination could set progress status to `completed`/`running`. The
   terminal lifecycle now wins, while new evidence in the late snapshot is
   still merged and preserved. Python regression added.
4. **Progress lists were unbounded.** Cumulative lists now use a 200-item
   storage window. New items are computed before the window is applied so every
   new discovery still gets an event/activity row; history retains old items.
   Python regression added.
5. **Checkpoint could drop earlier discoveries.** A supplied checkpoint list
   replaced prior discovery lists instead of merging. Checkpoints now merge
   prior discoveries plus supplied items (bounded). Python regression added.
6. **CTF audit was count-only.** A tampered ledger value with equal counts could
   pass. `objective_audit` now checks per-flag objective/ledger correspondence
   for flag id, captured state, exact value and evidence reference, and flags
   duplicate/missing flag objective ids. Python regression added.
7. **Completion event was not idempotent.** A repeated `finalize_engagement` on
   an already completed engagement could emit `engagement.completed` again.
   It now returns `already_completed: true` without a second event, and returns
   not-found if the engagement row is absent. Python regression added.
8. **Terminal redirect could restart a child.** The TS task action sent a
   synthetic redirect prompt even when the Python store refused it (terminal or
   unknown task). It now prompts only when `recorded` is true. TS integration
   regression added.
9. **Engagement id precedence.** Supervision and normal task paths now prefer
   explicit `ctx.extra.engagementId` and the existing job's recorded
   engagement over a potentially stale `ARGUS_ENGAGEMENT_ID` process env.
10. **Replan capability failure left no blocker.** A SPEC recall/skill
    selection failure after `investigation.replan.started` now records an
    explicit blocker; skill selection failure during a valid strategy switch
    degrades to a strategy without a loaded skill. Python regression added.

### Remaining deep-audit findings (not fixed; must stay open)

- `objective_audit` and `finalize_engagement` run in separate transactions.
  A concurrent writer could change objectives between audit and update;
  PostgreSQL `SELECT ... FOR UPDATE` or a single-transaction audit refactor is
  needed before high-concurrency acceptance.
- A direct replacement-start race between two processes can still pass the
  service check before either insert. SQLite serializes writers better than
  PostgreSQL here; no partial unique index or lock was added.
- Skill/evidence text included in handover prompts is attacker-influenced
  child output. It is bounded and scope-warned, but prompt-injection hardening
  is not proven.
- `buildSnapshotFromText` stores a bounded summary excerpt (up to 600 chars) of
  model output. Secret patterns are redacted, but arbitrary non-secret output
  can still appear in the summary field.
- Existing gaps remain: no independent external review, no PostgreSQL run, no
  tenant-isolation test, no live timer/OS kill/live HTTP governor test.

### Recommendation

Conditional / partial acceptance: accept the service design and local behavior,
with the above gaps recorded. Do not mark AISIP-01 fully accepted until an
independent reviewer signs off and the PostgreSQL, tenant-isolation, concurrency
and live runtime gaps are covered or explicitly waived.
