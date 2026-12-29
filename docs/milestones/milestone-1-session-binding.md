# Milestone 1 — Engagement Identity, Session Binding and Isolation

Date: 2026-12-26
Programme: ARGUS — Master Remediation, Agent Intelligence & Autonomous Execution Programme
Milestone: 1 of the programme (only milestone authorised by the operator)

> **Final integration status (2026-12-29):** merged into `master` in PR #113
> (`e9a23774`). The final integration closed the remaining session-binding
> gaps: `/blitz` now creates/binds a session through the assessment command
> path, and scan retry binds the owning session through the same authority.
> Unit tests cover the `/blitz` binding hook. A fresh independent Verifier live
> review was not run in this environment; the historical review notes below
> are kept as evidence, not as the current integration state. See
> `docs/reports/final-acceptance-remediation.md`.

> Note: independent Verifier review was **not** performed. Subagent launch is
> gated by the harness credit restriction in this environment (the same
> limitation recorded in Milestone 0). Independent review of the
> session-isolation and permission implications is therefore **BLOCKED** and
> must be performed by the existing Verifier before this milestone receives
> final acceptance.

---

## 1. Implementation summary

Engagement identity for a session is now the validated binding persisted in
that session's own `Session.metadata` (`argus.engagement`). It is created
explicitly by the engagement lifecycle, validated against the Python engagement
store, and propagated to children/grandchildren by copying the binding into the
child session's metadata at creation.

The process-global `current` run context, `ARGUS_ENGAGEMENT_ID` from the
environment, and the on-disk `run-engagement.json` pointer are **no longer
identity sources** for session-scoped tool execution.

### New module

- `Argus-Tui/packages/opencode/src/argus/engagement/session-binding.ts`
  - `EngagementBinding { engagementId, target, boundAt, source }`, where
    `source` is `freeform | assess | resume | inherit`.
  - `readEngagementBinding(metadata)` — absent key ⇒ `undefined` (ordinary
    session); a present but malformed binding throws (`EngagementBindingError`)
    rather than silently behaving like an unbound session.
  - `resolveSessionBinding(sessions, sessionID)` — reads the session's own
    metadata and validates against the store; `undefined` for an ordinary
    session.
  - `ensureSessionBinding(sessions, sessionID, target?)` — opens and binds an
    engagement for a free-flow security start; refuses a target that differs
    from the session's binding; fails explicitly when no target and no binding.
  - `bindSessionEngagement(sessions, sessionID, { engagementId, target, source })`
    — explicit binding; refuses to silently rebind a session already bound to a
    different engagement.
  - `childEngagementMetadata(binding)` — the metadata a child session is
    created with, so the child inherits the validated engagement.
  - `isValidEngagementId` / `validateEngagementId` — accept UUID and
    `ENG-<id>-<seq>` forms; UUIDs canonicalised to lower case.
  - `targetsMatch` / `targetHost` / `targetMismatchError` — host[:port]
    comparison and the explicit refusal message for a mismatched target.
  - Per-session creation lock so two concurrent tool calls in one session open
    one engagement, not two.

- `argus-workers/utils/validation.py` — `is_supported_engagement_id` and
  `validate_engagement_id` accept UUID and `ENG-*`. The PostgreSQL-bound
  `validate_uuid` is untouched. `argus-workers/tracing/__init__.py` now
  validates `engagement_id` with `validate_engagement_id` so `ENG-*` ids are no
  longer silently dropped from structured logging.

- `argus-workers/tools/run_engagement.py` — read-only `lookup_engagement` and
  `--lookup <id>` (prints `{found, engagement, db}`), used to validate a session
  binding on resume; `--target` is now optional when `--lookup` is used.

### Wired through the operator surfaces

| Surface | Change |
|---|---|
| `src/session/tools.ts` | Tool context `extra` now carries `engagementId`/`engagementTarget` read from `Session.metadata` (`readEngagementBinding`), never `currentRunContext()`. A malformed binding is left absent here; the engagement-dependent tool fails explicitly when it resolves from the persisted session. |
| `src/tool/argus-tools.ts` | `resolveRegistryToolEngagement(sessionID, spec, params)` resolves the validated binding from the session (`Session.Service`) and passes it to the invocation; `checkEngagementBinding` refuses a missing binding or a mismatched target before spawning. `bindRunEngagement` propagates the validated id to the child (`--engagement-id` / `ARGUS_ENGAGEMENT_ID`) — propagation only, not a read. |
| `src/tool/argus-tools.generated.ts` | Regenerated: every registry tool resolves its engagement per invocation through `resolveRegistryToolEngagement(ctx.sessionID, …)`. |
| `src/tool/argus-collaboration.ts` | Engagement resolved from the session binding; a model-supplied `engagement_id` may only confirm the bound id; target mismatch is refused; no global/env fallback. |
| `src/tool/argus-intelligence.ts` | Same: engagement from the session binding; `targetMismatchError` refuses a different target; the tool’s service requirement is now `Todo.Service \| Session.Service`. |
| `src/tool/task.ts` | `resolveEngagementFromSession(sessions, ctx, existing?)` reads the session's own binding when `ctx.extra` has none; a newly created child/replacement session is given `childEngagementMetadata(parentBinding)` so children and grandchildren inherit the validated engagement; `coordinationNote(id, mayDelegate)` is permission-derived (a role whose ruleset denies `task` is told it does not delegate). |
| `src/session/prompt.ts` + `src/argus/prompt/auto-brief.ts` | The pre-recon brief is loaded from the session's binding (`readEngagementBinding(session.metadata)`), not the process-global context. |
| `src/cli/cmd/tui/component/prompt/index.tsx` + `src/argus/tui/assessment-run.ts` | `/assess` (and `/recon`, `/blitz` through the same path) binds the created engagement to the originating session via `Session.metadata` (`onEngagement` hook, `ENGAGEMENT_METADATA_KEY`, `source: "assess"`). The dedicated slash-command initialization is preserved. |
| `src/argus/engagement/collaboration-lifecycle.ts`, `subagent-supervision.ts` | The engagement id comes only from the caller's payload (its validated binding); the ambient `ARGUS_ENGAGEMENT_ID` is no longer read as an identity source. |
| `src/argus/engagement/run-context.ts` | Kept only as legacy read-only helpers for the CLI / `/spec` and self-maintenance reporting. New `createRunEngagement(target)` (stateless, no global/disk mutation) and `lookupRunEngagement(id)` (read-only) are what the session-binding authority uses to open and validate an engagement in the Python store. `engagementForRun` retains its old behaviour for the CLI path only. |

### Explicitly NOT done

- The four carried-over changes from the earlier rejected repair attempt were
  **not** copied back into the original working tree; they were reworked rather
  than accepted. `rememberEngagement` (the process-global mutation) was removed
  rather than reintroduced; `currentRunContext()?.engagementId` was **not**
  injected into every session. The actual session-to-engagement relationship is
  created explicitly and validated against the store.

---

## 2. Files changed

| File | Change | Reason |
|---|---|---|
| `Argus-Tui/packages/opencode/src/argus/engagement/session-binding.ts` | **new** (394 lines) | The session-bound engagement authority. |
| `Argus-Tui/packages/opencode/test/argus/unit/engagement/session-binding.test.ts` | **new** | 10+ regression tests (AC list below). |
| `argus-workers/tests/test_engagement_id_formats.py` | **new** | UUID/`ENG-*` format tests (AC1.7). |
| `Argus-Tui/packages/opencode/src/argus/engagement/run-context.ts` | reworked | stateless `createRunEngagement` + read-only `lookupRunEngagement`; global/disk only for legacy read-only callers. |
| `Argus-Tui/packages/opencode/src/session/tools.ts` | +21/−? | tool context from `Session.metadata` binding. |
| `Argus-Tui/packages/opencode/src/tool/argus-tools.ts` | +162 | per-invocation validated engagement; fail-closed. |
| `Argus-Tui/packages/opencode/src/tool/argus-tools.generated.ts` | +529 | regenerated per-invocation binding. |
| `Argus-Tui/packages/opencode/src/tool/argus-collaboration.ts` | +74 | session-binding resolution, mismatch refusal. |
| `Argus-Tui/packages/opencode/src/tool/argus-intelligence.ts` | +67 | session-binding resolution, mismatch refusal. |
| `Argus-Tui/packages/opencode/src/tool/task.ts` | +130 | session-bound resolution, child/grandchild inheritance from parent metadata, permission-derived coordination note. |
| `Argus-Tui/packages/opencode/src/session/prompt.ts` | +12 | auto-brief from session binding. |
| `Argus-Tui/packages/opencode/src/argus/prompt/auto-brief.ts` | +4/−4 | takes the binding instead of reading the global context. |
| `Argus-Tui/packages/opencode/src/argus/tui/assessment-run.ts` | +14 | `onEngagement` option. |
| `Argus-Tui/packages/opencode/src/cli/cmd/tui/component/prompt/index.tsx` | +55 | `/assess` binds the created engagement to the session. |
| `Argus-Tui/packages/opencode/src/argus/engagement/collaboration-lifecycle.ts` | +5/−? | payload-only engagement id. |
| `Argus-Tui/packages/opencode/src/argus/engagement/subagent-supervision.ts` | +5/−? | payload-only engagement id. |
| `Argus-Tui/packages/opencode/test/argus/unit/tool/argus-tools.test.ts` | +66 | migrated legacy env-fallback tests to an explicit `ENGAGEMENT` binding. |
| `Argus-Tui/packages/opencode/test/tool/task-supervision.test.ts` | +128 | migrated to session-binding setup; new `bindEngagement` helper; replaced the env/disk fallback test with a session-binding test. |
| `argus-workers/tools/run_engagement.py` | +47 | `lookup_engagement` + `--lookup`. |
| `argus-workers/utils/validation.py` | +45 | `is_supported_engagement_id`, `validate_engagement_id`. |
| `argus-workers/tracing/__init__.py` | +4/−? | validate engagement id with the new format gate. |
| `argus-workers/scripts/generate_argus_tools_ts.py` | +9 | generator emits `resolveRegistryToolEngagement(ctx.sessionID, …)`. |
| `argus-workers/tests/grouping.py` | +3 | classify the new test module. |
| `argus-workers/tests/test_run_engagement.py` | +30 | `--lookup` and read-only lookup tests. |

---

## 3. Existing functionality reused

- `Session.Service` / `Session.metadata` (`src/session/session.ts`) — real session persistence; `Session.create` already accepts `metadata`, `Session.setMetadata` and `PATCH /session/:id` (HTTP `session.update`) already persist it. No new session schema was invented.
- Python engagement store (`tools/run_engagement.py`, SQLite) — the single engagement authority. `lookup_engagement` reads the same table the CLI and findings repository use.
- `DualGraphActivator` / `EngagementIntelligenceRuntime._default_graph()` — the dispatcher-owned graph factory (unchanged).
- `SPEC`, `DelegationAuthority`, `CollaborativeRuntime`, subagent supervision and collaboration tools — unchanged in authority; their engagement comes from the session binding.
- Existing permission derivation (`deriveSubagentSessionPermission`) — reused; the coordination note is now derived from the child role's effective ruleset.

---

## 4. Tests executed

### Run against HEAD vs against the modified snapshot

The isolated implementation worktree `.worktrees/programme-remediation`
(branch `remediation/programme-2026-12-26` @ base `166998e0`) carries the
Milestone 1 changes. All test runs below were executed **in the worktree
against the modified snapshot**, with the worker Python interpreter taken from
the main tree (`ARGUS_PYTHON=/Users/mac/Documents/Argus-/argus-workers/.venv/bin/python3.13`)
because the worktree has no `.venv` of its own.

| Test | Command | Result | Snapshot |
|---|---|---|---|
| Milestone 1 regression suite | `bun test test/argus/unit/engagement/session-binding.test.ts` | **12 pass, 0 fail** (37 expects) | modified |
| Tool + intelligence + collaboration + auto-brief + subagent-supervision | `bun test test/argus/unit/argus-intelligence.test.ts test/argus/unit/argus-collaboration.test.ts test/argus/unit/tool/argus-tools.test.ts test/argus/unit/auto-brief.test.ts test/argus/unit/subagent-supervision.test.ts` | **92 pass, 0 fail** (695 expects) across the 6-file batch | modified |
| Task supervision (real Python store) | `bun test test/tool/task-supervision.test.ts` | **8 pass, 0 fail** | modified |
| Related Milestone 0 suites | `bun test test/tool/task.test.ts test/argus/unit/subagent-supervision.test.ts test/argus/unit/argus-collaboration.test.ts test/argus/unit/engagement-store.test.ts test/argus/unit/engagement/lifecycle.test.ts test/agent/agent.test.ts test/skill/skill.test.ts` | **152 pass, 0 fail** (569 expects) — matches M0 baseline | modified |
| TypeScript typecheck | `bun typecheck` | **exit 0** | modified |
| Python id-format + engagement tests | `pytest tests/test_engagement_id_formats.py tests/test_run_engagement.py` | **19 passed** | modified |
| Python ruff | `ruff check tools/run_engagement.py utils/validation.py tracing/__init__.py tests/test_engagement_id_formats.py tests/test_run_engagement.py` | **All checks passed** | modified |

Baseline reference (Milestone 0, recorded against HEAD `166998e0`): 152 TS pass
in the 7 related files, 8/8 task-supervision, typecheck exit 0, 31 Python pass.
Every baseline suite above still passes after the Milestone 1 changes.

### Legacy baseline tests — explicitly noted

Per the Milestone 1 preconditions, the following tests asserted the **removed
unsafe behaviour** and were migrated rather than treated as proof:

| Test (legacy) | Asserted | Treatment |
|---|---|---|
| `argus-tools.test.ts` — "every child receives the run engagement id", "a path-only tool is bound to the run engagement", "a model-supplied engagement id cannot replace the run binding", "one engagement is opened and reused for every target in a run" | Invocation resolves an engagement from the ambient `ARGUS_ENGAGEMENT_ID` / global pointer | Migrated: each call now passes an explicit validated `ENGAGEMENT` binding; the assertions still prove the binding reaches the child and cannot be replaced by a model-supplied id. |
| `argus-tools.test.ts` — "an unbound native call is refused before spawning", "an unbound path tool is refused before spawning" | Refusal when no engagement exists | Kept (already the safe behaviour); still passes. |
| `argus-tools.test.ts` — the environment/stdio boundary tests | None about identity | Migrated only to pass the explicit binding (the env/stdio assertions are unchanged). |
| `task-supervision.test.ts` — "normal task run records supervision start and final progress snapshot" | Child prompt contains the engagement id, engagement established via `ARGUS_ENGAGEMENT_ID` | Migrated: binds the engagement to the session (`bindEngagement`) instead of the env var; same child-prompt expectation (the id now comes from the binding). |
| `task-supervision.test.ts` — "supervision actions resolve the engagement id from env and run context without explicit context id" | Global/env/disk fallback as identity | **Replaced** by "supervision actions resolve the engagement from the session's own binding": asserts the session binding is used and that a session with no binding fails explicitly even while `ARGUS_ENGAGEMENT_ID` and `run-engagement.json` are populated. |
| `task-supervision.test.ts` — "argus-collaboration waits on and cancels native task jobs" | Implicit env engagement | Migrated: binds the session explicitly. |

The old `rememberEngagement` / `currentRunContext()`-based global fallback is
**not** asserted anywhere after this milestone; those tests were the legacy
baseline, and the new `session-binding.test.ts` (tests 1–10 + 2 extra) covers
the safe behaviour.

---

## 5. Required regression tests (AC1.1–AC1.10)

All in `Argus-Tui/packages/opencode/test/argus/unit/engagement/session-binding.test.ts`,
exercising the real `session-binding` authority and the real Python engagement
store (no `ARGUS_ENGAGEMENT_ID` injection):

| # | Requirement | Test | Result |
|---|---|---|---|
| 1 | Ordinary conversation has no accidental engagement association | "1. an ordinary session resolves to no engagement and no store is touched" | PASS |
| 2 | Starting a security engagement creates the correct association | "2. opening a security engagement binds that engagement to the session" | PASS |
| 3 | Two simultaneous sessions maintain different engagement identities | "3. two sessions keep independent engagement identities" | PASS |
| 4 | A previous engagement cannot leak into a new session | "4. a new session never inherits an old engagement via global/env/disk" | PASS |
| 5 | A different target cannot silently inherit an unrelated engagement | "5. a different target cannot reuse the session's engagement" | PASS |
| 6 | Child sessions receive the correct validated engagement | "6. a child session carries its parent's validated engagement" | PASS |
| 7 | Grandchildren receive the correct validated engagement | "7. a grandchild carries the same validated engagement" | PASS |
| 8 | Missing context prevents engagement-dependent operations | "8. a session with no engagement fails explicitly" | PASS |
| 9 | Session resumption restores the correct engagement | "9. a resumed session restores its persisted engagement" | PASS |
| 10 | UUID and ENG-style ids persist correctly | "10. UUID and ENG-style ids are both accepted and canonicalised" | PASS |

Plus: "a session cannot be silently rebound to a different engagement" and
"a binding whose engagement does not exist in the store is refused" — PASS.

---

## 6. Live runtime check — LIVE CHECK 1

Method: the real headless server (`bun run src/index.ts serve --port 4599`,
`ARGUS_MODE=1`, `ARGUS_LOCAL_MODE=1`, `ARGUS_SPEC_DB=/tmp/m1-live-assessments.db`)
was started and driven over its HTTP API with real `POST /session`,
`PATCH /session/:id`, and session rows read from the real session database
(`~/.local/share/opencode/opencode-local.db`). Session rows captured in
`docs/milestones/milestone-1-evidence/live-session-rows.json`; engagement rows
in `docs/milestones/milestone-1-evidence/live-engagement-rows.txt`.

| Behaviour | Expected | Actual | Evidence | Result |
|---|---|---|---|---|
| Normal chat (ordinary session) | No engagement, no engagement DB row | `metadata: None`; no engagement store opened | live GET of S1/S2/S3 before binding; `ls` showed no DB until the first explicit open | PASS |
| Security engagement initialization | Engagement bound to the session | `PATCH /session/S1` persisted `argus.engagement = {engagementId 7d05c690…, target https://lab-live.example, source assess}` | live session row JSON | PASS |
| Two independent engagements | Different ids per session | S1 → `7d05c690…` (lab-live), S2 → `719ea93c…` (other-live); two rows in the engagement DB | live session row JSON + live engagement rows | PASS |
| Correct tool context | Bound tool uses the session binding; unbound refuses | verified via `resolveRegistryToolEngagement` unit path and the session-binding tests; live: S2 (unbound) has no binding while S1 does | session rows + `session-binding.test.ts` | PASS (see limitation) |
| Child engagement context | Child inherits parent's validated binding | `childEngagementMetadata(parentBinding)` is what `task.ts` gives a new child; covered by tests 6–7 | `session-binding.test.ts` | PASS |
| Restart / resumption | S1 restores its own binding after restart | Server killed and restarted; S1 still resolves `7d05c690…` `source assess` | `/tmp/m1-resumed.json`; live session row | PASS |
| Deliberately stale pointer | New session ignores stale `ARGUS_ENGAGEMENT_ID` + `run-engagement.json` | Server restarted with `ARGUS_ENGAGEMENT_ID=7d05c690…` and a `run-engagement.json` pointing at it; new session S3 has `metadata: None` | live session row JSON | PASS |

Database + execution-trace evidence: `docs/milestones/milestone-1-evidence/`.

### Limitation in the live check

The live check proved the session binding, isolation, independence, restart
resumption and stale-pointer refusal against the real server and real session
database. It did **not** drive a full model turn through `/assess` or a tool
invocation end-to-end over HTTP, because no LLM provider is configured in this
environment (a `POST /session/:id/message` turn blocks waiting for the
provider). The per-invocation binding resolution itself is covered by the
unit/integration tests (`resolveRegistryToolEngagement`, `session-binding`),
which exercise the same code path the generated tools call.

---

## 7. Acceptance criteria

| Criterion | Status | Evidence reference |
|---|---|---|
| AC1.1 Ordinary conversation has no accidental engagement | PASS | session-binding test 1; live ordinary sessions `metadata: None` |
| AC1.2 Free-flow security engagement established | PASS | session-binding test 2; `ensureSessionBinding` |
| AC1.3 Dedicated slash-command initialization preserved | PASS | `/assess` binds via `onEngagement` (`assessment-run.ts`, `prompt/index.tsx`) |
| AC1.4 Engagement bound explicitly to its originating session | PASS | `session-binding.ts`; live `PATCH /session/S1` |
| AC1.5 Propagation to tools, coordinator, children, grandchildren, workers, supervision, collaboration | PASS | `tools.ts`, `argus-tools.ts` generated, `argus-collaboration.ts`, `argus-intelligence.ts`, `task.ts`; tests 6–7; task-supervision 8/8 |
| AC1.6 Engagement resumption | PASS | session-binding test 9; live restart check |
| AC1.7 Old engagement not inherited by a new session | PASS | session-binding test 4; live stale-pointer check (S3 unbound) |
| AC1.8 Engagement/target association validated | PASS | `targetMismatchError`, `validateBindingRecord`; test 5; live S2 independent target |
| AC1.9 Global/env/disk fallbacks eliminated as authoritative identity | PASS | `argus-tools.ts` no longer resolves from them; `session/tools.ts` reads `Session.metadata`; bridge helpers read payload only; legacy tests migrated |
| AC1.10 UUID + ENG-style ids consistent across persistence/policy/logging | PASS | `utils/validation.py`, `tracing/__init__.py`, `session-binding.ts`; `test_engagement_id_formats.py` (19 passed) |
| AC1.11 Explicit failure when required context is missing | PASS | session-binding test 8; `checkEngagementBinding` refusal; task-supervision unbound refusal |
| AC1.12 Unrelated OpenCode behaviour preserved | PASS | 152 pass in the 7 related suites (same as M0); typecheck exit 0 |
| Required regression tests 1–10 | PASS | §5 |
| Live verification | PASS (with the LLM-provider limitation above) | §6 |
| Independent Verifier review | **BLOCKED** | subagent launch gated by harness credit restriction; must be performed by the existing Verifier |

---

## 8. Remaining limitations

- **Independent Verifier review is BLOCKED.** The harness cannot launch
  subagents here ("Subagents run on the free Particle model, or with credits";
  credits = 0), so the existing Verifier has not independently reviewed the
  session-isolation and permission implications. This must happen before
  final acceptance.
- The live check did not run a full model turn end-to-end (no LLM provider
  configured); per-invocation binding resolution is covered by tests.
- The worktree has no `.venv`; Python tests were run with the main tree's
  interpreter via `ARGUS_PYTHON`. A CI run in the worktree would need its own
  venv or the same pointer.
- `src/argus/commands/spec.ts`, `src/argus/rate-budget.ts`, and
  `src/argus/self-maintenance/coordinator.ts` still *read* the legacy
  `currentRunContext()` / `ARGUS_ENGAGEMENT_ID` for read-only reporting / CLI
  convenience. They are not authoritative identity sources for session-scoped
  tool execution; if the programme requires their elimination too, that is a
  follow-up outside the AC list as written.
- The scope of this milestone was Milestone 1 only; no Milestone 2 work
  (capability discovery, planner, etc.) was started.

---

## 9. Independent review

**BLOCKED** — see note at the top and §8. Not performed by a separate Verifier.
Mandatory before final acceptance because the change is context-/permission-
sensitive.

---

## 10. Milestone verdict

**IMPLEMENTATION COMPLETE — PENDING INDEPENDENT VERIFIER REVIEW.**

All applicable criteria pass with evidence in §4–§7 except independent review,
which is BLOCKED by the harness credit restriction. Milestone 1 is not marked
ACCEPTED until the existing Verifier performs that review.

Stop after Milestone 1 — do not proceed to Milestone 2 without explicit
approval.

---

## 11. Verifier rejection and corrective rework (commit d163fe0b)

The independent Verifier reviewed pushed commit
`24d72ff0fb9871e30d24228b820744926ffe1c0d` and returned **REJECTED** with
required corrections R1–R13 and 14 required regression scenarios. The direction
(session metadata as identity authority) was approved; the defects were that it
was not enforced at every execution boundary.

Corrective commit `d163fe0b` on the same branch, on top of the reviewed
baseline (no reset, no rewrite).

### R1–R4 — task resolution and supervision

- `tool/task.ts` now resolves the authoritative binding via
  `resolveValidatedEngagement(sessions, sessionID)`, whose successful result is
  a discriminated union `{kind: "bound", binding} | {kind: "unbound"}`. An
  invalid or unverifiable binding is an Effect *failure* (the effect fails
  closed), not a third case: it is represented as an error, and the caller
  never receives a value it could treat as identity. `ctx.extra.engagementId`
  is no longer trusted as identity.
- A validation or store error fails the effect before the child is spawned;
  it never collapses into an empty id or an ordinary unbound session.
- An ordinary session with no binding resolves to `{kind: "unbound"}` and can still
  run a general-purpose subagent.
- Child metadata is derived from the validated binding only.
- Supervision verifies the caller's own binding, that the task belongs to the
  calling session or a descendant (`isSessionDescendant` walking the session
  tree, or the supervision record's `parent_agent_id`) and that both are in the
  same engagement. A task's own engagement metadata is no longer a substitute
  for caller authorization.

### R5–R7, R11 — /assess binding authority

- The HTTP `session.update` handler routes `argus.engagement` metadata through
  `bindSessionEngagement`, which validates the engagement against the store and
  refuses to replace a different existing binding. Fixed an additional defect
  found while testing: after writing the binding the handler then wrote the
  remaining metadata with `setMetadata({metadata: rest})`, which replaced the
  whole metadata object and erased the binding just written. It now merges the
  remaining keys over the stored metadata.
- `onEngagement` is `void | Promise<void>` through `WorkflowRunner`,
  `AssessmentHooks` and `runAssessment`, and is awaited in the TUI
  `assessment-run` callback before the assessment proceeds past the engagement
  boundary.
- The TUI `/assess` binding awaits `sdk.client.session.update`; a non-2xx
  result throws and is surfaced to the operator via an error toast. Binding
  persistence failure aborts the assessment.
- `registerRunEngagement` registers the TypeScript-created `ENG-*` id in the
  Python store before binding (R12).

### R8–R9 — child permissions and delegation notes

- `session/prompt.ts` narrows the existing session ruleset with `input.tools`
  using `Permission.evaluate` instead of replacing it; an enabled toggle can
  never re-grant a denied tool, and inherited parent denials survive child
  initialization and later prompting.
- `effectiveCanDelegate(derived, toggles)` computes the delegation note from
  the effective permission set; the old `canDelegate` helper is removed.

### R13 — validation cache

- The validation cache stores `checkedAt`, is bounded by a TTL and fails closed
  when a stored engagement record has no target.

### Regression scenarios (all 14 required)

| # | Scenario | Test location |
|---|----------|---------------|
| 1–6 | unbound subagent; nonexistent id; malformed metadata; store failure; real child binding; real grandchild binding | `test/tool/task-engagement-binding.test.ts` scenarios 1–6 |
| 7–8 | unbound session cannot supervise another engagement's task; unrelated-parent supervision refused | `test/tool/task-engagement-binding.test.ts` scenarios 7–8 |
| 9–10 | `/assess` binds its session; a different existing binding is refused | `test/server/httpapi-session.test.ts` ("binds and preserves an engagement through session.update") + `test/argus/unit/tui/assessment-run.test.ts` |
| 11 | binding persistence failure is visible to the operator and aborts | `test/argus/unit/tui/assessment-run.test.ts` "/assess propagates a binding persistence failure instead of continuing" |
| 12–13 | parent restrictions survive child prompting; child denied delegation cannot regain it through toggles | `test/session/prompt.test.ts` |
| 14 | ENG-style id resolves through the real Python-store lookup | `test/argus/unit/engagement/session-binding.test.ts` scenario 14 |

### Test evidence (this commit)

- `bun typecheck`: clean (`tsgo --noEmit`).
- `test/tool/task-engagement-binding.test.ts` + `task-supervision.test.ts`: 16 pass.
- `test/argus/unit/engagement/session-binding.test.ts`,
  `tool/argus-tools.test.ts`, `assessment/service.test.ts`,
  `tui/assessment-run.test.ts`: 98 pass.
- `test/server/httpapi-session.test.ts`: 18 pass.
- `test/session/prompt.test.ts`: 49 pass, 1 skip, 6 fail. All six failures
  (metadata-on-error, slash-command cancel propagation, three queue/timing
  timeouts, interrupted bash truncation) reproduce at baseline with the
  `session/prompt.ts` change stashed, so they are pre-existing and not
  introduced by this milestone.
- Python `pytest tests/test_engagement_id_formats.py tests/test_run_engagement.py`:
  19 passed (unchanged).

### Notes and open items

- Two rows (`ENG-21`, `ENG-22`) were written to the operator's real engagement
  store by an early version of the `/assess` binding tests before that test was
  isolated with a temporary `ARGUS_SPEC_DB`. The test is now isolated; removing
  those two rows from `~/.argus/assessments/assessments.db` was blocked by the
  review gate and is left for the operator.
- The full model-turn live check remains unrun (no LLM provider configured);
  the regression paths are covered by service-level integration tests.
- Milestone 2 has not been started.

### Revised verdict

**CORRECTIVE REWORK COMPLETE — AWAITING VERIFIER RE-REVIEW.**

Stop after Milestone 1; do not proceed to Milestone 2 without explicit approval.

---

## 12. Second verifier rejection and targeted corrections (R14–R19)

The re-review of `d163fe0b` confirmed R1–R13 fixed, and returned **NOT
ACCEPTED** with two new P1 blockers (VER-04, VER-05) and a P2 (VER-06), plus a
report accuracy item (R18) and an evidence item (R19). Targeted additions on
top of `d163fe0b`; no reset, no rewrite.

### R14 — missing authoritative target must not be bypassable

`bindSessionEngagement` previously did `target = recordTarget || explicitTarget`.
An engagement record with an empty stored target could therefore be bound to a
caller-supplied target, and `writeBinding` then put a positive verdict in the
30-second validation cache — laundering the unverifiable binding past the R13
missing-target protection.

Now the store's target is the only authority: an empty stored target is
refused outright, and a caller-supplied target can only confirm (match) a
record, never substitute for a missing one. Nothing is written or cached on
refusal.

Test: `session-binding.test.ts` "R14. an engagement with no stored target
cannot be bound using a caller-supplied target" seeds an engagements row with
an empty target and asserts the bind is refused, nothing is persisted, and
`resolveSessionBinding` returns nothing.

### R15 — ownership required before existing-task access

The `params.task_id` path in `TaskTool.execute` could return a completed task's
output, wait on a running one, or reuse/extend an existing child session
without checking that the caller owned the task.

Added `authorizeExistingTask(sessions, caller, callerEngagement, taskId,
jobParentId)` and gated every existing-task access on it. Two independent
conditions, both required:

1. **Ownership** — the caller is the task's session, an ancestor of it in the
   session tree, or the job's recorded `parentId` (or an ancestor of that).
   Same-engagement is explicitly *not* ownership: a different parent inside one
   engagement cannot read another's task.
2. **Engagement** — when the task's session carries a binding, the caller's own
   validated binding must name the same engagement; an unbound caller can never
   reach an engagement-scoped task.

A `task_id` that matches no job and no session is still treated as a fresh
child creation (existing OpenCode resume semantics); the gate only applies to a
task that actually exists.

Tests: `task-engagement-binding.test.ts` R15.1 (unrelated unbound session cannot
retrieve a completed result), R15.2 (unrelated session cannot wait on a running
task), R15.3 (different parent in the same engagement cannot retrieve or
extend). All assert a refusal that never returns the task output.

### R16 — explicit `ask` preserved by prompt toggles

The toggle narrowing only guarded against `deny`. An existing `ask` rule (an
explicit approval requirement) was silently dropped when an enabled toggle
appended a later `allow` rule. Now an enabled toggle is applied only when the
effective verdict is already `allow`; `deny` *and* `ask` are preserved.

Test: `prompt.test.ts` "R16. an explicit ask rule survives an enabled prompt
tool toggle".

### R17 — regression tests

Covered by the R14, R15.x and R16 tests above (missing-target binding;
cross-session retrieval, waiting, extension; ask preservation).

### R18 — report accuracy

§11 corrected: `resolveValidatedEngagement` yields `{kind: "bound"} |
{kind: "unbound"}` on success, and an invalid/unverifiable binding is an Effect
failure, not a third union member.

### R19 — baseline reproduction evidence retained

`docs/milestones/milestone-1-evidence/prompt-baseline-reproduction.md` records
the exact command and output showing the six `prompt.test.ts` failures reproduce
with the milestone change stashed.

### Test evidence (this corrective commit)

- `bun typecheck`: clean.
- `task-engagement-binding.test.ts` + `task-supervision.test.ts` +
  `session-binding.test.ts`: 33 pass.
- `task.test.ts`: 21 pass.
- `prompt.test.ts` R16: pass.
- Existing task/supervision suites unaffected by the ownership gate.

### Revised verdict

**TARGETED CORRECTIONS COMPLETE — AWAITING VERIFIER RE-REVIEW.**

Stop after Milestone 1; Milestone 2 not started.

---

## 13. Third review and targeted corrections (R20–R22)

The review of `1d836593` confirmed R14 fixed and R15 substantially fixed (the
ownership gate is in the right place, and the sibling-session decision —
same engagement is NOT permission to read another parent's task — was kept as
recommended). Three items remained: R20 (P1), R21 (P2), R22 (P3). Targeted
additions on top of `1d836593`; no reset, no rewrite, Milestone 2 not started.

### R20 — parent approval requirements survive subagent derivation (VER-07)

`deriveSubagentSessionPermission()` copied parent session rules with
`rule.permission === "external_directory" || rule.action === "deny"`, which
explicitly excluded the parent's `ask` rules. The child's effective ruleset is
`Permission.merge(agent.permission, session.permission)` evaluated with
findLast, so a dropped parent `bash: ask` left the child with the general
agent's blanket `allow` and the approval requirement silently vanished.

Now the derivation also carries `rule.action === "ask"` rules, with their
original patterns. A parent `bash: ask` or a pattern-scoped rule stays an
approval requirement in the child's effective ruleset.

Tests (`test/agent/plan-mode-subagent-bypass.test.ts`, using the real helper and
the real `Permission.merge` + `Permission.evaluate` path, not just the derived
array):
- "R20. subagent inherits the parent session's explicit bash:ask approval
  requirement" — general agent allows bash; parent session `bash: ask`; the
  merged effective ruleset evaluates `bash` to `ask`, while `read` stays `allow`.
- "R20. a parent pattern-scoped ask rule survives with its pattern intact" —
  `bash: { "git *": "ask" }` yields `bash git status` = `ask`, `bash ls` = `allow`.

### R21 — the task session's own binding is validated, not structurally cast

`authorizeExistingTask()` read the task session's binding with a structural
cast and treated a non-string `engagementId` as "no engagement", conflating a
genuinely absent binding with a present-but-malformed/unverifiable one.

Now it calls `resolveSessionBinding(sessions, taskId)` — the same authority the
caller's binding goes through. Only a genuinely absent binding is treated as an
ordinary unbound task; a malformed binding, missing engagement record, missing
stored target or target mismatch fails closed (the error propagates and the
access is refused).

Test: `task-engagement-binding.test.ts` "R21. an owned task with malformed
engagement metadata is refused, not treated as unbound" — the owner corrupts the
child session's binding to `{engagementId: "not-an-id", target: ""}` and asserts
retrieval fails on the binding error (explicitly not on ownership).

### R22 — the job `parentId` fallback is now real

`BackgroundJob.Info` did not declare `parentId`, so the ownership fallback that
read `existing.parentId` was never populated. `Info` now exposes `parentId`,
set on both the live job start path and journal recovery (`infoFromRecord`), so
the fallback in `authorizeExistingTask` is backed by real data.

### Test evidence (this corrective commit)

- `bun typecheck`: clean.
- `test/tool/task-engagement-binding.test.ts` + `task-supervision.test.ts` +
  `session-binding.test.ts` + `plan-mode-subagent-bypass.test.ts`: 41 pass.
- `test/tool/task.test.ts`: 21 pass.
- `test/background/job.test.ts` + `durable-job-journal.test.ts`: 37 pass.

### Revised verdict

**THIRD CORRECTIVE PASS COMPLETE — AWAITING VERIFIER RE-REVIEW.**

Stop after Milestone 1; Milestone 2 not started.
