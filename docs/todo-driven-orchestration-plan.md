# Todo-driven orchestration and dynamic replanning — design contract

**Status:** Proposed design, agreed with operator (Dec 2026). No implementation yet.
**Authoritative stores today:** PostgreSQL graph (`argus-workers/database`) for
`planner_todos`; orchestrator state is still in-memory (`AdaptiveWorkflowPlanner`).
**Related:** `docs/conformance/graph-exploration-conformance.md` (A-07/3.5.5, A-09,
A-10, A-15), `docs/conformance/authoritative-state-backend-note.md`,
`argus-workers/database/migrations/033_graph_tables.sql`,
`036_planner_event_loop.sql`, `047_shared_intelligence.sql`.

This document records the decisions from the framing Q&A and turns them into a
buildable contract: what a todo is, how the orchestrator talks to the todo list
before every stage, how the LLM plans before execution, and how dynamic
replanning replaces open todos without losing history.

---

## 0. Agreed decisions (operator answers)

| # | Question | Decision |
|---|---|---|
| D1 | Which orchestrator speaks to the todo list | **Shared todo store**: Postgres `planner_todos` is the single source; orchestrator stages and the graph planner both read/write it through one owned service |
| D2 | What is a "stage" that must fetch the todo list | **All levels**: top-level phases, each adaptive `WorkflowPlan` phase, and each explore/recon work item |
| D3 | What the todo protocol carries | **Rich todo contract + committed plan** (intent/explanation, target/scope, dependencies, acceptance/evidence criteria) |
| D4 | When planning happens | **Per stage, right before it runs** (fetch → plan → validate → commit → execute) |
| D5 | What replanning does to open work | **Rebuild open todos** for the stage in a new committed replacement; completed history is preserved, replaced open todos are archived as `superseded` |
| D6 | If the LLM cannot produce a valid committed plan | **Validate, retry with validator feedback (bounded), then fail closed** — no silent deterministic fallback |
| D7 | Who authors the plan | **LLM drafts; deterministic planner/validator validates** (schema, scope, allowlist, deps/cycles, duplicates, intent quality) |
| D8 | Adaptability requirement | The gate must stay **adaptable for dynamic replanning**, and **no bare generic names**: every todo states the intention of the action in plain language |

---

## 1. How it works today (the two disconnected worlds)

### 1.1 Stage orchestrator and replanning (`orchestrator_pkg/`)

Entry points in `orchestrator_pkg/orchestrator.py`:

| Stage | Method | What it does |
|---|---|---|
| `recon` | `run_recon` (L479) | Recon tools, persists `ReconContext`, dispatches scan |
| `scan` | `run_scan` (L1282) | Builds `WorkflowPlan` from recon signals, optional adaptive execution, trigger-phase update from findings |
| `analysis` | `run_analysis` (L2228) | Evidence/finding analysis and LLM batch work |
| `verification` | `run_verification` (L2894) | Verifies findings, then Phase 1c verification-triggered replanning (L3121) |
| `reporting` | `run_reporting` (L2496) | Report generation |
| `post_exploitation` | `run_post_exploitation` (L3361) | Post-exploitation chain work |

Planning and replanning today are in-memory Python objects, discarded after the
stage:

- `AdaptiveWorkflowPlanner.build_plan()` (`planning/adaptive_planner.py`) turns
  `ReconContext` into a `WorkflowPlan` of `TestingPhase`s (`name`, `description`,
  `activation_reason`, `order`, `tools`, `triggers`, `depends_on`).
  `PHASE_DEFINITIONS` (`planning/phases/_registry.py`) holds 23 phases
  (`tech_deep_scan`, `auth_testing`, `session_analysis`, `access_control`,
  `input_validation`, `xxe_testing`, `ssrf_testing`, …).
- `run_scan` calls `AdaptiveWorkflowPlanner.build_plan`, then
  `intelligence.prepare_plan` (`planning/spec_graph_activation.py`),
  `_apply_pre_gate_context`, then (when `adaptive_execution` is on)
  `execute_adaptive_plan` → `AdaptivePlanExecutor`. After findings,
  `update_plan_from_results()` appends trigger phases.
- `verification_replanning.py`: `classify_verification()` maps an outcome to
  `confirmed | failed | inconclusive | contradictory`; the controller turns it
  into a `VerificationEvent`/`ReplanDecision` and asks the planner for an
  alternative phase named `<base>_replan_<n>`, bounded by `max_replans`
  (default 3). `AdaptivePlanExecutor` executes it under the same policy/scope
  checks.
- The orchestrator never fetches a todo list before a stage, never persists its
  plan as todos, and replans are ephemeral.

### 1.2 The graph todo loop (`control_plane/`, `tasks/graph_planner.py`)

`planner_todos` is the only durable todo store:

- Base columns (migration 033): `id`, `engagement_id`, `canonical_node_id`,
  `exploration_node_id`, `frontier_position`, `todo_type` (`plan|expand|verify|report|reconcile`),
  `status` (`open|in_progress|done|blocked`), `payload`, `depends_on` (single UUID),
  `owner`, timestamps.
- Migration 036: claim fencing — `claim_token`, `lease_expires_at`,
  `last_heartbeat_at`, `attempts`.
- Migration 047: `dedupe_key` + unique `(engagement_id, dedupe_key)` for
  idempotent creation.
- Writers (`database/graph_repository.py`): `create_todo` (L1392),
  `update_todo_status` (L1497), `claim_recon_todo` (L1561),
  `heartbeat_recon_todo` (L1657), `complete_recon_todo` (L1696),
  `release_recon_todo` (L1824), `schedule_coverage_gaps` (L1076).
- `tasks/graph_planner.py` (`run_planner_turn`, `PlannerHardFloorError`,
  `dispatch_next_coverage_gap`) claims gap todos, dispatches recon with
  `graph_todo_id`, and completes them when recon returns.
- `ExplorationPlanner.plan()` reads `open_gap_keys` only to avoid duplicating
  scheduled coverage classes (A-09); the planner hard floor counts open todos
  (A-07 / plan 3.5.5).
- `control_plane/store.py`: `claim_explore` (L969) builds the explore job with
  `intent`, `assets`, `prerequisite_facts`, `hints`, `intelligence` — **no todo
  list**. `conclude_explore` → `_persist_conclusion_todos` (L1249) applies only
  `ExploreTodo` `create|complete` deltas (`control_plane/contracts.py` L95).
- Ownership: every graph mutation must run inside `dispatcher_write_scope()`
  (`database/graph_ownership.py`, C-18). `DispatcherGraph` methods are wrapped
  by `dispatcher_owned`; `scripts/check_graph_import_boundary.py` enforces the
  static boundary; workers reach the store only through
  `database/graph_worker_rpc.py` / MCP.

### 1.3 Gaps this design closes

1. Orchestrator stages never read the todo list and never persist their plans.
2. Explore workers are not handed the todo list; they return blind deltas.
3. `depends_on` is one UUID — no multi-dependency chains, no intra-plan keys.
4. Todo payload has no mandatory intent/explanation or acceptance criteria;
   names like `auth login` are accepted with no stated intention.
5. Nothing gates execution on a completed plan, so "plan first" is advisory.
6. Replanning does not touch durable work state, so a re-plan can silently
   duplicate or orphan todos.

---

## 2. Core concepts

- **Stage** — any unit that executes and therefore must pass the gate:
  - **Top-level stage**: `recon`, `scan`, `analysis`, `verification`,
    `reporting`, `post_exploitation`.
  - **Sub-stage**: each adaptive `WorkflowPlan` phase (`auth_testing`,
    `input_validation`, `ssrf_testing`, `auth_testing_replan_1`, …) with
    `phase` set and the parent stage `scan`.
  - **Work item**: each graph explore/recon todo (`plan|expand|verify|report|reconcile`)
    dispatched by the graph planner or the control plane.
- **Todo item** — one durable unit of intended work in `planner_todos` with the
  rich contract in §3.
- **Stage plan** — an ordered, dependency-aware set of todo items for one stage
  (or sub-stage), authored by the LLM, validated deterministically, and
  committed as an immutable revision.
- **Plan revision** — an immutable committed row in `stage_plans` for
  `(engagement_id, stage, phase)`; at most one `committed` per key; revisions
  increase monotonically.
- **Stage gate** — the mandatory fetch → plan → commit → claim sequence in §5
  executed before any stage work runs.

---

## 3. Todo item contract

Every todo is created through the contract; validation is deterministic and
runs before any DB write. Serialized inside `planner_todos` (dedicated columns
plus `payload`), parsed by `StagePlanItem.validated()`.

| Field | Required | Rule |
|---|---|---|
| `item_key` | yes | Stable local identity, `^[a-z0-9][a-z0-9_-]{1,63}$`, unique within the plan; used for `depends_on` before UUIDs exist |
| `todo_type` | yes | One of `plan`, `expand`, `verify`, `report`, `reconcile`, `scan`, `analyze`, `verify_finding`, `replan` (superset of today's five) |
| `stage` | yes | Top-level stage key (`recon`, `scan`, `analysis`, `verification`, `reporting`, `post_exploitation`) or `explore` |
| `phase` | conditional | Required for sub-stages; must be a registered phase name from `PHASE_DEFINITIONS` or an existing `<phase>_replan_<n>` |
| `objective` | yes | Short imperative title, ≤ 200 chars, normalized whitespace, no trailing period |
| `intent` | yes | **Plain-language statement of the intention behind the action** — why this action exists, what question it answers, what decision or evidence it feeds. ≤ 1000 chars. **Not** a restatement of `objective` |
| `targets` | yes | Non-empty list of scope references (asset ids, canonical keys, URLs, parameter names). Each must resolve inside the engagement's authorized scope; rejected target is audited and fails validation |
| `depends_on` | no | List of `item_key`s within the same plan (may reference items declared later); also merged with legacy single-UUID `depends_on` on persisted rows. Must form a DAG |
| `acceptance` | yes | Non-empty list of 1–5 concrete, checkable criteria that close this todo (e.g. "differential response recorded for `'` payload on `/login`", "tool run exits 0 and observation ingested", "finding marked confirmed with evidence refs") |
| `evidence_expected` | no | Hint for the evidence classes to capture (tool output ref, screenshot, diff, request/response pair) |
| `priority` | no | Integer 0–100, default 0; higher first |
| `estimated_cost` | no | Coarse budget hint (`{tool_calls?: int, seconds?: int}`), never authorization |

### 3.1 Intent quality rules (anti-generic-name rule)

The operator decision D8 is enforced mechanically, not by prompt alone:

1. `intent` is required and must be at least 12 words and at least 40
   characters; it must contain a **purpose connective** (one of
   `to test`, `in order to`, `so that`, `because`, `to determine`, `to
   establish`, `to confirm`, `to rule out`, `to capture`, `so the`,
   `this proves`, `this rules out`).
2. `intent` may not be a copy of `objective` (normalized similarity: reject if
   identical or if `intent` starts with `objective` and adds < 6 words).
3. A banned-bare-label list rejects plans whose `objective` is only a generic
   label with no surface/parameter/technique detail, e.g. `auth login`,
   `authentication`, `test api`, `scan target`, `check cors`. The validator
   rejects when the objective has fewer than 3 meaningful tokens and matches the
   generic pattern `^(test|check|scan|probe|verify|analyze)?\s*(the\s+)?(auth|authentication|login|api|target|app|site|web|cors|csrf|xss|sqli|ssrf|header|cookie)\b`
   or is in the explicit banned list. Error message tells the planner exactly
   what to add (the target surface and technique).
4. Canonical example (used in validator tests and planner prompt):

   - Rejected: `objective: "auth login"`, `intent: "login check"`
   - Accepted:
     - `objective`: `Probe /login for SQLi via the username field`
     - `intent`: `To test whether the single login form recon found
       (POST /login, username field) reflects database errors on a quote
       payload; this establishes input-validation failure and feeds the
       auth-bypass goal with a reproducible differential response.`
     - `acceptance`: `["error-based differential captured in evidence refs",
       "observation ingested on asset /login"]`

The same rule applies to `ExploreTodo` payloads from explore workers: the
dispatcher runs the item contract validator before `create_todo` and rejects the
conclusion's todo delta (recording `GraphTodoConflict`/validation error) rather
than persisting a generic entry.

---

## 4. Persistent model (migration `048_stage_plans.sql`)

### 4.1 Extend `planner_todos`

```sql
ALTER TABLE planner_todos
    ADD COLUMN IF NOT EXISTS plan_id UUID,
    ADD COLUMN IF NOT EXISTS item_key TEXT,
    ADD COLUMN IF NOT EXISTS stage TEXT,
    ADD COLUMN IF NOT EXISTS phase TEXT,
    ADD COLUMN IF NOT EXISTS intent TEXT,
    ADD COLUMN IF NOT EXISTS acceptance JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS targets JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS priority INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS superseded_by UUID;
```

- `status` gains `superseded` (archived open work replaced by a replan) and
  `retired` (explicitly dropped, with reason). Existing writers stay valid;
  legacy rows keep `plan_id = NULL`, `item_key = NULL`.
- `UNIQUE (plan_id, item_key) WHERE plan_id IS NOT NULL`.
- `CHECK` on `status` extended.
- Index `(engagement_id, stage, phase, status)` for snapshots.

### 4.2 New tables

```sql
CREATE TABLE IF NOT EXISTS stage_plans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id UUID NOT NULL,
    stage TEXT NOT NULL,
    phase TEXT,
    revision INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft',            -- draft|committed|superseded|abandoned
    plan_digest TEXT NOT NULL,                       -- sha256 of canonical item JSON
    author TEXT NOT NULL DEFAULT 'llm',              -- llm|legacy_graph|deterministic_validator
    model TEXT,
    prompt_digest TEXT,
    parent_plan_id UUID REFERENCES stage_plans(id),
    replan_reason TEXT,
    validation_errors JSONB NOT NULL DEFAULT '[]'::jsonb,
    committed_at TIMESTAMPTZ,
    superseded_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (engagement_id, stage, COALESCE(phase, ''), revision)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_stage_plans_one_committed
    ON stage_plans(engagement_id, stage, COALESCE(phase, ''))
    WHERE status = 'committed';

CREATE TABLE IF NOT EXISTS planner_todo_dependencies (
    todo_id UUID NOT NULL REFERENCES planner_todos(id) ON DELETE CASCADE,
    depends_on_todo_id UUID NOT NULL REFERENCES planner_todos(id) ON DELETE CASCADE,
    PRIMARY KEY (todo_id, depends_on_todo_id),
    CHECK (todo_id <> depends_on_todo_id)
);

CREATE TABLE IF NOT EXISTS stage_gate_events (
    id BIGSERIAL PRIMARY KEY,
    engagement_id UUID NOT NULL,
    stage TEXT NOT NULL,
    phase TEXT,
    plan_id UUID REFERENCES stage_plans(id),
    kind TEXT NOT NULL,   -- snapshot|plan_rejected|plan_committed|stage_started|
                          -- item_claimed|item_completed|stage_completed|
                          -- replan_requested|stage_blocked|gate_failed
    snapshot_digest TEXT,
    detail JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_stage_gate_events_engagement
    ON stage_gate_events(engagement_id, created_at);
```

Multiple dependencies per todo and per-plan item keys are handled by
`planner_todo_dependencies` plus `planner_todos.item_key`; the legacy single
`depends_on` column is preserved and merged into the same dependency check.

---

## 5. Stage gate protocol (hard, executed before every stage)

Owned by `orchestrator_pkg/todo_orchestration/` (new package), writes through
`DispatcherGraph` (C-18). Every boundary in D2 calls
`TodoStageGate.begin_stage(stage, phase, context)`.

**Step 1 — Fetch snapshot (mandatory, every stage boundary).**
`fetch_snapshot(engagement_id, stage, phase)` returns, in one consistent read:

- latest `committed` plan for `(stage, phase)` + its item list with statuses,
  multi-deps, claims, attempts, evidence refs;
- all other open/blocked/in-progress todos for the engagement (cross-stage
  prerequisites and duplicate suppression);
- completed history (at least keys + outcomes) for the current stage;
- scope authority summary (allowed targets) and budget remaining;
- `snapshot_digest` (sha256 over the canonical snapshot).

The digest and stage key are recorded as a `stage_gate_events` row of kind
`snapshot`. Work never starts from a stale in-memory list; the snapshot is the
only input to planning and claim selection.

**Step 2 — Reconcile.** Expire stale in-progress claims (lease clock), detect
todo nodes whose `depends_on` is blocked or superseded (mark `blocked` with
reason), compute the ready set (open, plan committed, all deps `done`), and note
any prior plan whose items are all resolved. If the committed plan covers the
stage and the ready set is empty, the stage is a reconciled no-op **only** when
every committed item is `done`; otherwise proceed to Step 3.

**Step 3 — Ensure committed plan (plan-before-execute).** If no committed plan
exists for `(stage, phase)`, or the plan is invalidated (a replan was requested
in Step 2/§6):

1. Build the **planning input** from the snapshot: stage key, registered phases
   and their descriptions, allowed tools per capability, scope targets,
   prior facts/findings/evidence (bounded), open/blocked todos, budget, max
   items, and the validator's §3 contract.
2. Call the LLM planner (`LLMClient`/`llm_service`, existing planner model
   selection) for **one strict JSON document**:
   `{"plan_summary": "...", "items": [ {item_key, todo_type, stage, phase,
   objective, intent, targets, depends_on, acceptance, evidence_expected,
   priority, estimated_cost}, ... ]}`. No prose outside JSON.
3. Run `StagePlanValidator.validate(plan, snapshot)` deterministically:
   schema, item contract (§3), intent rules (§3.1), targets in scope, phase and
   tool allowlist, dependency existence + acyclicity, duplicate suppression
   against completed todos and `dedupe_key`s, item count bounds, required
   fields, plan digest.
4. On validation errors: call the LLM again with the exact validator errors
   attached (max 2 retries, `STAGE_PLAN_MAX_RETRIES`). Each rejection is
   recorded as `plan_rejected` with the errors.
5. On success: commit atomically in one transaction — mark previous committed
   plan `superseded`, insert the new `committed` plan row, insert one
   `planner_todos` row per item (with `plan_id`, `item_key`, `stage`, `phase`,
   `intent`, `acceptance`, `targets`, `priority`, `dedupe_key = digest(item)`)
   and its `planner_todo_dependencies` rows. Record `plan_committed`.
6. On exhausted retries: **fail closed** — throw `StagePlanError` (no stage
   work executes, no deterministic fallback), write a `blocked` todo + a
   `gate_failed` event with the last validation errors, and mark the stage
   failed in the task record.

The LLM may not author a plan for an already committed stage unless a replan
trigger (§6) requested a new revision.

**Step 4 — Claim per work item.** Before each concrete unit runs (phase task,
tool run, graph work item), the executor calls
`TodoStageGate.claim_item(engagement_id, todo_id / item_key, owner)` — a
fencing claim with lease + heartbeat, reusing the `graph_claims` protocol
(heartbeat raises on lost claim and aborts the work without a conclusion).

**Step 5 — Complete with evidence.** Work writes back through
`TodoStageGate.complete_item(todo_id, claim_token, outcome, evidence_refs)`:
`outcome ∈ {done, failed, blocked}`. `done` requires every `acceptance`
criterion to be represented in `evidence_refs`/observation refs (validator-
checked; missing evidence keeps the todo `in_progress` and records the gap).
A stage cannot be marked complete while any committed todo for that stage is
not `done`; unresolved ones either trigger a replan (§6) or fail the stage
closed with `stage_blocked`.

```
stage entry ──> fetch_snapshot ──> reconcile ──> committed plan? ──no──> LLM plan
                                                    │                     │
                                                   yes              validate ──fail──> retry(≤2)
                                                    │                     │                │
                                                    │                    pass           exhausted
                                                    ▼                     ▼                ▼
                                              claim items <── commit plan revision     StagePlanError
                                                    │                                      (fail closed)
                                                    ▼
                                           execute under policy/scope
                                                    │
                                                    ▼
                                        complete todo with evidence
                                                    │
                                ┌───────────────────┴──────────────────┐
                          all done                               failed/blocked/new signal
                                │                                      │
                          stage completes                         replan protocol (§6)
```

---

## 6. Dynamic replanning protocol

A replan is a **new plan revision that rebuilds the open todos for the stage**.

**Triggers** (any of):

- verification outcome `failed | inconclusive | contradictory` for an item in
  the stage (from `verification_replanning.py` classification);
- a todo completed `failed` or `blocked` at the claim/completion step;
- a new finding activates a trigger phase (`update_plan_from_results`);
- an outbox/planner wake invalidates a committed item (new asset/scope evidence);
- operator/model budget change making remaining items unaffordable.

**Sequence:**

1. Record `replan_requested` with trigger kind, triggering todo/evidence refs,
   and the current committed plan id.
2. Check `max_replans` (per stage, default 3 from existing job config). On
   exhaustion: mark open items `blocked` with the exhausted reason, emit
   `stage_blocked`, stop the stage — never replan unbounded.
3. `fetch_snapshot` again (the gate's fetch rule applies to replans too).
4. Release/fence all `in_progress` claims for the stage (stale tokens cannot
   write afterwards).
5. Run the same plan gate (Step 3 of §5) with `replan_reason` and the failed
   evidence/hypothesis context; validator suppresses duplicates against
   completed history. The new plan becomes revision `n+1`.
6. On commit: all `open`/`in_progress` items of the superseded plan become
   `superseded` (with `superseded_by` pointing to the new plan id) — **never
   deleted**, so history and audit remain; `done` items stay untouched.
   New self-contained items are created with their own deps.
7. Execution resumes from the ready set of the new revision. `confirmed`
   outcomes remain recorded as `done` and are not re-planned.

A replan can also *narrow*: if the LLM plan is empty because all remaining work
is proven done, the new revision has zero items and the stage completes; the
empty plan is still committed and recorded (and is validated as an explicit
"no remaining open work" decision with rationale in `plan_summary`, never a
silent no-op).

---

## 7. Ownership, shared store and boundaries

- **Single source:** Postgres `planner_todos` + `stage_plans` +
  `planner_todo_dependencies`. The orchestrator stages, the graph planner
  (`tasks/graph_planner.py`, `ExplorationPlanner`), the control plane
  (`control_plane/store.py`, `dispatcher.py`) and the TUI all read/write this
  store through one service.
- **C-18 ownership:** orchestrator gate writes run inside
  `dispatcher_write_scope()` via `DispatcherGraph` methods (new
  `begin_stage_plan`, `commit_stage_plan`, `claim_todo`, `complete_todo`,
  `supersede_open_todos`, `fetch_todo_snapshot`). Worker/agent code and the TUI
  never import the graph write surface; workers return typed todo proposals in
  their conclusion (extended `ExploreTodo` in `control_plane/contracts.py`),
  which the dispatcher validates with the same §3 validator before persisting.
- **Shared read/plan API** (Python): `orchestrator_pkg/todo_orchestration/
  service.py` exposes `fetch_snapshot`, `ensure_stage_plan`, `claim_item`,
  `complete_item`, `request_replan`. The MCP server exposes
  `graph_todo_snapshot`, `graph_todo_plan_propose`, `graph_todo_complete` as
  read/propose RPCs through `database/graph_worker_rpc.py` for the TUI.
- **Graph planner integration:** `planner_overview` gains the committed plan
  items with intent/acceptance; `ExplorationPlanner` and the hard floor keep
  their existing rules while treating plan items as scheduled work (A-09), and
  new coverage gaps are created through the same contract (intent required).
- **Rollout:** `ARGUS_TODO_ORCHESTRATION` feature flag (default off until the
  conformance ledger passes). With the flag off, current `AdaptiveWorkflowPlanner`
  paths remain exactly as today; with it on, the gate is mandatory and fails
  closed.

---

## 8. Per-stage acceptance criteria

Each stage has **gate criteria** (what must be true before it may run) and
**completion criteria** (what must be true before it may be marked done). A
stage is accepted only when every AC listed for it holds; each AC is testable
by the named test class in §10.

### 8.1 Stage `recon`

| ID | Acceptance criterion |
|---|---|
| AC-RECON-1 | Before recon starts, a snapshot is fetched and recorded in `stage_gate_events` (`kind=snapshot`) with a digest; the recon job receives the snapshot id. |
| AC-RECON-2 | No recon tool executes unless a `committed` plan revision exists for `(engagement, recon, null)`; absence of a valid plan fails closed with `StagePlanError` and no tool calls. |
| AC-RECON-3 | Every plan item has `objective` + non-generic `intent` (≥12 words, purpose connective, not a copy of objective), targets resolving to the approved scope, and at least one acceptance criterion. |
| AC-RECON-4 | Invalid plan → bounded LLM retry with validator errors attached; after exhaustion the stage is blocked, `gate_failed` recorded, nothing dispatched. |
| AC-RECON-5 | Each recon item is claimed with a lease/fencing token before execution and completed with evidence refs (tool output/observation refs) covering its acceptance criteria. |
| AC-RECON-6 | Newly discovered in-scope assets are ingested and produced coverage-gap todos through the same contract with intent (no legacy bare todos); out-of-scope discoveries are rejected and audited. |
| AC-RECON-7 | Recon cannot mark the stage complete while any committed recon todo is not `done`; unresolved items are either replanned or the stage fails closed (`stage_blocked`). |
| AC-RECON-8 | Replanning recon (e.g. blocked discovery) creates revision `n+1` rebuilding open items; superseded open items are retained with `status=superseded`, completed items untouched. |

### 8.2 Stage `scan` — baseline

| ID | Acceptance criterion |
|---|---|
| AC-SCAN-1 | A snapshot is fetched at scan entry; the baseline plan is committed for `(engagement, scan, null)` before any baseline scan tool executes. |
| AC-SCAN-2 | Baseline plan items name concrete surfaces/techniques (e.g. "probe discovered parameter `id` on `/api/orders` for IDOR") and state the intention; generic labels are rejected by the validator. |
| AC-SCAN-3 | The existing `AdaptiveWorkflowPlanner` phase allowlist, activation gates and scope authority are the validator's allowlist/scope source; an item naming a disallowed phase or out-of-scope target fails validation with a precise error. |
| AC-SCAN-4 | `_apply_pre_gate_context` duplicate decisions are part of the snapshot; items repeating completed work are rejected unless marked as retest with a stated intent. |
| AC-SCAN-5 | On findings, trigger phases are not silently added in memory: they become new plan items via the replan protocol (revision `n+1`) with intent and dependencies on the finding that triggered them. |
| AC-SCAN-6 | Scan completes only when all committed baseline todos are `done` with evidence; any `failed`/`blocked` item triggers a replan or fails closed. |

### 8.3 Stage `scan` — adaptive sub-stage (one per `TestingPhase`, incl. `*_replan_<n>`)

| ID | Acceptance criterion |
|---|---|
| AC-ADAPT-1 | Each adaptive phase entry fetches a snapshot for `(engagement, scan, phase)` and records the event before any task of that phase runs. |
| AC-ADAPT-2 | The committed phase plan exists before execution: one item per tool task or logical objective, with `phase` set to a registered name, deps matching `ToolTask.depends_on` / phase `depends_on`, and tools inside the phase allowlist. |
| AC-ADAPT-3 | Each item's `intent` explains the intention in the phase's terms (see §8.4 for required intent content per phase) — the validator rejects the plan if any phase item's intent is missing or generic. |
| AC-ADAPT-4 | A replanned phase `<phase>_replan_<n>` is a first-class stage: snapshot fetched, plan committed, and its `parent_plan_id`/`replan_reason` set; the old phase's unresolved items are `superseded`. |
| AC-ADAPT-5 | Tool execution is permitted only for a claimed todo item; the claim lease is renewed by the executor heartbeat and a lost claim aborts the tool without writing a conclusion (A-11/A-12 behaviour applied to stage items). |
| AC-ADAPT-6 | Completion of the phase requires all committed items `done` with evidence matching their acceptance criteria; a phase with zero items may complete only with a committed empty plan carrying a rationale. |

### 8.4 Required intent content per adaptive phase (anti-generic table)

Every phase plan item must state the intention below in its own words (the
`intent` field), plus at least one acceptance criterion from the right column.
The validator checks the phase name is registered and that `intent` satisfies
the §3.1 structure; the table is the planner-prompt rubric and the human review
checklist.

| Phase | Required intention statement (what the todo must explain) | Acceptance evidence |
|---|---|---|
| `tech_deep_scan` | Why this technology/version/CMS needs a specific deep scan and which known-class weakness the deep scan should establish or rule out | Tool output ingested; tech/version observation linked to asset |
| `ai_surface_analysis` | Which exposed AI surface (MCP server, agent framework, LLM SDK, model gateway, vector store, AI endpoint) was found and what exposure question the analysis answers | Endpoint/config observation recorded; approval surface classified |
| `auth_testing` | Which concrete auth surface (form field, JWT, OAuth endpoint) is tested and which auth failure (bypass, weak token, default creds) the action establishes or rules out | Request/response evidence or token analysis captured; finding or explicit negative observation |
| `session_analysis` | Which session artifact (cookie flags, JWT claims, fixation) is examined and what session weakness the check establishes | Cookie/JWT observation recorded with flags/claims evidence |
| `access_control` | Which object/action pair is tested for IDOR/privesc, between which identities, and what unauthorized-access outcome is expected | Paired responses for two identities captured; finding or negative result |
| `csrf_testing` | Which state-changing endpoint is tested for CSRF token/SameSite/referer enforcement and what bypass the check rules out | Cross-origin request/response pair or token-absence evidence captured |
| `graphql_introspection` | Which GraphQL endpoint/playground is queried for schema exposure and what exposure question it answers | Introspection response/schema dump evidence captured |
| `api_scan` | Which API surface (REST/GraphQL endpoint, version) is scanned and what API-specific weakness class the scan covers | Tool output ingested; API observations on assets |
| `websocket_testing` | Which WebSocket endpoint is tested for origin validation/auth/injection/CSWSH and what failure it establishes | Handshake/upgrade request-response evidence or finding |
| `cors_origin_testing` | Which endpoint's CORS policy is tested (wildcard, origin reflection, preflight) and what cross-origin read the misconfiguration would allow | Preflight/response header evidence captured for chosen origin |
| `open_redirect` | Which redirect-style parameter is tested and what redirect target proves the weakness (while remaining in scope) | Redirect response with Location evidence captured |
| `rate_limit_testing` | Which auth/API/reset endpoint is tested for rate limiting/brute-force protection and what threshold or absence is established | Bounded request series result recorded with evidence refs |
| `input_validation` | Which input (parameter, body field) on which surface is probed with which technique class and what validation failure the probe establishes | Payload + differential response evidence captured; finding or negative observation |
| `xxe_testing` | Which XML-accepting endpoint/parser is tested for external entity disclosure/SSRF and what result the action establishes | Parser response/OOB callback/file-read evidence captured |
| `template_injection` | Which template-evaluated input on which rendering surface is probed for SSTI and which engine expression is expected to evaluate | Evaluated-arithmetic/rendered-difference evidence captured |
| `deserialization_testing` | Which serialized input sink is tested for unsafe deserialization and what class of effect the probe looks to establish | Probe response/out-of-band evidence or explicit negative result |
| `ldap_injection` | Which LDAP-filter-consuming input (login/search) is tested for filter injection/bypass and what response difference proves it | Differential/error-based evidence captured |
| `path_traversal` | Which file/directory parameter is tested for traversal/LFI and which encoded variant is used to establish disclosure | Response/body evidence showing file access or explicit negative result |
| `command_injection` | Which input/parameter is tested for OS command injection (blind/OOB/chaining) and what effect or callback the probe seeks | Command output/time/OOB evidence captured or negative recorded |
| `no_sql_injection` | Which NoSQL query input (MongoDB/CouchDB/Firebase/Elasticsearch) is tested and what operator-injection outcome is sought | Query-response differential/error evidence captured |
| `ssrf_testing` | Which URL-accepting input is tested for server-side fetch to internal/metadata targets and what callback or response would prove it | OOB callback/internal response evidence captured |
| `infrastructure_scan` | Which host/service surface is fingerprinted (ports, TLS) and what exposure question the scan answers | Port/TLS observation evidence recorded on assets |
| `cloud_metadata_probe` | Which cloud metadata/storage path is probed and what credential/config exposure the probe establishes or rules out | Metadata/storage response evidence captured within scope |
| `file_upload_scan` | Which upload endpoint is tested for unrestricted upload/traversal and what file-access effect the probe establishes | Upload response + retrieval/traversal evidence captured |
| `<phase>_replan_<n>` | Why the previous plan's assumption failed (linked to the verification outcome/evidence) and what alternative approach now establishes or rules out the objective | Evidence addressing the failed assumption, or explicit inconclusive/blocked outcome |

### 8.5 Stage `analysis`

| ID | Acceptance criterion |
|---|---|
| AC-ANALYSIS-1 | Snapshot fetched at analysis entry (all stage todos, completed findings/evidence refs, analysis dedupe keys). |
| AC-ANALYSIS-2 | A committed analysis plan exists before batch/LLM analysis calls; each item names the finding group/target and the analytic question, with intent. |
| AC-ANALYSIS-3 | Completed analysis items record evidence refs (finding ids/evidence refs) matching acceptance; analyses duplicating already-analyzed findings are rejected by validator dedupe. |
| AC-ANALYSIS-4 | Analysis failures/inconclusive outcomes do not get silently dropped: they become `failed`/`blocked` todos and trigger replan or stage block. |

### 8.6 Stage `verification`

| ID | Acceptance criterion |
|---|---|
| AC-VERIFY-1 | Snapshot fetched at verification entry; the verification plan is committed for the findings/assumptions to verify before any verification run. |
| AC-VERIFY-2 | Each verification item states the assumption being tested and the evidence class that confirms/refutes it; targeting an out-of-scope or already-verified-without-new-evidence finding is rejected. |
| AC-VERIFY-3 | Outcomes map onto `classify_verification()` (`confirmed | failed | inconclusive | contradictory`) and write back to the todo: `confirmed` completes the item with evidence; the other three mark it `failed`/`blocked` and raise a replan trigger. |
| AC-VERIFY-4 | Verification-triggered replanning runs through the §6 protocol (new committed revision, old open items `superseded`, `max_replans` honoured); a replan decision is never only an in-memory `ReplanDecision`. |
| AC-VERIFY-5 | When `max_replans` is exhausted or a replan plan fails validation twice, the stage fails closed with `stage_blocked` and the original verification result + evidence refs preserved. |

### 8.7 Stage `reporting`

| ID | Acceptance criterion |
|---|---|
| AC-REPORT-1 | Snapshot fetched at reporting entry: all verified findings, evidence refs, unresolved/blocked todos and their reasons are read from the store, not memory. |
| AC-REPORT-2 | A committed reporting plan lists report sections/outputs as items with intent; reporting cannot start without it. |
| AC-REPORT-3 | Each report item completes only when its acceptance (generated section/artifact reference) exists; the report includes every confirmed finding with evidence refs and discloses blocked/unresolved work from todo state. |
| AC-REPORT-4 | Reporting never marks blocked verification todos as done; unresolved coverage appears as a disclosed gap. |

### 8.8 Stage `post_exploitation`

| ID | Acceptance criterion |
|---|---|
| AC-POST-1 | Snapshot fetched at entry; committed plan names each chain/step with deps reflecting the attack path. |
| AC-POST-2 | Each item states the intention of the step and the acceptance evidence; steps whose prerequisite item is not `done` cannot be claimed (dependency-aware claim). |
| AC-POST-3 | Every executed step writes outcome + evidence refs back to its todo; failed/blocked steps trigger replan under the same bound and fail closed on exhaustion. |

### 8.9 Graph exploration work items (`planner_todos` todo types)

| ID | Acceptance criterion |
|---|---|
| AC-GRAPH-1 | Explore job payload (`control_plane/store.py:claim_explore` / `explore_job`) includes the fetched todo snapshot (or snapshot digest + items) built before dispatch; the worker receives it as data only. |
| AC-GRAPH-2 | Worker-returned `ExploreTodo` `create` deltas must satisfy the §3 contract (objective, non-generic intent, targets, acceptance, deps); the dispatcher validates them before `create_todo` and rejects invalid deltas loudly with an audit row. |
| AC-GRAPH-3 | `complete` deltas must carry evidence refs covering the todo's acceptance criteria; a completion without evidence leaves the todo `in_progress` and is refused. |
| AC-GRAPH-4 | Multi-dependency chains use `planner_todo_dependencies`; a dependent item cannot be claimed before all prerequisites are `done` (extends A-10 to multi-dep). |
| AC-GRAPH-5 | `ExplorationPlanner`/`run_planner_turn` treat committed stage plan items as scheduled work (extends A-09) and never propose duplicates of committed or open todos; the A-07 hard floor counts committed items. |
| AC-GRAPH-6 | Coverage-gap todos created by `schedule_coverage_gaps` go through the same contract (intent required) while keeping their `dedupe_key` idempotency. |

### 8.10 Cross-cutting criteria

| ID | Acceptance criterion |
|---|---|
| AC-X-1 | Every stage boundary (top-level, adaptive phase, work item) fetches a fresh snapshot and records it; no stage uses a cached in-memory todo list. |
| AC-X-2 | No stage executes without a committed plan revision for that stage key; failure path is fail-closed (`StagePlanError`) with a `gate_failed` audit event. |
| AC-X-3 | No todo exists with a missing/generic intention; validator rejects every case in the intent test fixture set. |
| AC-X-4 | Plan commits and replan supersessions are atomic and idempotent: replaying the same plan digest returns the committed plan, not a duplicate; concurrent commits yield one `committed` revision (partial unique index). |
| AC-X-5 | Claim fencing and lease heartbeats apply to every claimed todo/item; stale tokens cannot complete or write after reclaim (reuses A-11/A-12 tests). |
| AC-X-6 | All gate events are timestamped and tied to engagement/stage/plan/snapshot digest; a run's orchestrator↔todo conversation is reconstructable from `stage_gate_events`. |
| AC-X-7 | With `ARGUS_TODO_ORCHESTRATION` off, existing behaviour and tests are unchanged; with it on, every stage in this doc obeys the gate. |
| AC-X-8 | `scripts/check_graph_import_boundary.py` stays clean: orchestrator writes only through `DispatcherGraph`/service, workers/TUI only via RPC/proposals. |

---

## 9. Implementation plan (file-level, incremental)

**M1 — Contract and validator (pure, no DB):**
`orchestrator_pkg/todo_orchestration/contracts.py` (`StagePlanItem`,
`StagePlan`, `StagePlanValidator`, dependency DAG check, scope/phase/tool
allowlists, intent rules §3.1, canonical plan digest), plus unit tests
`tests/test_stage_plan_contract.py`. Wire the same validator into
`control_plane/contracts.py` `_explore_todos` and `store._persist_conclusion_todos`.

**M2 — Persistence and ownership:**
migration `048_stage_plans.sql`; `ExplorationGraphRepository` methods for
snapshot read, plan commit, dependency rows, claim/complete with evidence,
supersede; `DispatcherGraph` wrappers (C-18); extend repository tests
`tests/test_graph_repository.py` for snapshot/plan/dep/supersede invariants.

**M3 — Gate service and orchestrator wiring:**
`orchestrator_pkg/todo_orchestration/service.py` (`fetch_snapshot`,
`ensure_stage_plan`, `claim_item`, `complete_item`, `request_replan`,
`stage_gate_events`) and `gate.py` (`TodoStageGate.begin_stage/finish_stage`);
call from `Orchestrator.run_recon`, `run_scan`, adaptive-phase execution loop
(`execute_adaptive_plan`/`AdaptivePlanExecutor` phase entry), `run_analysis`,
`run_verification`, `run_reporting`, `run_post_exploitation`, guarded by
`ARGUS_TODO_ORCHESTRATION`.

**M4 — LLM planner prompt and replan integration:**
planner input builder + strict JSON output parsing in
`orchestrator_pkg/todo_orchestration/planner.py` using `LLMClient`; retry-with-
feedback loop; replace the in-memory replan branches in `run_scan`
(`update_plan_from_results`) and `verification_replanning.py` so triggers call
`request_replan` and the controller reads the committed revision's ready set.
Keep `AdaptiveWorkflowPlanner` as the deterministic validator/source of phase
definitions, tool allowlists and activation rules (D7).

**M5 — Graph/control-plane alignment:**
include the todo snapshot in `claim_explore` job; extend `ExploreTodo` with
intent/acceptance/deps validated by the shared validator; multi-dep claim
selection in `claim_recon_todo` using `planner_todo_dependencies`; planner
overview exposes committed plan items to `ExplorationPlanner`.

**M6 — TUI/shared access and rollout:**
MCP tools `graph_todo_snapshot`, `graph_todo_plan_propose`,
`graph_todo_complete` over `graph_worker_rpc.py`; TUI session todo sync (or
read-only mirror of the committed plan) through that RPC; feature flag +
conformance ledger update in `docs/conformance/graph-exploration-conformance.md`.

---

## 10. Test and verification plan

| Area | Test file / command | Proves |
|---|---|---|
| Contract & intent quality (§3, §3.1) | `pytest tests/test_stage_plan_contract.py -q` | required fields, generic-label rejection, intent word/connective rules, deps DAG, digest stability, scope/phase/tool rejection |
| Plan persistence & concurrency | `pytest tests/test_graph_repository.py -q` (DB required) | one committed revision per stage key, idempotent replay, supersede/rebuild, `superseded` retention, multi-dep rows |
| Stage gate | `pytest tests/test_todo_stage_gate.py -q` (DB + fake LLM) | snapshot before every stage, fail closed on invalid plan after bounded retries, validator feedback passed to retry, claim/fencing on items, evidence-required completion |
| Replan | `pytest tests/test_todo_replanning.py -q` (DB + fake LLM) | rebuild open todos as revision n+1, completed unchanged, `max_replans` exhaustion → `stage_blocked`, verification outcome trigger |
| Orchestrator integration | existing `tests/test_autonomy_workflows_integration.py`, `test_stage4_real_boundary.py` plus new gate cases | every top-level stage enters the gate when the flag is on; flag off keeps current behaviour |
| Graph alignment | `pytest tests/test_graph_planner.py tests/test_graph_repository.py -q` | explore snapshot in job, invalid `ExploreTodo` rejected, multi-dep claim, A-09/A-07 preserved |
| Boundaries | `python scripts/check_graph_import_boundary.py` | C-18 ownership untouched |

Verification commands at the end: the focused pytest files above, then
`pytest tests/ -q -p no:randomly` for regression and `ruff check .`.

---

## 11. Assumptions and residual risks

- The exact phase list and tool allowlists stay sourced from
  `PHASE_DEFINITIONS`; the LLM prompt is generated from that registry so new
  phases are never hard-coded twice.
- LLM availability is a hard dependency for stage entry when the flag is on
  (D6); an operator can turn the flag off to restore legacy behaviour.
- Snapshot reads must be cheap enough for per-item boundaries at the work-item
  level; the snapshot is bounded (stage items + engagement open/blocked +
  bounded history) and indexed by `(engagement_id, stage, phase, status)`.
- Existing `planner_todos` rows (legacy, no plan_id) remain readable; the gate
  treats them as scheduled work (no duplicate) and does not rewrite them.
