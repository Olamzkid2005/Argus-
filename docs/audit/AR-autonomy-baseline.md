# Argus Autonomy Reliability — Baseline (Batch 0)

**Baseline commit:** `de4e2f1567630e85a4a8802651edcd77eb8a9540` (`fix(ci): green Python and unit jobs`)
**Audited:** current HEAD, verified identical to the requested baseline (`git rev-list --count baseline..HEAD` = 0)
**Scope:** `argus-workers` (Python autonomy substrate) with the TypeScript path checked for the same defects.

## Method

1. Each defect was re-verified against HEAD — nothing was carried over from an earlier audit.
2. Each defect was reproduced by executing the real code path (script: the checks in section *Reproduction* below), not by reading alone.
3. Defects that need persistence were reproduced against a dedicated, isolated PostgreSQL database, not the deployment database.
4. Existing test suites were run before any change to establish the real baseline.

### Verification environment

| Item | Value |
|---|---|
| PostgreSQL | 15.17 (`/opt/local/lib/postgresql15`), superuser `mac` available on localhost |
| Audit database | `argus_audit`, owned by `argus_user`, isolated from the deployment database `argus_pentest` |
| Migrations applied | 43 (001 → 042), fresh database, all succeeded |
| Tables | 58 in `public` |
| Python | `argus-workers/venv` (3.11) |
| Redis | not required for the checks below |

> **Working-tree note (historical).** At the time of the baseline,
> `database/migrations/042_agent_continuity_journal.sql`,
> `agent/continuity_repository.py` and `tests/test_agent_continuity_journal.py`
> were untracked and not relied on by any fix. They have since been committed as
> the continuity journal (Stage 1) and extended by Stages 2 and 2.5; see
> *Post-baseline stages* below. The audit database was migrated with them
> present.

### Test baseline (before any change)

| Suite | Result |
|---|---|
| `tests/test_orchestrator*.py` (8 files, non-DB) | 127 passed |
| `tests/test_react_agent.py`, hypothesis suites | 115 passed, 8 deselected |
| `tests/test_graph_*.py` (non-DB) | 166 passed |
| swarm/delegation/control-plane without DB | 143 passed, 77 skipped |
| `tests/test_control_plane*.py` **with the audit DB** | 42 passed (previously 32/32 skipped) |
| `tests/test_graph_repository.py`, `tests/test_graph_ingestion.py` **with DB** | 95 passed |

The control-plane and graph-repository suites are only meaningful with a
database. On a machine without PostgreSQL they skip, which is why their runtime
behaviour was previously unverified rather than proven broken.

## Defect register (all reproduced at HEAD)

| ID | Exists | Reproduced | Root cause (file:line at baseline) | Path | Batch |
|---|---|---|---|---|---|
| D1 | Yes | Yes | `tools/verification_agent.py:104-118` emits `verification_status`, drops `status`; `finding_repository.py:736,767` persists `status` (`COALESCE(...,'PENDING')`); `goal_proof.py:78` filters on `status` | Python | 3 |
| D2 | Yes | Yes | `tools/verification_agent.py:30` reads `ctx._verification_input`; only tests ever set it; `run_agent_tool.py`/`mcp_server.py:1297-1315` forward engagement/goal/intent but no findings | Python | 3 |
| D3 | Yes | Yes | `agent/react_agent.py:1360` `_deterministic_plan` uses the raw `task` as `target`; `run()` parses `initial_target` (`2343-2354`) but `plan_next_action` (`2479`) never receives it | Python | 2 |
| D4 | Yes | Yes | `orchestrator.py:2018-2057` `_check_timeout` uses `min(start_time, engagements.created_at)`; nothing resets `created_at`; `get_remaining_time()` (`2074`) uses a different clock | Python | 2 |
| D5 | Yes | Yes (DB) | `control_plane/store.py:626` and `:830` set `state='concluded'` from a self-declared fact; `goal_proof.py:3` claims the opposite invariant | Python | 5 |
| D6 | Yes | Yes | `orchestrator.py:1034` passes `getattr(self, "decision_repo", None)`; the repository is only a local at `:509`, never an attribute | Python | 6 |
| D7 | Yes | Yes | `react_agent.py:1392` returned `True` for unregistered tools and skipped scope validation when the scope could not be loaded | Python | **1 (done)** |
| D8 | Yes | Yes | `orchestrator.py:928` saves findings, then `:941` runs verification that only mutates in-memory dicts; nothing re-persists | Python | 4 |
| D9 | Yes | Yes | `orchestrator.py:_run_scan_with_fallback` passes the full `targets` list to `DeterministicRuntime` and ignores `_agent_fallback_targets` | Python | 6 |

### Reproduction evidence (executed)

```
D1: promoter says CONFIRMED; normalized has status=None; persisted row status=PENDING;
    proof_status kept in evidence='reproduced'
D2: no _verification_input in production ctx -> status=success_empty, findings=0
D3: fallback action tool=api-spec target='scan: http://127.0.0.1:8080/app' host=None
D4: 3h-old engagement raised EngagementTimeoutError at first _check_timeout
    (HARD_TIMEOUT_SECONDS=7200)
D5: goal state=concluded with 0 finding node(s) — bootstrap concluded it from a
    self-declared fact, bypassing prove_goal_from_findings
D6: SwarmOrchestrator received decision_repo=None
D7: scope load raised, yet out-of-scope target allowed=True; unknown tool allowed=True
D8: verifier marked in-memory _verified=True, finding status=None, persistence calls=0
D9: outer fallback ran DeterministicRuntime on ['http://t1','http://t2'] while both were
    already covered by the inner per-target fallback
```

### TypeScript path

| Defect | TypeScript equivalent? | Evidence |
|---|---|---|
| D1, D2, D5, D6, D8, D9 | No | TS has its own SQLite store and verifier pipeline; it does not write the PostgreSQL graph or use the Python verification agent |
| D3 | No | `planner/planDeterministic.ts:15-31` threads the resolved `target` into every phase request |
| D4 | No | No engagement-creation-based timeout in `workflow-runner.ts` |
| D7 | No (separate, already strict) | `browser/scope-guard.ts:60-80` throws `BrowserScopeError` on unparseable targets — fail closed |

## Batch 1 — D7 implemented

**Root cause.** Authorization failure was indistinguishable from "no scope
configuration": `_validate_arguments` skipped the scope check when
`load_authorized_scope` returned nothing (which is also what it returns when the
database is unavailable, because the loader swallows the error), and returned
`True` for any tool it could not find in the registry.

**Change.** `agent/react_agent.py::_validate_arguments` now:

1. requires an engagement identity;
2. treats a scope-load failure as a denial;
3. always constructs the engagement's `ScopeValidator` (the same gate the tool
   runner and swarm use) and validates every target-bearing parameter;
4. denies unregistered tools;
5. keeps the documented `ARGUS_ALLOW_UNSCOPED=1` development opt-in and the
   `ARGUS_ALLOWED_TARGETS` fallback, because those are explicit operator
   decisions, not failure paths;
6. keeps the internal/cloud-metadata policy unchanged.

**Tests.** `tests/test_scope_fail_closed.py` — 15 tests: missing engagement,
scope-load failure, no scope, malformed scope, validator-init failure, unknown
tool, out-of-scope, in-scope, wildcard semantics, per-engagement isolation,
documented opt-in, metadata endpoint blocked under opt-in, authorized internal
lab target, deterministic-fallback action gated, shared gate denies without
scope.

**Verification.** 15/15 new tests pass; 107 related agent/swarm tests pass.

## Rollback

Batch 1 is a single commit touching `agent/react_agent.py` plus one new test
file and this document. Revert with `git revert <batch-1-sha>`; no migration,
no data change, no configuration change is involved.

## Batch 2 — D3 + D4 implemented

*(committed after Batch 1; defect numbers refer to the register above)*

### D3 — deterministic fallback target propagation

**Root cause.** `_deterministic_plan` built `{"target": task}`, and
`plan_next_action` was called with the phase-prefixed task, so an offline,
degraded or refused LLM handed every scanner `"scan: https://host"`.

**Change.**
- `agent/react_agent.py`: one canonical parser, `parse_task_target()`, returns
  `(phase, target)`; a leading known phase is a prefix, `host:port` and full URLs
  are not. `plan_next_action(..., target=...)` and
  `_deterministic_plan(task, tried, target=...)` receive the canonical target;
  `run()` passes the value it already parsed. A task that names no target
  produces no fallback action instead of scanning the word `"scan"`.
- `mcp_server.py`: both `agent_init`/`agent_next` planning calls pass
  `target=session.target`.
- The original task string is still what identifies the phase and what the model
  reasons about; only the target reaches the tool. Authorization is unchanged —
  the corrected target goes through the same `_validate_arguments` gate.

**Tests.** `tests/test_fallback_target_propagation.py` (25): parser table
(domain, IP, port, path, https, host:port without a phase, empty/malformed),
fallback action target per target shape, refusal when no target is named,
LLM unavailable / invalid response / timeout, multiple targets, `run()` hand-off,
and the same-gate authorization assertion.

### D4 — engagement lifecycle vs. execution lifecycle

**Root cause.** `_check_timeout` used `min(task start, engagements.created_at)`;
`get_remaining_time` used a third clock. Records older than
`HARD_TIMEOUT_SECONDS` (7200) were terminated on their first phase, including
resumed runs.

**Change.**
- Migration `043_engagement_execution_clock.sql`: adds `resumed_at`, documents
  `started_at`, backfills started-but-unfinished engagements from `updated_at`.
  `created_at` is never rewritten.
- `database/repositories/engagement_repository.py`:
  `claim_execution_start()` (single `UPDATE … COALESCE(started_at, NOW())`, so
  concurrent workers agree on one start time) and `resume_execution()`.
- `orchestrator_pkg/orchestrator.py`: `_resolve_timeout_reference()` uses
  `GREATEST(started_at, resumed_at)`, caches it, and falls back to the task's own
  start when no database is available. `_check_timeout`, `get_elapsed_time` and
  `get_remaining_time` all use that one clock.
- `state_machine.py`: leaving `paused`/`failed` for an active state restarts the
  execution clock (best effort; the transition is already durable).

**Decision recorded.** Timeout accounting is wall-clock execution time. Argus
has no pause lifecycle (`docs/ARCHITECTURE_NOTES.md` §1: resume is
checkpoint-based, not process suspension), so there is no suspended interval to
exclude; an explicit resume is what resets the clock.

**Tests.** `tests/test_execution_timeout.py` (12): old record with fresh
execution start, execution past the limit, resume, `created_at` never the
reference, no-database fallback, claim failure, one shared clock between timeout
and remaining time, claim resolved once, plus database tests for claim-once,
survival across a new worker/phase, timeout after the limit, and explicit resume.
The database tests delete the rows they create so the shared database stays clean.

### Batch 2 verification

| Suite | Result |
|---|---|
| Non-DB agent/orchestrator/state-machine/mcp set (fixed order) | 336 passed, 6 skipped |
| DB: control plane, graph repository/ingestion/planner, delegation, execution clock | 250 passed |
| Focused: D3 + D7 + D4 + MCP server | 161 passed, 4 skipped |

One pre-existing order-dependent failure (`pytest-randomly` is installed) was
investigated: the same combination passes three consecutive random-order runs
both at the baseline commit (clean worktree) and with this batch. A separate
failure was caused by the new database tests leaving rows behind; they now clean
up and the combined run is green.

### Rollback

Batch 2 is one commit: `agent/react_agent.py`, `mcp_server.py`,
`orchestrator_pkg/orchestrator.py`, `state_machine.py`,
`database/repositories/engagement_repository.py`, migration `043`, two test
files. `git revert <batch-2-sha>` restores the old behaviour; migration 043 is
additive (a new nullable column) and needs no down-migration to keep running.

## Batch 3 — D1 + D2 implemented

### D1 — one status contract from promoter to database

**Root cause.** `tools/verification_agent.py` normalized the promoter's verdict
into `verification_status` only. Persistence stores the `status` column
(`finding_repository.py`), which defaulted to `PENDING`, and the save hook filters
on `status` — so a confirmed finding reloaded as pending and could never prove a
goal. The CLI local path passed `status=` explicitly, which is why the defect was
invisible there.

**Change.**
- `tools/verification/finding_status.py` (new): the canonical vocabulary
  (`PENDING`, `CONFIRMED`, `VERIFIED`, `REJECTED`) and
  `canonical_finding_status()`; anything else maps to `PENDING` rather than being
  persisted verbatim.
- `tools/verification_agent.py`: the normalized finding now carries `status`
  (canonical) alongside `verification_status`, and preserves the source
  finding's `id` so a verdict can be merged back and reported against it.
- `orchestrator_pkg/persistence/finding_persistence_service.py`: a verifier
  verdict reported under either key is canonicalised onto `status` during
  pre-processing.
- `database/verification_provenance.py` (new): the verifier-provenance contract
  extracted from `graph_repository.py` so persistence can apply it without
  importing the graph write surface (C-18 boundary stays green; the graph module
  re-exports the same functions for existing callers).
- `database/repositories/finding_repository.py`: both write paths refuse to
  store `CONFIRMED`/`VERIFIED` without verifier provenance — the status is
  downgraded to `PENDING` and the reason logged. Confidence alone can no longer
  become a confirmed row.

### D2 — the verification agent receives the findings it verifies

**Root cause.** `tools/verification_agent.py` verifies `ctx._verification_input`,
and only tests ever set it. Every production invocation (`run_agent_tool.py
verification_agent`) returned `SUCCESS_EMPTY`, so nothing was ever promoted.

**Change.**
- `tools/run_agent_tool.py`: a documented `--findings` input (JSON or `@file`);
  validated as a bounded list of finding objects (max 50, max 256 KB, requires
  type/endpoint/severity), reduced to the fields the pipeline reads, and stored
  in the trusted `ToolContext` — never forwarded as scope or tool choice, never
  logged. Empty or rejected input is explicit (`[]`), not a silent success.
- `tools/definitions/verification_agent.yaml`: declares the `findings` parameter;
  `_generated_tools.py` regenerated (`--check` and the alignment validator pass).
- `orchestrator_pkg/orchestrator.py::run_verification`: dispatches
  `verification_agent` through the normal MCP tool path with the engagement's own
  selected findings, merges the returned verdicts back onto the in-memory
  findings by id (then type+endpoint), and reports them as `promoted_findings`.
  Failure is logged with its reason rather than being silently swallowed.

**Known limitation (recorded, not fixed here).** Every
`ReproductionEngine` strategy is still a placeholder returning
`supported: False` (`tools/verification/reproduction_engine.py`), so the agent
honestly produces `PENDING`, not `CONFIRMED`. D1/D2 make the pipeline capable and
honest; a real reproduction engine is separate work.

### Batch 3 tests

`tests/test_verification_contract.py` (18): promotion only with a reproduction
and captured refs; canonical vocabulary; the verification agent carrying status,
proof and id; persistence canonicalisation; proof evidence retained; database
downgrade of an unproven `CONFIRMED`, `CONFIRMED` surviving a reload with
provenance, the batch path applying the same guard; input validation (accept,
filter, malformed variants, size cap); a **real worker subprocess** proving the
findings arrive (and empty/invalid input is explicit); orchestrator dispatch and
verdict merge.

| Suite | Result |
|---|---|
| Focused verification/finding/orchestrator set | 441 passed, 4 skipped |
| Graph repository/planner/ingestion + control plane + contract | 201 passed |
| TS `doctor.test.ts` (tool surface snapshot) | 25 passed |
| `check_graph_import_boundary.py`, `generate_tool_defs.py --check`, `validate_tool_alignment.py --check` | pass |

### Rollback

One commit: two new modules, `tools/verification_agent.py`,
`tools/run_agent_tool.py`, the tool definition plus regenerated
`_generated_tools.py`, `orchestrator_pkg/orchestrator.py`,
`orchestrator_pkg/persistence/finding_persistence_service.py`,
`database/repositories/finding_repository.py`, `database/graph_repository.py`
(re-export only), `database/verification_provenance.py`, one test file. No
migration. `git revert <batch-3-sha>` restores the previous behaviour.

## Batch 4 — D8 implemented (durable verification results)

**Root cause.** `run_scan` saves at `orchestrator.py:928` and only then calls
`run_verification` (`:941`), which mutated in-memory dicts. A verdict therefore
died with the process, and the save hook that proves goals never saw it.

**Change** (`orchestrator_pkg/orchestrator.py`):
- `_merge_promoted_findings` now returns the findings it updated and deliberately
  keeps the original finding's `source_tool`, so the persistence upsert
  `(engagement_id, endpoint, type, source_tool)` updates the scanner's row
  instead of inserting a detached duplicate.
- `run_verification` persists those findings through
  `FindingPersistenceService` (via `_save_findings`) after merging, reports
  `persistence_failures` in its result, and logs a partial failure rather than
  swallowing it. Repeated verification is idempotent because
  `batch_create_or_update_findings` never downgrades a `CONFIRMED`/`VERIFIED`
  row, and Batch 3's provenance guard stops an unproven claim from being written
  in the first place.

**Tests.** `tests/test_verification_persistence.py` (4): the verdict is
persisted against the original finding with its provenance; a persistence
failure is reported in the result; database round-trip — reload is
`CONFIRMED`, there is exactly one row, and the stored proof lets
`prove_goal_from_findings` conclude the goal; a repeated verification stays
idempotent. Database tests clean up their rows.

| Suite | Result |
|---|---|
| Non-DB orchestrator/verification/agent set | 161 passed, 6 skipped |
| DB verification + graph + control plane + repository set | 233 passed |

### Rollback

One commit, one source file (`orchestrator_pkg/orchestrator.py`) plus one test
file and this document. No migration. `git revert <batch-4-sha>`.

## Batch 6 — D6 + D9 implemented

### D6 — specialist decisions persist

**Root cause.** `run_scan_with_agent` kept its `AgentDecisionRepository` in a
local variable, while `_run_swarm_specialists` read
`getattr(self, "decision_repo", None)` — always `None`, so every specialist
decision was dropped.

**Change.** The orchestrator owns `self.decision_repo` (resolved in `__init__`
and refreshed by the scan phase); the swarm receives that instance. A missing
repository remains safe (the swarm logs nothing rather than failing).

**Tests.** `tests/test_swarm_decisions_and_fallback.py`: the swarm receives the
orchestrator's repository; a missing repository is safe; database test — a
specialist decision logged through the real repository is retrievable by
engagement id.

### D9 — covered targets are not rescanned

**Root cause.** When the agent raised, the outer handler ran
`DeterministicRuntime` over the full `targets` list, ignoring
`_agent_fallback_targets`, so targets the inner per-target fallback had already
scanned were executed again (budget and time spent twice).

**Change.** The outer fallback computes `remaining_targets` and runs the
deterministic pipeline only for those; when nothing remains it skips the
deterministic pass but still runs the specialist swarm (that is part of the scan
contract, not a reward for the agent succeeding) and emits the same metrics.

**Tests.** same file: only the uncovered target is rescanned; nothing is
rescanned when all targets were covered; all targets are scanned when none were
covered.

| Suite | Result |
|---|---|
| Non-DB orchestrator/swarm/agent set | 159 passed, 2 skipped |
| DB decision-repository/control-plane/planner/delegation set | 160 passed |

### Rollback

One commit: `orchestrator_pkg/orchestrator.py` and one test file plus this
document. No migration.

## Batch 5 — D5 implemented (Option B: two states)

**Decision.** Finishing an assessment is not proving its objective. Operational
completion and evidence-backed conclusion are now separate, independently
observable facts.

**Change.**
- `database/graph_goals.py` (new): the status contract. `concluded` only from
  `goal.state`; otherwise `operationally_complete` when an
  `operational_complete` fact exists for the goal, else `in_progress`, plus
  `enrich_goals()` and a report-ready `summarise()`.
- `database/graph_repository.py::planner_overview`: loads operational-completion
  facts separately from the bounded evidence window and annotates every goal
  with `operational_complete`, `operational_completed_at`,
  `operational_completed_by` and `status`.
- `control_plane/store.py`: `record_operational_completion()` writes one fact
  (`goal_node_id`, `source`, `completed_at`, `summary`, `context`) and a
  `derives` edge, idempotently. Bootstrap completion and reason → complete call
  it and **no longer write `goal.state = concluded`**. Bootstrap *row* states
  (`completed`/`concluded`) are lifecycle metadata and are unchanged.
- `prove_goal_from_findings` is untouched: persisted finding, CONFIRMED/VERIFIED
  status, verifier provenance, goal attribution and the single transaction all
  still required.
- Scheduling: `ExplorationPlanner` and the planner hard floor treat
  operationally complete goals as finished work, so a completed engagement is
  not re-planned forever, while only proof removes a goal as *proven*.
- Reporting: `orchestrator_pkg/reporting/goal_status.py` classifies goals for
  reports; `ReportGenerationService` always includes `goal_status` (even when
  the LLM is unavailable); `reporting/html_report.py` renders an
  “Objective Status” section with “Concluded — proof-backed”,
  “Operationally complete — objective unproven” and “In progress”.
- `database/graph_ownership.py`: the read-only report surface is allowlisted
  (it reads through `DispatcherGraph`, never mutates).

**Tests.** `tests/test_goal_semantics.py` (10) — exactly the required cases:
bootstrap completion leaves the goal open; reason → complete leaves it open;
self-declared facts cannot conclude; a verifier-backed finding concludes; an
unverified finding cannot; completion survives reload; conclusion survives
reload; reports distinguish all three states (payload + HTML); completed work is
not re-dispatched or re-planned; repeated completion is idempotent.
Two existing suites were updated to the new contract
(`test_control_plane.py::test_c02`, the four report-service expectations).

| Suite | Result |
|---|---|
| DB: control plane, graph planner/repository/ingestion, delegation, goal semantics, verification persistence, stage4 integration | 260 passed (3 `test_stage4_real_boundary` failures are pre-existing, reproduced at baseline — missing eslint toolchain) |
| Non-DB: planning, reporting, orchestrator, MCP, verification | 472 passed, 5 skipped (one pre-existing order-dependent MCP failure, reproduced at baseline) |

### Rollback

One commit across the graph-status module, control-plane store, planner,
reporting and two test expectation updates. No migration.

## Batch 7 — Stage Six workflows A–E (integration, real PostgreSQL)

`tests/test_autonomy_workflows_integration.py` (module-gated on a reachable
`DATABASE_URL`) exercises the five Stage Six workflows end to end. Only the LLM
and network I/O are doubled; every database interaction is real, and each test
creates and deletes its own engagement.

| Workflow | What it proves |
|---|---|
| A — autonomous | A planned action executes, findings are produced, and the decision is persisted against the engagement (`agent_decisions`), not just held in memory. |
| B — offline | With no LLM, the deterministic fallback scans the canonical target (never the `scan: …` task string, D3) and a report is still generated with `goal_status` present. |
| C — verification | A discovered finding is verified through `run_verification`, promoted to `CONFIRMED`, persisted, and reloads with `proof_status`/`proof_evidence_refs` intact. |
| D — goal conclusion | An unverified finding cannot conclude a goal; a verifier-proven finding concludes it, and a fresh `planner_overview` read reports `concluded` (not in-memory state). |
| E — pause/restart/resume | Completed tools are checkpointed, the decision checkpoint survives process death and is reloaded, finished tools are not repeated after restart, and the execution clock is not reset. |

### Defects found by Workflow E (and fixed)

1. **`checkpoints` table never existed on PostgreSQL.** `CheckpointManager`
   wrote per-phase and per-tool checkpoints and read them back for resume, but
   no migration created the table. On PostgreSQL every `save_tool_checkpoint`
   logged `relation "checkpoints" does not exist` and returned `""`, so
   `get_completed_tools` was always empty and a restarted worker repeated all
   work. Only SQLite had a schema.
   Fixed by `database/migrations/044_checkpoints.sql`
   (`id, engagement_id TEXT, phase TEXT, data JSONB, created_at`) with indexes
   on `(engagement_id, created_at DESC)` and `(engagement_id, phase)`.
2. **Decision checkpoints could not be deserialized.** Both loaders selected
   no timestamp, so `DecisionCheckpoint.from_dict` raised
   `missing 1 required positional argument: 'timestamp'` and
   `get_by_action_id` silently returned `None` — the replay store was write-only.
   Fixed in `runtime/decision_checkpoint.py`: both loaders select
   `EXTRACT(EPOCH FROM created_at) AS timestamp`, and `from_dict` falls back to
   `created_at`/now for rows that lack it.

**Tests.** 5 passed against the audit database (A–E). Regression re-run of the
touched suites: 296 DB-backed passed; 237 non-DB passed, 2 skipped.

### Rollback

`git revert <batch 7 commit>`; the new migration is additive and leaves
existing tables untouched (drop `checkpoints` manually only if desired).

## Independent verification (rule 5)

The Batch-0 reproduction script was **stale**: it rebuilt the old dictionaries
by hand instead of calling the fixed code, so it still printed D1/D2/D6/D8 as
"present" after the fixes. Rewritten as `/tmp/final_verify.py`, which calls the
real APIs (agent tool, worker subprocess, `Orchestrator`, control-plane store,
graph dispatcher) and asserts the intended behaviour:

```
D1 PASS  agent emits a canonical status and persistence preserves it
D2 PASS  worker subprocess verifies an injected finding (status present)
D3 PASS  fallback scans the canonical target, not the task string
D4 PASS  a 3h-old engagement with a fresh execution start does not time out
D5 PASS  bootstrap leaves the goal open + records operational completion;
         only a verifier-proven finding concludes it
D6 PASS  orchestrator owns decision_repo; the swarm receives the same instance
D7 PASS  scope-load failure and unknown tool both deny
D8 PASS  verdict is persisted (failures=0), not only held in memory
D9 PASS  outer fallback runs only on uncovered targets
9/9 checks passed
```

### Known limitations (unchanged, stated plainly)

- `tools/verification/reproduction_engine.py` strategies are placeholders that
  return `supported: False`. The verifier therefore reports `PENDING` rather
  than `CONFIRMED` for real targets; promotion in these tests uses a controlled
  verdict with real verifier provenance. The proof gate itself is real.
- `tests/test_stage4_real_boundary.py` (3) fails without an eslint toolchain;
  reproduced at baseline. One MCP test is order-dependent under
  `pytest-randomly`; reproduced at baseline.
- The continuity journal, reconstruction, context packet and compactor
  (`agent/continuity_*.py`, migration 042) landed after this remediation as
  Stages 1, 2 and 2.5. They are committed and tested, but the live agent
  lifecycle does not yet write or read them — see *Post-baseline stages*.

## Post-baseline stages (context for a reviewer)

After this remediation, master gained: the durable continuity journal (Stage 1),
memory reconstruction from the journal (Stage 2), verified compaction with
snapshot-plus-tail equivalence (Stage 2.5), an evidence/hypothesis intelligence
pass, and a planner skip-message fix.

**The continuity system is not yet wired into the live lifecycle.** No runtime
file (`agent/react_agent.py`, `mcp_server.py`, `orchestrator_pkg/orchestrator.py`,
`Argus-Tui/.../workflow-runner.ts`) writes or reads continuity events, and the
MCP session store remains in-memory. Workflow E in this document proves the
older checkpoint/decision-checkpoint path, not the journal. That integration is
Stage 3 and is in progress in the working tree.

## Phase 0 corrections from the independent engineering review

Findings raised against `ba414a3b` and their state. Every fix below was
reproduced in the code first, then covered by a regression test.

| Finding | State | Where |
|---|---|---|
| Goal conclusion accepted a bare `passed: true` (proof bypass) | **Fixed** `bd194cfb` | `engagement/goal-conclusion.ts`, used by `workflow-runner.ts`; 9 tests |
| `verificationsAttempted` counted unverified phase findings | **Fixed** same commit | counts only findings a verifier ran against |
| Audit bundle set `reconciled: persisted.length` | **Fixed** `9f4859fb` | `engagement/reconciliation.ts`; 7 tests |
| Context packet rendered unknown execution outcome as success | **Fixed (renderer half)** `49894d44` | `continuity_context._outcome_label` |
| Omission notice could exceed the budget and truncate the rules block | **Fixed** `49894d44` | reserve-before-drop; over-budget now raises |
| Reducer coerces `success: null` to `False` and defaults missing to `True` | **Open** | `continuity_memory._reduce_tool_completed` — file held by the Stage 3 batch |
| Continuity memory promotes findings from `verified: true`; identity is (title, endpoint) | **Open** | `continuity_memory._record_finding` / `_reduce_observation` — same file |
| Tool events do not require `action_id` | **Open** | `continuity_repository` validation — same batch |
| Continuity is not connected to the live agent | **Open (Stage 3)** | in progress in the working tree, not in this audit |

The open items are not deferred for convenience: `continuity_memory.py`,
`continuity_repository.py`, `mcp_server.py` and `session_store.py` carry
uncommitted Stage 3 work at the time of writing, so editing them here would have
entangled two changes. They must land with that batch, with the same rules: the
canonical finding id (not title+endpoint) as identity, verification status and
prover provenance carried explicitly, never promoted from a payload flag, and a
required `action_id` on every action lifecycle event.
