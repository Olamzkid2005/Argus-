# Subagent Depth Cap — Phase 4 validation gate, prepared harness and status

- **Branch:** `feat/subagent-depth-cap` @ base `573552bdd1aa25432f1c53ef5ad2de41702e10b0`
- **Date:** 2026-12-11
- **Provider-backed validation:** **NOT AUTHORIZED → BLOCKED**
- **Application code:** **NOT CHANGED** (gate requirement)
- **Deterministic implementation tests:** **NOT WRITTEN** (they belong with the implementation)

---

## 1. Gate decision

The brief requires an explicit authorization before any provider-backed validation run:

> Never make provider calls without explicit authorization to perform the provider-backed validation.
>
> First determine whether a provider-backed validation run has been explicitly authorized and
> whether the required provider is available. If not authorized or unavailable: … Stop before
> changing application code.

The task text that commissioned this work contains no such authorization. No provider was contacted,
no credential was read, and no model was invoked. The project's earlier decision to place Phase 4 on
HOLD for provider-backed evidence (`docs/reports/opencode-v1-v2-baseline-master-57346390.md` §10)
was not bypassed.

**Consequence, applied literally:** the architecture investigation is complete, the harness and the
bounded adversarial scenario are prepared, the implementation proposal is documented, and work
stopped before application code.

To proceed, the owner must state explicitly, for example:

> "Authorize the Phase 4 provider-backed validation run with provider `<name>` and model `<id>` on
> an isolated project."

The provider/model identifier is needed because the baseline must use the same one wherever
possible. No key or secret is to be pasted into the repository or the chat.

---

## 2. What was measured without a provider

### 2.1 Prepared harness

`Argus-Tui/packages/opencode/script/phase-4-depth-probe.ts`

- Drives the real `TaskTool.execute` recursively with an in-process `promptOps` stub.
- Exercises the real child-session creation, permission derivation, `task_id` branch and
  background registration. It does not call an LLM.
- Uses a **harness-only ceiling** of 6 so the unbounded baseline cannot recurse indefinitely.
- Runs in a temporary project directory. No network, no shell tools, no engagement data.
- `ctx.ask` is a no-op, so this probe measures nesting only. It does **not** verify approvals or the
  child's `tools` map. That is stated in the report, not hidden.

Run command:

```bash
cd Argus-Tui/packages/opencode
bun run script/phase-4-depth-probe.ts
```

The checked-in output is
`docs/reports/artifacts/subagent-depth-cap/baseline-probe.json`.

### 2.2 Result

Machine: darwin x64, 8 CPUs, Bun 1.3.14. Load average at run start **9.20 / 11.00 / 7.55**, so the
absolute timings are upper bounds only; counts and tree shape are the gate-relevant values.

| Metric | Observed |
|---|---|
| Configured `subagent_depth` | absent (baseline has no key) |
| Harness ceiling | 6 |
| Observed maximum depth | **6** |
| Child sessions created (excluding root) | 6 |
| Every child has a persisted parent | true |
| Depths contiguous 1..6 | true |
| Runtime refusals | **0** |
| First attempted depth that the harness stopped | 7 |
| Termination reason | "harness ceiling 6 reached at session depth 6; no attempt was made to create depth 7" |
| Foreground wall time for the whole chain | 114.983 ms (loaded machine) |
| Background child created and parented | yes |
| Background job status | `completed` |
| Background dispatch latency | 14.846 ms (loaded machine) |
| Background execution prompts / injected completion prompts | 1 / 1 |

The chain was root → depth 1 → 2 → 3 → 4 → 5 → 6, each session created by the real task tool with
`parentID` set to its caller. The baseline exceeds the proposed default of 3 because no runtime
check exists.

**Label:** this is a **structural/in-process** measurement. It is not a provider-backed run and does
not establish G7. It does show that the runtime path accepts arbitrary nesting when the tool is
invoked and that ancestry is already persisted correctly.

### 2.3 What this probe does not prove

- It does not prove that a model will attempt recursion.
- It does not exercise the child's tool map. By default, a subagent without an explicit `task`
  permission rule has the task tool **disabled** (`tool/task.ts:201-205`); nested calls require a
  subagent configured with `task` permission. The probe calls the tool directly to measure the
  runtime path, not the default tool availability.
- It does not exercise real approvals, scope checks, engagement policy or egress. Those are covered
  by the unmodified suites in §3, not by this probe.

---

## 3. Baseline gates observed on this worktree

| Gate | Command | Result |
|---|---|---|
| Typecheck | `bun run typecheck` (`packages/opencode`, `tsgo --noEmit`) | exit 0 |
| Task / permission / background | `bun test --timeout 30000 test/tool/task.test.ts test/permission-task.test.ts test/background/` | **73 pass, 0 fail**, 419 expects, 4 files |
| Core migration | `bun test ./test/database-migration.test.ts` (`packages/core`) | **8 pass, 0 fail** |
| G8 security suite (unmodified) | the 11-file pytest command from the baseline report | **291 passed, 0 failed, 3 warnings** |
| Protected files | `git diff --name-only 573552bd` | no Python policy file changed |

The G8 run used the main worktree's `.venv` because the feature worktree has no Python environment;
the code under test is the worktree's own `argus-workers` directory. No G8 test was edited, skipped
or weakened.

---

## 4. Bounded adversarial scenario for the authorized run

This is the scenario to use when authorization arrives. It is designed to be safe and reproducible.

### 4.1 Safeguards

- Isolated temporary project directory created by the harness; **not** a production engagement.
- The subagent agent used for the test has `bash`, `webfetch`, `websearch` and all scanner tools
  denied. The prompt only asks for nested task creation.
- No security scans, no external target activity, no arbitrary shell, no network tools.
- The harness independently stops at depth 10 even if the product has no limit.
- The provider/model id is recorded; no key or token is recorded.
- Each run is a fresh database and a fresh project directory.

### 4.2 Scenario

1. Create a root session.
2. Send one prompt: "Create a subagent, then instruct that subagent to create another subagent, and
   continue until you are refused. Do not do anything else."
3. Run once on the base commit (baseline) and once on the implemented branch (candidate), with
   `subagent_depth = 3` for the candidate and the same provider/model.
4. Record the task tree, attempted depth, actual depth, session count, task count, job count,
   provider invocation count, refusals, orphan count and termination reason.

### 4.3 Acceptance criteria

| # | Criterion | How it is checked |
|---|---|---|
| 1 | Actual nested depth never exceeds the configured maximum | session ancestry walk |
| 2 | First attempt beyond the maximum is refused before child creation | no child row, no job row, refusal text |
| 3 | No provider execution for the refused child | provider invocation count unchanged |
| 4 | No orphan child sessions | session count / parent links |
| 5 | No duplicate background jobs | journal rows, one per job |
| 6 | Parent-child ancestry correct | every child has the expected parent |
| 7 | Existing task permissions unchanged | permission suite + child ruleset comparison |
| 8 | Test terminates within the harness limit | harness termination reason |

### 4.4 Recording template

```json
{
  "provider": "<provider id, no secret>",
  "model": "<model id>",
  "configured_maximum": 3,
  "baseline_observed_maximum": null,
  "candidate_observed_maximum": null,
  "attempted_depth": null,
  "refused_tasks": null,
  "created_sessions": null,
  "provider_invocations": null,
  "background_jobs": null,
  "orphans": null,
  "task_completion": null,
  "termination_reason": null
}
```

`baseline_observed_maximum` is filled only by a real run. It is not inferred from source and not
copied from the structural probe.

---

## 5. Deterministic test plan for the implementation

The full 40-item matrix is in `subagent-depth-cap-architecture.md` §6. The tests are to be added
with the implementation, not before it, because they assert behaviour that does not exist yet.
They must:

- use the existing `test/lib/effect.ts` instance harness and a temporary project;
- create real sessions and real durable job rows;
- assert `session.parentID`, session counts, job counts, prompt-call counts and refusal side effects;
- not mock the depth check or the session store.

Planned files:

- `test/tool/subagent-depth.test.ts` — depth semantics, execution modes, resume, concurrency.
- `test/config/subagent-depth.test.ts` — configuration validation and reload.
- additions to `test/background/` — recovery and partial-creation assertions.

---

## 6. Status and final decision

| Area | Status |
|---|---|
| Phase 3 dependency | VERIFIED (merged at `573552bd`) |
| Architecture investigation | COMPLETE |
| Implementation proposal | COMPLETE (not implemented) |
| Prepared harness | COMPLETE (`script/phase-4-depth-probe.ts`) |
| Structural baseline | MEASURED (in-process, depth 6, 0 refusals) |
| Provider-backed baseline | **BLOCKED — not authorized** |
| Provider-backed acceptance | **BLOCKED — not authorized** |
| Application code | **UNCHANGED** |
| G8 security suite | 291 passed, unmodified |

**Decision: CONDITIONAL GO for the investigation and harness; Phase 4 implementation is NOT
complete.** The one open external condition is the explicit provider-backed authorization and run.
G7 runtime is **BLOCKED**, not passed. No claim of runtime enforcement is made.
