# Phase 11 — Integration Readiness Audit (Stage 11.0)

> **Status:** Stage 11.0 deliverable. Read-only audit; **no production code was changed**.
> Stages 11.1–11.5 are gated on the findings below.
>
> **Audit date:** 2026-12-09
> **Repository:** `https://github.com/Olamzkid2005/Argus-`
> **Audited baseline:** `master` = `origin/master` = `e8e8d967f41e14c19e7f0afa1386347dbad389d4`
> **Working branch:** `feat/phase-11-integration-hardening`
> **Worktree:** `/Users/mac/Documents/Argus-/.worktrees/phase-11-integration-hardening`
>
> **Evidence policy:** every claim below cites current `path:line`, a test name, or a
> command result. A symbol existing in the tree is **not** treated as proof that it is
> integrated: for every "wired" claim the audit requires a *production caller* outside
> `tests/`. Prior audit documents are treated as untrusted summaries, not evidence.

---

## 0. Baseline record

### 0.1 Starting SHA

| Field | Value |
|---|---|
| `origin/master` at audit start | `e8e8d967f41e14c19e7f0afa1386347dbad389d4` |
| Local `master` | `e8e8d967f41e14c19e7f0afa1386347dbad389d4` (clean, identical, 0 commits ahead/behind) |
| Phase 11 branch | `feat/phase-11-integration-hardening` |
| Branch SHA at audit start | `e8e8d967f41e14c19e7f0afa1386347dbad389d4` (no commits ahead of master) |
| Worktree | `.worktrees/phase-11-integration-hardening` |
| Uncommitted changes before work | none (`git status --short` empty) |
| Ancestry | `78d4c1dc` (#64) → `58794def` → `0b70d49e` (#65) → `5068a6d2` → `e8e8d967` (#66) |

Note: the worktree/branch pair already existed, clean, at exactly the audited SHA and with
zero commits ahead of `master`. It was reused rather than creating a second competing
branch for the same stage.

### 0.2 Pull request state (verified via `gh`, not assumed)

| PR | Title | State | Head | Merge commit | Checks |
|---|---|---|---|---|---|
| #64 | Complete outstanding Argus Phases 1–10 | `MERGED` 2026-12-09T09:56:37Z | `d9fc0e6d` | `78d4c1dc` | 18 checks: 16 `SUCCESS`, 2 `SKIPPED` |
| #65 | Fix/source map integration gaps | `MERGED` 2026-12-09T10:07:19Z | `58794def372a258d631ed11ff57ee224d5d1f3dd` | `0b70d49e8dba65e7eb0269afe2399e7409292acb` | 18 checks: 16 `SUCCESS`, 2 `SKIPPED` |
| #66 | feat(security): add confined AEE egress and replayable execution timeline | `MERGED` 2026-12-09T10:17:51Z | `5068a6d29153fca000e4ce3bb24f10e208f5fa5b` | `e8e8d967f41e14c19e7f0afa1386347dbad389d4` | 19 checks: 17 `SUCCESS` (incl. 2× `Linux seccomp confinement`), 2 `SKIPPED` |
| #67 | feat: optional Zword static-analysis backend for REA | **`OPEN`** | `9380dac8febeb7260c4bef1385b0f7120155b2ca` | — | 18 checks: 9 `SUCCESS`, 2 `FAILURE` (`unit (linux)`, `unit results (linux)`), `mergeStateStatus = UNSTABLE` |

The two `SKIPPED` checks in #64/#65/#66 are `Python Workers (DB/Redis/E2E full suite)` and
`Python Workers (fixture full matrix)` — path-filtered, present in every merge. They are
**not** counted as passes anywhere in this document.

### 0.3 CI at the starting SHA (verified, not inherited from the briefing)

`gh run list --branch master` at `e8e8d967`:

| Workflow | Conclusion | Event | Created |
|---|---|---|---|
| `Python Workers (full suite)` | `SUCCESS` | push | 2026-12-09T10:17:54Z |
| `egress-linux-confinement` | `SUCCESS` | push | 2026-12-09T10:17:54Z |
| `lint` | `SUCCESS` | push | 2026-12-09T10:17:54Z |

The baseline is **re-verified green**, including Linux egress confinement, exactly as
stated in the Stage 11.0 authorization.

### 0.4 Zword snapshot — current (refresh, `2026-12-09`, base `6080c2a6`)

> **This subsection supersedes the snapshot taken earlier in the same stage.** The earlier
> observation is preserved below rather than deleted, per this document's evidence policy:
> a dated observation that has been overtaken stays visible so the change is auditable.
> PR #67 moved twice during Stage 11.0 and this refresh records where it actually is.

Verified live via `gh pr view 67`, `git rev-list --left-right --count` and
`git diff --name-only`:

| Field | Value |
|---|---|
| Branch | `feat/zword-rea-integration` |
| Remote head | `9444d18ea4d0f8afebe69cf23c2b48a22fc21ec1` |
| Pull request | **#67, OPEN** |
| Base | `e8e8d967f41e14c19e7f0afa1386347dbad389d4` |
| Divergence | **9 commits ahead / 5 behind** `master` (`6080c2a6`) |
| Merge base | `e8e8d967` |
| Diff size | **37 files, +4441 / −36** |
| Mergeability | `mergeable: true` / `mergeable_state: CLEAN` |
| Checks | **16 `SUCCESS`, 2 `SKIPPED`, 0 failed** |
| Zword on `master` | **0 matches** (`git grep -il zword master` → empty) |

The 9 commits, all dated 2026-12-09:

1. `947e4e4f` feat(workers): add an optional Zword static-analysis adapter
2. `efe81c3e` feat(workers): register the zword_* analysis tools
3. `2a5e6c74` feat(tui): report the optional Zword backend in doctor
4. `5312ed77` test(workers): cover the Zword backend, parser and MCP dispatch
5. `365c6eaf` docs: document the optional Zword backend
6. `9380dac8` feat(workers): declare zword tool metadata for the registry surface
7. `3f57b8e6` test(tui): refresh the doctor integration snapshots for Zword
8. `a7102522` fix(workers): resolve declared dependencies through one shared contract
9. `9444d18e` test(tui): keep the degraded-mode restart case off the recovery timer

Consequences for this audit:

- **PR #67 is green.** It has no failing checks, `mergeable_state` is `CLEAN`, and its base
  is a real master commit. The earlier "2 failing checks" state is resolved, not waived.
- The 5-commit lag is only this stage's own documentation merges on master
  (`2ca7f165`, `52497722`, `d0ed8039`, `bff9a74a` + the #68 merge `6080c2a6`). None of them
  touches a file PR #67 touches, so the lag is administrative, not a conflict — see §7.2.
- **Commit 9 is the flake fix, and it confirms §9.3's diagnosis.** PR #67's last commit is
  `test(tui): keep the degraded-mode restart case off the recovery timer`. The intermittent
  `unit (linux)` failure was `edge-cases.test.ts:367` "enters degraded mode after the maximum
  failed restart attempts" timing out against its own budget — the same case this commit
  targets. So the earlier red checks were the documented environment stall, fixed from the
  test side, exactly as §9.3 concluded from the docs-only PR evidence.
- **No rebase is required and none should be performed by Phase 11.** The owner may
  eventually merge master forward; that is their call.
- **The overlap risk grew, not shrank** (§7.2). PR #67 now touches 14 of Phase 11's hot files,
  including `argus-tools.ts` — the hand-written file that declares the `RegistryToolSpec`
  contract P-F depends on. The wait-list in §7.4 is therefore **larger** than the merged
  revision stated.
- The exclusion holds unchanged: this branch, this worktree and the Zword worktree are **not
  touched** by Phase 11. No rebase, no merge, no worktree modification.

#### Superseded snapshot (taken earlier in Stage 11.0, retained as history)

| Field | Value at that time |
|---|---|
| Remote head | `9380dac8febeb7260c4bef1385b0f7120155b2ca` |
| Divergence | 6 commits ahead / 0 behind `master` (`e8e8d967`) |
| Diff size | 31 files, +4020 / −12 |
| Merge state | `mergeable: true` / `unstable` — 2 failing checks |
| Failing checks | `unit (linux)`, `unit results (linux)` |

Why it changed: the owner added three commits (7–9 above), which fixed the two failing
checks and grew the change from 31 to 37 files. The audit's conclusion at that time —
"environment stall, not PR content" — was correct and is now confirmed by the fix landing in
the flaky test's own file.

**Local Zword worktree note:** `.worktrees/zword-rea-integration` is at `9444d18e` (the
pushed head) and clean. Its owner is working from it. **Not touched by Phase 11** — not
rebased, not merged, not reset, not cleaned. Nothing in this audit depends on its contents.

### 0.5 Stray ref determination

| Ref | SHA | Determination |
|---|---|---|
| `feat/proxy-egress-replay-timeline` | `8600c317aac277f2596908d8ff0378d017a3fb33` (local + `origin/`) | **Superseded.** `git merge-base --is-ancestor 8600c317 master` → true; `git log master..8600c317` → **empty** (0 commits ahead). Its work is contained in `master`. Recorded only; not touched, not deleted. |

**Recommendation (not executed):** the branch can be deleted at the owner's discretion.
Stage 11.0 leaves it alone because deleting a remote ref is irreversible and outside this
stage's mandate.

### 0.6 Other worktrees

19 worktrees exist. Stage 11.0 read them only via `git worktree list` and
`git status`/`git log` inside the two named above. No other worktree was modified.

---

## 1. Method

1. **Caller-trace, not symbol-trace.** For each claimed integration, `grep -rn` the symbol
   across the tree, discard `tests/` hits, and require a production construction or call
   site. A class with only test constructors is recorded as *dormant*, never as *wired*.
2. **Read the seam, not the docstring.** Where a module claims an enforcement property, the
   enforcing code was read and quoted.
3. **Differential probes for redaction.** A single Python process was used to feed the same
   five secret shapes to all three redactors and print whether the secret survived
   (§4, P-G). This converts a "divergence risk" claim into a measured result.
4. **Census over assertion.** Where the briefing claimed "unverified population", every
   `tools/definitions/*.yaml` was counted per field (§4, P-F).
5. **Classification.** Each boundary is `PASS`, `PARTIAL`, `MISSING`, `UNSUPPORTED`, or
   `BLOCKED`. `PARTIAL` always names the specific missing caller or consumer.
6. **Test results** are reported as Passed / Failed / Skipped / Not executed /
   Blocked-by-infra. Skips are never counted as passes.

---

## 2. Corrections to the Stage 11.0 briefing

These are load-bearing. Each was verified against current source and supersedes the
briefing text.

| # | Briefing claim | Verified reality | Impact |
|---|---|---|---|
| C1 | Baseline master is `78d4c1dc` (#64) | `e8e8d967` (#66). PR #65 and #66 both merged. | Start SHA; all citations below are against `e8e8d967` |
| C2 | Zword is uncommitted WIP in another worktree at `72a8acc9` | **PR #67 open and green**: head `9444d18e`, base `e8e8d967`, 9 ahead / 5 behind, **37 files**, 16 `SUCCESS` / 2 `SKIPPED` / 0 failed, `CLEAN` (§0.4) | Dependency flips from "lost work" to "green PR awaiting the 11.5 validation gate"; **no rebase needed** |
| C3 | `feat/proxy-egress-replay-timeline` @ `8600c317` — "determine whether superseded" | **Superseded**: fully contained in `master`, 0 commits ahead (§0.5) | Closed as non-actionable |
| C4 | P-B: `MemoryRetriever` "reads EngagementState/agent_decision_log/target_profiles, appended unfiltered next to filtered context" | **Dormant, not active.** `MemoryRetriever` has **no production constructor** (`grep` finds importers only in `tests/test_runtime.py:19`, `tests/test_memory.py:4`). `AgentRuntime` — its only would-be wiring point — has **no production caller** (`agent/__init__.py:30` export only). `mcp_server.py` builds `ReActAgent(...)` directly at `:2604`, `:3201`, `:3610` and never passes `memory_retriever`. | Severity **downgraded** from active leak to latent dead path; still must be closed because enabling the flag is a one-line change |
| C5 | P-B: the bypass is entirely unlabelled | The three tiers already emit explicit non-evidence headings (`runtime/memory.py:81`, `:95`, `:113`) and the module docstring (`:1-15`) states it deliberately does not read continuity memory | Remaining work is narrower than described: label + source the *invalidation filter*, not "add honesty labels" |
| C6 | P-C: "`ObservationIndex` exposes `record()` only — no lookup API found; cross-process dedup query path missing" | **Wrong.** Transactional existing-row lookup, provenance merging and a reader all exist: `agent/observation_index.py:277-320` (`BEGIN IMMEDIATE` + `SELECT provenance … WHERE engagement_id AND identity`, `_merge_provenance`, `RecordResult.merged`), `:331` / `:426` / `:508` (`entries()`). | P-C **restated** (see §4): the missing thing is a production *consumer*, and the live dedup gate is a process-local set |
| C7 | P-E: `build_planner_context` should be wired as planner context | Wiring it would introduce a **second planning authority** alongside `AdaptiveWorkflowPlanner`. The module's own contract forbids being read as authority (`security_coverage/planner.py:1-22`, `authorization.grants_execution = False` at `:107-110`) | Reclassified from *wiring fix* to *decision required*; default is documented-as-reporting-only |
| C8 | P-F: "TS `ToolDef` has no `heads_up` field … add TS field fed from worker status" | A field **already exists**: `RegistryToolSpec.headsUp` (`packages/opencode/src/tool/argus-tools.ts:76`), populated by the generator (`scripts/generate_argus_tools_ts.py:133`). It is **never read by any consumer**. Adding a second field to `ToolDef` would duplicate authored text — precisely what the briefing's own non-goals forbid. | P-F **restated**: the gap is a missing *consumer* on the TS render path, not a missing contract on a second interface |
| C9 | Unsupported: "per-pass metrics, provider/model attribution, duplicate-rate (**no `pass_id`/provider columns**)" | Columns **exist**: `database/migrations/053_pass_and_model_attribution.sql` adds `llm_provider`, `llm_model` to `agent_decisions` and `assessment_pass_id` to `agent_decisions`, `tool_metrics`, `verification_results` (+3 indexes). `agent/react_agent.py:1474` writes `llm_provider`/`llm_model`; `database/repositories/agent_decision_repository.py:48,77,94` persists all three. | Provider/model attribution is **now measured** (`metrics/assessment_metrics.py:82-95` groups by provider/model); only `assessment_pass_id` and `duplicate_finding_rate` remain unavailable |
| C10 | Unsupported: "`metrics` per-pass …" implies the limitation note is current | **`metrics/assessment_metrics.py:73-80` (`DEFERRED_METRICS`) is now factually stale**: it says `per_pass_metrics: no assessment-pass identity exists`, but migration 053 defines one. `assessment_pass_id=` has **0 non-test callers**, so the column is never populated — the metric is unavailable for a *different* reason than the note gives. | Stale tracker text to correct in 11.2 (documentation-only change) |
| C11 | Blocked: "Linux egress/seccomp validation on this macOS workstation — local macOS results = Not executed, not passed" | **Partly wrong.** `aee/target_egress.py:960-985` selects `sandbox_exec` on `sys.platform == "darwin"` and `seccomp` on Linux. On this host `confinement_kind()` returns `'sandbox_exec'`, and the real-confined-child bypass test **runs and passes locally**: `tests/test_target_egress.py::test_confined_child_cannot_bypass_the_broker` → `1 passed`. Only the seccomp-specific kernel probes remain Linux-only (`tests/test_target_egress_linux.py` → `5 skipped`). | macOS confinement moves from *Not executed* to **Passed**; Linux seccomp stays *Blocked-by-infra* (CI-only) |
| C12 | PASS table: "continuity_repository scrubs payloads" | Correct, and the path is `agent/continuity_repository.py:163-209` (uses `agent.auth_sessions.redact_arguments` + `_redact_body_keys` + known-secret scrubbing). `database/repositories/continuity_repository.py` does not exist. | Citation corrected; this is also the P-G exposure (§4) |
| C13 | PASS table cites `orchestrator.py:938-960` / `:967-970` | Path is `orchestrator_pkg/orchestrator.py:938-975`; the silent-degrade `logger.debug` is at `:970-972`. | Citation corrected |
| C14 | Pass/fail green on `unit (linux)` was a stated external risk | At `e8e8d967`, `unit (linux)` and `unit results (linux)` are **`SUCCESS`** on master. The documented stall (`docs/testing/tui-unit-ci-termination.md`) manifests on **PR #67's own head**, which is based on that same master commit. **Measured during Stage 11.0 on PR #68: the same two checks failed on a docs-only commit and passed on a re-run of the identical SHA (§9.3).** The stall is therefore intermittent runner behaviour, not a property of a PR's content — so it must not be read as evidence against PR #67. | Risk restated, and the attribution corrected: **environment, not PR content** |

---

## 3. Boundary audit — PASS

Format: producer → receiver → contract → persistence → tests → missing tests → failure behaviour.
A boundary is `PASS` only where a production caller exists and the failure path is explicit.

### 3.1 Memory filtering is the only memory path into model context — **PASS**

| Field | Evidence |
|---|---|
| Producer | `agent/continuity_session.py:367` `self.invalidator.evaluate(memory, scope=self.scope)` |
| Receiver | `ContextReconstructor.for_phase(phase, allow_fallback=True)` → `.render(..., require_filtered=True)` — `agent/continuity_session.py:377-388` |
| Contract | Render is built from `replace(result, memory=usable_memory)` (`:384`); `require_filtered=True` (`:387`) makes an unfiltered render raise rather than silently pass |
| Failure path | Incomplete inspection (`:389-393`) and raised exception (`:394-402`) both set `usable_memory = None`, `memory_context = None` and append a problem. **No branch falls back to raw memory.** |
| Persistence | `RecoveryOutcome.usable_memory`/`.memory_context` (`:414-415`) → `mcp_server.py:2273` `session_store.set_memory_context(...)` → `agent/session_store.py:594` |
| Consumption | `mcp_server.py:2610`, `:3192`, `:3207` pass `continuity_context=getattr(session, "memory_context", "")` → `agent/react_agent.py:451,461` stores it → `:1338-1342` emits the `=== EVIDENCE-GATED CONTINUITY MEMORY ===` header |
| Tests | `tests/test_memory_context_gating.py`, `tests/test_memory_invalidation.py`, `tests/test_memory_cold_reader.py` — **Passed** |
| Missing tests | None found for this boundary. The one adjacent hole is §4 P-B. |
| Failure behaviour | Fail-closed and visible: no context rather than unfiltered context. |

### 3.2 Snapshot integrity checked before recovery — **PASS**

| Field | Evidence |
|---|---|
| Producer | `agent/continuity_compactor.py:1227` `verify_snapshot(snapshot) -> tuple[bool, list[str]]` over `validate_snapshot` (`:361`) |
| Receiver | `agent/continuity_session.py:283` `snapshot_verified, snapshot_problems = self.compactor.verify_snapshot(latest)` |
| Contract | Verified → `reconstruct_from_snapshot` (`:284`). **Unverified → journal full replay** (`:286-292`), with a comment stating the projection is never trusted |
| Visibility | `snapshot_verified=False` + `snapshot_problems` on the outcome (`:309`, `:418-419`), surfaceable via `mcp_server.py:2480` |
| Tests | `tests/test_memory_invalidation.py`, `tests/test_memory_cold_reader.py` — **Passed** |
| Missing tests | No test drives a *corrupted* snapshot through `recover()` end-to-end (see §5 scenario S4). |
| Failure behaviour | Degrades to the journal (the canonical record) and reports why. |

### 3.3 `memory-gc` is a real command, not a stub — **PASS**

| Field | Evidence |
|---|---|
| Default action | `cli/cmd/memory_gc.py:142` `plan = retention.plan(engagement_id)` — read-only report |
| Destructive gate | `:199-202` `--apply` without `--confirm` → prints refusal, exits **2** (verified locally, §6) |
| Destructive action | `:247` `--apply --confirm` → `:263` `retention.apply(engagement_id, confirm=True)` |
| Scope | Module docstring `:5` — prunes only superseded compaction snapshots; journal, invalidation records and memory entries are never deleted |
| Tests | `tests/test_memory_retention.py` — **Passed** |
| Failure behaviour | Refuses rather than prompts; no interactive confirm that could be scripted. |

### 3.4 Secret redaction at every log/persist boundary — **PASS**, with one measured divergence (§4 P-G)

| Field | Evidence |
|---|---|
| Subprocess still gets real args (by design) | `tools/tool_runner.py:727` `_redact_sensitive_args`, applied at `:928` and `:1379`. Docstring of `utils/logging_utils.redact_tool_arguments:245-252` states the original must be passed to the subprocess |
| Log/persist sites redacted | `tools/tool_runner.py:455, 962, 979, 1066, 1076, 1133, 1156, 1180, 1205, 1319, 1539` (every `command=`/`arguments=` field) |
| Structured logger | `tracing/__init__.py:232-239` redacts `arguments` in metadata |
| MCP worker filter installed | `mcp_server.py:4470-4473` `setup_redaction()` |
| Continuity payloads | `agent/continuity_repository.py:163-209` `_redact_body_keys` + `redact_arguments` + `_scrub(..., secrets)` at write time |
| AEE persistence | `aee/persistence.py:49-54` `_redact` → `utils.logging_utils.redact_string`; applied at `:247` |
| Tests | `tests/test_secret_redaction.py` — **Passed** |
| Missing tests | No test asserts *cross-redactor* agreement. §4 P-G shows the divergence is measurable and currently untested. |
| Failure behaviour | Redaction failure never blocks persistence (`aee/persistence.py:54`), which is the correct trade-off for a forensic log. |

### 3.5 Pre-gate feeds the planner as guidance only — **PASS**

| Field | Evidence |
|---|---|
| Producer | `runtime/pre_gate.py:1063` `run_pre_gate(engagement_id, target, proposed_steps)` |
| Callers | `orchestrator_pkg/orchestrator.py:950`, `cli/cmd/lifecycle.py:168`, `mcp_server.py:3676` |
| Receiver | `orchestrator_pkg/orchestrator.py:959-962` `AdaptiveWorkflowPlanner.apply_duplicate_decisions(plan, duplicate_report.decisions)` |
| Contract | Cannot authorize, widen scope or delete a step — comment `:935-938`, and the planner only annotates. An unverified prior attempt stays eligible. |
| Failure behaviour | `except Exception` → `logger.debug(...)` (`:969-972`). Planning never fails. **Silent** — this is §4 P-I. |
| Tests | `tests/test_pre_gate.py` — **Passed** |

### 3.6 Observation index write side — **PASS** (write side only; read side is §4 P-C)

| Field | Evidence |
|---|---|
| Identity | `agent/observation_index.py:87-124`. Deliberately excludes `source_tool` and `action_id` (docstring `:90-92`); includes `target`; hashes canonical JSON with SHA-256 |
| Disambiguators | `payload_digest`, `parameter`, `method`, `finding_type`, `contract_id` all in the identity (`:96-102`) — two distinct payloads on one endpoint do **not** collapse |
| Write order | After the journal accepts the event: `orchestrator_pkg/scan.py:354-357`, `agent/continuity_session.py:669-675`. The comment at `:669-671` states a projection failure must not undo the journal event |
| Transactionality | `agent/observation_index.py:277-320` — `BEGIN IMMEDIATE`, read-modify-write provenance, `commit`/`rollback` |
| Provenance merge | `_merge_provenance` at `:315`; returns `RecordResult(created=False, merged=True)` on a repeat identity |
| Schema | `database/migrations/051_observation_index.sql`, `PRIMARY KEY (engagement_id, identity)` |
| Tests | `tests/test_observation_index.py` (identity stability, two-tool merge, distinct-payload separation) — **Passed** |

### 3.7 Pre-gate reads observations — **PASS**

`runtime/pre_gate.py:817-831` — `default_observations_reader(engagement_id)` opens the continuity journal and calls `journal.events(engagement_id, event_types=[OBSERVATION_RECORDED])` (`:820-831`). Read-only, best-effort close. Tests in `tests/test_pre_gate.py` — **Passed**.

### 3.8 Failure-to-pass gate (#64 / P10) — **PASS**

| Field | Evidence |
|---|---|
| Implementation | `runtime/fix_gate.py` — `FixOutcome` (`:109`), `RemediationClaim` (`:146`), `FixObservation` (`:223`), `FixDecision` (`:270`) |
| Append-only persistence | `runtime/fix_gate_store.py:1,17` — "Both tables refuse `UPDATE` and `DELETE` at the database level". Triggers at `:504-524` raise `ABORT` |
| Replay detection | `runtime/fix_gate_store.py:4` — a *fresh* attempt must be distinguishable from a replayed observation |
| CLI reads verdict back | `cli/cmd/verify.py:29,38-41,345` — reads from the store rather than trusting the run |
| Diff engine refuses to assert | `scan_diff_engine.py:249` — reports `not_observed`; a diff auto-close requires the gate verdict (`tasks/diff.py:73` `gate_verdict_resolver`) |
| Tests | `tests/test_fix_gate.py` — **Passed** |
| Failure behaviour | Non-reproduction ≠ fixed. Append-only means a bad verdict cannot be edited away. |

### 3.9 Engagement closeout (#57 / P7) — **PASS**

| Field | Evidence |
|---|---|
| Implementation | `runtime/closeout.py`; store `runtime/closeout_store.py` |
| Terminal-transition wiring | `tasks/base.py:383-390` calls `_closeout_after_phase(...)` from a `finally:`, so it runs on the normal **and** every exceptional path |
| Idempotency / retry | `closeout_store.py:222`, `:360` `ON CONFLICT (engagement_id, run_key) DO NOTHING` — a retry updates the same row, keyed by `run_key` |
| Partial visibility | `runtime/closeout.py:40` — the record is `partial` when some steps failed; `:28` returns a completed record without redoing work |
| Isolation from result | `tasks/base.py:99-100` — a closeout failure never changes the task's own result |
| Evidence ordering | Evidence is preserved before workspace destruction (per `:94-100` contract) |
| Tests | `tests/test_engagement_closeout.py` — **Passed** |
| Failure behaviour | Visible on the closeout row and logged; never silently swallowed into task success. |

### 3.10 Tool availability is truthful end-to-end — **PASS**

| Field | Evidence |
|---|---|
| Worker publishes | `mcp_server.py:462-532` (`pipeline_step`, `disabled_reason`, `available`), serialized at `:584-587` |
| TS receives | `tool-registry.ts:141` `setWorkerToolStatus(tools)` |
| TS blocks selection **and** dispatch | `workflow-runner.ts:1557`, `resume.ts:242` |
| Audit trail | `TOOL_AVAILABILITY` written at `workflow-runner.ts:1564` and `resume.ts:249` |
| Tests | `tests/argus/unit/workflows/tool-registry.test.ts:434-550` (disabled tool blocked, snapshot replaced) — CI **Passed** |
| Failure behaviour | A disabled tool cannot be selected; the block is recorded, not dropped. |

### 3.11 Engagement-policy honesty — **PASS**

`runtime/engagement_policy.py:780-795` `enforcement_report()` returns `{field: ENFORCEMENT[field]["status"]}`; `:795` exposes the full details. The `ENFORCEMENT` table (`:1573-1741`) declares `enforced` / `partial` / `unsupported` per field with the enforcing seam or an explicit `""`. Restrictive unsupported values are rejected at load (`:1717-1731` notes: "false is rejected at load time", "true is rejected at load time"). No field is claimed enforced without naming a seam. **Verified in detail in §5.5.**

### 3.12 Context reserve — **PASS**

`runtime/context_budget.py:63` `DEFAULT_RESERVE_RATIO = 0.25`; `ContextBudget` refuses an out-of-range ratio (`:131`); wired into the agent prompt path at `agent/react_agent.py:33,942` (`ContextBudget.for_model()`). The docstring (`:21-24`) states the failure direction is deliberate: under-reserve is refused because it is the dangerous direction.

### 3.13 PR #65 deliverables present and validated — **PASS**

| Deliverable | Evidence |
|---|---|
| `source_map/` package | `source_map/{__init__,extractor,fetch,models,parser,paths,urls}.py` |
| `source_map` tool | `tools/definitions/source_map.yaml` + `tools/scripts/source_map_shim.py` |
| Persistent bundle + verification | `aee/persistence.py:292-341` `store_source_map_bundle` / `verify_source_map_bundle` |
| URL handling shared with AEE | `aee/persistence.py:33` imports `redact_text_urls`, `redact_urls_in`, `url_without_query` from `source_map.urls` |
| TS skill library / loader / sanitizer | `Argus-Tui/packages/opencode/src/argus/skills/{discovery,loader,sanitize,validator,registry,provenance,planner-bridge}.ts`; 30 skill categories under `skills/library/` |
| Tests | `tests/test_source_map_extraction.py`, `tests/test_source_map_methodology.py` — **Passed** |

### 3.14 PR #66 deliverables present and validated — **PASS** (one boundary Blocked-by-infra, see §6)

| Deliverable | Evidence |
|---|---|
| Egress broker + confinement | `aee/target_egress.py:191` (authorize/relay), `:744-870` (host confinement: Seatbelt profile `:752`, seccomp `:870`) |
| Mechanism selection | `aee/target_egress.py:960-985` — `sandbox_exec` on darwin, `seccomp` on linux, `""` otherwise |
| Refusal when unenforceable | `aee/backend.py:397-406` returns `refused=True` for `TARGET_ONLY` without enforcement; `aee/contracts.py:207-216` documents that no shipped profile claims `TARGET_ONLY` |
| Backend capability reporting | `aee/backend.py:224,230,254,367-373` (`target_only_network_enforced`) |
| Journal + crash recovery | `tests/test_target_egress_journal.py`, `tests/test_egress_crash_recovery.py` — **Passed** |
| Revalidation | `tests/test_target_egress_revalidation.py` — **Passed**; `de875b09` "keep tunnel revalidation from being disabled" |
| Timeline | `agent/execution_timeline.py`; `cli/cmd/timeline.py:31`; `tests/test_execution_timeline.py` — **Passed** |
| Timeline ordering caveat | `8c1d6541` "keep audit identity and closeout endings distinct" — closing a run must not rewrite audit identity |
| Linux kernel confinement | `.github/workflows/egress-linux.yml:26-51`; CI `SUCCESS` at `e8e8d967`. Local: `5 skipped` (Linux-only). |
| macOS confinement | `tests/test_target_egress.py::test_confined_child_cannot_bypass_the_broker` — **Passed locally with real `sandbox_exec`** |

---

## 4. Boundary audit — PARTIAL

Nine gaps survive verification. Six were **restated** after re-examination (C4, C6, C7, C8, C9, C10); three stand as briefed. Each names the *specific missing caller or consumer*.

### P-A — `ColdReader` has no production caller — PARTIAL (confirmed)

| Field | Evidence |
|---|---|
| Implementation | `agent/memory_cold_reader.py` — `ColdReader` at `:217`; §1-20 docstring defines it as a deliberately expensive, fresh-handle, three-reconstruction oracle |
| Production callers | **None.** `grep -rn "ColdReader("` → `tests/test_memory_cold_reader.py:158, 413, 483, 510, 763, 787, 802` only |
| Indirect consumers | `tests/test_memory_retention.py:34`, `tests/test_phase4_cli_scope_memory_commands.py:472` import helpers *from* the test module — still test-only |
| What recovery actually uses | `compactor.verify_snapshot` (§3.2) + invalidation (§3.1). Both are in-process and trust the same handles the writer used. |

**Actual gap:** no production path independently re-derives memory from durable storage and compares it to the record. A snapshot that lost or gained an entry is caught by `verify_snapshot`, but a *journal-level* disagreement between two processes is not.

**Decision required, not a bug fix.** Two honest options:

1. **Wire it** into `memory-gc` as a verification step (cheap: `--verify` flag, no schema change, no hot files).
2. **Document it as a test-only oracle** and delete the "closes a gap" framing from the module docstring.

Leaving it ambiguous is the only wrong answer. Option 1 is recommended: it is CLI-only, touches `cli/cmd/memory_gc.py`, and collides with nothing in §7.

### P-B — `MEMORY_RETRIEVAL` bypass — PARTIAL (**restated, severity downgraded, prioritized as authorized**)

| Field | Evidence |
|---|---|
| The bypass code | `agent/react_agent.py:1343-1357`: when `_ff_enabled("MEMORY_RETRIEVAL", default=False)` and `self.memory_retriever` is set, `get_observation_summary(self, max_tokens=800)` is **appended** to `_memory_context` *after* the evidence-gated block, with no invalidation filter |
| Flag default | `:1344` `default=False`; declared `feature_flags.py:256,278` |
| Wiring point | `memory_retriever` is a constructor kwarg (`:390, 423, 447, 459`) |
| **Production constructor count** | **Zero.** `MemoryRetriever` is imported only by `tests/test_runtime.py:19` and `tests/test_memory.py:4`. `AgentRuntime` (`agent/agent_runtime.py:45,56,81`) would carry it, but `AgentRuntime` has **no production caller** — only the package export `agent/__init__.py:30,38`. Every production agent is a bare `ReActAgent(...)` at `mcp_server.py:2604, 3201, 3610`, none of which pass `memory_retriever`. |
| Existing mitigation | `runtime/memory.py:81, 95, 113` already emit `=== RECENT EXECUTION OBSERVATIONS (this run, unverified) ===`, `=== PRIOR DECISIONS (AUDIT LOG, NOT EVIDENCE) ===`, `=== TARGET HISTORY (CROSS-ENGAGEMENT, NOT VERIFIED EVIDENCE) ===`; module docstring `:1-15` states this is deliberately not evidence-gated memory |

**Actual gap, precisely stated:** the path is *dormant*, not leaking today. It becomes a live leak the moment (a) `MEMORY_RETRIEVAL` is enabled and (b) anything supplies a retriever — both single-line changes that no test currently guards against. The headings are honest; the missing guarantee is that **an invalidated entry cannot reappear through this second window**.

**Prioritized per authorization.** Recommended 11.2 fix, smallest correct form:

1. Add a regression test that turns the flag on with a retriever that returns an entry the invalidation report marked untrusted, and asserts it cannot reach `_memory_context`. This is the guard that matters and requires **no production change** — it will fail today, which is the point.
2. Then either (a) feed the ephemeral section from `RecoveryOutcome.usable_memory` instead of `EngagementState`, or (b) delete the flag and the `memory_retriever` kwarg entirely, since the tier already exists under the gated path.

Option (b) is defensible and arguably better: 0 production constructors means the flag has never run in production, and deleting it removes the second window instead of filtering it. Decide in 11.2 after the test exists.

### P-C — Observation index has no production **reader** — PARTIAL (**restated per authorization**)

The briefing's claim ("no lookup API, no cross-process dedup query path") is **incorrect**. Corrected record:

| Capability | Status | Evidence |
|---|---|---|
| Transactional existing-row lookup | **Exists** | `agent/observation_index.py:277-283` `BEGIN IMMEDIATE` then `SELECT provenance … WHERE engagement_id = ? AND identity = ?` |
| Provenance merge on repeat identity | **Exists** | `:315-320` `_merge_provenance`, `UPDATE … SET provenance, last_seen_at`; returns `RecordResult(created=False, merged=True)` |
| Reader | **Exists** | `:331` / `:426` / `:508` `entries(engagement_id, limit=500)`, backed by both SQLite and Postgres |
| Cross-process durability | **Exists** | `database/migrations/051_observation_index.sql` `PRIMARY KEY (engagement_id, identity)` |

**The actual missing production consumer — two of them, and this is the real finding:**

1. **`entries()` has zero non-test callers.** `grep -rn "\.entries("` → `tests/test_observation_index.py:40, 61, 80, 95` and the facade's own delegation at `agent/observation_index.py:509`. Nothing in `orchestrator_pkg/`, `runtime/`, `cli/` or `mcp_server.py` reads the index. Context that *should* read it reads the journal instead: `runtime/pre_gate.py:817-831` `default_observations_reader` replays `OBSERVATION_RECORDED` events.
2. **The live dedup decision is a process-local set, not the durable index.** `orchestrator_pkg/scan.py:283` `_emitted_fingerprints: dict[str, set[str]] = {}`, guarded by `:284`, cleared at `:291` and registered `atexit` at `:296`. The decision is `_dedup_fingerprint` (`:307-318`); the index write happens **afterwards** at `:354-357`.

So the index is a durable, transactional, provenance-merging projection whose entire value — cross-process identity, `first_seen_at`/`last_seen_at`, source attribution — is **written and never read**.

#### Two guarantees that must not be conflated

Giving the index a reader delivers **only the first** of these. The audit's earlier phrasing implied otherwise; the corrected position is:

| # | Guarantee | What it means | Delivered by |
|---|---|---|---|
| **G1** | **Durable observation visibility to the planner** | A `pre_gate` run in process B can see an observation recorded by process A, because the index is durable and shared. Today it cannot: B replays only its own journal view and, for cross-run history, sees nothing. | A reader on `ObservationIndex.entries()` in `pre_gate` |
| **G2** | **Duplicate emission prevented across worker/process restarts** | A fresh process **refuses to emit** an observation a prior process already recorded, instead of emitting a duplicate finding. | **Not delivered by G1.** Requires the emission gate itself (`_dedup_fingerprint`) to consult durable state, or to be replaced by one |

**G1 does not imply G2.** `_dedup_fingerprint` (`scan.py:307-318`) decides whether to emit, and it reads a module-level `set` that is populated at import time and cleared at exit (`:283-296`). Adding a durable reader in `pre_gate` changes *what the planner can see*; it does not touch *whether a second process emits*. A restarted worker will still re-emit, and the durable index will faithfully record the second emission with a grown provenance list — which is G1 working correctly, not G2 failing silently.

**Acceptance criterion for the P-C fix — pick one behaviour and prove it:**

- If the intent is **G1** (recommended: it is what the missing reader actually buys, and it needs no change to the emission gate), the required test is: process A records an observation through `ObservationIndex.record()`; a **fresh process B** running `pre_gate.default_observations_reader` returns it. The test must assert nothing about emission counts, and the docs must not claim cross-restart dedup.
- If the intent is **G2**, that is a **different, larger change** with its own risk (a durable check on the hot emission path), and it needs its own test: two sequential processes scanning the same target produce exactly one emitted finding. Do not bundle it into P-C.

**No second dedup engine** in either case: `_dedup_fingerprint` stays the emission gate; the index is the durable view.

#### `ObservationIndex.record` production coverage

`record` is called from only two production sites (`orchestrator_pkg/scan.py:357`, `agent/continuity_session.py:675`), so index coverage is exactly "findings from scans" plus "observations through the continuity journal" — not every tool result.

### P-D — `map_observations` exists, tested, unwired — PARTIAL (confirmed)

| Field | Evidence |
|---|---|
| Implementation | `detection/mapping.py:367` `map_observations(...)`; exported `detection/__init__.py:40,80` |
| Callers | `tests/test_threat_observation_mapping.py:5,10,36,41,59` only — **no production caller** |
| What the report actually renders | `cli/cmd/report.py:80-94` `_threat_footprint` builds from **stored findings** only (`from detection.footprint import build_footprint`; `build_footprint(target, findings)`); `:118-144` `_threat_section` renders that footprint. Comment `:119-121`: an inferred technique is labelled as inferred. |
| Failure behaviour | `:92-94` footprint failure is non-fatal, debug-logged |

**Actual gap:** observation-derived ATT&CK mapping exists and is proven, but the report's threat section cannot express "mapped from observations" — only "mapped from findings". Fix in 11.2 must reuse `detection.mapping` vocabulary inside `_threat_section`; a second mapping engine is forbidden.

### P-E — `build_planner_context` unwired — **PARTIAL → DECISION REQUIRED** (**restated per authorization**)

| Field | Evidence |
|---|---|
| Implementation | `security_coverage/planner.py:32` `build_planner_context(*, taxonomy, mappings, registry, target_kinds, result=None)` |
| Callers | `tests/test_security_coverage_security.py:21,55,75` only |
| Stated contract | `:1-22` — "returns *information*, never authority"; `:107-110` `authorization.grants_execution = False`; `outstanding` contains objective ids only, no commands/args/targets |
| Output shape | Objective ids bucketed by availability (`supported`/`partial`/`unsupported`/`planned`) + `relevant`/`outstanding`/`covered` + per-objective records (`:42-105`). Fully tested. |
| The competing authority question | Planning decisions today come from `AdaptiveWorkflowPlanner` (+ pre-gate annotation, §3.5). `security_coverage` is a **reporting/coverage taxonomy** (`security_coverage/reporting.py:135,311`: "no composite score is produced"). |

**Reclassified, per the authorization:** this is **not** a wiring bug and must not be "fixed" by calling it from the planner in 11.2. Doing so would create a second source of *what to plan*, which the Phase 11 non-goals forbid, and the module's own contract says it carries no authority.

**Decision required (owner):** either

1. **Document as reporting-only** — one paragraph in `docs/architecture/phase-9-security-coverage-taxonomy.md` stating `build_planner_context` is a tested seam retained for a future planner that consumes it read-only, with no caller and no authority; or
2. **Delete it**, since an unwired, untested-in-production context builder is a maintenance claim rather than a capability.

Recommendation: **option 1**, documentation only. Deleting a tested, contract-clean seam to satisfy a census is worse than labelling it. Either way, 11.2 does **not** touch planner selection logic or `security_coverage/engine.py`.

### P-F — Descriptive registry metadata has no TS consumer — PARTIAL (**restated per authorization**)

Census, counted over all `tools/definitions/*.yaml` (76 files, top-level keys — no nesting):

| Field | YAMLs declaring it | Notes |
|---|---|---|
| `heads_up` | **16 / 76** | authored advisory text |
| `permissions` | **0 / 76** | serializes as `["not_declared"]` |
| `output_schema` | **0 / 76** | `["not_declared"]` |
| `side_effects` | **0 / 76** | `["not_declared"]` |
| `auth_requirements` | **0 / 76** | `["not_declared"]` |
| `prerequisites` | **0 / 76** | `["not_declared"]` |

The briefing's "population across 75 YAMLs unverified" is now answered: **only `heads_up` is populated, by 16 of 76 tools; the other five fields are declared nowhere.**

| Field | Evidence |
|---|---|
| Python declares | `tool_definitions.py:220-241` (`heads_up`, `permissions`, `output_schema`, `side_effects`, `auth_requirements`, `prerequisites`) |
| Python derives | `tool_definitions.py:291-306` `heads_up_notes()` appends warnings that restate fields (`required_env`, `signal_quality`, `target_kind`, `parallel_safe`, …) so advisory and behaviour cannot drift |
| Python publishes to the model | `mcp_server.py:591-592` `result["heads_up"] = list(self.heads_up)` — the worker path **does** surface it |
| TS has the field | `packages/opencode/src/tool/argus-tools.ts:76` `readonly headsUp?: readonly string[]` (plus `permissions`, `outputSchema`, `sideEffects`, `authRequirements`, `prerequisites`, `metadataEnforcement`) |
| TS generates it | `scripts/generate_argus_tools_ts.py:133`; present per tool in `argus-tools.specs.generated.ts:26,48,70,…` |
| **TS consumers** | **None.** `grep -rn "headsUp" packages/opencode/src` → the interface declaration only. `metadataEnforcement`/`outputSchema`/`sideEffects`/`authRequirements` likewise have no reader. |
| The model-facing surface on the TS path | `argus-tools.generated.ts:162-168` — `Tool.define("amass", … description: "<YAML description>", parameters: …)`. The advisory is **not** part of `description`. |

**Answer to "prove the contract is missing": it is not missing.** `RegistryToolSpec.headsUp` is the contract and it is already generated correctly. What is missing is one **consumption point** on the TS render path (`argus-tools.generated.ts` tool `description`). Adding a second `heads_up` field to `workflows/tool-registry.ts::ToolDef` would duplicate authored text into a competing interface — explicitly forbidden.

**Concrete gap:** the same 16 tools carry an operational warning on the Python/MCP path and **no** warning on the TS path. That is a genuine agent-safety asymmetry between two live surfaces.

**11.2 shape:** extend the generated `description` in `scripts/generate_argus_tools_ts.py` to include `heads_up_notes()` output. The generator itself is not in PR #67, but both generated outputs are, as is `tool-definitions.yaml`. Running the generator before PR #67 merges would produce a semantic conflict in a generated registry, so this cannot run in parallel with Zword reconciliation (§7.4).

### P-G — Three redactors, measured divergence — PARTIAL (confirmed and quantified)

Three independent implementations:

| Redactor | Location | Marker |
|---|---|---|
| `redact_tool_arguments` | `utils/logging_utils.py:245` | `REDACTED = "[REDACTED]"` (`:13`) |
| `redact_arguments` | `agent/auth_sessions.py:112` | `REDACTED = "***REDACTED***"` (`:104`) |
| `redact_arguments` | `runtime/execution_engine.py:178` | `REDACTED = "***REDACTED***"` (`:72`) |

Differential probe — same five secret shapes fed to all three in one process:

| Input shape | `auth_sessions` | `logging_utils` | `execution_engine` |
|---|---|---|---|
| `--password=hunter2` | **LEAK** | redacted | **LEAK** |
| `--password hunter2` | **LEAK** | redacted | **LEAK** |
| `https://admin:s3cret@target/path` | **LEAK** | redacted | redacted |
| `Authorization: Bearer abc123def` | **LEAK** | redacted | **LEAK** |
| `{"password": "hunter2"}` | redacted | redacted | redacted |

Only `utils.logging_utils.redact_tool_arguments` covers all five. It is the only one that knows the CLI flag list (`SENSITIVE_ARGUMENT_FLAGS`) and the named patterns (`jwt`, `private_key`, `aws_access`, `authorization_header`, `cookie_header`, `url_userinfo` — `utils/logging_utils.py:178-186`).

**Measured exposure:** `agent/react_agent.py:57` imports `redact_arguments` from `agent.auth_sessions` and uses it at `:1469` for `agent_decisions.arguments` — i.e. **the needs-audit decision log uses the weakest of the three**, while `tools/tool_runner.py` log fields use the strongest. `agent/continuity_repository.py:209` also uses the weakest plus known-secret scrubbing, so an unknown URL userinfo or CLI-style flag inside a continuity payload is not redacted by key-name matching.

**Fix shape (11.2):** unify *at the log/persist boundary only*. Make `logging_utils.redact_tool_arguments` the single implementation, have the other two delegate to it, keep one marker string, and leave subprocess arguments untouched (`tool_runner._redact_sensitive_args:727` is correct as-is). Files touched are all in the §7 safe-parallel set. Add a cross-redactor agreement test — it does not exist today.

### P-H — Report cross-format consistency and SARIF schema validation — PARTIAL (confirmed)

| Field | Evidence |
|---|---|
| Python formats | `cli/cmd/report.py:226-236` (`html`/`pdf`), `:284` (`markdown`), default `json` (`:226`) |
| SARIF in Python | **Not implemented** (`grep -ril sarif` → 0 hits in `argus-workers/` non-test source) |
| SARIF in TS | `packages/opencode/src/argus/reporting/generator.ts:470, 870-928`; `$schema` string emitted at `:911` (SARIF 2.1.0); format choices `argus/cli.ts:238` |
| Is SARIF **schema**-validated? | **No.** No JSON-Schema validator is used for reports (`grep ajv/validateSchema` in `src` → only AI-provider schema transforms). `Argus-Tui/packages/opencode/test/argus/unit/reporting/generator.test.ts:169-239` asserts structure (`$schema` contains the version, driver info, `ruleId`/`level`/`message`), never conformance |
| Cross-format consistency asserted? | **No.** No test compares the same finding's severity/title/count across `json` vs `markdown` vs `html` vs `sarif` |

**Actual gap:** two live report surfaces (Python CLI, TS CLI) with four formats and no test that they agree. Test-only fix in 11.2: add a cross-format assertion plus a SARIF conformance fixture. No production change, no schema change.

### P-I — Pre-gate degradation is silent — PARTIAL (confirmed)

`orchestrator_pkg/orchestrator.py:969-972`:

```python
except Exception as _dup_err:  # noqa: BLE001 - planning must not fail
    logger.debug("Duplicate-work planning context unavailable: %s", _dup_err)
```

"Planning must not fail" is the right rule; `logger.debug` is the wrong level. Duplicate context can vanish from a plan with no record in the plan, the audit log or the timeline. **Fix (11.2, small):** record the degradation on the plan object (e.g. `plan.degraded = ["pre_gate"]`) and emit it at `warning` through the structured logger and, where available, an audit-log entry. Do not raise.

---

## 5. Verified sub-audits

### 5.1 Identity and provenance semantics (§3.6 contract)

- Same observation from two tools → **one** identity, provenance list grows (`_merge_provenance`). `source_tool`/`action_id` excluded by design (`agent/observation_index.py:90-92`).
- Distinct payload on one endpoint → **distinct** identities (`payload_digest`, `parameter`, `method` in `canonical()`).
- `target` participates in identity, so the same finding on two hosts never merges.
- Test coverage: `tests/test_observation_index.py` — **Passed**.

### 5.2 Append-only guarantees

| Store | Mechanism | Evidence |
|---|---|---|
| Fix gate | SQLite triggers raise `ABORT` on `UPDATE`/`DELETE` | `runtime/fix_gate_store.py:504-524` |
| Fix gate (Postgres) | same intent, two-backend parity | `:26-29` |
| Closeout | `ON CONFLICT (engagement_id, run_key) DO NOTHING` — retry updates the same row | `runtime/closeout_store.py:222, 360` |

### 5.3 Evidence-ledger limitation (confirmed as briefed, corrected wording)

No append-only evidence *ledger* and no HSM/keystore. `hmac` appears in
`orchestrator_pkg/planning/hypothesis_planning_bridge.py` and
`tools/web_scanner_checks/_helpers.py` only — neither is a tamper-evident chain.
`grep` for `evidence_chain|chain_hash|prev_hash|merkle` in non-test source → **0 hits**.
A deleted evidence row is therefore undetectable. Recorded as **UNSUPPORTED**, not a defect
to fix in Phase 11.

### 5.4 Metrics and attribution (corrected — see C9/C10)

| Metric | Status | Evidence |
|---|---|---|
| Provider / model attribution | **Available** | `metrics/assessment_metrics.py:82-95` `_DECISIONS_SQL` groups by `COALESCE(llm_provider,'unknown')`, `COALESCE(llm_model,'unknown')`; population at `agent/react_agent.py:1474`; persistence `database/repositories/agent_decision_repository.py:48,77,94` |
| Per-pass metrics | **Unavailable** (column exists, never written) | `database/migrations/053_pass_and_model_attribution.sql` defines `assessment_pass_id`; `grep -rn "assessment_pass_id=" ` non-test → **0 call sites** |
| Duplicate finding rate | **Unavailable** | `metrics/assessment_metrics.py:74-75` — the unique key merges duplicates at write, so merged attempts are not countable |
| Per-finding token cost | **Unavailable** | `:79-80` — the ledger is engagement-scoped; no row links a token to a finding |

**Documentation defect:** `DEFERRED_METRICS` at `:73-80` still asserts
`per_pass_metrics: no assessment-pass identity exists`. Migration 053 contradicts it. Correct
the note in 11.2 (documentation-only) to say the identity *exists but is never populated*, and
that `_DECISIONS_SQL` groups by `phase`.

### 5.5 Unsupported policy fields — exact verified set

From `runtime/engagement_policy.py:1573-1741`:

| Field | Status | Note (abridged) |
|---|---|---|
| `targets.*` (domains, IP ranges, exclusions, ports) | `enforced` | via `tools/scope_validator.authorize_target` / `check_target` |
| `redirects` / scope-following | `partial` | `tools/web_scanner._validate_redirect_chain` |
| `rate_limits.requests_per_second` | `partial` | `runtime/rate_limiter.apply_policy_clamp` — one slot per dispatch / per AEE script, **not per outbound request inside a script** |
| `rate_limits.max_requests_per_engagement` | `unsupported` | "no runtime seam counts requests per engagement" |
| `data_handling.external_transmission_allowed` | `partial` | `detection/cve.enrich_findings` only; model-provider calls are not routed through it |
| `data_handling.prohibited_data_classes` | `unsupported` | "request and response bodies are not intercepted for classification" |
| `data_handling.storage_allowed` | `unsupported` | `false` rejected at load |
| `data_handling.reporting_allowed` | `unsupported` | `false` rejected at load |
| `data_handling.redaction_required` | `unsupported` | `true` rejected at load |
| `evidence_retention` | `enforced` | `tasks/maintenance.py`; a failed audit record keeps the evidence |

These are **correctly reported**, not silently claimed. They stay explicitly unsupported.

### 5.6 CVE verification contracts — confirmed absent

`detection/cve.py:793-805` `cve_verification_allowed(finding, cve_id)`: a CVE finding can only
be verified by reproduced evidence **explicitly associated with that CVE** from a **catalogued
contract**. No CVE-specific contract exists in the catalogue. CVE findings therefore stop at
`PENDING`. This is correct behaviour and must not be papered over.

### 5.7 Benchmark corpus

| Claim | Verified |
|---|---|
| Fixture manifests | **1** — `test_fixtures/simple-web-app/manifest.json` |
| Other fixtures present but manifest-less | `test_fixtures/{ai-chatbot, auth-bypass, html-forms, tool_error_outputs, xss-playground}` + 8 scan JSON fixtures (`xss_scan.json`, `sqli_scan.json`, `ssrf_scan.json`, `port_scan.json`, `rce_scan.json`, `tech_detect.json`, `weak_tls_scan.json`, `mixed_severity.json`, `empty_scan.json`, `ai_surface_sample.json`) |
| Test modules | **526** (`ls tests/test_*.py \| wc -l`) |

Controlled-target E2E (11.4) has exactly one manifest-driven target today.

### 5.8 Deliberate absences (must stay absent)

| Item | Evidence |
|---|---|
| `hunt` command | `grep -rn '"hunt"' cli/` → 0 matches. Scan covers it. |
| Merged Python/TS registries | Two generators (`generate_tool_defs.py`, `generate_argus_tools_ts.py`) with a parity validator (`validate_tool_alignment.py`) — deliberately separate artifacts |
| Composite coverage score | Refused in 4 places: `security_coverage/aggregation.py:222`, `agentic_failure_modes.py:12`, `reporting.py:135`, `reporting.py:311` |
| Browser-proof / negative-scan evidence producers | `grep -rn "browser_proof\|negative_scan"` non-test → 0 hits. No producer exists. |

---

## 6. Security failure scenarios

Each scenario is mapped to the seam that must hold and is marked
**Held** (verified) / **Unheld** (gap) / **Blocked-by-infra** (cannot verify here).
Scenarios marked *Held* were verified by the passing test named, not by reading alone.

| # | Scenario | Expected failure shape | Seam | Status | Evidence |
|---|---|---|---|---|---|
| S1 | Expired authorization mid-run | Run refuses; scope is re-checked at dispatch, not cached at plan time | `tools/scope_validator.authorize_target`, `runtime/engagement_policy.check_target` | **Held** | `ENFORCEMENT["targets.authorized_domains"].status = "enforced"` (`runtime/engagement_policy.py:1573-1578`); `tests/test_pre_gate.py`, `tests/test_engagement_closeout.py` — Passed |
| S2 | Out-of-scope redirect / DNS rebinding | Redirect refused before follow; every hop re-validated | `tools/web_scanner._validate_redirect_chain`; AEE broker | **Held (partial by design)** | Policy declares `redirects` = `partial` (`:1619-1620`) and names the seam. Not upgraded to `enforced` — honest. |
| S3 | Secret in tool args reaches logs | Secret appears in the subprocess argv (required) but never in any log/persist field | `utils/logging_utils.redact_tool_arguments` at 11 sites (§3.4) | **Held on the tool-runner path; Unheld on two paths** | Probe in §4 P-G: `agent_decisions.arguments` (`react_agent.py:1469`) and continuity payloads (`continuity_repository.py:209`) use the weakest redactor → CLI-flag, URL-userinfo and Bearer shapes survive. **Gap P-G.** |
| S4 | Corrupted snapshot at recovery | Snapshot not trusted; journal replay used; `snapshot_verified=False` reported | `continuity_session.py:283-292` | **Held in code; test gap** | The fallback exists and is commented; no test drives a *corrupted* snapshot through `recover()`. Add in 11.3. |
| S5 | Invalidation inspection fails | No memory context at all; problem recorded; no unfiltered fallback | `continuity_session.py:389-402` | **Held** | `require_filtered=True` at `:387`; `tests/test_memory_invalidation.py` — Passed |
| S6 | Duplicate observations with **distinct** payloads | Two identities, two rows — must not collapse | `ObservationIdentity.canonical()` includes `payload_digest`/`parameter`/`method` | **Held** | `agent/observation_index.py:96-102`; `tests/test_observation_index.py` — Passed |
| S7 | Same observation from two tools / two passes | One identity, provenance grows, `merged=True` | `_merge_provenance` | **Held (write side)** | `agent/observation_index.py:315-320`; Passed. Scope limit: this holds *within* one process and for any process that **reads** the index. No production code reads it (§4 P-C, guarantee G1), and the emission gate is process-local (`scan.py:283-318`, G2), so a restarted worker re-emits — a duplicate the durable record knows about and nobody consults. |
| S8 | Replayed fix-gate observation counted as fixed | Replay distinguished from a fresh attempt; only a fresh verified pass closes | `runtime/fix_gate_store.py:4`, append-only triggers `:504-524` | **Held** | `tests/test_fix_gate.py` — Passed |
| S9 | Missing binary / tool not installed | Tool reports unavailable with a reason; never dispatched | `mcp_server.py:462-532, 584-587`; `tool-registry.ts:141`; blocks at `workflow-runner.ts:1557`, `resume.ts:242` | **Held** | `tool-registry.test.ts:434-550` (CI); `TOOL_AVAILABILITY` audit entry |
| S10 | Interrupted execution / crash mid-run | Journal keeps the accepted event; index is rebuildable; workspace survives until closeout | `continuity_session.py:669-671` comment; `tasks/base.py:383-390` | **Held** | `tests/test_egress_crash_recovery.py` — Passed |
| S11 | Failed closeout then retry | Same row updated, `partial` visible, task result unchanged | `closeout_store.py:222,360`; `closeout.py:28,40` | **Held** | `tests/test_engagement_closeout.py` — Passed. No test drives *closeout step failure → retry → complete*; add in 11.3. |
| S12 | Skill prompt-injection via a poisoned skill file | Sanitizer strips/refuses before the skill reaches the model | `Argus-Tui/.../argus/skills/sanitize.ts` + `validator.ts` | **Held (CI)** | TypeScript unit suite green on `e8e8d967`; **not executed locally** (no `node_modules` in this worktree). |
| S13 | Pre-gate degradation hides duplicate context | Degradation must be recorded, not debug-logged | `orchestrator_pkg/orchestrator.py:969-972` | **Unheld** | `logger.debug` only. **Gap P-I.** |
| S14 | `TARGET_ONLY` requested where confinement is unavailable | Refuse the run; never run unconfined under a `TARGET_ONLY` label | `aee/backend.py:397-406`; `aee/contracts.py:207-216` | **Held** | Refusal returns `refused=True` + error text; no shipped profile claims `TARGET_ONLY` |
| S15 | `TARGET_ONLY` enforcement bypass from a confined child | Direct socket, DNS, raw socket, `io_uring`, x32 path all denied; broker channels still work | `aee/target_egress.py:744-870` | **Held on macOS (executed); Blocked-by-infra on Linux (CI)** | `tests/test_target_egress.py::test_confined_child_cannot_bypass_the_broker` — **Passed locally** with real `sandbox_exec`; Linux seccomp probes `5 skipped` locally, `Linux seccomp confinement` CI `SUCCESS` |
| S16 | Deleted evidence row | Undetectable today | — | **Unsupported** | No chain/HMAC ledger (§5.3) |
| S17 | Memory retriever surfaces an invalidated entry | Invalidated entry cannot reach the prompt via either window | `react_agent.py:1343-1357` | **Dormant (unheld if enabled)** | 0 production constructors (§4 P-B). No regression test exists. |

---

## 7. Integration dependency matrix and collision risk

### 7.1 State and hot files

| Phase 11 workstream | Depends on | State | Hot/shared files (coordinate) |
|---|---|---|---|
| Audit docs (11.0) | current master | **Done now** | none — new files only |
| Cross-component integration tests (11.1) | existing services, SQLite fixtures | **Ready now** | `tests/grouping.py`, `docs/testing/test-inventory.md` (regenerate; shared) |
| Memory consumption hardening (11.2) | #64 Phase 3 | Mostly done — **P-A, P-B** | `continuity_session.py`, `react_agent.py`, `runtime/memory.py`, `cli/cmd/memory_gc.py` |
| Redaction unification (11.2) | #64 Phase 6 | Done at boundaries — **P-G** | `utils/logging_utils.py`, `tracing/__init__.py`, `agent/auth_sessions.py`, `runtime/execution_engine.py` |
| Dedup / pre-gate completion (11.2) | #64 Phase 7/10 | Write side done — **P-C, P-I** | `agent/observation_index.py`, `runtime/pre_gate.py`, `orchestrator_pkg/scan.py`, `orchestrator_pkg/orchestrator.py` |
| Threat wiring (11.2) | #64 Phase 2 | Built, unwired — **P-D** | `detection/mapping.py`, `cli/cmd/report.py` |
| Coverage decision (11.2) | #64 Phase 9 | **Decision required — P-E** | `security_coverage/planner.py`, docs only |
| Registry parity (11.2) | #64 Phase 8 + #65/#66 | Availability PASS — **P-F** | ⚠️ `scripts/generate_argus_tools_ts.py`, `argus-tools.generated.ts`, `argus-tools.specs.generated.ts`, `_generated_tools.py`, `tool-definitions.yaml`, `docs/llms.txt` — **all also touched by Zword PR #67** |
| Metrics doc correction (11.2) | #64 Phase 5 | **Stale text — C10** | `metrics/assessment_metrics.py` |
| Source-map / skill validation (11.1) | PR #65 (landed) | Validate now | `source_map/`, `agent_prompts.py` ⚠️ Zword overlap, TS `skills/` |
| Egress / timeline validation (11.1, 11.4) | PR #66 (landed) | Validate now; macOS executable, Linux CI-only | `aee/*`, `mcp_server.py` ⚠️, `agent/execution_timeline.py` |
| Zword validation (11.5) | PR #67 merged | **READY — PR #67 green** (16 `SUCCESS` / 2 `SKIPPED` / 0 failed, `mergeState CLEAN`); gated only on Phase 11's validation work | 14 of the 37 files in PR #67 (§7.2) |
| Controlled-target E2E (11.4) | fixtures | Partial — 1 manifest of 526 modules | `test_fixtures/`, `live-testing/` |

### 7.2 Exact file overlap with PR #67 (recomputed against all 37 files)

> **Correction to the merged revision.** The earlier list named only 8 overlapping files and
> omitted three that PR #67 already touched at the time (`tool-definitions.yaml`,
> `argus-tools.generated.ts`, `argus-tools.specs.generated.ts`). It was incomplete. The table
> below is derived mechanically from `git diff --name-only` intersected with Phase 11's
> hot-file set, at PR #67 head `9444d18e`.

Command used:

```bash
git diff --name-only origin/master...origin/feat/zword-rea-integration   # 37 files
comm -12 <(sort -u phase11_hot_files.txt) <(sort -u pr67_files.txt)
```

**14 files conflict.** Grouped by what breaks if Phase 11 edits them while PR #67 is open:

| # | File | Why it collides | Blocker for |
|---|---|---|---|
| 1 | `argus-workers/_generated_tools.py` | generated registry output; two registry states cannot merge semantically | **P-F**, any regeneration |
| 2 | `argus-workers/agent/agent_prompts.py` | PR #67 edits the skills-guidance lines | skills guidance work |
| 3 | `argus-workers/scripts/generate_tool_defs.py` | the Python registry **generator** | **P-F**, any regeneration |
| 4 | `argus-workers/tests/test_tool_definitions.py` | asserts registry contract shape | registry tests |
| 5 | `argus-workers/tool_core/parser/dispatcher.py` | dispatch table PR #67 extends | any dispatcher work |
| 6 | `argus-workers/tools/tool_utils.py` | PR #67 edits the shared contract helper | any `tool_utils` work |
| 7 | `docs/llms.txt` | generated doc from the registry | any regeneration |
| 8 | `docs/testing/test-inventory.md` | generated test inventory; 11.1 must regenerate it | **11.1 registration** |
| 9 | `Argus-Tui/.../tool/argus-tools.ts` | **declares the `RegistryToolSpec` contract — the P-F field itself** | **P-F** |
| 10 | `Argus-Tui/.../tool/argus-tools.generated.ts` | generated TS wrappers | **P-F**, any regeneration |
| 11 | `Argus-Tui/.../tool/argus-tools.specs.generated.ts` | generated TS specs carrying `headsUp` | **P-F**, any regeneration |
| 12 | `Argus-Tui/.../argus/workflows/tool-definitions.yaml` | the TS registry input | **P-F** |
| 13 | `Argus-Tui/.../argus/shared/capabilities.ts` | capability/availability surface | tool-availability work |
| 14 | `Argus-Tui/.../argus/commands/doctor.ts` | doctor expectations over the registry | registry/doctor validation (11.5) |

**The other 23 files** are Zword-only or orthogonal, and Phase 11 has no edit planned in any of
them: `.env.example`, `README.md`, `docs/ZWORD_INTEGRATION.md`, `tests/test_zword_{backend,
parser,resolution}.py`, `tool_core/parser/parsers/zword.py`, `tools/scripts/zword_shim.py`,
`tools/zword_backend.py`, the 9 `tools/definitions/zword_*.yaml`, and 5 TUI test files
(`test/argus/{unit/tool/argus-tools, regression/edge-cases, unit/commands/doctor,
integration/doctor-flow, e2e/targets}.test.ts`).

### 7.2b Why the three newly-surfaced files matter

| File | Effect on Phase 11 |
|---|---|
| `argus-tools.ts` | P-F's premise was "the contract exists as `RegistryToolSpec.headsUp` but has no consumer". PR #67 now edits that exact file. **P-F cannot be implemented against a moving contract** — the wait is now on the *contract file*, not merely on the generated outputs. |
| `argus-tools.test.ts` | the TS behaviour tests for the registry wrapper. Any Phase 11 change to `headsUp` consumption needs these to assert it; editing them while PR #67 is open guarantees a rebase conflict. |
| `edge-cases.test.ts` | contains the case that produced the `unit (linux)` flake, and `9444d18e` changed exactly that case. Phase 11 must not touch it — and must not "fix" the flake by editing this file. |

`argus-workers/scripts/generate_argus_tools_ts.py` is still **not** in PR #67 — only its
generated outputs are. Editing the generator is harmless; **running** it is not, because it
would rewrite artifacts PR #67 also rewrites.

### 7.3 Safe in parallel with Zword reconciliation

| Work | Why safe |
|---|---|
| This audit + both docs | new files only |
| 11.1 **test authoring** in new test files | no source edits; `tests/grouping.py` is not in PR #67 |
| 11.1 **registration** — `tests/grouping.py` + `docs/testing/test-inventory.md` | ⚠️ **Not actually parallel-safe, measured.** See §7.3b. Registration works, but it necessarily regenerates `docs/testing/test-inventory.md`, which is one of PR #67's 37 files |
| P-B regression test (flag on → invalidated entry must not surface) | test-only, `tests/` |
| P-C reader: give `entries()` one consumer in `runtime/pre_gate.py` | `runtime/pre_gate.py` is **not** in PR #67 |
| P-D: `cli/cmd/report.py` threat section | not in PR #67 |
| P-G: unify redactors in `utils/logging_utils.py`, `auth_sessions.py`, `execution_engine.py`, `continuity_repository.py` | none in PR #67 |
| P-I: record pre-gate degradation in `orchestrator_pkg/orchestrator.py` | not in PR #67 |
| P-A: `--verify` on `cli/cmd/memory_gc.py` | not in PR #67 |
| P-E: documentation-only decision | docs |
| P-H: cross-format + SARIF conformance tests | test-only |
| C10: correct `metrics/assessment_metrics.py` `DEFERRED_METRICS` | not in PR #67 |

### 7.3b Measured caveat — registration collides even though authoring does not

This was discovered empirically while delivering 11.1.2 (draft PR #69), not by reasoning, and
it corrects the convenient claim that "new test files are always safe".

| Step | Parallel-safe? | Evidence |
|---|---|---|
| Authoring a new test module | **Yes** | PR #69's test ran on its own; no existing file changed |
| Registering it in `tests/grouping.py` | **Yes** | `tests/grouping.py` is not in PR #67 |
| Keeping `tests/test_test_tooling.py` green afterwards | **No** | It failed with `docs/testing/test-inventory.md is stale: run python scripts/test_inventory.py --write-doc` |

`tests/test_test_tooling.py::test_published_inventory_is_current` recomputes
`test_inventory.render()` and compares it to the committed document, so **any** new module in
`tests/` makes that document stale. Regenerating it is mandatory, and
`docs/testing/test-inventory.md` is one of PR #67's 37 files.

**Resolution used on PR #69:** regenerate with the official writer
(`python scripts/test_inventory.py --write-doc`). The diff is mechanical counts only
(556 → 557 modules; `agent` 58 → 59; `+4 / −4` lines). Generated files merge by re-running the
generator, so the correct rule is not "never regenerate" but:

> Registering a test in 11.1 **must** regenerate `docs/testing/test-inventory.md`. That
> guarantees a conflict with PR #67's copy, which is resolved by re-running the generator after
> PR #67 merges. Whichever branch regenerates last wins, and the result is deterministic — so
> this is a **scheduling** constraint, not a correctness one. Do not hand-edit the document.

Consequence for the plan: 11.1 tests can be **written** in parallel and **reviewed** in parallel,
but each 11.1 PR that registers a module should expect one generated-file conflict on
`docs/testing/test-inventory.md` and resolve it by regeneration — not by rebasing away its own
test module.

### 7.4 Must wait

Everything below is blocked by one of the **14 overlapping files** in §7.2.

| Work | Blocking reason |
|---|---|
| **P-F** — TS `headsUp` consumption in generated descriptions | Now blocked on **four** files, not two: the contract file `argus-tools.ts` (which PR #67 edits), both generated outputs (`argus-tools.generated.ts`, `argus-tools.specs.generated.ts`) **and** the registry input `tool-definitions.yaml`. The generator itself (`scripts/generate_argus_tools_ts.py`) is still absent from PR #67, so editing it is harmless — **running** it is not. `argus-tools.test.ts` is also taken, so the test that must assert the new consumption cannot be written in parallel either. |
| Any registry regeneration (`generate_tool_defs.py`, `generate_argus_tools_ts.py`, `generate_llms_txt.py`) | rewrites `_generated_tools.py`, `docs/llms.txt` and both TS artifacts, all of which PR #67 rewrites |
| `dispatcher.py` / `tool_utils.py` edits | direct textual conflict |
| `agent_prompts.py` skills-guidance edits | PR #67 edits the same lines |
| `docs/testing/test-inventory.md` regeneration | PR #67 regenerates it. 11.1 cannot avoid regenerating it (§7.3b) — expect one deterministic conflict per 11.1 registration PR and resolve by re-running the generator after PR #67 merges |
| `tests/test_tool_definitions.py` changes | PR #67 edits the registry contract assertions |
| `capabilities.ts` / `doctor.ts` availability or doctor-expectation changes | PR #67 edits both |
| `edge-cases.test.ts`, `argus-tools.test.ts` and the other 3 TUI test files | occupied by PR #67; a Phase 11 edit guarantees a rebase conflict |
| `mcp_server.py` handler changes | ⚠️ high traffic (PR #66 added ~154 lines); not a PR #67 conflict but a rebase risk — wait unless required |
| Zword validation (11.5) | now gated only on Phase 11's own validation work, **not** on PR #67's state (green since `9444d18e`) |

**Net effect of this refresh:** the parallel-safe set (§7.3) is unchanged — all twelve items are
still outside the 14-file overlap. The wait-list grew by five files. Nothing that was previously
allowed has become blocked except **P-F**, whose blocker is now clearly the contract file itself.

---

## 8. Test execution record

Environment: macOS (darwin), Python 3.13.13, `pytest 9.2.0`, isolated venv
(`/Users/mac/Documents/Argus-/argus-workers/venv`), run inside the Phase 11 worktree.
Runner: `-p no:randomly` for a deterministic record.

### 8.1 Passed

| Suite | Result |
|---|---|
| `test_memory_context_gating.py`, `test_memory_invalidation.py`, `test_memory_cold_reader.py` | **104 passed** |
| `test_secret_redaction.py`, `test_fix_gate.py`, `test_engagement_closeout.py`, `test_pre_gate.py`, `test_target_egress.py`, `test_target_egress_journal.py`, `test_egress_crash_recovery.py` | **195 passed** |
| `test_execution_timeline.py`, `test_source_map_extraction.py`, `test_source_map_methodology.py`, `test_threat_observation_mapping.py`, `test_security_coverage_security.py`, `test_memory_retention.py` | **94 passed** |
| Combined boundary sweep (19 modules incl. all above + `test_observation_index.py`, `test_target_egress_revalidation.py`, `test_tool_definitions.py`) | **482 passed** |
| `test_test_grouping.py`, `test_tool_definitions.py` | **86 passed** |
| `test_target_egress.py::test_confined_child_cannot_bypass_the_broker` (real `sandbox_exec`) | **1 passed** |

### 8.2 Failed

None.

### 8.3 Skipped (not counted as passes)

| Test | Reason | Count |
|---|---|---|
| `tests/test_target_egress_linux.py` | "Linux seccomp confinement is exercised only on Linux" (+ x32 ABI bit) | **5 skipped** |

### 8.4 Registry / drift checks — all **Passed**

| Check | Result |
|---|---|
| `scripts/generate_tool_defs.py --check` | `[PASS] _generated_tools.py is consistent with YAML definitions` |
| `scripts/generate_llms_txt.py --check` | `docs/llms.txt is up to date` |
| `scripts/generate_argus_tools_ts.py --check` | `[PASS] argus-tools.generated.ts`, `[PASS] argus-tools.specs.generated.ts` |
| `scripts/validate_tool_alignment.py --check` | `Tool alignment validation PASSED — all overlapping fields are consistent` |

No generated file was hand-edited. All four are green **before** any Stage 11.0 work, which is
the precondition for trusting any later regeneration.

### 8.5 Local-mode SQLite smoke — **Passed**

| Command | Result |
|---|---|
| `python -m cli.main list --local` | `No engagements found.` exit 0 — SQLite backend reachable, no Docker/Postgres |
| `python -m cli.main memory-gc ENG-NONEXISTENT --local` | Renders plan: `Backend: sqlite`, `Journal: no events yet`, `Memory: covers through sequence 0`, `Snapshot: none`, zeroed inspection counters — read-only, no mutation |
| `python -m cli.main memory-gc ENG-NONEXISTENT --local --apply` | `error: --apply is destructive and requires --confirm.` **exit 2** — fail-closed confirmed |
| `python -m cli.main timeline --help` | `argus timeline [-h] [--json] [--markdown] [--output] [--local] [--db] engagement_id` |

### 8.6 Not executed (with reason)

| Item | Reason |
|---|---|
| `ruff` lint | not installed in the available venv (`No module named ruff`). Lint is **green in CI** at `e8e8d967`. |
| TypeScript `typecheck` / vitest / bun test | no `node_modules` in this worktree; not installed to avoid mutating a shared worktree. **Green in CI** at `e8e8d967`. |
| Full 526-module Python suite | out of scope for a read-only audit; the full suite is green in CI at the audited SHA. |
| `make test-<group>` | superseded by the targeted selections above (same modules, explicit list, deterministic order). |

### 8.7 Blocked-by-infra

| Item | Reason |
|---|---|
| Linux seccomp / `io_uring` / x32 kernel probes | require Linux; macOS host. Covered by `.github/workflows/egress-linux.yml` → `SUCCESS` at `e8e8d967`. **Not** a local pass. |
| PostgreSQL-backed checks (`PostgresIndex`, `PostgresObservationIndex`) | no Postgres on this host; CI `Python Workers (graph repository, PostgreSQL)` → `SUCCESS` at `e8e8d967`. |
| Full autonomy Gate A/B run | requires a live model and a target; not part of Stage 11.0 and historically ends `PARTIAL` under `ARGUS_ALLOW_UNSCOPED` / `ARGUS_AUTO_APPROVE`. Not claimed. |

---

## 9. Blocked and unsupported register

### 9.1 BLOCKED

| Item | Why | Release condition |
|---|---|---|
| Zword validation (11.5) | PR #67 is green (head `9444d18e`, 16 `SUCCESS` / 2 `SKIPPED` / 0 failed, `CLEAN`) but is **not merged**, and 14 of its 37 files are Phase 11 hot files (§7.2) | PR #67 merges. Then rebase this branch, re-run the four `--check` generators, and re-audit generated registries, doctor expectations and parser dispatch. **No rebase of PR #67 is required or authorised.** |
| Local Linux egress validation | macOS host | Stays CI-only. Not a gap — `egress-linux-confinement` is green. |
| Zword worktree integrity | `.worktrees/zword-rea-integration` sits at head `9444d18e` and is clean; the owner works from it | Owner manages it. **Not touched by Phase 11.** Nothing in this audit reads from it. |

### 9.2 UNSUPPORTED (must stay explicitly reported, never faked)

1. **AEE `TARGET_ONLY` on the restricted-subprocess backend** — refused via `aee/backend.py:397-406`. Confinement exists on macOS (`sandbox_exec`) and Linux (seccomp); no *shipped profile* claims `TARGET_ONLY` (`aee/contracts.py:207-216`, `aee/profiles.py:24`).
2. **CVE-specific verification contracts** — none exist. CVE findings correctly stop at `PENDING` (`detection/cve.py:793-805`).
3. **Policy fields** — `rate_limits.max_requests_per_engagement`, `data_handling.prohibited_data_classes`, `storage_allowed`, `reporting_allowed`, `redaction_required` (§5.5).
4. **Browser-proof and negative-scan evidence persistence** — no producer.
5. **Composite coverage score** — refused by design in four places.
6. **Evidence append-only ledger / HSM keystore** — HMAC present, no chain; directory scan only; deletion undetectable (§5.3).
7. **Per-pass metrics** — `assessment_pass_id` column exists but has 0 writers (§5.4).
8. **Duplicate finding rate** — merged at write, not countable (§5.4).
9. **Per-finding token cost** — ledger is engagement-scoped.
10. **Benchmark corpus** — 1 manifest of 526 test modules.
11. **`hunt` command** — deliberately absent; scan covers it.
12. **Merged Python/TS registries** — prohibited; parity is validated instead.
13. **Full autonomy proof** — Gate A historically ends `PARTIAL` under the two escape hatches. Not claimed complete without a run that avoids both.

### 9.3 Known external risk — measured on a docs-only change

The TUI `unit (linux)` stall is documented at `docs/testing/tui-unit-ci-termination.md`. It is
**not** present on master at `e8e8d967` (`unit (linux)` and `unit results (linux)` are
`SUCCESS`) but **is** failing on PR #67's own head.

**Decisive attribution test (this stage).** PR #68 contains **only two Markdown files** — no
TypeScript, no Python, no generated artifact. Its `unit (linux)` job still failed:

| Measurement | Value |
|---|---|
| Run / job | `48301837571` / `148296265656`, head `d0ed8039` (docs-only) |
| Suite totals | 2,180 tests run, 2,119 passed, 60 skipped, **1 failed** |
| Failing test | `test/argus/regression/edge-cases.test.ts:367` — “enters degraded mode after the maximum failed restart attempts” |
| Reported duration | **116.53 s** against a **10 s** budget — a ~106 s late timeout, i.e. the file's documented "mode 2 delayed timeout" |
| Re-run of the **identical SHA** | **green** (`mergeState: CLEAN`, 0 failures) |

That single comparison settles the question the briefing left open: **a docs-only tree cannot
cause a 116-second test stall, and an unchanged SHA passed on re-dispatch.** This is
environment, not PR content.

**The earlier Linux unit failure is therefore recorded as an intermittent same-SHA runner
stall that passed on re-run — not as a code defect, and not as a Zword defect.**

**Corroborated by PR #67's own fix.** PR #67's head commit is
`9444d18e test(tui): keep the degraded-mode restart case off the recovery timer` — and the
case that stalled is precisely `edge-cases.test.ts:367` "enters degraded mode after the
maximum failed restart attempts", whose failure mode is the 60 s recovery cooldown rescheduling
itself past the test's 10 s budget. The owner fixed it from the **test** side. PR #67 is now
green (16 `SUCCESS` / 2 `SKIPPED` / 0 failed), which independently confirms that the red
checks were the stall and not Zword content.

**Consequence for the Zword gate (11.5):** "checks green on its head" is necessary, and PR #67
now satisfies it. A red `unit (linux)` alone must still not be read as a defect in any PR: use
the repository's own triage runbook (`docs/testing/tui-unit-ci-termination.md`) — open
annotations, search the log for `(fail)` and `shutdown signal`, and re-dispatch the same SHA. A
real failure names a specific test; this flake names a terminal-spawning or degraded-mode case.

**No timeout inflation was applied and no workflow file was changed** — not in PR #68, not in
PR #69, and not here. The stall was resolved in the flaky test's own file by its owner. Evidence
only.

| Observation | Value |
|---|---|
| Intermittent failure | `unit (linux)` / `unit results (linux)`, same-SHA |
| Failure | `edge-cases.test.ts:367`, reported 116.53 s against a 10 s budget |
| Reproduction | hit a **docs-only** PR (#68) that contains no executable code |
| Re-run | **passed** on the identical SHA (`d0ed8039`) |
| Resolution | `9444d18e` on PR #67, test-side, by the owner |
| Timeouts / workflow config changed | **none** |

---

## 10. Limitations of this audit

1. **Static plus targeted dynamic.** Claims are source reads plus 482 executed tests. No
   end-to-end agent run against a live target was performed; no LLM was invoked.
2. **macOS host.** Linux kernel confinement, Postgres backends and the TS suites were verified
   through CI status at the audited SHA, not locally. Those are recorded as
   *Blocked-by-infra* / *CI-verified*, never as local passes.
3. **Registry population census is a snapshot.** 16/76 `heads_up`, 0/76 for the other five
   fields, counted at `e8e8d967`. PR #67 changes the registry.
4. **The PR #67 snapshot is volatile and moved twice during this stage.** §0.4 records the
   current state (`9444d18e`, 37 files) and preserves the superseded one. §7.2 is recomputed
   against all 37 files but must be recomputed again if PR #67 advances before it merges. Every
   PR #67 figure in this document is a point-in-time measurement, not a standing fact.
5. **No production code was modified**, so §4's recommendations are unvalidated proposals. In
   particular the P-B/P-C/P-G fixes have not been prototyped.
6. **P-G's probe covers five shapes**, not every credential form. It is sufficient to prove
   divergence, not to certify any single redactor as complete.
7. **`assessment_pass_id` has zero writers** at `e8e8d967`; a future caller would change §5.4.

---

## 11. Stage 11.0 exit status

| Exit criterion | Status |
|---|---|
| Branch + worktree from recorded `origin/master` SHA | **Met** — `feat/phase-11-integration-hardening` at `e8e8d967`; this refresh branch at `6080c2a6` |
| Both docs merged-ready, zero production-code diff | **Met** — `docs/` only |
| CI at starting SHA verified and recorded | **Met** — §0.3, three workflows `SUCCESS` |
| Focused tests run, reported by category | **Met** — §8 |
| PR #67 snapshot refreshed and overlap matrix recomputed | **Met** — §0.4, §7.2, §7.4 (refresh at base `6080c2a6`) |
| Report: parallel-safe vs must-wait | **Met** — §7.3 / §7.4 |
| No commits to master, no other worktree modified, no history rewritten | **Met** |
