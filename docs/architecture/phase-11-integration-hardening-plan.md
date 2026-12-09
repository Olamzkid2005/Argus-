# Phase 11 — Integration and Hardening Plan

> **Status:** Stage 11.0 deliverable (forward plan). **Nothing in this plan is started.**
> Stages 11.1–11.5 are gated on review of
> [`docs/audits/phase-11-integration-readiness.md`](../audits/phase-11-integration-readiness.md).
>
> **Plan date:** 2026-12-09 (refreshed `2026-12-09` from base `6080c2a6`)
> **Baseline:** `master` = `6080c2a6423a76bccfa2704616a6ae2c8ab76450` (audit worked from `e8e8d967`)
> **Branch:** `feat/phase-11-integration-hardening` (merged as PR #68)
> **Evidence:** every gap, path and line below is cited in the audit document. Where this
> plan and the audit disagree, the audit wins.

---

## 1. Baseline and preconditions

| Field | Value |
|---|---|
| Audited SHA | `e8e8d967f41e14c19e7f0afa1386347dbad389d4` |
| Refresh base | `6080c2a6423a76bccfa2704616a6ae2c8ab76450` (PR #68 merge, docs-only) |
| PR #67 snapshot | head `9444d18e`, 37 files, 16 `SUCCESS` / 2 `SKIPPED` / 0 failed, `CLEAN`, 9 ahead / 5 behind |
| CI at that SHA | `Python Workers (full suite)`, `egress-linux-confinement`, `lint` — all `SUCCESS` |
| Registry drift checks | all four `--check` generators **Passed** before any work |
| Inherited from PR #64 | Phases 1–10 completion, `runtime/fix_gate.py`, `runtime/closeout.py`, `agent/observation_index.py`, redaction at boundaries, context reserve |
| Inherited from PR #65 | `source_map/` package + tool, TS skill library/discovery/loader/sanitizer |
| Inherited from PR #66 | `aee/target_egress.py`, `agent/execution_timeline.py`, `cli/cmd/timeline.py`, `.github/workflows/egress-linux.yml` |
| Inherited diff `78d4c1dc..e8e8d967` | 82 files (46 `argus-workers/`, 31 `Argus-Tui/`, 4 `docs/`, 1 `.github/`) |

**Preconditions for starting 11.1**

1. This audit and this plan are reviewed and accepted.
2. All four `--check` generators are green on the base commit of the 11.1 branch.
3. PR #67's state is re-read (`gh pr view 67`) before touching any file in §5.2. It is green as of the refresh but **unmerged**, which is still a blocker for §5.2.

---

## 2. Confirmed interfaces — what 11.1+ may rely on

These are verified seams. New work **uses** them and does not re-implement them.

| Interface | Contract it guarantees | Cite |
|---|---|---|
| `RecoveryOutcome.usable_memory` / `.memory_context` | Only filtered memory reaches model context; failure yields no context | `agent/continuity_session.py:373-388, 394-402` |
| `compactor.verify_snapshot()` | Untrusted snapshot never projects; journal replay instead | `agent/continuity_compactor.py:1227`; `continuity_session.py:283-292` |
| `ObservationIndex.record()` / `.entries()` | Transactional identity upsert + provenance merge + reader | `agent/observation_index.py:277-320, 331, 462, 508` |
| `run_pre_gate()` | Planning guidance only; cannot authorize, widen or delete | `runtime/pre_gate.py:1063`; `orchestrator_pkg/orchestrator.py:950-962` |
| `AdaptiveWorkflowPlanner.apply_duplicate_decisions()` | Sole planner-mutation entry point for dedup annotation | `orchestrator_pkg/orchestrator.py:959-962` |
| `runtime/fix_gate.py` + `fix_gate_store` | Append-only; replay distinguished from a fresh attempt; DB-level `ABORT` on `UPDATE`/`DELETE` | `fix_gate_store.py:504-524` |
| `runtime/closeout.py` + `closeout_store` | Idempotent per `run_key`; `partial` visible; task result unaffected | `closeout_store.py:222,360`; `tasks/base.py:99-100, 383-390` |
| `get_tools` availability fields | `available`/`disabled`/`disabled_reason`/`pipeline_step`; TS blocks selection **and** dispatch | `mcp_server.py:462-532, 584-587`; `tool-registry.ts:141` |
| `engagement_policy.enforcement_report()` | Per-field honest `enforced`/`partial`/`unsupported` | `runtime/engagement_policy.py:780-795, 1573-1741` |
| `ContextBudget` | 25% reserve, refuses unsafe ratios | `runtime/context_budget.py:63,131`; `react_agent.py:942` |
| `aee/target_egress.py` | Real host confinement (`sandbox_exec`/`seccomp`) + refusal when unavailable | `target_egress.py:744-870, 960-985`; `aee/backend.py:397-406` |
| `agent/execution_timeline.py` | Timeline reconstruction; unreadable journal is an error, never an empty timeline | `cli/cmd/timeline.py:8, 31-46` |
| `utils/logging_utils.redact_tool_arguments()` | The only redactor covering all five measured secret shapes | audit §4 P-G |

**Explicitly not an interface to extend:** `workflows/tool-registry.ts::ToolDef`. The
descriptive metadata contract already exists as `RegistryToolSpec` in `argus-tools.ts`. A
second field would duplicate authored text.

---

## 3. Gap classification

### 3.1 PASS — do not rebuild (validate only)

Memory filtering · snapshot integrity · `memory-gc` · redaction at boundaries · pre-gate to
planner · observation index write side · pre-gate observation read · failure-to-pass gate ·
closeout · tool availability · policy honesty · context reserve · PR #65 deliverables ·
PR #66 deliverables. Details and citations in audit §3.

### 3.2 PARTIAL — the actionable set

| ID | Gap | Actual missing thing | Fix size | Hot files? |
|---|---|---|---|---|
| **P-B** | `MEMORY_RETRIEVAL` second memory window bypasses the invalidation filter | **No production constructor** of `MemoryRetriever`; no regression test guarding the flag | Test first, then decide wire-vs-delete | No |
| **P-C** | Observation index has **no production reader** | `entries()` has 0 non-test callers; live dedup gate is a process-local set (`scan.py:283-318`) | Add one consumer in `pre_gate` | No |
| **P-G** | Three redactors with measured divergence | No single implementation; `agent_decisions.arguments` uses the weakest | Delegate all three to `logging_utils` | No |
| **P-D** | `map_observations` unwired | Report threat section cannot express observation-derived mapping | One call in `_threat_section` | No |
| **P-I** | Pre-gate degradation debug-logged | No record on plan / audit log | Small | No |
| **P-A** | `ColdReader` has no production caller | No independent verification step in production | `--verify` flag on `memory-gc` | No |
| **P-H** | No cross-format or SARIF conformance test | Test-only | Test-only | No |
| **P-F** | TS `headsUp` never reaches the model | One consumption point in the **generator** | Small but generated | ⚠️ **Yes — wait, on 4 files incl. the `argus-tools.ts` contract** |
| **P-E** | `build_planner_context` unwired | Decision, not code | Docs | No |

### 3.3 MISSING

None at the boundary level. Every boundary that should exist does; the failures are
*consumption* gaps, not absent components.

### 3.4 UNSUPPORTED — keep reported, do not fake

AEE `TARGET_ONLY` on restricted-subprocess · CVE-specific verification contracts ·
`rate_limits.max_requests_per_engagement` · `data_handling.prohibited_data_classes` ·
`storage_allowed` / `reporting_allowed` / `redaction_required` restrictive values ·
browser-proof and negative-scan evidence producers · composite coverage score ·
append-only evidence ledger / HSM · `assessment_pass_id` population · duplicate-finding rate ·
per-finding token cost · benchmark corpus · `hunt` · merged registries · full-autonomy proof.

Full mapping in audit §9.2.

### 3.5 BLOCKED

Zword validation (PR #67 green but unmerged; 14 of its 37 files are Phase 11 hot files) · local Linux egress (macOS host) · Zword worktree
integrity (owner's uncommitted WIP).

---

## 4. Implementation order

Ordered so each stage's tests exist before the fix that must satisfy them. **No stage may
weaken scope validation, AEE, verification or closeout to make a test pass.**

### 11.1 — Cross-component integration tests (no production change)

New test files only. Fixtures: deterministic SQLite in a `tmp_path`, no Docker, no network.

| # | Test | Asserts | Reuses |
|---|---|---|---|
| 11.1.1 | MCP start → filtered `memory_context` end-to-end | an invalidated entry never appears in rendered context; `usable_memory=None` ⇒ `memory_context=None` | §2 rows 1–3 |
| 11.1.2 | `MEMORY_RETRIEVAL` on → invalidated entry must not surface | **the P-B guard.** Written and approved as **draft PR #69**; it fails at `tests/test_phase11_memory_retrieval_guard.py:261` on the current tree, which is the deliverable. Assertions unchanged when the fix lands | §2 row 1, audit §4 P-B |
| 11.1.3 | `list_tools` → TS blocked tool never dispatched | a `disabled` tool cannot be selected nor dispatched; `TOOL_AVAILABILITY` recorded | §2 row 8 |
| 11.1.4 | Orchestrator plan → pre-gate annotation | repeat-work annotated; unverified prior attempt stays eligible; plan mutation only via `apply_duplicate_decisions` | §2 rows 4–5 |
| 11.1.5 | Scan → journal + index provenance merge | same observation, two tools/passes = one identity, provenance grows; distinct payload = distinct identity | §2 row 3 |
| 11.1.6 | `verify` → fix gate → report | non-reproduction reports `not_observed`, never `fixed`; replayed observation does not close | §2 row 6 |
| 11.1.7 | `source_map` tool → findings | extracted paths become findings with provenance; bundle verification rejects a tampered map | `source_map/`, `aee/persistence.py:292-341` |
| 11.1.8 | Egress journal crash recovery | journal survives an interrupted child; recovery does not duplicate accepted records | `test_egress_crash_recovery.py` |
| 11.1.9 | Closeout partial → retry | step failure → `partial`; retry updates the same `run_key` row → complete; task result unchanged | §2 row 7 |

**Exit criteria:** all nine tests exist, are registered in `tests/grouping.py`, and their
pass/fail state is reported honestly (11.1.2 is expected to fail — that failure is the
contract for 11.2).

**Files:** new `tests/test_phase11_integration_*.py`, plus `tests/grouping.py` registration.
`docs/testing/test-inventory.md` regeneration **waits** (§5.2).

### 11.2 — Focused wiring fixes (only those 11.1 proves)

Ordered by risk-reduction per line changed. Stop after each and re-run 11.1.

| Step | Change | Justification |
|---|---|---|
| 11.2.1 | **P-B**: decide wire-vs-delete. Default: **delete the flag and the `memory_retriever` kwarg** — 0 production constructors means it has never run; deleting removes the second window instead of filtering it. Alternative: feed the ephemeral section from `usable_memory`. | Closes the *prioritized* gap at the smallest correct size. Guarded by 11.1.2. |
| 11.2.2 | **P-G**: one redactor. `auth_sessions.redact_arguments` and `execution_engine.redact_arguments` delegate to `utils/logging_utils.redact_tool_arguments`. One marker string. Subprocess args still untouched. | Measured leak in `agent_decisions.arguments`. Highest real security value in the set. |
| 11.2.3 | **P-C**: give `entries()` one consumer — `runtime/pre_gate.py::default_observations_reader` reads the index first, journal as fallback for pre-051 rows. Scope is **G1 only** (durable visibility to planning). `_dedup_fingerprint` **stays** the live emission gate and is not replaced. Proof required before the change: a fresh-process read test (11.3b). | Uses the existing reader; no second dedup engine; does not claim cross-restart suppression. |
| 11.2.4 | **P-I**: record pre-gate degradation on the plan + `warning` log (+ audit entry where available). | Small, and makes a silent failure visible. |
| 11.2.5 | **P-D**: `_threat_section` consumes `detection.mapping.map_observations` using its existing vocabulary. | Reuses the engine; no second mapping. |
| 11.2.6 | **P-A**: `memory-gc --verify` runs `ColdReader` and reports disagreement; never mutates. | Turns a test-only oracle into a production check, CLI-only. |
| 11.2.7 | **P-H**: cross-format consistency test + SARIF conformance fixture against the 2.1.0 schema. | Test-only. |
| 11.2.8 | **C10**: correct `metrics/assessment_metrics.py::DEFERRED_METRICS` — say `assessment_pass_id` exists but is never populated, and that `_DECISIONS_SQL` groups by `phase`. | Stale note now contradicts migration 053. |
| 11.2.9 | **P-E**: decide. Recommended: document `build_planner_context` as a reporting-only seam with no caller and no authority (one paragraph in `docs/architecture/phase-9-security-coverage-taxonomy.md`). | Documentation, not code. Wiring it would create a second planning authority. |
| 11.2.10 | **P-F**: **deferred until PR #67 merges** (§5.2). Then extend the generated `description` in `scripts/generate_argus_tools_ts.py` with `heads_up_notes()` output. | Touches generated artifacts PR #67 also regenerates. |

**Exit criteria:** 11.1 fully green; each fix has a test that fails before and passes after;
no new dependency; no new engine; `--check` generators green.

### 11.3 — Failure-recovery hardening tests

Assert fail-closed/visible states. Fixes only where a test proves a real defect.

| Test | Asserts |
|---|---|
| Corrupted snapshot → recovery | `verify_snapshot` fails → journal replay → `snapshot_verified=False` reported (audit S4) |
| Expired policy mid-run | dispatch refused at the scope seam, not at plan time (S1) |
| Missing binary dispatch | `disabled_reason` set; TS blocks selection **and** dispatch (S9) |
| Duplicate-observation storm | N identical observations → 1 identity, N provenance entries; distinct payloads stay distinct (S6/S7). **Asserts the write-side contract only** — within one process, and for any reader of the index. It does not assert cross-restart emission suppression (see G2 below). |
| Interrupted worker resume | accepted journal events not duplicated on resume (S10) |
| Failed closeout → retry | same `run_key` row reaches complete; `partial` was visible in between (S11) |
| Redactor agreement matrix | the five measured shapes redact identically across all boundaries (P-G regression) |

### 11.3b — P-C: two guarantees, pick one before implementing

The `pre_gate` reader delivers **durable observation visibility to the planner** (G1). It
does **not** prevent duplicate emission across a worker/process restart (G2) — that requires
the emission gate itself (`_dedup_fingerprint`, `orchestrator_pkg/scan.py:307-318`) to consult
durable state. Full analysis in audit §4 P-C.

| Guarantee | Test that must exist **before** the fix | Asserts | Must not assert |
|---|---|---|---|
| **G1** — durable visibility (recommended scope for 11.2.3) | process A records via `ObservationIndex.record()`; a **fresh process B** running `pre_gate.default_observations_reader` returns that observation | cross-process **read** visibility | emission counts, dedup behaviour |
| **G2** — cross-restart emission suppression (separate, larger change) | two sequential processes scanning the same target emit exactly **one** finding | exactly-one-emission | nothing about reader visibility |

Default: implement **G1** in 11.2.3 and record G2 as explicitly unsupported until a durable
gate is designed. Do **not** claim in any doc or acceptance criterion that the P-C reader
alone guarantees a restarted worker cannot re-emit. No second dedup engine either way.

### 11.4 — Controlled-target validation

- Local fixtures only. Never an external target.
- PostgreSQL / Redis paths via existing CI jobs (`python-full-suite.yml`, `egress-linux.yml`).
- Record Gate A / Gate B status honestly. Do **not** claim `COMPLETE` on a run that needed
  `ARGUS_ALLOW_UNSCOPED` or `ARGUS_AUTO_APPROVE`.
- Expand the benchmark corpus from 1 manifest toward ≥3 (web app, API, repo-scan). This is
  additive fixture work in `test_fixtures/`, which is outside PR #67's 37 files.

**Exit criteria:** each fixture target produces findings with provenance; the same finding
from two tools merges provenance in the index; report formats agree on those findings.

### 11.5 — Zword gate (when PR #67 merges)

As of the `2026-12-09` refresh, PR #67 is **green**: head `9444d18e`, base `e8e8d967`, 9 commits
ahead / 5 behind master, 37 files, 16 `SUCCESS` / 2 `SKIPPED` / 0 failed, `mergeState CLEAN`.
The 5-commit lag is this stage's own documentation merges and touches no file PR #67 touches.

**No rebase of PR #67 is required, and Phase 11 must not perform one or merge it.** The gate is
now simply that PR #67 merges. After it does, this branch rebases onto the new master and 11.5
runs.

1. Re-read `gh pr view 67`; confirm it merged and that this branch's base now contains it.
2. Rebase this branch; re-run all four `--check` generators.
3. Re-audit: generated registries (`_generated_tools.py`, both TS artifacts, `docs/llms.txt`),
   doctor expectations, `dispatcher.py` parser dispatch, `agent_prompts.py`.
4. Add Zword to the 11.1 E2E matrix (a `zword_*` tool dispatch reaching the journal + index).
5. Only then run 11.2.10 (P-F).

### Release-readiness assessment

Final-branch CI evaluation, docs-vs-code reconciliation, remaining-limitations register
(regenerate §9.2 of the audit against the release SHA).

---

## 5. Parallel vs wait

### 5.1 Safe to start now, in parallel with PR #67 reconciliation

| Work | Files | Why safe |
|---|---|---|
| 11.1.1–11.1.9 — **authoring** and **review** of the tests | new `tests/test_phase11_*.py`, `tests/grouping.py` | no production source; `tests/grouping.py` is not in PR #67 |
| 11.1.1–11.1.9 — **registration** | `tests/grouping.py` + `docs/testing/test-inventory.md` | ⚠️ registration forces an inventory regeneration and that file is PR #67's (audit §7.3b, measured on PR #69). Expect one deterministic generated-file conflict per 11.1 PR |
| 11.2.1 P-B (delete or feed) | `agent/react_agent.py`, `feature_flags.py`, `agent/agent_runtime.py` | none in PR #67 |
| 11.2.2 P-G | `utils/logging_utils.py`, `agent/auth_sessions.py`, `runtime/execution_engine.py`, `agent/continuity_repository.py` | none in PR #67 |
| 11.2.3 P-C | `runtime/pre_gate.py` | not in PR #67 |
| 11.2.4 P-I | `orchestrator_pkg/orchestrator.py` | not in PR #67 |
| 11.2.5 P-D | `cli/cmd/report.py` | not in PR #67 |
| 11.2.6 P-A | `cli/cmd/memory_gc.py` | not in PR #67 |
| 11.2.7 P-H | new tests under `tests/` | test-only |
| 11.2.8 C10 | `metrics/assessment_metrics.py` | not in PR #67 |
| 11.2.9 P-E | `docs/architecture/phase-9-security-coverage-taxonomy.md` | docs |
| 11.3, 11.4 fixtures | `tests/`, `test_fixtures/` | not in PR #67 |

**Confirmed against PR #67's actual file list** (37 files, audit §7.2) by intersecting Phase 11's hot-file set with `git diff --name-only`. The only intersection with the table above is
`docs/testing/test-inventory.md`, and only at the registration step (audit §7.3b).

### 5.2 Must wait for PR #67 to land

| Work | Blocking files (all in PR #67) |
|---|---|
| **11.2.10 P-F** — TS `headsUp` consumption | **four** files: the contract `tool/argus-tools.ts`, both generated outputs (`argus-tools.generated.ts`, `argus-tools.specs.generated.ts`), and the registry input `workflows/tool-definitions.yaml`. The test that must assert the new consumption lives in `tool/argus-tools.test.ts`, also taken |
| Any registry regeneration | `_generated_tools.py`, `scripts/generate_tool_defs.py`, `docs/llms.txt`, both TS artifacts |
| `docs/testing/test-inventory.md` regeneration | regenerated by both branches. 11.1 cannot avoid it (audit §7.3b): resolve by re-running `python scripts/test_inventory.py --write-doc` after PR #67 merges — deterministic, never hand-edited |
| `tool_core/parser/dispatcher.py`, `tools/tool_utils.py` edits | direct textual conflict |
| `agent/agent_prompts.py` skills-guidance edits | PR #67 edits the same lines |
| `tests/test_tool_definitions.py` changes | PR #67 edits the registry contract assertions |
| `capabilities.ts` / `doctor.ts` availability & doctor-expectation changes | PR #67 edits both |
| TUI test files (`edge-cases.test.ts`, `argus-tools.test.ts`, `doctor.test.ts`, `doctor-flow.test.ts`, `targets.test.ts`) | occupied by PR #67 |
| Zword validation (11.5) | PR #67 must merge first |

**Borderline (wait unless the change is required):** `mcp_server.py` — not a PR #67
conflict, but PR #66 added ~154 lines and it is the highest-traffic file in the tree.

### 5.3 The one rule

> Any change that requires regenerating a **registry** or editing `dispatcher.py`,
> `tool_utils.py`, `agent_prompts.py` or the TUI contract files waits for PR #67 to merge.
> Everything else proceeds.
>
> **Exception, measured:** registering a test module in `tests/grouping.py` necessarily makes
> `docs/testing/test-inventory.md` stale and that file is PR #67's. This is a scheduling
> conflict on a generated file, not a correctness one: regenerate with the official writer and
> let the generator resolve the merge (audit §7.3b).

Rationale: those are the files where a rebase produces a semantic conflict (generated output
from two different registry states) rather than a textual one, and a semantic conflict in a
generated registry silently mis-reports tool availability.

---

## 6. Acceptance criteria mapped to the Phase 11 completion list

| Phase 11 completion item | Acceptance criterion | Stage | Verified by |
|---|---|---|---|
| Cross-component integration proven, not asserted | 9 integration tests exist and pass; each names producer→receiver→contract | 11.1 | §4 11.1 table |
| Memory is evidence-gated on every path | No enabled path can surface an invalidated entry | 11.1.2 + 11.2.1 | flag-on regression test |
| Dedup observations are **durable-visible** to planning | Index has a production reader; a **fresh process** sees an observation recorded by another process (G1) | 11.2.3 + 11.3b | cross-process read test |
| Cross-restart duplicate emission | **Explicitly unsupported** unless G2 is designed and its own test exists; never claimed from the G1 reader | — | 11.3b G2 test, if ever scoped |
| Secret redaction is uniform at log/persist boundaries | All boundaries redact the five measured shapes identically | 11.2.2 | agreement matrix |
| Threat reporting reflects observations | Report threat section can express observation-derived mapping | 11.2.5 | P-D test |
| Degradation is never silent | Pre-gate degradation recorded on plan + audit log | 11.2.4 | P-I test |
| Recovery is independently verifiable | `memory-gc --verify` reports disagreement without mutating | 11.2.6 | P-A test |
| Reports agree across formats | Same findings/severities in JSON/MD/HTML/SARIF; SARIF conforms to 2.1.0 | 11.2.7 | cross-format + conformance test |
| Failure modes fail closed | 7 recovery scenarios assert visible, fail-closed states | 11.3 | §4 11.3 table |
| Validation is controlled-target only | Local fixtures; PG/Redis via CI; Gate A/B honest | 11.4 | fixture run record |
| Zword integrated without weakening gates | PR #67 merged, then registry parity + doctor + dispatch E2E green on the rebased branch (no rebase of PR #67) | 11.5 | rebase check + E2E |
| Unsupported stays reported | §9.2 of the audit unchanged or narrowed, never silently dropped | all | release-limitations register |

---

## 7. Non-goals

1. Merging the Python and TypeScript tool registries.
2. Weakening scope validation, AEE confinement, verification, or closeout to make a test pass.
3. Fabricating CVE, browser-proof or negative-scan evidence.
4. Inflating timeouts to silence flakes (including the TUI `unit (linux)` stall).
5. New dependencies or architectural rewrites.
6. A second policy, memory, verification, dedup, mapping or registry engine.
7. Adding a `heads_up` field to `ToolDef` (the contract already exists as `RegistryToolSpec`).
8. Wiring `build_planner_context` into planner selection.
9. Deleting or rewriting any existing worktree, branch or PR (#67 included).
10. Hand-editing any generated file.

---

## 8. Risks and mitigations

| Risk | Mitigation |
|---|---|
| **Stale-doc trap** — old audits describe pre-#64 gaps as current | Every claim cites current `path:line`; audit §2 lists 14 corrections to the briefing itself; old docs are not edited for history, only tracker rows corrected |
| **Hot-file collision with PR #67** | §5.2 wait-list, derived from PR #67's actual 31-file list, not from memory |
| **Generated-file drift** | All four `--check` generators run at stage boundaries; generated files are never hand-edited; P-F and any regeneration are deferred |
| **"Function exists ⇒ integrated" fallacy** | Caller-trace requirement: a symbol with only test constructors is recorded as *dormant*. This is how P-B was downgraded and P-C/P-F were restated |
| **macOS ≠ Linux egress** | Egress claims verified in CI only for seccomp; the macOS `sandbox_exec` bypass test **is** executed locally and reported separately |
| **Silent degradation mistaken for success** | P-I fix; 11.3 asserts fail-closed/visible states |
| **Deleting the P-B flag breaks a hidden consumer** | 0 production constructors verified by `grep`; the 11.1.2 test exists first; `AgentRuntime` retains the kwarg until 11.2.1 explicitly decides |
| **P-G unification changes log output a parser depends on** | One marker string chosen deliberately; agreement matrix test added before the change lands |
| **PR #67 snapshot drift invalidates §7.2 of the audit** | The snapshot moved twice during this stage (31 → 37 files). Every figure is point-in-time. Re-run `comm -12` against the live head before acting on any wait-list row, and before 11.2.10 |
| **P-F blocked on a moving contract** | `argus-tools.ts` — the file declaring `RegistryToolSpec.headsUp` — is now edited by PR #67. Do not implement P-F against it until PR #67 merges, or the field may land in a shape PR #67 changes |
| **`unit (linux)` flake misread as a Zword defect** | Measured: the flake hit a **docs-only** PR (#68) and cleared on re-dispatch of the same SHA (audit §9.3). Triage a red `unit (linux)` with the repo runbook before attributing it to PR #67 content; a real failure names a `zword_*` test |
| **Skip-counted-as-pass** | Every table separates Passed / Failed / Skipped / Not executed / Blocked-by-infra |

---

## 9. Limitations of this plan

1. Every fix in §4 is a **proposal**; none was prototyped during Stage 11.0 (docs-only stage).
2. 11.2.1's default (delete the `MEMORY_RETRIEVAL` path) is a judgement call the owner may
   reverse; the regression test is the invariant either way.
3. Effort estimates are deliberately omitted — Stage 11.0 produced no implementation data to
   base them on.
4. The plan assumes PR #67 merges without changing the availability contract. If it does,
   11.2.10 and 11.5 must be re-planned.
5. §5.2's wait-list is valid at `e8e8d967` + PR #67 head `9380dac8`. It is invalidated by any
   further push to either side.
6. No end-to-end autonomy claim is made or targeted; 11.4 records Gate A/B status as found.

---

## 10. Immediate next action

11.1.2 is delivered as draft PR #69 and 11.1.1 / 11.1.3–11.1.9 are the remaining 11.1 work.

**Nothing further is authorised yet.** 11.2 requires a separate go-ahead: PR #69's failing
assertion is the contract the P-B fix must satisfy, and merging it before that fix would put a
permanently red test on master.
