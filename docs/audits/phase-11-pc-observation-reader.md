# Phase 11 — P-C delivery record: a production ObservationIndex reader

> **Status:** Stage 11.2 / P-C delivered. G1 complete and proven; **G2 still
> deferred** and explicitly not claimed.
>
> **Baseline:** `origin/master` = `9fc993b0dcd319864021068088c4cd3b9d6d0455`
> (verified at branch creation, not inherited from the brief).
> **Branch:** `feat/phase-11-pc-observation-reader`.
> **Parent record:** `docs/audits/phase-11-integration-readiness.md` §4 (P-C).

---

## 1. The gap, re-verified against current master

The Stage 11.0 audit (§4 P-C) recorded two findings. Both were re-checked at
`9fc993b0` before any code changed:

| Audit claim | Verified at `9fc993b0` |
|---|---|
| `ObservationIndex.entries()` has zero non-test callers | **True.** `grep -rn "\.entries("` returned only `tests/test_observation_index.py` plus the facade's own delegation at `agent/observation_index.py:509`. Nothing in `runtime/`, `orchestrator_pkg/`, `cli/` or `mcp_server.py` read the index. |
| The live emission dedup gate is a process-local set | **True.** `orchestrator_pkg/scan.py:283` `_emitted_fingerprints: dict[str, set[str]] = {}`, registered with `atexit` at `:296`; `_dedup_fingerprint` at `:307-318`. G2 therefore remains open. |
| `runtime/pre_gate.py` reads observations from the continuity **journal** only | **True.** `default_observations_reader` (`:818-841`) replays `OBSERVATION_RECORDED` events. |

One further asymmetry was found while tracing the writers, and it is what makes
the reader worth having rather than a symbol-level box-tick:

| Writer | Journey | Durable journal row? | Durable index row? |
|---|---|---|---|
| `agent/continuity_session.py:669-675` (structured observations) | `observe` → journal append **then** index record | **yes** | yes |
| `orchestrator_pkg/scan.py:354-357` (every emitted finding) | `_dedup_with_provenance` → `ObservationIndex.record` | **no** | yes |

So an emitted finding from a previous process exists in the durable index and
**has no journal event at all**. A journal-only pre-gate could not see it, in any
process. That is the G1 gap in its strongest form.

## 2. What was implemented

Production diff (three files, no new storage layer, no second observation model):

| File | Change | Why |
|---|---|---|
| `argus-workers/agent/observation_index.py` | `read_only=` on `get_observation_index()` / `_SQLiteIndex` (SQLite `mode=ro`, schema never created, never cached); `entries()` parses provenance per row and flags `provenance_unreadable` instead of raising | the pre-gate must not write, and one corrupt row must not hide every other row |
| `argus-workers/runtime/pre_gate.py` | `default_observation_index_reader()` (reads through the existing `ObservationIndex.entries`); `observation_index_reader` constructor kwarg; index read as an **optional** extra source; `PreGateReport.observation_context`; `PreGateEvaluation.observation_context` | gives `entries()` its first production consumer and carries the result onto the plan, the report and the audit row |
| `argus-workers/cli/cmd/lifecycle.py` | one printed line: durable observation context, or `UNAVAILABLE` with the reason | the operator-facing surface says what was read, and never prints a zero that reads as "nothing exists" |

Tests: `argus-workers/tests/test_phase11_observation_reader.py` (22 cases) plus
two small, non-weakening adjustments in `tests/test_pre_gate.py` (the new source
is engagement-scoped like the others; the optional source is pinned to an empty
reader in that module so it keeps testing the *required*-source contract).

### Data flow

**Before**

```
scan.py  --record--> ObservationIndex  -->  (nobody reads it)
continuity_session.py --append--> journal --events--> pre_gate.default_observations_reader
```

**After**

```
scan.py  --record--> ObservationIndex --entries--> pre_gate.default_observation_index_reader
continuity_session.py --append--> journal --events--> pre_gate.default_observations_reader
                                                        |
                                        PriorWorkItem(kind="observation", completed=False)
                                                        |
                          DuplicateWorkGate -> DuplicateDecision -> proposed_plan
                                                        |
                              PreGateEvaluation.observation_context
                                     |            |             |
                                 plan         audit_log     CLI / MCP JSON
```

### What the consumer actually decides

The reader does **not** create a new decision. It changes what the existing one
can see:

1. **A proposed step now distinguishes "never touched" from "touched, not
   confirmed".** When a durable observation matches a proposed step's work key
   and is not duplicate work, `DuplicateWorkGate` returns *"equivalent attempt
   exists but is not completed or verified; re-testing is legitimate"* and
   attaches the observation as `existing`. Previously the same step read as
   *"no equivalent completed work in the recorded history"* even when a prior
   process had already observed that endpoint. The verdict is unchanged
   (`duplicate=False`, the step stays admitted); only the reason and the cited
   prior record are now truthful.
2. **Cross-process corroboration becomes visible.** `observation_context`
   reports `durable_observations`, `corroborated` (2+ independent sources),
   contributing `sources`, and how many distinct `passes` contributed — the one
   thing neither the findings table nor the journal can answer — and it is
   carried onto the plan (`WorkflowPlan.get_coverage_report()["pre_gate"]`) and
   the audit row.

Known limitation, stated rather than hidden: the orchestrator proposes steps with
only `tool`/`target`/`phase`, no endpoint, so point 1 fires on the CLI
(`--step tool:endpoint`) and MCP `proposed_steps` paths, not on the
orchestrator's coarse proposal list. Point 2 applies to every caller.

## 3. Safety properties, and where they are enforced

| Requirement | Enforcement |
|---|---|
| No cross-engagement leakage | `ObservationIndex.entries(engagement_id)` is engagement-scoped by its `PRIMARY KEY (engagement_id, identity)`; `test_observations_from_another_engagement_are_never_read` |
| No unrelated target in the plan | `_matches_engagement_target` compares normalised hosts; out-of-scope rows are counted in `observation_context["out_of_scope"]`; `test_observations_for_an_unrelated_target_are_not_pulled_in` |
| An observation is never a finding or a completed item | `_observation_items` sets `completed=False`, `verified=False`, `proof_status=""`; `test_a_read_observation_never_becomes_a_finding_or_duplicate` |
| Never overrides authorization | `report.authorized` still comes only from `EffectiveScope`; `test_index_context_cannot_authorize_a_denied_engagement` |
| An unavailable index is not permission | the index is an **optional** source: `inspection_complete` and `history_complete` ignore it, so the existing fail-closed rule for required sources is untouched (`test_pre_gate_statuses_for_required_sources_are_unchanged`) |
| Optional degradation is not disguised as success | `SourceStatus.required=False`, `report.degraded_sources`, `observation_context["available"]=False` + `reason`; the CLI prints `UNAVAILABLE` rather than `0` |
| No secrets in plans/logs/reports | observation values/endpoints/targets pass `_scrub_target` (URL userinfo + query string) at the read boundary; `test_a_secret_in_an_observation_value_is_not_reported` |
| Reading is side-effect free | SQLite `mode=ro`; the schema is never created; `test_repeated_reads_neither_mutate_nor_corrupt_the_index` and `test_reading_a_journal_only_database_creates_no_table` |
| P-I behaviour intact | `PreGateEvaluation` statuses are unchanged; `observation_context` is additive and never permission (`tests/test_phase11_pregate_visibility.py` still green) |

## 4. Evidence — the fresh-process proof

`tests/test_phase11_observation_reader.py::test_a_fresh_process_observation_reaches_the_pre_gate`

1. A **child process** (`subprocess.run`, real interpreter, `cwd=argus-workers`)
   imports `agent.observation_index`, records two observations from two tools on
   one identity, closes the index and exits.
2. The parent then builds the production reader — `ReadOnlyPreGate` with
   `observation_index_reader` left at its default — and runs the real consumer.
3. Assertions: the observation is in `prior_work` with `source="observation_index"`,
   `observation_context["durable_observations"] == 1`, and
   `test_provenance_and_identity_are_preserved` additionally checks the index
   identity, `corroboration == 2`, both source tools, `first_seen_at` and
   `last_seen_at`.

A same-object write-then-read would not satisfy this: every writer-side object
(connection, lock, module-level `_index` cache) is gone before the consumer runs.

## 5. G1 / G2 status

| # | Guarantee | Status |
|---|---|---|
| **G1** | Durable observation visibility to the pre-gate/planner, across processes | **Delivered and proven.** `default_observation_index_reader` → `ObservationIndex.entries()`, fresh-process test above. |
| **G2** | Duplicate **emission** suppressed across worker/process restarts | **Still deferred.** `_emitted_fingerprints` is unchanged (`orchestrator_pkg/scan.py:283-318`). Nothing in this change touches the emission gate, and no test claims cross-restart emission dedup. A restarted worker still re-emits; the durable index now records that second emission with grown provenance — which is G1 working, not G2. |

G2 needs its own scoped milestone: a durable check on the hot emission path (or a
replacement gate), its own risk analysis, and a two-sequential-process test that
asserts exactly one emitted finding. It is deliberately not bundled here.

## 6. Follow-ups (not in scope, recorded so they are not lost)

1. **G2** — durable emission dedup, as above.
2. **Orchestrator step granularity** — if `_apply_pre_gate_context` passed
   per-task endpoints, the durable observation context would attach to plan rows
   instead of only to the report. This is a planner-input change, not an
   index-reader change.
3. **`map_observations` / P-D** — the threat footprint still maps only stored
   findings; the durable index is now readable but is not a findings source and
   must not be rendered as one.
