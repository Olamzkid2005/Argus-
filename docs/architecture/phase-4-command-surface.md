# Phase 4 — Unified command surface

Programme entry: [`source-integration-roadmap.md`](./source-integration-roadmap.md) §Phase 4.
Implementation report for the branch `feat/phase-4-command-surface`.

Phase 4 is the S6 requirement that the harness be operable from one command surface. The
audit (2026-12-04) found the surface half-built: `assess`, `scan`, `report`, `verify` and a few
inspection commands existed, and eight required commands had primitives but no entry point.

This increment adds the eight missing commands as **thin wrappers over services that already
exist**. No service, schema, migration, decision or authorisation path was added, and no
existing command changed behaviour.

## The 20 Python commands

| Command | Kind | Service it wraps |
|---|---|---|
| `assess <target>` | active | `Orchestrator.run` (local mode) |
| `scan <target>` | active | `Orchestrator.run` (scan job) |
| `recon <target>` | active | `Orchestrator.run_recon` |
| `verify <engagement>` | active | `tools/finding_verifier` + verification contracts |
| `resume <engagement>` | active | checkpoint resume |
| `report <engagement>` | read-only | `reporting/` exporters |
| `list` | read-only | `SQLiteEngagementRepo` |
| `trends` | read-only | `database/sqlite_trends.py` |
| `health` | read-only | tool health probes |
| `init` | config | key generation + preflight |
| `coverage` | read-only | `security_coverage/` (Phase 9) |
| `graph-coverage` | read-only | `database/dispatcher_graph.py` |
| `lifecycle` | mixed | `runtime/closeout.py`, `runtime/pre_gate.py` (Phase 7) |
| `scope` | read-only | `tools/effective_scope.py`, `tools/scope_validator.py` |
| `surface` | read-only | stored findings |
| `chain` | read-only | `attack_graph.py` |
| `diff` | read-only | `scan_diff_engine.py` |
| `triage` | read-only | `models/confidence_scorer.py`, `tool_definitions.py` |
| `remember` | write (memory) | `agent/continuity_repository.py` journal |
| `memory-gc` | read-only | continuity journal, memory store, snapshot store |

`hunt` is deliberately not a command: `scan` already covers it, and a second name for the same
dispatch would split the surface instead of unifying it.

## Exit-code contract

Every Phase 4 command documents and returns the same three codes:

| Code | Meaning |
|---|---|
| `0` | The requested view or write succeeded |
| `1` | A real negative result: a target was denied, a diff found a regression, an inspection was incomplete, a run failed |
| `2` | Usage error, or an authority/store that could not be read |

A script can therefore distinguish "the answer is no" from "the question could not be asked".
`--json` exists beside every text view and carries the same fields, including the completeness
or truncation state.

## Boundaries each command keeps

### `scope` — reports the decision, never makes one

`argus scope` prints the resolved effective scope (policy, source, fingerprint, domains, IP
ranges) and, with `--check TARGET`, asks `tools.scope_validator.authorize_target` — the same
entry point every dispatch path uses for the target decision. Because it is the same function, a
check also reflects the Phase 6 engagement policy narrowing of *targets*, so an operator cannot
be told "in scope" by the command and refused by the runner on scope.

The output separates the two questions explicitly. A check answers **target-scope
authorization**; it does not answer **dispatch eligibility**. The full gate
(`runtime.engagement_policy.evaluate_execution_gate`) also evaluates the policy's expiry,
testing windows, authentication requirements and permitted/prohibited methods, and it needs a
tool identity this command does not have. The output therefore prints `Target auth:` beside a
`Dispatch :` line naming that gate, and the JSON carries `authorization_scope: "target_scope"`,
`dispatch_eligible: null` and `dispatch_note`. The command makes no request to the target; a
policy denial is audited exactly as it would be at dispatch.

Three statements are kept apart, because a run scope is a real authority *where it is
published*: `ExecutionScopeValidator` accepts a supplied `run_scope` as one of its authorities, and
`validate_target_scope` falls back to the process-published scope before the environment.

* **Current authorization** — what the resolver and `authorize_target` decide *in this process*;
  the main block and `--check` report this. The top-level field is
  `scope_authority_available` ("does a source permit execution in principle"), while `authorized`
  is reserved for actual target decisions (`targets[].authorized`). `authorize_target` falls back
  to the process-published run scope, so that scope is part of the current authority: when one is
  published for the engagement, the report shows `Authority : available (published run scope in
  this process)`, a `Published` detail line, and `published_run_scope` in JSON, and the exit code
  follows the same combined authority. The report and the checks therefore cannot disagree.
* **Historical run scope** — the scope a previous local run persisted under
  `engagements.metadata.scope_config`. It is printed in its own `Run scope` block (and `run_scope`
  in JSON) with `run_scope_note`, and this process does not re-publish it: turning a historical
  record into a current authorization is a policy decision, not a report. A fresh CLI process has
  no published scope, which is why an engagement whose last run carried one can still resolve to
  deny-all here.
* **Dispatch eligibility** — the full policy gate, which the command does not evaluate.

### `recon` — one execution path, not a second one

`argus recon` creates the same local engagement `scan` does and calls `Orchestrator.run_recon`.
Scope resolution, the tool-level guards and the persisted authorized scope therefore behave
identically. `--dry-run` lists the registry tools that declare the `recon` phase and creates no
engagement.

### `surface`, `chain`, `triage` — views of the record

These fold stored findings; they never write, re-score or verify. Each states its basis in the
output:

* `surface` says it is derived from stored findings and is not an exhaustive discovery claim;
  a short read is printed as `TRUNCATED`, while a `--min-severity` filter is printed as
  `Filtered` — a deliberate view is not partial data.
* `chain` says a chain is a hypothesis about how two findings could combine, not proof that
  either is exploitable.
* `triage` publishes its cut-points (high ≥ 0.75, medium ≥ 0.50), the registry
  `signal_quality` tier per tool, and any scorer input it had to default because the stored
  column was NULL. A scoring failure is labelled with its reason, never dropped.

### `diff` — same target, complete data, absence is not remediation

The engine (`ScanDiffEngine`, which compares scans *of the same target*) is unchanged; the
command adds a read-only loader so the CLI can run from the SQLite store. Three refusals keep
the result honest:

* **Same target only.** Both engagements' targets are normalised to `(scheme, host, port)` —
  case, a trailing path and an explicit default port do not matter, a different scheme, host or
  port does. A mismatch, or an engagement with no usable target, exits 2: a diff across
  different systems would describe a change *of* system, not *in* one, and its new/fixed
  categories would be meaningless.
* **Complete data only.** Findings are read page by page (`DIFF_PAGE_SIZE`), with a completeness
  record per engagement — the engine loads each engagement separately, so one overwritten counter
  would only describe the last read. Each page's reported total is compared with the first page's,
  and the final loaded count is compared with that total in both directions; a moved total (the
  store changed under the read), a capped read, or a count mismatch is an **incomplete
  comparison** (exit 1) with nothing presented as a diff. Reaching the cap exactly when everything
  has been read is a complete read, not truncation.
* **No remediation claim.** `fixed` means "present previously, not observed now". The command
  says so in text and in `category_semantics` in JSON, so it cannot be read as a verified fix —
  that claim belongs to the Phase 10 failure-to-pass gate. Unknown engagement ids are refused
  rather than rendered as an empty, clean-looking diff.

### `remember` — memory, not proof

`argus remember` appends one `hypothesis_recorded` or `observation_recorded` event through the
continuity journal, then reconstructs memory and confirms the entry is visible — so a note is
replayable during recovery like an agent-written one. Two claims are refused:

* **findings** (`--observation-kind finding` is not a choice): a finding is recorded by a tool
  and confirmed by a verification contract;
* **verification**: the reducer confirms a finding only on a CONFIRMED status, a REPRODUCED
  proof status and a named verifier supplied by the verifier that ran the proof. The command has
  no flag for them, so it cannot become a second, weaker proof authority.

Evidence references (`--evidence`) are pointers for a human to follow, and the output says they
are not a proof.

### `memory-gc` — inspects; does not invent a deletion policy

Memory death conditions (expiry, target-configuration change, disproof, superseding evidence)
are Phase 3's invalidation model, and the continuity journal is append-only so recovery keeps
working. `memory-gc` therefore reports the journal size, snapshot coverage, bounded-list sizes
and whether reconstruction is complete, and refuses `--apply` with that explanation.

An engagement with no journal events is an **empty state**, not a partial inspection: nothing was
missed because nothing was recorded. The report sets `empty: true` and
`reconstruction_incomplete: false`, moves the reconstructor's "no journal events" note into
`notes`, and prints `Inspection : empty`. The text, the JSON and the exit code therefore agree;
an *unreadable* journal is still `INCOMPLETE — partial view only` with exit 1.

## Python and TypeScript surfaces

The TypeScript CLI (`argus/main.ts`, 18 commands) is a separate surface over the same services.
The worker-owned commands exist only on the Python surface because they read worker-owned records:
the effective scope authority, the attack graph, the scan-diff engine, the confidence scorer and
the continuity journal. Re-implementing them in TypeScript would create a second decision or
reading path for data the workers produce. Where a service is shared, the TS CLI already has its
own equivalent (`verify`, `findings`, `engagements`). This is the documented divergence the
roadmap allows; it is not an omission.

## Tests

| Module | Tests | Covers |
|---|---|---|
| `tests/test_phase4_cli_analyst_commands.py` | 33 | surface counts/filtering/truncation and rejected limits, triage ordering/thresholds/defaulted inputs/scoring failure and rejected limits, chain detection/basis and rejected limits, diff categories/semantics/unknown engagement/load failure, same-target refusal, target normalisation, missing target, truncation refusal, paged read |
| `tests/test_phase4_cli_scope_memory_commands.py` | 31 | scope reporting, target-vs-dispatch separation, recorded run scope is visible but not authorizing, denial and unavailable authority, recon dry-run creates nothing, recon uses `run_recon` and propagates failure, journal round-trip for hypotheses/observations, refusals (finding kind, confidence range, empty text), memory-gc inspection/empty state/refusals/unreadable journal, parser registration and `--limit` validation |

Grouping entries were added in `tests/grouping.py`, and
`docs/testing/test-inventory.md` was regenerated.

## Verification record

```
ruff check .                              → All checks passed
pytest tests/test_phase4_cli_*            → 64 passed
pytest test_cli.py test_lifecycle_cli.py
       test_coverage_cli.py
       test_test_grouping.py              → 140 passed
pytest scope/grouping suites (targeted)   → 341 passed
security group (no live LLM calls)        → 1285 passed
python scripts/test_inventory.py --check  → 0 (inventory regenerated)
```

The broad `orchestrator`/`agent`/`continuity` group sweep was **not** run locally (it was not
included in this pass); CI is the integration evidence for it.

## Review corrections (follow-up commit)

The first review found five behaviour gaps and one documentation mismatch. All six are fixed in
one focused follow-up commit on this branch:

| # | Finding | Correction |
|---|---|---|
| 1 | `diff` compared engagements with different targets | targets normalised to `(scheme, host, port)` and required to match; mismatch or missing target exits 2 (`test_different_targets_are_refused`, `test_target_normalisation_ignores_case_path_and_default_port`, `test_an_engagement_without_a_target_is_refused`) |
| 2 | `scope` presented a target decision as a run permit, and ignored the persisted run scope | output splits `Target auth:` from `Dispatch :` naming `evaluate_execution_gate`; JSON adds `authorization_scope`/`dispatch_eligible`/`dispatch_note`; the local `metadata.scope_config` is printed as an informational `Run scope` and never authorizes (`test_text_output_separates_target_scope_from_dispatch`, `test_the_recorded_run_scope_is_reported_but_not_authorizing`) |
| 3 | `diff` silently capped findings at 100,000 | paged loader with an explicit cap; a capped or count-mismatched read is "comparison is incomplete" with exit 1 and no diff (`test_a_truncated_read_is_refused_not_reported`, `test_pagination_reads_every_finding`) |
| 4 | `--limit` accepted zero/negative (negative removes SQLite's bound) | argparse `_positive_int` for `surface`/`chain`/`triage` plus a guard inside each command (`test_read_bounds_reject_zero_and_negative_values`, per-command `test_a_non_positive_limit_is_refused`) |
| 5 | `memory-gc` printed `INCOMPLETE` for an empty journal while exiting 0 | empty journal is `empty: true`, `reconstruction_incomplete: false`, printed as `Inspection : empty`; unreadable stays incomplete (`test_an_empty_journal_is_empty_not_partial`, `test_json_states_the_report_is_read_only`) |
| 6 | documentation test counts (17/18/28/45) did not match the files | counts reconciled here and in the roadmap tracker |

Follow-up pass 2 (same branch, second commit):

| # | Finding | Correction |
|---|---|---|
| 7 | `diff` completeness tracked one overwritten counter, so only the last engagement was checked; later pages' reported totals were ignored; `loaded < total` missed `loaded > total` | per-engagement completeness records: every page's total is compared with the first, and the final loaded count is compared with that total in both directions; a moved total is reported as a changed dataset (`test_an_incomplete_second_read_is_not_hidden_by_a_complete_first`) |
| 8 | reaching the cap at exactly the total refused a complete comparison | the cap is truncation only while findings remain (`offset < reported`); reaching it exactly is complete (`test_reaching_the_cap_exactly_is_a_complete_read`) |
| 9 | malformed target (`parsed.port` `ValueError`) escaped `normalized_target` | parse errors are caught and return `None`, as the docstring promised (`test_a_malformed_target_is_treated_as_unusable`) |
| 10 | `scope` reported "Authorized" at top level while a target check was denied; run scope described as "not an authority" | top-level field is `scope_authority_available`, `authorized` is per-target only; run scope is documented as a real authority *when published*, with the persisted record reported as historical and not re-published (renamed test `test_the_recorded_run_scope_is_historical_not_current`) |
| 11 | tracker numbers (323 / 1280) were stale | tracker now records the latest targeted and security-group numbers with each pass |

Follow-up pass 3 (same branch, third commit):

| # | Finding | Correction |
|---|---|---|
| 12 | `scope` ignored an actively published process scope, so it could report deny-all beside an IN SCOPE check (the mirror of finding 10) | the report reads `process_scope(engagement_id)` and folds it into the current authority: `scope_authority_available`, `published_run_scope`, an `Authority : available (published run scope in this process)` line and a `Published` detail; the exit code uses the same combined authority (`test_a_published_process_scope_is_reported_and_used_by_check`, `test_text_names_the_published_scope_as_the_authority`) |
| 13 | the original counter-overwrite defect was tested only in one direction | added the direction that matters: an incomplete **first** read with a complete second one is refused (`test_an_incomplete_first_read_is_not_hidden_by_a_complete_second`) |
| 14 | no regression test for a total that changes between pages | added a fake-store test asserting `incomplete_reason()` reports the moved total, both values and the engagement id (`test_a_moving_page_total_is_reported_as_a_changed_dataset`) |

## Deferred, and who owns it

| Item | Owner |
|---|---|
| `memory-gc --apply` (invalidation/death conditions) | Phase 3 |
| `diff` "fixed" as a verified claim | Phase 10 failure-to-pass gate |
| TS-surface parity for the eight analyst commands | not required; rationale above |
| Per-command cancellation/progress audit for the pre-existing commands | Phase 11 hardening |
