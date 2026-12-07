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
entry point every dispatch path uses. Because it is the same function, a check also reflects the
Phase 6 engagement policy narrowing, so an operator cannot be told "authorized" by the command
and refused by the runner. It makes no request to the target; a policy denial is audited exactly
as it would be at dispatch.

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

### `diff` — absence of a sighting is not remediation

The engine (`ScanDiffEngine`) is unchanged; the command adds a read-only loader so the CLI can
run from the SQLite store. Its `fixed` category means "present previously, not observed now".
The command says so in text and in `category_semantics` in JSON, so it cannot be read as a
verified fix — that claim belongs to the Phase 10 failure-to-pass gate. Unknown engagement ids
are refused rather than rendered as an empty, clean-looking diff.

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
and whether reconstruction is complete, and refuses `--apply` with that explanation. An
engagement with no journal events is reported as empty, not as a partial inspection.

## Python and TypeScript surfaces

The TypeScript CLI (`argus/main.ts`, 13 commands) is a separate surface over the same services.
The eight new commands exist only on the Python surface because they read worker-owned records:
the effective scope authority, the attack graph, the scan-diff engine, the confidence scorer and
the continuity journal. Re-implementing them in TypeScript would create a second decision or
reading path for data the workers produce. Where a service is shared, the TS CLI already has its
own equivalent (`verify`, `findings`, `engagements`). This is the documented divergence the
roadmap allows; it is not an omission.

## Tests

| Module | Tests | Covers |
|---|---|---|
| `tests/test_phase4_cli_analyst_commands.py` | 18 | surface counts/filtering/truncation, triage ordering/thresholds/defaulted inputs/scoring failure, chain detection and basis, diff categories/semantics/unknown engagement/load failure |
| `tests/test_phase4_cli_scope_memory_commands.py` | 28 | scope reporting, denial and unavailable authority, recon dry-run creates nothing, recon uses `run_recon` and propagates failure, journal round-trip for hypotheses/observations, refusals (finding kind, confidence range, empty text), memory-gc inspection/refusals/unreadable journal, parser registration |

Grouping entries were added in `tests/grouping.py`, and
`docs/testing/test-inventory.md` was regenerated.

## Verification record

```
ruff check .                              → All checks passed
pytest tests/test_phase4_cli_*            → 45 passed
pytest test_cli.py test_lifecycle_cli.py
       test_coverage_cli.py
       test_test_grouping.py              → 140 passed
python scripts/test_inventory.py --check  → 0 (inventory regenerated)
```

## Deferred, and who owns it

| Item | Owner |
|---|---|
| `memory-gc --apply` (invalidation/death conditions) | Phase 3 |
| `diff` "fixed" as a verified claim | Phase 10 failure-to-pass gate |
| TS-surface parity for the eight analyst commands | not required; rationale above |
| Per-command cancellation/progress audit for the pre-existing commands | Phase 11 hardening |
