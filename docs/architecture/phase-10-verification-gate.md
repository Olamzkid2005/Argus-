# Phase 10 — Failure-to-pass gate and context reserve

**Status:** implemented on `feat/phase-10-verification-orchestration` (2026-12-07). Not merged, no CI run yet.

Source: S12 (VDH/VVS). Roadmap row: [`source-integration-roadmap.md`](./source-integration-roadmap.md) §Phase 10.

## The contract

A finding may be reported **fixed** only through this chain:

```
failure (reproduced baseline) -> identified issue -> corrective action
    -> re-execution -> new evidence -> status
```

`runtime/fix_gate.py::evaluate` is that rule and nothing else. It is deterministic: no model call,
no confidence heuristic, no inference from a scanner's silence.

### What it refuses

| Obstacle | Meaning |
|---|---|
| `no_reproduced_baseline` | The issue was never demonstrated, so "fixed" has no meaning for it |
| `no_post_claim_observation` | Only a status change happened; a fix needs a re-execution |
| `replayed_observation` | The "new" attempt reuses an attempt id that predates the claim |
| `observation_incomplete` | The re-check failed or timed out; a failed attempt is not a negative |
| `observation_blocked` | Scope, authorization, credentials or policy stopped the check — the opposite of evidence |
| `observation_inconclusive` | The procedure ran but established neither outcome |
| `observation_unsupported` | No verifier exists for the issue type |
| `observation_suspected` | The re-check produced no reproduction signal |
| `different_procedure` | A different contract (or contract version) cannot reverse the baseline |
| `no_captured_evidence` | The negative was not recorded with anything to compare, so it cannot be audited |
| `observation_not_recorded` | The attempt could not be written, so no evidence record stands behind the claim |

`STILL_PRESENT` (the issue reproduced again) outranks every earlier negative: the latest
post-claim attempt decides.

### Malformed input fails closed

A naive timestamp, an unknown proof status, a missing observation id or a missing claim identity
raises `FixGateError`. The gate does not skip a malformed record because it happens to sort late,
and it does not degrade an unknown status into "unproven" — that would hide a writer bug.

## The record

`runtime/fix_gate_store.py` + migration `050_remediation_gate.sql`:

- `remediation_claims` — one row per assertion (engagement, finding, instant), carrying the
  reproduced baseline it has to overturn. Re-recording the same claim is idempotent.
- `remediation_observations` — one row per re-execution attempt, with the canonical proof status,
  contract/verifier identity, evidence/control references and any blocked/error reason.

**Both tables refuse `UPDATE` and `DELETE`** (SQLite triggers; a `BEFORE UPDATE OR DELETE` trigger
on PostgreSQL). "A new evidence record per attempt, not a status edit" is therefore enforced by the
schema: a failed attempt cannot be rewritten into a pass, and the attempt that did not support the
claim cannot be deleted.

Why a new record was needed at all: `verification_results` normalises an identical payload to the
same digest, so a second identical `not_reproduced` run reuses the first row and never moves its
`created_at`. A genuine re-check after a fix would have been indistinguishable from a replay of the
original result. The observation table gives every attempt its own identity.

`decision_*` columns are a derived, advisory note of what the gate concluded from an attempt. The
verdict is always recomputed from the observations; the stored note is never authoritative.

Backends follow `runtime/closeout_store.py`: PostgreSQL when an engagement database is reachable,
SQLite otherwise, so the gate works in `--local` mode without Docker, Postgres or Redis.

## Ordering with Phase 6 and Phase 7

Hard ordering constraint 1 holds: the gate decides **whether to re-execute**, never **whether a
request is allowed**. It imports no scope, policy, pre-gate or AEE module (pinned by a test), and
`scope_reference` is echoed into the decision so a caller cannot drop the reference — but it is
never read as permission. A duplicate decision from Phase 7 is not authorization; a fix decision is
not either.

In `argus verify` the re-execution passes through the reproduction engine, which applies the
deterministic scope check before sending a request. The gate consumes the observation that path
produced.

## What changed in `argus verify`

The old classification was:

```python
elif verifier_confidence == "low" and not verified:
    entry["status"] = "NOT_REPRODUCED"   # then persisted as "FIXED"
```

A non-reproduction at low confidence was relabelled as fixed. That is exactly the shortcut this
phase exists to close. The command now:

1. captures the claim instant **before** re-executing;
2. derives the baseline from the finding's stored evidence using
   `database.verification_provenance.verifier_provenance_error` — the same rule the graph and
   finding persistence apply, so a scanner's `verified` flag is not a baseline;
3. records the observation, then reads the verdict back from the store (`store.evaluate`), so a
   claim that cannot be recorded cannot be reported fixed;
4. reports `still_present`, `fixed` and `unproven` as separate buckets, with the obstacle and reason
   on every unproven entry.

Findings are only written back for `still_present` and `fixed` (the pre-existing behaviour); every
attempt is recorded in the remediation store regardless.

## The other producer of `fixed`: scan diff and auto-close

`argus verify` was not the only path claiming a fix. Continuous monitoring compared two scans and
put every finding absent from the newer one into `CAT_FIXED`; `tasks/diff.py` then auto-closed
those rows (`closed_at`). No re-execution was involved — absence from a scan was treated as proof.

`ScanDiffEngine` now separates the two:

- **`not_observed`** — present in the previous scan, absent from this one, with no failure-to-pass
  verdict. Reported in the diff and `not_observed_count`, never closed.
- **`fixed`** — only when `runtime.fix_gate_store.gate_verdict_resolver` returns `fixed` for that
  finding: the latest claim in either engagement, recomputed by the gate. `tasks/diff.py`
  auto-closes this category and nothing else.

`classify_absent_finding` is a pure function (the verdicts may be a mapping or a resolver), so the
rule is testable without a database, and a finding with no id is never promoted — a claim cannot be
matched to it. An unreadable remediation store resolves to `""`, meaning "not fixed": a broken
store cannot close a finding.

## The 25% context reserve

The other Phase 10 item was present only in the TUI
(`session/overflow.ts` `usable()` plus `session/compaction.ts` `preserveRecentBudget`). The worker
path had no equivalent: `ReactAgent.get_context` trimmed observations against a fixed character
count and never considered the model's window.

`runtime/context_budget.py` supplies it:

- `ContextBudget(window, reserve_ratio=0.25, output_tokens=0)` — `reserved` is the **larger** of a
  quarter of the window and the caller's output cap; `usable = window - reserved`. A ratio of 0 or
  1 raises, so the reserve cannot be switched off.
- `context_window_for(model)` — a small prefix table (OpenAI, Anthropic, Gemini, DeepSeek), an
  `LLM_CONTEXT_WINDOW` operator override, and a conservative `DEFAULT_CONTEXT_WINDOW` for unknown
  models. A window that is too *large* under-reserves, so the fallback takes the smallest sensible
  value rather than an optimistic one.
- `estimate_tokens` (4 chars/token) and `fit_within` — a pure, contiguous recent-window trimmer.

`ReactAgent.get_context` now budgets `min(configured cap, budget.usable)` and uses `fit_within`.
The reserve is a ceiling, not a target: the configured `context_max_tokens` (6000) binds on large
windows, and the reserve binds when a provider's window is small (for example a self-hosted model
via `LLM_CONTEXT_WINDOW=8000`, leaving 6000 usable).

This also fixes a real bug in the old trim: it computed `approx_chars - len(summary)` and
**discarded the result**, so a large cumulative summary was not counted against the budget at all.

## Verification

Local, on the branch:

| Check | Result |
|---|---|
| `pytest tests/test_fix_gate.py` | **63 passed** |
| `pytest tests/test_scan_diff_engine.py` | **2 passed** (the new classification shape is covered in the gate suite) |
| `pytest tests/test_context_budget.py` | **33 passed** (reserve, model windows, trimming, agent integration) |
| `pytest tests/test_test_tooling.py` | **22 passed** (inventory regenerated) |
| `pytest tests/test_test_grouping.py` | **6 passed** (module assigned to `security`, `tools`, `database`, `scanning`) |
| `pytest tests/test_cli.py` | **74 passed** |
| `ruff check` on changed Python files | clean |
| `argus verify` end-to-end smoke (SQLite, mocked verifier) | 2 findings: 1 with a reproduced baseline reported **fixed**, 1 with no baseline reported **unproven**; 1 claim + 1 observation recorded, note `(not_reproduced, fixed, none)` |
| CI | **not run** — no PR yet |

The smoke test is not committed as a test: it drives the command through temporary SQLite stores and
a monkeypatched verifier, and the committed coverage is the gate, the store and the wiring helpers.

Not claimed: a live re-check against a real target, and the PostgreSQL migration has not been
executed (no reachable server in this session). The gate is proven over its own records; the
end-to-end reproduction path belongs to the binaries/target work tracked in the gaps register.

## Pre-existing failures fixed in the same branch

Two defects were present on `master` and blocked a clean verification run; both are test-harness
bugs, not gate behaviour.

1. **`test_orchestrator_integration.py` (9 failures).** Its autouse stub put `psycopg2`,
   `psycopg2.extras` and `psycopg2.extensions` in `sys.modules` but not `psycopg2.sql`, while
   `database/repositories/base.py` does `from psycopg2.sql import SQL, Identifier`. The stub is not
   a package, so the import failed before any test ran. Adding the submodule restores the module to
   53 passed, 1 skipped.
2. **An inherited `ARGUS_ALLOW_UNSCOPED=1` (5–6 order-dependent failures).** `celery_app` and
   `dispatch_task` call `load_dotenv()` at import; python-dotenv searches upward and, in a worktree
   without `argus-workers/.env`, reached the main checkout's `.env`. Every subsequent scope check
   then allowed an unscoped target, so `TestSupportedCategoriesRequireAuthorization` saw an allow
   where it asserts a block. `tests/conftest.py` now blocks dotenv before any test module imports
   and restores the authorization/execution environment variables after every test.

Consequence worth knowing: database-dependent tests no longer inherit `DATABASE_URL` from that
`.env`, so they skip instead of running against whatever server the developer's file names — the
same selection CI runs. No test was skipped or weakened to make a failure pass.

## Deliberate limits (still open)

1. **Observation deduplication** across tools/workers/passes remains partial (fingerprinting and
   embedding similarity exist); this increment did not change it.
2. **No CVE-specific contract** exists in the catalogue, so a CVE finding still stops at `PENDING`
   (Phase 2 behaviour, unchanged and correct).
3. The `verify` command still re-creates finding rows via `create_finding` rather than updating
   them — a pre-existing duplication bug this phase did not address, because changing the local
   finding store is outside the gate's contract.
4. **Monitoring auto-close needs a record to close against.** In a PostgreSQL deployment nothing
   produces remediation claims yet: `argus verify` always writes the SQLite chain, and the
   verification agent does not record claims. Until it does, `tasks/diff.py` reports
   `not_observed` and closes nothing — which is the correct fail-closed direction, not a silent
   success.
