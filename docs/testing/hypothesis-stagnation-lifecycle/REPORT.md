# Hypothesis lifecycle, stagnation and replanning remediation report

Branch: `fix/hypothesis-stagnation-lifecycle`
Base: `6aef14b5` (`master`)
Worktree: `.worktrees/hypothesis-stagnation-lifecycle`

## Pre-implementation audit (broken paths)

1. `argus-workers/supervision/progress.py`
   - `upsert_hypothesis` defaulted to `hyp-{new_id('h')}` =
     `hyp-h-<uuid>`. In PostgreSQL that string was inserted into
     `hypotheses.id`, which migration 019 declares as `UUID`. That is the
     logged `hyp-h-274239a6-...` UUID error.
   - Hypothesis lookups/updates matched only `id`, so a readable reference
     could not be resolved after switching to UUID primary keys.
   - No validated lifecycle transition or canonical evidence-link table
     existed for this hypothesis store.
2. `argus-workers/tools/run_intel_brief.py`
   - `update_brief_stagnation` used `with db_cursor(...) as (_conn, cursor)`.
     `db_cursor` yields one cursor, so the PostgreSQL branch failed with
     "no results to fetch" and was swallowed as `tracked: false`, `checks: 0`.
   - `_local_hypotheses` called `HypothesisRepository.get_by_engagement(...,
     limit=100)`, but the repository did not accept `limit`; the exception was
     swallowed as an empty queue.
   - The brief fingerprint stagnation result was computed but never passed to
     the supervision/replan path, so detection did not trigger a replan.
3. `argus-workers/database/repositories/hypothesis_repository.py`
   - Inserted caller-provided ids directly into a UUID column, did not accept
     `limit`, and did not store structured hypothesis fields or a readable
     reference.
4. `argus-workers/database/migrations/019_add_hypotheses.sql`
   - `hypotheses.status` CHECK allowed only `UNVERIFIED/CONFIRMED/REJECTED`,
     blocking the required lifecycle states.
5. `argus-workers/investigation_intelligence/offensive_hypotheses.py`
   - Generated `hyp:<digest>` as `id` instead of keeping the readable reference
     separate from the UUID key.
6. Environment limitation: no PostgreSQL server, Docker, or `pgserver` wheel
   for Python 3.13 is available. Live verification ran against the real Argus
   Python runtime with the local SQLite engagement store. PostgreSQL migration
   and repository paths were checked by unit/migration tests only.

## Changes

- `supervision/progress.py`: UUID identifiers with stable UUIDv5 for
  PostgreSQL, readable `hypothesis_ref`, lookup by id or reference, lifecycle
  transition table/history, canonical evidence links with cross-engagement
  rejection, test-outcome mapping that never treats blocked/failed calls as
  refutation, and `external_stagnation` ingestion into `replan_investigation`.
- `supervision/schema.py`: additive SQLite columns and
  `hypothesis_history` / `hypothesis_evidence` tables.
- `database/migrations/080_hypothesis_lifecycle_and_stagnation.sql`: additive
  PostgreSQL columns, widened status constraint, history and evidence tables.
- `database/repositories/hypothesis_repository.py`: UUID normalization with
  readable reference, structured columns, `limit` support, idempotent
  conflicts, expanded allowed update columns and status validation.
- `database/investigation_repository.py`: `hypothesis_ref` storage.
- `investigation_intelligence/offensive_hypotheses.py`: UUIDv5 hypothesis id
  plus separate `hypothesis_ref`.
- `tools/run_intel_brief.py`: fixed PostgreSQL cursor usage, explicit
  stagnation statuses (`progress`, `stagnant`, `no_data`, `disabled`,
  `unavailable`), configurable check threshold
  (`ARGUS_STAGNATION_MIN_CHECKS`), disabled flag, and automatic replan trigger
  from brief stagnation with existing cooldown/budget safeguards.

## Verification

- Automated: `tests/test_hypothesis_stagnation_lifecycle.py` (7 tests) and the
  existing brief/supervision/hypothesis/replan/migration suites passed;
  PostgreSQL-marked tests skipped because no server/pgserver is available.
- Live tmux: session `argus-hyp-stag-live` ran
  `scripts/verify_hypothesis_stagnation_live.py` against the real Argus
  runtime and a real SQLite engagement database. Transcript and structured
  output are in this directory. This is not a full CLI/TUI test and not a
  PostgreSQL test.

## Acceptance criteria status

See the final implementation report in the conversation for the honest
per-criterion status.
