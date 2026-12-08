# Phase 3 — Evidence-gated memory: invalidation, cold reader and retention

Programme entry: [`source-integration-roadmap.md`](./source-integration-roadmap.md) §Phase 3.
Worktree: `.worktrees/phase-3-memory`, branch `feat/phase-3-memory-invalidation`, cut from
`master` `1e1275d7`.

The roadmap's Phase 3 matrix named two missing rows and one deliberate deferral:

| Row | Roadmap status before this phase | Owner of the gap |
|---|---|---|
| Expiry / invalidation conditions | Missing | this phase |
| Memory death conditions (expiry, target change, disproof, superseding evidence) | Missing | this phase |
| Cold-reader verification (independent reader, no original reasoning) | Missing | this phase |
| `memory-gc --apply` | deferred by Phase 4 to "the Phase 3 invalidation model" | this phase defines the library operation; Phase 4 owns the command |
| Deletion / retention | not assigned to any phase | this phase, bounded to re-derivable state |

## 1. Audit: what already works

Verified by reading the code and running its tests, not by the shape of a file name.

| Primitive | Where | What it actually guarantees |
|---|---|---|
| Append-only journal | `agent/continuity_repository.py`, `042`, `045` | One ordered, per-engagement event stream; idempotent appends by key; no delete path exists |
| Deterministic reduction | `agent/continuity_memory.py` (`_REDUCERS`, `apply_event`) | Memory is a pure function of the journal; no clock, no model, no I/O inside a reducer |
| Snapshot + cursor invariant | `045` (`agent_continuity_memory`) | Snapshot and `covered_through_sequence` are written in one statement and the cursor cannot move backwards |
| Versioned compaction | `agent/continuity_compactor.py`, `046` | Replayable projections keyed by `(engagement, sequence, schema_version)`; journal is untouched; an unsupported schema version is refused rather than guessed at |
| Recovery identity + authorization | `agent/continuity_session.py::recover` | A resumed run must match both `continuity_id` and the recorded scope fingerprint, or it refuses |
| Scope reference comparison | `tools/effective_scope.py::compare_scope_reference` | Stable fingerprint over policy + domains + ip ranges; unverifiable reference is a mismatch, never a pass |
| Proof vocabulary | `048` (`verification_results`), `database/repositories/verification_repository.py` | Six canonical proof statuses, per-attempt rows, verifier identity, evidence refs; a repeat is a new row, not an overwrite |
| Read-only evidence index | `runtime/pre_gate.py` (`default_verifications_reader`, `_verification_items`) | Fails closed in local mode instead of returning an empty list as "no evidence" |
| Finding identity | `agent/continuity_memory.py::_finding_key` | Canonical id when present; structured fallback flagged `unidentified` rather than merged |
| Proof-gated confirmation | `agent/continuity_memory.py::_finding_proof_fields` | `confirmed` needs CONFIRMED + reproduced + a named verifier; `verified: true` alone is not proof |

## 2. Audit: what was genuinely missing

1. **Nothing ever expires.** A finding recorded at sequence 10 was still rendered as
   `[confirmed]` a week later with no age check anywhere.
2. **Memory never noticed that its evidence was contradicted.** `verification_results` could
   hold a `not_reproduced` attempt for a finding while `EngagementMemory.findings` kept
   `confirmed: True` forever — `_record_finding` explicitly refuses to clear a confirmation.
   Nothing in the memory path read verification rows at all.
3. **Nothing re-checked a snapshot against the journal.** `ContinuityMemory.reconstruct` trusts
   the stored snapshot and replays only the tail. A snapshot that lost, gained or altered an
   entry was indistinguishable from a correct one.
4. **No independent reading pass.** Nothing reconstructed from durable storage and verified
   provenance without the process that wrote it; the compaction render was produced by the same
   code that produced the snapshot.
5. **No retention boundary.** `agent_continuity_compactions` grew without limit and no code said
   which rows were safe to drop.

## 3. Design: where the model fits

The model is a **library evaluated at the memory→consumer boundary**, not a new store and not a
new service. Three pieces, in dependency order:

```
journal (append-only)            verification_results (proof rows)
        │                                    │
        └────────► ContinuityMemory.reconstruct (existing)
                             │
                    EngagementMemory (existing)
                             │
             agent/memory_invalidation.py  ── pure, deterministic rules
                             │
                 InvalidationReport ─┬─► agent/memory_invalidation_store.py (append-only decisions)
                                     ├─► agent/continuity_session.py (RecoveryOutcome.usable_memory)
                                     ├─► agent/memory_cold_reader.py (independent verification pass)
                                     └─► agent/memory_retention.py (bounded snapshot pruning)
```

`MemoryInvalidator.evaluate` is a pure function of `(memory, journal clock, authorization,
verification rows, policy, now)`. The same inputs always produce the same decisions, so a
verdict can be re-derived and audited later. It never mutates the memory it reads.

Rules, in evaluation order, first match wins. A decision is `valid`, `invalidated`, `superseded`
or `unverifiable`; only `valid` is trusted.

| # | Reason | Applies to | Condition | Never triggered by |
|---|---|---|---|---|
| 1 | `unverifiable` | any entry bound to a target | engagement authorization is `deny_all` or `unavailable`; a naive or missing recording time while a TTL applies; verification evidence exists but the entry has no recording time | a missing scope for an entry with no host |
| 2 | `expired` | finding, hypothesis, observation | `now - recorded_at >= ttl` for that class (boundary inclusive); the time comes from the entry or, failing that, the journal clock for its sequence | a TTL that is `None` |
| 3 | `authorization_changed` | entries whose host is identifiable | the scope is authorized and no entry in `domains`/`ipRanges` covers that host, scheme and port | a sibling host still in scope, or any entry without a host |
| 4 | `disproved` | finding | a `not_reproduced` attempt with a named verifier, an explicit `completed: true`, recorded at or after the entry's own sighting | `inconclusive`, `blocked`, `unsupported`, `suspected`, a failed scan, an incomplete row, a row whose completion flag is missing, a missing row |
| 5 | `superseded` | finding | a newer authoritative (`reproduced`) attempt exists for the same `finding_id` **and the entry recorded a different proof status**, so the entry's evidence, not the finding, is out of date | an attempt older than the entry, another finding, or a re-verification that reached the same conclusion |
| 6 | `evidence_missing` | finding claimed `confirmed` | no verification row for its `finding_id` | an unconfirmed finding |

**The four documented death conditions.**

* **Expiry** is age against a per-class lifetime. Timestamps must be timezone-aware ISO-8601;
  a naive value is `unverifiable`, never assumed to be UTC. The comparison instant is supplied
  by the caller (`now`), so a test or an audit can pin it.
* **Target configuration** is the engagement's authorization configuration: policy, domains and
  IP ranges. Those are the only fields that can make target-bound memory stale, and the check is
  per entry host, so removing one host invalidates that host's memory while an unrelated host
  stays valid. A change to any other setting (budgets, model, rate limits, scan options) cannot
  invalidate memory because the rule never reads it. The recorded `authority_fingerprint` is the
  existing `scope_fingerprint` hash, and no raw scope entry or secret is stored on a decision.
  The target handed to the shared typed matcher is rebuilt with its scheme, host and port; an
  IPv6 literal keeps its brackets (`https://[2001:db8::1]:8443`), because the unbracketed form is
  not a valid authority and would make a still-authorized finding look out of scope. Bracketed
  IPv6 scope entries are parsed as hosts by `tools/scope_validator.parse_scope_entry` rather than
  falling through to the glob path.
* **Disproof** requires a named-verifier attempt that contradicts the finding, is explicitly
  marked `completed: true`, and is at least as new as the entry. Absence of evidence, an
  inconclusive result, a blocked/unsupported verdict, a failed scan, an incomplete row or a row
  whose completion flag is absent can never disprove. The verification reader selects
  `completed`; a missing value is not treated as completion.
* **Supersession** requires a newer authoritative reproduction of the *same* `finding_id` that
  changes the recorded claim. The decision names the replacing attempt in `superseded_by` and
  carries its evidence references; the finding stays in the usable view (visible, with its
  replacement named) because the claim itself may still hold.

The vocabulary is closed (`INVALIDATION_REASONS`, `TRUSTED_STATES`), so a caller cannot invent a
state or promote one to trusted. Verdicts are recorded append-only in
`agent_memory_invalidations` (migration `050_memory_invalidation.sql`), keyed by
`(engagement_id, digest)`: re-evaluating the same record under the same policy inserts nothing,
while a changed verdict is a new row beside the old one. In SQLite the append-only property is
enforced by three triggers per table, not two: `UPDATE` and `DELETE` are refused, and a
duplicate-key `BEFORE INSERT` guard refuses `INSERT OR REPLACE`. The guard is necessary because
SQLite resolves a `REPLACE` conflict by deleting the existing row, and that implicit delete does
not fire `DELETE` triggers unless `recursive_triggers` is enabled. The store therefore inserts
with `WHERE NOT EXISTS` instead of `ON CONFLICT DO NOTHING`, so an idempotent re-record inserts
zero rows without ever entering conflict resolution. PostgreSQL needs no equivalent: it has no
`REPLACE` statement, and `ON CONFLICT DO UPDATE` fires the `UPDATE` row trigger.

## 4. Design: the cold reader

`agent/memory_cold_reader.py` answers one question: *given only durable storage, is this memory
still what the record says it is?*

1. Open fresh journal and snapshot handles (never the process-wide singletons). The default
   snapshot factory is `open_snapshot_store`, which always constructs a new handle; it is not
   `get_snapshot_store`, whose zero-argument form returns the cached singleton. The reader owns
   the handle it opens and closes it as soon as the snapshot row has been materialized, so
   repeated reads do not accumulate connections. An injected factory must return a handle the
   reader may close.
2. Full replay from sequence 0 → the current authoritative memory, plus a sequence→timestamp
   clock.
3. Load the stored snapshot. Rebuild a second time from sequence 0 to **the sequence the
   snapshot claims to cover**, and compare canonical projections at that boundary. The compared
   fields include identity, sequence, title, **type**, endpoint, severity, parameter, source
   tool, confirmation and proof status, verifier and evidence refs. A snapshot that keeps a
   finding id but changes its type, endpoint or proof status is therefore a mismatch.
4. Replay the tail from the stored snapshot to the journal head; it must reach that head with no
   replay problems. Normal journal growth after compaction is **not** a mismatch — the snapshot
   is a projection at its own boundary, not of the live tail.
5. Report provenance failures instead of repairing them:
   * `snapshot_only` — an entry in the snapshot with no journal event behind it;
   * `divergent` — the snapshot and the replay at its boundary disagree about one or more named
     fields;
   * `journal_only` — the snapshot is missing an entry the journal holds at the sequence the
     snapshot covers;
   * `ahead_of_journal` — the snapshot claims coverage the journal does not have.
   Any mismatch makes the inspection incomplete and withholds the usable view.
6. Read `verification_results` and evaluate the invalidation rules against the replayed memory.
   An unreadable evidence store is `None` (unknown), distinct from `[]` (read, empty).
7. Return one report whose `usable_memory` contains **only** `valid` entries. Every other failure
   mode (unreadable journal, unreadable snapshot, empty journal, replay cap exceeded, missing
   authorization) also returns an incomplete report with no usable view.

`ColdReader.read(persist=False)` is read-only by default. With `persist=True` it appends the
verdicts through `invalidation_store_factory` — a reader opened over an explicit database must
pass a factory for that same database, or the verdict would be recorded where the journal it
describes is not.

## 5. Design: retention and deletion

Invalidation and deletion are different operations and stay different.

* **Never deleted:** journal events, verification rows, invalidation decisions, retention
  records. All four are the evidence trail.
* **Never deleted:** memory entries. An invalidated entry remains in the snapshot and in the
  journal; it is filtered out of `usable_memory`. "Invalidated" and "deleted" are different
  answers and must not be confused.
* **Deletable:** superseded compaction snapshots — rows in `agent_continuity_compactions` below
  the newest `keep` sequence generations. They are projections, re-derivable by replaying the
  journal, which is retained in full.
* The destructive entry point used by retention is `delete_sequences(engagement_id, sequences)`,
  which removes exactly the generations the plan verified. `delete_superseded(engagement_id,
  keep)` remains a narrower helper for callers that only have a window; it refuses `keep < 1`,
  never removes the newest generation, keeps every schema version of a retained sequence, and
  reports exactly the rows it removed. Using exact sequences means a snapshot arriving between
  plan and apply cannot widen deletion to an unverified generation.
* `agent/memory_retention.py` exposes `plan()` (dry run, the default) and `apply(confirm=True)`.
  `apply()` writes a **plan** record before deleting and a separate **completion** record after,
  naming the rows actually removed. `applied` is true only when at least one row was removed. If
  another retention worker pruned the same generations between plan and apply, the store removes
  nothing, the pass reports `applied=False`, leaves only the plan record, and writes no prune
  record. A failure to write the completion record does not undo a completed deletion, but it is
  reported as a problem rather than hidden. It refuses when the journal has no events for the
  engagement, because a projection that cannot be rebuilt is not a cache.
* A nonzero journal sequence is not proof of rebuildability. Before a plan becomes prunable it
  verifies that the journal sequence is continuous from 1 to its head, that a fresh replay
  reaches that head with no problems, that every sequence being pruned can be rebuilt from the
  journal, and that the newest retained snapshot plus the journal tail reaches the head. Any
  failure blocks the plan and `apply()` deletes nothing.

Phase 4's `memory-gc` command remains Phase 4 work: it must call `plan()` by default and
`apply(confirm=True)` only for an explicit destructive invocation. There is no unrestricted
delete API.

## 6. Consumer contract

* `RecoveryOutcome.memory` is the complete reconstructed record; `RecoveryOutcome.usable_memory`
  is the same memory minus entries the resume-time pass rejected, and `invalidations` lists what
  was rejected and why. A consumer that renders knowledge into a decision must use the usable
  view.
* The resume-time policy is `PROVENANCE_ONLY_POLICY`: authorization coverage and structural
  checks, with no expiry and no verification-table read. Expiry, disproof and supersession are
  re-derived by the cold reader, which is an explicit, auditable pass.
* The MCP resume path already refuses to resume on incomplete reconstruction, unavailable
  authorization or an evaluation failure; it does not currently render memory into the model
  context, so no invalid entry reaches a decision through that path today. When a renderer is
  wired in, it must take the invalidation report and must not print rejected entries as
  confirmed. That wiring is Phase 11 integration work, not Phase 3.
* **Phase 11 merge condition:** the live prompt path must consume `usable_memory` (or an
  equivalent report-filtered view) and must never fall back to unfiltered historical memory when
  validity is unknown. An incomplete inspection has no usable view; a renderer must omit memory
  rather than print the unfiltered record.
* **Phase 11 snapshot-integrity condition:** consuming `usable_memory` is not sufficient on its
  own. `ContinuitySession.recover()` reconstructs from the latest snapshot and journal tail and
  applies the structural invalidation rules; it does not run the cold reader, so an altered
  snapshot can survive those rules. Before memory is rendered into a model context, Phase 11
  must derive it from a pass that verified the stored snapshot against the journal at the
  snapshot's boundary and replayed the tail to the head (the cold reader's checks, or an
  equivalent integrity verdict carried with the memory). `RecoveryOutcome.usable_memory` does not
  carry that verdict today.

## 7. Verification evidence

Run from `argus-workers/` on Python 3.13:

```
python -m pytest tests/test_memory_invalidation.py tests/test_memory_cold_reader.py \
    tests/test_memory_retention.py -q
# 104 passed, 1 skipped

python -m pytest tests/test_memory_invalidation.py tests/test_memory_cold_reader.py \
    tests/test_memory_retention.py tests/test_continuity_lifecycle.py \
    tests/test_agent_continuity_context.py tests/test_agent_continuity_memory.py \
    tests/test_agent_continuity_compaction.py -q
# 175 passed, 10 skipped  (no ARGUS_TEST_DATABASE_URL)
# 185 passed             (real PostgreSQL, see below)

# With all migrations applied to a real PostgreSQL 16 (pgserver):
python -m pytest tests/test_memory_invalidation.py::test_postgres_store_is_append_only -q
# 1 passed, twice in a row against the same database

python -m ruff check <the changed/new Python files>
# All checks passed
```

The PostgreSQL append-only-trigger test was run against a real PostgreSQL 16 started by
`pgserver`: every migration (including `050_memory_invalidation.sql`) was applied, and the test
inserted a verdict and a retention record and then attempted `UPDATE` and `DELETE` on both
tables. All four statements raised the migration's trigger exception. It was run twice against
the same database (fresh identifiers each time), so the check is repeatable rather than a
one-shot pass. `pgserver` has no Python 3.13 wheel, so the server was started from a temporary
Python 3.12 helper environment while the test itself ran under the project's 3.13 environment.
That helper environment was removed afterwards and is not part of the repository.

The cold reader is verified at four levels: fresh handles over the same database after every
seeding object is closed; normal journal growth after a snapshot remains a complete read; a full
read from a **separate Python process** that asserts a disproved finding is excluded and its
evidence named; and doctored snapshots that add an entry, lose an entry covered by the snapshot,
claim impossible coverage or alter a content field — including finding `type` — are rejected. A
tracking factory proves the reader closes the snapshot handle it opened, and the default factory
is asserted to be the uncached `open_snapshot_store`. SQLite append-only enforcement is tested by
direct `UPDATE`, `DELETE` and `INSERT OR REPLACE` statements against both tables. IPv6
authorization is tested end to end, including a bracketed origin, a bracketed host grant and a
rejection on a port the scope does not cover. Retention tests cover a gapped journal, an
unreplayable event, a failed plan write, a losing worker that must not report a prune, a
completion-record failure after a real deletion, and multiple schema versions of one sequence
counting as one generation.

## 8. Remaining limitations

* The PostgreSQL append-only triggers of migration `050` are verified against a real PostgreSQL
  16 (see §7). The PostgreSQL *store* read/write methods are exercised only through that trigger
  test; the SQLite backend carries the broader store test coverage.
* The live model prompt does not consume `usable_memory` yet (see §6). The invalidation model is
  enforced at every explicit read and at resume, not retrofitted into an existing renderer.
  Phase 11 must satisfy the merge condition in §6 and must not fall back to unfiltered memory.
* Retention verifies the retained snapshot path it can read with this schema version. An older
  schema version is kept alongside the retained generation but is not independently restored by
  the plan, because this process refuses to interpret a schema version it does not understand.
* The full `argus-workers` suite was not run for this branch. The memory, continuity and
  retention groups were run locally, plus ruff and the changed scope-parser tests. GitHub CI is
  dispatched on the feature branch; the workflow run identifiers are recorded in the branch
  history rather than here.
