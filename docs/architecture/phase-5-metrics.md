# Phase 5 — trustworthy assessment metrics: audit and proposed design

Status: **audit complete, design proposed, no implementation**. Phase 1 is merged
(`master` `65c4636c`). Nothing here is a metric yet; this document records what the
persisted data can and cannot support, and the smallest architecture that can produce
numbers a reviewer can trust.

## 1. The rule this design is held to

- Every number is computed from rows Argus already persists. No in-memory counters, no
  log scraping, no provider response that was not stored.
- **Verified is not suspected.** A suspicion produced by a model or a scanner is never
  counted as a verified finding, and the two are never added together.
- No parallel tracking system. If a metric needs data that is not persisted, the answer is
  either "not measured" or a single additive write on the existing path — never a second
  ledger that can disagree with the first.
- A metric that cannot be computed reliably is reported as unavailable, not estimated.

## 2. What already exists (inspected, with the write path)

| Store | Table / module | What it records | Written by |
|---|---|---|---|
| PostgreSQL `001` | `findings` | `engagement_id`, `type`, `severity`, `confidence`, `status`, `endpoint`, `evidence` (JSONB), `source_tool`, `phase`, `created_at`; unique `(engagement_id, endpoint, type, source_tool)` | `FindingRepository.create_finding` via `FindingPersistenceService` |
| SQLite (`--local`) | `findings` | same identity columns, `evidence` as JSON text, `status` default `UNVERIFIED`; same unique key | `sqlite_backend.create_finding` |
| PostgreSQL `048` | `verification_results` | `proof_status` (6-value CHECK), `contract_id/version`, `verifier_id/version`, `evidence_refs`, `control_refs`, `artifacts`, `payload_digest`, `created_at`; provenance CHECK for `reproduced` | `VerificationRepository.record`, called only by `VerificationAgent._persist_result` |
| PostgreSQL `012` | `agent_decisions` | `phase`, `iteration`, `tool_selected`, `was_fallback`, `input_tokens`, `output_tokens`, `cost_usd`, `created_at` | `AgentDecisionRepository.log_decision` from the ReAct loop |
| PostgreSQL `027` | `engagement_budget_usage` | one cumulative row per engagement: `llm_calls`, `llm_failures`, `llm_fallbacks`, `input_tokens`, `output_tokens`, `cost_usd`, `cost_known`, `tool_calls`, `request_count` | `PostgresBudgetLedgerStore.save` (UPSERT) |
| PostgreSQL `005`/`010` | `tool_metrics` | `tool_name`, `success`, `duration_ms`, `engagement_id`, `created_at` | `ToolMetricsRepository.record_metric` from `ToolRunner` |
| PostgreSQL `001` | `engagements` | `started_at`, `completed_at`, `status`, `target` | engagement lifecycle |

The canonical proof vocabulary is already shared: `tools/verification/proof_status.py`
(`suspected`, `reproduced`, `not_reproduced`, `inconclusive`, `unsupported`, `blocked`) and
`database/verification_provenance.py`, which downgrades a `CONFIRMED`/`VERIFIED` finding to
`PENDING` unless its evidence records a verifier. Findings written by neither verifier are
suspicions by construction.

## 3. Gaps that block trustworthy metrics

1. **No pass identity.** Nothing in `findings`, `verification_results` or `agent_decisions`
   names the bounded execution ("assessment pass") that produced the row. `phase` is reused
   on resume and timestamps cannot separate two workers writing in the same second. Any
   per-pass metric built without a pass id would be inferred, not measured.
2. **No token↔finding link.** `engagement_budget_usage` is exact per engagement and
   `agent_decisions` per call, but neither names the finding a call produced. "Tokens per
   finding" cannot be computed today.
3. **Two verification paths, one audit row.** The orchestrator first runs the
   `finding_verifier` HTTP probes, then hands the same candidates to `VerificationAgent`,
   which is the only production caller of `VerificationRepository.record`. A direct
   `argus verify` (`cli/cmd/verify.py`) or the `run_finding_verifier` script can verify a
   finding without writing a `verification_results` row. A metric that reads only that table
   would silently undercount results produced outside the agent path.
4. **Duplicate rate is not measurable.** `create_finding` relies on the database unique key
   to merge duplicates; only the surviving row is stored and the key is not a column. The
   earlier draft of this document wrongly assumed a persisted `dedup_key`. Counting
   duplicates would require recording every report attempt — a write, not a query.
5. **No provider/model on decisions.** The values exist at call time in `llm_client.py` but
   are only logged. Per-model/per-provider performance is therefore partial.
6. **Local mode is narrower.** SQLite has no `verification_results` and no budget table, and
   non-UUID engagement ids keep the ledger in memory. Verified metrics are PostgreSQL-only
   and must say so instead of returning zero.

## 4. Proposed smallest architecture

One read-only module, `argus-workers/metrics/assessment_metrics.py`, exposing
`compute_assessment_metrics(engagement_id) -> AssessmentMetrics`. It queries the existing
tables/repositories in one engagement scope and returns a report with named buckets. It
writes nothing, caches nothing, and introduces no new table, event stream or counter in
version 1.

### 4.1 Version 1 — computable from persisted rows today

| Metric | Definition (single engagement) | Source |
|---|---|---|
| `verified` | distinct `finding_id` with at least one `proof_status = 'reproduced'` attempt | `verification_results` |
| `suspected` | findings with no `reproduced` attempt (includes `PENDING`/`UNVERIFIED` and probe-only confirmations) | `findings` LEFT JOIN `verification_results` |
| `rejected` | distinct findings whose latest completed attempt is `not_reproduced` and no later `reproduced` | `verification_results` |
| `not_measured` | distinct findings whose attempts are only `blocked`, `unsupported` or `inconclusive` | `verification_results` |
| `unassigned` | findings not linked to any attempt; reported separately, never merged into another bucket | `findings` |
| `validation_success_rate` | `reproduced / (reproduced + not_reproduced + inconclusive)` over attempts | `verification_results` |
| `time_to_first_verified` | `MIN(reproduced.created_at) − engagements.started_at` | both |
| `findings_per_surface` | findings grouped by the normalized host of `findings.endpoint` | `findings` |
| `tool_success_rate` | successes / executions per `tool_name` | `tool_metrics` |
| `tokens`, `cost`, `llm_fallbacks` | cumulative values and `cost_known` for the engagement | `engagement_budget_usage` |
| `fallback_rate` | `llm_fallbacks / llm_calls` (unavailable when `llm_calls = 0`) | `engagement_budget_usage` |

`blocked`, `unsupported` and `inconclusive` are outcomes, not negatives: they stay out of the
validation denominator, exactly as `ProofStatus.NON_NEGATIVE_STATUSES` defines. `suspected`
is derived by absence of a reproduced attempt, so verified and suspected are disjoint by
construction rather than by a caller remembering to subtract.

### 4.2 Version 2 — requires one additive migration (not in v1)

Only if the per-pass and per-finding token metrics are still wanted after v1:

1. `assessment_passes (id, engagement_id, phase, target, started_at, completed_at, status)`
   plus nullable `pass_id` on `findings` and `verification_results`. Writers that do not
   know a pass write `NULL`; the metric reports those rows as unassigned. It never guesses.
2. `provider` and `model` on `agent_decisions`, written at call time.

Per-finding token attribution needs either `pass_id` on `agent_decisions` (cheap, exact per
pass) or a `finding_id`/`decision_id` link on the decision that produced the finding
(exact per finding). Choose one per metric; do not add both speculatively.

**Duplicate finding rate** is deferred indefinitely unless report attempts are worth storing
for their own sake. Persisted survivors cannot reconstruct how many duplicates were merged,
and a timestamp-based guess would violate the rule in §1.

### 4.3 Explicit non-goals for v1

No dashboard, no TUI surface, no metrics event bus, no model latency, no "AI confidence" as
a verification signal, and no metric that scores an engagement on suspicions.

## 5. Invariants the implementation must test

1. `verified ∩ suspected = ∅` for the same finding.
2. A `reproduced` row without contract/verifier provenance cannot exist (DB CHECK) and is
   rejected by the reader if it appears anyway.
3. `blocked`/`unsupported`/`inconclusive` never enter the negative denominator.
4. Computing twice over the same rows returns identical numbers (no clock, no counters).
5. PostgreSQL returns numbers; SQLite returns an explicit `unavailable` for verified metrics,
   not `0`.
6. Every query is engagement-scoped; no cross-engagement read without the existing org
   authorization.

## 6. Implementation order (after approval)

1. `assessment_metrics` read-only module + unit tests on fixture rows (PostgreSQL test
   setup already exists; no live engagement required).
2. A CLI/report surface only if requested separately; the module is the deliverable.
3. Version 2 as its own migration/PR, with the pass id written before any per-pass metric is
   exposed.

## 7. What the audit changes about the earlier plan

The earlier sketch in this file assumed a stored `dedup_key`, a single verification write
path, and pass derivation from `phase` + timestamps. All three are wrong: the key is a
database constraint with no column, the probe path does not persist audit rows, and pass
identity does not exist. Version 1 is therefore narrower than the sketch and honest about
what it cannot measure.
