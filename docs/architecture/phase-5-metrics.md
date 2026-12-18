# Phase 5 — trustworthy assessment metrics: metric contract

Status: **approved contract, implemented v1, merged and verified.** Phase 1 is merged
(`master` `65c4636c`); implementation landed at `e2ae5230`, database-free contract coverage at
`c0c6560b`, and the final review fixes at `4ba7b9dc`.
PR #50 is merged into `master` at `4b8ed29b`; every CI job on that merge commit passed, with
the two opt-in full-suite jobs skipped. `master` has since moved on to `87c7ffcd`; the module
(`metrics/assessment_metrics.py`, 774 lines) and its tests (`tests/test_assessment_metrics.py`,
41 test functions including the `requires_db` fixtures) are unchanged in contract.

This document replaces the earlier sketch. Where the two disagree, this one wins. It is the
contract the implementation in `metrics/assessment_metrics.py` is reviewed against.

## 0. The rule every number is held to

- Every value comes from rows Argus already persists. No in-memory counters, no log scraping,
  no provider response that was not stored.
- **Verified is not suspected.** A suspicion — a model's claim, a scanner's flag, a confidence
  score — is never counted as a verified finding, and never added to one.
- No second tracking system. If a number needs data that is not persisted, the answer is
  `unavailable` or a single additive write on the existing path — not a parallel ledger that can
  disagree with the first.
- A number that cannot be computed reliably is reported as unavailable, never estimated and
  never as `0`.
- Read-only: engagement-scoped, no writes, no cache, no background job, no event stream.

Throughout, **verification result** and **verification attempt** mean one row of
`verification_results`. Nothing else is called a verification result. Data produced by paths
that do not write that table is named in §2 and excluded, not silently missing.

## 1. Persisted stores this contract may read

| Store | Columns read here | Written by |
|---|---|---|
| PostgreSQL `001` `findings` | `id UUID`, `engagement_id UUID`, `type`, `severity`, `status TEXT DEFAULT 'PENDING'`, `confidence REAL`, `endpoint TEXT`, `evidence JSONB`, `source_tool TEXT`, `phase`, `created_at` | `FindingRepository.create_finding`, `FindingPersistenceService` |
| SQLite `findings` | same identity columns, `evidence` as JSON text, no verification table | `sqlite_backend.SQLiteFindingRepo.create_finding` |
| PostgreSQL `048` `verification_results` | `engagement_id TEXT`, `finding_id TEXT DEFAULT ''`, `contract_id/version`, `verifier_id/version`, `proof_status` (six-value CHECK), `reproduced BOOLEAN`, `supported`, `completed`, `evidence_refs JSONB`, `control_refs JSONB`, `artifacts JSONB`, `error`, `blocked_reason`, `payload_digest`, `created_at`; CHECK `verification_results_provenance_required` forces contract+verifier identity when `proof_status='reproduced'` | `VerificationRepository.record`, called only by `VerificationAgent._persist_result` |
| PostgreSQL `027` `engagement_budget_usage` | one row per engagement: `deadline_at`, `llm_calls`, `llm_failures`, `llm_fallbacks`, `llm_malformed`, `input_tokens`, `output_tokens`, `cost_usd`, `cost_known`, `tool_calls`, `request_count`, `created_at`, `updated_at` | `PostgresBudgetLedgerStore.save` (UPSERT) from `EngagementBudgetLedger` |
| PostgreSQL `012` `agent_decisions` | `engagement_id`, `phase`, `iteration`, `tool_selected`, `was_fallback`, `input_tokens`, `output_tokens`, `cost_usd`, `created_at` | `AgentDecisionRepository.log_decision` |
| PostgreSQL `005`/`010` `tool_metrics` | `tool_name`, `success BOOLEAN`, `duration_ms`, `engagement_id UUID NULL`, `created_at` | `ToolMetricsRepository.record_metric` |
| PostgreSQL `001`/`022`/`043` `engagements` | `started_at`, `resumed_at`, `completed_at`, `target`, `target_url`, `status` | engagement lifecycle, first phase claims `started_at` |

Two type mismatches matter for every join and are part of the contract, not an
implementation detail: `findings.id`/`findings.engagement_id` are `UUID`, while
`verification_results.finding_id`/`engagement_id` are `TEXT`. A join must cast the findings
side (`f.id::text = vr.finding_id`, `f.engagement_id::text = vr.engagement_id`) or PostgreSQL
raises `operator does not exist: text = uuid`.

Audited and excluded (§2): the TUI's SQLite store
(`Argus-Tui/packages/opencode/src/argus/engagement/schema.sql.ts`) keeps `findings` with
`status`, `confidence` and a `negative` boolean, plus `evidence_packages`/`artifacts` (sha256);
`tui/scan-store.ts` keeps verification progress counters only. Neither stores a verification
attempt or a `proof_status`, so neither is a source here — and the `negative` flag is a claim,
not a completed negative.

## 2. Audit: every verification entry point

| Entry point | Where | Persists `verification_results` | Persists the finding verdict | What is lost |
|---|---|---|---|---|
| Verification agent (orchestrator → MCP `verification_agent`) | `orchestrator.run_verification` phase 1b; `tools/verification_agent.py` | **Yes**, best-effort: `_persist_result` → `VerificationRepository.record` | **Yes**: `_persist_verification_results` → `_save_findings` | A database or import failure returns `None` and only logs, so a `CONFIRMED` finding can exist with no attempt behind it |
| HTTP probe pass (same phase, before the agent) | `orchestrator.run_verification` phase 1; `tools/finding_verifier.verify_finding` | **No** | Only on success, in memory (`finding["_verified"]`); the pass never calls the persistence helper itself | `_verify_finding` returns `None` unless `verified` is true, so every `not_reproduced`, `blocked`, `unsupported` and `inconclusive` probe outcome is discarded |
| `argus verify` (remediation diff) | `cli/cmd/verify.py` | **No** | Writes `evidence.remediation_verification.status = FIXED` when the verifier returns low confidence — the value it returns for every non-reproduced status — and re-upserts the finding | The attempt is invisible to `verification_results`; "FIXED" is a claim with `confidence=0.15`, not a completed negative. A transient failure is reported as "fixed" |
| Local auto-verify after scan | `cli/_local_mode.py::_auto_verify_findings` | **No** (SQLite has no table) | **Yes**, via `promote_finding` + SQLite upsert | Called with no contract and no evidence refs, so a real reproduction cannot reach `CONFIRMED`, and a low-confidence non-reproduction reaches `REJECTED` from the confidence branch alone. Local/`--local` only |
| MCP `finding_verifier` wrapper | `tools/scripts/run_finding_verifier.py` | **No** | **No** | Returns JSON to the caller; nothing is recorded |
| TypeScript browser verifier | `Argus-Tui/.../browser/proof.ts` → `workflow-runner.ts` → MCP `verification_record` | **Yes**: validated against the shared contract and written through `VerificationRepository.record` | Sets a per-finding `proofStatus` only after the Python row is persisted; a refused proof stays inconclusive and cannot be promoted | The `negative` flag remains a claim, not a completed negative, and is never counted |

Consequences the contract has to live with, stated rather than papered over:

- Only one path persists attempts, and it persists them best-effort. `verified_findings` is
  therefore **agent-path verified**, which is what §4.1 M1 measures and labels.
- The probe pass deliberately has no audit row. `rejected_findings` therefore cannot include
  "the probe did not reproduce it"; those findings are `suspected` (no attempt) or an
  annotation in `evidence`, not a negative.
- `argus verify` and local auto-verify write verdicts without attempts. A `REJECTED` or
  `FIXED` verdict from those paths is never counted as a rejection (§3) and is reported as
  `claims_without_attempt`.
- `agent_decisions` is a second record of LLM calls. It cannot be joined to attempts or
  findings, so it is not a source for any metric below.

## 3. The four finding categories

The categories are defined by the attempts recorded for a finding, not by `findings.status`:
a status is a claim, an attempt is evidence.

Let `A(f)` be the set of `proof_status` values in the attempts with `finding_id = f.id`
(a finding with no rows has `A = ∅`).

| Category | Predicate | Meaning |
|---|---|---|
| `verified` | `'reproduced' ∈ A` | At least one verifier observed the issue and captured evidence; the DB CHECK forces it to name the contract and verifier |
| `rejected` | `A ≠ ∅`, `'reproduced' ∉ A`, and `A = {'not_reproduced'}` | Every recorded attempt was a completed negative. One `not_reproduced` suffices; one attempt of any other status removes the finding from this category |
| `not_measured` | `A ≠ ∅`, `'reproduced' ∉ A`, not `rejected` | A verification was attempted but established neither outcome: only `suspected`, `inconclusive`, `blocked` or `unsupported` attempts, or a mix with `not_reproduced` |
| `suspected` | `A = ∅` | No verification attempt exists. Includes a `CONFIRMED`/`VERIFIED` status with no attempt: a claim is not proof |

Properties, all testable:

1. **Mutually exclusive and exhaustive.** The predicates cannot overlap, and every finding
   with no attempt falls in `suspected`; `verified + rejected + not_measured + suspected =
   total findings` for the engagement.
2. **`rejected` is strict.** A finding whose attempts include `blocked`, `unsupported`,
   `inconclusive` or `suspected` is `not_measured`, even if it also has a `not_reproduced`
   attempt. No non-negative status can ever be the reason a finding is counted as rejected.
   The cost of that strictness is a `rejected_with_other_attempts` counter (a finding with a
   completed negative plus another attempt is reported there, and sits in `not_measured`), so
   the negative is visible without being counted as the rejection.
3. **A consequence is reported, not hidden.** `claims_without_attempt` counts findings whose
   `status` is `CONFIRMED` or `VERIFIED` with `A = ∅`; `unverified_rejected_claims` counts
   `status = 'REJECTED'` with `A = ∅` (the `argus verify` and local auto-verify shapes from
   §2). Neither counter changes a category, so a claim never becomes evidence and never
   disappears from the total.
4. **Attempt rows outside the partition are counted, not dropped:** attempts with
   `finding_id = ''`, and attempts whose `finding_id` no longer matches a finding row,
   appear in `orphan_attempts` in the report.
5. **Malformed proof is refused.** If a `reproduced` row lacks contract or verifier identity
   (the CHECK could only be bypassed by a schema change), it is excluded from `verified` and
   counted in `invalid_reproduced_attempts`; the reader does not trust it.

## 4. Metric contract

Each metric states source, calculation, denominator and inclusion/exclusion, PostgreSQL and
SQLite availability, blind spots, and the behaviour when it cannot be computed. `unavailable`
is always an explicit state with a reason, never `0`.

### 4.1 Finding outcomes

#### M1 `verified_findings`

- **Source.** `verification_results` (`engagement_id`, `finding_id`, `proof_status`,
  `contract_id`, `contract_version`, `verifier_id`, `verifier_version`), restricted to findings
  of the engagement.
- **Calculation.** `count(DISTINCT finding_id)` where `proof_status = 'reproduced'`,
  `finding_id <> ''`, and the four provenance fields are non-empty.
- **Denominator and inclusion.** The engagement's `total_findings` (M5). One reproduced
  attempt is enough; a finding with a reproduction and a later negative stays verified.
- **PostgreSQL.** Yes. Cast the findings side on join (§1).
- **SQLite.** Unavailable: `local_mode_has_no_verification_results`.
- **Blind spots.** Only the agent path writes rows (§2); a probe-only or browser-only
  reproduction is not counted. A `CONFIRMED` row whose persistence write failed is counted as
  `claims_without_attempt`, not verified.
- **Expected unavailable.** Local mode, or no database: `available=false`, reason as above,
  `value=null`.

#### M2 `rejected_findings`

- **Source.** `verification_results` grouped by `finding_id`, the predicate in §3.
- **Calculation.** Count findings with at least one attempt, no `reproduced`, and every
  attempt `not_reproduced`.
- **Denominator and inclusion.** `total_findings`; the strict predicate in §3.2 excludes any
  finding that also has `blocked`, `unsupported`, `inconclusive` or `suspected` attempts;
  those appear in `rejected_with_other_attempts`.
- **PostgreSQL.** Yes.
- **SQLite.** Unavailable (`local_mode_has_no_verification_results`).
- **Blind spots.** A "negative" written only as `findings.status = 'REJECTED'` (the
  `argus verify` and local auto-verify paths) is not a rejection here; it is
  `unverified_rejected_claims`. A transient network failure that a verifier classified as
  `not_reproduced` is counted as rejected exactly as the verifier recorded it — the contract
  does not second-guess the verifier, it only requires that the claim be recorded with
  provenance.
- **Expected unavailable.** Local mode / no table: unavailable, reason
  `local_mode_has_no_verification_results`.

#### M3 `not_measured_findings`

- **Source.** Same grouping.
- **Calculation.** Attempts exist, no `reproduced`, and the finding is not `rejected` above.
- **Denominator and inclusion.** `total_findings`. `blocked`, `unsupported`, `inconclusive`
  and `suspected` attempts all land here; none of them is a negative.
- **PostgreSQL.** Yes.
- **SQLite.** Unavailable.
- **Blind spots.** This bucket mixes four very different reasons. The attempt-level mix (M8)
  is what distinguishes them; the category alone must not be read as "the target was safe".
- **Expected unavailable.** Local mode.

#### M4 `suspected_findings`

- **Source.** `findings` anti-joined to `verification_results` on `finding_id`.
- **Calculation.** `count(*)` of findings with no attempt row.
- **Denominator and inclusion.** `total_findings`; includes `CONFIRMED`/`VERIFIED` claims
  with no attempt (reported by `claims_without_attempt`) and `REJECTED` claims with no
  attempt (`unverified_rejected_claims`).
- **PostgreSQL.** Yes.
- **SQLite.** Unavailable in v1: the same report must not mix a PostgreSQL verified count
  with a SQLite suspected count, so local mode reports `unavailable`.
- **Blind spots.** "Suspected" here means "no attempt persisted", not "a model suspected it".
  An attempt whose status is `suspected` is `not_measured`, not this bucket.
- **Expected unavailable.** Local mode.

#### M5 `total_findings`, `claims_without_attempt`, `rejected_with_other_attempts`, `orphan_attempts`

- **Source.** `findings` and the same grouped attempts; `verification_results` for orphans.
- **Calculation.** Row counts under the definitions in §3; `total_findings` is the sum of the
  four categories.
- **Denominator and inclusion.** None (counts). `orphan_attempts` covers `finding_id = ''`
  and unmatched ids.
- **PostgreSQL.** Yes.
- **SQLite.** `total_findings` yes; the other three are unavailable (no attempts table).
- **Blind spots.** The first three are the visibility counters for exactly the holes in §2;
  a non-zero value is a finding about the pipeline, not a metric to optimise.
- **Expected unavailable.** As stated per counter.

#### M6 `findings_per_surface`

- **Source.** `findings.endpoint`, `findings.id`; attempts for the verified column.
- **Calculation.** Group by normalized host: `urlparse(endpoint).hostname`, then
  `database.graph_identity.normalize_hostname` (Unicode NFKC, lower case, trailing dot, IDNA),
  which can raise `AssetIdentityError`. Rows whose endpoint is empty or unparseable are
  grouped under one `unparsed` bucket; they are not dropped.
- **Denominator and inclusion.** All findings of the engagement; each finding is counted once
  under its normalized host; per known surface, report `total` and `verified`.
- **PostgreSQL.** Yes; host normalization happens in Python, not SQL, so the query returns
  `(endpoint, id)` and the aggregation is deterministic in code (and testable).
- **SQLite.** Unavailable in v1 with the rest of the report.
- **Blind spots.** `endpoint` is free text written by scanners, not a foreign key to
  `assets`; `api.example.com` and `example.com` are different surfaces here even when the
  asset graph links them. "Surface" is the hostname, not the asset identity.
- **Expected unavailable.** Local mode; an engagement with no findings returns an empty list
  (available), not unavailable.

### 4.2 Validation

#### M7 `validation_success_rate`

- **Source.** `verification_results.proof_status`, engagement-scoped.
- **Calculation.** `reproduced / (reproduced + not_reproduced)` over **attempts**, not
  findings.
- **Denominator and inclusion.** Only completed attempts with a determinate outcome:
  `reproduced` and `not_reproduced`. `blocked`, `unsupported` and `inconclusive` are excluded
  from the denominator and reported separately in M8, per attempt and as a share of all
  attempts. `suspected` attempts are excluded and reported too.
- **PostgreSQL.** Yes.
- **SQLite.** Unavailable.
- **Blind spots.** Only agent-path attempts exist (§2), so this is the success rate of that
  path. A blocked attempt is not evidence of failure and is never in the denominator.
- **Expected unavailable.** Denominator `0` (no determinate attempts) → `available=false`,
  `reason="no_conclusive_attempts"`, `value=null`, with the raw counts still populated. Never
  `0.0`, which would read as "nothing was validated".

#### M8 `attempt_outcome_mix`

- **Source.** `verification_results.proof_status`, grouped.
- **Calculation.** Count and share per value: `reproduced`, `not_reproduced`, `inconclusive`,
  `blocked`, `unsupported`, `suspected`.
- **Denominator and inclusion.** All attempts of the engagement, including orphans. Shares are
  of that total.
- **PostgreSQL.** Yes.
- **SQLite.** Unavailable.
- **Blind spots.** This is the only place the excluded statuses are visible; every other
  metric hides them by design.
- **Expected unavailable.** No attempts → `available=false`, `reason="no_attempts"`: a mix
  over no attempts is not a measurement.

### 4.3 Time

#### M9 `engagement_time_to_first_verified_seconds`

- **Source.** `engagements.started_at`, `verification_results.created_at` where
  `proof_status='reproduced'` and `finding_id <> ''`.
- **Calculation.** `MIN(created_at) - started_at`, in seconds.
- **Denominator and inclusion.** One value per engagement; `MIN` over reproduced attempts
  with `finding_id <> ''` (attempts without a finding are excluded).
- **PostgreSQL.** Yes.
- **SQLite.** Unavailable.
- **Blind spots.** Engagement-level only, and labelled
  `engagement_time_to_first_verified`, never "per pass": no pass identity exists (§5).
  `started_at` is when execution first began (migration 043 keeps it across resumes);
  `resumed_at` resets the hard timeout and is deliberately not used, so a resumed engagement
  does not get its clock restarted for this metric. `created_at` is the row insert time, and
  wall-clock differences between worker and database are possible.
- **Expected unavailable.** No reproduced attempt → `reason="no_verified_finding"`;
  `started_at IS NULL` → `reason="started_at_missing"`; a negative duration (database clock
  behind the engagement clock) → `reason="inconsistent_clock"` with the raw timestamps kept
  for diagnosis. Never a negative duration.

### 4.4 Tool health

#### M10 `tool_success_rate`

- **Source.** `tool_metrics` (`tool_name`, `success`, `engagement_id`, `created_at`).
- **Calculation.** Per `tool_name`: `sum(success) / count(*)` over rows with
  `engagement_id = :engagement`. Report numerator/denominator per tool, ordered by executions.
- **Denominator and inclusion.** All recorded executions of that tool for this engagement,
  successes and failures. Rows with `engagement_id IS NULL` are excluded and counted in
  `unscoped_tool_metric_rows`.
- **PostgreSQL.** Yes.
- **SQLite.** Unavailable in v1: `SQLiteBackend` stores findings only, and reproducing this
  from the local run would be a second source.
- **Blind spots.** `success` is the tool runner's own boolean, not a verification verdict; a
  tool that exits cleanly but finds nothing counts as a success, and a blocked or timed-out
  run is a failure or absent depending on the runner. `duration_ms` is nullable and is not a
  metric here. A tool called outside the worker (CLI, TUI) is not recorded.
- **Expected unavailable.** No rows for the engagement → `available=false`,
  `reason="no_tool_metric_rows"`.

### 4.5 Budget and token efficiency

#### M11 `fallback_rate`

- **Source.** `engagement_budget_usage` (`llm_calls`, `llm_fallbacks`).
- **Calculation.** `llm_fallbacks / llm_calls`.
- **Denominator and inclusion.** Every recorded LLM call: `record_llm_call` increments
  `llm_calls` for successful, failed and fallback calls alike, so failed calls are in the
  denominator.
- **PostgreSQL.** Yes. One row per engagement, so no aggregation across rows is needed.
- **SQLite.** Unavailable: the local ledger is in memory, and a local engagement id raises
  `LedgerNotPersisted`.
- **Blind spots.** `llm_failures` includes every fallback, so it is not a disjoint failure
  count; `llm_malformed` is a subset of fallbacks (`classify_llm_failure` marks parse/JSON/
  response-type reasons). The audit did not enumerate every `LlmClient` caller to prove that
  all calls reach the ledger, so treat this as the rate of *recorded* calls. `agent_decisions`
  has its own `was_fallback`, but it is not joined here and must not be mixed in.
- **Expected unavailable.** No row, or `llm_calls = 0` → `reason="no_llm_calls"`, `value=null`.

#### M12 `tokens` and `cost_usd`

- **Source.** `engagement_budget_usage` (`input_tokens`, `output_tokens`, `cost_usd`,
  `cost_known`).
- **Calculation.** `input_tokens + output_tokens`; `cost_usd` as stored.
- **Denominator and inclusion.** None (totals). The row accumulates across resumes, which is
  the point of migration 027.
- **PostgreSQL.** Yes.
- **SQLite.** Unavailable.
- **Blind spots.** Tokens are whatever the caller passed to the ledger and are not comparable
  across providers or models (prompt caching, cached-input accounting, and reasoning tokens are
  not modelled). `cost_known=false` means at least one call had no known price: the cost is a
  **lower bound**, and the report must say so (`complete=false`) rather than present it as
  exact.
- **Expected unavailable.** No row → `reason="no_budget_row"`, both values `null`. Cost with
  `cost_known=false` is reported with `complete=false` and the reason
  `cost_unknown_lower_bound`; tokens are still reported.

#### M13 `tokens_per_verified_finding` (aggregate only)

- **Source.** M12 tokens over M1 verified findings, same engagement.
- **Calculation.** `(input_tokens + output_tokens) / verified_findings`.
- **Denominator and inclusion.** `verified_findings` (M1). Tokens cover the whole engagement:
  recon, planning, scanning, verification, explanations, and calls that produced findings later
  rejected.
- **PostgreSQL.** Yes.
- **SQLite.** Unavailable.
- **Blind spots.** This is an **aggregate ratio, not per-finding attribution.** No row links
  a token to a finding (§5), so the figure must be labelled
  `aggregate_engagement_tokens_per_verified_finding` and must never be presented as "cost of
  this finding". It also inherits `cost_known` and token-reporting gaps.
- **Expected unavailable.** `verified_findings = 0` → `reason="no_verified_findings"`, `null`
  (not `0`, not infinity); no budget row → `reason="no_budget_row"`.

### 4.6 Availability matrix

| Metric | PostgreSQL | SQLite / `--local` |
|---|---|---|
| M1 `verified_findings` | Yes | Unavailable |
| M2 `rejected_findings` | Yes | Unavailable |
| M3 `not_measured_findings` | Yes | Unavailable |
| M4 `suspected_findings` | Yes | Unavailable |
| M5 visibility counters | Yes | `total_findings` only |
| M6 `findings_per_surface` | Yes | Unavailable |
| M7 `validation_success_rate` | Yes | Unavailable |
| M8 `attempt_outcome_mix` | Yes | Unavailable |
| M9 `time_to_first_verified` | Yes | Unavailable |
| M10 `tool_success_rate` | Yes | Unavailable |
| M11 `fallback_rate` | Yes | Unavailable |
| M12 tokens/cost | Yes | Unavailable |
| M13 tokens per verified | Yes | Unavailable |

## 5. Deferred, with the reason

- **Duplicate rate.** `create_finding` relies on the unique key
  `(engagement_id, endpoint, type, source_tool)` to merge duplicates; only the surviving row
  is stored and the key is not a column. Counting duplicates would require recording every
  report attempt — a write, not a query. Deferred until such attempts are worth storing for
  their own sake.
- **Per-pass metrics (findings or verified per pass).** No pass identity exists: `phase` is
  reused on resume, and timestamps cannot separate two workers writing in the same second.
  Earlier drafts derived a pass from `phase` + timestamps; that was an inference, not a
  measurement. Requires `assessment_passes` and a nullable `pass_id` on `findings` and
  `verification_results` in a separate PR, with `NULL` reported as unassigned.
- **Provider/model breakdown.** The values exist only in call-time objects in `llm_client.py`
  and are logged, not persisted; `agent_decisions` has no `provider` or `model` column.
  Requires an additive migration, not a guess.
- **Per-finding token attribution.** No link from a token to a finding anywhere; the ledger is
  engagement-scoped and `agent_decisions` names no finding. Would need `pass_id` on
  `agent_decisions` or a decision→finding link, and should be chosen per metric, not both.
- **Remediation verification.** `argus verify` writes
  `evidence.remediation_verification` in JSON and a `FIXED`/`STILL_PRESENT` label. It is a
  claim on evidence, not an attempt, so it is excluded from M1–M4 and only appears as
  `unverified_rejected_claims`. A remediation metric needs its own source design.

## 6. Proposed implementation (for review, not started)

Three files, no migration, no schema change, no dashboard, no event stream:

1. `argus-workers/metrics/__init__.py` — re-exports the public names.
2. `argus-workers/metrics/assessment_metrics.py` — the read-only module.
3. `argus-workers/tests/test_assessment_metrics.py` — fixture-row tests; no live engagement.

### 6.1 API shape

```python
@dataclass(frozen=True)
class MetricValue:
    value: float | int | None
    unit: str = "count"
    available: bool = True
    complete: bool = True          # False for a lower bound (e.g. unknown cost)
    reason: str = ""                # set whenever available is False, or when incomplete
    numerator: int | None = None
    denominator: int | None = None

    @classmethod
    def unavailable(cls, reason: str) -> "MetricValue": ...


@dataclass(frozen=True)
class FindingPartition:
    verified: int = 0
    rejected: int = 0
    not_measured: int = 0
    suspected: int = 0
    total: int = 0                       # == the sum of the four
    claims_without_attempt: int = 0
    unverified_rejected_claims: int = 0
    rejected_with_other_attempts: int = 0
    orphan_attempts: int = 0
    invalid_reproduced_attempts: int = 0


@dataclass(frozen=True)
class SurfaceCounts:
    host: str
    total: int
    verified: int


@dataclass(frozen=True)
class ToolSuccess:
    tool_name: str
    successes: int
    executions: int


@dataclass(frozen=True)
class AssessmentMetrics:
    engagement_id: str
    available: bool
    reason: str = ""                      # why the whole report is unavailable
    findings: FindingPartition = FindingPartition()
    validation_success_rate: MetricValue = ...
    attempt_outcomes: dict[str, int] = field(default_factory=dict)
    surfaces: tuple[SurfaceCounts, ...] = ()
    tools: tuple[ToolSuccess, ...] = ()
    tokens: MetricValue = ...
    cost_usd: MetricValue = ...
    fallback_rate: MetricValue = ...
    tokens_per_verified_finding: MetricValue = ...
    time_to_first_verified_seconds: MetricValue = ...
    unsupported_metrics: tuple[str, ...] = ()   # names only; never zeros


def compute_assessment_metrics(engagement_id: str) -> AssessmentMetrics:
    """Read-only, engagement-scoped metrics from persisted rows."""
```

`compute_assessment_metrics` writes nothing, caches nothing, starts no thread or job, and
reads no environment setting other than the existing database connection. `unsupported_metrics`
exists so a consumer can see *why* a field is missing without treating `None` as zero.

### 6.2 Query sketch

Scoped reads only; the casts are mandatory (§1).

```sql
WITH attempts AS (
    SELECT finding_id,
           bool_or(proof_status = 'reproduced')       AS reproduced,
           bool_or(proof_status = 'not_reproduced')   AS not_reproduced,
           count(*) FILTER (WHERE proof_status <> 'not_reproduced') AS other_attempts,
           count(*)                                    AS attempts
    FROM verification_results
    WHERE engagement_id = %(engagement)s::text
    GROUP BY finding_id
)
SELECT f.id::text AS finding_id,
       f.endpoint,
       f.status,
       COALESCE(a.reproduced, false)     AS reproduced,
       COALESCE(a.not_reproduced, false) AS not_reproduced,
       COALESCE(a.other_attempts, 0)     AS other_attempts,
       COALESCE(a.attempts, 0)           AS attempts
FROM findings f
LEFT JOIN attempts a ON a.finding_id = f.id::text
WHERE f.engagement_id = %(engagement)s::uuid
```

The partition, the per-surface grouping and the visibility counters are computed from this
one result set in Python, so the counts cannot drift between queries. Malformed `reproduced`
rows are detected with a second scoped query on the four provenance fields and excluded.

### 6.3 Tests the implementation passes

`tests/test_assessment_metrics.py`, fixture rows in a PostgreSQL test database:

1. Partition is exhaustive: `verified + rejected + not_measured + suspected = total`.
2. A finding with `reproduced` and `not_reproduced` attempts is `verified` only.
3. `not_reproduced` alone is `rejected`.
4. `blocked`, `unsupported`, `inconclusive` or `suspected` alone is `not_measured`, never
   `rejected`.
5. `not_reproduced` + `blocked` is `not_measured`, and `rejected_with_other_attempts` is `1`.
6. No attempt is `suspected`.
7. `CONFIRMED` with no attempt is `suspected` and increments `claims_without_attempt`.
8. `REJECTED` from `argus verify` with no attempt is `suspected`, not `rejected`, and
   increments `unverified_rejected_claims`.
9. A `reproduced` row missing contract or verifier identity is excluded from `verified` and
   counted in `invalid_reproduced_attempts`.
10. `validation_success_rate` excludes blocked/unsupported/inconclusive/suspected from the
    denominator; with only those attempts it is unavailable, not `0.0`.
11. `tokens_per_verified_finding` is unavailable when `verified_findings = 0`, and the label
    is `aggregate_engagement_tokens_per_verified_finding`.
12. `fallback_rate` is unavailable with no row or `llm_calls = 0`; `cost_known = false`
    produces a complete=False cost with the lower-bound reason.
13. `tool_success_rate` excludes `engagement_id IS NULL` rows and counts them in
    `unscoped_tool_metric_rows`; no rows → unavailable.
14. `time_to_first_verified_seconds` uses `started_at` (not `created_at`, not `resumed_at`),
    returns unavailable when it is `NULL`, and refuses a negative duration.
15. Computing twice over unchanged rows returns identical values (no clock, no counters).
16. A second engagement's findings, attempts, budget row and tool rows never appear.
17. Local mode returns `available=false` with `local_mode_has_no_verification_results`, and
    every metric is `None` — no `0`.
18. A recording cursor asserts the module issues only `SELECT` statements.

### 6.4 Implementation record

Landed at `e2ae5230`; database-free contract coverage added at `c0c6560b`; review fixes at
`4ba7b9dc`.

- `metrics/assessment_metrics.py` — the report, in one read-only module.
- `metrics/__init__.py` — the public functions and dataclasses.
- `tests/test_assessment_metrics.py` — 44 tests: 31 PostgreSQL fixture cases (marked
  `requires_db`) and 13 database-free contract cases driven by a recording cursor.
- `docs/testing/test-inventory.md` — regenerated by `scripts/test_inventory.py`.

Results at `4ba7b9dc`: `tests/test_assessment_metrics.py` 44 passed; the database-free
selection covers 94% of the module's lines and the full selection 96% (the full-suite job's
diff-coverage gate is 60%); `ruff check` clean; the `reporting` and `database` groups pass
(436/6 skipped and 617/25 skipped under
`-m "group_<name> and not requires_db and not docker"`, each skip stating
`TEST_DATABASE_URL not set`); the relevant verification suites pass. All of it is green on
`master` at `4b8ed29b`, the merge commit.

Deviations from the sketch above, chosen for honesty and recorded here:

1. Malformed `reproduced` rows are excluded from **validation** as well as from `verified`:
   counting one in the success rate would report a validated reproduction whose provenance the
   schema does not support.
2. The partition also reports `status_counts` (the recorded `findings.status` per category), so
   the original claim stays visible instead of being rewritten to match the evidence.
3. `unscoped_tool_metric_rows` counts NULL-`engagement_id` rows only inside the engagement's
   execution window; outside it the count is unavailable (`started_at_missing`). They are a
   pipeline-visibility counter, never part of a success rate.
4. `attempt_mix` reports every recorded status and its share, and the token ratio carries the
   `aggregate_engagement_tokens_per_verified_finding` label.
5. Every metric carries its `label` in every state — measured, lower bound or unavailable — so
   a consumer rendering a missing value still knows which metric it is missing.

## 7. Review gates (satisfied — record, not a task list)

All four gates below were accepted before the implementation landed on
`feat/phase-5-assessment-metrics` and merged as PR #50. They are kept here as the
rationale of record, not as pending work:

1. The category predicates in §3 were approved, including the strict `rejected`
   rule and its `rejected_with_other_attempts` counter.
2. The excluded-path list in §2 was approved as the honest scope of "verified",
   including the probe pass discarding its negatives and the CLI's `FIXED` claim.
3. The aggregate-only token ratio and the `cost_known` lower-bound handling were
   approved.
4. Per-pass, duplicate rate, provider/model and per-finding tokens remain deferred
   to their own PRs, and no schema change is part of v1.

The implementation that resulted is what `metrics/assessment_metrics.py` is
reviewed against today.
