# Phase 5 — Metrics architecture (prepared, not implemented)

Status: **prepared 2026-12-04**. Phase 1 is still the gate; nothing here is
implemented yet. This document maps every requested metric to the data Argus
actually persists today, and names the two storage links that do not exist yet.
It is deliberately a measurement design, not a dashboard design.

## 1. Measurement source

Only persisted assessment data counts. No metric may be computed from an
in-memory counter, a log line, or a provider response that was not stored — a
resumed engagement, a second worker or a crash must produce the same numbers.

| Store | Table | What it already records |
|---|---|---|
| PostgreSQL (`database/repositories/`) | `findings` | `engagement_id`, `type`, `severity`, `confidence`, `status`, `endpoint`, `phase`, `source_tool`, `created_at` |
| PostgreSQL | `verification_results` (migration `048`) | `engagement_id`, `finding_id`, `proof_status`, `contract_id`, `verifier_id`, `reproduced`, `supported`, `completed`, `evidence_refs`, `control_refs`, `created_at` |
| PostgreSQL | `agent_decisions` (migration `012`) | `engagement_id`, `phase`, `iteration`, `tool_selected`, `was_fallback`, `input_tokens`, `output_tokens`, `cost_usd`, `created_at` |
| PostgreSQL | `engagement_budget_usage` (migration `027`) | cumulative `llm_calls`, `llm_failures`, `llm_fallbacks`, `input_tokens`, `output_tokens`, `cost_usd`, `tool_calls` |
| PostgreSQL | `tool_metrics` | `tool_name`, `duration_ms`, `success`, `engagement_id`, `created_at` |
| SQLite (`--local`) | `findings` | same finding columns; metrics must hold here too |

Existing read paths worth reusing instead of writing parallel queries:
`FindingRepository.get_summary_by_engagement`,
`VerificationRepository.count_by_status`,
`ToolMetricsRepository.get_performance_stats`,
`AgentDecisionRepository.get_stats_since`.

## 2. Vocabulary (suspected ≠ verified)

The canonical proof vocabulary already exists
(`tools/verification/proof_status.py`, migration `048`):

| Bucket | Definition | Never counted as |
|---|---|---|
| **Verified** | a `verification_results` row with `proof_status = 'reproduced'`, a non-empty `contract_id`/`verifier_id`, and at least one evidence or control ref (the provenance constraint in `048` enforces this) | — |
| **Suspected** | a finding with no reproduced verification: `status = 'PENDING'`, or only `suspected`/`inconclusive` attempts | verified |
| **Rejected** | `proof_status = 'not_reproduced'` on a completed attempt | verified |
| **Not measured** | `blocked` / `unsupported` | verified, and excluded from the validation denominator |

`blocked`, `unsupported` and `inconclusive` are outcomes, not negatives. A
metric that divides by "all verification attempts" would silently punish a
correctly blocked out-of-scope request; the validation denominator is only
`reproduced + not_reproduced + inconclusive`.

## 3. Metric definitions

| Metric | Definition | Source today | Computable now? |
|---|---|---|---|
| Findings per assessment pass | distinct `findings` rows attributed to one pass | `findings` has no pass column | **No — needs pass id** |
| Verified findings per pass | distinct reproduced findings attributed to one pass | `verification_results.finding_id`, but no pass column | **No — needs pass id** |
| Findings per attack surface | findings grouped by the normalized host of `findings.endpoint` | `findings.endpoint` | Yes |
| Tokens per finding | input + output tokens consumed before the finding was first persisted | `agent_decisions` tokens; no finding→decision link | **No — needs link** |
| Tokens per verified finding | same, for reproduced findings | same | **No — needs link** |
| Tool success rate | `SUM(success) / COUNT(*)` per `tool_name` | `tool_metrics` (`get_performance_stats`) | Yes |
| Validation success rate | `reproduced / (reproduced + not_reproduced + inconclusive)` | `verification_results` (`count_by_status`) | Yes |
| Duplicate finding rate | `1 − distinct canonical findings / all finding reports` | dedup key not persisted | **No — needs dedup key** |
| Time to first verified finding | `MIN(verification_results.created_at where reproduced) − engagements.started_at` | both stored | Yes |
| Model/provider performance | tokens, cost, fallback rate per model/provider | `agent_decisions`/`engagement_budget_usage`; **no provider or model column** | **Partial — needs provider/model** |

### 3.1 What "assessment pass" means

A pass is one bounded execution of a scan phase for one target — the unit the
planner already advances (`agent_decisions.phase` + `iteration`, and
`findings.phase`). Deriving it from timestamps after the fact is not acceptable:
two workers can write in the same second, and a resumed engagement can reuse a
phase name. The pass identity must be written with the row.

### 3.2 The two storage links Phase 5 needs

1. **Pass identity.** Add `assessment_passes` (`id`, `engagement_id`, `phase`,
   `target`, `started_at`, `completed_at`, `status`) and a nullable
   `pass_id UUID REFERENCES assessment_passes(id)` on `findings` and
   `verification_results`. Writers that do not know a pass leave it `NULL`, and
   the metric excludes `NULL` rather than guessing.
2. **Finding provenance for tokens.** Either write `pass_id` on
   `agent_decisions` and attribute tokens by pass, or add
   `finding_id`/`decision_id` to the decision that produced the finding. The
   pass-level attribution is cheaper and survives a finding that is merged as a
   duplicate; the finding-level one is exact. Choose per metric: per-pass
   tokens use the pass, "tokens per finding" needs the finding link.

`duplicate finding rate` additionally needs the canonical dedup key that
`FindingRepository.create_finding` already computes for merging, stored on the
surviving row (`dedup_key`), so the rate is `1 − COUNT(DISTINCT dedup_key) /
COUNT(*)` over the same window.

`model/provider performance` needs `provider` and `model` columns on
`agent_decisions` (both are known at call time in `llm_client.py` and are
currently only in logs), plus the existing `was_fallback`, token and cost
fields.

## 4. Query shapes (against the current schema, for the metrics that exist)

```sql
-- findings per attack surface (host normalized the same way the tool layer does)
SELECT split_part(regexp_replace(endpoint, '^[a-z]+://', ''), '/', 1) AS host,
       COUNT(*) AS findings
FROM findings
WHERE engagement_id = %s
GROUP BY host
ORDER BY findings DESC;

-- validation success rate: blocked/unsupported are not attempts
SELECT COUNT(*) FILTER (WHERE proof_status = 'reproduced') AS reproduced,
       COUNT(*) FILTER (WHERE proof_status IN
           ('reproduced', 'not_reproduced', 'inconclusive')) AS attempts
FROM verification_results
WHERE engagement_id = %s;

-- time to first verified finding
SELECT MIN(v.created_at) - e.started_at
FROM verification_results v
JOIN engagements e ON e.id = v.engagement_id
WHERE v.engagement_id = %s AND v.proof_status = 'reproduced';

-- per-tool success (existing helper; do not duplicate the SQL)
SELECT * FROM tool_metrics WHERE engagement_id = %s;
```

All queries are engagement-scoped; the existing org-scoped variants
(`tool_metrics.get_performance_stats(org_id=...)`) are the only cross-engagement
read and stay behind the same authorization as today.

## 5. Invariants the implementation must keep

1. **One source.** Metrics read the repositories above; no second accounting
   system, and no metric computed from a different definition of "verified"
   than `proof_status`.
2. **Idempotent.** Recomputing a report from the same rows yields the same
   numbers; a resumed engagement must not double-count cumulative budget usage.
3. **No inferred passes.** A `NULL` pass id is reported as unassigned, never
   bucketed into a nearby pass.
4. **Suspected stays separate.** Verified counts come only from reproduced
   verification results with provenance; everything else is reported in its own
   bucket.
5. **Local mode parity.** The same metrics work against SQLite `--local`; a
   metric that only exists in PostgreSQL is documented as such, not silently
   missing.

## 6. Suggested order once Phase 1 closes

1. Persist `assessment_passes` + `pass_id` (write path first, metrics second).
2. Read-only metrics module over the repositories, with tests on fixture rows
   (no live engagement required).
3. Only then expose them in a surface; the numbers must be trustworthy before
   they are displayed.
