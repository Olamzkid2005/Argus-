# 05 — Execution, evidence and finding model

## Request path and safety boundaries

Every strategy execution runs under `InvestigationContext` / `GovernedSession` (`security_verification/investigation_executor.py`):

1. **Scope authorization** — each URL is passed to `guard.authorize(url)` before any network call. The engagement scope guard is built from the effective allowlist and the loopback test-environment opt-in. Out-of-scope URLs raise `VerificationBlocked` and become a recorded `not_assessable` result with `scope_decision=denied` (or are skipped before execution).
2. **Shared target governor** — each request calls `PER_HOST_LIMITER.acquire(host, route=...)` and `classify_response(..., status_code, retry_after, engagement_id)`. Rate-limit responses (`429` + `Retry-After`) update shared host/route backpressure for subsequent requests; the planner reads active backpressure before selecting strategies.
3. **Per-strategy budget** — `ctx.begin_strategy(strategy.request_budget)` sets a hard ceiling. Exceeding it raises `RequestBudgetExceeded`; the strategy records the bounded outcome instead of sending more traffic.
4. **Approval preconditions** — `operator_flow` and `operator_approval` strategies require an explicit operator string. Flow strategies then call the existing flow approval records (`approve_lab_target`, `approve_flow`); `rate_limit_approval` strategies require a recorded rate-limit approval; source strategies require an authorized checkout inside an allowed root.
5. **State safety** — fixture mutations are bounded (amounts, attempts, concurrency). Uploads write only inside a temporary fixture sandbox. SSRF checks reach only the fixture's own loopback listener canary. `POST /api/reset` resets the local lab through the same guard/governor; Mode A resets before every item and Mode B uses the explicit `--coverage-reset-lab` option.

## Strategy execution

- **Flow strategies (19 items / 22 templates):** call the existing `security_verification.flows.run_flow` engine with the template, target, identity headers, guard, engagement id and `persist_evidence=True`. The existing flow verifier produces the `Verdict`; the existing fairness/control run supplies the flow negative-control baseline. No existing template was changed.
- **Verifier strategies (32 items):** call existing verification modules where available (auth/BOLA/BOPLA/session/CSRF/upload/traversal/GraphQL/AI/rate-limit/source) or thin adapters in `security_verification/coverage_checks.py` that return canonical `Verdict` objects with the same evidence contract. Each has an independent negative control against a strict control endpoint or strict source line.
- **Source strategies (5 items):** run static proof verifiers from `security_verification.static_proofs` over the authorized source checkout, with positive/negative source lines and commit identity refs; the existing source scan summary is computed once and cached per context.

## Persisted artifacts

For each executed strategy, under `$ARGUS_DATA_DIR`:

| Artifact | Location | Content |
|---|---|---|
| Strategy evidence | `evidence/<engagement_id>/strategies/<item_id>.json` | Target, strategy/contract/verifier IDs, request budget, requests made, duration, scope decision, verdict, findings, negative control, source refs, state before/after, finding IDs and attachment references. Passed through `redact_evidence` before writing. |
| Attached raw evidence | `evidence/<engagement_id>/coverage_strategy_<slug>-<timestamp>.json` | Written by `tools.run_engagement.attach_run`; the finding rows and raw output linked to SQLite finding ids. |
| Flow evidence | `evidence/<engagement_id>/flows/<flow_id>-<timestamp>.json` | Existing flow runner evidence, copied/referenced in the strategy record for matrix validation. |
| Verification ledger | `evidence/<engagement_id>/coverage-verification-ledger.json` | Per-item summary: strategy, verifier result, negative-control status, coverage status, evidence hash(es), finding ids, reason, requests, duration. |
| Planner plan | `engagements/<engagement_id>/coverage-plan.json` | Full decision (selected, selected detail, skipped with reason codes, observed paths, OpenAPI discovery attempts/status, model summary, backpressure, budget, lab reset stats), execution results, emitted findings and SPEC learning hand-off. |
| Application model | `engagements/<engagement_id>/application-model.json` | Refreshed model from recon, object map, findings and observed OpenAPI. |
| Shared hypothesis state | `engagements/<engagement_id>/business-flow-history.json` | Existing history file extended with `objective_key=strategy:<item_id>`, evidence signature, status, reason code, finding ids, request/duration and evidence reference. Completed same-signature objectives are not repeated without materially new evidence; rejected objectives record skip reasons. |
| Findings | SQLite database (`ARGUS_SPEC_DB`/`ARGUS_LOCAL_DB`/`ARGUS_RUN_DB`) | `attach_run` upserts findings and returns persisted finding ids. The strategy record stores those ids and the evidence file hash. |
| Timeline | `ARGUS_BLITZ_ARTIFACT_DIR/engagements/<engagement_id>/blitz/<phase>/execution-timeline.json` and `execution-analysis.md` | Written by existing Blitz telemetry (`write_artifacts`) from recorded events including application model updates, planner decisions, strategy selected/skipped/executed, evidence captured, verification recorded and SPEC learning. The benchmark runner directs this under the run data directory. |
| Learning hand-off | Engagement intelligence runtime | Reuses existing intelligence/SPEC recording for emitted verified findings when available; learning failures are visible in the plan `learning` object and never fatal. |

## Required evidence vocabulary mapping

Each strategy declares the exact checklist `required_evidence` tokens, and the benchmark item now carries that list. The tokens map to concrete stored fields as follows:

| Checklist token | Stored evidence representation |
|---|---|
| `execution` | Strategy record `executed`, `tool_execution_id`, `tool_ids`; engagement SQLite run binding |
| `finding` | Persisted SQLite finding id in `finding_ids` / `finding_refs`, attached through `attach_run` |
| `verification` | `verification_contract`, `verifier_id`, `verdict.reproduced` / `proof_status`, matrix result |
| `request_response` | `request_response_refs` plus request/response snapshots in verdict findings, flow steps and control evidence |
| `evidence_hash` | `evidence_hashes` entries with file path and SHA-256 inside the engagement evidence root |
| `state_before_after` | Top-level `state_before_after` step snapshots for flow strategies and state readbacks/differential evidence for verifier strategies |
| `control_owner`, `control_other_identity`, `control_anonymous`, `control_valid_token`, `control_low_rate` | Negative-control `controls` and detailed control responses/status codes in `negative_control.evidence` |
| `control_negative` | Strict control endpoint/source-line result in `negative_control`; for flow strategies the existing baseline control run plus state readback (documented weaker control) |
| `bounded_caps` | Top-level `caps` (flow template limits including `max_requests`, `max_attempts`, `max_parallel`, `max_amount_cents`, `max_samples`; verifier bounded-case caps) |
| `source_file_line_commit` | `source_refs` entries with repository, file, line, `snippet_sha256` and content-snapshot commit hash |

Evidence payloads are redacted with `redact_json_payload` before serialization so sensitive scalar fields become `[redacted]` while nested JSON structure stays valid; regression tests parse every benchmark evidence file and verify its SHA-256.

## Verification and matrix rules

`tools/regression_matrix.run_regression` computes coverage from stored records only. For a `verified` result the existing matrix requires: allowed scope decision, matching engagement, persisted finding reference, known contract, reproduced verifier result, verifier identity, controls, request/response references, and evidence files inside the engagement evidence root with matching SHA-256 hashes. A missing record is never a pass; a finding without complete proof is `detected_unverified`; executed-but-not-reproduced is `missed`; blocked/inconclusive are reported separately. The benchmark document keeps all required per-item fields (`item_id`, `vulnerability_class`, `mapping_status`, `required_capabilities`, `preconditions`, `identities_used`, `strategy_id`, `tool_or_flow_ids`, `selected_for_investigation`, `execution_status`, `evidence_status`, `verification_status`, `negative_control_status`, `requests_made`, `duration_seconds`, `reason`, `finding_ids`, `evidence_hashes`).

## Credential and evidence handling

Synthetic lab identities live only in `test_fixtures/banking-lab/identities.json` (no real credentials). Evidence JSON passes through `redact_evidence`; focused tests assert the lab tokens and passwords do not appear in strategy evidence files and that password/API-key fields are replaced with `[redacted]`. Request/response snapshots include only safe response headers (`content-type`, `retry-after`, rate-limit and `www-authenticate`) and do not persist authorization request headers.
