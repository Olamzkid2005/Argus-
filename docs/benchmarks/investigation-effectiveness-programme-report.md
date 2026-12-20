# Argus Investigation Effectiveness Programme — final report

Branch: `feat/argus-investigation-effectiveness`
Worktree: `.worktrees/argus-investigation-effectiveness` (relative to the repository root)

## A. Git isolation

| Item | Value |
|---|---|
| Original branch / HEAD | `master` / `7e8815cbb862a89cebc8af787a625e2881df31a22` |
| Selected base SHA | `7e8815cbb862a89cebc8af787a625e2881df31a22` (latest Argus implementation, 2026-12-20) |
| New branch | `feat/argus-investigation-effectiveness` |
| New worktree | `.worktrees/argus-investigation-effectiveness` (`.worktrees/` is ignored via `.git/info/exclude`) |
| Original working tree | not modified (still `master` @ `7e8815cb`, `git status` clean) |
| Commits | `4779fb44`, `2ec4188d` (WS1) · `14750078` (WS2) · `d8ead924` (WS3) · `cb8a5229` (WS5) · `297f03fd` (WS4+WS6) · `101dd4e3` (WS7 + gates) · `8ce1b9c4` (lint + refreshed evidence) |

## B. Architectural findings

Confirmed from persisted records (not hypotheses):

- **Telemetry was far too coarse.** All 28 persisted VulnBank engagements contain
  48 audit events in total; the largest run (`ENG-mxrnkzkb-2i`, 1.53 h) has 17
  audit events over a 38-minute recorded span with 2222 s (≈97%) unexplained and
  no per-tool timing, no HTTP classification, no retry/backoff, no model timing.
  Across all VulnBank engagements the reconstructed span is 3134 s with 2962 s
  (94.5%) unexplained; 20+ engagements have no audit bundle at all
  (`docs/benchmarks/vulnbank-investigation-reconstruction.md`).
- **Application understanding was endpoint enumeration.** The only persisted
  object knowledge was `object-map.json` (per-object owner/other-identity), not
  actors/resources/operations/dependencies; nothing in the planner consumed it.
- **The business-flow DSL existed but was never selected.** `flows.py`,
  22 banking templates and the regression matrix were reachable only through
  `argus flows ...` CLI commands and the verification oracle — the normal
  assessment (`run_scan_with_fallback`) never invoked them.
- **Planner integration was absent for flows and for the model**: the normal
  planner phases are recon-derived static phase definitions; only the Blitz
  planner chose specialists, and `_run_blitz_specialists` did not pass the
  finding verifier, application model or shared hypothesis state.
- **Transport adaptation was a weak heuristic**: `tool_runner` only recognised
  the literal pair "429"+"rate" in combined output, ignored `Retry-After`,
  had no route awareness, no concurrency reduction, no persistence, and flow
  requests bypassed the limiter entirely.
- **Hypothesis state was per-agent and uncanonical**: each Blitz agent kept its
  own `_seen_hypotheses` set; verification rejections were only recorded at
  phase finalisation (after all waves), so later waves could repeat rejected
  claims.
- **The five-hour VulnBank investigation** was in fact accumulated across ~28
  short runs with almost no inspectable activity telemetry; the reconstruction
  lists what was never recorded rather than inventing it.

Hypothesis (not proven): the largest share of wasted wall-clock was waiting on
tool timeouts and repeated tool invocations; the records cannot prove the
breakdown because the timings were never persisted — which is itself the
confirmed WS1 gap.

## C. Implemented changes

1. **WS1 — Full execution telemetry** (`agent/blitz/telemetry.py`, planner/agent
   call timing, `scripts/reconstruct_investigation.py`). Deterministic time
   accounting reconstructed only from recorded events (tool started/completed
   pairs, reported model/verification durations, scheduled backoff/retry
   delays), minute buckets, explicit gaps, markdown output; model/planner calls
   timed; historical VulnBank reconstruction. Tests:
   `tests/test_blitz_time_accounting.py` (8).
2. **WS2 — Application behaviour model**
   (`security_verification/application_model.py`). Actors, resources,
   operations, dependencies, endpoint states with provenance (source, evidence
   refs, confidence, validation, last observed); derivation from recon, object
   map and findings; HTTP classification handling (429/5xx/timeout never
   invalidate, 404 does and marks replanning); projection of endpoint
   observations for the existing asset graph. Tests:
   `tests/test_application_model.py` (8).
3. **WS3 — Autonomous flow generation**
   (`security_verification/flow_generation.py`, public scope/approval helpers
   in `flows.py`). Generates ownership, amount-validation, mass-assignment and
   state-transition candidates from the model, validates every flow with the
   existing `flows.validate_flow`, plans scope/approval/identity without
   sending traffic, executes through `flows.run_flow` → evidence persistence →
   `verify_flow_result`. Reuses observed request samples (secret keys dropped).
   Tests: `tests/test_business_flow_generation.py` (6), including a real
   execution against the local banking lab.
4. **WS4 — Planner integration**
   (`orchestrator_pkg/planning/business_flow_planning.py`,
   `orchestrator._run_business_flow_investigation`, called from
   `run_scan_with_fallback` in both agent and fallback paths; Blitz
   `PhaseContext.application_model` + per-wave context refresh + finding
   verifier). Planner selects only when evidence justifies, excludes objectives
   already investigated with the same evidence signature, skips invalidated
   endpoints and records every decision (`planner_decision`,
   `business_flow_engine_selected|not_selected`, `flow_generated`,
   `flow_validated`, `flow_blocked`, `flow_scheduled`,
   `flow_execution_completed`, `evidence_captured`, `verification_recorded`).
   Verified JWT findings derive persisted follow-on paths; unverified
   suspicions produce none. Tests: `tests/test_business_flow_planning.py` (5).
5. **WS5 — Adaptive transport and persistent backpressure**
   (`runtime/rate_limiter.py`, `tools/tool_runner.py`,
   `agent/blitz/agent_runner.py`, `supervisor.py`, `flows._flow_request`).
   Shared per-host governor: classify HTTP outcomes, respected/bounded
   `Retry-After`, bounded exponential backoff with jitter, pause + reduced rate
   and concurrency, gradual recovery, persisted state with expiry (no permanent
   lockout), agent deferral while paused and reduced worker concurrency; all
   flow traffic now goes through the same governor. Tests:
   `tests/test_target_backpressure.py` (8),
   `tests/test_investigation_effectiveness_integration.py` (2).
6. **WS6 — Specialist investigations with shared hypothesis state**
   (`agent/blitz/hypotheses.py`, supervisor/agent integration). Canonical claim
   keys, persisted engagement store, duplicate refusal without material change,
   reconsideration only on new evidence/context, per-wave verification
   rejection recording, refused dispatch of reworded objectives, agent prompt
   lists rejected hypotheses. Tests: `tests/test_specialist_hypotheses.py` (5).
7. **WS7 — Benchmark and gate evidence**
   (`scripts/run_vulnbank_benchmark.py`, `scripts/run_feature_usage_evidence.py`,
   `scripts/run_adaptation_evidence.py`, artifacts under `docs/benchmarks/`).

## D. Gate A — feature-usage evidence

`docs/benchmarks/gate-a/gate-a-summary.json|md`,
`execution-timeline.json`, `flow-evidence.json` (journal-backed telemetry).
Chain recorded in order:

`planner_decision` → `business_flow_engine_selected` → `flow_generated` →
`flow_validated` → `operator_approval_recorded` → `flow_scheduled` →
`flow_execution_completed` → `evidence_captured` → `verification_recorded`

Shared identifiers: flow `gen-transfer-amount-717e7d4988`, execution id
`flow:gen-transfer-amount-717e7d4988`, evidence sha256 in the summary, finding
`336b1201-4ad9-4785-8553-eaa7e6f4546c` (`proof_status: reproduced`,
contract `business-flow-abuse`, verifier
`security_verification.flows.verify_flow_result`).

**Scope of this evidence:** the script calls `investigate_business_flows`
directly twice and builds the application model itself from three recorded lab
observations. It does **not** call `_run_scan_with_fallback`. Gate A therefore
proves that the planner/generator/flow engine can generate, validate, approve,
execute and verify a flow. It does **not** prove that an ordinary Argus
assessment discovers the model, reaches the new integration and selects the
flow through the real outer assessment pipeline.

The first pass was blocked with `requests_made: 0` for the generated flow. The
script also made three application-observation requests before approval, so the
zero-request claim applies only to that blocked generated-flow attempt, not to
the whole Gate A run. The script then records approval and runs a second pass.
Specialist hypothesis store and target-governor response classification events
were recorded in the same run.

## E. Gate B — VulnBank benchmark

See `docs/benchmarks/vulnbank-benchmark-report.md`. Checklist:
`live-testing/vulnbank-gap-checklist.json` unchanged (51 items, 14 classes).
Live `www.vulnbank.org` is unreachable here (connection timeout, no
credentials), so the run was against the authorized local `banking-lab`
fixture with the same checklist/matrix rules: baseline and candidate both
verified 19/51 mapped items; 32 items `not_executed` with reason; 0 missed,
0 detected-unverified, 0 false positives; 104 requests each; candidate
wall-clock 10.27 s vs 0.87 s (about 11.8 times longer) due to the shared
governor. The benchmark has not shown improved checklist coverage. The new
flow-selection and execution path has a separate successful demonstration in
Gate A, with the scope limit stated in section D.

## F. Gate C — adaptation evidence

`docs/benchmarks/gate-c/gate-c-adaptation.json`:

- 429: two 429 results with `Retry-After: 0.3`; `rate_limit_observed`
  (strategy `shared_target_backpressure`), `agent_deferred` for agent-two
  (0.296 s), reduced concurrency/rate, state persisted to `rate-state.json`,
  restored limiter (new instance) shows `concurrency_limit 1`,
  `loaded_reduced_state True`.
- Invalid endpoint: real `GET /api/does-not-exist` → 404 `not_found` →
  model `invalidated`, `replan_required`, planner skips the candidate on the
  invalidated endpoint with an explicit reason while keeping a valid candidate.
- Verified JWT: 4 persisted follow-on paths (identity context, authorization
  assumptions, claims/sessions, accessible resources) for a verified finding;
  0 for the same finding marked suspected; `planner_decision` +
  `follow_on_path_proposed` events recorded.
- Rejected hypothesis: rejected claim recorded; reworded duplicate refused;
  persisted across a fresh store instance; reopened only with new evidence and
  actor context (`reconsidered: true`, 1 reconsideration recorded).

## G. Remaining gaps

- No live `www.vulnbank.org` run (no network/credentials). Live VaultBank is
  not claimed.
- Local lab benchmark only covers the 19 mapped items; 32 checklist items have
  no executable mapping/environment.
- The local benchmark's template coverage is identical at base and candidate
  (expected); no autonomous coverage gain was measured on a real target.
- Planner selection of generated flows requires an operator to approve the
  deterministic generated flow definition (by design), so a fresh model change
  needs a new approval. Each recorded approval is consumed after the flow has
  executed, so a later normal scan must obtain a new approval before it can
  execute the state-changing flow again.
- Gate A does not exercise the outer assessment entry point
  (`_run_scan_with_fallback`); it calls the planner entry point directly and
  builds the model from recorded lab observations. A full assessment-path
  demonstration is still needed.
- Semantic hypothesis dedup is lexical/morphological canonicalisation, not
  embedding-based; differently-worded same-meaning claims can still pass.
- 9 tests skipped (PostgreSQL unavailable); not hidden, listed in outputs.
- Time accounting attributes only recorded intervals; the Gate A script's
  wall-clock outside recorded events remains unexplained (visible as such).

## H. Overall assessment

1. **Does Argus understand workflows instead of endpoint lists?** It now builds
   an evidence-backed actors/resources/operations/dependencies model and uses
   it in planning and flow generation, but only from data it actually observed;
   on a fresh target it still depends on recon/object-map coverage.
2. **Can it autonomously construct and execute meaningful business flows?**
   Yes, from evidence-backed model facts through the existing DSL, approval and
   verification — demonstrated on the laboratory fixture in Gate A. Gate A
   builds the model from recorded observations and calls the planner entry
   point directly, not the outer assessment entry point.
3. **Does the normal planner select them?** The code is wired: the orchestrator
   calls the planner-selected flow investigation from `_run_scan_with_fallback`
   and records the decision, and selection requires model evidence and
   resolvable identities. Gate A does not exercise that outer entry point, so
   end-to-end assessment-path selection remains unverified.
4. **Adaptation without overwhelming the target?** Yes: shared governor with
   Retry-After, bounded backoff, concurrency/rate reduction, agent deferral,
   persistence and gradual recovery; demonstrated by tests and Gate C.
5. **Do independent agents coordinate without duplicating?** Yes within an
   engagement: shared hypothesis store, per-wave rejection recording, refused
   reworded objectives, shared target governor.
6. **Did verified VulnBank coverage improve?** No: not demonstrated live
   (blocked by no reachable live target), and on the local authorized lab
   verified coverage is 19/51, identical to baseline. The benchmark has not
   shown improved checklist coverage.
7. **What still prevents competitive vulnerability discovery?** No live
   validation, incomplete application-model observation (no OpenAPI/crawl merge
   into model yet), deterministic generation limited to four flow families,
   lexical hypothesis matching, and the remaining 32 checklist items not yet
   mapped to executable flows/tools.
