# Argus Runtime Hardening Programme

This document records the implemented behavior and verification evidence for the
12 runtime-hardening workstreams. Only executed tests are listed.

## P0.1 — AEE policy bypass

- `runtime.engagement_policy.evaluate_execution_gate(..., use_cache=False)` is
  now called immediately before AEE tool/service execution and script rechecks.
- `AEEManager` and AEE tools require engagement and task identity; AEE records
  created without an engagement fail closed.
- Regression tests: `tests/test_aee_policy_gate.py` (10 passed); related suite
  `tests/test_aee_policy_gate.py tests/test_aee_policy_recheck.py
  tests/test_engagement_policy_enforcement.py tests/test_aee_agent_integration.py`
  (68 passed). Ruff passed on changed files.

## P0.2 — Report-time verification gate

- Added `reporting/verification_gate.py` as the single reporting boundary. It
  reuses the existing verification provenance contract and classifies findings
  as verified, partially verified, unverified, inconclusive or rejected.
- It validates finding identity, evidence references, verification outcome,
  result freshness and conflicts; it never upgrades an unverified finding.
- Wired into HTML, PDF, CLI JSON/Markdown/HTML/PDF, compliance reports, LLM
  report generation and Celery report tasks.
- Regression tests: `tests/test_report_verification_gate.py` (17 passed);
  reporting paths `tests/test_report_verification_gate.py
  tests/test_html_report.py tests/test_pdf_report.py tests/test_exporter.py
  tests/test_cli.py tests/test_cli_compliance.py
  tests/test_llm_report_generator.py tests/test_report_generation_service.py
  tests/test_compliance_reporting.py` (216 passed).

## P0.3 — Broken `increment_counter`

- Added `metrics/counters.py` with atomic tagged counter upsert, validation,
  `MetricPersistenceError` and `get_counter`.
- PostgreSQL uses migration `056_metric_counters.sql` with an atomic
  `INSERT ... ON CONFLICT ... DO UPDATE`; SQLite uses `BEGIN IMMEDIATE` plus
  busy timeout.
- Regression tests: `tests/test_metric_counters.py` (11 passed), including a
  real PostgreSQL backend test via pgserver and subprocess restart/concurrency
  tests.

## P1.1 — PostgreSQL engagement resumption

- Added `runtime/engagement_resume.py`: restores engagement identity,
  configuration, scope, objectives, phase progress, task states, planner state,
  checkpoint references, finding/evidence references, verification result IDs
  and recovery metadata from PostgreSQL tables.
- Authorization is re-resolved before resume; changed/invalid scope, target
  outside scope, expired policy and policy denials refuse resume without state
  changes.
- Resume writes (`status='running'`, `resumed_at`, `metadata` recovery record)
  run in one `SELECT ... FOR UPDATE` transaction so an interrupted write rolls
  back completely.
- `CheckpointManager.load_latest_phase_checkpoint` ignores `phase:tool`
  checkpoints; `cli resume --postgres` uses the service.
- Fixed `EngagementRepository.create` to adapt JSON scope dictionaries and
  added `metadata` to the `engagements` allowlist.
- Regression tests: `tests/test_postgres_engagement_resume.py` (4 passed) using
  a real PostgreSQL server, including resumption in a fresh subprocess,
  authorization/policy refusal and an atomic persistence-failure simulation.
- Existing resume regressions: `tests/test_resume_scope_authorization.py
  tests/test_phase123_resume_integrity.py` passed.

No PostgreSQL migration was needed for P1.1: state uses existing
`engagements.metadata`, `engagements.resumed_at`, `checkpoints`, `findings` and
`verification_results` from migrations 001, 022, 043, 044 and 048.

## P1.2 — AsyncToolRunner policy enforcement

- `tool_core/async_runner.py` now calls the authoritative
  `runtime.engagement_policy.evaluate_execution_gate(..., use_cache=False)`
  immediately before spawning a subprocess on both `run()` and
  `run_streaming()`.
- Missing engagement identity, policy evaluation errors, policy denials,
  expired policies and missing high-impact approval records fail closed with no
  subprocess spawned.
- Policy expiry caps the subprocess timeout; cancellation kills and reaps the
  child process and never records success.
- Regression tests: `tests/test_async_tool_runner_policy.py` (12 passed);
  combined runner suites `tests/test_async_tool_runner_policy.py
  tests/test_tool_core_sandbox.py tests/test_scope_integration.py
  tests/test_tool_availability_resolution.py` (89 passed).

## P1.3 — Checkpoint failure handling

- Added `runtime/checkpoint_integrity.py` with schema versioning, canonical
  SHA-256 payload checksums, explicit states (`valid`, `missing`, `corrupted`,
  `incomplete`, `version_incompatible`, `evidence_unavailable`) and explicit
  exceptions.
- SQLite and PostgreSQL checkpoint managers now write version 2 checksummed
  rows, validate the newest rows and fall back to the last-known-good valid
  checkpoint; persistence failures roll back and raise explicitly.
- Migration `057_checkpoint_integrity.sql` adds `schema_version` and `checksum`
  to PostgreSQL `checkpoints` (legacy version 1 rows stay readable).
- Regression tests: `tests/test_checkpoint_failure_handling.py` (10 passed);
  combined checkpoint/resume suites `tests/test_checkpoint_failure_handling.py
  tests/test_checkpoint_manager.py tests/test_sqlite_checkpoint.py
  tests/test_postgres_engagement_resume.py` (53 passed), including real
  PostgreSQL fallback after a tampered newest row.

## P1.4 — Worker-crash integration test

- `control_plane/worker_bridge.py` captures bounded stderr diagnostics and
  raises typed `WorkerCrashedError` / `WorkerTimeoutError` / `WorkerTransportError`
  failures for exited workers, timeouts, malformed replies and broken channels.
- `ControlPlaneDispatcher` marks a crashed/timed-out worker unhealthy, records
  the failure on the task, fails explore/bootstrap without fabricating a
  conclusion, and `PostgresControlPlaneStore` allows a released bootstrap
  reservation to be retried without duplicating the completed task.
- Regression tests: `tests/test_worker_crash_integration.py` (4 passed) use
  real child processes and a real PostgreSQL control plane: malformed reply,
  broken channel, timeout and a SIGKILL mid-bootstrap with diagnostics,
  healthy fencing, retry on a restarted process and duplicate-prevention.
  `tests/test_worker_crash_integration.py tests/test_control_plane_bridge.py`
  passed (14 tests).

## P2.1 — Adaptive planner execution

- `orchestrator_pkg/planning/adaptive_executor.py` turns a `WorkflowPlan`
  into a real, dependency-aware execution queue: tasks run in priority order
  through the injected `ToolRunner` boundary, scope and engagement policy are
  rechecked immediately before every task, optional failures/unavailable tools
  are recorded, required failures block dependent phases, and task/phase
  dependencies, replan limits, token/task/time budgets, findings-triggered
  follow-up phases and authorization-change stops are enforced. Raw output is
  persisted as hashed evidence artifacts by the orchestrator adapter.
- Fixed adaptive dynamic chaining in `AdaptiveWorkflowPlanner`: phases created
  by `update_plan_from_results` now retain their own triggers, so multi-step
  evidence-driven activation works beyond one hop.
- `Orchestrator.execute_adaptive_plan` uses the real `ToolRunner` and parser,
  and `run_scan` executes the plan when `adaptive_execution` or
  `ARGUS_ADAPTIVE_EXECUTION=on` is set (opt-in to avoid duplicating default
  scan-pipeline tools). Invalid plans use a supplied deterministic fallback.
- Regression tests: `tests/test_adaptive_planner_execution.py` (13 passed);
  combined with the existing adaptive planner suite: 252 passed.

## P2.2 — Automatic context compaction

- `agent/context_compaction.py` adds automatic, provider-limit-aware context
  compaction built on `runtime.context_budget`. It triggers at a configurable
  ratio of the model's usable window (or the tighter configured cap), then
  persists a versioned, atomically written structured summary that preserves
  objective, authorized scope, policy constraints, task/state, completed and
  outstanding objectives, decisions, verified/unverified findings with
  original verification fields, evidence references, failed/successful
  approaches, SPEC state, asset and investigation graphs, questions and
  dependencies. Large tool output is replaced by bounded summaries, digests
  and evidence references; unverified records are never promoted. Repeated
  compactions keep history via `previous_digest`; persistence failures raise
  `ContextCompactionError` and leave the previous snapshot intact.
- `ReActAgent._maybe_compact_context` runs before planning each iteration and
  replaces verbose history with the compacted structured summary;
  compaction failures are logged and recorded in `_last_compaction_error`,
  with the bounded context path retained. `ContinuitySession.maybe_compact`
  invokes the existing continuity compactor once its threshold is reached and
  is called from the MCP completion paths.
- Regression tests: `tests/test_automatic_context_compaction.py` (11 passed);
  combined with `tests/test_context_budget.py`,
  `tests/test_agent_continuity_compaction.py` and `tests/test_react_agent.py`: 129 passed.

## P2.3 — Verification-triggered replanning

- `orchestrator_pkg/planning/verification_replanning.py` connects verification
  outcomes to the adaptive planner. Failed, inconclusive and contradictory
  outcomes preserve the original verification result and evidence references,
  record the failed assumption and task state, and generate a revised
  `WorkflowPlan` using alternative tools from the planner's phase definitions
  (or an injected tool catalog). Confirmed outcomes update objective completion
  and prioritize remaining objective tasks. Revised plans execute only through
  `AdaptivePlanExecutor`, which rechecks scope and engagement policy immediately
  before every task; policy/scope denial stops execution.
- Bounded stopping is enforced for replan attempts, repeated failed approaches,
  repeated verification failures, token budgets, timeouts and missing/invalid
  alternatives; evidence-recording failure also stops safely. Blocked decisions
  report an explicit blocker and never claim success.
- Regression tests: `tests/test_verification_replanning.py` (14 passed);
  combined with `tests/test_adaptive_planner_execution.py`: 27 passed.

## P2.4 — SPEC and dual-graph activation

- `orchestrator_pkg/planning/spec_graph_activation.py` adds
  `SpecActivation`, `SpecEvidenceTracker` and `DualGraphActivator` on top of
  the existing `security_coverage` taxonomy/engine and the dispatcher-owned
  graph port. `SpecActivation` selects applicable, supported or partial,
  evidence-incomplete objectives from coverage state and builds a
  `WorkflowPlan` whose phases are named by objective id with mapped tools and
  `objective_id` metadata.
- `SpecEvidenceTracker` records executions, findings, verifications and
  annotations, links evidence, and evaluates completion through the existing
  coverage engine. Tool execution alone is reported as
  `executed_pending_evidence`; an objective completes only when its coverage
  record is both `completed` and `evidence_backed`.
- `DualGraphActivator` separates asset and investigation graphs, records
  assets in the engagement scope, writes hypotheses as unverified and links
  evidence, detects contradictions/outdated relationships, and exposes
  planner hints/prioritization only. Graph data grants no execution authority;
  cross-engagement reads and writes stay isolated.
- Regression tests: `tests/test_spec_graph_activation.py` (11 passed),
  including in-memory persistence/isolation and a real PostgreSQL test through
  `ExplorationGraphRepository`/`DispatcherGraph`.

## P3.1 — Metrics feedback, opt-in live LLM tests, bounded soak suite

- `metrics/feedback.py` adds `MetricsFeedback` over the existing P0.3 atomic
  counter store (SQLite local mode, PostgreSQL server mode). It records task
  outcomes, evidence/findings, verification verdicts, replans, retries, worker
  and checkpoint failures, context compaction, provider calls/tokens/cost/
  latency, recovery and engagement completion. Counter reads mark unavailable
  data explicitly; storage errors are logged and exposed (`last_error`,
  `error_count`, unavailable snapshots) without failing execution, or raised
  when `strict=True`.
- Feedback drives bounded advice only: `prioritize_plan` changes only
  `ToolTask.priority` using smoothed success and latency (phases, tools, args,
  dependencies, objective ids and policy/scope are untouched); `choose_tool`,
  `should_retry`, `replan_advice`, `concurrency_limit` and `stopping_advice`
  never grant authorization, waive evidence or override budgets. The
  `AdaptivePlanExecutor` integrates feedback by reprioritizing a plan before
  execution and persisting task/replan outcomes while still enforcing every
  policy and scope check. `llm_client` no longer logs a key prefix, and
  `LLMService` redacts the configured key and secret patterns from provider
  errors, response snippets and fallback reasons.
- `tests/test_live_llm_integration.py` contains opt-in live-provider tests for
  structured planning, structured tool choice/arguments and non-invented
  verification verdicts. They skip explicitly without `ARGUS_LIVE_LLM=1` and
  configured credentials, and enforce per-session call, token and cost budgets
  (`ARGUS_LIVE_LLM_MAX_CALLS`, `ARGUS_LIVE_LLM_MAX_TOKENS`,
  `ARGUS_LIVE_LLM_MAX_COST_USD`) while asserting the credential is not echoed
  into prompts/results. Deterministic coverage of cost caps, provider timeouts,
  malformed JSON, unavailable providers, request token/timeout forwarding and
  key-redaction lives in `tests/test_llm_budget_and_failures.py`.
- `tests/test_bounded_soak.py` runs bounded repeated engagement loops over the
  real `AdaptivePlanExecutor`, `ContextCompactionManager` and
  `MetricsFeedback` (temporary SQLite counters): repeated plans with context
  compaction and snapshot validation, injected tool failures with bounded
  recovery advice, and deterministic time-budget stopping. Cycles, wall time,
  tasks and memory retention are bounded (`ARGUS_SOAK_CYCLES`,
  `ARGUS_SOAK_DEADLINE_SECONDS`) with hard caps.
- Verification: `tests/test_metrics_feedback.py tests/test_metric_counters.py`
  passed (21); `tests/test_live_llm_integration.py
  tests/test_llm_budget_and_failures.py tests/test_llm_client.py
  tests/test_llm_service.py tests/test_llm_retry_classification.py` passed (52
  passed, 3 live tests skipped without opt-in/credentials);
  `tests/test_bounded_soak.py` passed (3).

## Review remediation fixes

- Adaptive executor policy bypass: `AdaptivePlanExecutor` now checks the
  authoritative `PolicyDecision.allowed` result before every task, not only
  that a resolved policy was returned. Regression coverage in
  `tests/test_adaptive_planner_execution.py`.
- Async runner target validation: `AsyncToolRunner` validates target values
  derived from tool arguments on both `run()` and `run_streaming()` before
  dispatch, in addition to the engagement policy gate. Regression coverage in
  `tests/test_async_tool_runner_policy.py`.
- Authoritative report-time verification: reporting uses the existing
  verification provenance lookup with a default filesystem evidence checker
  and 30-day freshness bound through `spec/verification_authority.py`,
  `reporting/verification_gate.py`, HTML/PDF/LLM/CLI paths and report
  generation. Regression coverage in `tests/test_report_verification_gate.py`.
- PostgreSQL resume authorization race: resume re-reads the engagement row
  under `SELECT ... FOR UPDATE` and revalidates scope, policy and target before
  writing state; changed fingerprints or targets refuse resume. Regression
  coverage in `tests/test_postgres_engagement_resume.py`.
- Checkpoint evidence availability: default filesystem evidence checking is
  enforced by the normal PostgreSQL phase-checkpoint and SQLite recovery
  loaders, so missing evidence prevents resume instead of producing a usable
  checkpoint. Regression coverage in
  `tests/test_checkpoint_failure_handling.py` and
  `tests/test_postgres_engagement_resume.py`.
- Verification-replanning runtime integration: `Orchestrator.run_verification`
  instantiates `VerificationReplanController`, processes verification
  outcomes and executes revised plans through `execute_adaptive_plan`, keeping
  the real policy and scope boundary. Regression coverage in
  `tests/test_verification_replanning.py` and
  `tests/test_orchestrator_verification.py`.
- SPEC and dual-graph runtime integration:
  `orchestrator_pkg/planning/engagement_intelligence.py` calls the existing
  `SpecActivation`, `SpecEvidenceTracker` and `DualGraphActivator`; the
  orchestrator uses them in recon, scan planning, adaptive execution,
  verification and reporting, and reports include SPEC coverage and graph
  intelligence. Regression coverage in `tests/test_spec_graph_activation.py`.
- Repeated context compaction: `ReActAgent._maybe_compact_context` always
  compacts the current canonical `engagement_state.observations` when
  canonical engagement state is enabled, rather than an old stored summary.
  Regression coverage in `tests/test_automatic_context_compaction.py`.
- Metrics feedback production integration: `Orchestrator` initializes
  `MetricsFeedback`, passes it to the production `AdaptivePlanExecutor`,
  records verification and replan outcomes, uses `choose_tool` advice when
  ordering verification-replan alternatives and includes the metrics snapshot
  in report data. Feedback remains advice-only and never bypasses policy or
  scope. Regression coverage in `tests/test_metrics_feedback.py` and
  `tests/test_orchestrator_verification.py`.

Focused regression run: `tests/test_adaptive_planner_execution.py
 tests/test_async_tool_runner_policy.py tests/test_report_verification_gate.py
 tests/test_postgres_engagement_resume.py tests/test_checkpoint_failure_handling.py
 tests/test_orchestrator_verification.py tests/test_verification_replanning.py
 tests/test_spec_graph_activation.py tests/test_automatic_context_compaction.py
 tests/test_metrics_feedback.py tests/test_bounded_soak.py
 tests/test_report_generation_service.py` passed (168), including real
 PostgreSQL tests. Ruff passed on changed files.

## Second review remediation pass

- Strict authoritative verification proof validation: `reporting/verification_gate._evaluate_record`
  now reuses `spec.verification_authority.validate_record` and requires the
  persisted record itself to establish engagement/finding identity,
  reproduction, completion, support, contract and verifier identity, captured
  evidence package with real-HTTP attestation, authorization context, its own
  timestamp and owned evidence references. A missing record timestamp can no
  longer be supplied by the finding timestamp. Regression tests in
  `tests/test_report_verification_gate.py` cover missing reproduction, missing
  authorization context, mismatched contract identity, missing record
  evidence, missing record identities and missing record timestamp.
- Intelligence snapshots in successful LLM reports:
  `ReportGenerationService.generate` merges the SPEC coverage, graph
  intelligence, intelligence plan and metrics snapshot back into the generated
  report before it is persisted. Regression test in
  `tests/test_report_generation_service.py` verifies all four fields survive a
  successful LLM generation into `ReportRepository.upsert_report`.
- Exclusive PostgreSQL resume ownership: migration
  `058_engagement_resume_leases.sql` adds `execution_generation`,
  `resume_lease_owner` and `resume_lease_expires_at` to `engagements`.
  Successful resume increments the generation and claims a time-bounded lease;
  a running engagement with an active lease refuses another resume with
  `resume_lease_active`, while a stale running engagement can be reclaimed
  after lease expiry with a new generation and owner. Real PostgreSQL tests in
  `tests/test_postgres_engagement_resume.py` verify active-lease refusal, stale
  lease recovery and two concurrent resume workers producing one winner.

Focused second-review regression run: 245 passed, 1 skipped
(`tests/test_autonomy_workflows_integration.py` skipped because
`DATABASE_URL` was not reachable), including real PostgreSQL resume and
checkpoint tests. Ruff passed on changed files.

## Third review remediation pass (resume lease heartbeat and fencing)

- Resume lease heartbeat and generation fencing: `ResumeLeaseGuard` in
  `runtime/engagement_resume.py` carries the claimed `(resume_lease_owner,
  execution_generation)` pair into a resumed execution. A background heartbeat
  renews `resume_lease_expires_at` on the database clock only while the same
  owner still holds the same generation and the lease has not expired
  (`renew_lease` is one atomic `UPDATE ... WHERE execution_generation = %s AND
  resume_lease_owner = %s`). `check()` is the fencing point: it verifies the
  live ownership predicate and raises `ResumeLeaseLost` when the lease expired
  or a newer generation was claimed.
- Fenced execution and finalization: the PostgreSQL CLI resume path
  (`cli/cmd/resume.py::_cmd_resume_postgres`) sets `resume_lease_owner` and
  `execution_generation` on the orchestrator, passes the guard into
  `cli._local_mode._run_phases`, and checks ownership before each phase runs
  and again before its result is persisted. A superseded worker stops with
  exit code 130 without writing checkpoints, coverage, outcome or status. Clean
  lease release is performed during finalization (after the outcome/status
  write) and only when the finishing worker still owns its generation, so a
  stale worker can never clear a newer owner's lease.
- Regression coverage: real PostgreSQL tests in
  `tests/test_postgres_engagement_resume.py`
  (`test_resume_lease_renewal_extends_only_current_generation`,
  `test_resume_lease_guard_heartbeat_renews_and_fences_stale_owner`,
  `test_resume_lease_clean_release_on_finalization`,
  `test_cli_postgres_resume_carries_generation_and_releases_lease`,
  `test_cli_postgres_resume_stops_on_lost_lease_without_finalizing`) and unit
  fencing tests in `tests/test_resume_lease_guard.py`.

Focused regression run: `tests/test_postgres_engagement_resume.py
tests/test_resume_lease_guard.py tests/test_phase123_resume_integrity.py
tests/test_resume_scope_authorization.py
tests/test_phase124_completion_finalization.py` passed (36 across both
interpreters), including real PostgreSQL tests. Ruff passed on changed files.

## Fourth review remediation pass (mid-phase fencing and semantics)

- Mid-phase resume fencing: `Orchestrator.attach_resume_lease_guard` wraps
  `tool_runner` in `_FencedToolRunner`, which checks lease ownership immediately
  before every `run`/`run_streaming` launch, so a worker that lost its
  generation spawns no further tool process during a long phase. The
  orchestrator also checks ownership at each `run_*` entry, after recon/scan
  pipelines, before `_save_findings`, before coverage/outcome writes, before
  report generation and before verification-replan execution; the adaptive
  executor takes a `fencing_check` invoked before each task is authorized and
  again before its result is recorded. `ResumeLeaseLost` is re-raised past the
  non-fatal `except Exception` handlers on those paths. An in-flight subprocess
  owned by a losing worker still finishes its own work; it can no longer cause
  new launches, evidence recording, findings persistence or checkpoints.
- Preserved start time: `_persist_resume` writes `started_at =
  COALESCE(started_at, NOW())`, so resume no longer overwrites the original
  engagement start timestamp (`resumed_at` records the resume time).
- Pre-lease running engagements: a `running` row with no lease and
  `execution_generation = 0` is refused by default with
  `resume_lease_unknown`, because a pre-058 worker may still be executing it.
  Operators can opt in with
  `PostgresEngagementResumeService(allow_unleased_running_reclaim=True)` or
  `ARGUS_RESUME_ALLOW_UNLEASED_RECLAIM=1`. A `running` row with
  `execution_generation > 0` and a cleared lease is a cleanly released lease
  and remains reclaimable.
- Accurate replan attempt tracking: `mark_plan_attempted(decision, execution)`
  only records approaches that produced an execution outcome and were not
  pre-execution refusals (`blocked`/`unauthorized`); alternatives the executor
  never reached stay eligible for a later replan in the same run.

Regression coverage: new real PostgreSQL tests (`started_at` preservation,
unleased running refusal/opt-in, released-lease reclaim) in
`tests/test_postgres_engagement_resume.py`; guard/tool-wrapper/adaptive
mid-phase fencing tests in `tests/test_resume_lease_guard.py`; replan attempt
tracking tests in `tests/test_verification_replanning.py`.

Verification: 40 passed in the resume/lease/replanning/PostgreSQL files (real
PostgreSQL), 117 passed in the orchestrator/phase/resume-integrity regression
batch, and ruff passed on all changed files.
