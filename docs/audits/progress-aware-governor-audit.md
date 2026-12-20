# Progress-Aware Blitz Governor — Source Audit

Audited at commit `80bea13691781aaf371c5ccd014d8e9e42f18778` on branch
`feat/progress-aware-blitz-governor` (worktree
`.worktrees/feat-progress-aware-blitz-governor`).

This document records what the current source actually does before any change.
Older documents were not treated as evidence.

## 1. Existing implementation

### 1.1 Supervisor creates agents

`agent/blitz/supervisor.py:PhaseSupervisor` owns the whole delegation loop:

1. `BlitzPlanner.plan_wave()` asks the LLM for wave 0 and validates it with
   `parse_plan()` (`models.py`).
2. `_levels()` groups agents into dependency-ordered levels.
3. `_run_level()` runs each level in a `concurrent.futures.ThreadPoolExecutor`
   with `max_workers = min(limits.max_concurrent_agents, len(agents))`.
4. `review_wave()` asks the LLM for another wave after reports are collected.
5. `synthesize()` deduplicates findings and builds provenance.

There is no ceiling on agents per wave, agents per phase or waves per phase.
`BlitzLimits` only carries `max_total_tokens`, `max_concurrent_agents`,
`tool_budget_per_agent`, `agent_timeout_seconds`, `phase_timeout_seconds` and
`execution_deadline_seconds`.

### 1.2 Agent assignment and permitted tools

`BlitzAgentSpec` carries id, role, objective, instructions, context,
deliverables, tools, dependencies and priority. `parse_plan()` rejects tools
outside the phase `allowed_tools` set, unknown dependencies and cycles.
`BlitzSubAgent._permitted_tools()` returns `spec.tools` or the first 40
catalogue tools. No capability or taxonomy relevance check exists: any tool in
the phase catalogue can be selected, and the catalogue is not filtered by
capability.

### 1.3 Agent decisions and tool execution

`BlitzSubAgent.run()` loops `range(tool_budget_per_agent)`. Each iteration calls
the LLM with `chat_json`, validates findings against execution ids this agent
actually performed, checks cancellation immediately before dispatch, and calls
`_execute()`.

`_execute()` calls `engine.execute(tool, args=[], timeout=agent_timeout_seconds,
**arguments)`. `PhaseSupervisor._build_engine()` creates the existing
`runtime.ExecutionEngine` with a scope-validating middleware and a dispatcher to
the injected `tool_executor`. The engine generates the AEE execution id, runs
scope/rate middleware, records the execution to `EngagementState` (when one is
supplied) and attaches the same execution id to the result.
`BlitzSubAgent._execute()` copies that id into `BlitzToolExecution.execution_id`.
If no id is returned it creates an `unattributed-...` label and records an
error; it never presents it as a real AEE execution.

### 1.4 Findings and evidence

`_accept_findings()` requires every finding to cite an execution id this agent
actually performed and at least one *successful* execution. It overwrites
`verification_status` to `suspected` and keeps the model's claim in
`claimed_verification_status`. `synthesize()` never promotes a finding to
confirmed.

### 1.5 Completion and next-wave decision

An agent reports `completed`, `partial`, `failed` or `cancelled`.
`PhaseSupervisor.run()` collects reports only when a level's futures finish
(or when the loop breaks on cancel/timeout). After a wave it calls
`planner.review_wave()` and continues while `plan.delegate and plan.agents`
and the token allowance is not exhausted. There is no maximum wave count.

### 1.6 Cancellation and timeouts

* Per-tool timeout: `agent_timeout_seconds` is passed as the timeout to
  `engine.execute()` for every tool call.
* Agent lifetime: bounded only by `tool_budget_per_agent` iterations; there is
  no wall-clock cap for one agent.
* Phase lifetime: `_deadline = time.time() + phase_timeout_seconds`, capped by
  `execution_deadline_seconds`.
* `_run_level()` polls every 1 s, and on cancel/timeout it calls
  `future.cancel()` and `pool.shutdown(wait=False, cancel_futures=True)`. It
  records a `cancelled`/`timeout` report with no tool records and returns
  immediately. A running tool thread is not joined; it keeps executing after
  the supervisor has moved on. `future.cancel()` cannot stop a running future.
* `tools/process_ownership.py` has an engagement-scoped process registry with
  process-group termination, and a task-scoped API (`register_task`,
  `terminate_task`). `ToolRunner._run_bounded()` and `run_streaming()` register
  engagement-level processes only. There is no per-agent owner key, so an
  agent's in-flight process cannot be stopped without stopping the whole
  engagement. The MCP `subprocess.run` path is bounded by its timeout but is
  not registered.
* There is no stagnation detection. An agent that repeats the same tool call
  until its tool budget is exhausted looks identical to one making progress.

### 1.7 Checkpoints

`_save_checkpoint()` writes `engagement_id`, phase, target, waves, reports,
synthesis and errors to `CheckpointManager` (PostgreSQL). It is written after
each wave and at the end (`completed=True` unless cancelled). Reports resumed
from an interrupted checkpoint are reused by agent id. `_resumed_reports()`
restores a reduced report (not tool executions or rejected findings).

### 1.8 Events and persistence

`agent/blitz/events.py` writes `[BLITZ_EVENT]` JSON lines to the Python logger
and calls the existing `streaming.emit_swarm_*` helpers for the TUI. No Blitz
event is persisted to a durable store. If the process stops, the event history
is only whatever the log collector captured. `agent/continuity_repository.py`
already provides an append-only, per-engagement durable journal with SQLite
and PostgreSQL backends, payload redaction and ordered replay; it rejects
unknown event types, so Blitz cannot write to it today.

## 2. Actual gaps confirmed in source

| Gap | Confirmed location |
|---|---|
| No explicit maximum agents per wave, agents per phase or waves per phase | `agent/blitz/models.py:BlitzLimits`, `supervisor.py:run` |
| No total agent wall-clock lifetime | `agent_runner.py:run` loop |
| No progress evaluation, no stagnation detection, no replanning | no code in `agent/blitz/` |
| Supervisor only receives agent reports after a level finishes; no per-action progress signal | `supervisor.py:_run_level`, `agent_runner.py:run` |
| Cancellation/timeout abandons running agent threads; in-flight tool can continue unnoticed | `supervisor.py:_run_level` `shutdown(wait=False)` |
| No per-agent process ownership for targeted cancellation | `tools/process_ownership.py`, `tools/tool_runner.py` |
| `[BLITZ_EVENT]` records are log-only, not durably persisted | `agent/blitz/events.py` |
| No `execution-timeline.json` / `execution-analysis.md` artefacts | absent |
| Tool selection is not capability-aware; no eligibility/availability report | `supervisor.py:run`, `planner.py:PhaseContext` |
| Agent discovery does not reconsider relevant capabilities | `agent_runner.py:_publish_discoveries` only publishes endpoints |
| No per-objective state (assets, evidence, hypotheses, blocked, unresolved, completion) | `BlitzAgentReport` has only `unresolved` and `errors` |
| HS256 key confusion is mixed into the `alg=none` oracle; no separate contract | `reproduction_engine.py:_reproduce_jwt`, `contracts/verification_contracts.json` |
| No investigation metrics or repeatable local benchmark | `metrics/assessment_metrics.py` has engagement metrics only |
| Metrics required: time to first discovery/verification, objective completion, coverage, eligible vs executed tools, stagnation, replan recovery, duplicate execution, evidence completeness, tokens/cost | absent |

Reused already-working components: `ExecutionEngine` (scope/policy gate and AEE
execution ids), `EngagementState.record_tool_execution`, `ScopeValidator`,
`CheckpointManager`, `agent/continuity_repository.py` journal,
`security_coverage/capabilities.py` registry and mappings,
`tools/verification/contracts.py` + `finding_promoter.py` + `proof_status.py`,
`tools/process_ownership.py` registry, `spec/service.py` and
`metrics/assessment_metrics.py`.

## 3. Files requiring modification

* `argus-workers/agent/blitz/models.py` — bounded limits, new report/result
  fields, plan validation for wave limits.
* `argus-workers/agent/blitz/telemetry.py` (new) — structured redacted events,
  durable persistence through the existing continuity journal, timeline and
  analysis artefacts.
* `argus-workers/agent/blitz/events.py` — new event helpers.
* `argus-workers/agent/blitz/governor.py` (new) — deterministic progress
  evaluator and states.
* `argus-workers/agent/blitz/agent_runner.py` — progress signals, wall-clock
  bound, tool execution events, safe cooperative stop, hypothesis capture.
* `argus-workers/agent/blitz/planner.py` — objective-aware tool context,
  stalled-strategy review and bounded alternative replanning prompt.
* `argus-workers/agent/blitz/supervisor.py` — limits, monitoring, safe
  interruption, replanning, telemetry, objective tracking, artefacts.
* `argus-workers/agent/blitz/tool_selection.py` (new) — capability-based
  eligibility and telemetry.
* `argus-workers/agent/blitz/objectives.py` (new) — objective state tracker and
  verified-only SPEC hook.
* `argus-workers/agent/blitz/metrics.py` (new) — investigation metrics.
* `argus-workers/agent/continuity_repository.py` — accept the `blitz_event`
  journal event type.
* `argus-workers/tools/process_ownership.py` and `tools/tool_runner.py` —
  per-agent task-scoped process ownership and targeted termination.
* `argus-workers/orchestrator_pkg/orchestrator.py` and
  `agent/blitz/service.py` — pass limits, artifacts directory, journal and
  capability context through the existing entry points.
* `contracts/verification_contracts.json`,
  `argus-workers/tools/verification/reproduction_engine.py`,
  `argus-workers/tools/verification/verifier_registry.py` — dedicated
  `jwt-asymmetric-to-hmac-key-confusion-http` contract and oracle.
* `argus-workers/metrics/assessment_metrics.py` and `metrics/__init__.py` —
  expose investigation metrics.
* Focused tests under `argus-workers/tests/`.

## 4. Existing components to reuse

* `runtime.ExecutionEngine` for every tool dispatch (scope, rate limit, AEE id).
* `agent.continuity_repository` SQLite/PostgreSQL journal for durable events.
* `security_coverage.capabilities` registry/mappings (YAML capabilities are
  the single source of capability truth).
* `tools.verification` contracts, proof status and finding promoter.
* `tools.process_ownership` registry (task-scoped API already exists).
* `agent.blitz.synthesize` for findings; `BlitzPlanner.review_wave` for waves.
* `checkpoint_manager.CheckpointManager` for resume state.
* `spec.service` for verified-only experience learning (tenant resolved by the
  existing service).
* `metrics.assessment_metrics.MetricValue` vocabulary for new metrics.

## 5. Risks and dependencies

* Existing tests assert free-form multi-agent/multi-wave plans; bounded limits
  must default high enough to keep them valid while still being configurable.
* `BlitzEvent` logging is used by live-fire harnesses; the `[BLITZ_EVENT]` log
  line must stay.
* The continuity journal is PostgreSQL in production and SQLite locally; a
  journal failure must degrade observability, not fail an assessment.
* Telemetry must redact before both log and persistence. The canonical
  `utils.logging_utils.redact_value` does recursive key and text redaction.
* Safe interruption must never let a replacement agent overlap a still-running
  tool. A running Python thread cannot be killed; the tool call is bounded by
  its per-tool timeout, and task-scoped process termination is used where the
  process is registered. When a tool cannot be stopped before the safe
  boundary, the replan is withheld rather than overlapped.
* The JWT key-confusion contract must remain separate from `alg=none`; adding
  it changes the shared catalogue fingerprint, so parity tests must still pass.
* SQLite and PostgreSQL paths both use the same journal schema; adding an
  event type needs no migration.

## 6. Proposed implementation sequence

1. **Stage A — audit and observability**: this document; `telemetry.py`;
   `blitz_event` journal type; durable events and redaction; timeline JSON and
   analysis Markdown; tests for attribution, persistence/reload, redaction and
   reconciliation.
2. **Stage B — execution governor**: deterministic `ProgressEvaluator`;
   stagnation review/intervention thresholds with injectable clock; bounded
   agent/wave limits and wall-clock budget; safe stop with per-agent process
   ownership and waiting for safe boundaries; bounded materially-different
   replanning; partial-result preservation tests.
3. **Stage C — tool and objective intelligence**: capability-based eligibility
   and telemetry; reconsideration on discoveries; objective tracker
   (completed/blocked/incomplete/untested/verified); verified-only SPEC hook;
   integration tests.
4. **Stage D — verification and benchmarking**: separate
   `jwt-asymmetric-to-hmac-key-confusion-http` contract and oracle; regression
   tests; investigation metrics; repeatable local benchmark and example
   analysis; final acceptance test.

## 7. Post-implementation acceptance audit

Audited against sections 4–15 of the mission after implementation. This is a
source and test audit, not a live 90-minute assessment.

### 7.1 What was implemented

* **Stage A — observability**: `BlitzTelemetry` records redacted events to the
existing `[BLITZ_EVENT]` log path and the existing continuity journal as
`blitz_event` (SQLite/PostgreSQL schema reused, no migration). It generates
`execution-timeline.json` and `execution-analysis.md`, never invents an
execution id, and marks unattributed ids explicitly. Supervisor, agent runner,
service and orchestrator pass persistent telemetry and an artifact directory.
* **Stage B — governor**: deterministic `ProgressEvaluator` with
`PROGRESSING / STAGNATING / STALLED / BLOCKED / COMPLETED`, injectable clock,
configurable review/intervention thresholds and repeated-error review. Agent and
wave limits are configurable through `BlitzLimits` (env and constructor).
Stagnation causes a cooperative safe-boundary stop and a bounded materially
different replan; plan validation rejects renamed repeats by objective/tool
fingerprint. Task-scoped process ownership lets the supervisor terminate a
stalled/cancelled agent's registered process tree after the stop grace period.
* **Stage C — tool and objective intelligence**: `ToolSelector` builds
registered / available / eligible / skipped / missing tool views from the
existing capability registry, reconsiders capabilities on discoveries, and the
agent refuses ineligible tools before dispatch. `ObjectiveTracker` records
assets, endpoints, evidence, hypotheses, findings, verification outcomes,
blocked paths and unresolved work, and distinguishes `completed`, `blocked`,
`incomplete` and `untested`. SPEC submission is limited to independently
verified findings with a persisted verification id and contract provenance.
* **Stage D — verification and benchmarking**: dedicated contract
`jwt-asymmetric-to-hmac-key-confusion-http` (category `jwt_key_confusion`) and
`_reproduce_jwt_key_confusion`, separate from `jwt-none-algorithm-http`.
Evidence includes request/response, invalid-key control request/response,
fingerprints (never raw token or key), forged/control acceptance, subject check
and HTTP attestation. `compute_investigation_metrics` exposes the required
productivity/quality metrics and is exported from `metrics/__init__.py`. Local
benchmark manifest/docs and example artifacts were generated from the fixture.

### 7.2 Section 14 acceptance criteria

| # | Criterion | Evidence | Result |
|---|---|---|---|
| 1 | Bounded set of agents | `test_section_14_scripted_acceptance`: 4 initial + 1 replacement, 2 waves, limits enforced | Met in deterministic fixture |
| 2 | Clear objective and eligible tool set | Each `agent_created` event and report has objective, role, eligible tools; ineligible `nmap` never executed | Met |
| 3 | Tool calls and progress recorded | Required event kinds asserted, including repeated-action progress signals | Met |
| 4 | Repeating agent identified stagnant | `stagnation_review` / `stagnation_intervention` events for `stalled-prober`; repeated progress signal | Met |
| 5 | Current execution stopped safely | Stops before fourth dispatch; 3 executions; finding/evidence preserved; no replacement overlap | Met for cooperative boundary |
| 6 | Materially different strategy | Accepted replan changes objective and tool sequence; fingerprint differs; why-different recorded | Met |
| 7 | Replacement through normal authorization boundary | Replacement uses engine scope/process boundary; blocked agent refused out-of-scope URL before dispatch | Met |
| 8 | Findings reconciled with persisted records | SQLite execution records and preprocessed findings match report/timeline references; 2 findings reconciled | Met |
| 9 | Telemetry survives reload | New `SQLiteContinuityJournal` reloads identical events and metadata | Met (SQLite); PostgreSQL path not run locally |
| 10 | Completed/incomplete/blocked/untested objectives | Objectives: `jwt-analyst` and `clean-agent` completed; `stalled-prober` incomplete; `blocked-agent` blocked; `untested-agent` untested | Met |
| 11 | No fabricated verification/coverage | Findings stay `suspected`, `confirmed=0`, no `verification_recorded`; verified metrics unavailable/zero honestly | Met |
| 12 | Scripted deterministic fixture + controlled clocks | `test_section_14_scripted_acceptance` and `blitz_acceptance_fixture.py` | Met |

Additional checks: the benchmark test confirms two expected findings verify and
persist as `CONFIRMED`, the secure control verifies `not_reproduced` and stays
unconfirmed, the untested objective stays untested, and `verified discoveries
per minute` uses verified findings rather than raw counts.

### 7.3 Issues found by this audit and fixed

1. **Queued agents could be judged stagnant before starting.** The supervisor
   monitor evaluated all wave-registered agents, and `register_agent` kept the
   original registration time. Fixed by monitoring only agents whose worker has
   started and resetting the progress clock at actual start.
2. **Monitor/LLM race could stop an agent just as it made progress.** A pending
   stagnation stop is now rescinded by meaningful new progress (cancellation and
timeout stops stay in force).
3. **LLM claims could enter verification telemetry/proof fields.** Agent
   findings now strip LLM-supplied proof-shaped keys (top-level and evidence) and
   no longer emit `verification_recorded` from LLM payloads. Regression test:
   `test_llm_cannot_inject_verification_proof_into_agent_findings`.
4. **Zero verified findings reported a 0/min rate as available.** Rate is now
   unavailable with a reason when there is no verified finding or no duration.

### 7.4 Remaining gaps and limitations (honest)

* No live 90-minute authorized assessment was run. The scripted test does not
  prove live-world performance, planner quality, provider latency or token use.
* The durable journal was verified on SQLite (local backend) and uses the
  existing PostgreSQL schema, but 31 `test_assessment_metrics.py` tests were
  skipped because PostgreSQL/pgserver is not available in this environment.
* Automatic telemetry emission from the standalone verification service is not
  wired into `BlitzTelemetry`; the timeline/metrics accept
  `verification_recorded` events and the benchmark test records real local
  verification outcomes through that schema.
* A pure-Python tool that blocks without a registered subprocess cannot be
  force-killed; the agent stops at its next safe boundary and its tool call
  remains bounded by the per-tool timeout. The supervisor terminates task-scoped
  registered process trees after the stop grace period and does not start a
  replacement in that path. Some direct MCP `subprocess.run` calls remain
  outside the process registry (pre-existing limitation).
* Token/cost metrics stay unavailable without provider usage/pricing data.
* TypeScript contract tests passed (10/10) using a temporary `node_modules`
  symlink to the original checkout's installed dependencies; the worktree has no
  installed JS dependencies of its own.
* The controlled before/after benchmark is a fixture configuration difference,
  not a historical-commit comparison. Results are in
  `docs/benchmarks/progress-aware-governor-benchmark.md`.
