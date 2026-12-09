# Argus Phases 1–10 — Implementation Progress

Reference audit: [`phases-1-10-completion-audit.md`](./phases-1-10-completion-audit.md)

## Baseline

| Field | Value |
|---|---|
| Audited baseline | `72a8acc9d6fe2fef08ad3a839143c2a64b1dfabb` |
| Audit commit | `140fc25b56ba52eb54c416a8a3abe5e97d26a466` |
| `origin/master` at implementation start | `72a8acc9d6fe2fef08ad3a839143c2a64b1dfabb` (no divergence) |
| Branch | `feat/phases-1-10-completion` |
| Worktree | `/Users/mac/Documents/Argus-/.worktrees/phases-1-10` |

## Stage log

### Stage 1 — Phase 6 credential redaction (P6-1..P6-4)

Status: implemented.

| Item | Change | Commit |
|---|---|---|
| P6-1 | `ToolRunner` logs and tool-result commands use `redact_tool_arguments`; the subprocess still receives the original arguments. | bd86618b |
| P6-1/P6-3 | `StructuredLogger` redacts messages and metadata, and redacts tool argument lists specifically, before console/persistence. `execution_logs` payload is redacted again before insert. | bd86618b |
| P6-3 | `ExecutionSpan` redacts span metadata and every OpenTelemetry attribute through `redact_value`. | bd86618b |
| P6-2 | MCP entry point installs `utils.logging_utils.setup_logging()` before `basicConfig`. | bd86618b |
| P6-4 | One shared redactor covers flags, headers, cookies, URL userinfo/query secrets, client/refresh tokens, private-key blocks and nested values. | bd86618b |
| P6-5 | `max_requests_per_engagement` remains `unsupported`; the misleading note was corrected and no enforcement is claimed. | bd86618b |
| P6-7 | Existing AEE `TARGET_ONLY` refusal retained. | bd86618b |

Tests: `argus-workers/tests/test_secret_redaction.py` (14), plus existing
`test_security.py`, `test_logging_utils.py`, `test_tracing.py`,
`test_tool_runner.py`, `test_execution_engine.py`, `test_egress_policy.py` and
`test_engagement_policy.py`.

Result: 14 focused tests pass; 123 tool-runner/engine/egress tests pass; 135
redaction/logging/policy tests pass. Full suite not yet run.

Remaining Phase 6 items:

- P6-5: no per-engagement request counter exists. The control stays
  `unsupported`; a test should pin that the report does not claim enforcement.
- P6-6: data classification remains partial/unsupported outside the CVE seam.
- P6-7: target-only confinement remains refused.

### Stage 2 — Phase 3 evidence-gated memory (P3-1..P3-6)

Status: implemented.

| Item | Change | Commit |
|---|---|---|
| P3-1 | `ContextReconstructor.render(require_filtered=True)` refuses an absent or incomplete invalidation report. `ContinuitySession.recover()` renders a packet only from `usable_memory` after a completed invalidation pass. | 60101a74 |
| P3-2 | `ContinuityCompactor.verify_snapshot()` validates the stored snapshot and compares it with a full journal replay at its own boundary. Recovery uses the journal instead of a rejected snapshot. | 60101a74 |
| P3-3 | A failed or incomplete invalidation sets `usable_memory=None`, `memory_context=None`, `invalidation_complete=False` and a problem; it never falls back to raw memory. | 60101a74 |
| P3-4 | `runtime/memory.py` is explicitly ephemeral execution context; target profiles are labelled cross-engagement, not verified evidence. It does not read or replace continuity memory. | 60101a74 |
| P3-5 | Incomplete reconstruction remains an explicit problem; it does not become usable memory. | 60101a74 |
| P3-6 | Retention stays in `MemoryRetention`; CLI wiring is Stage 8. | 60101a74 |

Tests: `tests/test_memory_context_gating.py` (8), plus 242 passing across the
continuity, compaction, invalidation, cold-reader, context and memory suites
(10 PostgreSQL-only skips).

### Stage 3 — Phase 7 context and lifecycle wiring (P7-1..P7-4)

Status: implemented.

| Item | Change | Commit |
|---|---|---|
| P7-1 | `AdaptiveWorkflowPlanner.apply_duplicate_decisions` annotates planned `ToolTask`s from `ReadOnlyPreGate`; the orchestrator calls the gate after plan construction. Duplicates stay in the plan, are labelled, and are never authorization. | 7556e05f |
| P7-2 | A recovered session stores the already-filtered `memory_context`; `ReActAgent` injects it into the tool-selection prompt under `EVIDENCE-GATED CONTINUITY MEMORY`. The stage profile is selected from the phase in `ContinuitySession.recover(phase=...)`. | 7556e05f |
| P7-3 | `ReadOnlyPreGate` reads `OBSERVATION_RECORDED` journal events as a fourth source; observations are `completed=False`/`verified=False`, so they can inform planning but never block a legitimate retest. | 7556e05f |
| P7-4 | Closeout was not changed; its evidence-preserving, terminal-path behaviour remains. | 7556e05f |

Tests: `tests/test_phase7_wiring.py` (3), plus 354 pre-gate/planner/context
tests and 290 agent-plan/replan tests (5 pre-existing skips).

### Stage 4 — Phase 10 observation dedup and provenance (P10-1..P10-6)

Status: implemented (dedup/provenance); per-stage model selection retained as
the existing role configs; VDH/VVS mapped in documentation.

| Item | Change | Commit |
|---|---|---|
| P10-1/P10-2 | New `agent/observation_index.py` (SQLite + PostgreSQL, migration `051`) stores one row per `(engagement, identity)` and appends provenance. Identity excludes the source tool and includes endpoint, method, parameter, payload digest, finding type and contract. | b135bdcc |
| P10-1 | `ContinuitySession.record_observations` indexes every journal observation; the journal remains canonical and a projection failure does not undo the record. | b135bdcc |
| P10-1 | `EngagementObservationStore` and the continuity reducer keep later sources instead of erasing them. | b135bdcc |
| P10-1/P10-2 | `scan.py` finding fingerprints exclude `source_tool` and include method/parameter/payload; every emission records index provenance. Distinct parameters/payloads stay distinct. | b135bdcc |
| P10-3 | `ReadOnlyPreGate` already reads observation journal events; the index supplies cross-tool provenance. | b135bdcc |
| P10-4 | Fix gate untouched; existing append-only evidence tests pass. | b135bdcc |
| P10-5 | Existing `LLMReviewConfig`/`LLMPayloadConfig`/`LLMAgentConfig` role models are retained; no consumer needed a new provider resolver. | b135bdcc |
| P10-6 | `docs/architecture/phase-10-vdh-vvs-mapping.md` records the mapping. | b135bdcc |

Tests: `tests/test_observation_index.py` (8) plus 131 scan/dedup/fix-gate/
observation tests.

### Stage 5 — Phase 2 observation-to-threat associations (P2-1/P2-2)

Status: implemented.

| Item | Change | Commit |
|---|---|---|
| P2-1 | `detection.mapping.map_observations` maps structured observations (endpoint, parameter, auth, failure) to the existing pinned ATT&CK subset and carries rule id/version and vocabulary versions. | 29541754 |
| P2-2 | Associations merge by stable rule identity and keep every source observation id and evidence ref. `observed` requires a reproduced proof status, a named contract and captured evidence; otherwise `inferred`. | 29541754 |

Tests: `tests/test_threat_observation_mapping.py` (3) plus 30 threat/grouping
tests.

### Stage 6 — Phase 9 coverage completion (P9-1..P9-7)

Status: partial by design.

| Item | Change | Commit |
|---|---|---|
| P9-1 | `security_coverage/agentic_failure_modes.py` maps the six S11 modes to existing controls with `supported`/`partial`/`unsupported`; an unsupported control makes the mode unsupported. No composite score. | f37c572a |
| P9-2 | `build_planner_context` remains reporting-only. The actual planner uses the separate scope/asset coverage in `database/dispatcher_graph.py`; wiring the taxonomy would create a competing coverage source, so the limitation is documented instead. | f37c572a |
| P9-3 | Browser-verification and negative-scan evidence remain unsupported: no producer writes those rows. | f37c572a |
| P9-4 | A CVE finding is an observation; it cannot reach `verified` without a persisted verification row. Regression added. | f37c572a |
| P9-5 | `security_coverage/bounty.py` + migration `052` record explicit submissions/outcomes. `paid` requires both external references; unsubmitted cannot be paid. | f37c572a |
| P9-6 | Local SQLite coverage ledger remains explicitly unsupported (`local_mode_has_no_coverage_ledger`); no fabricated verification rows. | f37c572a |
| P9-7 | Four dimensions remain separate; no composite score introduced. | f37c572a |

Tests: `tests/test_security_coverage_failure_modes.py` (5), coverage engine
regression (1), grouped inventory check.

### Stage 7 — Phase 5 metrics attribution (P5-1..P5-5)

Status: partial (truthful).

| Item | Change | Commit |
|---|---|---|
| P5-3 | `agent_decisions` now records `llm_provider`, `llm_model` and nullable `assessment_pass_id`; migration `053` adds the columns/indexes. `ReactAgent.record_decision` passes the client identity. | 4e405dbd |
| P5-3 | `AssessmentMetrics.provider_model` groups decisions by phase/provider/model; no decisions is `unavailable`, not zero. Legacy NULLs are labelled `unknown`. | 4e405dbd |
| P5-1 | Pass-id columns exist for future producers, but no producer stamps them yet; per-pass metrics remain unavailable rather than inferred from phase/timestamps. | 4e405dbd |
| P5-2 | Duplicate rate remains unavailable; surviving rows cannot reconstruct merged attempts. | 4e405dbd |
| P5-4 | `scripts/benchmark_fixtures.py` runs the existing fixture suite with a recorded seed and reports measured/skipped/failed/latency. No EVMBench claim. | 4e405dbd |
| P5-5 | `MetricValue.unavailable` semantics preserved; provider attribution reports unavailable instead of zero. | 4e405dbd |

Tests: `tests/test_metrics_attribution.py` (3), plus 22 passing metrics tests
(31 PostgreSQL-only skips).

### Stage 8 — Phase 4 CLI memory-gc (P4-1..P4-3)

| Item | Change | Commit |
|---|---|---|
| P4-1 | `argus memory-gc` is now a surface over `agent.memory_retention.MemoryRetention` instead of a refusal. Default output is a read-only plan. | 090d700f |
| P4-2 | `--apply` requires `--confirm`; it prunes only verified superseded compaction snapshots. Journal events, invalidation rows and memory entries are never deleted. | 090d700f |
| P4-3 | JSON reports `retention`, `applied`, `deleted`, audit row ids and problems; a failed apply exits non-zero rather than looking successful. | 090d700f |

Tests: `TestMemoryGc` (9) including unconfirmed apply never reaching the
retention service and confirmed apply leaving the journal byte-identical.

### Stage 9 — Phase 8 tool metadata (P8-1..P8-4)

| Item | Change | Commit |
|---|---|---|
| P8-1 | `ToolDefinition` gained additive `permissions`, `output_schema`, `side_effects`, `auth_requirements`, `prerequisites`. YAML may declare them; `generate_tool_defs.py` emits them. | 75dbbee9 |
| P8-2 | `registry_metadata()` reports `not_declared` for every absent field and derives `input_schema` from declared parameters. It marks `enforcement: descriptive_only`. | 75dbbee9 |
| P8-3 | Generated TS `RegistryToolSpec` carries `headsUp`, `permissions`, `outputSchema`, `sideEffects`, `authRequirements`, `prerequisites`, `metadataEnforcement`. `heads_up_notes()` values now reach the TUI. | 75dbbee9 |
| P8-4 | Generator `--check` passes for both generated modules; a test asserts every executable spec carries the metadata and that it grants nothing. | 75dbbee9 |

Tests: `tests/test_tool_registry_metadata.py` (3), `tests/test_tool_definitions.py`
(80), `tests/test_mcp_tool_heads_up.py` + metadata (12).

### Stage 10 — Phase 1 reliability record (P1-1..P1-3)

| Item | Change | Commit |
|---|---|---|
| P1-1 | The `unit (linux)` stall remains **Blocked (external)**. No timeout was raised and no test was removed. Recurrences so far: run `48121349633` (`evidence-flow.test.ts` → `EvidenceCollector saves response artifact to disk`, 122712.88ms) and the earlier 114s occurrence recorded in the audit. Both are runner-side gaps around a millisecond-scale filesystem assertion with no assertion failure. | 1bf0f2db |
| P1-2 | New test modules are under `tests/` and are therefore collected by `python-tests` and `python-tests-full`; no test was added only to a gated job. `tests/grouping.py` classifies every new module (meta-test green). | 1bf0f2db |
| P1-3 | `docs/testing/test-inventory.md` regenerated at every stage. Opt-in skips (PostgreSQL-only continuity/metrics, ~5 MCP plan skips) are unchanged. | 1bf0f2db |

No new stall recurrence was observed in this session because the TUI suite was
not re-run; the status stays blocked rather than claiming a fix.

### Verification run (default suite)

`python -m pytest tests/ -m "not requires_db and not requires_redis and not e2e and not docker"`

- **8515 passed, 5 failed, 325 skipped, 143 deselected, 14 xfailed** on the first run (17m57s).
- Of the 5 failures, 3 were assertions that still expected the old wording:
  `test_aee_persistence` expected `****` (redaction now writes `[REDACTED]`) and
  two `test_runtime` tests expected `RECENT OBSERVATIONS` (memory is now labelled
  `RECENT EXECUTION OBSERVATIONS`). Both were updated to the new, truthful
  strings; the 82 tests in those two files pass.
- The 2 `pip-audit` failures were a 90s subprocess timeout under the full-suite
  load (`tool exited 124`). Re-run alone, both pass in under 3s. Recorded as
  flaky/environmental, not as a product failure.
- Re-run of the focused branch tests: **269 passed** (redaction, memory gating,
  Phase 7 wiring, observation index, threat mapping, coverage, metrics, CLI,
  tool definitions/metadata).
- TUI stall unchanged: **Blocked (external)**; the TUI suite was not re-run.
