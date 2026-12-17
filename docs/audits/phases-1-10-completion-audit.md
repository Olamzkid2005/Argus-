# Argus Phases 1–10 — Completion Audit

> **Status:** audit complete; implementation not started. This document is the Stage 1
> deliverable required before any code change. Phase 11 is explicitly out of scope.
>
> **Audit date:** 2026-12-08
> **Repository:** `https://github.com/Olamzkid2005/Argus-`
> **Audited baseline:** `master` at `72a8acc9d6fe2fef08ad3a839143c2a64b1dfabb`
> **Working branch:** `feat/phases-1-10-completion`
> **Worktree:** `/Users/mac/Documents/Argus-/.worktrees/phases-1-10`

## 0. Baseline record

| Field | Value |
|---|---|
| Original `master` SHA | `72a8acc9d6fe2fef08ad3a839143c2a64b1dfabb` (`docs(roadmap): record master green at 9cffd762 and the recurring stall`) |
| New branch | `feat/phases-1-10-completion` |
| New branch SHA at creation | `72a8acc9d6fe2fef08ad3a839143c2a64b1dfabb` (identical to master; no commits yet) |
| Worktree location | `/Users/mac/Documents/Argus-/.worktrees/phases-1-10` |
| Uncommitted changes before work | none (`git status --short` empty on master) |
| Open PRs relevant to this work | none. The eight open PRs are Dependabot updates (#8, #10, #11, #13, #59, #60, #61, #62). No phase branch is open. |
| CI at the audited head | **not green.** `unit (linux)` run `48121349633` failed on `test/argus/integration/evidence-flow.test.ts` → `EvidenceCollector saves response artifact to disk [122712.88ms]`; `encryption (macOS Keychain)` run `48124352989` was cancelled by runner capacity. Both are documented as runner-side in §1. |
| Existing audit record | `docs/architecture/source-integration-roadmap.md` — dated observations, not proof. Re-verified here against source. |

**Working rules honoured by this audit**

- No work was performed on `master`.
- No existing worktree or branch was modified.
- Every status below was checked against the current tree, not taken from the roadmap.
- A capability is called **complete** only when an execution path reaches it and a test
  exercises that path. A function existing is not evidence on its own.

---

## 1. Executive summary

| Phase | Audited status | Genuinely outstanding | Risk |
|---|---|---|---|
| 1 — Testing and reliability | **Mostly complete** | TUI CI stall diagnosis (external evidence confirmed); no dedicated tests for several Phase 9/10 capabilities yet | Medium |
| 2 — Threat intelligence | **Partially complete** | Observation-to-threat associations; deduplicated association records; CVE verification-contract decision | Medium |
| 3 — Evidence-gated memory | **Incomplete at the consumption boundary** | `usable_memory` is computed but never consumed; snapshot integrity is not checked before recovery; cold reader is not wired; independent `MemoryRetriever` path bypasses Phase 3 filtering | **High** |
| 4 — Unified command surface | **Partially complete** | `memory-gc` does not use `MemoryRetention.plan()`/`apply()`; command parity/status contract not fully consistent | Medium |
| 5 — Assessment metrics | **Partially complete** | Per-pass metrics, duplicate rates, provider/model attribution, benchmark methodology, structured comparison reports | Medium |
| 6 — Engagement policy and execution safety | **Incomplete security guarantee** | Secret redaction across logging/tracing/persistence; global engagement budget; data-classification enforcement; explicit unsupported-field reporting | **High** |
| 7 — Context and lifecycle | **Mostly complete; one disconnected gate** | Duplicate-work gate is not consumed by planning; stage-scoped context is not wired into the actual model context | Medium |
| 8 — Tool discovery and documentation | **Partially complete** | Permissions, input/output schemas, side effects, auth prerequisites in Python metadata; cross-registry consistency | Low/Medium |
| 9 — Security coverage | **Partially complete** | Six agentic failure-mode mappings; planner consumption; negative-scan and browser evidence; CVE evidence; bounty outcome accounting; SQLite ledger | Medium |
| 10 — Verification-driven orchestration | **Fix gate complete; deduplication missing** | Cross-tool/worker/pass observation deduplication; provenance-preserving merge; pre-gate/duplicate-work consumption; per-stage model selection; VDH/VVS mapping | **High** |

**Headline findings**

1. **Phase 3 has no production consumer of `usable_memory`.** `ContinuitySession.recover()`
   computes it, `RecoveryOutcome` carries it, and `to_dict()` reports its counts — but
   `mcp_server.handle_agent_start` only restores the plan and the outstanding action. A
   memory consumer that renders `result.memory` directly can therefore show invalidated
   entries.
2. **Phase 6 redaction is not a guarantee today.** `ToolRunner._redact_sensitive_args`
   deliberately passes credential-bearing CLI arguments through unchanged, and
   `StructuredLogger.log_tool_executed` persists those arguments into `execution_logs`
   without redaction. This is a live secret-leak path, not a hypothetical one.
3. **Phase 10 deduplication drops provenance.** Three independent dedup implementations
   (`scan.py::_dedup_fingerprint`, `EngagementObservationStore.record`,
   `continuity_memory._reduce_observation_recorded`) keep the first observation and discard
   the later source/evidence. Cross-process and cross-pass memory is in-process only.
4. **Phase 9’s planner context is dead code.** `security_coverage.planner.build_planner_context`
   has no caller outside its own module; the actual planner uses a different coverage concept
   in `database/dispatcher_graph.py`.

---

## 2. Audit method

For each phase the audit performed:

1. **Locate** every module and schema the phase claims.
2. **Trace callers** with repository-wide reference searches, excluding tests and build output.
3. **Inspect persistence** (SQLite and PostgreSQL schemas, repositories and migrations).
4. **Inspect interfaces** (`cli/main.py`, `mcp_server.py`, `Argus-Tui` TypeScript).
5. **Check enforcement**, not declaration: does the execution path actually call the service?
6. **Inspect tests** for the behaviour, including whether a test would fail if the behaviour
   were removed.
7. **Record the gap** only when the trace proves absence, partial wiring or contradiction.

Legend used below:

| Label | Meaning |
|---|---|
| **Complete** | Implemented, reached by a production path, and covered by a focused test |
| **Partial** | Implemented somewhere, but a required consumer, path or contract is missing |
| **Missing** | No implementation found on any path |
| **Unsupported** | Deliberately not enforceable with the current architecture; must be reported, never faked |
| **External** | Failure is outside the repository (runner, capacity); documented with evidence |

---

## 3. Phase 1 — Testing and reliability

| Field | Required information |
|---|---|
| **Phase** | 1 — Testing and reliability |
| **Existing implementation** | `argus-workers/tests/` (521 test modules), `tests/grouping.py`, `tests/conftest.py`, `tests/test_test_grouping.py`, `tests/test_mock_boundary_invariants.py`, `scripts/test_timing.py`, `.github/workflows/lint.yml`, `.github/workflows/python-full-suite.yml`, `docs/testing/tui-unit-ci-termination.md`, `docs/testing/test-inventory.md` |
| **Execution path** | CI → `lint` (`unit (linux)`, Python tests, randomized order 101/202/303, ruff, typecheck, tool-def checks) and `Python Workers (full suite)` (PostgreSQL + Redis). `tests/conftest.py::_refuse_live_model_calls` and `_restore_security_environment` gate every Python test; `Argus-Tui/packages/opencode/test/preload.ts` gates Bun tests. |
| **Current status** | **Mostly complete.** Test discovery, group assignment, marker enforcement, model-egress blocking, DB isolation and CI drift checks are implemented and exercised. |
| **Outstanding gaps** | (a) the recurring TUI runner stall is not explained at the repository level; (b) phases 2–10 add features whose tests are not all in the default CI selection or do not yet exist for the new work; (c) the “full fixture matrix” and DB/Redis/E2E jobs are opt-in and skipped on normal pushes. |
| **Root cause** | (a) The stall is a runner/process freeze: a 114–122 s gap around a ~5 ms filesystem test, with Bun’s 30 s timer reported late. (b) New capabilities (failure-mode taxonomy, observation dedup, per-pass metrics) are not yet implemented, so their tests cannot exist. (c) The jobs are intentionally gated by `if: schedule \|\| workflow_dispatch`. |
| **Proposed fix** | Keep the documented external diagnosis, add the exact SHA/seed/job id to every future occurrence, and do not raise timeouts blindly. Add focused tests with each implementation stage. Do not change the opt-in job conditions as part of this work. |
| **Dependencies** | Every implementation stage (new tests), Phase 6 (redaction tests), Phase 10 (dedup tests). |
| **Tests** | Existing: `test_test_grouping.py`, `test_test_tooling.py`, `test_mock_boundary_invariants.py`. Needed: Phase 9 failure-mode tests, Phase 10 dedup tests, Phase 6 redaction tests, Phase 5 per-pass tests. |
| **Risk** | Medium — a flaky CI job can hide a regression; the correct response is evidence, not timeout inflation. |

### Findings

**P1-1 — The `unit (linux)` stall is external, and the current head reproduces it.**

- Evidence: GitHub check-runs for `72a8acc9` report `unit (linux)` job `147672983321`
  failed on `test/argus/integration/evidence-flow.test.ts` →
  `EvidenceCollector saves response artifact to disk [122712.88ms]`. The job annotation
  contains a single `(fail)` line and no assertion failure.
- The same test passed at `39.74ms` before the stall; the next test ran at `3.82ms`.
- `evidence-flow.test.ts:77-84` calls `collector.saveResponse`, which performs
  `checkStorageLimit` → `mkdir` → `writeFile` on a fresh temp directory.
- `docs/testing/tui-unit-ci-termination.md` records the same signature at 114 s and 130 s
  on different tests and different commits. The `72a8acc9` commit changes only
  `docs/architecture/source-integration-roadmap.md`, so the failing test cannot be caused
  by the commit.
- **Conclusion:** runner-side freeze, not a repository defect. Keep the runbook that
  re-dispatches the same SHA and compares the failing test. Do not remove the test, do not
  raise the timeout without a measured repository-side cause.
- **Residual repository-side improvement:** set `--concurrency` for `bun test` only if a
  measured run shows contention contributes; no evidence yet. Out of scope until measured.

**P1-2 — CI does not yet cover the completion work.**

- The default `python-tests` job runs
  `-m "not requires_db and not requires_redis and not e2e and not docker"`. New memory,
  coverage and dedup tests must run there or in an existing job that runs on every push.
- `Python Workers (graph repository, PostgreSQL)` runs with a real database; new
  PostgreSQL-specific migrations must be added to that job.
- `tool-defs-check` runs `generate_tool_defs.py`, `generate_argus_tools_ts.py`,
  `validate_tool_alignment.py` and `generate_llms_txt.py` with `--check`; Phase 8 changes
  must keep all four green.
- **No change to skip conditions** is proposed.

**P1-3 — Test-inventory freshness.**

- `docs/testing/test-inventory.md` is generated and checked by `tests/test_test_tooling.py`.
  Every implementation stage that adds a module must regenerate it; otherwise the default
  suite fails on the stale-inventory test (a false alarm that hides the real change).

---

## 4. Phase 2 — Threat intelligence

| Field | Required information |
|---|---|
| **Phase** | 2 — Threat intelligence and detection vocabulary |
| **Existing implementation** | `contracts/threat_vocabulary.json`; `detection/vocabulary.py`; `detection/mapping.py`; `detection/footprint.py`; `detection/products.py`; `detection/cve.py`; `database/repositories/finding_repository.py::merge_threat_intel`; `database/sqlite_backend.py::_merge_stored_threat_intel`; `orchestrator_pkg/persistence/finding_persistence_service.py::_enrich_threat_intel` |
| **Execution path** | Findings → `detection.mapping.map_findings` → footprint (`detection/footprint.build_footprint`) → `cli/cmd/report.py` JSON/HTML/PDF. CVE enrichment: `finding_persistence_service._enrich_threat_intel` → `detection.cve.enrich_findings` (opt-in `ARGUS_THREAT_INTEL_CVE_ENRICHMENT`) → `findings.evidence.threat_intel`. |
| **Current status** | **Partial.** The vocabulary, observed/inferred boundary, provenance/versioning and CVE merge path are implemented and tested. Observation-to-threat association is absent. |
| **Outstanding gaps** | (a) no association from `EngagementMemory.observations` / `EngagementObservationStore` records to techniques/rules; (b) no deduplicated association record with provenance; (c) no CVE-specific verification contract exists, and none should be fabricated; (d) associations are not consumable by the Phase 7/10 assessment path without re-deriving them. |
| **Root cause** | Phase 2 was built around persisted *findings*. The continuity journal and the structured observation store are separate records (`agent/engagement_observations.py`, `agent/continuity_memory.py`), and neither is passed to `detection.mapping`. |
| **Proposed fix** | Extend `detection.mapping` with one deterministic `map_observations()` entry point that reuses the existing vocabulary/rules. It must: (i) label `observed` only when the observation carries a verification contract and captured evidence, otherwise `inferred`; (ii) carry `technique_id`, `rule_id`, `rule_version`, `vocabulary_version`; (iii) deduplicate by a stable association key and merge, never overwrite, provenance; (iv) return a list of associations with source observation ids. Do not create a second intelligence engine. |
| **Dependencies** | Phase 3 (observation provenance), Phase 9 (final `technique→objective` interface), Phase 10 (dedup key semantics). |
| **Tests** | Existing: `tests/test_threat_vocabulary.py`, `tests/test_threat_intelligence_aggregator.py`, footprint tests. Needed: observation mapping observed/inferred boundary, dedup/provenance merge, no observation→observed without evidence. |
| **Risk** | Medium — a naive observation mapping would upgrade a tool observation into a confirmed technique. |

### Findings

**P2-1 — Observation-to-threat association does not exist.**

- `detection/mapping.py::map_finding` and `map_findings` accept only finding dicts.
- `EngagementMemory.observations` (`agent/continuity_memory.py:110`) and
  `EngagementObservationStore.records` (`agent/engagement_observations.py:100`) are never
  read by `detection/`.
- The JSON report (`cli/cmd/report.py::_threat_section`) therefore lists only
  finding-derived mappings. A recon observation such as an exposed admin endpoint has no
  threat association.
- **The smallest correct fix** is a mapping function over the existing observation
  vocabulary (`endpoint`, `parameter`, `auth`, `finding`, `failure`) that uses the same
  `ThreatVocabulary` rules. No new store and no new finding type.

**P2-2 — Association provenance can be duplicated or lost.**

- Findings are the only source today, and `detection.footprint._cve_entries` deduplicates
  by CVE id. There is no equivalent key for technique associations.
- If associations are later stamped into findings or observations without a stable key,
  two writers (a tool run and a re-run) can append contradictory records.
- **Fix:** derive a stable key
  `sha256(technique_id|rule_id|rule_version|vocabulary_version|source_kind|source_id|value)`
  and merge provenance sets under it. A re-run must add evidence, not replace it.

**P2-3 — CVE-specific verification contracts: not needed yet, and must not be invented.**

- `contracts/verification_contracts.json` exposes 13 contracts; none is CVE-specific.
- `detection/cve.py::cve_verification_allowed` requires an explicit evidence-to-CVE
  association and the catalogue’s own contract. Because no CVE-specific contract exists, a
  CVE finding correctly stops at `PENDING` (documented in the Phase 2 record).
- Adding a generic “CVE” contract would let a non-CVE proof verify a CVE, which is exactly
  the failure the function refuses.
- **Decision:** leave the contract catalogue unchanged in this completion effort. The gap
  is closed by the existing refusal, not by adding a placeholder.

---

## 5. Phase 3 — Evidence-gated memory

| Field | Required information |
|---|---|
| **Phase** | 3 — Evidence-gated memory and knowledge management |
| **Existing implementation** | `agent/continuity_memory.py`; `agent/continuity_repository.py`; `agent/continuity_compactor.py`; `agent/continuity_session.py`; `agent/continuity_context.py`; `agent/context_stages.py`; `agent/context_boundary.py`; `agent/memory_invalidation.py`; `agent/memory_invalidation_store.py`; `agent/memory_cold_reader.py`; `agent/memory_retention.py`; `runtime/memory.py`; `runtime/pre_gate.py::default_verifications_reader` |
| **Execution path** | Journal append (`ContinuitySession.record_*`) → reducer (`ContinuityMemory.reconstruct`) → snapshot (`ContinuityCompactor`) → recovery (`ContinuitySession.recover`) → MCP `agent_start` restores plan/outstanding action. Memory invalidation and cold reading exist but are not on the model-context path. |
| **Current status** | **Partial / incomplete at the consumption boundary.** Storage, invalidation rules, append-only verdicts, cold reader and retention are implemented. The filtered view is not consumed, and integrity is not required before recovery. |
| **Outstanding gaps** | (a) `usable_memory` has no production consumer; (b) `recover()` uses the latest snapshot without `validate_snapshot`; (c) `ColdReader` is not invoked by recovery or by `memory-gc`; (d) `MemoryRetriever` reconstructs context independently and can show unfiltered historical state; (e) on invalidation failure, `recover()` leaves `usable_memory=None` while `memory` remains available, which invites a fallback; (f) GC/retention is not exposed through the CLI. |
| **Root cause** | Phase 3 was implemented as a durable subsystem, but the model-context consumers were built earlier and still read `EngagementState`/`agent_decision_log`/`target_profiles`. The filtered view was added as a dataclass field without a required consumer. |
| **Proposed fix** | Make the filtered view the only renderable view: `ContextReconstructor.render()` must take an `InvalidationReport`/usable view by default and refuse to render `result.memory` when invalidations were requested but unavailable. `ContinuitySession.recover()` must validate the snapshot (`validate_snapshot`) and either run or require a cold read before marking `recovered=True`. `handle_agent_start` must return the filtered packet (or a digest + omission notice) rather than only plan/action. `MemoryRetriever` must either be removed from the durable path or be fed the filtered view; its `target_profiles` long-term data must be labelled as cross-engagement history, not verified memory. |
| **Dependencies** | Phase 7 (context rendering), Phase 10 (verification provenance), Phase 4 (`memory-gc`). |
| **Tests** | Existing: `tests/test_memory_invalidation.py`, `test_memory_cold_reader.py`, `test_memory_retention.py`, `test_agent_continuity_*`. Needed: filtered-context test proving an invalidated finding never appears in a rendered packet; snapshot-corruption test; cold-read-before-recovery test; `MemoryRetriever` provenance test. |
| **Risk** | **High** — stale or disproved memory reaching a model is a correctness and safety defect. |

### Findings

**P3-1 — `usable_memory` is computed and discarded.**

- `agent/continuity_session.py:322-336` builds `usable_memory = report.usable_memory(memory)`.
- `RecoveryOutcome.to_dict()` (`:182-192`) reports only counts.
- `mcp_server.handle_agent_start` reads `recovery.plan` (`:2240`), `recovery.outstanding_action`
  (`:2270`) and `recovery.scope.reference()` (`:2405`) — never `recovery.usable_memory`.
- `agent/continuity_context.py::ContextReconstructor.render(result, invalidations=None)`
  renders `result.memory` when `invalidations` is `None`; its only production caller
  (`agent/continuity_compactor.py:1152`) passes no invalidations.
- **Consequence:** no model context currently receives the filtered view, and the one
  renderer that knows how to filter defaults to unfiltered.

**P3-2 — Snapshot integrity is not checked before recovery.**

- `ContinuitySession.recover()` (`agent/continuity_session.py:245-263`) reads
  `snapshot_store.latest(...)` and calls `compactor.reconstruct_from_snapshot(latest)`
  directly.
- `ContinuityCompactor.reconstruct_from_snapshot` (`continuity_compactor.py:1217-1224`)
  replays from `snapshot.to_memory()`; it does not call `validate_snapshot` and does not
  compare the snapshot against a full replay.
- `ContinuityCompactor.compact` does validate and compare, but recovery is the path that
  feeds a resumed run.
- **Consequence:** a corrupted, truncated or semantically altered snapshot is
  indistinguishable from a valid one at recovery time. `ColdReader` exists for exactly this
  check but has no production caller (`grep ColdReader` finds only tests).

**P3-3 — Invalidation failure is reported but leaves an unfiltered fallback.**

- `continuity_session.py:330-336` catches any invalidation exception, appends a problem and
  leaves `usable_memory=None`.
- The `RecoveryOutcome.memory` attribute is still populated and is what callers can read.
- There is no `usable_memory is None ⇒ refuse to render` contract.
- **Fix:** make a failed invalidation a fail-closed state for context rendering: the session
  may continue execution, but `usable_memory` must be an explicit `None` and any renderer
  must raise rather than fall back to `memory`.

**P3-4 — `MemoryRetriever` is an independent context reconstruction path.**

- `agent/react_agent.py:1332-1341` calls `MemoryRetriever.get_observation_summary` when the
  `MEMORY_RETRIEVAL` feature flag is enabled (default `False`).
- `runtime/memory.py::MemoryRetriever` reads `state.observations`/`state.history`,
  `agent_decision_log` and `target_profiles`; it never reads continuity memory and never
  applies invalidation.
- It is off by default, but an operator can enable it. When enabled, stale or invalidated
  material can enter the model prompt without the Phase 3 filter.
- **Fix options (smallest first):** (i) make the durable portion read
  `RecoveryOutcome.usable_memory`; (ii) rename the feature and document it as ephemeral
  execution context, not memory; (iii) leave it off and refuse to enable it until it is
  rewritten. The audit proposes (i) for observations/findings and a provenance label for
  target profiles.

**P3-5 — Failed memory reads are not consistently fail-closed.**

- `ContinuityMemory.reconstruct` returns `incomplete` and `problems`; `ContinuitySession`
  handles `ContinuityUnavailable` explicitly and refuses resume in `mcp_server`
  (`:2177-2207`).
- However, `cli/cmd/memory_gc.py:116-131` catches any exception and sets
  `reconstruction_incomplete=True`, then still prints a report. That is acceptable for an
  inspection command, but it must never be reused as a memory source.
- `ColdReader` correctly returns `usable=False` when inspection is incomplete; it is simply
  not used.

**P3-6 — Retention and GC are not integrated into the command surface.**

- `agent/memory_retention.py::MemoryRetention.plan/apply` exists and is tested.
- `cli/cmd/memory_gc.py` does not call it; it reports `candidates=[]` and refuses `--apply`.
- See P4-1. Phase 3 owns the policy; Phase 4 owns the surface.

---

## 6. Phase 4 — Unified command surface

| Field | Required information |
|---|---|
| **Phase** | 4 — Unified Argus command surface |
| **Existing implementation** | `argus-workers/cli/main.py`; `cli/cmd/{assess,scan,recon,report,list,init,health,resume,verify,graph_coverage,trends,coverage,lifecycle,scope,surface,chain,diff,triage,remember,memory_gc}.py`; `cli/_local_mode.py`; `mcp_server.py` tool registration |
| **Execution path** | `argus <command>` → `cli/main.py::main` → command module → existing service (`tools.effective_scope`, `Orchestrator.run_recon`, `ScanDiffEngine`, `ConfidenceScorer`, continuity journal, `MemoryRetention`, `SecurityCoverageService`, `EngagementCloseout`). |
| **Current status** | **Partial.** Eight Phase 4 wrappers exist and are tested; `memory-gc` is explicitly incomplete; `hunt` is deliberately absent; the text/JSON status vocabulary is not uniform across pre-existing commands. |
| **Outstanding gaps** | (a) `memory-gc` does not plan or execute retention; (b) `hunt` has no command (deliberate); (c) `engagements` is not a Python command name (`list` covers it) and the TS surface differs; (d) output does not consistently distinguish `unavailable` / `unsupported` / `blocked` / `success`; (e) read-only commands are not centrally enforced as non-dispatching. |
| **Root cause** | The Phase 4 command set was added as thin wrappers while Phase 3 retention landed later. The wrappers are correct, but one wrapper was intentionally left as an inspection-only stub. |
| **Proposed fix** | Wire `memory_gc` to `MemoryRetention.plan()` by default and `apply(confirm=True)` only behind an explicit new `--confirm` flag; keep `--apply` as the destructive intent and require both. Add a small shared result helper for the four status words. Add a test that invokes every read-only command with a dispatch-spy and asserts no execution path is reached. Do not add a second command framework. |
| **Dependencies** | Phase 3 (retention), Phase 7 (lifecycle/pre-gate), Phase 5 (metrics/trends), Phase 9 (coverage). |
| **Tests** | Existing: `tests/test_phase4_cli_analyst_commands.py` (33), `tests/test_phase4_cli_scope_memory_commands.py` (31), `tests/test_cli.py`. Needed: retention plan/apply tests, read-only dispatch-spy test, status-vocabulary test. |
| **Risk** | Medium — `--apply` must not delete without an audit row and an explicit confirm. |

### Findings

**P4-1 — `memory-gc` is an inspection stub, not a retention surface.**

- `cli/cmd/memory_gc.py:167-176` prints `Collectable: 0 — no invalidation model exists yet`.
- `cmd_memory_gc` rejects `--apply` at `:194-203` with exit 2.
- `agent/memory_retention.py::MemoryRetention.plan()` and `apply(confirm=True)` are
  implemented and tested (`tests/test_memory_retention.py`).
- **The gap is wiring, not policy.** Phase 3 owns invalidation and retention; Phase 4 must
  expose them. Proposed CLI contract:
  - default: print `report["retention"] = plan.to_dict()` (blocked, prunable, sequences);
  - `--apply`: require `--confirm`; call `apply(confirm=True)`; report `applied`, `deleted`,
    `plan_record_id`, `completion_record_id`, and every problem;
  - exit 1 if the plan is blocked or the apply reports a problem, 2 for usage errors.
- **Safety:** `apply()` already writes the plan row before deleting, deletes only exact
  verified generations, and refuses without `confirm=True`.

**P4-2 — `hunt` is deliberately not a command.**

- `scan` already covers hunting. A second name would split the surface and create two
  paths for the same operation. The roadmap records this. **No change proposed.**

**P4-3 — Command status vocabulary is not uniform.**

- New Phase 4 commands document exit codes 0/1/2, but `health`, `init`, `list`, `resume`
  and others predate that contract.
- The task requires output to distinguish unavailable, unsupported, blocked and successful.
  Examples: `coverage` prints `local_mode_has_no_coverage_ledger`; `scope` prints
  `scope_authority_available`; `diff` exits 1 on an incomplete read.
- **Fix:** a shared `cli/cmd/_status.py` with `STATUS = {ok, unavailable, unsupported,
  blocked, incomplete, denied}` and one renderer. This is presentation only; it must not
  become an authorization decision.

**P4-4 — Read-only commands are not centrally proven non-dispatching.**

- `scope`, `surface`, `chain`, `diff`, `triage`, `trends`, `graph-coverage`, `coverage`
  and `lifecycle --status/--pre-gate` are documented as read-only.
- The only enforcement is that their modules do not import a dispatcher. A future edit could
  add one without a test noticing.
- **Fix:** one test module that monkeypatches `ToolRunner.run`, `Orchestrator.run_*` and
  `aee.manager.AEEManager.execute_script` to raise, then invokes each read-only command and
  asserts success. That is a regression guard, not a business-logic change.

---

## 7. Phase 5 — Assessment metrics

| Field | Required information |
|---|---|
| **Phase** | 5 — Harness performance and model evaluation |
| **Existing implementation** | `metrics/assessment_metrics.py`; `metrics/__init__.py`; `database/repositories/agent_decision_repository.py`; `database/migrations/012_add_agent_decision_log.sql`; `database/migrations/005_add_tool_metrics_table.sql`; `database/migrations/048_verification_contracts.sql`; `cli/cmd/trends.py`; `argus-workers/sqlite_trends.py` |
| **Execution path** | `compute_assessment_metrics(engagement_id)` → read-only SQL over `findings`, `verification_results`, `tool_metrics`, `engagement_budget_usage` → `AssessmentMetrics` → CLI/report consumers. |
| **Current status** | **Partial.** Engagement-level outcome, surface counts, tool health, budget ratio and time-to-first-verified are implemented and tested. Per-pass, duplicate-rate, provider/model and per-finding token metrics are explicitly deferred. |
| **Outstanding gaps** | (a) no reliable pass identity; (b) duplicate observation/finding rate is not measured because the unique key merges duplicates at write; (c) `agent_decisions` has no provider/model column, so per-stage provider comparison is impossible; (d) no reproducible benchmark methodology; (e) EVMBench gap unresolved; (f) comparison reports are ad hoc. |
| **Root cause** | The metric layer was deliberately built on existing persisted rows. The rows do not carry pass, provider/model or duplicate-attempt identity, so the data cannot answer those questions. |
| **Proposed fix** | Do not invent numbers. (i) Add a nullable `assessment_pass_id` to `tool_metrics` and `verification_results` and a `pass_id`/`session_id` column to `agent_decisions`, written by the execution path; metrics reports per-pass only when the column is populated, otherwise `unavailable` with the existing reason. (ii) Add `llm_provider`/`llm_model` to `agent_decisions` via the same migration and populate them at decision write time. (iii) Add a deterministic fixture benchmark harness under `tests/benchmarks/` that runs the existing fixture corpus and records pass/fail/latency; do not claim EVMBench coverage. (iv) Add a structured comparison report that always carries `measured/unavailable/unsupported/inconclusive` per field. |
| **Dependencies** | Phase 3 (continuity session identity), Phase 6 (provider resolution), Phase 9 (coverage comparison), Phase 10 (pass orchestration). |
| **Tests** | Existing: `tests/test_assessment_metrics.py` (44). Needed: per-pass with and without pass id, provider/model attribution, duplicate-rate unavailable, benchmark fixture determinism, comparison report status labels. |
| **Risk** | Medium — a nullable pass id must never be treated as a zero or silently grouped. |

### Findings

**P5-1 — Per-pass identity is absent.**

- `metrics/assessment_metrics.py:74-80` records the deferred reason:
  “no assessment-pass identity exists; `phase` is reused on resume and timestamps cannot
  separate two workers”.
- `findings`, `tool_metrics`, `verification_results` and `agent_decisions` have no run/pass
  column (`database/migrations/005`, `012`, `048`).
- `agent_continuity_events` has `sequence`, `phase` and `session_id`, but the metrics layer
  does not query it.
- **Conclusion:** a pass cannot be established from current rows. Implement the column and
  the writer, or report `unavailable`. Do not group by `phase`.

**P5-2 — Duplicate rate is not measurable after write.**

- `database/repositories/finding_repository.py:50` derives a key from
  `engagement|endpoint|type`; `INSERT ... ON CONFLICT` merges rows.
- `orchestrator_pkg/scan.py::_dedup_fingerprint` drops duplicates in-process.
- The surviving row has no count of merged attempts, so the rate cannot be reconstructed.
- **Fix options:** (i) count at ingest before dedup and persist a counter; (ii) accept
  `unavailable`. A counter on the observation/finding ingest path is the smallest truthful
  measurement, but it must not double-count retries that are the same attempt.

**P5-3 — Provider/model attribution is absent.**

- `database/migrations/012_add_agent_decision_log.sql` defines `agent_decisions` without a
  provider/model column.
- `agent/react_agent.py::_record_decision` writes phase, iteration, tool, arguments,
  reasoning, fallback, tokens and cost.
- `llm_client.LLMClient` knows `self.provider` and `self.model`, but that identity is not
  passed to the decision writer.
- **Fix:** add `llm_provider TEXT`, `llm_model TEXT` and populate from the client in
  `_record_decision`; `assessment_metrics` can then group by stage/provider/model.

**P5-4 — Benchmark methodology is absent.**

- `tests/` has `benchmark` and `soak` markers; `test_fixtures/` has vulnerable apps.
- There is no script that runs a fixed fixture set and emits reproducible metrics.
- **Minimum viable:** a deterministic fixture harness that runs a fixed tool/matrix subset
  with recorded seeds and emits JSON with `measured`, `skipped`, `failed` and reasons. It
  must not claim EVMBench or external benchmark results.

**P5-5 — Reporting already preserves the zero/unavailable distinction.**

- `MetricValue.unavailable(...)` and `AssessmentMetrics.deferred` are implemented; the
  audit found no place that converts missing data to `0`.
- Any new metric must follow the same `MetricValue` discipline.

---

## 8. Phase 6 — Engagement policy and execution safety

| Field | Required information |
|---|---|
| **Phase** | 6 — Engagement rules and execution safety |
| **Existing implementation** | `runtime/engagement_policy.py`; `tools/effective_scope.py`; `runtime/governance.py`; `runtime/preflight.py`; `tools/tool_runner.py`; `aee/manager.py`; `aee/backend.py`; `tools/browser_scope.py`; `tools/verification/http_guard.py`; `utils/logging_utils.py`; `tracing/__init__.py`; `runtime/rate_limiter.py`; `runtime/engagement_budget.py` |
| **Execution path** | `authorize_target` → `ToolRunner.run` / `AEEManager.execute_script` / MCP `call_tool` → method/window/rate/target checks → egress → subprocess/AEE. Policy read from `engagements.metadata.engagement_policy`; fail-closed loader. |
| **Current status** | **Enforcement mostly complete; redaction guarantee missing.** Structured policy, target/redirect/DNS checks, method/window/rate checks, retention and preflight are implemented. |
| **Outstanding gaps** | (a) credentials can be logged/persisted through tool arguments; (b) `setup_logging()` is not installed in the MCP worker; (c) `max_requests_per_engagement` is `unsupported`; (d) `prohibited_data_classes` is `unsupported` beyond CVE enrichment; (e) AEE target-only network confinement is not enforceable and must stay explicitly refused. |
| **Root cause** | Redaction was implemented as a per-module convenience, not as a single boundary contract. The tool runner intentionally stopped rewriting args (to keep token-auth tools working) and the logging path was not changed to compensate. The global budget and data-classification fields were declared but never wired. |
| **Proposed fix** | Add one shared `redact_tool_arguments()` used at every log/persist/trace boundary, never at the subprocess boundary. Redact `StructuredLogger.log` metadata and the `execution_logs` insert. Install `SecretsRedactionFilter` in the MCP worker. Add a global engagement request budget in `runtime/rate_limiter` and enforce it in both dispatch paths, or leave it explicitly `unsupported`; do not claim it exists. For data classes, enforce only where the payload is actually classified (CVE enrichment) and report the rest as `partial`/`unsupported`. Keep `TargetOnly` refused. |
| **Dependencies** | Phase 7 (closeout logging), Phase 10 (AEE/parallel dispatch), Phase 1 (redaction tests). |
| **Tests** | Existing: `tests/test_engagement_policy*.py`, `test_scope_integration.py`, `test_mock_boundary_invariants.py`. Needed: token/password/bearer/cookie redaction across args, nested dicts, exceptions, tool output, `execution_logs`, trace metadata; no secret in any output. |
| **Risk** | **High** — a live leak path exists today. |

### Findings

**P6-1 — Tool credentials are persisted to `execution_logs` (critical).**

- `tools/tool_runner.py:723-780` `_redact_sensitive_args` injects `TOOL_TOKEN`/`TOOL_SECRET`
  into the environment but **returns the original args unchanged**; its docstring says so.
- `tools/tool_runner.py:1060-1068` calls
  `self.logger.log_tool_executed(tool_name=tool, arguments=args, ...)`.
- `tracing/__init__.py:216-233` puts `arguments` into the metadata dict, and
  `StructuredLogger.log` (`:157-190`) inserts `json.dumps(metadata)` into `execution_logs`.
- Therefore `argus sqlmap --password=...` (or `--token`, `--api-token`, `--secret`,
  `--auth`) is written verbatim to the database.
- **Fix:** before the log call, replace sensitive flag values with a redaction marker using
  a single helper that understands `--flag=value` and `--flag value`. The subprocess still
  receives the real values. Redact again inside `StructuredLogger` as defence in depth.

**P6-2 — The MCP worker does not install the redaction filter.**

- `utils/logging_utils.py::setup_logging()` adds `SecretsRedactionFilter` to the root and
  named loggers.
- Only `celery_app.py:63-82` calls it.
- `mcp_server.py` configures `logging.basicConfig` directly in `__main__` and never calls
  `setup_logging`, so MCP-worker log lines are unfiltered.
- **Fix:** call `setup_logging()` before `basicConfig` in the MCP entry point, and add a
  test that a known secret is masked in a captured log record.

**P6-3 — `StructuredLogger` does not redact metadata.**

- `tracing/__init__.py::StructuredLogger.log` stores `metadata` verbatim.
- `ExecutionSpan.span` writes `_serialize_attr` metadata to OpenTelemetry without redaction
  (`tracing/__init__.py:292-293`).
- **Fix:** pass metadata through `redact_dict`/`redact_string` before storage and before
  `otel_span.set_attribute`. URL userinfo must be stripped as well.

**P6-4 — The redaction patterns are not a complete secret vocabulary.**

- `utils/logging_utils.SECRET_PATTERNS` covers api_key/bearer/auth_token/password/url
  password/AWS/JWT/private key/db url/secret/token.
- It does not cover `Cookie`, `Set-Cookie`, `X-Api-Key`, `client_secret`, `refresh_token`
  as header names in arbitrary text, or credentials embedded in a URL path.
- `tools/verification/http_guard.py` has a stronger header set
  (`REDACTED_HEADERS`) but it is not used by the logger.
- **Fix:** reuse/extend the header-aware redactor at the logging boundary. Do not add a
  third independent pattern list.

**P6-5 — Global engagement budget is declared but unsupported.**

- `runtime/engagement_policy.RateLimits.max_requests_per_engagement` parses the value
  (`:483-490`) and `enforcement_report()` reports it as `unsupported` (`:1694-1697`).
- `runtime/rate_limiter.apply_policy_clamp` clamps only the per-host limiter.
- **Conclusion:** a per-engagement cap is not enforced. The audit recommends implementing a
  deterministic counter keyed by `engagement_id` in `runtime/rate_limiter`, checked in
  `ToolRunner` and `AEEManager.execute_script`, with a fail-closed read. If that is too broad
  for this completion effort, keep it `unsupported` and do not claim it.

**P6-6 — Data-classification enforcement is partial.**

- `DataHandling.prohibited_data_classes` (`:497-537`) is parsed but
  `enforcement_report()` reports `unsupported` (`:1709-1712`).
- `detection/cve.py` checks `check_external_transmission` and
  `check_data_class("cve_intelligence")`; that is the only wired external transmission.
- **Conclusion:** every other external transmission path must either be classified or the
  field must remain `unsupported`. Do not silently treat a class as allowed.

**P6-7 — AEE `TargetOnly` confinement remains explicitly unavailable.**

- `aee/backend.py` documents that the restricted subprocess backend cannot enforce
  `TARGET_ONLY`; `AEEManager` refuses an isolation profile that requires it.
- Static URL validation in `execute_script` is not a network boundary.
- **Conclusion:** this is correctly reported, not implemented. This completion effort must
  not claim network isolation. It should keep the refusal test.

---

## 9. Phase 7 — Context and assessment lifecycle

| Field | Required information |
|---|---|
| **Phase** | 7 — Context isolation and assessment lifecycle |
| **Existing implementation** | `agent/context_stages.py`; `agent/context_boundary.py`; `agent/continuity_context.py`; `runtime/pre_gate.py`; `runtime/closeout.py`; `runtime/closeout_store.py`; `database/migrations/049_engagement_closeouts.sql`; `phases.py`; `state_machine.py`; `tasks/base.py`; `mcp_server.py::handle_engagement_pre_gate`; `cli/cmd/lifecycle.py` |
| **Execution path** | Stage profile → `ContextReconstructor` (only in compaction). Pre-gate: CLI `lifecycle --pre-gate` / MCP `engagement_pre_gate` → `ReadOnlyPreGate.run` → `DuplicateWorkGate`. Closeout: terminal state or task `finally` → `EngagementCloseout.run` → `closeout_store` record. |
| **Current status** | **Mostly complete.** Closeout, retryable records, evidence preservation and cancellation separation are implemented. The duplicate-work gate and stage context are not on the actual planning/model path. |
| **Outstanding gaps** | (a) `DuplicateWorkGate` has no production caller in the planner or agent loop; (b) `ContextReconstructor.for_phase` is not called by any production consumer; (c) `ReadOnlyPreGate` reads findings/verifications/actions but not continuity observations; (d) unverified attempts never block a retest (implemented), but there is no test that a *verified* duplicate is blocked in the planner; (e) closeout recovery is tested; no Phase 6 policy evaluation is performed by closeout (it reports the scope reference only), which is correct. |
| **Root cause** | Phase 7 delivered the gate as a decision service with a CLI/MCP read surface. The planner was not rewired because Phase 10 owns the orchestration change. |
| **Proposed fix** | Add a single `DuplicateWorkGate.check` call at the planner's plan-validation point (`orchestrator_pkg/planning/adaptive_planner.py` / `exploration_planner.py`) behind a feature flag, with the gate’s result recorded in the plan and never used as authorization. Wire `ContextReconstructor.for_phase` into the agent’s context builder at the same point. Add the observation source to `ReadOnlyPreGate` via the continuity journal, not a new store. |
| **Dependencies** | Phase 10 (orchestration), Phase 3 (memory), Phase 6 (policy). |
| **Tests** | Existing: `tests/test_pre_gate.py`, `test_engagement_closeout.py`, `test_context_stages.py`, `test_continuity_context.py`. Needed: planner-consults-gate test, stage-profile-consumed test, observation-source test, closeout under cancellation/timeout. |
| **Risk** | Medium — wiring a duplicate decision into planning must not be mistaken for authorization. |

### Findings

**P7-1 — Duplicate-work detection is disconnected from planning.**

- `runtime/pre_gate.py::DuplicateWorkGate` is invoked only by
  `ReadOnlyPreGate.run` (`:962`) and exposed through `cli/cmd/lifecycle.py:160-180` and
  `mcp_server.handle_engagement_pre_gate` (`:3531-3547`).
- The planner (`orchestrator_pkg/planning/adaptive_planner.py`,
  `exploration_planner.py`) calls its own `deduplicate_tools`, which deduplicates tool+args
  *within a plan*, not against prior work.
- **Consequence:** a resumed engagement can re-run an already verified test even though a
  deterministic gate could say it is duplicate work. The gate is available but inert.

**P7-2 — Stage-scoped context is not used by the model path.**

- `ContextReconstructor.for_phase` / `for_stage` are defined at
  `agent/continuity_context.py:107-143`.
- The only production construction is `ContextReconstructor(...)` in
  `continuity_compactor.py:1152` without a stage or boundary.
- `agent/react_agent.py` builds its prompt from `EngagementObservationStore`,
  `MemoryRetriever`, `EngagementState` and recon context; it never uses the continuity
  packet or the stage profile.
- **Consequence:** the Phase 7 context isolation is enforced only for compaction, not for
  the decisions it was designed to isolate.

**P7-3 — Pre-gate history omits continuity observations.**

- `ReadOnlyPreGate.run` (`runtime/pre_gate.py:918-982`) loads findings, verifications and
  actions (`_finding_items`, `_verification_items`, `_action_items`).
- `default_actions_reader` reads `agent_continuity_events`.
- It does not read `observation_recorded` events or `EngagementObservationStore` records.
- **Consequence:** a prior endpoint/parameter observation is invisible to the duplicate
  gate unless it produced a finding or a tool action. The gate’s `history_complete` flag
  correctly tracks unreadable sources, but “not found” is weaker than it looks.

**P7-4 — Closeout is connected and evidence-safe.**

- `tasks/base.py::task_context` `finally` calls `closeout_context`.
- `state_machine.transition` / `chain_transition` call `closeout_on_terminal_state`.
- `EngagementCloseout.run` (`runtime/closeout.py:559-745`) reports `evidence_deleted: 0`,
  never deletes workspaces, and records `partial` per step.
- **No gap found** in the normal/failure/timeout/cancellation paths. The only remaining
  concern is P3-2 (snapshot integrity), which closeout does not read.

---

## 10. Phase 8 — Tool discovery and documentation

| Field | Required information |
|---|---|
| **Phase** | 8 — Agent tool discovery and documentation |
| **Existing implementation** | `tool_definitions.py::ToolDefinition`; `tools/definitions/*.yaml` (75 files); `_generated_tools.py`; `tool_core/registry.py`; `mcp_server.py::get_tools` / `get_tool`; `Argus-Tui/.../workflows/tool-registry.ts` + `tool-definitions.yaml`; `scripts/generate_tool_defs.py`; `scripts/generate_argus_tools_ts.py`; `scripts/validate_tool_alignment.py`; `scripts/generate_llms_txt.py`; `docs/llms.txt` |
| **Execution path** | YAML/`_register` → `TOOLS` → generated worker specs → MCP `tools/list` (`get_tools`) → TS planner `ToolRegistry`. Docs: generator reads `TOOLS` and emits `docs/llms.txt`; CI `tool-defs-check` fails on drift. |
| **Current status** | **Partial.** Availability, `disabled_reason`, `Heads-up`, signal quality, risk, cost, parameters and drift checks are implemented. Structured permissions, input/output schemas, side effects and auth prerequisites are not. |
| **Outstanding gaps** | (a) no `permissions` field; (b) no `input_schema`/`output_schema`; (c) no `side_effects`; (d) no explicit `auth_requirements`/`prerequisites` beyond `required_env`/`requires`; (e) TS and Python expose different subsets with no machine-readable equivalence check; (f) `heads_up` exists in both but the TS registry does not consume the Python list verbatim. |
| **Root cause** | The Python registry grew from execution needs (flags, timeouts, phases); the TS registry grew from planning needs (capabilities, gates). The documentation generator only publishes the fields that exist. |
| **Proposed fix** | Add additive fields to `ToolDefinition` and YAML: `permissions` (read/network/write/credentialed), `input_schema` (JSON schema derived from `parameters` plus target kind), `output_schema` (a named parser contract, not a fabricated shape), `side_effects` (network/filesystem/credential-use/state-change), `auth_requirements` and `prerequisites`. Populate them from existing fields where derivable and mark the rest `not_declared`; the generator must fail on a new tool with no declaration. Do not merge the registries. Extend `validate_tool_alignment.py` to compare the overlapping fields. |
| **Dependencies** | Phase 6 (permission/side-effect semantics), Phase 9 (capability mappings). |
| **Tests** | Existing: `tests/test_tool_definitions*.py`, `test_tool_registry*.py`, `test_tool_defs_generation.py`, `test_llms_txt*`. Needed: schema derivation, drift failure for missing metadata, heads_up parity, unavailable never `available: true`. |
| **Risk** | Low/Medium — metadata additions must not change dispatch or authorization. |

### Findings

**P8-1 — The Python metadata is missing the required machine-readable fields.**

- `ToolDefinition` fields (`tool_definitions.py:118-253`) include `description`, `phases`,
  `parameters`, `capabilities` (via YAML load), `signal_quality`, `risk_level`, `cost`,
  `requires`, `required_env`, `dependencies`, `disabled_reason`, `heads_up`.
- It has no `permissions`, `input_schema`, `output_schema`, `side_effects` or
  `auth_requirements`.
- YAML key census over all 75 definitions: only `name`, `command`, `description`, `args`,
  `parameters`, `capabilities`, `signal_quality`, `risk_level`, `priority`, `cost`,
  `timeout` are universal; `heads_up` appears in 15, `requires` in 15, `target_kind` in 11,
  `dependencies` in 7, `credential_roles` in 3, `optional_env` in 1.
- **Consequence:** a consumer cannot answer “does this tool read or write the target?”,
  “what credentials does it need?”, “what shape does it output?” from the registry alone.

**P8-2 — The TS registry has a different vocabulary.**

- `Argus-Tui/.../tool-registry.ts::ToolDef` has `requires_auth`, `destructive`,
  `credential_roles`, `supports_api`, `supports_web`, `consumes`, `provides`.
- The Python `ToolDefinition` has none of those names. `destructive` is not the same as
  `risk_level`; `requires_auth` is not the same as `required_env`.
- `scripts/validate_tool_alignment.py` checks names/commands, not the metadata equivalence.
- **Fix:** define one mapping table in the validator for the shared concepts; do not merge
  the registries. A mismatch is a warning for planning-only fields and an error for
  execution-safety fields.

**P8-3 — Unavailable tools are correctly listed as non-executable.**

- `mcp_server.get_tools` (`:1228-1252`) includes disabled tools deliberately and sets
  `available`, `disabled` and `disabled_reason`. `_tool_is_available` checks launchers and
  declared dependencies without executing them.
- `tool_core/registry.py::is_available` is the PATH consumer for execution.
- **No gap found.** The Phase 8 change must preserve this behaviour and add a test that a
  new `available=false` tool cannot be selected for dispatch.

**P8-4 — `Heads-up` survives to the MCP listing but not to the TS planner.**

- `mcp_server.ToolDefinition.to_dict` includes `heads_up` (`:591-592`).
- `tool_definitions.ToolDefinition.heads_up_notes()` derives warnings from fields.
- `generate_llms_txt.py` uses the same notes, so the agent document is consistent.
- `Argus-Tui/.../tool-registry.ts` has no `heads_up` in `ToolDef`; the TS planner cannot
  show the warning. This is a discovery-consistency gap, not an execution defect.
- **Fix:** add `heads_up?: string[]` to the TS `ToolDef` and read it from the worker/MCP
  response or generated YAML, without duplicating the authored text.

**P8-5 — Generator drift checks are present and must stay green.**

- `.github/workflows/lint.yml:607-633` runs `generate_tool_defs.py --check`,
  `generate_argus_tools_ts.py --check`, `validate_tool_alignment.py --check` and
  `generate_llms_txt.py --check`.
- **No change to the gate.** New fields must be added to the generators so a mismatch is a
  CI failure, not a silent omission.

---

## 11. Phase 9 — Security coverage and vulnerability gap analysis

| Field | Required information |
|---|---|
| **Phase** | 9 — Security coverage and vulnerability gap analysis |
| **Existing implementation** | `security_coverage/` (`taxonomy`, `capabilities`, `engine`, `aggregation`, `evidence`, `findings`, `planner`, `repository`, `reporting`, `scope`, `service`); `security_coverage/definitions/{taxonomy,capabilities,frameworks}.yaml`; `database/migrations/049_coverage_objective_states.sql`; `cli/cmd/coverage.py`; `mcp_server` `coverage_report`; `agent/bugbounty_knowledge/`; `tasks/bugbounty.py`; `tools/bugbounty_report_generator.py` |
| **Execution path** | `CoverageService` → repository rows (`tool_metrics`, `findings`, `verification_results`, annotations) → `CoverageEngine` → four separate dimensions (capability/execution/evidence/verified) → CLI/MCP/report. Planner context: `security_coverage.planner.build_planner_context` (no caller). Bounty: static knowledge files plus report generator; no submission/outcome store. |
| **Current status** | **Partial.** The 14-domain/59-objective taxonomy and four-dimensional engine are complete and tested. The six S11 failure modes, planner consumption, negative/browser evidence, CVE evidence, bounty accounting and SQLite ledger are missing or partial. |
| **Outstanding gaps** | (a) six agentic failure modes are documented but not mapped; (b) planner context is dead code; (c) negative scan evidence is not persisted for most scanners; (d) browser verification proofs had no Python persistence path (closed later by W1.3 `verification_record`); (e) CVE validation has no coverage integration; (f) bounty outcomes have no records; (g) dashboard has no coverage presentation; (h) local SQLite has no coverage ledger. |
| **Root cause** | Phase 9 was scoped to derive coverage from existing rows and deliberately not to add new evidence stores. The failure-mode taxonomy and bounty accounting require new data that does not exist. |
| **Proposed fix** | Add one deterministic `security_coverage/agentic_failure_modes.py` with six mode definitions and a mapping to existing controls, each with `supported/partial/unsupported` and evidence references. Add a separate report section; do not fold it into the four-dimensional score. Wire `build_planner_context` into the planner as descriptive context only. For negative evidence, persist a `scan_evidence` row (tool, target, success, output digest, limitations) only if a real producer exists; otherwise keep the stated limitation. Do not invent browser or bounty records. If bounty accounting is added, require an explicit submission id, platform, status and external reference; a finding without a submission is `unsubmitted`, never `paid`. |
| **Dependencies** | Phase 2 (technique interface), Phase 5 (metrics), Phase 7 (planner), Phase 10 (verification evidence). |
| **Tests** | Existing: 109 coverage tests plus mapping/taxonomy/security tests. Needed: six-mode mapping (supported/partial/unsupported), no inferred mapping counted as coverage, planner context no-authority test, bounty `unsubmitted ≠ paid`, negative evidence provenance. |
| **Risk** | Medium — a failure-mode mapping could be mistaken for a security control that exists. |

### Findings

**P9-1 — The six S11 failure modes are not implemented as a taxonomy.**

- `docs/2026-12-04-agentic-harness-intel.md:452-476` names the six modes:
  memory, hallucinations, tool use, anchoring, automation bias, loops.
- `security_coverage/` contains no term for any of them (`grep -i "hallucin\|anchor\|automation\|loop"`
  finds nothing in the package).
- `security_coverage/definitions/capability-mappings.yaml` maps *security objectives* to
  tools, not agentic failure modes to controls.
- **The gap is real.** The audit proposes a separate data file and engine section, not an
  extension of the 59-objective coverage score.

**P9-2 — Planner consumption is absent.**

- `security_coverage/planner.py::build_planner_context` has no caller outside the module
  (repository-wide search).
- The actual planner’s coverage logic is in `database/dispatcher_graph.py::coverage_report`
  and `schedule_coverage_gaps`, a different model (scope/asset coverage).
- **Consequence:** the Phase 9 taxonomy does not influence planning; the two coverage
  concepts can disagree.
- **Fix:** either wire `build_planner_context` into the planner’s context builder as
  descriptive input (with `grants_execution=False`), or document that the Phase 9 taxonomy is
  reporting-only. Do not create a second planner.

**P9-3 — Browser verification and negative scans are not persisted.**
(W1.3 later added the browser submission path; negative scan artifacts remain
unpersisted.)

- `security_coverage/engine.py` records `verifications_negative` only from
  `verification_results` rows.
- `docs/architecture/phase-9-security-coverage-taxonomy.md` records the
  remaining limitation: negative scan results are not persisted. Browser
  proofs were later added to the ledger through MCP `verification_record`.
- **No code change can close this** without a producer writing the rows. The honest status is
  `unsupported` with a named reason, not `verified`.

**P9-4 — CVE validation is not integrated into coverage.**

- `grep cve security_coverage/` returns nothing.
- `detection/cve.py` has the CVE applicability and verification rules, but coverage never
  consumes them.
- **Fix:** map a CVE finding to a coverage objective only through the existing finding’s
  `objectives_for_finding`; a CVE match must not add `verified` coverage without a
  `verification_results` row. A CVE-specific objective that no contract can verify must be
  `partial`/`unsupported`.

**P9-5 — Bounty outcomes have no accounting.**

- `agent/bugbounty_knowledge/` is static markdown.
- `tasks/bugbounty.py` generates a report; it does not record a submission or an outcome.
- `tools/bugbounty_report_generator.py` writes a markdown report.
- `findings` has no bounty status column; a `bugbounty_source` tag
  (`finding_persistence_service.py:213-216`) only marks the scan mode.
- **Consequence:** no finding can be called paid, and the system must not infer it.
- **Proposed minimal schema:** a `bounty_outcomes` table with
  `(engagement_id, finding_id, platform, submission_ref, submitted_at, status,
  outcome_ref, recorded_by, recorded_at)`, `status in ('unsubmitted','submitted','triaged',
  'duplicate','rejected','informative','paid')`, and a rule that `paid` requires
  `submission_ref` and `outcome_ref`. Only an explicit row can make a finding rewarded.

**P9-6 — Dashboard and SQLite ledger are deferred.**

- `docs/architecture/phase-9-security-coverage-taxonomy.md:340-341` states local mode has no
  coverage ledger; the CLI reports `local_mode_has_no_coverage_ledger`.
- `security_coverage/repository.py` queries PostgreSQL-style rows; SQLite findings are
  readable in local mode for other commands.
- **Decision:** implementing a SQLite coverage ledger is a separate read path. Given the
  “local mode without Docker” requirement, a read-only SQLite adapter for findings and
  verification annotations is the smallest fix, but it must not claim verification rows that
  local mode does not have. If not completed, the existing explicit reason stays.

**P9-7 — No composite score is produced, and this must remain true.**

- `security_coverage/engine.py` and `aggregation.py` report separate dimensions; the audit
  found no composite field.
- The new failure-mode section must not introduce one.

---

## 12. Phase 10 — Verification-driven orchestration

| Field | Required information |
|---|---|
| **Phase** | 10 — Verification-driven orchestration |
| **Existing implementation** | `runtime/fix_gate.py`; `runtime/fix_gate_store.py`; `database/migrations/050_remediation_gate.sql`; `cli/cmd/verify.py`; `scan_diff_engine.py`; `tasks/diff.py`; `runtime/context_budget.py`; `agent/react_agent.py::get_context`; `orchestrator_pkg/planning/adaptive_planner.py`; `agent/continuity_memory.py::_reduce_observation_recorded`; `orchestrator_pkg/scan.py::_dedup_fingerprint`; `agent/engagement_observations.py::EngagementObservationStore`; `runtime/pre_gate.py` |
| **Execution path** | `argus verify` → claim instant → re-execute → `fix_gate_store.record_observation` → `fix_gate.evaluate` → verdict. `tasks/diff.py` → `scan_diff_engine` → gate verdict for `fixed`. Dedup: per-process fingerprint set in `scan.py`; in-memory observation store; journal reducer. |
| **Current status** | **Partial.** The failure-to-pass gate is complete and append-only. Cross-tool/worker/pass observation deduplication is missing. |
| **Outstanding gaps** | (a) no cross-tool/worker/pass observation dedup; (b) duplicate handling discards provenance and new evidence; (c) pre-gate/duplicate-work gate does not consume observation history; (d) no per-stage model/provider selection; (e) VDH/VVS concepts are not mapped; (f) parallel execution is not proven to apply the same gates. |
| **Root cause** | The dedup implementations were built for their local purpose (suppress duplicate emission, keep prompt small, avoid re-adding a memory entry). None was designed as a cross-process evidence index. |
| **Proposed fix** | Add one append-only `observation_index` (PostgreSQL + SQLite) keyed by a normalized observation digest, with a separate `observation_sources`/provenance list. Dedup must merge source tool, action id, pass id, sequence, artifact refs and timestamp; it must never overwrite an existing source or delete evidence. The index must be written before/with the observation, read by `DuplicateWorkGate` and the pre-gate, and usable by a resumed worker. Do not merge distinct finding types, endpoints with different payloads, or separately verified findings. Per-stage model selection: map existing phases to the existing `LLMReviewConfig`/`LLMPayloadConfig`/`LLMAgentConfig` roles and expose a resolver; do not add a provider abstraction. VDH/VVS: record the mapping in a design note and implement only the dedup and gate parts that map to existing services. |
| **Dependencies** | Phase 3 (memory/provenance), Phase 7 (pre-gate), Phase 2 (threat association), Phase 6 (scope/policy), Phase 5 (pass identity). |
| **Tests** | Existing: 63 fix-gate tests, 2 scan-diff tests, 33 context-budget tests. Needed: cross-tool same-observation merge; same tool two passes; distinct payloads stay two; parallel workers; provenance preserved; gate never promotes a failed/inconclusive verification; new observation after a fix is independent. |
| **Risk** | **High** — over-aggressive dedup can erase a distinct vulnerability; under-aggressive dedup repeats work. |

### Findings

**P10-1 — Cross-tool deduplication is structurally impossible today.**

- `orchestrator_pkg/scan.py:391-395` builds the fingerprint as
  `type|endpoint|source_tool`. Two tools observing the same endpoint therefore produce
  **different** fingerprints and both are emitted (or, within one tool, the second is
  dropped).
- `_emitted_fingerprints` is a module-level `dict[str, set[str]]` guarded by a lock
  (`:279-311`). It is per process and cleared at `atexit`; a second worker or a second
  process starts empty.
- `EngagementObservationStore.record` (`agent/engagement_observations.py:88-101`)
  deduplicates by `(kind, value)` and returns `False` for the duplicate, dropping the later
  `source_tool`, `action_id`, `detail` and `observed_at`.
- `continuity_memory._reduce_observation_recorded` (`:457-470`) also keeps only the first
  `(kind, value)` and drops the later source/sequence.
- **Consequence:** no layer can answer “the same observation was seen by tool A in pass 1
  and tool B in pass 2” because the later evidence is discarded.

**P10-2 — Dedup cannot distinguish “same evidence” from “same vulnerability”.**

- The fingerprint includes type + endpoint (+ source); it does not include payload,
  parameter, method or verification contract. Two distinct SQLi parameters on the same
  endpoint collapse; two different payloads that prove different issues can collapse.
- `scan_diff_engine._fingerprint` is more careful (endpoint + type + payload), which is the
  right model, but it is used for scan-to-scan diffing, not for live observation dedup.
- **Fix:** one normalized observation digest that includes the discriminating fields and a
  separate equality rule for “same finding”; never use endpoint+type alone as a merge key.

**P10-3 — The pre-gate does not read observations.**

- `ReadOnlyPreGate.run` (`runtime/pre_gate.py:918-982`) reads findings, verifications and
  actions. `default_actions_reader` reads `agent_continuity_events` without filtering on
  `OBSERVATION_RECORDED`.
- Therefore the duplicate-work gate cannot see “this endpoint was already discovered” unless
  a tool action or finding exists.
- **Fix:** add the continuity journal as an observation source, with the same
  `history_complete` semantics. Do not add a second observation store.

**P10-4 — The failure-to-pass gate is complete and must not be weakened.**

- `runtime/fix_gate.py::evaluate` selects observations strictly after the claim, rejects a
  replayed observation id, requires comparable evidence and returns `unproven` for anything
  else.
- `runtime/fix_gate_store.py` is append-only in PostgreSQL and SQLite (`050`), and
  `cli/cmd/verify.py` reads the verdict back from the store.
- `scan_diff_engine.py` reports `not_observed` for an absent finding and only uses `fixed`
  for a gate verdict.
- **No gap found.** Any new orchestration must call this gate, not a second verifier.

**P10-5 — Per-stage model selection is partial.**

- Python already has role configs: `LLMReviewConfig`, `LLMPayloadConfig`,
  `LLMAgentConfig` (`config/constants.py:273-330`) and `LLMClient` is provider-agnostic.
- The TypeScript planner resolves one planner model (`planner/model-selection.ts`); it does
  not choose a different model for discovery vs validation.
- **Smallest fix:** a deterministic `resolve_stage_model(stage)` in Python that maps the
  existing phase vocabulary to the existing role configs, and passes the resolved model to
  `LLMClient` at the call site. No new provider registry. If a stage has no configured role,
  return `unavailable` rather than silently reusing the agent model.

**P10-6 — VDH/VVS are established in-tree and can be mapped without new architecture.**

- `docs/2026-12-04-agentic-harness-intel.md:490-492` defines VDH
  (Recon → Hunt → Validate → Gapfill → Dedup → Trace → Feedback → Report) and VVS
  (Dedup → Judgment → Fixing).
- Mapping to existing Argus stages: Recon=`recon`, Hunt=`scanning`,
  Validate=`verify`, Gapfill=`adaptive_planner`/`exploration_planner`,
  Dedup=P10-1/P10-2, Trace=`attack_graph`, Feedback=`continuity/observations`,
  Report=`reporting`; VVS Judgment=`fix_gate`, Fixing=`remediation` records.
- **Decision:** record the mapping in the implementation note; implement only the dedup and
  gate consumption that existing services need. Do not rename phases or add a VDH/VVS
  engine.

---

## 13. Cross-phase review

| ID | Dependency | Finding | Action |
|---|---|---|---|
| X-1 | Phase 2 ↔ Phase 9 | Phase 2 associations are technique-level; Phase 9 never reads them, and `build_planner_context` is unused. | Add the Phase 2 technique id to the Phase 9 objective context only as descriptive metadata; a mapping is never coverage. |
| X-2 | Phase 3 ↔ Phase 7 | Stage context (`ContextReconstructor`) and memory filtering (`usable_memory`) meet only in `continuity_compactor`, not in a model context. | One render path: filtered memory + stage profile in the agent context builder. |
| X-3 | Phase 3 ↔ Phase 10 | Fix-gate observations and continuity observations are separate stores; neither feeds the other. | Add the fix-gate observation id to the continuity context/evidence reference; do not merge the tables. |
| X-4 | Phase 4 ↔ Python services | `memory-gc` does not call `MemoryRetention`; other commands are thin wrappers and consistent. | Wire `plan/apply`; keep the service as the source of truth. |
| X-5 | Phase 5 ↔ Phase 9 | Both compute from overlapping rows but with different definitions; Phase 9 does not consume Phase 5 metrics. | Keep separate; if a number appears in both, it must name its source and scope. |
| X-6 | Phase 6 ↔ every tool path | `ToolRunner` and `AEEManager` both call the policy, but redaction is not a boundary contract and `StructuredLogger` bypasses it. | Shared redactor at every log/persist boundary; keep the policy gate as the only authorization decision. |
| X-7 | Phase 6 ↔ Phase 7 | Closeout reports the scope reference but does not evaluate policy; it does not need to. | No change; a closeout must not become a policy decision. |
| X-8 | Phase 7 ↔ Phase 10 | `DuplicateWorkGate` is not called by the planner; `fix_gate` is called by `verify`. | Wire the duplicate gate into planning; keep the fix gate separate. |
| X-9 | Phase 8 ↔ execution | MCP `get_tools` is the availability truth; the Python `TOOLS` dict has no per-tool permissions. | Add metadata; do not alter `is_available` or the dispatch gate. |
| X-10 | Phase 9 ↔ findings/evidence | Coverage reads `findings` and `verification_results`; a finding with no verification is `executed`, not `verified`. | Preserve the four dimensions; never derive `verified` from a finding status. |
| X-11 | Phase 10 ↔ monitoring/diff | `scan_diff_engine` now requires a gate verdict for `fixed`; `not_observed` is reported, not closed. | Keep this behaviour in any dedup change. |
| X-12 | Python ↔ TypeScript | Two independent CLIs and two registries. The TS side has planning metadata; Python has execution metadata. | No merge. Add only the missing shared fields and a validator. |

**Competing sources of truth found**

1. **Coverage:** `security_coverage/` (Phase 9 taxonomy) vs `database/dispatcher_graph.py::coverage_report` (scope/asset coverage). They answer different questions but both use the word “coverage”. The new work must not merge them; a report must name which one it uses.
2. **Memory:** continuity journal (`agent/continuity_memory.py`) vs `runtime/memory.py::MemoryRetriever` vs `EngagementObservationStore`. The continuity journal is the evidence-gated record; the other two are ephemeral/session context and must be labelled as such or fed from the filtered view.
3. **Dedup:** `scan.py` fingerprint vs `EngagementObservationStore` vs `continuity_memory` vs `scan_diff_engine`. One index must own identity; the others may consume it.
4. **Tool metadata:** Python `ToolDefinition` vs TS `ToolDef` vs YAML. YAML feeds Python; TS is a separate planning schema. Extend, do not merge.

---

## 14. Implementation tracker

Status values: `Pending`, `In progress`, `Done`, `Blocked`, `Unsupported (reported)`.

| ID | Stage | Work item | Status | Evidence / commit |
|---|---|---|---|---|
| A0 | 1 | Audit report | **Done** | this document |
| P3-1 | 2 | Enforce filtered `usable_memory` at every render/consumer | Pending | — |
| P3-2 | 2 | Validate snapshot integrity before recovery | Pending | — |
| P3-3 | 2 | Fail closed when invalidation cannot run | Pending | — |
| P3-4 | 2 | Remove/label independent `MemoryRetriever` durable path | Pending | — |
| P3-6 | 2 | Wire retention into `memory-gc` (with P4-1) | Pending | — |
| P6-1 | 3 | Redact tool args before logs/persistence | Pending | — |
| P6-2 | 3 | Install redaction filter in MCP worker | Pending | — |
| P6-3 | 3 | Redact structured/trace metadata | Pending | — |
| P6-4 | 3 | Unify header/secret vocabulary | Pending | — |
| P6-5 | 3 | Global engagement budget or explicit unsupported | Pending | — |
| P6-6 | 3 | Data-classification status honesty | Pending | — |
| P7-1 | 4 | Wire `DuplicateWorkGate` into planning | Pending | — |
| P7-2 | 4 | Wire stage-scoped context into model context | Pending | — |
| P7-3 | 4 | Add continuity observations to pre-gate | Pending | — |
| P10-1 | 5 | Cross-tool/worker/pass observation index | Pending | — |
| P10-2 | 5 | Provenance-preserving dedup key/merge | Pending | — |
| P10-3 | 5 | Pre-gate consumes observation history | Pending | — |
| P10-5 | 5 | Per-stage model resolver | Pending | — |
| P2-1 | 6 | Observation-to-threat association | Pending | — |
| P2-2 | 6 | Association dedup/provenance | Pending | — |
| P9-1 | 7 | Six agentic failure-mode mappings | Pending | — |
| P9-2 | 7 | Planner consumption of coverage context | Pending | — |
| P9-4 | 7 | CVE/coverage integration | Pending | — |
| P9-5 | 7 | Bounty outcome accounting | Pending | — |
| P9-3 | 7 | Browser/negative evidence: report limitation | **Unsupported (reported)** | no producer exists |
| P9-6 | 7 | SQLite coverage ledger (if feasible) | Pending | — |
| P5-1 | 8 | Per-pass identity + metrics | Pending | — |
| P5-2 | 8 | Duplicate rate (or unavailable) | Pending | — |
| P5-3 | 8 | Provider/model attribution | Pending | — |
| P5-4 | 8 | Deterministic benchmark harness | Pending | — |
| P8-1 | 9 | Tool permissions/schemas/side effects/auth | Pending | — |
| P8-2 | 9 | Cross-registry validation | Pending | — |
| P8-4 | 9 | `heads_up` in TS planner | Pending | — |
| P4-1 | 10 | `memory-gc` retention plan/apply | Pending | — |
| P4-3 | 10 | Shared status vocabulary | Pending | — |
| P4-4 | 10 | Read-only non-dispatch regression test | Pending | — |
| P1-1 | 11 | TUI stall: keep evidence, no speculative fix | **Blocked (external)** | `48121349633`, 122712.88ms |
| P1-2 | 11 | CI coverage for new tests | Pending | — |
| P1-3 | 11 | Regenerate test inventory | Pending | — |

---

## 15. Implementation order and dependencies

This follows the requested order. An earlier stage may expose a dependency that must be
resolved before a later one proceeds.

| Stage | Work | Depends on | Exit test |
|---|---|---|---|
| 1 | Baseline audit (this document) | — | reviewed |
| 2 | Phase 3 filtered memory + snapshot integrity | — | invalidated memory cannot be rendered; corrupted snapshot refused |
| 3 | Phase 6 redaction + policy limits | — | secret never appears in logs/DB/traces; unsupported fields explicit |
| 4 | Phase 7 lifecycle wiring | 2, 3 | planner consults duplicate gate; stage context used |
| 5 | Phase 10 observation dedup | 2, 4 | same observation merges provenance; distinct findings stay distinct |
| 6 | Phase 2 observation associations | 5 (dedup keys) | observed/inferred boundary holds; no duplicate associations |
| 7 | Phase 9 failure modes + bounty/coverage | 2, 5, 6 | unsupported controls honest; unsubmitted ≠ paid |
| 8 | Phase 5 metrics | 5 (pass identity), 3 | per-pass only with id; provider attribution; unavailable ≠ 0 |
| 9 | Phase 8 metadata | 6 (permissions/side effects) | generators green; availability unchanged |
| 10 | Phase 4 CLI completion | 2 (retention) | `memory-gc` plan/apply; read-only dispatch test |
| 11 | Phase 1 reliability/CI | all | focused + regression + CI result recorded |

**Do not start Stage 2 until the user has accepted this audit.**

---

## 16. Validation plan

For each stage: focused tests → relevant regression → lint/type-check → SQLite/local mode
→ PostgreSQL where available → migration validation → CLI/MCP smoke → security-policy
checks. Final validation adds the full Python and TUI suites.

**Reported separately in the final PR:** passed, failed, skipped, not executed and blocked by
infrastructure. A skipped test is never counted as passing. Pre-existing failures are listed
with their evidence.

---

## 17. Items that will not be implemented (and why)

1. **AEE `TARGET_ONLY` network confinement.** The restricted subprocess backend cannot
   enforce it; `aee/backend.py` refuses instead. No completion work will claim it.
2. **CVE-specific verification contracts.** No CVE-specific verifier exists; adding a
   generic contract would let a non-CVE proof verify a CVE. The existing refusal is correct.
3. **Browser verification persistence and negative-scan evidence.** No producer writes those
   rows today. The status stays `unsupported` with the documented reason.
4. **A composite coverage score.** The four dimensions stay separate by design.
5. **Phase 11 integration/hardening/release work.** Out of scope.
6. **Merging the Python and TypeScript tool registries.** Deliberately separate.

---

## 18. Known limitations of this audit

- The audit is static plus CI-evidence based; it did not execute the full 7.5k Python test
  suite or the 2,105 TUI tests on this workstation.
- The TUI runner stall is diagnosed as external from GitHub annotations and the
  `docs/testing/tui-unit-ci-termination.md` record; it was not reproduced locally.
- “No caller” claims were checked with repository-wide searches excluding tests and build
  output. A dynamic caller (e.g. a string-based dispatch) cannot be fully excluded; each
  wiring change will add a regression test.
- PostgreSQL behaviour was not exercised in this audit except where existing migrations and
  tests describe it. The implementation stages will run the PostgreSQL job.
- Line numbers refer to the audited tree at `72a8acc9` and may move during implementation.

---

## 19. Approval gate

This report is the Stage 1 deliverable. No production code has been changed. The next step
is user approval of the scope and order above, then Stage 2 (Phase 3 memory consumption and
integrity).
