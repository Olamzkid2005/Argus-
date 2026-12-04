# Source integration roadmap — Phase 0 audit and implementation matrix

> **Current-status notice (verified 2026-12-04):** This is a dated audit of the repository at
> `master` (`5c9e96bb`). Its statuses are observations, not guarantees; current source,
> configuration and tests are authoritative. Re-verify a row before acting on it.

Audit date: 2026-12-04 · Branch: `master` (`5c9e96bb`) · Source plan: [`docs/Argus_Architecture_Implementation_Plan.md`](../Argus_Architecture_Implementation_Plan.md)

This document is the Phase 0 gate deliverable. It records what Argus already does, what the
S3–S12 sources ask for that Argus does not do, and the order in which the gaps can be closed
without destabilising the platform. Per the source plan, implementation does not start until this
matrix and its dependency map are complete.

**Classification legend**

| Status | Meaning |
|---|---|
| **Implemented** | The capability exists, is wired into a real execution path and has tests |
| **Partial** | Something exists, but it covers part of the requirement or is not enforced end to end |
| **Missing** | No implementation found |
| **Untested** | Believed implemented but no dedicated coverage found |
| **Needs redesign** | Exists but conflicts with the requirement (usually e.g. LLM-authored state that must become deterministic) |

**Evidence basis.** Every row cites the files inspected. Statuses come from reading those files
and searching the tree; they are not inferred from the plan's own claims. Where a single pass could
not confirm a behaviour, the row says so instead of guessing. Searches excluded `venv/`,
`node_modules/` and build output.

---

## 1. Current architecture inventory

| Area | Authoritative files | Notes |
|---|---|---|
| Orchestration engine | `argus-workers/orchestrator_pkg/orchestrator.py`, `phases.py`, `state_machine.py` | `phases.py` is declared the single source of truth for phase definitions, transitions and estimates |
| Deterministic runtime | `runtime/deterministic_runtime.py`, `runtime/execution_engine.py`, `runtime/concurrency.py`, `runtime/workflows/{base,bola,steps}.py` | Deterministic path exists alongside the agent path |
| Agent / workers | `agent/react_agent.py`, `agent/swarm.py`, `agent/coordinator.py`, `agent/delegation/`, `agent_loop.py`, `celery_app.py`, `tasks/` | Agent loop, swarm, delegation and Celery workers are separate layers |
| Tool registry (execution) | `tool_definitions.py`, `tool_core/registry.py`, `tools/definitions/*.yaml`, `_generated_tools.py`, `_delegate_tools.py` | Declarative `TOOLS` registry; `tool_core/registry.py` is a PATH-scanning consumer, not a second registry |
| Tool registry (planning) | `Argus-Tui/packages/opencode/src/argus/workflows/tool-registry.ts`, `tool-definitions.yaml` | Deliberately separate schema (capabilities, scoring, auth gating) |
| AEE execution boundary | `aee/manager.py`, `aee/backend.py`, `aee/contracts.py`, `aee/workspace.py`, `aee/persistence.py`, `aee/profiles.py`, `aee/mcp_api.py` | `backend.py` documents enforced vs unavailable isolation; capability report refuses tasks whose required isolation is unmet |
| Scope and authorisation | `tools/scope_validator.py`, `tools/effective_scope.py`, `tools/browser_scope.py`, `aee/manager.py::_check_scope`, `Argus-Tui/.../argus/browser/scope-guard.ts` | Multiple enforcement points, including a TS browser guard |
| Engagement intelligence | `orchestrator_pkg/engagement/`, `intelligence_engine.py`, `attack_graph.py`, `attack_graph_db.py`, `database/graph_*.py` | Graph claims, goals, intents, identity, ownership, ingest |
| Evidence and verification | `contracts/verification_contracts.json`, `database/verification_provenance.py`, `cli/cmd/verify.py` | Contracts pin verifier id, prerequisites, authorization and evidence requirements; proof statuses are enumerated |
| Memory | `agent/continuity_memory.py`, `continuity_repository.py`, `continuity_compactor.py`, `continuity_context.py`, `session_store.py`, `swarm_memory.py`, `runtime/memory.py` | Journal + `ContinuityMemoryStore` (SQLite and Postgres backends); `ReconstructionResult` reports high-water mark, `incomplete` and `problems` |
| Recon and discovery | `orchestrator_pkg/recon.py`, `scan.py`, `repo_scan.py`, `analysis/`, `parsers/parsers/*` | Per-tool output parsers incl. httpx, sqlmap, gitleaks, nikto |
| CLI | `argus-workers/cli/main.py`, `cli/cmd/{assess,scan,report,list,init,health,resume,verify,graph_coverage,trends}.py`, `cli/_local_mode.py` | `--local` standalone mode backed by SQLite |
| TUI | `Argus-Tui/packages/opencode/src/argus/**` | Includes browser scope guard, reporting generator, workflow tool registry |
| Reporting | `reporting/{exporter,html_report,pdf_report,llm_refiner}.py`, `orchestrator_pkg/reporting/`, `compliance_reporting.py`, `compliance_posture_scorer.py`, `Argus-Tui/.../argus/reporting/generator.ts` | HTML/PDF/JSON export, compliance variants, TS generator |
| Safety and governance | `runtime/preflight.py`, `runtime/governance.py`, `runtime/decision_checkpoint.py`, `agent/action_policy.py`, `feature_flags.py`, `loop_budget_manager.py`, `runtime/engagement_budget.py` | Preflight already includes `_check_scope_config` |
| Model abstraction | `llm_client.py`, `llm_service.py`, `llm_parser_fallback.py`, `llm_synthesizer.py`, `llm_report_generator.py`, `ai_explainer.py`, `config/constants.py` | `LLMCostConfig.max_cost_usd` currently `5.00`, raised from `0.25` |
| Testing | `argus-workers/tests/` (~491 entries), `argus-platform/tests/` | Pytest markers include `unit`, `integration`, `e2e`, `smoke`, `full`, `docker`, `requires_db`, `requires_redis`, plus `group_*` subsystem groups |
| CI | `.github/workflows/{python-full-suite,lint,encryption-linux,encryption-macos}.yml` | Full suite runs on push/PR to `master` and `Argus-Tui`, plus a weekly schedule |

---

## 2. Implementation matrix

### Phase 1 — Testing and reliability infrastructure (S3)

| Principle | Existing implementation | Status |
|---|---|---|
| Class-level testing | `argus-workers/tests/` with `test_<module>_<class>` naming throughout (e.g. `test_scan_diff_engine.py::TestScanDiffEngine`) | **Implemented** |
| Service-level testing | Dedicated integration suites (`test_scope_integration.py`, `test_execution_boundary_integration.py`, `test_shared_intelligence_pg.py`) | **Implemented** |
| Unit / integration / subsystem / e2e separation | Enforced by `pytest` markers and `tests/grouping.py`, which assigns `group_*` markers at collection time | **Implemented** |
| Critical security controls have regression tests | `test_scope_validator.py`, `test_execution_scope_authority.py`, `test_orchestrator_deterministic_boundary.py`, `test_feature_flags.py::TestAutonomousModeDoesNotRelaxScope` | **Implemented** |
| Deterministic failure and recovery tests | `test_agent_continuity_memory.py`, `test_agent_continuity_compaction.py` (interrupted reconstruction, high-water mark) | **Implemented** |
| Model-independent behaviour tests | `llm_parser_fallback.py` and parser tests run without live LLM calls | **Partial** — the fallback path is testable, but there is no guard that a test cannot reach a live model: `tests/conftest.py` blocks no sockets and `pytest-socket` is not a dependency |
| Mocks cannot bypass security boundaries | No enforcement found | **Missing** |
| Test speed without coverage loss | `tests/grouping.py` + `make test-<group>` allow focused runs | **Partial** — measured 2026-12-04: `-m group_tools` takes ~197–207s for 1,683–1,695 tests, so the subsystem groups are a working lever, but one run exceeded 600s (see the investigation below) |
| Concurrency / persistence / recovery tests | `runtime/concurrency.py` tests, `test_continuity_lifecycle.py`, `test_graph_repository.py` | **Implemented** |
| Unclassified tests cannot silently vanish from CI | `tests/grouping.py` classifies every module by explicit entry, path rule or import; `tests/test_test_grouping.py` fails on an unassigned module, and `--strict-markers` fails an unregistered marker | **Implemented** — corrected 2026-12-04: adding a test module failed collection with `test module is not assigned to any group`, which is exactly the enforcement this row had doubted |

**Gap to close:** a model-independence guard (block network egress or live-provider clients in unit
runs) and a CI assertion that every test file maps to a subsystem group.

---

### Phase 2 — Threat intelligence and detection vocabulary (S4)

| Principle | Existing implementation | Status |
|---|---|---|
| Structured threat vocabulary | `intelligence_engine.py`, `orchestrator_pkg/engagement/`, graph claim/goal/intent tables | **Partial** — observations and findings are structured, but there is no threat-category vocabulary |
| Map detection categories to MITRE ATT&CK | None. MITRE appears only in docs (`advanced-tools-implementation-plan.md` mentions CWE/NVD lookups) | **Missing** |
| Reusable detection rules | `custom_rules/`, `semgrep_rules/`, `tools/definitions/*.yaml` | **Partial** — tool rules, not threat detection rules |
| Threat footprint reporting | `attack_graph.py`, `attack_graph_db.py` model relationships | **Partial** — graph, not a footprint report |
| Associate observations with threat categories | `finding_repository.py`, `models/confidence_scorer.py` score by category (xss, misconfiguration, …) | **Partial** |
| Separate observed behaviour from inferred threat | Verification contracts distinguish `suspected` from `reproduced` | **Partial** — proof status separates confirmed from unconfirmed, not observed from inferred |
| Rules updatable independently of the LLM | Tool YAMLs are data, loaded without model involvement | **Implemented** |
| Rule versioning and provenance | `contracts/verification_contracts.json` carries `version`, `verifier_id`, `verifier_version`; `verification_provenance.py` | **Partial** — verified for verification contracts only, not for detection rules |
| Detections reproducible and independently verifiable | Verification contracts + `verify` command | **Implemented** |

**Gap to close:** a versioned threat-category vocabulary (ATT&CK technique ids as data, not model
output), and rule versioning extended from verification contracts to detection rules.

---

### Phase 3 — Evidence-gated memory and knowledge management (S5)

| Principle | Existing implementation | Status |
|---|---|---|
| Entries carry identifiers, provenance, timestamps | `EngagementMemory` fields (`engagement_id`, `continuity_id`, `session_id`, `covered_through_sequence`) plus `_SQLiteMemoryStore` / `_PostgresMemoryStore` | **Implemented** |
| Evidence references on stored knowledge | `continuity_memory.py` reads `evidence_refs` from payload or verification, normalises it to a list | **Implemented** |
| Confirmation / verification status | `verification_results`, `verification_contracts.json` proof statuses | **Implemented** |
| Expiry / invalidation conditions | None found | **Missing** |
| Memory death conditions (expiry, target change, disproof, superseding evidence) | `rejected_hypotheses`, `failed_approaches` exist as lists, but nothing expires or invalidates an entry automatically | **Missing** |
| Workflow-step tracking (attempted / succeeded / failed / avoid-repeat) | `completed_actions`, `incomplete_actions`, `failed_approaches`, `ambiguous_actions` | **Implemented** |
| Cold-reader verification (independent reader, no original reasoning) | None. `continuity_context.py::ContextReconstructor` re-renders the same reconstructed state | **Missing** |
| Deterministic memory operations outside the LLM | Persistence is deterministic; the journal is applied by `ContinuityMemory`, not by a model | **Implemented** |
| Knowledge survives restarts | `ContinuityMemoryStore` with SQLite and Postgres backends; `test_continuity_lifecycle.py` | **Implemented** |
| Backward-compatible migrations | `database/migrations/`, `runtime/migration.py` | **Implemented** (schema-level; memory-record compatibility not separately verified) |

**Gap to close:** an invalidation model (expiry, target-configuration change, disproof) and a
cold-reader pass that verifies stored evidence without the originating agent's context.

---

### Phase 4 — Unified Argus command surface (S6)

| Required command | Existing implementation | Status |
|---|---|---|
| `assess` | `cli/cmd/assess.py` | **Implemented** |
| `scan` | `cli/cmd/scan.py` | **Implemented** |
| `report` | `cli/cmd/report.py` (json/html/pdf, `--coverage`, `--compliance`) | **Implemented** |
| `scope` | Enforced in `tools/scope_validator.py` and `tools/effective_scope.py`, but not exposed as a command | **Missing** (CLI surface) |
| `surface` | `orchestrator_pkg/recon.py` discovers surface; no command | **Missing** |
| `recon` | recon runs inside `assess`; no standalone command | **Missing** |
| `hunt` | `scan` covers this; no `hunt` command | **Partial** |
| `chain` | `attack_graph.py` models chains; no command | **Missing** |
| `diff` | `scan_diff_engine.py` + `tasks/diff.py` (Celery), `ScanDiffEngine._fingerprint` | **Partial** — engine exists, not exposed as a CLI command |
| `validate` | `cli/cmd/verify.py` + verification contracts | **Implemented** (named `verify`) |
| `triage` | `models/confidence_scorer.py`, `signal_quality` tiers in `tool_definitions.py` | **Partial** — scoring exists, no command |
| `remember` | Memory writes happen inside the agent loop | **Missing** |
| `memory-gc` | None | **Missing** |
| Structured results, cancellation, progress, consistent exit codes | `cli/main.py` returns integer exit codes; `--local` mode; Celery task cancellation | **Partial** — not verified per command |
| Documented arguments and automated tests | `argus-platform/tests`, `cli` command tests | **Partial** — coverage varies by command |

**Gap to close:** thin command wrappers over services that already exist (`scope`, `chain`, `diff`,
`triage`, `remember`), rather than new services. This phase is deliberately additive: it must not
introduce a second authorisation path.

---

### Phase 5 — Harness performance and model evaluation (S7)

| Principle | Existing implementation | Status |
|---|---|---|
| Findings per pass / per surface | `database/repositories/finding_repository.py`, `graph_repository.py` | **Partial** — data exists, no per-pass/per-surface rollup |
| Verified findings per pass | Verification proof statuses persisted | **Partial** |
| Tokens per finding | `ai_explainability_repository.py` stores `token_count` per explanation; `llm_client.py` records usage | **Partial** — no per-finding attribution |
| Tool success/failure rates | `tool_core/registry.py` availability, `health_server.py`, `dead_letter_queue.py` | **Partial** |
| Time to first verified finding, total duration | `phases.py` estimates, engagement timing | **Partial** — estimates, not measurements |
| Model/provider comparison per stage | `llm_client.py` is provider-agnostic; no comparison harness | **Missing** |
| EVMBench evaluation-gap investigation | None. `tests/` has `benchmark` and `soak` markers; `test_fixtures/` holds vulnerable apps | **Partial** — fixture corpus exists, no benchmark methodology |
| Structured comparison reports | `trends` command, `sqlite_trends.py` | **Partial** |

**Gap to close:** a metrics layer that attributes tokens and outcomes to an assessment pass and an
attack surface, and a reproducible model-comparison run. Acceptance requires real runs; the plan
explicitly forbids inventing benchmark numbers.

---

### Phase 6 — Engagement rules and execution safety (S8)

| Principle | Existing implementation | Status |
|---|---|---|
| Policy as structured data (targets, methods, rate limits, windows, auth conditions, evidence retention) | `tools/effective_scope.py::EffectiveScope`, `engagements.authorized_scope`, `runtime/engagement_budget.py`, `runtime/rate_limiter.py` | **Partial** — scope and rate limits are structured; testing windows, auth conditions and evidence retention are not uniformly modelled |
| Scope enforced at the network boundary, not only in planning | `aee/manager.py::_check_scope`, `tools/browser_scope.py`, `Argus-Tui/.../scope-guard.ts` | **Implemented** |
| Destination, redirect, port and protocol validation | `tools/scripts/request_surface.py::_ScopedRedirectHandler`, `tests/test_scope_integration.py::TestRedirectChainScope`, `tests/test_scope_validator.py` | **Implemented** |
| DNS / redirect scope bypass prevented | Same as above, plus `EffectiveScope`, `ScopeAuthorityUnavailable` | **Implemented** (covered by `test_scope_integration.py` and `test_execution_scope_authority.py`) |
| Structured authorisation and execution logging | `database/repositories/rate_limit_repository.py`, `websocket_events.py`, `tracing/` | **Partial** |
| Credentials and tokens never logged | Some redaction paths exist (`agent/delegation/memorist.py` refuses secret-only memory) | **Partial** — no audited guarantee across all log sites |
| Pre-flight checks with refusal on failure | `runtime/preflight.py` with `CheckSeverity`, `_check_scope_config`, and 20+ checks | **Implemented** |
| No agent output can bypass deterministic policy | `agent/action_policy.py`, `runtime/governance.py`, `test_feature_flags.py::TestAutonomousModeDoesNotRelaxScope` | **Implemented** |

**Gap to close:** extend the policy object to testing windows, permitted methods and evidence
retention, and complete a redaction audit. This is the highest-risk phase and the one the plan calls
foundational.

---

### Phase 7 — Context isolation and assessment lifecycle (S9)

| Principle | Existing implementation | Status |
|---|---|---|
| Each stage sees only relevant context | `continuity_context.py::ContextReconstructor` with a character budget; `agent/continuity_context.py` renders a packet | **Partial** — one packet per engagement, not per stage |
| Read-only pre-gate pass | `runtime/preflight.py` is read-only and refuses on failure | **Partial** — preflight checks the environment, not prior work or duplicates |
| Duplicate-work check before new operations | Verification contracts + memory `findings`, `observations` | **Partial** — memory can be read, no gate enforces the check |
| Closeout / teardown (stop workers, cancel operations, close sessions, release resources) | `shutdown_handler.py::GracefulShutdownHandler` handles SIGTERM/SIGINT and drains active tasks; `aee/workspace.py` releases workspaces | **Partial** — process-level shutdown, not engagement-level closeout |
| Cleanup failure visible and recoverable | `dead_letter_queue.py`, `error_classifier.py` | **Partial** |
| Cleanup runs on both normal and exceptional paths | Not verified in this pass | **Untested** |

**Gap to close:** an explicit `closeout` step on engaged-run completion covering workers, browser
sessions, workspaces and artifact persistence, with recorded results.

---

### Phase 8 — Agent tool discovery and documentation (S10)

| Principle | Existing implementation | Status |
|---|---|---|
| Tool registry audit | `tool_definitions.py` (declared single source of truth), `tool_core/registry.py` (PATH consumer) | **Implemented** |
| Structured, machine-readable tool descriptions | `tools/definitions/*.yaml` with capabilities / signal_quality / requires | **Implemented** |
| `Heads-up` operational warnings | None. `tools/definitions/*.yaml` carries capabilities and requirements, no warning field | **Missing** |
| Permissions, inputs, outputs, side effects, risk class | Partially in TS `tool-registry.ts` (capabilities, auth gating, consumes/provides) | **Partial** |
| `llms.txt`-style discovery document | None generated. Referenced in `docs/agentic-harness-implementation-plan.md` (R18) as unimplemented | **Missing** |
| Documentation stays in sync with the registry | Registry is code, docs are prose | **Missing** (no generated view) |
| Unavailable/unauthorised tools never shown as executable | `tool_core/registry.py::is_available` resolution; TS auth gating | **Implemented** |

**Gap to close:** a generated `docs/llms.txt` plus a `Heads-up` field carried through both
registries. Cheap, low-risk, and it makes every other phase easier to use.

---

### Phase 9 — Security coverage and vulnerability gap analysis (S11)

| Principle | Existing implementation | Status |
|---|---|---|
| Six-gap taxonomy extracted from the source | No code, no doc. Search for `gap_taxonomy`/`coverage_matrix` returns nothing | **Missing** |
| Gaps mapped to existing capabilities | None | **Missing** |
| Coverage matrix (supported / partial / unsupported categories, tools, validation, evidence) | `cli/cmd/graph_coverage.py` reports discovered-vs-authorised assets; `report --coverage` reports planned-vs-executed phases | **Partial** — two narrow coverage views, not a vulnerability-category matrix |
| CVE validation in controlled environments | `cve_finder.py`, `cve_cache.py`, `test_fixtures/` vulnerable apps, `live-testing/` | **Partial** |
| Track discovery → identification → reproduction → validation → evidence → reporting | Verification contracts and `proof_statuses` | **Partial** |
| Authorised bug-bounty outcomes used as real-world measure | `agent/bugbounty_knowledge/`, `bugbounty` resources | **Partial** |
| Unsubmitted findings never counted as paid results | No enforcement | **Missing** |
| Reproducible results for researchers, not a replacement for judgement | Verification contracts require evidence and prerequisites | **Implemented** |

**Gap to close:** define the taxonomy from the source before writing code (the plan forbids
inventing categories), then express the coverage matrix as data.

---

### Phase 10 — Verification-driven orchestration (S12)

| Principle | Existing implementation | Status |
|---|---|---|
| VDH/VVS mapped onto the Argus lifecycle | Not present. The source expansions of VDH/VVS are not established in-tree | **Missing** (needs source inspection first) |
| Observation deduplication across tools/workers/passes | Fingerprinting exists (`ScanDiffEngine._fingerprint`, `pgvector_repository.py` embeddings); `continuity_memory.py` avoids re-adding a duplicate sighting | **Partial** |
| Finding deduplication preserving distinct evidence | `test_continuity_contracts.py` asserts identical title+endpoint with different ids stay two findings, and the same id twice is one finding | **Implemented** (tests prove the distinction) |
| Failure-to-pass verification gate (fail → issue → fix → re-run → new evidence → status) | `cli/cmd/verify.py` re-verifies findings and writes a remediation diff report; no gate that blocks a "fixed" claim without a new observation | **Partial** |
| Persist state before parallel work | `runtime/state_cache.py`, `runtime/engagement_state.py`, `checkpoint_manager.py`, memory high-water mark | **Implemented** |
| 25% context reserve | TS `packages/opencode/src/session/compaction.ts` reserves 25% of the usable window; nothing equivalent found in the Python path | **Partial** — present in TUI, absent in workers |
| Model-independent orchestration with per-stage selection | `llm_client.py` is provider-agnostic; stage-based selection not verified | **Partial** |

**Gap to close:** the failure-to-pass gate (the substantive gap; it needs a new evidence record per
attempt, not a status edit) and the Python-side context reserve.

---

### Phase 11 — Integration, hardening and validation

Depends entirely on Phases 1–10. The plan's review checklist (one execution boundary, one scope
enforcement mechanism, memory cannot bypass evidence, discovery reflects real tools) is already
satisfied for scope and AEE, and is **not** satisfied for memory death conditions and the fix gate,
because those do not yet exist. No work starts here until Phases 3, 6 and 10 land.

---

## 3. Dependency map

```
Phase 0  (this document)
  │
  ├─ Wave A — no prerequisites, additive and low risk
  │    ├─ Phase 8  llms.txt + Heads-up field          (docs + registry only)
  │    ├─ Phase 4  command wrappers over existing services
  │    └─ Phase 5  metrics layer (needs a labelling convention, nothing else)
  │
  ├─ Wave B — depends on Wave A
  │    ├─ Phase 1  model-independence guard, CI marker assertion
  │    ├─ Phase 9  taxonomy (needs source inspection) → coverage matrix
  │    └─ Phase 7  closeout + read-only pre-gate (reuses Phase 5 metrics)
  │
  ├─ Wave C — depends on Wave B
  │    ├─ Phase 10 dedup + failure-to-pass gate (reuses Phase 7 pre-gate, Phase 9 taxonomy)
  │    ├─ Phase 3  invalidation model + cold reader (reuses Phase 10 evidence records)
  │    └─ Phase 2  threat vocabulary (reuses Phase 9 taxonomy)
  │
  └─ Wave D — integration and hardening
       └─ Phase 11 (requires Phases 3, 6, 10)
```

**Hard ordering constraints**

1. **Phase 6 before Phase 10.** The fix gate decides whether to re-execute; it must run behind the
   existing deterministic scope check, not beside it.
2. **Phase 7 (closeout) before Phase 10.** Parallel verification needs release and recovery to be
   trustworthy first.
3. **Phase 9 before Phase 2.** Threat categories and coverage categories must agree; deriving both
   from one taxonomy keeps them from drifting.
4. **Phase 3 after Phase 10.** An invalidation model is only meaningful once every knowledge entry
   has a verification record to invalidate.
5. **Phase 1 is continuous.** It must not be sequenced last; every other phase adds tests as it lands.

**Can run fully in parallel:** Phases 8, 4, 5 (all additions, no shared state).
**Must be sequential:** 9 → 2, 7 → 10, 6 → 10, 10 → 3.

---

## 4. Proposed implementation order

| Order | Phase | Why here | Risk |
|---|---|---|---|
| 1 | 8 — tool discovery | Smallest change, highest leverage; every later phase documents itself through it | Low |
| 2 | 4 — command surface | Wraps services that already exist; makes the harness usable | Low |
| 3 | 5 — metrics | Nothing can be claimed without it; Phase 9 and 10 depend on the numbers | Low |
| 4 | 6 — engagement policy | Highest-risk gap; fix it before adding autonomy on top | **High** |
| 5 | 7 — closeout and pre-gate | Turns the metrics and policy into a lifecycle | Medium |
| 6 | 9 — coverage taxonomy | Needs source inspection first; unblocks 2 and 10 | Medium |
| 7 | 10 — dedup and fix gate | The substantive verification improvement | **High** |
| 8 | 3 — memory invalidation and cold reader | Depends on 10's evidence records | Medium |
| 9 | 2 — threat vocabulary | Depends on 9's taxonomy | Medium |
| 10 | 11 — integration and hardening | Whole-programme validation | Low |

Phase 1 runs continuously alongside all of them.

This order deliberately differs from the plan's numbering. The plan's own instruction is to propose
the safest order after the audit, not to follow its sequence blindly; the reasoning is that
reliability and measurement (1, 5) must exist before any autonomy claim (10, 3) can be trusted.

---

## 5. Cross-cutting findings

1. **Two registries are intentional.** `tool_definitions.py` holds execution metadata, the TS
   `tool-registry.ts` holds planning metadata. No phase may merge them; §8 must generate the
   agent-facing document from both.
2. **`phases.py` is the phase single source of truth.** Any new lifecycle stage (closeout, pre-gate)
   must be added there, not in `state_machine.py` or the frontend's estimate table.
3. **Verification contracts are the model for "data, not model output".** `contracts/verification_contracts.json`
   is versioned, enumerates proof statuses and pins a verifier id. Phases 2, 9 and 10 should follow
   that shape rather than inventing new formats.
4. **The TUI holds capabilities the workers lack.** The 25% context reserve and the browser scope
   guard exist only in TypeScript. Phase 10 and Phase 6 must port behaviour, not duplicate it.
5. **`--local` SQLite mode is the reference for testability.** Every new capability should run there
   without Docker, Postgres or Redis, or its tests will be skipped in CI.
6. **Nothing found in this audit maps to MITRE ATT&CK, `llms.txt`, a six-gap taxonomy, memory death
   conditions, a cold reader or a failure-to-pass gate.** Those are the real gaps, and searching for
   them returned no implementation.

## 6. Out of scope for this roadmap

- Copying source code, datasets or unlicensed material from S3–S12.
- Reproducing performance or bounty claims from the sources as Argus results.
- Merging the Python and TypeScript tool registries.
- Weakening any existing scope, AEE or verification control to make a phase easier to pass.

---

## 7. Testing limitations investigated (2026-12-04)

### The three `test_mcp_server.py` failures are pre-existing

| Evidence | Result |
|---|---|
| Fail against the committed `tool_definitions.py` | Yes — identical three failures with the working change stashed |
| Last modified by | `660ea4df` (2026-12-04), confirmed an ancestor of `b305ed84` by `git merge-base --is-ancestor` |
| What `b305ed84` changed | Its own message: "masscan/shuffledns: re-enable behind shims (sudo-or-naabu fallback, bundled public resolvers), ports optional for masscan" |
| What the tests assert | `TOOLS["masscan"].phases == []`, `disabled is True`, and a `disabled_reason` naming "root or CAP_NET_RAW" / "resolver list" |

So the tests predate the re-enable and were never updated with it. They now pin the
re-enabled state instead, and the "a tool with no phase states the real reason" contract was
moved to an isolated YAML definition, because no shipped tool is any longer
disabled-with-a-reason. Neither scanner was disabled.

### Why one `group_tools` run exceeded ten minutes

| Run | Order | Result |
|---|---|---|
| 1 | randomised | exceeded 600s, killed by the command timeout |
| 2 | `-p no:randomly` | 207s, 1,683 passed, 2 failed (one was the stale inventory) |
| 3 | randomised | 197s, 1,695 passed, 1 failed (the stale inventory, since regenerated) |

About 200s for 1,695 tests is ~0.12s per test, which is expected for a suite that
imports the orchestration stack and touches the filesystem. The 600s outlier did not
reproduce in two subsequent runs, one randomised and one fixed-order.

**Not proven:** the ordering that produced the outlier was not captured, so the cause is not
established. It is consistent with the collection-order contamination the documentation
already flags, and `docs/README.md` records that the randomised collection-order CI job is
deliberately non-blocking for exactly that reason. Phase 1 should record the seed and the
ordering of every timed run so a slow ordering can be reproduced rather than guessed at.

**What the slow run did find that mattered:** `docs/testing/test-inventory.md` was stale once
the two new test modules landed. It is regenerated, so that failure was expected work rather
than a performance problem.

## 8. Tracker

| Phase | Status | Branch | PR | CI | Notes |
|---|---|---|---|---|---|
| 0 — Audit | **Complete** (2026-12-04) | — | — | — | This document |
| 8 — Tool discovery | **Complete** | `feat/phase-8-agent-tool-discovery` | #46 | | `heads_up` on `ToolDefinition` + `heads_up_notes()`; authored YAML entries in 15 definitions; MCP listing publishes the same notes; generated `docs/llms.txt`; CI drift check; 3 test modules. Stacked on #45 |
| 4 — Command surface | Not started | | | | |
| 5 — Metrics | Not started | | | | |
| 6 — Engagement policy | Not started | | | | Foundational security gap |
| 7 — Lifecycle | Not started | | | | |
| 9 — Coverage taxonomy | Not started | | | | Requires source inspection |
| 10 — Verification orchestration | Not started | | | | Foundational verification gap |
| 3 — Memory | Not started | | | | |
| 2 — Threat intelligence | Not started | | | | |
| 1 — Testing | **In progress** | `test/phase-1-testing-and-reliability` | | | Stale `test_mcp_server` assertions updated to the re-enabled state; provider-egress guard added. Runs alongside every phase |
| 11 — Hardening | Blocked | | | | Requires 3, 6, 10 |

Update this table at the end of every phase with: implemented capabilities, files and services
changed, tests executed and their results, commit SHA, pull request, CI status and remaining issues.

### CI status at 2026-12-04 — `master` is red, so merge is blocked

`master` at `5c9e96bb` fails its own required checks: `Python Workers (full suite)`
(run 47338329475 on the previous commit, 47338506726 at HEAD) and `lint`. The last green
full suite was `660ea4df`, which is the commit *before* the re-enable. So "CI must pass
before merging" cannot be satisfied by any branch until those failures are resolved; it is a
property of `master`, not of the change being reviewed.

| Failure | On `master` | On #47 (Phase 1) | Cause |
|---|---|---|---|
| `test_mcp_server` masscan/shuffledns enabled (3 tests) | ✗ fails | ✓ fixed | Stale assertions predating `b305ed84` |
| `test_all_tool_verification[finding_verifier]` (contract, end-to-end) | ✗ fails | ✗ fails | `b305ed84` re-enable |
| `test_all_tool_verification[list]` (contract, end-to-end) | ✗ fails | ✗ fails | `b305ed84` added the `list` tool |
| `test_all_tool_verification[shuffledns]` (contract, execution) | ✗ fails | ✗ fails | `b305ed84` re-enable |
| `test_tool_verification_generic[shuffledns]` | ✗ fails | ✗ fails | `b305ed84` re-enable |
| `test_verification_contracts_p6` xss returns `blocked`, expected `unsupported` | ✗ fails | ✗ fails | Proof-status change |

Measured: #47's full suite is **8 failed, 7,475 passed, 345 skipped**. The same eight fail on
`master`; the twelve listed there include the three `test_mcp_server` tests that #47 fixes.

The eight that remain are not stale assertions. They say the re-enabled scanners cannot be
*verified* in CI: `shuffledns` needs a resolver list and outbound DNS, and `list` and
`finding_verifier` have contracts that no longer hold. Resolving them needs a decision about
whether those tools are actually verifiable in CI — not a relaxed test, and not a disabled tool.
That decision is the Phase 1 blocker in front of Phase 5.

### Known pre-existing failures (not caused by, and not hidden by, this work)

- `tests/test_mcp_server.py::TestDisabledFlagInYaml::test_shuffledns_and_masscan_are_disabled_in_the_live_registry`
- `tests/test_mcp_server.py::TestDisabledToolState::test_masscan_and_shuffledns_stay_discoverable_and_disabled`
- `tests/test_mcp_server.py::TestWorkerToolStatePublishedOverMCP::test_a_tool_with_no_phase_states_the_real_reason`

All three assert that `masscan` and `shuffledns` are disabled, while the live registry enables them
with `phases=["recon"]`. They fail identically with the committed `tool_definitions.py` (verified by
stashing the change), so commit `b305ed84` — which re-enabled disabled scanners — left them behind.
They belong to the Phase 1 work, not to Phase 8, and fixing them is a decision about whether those
scanners should be enabled, not a test to relax.
