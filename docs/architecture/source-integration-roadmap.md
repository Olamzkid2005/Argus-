# Source integration roadmap — Phase 0 audit and implementation matrix

> **Current-status notice (verified 2026-12-06):** This is a dated audit of the repository at
> `master` (`5c9e96bb`), partly re-checked on `master` (`dc8895c7`) and after the Phase 6/7/9
> merges at `master` (`ce248ef8`). Its statuses are observations, not guarantees; current source,
> configuration and tests are authoritative. Re-verify a row before acting on it.
>
> **Re-check 2026-12-06:** the Phase 1 rows that still said "Missing"/"Partial" for the
> model-independence guard and the mock-boundary invariant were stale and now read Implemented; the
> Phase 2 tracker row said "Not started" while the Phase 2 section said implemented and is now
> Merged; a Skill Intelligence row (#53/#54) and a Phase 6 row were added; the TS CLI is 13
> commands, and the test tree is 533 modules.
>
> **Post-merge update 2026-12-06 (`master` `ce248ef8`):** Phases 6, 7 and 9 are merged and
> verified (PRs #56–#58; merge commits `04da9ca7`, `443311b3`, `ec994f3b`; every PR check green
> apart from the two opt-in jobs that skip by design). The Python CLI was 12 commands at that
> point (`coverage` and `lifecycle` were added) and the test tree is 533 modules. Post-merge
> fixes are
> `05e9c07d` (policy enforcement and coverage gaps), `0ecd3040` (launcher cleanup assertion),
> `074baf9f` (keychain read length and stale SQLite handles) and `ce248ef8` (doctor cold-start
> budget).
>
> **Re-check 2026-12-08 (`master` `af45ccb2`):** Phases 3, 4 and 10 are merged into `master`
> (`76490afb`, `5647988c`, `85e8b7c9`). Phase 11's hard prerequisites are therefore satisfied and
> it is unblocked; the tracker rows for those three phases, which still read "Implemented"/"on
> branch", are corrected here. The merge status is the only thing this re-check closes — no
> remaining item listed per phase below was closed by it. CI was checked the same day against the
> GitHub API: the merges are not unverified — the pushed tip `85e8b7c9` is green in both
> workflows — but the current head is not green; see the scope note under §8's CI baseline for
> what failed and why.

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
| CLI | `argus-workers/cli/main.py`, `cli/cmd/{assess,scan,recon,report,list,init,health,resume,verify,graph_coverage,trends,coverage,lifecycle,scope,surface,chain,diff,triage,remember,memory_gc}.py`, `cli/_local_mode.py` | `--local` standalone mode backed by SQLite; 20 commands after Phase 4 |
| TUI | `Argus-Tui/packages/opencode/src/argus/**` | Includes browser scope guard, reporting generator, workflow tool registry |
| Reporting | `reporting/{exporter,html_report,pdf_report,llm_refiner}.py`, `orchestrator_pkg/reporting/`, `compliance_reporting.py`, `compliance_posture_scorer.py`, `Argus-Tui/.../argus/reporting/generator.ts` | HTML/PDF/JSON export, compliance variants, TS generator |
| Safety and governance | `runtime/preflight.py`, `runtime/governance.py`, `runtime/decision_checkpoint.py`, `agent/action_policy.py`, `feature_flags.py`, `loop_budget_manager.py`, `runtime/engagement_budget.py` | Preflight already includes `_check_scope_config` |
| Model abstraction | `llm_client.py`, `llm_service.py`, `llm_parser_fallback.py`, `llm_synthesizer.py`, `llm_report_generator.py`, `ai_explainer.py`, `config/constants.py` | `LLMCostConfig.max_cost_usd` currently `5.00`, raised from `0.25` |
| Testing | `argus-workers/tests/` (**533** modules, `docs/testing/test-inventory.md`), `argus-platform/tests/` | Pytest markers include `unit`, `integration`, `e2e`, `smoke`, `full`, `docker`, `requires_db`, `requires_redis`, plus `group_*` subsystem groups |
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
| Model-independent behaviour tests | `llm_parser_fallback.py` and parser tests run without live LLM calls | **Implemented** (re-checked 2026-12-06) — `tests/conftest.py::_refuse_live_model_calls` is autouse and blocks provider hostnames unless a test opts in with `@pytest.mark.live_llm`; the Bun preload does the same for the TUI |
| Mocks cannot bypass security boundaries | `tests/test_mock_boundary_invariants.py` (14 tests): a mocked success cannot turn an unauthorized request into a dispatch | **Implemented** — corrected 2026-12-06; the earlier "No enforcement found" row was stale |
| Test speed without coverage loss | `tests/grouping.py` + `make test-<group>` allow focused runs | **Partial** — measured 2026-12-04: `-m group_tools` takes ~197–207s for 1,683–1,695 tests, so the subsystem groups are a working lever, but one run exceeded 600s (see the investigation below) |
| Concurrency / persistence / recovery tests | `runtime/concurrency.py` tests, `test_continuity_lifecycle.py`, `test_graph_repository.py` | **Implemented** |
| Unclassified tests cannot silently vanish from CI | `tests/grouping.py` classifies every module by explicit entry, path rule or import; `tests/test_test_grouping.py` fails on an unassigned module, and `--strict-markers` fails an unregistered marker | **Implemented** — corrected 2026-12-04: adding a test module failed collection with `test module is not assigned to any group`, which is exactly the enforcement this row had doubted |

**Gap to close:** a model-independence guard (block network egress or live-provider clients in unit
runs) and a CI assertion that every test file maps to a subsystem group.

---

### Phase 2 — Threat intelligence and detection vocabulary (S4)

> **Status change (2026-12-05):** architecture approved and implemented on
> `feat/phase-2-threat-intelligence`. The table keeps the audit's observations; rows are updated
> where this phase closed them, and the implementation record below says exactly what landed.

| Principle | Existing implementation | Status |
|---|---|---|
| Structured threat vocabulary | `contracts/threat_vocabulary.json` (techniques + rules as data); `detection/vocabulary.py` loads it fail-closed | **Implemented** |
| Map detection categories to MITRE ATT&CK | `detection/mapping.py` evaluates `contracts/threat_vocabulary.json` at read time; no mapping table, no new finding system | **Implemented** — pinned to ATT&CK Enterprise v20.1 (STIX `v20.1`, commit `f59b03e`) |
| Reusable detection rules | `custom_rules/`, `semgrep_rules/`, `tools/definitions/*.yaml` | **Partial** — tool rules, not threat detection rules |
| Threat footprint reporting | `detection/footprint.py::build_footprint` / `render_markdown`, built only from stored findings; savable through `reporting/exporter.py` (`fmt="markdown"`) | **Implemented** |
| Associate observations with threat categories | `finding_repository.py`, `models/confidence_scorer.py` score by category (xss, misconfiguration, …) | **Partial** |
| Separate observed behaviour from inferred threat | `detection/mapping.py` labels every mapping `observed` or `inferred`; only a captured reproduction under a named verification contract can be observed | **Implemented** — 11 regression tests hold the boundary |
| Rules updatable independently of the LLM | Tool YAMLs are data, loaded without model involvement | **Implemented** |
| Rule versioning and provenance | Vocabulary version, `rule_id`, `rule_version` and `attack_version` on every mapping; the loader refuses a short commit or an observed rule without evidence | **Implemented** — extends the verification-contract shape to detection rules |
| Detections reproducible and independently verifiable | Verification contracts + `verify` command | **Implemented** |

**Implementation record (2026-12-05).** `contracts/threat_vocabulary.json` pins ATT&CK Enterprise
v20.1 (STIX tag `v20.1`, commit `f59b03ecf828579d5f9e93683ce25b7e2e5fd9d7`, released 2026-11-05)
and records the MITRE Terms of Use, the licence grant and the required attribution. It holds the
technique subset and the mapping rules as data, and records the Phase 9 interface.
`detection/vocabulary.py` loads it fail-closed: a missing catalogue, a short commit, a rule citing an
unknown technique, or an observed rule with no required evidence raises instead of degrading into an
empty vocabulary.

`detection/mapping.py` derives mappings at read time, with the vocabulary version, `rule_id` and
`rule_version` on every mapping. `observed` requires reproduced evidence under a named verification
contract plus the captured artifacts; everything else is `inferred`. A finding's existence, a CVE
applicability match, CVSS, EPSS and KEV never produce an observed mapping, and an inferred mapping
carries no proof, detection-success or execution field.

`detection/products.py` translates WhatWeb/httpx fingerprints into CveFinder products without an
endpoint or hostname. `detection/cve.py` enriches CVE findings through the existing `CveFinder` and
`CveEpssCache` by default; set `ARGUS_THREAT_INTEL_CVE_ENRICHMENT` to an explicit falsy value to disable it. It sends only
CVE ids and vendor/product/version strings, writes only `findings.evidence.threat_intel`, preserves
every other evidence field and the previous retrieval history, and never changes severity, status or
verification. The finder publishes a per-product `cve_matches` entry carrying the product, version,
applicability and affected-version ranges it evaluated; `cve_ids` contains only applicable matches, so a
`not_applicable` version is never re-labelled as an applicable product match. A product-derived CVE is
attached only to the finding whose own (product, version) fingerprint produced that exact match; a
confirmed match for one version does not imply applicability to another version. There is no
product-name fallback: a name alone cannot say which version is affected, so a finding owns a CVE only
through that exact per-product match or by naming the CVE itself. The intelligence record carries the
applicability and affected ranges *that finding's own match* produced (`applicability`,
`applicability_basis`, `matched_product`, `matched_version`, `affected_versions`), never the finder's
best match across every product; the CVE's best match is kept beside it as `registry_applicability` for
context. Two products matching one CVE at different strengths therefore keep their own applicability,
and a report shape that cannot establish a finding's own match (an older report naming a product and
its CVE ids, or a finding that only names the CVE) records `unknown` with the basis that explains why,
rather than inheriting a claim it cannot support. `cve_verification_allowed` refuses to
verify a CVE without
reproduced evidence explicitly associated with that CVE — captured `request`/`response` artefacts plus
a scanner-supplied identifier do not count. The association must be generated by the verifier that ran
the proof, its evidence refs must belong to the current result, and the contract must be a CVE-specific
procedure for that CVE; a generic SQL injection or LFI contract cannot verify a Log4j CVE. The contract
object is caller-supplied, so promotion also requires it to be the catalogue's own contract: a
hand-built or relabelled copy is refused, and Argus currently ships no CVE-specific contract, which is
why a CVE finding stops at `PENDING`. Each finding
holds several CVEs independently under `threat_intel.cves`: each has its own latest record, retrieval
history and freshness timestamp, and one CVE's refresh does not overwrite another. `finding_cve_ids`
and the footprint expose every associated CVE. The JSON report keeps `threat.observations` and
`threat.inferences` separate, and the HTML/PDF CVE tables render applicability, CVSS, EPSS, KEV,
source and retrieval timestamp.

`detection/footprint.py` builds the footprint report from stored findings only, names what it does not
claim, and renders Markdown for `reporting/exporter.py`. `finding_repository.py::merge_threat_intel`
merges the intel block into `evidence` without touching any other column. Both stores preserve the
stored block and its retrieval history across whole-evidence batch upserts: the Postgres batch reads
the row `FOR UPDATE` inside the transaction and the SQLite batch opens `BEGIN IMMEDIATE`, both merge
each CVE through `detection.cve.merge_blocks`, and the SQL write guard re-attaches `threat_intel` when
a re-emitted row does not carry one. A refresh that finds the same values adds no history entry. The
PostgreSQL batch path is covered by real-database tests: initial insertion, re-emission without
intelligence, a changed refresh with retained history, and two writers racing the first insert of one
finding (serialised by a per-row transaction advisory lock, because a row that does not exist yet
cannot be locked with `FOR UPDATE`). They run in the `graph repository, PostgreSQL` CI job and locally
against any reachable PostgreSQL (the `pgserver` package provides one without Docker).

**Deviation from hard constraint 3.** Phase 2 proceeded before Phase 9 at the user's direction. The
two taxonomies are now kept separate rather than merged: Phase 2's vocabulary is a
*threat-intelligence* vocabulary, and Phase 9 defines its own *coverage* taxonomy. Phase 9 consumes a
mapping by `technique_id`, `vocabulary_version`, `rule_id` and `rule_version`; it must not treat an
inferred mapping as coverage or re-derive techniques from its coverage categories. That interface is
recorded in the contract itself, not assumed.

---

### Phase 3 — Evidence-gated memory and knowledge management (S5)

| Principle | Existing implementation | Status |
|---|---|---|
| Entries carry identifiers, provenance, timestamps | `EngagementMemory` fields (`engagement_id`, `continuity_id`, `session_id`, `covered_through_sequence`) plus `_SQLiteMemoryStore` / `_PostgresMemoryStore` | **Implemented** |
| Evidence references on stored knowledge | `continuity_memory.py` reads `evidence_refs` from payload or verification, normalises it to a list | **Implemented** |
| Confirmation / verification status | `verification_results`, `verification_contracts.json` proof statuses | **Implemented** |
| Expiry / invalidation conditions | `agent/memory_invalidation.py` (`InvalidationPolicy`, `MemoryInvalidator`), migration `050_memory_invalidation.sql` | **Implemented** (2026-12-07) |
| Memory death conditions (expiry, target change, disproof, superseding evidence) | Four deterministic rules — `expired`, `authorization_changed`, `disproved`, `superseded` — plus `evidence_missing` and a fail-closed `unverifiable` state; verdicts append-only in `agent_memory_invalidations` | **Implemented** (2026-12-07) |
| Workflow-step tracking (attempted / succeeded / failed / avoid-repeat) | `completed_actions`, `incomplete_actions`, `failed_approaches`, `ambiguous_actions` | **Implemented** |
| Cold-reader verification (independent reader, no original reasoning) | `agent/memory_cold_reader.py::ColdReader` — uncached `open_snapshot_store` handle closed after the read, full replay from sequence 0, a second replay at the snapshot's coverage boundary for content-field provenance comparison (including finding `type`), tail replay to the journal head, verification-evidence check, filtered `usable_memory`; exercised from a separate Python process | **Implemented, corrected** (2026-12-07) |
| Invalidation audit record | `agent_memory_invalidations` and `agent_memory_retention` (append-only; PostgreSQL triggers in `050` and SQLite triggers in `agent/memory_invalidation_store.py` refuse `UPDATE`/`DELETE`, and a SQLite duplicate-key guard refuses `INSERT OR REPLACE`), idempotent by decision digest | **Implemented, corrected** (2026-12-07) |
| Deletion / retention boundary | `agent/memory_retention.py` (`plan()`, `apply(confirm=True)`) and `CompactionSnapshotStore.delete_sequences` (exact verified generations; `delete_superseded` remains a window helper); plan and completion are separate audit rows, and `applied` is true only when rows were removed; a plan is blocked unless the journal is contiguous, replays to its head, and can rebuild every pruned generation plus the newest retained snapshot's tail. Journal, verification rows, invalidation decisions and memory entries are never deleted | **Implemented, corrected** (2026-12-07) |
| Deterministic memory operations outside the LLM | Persistence is deterministic; the journal is applied by `ContinuityMemory`, not by a model | **Implemented** |
| Knowledge survives restarts | `ContinuityMemoryStore` with SQLite and Postgres backends; `test_continuity_lifecycle.py` | **Implemented** |
| Backward-compatible migrations | `database/migrations/`, `runtime/migration.py` | **Implemented** (schema-level; memory-record compatibility not separately verified) |

**Closed 2026-12-07, two correction passes applied.** The invalidation model, the cold reader and
bounded retention are implemented and merged into `master` (`76490afb`, 2026-12-08). The first review
correction pass fixed the cold reader treating normal journal-tail growth as corruption, added
SQLite append-only triggers, required explicit `completed: true` before verification can testify,
proved journal rebuildability before retention deletes anything, widened snapshot comparison to
content fields, fixed IPv6 port parsing, and made retention count distinct sequence generations
rather than rows. The second pass closed `INSERT OR REPLACE` as an append-only bypass, preserved
IPv6 brackets through the authorization decision, gave the cold reader an uncached snapshot
handle that it closes, added finding `type` to the integrity projection, and separated planned
from completed retention deletions so a losing worker cannot report a prune. The rules, the
cold-reader contract, the consumer contract and the retention/deletion boundary are recorded in
[`phase-3-memory-invalidation.md`](./phase-3-memory-invalidation.md). Phase 4's `memory-gc`
surface remains Phase 4 work: it must call `MemoryRetention.plan()` by default and
`apply(confirm=True)` only for an explicit destructive invocation, rather than own deletion
semantics itself. As merged, `memory-gc` inspects sizes and refuses `--apply` with an
explanation, so it neither plans a prune nor owns deletion semantics; wiring it to
`MemoryRetention.plan()` is still open. Phase 11 must consume the filtered `usable_memory` view, must never fall back
to unfiltered memory when validity is unknown, and must ensure the memory passed a
snapshot-integrity check against the journal before it reaches a model context.

---

### Phase 4 — Unified Argus command surface (S6)

**Status: implemented (2026-12-07) and merged into `master` (`5647988c`, 2026-12-08).** The eight missing
commands are thin wrappers over services that already existed; no service, schema or
authorisation path was added. The table keeps the audit's observations and records what closed
each row. Command inventory, exit-code contract, per-command boundaries and the verification
record: [`phase-4-command-surface.md`](./phase-4-command-surface.md).

| Required command | Implementation | Status |
|---|---|---|
| `assess` | `cli/cmd/assess.py` | **Implemented** |
| `scan` | `cli/cmd/scan.py` | **Implemented** |
| `report` | `cli/cmd/report.py` (json/html/pdf, `--coverage`, `--compliance`) | **Implemented** |
| `scope` | `cli/cmd/scope.py` — read-only view of `tools.effective_scope.resolve_effective_scope`; `--check TARGET` asks the execution boundary itself (`tools.scope_validator.authorize_target`) and reports **target-scope authorization**, with `scope_authority_available` as the top-level status (never `authorized`, which is per-target); a separate `Dispatch` line names `runtime.engagement_policy.evaluate_execution_gate` (expiry, windows, auth, methods), which it does not evaluate. A run scope is an authority where it is *published* (`ExecutionScopeValidator`), and a scope published in this process is folded into the reported authority (`published_run_scope`, and the exit code) so the report and `--check` cannot disagree; the persisted `metadata.scope_config` is reported as a **historical** record with a note that this process does not re-publish it | **Implemented** |
| `surface` | `cli/cmd/surface.py` — hosts, endpoints and parameters folded from stored findings; states that it derives from findings only and labels a truncated read | **Implemented** |
| `recon` | `cli/cmd/recon.py` — creates the same local engagement `scan` does and calls the existing `Orchestrator.run_recon`; `--dry-run` lists the registry's recon tools and creates nothing | **Implemented** |
| `hunt` | `scan` covers this; no separate `hunt` command | **Partial** (deliberate: a second name for `scan` would split the surface) |
| `chain` | `cli/cmd/chain.py` — rebuilds `AttackGraph` from stored findings, prints `find_chains()` and risk-ranked paths; says a chain is a hypothesis, not proof of exploitability | **Implemented** |
| `diff` | `cli/cmd/diff.py` — `ScanDiffEngine.diff` unchanged, fed from the SQLite finding store by a paged read-only loader with a **per-engagement** completeness record (each page's total compared with the first; final loaded count compared with that total in both directions; an exact-cap read is complete). Requires both engagements to resolve to the same normalised `(scheme, host, port)` target (exit 2 otherwise), refuses a capped/moved-count/mismatched read as an incomplete comparison (exit 1), refuses an unknown or target-less engagement, and labels `fixed` as "not observed", never as verified remediation | **Implemented** |
| `validate` | `cli/cmd/verify.py` + verification contracts | **Implemented** (named `verify`) |
| `triage` | `cli/cmd/triage.py` — `models/confidence_scorer.py` scores plus the registry `signal_quality` tier; documented cut-points; unset scorer inputs and scoring failures are reported, not hidden | **Implemented** |
| `remember` | `cli/cmd/remember.py` — appends to the continuity journal (hypothesis or endpoint/parameter/auth/failure observation) and confirms the entry survives reconstruction. Findings and verification are refused: they remain tool/contract claims | **Implemented** |
| `memory-gc` | `cli/cmd/memory_gc.py` — reports journal, snapshot, coverage and bounded-list sizes per engagement; an empty journal is reported as an empty state (not a partial inspection) and an unreadable one as incomplete; `--apply` is refused because memory death conditions are Phase 3's invalidation model and the journal is append-only | **Implemented** (inspection; collection deferred to Phase 3) |
| Structured results, cancellation, progress, consistent exit codes | Every new command returns a documented integer code (0 success, 1 denied/failed/incomplete, 2 usage or unreadable authority) and keeps `--json` beside the text view; read-only commands say so in their output | **Implemented** for the Phase 4 commands; not audited for the pre-existing ones |
| Documented arguments and automated tests | Module docstrings state the boundary each command keeps; `tests/test_phase4_cli_analyst_commands.py` (33) and `tests/test_phase4_cli_scope_memory_commands.py` (31) cover ordering, truncation, same-target and incomplete-read refusal, limit validation, refusals and failure paths | **Implemented** for the Phase 4 commands |

Commands that exist in `argus-workers/cli/main.py` but are not required by S6: `list` (recent
engagements), `init` (config + preflight), `health` (tool health), `trends` (cross-engagement
trend analysis), `graph-coverage` (graph asset coverage against approved scope), `coverage`
(Phase 9 security-coverage report) and `lifecycle` (Phase 7 closeout and pre-gate status). That
is **20 Python CLI commands** total.

The **TypeScript CLI is a second, independent surface** and is not a wrapper over these:
`argus/main.ts` registers **13** commands — `assess`, `doctor`, `report`, `resume`, `verify`,
`evidence`, `config`, `encryption`, `engagements`, `findings`, `workflows`, `tools`, `skill` — and
the TUI adds 17 slash commands over the same services. `recon` and `scan` exist there as `/recon`
and `/assess --scan`, not as Python subcommands.

**Why the eight new commands exist only on the Python surface.** They read the worker-side record
the TypeScript CLI does not own: the effective scope authority (`tools.effective_scope`), the
attack graph (`attack_graph.py`), the scan-diff engine (`scan_diff_engine.py`), the confidence
scorer, and the continuity journal. Re-implementing any of them in TypeScript would create a
second decision or reading path for data the workers produce, which is exactly what this phase
must not do. The TS CLI keeps its own equivalents where a service is shared (`verify`, `findings`,
`engagements`); the analyst views read the same SQLite/PostgreSQL rows and can be added there
later without changing a decision.

**Boundaries kept.** No command introduced a second authorisation path: `scope` only reports the
existing resolver/authorizer, `recon` runs through the existing orchestrator (which applies the
published scope and Phase 6 policy), and the read-only views never dispatch. `diff` does not claim
a verified fix and `memory-gc` does not invent a deletion policy, so Phase 10's failure-to-pass
gate and Phase 3's invalidation model stay the owners of those claims.

---

### Phase 5 — Harness performance and model evaluation (S7)

Design: the metric contract is approved and v1 is implemented in
`metrics/assessment_metrics.py` (read-only, engagement-scoped, no schema change). See
`docs/architecture/phase-5-metrics.md` for the contract and its implementation record.

| Principle | Existing implementation | Status |
|---|---|---|
| Findings per pass / per surface | `findings.endpoint` (surface), `verification_results` (verified) | **Implemented** per surface (`surfaces`); per-pass needs a pass id (deferred, contract §5) |
| Verified findings per pass | `verification_results.proof_status`, written only by the verification agent | **Implemented** per engagement (`findings` partition, agent-path scope); per pass deferred |
| Tokens per finding | `engagement_budget_usage` (engagement totals); `agent_decisions` (per call) | **Implemented** as an explicitly aggregate engagement ratio; per-finding attribution not measurable |
| Tool success/failure rates | `tool_metrics.success`, `ToolMetricsRepository.record_metric` | **Implemented** — scoped by engagement; only worker-recorded runs |
| Time to first verified finding, total duration | `engagements.started_at` + earliest `reproduced` row | **Implemented** at engagement level; per pass deferred |
| Model/provider comparison per stage | `llm_client.py` is provider-agnostic; no provider/model column on `agent_decisions` | **Missing** |
| EVMBench evaluation-gap investigation | None. `tests/` has `benchmark` and `soak` markers; `test_fixtures/` holds vulnerable apps | **Partial** — fixture corpus exists, no benchmark methodology |
| Structured comparison reports | `trends` command, `sqlite_trends.py` | **Partial** |

**Implementation:** `metrics/assessment_metrics.py` computes per-engagement finding outcomes from
`verification_results`, per-surface counts from `findings.endpoint`, tool success from `tool_metrics` and
the budget from `engagement_budget_usage`, all by synchronous read-only queries. Verified counts are
labelled agent-path only; blocked/unsupported/inconclusive attempts are `not_measured`, never
`rejected`; malformed `reproduced` rows are refused; a missing row is unavailable with a reason, never
`0`, and every metric keeps its label in every state. Per-pass, duplicate rate, provider/model and
per-finding tokens remain deferred. 44 tests (31 PostgreSQL fixtures + 13 database-free contract
cases, 94% database-free line coverage and 96% overall) pass, as do ruff and the
`reporting`/`database` groups. PR #50 merged to `master` at `4b8ed29b`, where every CI job
that ran passed and the two opt-in full-suite jobs were skipped.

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

**Gap to close (as audited 2026-12-04):** extend the policy object to testing windows, permitted
methods and evidence retention, and complete a redaction audit. This is the highest-risk phase and
the one the plan calls foundational. The policy-object and retention parts are closed by the
implementation below; the redaction audit remains open.

**Implementation (2026-12-06, `feat/phase-6-engagement-policy-envelope`; merged as PR #56 at
`04da9ca7`).** The structured policy now
exists as validated, versioned data — `runtime/engagement_policy.py`, stored at
`engagements.metadata.engagement_policy` (no migration) — and is enforced at every seam listed below.
Design notes and the deliberate coverage limits are in
[`phase-6-engagement-policy.md`](./phase-6-engagement-policy.md).

| Principle | Implementation | Status |
|---|---|---|
| Policy as structured data | Authorized/excluded hosts and CIDRs, ports, protocols, DNS/redirect flags, testing-method categories, testing windows, expiry, authentication conditions, rate limits, data handling, evidence retention | **Implemented** (evidence-allowed methods and retention stated) |
| Validated on load, fail-closed | Unsupported `schema_version`, malformed document, naive timestamp or unknown category raises; a recorded-but-unreadable policy denies instead of falling back to the scope | **Implemented** |
| Enforced at the network/execution boundary | `authorize_target` (target narrowing), `tools/tool_runner` (method/window before egress, both dispatch paths), `AEEManager._check_scope` (provisioning), `AEEManager.execute_script` (re-evaluated before **every** script dispatch, with a post-rate-wait recheck), `runtime/preflight` (new `engagement_policy` check) | **Implemented** |
| AEE destination authorization | Session targets are the ceiling: an empty provisioned set is deny-all, comparison covers host **and** port **and** scheme, and every statically identifiable URL in a script is validated against the session authorization and the policy before the backend starts | **Implemented** |
| AEE egress confinement | `NetworkPolicy.TARGET_ONLY_STATIC` (shipped profiles) validates literal URLs only; `TargetOnly` confinement is refused with `IsolationUnavailable` because the restricted subprocess backend cannot enforce it; `BackendCapabilities` reports `target_only_network_enforced: false` | **Partial** — static validation, not a network boundary |
| External transmission and retention | `detection/cve` sends nothing when the policy forbids it; `tasks/maintenance` excludes protected engagements from cleanup | **Implemented** |
| Credentials never in the policy | The rule names an authentication context and prerequisites; `AUTH_CONTEXT_FAILURE_REASONS` are stable strings | **Implemented** |
| Rate limits | `requests_per_second` is clamped onto the existing `PER_HOST_LIMITER` (`runtime/rate_limiter.apply_policy_clamp`, lower only) and a slot is acquired by both ToolRunner and the AEE script recheck; sub-1 rates are rejected; `max_requests_per_engagement` is reported `unsupported` | **Partial** — not a global token bucket |
| Data classification | External transmission enforced for CVE enrichment only (reported `partial`); `prohibited_data_classes` `unsupported` | **Partial** |
| Authentication at execution | Safe session snapshot from the existing `EngagementAuthSessions` registry feeds `AuthenticationRule`; no credential crosses the boundary; `max_session_minutes` is its own limit | **Implemented** |
| Unenforceable restrictive values | `storage_allowed=false`, `reporting_allowed=false`, `redaction_required=true` are rejected at load; `enforcement_report()` states every field's status | **Implemented** |
| Retention | All three cleanup paths (results, checkpoints, failed engagements) consult the policy at the age they delete; an unreadable lookup refuses every delete; `require_audit_record` writes before deleting and refuses otherwise | **Implemented** |
| AEE method identity | `ScriptRequest.tool_identity` is trusted-dispatcher-only; no production path supplies one, so generic model-written Python is refused under a method-restricted policy | **Implemented** (deliberately restrictive) |
| Redaction audit across log sites | Not part of this increment | **Missing** |

---

### Phase 7 — Context isolation and assessment lifecycle (S9)

**Status: implemented and merged** on `master` (PR #57, `443311b3`, 2026-12-06). Contract and
implementation matrix: `docs/architecture/phase-7-context-lifecycle.md`.

| Principle | Existing implementation | Status |
|---|---|---|
| Each stage sees only relevant context | `agent/context_stages.py` stage profiles + `ContextReconstructor(stage=…)` | **Implemented** — recon/analysis/validation/reporting/recovery profiles; recovery state is mandatory in every packet; unknown/missing/malformed phases are rejected and can only degrade to the bounded `fallback` profile |
| Context belongs to one execution scope | `agent/context_boundary.py::ContextBoundary`, checked at render time | **Implemented** — a packet from another engagement or logical execution is refused |
| Read-only pre-gate pass | `runtime/pre_gate.py::ReadOnlyPreGate` | **Implemented** — scope, findings, verification attempts and completed actions; no runner, dispatcher or engine is reachable, every reader uses a non-committing cursor |
| Duplicate-work check before new operations | `runtime/pre_gate.py::DuplicateWorkGate` | **Implemented** — target/endpoint/method/tool key plus endpoint-slot matching; unverified attempts never block a retest; duplicates are marked in the proposed plan, not dropped; `history_complete=false` when a source was unreadable |
| Closeout / teardown (stop workers, cancel operations, close sessions, release resources) | `runtime/closeout.py::EngagementCloseout` on top of `aee/manager.py::finalize_task` | **Implemented** — worker sessions, workspaces, artifacts, auth sessions, engagement state, unresolved actions |
| Cleanup failure visible and recoverable | `runtime/closeout_store.py` + migration `049_engagement_closeouts.sql` | **Implemented** — per-step result, `partial` status, retried by run key |
| Cleanup runs on both normal and exceptional paths | Terminal engagement transitions (`state_machine.transition`/`chain_transition`), `tasks/base.py::task_context` `finally`, and `runtime/closeout.py::closeout_context` | **Implemented and tested** — any terminal path (success, failure before reporting, timeout, cancellation), never a task ending while the engagement continues |
| Cleanup never destroys evidence | `finalize_task` persists and verifies before destroying a workspace; orphan workspaces are reported, not deleted | **Implemented** |
| Cancellation is not completion | `outcome` and `status` are separate fields; a terminal engagement state is never overwritten; `unknown` implies no transition | **Implemented** |

**Integration for Phase 10:** the pre-gate report (`PreGateReport.proposed_plan`) and
`DuplicateWorkGate` are the interfaces the Phase 10 fix/dedup gate consumes. Phase 10 must still run
behind the deterministic scope check and must not treat a duplicate decision as authorization.

**Integration for Phase 6:** closeout reads authorization only through
`tools.effective_scope.resolve_effective_scope` and reports it; it never evaluates policy itself.
Phase 6 has landed; only `PreGateReport.scope_reference`/`authorization_reason` carries the policy
reference — no Phase 7 code evaluates policy.

---

### Phase 8 — Agent tool discovery and documentation (S10)

| Principle | Existing implementation | Status |
|---|---|---|
| Tool registry audit | `tool_definitions.py` (declared single source of truth), `tool_core/registry.py` (PATH consumer) | **Implemented** |
| Structured, machine-readable tool descriptions | `tools/definitions/*.yaml` with capabilities / signal_quality / requires | **Implemented** |
| `Heads-up` operational warnings | Implemented (Phase 8, re-checked 2026-12-05): `ToolDefinition.heads_up` + `heads_up_notes()` in `tool_definitions.py`, authored in 15 YAML definitions, republished by the MCP listing | **Implemented** |
| Permissions, inputs, outputs, side effects, risk class | Partially in TS `tool-registry.ts` (capabilities, auth gating, consumes/provides) | **Partial** |
| `llms.txt`-style discovery document | Exists: `docs/llms.txt`, generated by `argus-workers/scripts/generate_llms_txt.py` (`--check` passes 2026-12-05) with a CI drift check | **Implemented** |
| Documentation stays in sync with the registry | Generated view exists: `docs/llms.txt` is produced from the registry and `--check` fails on drift; tool counts are also gated by `argus-workers/scripts/generate_tool_defs.py --check` in the `tool-defs-check` job | **Implemented** |
| Unavailable/unauthorised tools never shown as executable | `tool_core/registry.py::is_available` resolution; TS auth gating | **Implemented** |

**Gap to close:** a generated `docs/llms.txt` plus a `Heads-up` field carried through both
registries. Cheap, low-risk, and it makes every other phase easier to use.

---

### Phase 9 — Security coverage and vulnerability gap analysis (S11)

| Principle | Existing implementation | Status |
|---|---|---|
| Six-gap taxonomy extracted from the source | The six S11 failure modes (memory, hallucinations, tool use, anchoring, automation bias, loops) are documented in `docs/2026-12-04-agentic-harness-intel.md`, but they are not mapped to Argus controls as a taxonomy | **Partial** — documented, not implemented or tested as a taxonomy |
| Gaps mapped to existing capabilities | `security_coverage/definitions/capability-mappings.yaml` maps reviewed `primary`/`contributing`/`supporting` contributions to security objectives; the six S11 failure modes have no equivalent mapping | **Partial** |
| Coverage matrix (supported / partial / unsupported categories, tools, validation, evidence) | `security_coverage/` folds `tool_metrics`, `findings` and `verification_results` into execution states plus capability/execution/evidence/verified dimensions; `argus coverage` and the read-only `coverage_report` MCP tool expose it | **Implemented** — no composite score; derived coverage is never stored |
| CVE validation in controlled environments | `cve_finder.py`, `cve_cache.py`, `test_fixtures/` vulnerable apps, `live-testing/` | **Partial** — untouched by Phase 9 |
| Track discovery → identification → reproduction → validation → evidence → reporting | Objective-level coverage references finding ids, `verification_results` evidence refs and artifact paths; browser proofs submit to the Python ledger through MCP `verification_record` | **Partial** — negative scan artifacts are not persisted as evidence |
| Authorised bug-bounty outcomes used as real-world measure | `agent/bugbounty_knowledge/`, `bugbounty` resources | **Partial** — untouched by Phase 9 |
| Unsubmitted findings never counted as paid results | No enforcement | **Missing** |
| Reproducible results for researchers, not a replacement for judgement | Verification contracts require evidence and prerequisites; coverage separates execution from verification | **Implemented** |

**Gap to close:** the coverage matrix is delivered, but the S11 six-gap failure-mode mapping and
the bounty/paid-result accounting above remain open. Phase 9's own deferred items are dashboard
presentation, automatic planner consumption and a SQLite coverage ledger.

**Implementation (2026-12-06, `feature/phase-9-security-coverage-taxonomy`; merged as PR #58 at
`ec994f3b`).** `security_coverage/` ships a versioned 14-domain, 59-objective taxonomy (39
supported, 11 planned, 9 unsupported), pinned ATT&CK/WSTG/ASVS/API/Top 10/LLM/CWE cross-references,
reviewed capability mappings against the Phase 8 registry, and a deterministic engine that reports
capability, execution, evidence and verification separately, with no composite score. `argus
coverage`, the read-only `coverage_report` MCP tool and migration `049_coverage_objective_states.sql`
(annotations only) expose it. Focused verification: 109 coverage tests, 80 registry-compatibility
tests and 28 test-infrastructure tests pass; ruff is clean; the 75-definition generator check
passes. PR #58 CI was green apart from the two opt-in jobs that skip by design.

**Phase 2 interface (2026-12-05).** `contracts/threat_vocabulary.json` provides the
threat-intelligence vocabulary this phase consumes. Phase 9 owns its coverage taxonomy: it
references a Phase 2 mapping by `technique_id`, `vocabulary_version`, `rule_id` and `rule_version`,
must not treat an inferred mapping as coverage, and must not re-derive techniques from its coverage
categories. The merged Phase 9 code honours that interface; nothing in Phase 2 implements Phase 9.

---

### Phase 10 — Verification-driven orchestration (S12)

| Principle | Existing implementation | Status |
|---|---|---|
| VDH/VVS mapped onto the Argus lifecycle | Not present. The source expansions of VDH/VVS are not established in-tree | **Missing** (needs source inspection first) |
| Observation deduplication across tools/workers/passes | Fingerprinting exists (`ScanDiffEngine._fingerprint`, `pgvector_repository.py` embeddings); `continuity_memory.py` avoids re-adding a duplicate sighting | **Partial** |
| Finding deduplication preserving distinct evidence | `test_continuity_contracts.py` asserts identical title+endpoint with different ids stay two findings, and the same id twice is one finding | **Implemented** (tests prove the distinction) |
| Failure-to-pass verification gate (fail → issue → fix → re-run → new evidence → status) | `runtime/fix_gate.py::evaluate` decides fixed/still-present/unproven from a reproduced baseline plus observations recorded **after** the claim; `runtime/fix_gate_store.py` keeps the chain append-only (`050_remediation_gate.sql`), and `cli/cmd/verify.py` reads its verdict back from that record instead of relabelling a non-reproduction | **Implemented** (2026-12-07) |
| Persist state before parallel work | `runtime/state_cache.py`, `runtime/engagement_state.py`, `checkpoint_manager.py`, memory high-water mark | **Implemented** |
| 25% context reserve | `runtime/context_budget.py` (`ContextBudget`, model-window table, `LLM_CONTEXT_WINDOW` override, `fit_within`) caps `ReactAgent.get_context` by the reserve; the TUI keeps its own `overflow.ts`/`compaction.ts` implementation | **Implemented** (2026-12-07) |
| Model-independent orchestration with per-stage selection | `llm_client.py` is provider-agnostic; stage-based selection not verified | **Partial** |

**Implementation record (2026-12-07; merged into `master` on 2026-12-08 at `85e8b7c9`).** The
failure-to-pass gate landed: `runtime/fix_gate.py` (deterministic, fail-closed vocabulary),
`runtime/fix_gate_store.py` (PostgreSQL and SQLite backends), migration
`050_remediation_gate.sql`, and `cli/cmd/verify.py` rebuilt on it. Contract and limits:
[`phase-10-verification-gate.md`](./phase-10-verification-gate.md). The two tables refuse
`UPDATE` and `DELETE`, so a failed attempt cannot be rewritten into a pass — "a new evidence
record per attempt, not a status edit" is a schema rule, not a convention. A separate record was
necessary because `verification_results` reuses a row for an identical payload digest, which would
make a genuine post-fix re-check indistinguishable from a replay.

`argus verify` no longer labels a non-reproduction as fixed. It captures the claim instant before
re-executing, derives the baseline through `verifier_provenance_error`, records the observation, and
reads the verdict back from the store, so an unrecorded attempt cannot be reported fixed. Findings
without a reproduced baseline are reported unproven rather than fixed.

Continuous monitoring was the second producer of `fixed`: `scan_diff_engine.py` now reports a
finding absent from a scan as `not_observed` (reported, never closed) and keeps `fixed` for
findings the gate confirms, so `tasks/diff.py` only auto-closes a gate-verified fix. An unreadable
remediation store resolves to "not fixed".

Local verification: 63 gate tests, 22 tooling tests, 6 grouping tests and the 2 scan-diff tests
pass; `tests/test_cli.py` passes (74); ruff is clean; `docs/testing/test-inventory.md` was
regenerated; and an `argus verify` smoke run on temporary SQLite stores reported one gated fix and
one unproven finding. CI ran on the pushed tip `85e8b7c9`: `lint` ([47984642602](https://github.com/Olamzkid2005/Argus-/actions/runs/47984642602)) and `Python Workers (full suite)` ([47984642628](https://github.com/Olamzkid2005/Argus-/actions/runs/47984642628)) are both green there.

The **context reserve** also landed: `runtime/context_budget.py` holds back 25% of the model's
window (a floor — a larger output cap raises it, a smaller one never lowers it, and a ratio outside
`(0, 1)` is refused), resolves provider windows with an `LLM_CONTEXT_WINDOW` override and a
conservative fallback, and `ReactAgent.get_context` budgets against `min(configured cap, usable)`.
The trim is now a pure, contiguous `fit_within`; the previous inline loop computed the summary's
cost and discarded the result.

**Remaining Phase 10 item:** observation deduplication across tools/workers/passes (still partial).

---

### Phase 11 — Integration, hardening and validation

Depends entirely on Phases 1–10. The plan's review checklist (one execution boundary, one scope
enforcement mechanism, memory cannot bypass evidence, discovery reflects real tools) is satisfied
for scope and AEE, for the fix gate (Phase 10) and for memory death conditions (Phase 3).
**Status: unblocked, not started.** Phases 3 and 10 merged into `master` on 2026-12-08
(`76490afb`, `85e8b7c9`), so the ordering constraint this section named no longer holds.

The integration work itself has not been scoped or scheduled, and nothing here claims a
whole-programme validation has run. Two items it inherits are still open on their own phases:
observation deduplication across tools/workers/passes (Phase 10) and the log-redaction audit
(Phase 6). Its memory constraint must also be met by consumption, not by declaration — Phase 3
states that this phase must use the filtered `usable_memory` view, never fall back to unfiltered
memory, and require a snapshot-integrity check against the journal before memory reaches a model
context.

---

## 3. Dependency map

```
Phase 0  (this document)
  │
  ├─ Wave A — no prerequisites, additive and low risk
  │    ├─ Phase 8  llms.txt + Heads-up field          (docs + registry only)
  │    ├─ Phase 4  command wrappers over existing services
  │    └─ Phase 5  metrics layer (v1 implemented; read-only, no schema change)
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
       └─ Phase 11 (Phases 3 and 10 merged 2026-12-08; unblocked, not started)
```

**Hard ordering constraints**

1. **Phase 6 before Phase 10.** The fix gate decides whether to re-execute; it must run behind the
   existing deterministic scope check, not beside it.
2. **Phase 7 (closeout) before Phase 10.** Parallel verification needs release and recovery to be
   trustworthy first.
3. **Phase 9 before Phase 2 — deviation approved 2026-12-05.** The user directed Phase 2 to proceed
   first. Threat categories and coverage categories must still agree, so they are separated rather
   than merged: Phase 2's vocabulary is a *threat-intelligence* vocabulary (ATT&CK technique ids),
   and Phase 9 defines its own *coverage* taxonomy. Phase 9 consumes a Phase 2 mapping by
   `technique_id` + `vocabulary_version` + `rule_id` + `rule_version`, must not treat an inferred
   mapping as coverage, and must not re-derive techniques from its coverage categories. The drift
   concern is why the interface is recorded in `contracts/threat_vocabulary.json`.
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
| 7 (deviation) | 2 — threat vocabulary | User-directed to proceed before 9; scoped to a threat vocabulary with a recorded Phase 9 interface and no coverage taxonomy | Medium |
| 10 | 11 — integration and hardening | Whole-programme validation | Low |

Phase 1 runs continuously alongside all of them. Phases 2, 3, 4, 5, 6, 7, 8, 9 and 10 have since
been delivered and merged into `master`; only Phase 11 remains, and this table stays the record of
the sequencing decision, not a current status list.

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
6. **Nothing found in this audit mapped to MITRE ATT&CK, `llms.txt`, a six-gap taxonomy, memory death
   conditions, a cold reader or a failure-to-pass gate.** Phase 2 has since delivered the ATT&CK
   vocabulary, Phase 8 the generated `llms.txt`, Phase 9 a coverage matrix, Phase 3 the memory
   death conditions and the cold reader, and Phase 10 the failure-to-pass gate. The S11 six-gap
   failure-mode taxonomy (`docs/2026-12-04-agentic-harness-intel.md`) is the one item from this
   list that is still documented and still not implemented as a taxonomy.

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
| 4 — Command surface | **Merged** (2026-12-08, `5647988c`; review corrections applied before the merge) | `feat/phase-4-command-surface` | — | green in `lint` and `Python Workers (full suite)` at the pushed tip `85e8b7c9`; local: ruff clean, 64 Phase 4 tests, 341 targeted tests, `security` group 1285 passed (no live LLM calls); broad agent/continuity sweep left to CI | Eight wrappers over existing services: `scope`, `surface`, `recon`, `chain`, `diff`, `triage`, `remember`, `memory-gc`. Python CLI is now **20** commands; TS CLI (`argus/main.ts`) is unchanged at **13**, and the Phase 4 section records why the eight exist only on the Python surface. Review passes 1–3 closed: `diff` requires the same normalised target, tracks completeness per engagement (paged totals, both-direction count check, exact-cap boundary) and refuses an incomplete read; `scope` separates target-scope authorization (`scope_authority_available`, `authorized` per target) from dispatch eligibility, and reports a published run scope as an authority while the persisted record is historical; a process-published run scope is folded into the reported authority and its exit code; malformed targets are treated as unusable; `--limit` must be positive; `memory-gc` reports an empty journal as empty; doc counts reconciled. `memory-gc --apply` stays refused (Phase 3 owns invalidation); `hunt` stays covered by `scan` |
| Skills — Native Skill Intelligence | **Merged and verified** (PRs #53 and #54) | `feat/native-skill-intelligence`, `feat/skill-intelligence-reach` | #53, #54 (merged) | green on `dc8895c7` | Pinned RedCat import (618 of 1,687 skills, licence-audited; the other 1,069 are recorded in `EXCLUSIONS.tsv`), deterministic discovery/ranking, hash-verified bounded loading, planner + worker delivery, eligible-tool selection, mid-phase rediscovery. Skills cannot add or authorize tools, change scope, or write evidence |
| 5 — Metrics | **Merged and verified** (2026-12-05) | `feat/phase-5-assessment-metrics` | #50 (merged) | Master `4b8ed29b`: every job green, 2 opt-in jobs skipped | `metrics/assessment_metrics.py`: read-only, engagement-scoped SQL over `verification_results`/`findings`/`tool_metrics`/`engagement_budget_usage`; verified labelled agent-path; blocked/unsupported/inconclusive never rejected; malformed reproductions refused; missing data unavailable with a reason. 44 tests (31 PostgreSQL fixtures + 13 database-free contract); 94% database-free line coverage, 96% overall; per-pass, duplicate rate, provider/model and per-finding tokens deferred |
| 6 — Engagement policy | **Merged and verified** (PR #56, `04da9ca7`, 2026-12-06) | `feat/phase-6-engagement-policy-envelope` | #56 (merged) | PR #56 green; post-merge `master` green (`ce248ef8`) | Structured, versioned policy resolved from `engagements.metadata.engagement_policy` (`runtime/engagement_policy.py`) and enforced at `authorize_target`, both tool-dispatch paths, every AEE script dispatch, preflight, external transmission and evidence retention. Remaining: the redaction audit across log sites; AEE `TargetOnly` network confinement is refused as unavailable; rate limits are a lower-only clamp on the existing per-host limiter |
| 7 — Lifecycle | **Merged and verified** (PR #57, `443311b3`, 2026-12-06) | `feat/p7-context-lifecycle` | #57 (merged) | PR #57 green; post-merge `master` green (`ce248ef8`) | Stage-scoped context (`agent/context_stages.py`, `agent/context_boundary.py`), read-only pre-gate and duplicate-work gate (`runtime/pre_gate.py`), engagement closeout with a durable retryable record (`runtime/closeout.py`, `runtime/closeout_store.py`, migration `049_engagement_closeout.sql`), terminal-path wiring, `engagement_lifecycle` MCP tool and `argus lifecycle` CLI. Cleanup persists evidence before destroying a workspace; cancellation is not completion |
| 9 — Coverage taxonomy | **Merged and verified** (PR #58, `ec994f3b`, 2026-12-06) | `feature/phase-9-security-coverage-taxonomy` | #58 (merged) | PR #58 green; post-merge `master` green (`ce248ef8`) | 14 domains / 59 objectives (39 supported, 11 planned, 9 unsupported), pinned framework cross-references, reviewed Phase 8 capability mappings, deterministic coverage engine with separate capability/execution/evidence/verified dimensions, `argus coverage`, `coverage_report` MCP tool, migration `049_coverage_objective_states.sql`. 109 focused tests; ruff and generator check pass. Open: S11 six-gap failure-mode mapping, bounty accounting, dashboard, automatic planner consumption, SQLite ledger |
| 10 — Verification orchestration | **Merged** (2026-12-08, `85e8b7c9`) — fix gate and context reserve | `feat/phase-10-verification-orchestration` | — | green in `lint` (47984642602) and `Python Workers (full suite)` (47984642628) at `85e8b7c9` | Failure-to-pass gate: `runtime/fix_gate.py` + append-only `runtime/fix_gate_store.py` + `050_remediation_gate.sql`, wired into `argus verify`; scan-diff auto-close now requires a gate verdict; 63 gate tests. Context reserve: `runtime/context_budget.py` wired into `ReactAgent.get_context`; 33 tests. Evidence-driven verification contracts landed: `contracts/verification_contracts.json` (13 contracts), migration `048_verification_contracts.sql`, `database/verification_provenance.py`, `tools/verification_agent.py`, `docs/conformance/evidence-verification-contracts-conformance.md`. Still open: observation deduplication across tools/workers/passes (the Python-side 25% context reserve did land — `runtime/context_budget.py` wired into `ReactAgent.get_context`, 33 tests) |
| 3 — Memory | **Merged** (2026-12-08, `76490afb`); correction pass applied before the merge | `feat/phase-3-memory-invalidation` | — | green in `lint` and `Python Workers (full suite)` at the pushed tip `85e8b7c9`; PostgreSQL-only checks still skipped locally | Journal, checkpointed continuity and compaction already existed (`042`–`046`). Added `agent/memory_invalidation.py` (four death rules + fail-closed `unverifiable`, closed vocabulary, completion-gated evidence), `agent/memory_invalidation_store.py` and migration `050_memory_invalidation.sql` (append-only in PostgreSQL and SQLite, idempotent verdicts), `agent/memory_cold_reader.py` (independent replay at the snapshot boundary, content-field provenance, tail verification, separate-process test), `agent/memory_retention.py` (dry-run plan with a real journal-rebuild proof, confirmed prune of superseded snapshots only), and `RecoveryOutcome.usable_memory`/`invalidations`. Correction pass fixed normal-tail false rejection, local append-only enforcement, missing-completion evidence, retention rebuildability, IPv6 ports and generation counting. 166 passed / 10 skipped across the memory, retention and continuity suites; PostgreSQL-only checks remain skipped locally |
| 2 — Threat intelligence | **Merged and verified** (PR #51; on `master` since `eee9a112`) | `feat/phase-2-threat-intelligence` | #51 (merged) | green on `dc8895c7` | `contracts/threat_vocabulary.json` (ATT&CK Enterprise v20.1, 45 techniques, 12 rules), `detection/{vocabulary,mapping,products,cve,footprint}.py`, per-finding CVE applicability (`474154ae`), PostgreSQL first-insert protection. No CVE-specific verification contract exists, so CVE findings correctly stop at `PENDING` |
| 1 — Testing | **Complete** | `test/phase-1-testing-and-reliability` | #47 (merged) | Merged to `master` at `65c4636c`; PR-head CI green at `8c1494e3` | Eight failures root-caused and fixed; timing baseline recorded; mock-boundary invariants added; isolation reviewed; live model calls blocked in both suites. Phase 0 (#45) and Phase 8 (#46) landed as its ancestors |
| 11 — Hardening | **Unblocked, not started** (2026-12-08) | | | | Prerequisites 3 and 10 merged (`76490afb`, `85e8b7c9`); the review-checklist gap it named (memory death conditions) is closed. Still open around it: observation deduplication (Phase 10) and the log-redaction audit (Phase 6). No integration work has been scoped |

Update this table at the end of every phase with: implemented capabilities, files and services
changed, tests executed and their results, commit SHA, pull request, CI status and remaining issues.

### CI baseline — `ce248ef8` and `85e8b7c9` are green; the current head is not (2026-12-08)

> **Scope note (2026-12-08, verified against the GitHub API).** The table below is the `ce248ef8`
> record. The three later merges were also run: `85e8b7c9` — the pushed tip that carries Phases 3,
> 4 and 10 into `master` — is green in both `lint` ([47984642602](https://github.com/Olamzkid2005/Argus-/actions/runs/47984642602))
> and `Python Workers (full suite)` ([47984642628](https://github.com/Olamzkid2005/Argus-/actions/runs/47984642628)).
> `76490afb` and `5647988c` have no runs of their own because they were pushed as ancestors of that
> tip.
>
> The two commits above it are not green. `d9d63a2f` failed `unit (linux)` on one real failure:
> `test/argus/regression/edge-cases.test.ts` → “enters degraded mode after the maximum failed
> restart attempts”. Entering degraded mode schedules a 60s recovery cooldown whose timer kept the
> test's async resources open, so Bun timed the case out at its 10s budget. `af45ccb2` bounds that
> cooldown for the test (`ARGUS_DEGRADED_RECOVERY_COOLDOWN_MS=1000`, previous value restored
> afterwards), and the case now passes locally in 4 ms and no longer appears in any CI log. Its own
> push run ([47987842100](https://github.com/Olamzkid2005/Argus-/actions/runs/47987842100)) was
> killed at the `Run argus unit tests` step with exit 143, no `(fail)` line and no JUnit report —
> the runner termination documented in
> [`docs/testing/tui-unit-ci-termination.md`](../testing/tui-unit-ci-termination.md).
>
> A `workflow_dispatch` re-run of `lint` on the same tree
> ([48091960407](https://github.com/Olamzkid2005/Argus-/actions/runs/48091960407)) then failed on a
> **different** test: `test/argus/integration/evidence-flow.test.ts` → “EvidenceCollector saves
> response artifact to disk” reported “timed out after 30000ms” with a duration of 114,091ms, while
> the other 2,104 tests in the job all ran at normal speed (slowest pass 3.12s, the next test
> 3.82ms). One operation stalled ~114s and Bun's 30s timer was reported 84s late; `saveResponse`
> itself does no synchronous work on a fresh temp directory, so the current reading is a frozen
> process rather than a test defect — hypothesis, not measurement. That failure recurred at 130s on
> `71378783` in a different test, and the same run exposed one genuinely over-tight test bound
> (`settleWithin` required a 1s round trip, measured 1093ms), which `9cffd762` fixes. **`master` is
> green again at `9cffd762`:** `lint`
> ([48103073527](https://github.com/Olamzkid2005/Argus-/actions/runs/48103073527)) passed with
> `unit (linux)` and `unit results (linux)` green, and the full suite passed at `71378783`
> ([48100874264](https://github.com/Olamzkid2005/Argus-/actions/runs/48100874264)) — it did not
> trigger for `9cffd762` because that commit changes no `argus-workers/**/*.py` file. The
> unexplained stall is documented, not fixed: it has hit three consecutive runs and no repository
> change reproduces it locally, so it remains runner-shaped. Both modes are recorded in
> `docs/testing/tui-unit-ci-termination.md`.

| Check | Result |
|---|---|
| `lint` workflow — Python Workers tests, graph/PostgreSQL, collection-order 101/202/303, ruff, unit (linux), typecheck, JS lint, smoke, tool definitions, YAML, lockfile, fixture smoke | pass — run [47704982663](https://github.com/Olamzkid2005/Argus-/actions/runs/47704982663) |
| `encryption (Linux)` | pass — run [47704982623](https://github.com/Olamzkid2005/Argus-/actions/runs/47704982623) |
| `encryption (macOS)` | pass — run [47704982606](https://github.com/Olamzkid2005/Argus-/actions/runs/47704982606) |
| `Python Workers (full suite)` (own workflow, PostgreSQL + Redis) | pass at `05e9c07d` — run [47698480491](https://github.com/Olamzkid2005/Argus-/actions/runs/47698480491); the later commits changed only `Argus-Tui` TypeScript code and tests, so this workflow did not re-run |
| DB/Redis/E2E full suite, fixture full matrix | **skipped by design** (`if: schedule \|\| workflow_dispatch`) — not passing evidence |

The ruff `I001` failure in `tests/test_skill_guidance.py` was fixed by `84fa925d`; the
`fatal: No url found for submodule path 'argus-workers/tool_assets/nuclei-templates'` warning that
followed every job was a stray gitlink with no `.gitmodules` and was removed in Phase 6.

### CI baseline — `master` was red, and what was inherited

`master` at `5c9e96bb` failed its own required checks: `Python Workers (full suite)`
(runs 47338329475 and 47338506726) and `unit (linux)`. The last green full suite was
`660ea4df`, the commit before `b305ed84`. Measured on #47 before the fixes: **8 failed,
7,475 passed, 345 skipped** — the same eight failing on `master`.

Two of the inherited failures were stale expectations, not product defects: the three
`test_mcp_server` assertions that pinned the *disabled* scanners, and the TUI doctor test
that pinned the pre-re-enable security surface. The other eight required code or harness
fixes. All of them are now resolved on their own branches.

### The eight failures: determination and resolution (2026-12-04)

| Failure | Determination | Evidence | Resolution | Files |
|---|---|---|---|---|
| `test_all_tool_verification[finding_verifier]`, `test_contract_is_accounted_for[finding_verifier]` | **Probe defect** | The tool writes one JSON document to stdout; the ANSI line is `ScanLogger` output on **stderr**. `command_output()` merged both streams and then required the merged text to be JSON. | `_run_live()` keeps `(returncode, stdout, stderr)`; the JSON contract judges stdout only. Text parsers still see both streams. | `tests/tool_verification_specs.py` |
| `test_all_tool_verification[list]`, `test_contract_is_accounted_for[list]` | **Undefined contract** | `list` has no parser and emits no finding; `b305ed84` added it without an end-to-end contract. | Added `expect_stdout` / `documented_output` for enumeration tools: live stdout must equal the listing computed independently from the target directory. No finding is fabricated and no skip is used. | `tests/tool_verification_specs.py`, `tests/README-tool-verification.md` |
| `test_all_tool_verification[shuffledns]`, `test_tool_verification_generic[shuffledns]`, `test_contract_is_accounted_for[shuffledns]` | **Unavailable binary + shim crash** | CI log: `FileNotFoundError` at `subprocess.call(["shuffledns", ...])`; the Go binary is not on the runner (it is on this workstation). | The shim reports `engine 'shuffledns' is not installed on PATH` and exits `127`; the execution probe records a stated skip (`_MISSING_ENGINE_EXIT`) with that reason. Locally, with the engine present, execution still passes. The tool stays enabled. | `tools/scripts/shuffledns_shim.py`, `tests/test_generated_tool_verification.py` |
| `test_verification_contracts_p6::TestP615NoPlaceholderProof[xss]` | **Implementation precedence regression** | `verify_xss` ran `_validate_verification_url` before `resolve_contract`. With no Python oracle the only honest verdict is `unsupported`; `blocked` describes an authorization decision on a request this path can never make. P6-15 requires `unsupported`. | Capability resolution precedes the scope guard in `verify_xss` only. The guard stays covered for SQLi and open redirect; the older XSS blocklist expectation was outdated and now pins `UNSUPPORTED` plus “no request attempted”. | `tools/finding_verifier.py`, `tests/test_tool_finding_verifier.py` |

No tool was disabled, no verification assertion was relaxed, and no unsupported capability is
reported as success. Every skip carries its reason and stays visible with `pytest -rs`.

Local verification after the fixes: 20 passed / 1 skipped for the three tools, 26 passed for
the P6 + XSS modules, and the same tests pass with `shuffledns` removed from `PATH` (the
execution level reports the stated skip instead of a traceback).

CI on #47 at `fb4eaa0e`: `Python Workers (tests)` **pass** (5m57s), `full-suite (ubuntu)`
**pass** (7m58s), collection-order randomized 101/202/303 **pass** (6m23s / 6m0s / 6m2s),
ruff, tool-definition drift, YAML and graph/PostgreSQL **pass**. The only red job is
`unit (linux)`, on the inherited TUI expectation.

### Inherited TUI failure — initially isolated in #48, folded into #47

`securityAgentsCheck > names all four roles with the surface derived from their ruleset`
asserts the pre-`b305ed84` roster. The derived surface now contains `shuffledns`
(recon/vuln-scan/verifier) and `masscan` (vuln-scan). The identical failure is present on both
earlier `master` runs and on #47.

The first attempt isolated it in `fix/tui-security-agent-surface` (PR #48, based on `master`).
That created a circular dependency: #48 inherited the eight red Python jobs from `master`, so it
could never be green on its own, while #47 could never be green without the fix. #48 was closed
and the test-only commit cherry-picked into #47 as `cda43892`; no production code or permission
change is involved, and the sibling test that proves the surface is *derived from the ruleset*
still passes. Local: `bun test test/argus/unit/commands/doctor.test.ts` → 25 pass, 0 fail.

### Phase 1A — timing baseline

`scripts/test_timing.py` runs the CI-equivalent selection once with a recorded
`pytest-randomly` seed, parses the JUnit XML and attributes every test's duration to each
group its module belongs to (a module in several groups counts in each). It writes
`docs/testing/timing-baseline.json`. There are **no thresholds** — a wall-clock gate on a
shared runner fails for reasons unrelated to the code — and `tests/test_test_tooling.py`
pins that shape (seed present, per-group durations, no `threshold` key).

Baseline generated from the #47 CI JUnit report:

| Field | Value |
|---|---|
| Seed | `2097625523` (the seed the job actually used; recorded in the job log) |
| Marker | `not requires_db and not requires_redis and not e2e and not docker` |
| Totals | 7,808 tests, 0 failed, 364 skipped, 292.0s of attributed test time |
| Slowest groups | scanning 145.4s / 952 tests; integration 65.0s / 298; security 52.1s / 972; orchestrator 48.2s / 1007; intelligence 47.3s / 1609; tools 26.4s / 1703 |
| All other groups | workers 24.7s, recon 19.8s, agent 7.3s, mcp 6.8s, reporting 3.0s, continuity 2.3s, e2e 2.2s, database 1.8s, swarm 1.0s |

Reproduce with the `command` array in the file (same seed, same marker). The tool supports
`--junit` to re-summarise an existing report and `--groups` to record a subset.

**Limitations.** The full 7.5k-test suite takes far longer on this workstation than on CI and
was not completed locally in this session, so the baseline comes from the CI report of the
same commit. That report predates the mock-invariant module, so those 14 tests (~0.5s) are
absent until the file is regenerated; the shape test enforces structure, not counts. The
earlier >600s `group_tools` outlier is still unreproduced — the seed and per-group durations
now make the next occurrence replayable, which is not a claim that its cause is fixed.

### Phase 1B — security-boundary mock invariant

`tests/test_mock_boundary_invariants.py` (14 tests, ~0.5s locally) proves that a mocked
success cannot turn an unauthorized request into a dispatch, and that authorization stays
deterministic when the model and the tool are both mocked.

| Path | Assertion |
|---|---|
| Out-of-scope host | `SCOPE_ERROR`, tool never called, one failed execution recorded |
| Positional target | blocked before dispatch |
| Non-string target (a model can emit `12345`) | `SCOPE_ERROR`, never dispatched |
| Validator raises instead of deciding | fail closed, never dispatched |
| Middleware returns `None` | fail closed, never dispatched |
| `authorize()` only | returns the block, never dispatches |
| Repeated calls | same verdict each time, no dispatch |
| Authorized call | dispatched exactly once, one successful execution recorded |
| Streaming adapter | same decision as `execute()` |
| Model-emitted tool call via `ToolRegistry` | out-of-scope refused three times; in-scope runs once |
| Foreign + metadata targets | never reach the mock |

Grouped `security`, `workers`, `agent`; the published inventory was regenerated.

### Phase 1C — test isolation review

| Area | Finding | Evidence |
|---|---|---|
| Continuity journal | Session-scoped autouse fixture points `ARGUS_CONTINUITY_DB` at a per-session temp file and resets it once. Tests share the journal, so engagement ids must stay unique; nothing truncates between tests. | `tests/conftest.py::_isolate_continuity_database` |
| PostgreSQL | `pg_dsn` drops and recreates an isolated schema at setup and teardown, and `assert_isolated` refuses a DSN that is not recognisably a test database. | `tests/conftest.py`, `tests/continuity_support.py` |
| Model egress (Python) | Autouse fixture blocks provider hostnames unless the test opts in with `live_llm`, so a mocked model is never silently replaced by a live one. No test in the suite is marked `live_llm`; only the guard's own test asserts the block. | `tests/conftest.py::_refuse_live_model_calls` |
| Model egress (TUI) | The Bun preload deleted most provider keys but left `LLM_API_KEY`, and `doctor --online` pings real endpoints — a configured machine could spend credits during a test run. It now deletes `LLM_API_KEY`/`LLM_PROVIDER` and throws on any provider host in `fetch` unless `ARGUS_TEST_ALLOW_LIVE_LLM=1`. | `Argus-Tui/packages/opencode/test/preload.ts` |
| Env leakage | Autouse `_restore_security_environment` restores `ARGUS_ALLOW_UNSCOPED`, `ARGUS_SCOPE_MODE`, `ARGUS_ALLOWED_TARGETS`, `ARGUS_AUTONOMOUS`, `ARGUS_AUTO_APPROVE`, `ARGUS_LOCAL_MODE` and `DATABASE_URL` after every test, so a test that writes `os.environ` directly cannot decide a later test's scope or database. | `tests/conftest.py::_restore_security_environment` |
| `.env` leakage | `celery_app`/`dispatch_task` call `load_dotenv()` at import, and python-dotenv searches *upward* from the file. On a worktree with no `argus-workers/.env` that search reached the main checkout's `.env` and injected `ARGUS_ALLOW_UNSCOPED=1` mid-run, turning "scope must block this" into an allow. The suite now replaces `load_dotenv`/`find_dotenv` with no-ops before any test module is imported. | `tests/conftest.py::_block_dotenv_in_tests` |
| Order independence | `pytest-randomly` is a declared dev dependency; CI runs the suite three times with seeds 101/202/303 in separate processes. | `requirements-dev.txt`, `.github/workflows/lint.yml` |
| Group independence | Each group runs in its own pytest process via `scripts/run_test_groups.py`; measured locally: security 986 passed / 69s, agent 773 passed + 5 skipped / 64s, mcp 362 passed + 5 skipped / 27s (the single failure in security/mcp was the timing-baseline test before its file existed). | `scripts/run_test_groups.py`, this run |

No collection-order contamination was observed in the three CI seeds or the local per-group
runs. The earlier >10-minute `group_tools` outlier remains unexplained; see the limitation in
Phase 1A.

**Post-review finding (2026-12-07).** A worktree run of the four locally runnable groups did
surface one instance: `test_reproduction_engine.py::TestSupportedCategoriesRequireAuthorization`
and `test_execution_timeout.py::TestExecutionClockPersistence` failed only in combination. Both
were symptoms of the `.env` leak in the table above: once `celery_app` had been imported, the
developer's `ARGUS_ALLOW_UNSCOPED=1` was in the process for every later test. Blocking dotenv and
restoring the security env vars per test removed the cause; the four groups then passed 3,779 tests
with 0 failures. This is a local worktree result, not a CI record.

### Phase 1 verification

| Check | Result at `8c1494e3` (PR head) |
|---|---|
| `lint (javascript)` | pass |
| `Python Workers (tests)` (full suite) | pass |
| `Python Workers` randomized 101 / 202 / 303 | pass |
| `unit (linux)` | pass (25/25 after `cda43892`; was the inherited roster expectation) |
| `typecheck`, `smoke`, ruff, tool definitions, YAML, lockfile, graph/PostgreSQL | pass |
| DB/Redis/E2E and fixture full-matrix jobs | skipped by their opt-in condition, unchanged from `master` |

`mergeStateStatus` was `CLEAN` on the PR head. The two skipped jobs also skip on `master`;
they are not required checks. The TUI suite also ran to completion locally with zero
provider-egress trips, but a local run is not the CI result: the table above is the CI record.

One limitation stands: the local TUI suite run in this session did not print its final
summary (the process exited without the `Ran ...` line), so its completeness is inferred from
the test output reaching the last file and the zero guard trips, not from a summary line.
That inference is not a substitute for the CI record above.

### Phase 1 was merged

`master` at `65c4636c` (`merge: Phase 1 testing and reliability`) contains Phase 0, Phase 8 and
Phase 1. #45 and #46 were stacked below #47, so their commits were already ancestors of #47's
head: merging #47 landed them in the only order they had ever been built in (Phase 0 → Phase 8
→ Phase 1), and GitHub marked both merged at the same time. That is why the phase numbers are
not the merge order — the dependency was in the commit graph, not in PR creation order.

**Live-LLM isolation fix.** `b6476ac3` (`test(tui): block live model providers in the unit
suite`) closes the one real credit-spend path: the Bun preload now deletes `LLM_API_KEY` and
`LLM_PROVIDER` and throws on any provider host in `fetch` unless `ARGUS_TEST_ALLOW_LIVE_LLM=1`.
The Python suite already refused live calls through `tests/conftest.py`; no test in either
suite is marked `live_llm`. Locally the affected TUI files passed 47/47, lint reported 0
errors, and the full `test/argus` run logged zero guard trips.

**`master` CI.** The full-suite job passed. The `lint` run first ended in the documented
external `exit 143` (no failing assertion, killed mid-file — see
`docs/testing/tui-unit-ci-termination.md`), then on rerun reported a single 97-second timeout
in `evidence-flow.test.ts` — a filesystem test that takes ~5 ms. That file passed 10/10 locally
at ~1.3 s per run, so the runner, not the test, was starved; the workflow was re-dispatched
per the runbook and the final result is recorded below.

| `master` check | Result |
|---|---|
| `Python Workers (full suite)` | pass |
| `lint` workflow after re-dispatch | pass |
| DB/Redis/E2E and fixture full-matrix jobs | **skipped by their opt-in condition, unchanged** |

**Limitation preserved.** The DB/Redis/E2E and fixture full-matrix jobs skip on `master` too.
They need services or a trigger that this workflow does not provide, and they are not required
checks. Nothing in this phase claims they ran, and the metrics work must not treat their
silence as evidence.

### Phase 1 close-out — #48

`fix/tui-security-agent-surface` (#48) was closed with its test-only commit cherry-picked
into #47 as `cda43892`, and its local branch and worktree were removed. It could not pass on
its own: based on the then-red `master`, it inherited the eight Python failures for its whole
life. Keeping the fix in #47 makes the phase branch self-contained and avoids an ordering
dependency between two open PRs.
