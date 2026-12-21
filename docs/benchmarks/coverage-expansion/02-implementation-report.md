# 02 — Implementation report

## Scope

This work expands VulnBank checklist investigation coverage from the baseline 19 verified flow items to executable, governed investigation paths for all 51 immutable checklist items. It runs only against the local loopback lab. It does not modify the checklist, baseline definitions, master branch, or the existing 19 regression templates.

## What changed

| Area | Files | Purpose |
|---|---|---|
| Local lab fixture | `argus-workers/test_fixtures/banking-lab/app.py`, `openapi.json`, `identities.json` | Added lab endpoints, identities, strict control endpoints, upload temp sandbox, loopback-only SSRF canary, GraphQL/AI/rate-limit behaviour, and deterministic `POST /api/reset`. Added an OpenAPI declaration with 39 paths and synthetic identity headers. |
| Application model | `argus-workers/security_verification/application_model.py` | Added `ApplicationModel.derive_from_openapi()` so observed OpenAPI declarations update endpoints, methods, actors, resources and operations. |
| Contracts | `contracts/verification_contracts.json` | Added `password-reset-weakness`, `jwt-secret-forgery-http`, and `ai-configuration-exposure` to the existing contract catalogue (30 contracts total). |
| Strategy registry | `argus-workers/security_verification/investigation_registry.py` | Registered one strategy for each of the 51 checklist items: 19 flow strategies using existing bundled flow templates, 32 verifier strategies using existing verification modules or coverage runners, including 5 source-proof strategies. Added `validate_registry()` against ids, classes, evidence vocabulary, contracts and templates. |
| Coverage runners | `argus-workers/security_verification/coverage_checks.py` | Implemented 32 bounded runners returning canonical `Verdict` objects, negative-control evidence, request/response references and tool ids. Source runners reuse `security_verification.static_proofs` and the existing source scan path. |
| Governed executor | `argus-workers/security_verification/investigation_executor.py` | Added `InvestigationContext`, `GovernedSession`, `InvestigationExecutor` and `reset_lab()`. Every HTTP call passes through the scope guard, the shared `PER_HOST_LIMITER` target governor (including `Retry-After` and 429 handling) and a per-strategy request budget. Evidence, ledger entries, finding attachment and regression-matrix-compatible records are persisted per item. Flow outcomes now include `state_before_after` step snapshots and template `caps`; all evidence uses structured `redact_json_payload` so redaction cannot corrupt JSON. |
| Planner integration | `argus-workers/orchestrator_pkg/planning/coverage_planning.py`, `orchestrator_pkg/orchestrator.py` | The normal assessment path now discovers an observed OpenAPI declaration once through the guard/governor, refreshes the application model, checks endpoint hints, identities, approvals, SPEC advisory recall, backpressure, budget and shared hypothesis history, records every skip reason, executes selected strategies and writes `coverage-plan.json` plus shared history entries. It is called on both the agent and deterministic-only assessment paths. Also fixed `_application_scope_guard()` to read `domains`/`ipRanges` from the effective scope dict instead of iterating its keys. |
| CLI lab context | `argus-workers/cli/main.py`, `cli/cmd/assess.py` | Added `--operator`, `--identities-json`, `--source-repo`, `--source-allowed-root`, `--coverage-max-strategies`, `--coverage-request-budget`, and `--coverage-reset-lab` to `argus assess`. |
| Benchmark runner | `argus-workers/scripts/run_vulnbank_benchmark.py` | Rebuilt with explicit `deterministic` (Mode A) and `autonomous` (Mode B) modes, loopback-only target enforcement, fresh-data-directory enforcement, baseline comparison, per-item required status fields and regression-matrix computation from stored records. |
| Tests | `argus-workers/tests/test_vulnbank_coverage_expansion.py`, `docs/testing/test-inventory.md` | Added focused tests for registry/checklist integrity, application-model derivation, scope/approval/budget gates, positive evidence and negative controls, redaction, planner skip/dedupe/reset behaviour, benchmark safety and mode distinctions, and the real outer CLI E2E path. Regenerated the test inventory. |

## Implemented status by capability

| Capability | Status | Evidence |
|---|---|---|
| 51 registry strategies mapped to immutable checklist | Implemented and tested | `validate_registry() == []`; 51/51 checklist ids, 14 classes, exact evidence tokens; Mode A 51/51 verified |
| Existing 19 flow templates preserved | Implemented and tested | 19 flow strategies reuse unchanged templates; Mode A 51/51 includes all 19; existing flow tests pass |
| 32 new verifier/source strategies | Implemented and tested | 32 runners registered; Mode A all verified with negative controls passed; Mode B planner selects them from observed model |
| Governed execution (scope, governor, budgets) | Implemented and tested | Unit tests for out-of-scope denial and per-strategy budget; requests executed through guard/governor; 429/Retry-After honoured by existing limiter |
| Approval preconditions | Implemented and tested | Operator approval required for state-changing flows and approval-gated verifiers; planner and executor skip/block without it |
| Application model + OpenAPI discovery | Implemented and tested | `derive_from_openapi()` test; E2E/Mode B show `openapi.status=observed` (39 declared paths / 41 declared operations), and Mode B's full model records 43 observed paths / 50 operations after recon and object-map enrichment |
| Planner selection, skip reasons, dedupe and reset | Implemented and tested | Planner test verifies missing identity, approval, budget and successful lab resets; dedupe test verifies same-signature history skip; Mode B plan records 51 selected and zero skipped |
| Benchmark Mode A / Mode B | Implemented and demonstrated | Mode A verified 51/51; Mode B ran through outer `python3 -m cli.main assess` and is reported in `06-benchmark-report.md` |
| Outer `argus assess` E2E timeline/evidence/finding linkage | Implemented and demonstrated | E2E test and Mode B outer CLI record `coverage-plan.json`, `application-model.json`, `business-flow-history.json`, valid JSON evidence files, persisted SQLite finding ids and execution timeline artifacts |
| Evidence redaction and structure | Implemented and tested | `redact_json_payload` redacts sensitive scalars while keeping valid JSON; post-review tests parse every benchmark evidence file, verify SHA-256, confirm no lab tokens/passwords, and check flow state/cap snapshots |
| PostgreSQL-backed durability paths | Not tested here | Local environment has no PostgreSQL; local-mode analyze snapshot reports degraded (documented in `09-limitations-and-unverified.md`) |

## Notes on design choices

- Ordinary assessments do not hardcode 51 items. The planner selects only strategies whose endpoint hints are observed in the application model and whose identities/approval requirements are satisfied within the run budget. Mode A explicitly drives the registry for deterministic regression proof; Mode B uses the ordinary planner with lab context and an explicit lab-reset option for fair stateful comparison.
- Existing shared state is reused: strategy history is stored under `objective_key = strategy:<item_id>` in the existing `business-flow-history.json`; findings are attached through `tools.run_engagement.attach_run`; matrix calculations use `tools.regression_matrix` from stored records only.
- The flow strategies' negative controls are the existing flow-DSL contract baseline control run (`control_run.baseline_readable`) plus the strict control endpoints used by verifier strategies. This is identified explicitly in `09-limitations-and-unverified.md`.
- No fake findings or synthetic verification results are written. A missed or blocked item keeps that status; evidence hashes are computed from files on disk.
- Post-review fix: the first delivery used text redaction on serialized JSON and corrupted 9 evidence files; structured payload redaction now prevents that. Flow strategies now persist `state_before_after` step snapshots and template `caps` at top level, and benchmark items include `required_evidence`. Both modes were rerun after the fix (Mode A 51/51 in 94.195 s; Mode B 51/51 via outer CLI in 380.291 s).
