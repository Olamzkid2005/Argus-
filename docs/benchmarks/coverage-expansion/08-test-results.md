# 08 — Test results

All commands were run from the isolated worktree `argus-workers/` directory with the project virtual environment (`python3` -> project `.venv`). No skipped test is counted as a pass.

## Commands and results

| Check | Command | Result |
|---|---|---|
| New focused tests (non-E2E) | `python3 -m pytest tests/test_vulnbank_coverage_expansion.py -m "not e2e" -q` | **10 passed**, 1 deselected (E2E), 3 warnings, 5.51 s |
| New real outer CLI E2E test | `python3 -m pytest tests/test_vulnbank_coverage_expansion.py -k outer_argus -q` | **1 passed**, 10 deselected, 3 warnings, 287.35 s (4:47) |
| Existing flow / planning / model / matrix suites | `python3 -m pytest tests/test_w3_business_flows.py tests/test_business_flow_planning.py tests/test_application_model.py tests/test_regression_matrix.py -q` | **45 passed**, 3 warnings, 26.64 s |
| Test grouping | `python3 -m pytest tests/test_test_grouping.py -q` | **7 passed**, 1 warning, 1.60 s |
| Test tooling / inventory | `python3 ../scripts/test_inventory.py --write-doc` then `python3 -m pytest tests/test_test_tooling.py -q` | Inventory regenerated; **22 passed**, 1 warning, 1.53 s |
| Ruff lint (changed production + new test files) | `python3 -m ruff check scripts/run_vulnbank_benchmark.py security_verification/investigation_executor.py orchestrator_pkg/planning/coverage_planning.py security_verification/coverage_checks.py security_verification/investigation_registry.py orchestrator_pkg/orchestrator.py cli/cmd/assess.py cli/main.py tests/test_vulnbank_coverage_expansion.py tests/test_test_grouping.py` | **All checks passed** |
| Compile check | `python3 -m py_compile ...` on changed Python modules | Passed |
| Mode A deterministic benchmark | `python3 scripts/run_vulnbank_benchmark.py --mode deterministic ...` | **51 / 51 verified**, 51/51 negative controls passed, 51 resets (0 failures), 450 requests, 93.945 s |
| Mode B autonomous outer CLI benchmark | `python3 scripts/run_vulnbank_benchmark.py --mode autonomous ...` (launches `python3 -m cli.main assess ...`) | **51 / 51 verified**, planner selected 51 / skipped 0, 51 resets (0 failures), 450 requests, 386.286 s; outer CLI exit code 2 due local analyze snapshot (`DEGRADED`) |

## New focused test coverage

`tests/test_vulnbank_coverage_expansion.py` tests:

1. `test_registry_covers_all_51_checklist_items_without_changing_checklist` — immutable 51 ids / 14 classes / exact evidence tokens / objectives; 19 flow + 32 verifier strategies; `validate_registry() == []`.
2. `test_application_model_derives_endpoints_from_observed_openapi` — OpenAPI derivation adds >30 operations, including transfer/cards/GraphQL/AI paths.
3. `test_governed_execution_blocks_out_of_scope_and_unapproved_actions` — out-of-scope request raises `VerificationBlocked`; flow and approval-gated verifier are blocked with zero requests without operator.
4. `test_request_budget_is_bounded_per_strategy` — after one authorized request, the next call raises `RequestBudgetExceeded`.
5. `test_verifier_strategy_persists_verified_evidence_and_passes_negative_control` — reproduced verdict, strict negative control passed, evidence file inside data dir with matching SHA-256, SQLite finding persisted, regression matrix computes `verified`.
6. `test_evidence_redacts_credentials_and_contains_no_lab_tokens` — `redact_evidence` removes password/API-key values; persisted strategy evidence contains no synthetic tokens/passwords.
7. `test_planner_selects_observed_strategies_and_records_skip_reasons` — observed OpenAPI 39 paths; selects 2 approval-free strategies; records approval, missing identity and run budget skip reasons; lab reset between items enabled with 2/2 successful resets; plan artifact written.
8. `test_planner_dedupes_completed_objective_with_same_evidence_signature` — second planner call skips `VB-BOLA-001` with `already_investigated_same_evidence` and advances to `VB-BOLA-006`; shared history contains `strategy:VB-BOLA-001`.
9. `test_benchmark_requires_explicit_loopback_target` — accepts loopback targets, rejects public/private/non-HTTP targets and non-empty data directories.
10. `test_benchmark_modes_are_distinct_and_have_required_per_item_fields` — validates both benchmark documents, all 18 required per-item fields, 51 items, 51/51 verified, 51 resets, Mode B plan/history link and baseline availability.
11. `test_outer_argus_assess_e2e_persists_plan_evidence_findings_and_timeline` (marked `e2e`) — runs `python3 -m cli.main assess` as a subprocess against the lab fixture; verifies plan/engagement linkage, selected `VB-BOLA-001`, verified result, negative control, persisted finding id in SQLite, evidence file inside run dir, shared history entry, `execution-timeline.json` with strategy events, and accepts CLI exit codes 0 or 2 (local analyze degradation documented).

## Benchmark assertions verified

- Mode A: all 51 checklist ids present; `verification_status=verified` for all 51; `negative_control_status=passed` for all 51; `execution_status=executed`; `evidence_status=collected`; 51/51 lab resets succeeded; matrix counts `Verified: 51`; baseline verified delta +32; regressed items empty.
- Mode B: outer CLI wrote `coverage-plan.json`, `application-model.json`, `business-flow-history.json` (51 entries, all `verified`), evidence/timeline under the run data dir and SQLite findings; planner selected all 51 from observed OpenAPI/model with zero skipped; matrix counts `Verified: 51`; baseline verified delta +32; regressed items empty; outer CLI exit code 2 recorded and explained (`Phase analyze failed: DATABASE_URL is not set — cannot create snapshot for analysis`).

## Not run / unavailable

- Full repository test suite (666 test modules at baseline) was not run; only the focused and directly relevant suites above were executed.
- PostgreSQL-backed durability tests were not run because no PostgreSQL service/`DATABASE_URL` is available locally. Local mode logs `verification_results unavailable: local mode has no verification_results table` rather than treating it as empty.
- Browser/TUI tests and remote-target egress tests were not run; the benchmark forbids non-loopback targets.
- No test failure remains unresolved in the tests that were executed. Earlier in development, one initial test expectation used the wrong contract name (`bola` instead of `bola-object-access`) and the fixture test used `ARGUS_RUN_DB` while conftest's continuity DB had priority; both were corrected and the final runs above pass.
