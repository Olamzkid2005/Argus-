# 08 — Test results

All commands were run from the isolated worktree `argus-workers/` directory with the project virtual environment (`python3` -> project `.venv`). No skipped test is counted as a pass. Benchmark artifacts were refreshed after the review fix for structured evidence redaction.

## Commands and results

| Check | Command | Result |
|---|---|---|
| New focused tests (non-E2E) | `python3 -m pytest tests/test_vulnbank_coverage_expansion.py -m "not e2e" -q` | **11 passed**, 1 deselected (E2E), 3 warnings, 5.35 s |
| New real outer CLI E2E test | `python3 -m pytest tests/test_vulnbank_coverage_expansion.py -k outer_argus -q` | **1 passed**, 11 deselected, 3 warnings, 284.59 s (4:44) |
| Existing flow / planning / model / matrix suites | `python3 -m pytest tests/test_w3_business_flows.py tests/test_business_flow_planning.py tests/test_application_model.py tests/test_regression_matrix.py -q` | **45 passed**, 3 warnings, 24.05 s |
| Test grouping + tooling / inventory | `python3 ../scripts/test_inventory.py --write-doc` then `python3 -m pytest tests/test_test_grouping.py tests/test_test_tooling.py -q` | Inventory regenerated; **29 passed** (7 grouping + 22 tooling), 1 warning, 2.28 s |
| Ruff lint (changed production + new test files) | `python3 -m ruff check security_verification/common.py security_verification/investigation_executor.py scripts/run_vulnbank_benchmark.py tests/test_vulnbank_coverage_expansion.py` | **All checks passed** |
| Compile check | `python3 -m py_compile ...` on changed Python modules | Passed |
| Mode A deterministic benchmark | `python3 scripts/run_vulnbank_benchmark.py --mode deterministic ...` | **51 / 51 verified**, 51/51 negative controls passed, 51 resets (0 failures), 450 requests, **94.195 s** |
| Mode B autonomous outer CLI benchmark | `python3 scripts/run_vulnbank_benchmark.py --mode autonomous ...` (launches `python3 -m cli.main assess ...`) | **51 / 51 verified**, planner selected 51 / skipped 0, 51 resets (0 failures), 450 requests, **380.291 s**; outer CLI exit code 2 due local analyze snapshot (`DEGRADED`) |

## New focused test coverage

`tests/test_vulnbank_coverage_expansion.py` has 12 tests:

1. `test_registry_covers_all_51_checklist_items_without_changing_checklist` — immutable 51 ids / 14 classes / exact evidence tokens / objectives; 19 flow + 32 verifier strategies; `validate_registry() == []`.
2. `test_application_model_derives_endpoints_from_observed_openapi` — OpenAPI derivation adds >30 operations, including transfer/cards/GraphQL/AI paths.
3. `test_governed_execution_blocks_out_of_scope_and_unapproved_actions` — out-of-scope request raises `VerificationBlocked`; flow and approval-gated verifier are blocked with zero requests without operator.
4. `test_request_budget_is_bounded_per_strategy` — after one authorized request, the next call raises `RequestBudgetExceeded`.
5. `test_verifier_strategy_persists_verified_evidence_and_passes_negative_control` — reproduced verdict, strict negative control passed, evidence file inside data dir with matching SHA-256, SQLite finding persisted, regression matrix computes `verified`.
6. `test_evidence_redacts_credentials_and_contains_no_lab_tokens` — text and structured redaction remove password/API-key/session values; nested `invalid_token` objects stay valid JSON; persisted strategy evidence contains no synthetic tokens/passwords.
7. `test_flow_strategy_evidence_contains_state_snapshots_and_caps` — flow strategy evidence records readable `state_before`/`state_after`, `state_changed`, and template caps (`max_requests`, `max_parallel`).
8. `test_planner_selects_observed_strategies_and_records_skip_reasons` — observed OpenAPI 39 paths; selects 2 approval-free strategies; records approval, missing identity and run budget skip reasons; lab reset between items enabled with 2/2 successful resets; plan artifact written.
9. `test_planner_dedupes_completed_objective_with_same_evidence_signature` — second planner call skips `VB-BOLA-001` with `already_investigated_same_evidence` and advances to `VB-BOLA-006`; shared history contains `strategy:VB-BOLA-001`.
10. `test_benchmark_requires_explicit_loopback_target` — accepts loopback targets, rejects public/private/non-HTTP targets and non-empty data directories.
11. `test_benchmark_modes_are_distinct_and_have_required_per_item_fields` — validates both benchmark documents, required per-item fields plus `required_evidence`, 51 items, 51/51 verified, 51 resets, Mode B plan/history link, baseline availability, and parses every referenced evidence file while checking its SHA-256.
12. `test_outer_argus_assess_e2e_persists_plan_evidence_findings_and_timeline` (marked `e2e`) — runs `python3 -m cli.main assess` as a subprocess against the lab fixture; verifies plan/engagement linkage, selected `VB-BOLA-001`, verified result, negative control, persisted finding id in SQLite, evidence file inside run dir, shared history entry, `execution-timeline.json` with strategy events, and accepts CLI exit codes 0 or 2 (local analyze degradation documented).

## Benchmark assertions verified

- Mode A: all 51 checklist ids present; `verification_status=verified` for all 51; `negative_control_status=passed` for all 51; `execution_status=executed`; `evidence_status=collected`; 51/51 lab resets succeeded; matrix counts `Verified: 51`; baseline verified delta +32; regressed items empty.
- Mode B: outer CLI wrote `coverage-plan.json`, `application-model.json`, `business-flow-history.json` (51 entries, all `verified`), evidence/timeline under the run data dir and SQLite findings; planner selected all 51 from observed OpenAPI/model with zero skipped; matrix counts `Verified: 51`; baseline verified delta +32; regressed items empty; outer CLI exit code 2 recorded and explained (`Phase analyze failed: DATABASE_URL is not set — cannot create snapshot for analysis`).
- Post-review evidence audit on both modes: every referenced evidence file parses as JSON and matches its SHA-256; 60 unique finding ids per mode exist in the engagement SQLite `findings` table; no synthetic lab tokens/passwords appear in stored evidence; Mode B timeline contains strategy/evidence events and the engagement id.

## Review fix verified

- The initial delivery had 9 strategy evidence files in each mode with invalid JSON caused by regex redaction over serialized JSON. The fix (`redact_json_payload`) was validated by the updated redaction test, the evidence-parsing mode test, the refreshed Mode A/B runs, and a post-run audit showing 0 invalid JSON files, 0 hash mismatches, and 0 synthetic secrets.

## Not run / unavailable

- Full repository test suite (666 test modules at baseline) was not run; only the focused and directly relevant suites above were executed.
- PostgreSQL-backed durability tests were not run because no PostgreSQL service/`DATABASE_URL` is available locally. Local mode logs `verification_results unavailable: local mode has no verification_results table` rather than treating it as empty.
- Browser/TUI tests and remote-target egress tests were not run; the benchmark forbids non-loopback targets.
- No test failure remains unresolved in the tests that were executed.
