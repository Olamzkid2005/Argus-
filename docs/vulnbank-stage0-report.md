# Stage 0 workstream report — VulnBank baseline

- Date: 2026-12-17
- Branch: `feat/vulnbank-gap-closure`
- Worktree: `.worktrees/vulnbank-gap-closure` (base `master` at `6ee84d93`)
- Workstreams: W0.1, W0.2, W0.3
- Status: Stage 0 complete. Independent code review completed 2026-12-18 against the plan's acceptance criteria. Committed on the branch; not pushed.

## Reuse audit

- `argus-workers/tools/run_engagement.py` already owns engagement creation, tenant binding, and the evidence root. `vulnbank_regression.py` calls `ensure_engagement` and stores its run record under the same `evidence/<engagement>/` layout. No second engagement writer was added.
- `argus-workers/tool_definitions.py` already owns the tool registry and availability reasons. `tool_health_check.py` reads `TOOLS` and `tool_unavailability_reason`; it does not add a duplicate registry.
- `argus-workers/security_coverage/definitions/taxonomy.yaml` owns objective ids. The checklist test checks every non-null coverage objective against this taxonomy. No taxonomy status changed.
- `contracts/verification_contracts.json` owns verification contract ids and categories. The runner validates contract identifiers against this catalogue. No contract changed.
- Browser verifier files under `Argus-Tui/packages/opencode/src/argus/browser/verifiers/` are checked by existence and contract category. No verifier was duplicated.

## Added files

- `live-testing/vulnbank-gap-checklist.json` — 51 items across all 14 official classes, each with required evidence tokens and an existing taxonomy objective where one exists.
- `live-testing/vulnbank-regression-matrix.md` — initial matrix with 51 `Pending` item rows and a 14-class summary. No row is marked supported or verified.
- `argus-workers/tools/tool_health_check.py` — five-level health checker. Levels 3–5 need an execution record; no tool is executed and no network call is made by the checker.
- `live-testing/tool-health-2026-12-17.md` — baseline health report.
- `argus-workers/tools/vulnbank_regression.py` — regression bookkeeping runner. It validates stored records, computes the four outcome buckets from records only, refuses missing or mismatched engagement binding, and requires matching saved evidence hashes for verified coverage.
- `argus-workers/tests/test_vulnbank_regression.py` — checklist schema, initial matrix, dry-run, outcome separation, binding, and proof downgrade tests.
- `argus-workers/tests/test_tool_health_check.py` — level progression, failed invocation, missing result, and persisted evidence checks.
- `docs/testing/test-inventory.md` — regenerated for the two new test modules.

## Baseline results

Health check baseline:

- Level 0 (not registered): 1 — `dual_auth_scanner` is absent from `tool_definitions.TOOLS`.
- Level 1 (definition registered): 7 — all seven browser verifiers have source and contract categories, but the `playwright` Node package is not installed in this worktree.
- Level 2 (dependencies installed): 6 — `ai-surface`, `bucket_upload`, `phpcs`, `playwright-bola`, `graphql`, `ai_vuln_scanner`. Invocation was not attempted.
- Levels 3–5: 0. No authorized live target run was done.

Regression dry run with no records:

- `verified=0`, `detected_unverified=0`, `missed=0`, `not_assessable=0`, `inconclusive=0`, `not_executed=51`.
- No engagement or artifact was written by the dry run.

## Checks run

- `python3 -m pytest tests/test_vulnbank_regression.py tests/test_tool_health_check.py tests/test_tool_definitions.py tests/test_run_engagement.py -q` → 102 passed, 1 warning.
- `python3 -m ruff check` on the four new Python files → all checks passed.
- `python3 scripts/test_inventory.py --write-doc` and `--check` → inventory up to date.
- `python3 -m pytest tests/test_vulnbank_regression.py tests/test_tool_health_check.py tests/test_test_tooling.py -q` → 32 passed, 1 warning.
- `python3 argus-workers/tools/tool_health_check.py --output live-testing/tool-health-2026-12-17.md` → report generated.
- `python3 argus-workers/tools/vulnbank_regression.py --target https://lab.invalid --dry-run --json` → 51 items, all `not_executed`.

## Open items

- Independent code review is required before Stage 0 merge.
- No live `ARGUS-VULNBANK-REGRESSION` run was done. A lab target, authorized identities, and policy caps are still open operator questions.
- Stage 1 starts with W1.1 engagement binding and the strict assessment boundary.
