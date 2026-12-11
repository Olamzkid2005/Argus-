# Argus SPEC — PostgreSQL Integration Gate and Controlled Master Sync — Final Report

Date: 2026-12-10 · Worktree: `/Users/mac/Documents/Argus-/.worktrees/spec-self-learning`

## 1. Branch and integration state
- Branch: `feat/spec-self-learning` (existing worktree, reused; no new branch)
- Final HEAD: `9336cfd7f8fa69d6364c79b1323ea508dd9e7a1e` = `origin/feat/spec-self-learning` (fast-forward push, no force)
- Starting feature HEAD: `68cb0f81181ea0ccc63b3885b6cc3578cbb7516d` (unchanged history beneath it; 4 new commits + 2 merge commits on top)
- Master SHAs: task start `origin/master` = `2ee60d83…`; end = `15c35858…` (master itself moved during the task: PR #83 landed; handled in a second merge round)
- Relationship: feature is 25 ahead / 0 behind `origin/master`
- `master` untouched: local master checkout still at `7c42aca2` (its pre-existing unpushed TUI commit), working tree clean, no commits, pushes, resets or merges made to any master ref

## 2. Master integration
- First round reviewed and merged the six master-only commits: `597016b9`, `ae43105b` (P-A ColdReader + merge `9bfbdf7d`), `9d380080`, `90b86a1c` (P-H reporting conformance + merge `2ee60d83`). Diffs verified directly, not from the prior report's description.
- Merge commit `08526318`: only conflict was the generated `docs/testing/test-inventory.md`; resolved by canonical regeneration (`python scripts/test_inventory.py --write-doc`), not hand editing. `cli/main.py` (P-A `--verify` argparse vs SPEC registration) and `tests/grouping.py` auto-merged in disjoint regions; both sides verified present afterwards.
- Second round: master moved to `15c35858` mid-task (P-F tool registry heads-up, PR #83: `8ef9ac94`, `a7b7d480`). Merge commit `9336cfd7`, no conflicts (no file overlap with SPEC).
- No master work dropped: both merges are normal merge commits; every master file change is present in the merged tree (P-A memory-gc, P-H generator/SARIF, P-F generated tools all verified present and tested).
- Inventory regenerated once (after round 1); `--check` passes after both rounds.

## 3. PostgreSQL validation — EXECUTED, not skipped
- Provisioning: the spec's premise (no cp313 pgserver wheel) was confirmed with uv. A Python 3.11 venv (`/tmp/argus-pg311-venv`) with `pgserver` (embedded disposable PostgreSQL) was used for the pgserver path, and a running pgserver cluster was exposed as an explicit `ARGUS_TEST_DATABASE_URL` to prove the Python 3.13 explicit-URL path (3.13 venv has no pgserver installed).
- Versions: Python 3.11 + pgserver-embedded PostgreSQL; Python 3.13.13 + the same embedded PostgreSQL via URL. CI convention targets Python 3.11 + postgres:16.
- Exercised for real: migration chain via `database.migrations.runner.run_migrations`, `VerificationRepository.record()`, `VerificationRepository.load_by_id()` (via `spec.verification_authority.load_verification_record`), `validate_record()`, `SpecLearner.submit()`/`SpecService.learn_now()`, `_PostgresSpecStore`. No fakes substituted.
- Command: `python -m pytest tests/test_spec_postgres_live.py -q --timeout=300` (both paths)
- Result: **12 passed, 0 failed, 0 skipped** on every execution (pgserver path ×4, URL path ×5 including two consecutive runs and one run with a deliberately non-test DB name that was correctly refused).
- Fixture hardening added: only `ARGUS_TEST_DATABASE_URL` is honoured (never `DATABASE_URL`); the database name must be an accepted test name (`continuity_support` allowlist / `*_test`/`*_audit`); each external run provisions its own uniquely named disposable database and drops it `WITH (FORCE)` in teardown; falls back to the supplied database if `CREATE DATABASE` is not permitted.
- One real defect fixed: the stale assertion `"reproduction" in decision.reason` had survived because the module always skipped; it now pins the actual refusal message ("the persisted proof status … does not match the submitted …"). Refusal semantics (diagnostic-only, not reusable) were already asserted and hold.
- CI: step added to the existing nightly `lint.yml` DB job (`ARGUS_TEST_DATABASE_URL: postgresql://argus:argus_test@localhost:5432/argus_test`) running the module. **Added but not executed** — no CI run was triggered from this environment; the run URL is therefore not available.

## 4. Regression results
- SPEC suites (12 modules): `119 passed` (45.7s)
- Live PG + contracts/orchestrator/CLI/Phase-4 CLI (10 modules): `258 passed, 16 skipped` (2 PG skips expected under 3.13 without URL; 1 pre-existing destructive-test opt-in skip)
- Full Python suite (CI unit selection: `pytest tests/ -m "not requires_db and not requires_redis and not e2e and not docker"`): `9153 passed, 363 skipped, 144 deselected, 14 xfailed` in 28m28s — zero failures, so no branch-vs-baseline separation was needed
- Ruff: all changed Python files (this task's edits + both merges' Python files + the whole feature diff): "All checks passed!"
- `python scripts/test_inventory.py --check`: exit 0, "inventory up to date"
- TUI/TS: `bun test` on `commands-spec`, `report-conformance`, `argus-tools-headsup` = `37 pass, 0 fail`; `tsgo --noEmit` exit 0; `test_tool_definitions.py` (generated-TS/registry pin) 80 passed
- Skips/limits: full-suite 363 skips are environment-gated baseline skips (LLM keys, docker, destructive opt-in); CI nightly job not executed remotely.

## 5. Security review (final integrated diff, not just last commit)
- Id-less verification refusal: `test_id_less_submission_never_becomes_reusable`, `test_fabricated_verification_result_id_is_rejected`, `test_missing_local_verification_store_fails_closed` — passed
- Authoritative persisted-row validation: live PG tests prove `reproduced=false`, `completed/supported`, `real_http=false`, unauthorized rows each refuse reusable experience — passed against real rows
- Evidence-reference ownership: foreign-ref refusal tested live (`test_a_foreign_evidence_reference_is_refused`) — passed
- Verifier identity package consistency: identity/version mismatch tests + the final verifier-identity commit (`68cb0f81`) — passed
- Tenant fail-closed: `test_spec_tenant_isolation.py`, `test_spec_cross_engagement.py` — passed; live tenant authority resolution exercised through the real code path
- Policy/scope enforcement: `test_prohibited_method_never_authorizes` runs in the live module; no gate code weakened (diff review of `mcp_server.py`, `react_agent.py`, `verification_agent.py`, `verification_repository.py` shows additive-only changes; `load_by_id` is a read-only single-row SELECT)
- Default-off flag: `spec_enabled()` reads `SPEC_SELF_LEARNING` with off as the code default; single construction path (`attach_spec`) is failure-isolated; `.env.example` entries are documentation with an explicit "Off is the code default" comment (pre-existing branch work, unchanged by this task)
- Duplicate registrations: CLI `spec` registered once (verified programmatically); TUI `spec` slash command registered once; memory-gc keeps both `--apply` and `--verify`
- No changes outside SPEC/integration scope; no master or other-branch modifications

## 6. Changed files and commits (this task)
- `956d7be0` test(spec): make the live PostgreSQL module executable without pgserver — `argus-workers/tests/test_spec_postgres_live.py`
- `bde96ca8` ci(spec): run the live SPEC PostgreSQL module in the nightly DB job — `.github/workflows/lint.yml`
- `08526318` merge: integrate master (P-A ColdReader consumer, P-H reporting conformance) — conflict resolved in `docs/testing/test-inventory.md` (regenerated)
- `06307fc2` test(spec): give each external-URL live run its own disposable database — `argus-workers/tests/test_spec_postgres_live.py`
- `9336cfd7` merge: integrate master (P-F tool registry heads-up) — clean
- Files changed by this task: `argus-workers/tests/test_spec_postgres_live.py`, `.github/workflows/lint.yml`, `docs/testing/test-inventory.md` (regenerated during merge round 1)

## 7. Remaining blockers
- The nightly CI step for the live PostgreSQL module has not been executed remotely (no workflow run URL). Everything it would run was executed locally with identical commands against a real disposable PostgreSQL.
- The full-suite skips (363) were not individually triaged; they are the environment-gated baseline selection, and zero failures occurred.
