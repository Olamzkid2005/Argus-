# Argus — Test Coverage Report

Audit date: 2026-12-14. Host: macOS. Commands were run from the repository root
unless a different directory is shown. No test, marker or assertion was changed.

## 1. Discovery

| Suite | Discovery result |
|---|---|
| Python backend (`argus-workers/tests`) | **10,042 tests collected** in 24.5 s; 621 test modules on disk |
| TypeScript Argus tests (`Argus-Tui/packages/opencode/test/argus`) | 171 test files in the directory tree; 163 files selected for the unit+integration run |
| TypeScript browser egress | 2 files, 13 tests |
| CI workflows | 5 workflow files inspected |

The Python inventory (`docs/testing/test-inventory.md`) lists 602 modules and 15
groups. The tree currently has 621 test modules; the inventory is generated and
may lag the tree. `tests/test_test_grouping.py` enforces classification.

## 2. TypeScript results (executed)

### Unit + integration

```bash
cd Argus-Tui/packages/opencode
bun test test/argus/unit test/argus/integration --timeout 30000
```

- Files: **163**
- Tests: **2,447**
- Passed: **2,445**
- Failed: **0**
- Skipped: **2**
- Duration: **237.19 s**
- Assertions: 12,404 `expect()` calls

Skipped tests (environment-conditional, not failures):

1. `resume validation > resumeCommand returns success message for RUNNING engagement`
2. `evidenceCommand > verify-package > creates and verifies a valid package successfully (requires encryption-free env)`

The integration run launched the real MCP worker and executed assessment phases,
including `api_discovery` and a verification phase. It also showed non-TTY
auto-approval of `masscan` and `sn1per`, and skipped Playwright credential
verifiers because no attacker/victim credentials were configured.

### Real-Chromium browser egress

```bash
bun test test/argus/browser-egress --timeout 60000
```

- Files: **2**
- Tests: **13**
- Passed: **13**, failed **0**
- Duration: **97.10 s**
- Assertions: 71

Covered: attestation, in-scope navigation, out-of-scope navigation, fetch/XHR/
subresources, direct IP/loopback/private/IPv6/metadata, WebSocket, form
submission, redirect escape, service worker, killed-browser invalidation,
strict engine stop, host-level grant.

### Type check

`bun typecheck` (`tsgo --noEmit`) exited **0**.

## 3a. Python failure detail

| Group | Count | Tests | Cause (from the traceback) |
|---|---|---|---|
| Zword resolution/backend | 8 | `test_zword_resolution.py`, `test_zword_backend.py` | The host has `/Users/mac/.local/bin/zword` (0.2.0). Tests that simulate a missing binary still resolve the host install, so `available` is True when the test expects False, and the resolver prefers the host binary over the test PATH. The tests are not hermetic against a host install. |
| Zword MCP integration | 13 | `test_zword_mcp_integration.py` | The engagement policy lookup runs `SELECT metadata->'engagement_policy' FROM engagements`, but the test database has no `engagements` table, so every call is refused. |
| Goal semantics | 3 | `test_goal_semantics.py` | The persisted CONFIRMED finding is downgraded to PENDING: "no real-HTTP attestation: the verification did not record that it contacted the target". The test fixture does not stamp `real_http`. |
| Stage 4 real boundary | 3 | `test_stage4_real_boundary.py` | The egress policy refuses `eslint` when its target is a local file path ("scheme-less target with a path … cannot be authorized"), so no findings are produced and the test raises `KeyError: 'findings'`. |
| Shared intelligence (PG) | 1 | `test_shared_intelligence_pg.py` | Same real-HTTP provenance guard: expected `verified`, observed `observed`. |
| Web scanner egress audit | 1 | `test_web_scanner_egress_paths.py` | The audit journal recorded 17 `attempted` phases where the test expects 2. |
| Verification contract setup | 3 errors | `test_verification_contract.py` | `psycopg2.errors.UndefinedTable: relation "engagements" does not exist` in the fixture that inserts an engagement. |

These failures were not fixed. They are evidence for the defect register
(DEF-014) and for the coverage gaps in section 5.

## 3. Python results (executed)

### Full suite, run 1 (interrupted)

```bash
cd argus-workers
./venv/bin/python -m pytest tests -q --tb=short --timeout=120 -p no:cacheprovider
```

- Reached **91%** of collected tests in about 28 minutes.
- **0 FAILED / 0 ERROR** lines at the point of interruption.
- The run was killed when the supervising wait command was interrupted by the
  operator. It produced no final summary, so it is not counted as a completed
  suite.

### Full suite, complete run

```text
29 failed, 9894 passed, 102 skipped, 14 xfailed, 83 warnings, 3 errors
in 1580.85s (0:26:20), exit code 1
```

| Metric | Value |
|---|---|
| Tests collected | 10,042 |
| Passed | **9,894** |
| Failed | **29** |
| Errors (setup) | **3** |
| Skipped | **102** |
| Expected failures | **14** |
| Warnings | 83 |
| Duration | 26 min 20 s |
| Exit code | 1 |

The suite is **not green**. The failures fall into five groups:

### Targeted command-level checks

| Check | Result |
|---|---|
| `argus doctor` (TS CLI) | **12 passed**, 3 warnings, 0 failed |
| `argus health` (Python CLI) | 58 healthy, 10 degraded, 8 unavailable of 76 probed |
| `argus assess --local` (Acme fixture) | Exit 0; 27 findings; 0 evidence; 0 verified |
| `argus report` (Markdown) | Rendered all 27 findings |
| `argus scope --check` | Out-of-scope and internal targets denied as designed |
| `argus spec stats/list` without tenant | Refused: tenant context required |
| `python scripts/generate_tool_defs.py --check` | **PASS** — generated tools consistent with YAML |
| `ruff check .` | **BLOCKED** — `ruff` is not installed in the worker venv |
| `bun typecheck` | **PASS** (exit 0) |

## 4. Skips and environment dependencies

Observed skip sources:

- Python tests marked `requires_db`, `requires_redis`, `docker`, `e2e` or
  platform-specific. PostgreSQL and Redis were reachable on this host, but
  Docker was not exercised and Linux-only tests cannot run on macOS.
- TypeScript evidence package test requires an encryption-free environment.
- TypeScript resume test is conditional on engagement state.

The full-suite skip count is in the completed summary. Skips were not removed
or converted to passes.

## 5. Test quality observations

- **Unit tests are numerous and often mock-heavy.** `test/argus/unit/z-mocked`
  exists, and many Python tests patch the LLM, tool runner or repositories. That
  is appropriate for unit scope, but it is not behavioural proof.
- **Integration is real in the places that matter most.** The TS integration
  suite spawns the actual Python MCP worker, and the browser-egress suite
  launches real confined Chromium. The Python suite includes PostgreSQL-backed
  graph, scope and verification tests.
- **Assertions generally check outcomes, not just exit codes.** The browser
  suite checks sentinel reachability and attestation contents; SPEC tests check
  record state, reuse eligibility and lineage; scope tests check denial reasons.
- **End-to-end gaps remain.** No test in this audit proved: adaptive replanning
  from a live observation, SPEC improving a second assessment, a manual
  interrupt/resume, an encrypted engagement through evidence retrieval, or the
  Celery graph drain against a live worker.
- **Determinism was not measured.** CI runs three randomized collection orders
  in `lint.yml`; this audit did not run them.
- **Coverage percentage was not measured.** CI's `python-full-suite.yml` runs
  pytest with `--cov` and enforces `diff-cover --fail-under=60` on pull requests.
  No local coverage report was produced for this audit.

## 6. CI audit (inspection only)

`lint.yml` runs: TypeScript smoke, typecheck, oxlint, the Argus unit/integration
suite (real browser suites excluded), Python ruff, Python unit tests (excluding
DB/Redis/E2E/Docker), a PostgreSQL graph-repository job that fails on skips, a
persisted-scope PostgreSQL job that fails on skips, randomized collection-order
shards, tool-definition consistency checks, fixture smoke/full, lockfile sync
and YAML validation.

`python-full-suite.yml` runs the full Python suite on Ubuntu with Playwright,
Redis and coverage, and requires the diff coverage threshold.

`egress-linux.yml` and the two encryption workflows target platforms that were
not available here.

CI was **not executed** in this audit. It is reported as present and correctly
scoped by inspection, not as passing.

## 7. Complete Python run — final summary

Run started 2026-12-14 20:56 local time and finished in 26 min 20 s:
**9,894 passed, 29 failed, 3 errors, 102 skipped, 14 xfailed**. Exit code 1.

A green suite is therefore not a property of this checkout on this host. The
largest group (21 tests) is Zword: 8 are non-hermetic against the host binary
and 13 cannot reach an `engagements` table in the test database. The next group
(4 tests) is the real-HTTP provenance rule rejecting fixtures that do not stamp
it. Three Stage-4 tests fail because a local-file eslint target is refused by
the egress policy. The rest are a web-scanner audit count mismatch, three
goal-semantics expectations, and three verification-contract setup errors.

None of these failures were suppressed, skipped or edited.
