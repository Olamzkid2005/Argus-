# Argus — Defect Register

Audit date: 2026-12-14. Every defect below was observed in this audit or in the
cited test run. No fix was applied. Severity is the impact on trust in the
assessment result, not the size of the code change.

**Phase 12 update (branch `phase-12/trustworthy-assessment`):** the baseline
records below are unchanged. Phase 12 fixed or partly fixed DEF-001, DEF-003,
DEF-005, DEF-008, DEF-015, DEF-017, DEF-018 and DEF-019, and partly addressed
DEF-002, DEF-007 and DEF-016. DEF-004, DEF-006, DEF-009 to DEF-014 remain open.
See `docs/audits/phase-12-trustworthy-assessment-remediation.md` for the exact
status, files and test results.

**Phase 12.1 update (same branch):** DEF-016 is fixed for the TypeScript resume
path — teardown always disconnects the worker, a failed checkpoint/status/
audit/findings/coverage write is an explicit failure, and the closed-database
and interrupted-run/resume cases have integration tests. DEF-019 is fixed for
one-goal partial proof and for missing completion evidence. Python expected
phases are now explicit, a coverage-gate stop or missing phase cannot produce
`COMPLETED`, persistence failures change the exit code, and resume failures are
finalised. Real TypeScript LLM fallbacks now reach the completion gate.
DEF-014 (pre-existing full-suite failures) is reported, not fixed. DEF-002,
DEF-006 and DEF-007 remain open. See section 9 of the remediation report for
the exact commands and results.

**Phase 12.2 update (branch `phase-12.2/outcome-consistency`):** planner-dropped
phases now reach the fresh completion gate as `capability-missing` gaps with
the exact reason and match resume behaviour. The shared goal ledger removes
the never-concluded assessment goal from finding proof obligations and lets a
fully verified run reach `COMPLETED`; fresh and resume use the same contract.
Disconnect and completion-audit failures now invalidate a clean outcome and
persist `FAILED` when the store is available. Python phase-level `denied` is
`DEGRADED` with phase name and reason; the whole-run authorization refusal
keeps exit code 3. The real-restart test found that SQLite dropped
`verificationResult` and `evidence`; both are now persisted and migrated. See
section 10 of the remediation report for exact tests and remaining limits.

**Phase 12.3 update (branch `phase-12.3/resume-integrity`):** degradation
history is now durable and structured across real process restarts in both
Python and TypeScript. Python replaces the fresh-run assumption with explicit
start/restore ledger semantics, records critical LLM fallback and verification
degradation, non-critical capability/tool omissions and phase failures/skips,
persists the ledger in checkpoints after auto-verify, and restores it on resume.
TypeScript restores and persists the ledger with stable ids, canonical
criticality and non-downgrade dedupe; a missing or corrupt ledger becomes an
explicit non-critical evidence limitation, never a clean result. The TypeScript
resume lifecycle now has one outer cleanup guard covering connect through
finalization, with one disconnect on every path and `FAILED` recorded when the
store is available. A real pre-Phase-12.2 SQLite migration test proves additive
columns, unchanged legacy rows, proof persistence on a legacy finding and safe
repeated migration. Scenarios A–E have direct tests; see section 11 of the
remediation report for exact commands and limits. Full Python and TypeScript
suites were attempted but did not complete; DEF-014 remains open, and DEF-002,
DEF-006 and DEF-007 are unchanged.

**Phase 12.4 update (branch `phase-12.4/completion-finalization`):** two issues
found by independent review of Phase 12.3 are closed. **P1:** a resume whose
saved phases were all terminal used to skip outcome calculation entirely, so an
engagement that crashed after its last phase but before the final write stayed
`INTERRUPTED` while `argus resume` reported success, and its saved degradation
ledger never reached the completion gate. It now shares one finalizer with an
ordinary resume: phase records are populated from the saved rows, the
checkpoint ledger is restored, the worker is disconnected once, and the status
is recomputed through the completion gate and persisted (`COMPLETED`,
`COMPLETED_WITH_GAPS`, `DEGRADED`, or `FAILED` on a disconnect/persistence
failure). **P2:** degradation entries recorded after a phase checkpoint — and
Python's failed/denied/skipped/early-return paths, which recorded an entry with
no checkpoint at all — are now flushed through the existing checkpoint writer
before execution continues; a failed required write is surfaced as `FAILED`
through the persistence contract without replacing the original error. Both are
covered by separate-process, real-SQLite restart tests (Python phase exception,
Python early return, Python terminal failed status, TypeScript LLM fallback,
TypeScript verification degradation, and a required ledger write failure), plus
a focused no-remaining-phase finalization suite asserting the persisted status.
DEF-016 and DEF-019 stay fixed and unchanged in scope; DEF-002, DEF-006 and
DEF-007 are untouched. **DEF-014 is now fixed:** the remaining failures were
non-hermetic Zword tests that asserted "not installed" while the host keeps a
real `~/.local/bin/zword`, plus an inventory document the earlier phases never
regenerated. The Zword tests now narrow the worker's binary search path to the
directories they control, and the inventory is regenerated; the full Python
suite is green (`8720 passed, 391 skipped, 14 xfailed, 0 failed`). See sections
12 and 12.9 of the remediation report for exact commands and results.

## DEF-001 — A failed LLM call is reported as a completed assessment

| Field | Value |
|---|---|
| Component | `llm_service.py`, `llm_client.py`, `orchestrator_pkg/orchestrator.py`, `cli/_local_mode.py` |
| Severity | **Critical** |
| Reproduction | Run `argus assess --local` with the configured LLM endpoint returning 403. |
| Expected | The run fails, or completes with an explicit `degraded` result and a visible limitation in the report. |
| Actual | Exit code 0; engagement status `completed`; log says "All downstream analysis will be placeholder data" and "LLM report generation failed — using fallback report". |
| Evidence | `/tmp/argus-assess-acme.log`; engagement `69edc437-af18-4a76-9499-2553803af44f`; 27 findings, 0 verified. |
| Recommended correction | Treat a non-retryable LLM failure as a run-level degraded outcome. Persist it on the engagement and report, and never print a success summary that hides it. |
| Complexity | M |

## DEF-002 — Seeded weaknesses are missed and not reported as coverage gaps

| Field | Value |
|---|---|
| Component | `orchestrator_pkg/scan.py`, detection phases, `security_coverage/*` |
| Severity | **High** |
| Reproduction | Assess the Acme fixture (8 known weaknesses) with `argus assess --local`. |
| Expected | Detect the weaknesses, or report each untested class as a coverage gap. |
| Actual | No SQLi, IDOR, reflected XSS, open redirect, CORS or exposed `/.env` finding. No coverage-gap statement for them. |
| Evidence | 27-finding JSON at `/tmp/argus-audit-acme.json`; fixture documented in `scenarios/acme-portal/README.md`. |
| Recommended correction | Make app-logic checks an explicit phase with activation criteria; emit "not tested" coverage records for every applicable objective that did not run. |
| Complexity | L |

## DEF-003 — Completed assessment produces no evidence and no verified findings

| Field | Value |
|---|---|
| Component | Python CLI assessment, verification and evidence pipeline |
| Severity | **High** |
| Reproduction | Same run as DEF-001. |
| Expected | Findings carry proof status and evidence, or are clearly marked as unverified candidates in a separate section. |
| Actual | 27/27 findings `UNVERIFIED`, `proof_status` absent, 0 evidence references, no evidence package. The report still lists them as findings. |
| Evidence | `/tmp/argus-audit-acme.json`; `/tmp/argus-acme-report.md`; SQLite findings table. |
| Recommended correction | Separate candidate observations from findings in the output. Run the verifier for supported types and persist evidence references; withhold unsupported types from the report's findings section. |
| Complexity | L |

## DEF-004 — SPEC recall/learning is not connected to the deterministic CLI path

| Field | Value |
|---|---|
| Component | `spec/service.py`, `agent/react_agent.py`, `cli/_local_mode.py`, `orchestrator_pkg/orchestrator.py` |
| Severity | **Medium** |
| Reproduction | Run `argus assess --local` with `ARGUS_FF_SPEC_SELF_LEARNING=1`; no `<spec_recall>` is produced and no outcome is submitted. |
| Expected | The flag enables recall and learning for the assessment path that the CLI actually uses. |
| Actual | SPEC is attached only to ReActAgent in `mcp_server._agentic_plan` / `_replan`. The deterministic orchestrator path never calls it. |
| Evidence | `react_agent.py:1996-2038`, `mcp_server.py` `_spec_attached`, the Acme run log. `argus spec recall … --engagement-id 69edc437… --local` also reports "engagement … has no owning tenant; cross-engagement SPEC recall is refused". |
| Recommended correction | Either document SPEC as agent-path-only, or attach recall/outcome submission to the orchestrator phase boundary. |
| Complexity | M |

## DEF-005 — The scope command and the assessment path disagree on authorization

| Field | Value |
|---|---|
| Component | `tools/effective_scope.py`, `cli/_local_mode.py`, `orchestrator_pkg/orchestrator.py` |
| Severity | **High** |
| Reproduction | From `scenarios/acme-portal`, run `argus scope --check http://127.0.0.1:8080 --local`; then run `argus assess --local ... http://127.0.0.1:8080` with `ARGUS_ALLOW_INTERNAL_TARGETS=1`. |
| Expected | Both commands resolve the same authority. A deny-all scope must stop the assessment. |
| Actual | `scope` reports `deny_all` and "OUT OF SCOPE"; `assess` runs because `_run_phases` places the target in `job["scope"]` and the orchestrator applies it. The scenario's `argus.config.yaml` allowlist is not read by the Python CLI. |
| Evidence | `argus scope --check` output; successful Acme assessment; `orchestrator.py:417-435`. |
| Recommended correction | Resolve the run scope through `resolve_effective_scope` (or the same parser) before dispatch. Reject a job scope that widens the resolved authority. |
| Complexity | M |

## DEF-006 — Host-level scope lets a web assessment reach unrelated local services

| Field | Value |
|---|---|
| Component | `tools/scope_validator.py`, recon/scan pipeline |
| Severity | **Medium** |
| Reproduction | Assess `http://127.0.0.1:8080`; the run produces findings on `127.0.0.1:5432` and `127.0.0.1:6379`. |
| Expected | A URL target authorizes that service, or port expansion is an explicit, reported decision. |
| Actual | Ports of the same host are treated as in scope and scanned without a visible scope decision. |
| Evidence | Findings "Postgres default logins", "Redis default logins", "Postgresql unauthenticated access". |
| Recommended correction | Make host-vs-port scope explicit. Report every expanded destination in the authorisation journal. |
| Complexity | M |

## DEF-007 — Missing tools do not degrade the reported coverage

| Field | Value |
|---|---|
| Component | `tools/health_checker.py`, `tool_definitions.py`, scan phases |
| Severity | **Medium** |
| Reproduction | Run `argus health`; 8 tools are unavailable and 10 degraded. Then run an assessment. |
| Expected | The report names phases/tools that could not run and the objectives they left untested. |
| Actual | Health reports the gap, but the assessment report does not connect missing tools to coverage. |
| Evidence | `argus health`: 58 healthy, 10 degraded, 8 unavailable (76 total). Missing: `attack-graph`, `compliance-check`, `credential_replay`, `intelligence-engine`, `post_processing`, `report-generator`, `ai_surface_detected`, `internal_probe`. |
| Recommended correction | Feed tool availability into the coverage engine and the report's limitations section. |
| Complexity | M |

## DEF-008 — Non-TTY runs auto-approve actions

| Field | Value |
|---|---|
| Component | `workflows/approval.ts`, workflow runner |
| Severity | **Medium** |
| Reproduction | Run the TS integration/assessment flow without a TTY. |
| Expected | Approval policy either requires an explicit pre-authorization or refuses. |
| Actual | Log: `[approval] tool=masscan approved=true source=non-tty-approve — Auto-approved (non-TTY): phase was already approved`. |
| Evidence | TS integration log from this audit. |
| Recommended correction | Make non-TTY approval an explicit, recorded operator decision scoped to the engagement and phase, not an inferred default. |
| Complexity | S–M |

## DEF-009 — Documentation and tool counts are stale

| Field | Value |
|---|---|
| Component | `README.md`, tool registry documentation |
| Severity | **Low** |
| Reproduction | Compare README ("74 YAML definitions", "82 ToolDefinitions") with the tree (85 YAML, 93 `tool_definitions.TOOLS` entries, 89 TS definition entries). |
| Expected | Documentation matches the repository. |
| Actual | Counts differ. The two CLI surfaces also differ (`findings`/`config` exist only in the TS CLI), and the Python and TS tool inventories differ (93 vs 89). |
| Evidence | Update (HEAD `5eadea0a`): `ls tools/definitions/*.yaml \| wc -l` = 85; `len(tool_definitions.TOOLS)` = 93; `grep -c "name:" Argus-Tui/.../tool-definitions.yaml` = 89. A raw `MCPServer.get_tools()` before its declared-registry merge returns only the 85 YAML tools. |
| Recommended correction | Generate the counts and command tables, or state the surface each command belongs to. |
| Complexity | S |

## DEF-010 — Evidence verification test is skipped in the default environment

| Field | Value |
|---|---|
| Component | `test/argus/unit/commands/evidence` |
| Severity | **Low** |
| Reproduction | Run `bun test test/argus/unit test/argus/integration`. |
| Expected | Package creation and verification run. |
| Actual | `(skip) … creates and verifies a valid package successfully (requires encryption-free env)`. |
| Evidence | TS run: 2,445 pass, 2 skip, 0 fail. |
| Recommended correction | Provide a deterministic encryption-free fixture so the end-to-end package check runs in the default suite. |
| Complexity | S |

## DEF-012 — A parsed finding is stored with endpoint `UNKNOWN`

| Field | Value |
|---|---|
| Component | nikto parser / finding normalization (`tool_core/parser`, `reporting/normalizer.ts`) |
| Severity | **Low** |
| Reproduction | Run the Acme assessment and inspect finding `37c66b44-07db-4006-95b9-ba34be6f2fdf`. |
| Expected | The finding carries `http://127.0.0.1:8080/`; its own evidence message starts with `/:`. |
| Actual | `endpoint` is `UNKNOWN`, so the report cannot place the finding on an asset. |
| Evidence | `/tmp/argus-audit-acme.json` entry 27. |
| Recommended correction | Fix the nikto field mapping and reject an `UNKNOWN` endpoint at persistence, or keep it as a parser warning rather than a finding. |
| Complexity | S |

## DEF-013 — Cross-tool duplicates are persisted

| Field | Value |
|---|---|
| Component | `finding_persistence_service.py`, `engagement/finding-identity.ts` |
| Severity | **Low** |
| Reproduction | The same assessment stores two identical “Discovered endpoint” rows for `/static/portal.css` and two for `/`. |
| Expected | One finding per distinct asset/weakness, or an explicit per-source grouping. |
| Actual | The dedup key includes `source_tool`, so katana and gospider rows coexist. |
| Evidence | 27-finding JSON: duplicate `DISCOVERED_ENDPOINT`/`CRAWLED_ENDPOINT` rows. |
| Recommended correction | Deduplicate discovery-class findings across tools while keeping provenance as a list. |
| Complexity | S |

## DEF-014 — The full Python suite is not green on the audit host

| Field | Value |
|---|---|
| Component | `argus-workers/tests` |
| Severity | **High** (it removes regression confidence for the whole backend) |
| Reproduction | `cd argus-workers && ./venv/bin/python -m pytest tests -q --tb=short --timeout=120 -p no:cacheprovider` |
| Expected | A green suite, or failures isolated to documented infrastructure. |
| Actual | **9,894 passed, 29 failed, 3 errors, 102 skipped, 14 xfailed** in 26 min 20 s; exit 1. |
| Evidence | `/tmp/argus-audit-pytest-full3.log`; breakdown in `TEST-COVERAGE-REPORT.md` §3a. |
| Status (Phase 12.4) | **Fixed.** Zword tests isolate the tool search path (`tests/helpers/tool_search_path.py`); the inventory is regenerated; the full suite is green — `8720 passed, 391 skipped, 14 xfailed, 0 failed` in 1210.52 s. |
| Cause groups | 21 Zword tests (8 non-hermetic against the host `~/.local/bin/zword`; 13 cannot read `engagements` in the test DB); 4 real-HTTP provenance rejections of old fixtures; 3 Stage-4 local-file eslint refusals; 1 web-scanner audit count; 3 verification-contract setup errors (`relation "engagements" does not exist`). |
| Recommended correction | Make the Zword tests isolate the binary search path; provide the migrated `engagements` table to DB-backed tests (or skip explicitly with a reason); update provenance fixtures to stamp `real_http`; decide whether a local-file analyzer target is authorized (code path or test expectation); make the web-scanner audit assertion count the intended requests. |
| Complexity | M |

## DEF-011 — Full Python suite has environment-dependent skips

| Field | Value |
|---|---|
| Component | `argus-workers/tests` |
| Severity | **Low** |
| Reproduction | Run the full Python suite on this host. |
| Expected | Skips are limited to genuinely unavailable external infrastructure and are visible in the summary. |
| Actual | Skips are present; the final count is in `TEST-COVERAGE-REPORT.md`. Some modules are documented as "needs PostgreSQL/Redis/Docker". |
| Evidence | pytest run started by this audit; see the test report. |
| Recommended correction | Keep the documented requirements in the inventory; publish a skip reason for every skipped test in CI artefacts. |
| Complexity | S |

## DEF-015 — The CLI verification phase calls `finding_verifier` without its required argument

| Field | Value |
|---|---|
| Component | `Argus-Tui/.../planner/executor.ts` tool-argument construction; `tools/definitions/finding_verifier.yaml`; `tools/run_finding_verifier.py` |
| Severity | **High** (the only verification step in a normal assessment can never run) |
| Reproduction | Resume or complete an engagement that reaches the `verification` phase (`argus resume ENG-mxnqsuj4-1` after an interrupted Acme run). |
| Expected | The verifier receives the finding and its type (the wrapper requires `--target` and `--finding-type`) and re-tests the candidate. |
| Actual | The phase dispatches `finding_verifier` with only the target. The wrapper exits with `error: the following arguments are required: --finding-type`. The phase is marked PARTIAL, the run is marked degraded, and **0 of 63 findings are verified**. |
| Evidence | `/tmp/audit-ts-resume.log` lines 56–59, 72–77; `engagement.db` `audit_log` `RUN_DEGRADED`; all 63 findings remain `PENDING`, `evidence_packages` = 0. |
| Recommended correction | Have the verification phase select candidate findings and pass `--finding-type`/`--endpoint`/`--payload` per finding (or make the definition a phase-level driver that iterates them), and fail the phase rather than silently degrading when no candidate is adapted. |
| Complexity | M |

## DEF-016 — An interrupted CLI run loses its final persistence and the report disagrees with the store

| Field | Value |
|---|---|
| Component | `Argus-Tui/.../workflow-runner.ts` teardown, `EngagementStore`, `commands/assess.ts` audit bundle |
| Severity | **High** (the persisted result and the published report can differ) |
| Reproduction | Run `argus assess http://127.0.0.1:8080 --deterministic --autonomous`; send SIGTERM at the phase boundary immediately after the last phase. |
| Expected | Either the run finishes and persists once, or the interruption keeps a consistent checkpoint and reports the partial state. |
| Actual | The run prints `✓ Assessment complete — 86 total finding(s)`, then `✗ Error: Cannot use a closed database`, `✗ Failed to persist results`, `✓ Assessment failed`, and the engagement becomes `INTERRUPTED`. The audit bundle records **86 reported vs 58 persisted**, 39 missing from the database, 11 unexpected in it, 42 evidence mismatches, `consistent: false`; the report is generated from the 58-row partial store. |
| Evidence | `/tmp/audit-ts-assess2.log` lines 924–931; `audit-bundle.json.findings.reconciliation` (`reported: 86`, `persisted: 58`, `consistent: false`). |
| Recommended correction | Let assessCommand own the store lifetime until report + bundle are written, or re-open the store for the report; make SIGTERM wait for the current phase boundary rather than closing the DB mid-teardown; surface the reconciliation failure in the report, not only the bundle. |
| Complexity | M |

## DEF-017 — `--deterministic` still invokes LLM phase-complete analysis and waits 20 s per phase

| Field | Value |
|---|---|
| Component | `mcp_server.handle_phase_complete`, `commands/assess.ts` |
| Severity | **Medium** (deterministic mode is not LLM-free; a dead provider adds ~20 s per phase) |
| Reproduction | Run the deterministic command above with the provider unreachable. |
| Expected | Deterministic mode uses the deterministic progression without an LLM round-trip, or states that phase-complete analysis is still LLM-assisted. |
| Actual | Every phase logs `LLM analysis: …` and, once per phase, `Phase-complete analysis exceeded 20s — using the deterministic progression`; the audit log records `PHASE_COMPLETE_FALLBACK` alongside `PHASE_COMPLETE_LLM`. |
| Evidence | `/tmp/audit-ts-assess2.log` lines 176, 227, 246, 334, 391, 406; worker log lines 732, 761–843; audit event `PHASE_COMPLETE_FALLBACK`. |
| Recommended correction | Skip `phaseComplete` in deterministic mode (or gate it behind a flag), and do not label a fallback as LLM analysis. |
| Complexity | S |

## DEF-018 — Two suites depend on host environment: scope tests fail under the shipped `.env`; the `/spec` test fails with a real `~/.argus`

| Field | Value |
|---|---|
| Component | `tests/test_run_scope_publication.py`; `Argus-Tui/.../test/argus/unit/commands-spec.test.ts` |
| Severity | **Low** (test reliability; a green suite is not reproducible) |
| Reproduction | With the repo `.env` exported (`ARGUS_ALLOW_UNSCOPED=1`): `pytest tests/test_run_scope_publication.py` → **6 failed, 22 passed**. With `DATABASE_URL` exported or `~/.argus/run-engagement.json` present: `bun test test/argus/unit/commands-spec.test.ts` → **3 failed** (1 without `DATABASE_URL`). |
| Expected | The suites pin the environment they assert against. |
| Actual | `run_scope_publication` expects no unscoped allowance but inherits `ARGUS_ALLOW_UNSCOPED=1`; `commands-spec.test.ts` deletes `DATABASE_URL` only at module load, restores it in `afterEach`, and never clears `HOME`/`~/.argus`, so later cases see a different local/tenant context. |
| Evidence | 6 failures with `env | grep ARGUS_ALLOW_UNSCOPED` set; `env -u ARGUS_ALLOW_UNSCOPED` → 28 passed. `HOME=/tmp/argus-emptyhome env -u DATABASE_URL bun test …` → 12 passed; default run → 3 failed. |
| Recommended correction | Add both variables to the conftest restore/clear set; in the TS test, restore the deleted value after *all* cases (not after each) or delete it in `beforeEach`, and set `HOME`/`ARGUS_DATA_DIR` to a temp dir. |
| Complexity | S |

## DEF-019 — A `COMPLETED` TS engagement can still have zero evidence, zero verified findings and an unproven goal

| Field | Value |
|---|---|
| Component | TS `verification` phase, `workflow-runner` completion, goal conclusion, evidence collector |
| Severity | **High** (extends DEF-003 to the TS path and to the `COMPLETED` state) |
| Reproduction | After DEF-015's resume, the engagement status becomes `COMPLETED`. |
| Expected | `COMPLETED` means verification ran (or states it did not) and findings carry proof/evidence; an open goal is visible as open. |
| Actual | Status `COMPLETED`; 63/63 findings `PENDING`; `evidence_packages` = 0; `artifacts` = 0; intelligence reports `0/0 verified`, `0/1 goal(s) proven`; the only signal is one degraded step in the report. |
| Evidence | `argus.db` engagement row `COMPLETED`; `engagement.db` findings/statuses; `audit-bundle.json.intel` (`verificationsConfirmed: 0`, `goalsProven: 0`). |
| Recommended correction | Make the run outcome reflect goal proof (e.g. `COMPLETED_WITH_GAPS`), and do not call a phase sequence complete when its verification distinct from the report's degraded-coverage note failed to analyse any finding. |
| Complexity | S–M |
