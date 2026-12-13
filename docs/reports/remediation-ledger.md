# Remediation ledger

Engineering workstream for defects found during operator live tests. Newest entries on top inside each section. History is append-only.

Batch: `2026-12-12`
Branch: `fix/remediation-2026-12-12`
Base: `origin/master` at `573552bd`

## Entries

Phase 11 batch (`2026-12-12`, branch `fix/phase-11-reliability-baseline`, base
`c52084bd`) adds BUG-008 and BUG-009 below and closes BUG-005. Validation lines
record the command and the environment it ran in; `requires_db` suites are not
executed by CI (`-m "not requires_db"`), so their results are local PostgreSQL
runs and are marked as such.

### BUG-010 — a corrupt persisted scope was read as "no scope recorded" (PR #89 review, P1)

- Reported: 2026-12-12 (independent review of PR #89)
- Symptom: a non-empty but unparseable `authorized_scope` value returned `None` from the parser, so the resolver treated corruption as an absent scope and `ARGUS_ALLOW_UNSCOPED=1` authorized targets the engagement had restricted.
- Category: AUTHORIZATION (fail-open on corruption)
- Priority: P1
- Reproduction: on a real row with `authorized_scope = '"corrupt-scope"'`, `resolve_effective_scope` returned `source=explicit_unscoped_override, authorized=True` and `ToolRunner._scope_block_reason("http://evil.example/x")` returned no denial.
- Root cause: the parser answered `dict | None`; "unusable" and "absent" collapsed into the same `None`, and every reader treated `None` as permission to fall through to the environment.
- Fix: typed authority. `PersistedScope` carries `missing` / `valid` / `invalid` / `unavailable`; only `missing` may fall through. `EngagementService.load_authorized_scope_record`, `effective_scope.resolve_effective_scope`, `ToolRunner._scope_authority`, `runtime/engagement_policy` and both orchestrator scope sites use it. A corrupt higher-precedence value stops there rather than honouring a stale legacy key; a read failure is `unavailable`, never `missing`. A local `ENG-…` id remains a known absence and is never queried.
- Regression test: `tests/test_scope_persisted_engagement.py` (real PostgreSQL: valid wins, malformed denies, read failure denies, override cannot reopen, all readers agree, missing scope still honours the documented development override) and `tests/test_persisted_scope_parser.py` (every parser/reader branch, no database).
- Validation: `pytest tests/test_scope_persisted_engagement.py` → 26 passed; `pytest tests/test_persisted_scope_parser.py` → 40 passed; combined scope/policy batch → 540 passed; `pytest` with no environment override and a fresh migrated PostgreSQL → 32 passed, 0 skipped.
- CI: new `Python Workers (persisted scope, PostgreSQL)` job runs both DB suites, exports no authorization override, and fails if any test skips.
- Status: FIXED

### BUG-008 — a persisted engagement scope was invisible, so ARGUS_ALLOW_UNSCOPED replaced it (issue #36)

- Reported: 2026-12-01 (PR #35 review, item 6), open as issue #36
- Symptom: a run with a recorded `authorized_scope` could be authorized by an environment override, and `resolve_effective_scope` reported `explicit_unscoped_override` while a scope was on the engagement.
- Category: AUTHORIZATION (fail-open)
- Priority: P1
- Reproduction: on a real PostgreSQL row with `authorized_scope = {"domains":["lab.local"]}`, `EngagementService.load_authorized_scope` returned `None`, `resolve_effective_scope` returned `deny_all`, and with `ARGUS_ALLOW_UNSCOPED=1` it returned `explicit_unscoped_override, authorized=True`. Out-of-scope was therefore allowed.
- Root cause: three readers disagreed about where the scope lives. `ToolRunner` read the `authorized_scope` column, `EngagementService.load_authorized_scope` and `effective_scope._read_recorded_scope` read `metadata->>'authorized_scope'`, which `EngagementRepository` never writes. The resolver fell through to the environment sources.
- Fix: one parser (`parse_persisted_scope`, in `engagement_service`) with one precedence — column → `metadata.authorized_scope` → `metadata._authorized_scope` — used by all three readers. An empty object/list means "no scope recorded"; a legacy list of allowed targets is read as domains rather than discarded. No enforcement was relaxed; the change only adds denials.
- Regression test: `tests/test_scope_persisted_engagement.py` (real PostgreSQL, no environment authorization). In-scope allowed, out-of-scope denied, missing scope fails closed, `ARGUS_ALLOW_UNSCOPED` cannot bypass a persisted denial, removing the stored scope makes the previously-allowed target fail, and both readers agree on the source. The Workflow A integration test no longer sets the override.
- Validation: `pytest tests/test_scope_persisted_engagement.py -q` → 15 passed with `ARGUS_ALLOW_UNSCOPED` unset; `pytest tests/test_autonomy_workflows_integration.py -q` → 6 passed; `pytest tests/test_effective_scope.py tests/test_scope_validator.py tests/test_scope_fail_closed.py tests/test_scope_integration.py -q` → 163 passed.
- Status: FIXED (awaiting PR review)

### BUG-009 — a failed run attachment exited 0 and looked like a clean success

- Reported: 2026-12-12 (Phase 11 audit of the BUG-004 chain)
- Symptom: when `delegate_shim.py` could not attach a run to its engagement, it printed the reason on stderr and exited 0. The TUI discards a successful child's stderr, so the operator and the model saw a clean scan with findings — indistinguishable from a run whose findings were persisted.
- Category: EVIDENCE / silent failure
- Priority: P1
- Reproduction: forced a real persistence failure (configured store path is a directory) and observed exit 0 with the findings on stdout.
- Root cause: the attach failure was treated as a diagnostic rather than part of the tool's outcome.
- Fix: the shim exits 3 when the scan succeeded but the attachment failed (a persistence failure, not a tool failure). The registry runner maps exit 3 for `delegate_shim.py` to `success: true` with the reason in `error`, which `formatRegistryResult` renders as "completed with issues". Other non-zero exits are still failures, and a shim run without an engagement id is unchanged.
- Regression test: `tests/test_run_engagement.py` (exit 3 + reason on stderr + findings intact; no engagement id exits 0; every persisted `evidence_file` resolves; re-attaching upserts one row) and `test/argus/unit/tool/argus-tools.test.ts` (exit 3 stays a success in the sync and async paths and reaches the model; exit 2 still fails).
- Validation: `pytest tests/test_run_engagement.py -q` → 8 passed; `bun test test/argus/unit/tool/argus-tools.test.ts` → 46 passed.
- Status: FIXED (chain still needs a live retest)

### BUG-001 — ai-surface misses known OpenAPI paths

- Reported: 2026-12-12 (live recon report, VulnBank)
- Symptom: `ai-surface` reported "no openapi.json" while `/static/openapi.json` was retrievable.
- Category: TOOL FAILURE
- Priority: P2
- Reproduction: confirmed from the run artifact. Tool output claims a clean negative after probing only 4 paths.
- Root cause: `argus-workers/tools/scripts/delegate_shim.py` `AI_PATHS` contains only `/.well-known/ai-plugin.json`, `/openapi.json`, `/v1/models`, `/api/tags`. No discovery from the page, and no common spec locations such as `/static/openapi.json`.
- Fix: `AI_PATHS` now probes `/static/openapi.json`, `/api/openapi.json` and `/swagger.json` in addition to the four original paths; the negative message names every path checked. Commit `4ccef5af`.
- Regression test: `tests/test_delegate_shim.py::test_ai_surface_finds_static_openapi_spec`.
- Validation: `pytest tests/test_delegate_shim.py -k ai_surface -q` → 4 passed, 67 deselected. Not yet retested in a live run.
- Status: NEEDS OPERATOR RETEST

### BUG-002 — testssl reports a clean negative when no handshake occurred

- Reported: 2026-12-12 (live recon report, VulnBank)
- Symptom: tool output said "no issues reported by openssl ... Clean negative", while also saying no TLS handshake succeeded. The coordinator had to correct it in prose.
- Category: REPORTING (incorrect security result)
- Priority: P1
- Reproduction: confirmed from the run artifact. `run_testssl` on a host that never completes a handshake returns the shared `negative()` finding, which always uses confidence `high` and the title "no issues reported".
- Root cause: the no-handshake branch reused `negative()`. That helper cannot express "the check did not run". The two states were collapsed into one.
- Fix: added `inconclusive()` in `delegate_shim.py`; the no-handshake branch now emits `TESTSSL_INCONCLUSIVE`, severity `info`, confidence `low`, with an explicit limit in the description. Added the type to the finding allowlist.
- Regression test: `tests/test_delegate_shim.py::test_tls_probe_without_handshake_is_inconclusive_not_a_clean_negative`.
- Validation: `pytest tests/test_delegate_shim.py tests/test_testssl.py -q` → 74 passed, 1 warning, 0 failed (146s). Includes the new regression test. Not yet retested in a live run.
- Status: NEEDS OPERATOR RETEST

### BUG-003 — TUI command sync set omits blitz, spec and encryption

- Reported: 2026-12-12 (operator asked why `/blitz` had no autocomplete match)
- Symptom: `ARGUS_TUI_COMMANDS` in `prompt/index.tsx` is documented as "must be kept in sync" but lacks `blitz`, `spec`, `encryption` and `encrypt`.
- Category: UX / CONFIGURATION
- Priority: P3
- Reproduction: static. The set and `getArgusTuiCommands()` differ.
- Impact: dispatch can route these slashes to a server command if one with the same name exists. It does not cause the empty autocomplete. That was Argus mode not being set.
- Fix: `ARGUS_TUI_COMMANDS` now includes `blitz`, `spec`, `encryption` and `encrypt`, matching every slash in `getArgusTuiCommands()`.
- Regression test: none yet. The set is module-local to `prompt/index.tsx`; the sync check would need it exported or a TUI render test per slash.
- Validation: compared the set with `getArgusTuiCommands().flatMap((c) => c.slashes)` (26 slashes, all present). `bun test test/cli/tui/argus-slash-command.test.ts` passes.
- Status: FIXED (no regression test)

### BUG-004 — TUI recon runs leave no engagement or evidence records

- Reported: 2026-12-12 (evidence audit of the first recon)
- Symptom: the completed recon produced a report that says observations are evidence-linked, but no engagement, finding or evidence artifact exists. Only the session transcript and one tool-output file are stored.
- Category: EVIDENCE
- Priority: P1
- Reproduction: confirmed. `~/.argus/evidence` does not exist; the reports carry no artifact IDs; the run has no engagement ID.
- Root cause: `/assess` creates an engagement, but the free-form run path executes every native tool as a bare subprocess. `src/tool/argus-tools.ts` built the child environment with no engagement id, and `delegate_shim.py` printed its findings and exited — nothing stored them, and nothing wrote evidence.
- Fix: one engagement per run, created once per target and reused. New `src/argus/engagement/run-context.ts` opens it in the Python store (`tools/run_engagement.py`: `engagements` row with `org_id`, same file the CLI and SPEC tenant resolver read) and records the id in `<data>/run-engagement.json`. `argus-tools.ts` passes `--engagement-id` to `delegate_shim.py`/`run_agent_tool.py` and `ARGUS_ENGAGEMENT_ID` to every child. `delegate_shim.py` accepts `--engagement-id` (defaults to `ARGUS_ENGAGEMENT_ID`) and, in `attach_to_engagement`, writes the run's full output to `<data>/evidence/<engagement>/<tool>-<utc>.json`, adds `evidence_file` to each finding, and upserts the findings into the same engagement. A persistence failure is reported on stderr and never turns a completed scan into a failed tool. `/spec` now runs the CLI in `--local` mode and names the run's engagement, so the tenant resolves instead of returning "a tenant context is required".
- Regression test: `tests/test_run_engagement.py` — one engagement reused, findings and evidence file stored, tenant resolves to `local`, and `delegate_shim.py` attaches through the CLI flag.
- Validation: `pytest tests/test_run_engagement.py -q` → 4 passed. Chain check on a temp store: `tools/run_engagement.py` created the engagement, `delegate_shim.py --tool ai-surface --engagement-id` stored 1 finding plus its evidence file, and `cli.main spec list --local --engagement-id` exited 0 with `[]`. `bun build` of the three changed TS files succeeded. The TS typecheck script (`tsgo --noEmit`) cannot run in this environment: the installed tsgo rejects `-noEmit`. Not yet retested in a live TUI run.
- Follow-up: `test/argus/unit/commands-spec.test.ts` still asserted the pre-fix `/spec` argv and read the machine's environment. It now pins the environment, expects `--local`, and covers run-engagement naming, operator override and the PostgreSQL case: `bun test test/argus/unit/commands-spec.test.ts` → 11 passed.
- Limit: `/spec` now has a tenant, but the catalogue stays empty until the run writes a SPEC experience. The free-form path still does not call the learning loop, so it prints "No experiences recorded yet".
- Phase 11 update (2026-12-12): the chain is now covered end to end by tests, and one silent-failure defect was found and fixed in it (BUG-009). Audit result: one engagement per run is created once per target and reused (`run-context.ts`), the id reaches every child two ways (`--engagement-id` and `ARGUS_ENGAGEMENT_ID`), `attach_run` writes `evidence/<engagement>/<tool>-<utc>.json` before upserting, every persisted finding carries an `evidence_file` that resolves, re-attaching upserts on `(engagement_id, endpoint, type, source_tool)`, and the CLI report reads the same `assessments.db` the run wrote. **Still not exercised by a live run** — validation remains synthetic. See `docs/reports/phase-11-operational-baseline.md`.
- Status: NEEDS OPERATOR RETEST

### BUG-007 — SPEC cannot keep an operator's stated meaning for a phrase

- Reported: 2026-12-12 (operator: "when I say upload my picture I mean takeover")
- Symptom: SPEC only stored procedures learned from verified evidence. An operator's meaning for their own words had no record kind, so it could not be kept, listed or recalled. The agent re-derived the interpretation every run.
- Category: COVERAGE (learning model)
- Priority: P2
- Reproduction: `argus spec list --kind intent` was not a valid kind; the catalogue had two record kinds, `experience` and `diagnostic`.
- Root cause: the knowledge model had no place for tenant-owned meaning. Adding it as an `experience` would have presented an operator's word as verified evidence.
- Fix: new record kind `intent` (`spec/models.py`), new `spec/intent.py` (record, deduplicate, match), `SpecService.learn_intent`, a `spec remember --phrase --meaning --engagement-id` CLI command, and an `<spec_operator_intent>` block that recall adds when a phrase matches the objective. Intents are tenant-scoped, never reusable baselines, never counted as verification, and every render says they grant no authorization.
- Regression test: `tests/test_spec_intent.py` — recorded with an authoritative tenant, duplicate is one record, recall shows the meaning and still reports zero applicable procedures, another tenant reads nothing, stats count intents apart from experiences, and the CLI prints `SPEC updated`.
- Validation: `pytest tests/test_spec_intent.py tests/test_spec_cli.py tests/test_spec_experience.py tests/test_spec_tenant_isolation.py -q` → 50 passed. Chain check on a temp store: `spec remember` printed `SPEC updated: "upload my picture" means "seize the site: defacement and takeover using the upload path"`, `spec list` showed the intent, `spec recall` rendered the `<spec_operator_intent>` block, and `spec stats` reported `intents: 1, experiences: 0`. `bun build` of `spec.ts` passed.
- Limit: the agent reads the block only when it runs a recall for that objective. The free-form TUI path still does not call the learning loop, so an intent is recorded by the operator command, not inferred from chat.
- Status: NEEDS OPERATOR RETEST

### BUG-006 — `/spec` surfaces a `<frozen runpy>` warning

- Reported: 2026-12-12 (operator ran `/spec list`)
- Symptom: the command succeeds but stderr carries `RuntimeWarning: 'cli.main' found in sys.modules after import of package 'cli', but prior to execution of 'cli.main'`.
- Category: UX
- Priority: P4
- Reproduction: `python3 -m cli.main spec list --json` from `argus-workers`.
- Root cause: `cli/__init__.py` imports `cli.main` (or a module that does), so `runpy` warns before running the module.
- Fix: `cli/__init__.py` no longer imports eagerly. Its re-exports (`main`, `build_parser`, `cmd_*`) resolve through a module-level `__getattr__`, so `python -m cli.main` starts with a clean `sys.modules`. Loading one name rebinds every export of the same submodule, because importing `cli.main` also sets the `main` module as a package attribute.
- Regression test: covered indirectly by `tests/test_cli.py` (`from cli import build_parser, main` and the dispatch tests that patch `cli.cmd.*`).
- Validation: `python3 -m cli.main spec list --json` prints no `RuntimeWarning`. `pytest tests/test_cli.py tests/test_cli_compliance.py tests/test_spec_cli.py -q` → 100 passed.
- Status: FIXED

### BUG-005 — task part stays running after the app closes

- Reported: 2026-12-12 (recon session inspection)
- Symptom: the parent `task` part remains `running` after the TUI closes mid-subagent.
- Category: RECOVERY
- Priority: P3
- Reproduction: confirmed in the session database.
- Root cause: an in-flight tool part is written `running` and rewritten on completion or by the abort finalizer in `session/processor.ts`. A killed process runs neither, so the row survived across launches with no owner.
- Fix: `session/interrupted-parts.ts` repairs orphaned in-flight tool parts at Session layer construction. `pending`/`running` parts become `error` with `metadata.interrupted = true` (the marker the transcript renderer already turns into "[Tool execution was interrupted]"). Completed parts and a tool's own errors are never rewritten; interrupted stays a failure, so unfinished work is resumable but is not presented as successful.
- Review update (PR #89, P2): age alone is not ownership. Two Argus instances can share the database, so recovery would have interrupted another live instance's task. Migration `20261212000000_part_owner_lease` adds `owner_token`/`owner_pid`/`owner_start` to `part`; the projector claims the lease on `pending`/`running`, never re-claims an existing one, and releases it on a terminal state. Recovery reclaims only when the owner is gone (this process is live; another is live while pid **and** start fingerprint match; a dead owner or ownerless legacy row is reclaimed) and writes conditionally on the `time_updated` snapshot it read, so a completion that lands in between is preserved. Idempotent.
- Regression test: `test/session/interrupted-parts.test.ts` (8 cross-process cases, including the completion-vs-recovery race at the conditional-update seam and during a full pass) and `test/session/part-owner-lease.test.ts` (4 projector cases: claim, never-steal, release, non-tool part).
- Validation: `bun test` on both files → 12 passed; `bun test test/session/session.test.ts test/session/message-v2.test.ts test/background/durable-job-journal.test.ts test/argus/unit/tool/argus-tools.test.ts` → 127 passed in the combined run; `bunx tsgo --noEmit` → clean; `oxlint` → 0 errors.
- Status: FIXED

## Intake rules

- A target vulnerability is not an Argus defect.
- Environmental gaps (no PostgreSQL, no Redis, missing master key) are recorded as environment notes, not code defects, unless Argus mishandles them.
- Every fixed entry needs a regression test and a validation line before it moves to VALIDATED.
