# Remediation ledger

Engineering workstream for defects found during operator live tests. Newest entries on top inside each section. History is append-only.

Batch: `2026-12-12`
Branch: `fix/remediation-2026-12-12`
Base: `origin/master` at `573552bd`

## Entries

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
- Root cause: not established.
- Fix: not started.
- Status: OPEN

## Intake rules

- A target vulnerability is not an Argus defect.
- Environmental gaps (no PostgreSQL, no Redis, missing master key) are recorded as environment notes, not code defects, unless Argus mishandles them.
- Every fixed entry needs a regression test and a validation line before it moves to VALIDATED.
