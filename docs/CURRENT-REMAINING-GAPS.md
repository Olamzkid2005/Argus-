# Argus Current Remaining Gaps

> **Status:** Current gap register
>
> **Verified:** 2026-12-16 (source re-check at `master` `cc15e76d`: registry, CLI surface, migrations, TUI routes, docs tree). Test-run counts carry their own date next to them; the CI baseline counts below are dated 2026-12-05 and older numbers are historical.
>
> **Purpose:** Record the work that remains before Argus can honestly be described as fully autonomous, production-grade AI red-team pentesting software.
>
> **Evidence policy:** This document is based on current source, configuration, and test evidence. Existing plans and historical completion reports are not treated as proof. A component existing in the repository does not by itself prove that the complete end-to-end behavior works.

## Verified open items — negative-claim re-check (2026-12-16)

Every document in `docs/` that claimed a capability was missing, unproven or not implemented was
re-read and checked against the source. Stale claims were corrected where they were made; this is
the surviving list, newest evidence first.

**Still genuinely outstanding**

1. **No recorded end-to-end autonomy proof.** Gate A runs still rely on `ARGUS_AUTO_APPROVE=1`
   and accept a `finished` (partial-coverage) outcome as passed; the first live run
   (`live-testing/FIRST-PROVEN-RUN.md`, 2026-12-12) persisted findings but verified 0 findings and
   wrote 0 evidence packages (§1).
2. **Live specialist swarm unproven.** The harness now supports it (`REQUIRE_SWARM`,
   `--require-swarm`, per-specialist activate/execute/complete/provenance criteria in
   `assert-livefire.py`), but defaults are `aggressiveness: moderate` and `require_swarm` off, and
   no recorded run with swarm required has passed (§2).
3. **Active-defense resilience untested.** No adversarial test system exists:
   `tests/test_adversarial_evaluation.py`, its fixture app and `docker-compose.adversarial.yml` are
   absent (§8).
4. **Composite-chain correctness is asserted only over synthetic input.**
   `tests/test_advanced_tools_integration.py` now chains surface map → correlation → attack path →
   verification (plus three pairs) and asserts each stage's conclusion, including that the
   verification leg refuses to confirm unproven evidence. What is still unproven is the same chain
   over a live assessment's real findings ending in reproduced evidence: with no allowlist supplied
   the supported verifier stops at `blocked`, and unsupported types stop at `unsupported` (§7).
5. **Chain-of-custody fields are written and can be authenticated, but there is no append-only ledger.**
   As of 2026-12-05 `evidence/custody.ts` populates `operator` (`ARGUS_OPERATOR`, else the OS
   account), `source_tool`, `phase`, `target_url` and `parent_finding_id` on every package the
   collector or store writes, and links each package to the previous package in the engagement
   through `previous_package_hash`; the package hash covers those fields, so re-attributing evidence
   fails `verifyPackage()`. When `ARGUS_EVIDENCE_HMAC_KEY` is set, the hash is HMAC-SHA256 rather
   than plain SHA-256, the manifest records the algorithm and a non-secret `signing_key_id`, and
   `verifyPackage()` requires a matching key: a package carrying an HMAC, checked without one, is
   `UNVERIFIABLE`; with the wrong one it is `AUTHENTICATION FAILED`; an unsigned package in a keyed
   environment is `INTACT (UNAUTHENTICATED)` rather than tampered. Retired keys in
   `ARGUS_EVIDENCE_HMAC_KEYS` keep older packages verifiable after a rotation. Still open: no
   append-only event log exists — the chain is reconstructed by scanning the package directory
   rather than recorded as a ledger, so deletion or re-linking is not detectable — and the key lives
   in an environment variable with no keystore/HSM (§10).
6. **Report-export parity between the two CLIs.** Python's `argus report` supports `--open`; the
   TypeScript `argus report` exposes only `--format`
   (`Argus-Tui/packages/opencode/src/argus/cli.ts`). Cross-format consistency and SARIF schema
   validity are now tested: `test/argus/unit/reporting/report-conformance.test.ts` validates SARIF
   against the official 2.1.0 schema with ajv and asserts JSON/Markdown/HTML/SARIF agreement
   (17 pass, 2026-12-16) (§5).
7. **Interactive attack-chain UI.** `src/argus/visualizer/` exists, but no route imports it; no
   Python→TUI path is asserted end to end (§6).
8. **Benchmarking.** One ground-truth manifest exists
   (`argus-workers/test_fixtures/simple-web-app/manifest.json`); no real-target baseline results (§14).
9. **LLM reliability at scale.** No provider failover implementation exists; rate limiting is
   client-side only (`llm_client.py`, 60/min in-process or Redis); parser fallback exists but is
   unproven against live providers (§11).
10. **Tool provisioning.** 3 third-party binaries are still absent (`phpcs`, `bucket_upload`,
    `ai-surface`); no version/checksum verification step exists — preflight only runs `--version`
    probes (§3).
11. **Migration ledger does not self-heal.** `migrations/runner.py` skips recorded entries,
    failures included; a clean rebuild under one role is a manual step (§2).
12. **Settings encryption key persistence.** Fixed: `database/settings_repository.py` now
    resolves its key through `config/settings_key.py`, which uses `SETTINGS_ENCRYPTION_KEY`
    when set and otherwise persists a generated Fernet key at
    `<ARGUS_DATA_DIR | storage.base_path in argus.config.yaml | ~/.argus>/settings-encryption.key`
    (mode 0600, atomic first-writer-wins creation). An existing key is never replaced, and a
    malformed key fails closed instead of
    being regenerated. When several sources are configured they must agree: the runtime
    resolves environment-first (workers load `.env` without overriding real env vars), and
    `argus init` aborts without writing anything if the environment, `.env` and the key file
    hold different keys; preflight reports an environment/key-file conflict as an error.
    Remaining in this area: a second, unencrypted settings repository exists at
    `database/repositories/settings_repository.py` with no shared callers.
    Legacy values have no format marker, so telling historical plaintext from damaged
    ciphertext is heuristic (`_looks_encrypted` checks the Fernet version byte); a damaged
    token whose version byte was altered could still be returned as plaintext. A versioned
    encrypted-value envelope with a legacy migration is the proper long-term fix.
13. **TUI scope.** No settings route and no embedded terminal route; OpenCode branding remains in
    parts of the shell (§4).
14. **Governance.** Signed authorization, reviewer sign-off, legal/licence review, retention
    enforcement, insurance and third-party testing are organizational actions, not code (§16).

**Checked and found closed — claims corrected in place**

| Claim (document) | Reality (re-verified 2026-12-16; earlier rows 2026-12-05) |
|---|---|
| Collection-order CI job is `continue-on-error: true` (this file §12) | Now blocking: `collection-order-check` runs 3 seeds, `exit $exit_code`, no `continue-on-error` |
| Bridge halts after 3 restarts, no degraded mode (`autonomous-red-team-readiness-review.md`) | `bridge/supervisor.ts` enters degraded mode with a 60 s recovery timer; circuit breaker in `mcp-client.ts` |
| No pre-flight tool check (`AUTONOMY-GAPS-COMPLETE.md` §4.2) | `runtime/preflight.py` — 9 checks, `ERROR` severity under `ARGUS_AUTONOMOUS` |
| No schema migration runner (`autonomous-red-team-readiness-review.md`) | `database/migrations/runner.py`, including `rollback_last_migration()` |
| `heads_up` warnings, `llms.txt`, docs-from-registry missing (`architecture/source-integration-roadmap.md`) | `heads_up` in 15 YAML definitions; `docs/llms.txt` generated, `--check` green |
| ADR-024 exporter not implemented (`adr/ARCHITECTURE_AUDIT.md`) | `reporting/exporter.py` implemented |
| Detail route absent, ScanStore orphaned, no KB, no LLM client (`task_plan.md`) | `engagement-detail.tsx` mounted; ScanStore wired in 4 modules; `agent/bugbounty_knowledge/` (18+7 files); `llm_client.py` |
| `update_plan_from_results()` not wired (`STRENGTHENING_PLAN_5_GOALS.md`) | Called from `orchestrator.py:1063`; tested in `test_dynamic_chaining.py` |
| Coverage gaps: MCP reconnection, doctor spawn, `ARGUS_MODE=0`, browser verifiers (`FAILURE_MODE_CHECKLIST.md`) | All four have tests (`integration/mcp-reconnection.test.ts`, `integration/doctor-flow.test.ts`, `e2e/targets.test.ts:435`, `unit/browser/verifiers/*`) |
| `dependency_check` missing from `FINDINGS_EXIT_CODES` (`AUTONOMY-GAPS-COMPLETE.md` §4.3) | The tool itself was removed; `pip-audit`/`trivy` cover SCA and are listed |
| Cross-format report consistency and SARIF schema validation absent (this file §5, §6) | `test/argus/unit/reporting/report-conformance.test.ts` validates SARIF 2.1.0 against the official schema with ajv and asserts JSON/Markdown/HTML/SARIF agreement — 17 pass (2026-12-16). Only the TypeScript `--open` flag is still missing |
| Per-pass metrics and provider attribution absent (`architecture/phase-5-metrics.md`) | Migration `053_pass_and_model_attribution.sql` adds `llm_provider`, `llm_model`, `assessment_pass_id` to `agent_decisions` and `assessment_pass_id` to `tool_metrics`/`verification_results`; writers in `agent_decision_repository.py`, `react_agent.py`, `orchestrator.py`; `metrics/assessment_metrics.py` groups by phase/provider/model; `test_metrics_attribution.py` passes (2026-12-16). No separate `assessment_passes` table |
| Observation deduplication across tools/workers/passes open (practical completion order #4) | Closed: PR #77 (`b135bdcc` dedupe with preserved provenance, `916032b4` durable emission dedup) on top of the merged Phase 10 verification orchestration (`85e8b7c9`) |
| 13 third-party binaries absent (this file §3, §10) | 10 are now on PATH (`testssl.sh`, `wpscan`, `trufflehog`, `commix`, `jwt_tool`, `brakeman`, `spotbugs`, `eslint`, `dependency-check`, `sn1per`). Still absent: `phpcs`, `bucket_upload`, `ai-surface`; checksum verification is still missing |
| Gate A needs `ARGUS_ALLOW_UNSCOPED=1` because TUI engagements live in SQLite while the worker scope guard reads PostgreSQL (this file §1) | `scripts/livefire/gate-a.ts` no longer sets it: it sets `ARGUS_SCOPE_MODE=allowlist` + `ARGUS_ALLOWED_TARGETS=127.0.0.1`, and `engagement_service.load_authorized_scope_record()` returns `missing` for local `ENG-` ids so the local run scope applies. `ARGUS_AUTO_APPROVE=1` is still set by the driver |

One previous entry in this section — "settings repository encryption key is stale / fixed" — was
itself wrong: re-reading `argus-workers/database/settings_repository.py` confirms the ephemeral-key
behaviour, so it is listed as open (item 12) rather than closed.

## Critical blockers

### 1. Autonomy is unproven, not the test suite

**Current CI baseline (2026-12-05, `master` `dc8895c7`).** Both required workflows pass on the latest
master commit:

- `Python Workers (tests)`: **7,653 passed, 350 skipped, 142 deselected, 14 xfailed, 0 failed**.
- `Python Workers (full suite)` (its own workflow, PostgreSQL + Redis): **7,691 passed, 346 skipped,
  14 xfailed, 0 failed**.
- `Python Workers (graph repository, PostgreSQL)`: 267 run, 0 skipped. Collection-order randomized
  101/202/303, ruff, typecheck, JS lint, smoke, tool-definitions, YAML and lockfile checks: pass.
- Still **skipped by design** in the push workflow: `Python Workers (DB/Redis/E2E full suite)` and
  `Python Workers (fixture full matrix)`, both gated on `schedule`/`workflow_dispatch`. Their silence
  is not evidence.

The item stays open for the reason in §2, not for a red suite: no autonomous run reaches `COMPLETE`
without the development escape hatches.

**Historical validation (2026-11-15, superseded — kept for the record).** The service-independent suites then read:

- Python: `5454 passed, 60 skipped, 39 deselected, 14 xfailed` with
  `HOME=/tmp/argus-test-home ./venv/bin/python -m pytest tests/ -m 'not requires_db and not docker' -q --timeout=180`.
- TypeScript unit: `1390 passed, 49 skipped, 0 failed` across 85 files, with process exit `0`.
- TypeScript integration: `156 passed, 8 skipped, 0 failed` across 13 files, with process exit `0`.
- TypeScript regression plus smoke: `51 passed, 0 failed` across 2 files, with process exit `0`.
- Python Ruff: all checks pass.
- TypeScript typecheck: passes.
- JavaScript/TypeScript lint: `0 errors` and `4433` pre-existing warnings.

A CLI smoke-test cleanup also fixed a test-order artifact: the doctor handler intentionally sets `process.exitCode = 1` when a health check fails, which previously left an otherwise all-green TypeScript unit invocation exiting nonzero. The CLI smoke tests now restore `process.exitCode = 0` after each test.

The repository-workspace `bare Argus terminal` PTY gate now passes in about six seconds per workspace: it had been reading only the last 32 characters of a multi-megabyte animated repaint stream and writing `/exit\r` as one paste rather than a command plus Enter. Gate A is therefore runnable, and three cold runs passed on 2026-11-15 (`scripts/livefire/gate-a.ts`), though each ends PARTIAL and relies on the documented `ARGUS_ALLOW_UNSCOPED=1` and `ARGUS_AUTO_APPROVE=1` development paths because TUI engagements live in SQLite while the worker's scope guard reads PostgreSQL. This item stays open until a run reaches COMPLETE without either escape hatch.

**Re-checked 2026-12-16:** the `ARGUS_ALLOW_UNSCOPED` half is stale. `gate-a.ts` now configures an explicit allowlist (`ARGUS_SCOPE_MODE=allowlist`, `ARGUS_ALLOWED_TARGETS=127.0.0.1`), and `engagement_service.load_authorized_scope_record()` treats a local `ENG-` id as `missing` scope so the local run scope applies instead of the PostgreSQL guard. `ARGUS_AUTO_APPROVE=1` is still set by the driver, and a `finished` (partial-coverage) outcome still counts as passed. `live-testing/FIRST-PROVEN-RUN.md` (2026-12-12) records 0 of 108 findings verified and 0 evidence packages, so the item stays open. The service-backed half has improved: on 2026-11-15 PostgreSQL 16.2, Redis 7.2.5 (password-protected) and the Celery worker were provisioned natively, a disposable database was built from scratch by the migration runner (the tree now carries 48 SQL migrations, `001`–`048`; the run itself applied the 33 that existed on that date, with a deliberately broken migration proven fatal), and Gate B passed 24/24 criteria on the controlled lab (`livefire-runs/livefire-lab-20261115-133508/verdict.json`). Docker and an `argus` PATH install remain unavailable to this account. `trivy` 0.76.2 and `nmap` 7.94 are installed without root by `scripts/livefire/install-tools.sh`, so the doctor's toolchain check now passes (10 passed, 3 warnings, 0 failed). The suites above were run as separate service-independent invocations because of the five-minute limit on an individual validation command.

The prior full Python worker-suite run reported:

- 4,908 passed
- 55 skipped
- 7 xfailed
- 27 xpassed
- 4 unexpected failures

The formerly reported DB-context failure and three E2E failures now pass in targeted regression runs. The 2026-11-15 full-suite rerun above supersedes those older counts for the service-independent selection.

Three failures were collection-order contamination in the full-scan E2E tests:

```text
AttributeError: 'function' object has no attribute 'run'
```

Affected tests:

- `test_phase_analyze_transitions_and_dispatches_report`
- `test_chain_error_report_raises`
- `test_full_pipeline_chain`

The E2E failures were caused by cached `tasks.analyze` state after mocked imports. Targeted cleanup now makes the affected regression set deterministic; the migration batch test also now clears cached rollout configuration.

The fourth previously reported failure was:

- `tests/test_db_connection.py::test_tenant_context_failure_logs_warning`

It passed in isolation, indicating shared singleton or collection-order contamination rather than a stable isolated defect.

**Root cause found and fixed (2026-12-07).** That was not the only order-dependent failure. On the
Phase 10 worktree, `test_reproduction_engine.py::TestSupportedCategoriesRequireAuthorization` and
`test_execution_timeout.py::TestExecutionClockPersistence` failed only in a combined run and passed
in isolation. Cause: `celery_app`/`dispatch_task` run `load_dotenv()` at import, and python-dotenv
searches *upward* from the file. The worktree has no `argus-workers/.env`, so the search loaded the
main checkout's `.env` and injected `ARGUS_ALLOW_UNSCOPED=1` into the process, turning "scope must
block this" into an allow. `tests/conftest.py` now blocks dotenv for the whole test session and
restores the authorization/execution environment variables after every test. The same run exposed
nine `test_orchestrator_integration.py` failures from a `psycopg2` stub that omitted
`psycopg2.sql`; the stub is complete again. After both fixes the four locally runnable groups
passed 3,779 tests with 0 failures (183 skipped, because database-dependent tests no longer inherit
the `.env`'s `DATABASE_URL` — the same selection CI runs).

### 2. Autonomous execution is not fully proven

Argus has agent, planner, MCP, and replan components, but code existence is not equivalent to end-to-end autonomy.

Still requiring proof:

- automatic signal-driven deep-scan dispatch,
- automatic post-exploitation dispatch,
- automatic auth-focused scanning after recon detects login/auth endpoints,
- deterministic fallback replanning,
- attack-graph-to-execution feedback,
- behavior when the LLM is unavailable or returns malformed tool calls,
- stopping and recovery behavior after repeated tool failures.

Some execution paths still degrade to deterministic execution or stop rather than autonomously recover and continue.

**Re-run evidence (2026-09-30, unattended `--autonomous` against the local Flask fixture).** A fresh
run planned 9 phases (11 after replans), executed for ~12 minutes, reported
`✓ Assessment complete — 45 total finding(s)`, and then broke. Artifacts: `/tmp/step2-rerun.log`.

What broke and what is now fixed:

- **Fixed — master-key cache expiry killed finalization.** `EncryptionManager.CACHE_TTL_MS` is 5
  minutes and the run was 12, so the cached key was gone by teardown. `EngagementStore._getEngagementDb()`
  is synchronous and only consulted `getCachedMasterKey()`, so it threw
  `Cannot open encrypted engagement <id>: master key not loaded` — the findings were never written and
  the per-engagement `findings` table stayed empty. Added `EncryptionManager.loadKeySync()` (a
  read-only keychain reload that never mints a key) and used it in both encrypted open paths.
- **Fixed — the same failure hung the CLI.** `store.saveFindings()` ran inside the runner's `finally`
  block ahead of `await bridge.disconnect()`; when it threw, `disconnect()` was skipped and the MCP
  worker child process kept the event loop alive forever (process sat at ~0% CPU after the error).
  Teardown now persists inside its own `try`, disconnects regardless, and reports a persistence failure
  as the run's error so an unattended driver exits non-zero instead of "succeeding" over an empty DB.
- **Fixed — the TS planner scheduled tools the worker disabled or whose flags were broken.**
  Phase selection is TS-side, so worker-side `phases=[]` did not stop dispatch: the run attempted
  `dnsx`, `gospider`, `github-endpoints -json`, `amass -json`, `chaos`, `uncover`, `cloud_enum`,
  `s3scanner`, `shuffledns`, `masscan` and collected a usage error for each. The worker now publishes
  its per-tool verdict over MCP (`disabled`/`disabled_reason`/`pipeline_step`/`available`),
  `ToolRegistry.setWorkerToolStatus()` applies it before dispatch, and the broken invocations are
  corrected or explicitly disabled. See §3 for the mechanism and the remaining provisioning gap.
- **Fixed — `auth_detection` FAILED on a target with no auth surface.** `register`/`login` reported
  `FORM_NOT_FOUND`, which is the *expected* result against the fixture (it has no registration or
  login form), but the executor counted it as an error and failed the whole phase. Failures that
  mean "the target does not have the thing you asked for" (`FORM_NOT_FOUND`, `NO_CREDENTIALS`,
  `EMAIL_EXISTS`) are now classified as expected absences: recorded on `executor.expectedAbsences`
  and reported as an observation, with the phase completing cleanly. A genuine failure still fails.
  `credential_replay`'s "Unknown tool" is fixed by its registration in the MCP registry (§3).
- **Fixed — registry drift is resolved, not just reported.** The four live tools the MCP worker had
  that the TS registry lacked (`finding_verifier`, `playwright-bola`, `playwright-privesc`,
  `playwright-xss`) were added to `tool-definitions.yaml` (with a new `finding_verification`
  capability), and the SAST/SCA capability gaps were aligned. The three pipeline steps the TS
  registry had that the MCP lacked are now registered *and* published as disabled, so they are
  neither "missing" nor dispatchable. Drift comparison now ignores worker-disabled tools on both
  sides — the report is empty: `missing_from_registry: []`, `missing_from_mcp: []`,
  `capability_gaps: []`.
- **Fixed — log noise.** The credentials warnings were one per `load()` call (~36 per run) and fired
  whenever the master-key *cache* was cold rather than when the file was actually plaintext;
  `CredentialStore` now uses `loadKeySync()` and warns once per path per kind, and only after
  checking the file really is plaintext. `[replan-rules] Unknown subtype` is deduplicated per
  subtype and silent for informational recon subtypes (`OPEN_PORT`, `HTTP_ENDPOINT`,
  `CRAWLED_ENDPOINT`, `technology_detection`, `raw_output`, `port_open`, `web_vulnerability`). The
  workflow loader no longer parses `tool-definitions.yaml`/`approval-policies.yaml` as workflows and
  logs them as unparseable on every run.
- **Addressed — destructive-tool gating was unproven under `ARGUS_AUTO_APPROVE=1`.** Every gate
  decision is now recorded (`ApprovalService.decisions`, echoed as an `[approval] …` line and
  summarized into the engagement audit log as `APPROVAL_DECISIONS`), so an unattended run shows the
  gates were consulted rather than silently bypassed. `ARGUS_DENY_DESTRUCTIVE=1` makes destructive
  gates and destructive tools refuse even with auto-approve on, which is what allows the block path
  to be exercised end-to-end in an unattended run.
- **Confirmed — the worker records real agent decisions (2026-09-30).** Step 3's three evidence
  items are now proven on the worker path: a run produced 10 `agent_decisions` rows with real
  reasoning, token counts and cost (all `was_fallback=false`), plus the `[SCAN_METRICS]` line with
  `agent_success_rate` / `agent_full_fallback_rate`. Getting there required three fixes in the
  decision writer: `was_fallback` meant "an LLM client is reachable" rather than "the LLM chose this"
  (so a failed LLM call that fell back to deterministic ordering was stored as agentic), tokens were
  only attached under a feature flag and passed as `None` (so `cost_usd` was always `$0.000000`), and
  decisions were logged at the *end* of the loop so anything that left the body early — notably a
  tool blocked by scope validation — left no trace at all. Details and the exact evidence are in
  `DEMO-READINESS-PLAN.md` Step 3. **Also fixed — the agent no longer re-selects a tool the run has
  already put behind it.** The evidence run had it propose a scope-blocked `nuclei` on all ten
  iterations: the tool *is* added to `tried_tools` and rendered into the selection prompt, but a
  small model ignores the exclusion, so ten LLM calls bought ten identical refusals and no phase
  progress. A selection that names an already-tried tool is now rejected (with a warning naming the
  exclusion) and the iteration is handed to the deterministic plan, which does skip tried tools;
  rejections also count toward `DegradationAwareness`, whose stated "switch to deterministic tool
  ordering" policy below a 50% LLM success rate is finally consumed instead of only recorded. The
  re-run advances through ten *distinct* tools and records 2 non-fallback decisions (the LLM's real
  choices, with tokens and cost) alongside 8 honestly-labelled fallbacks.
- **Fixed (2026-09-30) — the demo path records tool choices.** The TUI/CLI drives the worker over MCP
  (`agent_init`/`agent_next`), and that path used to record nothing for three reasons: the plan was a
  deterministic re-ordering of the driver's pipeline, the `ReActAgent`s it built had no
  `decision_repo`, and `agent_decisions.engagement_id` was `UUID NOT NULL REFERENCES engagements(id)`
  while demo engagement ids are `ENG-…` (the insert is rejected with `InvalidTextRepresentation`).
  Plan generation is now agentic — `_agentic_plan` asks the engine to choose the phase's tools one at
  a time and writes each choice, with tokens and cost, as it is made; whatever the engine does not
  reach (it can stop, or spend the `ARGUS_PLAN_BUDGET_SECONDS` budget of 90 s) is appended and
  labelled deterministic, and `AgentSession.plan_sources` carries that per-step provenance into
  `handle_agent_next`'s `"Engine-chosen plan step"` / `"Deterministic plan step"` wording. Migration
  `026_agent_decisions_accept_local_engagement_ids.sql` relaxed `engagement_id` to `TEXT` and dropped
  the FK. The bridge also needed its own fix: `agent_init`/`agent_next`/`agent_observe` now use a
  10-minute cap instead of the generic 30 s one, because the first live run died exactly there
  (`Request agent_init timed out after 30000ms`, then `Assessment failed`). Verified live over the
  real bridge and worker: init returned in 147.7 s, the engine chose `browser_security_operator`
  (`was_fallback=false`, 4614/76 tokens, $0.000738) and the rest were labelled deterministic. Then
  verified on the demo path itself — `assess --autonomous` over 18/18 phases (engagement
  `ENG-muot0po3-1o`, 91 findings, report on disk) recorded the engine's
  `browser_security_operator` choice for `web_exploitation` with 14662/8 tokens and $0.002204, and
  labelled everything it did not choose (including all of `api_exploitation`) as deterministic. See
  `DEMO-READINESS-PLAN.md` Step 3.

**Path B (Celery) now runs unattended and asserts itself — 2026-10-01.** Brought up natively
(Postgres 15 + Redis from MacPorts, celery from `argus-workers/venv`, no Docker) and driven by
`scripts/livefire/run-livefire.sh`, which is now a test rather than a reporter:
`scripts/livefire/assert-livefire.py` writes `verdict.json`, stores a per-label baseline, and the
harness exits on its verdict. Latest run: **PASS (9/9 criteria)** — pipeline complete, target
actually scanned, 9 findings, 0 scope violations, 0 orphan scanners, worker peak 109 MB, 11
engine-chosen decisions of 52 (`/tmp/livefire-run8.log`). Reaching that required fixing, among
others: a worker that subscribed to none of the phase queues (`task_routes` fans phases out to
`recon`/`scan`/`analyze`/`report` while both documented startups consumed only `celery`); a job
payload whose own `blocked_targets: ["*"]` denied its target; an allowlist pattern (`host:port`) that
matched no form the validator accepts; and `BaseRepository.update_by_id()` handing psycopg2 a dict
(`can't adapt type 'dict'`), which silently dropped the persisted scope — and with it every
auto-dispatched `deep_scan`, which carries no scope of its own and fails closed with 0 findings.

**Partly closed — the harness now has swarm opt-in (re-verified 2026-12-05).** What the
2026-09-30 investigation asked for exists: `scripts/livefire/harness_config.py` reads
`AGGRESSIVENESS` and `REQUIRE_SWARM`, `run-livefire.sh` validates both before dispatch, and
`assert-livefire.py` has `--require-swarm` / `--required-specialists` with structured
per-specialist criteria (`swarm_<domain>_activated`, `_tool_executed`, `_completed`,
`_provenance`, read from the JSON events the specialists emit rather than log lines). The default
is still `aggressiveness: moderate` with `require_swarm` off, and no recorded run has passed with
swarm required — that is the remaining gap, not the missing harness support.

**Original investigation (2026-09-30) — live specialist swarm is not exercised by the harness.**
The saved run `livefire-fixture-20260930-221601` dispatched `aggressiveness=moderate`; the worker's
specialist pass only runs at `high`/`extreme`. Its recon context also had no API/auth/parameter signals
and only one crawled URL, so simply raising aggressiveness would still activate 0/3. The harness
hardcodes those settings with no override; `scan_mode=swarm` is only another value on the same
agent-first route. The route is wired and verified by isolated activation/parallel-dispatch tests
with stubbed specialist bodies, but a real specialist scan remains unproven. `swarm_events` counts
log lines, not active agents, and the verdict asserts no swarm requirement. Local specialist target
filtering ignores `ARGUS_ALLOW_INTERNAL_TARGETS`, with inconsistent Auth/API endpoint re-addition,
so the next step is explicit harness opt-in, structured per-specialist assertions, consistent scope
handling, and a target whose recon supplies API/auth signals. See `scripts/livefire/README.md`.

**Open — the database's migration ledger is mostly failures.** 26 of 28 `_migrations` rows are
`failed` (`001_base_schema`, `012_agent_decision_log`, `022_add_engagement_columns`, …): they were
applied by mixed roles and died on ownership, so tables the code depends on were never created —
`engagements.metadata` and `feature_flags` had to be created by hand to get Path B to scan anything,
and `022` had partially applied (its `ALTER`s landed, its data step did not). The runner also skips
anything recorded, failures included, so it will not self-heal. A clean `createdb` + migrate under
one role is the fix, and until then any environment built this way is carrying unknown schema drift.

### 3. Tool availability is operationally incomplete

**Fixed (2026-09-30):** the registry no longer *reports* tools it actually has. A hand-written
entry that re-registered a name used to replace the generated definition wholesale, dropping the
`binary` its YAML declares; the MCP bridge then asked PATH for a binary that was never meant to
exist and skipped the tool as "unavailable" — `browser_security_operator` and `register` among
16 that now resolve (`1b7fff82`). The 8 steps the orchestrator runs in-process (`report-generator`,
`post_exploitation`, `intelligence-engine`, …) are now declared as pipeline steps instead of being
reported as missing binaries (`7f800a33`).

**Fixed (2026-09-30, scanner correctness):** three definitions invoked flags their installed binaries
reject, so the tools reported success while scanning nothing — `dalfox --json` (removed in dalfox v2,
which also requires the `url` subcommand), `gitleaks --source <URL>` (gitleaks scans filesystem paths,
not URLs), and nikto losing the target's port to the URL normaliser, which made it scan `:80`. Nikto
also wrote its `-Format json` report to a `nikto_<host>_<timestamp>.json` file in the current
directory rather than stdout, littering the working tree; it now prints to stdout and the parser
reads the text report.

**Fixed (2026-09-30, empty results read as errors):** a tool that exited 0 without printing
anything was reported as a failure. The worker maps a clean exit to `success: true` with no
structured data and no `error`, while the executor's result handling only accepted structured
findings or a non-empty raw string — so a legitimately empty result fell through to
`Tool returned unsuccessful result`, was retried once, and was counted as an error. On the
`127.0.0.1` demo run this produced `recon … 25 finding(s), 3 error(s)`, where all three errors were
`alterx`, `waybackurls`, and `subfinder` (confirmed against the live worker: each returns
`success=True` with no data, because the target has no subdomains, no archived URLs, and no
permutable labels). A clean exit with no output is now a terminal empty result — no retry, no
error, and no `expectedAbsences` entry.

Confirming that, a second and separate problem surfaced: the installed `waybackurls`
(tomnomnom/waybackurls v0.1.0) is a silent no-op. It exits 0 in ~0.2 s with no output for a domain
whose CDX query returns rows — the same
`cdx/search/cdx?url=iana.org*&output=text&fl=original&collapse=urlkey` request returns results from
`curl` in the same shell, and clearing proxy variables changes nothing, so it never completes a
query. It must be verified or dropped: now that an empty result is correctly treated as success, a
tool that never queries anything will *report* success and contribute nothing. The health probe
cannot catch this, because it only checks that `--help` exits 0 (which it does).

The same pass found the worker only converted *System A* parser output. The ~30 parsers under
`parsers/parsers/` (System B — httpx, katana, naabu, gau, dalfox, trivy, bandit, subfinder, …)
return plain dicts, while the MCP result builder reads `finding.__dict__`; every finding from those
tools turned the whole run into `'dict' object has no attribute '__dict__'` instead of a finding.
System B output is now converted to `NormalizedFinding`, so those tools deliver findings on the MCP
path for the first time.

**Fixed (2026-09-30, recon invocation pass):** every YAML-defined tool was also written inline in
`tool_definitions.py`, and the inline copies won wholesale. They turned out to be the staler copies,
so the effective registry silently lost data the YAML carried:

- `httpx` lost `target`'s `-u` flag, so the URL was appended positionally — ProjectDiscovery httpx
exits 0 with **no output** for a bare positional URL, which is indistinguishable from "no findings".
- The 17 launcher tools lost the `extra` parameter, so the `--extra` credentials-JSON fix in the
YAML never reached the MCP bridge and credentialed phases still failed on argv.
- `cloud_metadata_probe` lost `--extra`; `testssl` lost `jsonfile`.

`_register()` now merges a re-registration with its YAML definition: parameters the inline entry
omits are appended, a same-named parameter that lost its CLI flag regains it, and `binary`/empty
`default_args`/unset metadata are inherited. Inline policy still wins where it is deliberate
(phases, args, timeout, `requires`) — the SAST tools stay out of HTTP phases, and the playwright
scheme gate is not resurrected.

The verification (running each tool through `MCPServer.call_tool`, the path the worker uses) also
found several invocations that were wrong independently of the merge:

- **Tool PATH shadowing:** the execution PATH put the venv first, and `venv/bin/httpx` is the
*Python* HTTPX CLI. The availability check looked in `~/go/bin` and passed, then execution ran the
Python CLI and failed with `Usage: httpx [OPTIONS] URL / Error: No such option: -s`. `~/go/bin` now
precedes the venv, and discovery and execution share one `_augmented_tool_path()` (so
`ARGUS_EXTRA_PATH` is honored by both).
- **Inherited stdin:** `alterx` switches to stdin mode when stdin is any pipe, even at EOF, and then
reports ``[FTL] alterx: no input found`` despite `-l`. Scanner subprocesses now get
`stdin=DEVNULL`.
- **Stale flags:** nuclei v3 removed `-json` (→ `-jsonl`, now 11 findings on the fixture); whatweb
rejects `--format=json` and Ruby WhatWeb's `--log-json` (both text and JSON formats are now parsed,
so it yields a finding); gospider's `-j` is an unknown shorthand (→ `--json`); alterx dropped `-d`
(→ `-l`).
- **Disabled for cause:** `dnsx` (v1.2+ requires `-w` with `-d`, or a list file/stdin,
neither of which the arg builder can supply) and `gospider` (the installed build segfaults in an
ioctl path and otherwise exits 0 with no output — a silent no-op success). Both keep their
corrected flags so a newer build only needs the phase re-enabled.

Live result for the recon set (`MCPServer.call_tool` against the local fixtures): httpx, katana,
whatweb, wafw00f, nikto (5 findings), naabu, nuclei (11), alterx (111) and ffuf all run and parse;
subfinder runs but external sources exceed 60 s (network-bound, not a flag bug); amass was not run
(600 s budget); masscan, shuffledns, chaos, cloud_enum, uncover, s3scanner and github-endpoints need
root, credentials or external APIs — their built argv was verified, execution was not.

**Participation, not just installation (2026-11-15).** Reaching a green doctor check only proves a
binary is on `PATH`, so both tools were traced through the execution path. `trivy` is declared
`target_kind: path` and runs only in `repo_scan`, so a URL assessment refuses it before any process
starts (`Tool 'trivy' scans filesystem paths (target_kind=path); it cannot be handed the URL
'http://127.0.0.1:18080'`). That is correct by design — trivy scans filesystems and images, never an
HTTP endpoint — and it does participate for repository targets:
`MCPServer.call_tool("trivy", {"target": "/tmp/trivy-secret", "scanners": "secret"})` returned a
Slack-webhook secret finding. `nmap` was the real gap: its inline registration carried `phases=[]`
with the note "no nmap parser exists", but `parsers/parsers/nmap.py` exists and is auto-discovered
into the parser registry, so the note was stale and the tool was in no phase at all. It now runs in
`recon` with `-sT -Pn -oX - -T4 --top-ports 200` (`-sT`/`-Pn` because the worker is unprivileged and
raw-socket SYN scanning needs `CAP_NET_RAW`); `nmap.yaml` and the inline block agree, and
`scripts/generate_tool_defs.py --check` passes. Verified end to end:
`MCPServer.call_tool("nmap", {"target": "127.0.0.1", "ports": "18080"})` returns a structured
`port_open` finding for `18080/tcp`. The install also needs `nmap-common`: without its
`/usr/share/nmap` data nmap fails `--top-ports` with "Unable to use --top-ports ... with an old style
(no-ratio) services file", which is how the missing package was found.

One live Gate A assessment (`RUNS=1`, 2026-11-15) confirmed nmap in situ: the engagement's
`findings` table holds three `nmap` rows — `Open port: 22/tcp (ssh)`, `5432/tcp (postgresql)` and
`9090/tcp (zeus-admin)` — all recorded in `phase-0-recon`, next to katana (14), naabu (2) and 12
generic rows. That run did not reach the Gate A driver's `Assessment complete` marker: the TUI
process sat idle after the assessment's `reporting` phase had reached COMPLETED, so the run was
stopped. That is an open driver/UI question, not evidence about the tool wiring — the engagement
rows settle the wiring — and it is deliberately not counted as a passing run.

**Fixed (2026-09-30, target_kind):** path-only tools are now defined with `target_kind: path` in
their YAML (`semgrep`, `bandit`, `pip-audit`, `npm-audit`, `gitleaks`, `trivy`, `trufflehog`,
`gosec`, `brakeman`, `govulncheck`, `phpcs`, `eslint`, `spotbugs`, `dependency_check`,
`ai-surface`), and `MCPServer.call_tool` refuses a scheme-bearing URL *before* spawning anything:
``Tool 'gitleaks' scans filesystem paths (target_kind=path); it cannot be handed the URL ...``.
The rule deliberately allows bare host-shaped values, because govulncheck takes Go module paths and
trivy takes image references such as `registry.example.com/image:tag`; only URLs with an explicit
scheme are rejected. The TS planner already excludes `supports_web: false` tools from web targets —
this closes the same hole on the execution path. The YAML value survives the inline overrides
because the merge treats `target_kind: any` as unset.

**Fixed (2026-09-30, worker tool state reaches the planner):** *reporting* availability was not
enough, because the run still dispatched tools the worker could not run. Phase selection happens on
the TypeScript side, so `phases=[]` in `tool_definitions.py` had no effect at all: the run attempted
`dnsx` and `gospider` (both deliberately disabled) and every tool whose binary is absent, then
tallied each refusal as a phase error — recon came back `28 finding(s), 13 error(s)`.

`MCPServer.get_tools()` now publishes the worker's verdict on every entry — `disabled` +
`disabled_reason` (no execution phase, missing `required_env` API key, in-process pipeline step),
`pipeline_step`, and `available` (binary present on the *execution* PATH, the same augmented PATH
the subprocess receives). `MCPServer` also overlays the declarative registry on the YAML files, so
`credential_replay`/`post_exploitation`/`internal_probe` exist (they had been called as "Unknown
tool" because they have no YAML file) and the disabled state from `tool_definitions.TOOLS` is
applied to the YAML-derived entries.

On the TS side `ToolRegistry.setWorkerToolStatus()` records that snapshot and `selectBest()`,
`getToolsByCapability()` and the executor's `pipelineSteps` path all refuse a blocked tool. The
workflow runner applies the snapshot immediately after `bridge.connect()` and writes the result to
the engagement audit log as `TOOL_AVAILABILITY`. Live on this machine that is 29 tools skipped with
a reason, and the MCP drift report is now empty on all three lists (previously
`missing_from_registry: [finding_verifier, playwright-bola, playwright-privesc, playwright-xss]`,
`missing_from_mcp: [post_exploitation, credential_replay, internal_probe]`, plus 5 capability gaps —
the four live tools were added to the TS registry and the SAST/SCA capabilities aligned).
`Argus-Tui/packages/opencode/script/argus-worker-status-check.ts` reproduces that check against the real worker.

**Fixed (2026-09-30, usage-failure invocations):** the tools that failed on their own arguments are
now either corrected or explicitly disabled, so the planner stops scheduling them:

- `github-endpoints` had no `-json` flag and no input flag for its target — the URL was passed
positionally. `-d` is now the target flag. It queries GitHub's public repository search without
authentication and remains enabled without a token; when `GITHUB_TOKEN` is configured it is passed
only to this tool and used as an `Authorization: Bearer ...` header for the higher authenticated
rate limit.
- `shuffledns` has no `-json` and cannot run without a resolvers file (`-r`), which Argus does not
ship — disabled.
- `masscan` needs root for raw sockets and a port range the planner never supplies — disabled;
naabu covers port scanning.
- `cloud_enum` was passed `--json`, which its argparse rejects before scanning (the usage error that
was in the log); the keyword is the only required input.
- `amass` was invoked with `-json`, which the installed build does not define. The inline entry that
overrode the YAML also carried the stale `enum -json`, so it was removed entirely and the YAML is
now the only definition.
- `s3scanner` was passed the bucket name positionally → "exactly one of: -bucket, … required"; the
target now carries `-bucket`.
- `chaos`, `uncover` and `github-endpoints` were documented as key-gated even though their delegated
implementations use keyless public sources (HackerTarget, Shodan InternetDB and the public GitHub
API). They run without API keys. YAML tools can still declare `required_env:` when a credential is
genuinely required; a missing listed variable marks the tool disabled and keeps it discoverable with
an actionable reason. `optional_env:` names a credential that is passed to the tool only when
present and never disables it when absent.

A YAML file can also declare `disabled: true`, which is the only way to express `phases=[]`: an
empty `phases:` key is falsy and the generator re-derived the phases from the tool's capabilities.

What remains is provisioning, not reporting. **Re-checked 2026-12-16:** 10 of the 13 binaries then
listed are now on PATH (`testssl.sh`, `wpscan`, `trufflehog`, `commix`, `jwt_tool`, `brakeman`,
`spotbugs`, `eslint`, `dependency-check`, `sn1per`); only `phpcs`, `bucket_upload` and `ai-surface`
are still absent, and the bridge names them in one warning per run. Version and checksum
verification is still missing. External binaries such as Nuclei, Nmap, SQLMap, WhatWeb, Subfinder, and others
still depend on host or container provisioning.

The provisioning system exists, but deployment readiness still depends on:

- installing the binaries,
- verifying versions and checksums,
- ensuring templates and data are present,
- testing the exact target environment,
- making missing-tool behavior visible and intentional.

## Major feature gaps

### 4. Rich TUI architecture is incomplete

The TypeScript Argus layer exists, but the target architecture is not fully realized.

Verified 2026-12-05 — the TUI is wired, and the earlier wording understated it:

- `src/argus/tui/routes/` holds nine route components: `dashboard`, `scan`,
  `workspace`, `engagements`, `engagement-detail`, `findings`, `finding-detail`,
  `evidence-viewer`, `report`, plus `navigator.ts`, `keybinding-bar.tsx`,
  `assessment-run.ts` and the scan store. `/workspace` and `/open` sit behind them.
- The routes **are** mounted in one app shell — `src/cli/cmd/tui/app.tsx` imports all
  of them (lines 55–62) and renders each behind a `route.data.type` match
  (lines 1146–1180), with route types declared in `cli/cmd/tui/context/route.tsx`.
  There is no `src/argus/tui/app.tsx` because the shell lives in the TUI layer, not
  because composition is missing.
- Still absent: a settings route and an embedded terminal route.
- OpenCode runtime remnants and branding remain in parts of the TUI.

### 5. Report export is incomplete

Verified 2026-12-05: `argus report <engagement-id> --format` accepts
`markdown` (default), `json`, `sarif` and `html`, and `reportCommand` switches on
all four. The TUI has a `report` route as well.

What exists but was understated by the previous version of this entry: there **is** a
dedicated exporter — `argus-workers/reporting/exporter.py` with
`save_report(content, path=None, fmt="html", open_browser=False)`, `ExportResult`,
`_generate_filename`, `_ensure_report_dir`, `open_in_browser()` and `_open_in_browser()`,
alongside pure renderers `html_report.render_html_report()` and
`pdf_report.render_pdf_report()`.

**Update 2026-12-16:** cross-format consistency and SARIF schema validation are now tested.
`test/argus/unit/reporting/report-conformance.test.ts` validates SARIF against the official
`sarif-schema-2.1.0.json` with ajv and asserts that JSON, Markdown, HTML and SARIF agree on the
same engagement's findings and severities, while documenting the intentional divergences (SARIF
collapses five severities to three levels, etc.). The suite passes 17/17.

What is honestly still missing:

- the Python CLI does support `argus report --open` (`cli/main.py:124` →
  `cli/cmd/report.py` → `save_report(..., open_browser=...)`), while the TypeScript
  `argus report` still exposes only `--format`
  (`Argus-Tui/packages/opencode/src/argus/cli.ts:233-239`), so the two surfaces differ.

### 6. Attack-chain visualization is partially implemented

Verified 2026-12-05 — more exists than the earlier "plan" wording implied:

- backend: graph tables arrive in migrations `033`–`037`, with
  `attack_graph.py`, `attack_graph_db.py` and `attack_composition/planner.py`,
- frontend: `src/argus/visualizer/` ships `attack-map.ts`, `svg-builders.ts`,
  `drawer.ts` and `styles.css`, and `scan-store.ts` carries graph data into the
  TUI,
- the TUI bindings for attack paths are exposed through `bridge/mcp-client.ts`
  and `planner/`.

Still unproven:

- an interactive graph UI with chain drill-down into evidence,
- live rendering of chain discovery while an assessment runs,
- a Python→TUI path asserted end to end by a test.

### 7. Advanced security tools exist, but composite behaviour is unproven

Verified 2026-12-05: all twelve composite systems named by the plan are
implemented, registered, and dispatchable — each has a YAML definition in
`argus-workers/tools/definitions/`, an `AbstractTool` subclass in
`argus-workers/tools/`, and a `"agent"` classification in
`tool_definitions.py` `_TOOL_CLASSIFICATION`:

| Tool | Module | Lines |
|---|---|---|
| `browser_security_operator` | `tools/browser_security_operator.py` | 182 |
| `attack_surface_mapper` | `tools/attack_surface_mapper.py` | 116 |
| `evidence_intelligence_engine` | `tools/evidence_intelligence_engine.py` | 138 |
| `threat_intelligence_aggregator` | `tools/threat_intelligence_aggregator.py` | 140 |
| `vulnerability_knowledge_engine` | `tools/vulnerability_knowledge_engine.py` | 213 |
| `finding_correlation_engine` | `tools/finding_correlation_engine.py` | 72 |
| `attack_path_generator` | `tools/attack_path_generator.py` | 72 |
| `infrastructure_security_analyzer` | `tools/infrastructure_security_analyzer.py` | 184 |
| `assessment_orchestrator` | `tools/assessment_orchestrator.py` | 294 |
| `verification_agent` | `tools/verification_agent.py` | 324 |
| `workflow_intelligence_engine` | `tools/workflow_intelligence_engine.py` | 89 |
| `engagement_analytics_engine` | `tools/engagement_analytics_engine.py` | 66 |

What remains open is composed behaviour against real findings, not existence or wiring.
Re-verified 2026-12-05: the engines are individually invocable via
`python3 tools/run_agent_tool.py <tool>`, and
`tests/test_advanced_tools_integration.py` chains three *pairs* —
`test_correlation_then_attack_path`, `test_verification_then_evidence`,
`test_knowledge_then_report` — and, since the 2026-12-05 chain rewrite, asserts each stage's
conclusion rather than `status == SUCCESS`: the correlation summary's de-duplication counts and
priority order, the `ATTACK_PATHS` evidence built from those ranked findings, the
`proof_status`/`PENDING` claim carried into the evidence package, and the report's severity
breakdown and rendered text. Two new chains put `attack_surface_mapper` in the pipeline:
`test_surface_map_then_correlation` (a stub `ToolRunner` feeds subfinder/amass/naabu/nmap/katana
output, and the asset graph, per-asset findings and nmap service merge are asserted before the
graph is checked to survive correlation) and `test_full_chain_surface_to_verification`
(surface map → correlation → path → verification, asserting the single same-host path and that the
chain ends `PENDING`/`blocked` rather than claiming a reproduction). Strengthening the assertions
exposed a real defect: `render_mermaid()` returned a bare `graph TD` for any single-node path, so
the common same-host path produced no diagram; `tools/attack_paths/path_visualizer.py` now renders
the node. Remaining open: the same chain over live-target findings that ends in *verified*
evidence — the deterministic chains stop where the proof contract does (§1, §10).

Ground-truth benchmarking is closer than §14 implies: one fixture manifest exists
(`argus-workers/test_fixtures/simple-web-app/manifest.json`) and
`tests/test_benchmark_false_negatives.py::load_ground_truth()` reads per-fixture
`manifest.json`; the other fixtures do not have one yet.

## Security and autonomy limitations

### 8. Active-defense resilience is unproven

The adversarial evaluation plan is not an executed test system. The following remain unproven against real defended targets:

- WAF detection and adaptive behavior,
- rate-limit compliance,
- honeypot and deception detection,
- prompt-injection handling from target content,
- gradual target degradation,
- large-response and data-flood handling.

### 9. Exploitation and lateral movement remain limited

Argus supports post-exploitation concepts and attack-chain planning, but true fleet-scale red teaming is not yet a first-class workflow.

Remaining limitations include:

- single-target-centric orchestration,
- incomplete multi-host asset-graph execution,
- limited lateral-movement automation,
- limited session rotation,
- no generalized adaptive-encoding pipeline,
- no robust blockade/deception model,
- exploit scripts that may be generated but are not universally executed as verified actions.

### 10. Evidence chain-of-custody is recorded and authenticated, but not append-only

Hashing, integrity verification and provenance now exist; complete forensic-chain proof still needs
operational validation. Re-verified 2026-12-05 against `Argus-Tui/packages/opencode/src/argus/`:
`evidence/types.ts` declares `operator`, `source_tool`, `phase`, `target_url`, `parent_finding_id`
and `previous_package_hash`, and `evidence/custody.ts` is now their single writer —
`buildManifest()` is called by both `EvidenceCollector.createPackage()` and
`ArtifactStore.createPackage()`. The seven browser verifiers and `argus verify` pass the verifier
name as `source_tool`, `phase: "verify"`, the resolved endpoint as `target_url` and the finding as
`parent_finding_id`; the same provenance is copied into the in-memory `EvidencePackage`
(`packageProvenance()`). `previous_package_hash` resolves to the most recently created *other*
package in the engagement, so a rewritten package links to the package before it rather than to its
own stale copy. `computePackageHash()` runs last over the populated manifest: editing `source_tool`
after collection makes `verifyPackage()` report `Package hash does not match computed hash`.

Since 2026-12-05 that hash can also be keyed, which turns it from an integrity check into an
authenticity claim. The mechanism is HMAC-SHA256 — a message authentication code under a shared
secret, not a public-key signature: anyone who can verify a package can also forge one, so the key
is as sensitive as the evidence. (Where this document says "signed" it means "carries an
HMAC-SHA256", not a digital signature.) `evidence/signing.ts` is the only module that reads key material,
and both writers plus every verification entry point go through it. `ARGUS_EVIDENCE_HMAC_KEY` is
decoded deterministically: `hex:`/`utf8:` prefixes, `0x`-hex, bare 64 hex characters (exactly what
`openssl rand -hex 32` prints, i.e. 32 bytes), otherwise UTF-8 passphrase bytes — anything under 16
bytes throws a `SigningKeyError`. A configured key that cannot be used stops the write instead of
producing an unsigned package, so there is no silent downgrade to SHA-256. `buildManifest()` records
`hash_algorithm: "hmac-sha256"` and a non-secret `signing_key_id` (16 hex characters, the first 8
bytes of SHA-256 over the key) inside the hashed manifest, so relabelling a signed package as
`sha256` changes the digest instead of skipping authentication.

Verification reports two separate answers. `integrity` (verified / failed / unknown) says whether the
artifacts match the manifest; `authenticity` (verified / unproven / failed / unavailable / unknown)
says what is known about who wrote it. An unsigned or pre-signing package is `integrity: verified,
authenticity: unproven` and is never labelled tampered; in a key-configured environment it is still
not accepted (`valid: false`, CLI `INTACT (UNAUTHENTICATED)`), because integrity alone is not an
authorship claim. A signed package with no key is `UNVERIFIABLE (SIGNING KEY UNAVAILABLE)` with no
computed digest; a signed package whose HMAC matches no configured key is `AUTHENTICATION FAILED`,
which covers both edited metadata and the wrong key — the package alone cannot distinguish them, and
the recorded key id says which key is needed. Modified artifact bytes fail `integrity` while the
manifest can still authenticate; to keep that from reading as approval, `evidence show` labels the
MAC `verified for the manifest only` and adds `Trust: NOT TRUSTWORTHY`, and `verify-package` says
`TAMPERED (evidence package not trustworthy: contents changed after sealing)`. Keys used previously can be retained for verification only in
`ARGUS_EVIDENCE_HMAC_KEYS` (comma- or newline-separated), so rotating the primary key does not strand
older packages; both variables must be backed up, because a package signed with a lost key can never
be authenticated again. `argus evidence show` prints both answers plus the status; `verify-package`
distinguishes AUTHENTICATED, INTACT/NOT AUTHENTICATED, TAMPERED, AUTHENTICATION FAILED and
UNVERIFIABLE. No path writes key material into a manifest, log line, error message or CLI output —
only key ids.
Per item:

- operator identity — written on every package: `ARGUS_OPERATOR` when set, otherwise the OS account
  running Argus,
- source-tool and phase metadata in every path — written by the seven verifiers and `argus verify`;
  the Python `evidence_intelligence_engine` records its own `chain_of_custody` block
  (collector/timestamp/target) for worker findings,
- parent-finding relationships — `parent_finding_id` written by the verification paths,
- append-only and auditable event history — still absent: the chain is reconstructed by scanning
  `artifacts/*/manifest.json`, and there is no ledger of insertions, reads or exports,
- HMAC authenticity rather than integrity-only hashes — wired as described above: setting
  `ARGUS_EVIDENCE_HMAC_KEY` makes every new package HMAC-SHA256-authenticated and verification
  require the key, with `ARGUS_EVIDENCE_HMAC_KEYS` for retired keys and a `signing_key_id` on every
  signed manifest; packages collected before signing was enabled are reported as unproven, not
  migrated or re-signed. Residual: the key lives in an environment variable with no OS
  keystore/HSM integration, one key covers every engagement, and a package whose `hash_algorithm`
  was rewritten to `sha256` and re-hashed is indistinguishable from a genuine pre-signing package
  without an external record — which is the append-only ledger item, not something the hash can
  solve,
- chain linkage is a link, not an immutable log — `previous_package_hash` is deterministic (latest
  `created_at`, ties broken by `package_id`) but packages can still be deleted or truncated, and a
  key holder can re-link a chain; there is no transparency log or independently protected chain tip,
- encrypted artifact lifecycle and recovery — encrypted evidence flow exists and is tested; crash
  recovery of an in-flight package is not.

**Encryption at rest leaks and destroys in practice (2026-09-30).** Three concrete failures, all
reproduced locally:

- **Plaintext leaks.** 822 non-empty `engagement.db.decrypted` files were found under
  `~/.argus/engagements/`. `EncryptedDbHandle` decrypts to that temp path on open and only removes it
  on a clean `close()`; any crash or SIGTERM (both of which happened during these runs) leaves the
  engagement database in plaintext on disk. Startup should sweep `*.decrypted` / `*-enc.tmp` leftovers.
- **The test suite destroys the operator's real master key.** `test/argus/helpers/encryption-test-utils.ts`
  calls `EncryptionManager.destroy()` + `initialize()` against the shared `argus`/`master-key` keychain
  entry, so every test run rotates the key that real encrypted engagements and evidence packages were
  written with — they become permanently undecryptable. Tests must use a separate keychain service and
  an isolated `ARGUS_DATA_DIR`.
- **No data-dir isolation.** `StoragePaths.basePath` resolves to `~/.argus`, and the suites never set
  `ARGUS_DATA_DIR`, so tests write into the operator's real data directory: 8,723 engagement
  directories have accumulated. This also makes the encryption integration tests order-dependent —
  `encryption-workflow.test.ts` > "preserves phases, status transitions, and workflow snapshots in
  encrypted engagements" fails in a full-file run and passes in isolation.

Operator impact: a test run during this investigation left `ENG-muoa5y14-1k` undecryptable
(verified: it opened before the run and fails with `Unsupported state or unable to authenticate data`
after). Findings loss was nil (the run above never persisted any), but the
mechanism is data-destroying and should be fixed before any external demo.

**Fixed (2026-09-30).** The three failure modes above no longer reproduce:

- **Keychain namespace isolation.** `storage/encryption.ts` now resolves the keychain identity per
  call via `keychainServiceName()` / `keychainAccountName()` (`ARGUS_KEYCHAIN_SERVICE` /
  `ARGUS_KEYCHAIN_ACCOUNT`), with `usesIsolatedKeychain()` to detect a non-production namespace.
  `test/preload.ts` sets `ARGUS_DATA_DIR` to a temp directory and `ARGUS_KEYCHAIN_SERVICE` to
  `argus-test-<pid>` before any module loads, and destroys that test key in `afterAll`.
  `encryption-test-utils.ts` gained `assertIsolatedKeychain()`, which throws if a test tries to
  `initialize()`/`destroy()` the encryption manager against the production entry — so a future test
  cannot silently reintroduce the rotation.
- **Plaintext sweep.** `EncryptedDbHandle` now exports `sweepEngagementScratchFiles()` /
  `sweepEngagementsDir()` and sweeps `*.decrypted` / `*.decrypted-wal` / `*.decrypted-shm` /
  `*.encrypting` in `_open()` **before both** the create-fresh and open-existing branches (a stale
  plaintext file reused by the create branch previously produced `SQLITE_NOTADB: file is not a
  database`), and uses the same helper on `close()`. Those per-handle sweeps are immediate, since
  the caller holds that engagement open and any scratch copy of it is stale by definition.
  `workflow-runner.ts` additionally sweeps `StoragePaths.engagementsDir` as a Step 0 before creating
  the engagement, so a normal run self-heals leftovers from a previous crash — but that
  directory-wide pass skips scratch files younger than 60 seconds
  (`MIN_DIRECTORY_SWEEP_AGE_MS`), so a concurrently running session cannot have its working
  plaintext file deleted out from under it.
- **Startup key rotation / hang.** `EngagementStore.syncEncryptionFromConfig()` no longer calls
  `ensureKeySync()`. It uses `loadKeySync()` and, when no key is present, degrades to
  `encryptionEnabled = false` with a one-time stderr warning naming the keychain service/account and
  `argus encryption init`. This removes the path that minted a replacement key on a failed keychain
  read and — on macOS — blocked indefinitely in the keychain authorization dialog
  (`SecKeychainAddGenericPassword → defaultKeychainUI → AuthorizationCopyRights`). Ordinary commands
  such as `argus engagements` no longer hang; `ensureKeySync()` is now documented as explicit-init-only.

Verification: the production fingerprint (`service=argus account=master-key`, sha256 prefix
`30af2c50e8a451b0`) is identical before and after running the encryption suites; `~/.argus/engagements`
held 8,972 entries throughout. The focused encryption files pass 87/87, and the full `test/argus/`
suite is now **1,451 pass, 2 skip, 0 fail** (baseline before this work: 1,438 pass / 3 fail / 2 skip) —
the previously hanging `engagements handles empty state gracefully` and `llmStatus reflects crash when
worker exits immediately` tests now pass. Residual: the 961 stale `.decrypted` files already under
`~/.argus` are removed by the next run's Step 0 sweep (they are hours old, so the 60-second grace
period does not spare them), and engagements encrypted with the old (pre-rotation) master key
remain permanently undecryptable — that part is irreversible.

### 11. Production LLM reliability is not proven at scale

Fallbacks and retry logic exist, but these areas remain insufficiently validated:

- malformed JSON and tool-call recovery under real provider responses,
- rate-limit handling across providers,
- provider failover,
- token and cost accuracy,
- long-running context retention,
- prompt-injection resistance against adversarial target data,
- degraded-mode reporting visible to operators.

## Testing and CI gaps

### 12. CI does not yet prove a clean full suite

The randomized collection-order job is currently non-blocking:

**Re-verified 2026-12-05: this is no longer true.** The job is `collection-order-check` in
`.github/workflows/lint.yml`; it runs three independent seeds (`101`, `202`, `303`) as parallel
shards, each with `--iterations 1`, and the step ends in `exit $exit_code` with no
`continue-on-error` anywhere in the workflow — so a collection-order failure now blocks.

The historical description (kept for context) was:

```yaml
continue-on-error: true
```

It reported fragility but did not block merges.

The standard CI path also excludes or schedules separately:

- database tests,
- Redis tests,
- E2E tests,
- Docker tests,
- fixture and full-matrix tests.

This is operationally reasonable, but it is not equivalent to proving that all tests pass on every change.

### 13. Skips, xfails, and xpasses need cleanup

The 55 skipped and 7 xfailed tests need classification into:

- intentionally environment-gated,
- obsolete,
- genuinely unsupported,
- or blocked by incomplete CI setup.

The 27 xpasses should be reviewed and either:

- converted into normal passing tests,
- or made strict so regressions become visible.

### 14. Benchmark and soak validation remain incomplete

Infrastructure exists for:

- false-negative benchmarking,
- long-run drift testing,
- memory, cost, and quality monitoring.

Re-verified 2026-12-05: a ground-truth path exists but is nearly empty —
`tests/test_benchmark_false_negatives.py` loads per-fixture `manifest.json` files, and exactly one
fixture has one (`argus-workers/test_fixtures/simple-web-app/manifest.json`). Real target runs and
validated baseline results are still missing, and the remaining fixtures (ai-chatbot, auth-bypass,
html-forms) carry no expected-findings manifest, so a false-negative rate cannot be computed
across them.

## Documentation and governance

### 15. Documentation is labeled, and was re-synced to source on 2026-12-05

Every document carries a current-status notice. On 2026-12-05 the tree was
re-read against the code and the structural claims were corrected where they
had drifted: tool counts (74 YAML / 82 registered), CLI surface (**13** commands after `argus skill`
landed with #53/#54),
TUI slash surface (17 commands), migration count (48), capabilities enum (37),
and the TUI/report/visualizer/composite-engine sections above.

**Re-counted 2026-12-16 at `cc15e76d`:** 85 YAML tool definitions / 93 registered tools
(`tool_definitions.TOOLS`), 15 CLI commands (`src/argus/cli.ts`), 21 TUI slash commands, 60 SQL
migration files (`001`–`058`; `049` and `050` each have two files sharing a prefix), 38
`Capability` enum members (`src/argus/shared/capabilities.ts`), 9 TUI route components, and the
seven browser verifiers (`jwt`, `bola`, `ssrf`, `lfi`, `secrets`, `xss`, `priv-esc`). The
2026-12-05 figures are historical.

What is still true of this item: older documents keep their own dated test-run
numbers (for example "4,908 passed"), which are historical evidence and not
current baselines. Treat any test count as belonging to the date next to it.

### 16. Governance is documented, not operationally enforced

The following still require real organizational action:

- signed authorization workflow,
- incident-response rehearsal,
- dated reviewer sign-off,
- license and legal review,
- retention-policy enforcement review,
- insurance and liability decisions,
- third-party penetration testing,
- organizational readiness review.

## Practical completion order

The highest-value sequence is (dependency order, current as of 2026-12-06):

1. **Phase 6 — engagement policy envelope** (merged as PR #56, `04da9ca7`, 2026-12-06): structured, enforced engagement rules — testing
   windows, authentication conditions, data handling, evidence retention — on top of the existing
   scope, AEE and egress controls. Its stated limits are: AEE script egress is confined by the
   parent-side broker when the host offers a confinement mechanism (macOS `sandbox-exec`,
   Linux seccomp), while external scanners remain argument-validated only
   (`STATIC_ONLY`) and the browser path is `PARTIAL`; AEE rate limiting is one slot per script
   execution, not per outbound request; redirect and external-transmission restrictions are
   `partial`; windows/expiry/authentication are re-checked before every dispatch but do not
   interrupt a running process. Strict mode (`ARGUS_STRICT_EGRESS=1`) refuses any network-capable
   execution that has neither an enforceable boundary nor a durable audit sink.
2. **Phase 7 — context isolation, read-only pre-gate and engagement closeout.**
3. **Phase 9 — security coverage taxonomy**, extracted from the source and consuming Phase 2's
   versioned threat mappings.
4. **Phase 10 — observation/finding deduplication and the failure-to-pass verification gate.**
   The gate has landed on `feat/phase-10-verification-orchestration` (2026-12-07): a fixed claim
   now needs a new observation recorded after the claim, under the baseline's procedure, with
   captured evidence. Blocked, inconclusive, unsupported, incomplete, replayed and unrecorded
   attempts are unproven, and the record is append-only. Continuous monitoring no longer closes a
   finding from absence: `scan_diff_engine` reports `not_observed` unless the gate confirms a fix.
   The 25% context reserve also landed (`runtime/context_budget.py`, wired into
   `ReactAgent.get_context`). Observation deduplication across tools/workers/passes is also
   closed (PR #77: `b135bdcc`, `916032b4`).
5. **Phase 3 — memory invalidation and cold-reader verification** (gated on Phase 10).
6. **Phase 11 — integration and hardening.**
7. Prove the complete scan path with provisioned binaries against controlled vulnerable targets,
   then run the active-defense, false-negative and soak evaluations.
8. Finish or explicitly narrow the TUI, report-export and attack-visualization scope.
9. Convert governance templates into executed organizational controls.

Collection-order determinism and a clean CI baseline are no longer items on this list: they were
closed on `master` (`dc8895c7`).

Until these items are closed with source-level and runtime evidence, Argus should be described as a substantial security-assessment platform with partial autonomous capabilities—not as fully autonomous red-team software.