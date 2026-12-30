# Full-system audit remediation report

Date: 2026-12-30
Worktree: `.worktrees/full-system-audit-remediation`
Branch: `fix/full-system-audit-remediation` (base `35d249ad01861e1c0cccdf22996744a9c37e19fb`)
Status: remediation work committed on the repair branch; not merged or pushed.

## A. Executive summary

This batch closes the confirmed audit findings F-01 through F-15 that were
reproduced in the worker, MCP transport/server, verification pipeline, SPEC
catalogue and TUI/CLI surface. The most important changes are:

- Scope is fail-closed by default in both Python and TypeScript. Legacy
  `warn`/`open` modes are parsed for compatibility but never authorize an
  out-of-scope target. `ARGUS_ALLOW_UNSCOPED` cannot reopen allowlist/enforce,
  autonomous or production runs.
- Verification results use one typed contract (`contract_version = 1`) between
  the Python worker, MCP server and TypeScript bridge. Malformed output is never
  treated as a negative result.
- Promotion to `CONFIRMED` requires the persisted `verification_results` row,
  including in local CLI auto-verification. The row id now survives into
  persisted finding evidence.
- The finding classifier now derives severity from CVSS v3.1 FIRST qualitative
  bands and vectors, MITRE CWE reference scores, and OWASP Top 10 2021/CWE
  mappings. Unknown finding types keep their reported severity and are marked
  `severity_source="reported"` instead of receiving an invented score.
- MCP supports the standard `initialize`, `notifications/initialized`,
  `tools/list` and `tools/call` lifecycle alongside the existing custom bridge
  methods, with structured JSON-RPC errors and bounded subprocess execution.
- Dead code and stale docs were removed; generated tool files are in sync with
  88 YAML definitions (96 registered `ToolDefinition`s).

## B. Finding register

| ID | Finding | Resolution | Evidence |
| --- | --- | --- | --- |
| F-01 | Scope defaults and legacy modes allowed unscoped execution | Fail-closed defaults in TS validator/config/settings, YAML config and Python validator; legacy `warn`/`open` deny out-of-scope targets; `ARGUS_ALLOW_UNSCOPED` restricted and not forwarded to children; doctor reports unsafe legacy mode/empty allowlist | `target-validator.ts`, `argus-tools.ts`, `config/loader.ts`, `config/settings.ts`, `argus.config.yaml`, `commands/doctor.ts`, `tools/scope_config.py`, `tools/scope_validator.py`, scope tests (191 Python scope tests, TS scope suite) |
| F-02 | Scope check only inspected top-level target keys | Recursive URL/URL-like argument extraction (`_collect_scope_targets`), including nested objects/lists, secondary URLs, embedded URLs and relative paths | `mcp_server.py`, `test_mcp_protocol_conformance.py` |
| F-03 | Promotion trusted caller-supplied verification metadata; local path skipped persistence | Promoter validates the persisted row by id/engagement/finding/proof/contract/evidence/authorization; verification agent persists before promotion; local auto-verify passes contract, ids and refs; `verification_result_id` is preserved in evidence | `finding_promoter.py`, `verification_agent.py`, `cli/_local_mode.py`, `proof_status.py`, `test_source_validation_integrity.py`, verification/provenance suites |
| F-04 | SPEC had no operator audit/reconciliation for dangling verification proofs | Added paginated `audit_dangling_proofs` and dry-run/apply `reconcile_dangling_proofs` (quarantines, never deletes) and `argus spec audit --reconcile [--apply]` | `spec/service.py`, `cli/cmd/spec.py`, `cli/main.py`, `tests/test_spec_dangling_proofs.py` |
| F-05 | `/scan` was advertised but not registered; test expected it removed | Registered `scan` as an alias of `assess`; updated help/tests | `tui-commands.ts`, `tui-commands.test.ts` |
| F-06 | Dead `ArgusDecryptCommand` and README caveat | Removed the unused command and stale README row; test asserts it is not exported | `argus/cli.ts`, `README.md`, `cli.test.ts` |
| F-07 | Tool counts/registry documentation drift | README now states 88 YAML definitions and 96 `ToolDefinition`s; generator docs corrected; generated files checked | `README.md`, `tool_definitions.py`, generator `--check` |
| F-08 | `argus spec` command not registered; TS spec surface only handled list/stats | Registered `ArgusSpecCommand` in all three entry points; supports list/show/stats/recall/audit; quote-aware recall objectives | `argus/cli.ts`, `argus/index.ts`, `argus/main.ts`, `src/index.ts`, `commands/spec.ts`, spec tests |
| F-09 | Doctor treated missing key/corrupt/unreadable credentials as "file not found" | Added secret-free `CredentialStore.inspect()` with explicit states (`absent`, `plaintext`, `encrypted`, `encrypted_no_key`, `corrupt`, `unreadable`) and doctor guidance | `engagement/credentials.ts`, `commands/doctor.ts`, `credentials.test.ts` |
| F-10 | Finding verifier had no typed result contract; malformed output could be read as negative | Strict typed envelope in Python and TS, `finding_id` in verifier input/tool schema, finding/engagement identity checks, malformed state logged/emitted, generated tools refreshed | `tools/verification/result_contract.py`, `run_finding_verifier.py`, `finding_verifier.yaml`, `verification-contract.ts`, `workflow-runner.ts`, `mcp-client.ts`, contract tests |
| F-11 | MCP server lacked standard MCP methods/conformance coverage | Added standard lifecycle methods over stdio while preserving bridge methods; real worker subprocess conformance test | `mcp_server.py`, `mcp_protocol_conformance.py` |
| F-12 | MCP client had no request queue deadlines/cancellation | Single-flight dispatch queue with queue timeout (`QUEUE_TIMEOUT`), execution timeout starting at dispatch, `AbortSignal` cancellation and `notifications/cancelled`, clean shutdown cleanup | `mcp-client.ts`, `mcp-client.test.ts` |
| F-13 | Tool subprocesses could hang, leak grandchildren or exhaust memory | Shared `run_bounded` with capped streaming stdout/stderr, process-group termination, SIGTERM/SIGINT then SIGKILL, timeout/cancel flags and sentinel return code; wired into MCP server | `tools/bounded_process.py`, `mcp_server.py`, `test_bounded_process.py`, MCP server tests |
| F-14 | JSON-RPC errors were unstructured strings | Stable `error.data` fields (`error_type`, `code`, `retryable`); client consumes structured errors in circuit breaker and tool results | `mcp_transport.py`, `mcp-client.ts`, protocol tests |
| F-15 | Worker exit handling missed clean exits; obsolete delegate registry remained | Unexpected exit (including code 0) restarts; intentional shutdown does not; removed unused `_delegate_tools.py`; deterministic tool generation | `mcp-client.ts`, `argus-workers/_delegate_tools.py` (deleted), generator checks, lifecycle tests |

### Framework-aligned finding classifier

`argus-workers/tools/framework_classifier.py`:

- CVSS v3.1 FIRST qualitative rating bands (0.0 None, 0.1–3.9 Low, 4.0–6.9
  Medium, 7.0–8.9 High, 9.0–10.0 Critical).
- CVSS v3.1 base-vector parser (AV/AC/PR/UI/S/C/I/A, scope change and
  temporal independence) for supplied vectors.
- MITRE CWE reference CVSS scores plus CWE IDs for known weakness types.
- OWASP Top 10 2021 categories, built in and loaded from
  `config/cwe_owasp_mappings.yaml`.
- `classify_finding` / `enrich_finding_classification` wired into
  `FindingPersistenceService._preprocess` and `parsers/normalizer.py`.
- Unknown types retain the reported severity with
  `severity_source="reported"`; explicit caller-supplied CVSS/OWASP/CWE values
  are preserved.

## C. Architectural changes

- One scope decision model (fail-closed allowlist) shared by native tools,
  shell gate, TUI validator, Python validator and worker environment.
- One typed verification envelope shared by Python tool output, MCP server
  metadata, TS bridge parsing and findings promotion authority.
- One bounded subprocess runner for MCP tool execution.
- Standard MCP lifecycle added as an additive protocol surface; the custom
  `list_tools`/`call_tool` bridge contract remains compatible.
- SPEC gains a read-only audit plus explicit, non-destructive reconciliation
  action for dangling proofs.

## D. Files changed

Worker/CLI/SPEC: `mcp_server.py`, `mcp_transport.py`,
`tools/bounded_process.py`, `tools/framework_classifier.py`,
`tools/scope_config.py`, `tools/effective_scope.py`, `tools/scope_validator.py`,
`tools/verification/result_contract.py`,
`tools/verification/finding_promoter.py`, `tools/verification_agent.py`,
`tools/verification/proof_status.py`, `tools/scripts/run_finding_verifier.py`,
`tools/definitions/finding_verifier.yaml`,
`orchestrator_pkg/persistence/finding_persistence_service.py`,
`parsers/normalizer.py`, `cli/_local_mode.py`, `cli/cmd/spec.py`,
`cli/main.py`, `spec/service.py`, `tool_definitions.py`,
`_generated_tools.py`, deleted `_delegate_tools.py`.

TUI/bridge/config: `bridge/verification-contract.ts`, `bridge/types.ts`,
`bridge/mcp-client.ts`, `workflow-runner.ts`, `shared/target-validator.ts`,
`config/loader.ts`, `config/settings.ts`, `engagements/credentials.ts`,
`commands/doctor.ts`, `commands/spec.ts`, `tui-commands.ts`, `argus/cli.ts`,
`argus/index.ts`, `argus/main.ts`, `src/index.ts`, `tool/argus-tools.ts`,
generated `argus-tools.generated.ts` and `argus-tools.specs.generated.ts`,
`argus.config.yaml`, `README.md`.

Tests added/updated: `test_framework_classifier.py`,
`test_spec_dangling_proofs.py`, `test_mcp_protocol_conformance.py`,
`test_bounded_process.py`, `test_mcp_server.py`, `test_scope_validator.py`,
`test_execution_scope_authority.py`, `test_source_validation_integrity.py`,
`test_finding_persistence_service.py`,
`verification-contract.test.ts`, `bridge/mcp-client.test.ts`,
`credentials.test.ts`, `cli.test.ts`, `commands-spec.test.ts`,
`scope-resolution.test.ts`, `tui-commands.test.ts`, `argus-tools.test.ts`,
`workflow-runner.test.ts`.

## E. Test report

Executed in the worktree with temporary `ARGUS_DATA_DIR` and `DATABASE_URL=""`
(no live user store touched unless stated):

- Python focused batch: 18 test modules including classifier, persistence,
  verification E2E, provenance, MCP server/transport, scope, SPEC and local
  verification → **529 passed**.
- Python scope integration batch (8 modules) → **191 passed**.
- Python new bounded-process + MCP protocol conformance tests → **11 passed**.
- TS scope/doctor/credentials/tui/spec/tool batch → **201 passed**.
- TS workflow-runner/self-healing/security batch → **140 passed**.
- TS credentials/cli/spec/bridge contract+bridge client/doctor batch → **171 passed**.
- `scripts/generate_tool_defs.py --check` and
  `scripts/generate_argus_tools_ts.py --check` → **PASS**.
- `python -m py_compile` on all modified Python implementation modules → **OK**.

## F. E2E evidence

- Real MCP worker subprocess test: spawns `mcp_server.py` over stdio, sends
  `initialize`, `notifications/initialized`, `tools/list`, `tools/call`
  (invalid params and unknown tool) and unknown method; verifies clean exit
  code 0, protocol negotiation, 50+ tool schemas including `finding_verifier`
  `finding_id`, and structured error payloads.
- Local SQLite verification flow test: mocked verifier payload produces
  `CONFIRMED` only when an authoritative matching verification row exists; a
  payload without a persisted row id stays `PENDING`.
- SPEC dangling-proof CLI test: dry run reports without mutation; `--apply`
  quarantines the record.
- No live target/browser/PostgreSQL E2E run was performed in this batch.

## G. DB / migration results

- No new database migration was added.
- Verification persistence uses the existing `verification_results` contract
  (SQLite in local mode, PostgreSQL repository in server mode).
- PostgreSQL and Redis-backed integration paths were not run in this batch;
  they remain a verification gap.

## H. Security / governance results

- Default scope fails closed; empty allowlist authorizes nothing; blocked
  targets are always denied; loopback/link-local/metadata SSRF checks remain.
- Autonomous mode rejected in tests for legacy/undefined scope modes.
- Tool children do not inherit `ARGUS_ALLOW_UNSCOPED`; scope env is normalized.
- Verification promotion fails closed without a matching persisted proof row.
- Credential inspection never returns secret values.
- Structured MCP errors expose stable error types without hiding failures.
- Independent external review required for F-01/F-02/F-03/F-10 was **not**
  performed; only self-review and tests were done.

## I. Remaining problems / limits

1. The original audit's numbered acceptance list **AC-01..AC-35** is not present
   in this repository or the retained context, so it could not be mapped
   truthfully item-by-item. Coverage is recorded by finding ID above.
2. Broad milestone gaps in M3/M5–M12 were not all implemented in this batch.
   Existing milestone implementations/tests remain in the repository, but
   items such as new ownership reconciliation, evidence encryption/migration
   tracking, collaboration skill propagation, dual-graph SQLite work,
   SARIF/AEE/WAF/honeypot gaps and clean-install E2E were not independently
   re-audited/completed here. Treat these as open.
3. Full Python and TypeScript suites were not run; only focused and related
   suites were run. PostgreSQL/Redis-dependent tests and live tests were not
   run.
4. Legacy `warn`/`open` values still parse for backward compatibility. They
   are non-authorizing and doctor warns about them; remove them only if all
   consumers are migrated.
5. Final acceptance still needs independent review, full CI, and a clean
   install/live E2E run on a separate environment.

## J. Git summary

- Branch: `fix/full-system-audit-remediation`
- Base commit: `35d249ad01861e1c0cccdf22996744a9c37e19fb`
- Commit: one remediation commit on the repair branch (see `git log -1`).
- No merge to master/main, no push, no release, no live `~/.argus` changes.
