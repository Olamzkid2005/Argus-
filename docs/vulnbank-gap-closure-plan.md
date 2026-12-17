# VulnBank Gap Closure Programme — Implementation Plan

> **Status:** Plan only. No implementation started.
> **Date:** 2026-12-17
> **Scope:** `argus-workers/`, `Argus-Tui/`, `contracts/`, `live-testing/`, `docs/`
> **Purpose:** Close the assessment gaps found in the VulnBank review.
> **Approach:** Integration and capability completion. Reuse the existing components first.

---

## 1. Current state and goal

The roadmap direction is right. Much of the required machinery already exists in Argus.
The problem is that it is incomplete, disconnected, narrow, or not persisted as proof.

| Stage | Current state | Existing foundation | Main missing part |
| --- | --- | --- | --- |
| 1. Proof and authentication | Partial | `agent/auth_sessions.py`, `agent/auth_env.py`, `agent/auth_checkpoint.py`, ReActAgent identity wiring | Wrappers drop the auth context; browser proofs do not reach the Python proof store; unbound runs still happen |
| 2. Two-account BOLA/BOPLA | Partial | `runtime/workflows/bola.py`, `tools/dual_auth_scanner.py`, TypeScript `BOLAVerifier` | No shared object map; narrow patterns and caps; weak `playwright-bola`; proof not persisted |
| 3. Business logic flows | Largely missing | Taxonomy entry `BIZ.LOGIC.BUSINESS_FLOW_ABUSE`, Semgrep rules, methodology notes | No executable flow engine or verifier |
| 4. Deeper vulnerability testing | Shallow/partial | Nuclei templates, Python CSRF verifier, GraphQL introspection tool, AI surface scanner | Class checks stop at discovery or generic payloads; missing contracts and mappings |
| 5. Source mode | Partially implemented | `orchestrator_pkg/repo_scan.py`, Semgrep, dependency checks, `tools/source_context.py`, Git history context | No route correlation; no explicit `not assessable` result; no static proof contracts |
| 6. Verification and coverage | Partial | 13 contracts in `contracts/verification_contracts.json`, `reproduction_engine.py`, browser `proof.ts` | Proof split between TypeScript and Python; no continuous coverage gate; no regression matrix |

**Goal:** On the controlled VulnBank regression target, move each vulnerability class to an honest, evidence-backed result. Keep these outcomes separate:

- Detected and independently verified.
- Detected but not verified.
- Missed.
- Not assessable or not executed.

Never combine the last three into a clean result.

---

## 2. Non-negotiable rules

1. **Do not rebuild what exists.** Each workstream starts with a reuse audit. Extend the current modules instead of creating competing ones.
2. **Keep the explicit assessment boundary.** Commit `7da1046` made free-form chat conversational. Only `/assess`, `/recon`, and `/blitz` start the assessment pipeline. Keep that rule.
3. **Bind every execution.** Any security-tool call started from a conversation must carry an engagement ID. Refuse unbound assessment operations.
4. **Keep scope, egress, and approval controls.** Every new request path goes through the existing scope validator, egress policy, engagement policy, and approval layer. Never weaken them.
5. **One authoritative proof store.** The shared verification contract is the authority. Browser verification submits evidence, identity, contract ID, and result to the Python persistence path. A finding becomes verified only after that record validates.
6. **Continuous coverage.** Every new tool in Stages 2–5 lands with its proof contract, verifier tests, and capability mapping. Do not wait for a final stage.
7. **Governed account creation.** Automatic test-account creation is off by default. Enable it per engagement. Privileged roles need operator authorization or controlled lab provisioning. Never assume a registration endpoint grants admin or merchant roles.
8. **Lab first for state changes.** Business-flow tests and concurrency tests use disposable lab accounts and fixtures. Apply hard request, amount, concurrency, and sampling limits. Require explicit approval for state-changing calls.
9. **No secret leakage.** Credentials, tokens, and session data stay out of logs, prompts, findings, reports, and evidence. Use the existing redaction helpers.
10. **No claim without evidence.** A tool run or a raw finding never promotes coverage to `verified`. A missed item stays missed. An inconclusive test stays inconclusive.

---

## 3. Existing components to reuse

| Need | Existing code | Plan treatment |
| --- | --- | --- |
| Identity sessions | `argus-workers/agent/auth_sessions.py`, `agent/auth_env.py`, `agent/auth_checkpoint.py`, `agent/react_agent.py` (`set_auth_context`, `make_auth_tool`) | Extend. Fix wrapper integration and transport coverage. Do not build a new session store. |
| Run binding and evidence | `argus-workers/tools/run_engagement.py` (`ensure_engagement`, `create_engagement`, `attach_run`), TS `engagement/run-context.ts`, `tool/argus-tools.ts`, evidence collector | Prove and finish every call path. |
| BOLA/BOPLA | `argus-workers/runtime/workflows/bola.py`, `tools/dual_auth_scanner.py`, TS `browser/verifiers/bola.ts` | Unify around one engagement-owned object map. Reuse the stronger verifier controls. |
| Verification | `contracts/verification_contracts.json`, `argus-workers/tools/verification/reproduction_engine.py`, `finding_promoter.py`, TS `browser/proof.ts`, `browser/contracts.ts` | Keep the shared contract as the authority. Add the missing bridge and new contracts. |
| Source analysis | `argus-workers/orchestrator_pkg/repo_scan.py`, `tools/source_context.py` (`analyze_source_finding`), Semgrep rules, source map, Git context | Add route correlation, combined provenance, and honest `not assessable` states. |
| Class checks | `tools/web_scanner.py`, `web_scanner_checks/*`, `tools/api_spec_scan.py`, `tools/ai_vuln_scanner.py`, `tools/session_hijack_scan.py`, browser verifiers | Extend with behavioural checks and real verifiers. Do not only add Nuclei templates. |
| Policy and approval | `tools/scope_validator.py`, `tools/egress_policy.py`, `runtime/engagement_policy.py`, `tools/tool_runner.py`, `agent/delegation/tool_executor.py` (`validate_approval`, `HIGH_IMPACT_TOOLS`) | Reuse for every new tool and flow. |
| Coverage | `security_coverage/definitions/taxonomy.yaml`, `capability-mappings.yaml`, `security_coverage/` engine | Update with real verifiers. Never promote status on tool execution alone. |
| Tool health | `tools/definitions/` (`ai-surface`, `bucket_upload`, `phpcs` exist), `tool_definitions._tool_unavailability` | Add a five-level health check. Do not reinstall duplicate functionality. |

---

## 4. Workstream format and completion gate

Each workstream must meet all of these before review sign-off:

1. Reuse audit is written in the workstream report: what existed, what changed, why no duplicate was added.
2. Focused tests pass. Existing related tests also pass.
3. The negative control is covered: protected resources, invalid input, and unreachable targets do not become findings.
4. Execution, finding, and proof are saved under the engagement when the path changes findings.
5. If the workstream produces verified coverage, its contract, verifier, capability mapping, and tests land together.
6. Taxonomy status changes only after the real verifier passes.
7. An independent reviewer checks policy boundaries, secret handling, evidence honesty, and test coverage.
8. The report cites artifacts: test output, evidence file path/hash, verification row, coverage report, or live-run record.

**Mandatory review:** every workstream needs an independent code review before merge. The reviewer signs off on scope, egress, approval, secret redaction, and evidence honesty.

---

## Stage 0 — Baseline, health, and regression matrix

Set up measurement before new capability work. This stage is small and runs first.

### W0.1 VulnBank regression matrix and checklist — S
**Goal:** Turn the known vulnerability list into a machine-readable checklist and an initial `Pending` regression matrix.
**Work:** Create a checklist with id, class, group, required evidence, and coverage objective where one exists. Create the official matrix with the classes: BOLA, BOPLA, Mass assignment, Transaction logic, Race conditions, Weak password reset, Session weaknesses, CSRF, Upload vulnerabilities, Path traversal, GraphQL authorization, AI security, Rate limiting, Source-level vulnerabilities. Mark all as `Pending`.
**Acceptance:** Every listed item has one row. No item is marked supported or verified. The matrix uses four separate outcomes: verified, detected-unverified, missed, not assessable/not executed.
**Verification:** Schema test for the checklist; review the matrix.
**Files:** `live-testing/vulnbank-gap-checklist.json`, `live-testing/vulnbank-regression-matrix.md` (new).
**Depends on:** None.

### W0.2 Tool health check and baseline — S
**Goal:** Report whether tools exist, work, and persist evidence. Do not reinstall duplicate functionality.
**Work:** Add health checks with five levels: definition registered, dependencies installed, invocation successful, finding or clean result produced, evidence persisted. Run it for the tools used in Stages 1–5 (`ai-surface`, `bucket_upload`, `phpcs`, `dual_auth_scanner`, `playwright-bola`, `graphql`, `ai_vuln_scanner`, browser verifiers). Record failures.
**Acceptance:** Each tool reports its exact level and missing prerequisite. A registered definition does not count as available. A successful exit code does not count as evidence.
**Verification:** `python -m pytest tests/test_tool_definitions.py tests/test_run_engagement.py -q`; run the health check and save the report.
**Files:** health check script/command, `live-testing/tool-health-2026-12-17.md` (new).
**Depends on:** None.

### W0.3 Regression runner and evidence capture — M
**Goal:** Run the `ARGUS-VULNBANK-REGRESSION` engagement and record the full chain for each test.
**Work:** Script or command that runs an authorized lab engagement with controlled identities. For each test, record tool execution ID, engagement ID, endpoint, identity, scope decision, request/response references, evidence hashes, verification contract, verifier result, and final coverage status. Compute matrix results from stored records, not from chat output.
**Acceptance:** A run produces one engagement. The report separates verified, detected-unverified, missed, and not assessable/not executed. The runner never turns missing data into a pass.
**Verification:** Unit test with fixture records; dry run.
**Files:** regression runner (new script), tests.
**Depends on:** W0.1, W0.2.

**Checkpoint 0:** Checklist, matrix, health report, and runner exist. The baseline report records current misses without claiming failures as passes.

---

## Stage 1 — Trust foundation (highest priority)

**Exit condition:** One authenticated two-identity assessment preserves every execution, finding, and proof under one engagement.

### W1.1 Engagement binding and strict assessment boundary — M
**Goal:** Every tool execution carries an engagement ID, and conversations cannot start the assessment pipeline by accident.
**Reuse / files:** `tools/run_engagement.py`, TS `engagement/run-context.ts`, `tool/argus-tools.ts`, `tui-commands.ts`, `workflow-runner.ts`, `argus-workers/scripts/generate_argus_tools_ts.py`.
**Work:** Audit every entry path: TUI chat tools, MCP tools, wrapper scripts, delegate shims, browser tools, and subagents. Keep `/assess`, `/recon`, and `/blitz` as the only pipeline starters. Refuse a security-tool call with no engagement binding. Ensure all findings and raw outputs go through `attach_run` or the equivalent single writer.
**Acceptance:** A free-form run keeps one engagement. Every finding row has an evidence file. An unbound tool call is refused with a clear message. Plain chat does not start an assessment.
**Verification:** `python -m pytest tests/test_run_engagement.py tests/test_assessment_orchestrator.py tests/test_run_agent_tool.py -q`; TS `bun test test/argus/unit/tool/argus-tools.test.ts test/cli/tui/argus-slash-command.test.ts`; live lab check.
**Depends on:** W0.3.

### W1.2 Auth wrappers and transport for all tools — M
**Goal:** Make authentication established through wrappers usable by later tools, without identity mixing.
**Reuse / files:** `tools/login.py`, `tools/register.py`, `agent/tools/login_tool.py`, `agent/tools/register_tool.py`, `agent/auth_sessions.py`, `agent/auth_env.py`, `agent/auth_checkpoint.py`, `agent/react_agent.py` (`make_auth_tool`).
**Work:** Stop discarding `_auth_ctx` in the wrappers. Persist the session into the existing identity-scoped store or checkpoint. Extend subprocess auth transport beyond the current `AUTH_ENV_TOOLS` allowlist where a tool actually reads credentials. Keep the adapter small and explicit. Never put credentials in `os.environ` or logs.
**Acceptance:** Login or register through each path makes the session usable by the next tool call. Two identities never share headers or cookies. An expired session pauses for credentials instead of continuing anonymously. Existing redaction tests pass.
**Verification:** `python -m pytest tests/test_login.py tests/test_register.py tests/test_login_tool.py tests/test_register_tool.py tests/test_auth_sessions.py tests/test_auth_checkpoint.py -q`.
**Depends on:** W1.1.

### W1.3 Browser proof to authoritative Python persistence — M (split into two PRs if over 5 files)
**Goal:** End the split where browser proofs never reach the Python proof record.
**Reuse / files:** `Argus-Tui/packages/opencode/src/argus/browser/proof.ts`, `browser/contracts.ts`, `browser/verifiers/`, `browser/engine.ts`; `argus-workers/tools/verification/reproduction_engine.py`, `finding_promoter.py`; `contracts/verification_contracts.json`.
**Work:** Make the browser verifier emit a contract-shaped proof with evidence, identity, contract ID, and result. Submit it to the authoritative Python persistence path. Python validates the contract and writes the `verification_results` row with evidence references. Only then can the finding become verified. Remove the stale note that browser proofs cannot reach the Python ledger.
**Acceptance:** A browser BOLA or XSS proof creates a persisted verification row with `reproduced` status, contract provenance, and evidence. A failed or incomplete browser run stays `not_reproduced`, `inconclusive`, or `unsupported`. A bare `passed: true` never upgrades a finding.
**Verification:** TS `bun test test/argus/unit/browser/contracts.test.ts test/argus/unit/browser/verifiers/bola.test.ts test/argus/unit/browser/proof-status.test.ts`; Python `pytest tests/test_verification_contract_parity.py tests/test_verification_persistence.py tests/test_verification_contract.py -q`.
**Depends on:** W1.1.

### W1.4 Trust-chain proof on a lab target — M
**Goal:** Prove the full chain with one authenticated two-identity assessment.
**Work:** Build an end-to-end test that registers or uses two identities, runs a scoped scan and a browser verification, and checks that one engagement holds executions, findings, evidence files, and a verification row. Test fail-closed cases: unbound call, out-of-scope call, missing proof.
**Acceptance:** Exit condition of Stage 1 is met. Every stored finding links to an evidence file. Browser proof appears in the Python verification store. Coverage reports only the verified item as verified.
**Verification:** Integration test with fixture app and local store; then the first `ARGUS-VULNBANK-REGRESSION` partial run with operator approval.
**Depends on:** W1.1, W1.2, W1.3.

**Checkpoint 1:** Trust chain works end to end. Independent review confirms no scope, egress, approval, or boundary regression.

---

## Stage 2 — Authorization intelligence

**Exit condition:** Controlled cross-account tests correctly distinguish protected resources, unauthorized access, and inconclusive responses.

### W2.1 Governed account provisioning and identity lifecycle — M
**Goal:** Create test identities only when the operator enables it and only through supported paths.
**Reuse / files:** `agent/tools/register_tool.py`, `agent/auth_sessions.py`, `agent/auth_checkpoint.py`, `runtime/engagement_policy.py`, `tools/definitions/register.yaml`.
**Work:** Add an explicit per-engagement enable flag for automatic two-account creation. Check whether signup exists before trying. Store generated credentials securely with redaction. Keep identities and sessions separate. Add cleanup or retention rules. Require approval for privileged account creation. Admin and merchant identities use operator-supplied credentials or a controlled lab provisioning path.
**Acceptance:** Provisioning is off by default. Enabled runs create two accounts with distinct sessions. A signup that rejects extra fields does not create a role claim. Privileged creation needs approval. Credentials never appear in findings, logs, prompts, or reports. Cleanup or retention is recorded.
**Verification:** `python -m pytest tests/test_register_tool.py tests/test_auth_sessions.py tests/test_engagement_policy.py -q`; new fixture test for role refusal and cleanup.
**Depends on:** W1.2.

### W2.2 Engagement-owned object map and endpoint discovery — M
**Goal:** Create one shared map of discovered objects and their owners for BOLA, BOPLA, and later class checks.
**Reuse / files:** `runtime/workflows/bola.py` (`DiscoverOwnedResourcesStep`), `tools/dual_auth_scanner.py` (`RESOURCE_PATTERNS`), `tools/scripts/request_surface.py`, OpenAPI/API discovery tools, `tools/run_engagement.py`.
**Work:** Define and persist the object map under the engagement with: endpoint, HTTP method, object type, object ID, owner identity, role, owner response evidence, and other-identity access result. Discover objects from authenticated crawl, OpenAPI documents, and observed responses, not only predefined regex patterns. Keep bounded sampling.
**Acceptance:** One map serves Python and TypeScript consumers. Each object records its owner from an authoritative owner response. The map is tied to the engagement and includes endpoint/method/type/ID. Discovery covers more than the current small pattern set without unbounded requests.
**Verification:** Unit tests with fixture API; `python -m pytest tests/test_bola_workflow_unit.py tests/test_bola_workflow_integration.py tests/test_dual_auth_scanner.py -q`.
**Depends on:** W1.2, W1.4.

### W2.3 Unified BOLA/BOPLA engine — M/L (split discovery, test, and proof if needed)
**Goal:** Unify `BolaWorkflow`, `DualAuthScanner`, and the TypeScript `BOLAVerifier` around the object map and strong proof rules.
**Reuse / files:** `runtime/workflows/bola.py`, `tools/dual_auth_scanner.py`, `tools/scripts/playwright_bola.py`, `tools/definitions/playwright-bola.yaml`, TS `browser/verifiers/bola.ts`.
**Work:** Run cross-account tests with the real identity sessions. Compare owner access with the other identity's access. Require controls similar to `BOLAVerifier`: anonymous denial, owner access, wrong-password rejection, and confirmation that the other identity received the owner's data. Add property-level checks in both directions for BOPLA. Keep GET/PUT by default. Do not auto-delete. Make `playwright-bola` use the unified path or clearly mark it legacy, so a 200 response alone is never a finding.
**Acceptance:** Protected objects return no finding. Unauthorized access to the owner's data produces a finding with both responses. A 200 response with unrelated public content does not count. BOPLA findings list the sensitive fields. The weak 200-only path cannot produce confirmed findings.
**Verification:** `pytest tests/test_bola_workflow_*.py tests/test_dual_auth_scanner.py tests/test_playwright_scripts.py -q`; TS `bun test test/argus/unit/browser/verifiers/bola.test.ts`; fixture end-to-end test.
**Depends on:** W2.2.

### W2.4 BOLA/BOPLA contract, mapping, and taxonomy — S/M
**Goal:** Make the improved BOLA/BOPLA result independently verified and honestly covered.
**Reuse / files:** `contracts/verification_contracts.json` (`bola-object-access`, currently `typescript`), `reproduction_engine.py`, `security_coverage/definitions/taxonomy.yaml`, `capability-mappings.yaml`.
**Work:** Connect Python scanner evidence to the existing BOLA contract or add the Python implementation where appropriate. Add a BOPLA contract if no existing category covers property exposure. Keep required controls and evidence in the contract. Map tools in capability mappings. Move only classes with a working verifier from planned to supported.
**Acceptance:** Cross-account test evidence reaches the Python proof record. BOLA and BOPLA have a verifier, negative control, and mapping. Taxonomy changes cite the verifier and passed tests. No status change without proof.
**Verification:** `pytest tests/test_verification_contract.py tests/test_verification_contract_parity.py tests/test_security_coverage_taxonomy.py tests/test_security_coverage_mappings.py -q`; TS contract test.
**Depends on:** W2.3.

**Checkpoint 2:** Controlled cross-account tests pass on the lab fixture. Verified BOLA/BOPLA proof is persisted. Protected, unauthorized, and inconclusive results are distinct. Independent review passes.

---

## Stage 3 — Business flow intelligence (largest new subsystem)

**Exit condition:** A controlled lab business-rule violation is detected, independently reproduced, and persisted. A valid transaction and an HTTP-200 error are not findings.

### W3.1 Flow definition schema and dry-run engine — M
**Goal:** Define reusable business flows in data, not one-off scripts.
**Work:** Add a flow definition schema: sequence of operations, identity per step, request templates, expected state, read-back checks, variation points, limits, and cleanup. Add a dry-run mode that validates requests and scope without sending state-changing calls. Add the engine core with flow definition, identity manager, state observer, parameter variation, concurrency controller, approval controller, evidence collector, and verifier hooks.
**Acceptance:** A flow file validates and runs in dry-run. The engine uses existing identity sessions and `ToolRunner` scope/egress checks. Every step records identity, request, response, and state before/after. No arbitrary code runs from a flow file.
**Verification:** Unit tests for schema validation, dry-run, and step execution against a local fixture app.
**Depends on:** W1.1, W1.2.

### W3.2 State observer and evidence collector — M
**Goal:** Decide findings from application state changes, not HTTP status codes.
**Work:** Add read-back steps that measure the affected state before and after an operation: balance, transaction list, card limit, ownership, payment status, and similar checks. Compare with expected state and a control run. Capture requests, responses, identities, and state snapshots as evidence with hashes. Mark an observation `inconclusive` when the target state cannot be read.
**Acceptance:** A transaction that returns 200 but changes no state is not a finding. A real negative transfer or duplicate credit produces a finding with before/after state and control evidence. Missing read-back capability yields `inconclusive`, not a pass.
**Verification:** Fixture app tests for correct transfer, rejected transfer, negative amount, and unreadable state.
**Depends on:** W3.1.

### W3.3 Bounded variation, concurrency, and sampling — M
**Goal:** Test boundary inputs, duplicate requests, and predictable values with hard limits.
**Work:** Add variation sets: negative, zero, huge, another user's recipient, extra JSON fields, and currency changes. Add a concurrency controller for bounded duplicate requests started together. Add bounded sampling for cards, bills, reference codes, and reset PINs. Enforce per-flow caps on requests, attempts, parallel calls, and amounts. Stop when the cap is reached. Record the cap in evidence.
**Acceptance:** Duplicate transfers or funding produce a precise state-based result. Sampling counts and request limits are enforced in tests. No unbounded brute force or reset guessing exists. Concurrency failures are marked inconclusive.
**Verification:** Deterministic fixture tests with barriers; cap limit tests; race fixture test.
**Depends on:** W3.2.

### W3.4 Approval controller and lab policy profile — S/M
**Goal:** Every state-changing flow step needs approval and a lab-safe default.
**Reuse / files:** `agent/delegation/tool_executor.py` (`validate_approval`, `HIGH_IMPACT_TOOLS`), `runtime/engagement_policy.py`, `tools/tool_runner.py`.
**Work:** Route the flow tool and its state-changing actions through the existing approval rule or a shared helper. Add a lab-only policy profile for disposable accounts and fixtures. Limit amounts, request counts, and side effects. Require explicit operator approval for transfers, card funding and limits, account creation with roles, uploads, and deletion. Support cleanup or restore steps. Refuse external or production targets by default.
**Acceptance:** Without approval, a state-changing flow is refused with an auditable reason. Lab mode works only on approved targets. Every approval is recorded with who approved it. Scope and egress checks run on every request.
**Verification:** `pytest tests/test_engagement_policy.py tests/test_tool_runner.py tests/test_async_tool_runner_policy.py -q`; approval refusal tests.
**Depends on:** W3.1.

### W3.5 Business-flow verification contract and verifier — M
**Goal:** Add a real oracle for business-rule violations.
**Reuse / files:** `contracts/verification_contracts.json`, `tools/verification/reproduction_engine.py`, `security_coverage/definitions/taxonomy.yaml` (`BIZ.LOGIC.BUSINESS_FLOW_ABUSE`, planned), `capability-mappings.yaml`.
**Work:** Define a contract category for business-rule violation with procedure, positive oracle, negative oracle, required controls, required evidence (state before/after, control flow, requests), limits, and failure semantics. Implement the verifier around the flow engine's state comparison. Keep unsupported results honest. Map the flow tool and update taxonomy only after the verifier passes.
**Acceptance:** A controlled negative-amount or duplicate-funding case reproduces with state evidence. A correct transaction and an HTTP-200 no-op do not reproduce. Unsupported flows return `unsupported`. Contract parity tests pass.
**Verification:** `pytest tests/test_verification_contract.py tests/test_verification_contract_parity.py tests/test_security_coverage_taxonomy.py tests/test_security_coverage_mappings.py -q`.
**Depends on:** W3.4.

### W3.6 VulnBank flow templates — M
**Goal:** Cover the listed business flaws on the lab target.
**Work:** Add flows for transfers (negative, zero, huge, invalid recipient, duplicate/race, limit, history access), cards (funding currency conversion, limit and funding mass assignment, predictable card numbers, balance race), bill payments (amount validation, reference predictability, history BOLA, race), weak reset PIN (leaked or 3-digit PIN path), and merchant payments (idempotency/replay, limits, raw card/CVV handling, object lookup). Keep flows parameterized by identities and targets.
**Acceptance:** Templates run only on lab targets with approval. Each flow states the expected rule and state oracle. Results feed the regression matrix.
**Verification:** Run on the lab fixture and a `ARGUS-VULNBANK-REGRESSION` lab run; record results.
**Depends on:** W3.3, W3.4, W3.5.
**Note:** This is the largest new capability. Do not claim it exists because scanner tools or Semgrep rules exist.

**Checkpoint 3:** A lab business-rule violation is detected, reproduced, and saved with proof. A valid transaction does not become a finding. Approval and caps are proven. Independent review passes.

---

## Stage 4 — Deep vulnerability verification

Every workstream here extends an existing tool or scanner. Each lands with its verifier contract, negative control, tests, capability mapping, and only then a taxonomy status change.

**Exit condition:** Each supported class has an actual verifier, a negative control, and an evidence contract.

### W4.1 Session lifecycle verification — M
**Goal:** Test browser token storage, logout invalidation, expiry, and cookie enforcement.
**Reuse / files:** `tools/session_hijack_scan.py`, `tools/browser_security_operator.py`, TS `browser/verifiers/`, Nuclei session checks.
**Work:** Add browser checks for localStorage/sessionStorage tokens, tokens in URLs, logout reuse of an old token/cookie, idle and absolute expiry where testable without long waits, and cookie flags and enforcement. Add a verifier contract category. Update `SESS.LIFECYCLE.LOGOUT_AND_TIMEOUT` only after the verifier works.
**Acceptance:** Old tokens are replayed after logout with a control request. Token storage is reported from the browser, not inferred from headers. Expired or invalid sessions are rejected in tests. Protected behavior stays distinct from a failed check.
**Verification:** Fixture app tests; `pytest tests/test_auth_check.py tests/test_session_hijack_scan.py -q` (or matching existing tests); taxonomy/mapping tests.
**Depends on:** W1.2, W1.3.

### W4.2 Upload and path traversal verification — M
**Goal:** Discover upload endpoints and test real file validation and traversal behavior.
**Reuse / files:** `tools/web_scanner.py`, `tools/web_scanner_checks/injection_check.py`, `tools/ffuf_scanner.py`, existing LFI contract.
**Work:** Find upload forms and API endpoints from the object map and crawl. Test extension and content-type mismatch, missing extension, size limits with bounded files, unsafe filenames, path traversal filenames, and how stored files are served. Use the LFI/path-traversal verifier on discovered parameters. Add an upload-validation contract.
**Acceptance:** Values are checked against a control upload and read-back. A rejected upload is not a finding. Serving a script or HTML proves the risk with a response artifact. Traversal evidence follows the LFI contract. Upload tests use approved lab targets only.
**Verification:** Fixture upload app tests; `pytest tests/test_security_coverage_taxonomy.py tests/test_security_coverage_mappings.py -q`; contract tests.
**Depends on:** W1.3, W2.2.

### W4.3 Connect the CSRF verifier to discovered flows — S/M
**Goal:** Use the existing Python CSRF contract on real state-changing flows.
**Reuse / files:** `contracts/verification_contracts.json` (`csrf-token-boundary`), `tools/verification/reproduction_engine.py`, `browser_security_operator.py`, `web_scanner.py`, `security_coverage/definitions/taxonomy.yaml` (`SESS.LIFECYCLE.CSRF`, planned).
**Work:** Feed discovered authenticated state-changing forms and API calls into the CSRF verifier. Test a missing token, an invalid token, and a valid control. Verify the state change with each case. Add browser cross-origin replay where the target policy allows it. Fix the mismatch where the CSRF verifier exists but taxonomy says planned.
**Acceptance:** A token-enforced endpoint returns no finding. A missing-token state change reproduces with before/after state evidence. The taxonomy and mapping reflect the real verifier.
**Verification:** `pytest tests/test_verification_contract.py tests/test_finding_verifier.py tests/test_security_coverage_mappings.py -q`; fixture test.
**Depends on:** W1.3, W3.2 (state observation), W4.1 (session).

### W4.4 GraphQL per-role and resolver authorization — M
**Goal:** Move past introspection to per-role resolver and object checks.
**Reuse / files:** `tools/api_spec_scan.py` (GraphQL mode), `tools/web_scanner_checks/graphql_check.py`, `tools/dual_auth_scanner.py`.
**Work:** Parse the schema. For each query and mutation, test access under each identity and role. Check object-level access for returned IDs. Test admin-scoped queries such as transaction analytics with a normal user. Test batching/aliasing, query depth/complexity behavior, verbose errors, and injection into resolver arguments with error/differential checks. Add a GraphQL authorization contract.
**Acceptance:** Introspection stays a separate finding from authorization. An admin-only query returns data for an admin and is denied or filtered for a normal user; mismatches are verified with both responses. The taxonomy claim for GraphQL matches what the verifier proves.
**Verification:** `pytest tests/test_graphql_check.py`; fixture GraphQL app tests; contract/parity tests.
**Depends on:** W1.2, W2.2.

### W4.5 Evidence-based AI security checks — M
**Goal:** Test AI behavior and authorization with proof, not keyword matching.
**Reuse / files:** `tools/ai_vuln_scanner.py`, `tools/ai_surface_detector.py`, `tools/llm_detector.py`.
**Work:** Test cross-user context (A asks about B's data), role override, canary data injected in the prompt, direct database access probes, system-prompt and configuration exposure, and known auth endpoints. Use a control prompt and record request/response evidence. Confirm data leaks by correlation with seeded canary data, not generic words like "database". Keep fixed payloads as a small baseline and add identity-aware tests.
**Acceptance:** A refusal is not a finding. A pattern match alone is not proof. A real canary or cross-user leak produces a verified finding with response evidence and identity. The AI verification contract exists and mapping/taxonomy match it.
**Verification:** `pytest tests/test_ai_vuln_scanner.py tests/test_ai_vuln_endpoint_hints.py -q`; fixture tests; contract tests.
**Depends on:** W1.2, W1.3.

### W4.6 Schema-driven mass assignment verification — M
**Goal:** Derive field names from the API and prove state changes, not 6 fixed payloads.
**Reuse / files:** `tools/web_scanner_checks/api_check.py` (`MASS_ASSIGN_PAYLOADS`), `tools/dual_auth_scanner.py`, OpenAPI/JSON responses, `agent/auth_sessions.py`.
**Work:** Build candidate field names from OpenAPI schemas, JSON responses, and forms. Send unexpected fields to create/update endpoints under the correct identity. Read back the object to prove the field changed (for example `is_admin`, `role`, card limit, balance, exchange rate). Use controls and avoid privileged escalation except in a lab with approval. Add a mass-assignment contract.
**Acceptance:** A server that ignores extra fields yields no finding. A real accepted field produces read-back evidence and a verified finding. The register `is_admin` and card limit/funding cases are covered. Limits and identity isolation hold.
**Verification:** Fixture API tests; `pytest tests/test_auth_check.py tests/test_web_scanner_auth_bola.py -q`; contract tests.
**Depends on:** W2.2, W2.3.

### W4.7 Controlled rate-limit behavior checks — S/M
**Goal:** Test rate limits on authentication, reset, payment, and card endpoints without denial-of-service behavior.
**Reuse / files:** `tools/api_spec_scan.py` (rate-limit burst), `tools/web_scanner.py`, `runtime/engagement_policy.py`.
**Work:** Add bounded request bursts per endpoint class: login, reset, payment, card operations. Respect policy caps and approval. Record status codes, `Retry-After`, and the burst count. Use a low-rate control. Do not exceed policy limits or run unbounded brute force.
**Acceptance:** A 429 response marks the limit as active. A bounded burst below policy cap with no limit response gives evidence for the finding. Tests enforce caps. Rate-limit checking on undocumented endpoints works when the endpoint is known.
**Verification:** Fixture tests; policy cap tests; contract/mapping tests.
**Depends on:** W1.2, W3.4.

**Checkpoint 4:** Each supported class has a real verifier, negative control, evidence contract, tests, and mapping. No taxonomy promotion from a tool run alone. Independent review passes.

---

## Stage 5 — Source/runtime intelligence

**Exit condition:** Source findings link to application routes and runtime evidence. Missing source coverage is reported as `not assessable`, never clean.

### W5.1 Source target mode and honest coverage — M
**Goal:** Make repository targets explicit and fail closed on missing source.
**Reuse / files:** `orchestrator_pkg/repo_scan.py`, `source_analysis` phase, `tools/scope_validator.py`, `security_coverage/` engine, engagement checkout artifact handling.
**Work:** Support authorized repository path or checkout as an explicit source target. Run repo scans and Semgrep through normal scope checks. When the repository is missing, the language is unsupported, or the scan is incomplete, mark affected objectives `not assessable` or unsupported with a reason. Never return a clean result for missing source.
**Acceptance:** A repo engagement runs source tools and binds findings to the engagement. A URL-only engagement does not run source tools. Missing or partial source produces `not assessable`/unsupported, not clean coverage.
**Verification:** Fixture repo scan tests; `pytest tests/test_orchestrator_pkg_repo_scan.py tests/test_repo_scan_integration.py tests/test_security_coverage_engine.py -q`.
**Depends on:** W1.1.

### W5.2 Route correlation and combined provenance — M
**Goal:** Link source findings to the live application surface.
**Reuse / files:** `tools/source_context.py` (`analyze_source_finding`), `orchestrator_pkg/repo_scan.py`, `source_map/`, `attack_graph` or finding correlation, OpenAPI/object map.
**Work:** Extract routes, methods, object types, and authorization boundaries from source. Match them to runtime endpoints and live HTTP findings. Store a link with combined provenance: file, line, commit, route, method, object type, live finding ID. Avoid duplicate findings; show the source and runtime evidence together. Mark unmatched source findings as source-only.
**Acceptance:** A fixture authorization weakness in a payment controller links to the matching route and method. A corresponding live finding appears as a correlated item, not a duplicate. Unmatched items stay clearly source-only.
**Verification:** Fixture repo plus fixture API tests; source context tests; correlation tests.
**Depends on:** W5.1, W2.2.

### W5.3 Static proof contracts — S/M
**Goal:** Verify source-backed findings with file and commit evidence.
**Reuse / files:** `contracts/verification_contracts.json`, `reproduction_engine.py`, `source_context.py`, coverage mappings/taxonomy.
**Work:** Add static proof contracts for classes that source proves: plaintext credential/card storage, SQL injection in code, hardcoded secrets, client-controlled currency logic, and AI prompt/config exposure. Require file, line, snippet hash, commit, and authorized repo scope. Return `unsupported` when the language or source is not available.
**Acceptance:** Each source proof names the exact file, line, commit, and snippet hash. Findings without source stay unverified. Taxonomy updates cite the real verifier only. Tests include negative controls.
**Verification:** Contract tests; fixture repo tests; coverage taxonomy/mapping tests.
**Depends on:** W5.1, W5.2.

**Checkpoint 5:** Source findings link to routes and runtime evidence. Unavailable source is reported honestly. Independent review passes.

---

## Stage 6 — Continuous verification and coverage (all stages)

This stage is not last. Its rules apply from Stage 1 onward. Its owner keeps the gates working.

### W6.1 Contract registry and cross-runtime parity — S/M
**Goal:** Keep Python and TypeScript from maintaining competing proof definitions.
**Reuse / files:** `contracts/verification_contracts.json`, `tools/verification/reproduction_engine.py`, TS `browser/contracts.ts`, `browser/proof.ts`.
**Work:** Keep the shared catalogue as the single authority. Add a parity test for every new contract. Validate contract fields and verifier identity. Reject `reproduced` results without contract, verifier identity, controls, and evidence.
**Acceptance:** Contract, verifier version, and implementation lists agree across both runtimes. A proof with missing provenance fails closed. Parity tests pass in CI.
**Verification:** `pytest tests/test_verification_contract_parity.py tests/test_verification_contract.py -q`; TS `bun test test/argus/unit/browser/contracts.test.ts`.
**Runs:** Continuously, starting with W1.3.

### W6.2 Coverage and taxonomy gate — S
**Goal:** Prevent coverage inflation.
**Work:** Add a check or review rule that rejects a taxonomy status promotion unless a real verifier and capability mapping exist. Ensure the coverage report separates capability, execution, evidence-backed, and verified as documented in `docs/security-coverage.md`. Add tests that a tool run or raw finding does not raise `verified`.
**Acceptance:** No taxonomy status changes without a verifier, tests, and mapping. Reports keep the four states separate. CI or review gate blocks a bad promotion.
**Verification:** `pytest tests/test_security_coverage_taxonomy.py tests/test_security_coverage_mappings.py tests/test_security_coverage_engine.py -q`.
**Runs:** Continuously.

### W6.3 VulnBank regression engagement `ARGUS-VULNBANK-REGRESSION` — M
**Goal:** Produce the final proof engagement and matrix.
**Work:** Run the official lab engagement with controlled identities and the checklist from W0.1. Fill the matrix from stored records only. Record: tool execution ID, engagement ID, endpoint, identity, scope decision, request/response references, evidence hashes, verification contract, verifier result, and final coverage status. Add tests for honesty: a missed vulnerability stays missed, an inconclusive test stays inconclusive, and a finding without saved proof never appears verified in a report.
**Acceptance:** The matrix covers every class. Each verified row has proof artifacts. Each miss is visible. Unsupported or not-executed classes are listed as not assessable, not clean. The report is reproducible from stored records.
**Verification:** Run the regression engagement; run the honesty tests; check the generated report against stored rows.
**Depends on:** Stages 1–5 as they complete; partial runs after each stage record progress without marking unrun classes as clean.

### W6.4 Tool health in every regression run — S
**Goal:** Prevent a registered-but-broken tool from looking like coverage.
**Work:** Run the five-level health check from W0.2 in each regression run. Record the level for every tool. Do not reinstall duplicate tools; fix the prerequisite or the adapter.
**Acceptance:** A tool at level 1–2 cannot count as executed. A clean result at level 4 with saved evidence reaches level 5. The report shows the exact level.
**Verification:** Health check output in the regression artifact.
**Runs:** Every regression run.

---

## 5. Dependency order and parallel work

```
Stage 0 (baseline + health + runner)
    │
    ▼
W1.1 engagement binding ──► W1.2 auth transport ──► W1.4 trust-chain proof
    │                            │
    ├──► W1.3 browser proof ─────┘
    │
    ├──► Stage 2: W2.1 accounts ─► W2.2 object map ─► W2.3 BOLA/BOPLA ─► W2.4 contract
    │
    ├──► Stage 3: W3.1 flow core ─► W3.2 state observer ─► W3.3 variations/races
    │                 └──► W3.4 approval ─► W3.5 contract ─► W3.6 VulnBank flows
    │
    ├──► Stage 4: W4.1, W4.3, W4.4, W4.5, W4.7 start after Stage 1
    │                 W4.2 and W4.6 also need W2.2
    │
    └──► Stage 5: W5.1 source mode ─► W5.2 route correlation ─► W5.3 static contracts

Stage 6 runs continuously with every workstream.
```

**Parallel safety:**
- Workstreams in different stages can run in parallel only after Stage 1 and after shared contracts or schemas are defined.
- Shared contract or object-map schema changes are defined first by the owner workstream; other workstreams then consume them.
- Each workstream uses its own branch and focused tests. Do not mix workstreams in one change.
- Every workstream ends with independent review and an evidence gate.

---

## 6. Risks and mitigations

| Risk | Impact | Mitigation |
| --- | --- | --- |
| Rebuilding existing auth, BOLA, source, or verification code | Duplicate logic and drift | Reuse audit first. Extend existing modules. Review rejects a parallel implementation without cause. |
| Reopening free-form pipeline start | The old routing bug returns | Keep `/assess`, `/recon`, `/blitz` only. Regression tests for chat and command paths. |
| Unbound tool execution | Findings with no engagement or evidence | Enforce engagement ID at every entry. Refuse unbound calls. |
| Wrapper auth loss or identity mixing | Wrong-user test results and false BOLA | Persist through identity-scoped sessions. Test two identities. Fail closed on expired sessions. |
| Browser and Python proof definitions diverge | False verified claims | Shared contract catalogue. Browser evidence goes to Python persistence. Parity tests. |
| 200-only BOLA/business-rule findings | False positives | Require owner/other controls, state read-back, and negative controls. |
| Self-granted admin via registration | Privilege escalation in provisioning | Provisioning off by default. Signup capability check. Privileged identities need approval or lab provisioning. |
| State-changing tests damage a target | Data loss or service impact | Lab profile, approval, hard caps, bounded amounts/requests, cleanup, no auto-DELETE. |
| Concurrency or sampling becomes brute force | Policy violation | Hard caps in the engine and tests. Low-rate controls. Policy gate. |
| Coverage inflation | Misleading reports | Taxonomy gate: verifier and mapping first. Keep four outcome states separate. |
| Missing or broken tools seen as clean | False confidence | Five-level tool health check in every run. |
| Missing source treated as clean | Missed code vulnerabilities | Mark `not assessable` with a reason. |
| Regression matrix overclaims | Untrustworthy proof | Fill matrix from stored evidence only. Honesty tests. |

---

## 7. Open questions for the operator

1. Which VulnBank lab instance and test identities are authorized for `ARGUS-VULNBANK-REGRESSION`? What are the account retention and cleanup rules?
2. What amount, request, and concurrency caps should the lab policy allow for transfers, card funding, and bill payments?
3. Should flow definitions be lab-provided YAML only, or may the LLM propose a flow that an operator approves before execution? (Recommended: LLM proposes, operator approves, then YAML is stored.)
4. For privileged admin/merchant identities, what is the lab provisioning path?
5. Which repositories are in scope for Stage 5, and where are their authorized checkouts kept?
6. Should approval for the flow tool reuse `validate_approval` in `agent/delegation/tool_executor.py`, or move to a shared approval helper used by the ReAct agent, MCP, and delegation paths?
7. Where should the single object-map schema live so Python and TypeScript share it (for example under `contracts/`)?

---

## 8. Programme definition of done

The programme is complete when all of these are true:

- `ARGUS-VULNBANK-REGRESSION` exists and has a completed matrix for all 14 classes.
- Every verified row has an engagement ID, tool execution ID, identity, endpoint, scope decision, request/response references, evidence hash, contract, verifier result, and coverage status.
- Missed, inconclusive, and not-assessable items remain separate and never appear as clean or verified.
- A controlled two-account assessment preserves every execution, finding, and proof under one engagement.
- BOLA/BOPLA, business flow, session, CSRF, upload/traversal, GraphQL, AI, mass assignment, rate-limit, and source-backed classes have a real verifier, negative control, and capability mapping where supported.
- No new tool can promote coverage from execution alone.
- Scope, egress, approval, and authorization controls remain in force. No test showed a weakened rule.
- Each workstream has a recorded independent review and evidence gate.

---

## Appendix A — Single implementation prompt for the Argus agent

Use this prompt for one workstream at a time. Replace `<WORKSTREAM>` with the ID from this plan.

```
You are working on Argus at /Users/mac/Documents/Argus-.
Read docs/vulnbank-gap-closure-plan.md before you start.

Assignment: <WORKSTREAM>
Do not start any other workstream.

FIRST:
1. Run git status --short and git diff. Do not overwrite unrelated uncommitted changes.
2. Create a clean branch for this workstream from the agreed base.
3. Do a reuse audit: list existing files and functions that already do part of this work.
   Do not duplicate them. Extend them instead.

RULES:
- Keep scope validation, egress policy, engagement policy, and approval checks in force.
- Keep free-form chat conversational. Only /assess, /recon, and /blitz start the pipeline.
- Every security-tool execution needs an engagement ID. Refuse unbound calls.
- Never log, store in findings, or show credentials, tokens, or secrets.
- Do not promote coverage status because a tool ran or a finding exists.
- A new verified capability must land with its contract, verifier, tests, and capability mapping.
- State-changing tests use lab accounts only, need approval, and stay within the plan's caps.
- Do not commit or push unless the operator asks.

WORK:
1. Follow the workstream section in the plan: goal, work, acceptance, verification, files, dependencies.
2. Implement the smallest vertical slice that meets the acceptance criteria.
3. Add or update focused tests, including the negative control.
4. Run the focused tests named in the plan and report exact output.
5. If the workstream produces verified coverage, update the shared contract catalogue,
   the verifier, capability mappings, and taxonomy status only after tests pass.
6. If a live or fixture run is in scope, save evidence under the engagement and record
   the file path and hash.

ACCEPTANCE GATE:
- Reuse audit written.
- Focused tests pass; related tests pass.
- Negative control covered.
- Evidence persisted and linked.
- Contract/verifier/mapping updated if applicable.
- No scope, egress, approval, boundary, or secret-handling regression.
- Independent code review requested and signed off.

REPORT BACK:
- Workstream ID.
- Files changed.
- Reuse audit summary.
- Exact test commands and results.
- Evidence artifact paths and hashes.
- Contract, mapping, or taxonomy changes.
- Any gap, blocker, or policy question.
- Statement that you did not push or commit if true.

If a rule or scope is unclear, stop and ask. Do not weaken a control to make a test pass.
```
