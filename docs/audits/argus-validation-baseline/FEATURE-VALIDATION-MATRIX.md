# Argus — Feature Validation Matrix

Audit date: 2026-12-14. Status vocabulary is defined in `README.md` of this
directory. "Evidence" names the execution that supports the status. A test file
existing is not evidence; only a run that was observed here is listed.

| Feature | Implementation | Unit Tests | Integration Tests | E2E Tests | Status | Evidence |
|---|---|---|---|---|---|---|
| TS CLI command parsing and dispatch | `src/argus/main.ts`, `cli.ts` | Yes (`test/argus/unit`) | Yes | No | VERIFIED | `bun run src/argus/main.ts doctor` executed; 12 checks passed, 3 warnings |
| TS CLI doctor checks | `commands/doctor.ts` | Yes | Yes | No | VERIFIED | `doctor` output: runtime, Python, MCP stdio, Playwright, SQLite, config, LLM, toolchain |
| TUI interactive routes and slash commands | `src/argus/tui/**`, `tui-commands.ts` | Yes | Partly | No | IMPLEMENTED — UNVERIFIED | Not launched in this audit |
| Python CLI argument parsing | `cli/main.py`, `cli/cmd/*` | Yes (`test_cli.py`) | No | No | VERIFIED | 7 commands exercised: assess, health, scope, spec, report, findings(rejected), config(rejected) |
| Python CLI `health` | `cli/cmd/health.py` | Yes | No | No | VERIFIED | 76 tools probed: 58 healthy, 10 degraded, 8 unavailable |
| Python CLI `assess` (local) | `cli/cmd/assess.py`, `_local_mode.py` | Yes | Yes | Yes (this audit) | PARTIALLY VERIFIED | Exit 0, 27 findings persisted, report written; zero evidence, zero verified, LLM fallback |
| Python CLI `report` | `cli/cmd/report.py` | Yes | Yes | Yes (this audit) | VERIFIED | Markdown report written for engagement `69edc437` with 27 findings |
| Python CLI `spec` | `cli/cmd/spec.py`, `spec/*` | Yes | Yes | No | PARTIALLY VERIFIED | `spec stats/list` refused without a tenant (correct); recall/learn covered by tests, not by a live assessment |
| TS deterministic planner | `planner/planDeterministic.ts`, `executor.ts` | Yes | Yes | Partly | PARTIALLY VERIFIED | Integration run executed phases (`api_discovery`, verification); no explicit adaptive change asserted |
| Python adaptive planner | `orchestrator_pkg/planning/adaptive_planner.py` | Yes | Yes | No | PARTIALLY VERIFIED | Plan activated phases during the local run; no observed replan triggered by new evidence |
| Dynamic replanning | `orchestrator_pkg/planning/*`, `replan-rules.ts` | Yes | Yes | No | IMPLEMENTED — UNVERIFIED | No forced contradiction/observation change in a live run |
| Repetition prevention / pre-gate | `runtime/pre_gate.py`, `lifecycle.py` | Yes | Yes | No | PARTIALLY VERIFIED | Tests pass in suite; not exercised in the local run |
| Workflow orchestration and phase sequencing | `orchestrator_pkg/orchestrator.py` | Yes | Yes | Yes (this audit) | PARTIALLY VERIFIED | 4 phases ran to completion; report phase ran after LLM failure |
| Worker dispatch (Celery) | `celery_app.py`, `dispatch_task.py`, `dispatcher.py` | Yes | Yes | No | IMPLEMENTED — UNVERIFIED | Worker was not started for this audit; Redis reachable |
| Timeout handling | `mcp_server.py`, `tool_core/`, TS executor | Yes | Yes | No | IMPLEMENTED — UNVERIFIED | Not isolated in a live run |
| Retry handling | `celery` retry config, `utils/retry` | Yes | Yes | No | IMPLEMENTED — UNVERIFIED | No forced failure observed |
| Cancellation / cooperative stop | `/stop`, `scan-store`, worker signals | Yes | Partly | No | IMPLEMENTED — UNVERIFIED | Not exercised |
| Checkpoint / resume | `sqlite_checkpoint.py`, `engagement/checkpoint.ts`, `recovery.ts` | Yes | Yes | No | PARTIALLY VERIFIED | Unit/integration tests only; no manual kill/resume performed |
| MCP tool discovery | `mcp_server.py` | Yes | Yes | No | VERIFIED | Doctor: "Worker responding via stdio JSON-RPC"; 93 registry tools |
| YAML definition validation | `tool_definitions.py`, CI `tool-defs-check` | Yes | Yes | No | PARTIALLY VERIFIED | 85 YAML files parse via registry load; CI check not run here |
| Tool execution and result parsing | `mcp_server.py`, `tool_core/parser` | Yes | Yes | Yes (this audit) | VERIFIED | nuclei, nikto, httpx, katana, gospider, web_scanner produced persisted findings |
| Tool error propagation / missing binary | `mcp_server.py`, `tool_utils.py` | Yes | Yes | No | PARTIALLY VERIFIED | 8 unavailable tools reported by `health`, including `attack-graph` |
| Graph asset and relationship model | `database/graph_repository.py` | Yes | Yes (PostgreSQL) | No | PARTIALLY VERIFIED | PostgreSQL reachable; full suite: 9,894 pass, 29 fail, 3 error overall; graph tests not isolated in this audit |
| Graph-driven coverage gaps and frontier | `graph_repository.py`, `tasks/graph_planner.py` | Yes | Yes | No | IMPLEMENTED — UNVERIFIED | No live drain observed; Celery beat not started |
| Planner uses graph context | `orchestrator_pkg/planning/*`, `graph_*` | Yes | Partly | No | IMPLEMENTED — UNVERIFIED | No assertion observed that a plan changed because of a graph fact |
| SPEC experience creation | `spec/learner.py`, `service.py` | Yes | Yes | No | PARTIALLY VERIFIED | `test_spec_experience.py` exercises real SQLite + contract authority; no live reusable experience was created |
| SPEC verification gate | `spec/verification_authority.py`, `learner.py` | Yes | Yes | No | PARTIALLY VERIFIED | Tests: unverified submission recorded as diagnostic, not reusable; local mode fails closed. Not exercised on a live verified assessment |
| SPEC persistence and recall | `spec/store.py`, `matcher.py`, `recall.py` | Yes | Yes (SQLite + PG tests) | No | PARTIALLY VERIFIED | Cross-engagement recall packet asserted in tests; live CLI recall refused (no owning tenant) |
| SPEC wired into planning | `agent/react_agent.py:1996-2038`, `mcp_server._agentic_plan` | Yes | Yes | No | PARTIALLY VERIFIED | Production construction path asserted; the deterministic local assessment did not show SPEC use |
| SPEC effect on decision quality | — | No | No | No | IMPLEMENTED — UNVERIFIED | No controlled A/B assessment was possible (LLM 403) |
| Finding creation and normalization | `models/finding.py`, `reporting/normalizer.ts` | Yes | Yes | Yes (this audit) | VERIFIED | 27 findings persisted with type, severity, confidence |
| Finding deduplication | `finding_persistence_service.py`, `finding-identity.ts` | Yes | Yes | No | PARTIALLY VERIFIED | Duplicate handling covered by tests; not observed live |
| Verification state transitions | `proof_status.py`, `finding_promoter.py` | Yes | Yes | No | PARTIALLY VERIFIED | Local run produced only UNVERIFIED findings; tests assert CONFIRMED/REJECTED rules |
| Verification authority (contracts) | `tools/verification/contracts.py` | Yes | Yes | No | PARTIALLY VERIFIED | Contract catalogue and version/verifier checks asserted in tests; 4 suite failures show old fixtures do not satisfy the real-HTTP rule |
| Auto-verification in CLI | `_local_mode.py:400-500` | Yes | Yes | No | PARTIALLY VERIFIED | Wired for sqli/xss/open-redirect only; none occurred in the run |
| Evidence capture | `evidence/collector.ts`, `custody.ts` | Yes | Yes | No | PARTIALLY VERIFIED | TS evidence tests pass; the local assessment produced 0 artifacts |
| Evidence persistence and retrieval | `evidence/store.ts`, `integrity.ts` | Yes | Yes | No | PARTIALLY VERIFIED | Tests only; `verify-package` test skipped in this environment |
| Evidence-to-finding association | `custody.ts`, `evidence_with_proof` | Yes | Yes | No | IMPLEMENTED — UNVERIFIED | No evidence existed in the live run |
| HMAC authenticity and chain | `evidence/signing.ts`, `custody.ts` | Yes | Yes | No | PARTIALLY VERIFIED | Unit tests; not exercised on a real package here |
| Report generation (JSON/MD/HTML/SARIF) | `reporting/generator.ts`, `reporting/*.py` | Yes | Yes | Yes (this audit) | PARTIALLY VERIFIED | Markdown report produced; no HTML/SARIF or cross-format check in the run |
| Scope enforcement (tool layer) | `tools/scope_validator.py`, `effective_scope.py` | Yes | Yes | Partly | PARTIALLY VERIFIED | `scope --check` denied example.com; the assess path used its own job scope |
| Internal-target policy | `scope_validator.py` (`ARGUS_ALLOW_INTERNAL_TARGETS`) | Yes | Yes | Yes (this audit) | VERIFIED | `127.0.0.1` refused without opt-in; run needed `ARGUS_ALLOW_INTERNAL_TARGETS=1` |
| Browser egress (macOS Seatbelt) | `runtime/browser_egress.py`, `browser/egress.ts` | Yes | Yes | Yes | VERIFIED | Real Chromium: confinement, redirects, fetch/XHR, WebSocket, service worker, killed browser |
| Browser egress (Linux namespace) | `runtime/browser_linux.py` | Yes | Yes (Linux CI) | No | BLOCKED | Not executable on macOS; documented PARTIAL |
| Browser process identity / orphan recovery | `browser_egress.py`, `browser_orphan.py` | Yes | Yes | Partly | PARTIALLY VERIFIED | Tests present; macOS e2e attests process identity |
| Policy expiry and revocation | `browser_slots.py` | Yes | Yes | Partly | PARTIALLY VERIFIED | Slot tests; no manual expiry drill |
| Encryption at rest (engagements) | `storage/encryption.ts`, `encrypted-db.ts` | Yes | Yes | No | PARTIALLY VERIFIED | Tests pass in unit suite; no encrypted engagement created here |
| Settings encryption (Fernet) | `config/settings_key.py` | Yes | Yes | No | PARTIALLY VERIFIED | Key-resolution tests; not exercised against live settings |
| Tenant isolation (SPEC/graph) | `spec/store.py`, graph `tenant_id` | Yes | Yes | No | PARTIALLY VERIFIED | Tests; local CLI requires explicit engagement id |
| Secret handling / redaction | `spec/redaction.py`, `shared/redaction.ts` | Yes | Yes | No | PARTIALLY VERIFIED | Tests; live run logged no secrets but did not exercise redaction |
| Prompt-injection resistance | Prompt guards, context boundary | Yes | Partly | No | IMPLEMENTED — UNVERIFIED | No adversarial input test performed |
| Human approval controls | TUI approval, `workflows/approval.ts` | Yes | Yes | No | IMPLEMENTED — UNVERIFIED | Integration log showed non-TTY auto-approval, not an operator decision |
| External LLM integration | `llm_client.py`, `llm_service.py`, `engagement/llm-client.ts` | Yes | Yes | Yes (failed) | BROKEN in this environment | Every call returned HTTP 403; run silently used placeholder fallback |
| Compliance/trends/chain analysis | `compliance_*.py`, `chain_exploit_generator.py`, `cli/cmd/*` | Yes | Yes | No | IMPLEMENTED — UNVERIFIED | CLI commands not exercised |
| CI pipelines | `.github/workflows/*` | N/A | N/A | N/A | PARTIALLY VERIFIED | 5 workflow files inspected; not executed in this audit |
| Full Python regression suite | `argus-workers/tests` | N/A | N/A | N/A | **BROKEN** | 10,042 collected; 9,894 pass, 29 fail, 3 error, 102 skip (26 min 20 s) |
