# Argus — Feature Inventory

Audit date: 2026-12-14. Baseline commit: `afc73e2f` (working tree had one untracked
file, `HANDOVER-pr89.md`; no tracked changes were made by this audit). That
untracked file was deleted on request on 2026-12-14.

This inventory records what exists in the repository and where it is wired. It
does not, by itself, prove that a capability works. `FEATURE-VALIDATION-MATRIX.md`
gives the validated status.

## 1. Entry points

| Entry point | Path | Observed use |
|---|---|---|
| Interactive TUI and CLI launcher | `start-argus.sh` → `Argus-Tui/packages/opencode/src/argus/main.ts` | `bun run src/argus/main.ts doctor` executed: 12 checks passed, 3 warnings |
| TypeScript CLI | `Argus-Tui/packages/opencode/src/argus/main.ts`, `cli.ts` | Commands: assess, blitz, doctor, report, resume, verify, evidence, config, encryption, engagements, findings, workflows, tools, skill |
| Python CLI | `argus-workers/cli/main.py` | Commands: assess, scan, report, list, init, health, resume, trends, verify, coverage, graph-coverage, lifecycle, scope, surface, recon, chain, diff, triage, remember, memory-gc, timeline, spec |
| Python MCP server | `argus-workers/mcp_server.py` (5,076 lines) | JSON-RPC methods: `agent_*`, `task_*`, `phase_complete`, `engagement_*`, `graph_*`, tool listing and tool calls |
| Celery worker/beat | `argus-workers/celery_app.py`, `dispatcher.py`, `dispatch_task.py` | Schedules recon, scan, planner-outbox drain, maintenance |
| Health server | `argus-workers/health_server.py` | Readiness and health endpoints |

The README's `argus` examples use the TypeScript CLI. The Python CLI has no
`findings` or `config` command, so the two command surfaces differ.

## 2. Core modules

| Area | Modules | Wired into |
|---|---|---|
| Workflow orchestration | `orchestrator_pkg/orchestrator.py`, `orchestrator_pkg/scan.py`, `orchestrator_pkg/engagement/engagement_service.py` | Python CLI, Celery tasks, MCP server |
| Deterministic phase planner | `orchestrator_pkg/planning/adaptive_planner.py`, `orchestrator_pkg/planning/phases/*` (25+ phase definitions) | Orchestrator after recon |
| TypeScript workflow planner | `src/argus/planner/{planner,planDeterministic,pipeline,executor,replan-rules}.ts` | TUI, TS CLI assess, workflow runner |
| ReAct agent | `agent/react_agent.py` (3,647 lines), `agent/agent_prompts.py`, `agent/action_policy.py` | MCP `_agentic_plan` / `_replan` |
| Swarm / delegation | `agent/swarm.py`, `agent/swarm_memory.py`, `agent/delegation/*` (15 modules), `agent/blitz/*` | Agent runtime, Celery |
| Task-scoped execution (AEE) | `aee/*` (11 modules): manager, backend, workspace, target egress, persistence | Agent tools, workers |
| Control plane | `control_plane/*` (11 modules): scheduler, dispatcher, leases, store | Celery workers |
| Graph intelligence | `database/graph_repository.py` (3,000+ lines), `graph_ingest.py`, `graph_claims.py`, `graph_goals.py`, `graph_intents.py`, `tasks/graph_planner.py` | Celery beat `drain-planner-outbox`, MCP `graph_*`, CLI `graph-coverage` |
| Exploration planner loop | `tasks/graph_planner.py`, `database/graph_repository.py` (`planner_frontier`, `planner_todos`) | Celery beat every 15 s (deployment default `on`) |
| SPEC experience learning | `spec/*` (service, learner, matcher, recall, store, verification_authority, redaction) | ReActAgent `_spec_recall` / `_spec_record_*`; MCP `_agentic_plan` / `_replan`; CLI `spec` |
| Verification | `tools/verification/{contracts,finding_promoter,proof_status,reproduction_engine,submission_gate,evidence_collector}.py`, `tools/finding_verifier.py`, `tools/verification_agent.py` | Python CLI auto-verify (3 finding types), agent, TS verifiers |
| Evidence | `src/argus/evidence/{collector,custody,hash,integrity,signing,store,har-parser}.ts` | TS `assess`, `verify`, `evidence` commands |
| Engagement persistence | `src/argus/engagement/{store,checkpoint,recovery,schema.sql}.ts` (SQLite), `database/repositories/*` (PostgreSQL) | TUI, CLI, workers |
| Encryption at rest | `src/argus/storage/{encryption,encrypted-db,encrypted-file}.ts`; `config/settings_key.py` (Fernet for settings) | TS CLI/TUI; PostgreSQL settings repository |
| Browser automation | `src/argus/browser/*.ts`, `runtime/browser_egress.py`, `browser_slots.py`, `browser_linux.py`, `browser_linux.py` | `verify`, workflow runner, browser verifiers |
| Tool system | `tools/definitions/*.yaml` (85 files), `tool_definitions.py` (`TOOLS`, 93 entries), `mcp_server.py`, `tool_core/` | MCP worker, agent, orchestrator |
| Reporting | `src/argus/reporting/generator.ts`, `normalizer.ts`; `reporting/*.py` (compliance, trends, exports) | `argus report`, `/report`, post-finding hooks |
| Configuration | `argus.config.yaml`, `src/argus/config/*`, `argus-workers/config/*` | All entry points |
| External integrations | LLM providers (`llm_client.py`, `llm_service.py`), CVE/NVD cache, GitHub endpoints, PostgreSQL, Redis, Playwright | Runtime |

## 3. Tool registry

- 85 YAML definitions in `argus-workers/tools/definitions/`.
- 93 entries in the Python registry (`tool_definitions.TOOLS`).
- `argus health` probed 76 tools: **58 healthy, 10 degraded, 8 unavailable**.
- Missing binaries include `attack-graph`, `compliance-check`,
  `credential_replay`, `intelligence-engine`, `post_processing`,
  `report-generator`, `ai_surface_detected`, and `internal_probe`.
- The README says "74 YAML definitions" and "82 ToolDefinitions". Both counts are
  stale (state: documented values 74/82, actual 85/93).

## 4. Tests and CI

- Python: 621 test modules on disk; **10,042 tests collected**.
- TypeScript: 601 declared test files across `test/argus/**` (including 171 test
  files under `test/argus`); 163 unit/integration files executed in this audit.
- Test grouping: 15 subsystem groups in `argus-workers/tests/grouping.py`;
  every module is classified.
- CI workflows: `lint.yml` (smoke, typecheck, JS lint, TS unit, Python lint/tests,
  PostgreSQL graph tests, persisted-scope tests, collection-order shards,
  tool-definition checks, fixture smoke/full, lockfile, YAML),
  `python-full-suite.yml`, `egress-linux.yml`, `encryption-linux.yml`,
  `encryption-macos.yml`.

## 5. Integration classification (from code and execution)

| Classification | Components |
|---|---|
| Fully integrated and exercised | Python CLI assess/report/health/scope/spec; MCP doctor path; TS unit/integration suite; macOS confined Chromium e2e; local SQLite persistence |
| Integrated but only partly exercised | Verification promoter (3 CLI types), evidence packages (tests only), SPEC recall (tests + ReActAgent path), graph planner (repository tests; no live drain observed), resume/checkpoint (tests only), encryption (tests only) |
| Implemented, not connected to the audited path | TUI attack-map visualizer (no route import), benchmark harness (no baseline), provider failover (none), SARIF schema validation (none) |
| Experimental / optional | Linux browser namespace backend (not production-ready), Zword reversing tools (optional), swarm live mode (no recorded successful run), adversarial evaluation (absent) |
| Deprecated / unused | `argus-platform/` removed; duplicate settings repository noted in `CURRENT-REMAINING-GAPS.md` |

## 6. External prerequisites observed

- Python 3.11.15 (venv), Bun 1.3.14, Node v24.3.0, macOS.
- PostgreSQL reachable at `localhost:5432/argus_pentest`: 74 public tables,
  `vector` extension present.
- Redis reachable (`PONG`).
- Playwright 1.59.1 with Chromium.
- LLM endpoint configured (`refuseless`) but returned **HTTP 403** on every call
  during the controlled assessment.
