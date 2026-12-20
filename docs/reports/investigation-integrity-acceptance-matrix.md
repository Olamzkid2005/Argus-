# Investigation Integrity Acceptance Matrix

Date: 2026-12-20
Branch: `feat/investigation-integrity-programme`

This matrix maps each Ferrymoor forensic failure to the implementation and the
regression coverage. "Verified" means the named local test passed on this
branch; it does not mean a live target run was repeated.

| ID | Ferrymoor failure | Fix location | Regression coverage | Status |
|---|---|---|---|---|
| W1 | `task` returned "Tool execution aborted"; 3 specialist subagents did 50 min of work whose results were lost | `Argus-Tui/packages/opencode/src/tool/task.ts`, `background/job.ts`, durable job journal; `task.txt` | `test/tool/task.test.ts`; `test/background/durable-job-journal.test.ts` | Passed locally |
| W2/CTF | Four-flag objective lost; 0/4 flags; no per-flag ledger | `argus-workers/tools/ctf_ledger.py`, `database/migrations/062_ctf_ledger.sql`, `tools/run_intel_brief.py`; `argus-intelligence.ts`, `prompt/freeform.ts` | `tests/test_ctf_ledger.py`; `tests/test_run_intel_brief.py`; `test/argus/unit/argus-intelligence.test.ts` | Passed locally |
| W3 | Redaction rewrote inline `"Authorization"` in heredocs/code and broke executable input | `Argus-Tui/packages/core/src/util/redaction.ts`, `packages/core/src/session/projector.ts` | `packages/core/test/util/redaction.test.ts`; `packages/opencode/test/session/secret-persistence.test.ts` | Passed locally |
| W4 | CONFIRMED verification left finding `status=UNVERIFIED, verified=0` | `tools/run_engagement.py` (`attach_run`); `tools/verification_agent.py`; `database/sqlite_backend.py` | `tests/test_run_engagement.py::test_attach_run_writes_the_verifier_verdict_onto_the_original_row`; `tests/test_verification_contract.py` | Passed locally |
| W5 | `(finding.evidence ?? []).reduce is not a function` crashed `argus assess` | `Argus-Tui/packages/opencode/src/argus/reporting/normalizer.ts`, `workflow-runner.ts`, `browser/proof.ts` | `test/argus/unit/reporting/normalizer.test.ts`; confidence/normalizer tests | Passed locally |
| W6/SPEC | SPEC recall failed `invalid input syntax for type uuid: "local"`; skills/SPEC needed operator prompts | `argus-workers/spec/service.py` tenant parameter; `tools/run_intel_brief.py` `_spec_recall_block`; `argus-intelligence.ts` `loadBriefSkillGuidance`; `prompt/freeform.ts` | `tests/test_run_intel_brief.py` (SPEC recall + tenant route); `test/argus/unit/argus-intelligence.test.ts` | Passed locally |
| W6/Graph | Graph had 0 assets at start despite prior findings/hypotheses | `tools/run_intel_brief.py` (`_hydrate_graph_from_local_findings`, `_hydrate_graph_from_local_hypotheses`) | `tests/test_run_intel_brief.py::test_build_brief_attaches_local_findings_to_available_graph`; `...hydrates_persisted_hypotheses_into_graph` | Passed locally |
| W7 | 0 hypotheses persisted; no result-to-coverage labels; evidence files not attached | `tools/run_engagement.py` (`persist_hypotheses`, `outcome_class`); `tools/run_agent_tool.py` | `tests/test_run_engagement.py::test_attach_run_records_outcome_class_and_persists_hypotheses` | Passed locally |
| W8/Rate | Shared 30/min app bucket throttled subagents; no shared budget | `runtime/engagement_rate.py`; `runtime/rate_limiter.py`; `tools/tool_runner.py`; `aee/manager.py` | `tests/test_engagement_rate_budget.py` (shared instances, backpressure recovery) | Passed locally |
| W8/Provenance | Origin vs edge vs challenge responses not recorded; 520 treated like app response | `runtime/response_provenance.py`; `tools/run_engagement.py` records provenance in evidence | `tests/test_engagement_rate_budget.py::test_response_provenance_distinguishes_origin_edge_and_challenge`; integration test | Passed locally |
| W9 | 39 min on one blocked `list_ref` lead; no strategy change/todo update | `tools/run_intel_brief.py` (`update_brief_stagnation`, `_progress_fingerprint`, TODO); `migrations/063_investigation_progress.sql`; SQLite table | `tests/test_progress_and_app_model.py::test_stagnation_tracker_detects_repeated_unchanged_briefs`; integration test | Passed locally |
| W10 | No application dependency model for components/endpoints/objects | `tools/run_intel_brief.py` (`_application_dependency_model`, `_endpoint_hierarchy`, graph relationship persistence) | `tests/test_progress_and_app_model.py::test_application_dependency_model_links_components_and_hypotheses`; integration test | Passed locally |

## Programme acceptance checks

| Requirement | Evidence | Result |
|---|---|---|
| Subagent result survives timeout/restart | W1 tests; durable job journal tests | Passed locally |
| CTF flags tracked per flag, proof required | `test_ctf_ledger.py`, brief tests | Passed locally |
| Redaction does not corrupt code | redaction + secret-persistence tests | Passed locally |
| Verification updates original row and `verified` flag | run engagement + verification contract tests | Passed locally |
| Automated assessment accepts non-array evidence | normalizer tests | Passed locally |
| SPEC/skills/graph automatic in brief | brief + argus-intelligence tests | Passed locally |
| Hypotheses/outcome classes persisted | run engagement tests | Passed locally |
| Shared engagement rate budget + backpressure | rate budget tests | Passed locally |
| Response provenance recorded | provenance + integration tests | Passed locally |
| Stagnation advisory persisted | stagnation + integration tests | Passed locally |
| Application dependency model built | app model + integration tests | Passed locally |
| End-to-end persisted flow | `tests/test_investigation_integrity_integration.py` | Passed locally |
| No live external target run | Not run (programme constraint) | Not tested live |
| PostgreSQL migrations executed | `pgserver` unavailable / no `DATABASE_URL` | Skipped |

## Known residual risks

1. PostgreSQL parity for migrations 062/063 and the brief query path is not
   exercised in this environment.
2. Stagnation advisory is informational; an agent can ignore the TODO.
3. Response provenance is heuristic metadata classification, not proof of
   origin identity.
4. Rate budget coordination is machine-local SQLite; multiple hosts need a
   shared backend.
5. The application dependency model is derived from findings/hypotheses/graph
   state, not source parsing or package manifests.
