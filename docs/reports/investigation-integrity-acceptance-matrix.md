# Investigation Integrity Acceptance Matrix

Date: 2026-12-20
Branch: `feat/investigation-integrity-programme`

This matrix maps each Ferrymoor forensic failure to the implementation and the
regression coverage. "Verified" means the named local test passed on this
branch; it does not mean a live target run was repeated.

| ID | Ferrymoor failure | Fix location | Regression coverage | Status |
|---|---|---|---|---|
| W1 | `task` returned "Tool execution aborted"; 3 specialist subagents did 50 min of work whose results were lost | `Argus-Tui/packages/opencode/src/tool/task.ts`, `argus/engagement/subagent-results.ts`; `background/job.ts`, durable job journal; `argus-workers/tools/record_subagent_result.py`; migration `064` `subagent_results`; `task.txt` | `test/tool/task.test.ts`; `test/background/durable-job-journal.test.ts`; `tests/test_integrity_gap_closure.py` | Passed locally |
| W2/CTF | Four-flag objective lost; 0/4 flags; no per-flag ledger; wording `find 4 flags` not detected | `argus-workers/tools/ctf_ledger.py`, `database/migrations/062_ctf_ledger.sql`, `database/migrations/064_investigation_integrity_gaps.sql`, `tools/run_intel_brief.py`; `argus-intelligence.ts`, `prompt/freeform.ts` | `tests/test_ctf_ledger.py`; `tests/test_run_intel_brief.py`; `tests/test_integrity_gap_closure.py`; `test/argus/unit/argus-intelligence.test.ts` | Passed locally |
| W3 | Redaction rewrote inline `"Authorization"` in heredocs/code and broke executable input | `Argus-Tui/packages/core/src/util/redaction.ts`; `packages/opencode/src/storage/storage.ts` and persistence/redaction path; execution uses original event payload | `packages/core/test/util/redaction.test.ts`; `packages/opencode/test/session/secret-persistence.test.ts` | Passed locally; stored copy is redacted, not raw bytes |
| W4 | CONFIRMED verification left finding `status=UNVERIFIED, verified=0` | `tools/run_engagement.py` (`attach_run`); `tools/verification_agent.py`; `database/sqlite_backend.py` | `tests/test_run_engagement.py::test_attach_run_writes_the_verifier_verdict_onto_the_original_row`; `tests/test_verification_contract.py` | Passed locally |
| W5 | `(finding.evidence ?? []).reduce is not a function` crashed `argus assess` | `Argus-Tui/packages/opencode/src/argus/reporting/normalizer.ts`, `workflow-runner.ts`, `browser/proof.ts` | `test/argus/unit/reporting/normalizer.test.ts`; confidence/normalizer tests | Passed locally |
| W6/SPEC | SPEC recall failed `invalid input syntax for type uuid: "local"`; skills/SPEC needed operator prompts | `argus-workers/spec/service.py` tenant parameter; `tools/run_intel_brief.py` `_spec_recall_block`; `argus-intelligence.ts` `loadBriefSkillGuidance`; `argus/prompt/auto-brief.ts`; `session/prompt.ts` | `tests/test_run_intel_brief.py` (SPEC recall + tenant route); `test/argus/unit/argus-intelligence.test.ts`; `test/argus/unit/auto-brief.test.ts` | Passed locally |
| W6/Graph | Graph had 0 assets at start despite prior findings/hypotheses | `tools/run_intel_brief.py` (`_hydrate_graph_from_local_findings`, `_hydrate_graph_from_local_hypotheses`) | `tests/test_run_intel_brief.py::test_build_brief_attaches_local_findings_to_available_graph`; `...hydrates_persisted_hypotheses_into_graph` | Passed locally |
| W7 | 0 hypotheses persisted; no result-to-coverage labels; evidence files not attached; zero-finding runs skipped; missing failure/defense labels | `tools/run_engagement.py` (`persist_hypotheses`, `outcome_class`, `tool_run_outcomes`); `tools/run_agent_tool.py`; migration `064` | `tests/test_run_engagement.py::test_attach_run_records_outcome_class_and_persists_hypotheses`; `tests/test_integrity_gap_closure.py` | Passed locally |
| W8/Rate | Shared 30/min app bucket throttled subagents; no shared budget; shell/curl bypassed budget; streaming lacked backpressure | `runtime/engagement_rate.py`; `runtime/rate_limiter.py`; `tools/tool_runner.py`; `aee/manager.py`; `Argus-Tui/packages/opencode/src/argus/rate-budget.ts`; `tool/shell.ts` | `tests/test_engagement_rate_budget.py`; `test/argus/unit/rate-budget.test.ts`; `test/tool/shell.test.ts` | Passed locally |
| W8/Provenance | Origin vs edge vs challenge responses not recorded; 520 treated like app response; raw tool/bash output had no provenance | `runtime/response_provenance.py`; `tools/run_engagement.py`; `tools/tool_runner.py`; `runtime/response_provenance.py` text classifier; `argus/rate-budget.ts`; `tool/shell.ts` | `tests/test_engagement_rate_budget.py`; `tests/test_integrity_gap_closure.py`; `test/argus/unit/rate-budget.test.ts` | Passed locally |
| W9 | 39 min on one blocked `list_ref` lead; no strategy change/todo update; free-form repeated tool calls not detected | `tools/run_intel_brief.py` (`update_brief_stagnation`, `_progress_fingerprint`, TODO); `migrations/063_investigation_progress.sql`; SQLite table; `session/reminders.ts` (`detectToolStagnation`) | `tests/test_progress_and_app_model.py::test_stagnation_tracker_detects_repeated_unchanged_briefs`; `test/session/stagnation-reminder.test.ts`; integration test | Passed locally |
| W10 | No application dependency model for components/endpoints/objects/identities/dependencies | `tools/run_intel_brief.py` (`_application_dependency_model`, `_endpoint_hierarchy`, object/identity/depends_on/chain/hypothesis-URL edges, graph relationship persistence) | `tests/test_progress_and_app_model.py::test_application_dependency_model_links_components_and_hypotheses`; `tests/test_integrity_gap_closure.py` | Passed locally |

## Programme acceptance checks

| Requirement | Evidence | Result |
|---|---|---|
| Subagent result survives timeout/restart and is stored in engagement DB | W1 tests; durable job journal tests; gap closure test | Passed locally |
| CTF flags tracked per flag, proof required, format stored/inferred | `test_ctf_ledger.py`, brief tests, gap closure test | Passed locally |
| Redaction preserves executable syntax; stored copies are redacted | redaction + secret-persistence tests | Passed locally |
| Verification updates original row and `verified` flag | run engagement + verification contract tests | Passed locally |
| Automated assessment accepts non-array evidence | normalizer tests | Passed locally |
| SPEC/skills/graph automatic in brief and pre-recon prompt section | brief + argus-intelligence + auto-brief tests | Passed locally |
| Hypotheses/outcome classes persisted, including zero-finding and failure runs | run engagement + gap closure tests | Passed locally |
| Shared engagement rate budget + backpressure across native tools and shell | rate budget + shell tests | Passed locally |
| Response provenance recorded for tools, evidence, streaming and shell | provenance + gap closure + rate-budget tests | Passed locally |
| Stagnation advisory persisted and repeated shell/tool calls warned | stagnation + gap closure + reminder tests | Passed locally |
| Application dependency model built with objects/identities/dependencies | app model + gap closure tests | Passed locally |
| End-to-end persisted flow | `tests/test_investigation_integrity_integration.py` | Passed locally |
| No live external target run | Not run (programme constraint) | Not tested live |
| PostgreSQL migrations executed | `pgserver` unavailable / no `DATABASE_URL` | Skipped |

## Known residual risks

1. PostgreSQL parity for migrations 062/063/064 and the brief query path is not
   exercised in this environment.
2. Stagnation advisory is informational; an agent can ignore the TODO.
3. Response provenance is heuristic metadata classification, not proof of
   origin identity.
4. Rate budget coordination is machine-local SQLite; multiple hosts need a
   shared backend.
5. The application dependency model is derived from findings/hypotheses/graph
   state, not source parsing or package manifests.
