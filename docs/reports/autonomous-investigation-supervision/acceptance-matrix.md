# Acceptance Matrix — AISIP-01

Status key: **Verified** = passing test or scenario evidence directly asserts the
behaviour; **Partial** = implemented and partly asserted, with a named gap;
**Not tested** = code exists or contract exists but no test asserts it.

Test shorthand:

- `PY:test_*` = `argus-workers/tests/test_autonomous_supervision.py`
- `TS-UNIT:*` = `Argus-Tui/packages/opencode/test/argus/unit/subagent-supervision.test.ts`
- `TS-TASK:*` = `Argus-Tui/packages/opencode/test/tool/task-supervision.test.ts`
- `SCEN:A..F` = `scenario-evidence.md` / `evidence/scenarios.json`
- `PERF` = `performance.md` / `evidence/performance.json`

## WS1 — Live subagent supervision (S1)

| ID | Requirement interpretation | Implementation | Test / evidence | Status |
| --- | --- | --- | --- | --- |
| S1-01 | Global and per-task supervision limits with defaults and override precedence | `subagents.supervision_defaults`, `subagent-supervision.ts::resolveSubagentLimits` | `PY:test_s1_01`, `TS-UNIT:uses defaults...`, `TS-UNIT:replacement inherits...`, SCEN:A/B | Verified |
| S1-02 | Durable, structured progress snapshots with deduped new items, bounded storage window and history | `subagents.publish_progress` (200-item window), progress tables | `PY:test_s1_02` (incl. 205-item burst cap), `TS-UNIT:extracts structured markers...`, `TS-UNIT:deduplicates...`, SCEN:A | Verified |
| S1-03 | Parent can list active children and inspect one child's state | `list_subagents`, `get_subagent_state`, task actions `list`/`inspect` | `PY:test_s1_03`, `TS-TASK:lists, inspects...`, SCEN:A | Verified |
| S1-04 | Parent redirect is recorded and associated with the child | `record_redirect`, task action `redirect` | `PY:test_s1_03`, `TS-TASK:lists, inspects...`, SCEN:A | Verified (record/action level; injection into an active model turn not observed) |
| S1-05 | Checkpoint request/save preserves durable intermediate results (merges prior discoveries with supplied snapshot) | `request_checkpoint`, `save_checkpoint`, findings/evidence view | `PY:test_s1_03` (merge assertion), `TS-TASK:lists, inspects...`, SCEN:A/B | Verified |
| S1-06 | Safe terminate/cancel preserves state and is idempotent | `terminate_subagent`, task action `terminate` | `PY:test_s1_03`, SCEN:A | Partial — state/idempotency verified; OS process-tree kill not tested |
| S1-07 | Replace a child through handover, prevent duplicates, support specialist context | `prepare_replacement`, `build_handover`, direct `start_subagent` guards, task action `replace` | `PY:test_s1_05` (incl. direct-start completed/duplicate/missing guards), `TS-TASK:replaces a child...`, SCEN:B | Partial — handover/duplication verified; non-general specialist type and cross-process race not tested |
| S1-08 | Checkpoint grace window before replacement | `supervise_subagent` grace logic | `PY:test_s1_04`, SCEN:B | Verified |
| S1-09 | Soft runtime and hard runtime limits with correct actions | `supervise_subagent` limit logic | `PY:test_s1_04`, `TS-UNIT:uses defaults...` | Verified (simulated timestamps; real 10 min/15 min wall-clock not tested) |
| S1-10 | Periodic monitor evaluates child and records updated progress | task `startMonitor`, `supervise_subagent` | `TS-TASK:normal task run...` (start/final); code path typechecked | Partial — timer ticks over a long run not deterministically tested |
| S1-11 | No orphan or duplicate child launches; repeated terminal start is refused | duplicate checks in `start_subagent`/`prepare_replacement` | `PY:test_s1_05`, `TS-TASK:replaces a child...` | Partial — duplicate prevention verified; crash/orphan recovery not tested |
| S1-12 | Child/replacement inherits stored authorization and limits | `start_subagent` inheritance, `limitsFromStoredLimits` | `PY:test_s1_05`, SCEN:B, `TS-TASK:replaces a child...` | Verified (authorization object; multi-tenant enforcement not tested) |

## WS2 — Replanning, stagnation, hypotheses (R2)

| ID | Requirement interpretation | Implementation | Test / evidence | Status |
| --- | --- | --- | --- | --- |
| R2-01 | Meaningful material progress is distinct from non-material activity | `record_activity`, `MATERIAL_KINDS`/`NON_MATERIAL_KINDS` | `PY:test_r2_01`, `PY:test_r2_02` | Verified |
| R2-02 | Deterministic stagnation detection on repeated failures / no progress | `evaluate_investigation` | `PY:test_r2_02`, SCEN:C | Verified |
| R2-03 | Explicit stagnation reasons and stable evaluation output | `evaluate_investigation` reasons, stable seconds | `PY:test_r2_02`, SCEN:C `trigger_reasons` | Verified |
| R2-04 | Automatic strategy switch on replan | `replan_investigation`, strategy selection | `PY:test_r2_04`, SCEN:C | Partial — service/CLI/brief supported; live monitor auto-trigger not tested |
| R2-05 | New strategy avoids prior failed strategy / uses different tools | strategy catalog and failed-strategy tracking | `PY:test_r2_04` asserts second strategy key differs; SCEN:C tools exist | Partial — key difference verified; exhaustive tool-level avoidance not tested |
| R2-06 | Canonical hypothesis dedupe | `upsert_hypothesis`, canonical fingerprint | `PY:test_r2_03`, SCEN:D | Verified |
| R2-07 | Rejection requires rationale and evidence fingerprint; records provenance | `reject_hypothesis` | `PY:test_r2_03` (empty refused; stored negative result), SCEN:D | Verified |
| R2-08 | Reopen requires new evidence fingerprint | `reopen_hypothesis` | `PY:test_r2_03`, SCEN:D | Verified |
| R2-09 | Negative-result provenance fields are recorded | `negative_results` table + list view | `PY:test_r2_03`, `PY:test_c4_04` | Verified |
| R2-10 | Distinct 401/403/404/429/5xx/timeout/tool-failure classes | `classify_response`, `apply_response_consequence` | `PY:test_r2_01`, SCEN:D (7 classes) | Verified |
| R2-11 | 429 activates shared rate budget backpressure | `apply_response_consequence`, `runtime.engagement_rate` | `PY:test_r2_01`, SCEN:D (`effective_rps` 10→5) | Partial — service backpressure verified; live HTTP executor enforcement not tested |
| R2-12 | Replanning bounded by cooldown and consecutive/total budgets | `replan_investigation` bounds, outcome reset | `PY:test_r2_04` | Verified |
| R2-13 | Explicit blocker when no viable strategy, capability selection fails or replan budget is exhausted | `replan_investigation`, blocker objective, events | `PY:test_r2_04`, `PY:test_r2_05` (incl. failing SPEC recall), SCEN:C | Verified |

## WS3 — Skill and tool activation (A3)

| ID | Requirement interpretation | Implementation | Test / evidence | Status |
| --- | --- | --- | --- | --- |
| A3-01 | Discover capabilities from the existing registry and policy resolver | `discover_capabilities`, `select_tools_for_task` | `PY:test_a3_01`, `PY:test_a3_02`, SCEN:E | Verified |
| A3-02 | Policy-filtered tool catalog reports unavailable/missing prerequisites | policy filter, `missing_dependencies` | `PY:test_a3_02`, SCEN:E (`policy deny_all`) | Verified |
| A3-03 | Search the real skill library; unknown skills fail closed | `search_skills`, `load_skill_index`, `activate_skill` | `PY:test_a3_01`, SCEN:E | Verified |
| A3-04 | Select skill from context/domain/phase | `select_skill_for_investigation` | `PY:test_a3_01`, SCEN:E | Verified |
| A3-05 | Load real skill content with instructions, procedures and hash | `load_skill_document`, `content_hash` | `PY:test_a3_01`, PERF real load | Verified |
| A3-06 | Skill activation receipts for selected/loaded with same-context reuse | `activate_skill`, `skill_invocations` | `PY:test_a3_01`, SCEN:E | Verified |
| A3-07 | Mapped tools selected and executed through the governed path with receipts | `record_tool_selection`, `record_tool_execution`, run_engagement hooks | `PY:test_a3_02`, SCEN:E | Partial — receipt/API verified; real TS tool process execution not tested |
| A3-08 | Report missing prerequisites or unavailable mapped tools | `missing_dependencies`, `tool_selection` | `PY:test_a3_02`, SCEN:E | Verified (unit) |
| A3-09 | Handover carries loaded skills and specialist context | `build_handover`, handover formatter, TS replacement prompt | `PY:test_c4_04`, `PY:test_s1_05`, SCEN:B, `TS-TASK:replaces a child...`, `TS-UNIT:formats replacement handover...` | Verified (general agent; specialist type not tested) |
| A3-10 | Skill is marked executed only after a mapped tool execution receipt | `record_tool_execution`, `complete_skill_invocation` | `PY:test_a3_02`, SCEN:E | Verified |
| A3-11 | Structured `skill.selected`, `skill.loaded`, `tool.selected`, `tool.execution.completed` events | `capabilities.emit_event` calls | `PY:test_a3_01/02`, SCEN:E | Verified |
| A3-12 | Auto-brief integrates activation, capability map, objectives and suggested todos | `run_intel_brief.py`, `auto-brief.ts` | `PY:test_a3_03`, `TS-UNIT:formats objectives, strategy...`, PERF `build_brief` | Verified |

## WS4 — Goal and objective ledger / continuity (C4)

| ID | Requirement interpretation | Implementation | Test / evidence | Status |
| --- | --- | --- | --- | --- |
| C4-01 | Create and persist the original engagement goal | `set_original_goal`, `get_goal` | `PY:test_c4_01`, `PY:test_a3_03` | Verified |
| C4-02 | Refuse silent goal change and emit audit event | `set_original_goal` refusal path | `PY:test_c4_01`, `PY:test_a3_03` | Verified |
| C4-03 | Authorized goal change records reason, actor and audit event | `set_original_goal(authorized_change=True, ...)` | `PY:test_c4_01` | Verified |
| C4-04 | One objective per declared CTF flag plus whole engagement goal | `seed_ctf_objectives`, `ctf_ledger.apply_updates` | `PY:test_c4_03`, SCEN:F (4 flags + goal) | Verified |
| C4-05 | Objective status lifecycle is evidence-gated: pending/in_progress/blocked/satisfied/verified | `create_objective`, `update_objective_status` | `PY:test_c4_02`, `PY:test_r2_04` (blocked objective) | Verified |
| C4-06 | A verified vulnerability finding cannot satisfy a CTF flag | `update_objective_status` flag guard, audit flag | `PY:test_c4_03`, SCEN:F | Verified |
| C4-07 | CTF flag verification requires exact value and evidence reference | flag value/evidence checks | `PY:test_c4_03`, SCEN:F | Verified |
| C4-08 | Engagement completion is gated and idempotent; `engagement.completed` emitted once when complete | `finalize_engagement` | `PY:test_c4_03` (repeat finalize emits one event), SCEN:F | Verified |
| C4-09 | Audit detects incomplete or inconsistent CTF ledger (counts and per-flag value/evidence match) and reconciles | `objective_audit`, `seed_ctf_objectives` | `PY:test_c4_03` (tampered same-count value, extra flag, re-seed) | Partial — audit logic verified; same module, not an external auditor, and finalize/audit are not one transaction |
| C4-10 | Canonical engagement state exposes goals, objectives, findings, hypotheses, evidence, skills, subagents | `canonical_engagement_state` | `PY:test_c4_04` | Verified |
| C4-11 | Handover preserves goal, objectives, findings, evidence, rejected hypotheses, negatives, skills, checkpoint | `build_handover` | `PY:test_c4_04`, `PY:test_s1_05`, SCEN:B, `TS-UNIT:formats replacement handover...` | Verified |
| C4-12 | Learning integrity: negative SPEC check stays diagnostic, not verified fact | `record_negative_spec_check` | `PY:test_r2_03` (SPEC fact count unchanged) | Verified |
| C4-13 | Negative results persist full provenance and are preserved in state/handover | `negative_results`, `list_negative_results` | `PY:test_r2_03`, `PY:test_c4_04` | Verified |
| C4-14 | Sensitive values are redacted and engagement/tenant scope is preserved | `redact_text`/`redact_value` on progress/activity; `engagement_id` scoping | `PY:test_s1_06` (redaction) | Partial — redaction verified; cross-tenant isolation not tested |

## Mandatory event coverage

All 19 required event names appear in tests or scenario traces:

`subagent.started`, `subagent.progress`, `subagent.evidence.discovered`,
`subagent.hypothesis.rejected`, `subagent.checkpoint.requested`,
`subagent.checkpoint.saved`, `subagent.redirected`,
`subagent.termination.requested`, `subagent.terminated`, `subagent.recovered`,
`investigation.stagnation.detected`, `investigation.replan.started`,
`investigation.strategy.changed`, `skill.selected`, `skill.loaded`,
`tool.selected`, `tool.execution.completed`, `objective.updated`,
`objective.verified`, `engagement.completed`.

Additional blocker events also exist: `investigation.blocker.recorded`,
`investigation.replan.blocked`, `engagement.completion.blocked`,
`investigation.hypothesis.reopened`.
