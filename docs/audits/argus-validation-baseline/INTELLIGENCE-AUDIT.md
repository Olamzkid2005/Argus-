# Argus — Intelligence Audit

Scope: planner quality, graph intelligence, adaptive reasoning, and the SPEC
experience-learning system. Evidence comes from code inspection, the controlled
Acme assessment, and the test runs listed in `TEST-COVERAGE-REPORT.md`.

## 1. Planner and reasoning engine

### 1.1 What exists

Two planners are present:

1. **TypeScript planner** (`src/argus/planner/`): deterministic capability plan,
   LLM planner, pipeline, executor, replan rules, action provenance. Used by the
   TUI and TS CLI assessment.
2. **Python adaptive planner** (`orchestrator_pkg/planning/adaptive_planner.py`):
   signal-driven phases (`auth_testing`, `access_control`, `api_scan`, …) with
   activation functions over `ReconContext`, plus a deterministic safety net.
   The orchestrator calls it after recon.

The ReAct agent (`agent/react_agent.py`) selects tools inside a phase. Its plan
receives active hypotheses, a pre-gate evaluation, tool history and (when the
flag is on) a SPEC recall packet. A planner exception falls back to a
deterministic plan rather than aborting the run.

### 1.2 What was observed

- The local assessment ran recon → scan → analyze → report. It persisted 27
  findings and wrote a report. Phase sequencing and result collection worked.
- The configured LLM returned **HTTP 403 on every call**. The LLM service
  logged "All downstream analysis will be placeholder data" and continued.
  The assessment still exited 0 and marked the engagement `completed`.
- No adaptive replan was triggered or observed in the Python run. No
  contradictory observation was introduced during that run.
- UPDATE (`5eadea0a`): the TS deterministic run **did** replan from its own
  findings — three rule-driven phases were inserted and executed with
  provenance and a persisted post-replan checkpoint. LLM-driven replanning was
  unavailable and indistinguishable from the deterministic fallback.
- The planner did not flag the seeded vulnerabilities it failed to find. The
  Acme portal has eight known weaknesses; the run found header/cookie/
  disclosure classes but **no SQL injection, IDOR, reflected XSS, open
  redirect, CORS misconfiguration, or exposed `/.env`**. The coverage report
  did not name these as untested or blocked on this run.
- Planner quality therefore cannot be called verified. In this environment the
  "LLM reasoning" leg produced placeholder text, and the deterministic leg
  produced true-but-shallow findings only.

### 1.3 Assessment

| Question | Finding |
|---|---|
| Plan generation | Works structurally; phases run in order |
| Context construction | Implemented (recon context, hypotheses, memory, pre-gate) |
| Tool selection | Deterministic phase tasks ran; LLM selection fell back |
| Decision quality | Not established; 6 of 8 seeded weaknesses missed |
| Dynamic replanning | Rule-driven insertion **executed** end to end; LLM-driven unproven |
| Contradictory observations | Memory invalidation tests exist; no live drill |
| Repetition prevention | Pre-gate and dedup tests exist; live run not instrumented |
| Failure signalling | **Weak**: LLM failure was hidden behind a successful exit |

**Status: PARTIALLY VERIFIED** (structure and execution), with decision quality
**IMPLEMENTED — UNVERIFIED** and failure signalling **BROKEN**. UPDATE: the
rule-driven replan result upgrades the dynamic-replan row to observed; the TS
verification phase then failed (`finding_verifier` invoked without
`--finding-type`, DEF-015), leaving 0/63 verified.

## 2. Graph intelligence

### 2.1 What exists

`database/graph_repository.py` implements:

- Canonical asset nodes and observations, with tenant columns.
- Exploration nodes, anchors and scoped anchors, node edges.
- Coverage gaps derived from approved scope entries with no discovered asset.
- `planner_frontier`, `planner_todos`, `planner_turns`, `graph_outbox`,
  `graph_actions`, `graph_traces`, `graph_write_rejections`.
- Intent claims with lease/claim tokens; goal proof on verified findings.

`tasks/graph_planner.py` drains the outbox, claims a coverage gap, dispatches
recon and closes the gap after ingestion. Celery Beat schedules it every 15 s
when `ARGUS_ORCHESTRATION_V2` and `ARGUS_GRAPH_EXPLORATION` are `on`.

### 2.2 What was observed

- PostgreSQL is reachable and has the graph tables; graph tests are part of the
  full Python run (results in the test report).
- The Celery Beat/worker process was not started for this audit, so the drain
  did not run and no live frontier was observed.
- The local assessment did not write to the graph (local mode uses SQLite and
  the CLI is not the graph path).
- No evidence was collected that a plan changed because of a graph relation.

### 2.3 Assessment

| Question | Finding |
|---|---|
| Correct asset/engagement context | Implemented with tenant and scope checks; tests exist |
| Relationships between assets | Implemented (anchors/edges) |
| Graph used during planning | Implemented; not observed live |
| Coverage gaps | Implemented; derived from scope, not from missed weaknesses |
| Replan on discovery | Implemented; not observed live |
| Avoid duplicate exploration | Frontier/todo dedup implemented and tested |

**Status: PARTIALLY VERIFIED** (persistence and unit/integration contracts),
**IMPLEMENTED — UNVERIFIED** as a live planning input.

## 3. SPEC — experience learning

### 3.1 Lifecycle as implemented

1. **Creation** — `SpecLearner.submit` builds an `ExperienceRecord` from an
   `OutcomeSubmission` (`spec/learner.py`).
2. **Verification gate** — reusable status requires all of:
   - `proof_status == "reproduced"`;
   - a catalogued `VerificationContract` (id + version);
   - matching verifier id/version;
   - evidence or control references;
   - a persisted `verification_results` row in PostgreSQL whose fields agree.
   A missing row, a local-mode database without that table, or a mismatch is a
   refusal; the submission becomes a diagnostic record, not reusable experience.
3. **Persistence** — SQLite for local, PostgreSQL store for production
   (`spec/store.py`, `test_spec_postgres_live.py`).
4. **Matching and recall** — `spec/matcher.py`, `spec/recall.py`: lexical
   similarity, hard exclusions for incompatible platform, missing privilege,
   prohibited methods, stale/superseded records.
5. **Promotion and lineage** — duplicate, instance, variant, revalidation;
   parent is never overwritten; superseded variants rank behind their parent.
6. **Staleness** — a same-procedure failure in the same environment marks the
   experience `stale` without deleting it; a failure elsewhere does not.
7. **Isolation and redaction** — tenant resolved from the engagement record;
   hosts, credentials, tokens and dynamic IDs are redacted before storage.
8. **Wiring** — `ReActAgent._spec_recall()` runs before planning and
   `_spec_record_*` submits outcomes. `mcp_server` attaches the shared service
   in `_agentic_plan` and `_replan`, gated by
   `ARGUS_FF_SPEC_SELF_LEARNING` (set to `1` in `.env`).

### 3.2 What was observed

- The SPEC test module drives the real service against a real SQLite store and
  the real shared contract catalogue. Covered behaviours include: verified
  procedure reusable, unverified attempt becomes diagnostic, exit-zero-only
  success becomes diagnostic, duplicate idempotence, inconclusive not learned,
  redaction, cross-engagement recall, platform/privilege exclusion, diagnostics
  never recalled, same-environment failure marks stale, variant lineage, bounded
  background queue, orderly shutdown. These tests are part of the full suite.
- The controlled assessment did **not** show SPEC recall or learning. The
deterministic Python CLI path calls orchestrator phases, not `ReActAgent`, so
the SPEC hooks were not reached. No `<spec_recall>` block was produced.
- A direct recall against the audit engagement was refused:
  "engagement 69edc437… has no owning tenant; cross-engagement SPEC recall is
  refused". A local CLI engagement therefore cannot use the catalogue even when
  the service is available.
- No A/B measurement of decision quality was possible: the LLM endpoint
  returned 403, so both arms would run the same deterministic fallback.
- UPDATE (`5eadea0a`): the SPEC PostgreSQL live suite (migration 055 + real
  `_PostgresSpecStore`) passed 12/12 with no skip. This proves the real storage
  and authority path beyond SQLite; it does not connect SPEC to the CLI run.

### 3.3 Answers to the required questions

| Question | Answer |
|---|---|
| Does Argus recall relevant experiences before decisions? | Only on the ReAct agent path; not in the deterministic CLI path observed |
| Does it distinguish execution success from verified success? | Yes — `proof_status`, contract and persisted verification row are required |
| Can unverified experiences enter the reusable knowledge base? | No — they are stored as diagnostics, not reusable |
| Does it reject stale / incompatible experiences? | Yes in tests: platform and privilege are hard exclusions; stale is marked |
| Can learned experience improve decisions? | Not demonstrated; no measurable comparison |
| Is learning connected to the planner/execution lifecycle? | Connected to ReActAgent through the flag-gated service; not connected to the deterministic CLI pipeline |

**Status: PARTIALLY VERIFIED.** The verification gate and catalogue are strong
and well tested. The effect on planning quality is unproven, and the audited
CLI assessment never used it.

## 4. Intelligence defects and gaps

1. LLM failure is not surfaced: a run whose analysis is placeholder data still
   reports success (DEF-001).
2. Missed seeded vulnerabilities are not reported as coverage gaps (DEF-002).
3. SPEC recall does not run in the deterministic local CLI path (DEF-004).
4. Graph planning is not exercised by the default CLI assessment; this is a
   coverage gap, not a separate defect.
5. No recorded A/B result shows SPEC improves outcomes; the capability claim
   should be treated as unproven until one exists.
