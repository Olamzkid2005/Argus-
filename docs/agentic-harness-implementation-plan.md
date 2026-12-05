# Agentic harness implementation plan — R1–R18

> **Status:** Implementation plan. No code changed by this document.
> **Derived from:** `docs/2026-12-04-agentic-harness-intel.md` §5 (R1–R18) and §9 (suggested order).
> **Gate:** `docs/CURRENT-REMAINING-GAPS.md`.
> **Written:** 2026-12-04.
> **Sizing:** S / M / L are relative to one engineer in this repo (S ≈ a day, M ≈ a few days,
> L ≈ one to two weeks). There are no dates: the gate is evidence-based, not calendar-based.

## 0. Scope

This plan sequences the eighteen recommendations in the intelligence note. It adds no item and
removes none. Where it departs from §9's suggested order, §2.2 says why, and every departure is
either a dependency the note left implicit or a measurement that the gate itself needs.

Out of scope: TUI architecture, report export, attack-chain visualization, benchmark/soak
campaigns and governance (`CURRENT-REMAINING-GAPS.md` §4–§7, §14, §16). None of them block or
unblock an R-item, with one exception noted at R9b.

## 1. The gate

### 1.1 Why the gate is real

The intelligence note closes §9 with the constraint that nothing should start before the
autonomy items in `CURRENT-REMAINING-GAPS.md` are closed, because "a better-informed harness that
still cannot finish a run is not progress." That is the right test. R1–R18 all improve how a run
decides *what* to do; not one of them makes a run *finish*. They also share a measurement
problem: none of R13's metrics, R1's give-up detector or R9's footprint report can be judged on a
run that stops half-way through, because the denominator is missing.

### 1.2 Gate checkpoints

Four checkpoints. Each names the section of the gap register that closes it and the evidence
required — an artefact, not a claim.

| Gate | Closes | Exit evidence | Size |
|---|---|---|---|
| **G0 — reproducible baseline** | §1 (test suite), §12 (CI), §13 (skips/xfails) | Full service-independent Python selection green twice under different collection orders; TS unit + integration + regression green; a database built from empty by the migration runner with **zero `failed` rows** in `_migrations`; the collection-order CI job either blocking or deleted as obsolete | M–L |
| **G1 — end-to-end autonomy** | §2 | Five artefacts, one per still-unproven behaviour: signal-driven `deep_scan` dispatch; auth-focused scan after login/auth recon; post-exploitation dispatch; deterministic fallback replanning (LLM unavailable **and** malformed tool call); graph→execution feedback producing a new task. Each evidenced by an audit row or task record from a scripted run, plus one run that stops cleanly after repeated tool failure instead of hanging | L |
| **G2 — Gate A without escape hatches** | §1 (Gate A half) | One `scripts/livefire/gate-a.ts` run reaching `COMPLETE` with `ARGUS_ALLOW_UNSCOPED` and `ARGUS_AUTO_APPROVE` both unset. Requires the TUI's SQLite engagement store and the worker's PostgreSQL scope guard to agree on one source of truth | M–L |
| **G3 — provisioned lab** | §3 | `doctor` 0 failed; one controlled target scanned end-to-end with findings persisted; the 13 absent binaries either installed or explicitly declared out of scope with a reason | M |

Ordering inside the gate: **G0 → G1 → G2**, with **G3 in parallel from G0's end** (provisioning is
independent of the autonomy work). G2 depends on G1 because its run is the one that must complete
without the development escape hatches.

### 1.3 The one pre-gate exception

**Wave 0 (R13a and R9a) may start once G0 is green, before G1.**

Reason: the gap register judges autonomy fixes by runs that currently have no step accounting.
Starting R13 at position 2 of §9's order means every gate run before it is unmeasured, and
"signal-driven dispatch fired but spent 83% of its steps re-reading memory" is exactly the
failure G1 is supposed to expose. R9a is a build-time test over YAML files and cannot affect a
run at all.

Boundary, so this does not become a loophole:

- R13a writes counters and **no dispatch decision**. Every ledger write is fail-open — a ledger
  error must never fail a tool call, and a test proves it.
- If R13a changes any run's behaviour beyond timing, it is a bug, not a feature.
- R9a touches only `docs/` and CI. Its lab-assertion half (R9b) stays post-gate.

### 1.4 Verify the gate register before trusting it

`CURRENT-REMAINING-GAPS.md` was last verified **2026-11-15**; the intelligence note read source on
**2026-12-04**. Nineteen days is long enough for an item to have quietly closed.

**G0.0 (30 minutes, before G0 work starts):** re-run the register's verification for the three
autonomy items G1 names (`deep_scan` dispatch, fallback replanning, graph feedback) and the Gate A
escape hatches. If an item is already proven, strike it from G1 and re-point the sequence; if a
new blocker has appeared, add it to G0. Carry the result into this document as a dated note.

### 1.5 G0.0 result — 2026-12-04

Re-verified against source, tests and run artefacts. **None of the three autonomy items in the
gap register has closed**, but four of the five behaviours G1 names are implemented and
unit-tested. What is missing is the artefact from a run.

| G1 behaviour | Implementation | Test evidence | Run artefact |
|---|---|---|---|
| Signal-driven `deep_scan` | `argus-workers/tasks/scan.py:237` — dispatches on high-value endpoints, guarded by `budget["deep_scan_dispatched"]` | none that exercises the dispatch itself | none |
| Auth-focused scan | `tasks/scan.py:196` — `_detect_auth_endpoints` → `tasks.scan.auth_focused_scan`, taking precedence over deep scan | none that exercises the dispatch itself | none |
| Post-exploitation dispatch | `tasks/scan.py` chain gate → exploitation; `tasks/post_exploit.py:184` fleet pivot → deep scan | `tests/test_scan_exploit_chain.py` (chain→exploit, and the failure fallback) | none |
| Deterministic fallback replanning | `agent/react_agent.py:1413` `_deterministic_plan`; `reporting/llm_refiner.py:122` `_fallback_replan`; `planner.ts:299` | `tests/test_autonomy_workflows_integration.py` workflow B — but it is `requires_db` and module-skips without `DATABASE_URL`; `test_fallback_target_propagation.py`, `test_mcp_agentic_plan.py` | none |
| Graph→execution feedback | `tasks/scan.py:154` reads `handle_get_attack_graph` → `chain_plans` → dispatches exploitation; `attack_composition/planner.py::generate_plan_from_graph` | `test_scan_exploit_chain.py` | none |

Four consequences for this plan:

1. **G1 is a proof task, not a build task.** The remaining work is one scripted run per behaviour
   plus its artefact. That is smaller than §1.2's L suggests; the ordering does not change.
2. **The two dispatch paths have no test that exercises the dispatch.** Both go through
   `app.send_task`, so the test needs a Celery double. That test is cheaper than a live run and
   belongs in G1 before the artefact.
3. **Gate A has no run after 2026-09-30.** The newest `livefire-runs/*/verdict.json` is
   `livefire-fixture-20260930-221601`; nothing under `live-testing/` is a Gate A run either, only
   a tool-layer exercise. G2 is open on absence of evidence, not on known failure.
4. **The escape hatch was itself broken until today.** `live-testing/TOOL-TEST-2026-12-04.md` §3
   records that `ARGUS_ALLOW_UNSCOPED=1` was ignored by the config-based scope path and was fixed
   in `ea813b54`. An earlier "unscoped" run may have failed closed rather than run unscoped, so
   gate history before that commit is not evidence in either direction.

### 1.6 G0 baseline — 2026-12-04

First full baseline of the service-independent selection, run from `argus-workers`:

```bash
HOME=/tmp/argus-test-home ./venv/bin/python -m pytest tests/ \
  -m 'not requires_db and not docker' -q --tb=short -rf --timeout=180 -p no:cacheprovider
```

**Result: 91 failed, 7,616 passed, 80 skipped, 80 deselected, 14 xfailed, 3 errors in 862.94s.**
Exit status 1. G0 is **open**.

| Cluster | Count | Signature | Reading |
|---|---|---|---|
| `tests/test_task_delegation.py` | 39 | `psycopg2.errors.UndefinedTable: relation "delegation_tasks" / "engagements" does not exist` | DB-backed tests running against a database without the schema |
| `tests/test_control_plane.py` | 30 | same, `relation "engagements" does not exist` | same |
| `tests/test_stage4_integration.py` | 9 | same | same |
| `tests/test_all_tool_verification.py` | 4 | contract accounting for `list`, `finding_verifier` | needs triage |
| `tests/test_mcp_server.py` | 3 | disabled-tool registry expectations | needs triage |
| `tests/test_stage4_real_boundary.py` | 3 | lifecycle / specialist merge | needs triage |
| `test_graph_ingestion`, `test_verification_contracts_p6`, `test_delegate_shim` | 3 | one each | needs triage |
| `TestStatusSurvivesPersistence` | 3 errors | setup | needs triage |

**78 of the 91 failures are one cluster, not 78 defects.** The configured database (`.env`
`DATABASE_URL`, `argus_pentest` on `localhost:5432`) is healthy: 64 public tables, 49 applied
migrations, and `engagements` exists. The same test that fails in the full session is **skipped**
when run alone, because `DATABASE_URL` reaches the process only when a module imported during
collection calls `load_dotenv()` (for example `celery_app.py` or `mcp_server.py`). So the DSN is
arriving at collection time, but the module-scoped `run_migrations()` in the failing modules does
not leave the schema where `get_db()` later looks.

Root cause is narrowed to DSN routing under full-session collection — either `get_db()` holds a
cached connection string from an earlier test, or the migration fixture targets a different
database than the one the test then writes to. It is not yet proven; the next step is the two-module
reproduction recorded in §1.7.

Two other facts from this run: the suite now collects **7,796 tests**, against the 5,454 the gap
register recorded on 2026-11-15 — the register's counts are stale even where its conclusions still
hold — and this selection takes ~14 minutes, so G0's "twice under different orders" needs a
background run, not a single command.

### 1.7 Reproduction of the 78-failure cluster — 2026-12-04

```bash
pytest tests/test_control_plane.py -q     # 32 skipped in 0.43s
pytest tests/test_task_delegation.py -q   # 45 skipped in 0.41s
```

Both modules skip **entirely** when run alone, and both fail in the full session. The difference is
not the database: it is that some module imported earlier during collection calls `load_dotenv()`,
which puts `DATABASE_URL` into `os.environ` before these modules are imported — so their
module-level `DB_AVAILABLE` flips to true and the tests run.

**Next experiment (not yet run):** probe the DSN at two points with a throwaway plugin:

```python
# /tmp/dsnprobe.py — PYTHONPATH=/tmp pytest -p dsnprobe --collect-only tests/
import os
from urllib.parse import urlparse

def _mask():
    u = os.getenv("DATABASE_URL")
    return "unset" if not u else f"{urlparse(u).hostname}/{urlparse(u).path.lstrip('/')}"

def pytest_collection_finish(session):
    print("DSN after collection:", _mask())
```

Whichever module changes the answer is the setter, and the fix follows: resolve the DSN at fixture
time rather than import time, and gate on schema presence — `tests/continuity_support.py::has_table`
already does exactly that and should be reused instead of a bare `connect()` probe.

This is the first G0 work item, and it is one fix, not 78.

## 2. Sequence

### 2.1 At a glance

| Wave | Entry | Items | Exit |
|---|---|---|---|
| **G0** | — | baseline + G0.0 verification | deterministic suite, clean migrate, blocking CI |
| **G1** | G0 | autonomy proof | five artefacts + one clean stop |
| **G2** | G1 | Gate A without escape hatches | `COMPLETE` run |
| **G3** | G0 | provisioning | `doctor` clean, lab run persisted |
| **W0** | G0 | R13a, R9a | step ledger, detection-surface doc |
| **W1** | G1 | R10 → R1 | injection finding, refutation verdicts |
| **W2** | G1 (R17 needs G2) | R2 → R17 | two enforced declarations, one schema |
| **W3** | G1 | R4 → R14 | three phases wired, memory that dies |
| **W4** | G1 (G3 for real-target acceptance) | R7 | cited retrieval over MCP |
| **W5** | G1 + per-item deps | R5, R3, R6, R15, R16 | orchestration refinements |
| **W6** | R7 | R8, R11, R12, R18, R13b, R9b | packaging |

### 2.2 Why this order and not §9's

§9 proposes: R10, R1 → R13 → R2, R17 → R9 → R4, R14 → R7 → R5, R3, R6, R15, R16 → R8, R11, R12, R18.

Four changes:

1. **R13 and R9's build-time half move to Wave 0.** They produce the baseline that G1 and G2 are
   judged on. §9's ordering would measure the gate only after passing it.
2. **R13 splits.** R13a (count steps, classify, report) is early and cheap. R13b (per-repo
   budgets) is late, because "per repo" has no clean Argus equivalent for URL targets — that is a
   product decision (Q5), not code.
3. **R17 moves next to R2.** They are the same shape — a declaration that narrows what may be
   tested, enforced in code — so the schema, loader and report section are built once and filled
   twice. R17 additionally requires G2, because adding header/alias injection before scope
   unification would write the envelope at two chokepoints and guarantee drift.
4. **R14 moves before R15 and R16.** A cold reader's contradiction needs somewhere to land;
   without death conditions, "the replayer could not reproduce it" has no effect on memory.

Everything else keeps §9's relative order.

### 2.3 Dependency graph

```
G0 ──► G1 ──► G2 ──► R17
 │      │
 │      ├──► R10 ──► R1 ──► R15
 │      │             └───► R16
 │      ├──► R2 ──(shared schema)──► R17
 │      ├──► R4 ──► R3
 │      ├──► R14
 │      ├──► R7 ──► R8, R11, R18
 │      └──► R5 (needs R13a's ledger for cost deltas)
 └──► G3 ──► R6

W0 (after G0): R13a, R9a
```

## 3. Wave detail

Each item carries the note's acceptance test plus the corrections this plan adds after reading
the current source. Where a correction exists it is marked **Verified 2026-12-04**.

### Wave 0 — instrumentation

**R13a — step accounting.** *S/M.*
New `argus-workers/runtime/step_ledger.py`; hook the execution point in `argus-workers/mcp_server.py`
where a tool call is dispatched. Classify each step `target | analysis | paperwork`, carry tool
name and wall time.
**Verified:** `argus-workers/loop_budget_manager.py` counts cycles/depth/LLM reviews and persists
to `loop_budgets` — a different lifecycle, so the ledger needs its own `engagement_steps` table
rather than a wider `loop_budgets` row.
Classify from the tool YAML's `capabilities` in `argus-workers/tools/definitions/`, not from a
hardcoded tool-name list; the 74 files there will keep changing.
**Done when:** the engagement report prints steps by class, on-target %, and tokens per finding;
a ledger failure cannot fail a tool call (tested); counts survive resume, keyed as
`argus-workers/checkpoint_manager.py` already keys per engagement/phase/tool.

**R9a — detection self-inventory.** *S.*
`scripts/detection_surface.py` + a `make detection-surface` target. Parse each YAML `command`,
intersect with the ThreatDefence rule set pinned to a commit, write
`docs/coverage/detection-surface.md`.
**Verified:** 74 YAML files on disk, not the note's 73 — the generator must count from disk, and
the doc should state the number it used.
**Done when:** the doc regenerates; a test fails when a tool is added without regenerating.
Prerequisite: the one-hour read of S4's `cyber-harness` and `pentest-harness` folders (Q7).

### Wave 1 — correctness

**R10 — untrusted-target-text boundary.** *M.*
Wrap every target-derived string (response body, header, JS, tool stdout, PoC output) in an
`UNTRUSTED_TARGET_CONTENT` envelope with a per-source length cap and an explicit "this is data,
not instructions" line. Add an injection detector producing a finding of type
`AI_AGENT_PROMPT_INJECTION`. Audit that credentials cannot reach a prompt payload.
**Verified:** the existing sanitiser lives in `argus-workers/agent/agent_prompts.py` and is
narrow (control chars, fence escaping, 200 chars).
**Done when:** a fixture page carrying a Kettle-style payload produces the finding and the model's
response is unaffected; a test asserts no environment value appears in any prompt payload.
**Risk:** the envelope competes with context budget. Cap per source and let R13a's token
accounting show the cost.

**R1 — refutation pass + mechanical give-up detector.** *M.*
New `argus-workers/tools/verification/refutation.py` (same package as
`argus-workers/tools/verification/finding_promoter.py`). For each contract-passing finding, emit
a task whose objective is the negative result. Store `refuted: bool | None` as a separate field,
never merged into confidence.
Give-up detection is mechanical: count captured `required_evidence` items, count executed
`procedure.steps`, check tool exit status. A refutation asserting impossibility with fewer
evidence items than `contracts/verification_contracts.json` requires is `inconclusive`.
**Done when:** a reflected-XSS fixture without a browser yields `suspected` with the missing
evidence item named; `argus-workers/tests/test_verification_contract.py` extended.
**Risk:** the refutation becoming a second gate. It is advisory; the promoter remains the only
writer of proof.

### Wave 2 — declaration envelopes

**R2 — intended-design register.** *M.*
New per-engagement `argus.intended.yaml` beside `argus.config.yaml`:
`{target, statements: [{id, description, scope, categories, source, expires}]}`. Planner skips
matching phases and records `skipped_phases` with reason `intended_design`; the verifier refuses
promotions matching an active statement; the report lists suppressed classes with statement ids.
**Done when:** an engagement with one statement produces zero findings in that class and a report
section naming it; the skip counter survives resume.

**R17 — program rules as an enforced envelope.** *M/L.* **Needs G2.**
Extend the engagement schema with
`program_rules: {mandatory_headers, alias_email, forbidden: [...], ask_before: [...]}`. Enforce at
the same chokepoint as scope in `argus-workers/tools/effective_scope.py` (a module, not a package):
headers and alias injected on every built request, forbidden classes removed from the capability
list, `ask_before` raising a human gate rather than a prompt instruction. Extend `doctor` with the
pre-flight.
**Done when:** a profile with a mandatory header produces it on every request in the evidence; a
forbidden class cannot be planned; `doctor` fails a profile missing the alias.

### Wave 3 — coverage and memory

**R4 — the three knowledge-to-phase holes.** *M.*
Add `http_smuggling.py`, `prototype_pollution.py`, `business_logic.py` (the last mainly as a
hypothesis generator) and a `subdomain_takeover.py` gate that activates on dangling-CNAME
evidence. Add the CI mapping check: every playbook under
`argus-workers/agent/bugbounty_knowledge/vulnerabilities/` maps to a phase or carries an explicit
marker.
**Verified:** the phases directory holds exactly 24 phase modules plus `__init__.py`, `_registry.py`
and `_types.py`; `http-smuggling.md`, `prototype-pollution.md`, `biz-logic.md` and
`subdomain-takeover.md` are present with no phase module of that name.
**Done when:** the mapping test fails when a playbook is added without a phase.

**R14 — memory with death conditions.** *M.*
**Verified correction:** `argus-workers/runtime/memory.py` is a *retriever* — it reads the three
tiers and never writes. The write paths are the agent loop (`agent_decision_log`) and
`TargetProfileRepository`. The change therefore lands in the writers plus a migration, not in
`memory.py`:
- add `evidence_ref` (non-null) and `dies_when` (predicate) to every memory row; a row with no
  control is not admitted;
- add a `memory_gc` operation as an MCP tool that expires rows whose control no longer passes and
  records why.
**Done when:** a fixture engagement where a later run contradicts an old fact shows the fact
marked dead with the contradicting run id, and the prompt no longer carries it.

### Wave 4 — retrieval

**R7 — cited knowledge retrieval over MCP.** *L.*
Index `argus-workers/agent/bugbounty_knowledge/**/*.md` at `##`-heading granularity into pgvector,
reusing `argus-workers/database/services/embedding_service.py` and
`argus-workers/database/repositories/pgvector_repository.py` — no second vector stack. Expose
`knowledge_search(query, k, scope)` returning `[{passage, source_path, heading, score}]`, register
it in the tool YAML registry so `/tools` and `doctor` see it, and require `knowledge_refs` on the
findings that consume it.
Keep `_load_bugbounty_context` (verified at `argus-workers/agent/agent_prompts.py:574`, injecting
one file's first 2,000 chars) as the offline/air-gap fallback, and make the fallback visible in the
prompt and the report.
**Done when:** a smuggling or biz-logic query returns passages with paths; the prompt no longer
hard-truncates when retrieval is on; the MCP tool list grows by exactly one.

### Wave 5 — orchestration refinements

**R5 — mechanical escalation ladder.** *M.* **Needs R13a.**
Three tiers in `argus-workers/config/custom_models.json` — `triage`, `reason`, `prove`. Triggers are
mechanical only: tool exit code, PoC does not parse, contract returned `unsupported`/`inconclusive`,
retry count exceeded. Every escalation writes a ledger row naming trigger and cost delta; bounded
by `argus-workers/loop_budget_manager.py`.
**Done when:** the budget report shows tier, trigger and cost per escalation; a failed tier cannot
loop.

**R3 — breadth accounting per subsystem.** *M/L.* **Needs R4.**
Derive subsystems from `ReconContext` (host → path prefix or feature cluster), assign findings and
phase runs, report `coverage[subsystem] = {tested_phases, gaps}`, and dispatch from gaps through
the existing `coverage_gap_key` outbox.
**Done when:** a lab target with an untouched subsystem lists it as a gap instead of reporting
100%.

**R6 — ephemeral lab environments.** *M.* **Needs G3 and G2's scope guard.**
`lab_environment` tool contract: `up(image|compose|app_path) → {urls, teardown_id}` and
`down(teardown_id)`, namespaced per engagement, using `argus-workers/tools/effective_scope.py`.
Make `scenarios/acme-portal` the first consumer so the existing e2e suites exercise it.
**Done when:** one `argus assess` can start and tear down the lab in a single run; no container
outlives the engagement (checked at teardown and in `doctor`).

**R15 — three cold readers.** *M.* **Needs R1.**
Triager, component owner, replayer — each with its own page and none of the hunter's reasoning.
A prompt-build test fails if a reader's prompt contains any hunter field.
**Done when:** a suasive-but-wrong writer report is killed by the panel.

**R16 — wishlist and bounded sibling fork.** *M.* **Needs R1's plumbing.**
`wishlist` MCP tool `{engagement, need, why, exact_task}`; pause only the blocked branch; resume
the exact task once the dependency exists (resume points already exist in
`argus-workers/checkpoint_manager.py` and `argus-workers/post_finding_hooks.py`). Sibling fork for
in-scope out-of-phase evidence, **capped per phase from day one**.
**Done when:** a run blocked on a missing binary writes one row, resumes exactly that task, and
does not re-run completed phases.

### Wave 6 — packaging

- **R8 — knowledge packs.** Pack frontmatter (`name`, `capabilities`, `activation`, `citations`,
  `license`) + body under `argus-workers/agent/knowledge_packs/`; convert the existing knowledge
  files without changing content; `doctor` reports pack coverage per capability.
- **R11 — optional external MCP source.** `mcp.knowledge_sources` config
  `{name, url, auth_env, tool}`; unset = unchanged behaviour; set = passages with `source` and an
  external namespace in `/tools`. Do not bundle or resell MIND content.
- **R12 — two quick wins.** Reproducer-as-test artefact for confirmed findings; planner declares
  the subsystems it covers and skips, and persists both.
- **R18 — `llms.txt`.** Generate `docs/llms.txt` from the tool and phase registries, with a
  "what it does not do" line per tool; CI fails on drift. Count from disk (74 today), never a
  literal.
- **R13b — budgets.** Decide the unit first (Q5). For URL targets, "per repo" becomes a per-phase
  budget; do not implement Cloudflare's per-repo cap literally.
- **R9b — footnote change.** Add the "signals this engagement produced" appendix to the report
  generators, and assert which S4 rules fire over a lab run. Opt-in for external engagements (Q3).

## 4. Rules that bind every item

1. No new autonomous loop. Every item tightens an existing contract or exposes data already produced.
2. No second vector store. R7 reuses the pgvector path with a different table.
3. Refutation is advisory; `finding_promoter` stays the only writer of proof.
4. Escalation triggers are mechanical. A model asking for a better model is the loop that eats budgets.
5. Knowledge holds no tool handle. Every request still passes `effective_scope.py`.
6. Detection footprint is a client deliverable, never an evasion feature.
7. Every item ships change + test + the surface a human reads (report line, `doctor` check, or
   generated doc). Code alone is not done.
8. Fail-open for measurement, fail-closed for scope and evidence.

## 5. Decisions needed, mapped to the wave they block

| # | Question | Blocks | Recommended default |
|---|---|---|---|
| Q1 | Whose knowledge is Argus's — versioned packs or ad-hoc files? | R8 | Versioned packs with licence fields |
| Q2 | May retrieval activate a phase? | R7 | No in v1; citations only |
| Q3 | Detection appendix default or opt-in? | R9b | Opt-in for external engagements |
| Q4 | Where does the refutation artefact live? | R1 | Evidence dir, plus a reference column |
| Q5 | What is the cost unit we promise? | R13b | Per engagement phase + tokens per finding |
| Q6 | Build or buy the recon RAG? | R11 | Both, with R7 primary |
| Q7 | Read S4's `cyber-harness` / `pentest-harness` folders first? | R9a | Yes — one hour before the inventory |

## 6. Facts to reconcile at implementation time

- **Tool count.** 74 YAML files on disk on 2026-12-04; the intelligence note says 73. Any test that
  asserts a literal count is wrong; count from disk.
- **Gate register staleness.** See §1.4. Re-verify before closing G0/G1/G2.
- **`memory.py` is read-only.** R14's work is in the writers, not the retriever.
- **`loop_budgets` is the wrong table for steps.** Separate table, separate lifecycle.
- **`effective_scope` is a module**, not a package — path is `argus-workers/tools/effective_scope.py`.
- **Phase count is 24** phase modules plus `_registry.py` / `_types.py`; the note's number holds.

## 7. Definition of done for the plan

The plan is complete when: G0–G3 are closed with artefacts; W0–W6 are all landed; the engagement
report shows steps by class, on-target ratio, tokens per finding, suppressed classes and emitted
signals; every one of the 18 items has a test that fails when the behaviour is removed; and
`CURRENT-REMAINING-GAPS.md` no longer lists end-to-end autonomy as unproven. Until then Argus is
described exactly as the gap register already describes it — a substantial assessment platform
with partial autonomous capability — and the plan is a queue, not a claim.
