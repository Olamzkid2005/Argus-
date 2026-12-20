# Architecture note: investigation integrity and autonomous execution

Date: 2026-12-20
Scope: `argus-workers` and `Argus-Tui` changes on
`feat/investigation-integrity-programme`.

## 1. Problem shape

The Ferrymoor runs showed that the agent loop could perform valid work while
the platform lost or contradicted that work:

- subagent results were dropped by the parent timeout path;
- discovery state (flags, hypotheses, outcomes) was not durable;
- a confirmed verification was not reflected on the finding row;
- display redaction modified executable input;
- SPEC/skills/graph state was not loaded before work started;
- subagents used the same target rate bucket independently;
- repeated unchanged briefs produced no strategy-change signal;
- automated assessment assumed evidence was always an array.

## 2. Runtime data flow

```
tool / subagent run
      |
      v
attach_run(engagement_id, tool, target, findings, hypotheses)
      |-- writes raw evidence file first
      |-- upserts finding rows (status/verified/outcome_class)
      |-- records response_provenance for response-shaped evidence
      |-- upserts hypotheses by id
      v
engagement store (SQLite locally, PostgreSQL via migrations)
      |
      v
build_brief(engagement_id)
      |-- local findings + hypotheses
      |-- graph hydration (assets, endpoint path relationships, hypotheses)
      |-- SPEC recall for engagement tenant + skill guidance (TUI side)
      |-- CTF ledger ensure/update (flags, proof required)
      |-- application dependency model
      |-- progress fingerprint -> stagnation snapshot
      |-- prioritized suggested TODOs
      v
argus-intelligence tool output (TUI) / planner
```

## 3. Components

### 3.1 Subagent result durability (TUI)

`tool/task.ts` uses the existing durable job journal so a child's final answer
and status are persisted even when the foreground parent call times out or
the process restarts. A running child remains addressable; the parent can
recover its result instead of treating it as aborted. On completion, failure
or cancellation, `argus/engagement/subagent-results.ts` also stores the task
id, parent session, agent, objective, status, output and error in the
engagement `subagent_results` table through `record_subagent_result.py`.

### 3.2 Redaction boundary (TUI)

`packages/core/src/util/redaction.ts` masks credential-shaped keys and literal
credential values with a syntax-preserving redactor for executable input.
Tool execution uses the original event payload, so redaction does not change
the command or arguments that run. The persisted session copy written through
`storage/storage.ts` is a redacted copy and does not keep the raw bytes.
Masking is pattern-based; it does not enforce a file/env-only secret rule and
cannot guarantee every secret is removed from free-form text.

### 3.3 Durable CTF ledger

`tools/ctf_ledger.py` owns `ctf_objectives` and `ctf_flags`:

- an objective with `flags_total` seeds `flag-1..flag-N`;
- each flag has status, value and `evidence_ref`;
- `captured` requires both value and evidence reference;
- brief output includes counts, per-flag status, optional `flag_format` and
  pending flag TODOs;
- `find/locate N flags` wording is detected as a CTF objective;
- a verified finding does not advance a flag without an explicit flag proof;
- the flag format is stored, or inferred from a captured value when missing.

Storage is SQLite locally and migrations `062_ctf_ledger.sql` and
`064_investigation_integrity_gaps.sql` on PostgreSQL.

### 3.4 Verification and finding consistency

`attach_run` upserts findings by identity (type, endpoint, title). A verifier
result with `CONFIRMED` writes status, verification proof and sets SQLite
`verified = 1`; `REJECTED` sets `verified = 0`. A later scanner report cannot
erase a proof. Each run records a row in `tool_run_outcomes` with
`outcome_class`: `TESTED_NO_FINDINGS`, `TESTED_AND_NEGATIVE`, `FINDING`,
`VERIFIED_FINDING`, `EXECUTION_FAILED`, `BLOCKED_BY_DEFENSE`,
`VERIFIER_UNSUPPORTED` or `INCONCLUSIVE`. Zero-finding runs are attached, and
native tool exceptions attach an `EXECUTION_FAILED` row before re-raising.

### 3.5 Hypothesis persistence and outcome classes

`persist_hypotheses` upserts by hypothesis id. The brief hydrates persisted
hypotheses into the graph and turns unresolved hypotheses into TODOs. Raw run
output is written before finding rows so every `evidence_file` resolves.

### 3.6 SPEC recall, skills and graph hydration

`spec.service.recall_for_objective` accepts an optional tenant id. The brief
uses the engagement tenant so local engagements read the local catalogue
instead of failing on a PostgreSQL UUID cast. The TUI tool loads skill
guidance and merges brief TODOs without overwriting existing work.
`build_brief` hydrates assets from local findings and hypotheses before it
reports graph counts. In Argus mode, `argus/prompt/auto-brief.ts` loads a
bounded, cached brief (SPEC recall, CTF state, skill guidance and hypotheses)
and `session/prompt.ts` adds it to the system prompt before the first model
step; `ARGUS_AUTO_BRIEF=0` disables this and failures are non-fatal.

### 3.7 Shared engagement rate budget

`runtime/engagement_rate.py` implements a SQLite-backed token window and
backpressure state keyed by `(engagement_id, host)`. Operations use
`BEGIN IMMEDIATE` so multiple processes for one engagement share the same
window. `runtime/rate_limiter.acquire_for_execution(host, engagement_id=...)`,
`record_backpressure` and `clear_backpressure` delegate to the shared store
when an engagement id is available (argument or `ARGUS_ENGAGEMENT_ID`). Any
store error falls back to the existing in-process `PER_HOST_LIMITER`. No
engagement id preserves the legacy behaviour.

`ToolRunner` and `aee.manager` pass their engagement id on acquire,
backpressure and clear paths.

### 3.8 Response provenance

`runtime/response_provenance.py` classifies response metadata into `origin`,
`edge`, or `challenge`, and `classify_text_provenance` does the same for raw
HTTP headers/body text. It records `edge_reached`, `origin_reached`,
`challenge`, `challenge_marker` and `layer`. `ToolRunner` (normal and
streaming) stores provenance in the tool result and logs it; `attach_run`
stores the result under `evidence.response_provenance` and in the run
evidence file; the TUI `shell` tool stores it in metadata via
`argus/rate-budget.ts`. It is advisory metadata only and never changes
authorization decisions. The shell tool also acquires the shared Python-
compatible SQLite rate budget and updates 429 backpressure.

### 3.9 Stagnation tracking

`tools/run_intel_brief.py` computes a SHA-256 fingerprint over normalized
findings (id, status, verified), CTF objective/flag state, hypotheses, graph
assets and graph hypotheses. `update_brief_stagnation` stores:

- `engagement_id` (primary key)
- `fingerprint`
- `checks`
- `stable_since` / `last_checked` (epoch seconds)
- `stagnation_announced`

After at least 3 checks and the review threshold (300 s default,
`ARGUS_STAGNATION_REVIEW_SECONDS`), an unchanged fingerprint sets
`detected=true`; the first detection sets `new_event=true` and adds a
high-priority "Strategy change" TODO. A changed fingerprint resets checks and
window. Storage is SQLite plus migration `063_investigation_progress.sql` for
PostgreSQL. Separately, `session/reminders.ts` detects free-form loops from
completed tool calls (three identical inputs, four calls differing only by
ids/numbers, or six consecutive calls of one tool) and injects a synthetic
`<stagnation_warning>` text part into the user message.

### 3.10 Application dependency model

`_application_dependency_model` builds bounded nodes and edges from persisted
state:

- finding type components (`observed_at` edge to endpoint);
- endpoints depend on their parent path, recursively up to the host;
- findings and evidence add object (`accesses`), identity
  (`uses_identity`), explicit `depends_on`, related endpoint (`related_to`)
  and chain (`feeds`) edges;
- hypotheses target their suggested objective ids and URLs in their text;
- graph assets add `runs_on` links where a matching endpoint exists;
- graph relationships add reverse dependency edges.

`_endpoint_hierarchy` also drives graph `contains` relationships persisted
during hydration. Output is capped at 120 components and 240 dependencies.

## 4. Invariants

1. Evidence files are written before rows that reference them.
2. A scanner report never clears an existing verification proof.
3. A CTF flag capture requires proof; a finding does not imply a flag.
4. Tool execution uses the original payload; stored session copies are
   redacted and are not guaranteed to match raw bytes.
5. Shared rate budget and provenance are advisory/rate-only and never expand
   scope, tenant access or approval.
6. New tables and migrations are additive and idempotent.

## 5. Failure modes and fallbacks

- Shared budget SQLite unavailable -> per-host in-process limiter.
- Stagnation tracker error -> brief still returns with `tracked=false`.
- Graph unavailable -> brief continues with local findings/hypotheses.
- SPEC recall unavailable -> brief returns an unavailable block, not a crash.
- Non-array evidence -> normalizer coerces to an array.
- Subagent timeout -> child result remains in the durable journal.

## 6. Deployment notes

- SQLite local mode creates tables lazily through `_ensure_tables`.
- PostgreSQL deployments apply `062_ctf_ledger.sql`,
  `063_investigation_progress.sql` and
  `064_investigation_integrity_gaps.sql`.
- Optional environment variables:
  `ARGUS_RATE_BUDGET_DB` (shared budget path, default
  `~/.argus/rate-budget.sqlite`),
  `ARGUS_ENGAGEMENT_ID` (default engagement id for limiter calls),
  `ARGUS_STAGNATION_REVIEW_SECONDS` (stagnation threshold, default 300),
  `ARGUS_AUTO_BRIEF=0` (disable the pre-recon system-prompt brief),
  `ARGUS_BASH_RATE_RPS` (shell shared-budget base rate, default 10).
- SQLite local mode creates `tool_run_outcomes` and `subagent_results` in
  `_ensure_tables`; migration `064_investigation_integrity_gaps.sql` adds them
  for PostgreSQL deployments.
