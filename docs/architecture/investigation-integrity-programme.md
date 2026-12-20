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
recover its result instead of treating it as aborted.

### 3.2 Display-only redaction (TUI)

`packages/core/src/util/redaction.ts` separates display sanitization from
executable tool input. `session/projector.ts` applies redaction only when
projecting display parts. Stored messages, tool inputs and executable code
keep their original bytes. Masking is limited to credential-shaped keys and
literal credential values.

### 3.3 Durable CTF ledger

`tools/ctf_ledger.py` owns `ctf_objectives` and `ctf_flags`:

- an objective with `flags_total` seeds `flag-1..flag-N`;
- each flag has status, value and `evidence_ref`;
- `captured` requires both value and evidence reference;
- brief output includes counts, per-flag status and pending flag TODOs;
- a verified finding does not advance a flag without an explicit flag proof.

Storage is SQLite locally and migration `062_ctf_ledger.sql` on PostgreSQL.

### 3.4 Verification and finding consistency

`attach_run` upserts findings by identity (type, endpoint, title). A verifier
result with `CONFIRMED` writes status, verification proof and sets SQLite
`verified = 1`; `REJECTED` sets `verified = 0`. A later scanner report cannot
erase a proof. Each run also records `outcome_class`:
`TESTED_NO_FINDINGS`, `TESTED_AND_NEGATIVE`, `FINDING`, or
`VERIFIED_FINDING`.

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
reports graph counts.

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
`edge`, or `challenge`. It records `edge_reached`, `origin_reached`,
`challenge`, `challenge_marker` and `layer`. `attach_run` stores the result
under `evidence.response_provenance` and in the run evidence file. It is
advisory metadata only and never changes authorization decisions.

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
PostgreSQL.

### 3.10 Application dependency model

`_application_dependency_model` builds bounded nodes and edges from persisted
state:

- finding type components (`observed_at` edge to endpoint);
- endpoints depend on their parent path, recursively up to the host;
- hypotheses target their suggested objective ids;
- graph assets add `runs_on` links where a matching endpoint exists;
- graph relationships add reverse dependency edges.

`_endpoint_hierarchy` also drives graph `contains` relationships persisted
during hydration. Output is capped at 120 components and 240 dependencies.

## 4. Invariants

1. Evidence files are written before rows that reference them.
2. A scanner report never clears an existing verification proof.
3. A CTF flag capture requires proof; a finding does not imply a flag.
4. Redaction does not alter stored messages or executable tool input.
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
- PostgreSQL deployments apply `062_ctf_ledger.sql` and
  `063_investigation_progress.sql`.
- Optional environment variables:
  `ARGUS_RATE_BUDGET_DB` (shared budget path, default
  `~/.argus/rate-budget.sqlite`),
  `ARGUS_ENGAGEMENT_ID` (default engagement id for limiter calls),
  `ARGUS_STAGNATION_REVIEW_SECONDS` (stagnation threshold, default 300).
