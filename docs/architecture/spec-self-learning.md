# SPEC — Security Procedure & Experience Cache

SPEC is Argus's experience-based learning subsystem: it remembers *verified technical
procedures* from authorized engagements, recalls them when a similar technical situation
appears, and records improvements only when the new outcome is independently verified.

It is not a preference learner and not a second memory system. It reuses the existing
continuity journal, verification contracts, engagement policy gate and graph/taxonomy
vocabulary, and adds one new persistence surface for cross-engagement procedural experience.

## Position in the existing architecture

| Concern | Existing component SPEC reuses |
| --- | --- |
| Durable local + Postgres storage | The dual-backend pattern of `agent/continuity_memory.py` (`ARGUS_CONTINUITY_DB`, SQLite in local mode, `db_cursor()` in Postgres mode) |
| Evidence of success | `tools/verification/contracts.py` catalogue, `tools/verification/proof_status.py` vocabulary, `verification_results` rows (`database/repositories/verification_repository.py`) |
| Authorization | `runtime/engagement_policy.evaluate_execution_gate()` and `tools/effective_scope.resolve_effective_scope()` — SPEC never authorizes anything |
| Secret handling | `utils/logging_utils.redact_string` / `redact_arguments` |
| Experience categories | `security_coverage/taxonomy.py` objective vocabulary where it fits |
| Agent lifecycle | `agent/react_agent.py` planning loop (`plan_next_action` → prompt) and post-execution recording |
| Prompt rendering | `agent/agent_prompts.build_tool_selection_prompt(memory_context=...)` |
| CLI surface | `cli/main.py` subcommand table (`argus spec ...`) |
| Background work | Existing Celery task module pattern (`tasks/`) |

## New components

```
argus-workers/
  spec/
    __init__.py
    models.py          # ExperienceRecord, ProcedureStep, EnvironmentProfile, states
    redaction.py       # sanitize experience fields before storage
    store.py           # SPECStore: Postgres (spec_experiences) + SQLite backends
    matcher.py         # prerequisite-aware ranking (hard filters, then score)
    recall.py          # builds the <spec_recall> packet for the agent
    learner.py         # outcome → verified experience / variant / diagnostic record
    service.py         # facade: recall_for_objective, submit_outcome, stats
  database/migrations/055_spec_experiences.sql
  cli/cmd/spec.py
  tests/test_spec_*.py
```

The SQLite schema is created by the store on first use, exactly like
`_SQLITE_MEMORY_SCHEMA` in continuity memory, so local mode needs no migration.
The Postgres migration is additive and idempotent.

## Experience record

An experience is stored as one row plus JSONB sections:

- **identity**: `experience_id` (UUID), `category`, `objective`, `tool_sequence`,
  `source_engagement_id`, `created_at`
- **environment**: platform, OS, service/version, access level, privileges,
  configuration assumptions, prerequisites, limitations
- **procedure**: why chosen, ordered stages (`ProcedureStep`: stage, tool, sanitized
  parameter template, expected observation), dependencies, expected result
- **outcome**: attempted / partially_successful / unsuccessful / verified,
  actual result, state change, verification result, environmental differences,
  errors, `independently_verified`
- **evidence**: evidence artifact ids, verification contract id/version,
  verifier id/version, proof status, tool execution refs, timestamps
- **reusability**: applicable environments, required prerequisites, compatible
  configurations, applicability confidence, last verified, known failures,
  revalidation window

Successful experience states: `observed` → `attempted` → `verified` →
`revalidated`, with `stale` and `invalidated` as terminal/aging states.
Diagnostic (failure) records live in the same table with `record_kind='diagnostic'`
and are *never* returned as a reusable baseline.

## What counts as verified

Only a record that carries all of the following can enter the success catalogue:

1. an explicit verifier-produced `proof_status == 'reproduced'`;
2. a canonical verification contract id **and** version from the shared catalogue;
3. the verifier id and version that actually ran;
4. at least one evidence reference;
5. `independently_verified` set by the verifier path, not by the caller claiming it.

A zero exit code, a scanner's own "verified" flag or an LLM assertion never satisfies
this. The learner refuses such records and stores them as `observed`/`attempted`
diagnostics instead.

Local verification and cross-environment applicability are separate fields:
`verification` describes the environment the procedure was proven in,
`applicability_confidence` describes how likely it is to transfer.

## Recall

Recall is a hard-filter-then-rank pipeline:

1. **Hard filters** (any failure excludes the record):
   - record is a verified success (not diagnostic, not stale/invalidated);
   - category/objective compatibility when the caller names one;
   - platform/OS compatibility when the current environment declares one;
   - required privileges are present in the current access level;
   - required tools are available;
   - the engagement policy would not prohibit the record's method category
     (checked through the existing policy data, read-only).
2. **Ranking** on top of the survivors: objective similarity, environment overlap,
   independent verified-environment count, recency of last verification, and
   applicability confidence. Similarity never resurrects a filtered record.

The recall packet is rendered as `<spec_recall>` with a ranked shortlist (default
top 3), and each entry carries its evidence references, prerequisites, limitations
and a compatibility verdict for the current environment. It is historical
intelligence, not an instruction: the text says so and the agent decides.

## Learning

`submit_outcome` is idempotent: the natural key is
`(engagement_id, action_id, procedure_digest)` and a replay returns the stored
record instead of creating a duplicate. Two outcomes are possible:

- **new environment, same procedure** → a new verified *instance* linked to the
  original (`variant_of`), which raises the independent-environment count;
- **changed procedure** → a new *variant* experience linked to its parent, with
  the differences recorded. The parent is never overwritten; its history is kept
  and `superseded_by` points forward.

A failure records a diagnostic record and, when the environment matches the
verified one, can mark the experience `stale` for revalidation. A failure in one
environment never invalidates a procedure verified in another.

Learning runs off the primary path: the ReAct loop submits outcomes to a bounded
queue drained by a background worker thread (or Celery when available), with
cancellation on shutdown and a bounded queue that drops (and counts) rather than
blocking the assessment.

## Agent integration

- **Before execution**: after a target is planned, `SpecService.recall_for_objective`
  renders a packet that is appended to the existing `memory_context` slot of
  `build_tool_selection_prompt`. No new prompt route.
- **After execution**: in `react_agent.run`, after the tool result is classified,
  a meaningful (HIT or verified) outcome is submitted to the learner. Trivial
  turns are not.

## Cross-engagement isolation and authorization

- Recall returns sanitized procedure knowledge only: no credentials, tokens,
  keys, cookies, session material or raw target evidence. Stored fields pass
  through `spec/redaction.py`, which reuses the canonical redaction helpers.
- SPEC never grants a tool, expands scope or skips the gate. The plan step that
  consumes a recalled procedure still passes `_validate_arguments` (scope) and
  the normal `evaluate_execution_gate` dispatch path.
- The recall packet is labelled untrusted/historical data, bounded, and never
  injected as an instruction.
- Provenance keeps `source_engagement_id`; cross-engagement reads expose it as
  an opaque reference, not as confidential content.

## Operator visibility

`argus spec list | show <id> | stats | recall <objective>` renders the catalogue,
one experience with its evidence and applicability, and the aggregate state.
`--json` everywhere. Dashboard: a compact `/spec` TUI command that shells the same
Python CLI, matching how existing commands delegate.
