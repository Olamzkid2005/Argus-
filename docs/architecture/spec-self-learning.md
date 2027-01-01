# SPEC — Security Procedure & Experience Cache

SPEC is Argus's engagement-scoped experience-based learning subsystem: it remembers
*verified technical procedures* learned inside an authorized engagement, recalls them
when a similar technical situation appears in that same engagement, and records
improvements only when the new outcome is independently verified.

It is not a preference learner and not a second memory system. It reuses the existing
continuity journal, verification contracts, engagement policy gate and graph/taxonomy
vocabulary, and adds one persistence surface for engagement-scoped procedural
experience within a tenant.

**Boundary with Incremental Intelligence:** SPEC learns, retains and recalls within
the current engagement. Incremental Intelligence owns reusable knowledge shared
across engagements and projects, subject to its tenant, project and sharing controls.
The two systems stay separate and are not collapsed into one store.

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
   - the record was learned in the current engagement (`source_engagement_id`
     matches the recalling engagement); cross-engagement reuse is provided by
     Incremental Intelligence, not SPEC;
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

Lineage is decided inside the candidate's engagement. Learning the same
procedure in another engagement creates that engagement's own experience, not a
cross-engagement child of the first one. Failure attribution likewise only
stales an experience learned in the same engagement.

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

## Engagement isolation and authorization

- Recall is scoped to the current engagement and tenant. An experience learned in
  engagement A is not recalled by engagement B, even when both belong to the
  same tenant. Cross-engagement reuse requires Incremental Intelligence and its
  tenant, project and sharing controls.
- Operator intents are also engagement-scoped: matching reads only intents
  recorded for the current engagement.
- Recall returns sanitized procedure knowledge only: no credentials, tokens,
  keys, cookies, session material or raw target evidence. Stored fields pass
  through `spec/redaction.py`, which reuses the canonical redaction helpers.
- SPEC never grants a tool, expands scope or skips the gate. The plan step that
  consumes a recalled procedure still passes `_validate_arguments` (scope) and
  the normal `evaluate_execution_gate` dispatch path.
- The recall packet is labelled untrusted/historical data, bounded, and never
  injected as an instruction.
- Provenance keeps `source_engagement_id` for operator visibility.

## Operator visibility

`argus spec list | show <id> | stats | recall <objective> | audit` renders the
catalogue, one experience with its evidence and applicability, the aggregate
state, and the catalogue audit report. `--json` everywhere.

Reads are tenant-scoped. The tenant comes from `--engagement-id` (resolved
through the engagement record, never trusted as given) or, when the local
catalogue holds exactly one tenant, from that owner. Anything ambiguous is an
error, never a global read.

The TUI `/spec [list|show <id>|stats|recall <objective>|audit]` command delegates
to the same Python CLI (`python -m cli.main spec ... --json`) instead of reading
SQLite itself, so the dashboard always shows the database the worker uses,
whichever backend that is.

## Production integration

`spec.service.attach_spec(agent)` is the one construction path. It reads
`ARGUS_FF_SPEC_SELF_LEARNING` once, builds the process-wide service, and is
failure-isolated. Every production `ReActAgent` site uses it: the MCP phase
planner (`_agentic_plan`), the replan path and its fallback (`_replan`), the
phase-complete analyser, and `AgentRuntime`. With the flag off nothing is
constructed, so there is no recall or learning side effect. The flag is on by
default in code; a deployment can disable it with
`ARGUS_FF_SPEC_SELF_LEARNING=0`.

In the agent loop, recall runs before `plan_next_action` (once per objective)
and learning runs after a concluded execution. Neither is on the authorization
path: every action still passes scope validation and
`runtime.engagement_policy.evaluate_execution_gate`.

### Default-on (decision, 2026-12-16)

`ARGUS_FF_SPEC_SELF_LEARNING` is **on by default in code**; a deployment can
disable it with `ARGUS_FF_SPEC_SELF_LEARNING=0` or through the TUI `/config`
setting `features.spec_self_learning`, which forwards `0` or `1` to the worker
as `ARGUS_FF_SPEC_SELF_LEARNING`.

- Only the ReAct/MCP planning paths and the free-form intelligence brief
  consult SPEC. The free-form TUI path reaches it through `argus-intelligence`
  (`tools/run_intel_brief.py`): the brief learns persisted verified findings
  and supervision `replan_decisions` rows (adapted to learner decision events)
  before recalling. Enabling the default does not by itself make every
  deterministic pipeline write SPEC.
- Local SQLite mode cannot promote an experience to reusable: authoritative
  verification lives in PostgreSQL, and local submissions correctly fail
  closed. A default-on feature therefore behaves differently depending on
  backend rather than uniformly.
- Turning it on changes prompts and writes learned procedures unless an
  operator explicitly disables it. The deployment examples (`.env.example`)
  carry the same setting.
- The flag read is failure-isolated (`spec_enabled()` treats an unreadable flag
  as off), and SPEC never grants authorization.

Disable it per deployment through the environment or `/config` when a
backend cannot promote experiences or when an operator wants prompt parity
with a SPEC-less run.

## Tenant isolation

Every SPEC row carries `org_id`, always derived from `engagements.org_id`
(`spec/tenancy.py`, reusing `control_plane.intelligence.resolve_authority` in
PostgreSQL mode and the local engagement store in SQLite mode). The value is
never taken from a caller, model, tool result or submission field.

- Every store read requires a tenant; an empty tenant returns nothing instead
  of reading globally.
- Migration 055 adds the column, tenant indexes, a backfill through the
  engagement relationship, and a trigger that refuses a row claiming another
  tenant's engagement or changing tenant after write.
- Recall, lookup, listing, stats, updates, stale marking and variant
  operations are all tenant-scoped; lineage never crosses tenants.
- Recall, lineage and failure attribution are also engagement-scoped; they
  never cross engagements within a tenant.
- An unresolved tenant or engagement fails closed for recall.

## Canonical verification

A procedure becomes reusable experience only when the evidence the
*persistence gate* would accept is present: a `reproduced` proof status, the
complete verifier-identity block (contract id and version, verifier id and
version, timestamp, real-HTTP attestation) that passes
`database.verification_provenance.verifier_provenance_error`, a contract that
exists in the shared catalogue at that version and names that verifier
(`tools.verification.contracts.check_contract_passed`), and at least one
captured evidence reference.

A nested `finding["verification"]` dictionary from a tool result contributes
nothing: the agent reads only the canonical top-level fields the real
`finding_promoter` writes. SPEC has its own record states, but it never
weakens the promoter's or the contract's requirements.

## Multi-step procedures

The agent keeps a bounded, redacted action history per objective (every action
that actually ran, in order, capped at `SPEC_MAX_PROCEDURE_STEPS`). A verified
finding is associated with the step that produced it (same action id or a
finding type that step reported); without that association the history stays
diagnostic. The stored procedure is the ordered window of steps, with the
proving step named in its rationale. It is informational: it never grants
scope, permission or a bypass of the execution gate.

## Environment matching limits

- A stored platform/OS/service/version that contradicts a declared current
  value excludes the entry; equal values are confirmed compatibility.
- A stored property the current environment does not declare is a
  *difference*, never a match; an entry that rests only on unknowns is capped
  in confidence.
- Essential prerequisites are hard constraints: unconfirmed is not satisfied.
- Policy filtering maps the procedure's tools to method categories through the
  registry metadata the engagement policy itself uses, then drops procedures
  the current policy prohibits. This is supplementary; the execution gate
  remains authoritative.

## Freshness and stale behaviour

- A verified experience is *fresh* for `reusability.revalidation_days`
  (default 180) from its authoritative verification timestamp (the latest of
  the verification instant and the reusability marker; historical dates are
  never rewritten).
- Freshness is a hard recall filter: an expired experience is still stored,
  listed and auditable, but is never presented as currently verified and
  reusable. A fresh independent verification restores eligibility.
- A failure of the procedure the agent actually recalled (or of the exact same
  procedure in the same verified environment) marks it `stale` and lowers its
  applicability. A failure in another environment, or an unrelated tool
  failure, does neither.

## Learning reliability

Accepted learning work is drained on orderly shutdown (bounded); work that
cannot be drained is counted as dropped rather than lost silently. The queue is
bounded and drops rather than blocking an assessment. Submission-key
idempotency and counter updates are atomic in the database, so concurrent
workers neither duplicate a submission nor lose an increment.

## Authoritative persisted verification (remediation)

The verification path carries the authoritative `verification_results.id`
onto the promoted finding (`tools/verification_agent.py`) and through the
canonical proof block into `OutcomeSubmission.verification_result_id`.
`spec/verification_authority.py` loads that row and checks, against the
*persisted* record rather than the caller's copy:

- it exists in the authoritative verification store;
- its `engagement_id` is the submitting/evidence engagement;
- its `proof_status` is `reproduced` and matches the submission;
- the row itself records `reproduced = true`, `supported = true` and
  `completed = true`, and carries no `blocked_reason`;
- its captured evidence package attests `real_http = true`, carries every
  proof/contract/verifier identity field, and agrees with the row's own
  `proof_status`, contract ids/versions, verifier id and verifier version;
- its `authorization_context.authorized` is `true`;
- its contract id/version and verifier id/version match the shared catalogue;
- its `created_at` is a real ISO-8601 instant, and a submitted timestamp that
  is present is itself a real instant (the two record different events --
  reproduction versus persistence -- so they are not required to be equal);
- every cited evidence reference belongs to that row. The row's captured
  references are its `evidence_refs`, its `control_refs` and the paths of its
  persisted `artifacts` records.

**The proof must belong to the learning engagement.** A verified submission
whose explicit `evidence_engagement_id` differs from its submitting
`engagement_id` is refused before any record is written: it becomes neither a
verified experience nor a diagnostic owned by the submitting engagement. The
learner checks this invariant centrally in `submit()` and again in
`_proof_is_verified()`, so correctness does not depend on every caller. The
verified-submission identity is `(tenant, submitting engagement,
verification_result_id)`, and the legacy verification-result lookup is scoped
to the submitting engagement in both SQLite and PostgreSQL. Incremental
Intelligence re-checks that a SPEC record's source and evidence engagement
match before accepting its provenance, so a mismatched row cannot become
cross-engagement intelligence.

**Legacy or altered rows are ignored at read boundaries.** Recall, intent
matching, lineage parent selection, failure attribution and the legacy
verification-result lookup all skip a stored row whose `source_engagement_id`
and `evidence_engagement_id` are both set and differ
(`ExperienceRecord.has_consistent_provenance()`). Engagement-scoped store
queries apply that consistency condition in SQL before `LIMIT` in both SQLite
and PostgreSQL, reading source and evidence provenance from the JSON record
(the same values the Python check reads), so stale projected columns and
mismatched rows never consume result slots or hide valid records. Upserts also
synchronize the projected provenance columns. Read boundaries apply the Python
check as defense in depth. Incremental Intelligence accumulation explicitly
reads inconsistent rows so it can reject and report them instead of silently
omitting them. It applies the consistency check to every SPEC record before
branching by record kind or state, so diagnostic, stale and invalidated records
cannot enter intelligence or mutate an existing head. An operator can list such
rows in an existing database with
`argus spec audit --engagement-id <id>` (JSON with `--json`); the audit pages
through the whole tenant catalogue and quarantine or removal is manual.

**A verification id is required.** `VerificationAgent._persist_result()`
returns an empty id when persistence fails and the verification flow
continues; a proof that cites no id is therefore a claim, not experience. An
id-less submission is refused for reuse (diagnostic history at most) instead
of falling back to the submitted metadata bundle. The same applies to a cited
id that is missing, unreadable or disagrees. The canonical verifier-provenance
checks described above remain in force on top of the record check; they are
complementary, not replacements.

**The row owns the refs the promoter emits.** `VerificationAgent` persists the
same canonical artifact paths it passes to `promote_finding()`, so the
authoritative row can own the references a production submission cites. The
validator also resolves references against the persisted `artifacts` paths,
covering rows written before that alignment.

**Local-mode limitation.** The supported SQLite local schema does not contain
`verification_results`; the PostgreSQL engagement store is the authority. Every
local submission therefore fails closed (`VerificationRecordUnavailable`) at
the reusable-experience boundary rather than inventing a local trust
mechanism. Local mode can still record diagnostic history. It cannot promote
an experience to reusable from local data alone. Deployments that require
local reusable experience must run SPEC against PostgreSQL.

## Tenant derivation and fail-closed behaviour (remediation)

`SpecLearner.submit()` independently resolves the tenant of
`submission.engagement_id` through `resolve_engagement_tenant()` and compares
it with the tenant supplied by the service. A resolved disagreement refuses the
entire write (no reusable *and* no diagnostic row under the wrong tenant). An
empty tenant is refused, not treated as "all tenants".

**An unresolved owner is a refusal.** If the authority cannot be read, the
learner does not substitute the caller-supplied tenant; the submission is
refused (`the tenant of the submission engagement could not be resolved`).
`_tenant_owns_evidence()` applies the same rule to the evidence engagement:
an unresolved owner is never treated as permission, its owner must equal the
submitting engagement's tenant, and the evidence engagement itself must equal
the submitting engagement. Evidence from a different engagement is refused,
not accepted on the submitting engagement's word.

**Enforcement in both backends.** Migration 055's PostgreSQL trigger now
requires both `source_engagement_id` and `evidence_engagement_id` to name an
engagement owned by the row's `org_id`; a NULL `org_id` no longer satisfies the
check, and a row that names an engagement without a tenant is refused. The
SQLite store installs an equivalent trigger whenever the local `engagements`
table exists, so local mode is not protected only by Python checks. A trigger
violation is surfaced as a refusal, never mistaken for an idempotent duplicate.

## Procedure-step failure attribution (remediation)

A recalled experience is no longer staled merely because a tool call failed
after recall. `_spec_failure_attributable()` requires the failed action to be a
step of the recalled procedure (tool and stage), the same objective/replay
context, and a genuinely evidential failure. Blocked/scope-refused dispatches,
missing binaries, invalid arguments, timeouts and network/dependency failures
are classified as inconclusive or infrastructure and never stale a procedure.
`_note_failure_for_matching_success()` re-checks the same rule in the learner,
so a direct caller cannot bypass attribution. Stale transitions remain
tenant-scoped.

## Environment facts and unknown applicability (remediation)

The ReAct hooks build an `EnvironmentProfile` from facts Argus actually knows
(recon tech stack for service/version and OS hints, authentication state for
initial access, the available tool set). Platform, privilege level and service
version are left empty when unknown; they are never inferred from a stored
procedure. The matcher treats an empty current value as *unknown* (a reported
difference, not a match) and caps confidence when compatibility rests only on
unknowns.

Stored `configuration_assumptions` are only hard constraints when explicitly
prefixed `required:`, `essential:` or `must:`. Descriptive notes are reported
as differences and never become authorization or exclusion rules.

## Concurrent variant lineage (remediation)

`SpecStore.set_superseded_by_if_empty(tenant_id, parent_id, variant_id)` writes
the forward pointer only when it is still unset. SQLite serializes the
read-modify-write in one `BEGIN IMMEDIATE` transaction; PostgreSQL locks the
parent row with `SELECT ... FOR UPDATE`. Both update the indexed column and the
JSON document in the same transaction. Competing variants may all keep their
rows, but only one wins the pointer and a stale in-memory parent can never
overwrite a newer lineage update.

## Target-specific URL sanitization (remediation)

`sanitize_text()` keeps the reusable route shape but removes the
customer-specific part: URL userinfo (embedded credentials) is dropped, query
strings and fragments are removed entirely, numeric ids and UUIDs become
`<id>`/`<uuid>`, opaque token-like segments become `<opaque>`, and emails,
phone numbers and long identifiers are generalized. Static route words such as
`/users/` and `/reset-link` survive. Inline `token=`, `api_key:` and bearer
values are redacted as well. Sanitization still runs before the in-memory
action history is written, at persistence and again at recall.
