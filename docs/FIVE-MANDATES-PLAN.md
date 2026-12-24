# Plan: Make the Five Investigation Rules Mandatory

> **Status:** Proposed plan  
> **Date:** 2026-12-23  
> **Scope:** Behaviour contract, enforcement points, data changes, and exit criteria  
> **Out of scope:** New exploitation techniques, new scope rules, a new graph, or a new finding store

## 1. Objective

Make these five rules invariants of every Argus run:

1. No passive workers. Every specialist has a specific objective, owns its work, and returns a structured result.
2. No dead-end investigations. A failed technique creates a justified next approach or an explicit, evidenced block.
3. No disconnected intelligence. Every accepted discovery reaches the graph and causes a recorded planning decision.
4. No unverified victories. Only an independent, reproducible verification record can prove a finding or objective.
5. No artificial autonomy claims. One calculator derives the engagement result from recorded facts.

A prompt is not enforcement. Each rule must be checked by code at creation, acceptance, persistence, and reporting.

## 2. What Already Exists

Use these components. Do not replace them.

| Area | Existing component | Gap to close |
|---|---|---|
| Objectives | `supervision/objectives.py`: immutable goal, objective records, evidence checks, objective audit | General objectives can be verified with a non-empty verification reference. They do not all resolve to authoritative proof. |
| Work ownership | Coordination claims and leases, delegation tasks, Blitz agent specs | There is no one contract for objective, owner, acceptance condition, and result schema. Coordination can default a missing objective to `"root"`. Delegation only requires a non-empty summary. |
| Replanning | Blitz replanning, commander tick and replan, delegation refiner | Replanning is not guaranteed after every failure. Commander tick reprioritises targets but does not always create an alternative. Blitz replan state is phase-local. |
| Intelligence | Graph repository, graph outbox, exploration planner, incremental intelligence | Discovery-to-graph ingestion is not a required acceptance step on every path. Planner use is not recorded as a decision for each discovery. |
| Proof | `proof_status`, verification contracts, `verification_results`, provenance guards, report verification gate | The gate is strong, but objective verification can bypass it. Independence between producer and verifier work items is not required. |
| Outcome | `assessment_outcome.py`, object audit, `finalize_engagement`, commander status, closeout | Separate components calculate completion. A phase run can look complete while the stated objective is unproven. |

## 3. Core Model

Add one shared contract service under `argus-workers/supervision/`. It defines and validates the records below. Existing stores remain the source of truth. The service does not own another ledger.

```
goal -> required outcomes -> objectives -> work items -> attempts
                                           -> structured results
                                           -> discoveries -> graph -> planning decision
                                           -> independent verification -> proof
                                           -> engagement outcome
```

### 3.1 Goal and required outcomes

Every engagement goal must declare at least one required outcome. Each outcome has:

- `id` and a specific description.
- `acceptance_mode`: `coverage` or `proof`.
- `required`: true or false. Only required outcomes affect completion.
- Links to the objectives that satisfy it.

`coverage` means the required test ran with accepted evidence. A clean negative can settle it.  
`proof` means an independent verification record must reproduce the claimed result. A clean negative does not settle a proof outcome.

Do not create a placeholder outcome such as "verified evidence for the objective". The operator or goal parser must name the result that counts as done.

### 3.2 Work item contract

Every dispatched unit of work has:

- `work_item_id`, `engagement_id`, and a real `objective_id`.
- `owner_agent_id` or an active unclaimed state.
- `role` and required capabilities.
- `targets` inside authorized scope.
- `acceptance_conditions` and the required output schema version.
- `budget`, dependencies, and a claim or lease expiry.
- The hypothesis or question this work item tests.

A work item with no objective, no owner after claim, no acceptance condition, or an unknown schema cannot be dispatched or accepted.

A specialist request includes the objective, constraints, acceptance conditions, relevant facts, and allowed tools. The request does not grant write access to objective, graph, finding, or outcome state.

### 3.3 Structured result

Every specialist returns the same base shape. Existing result types can adapt to it.

- Identity: `engagement_id`, `objective_id`, `work_item_id`, `owner_agent_id`.
- Execution status: `completed`, `failed`, or `blocked`.
- Conclusion: `finding`, `no_finding`, `inconclusive`, or `none`.
- Summary and at least one executed action with an evidence reference, or a valid blocker.
- Findings as candidates only.
- Evidence references.
- Discoveries to ingest.
- Attempt records: technique fingerprint, expected signal, observed result, failure class.
- Blocked reason and unblock condition, when blocked.
- Proposed next actions, when incomplete.

A report with no action, no evidence, and no valid blocker is rejected. It is not a completed negative.  
A specialist cannot set `verified`, `confirmed`, or the engagement outcome.

### 3.4 Attempt record

Each attempt records:

- Objective and work item.
- Technique fingerprint: tool, target, input class or hash, and auth context.
- Hypothesis tested and the expected observable result.
- Actual result and failure class.
- Evidence references.
- The next work item created from this result, or the blocker record.

This record is written for a durable attempt ledger. It can be a small table tied to the objective and work item. It is not a second finding or graph store.

### 3.5 Blocker record

A blocker is allowed only when work cannot continue without a change outside the current run. Examples:

- Scope or authorization denial.
- Missing credentials or operator input.
- Target unavailable after recorded retries.
- Required capability absent after a justified search for alternatives.
- Required approaches exhausted after distinct attempts.

A blocker includes a code, observed evidence, and the action that would unblock the objective.  
A tool error, timeout, model failure, or spent budget is not a blocker. It keeps the objective open or makes the engagement partial.

## 4. Mandatory Rules and Hard Gates

| Rule | Invariant | Hard gate | Failure behaviour |
|---|---|---|---|
| 1. No passive workers | Every work item has a real objective, an owner, acceptance conditions, and a schema-valid result with action evidence or a valid blocker. | Work creation, claim, specialist dispatch, submission acceptance, and persistence. | Reject the request. Do not create `"root"`. Do not accept an empty result. |
| 2. No dead-end investigations | Every failed, rejected, or inconclusive attempt creates a replan request. The objective stays open until a distinct approach is accepted or a valid blocker is recorded. | Result acceptance, objective state transitions, commander tick, Blitz replan, delegation failure hook. | Keep the objective non-terminal. Reject the same technique fingerprint. Queue an alternative or mark valid block. |
| 3. No disconnected intelligence | Every accepted discovery is stored in the existing graph with lineage. Each new or changed graph item produces a recorded planning decision. | Submission acceptance, graph ingestion, planner turn. | Keep the submission pending and retry. Reject acceptance if ingestion failed. Record `no change` with a reason when the planner changes nothing. |
| 4. No unverified victories | A proof claim resolves to a current authoritative verification record from a separate verifier execution, with contract identity, captured evidence, and the contract's control. | Finding persistence, promotion, objective verification, graph goal conclusion, report render, outcome calculation. | Keep the item candidate, inconclusive, blocked, or unsupported. Never promote it to verified. |
| 5. No artificial autonomy claims | One calculator derives `verified`, `completed`, `partially_completed`, or `blocked` from recorded facts. | Outcome persistence, CLI, TUI, API, reports, goal completion, closeout. | Ignore caller-supplied final labels. Recompute from the ledger. |

## 5. Outcome Vocabulary

Keep execution state separate from engagement outcome. Execution state says whether the run is running, finished, failed, or interrupted. Engagement outcome says what the evidence supports.

| Outcome | Exact meaning | Required facts |
|---|---|---|
| `verified` | Every required outcome is settled. Every proof outcome has current, valid, independent proof. No required work is open. | All objectives closed; all proof gates pass; no required blocker. |
| `completed` | Every required outcome is a coverage outcome and is settled with accepted evidence. This label makes no proof claim. | All required objectives closed at `satisfied`; no proof-required outcome exists; no required work open. |
| `partially_completed` | Some required outcomes are settled or some work landed, but at least one required outcome remains open. Viable work remains, or the run stopped because of budget, time, or a recoverable fault. | At least one unsettled required outcome; no condition for `blocked` or an execution failure. |
| `blocked` | At least one required outcome remains unsettled. No viable ready or running work remains. A valid external blocker prevents progress. | Valid blocker records; no ready work; no unsettled outcome with a viable next action. |
| `failed` | The run could not produce a valid result because a required dependency or persistence step failed. | Existing failure evidence. This is an execution outcome, not a completion claim. |
| `interrupted` | The run stopped before it could finish. | Existing interruption evidence. This is an execution outcome, not a completion claim. |

Rules:

- A goal with any required `proof` outcome can only finish as `verified`. It cannot finish as `completed`.
- A missing goal or missing required outcome produces `partially_completed` with reason `objective_contract_missing`. It never produces `completed` or `verified`.
- If some required work is blocked but other required work can still run, the result is `partially_completed`. The blocked outcomes stay visible.
- Budget, time, model failure, and tool crashes never produce `blocked`. They produce `partially_completed`, `failed`, or `interrupted`.
- Only settled required outcomes count. Optional work does not prevent a result.

## 6. Work Packages

### WP0. Shared contract, migration, and compatibility

1. Define versioned schemas for goals, required outcomes, work items, results, attempts, blockers, and proof references.
2. Add one additive migration for:
   - outcome acceptance mode and contract version;
   - required work item fields;
   - the attempt ledger;
   - producer and verifier work item provenance;
   - optional stored outcome snapshots.
3. Add one validator service used by all runtimes. Remove `objective_id="root"` and any other synthetic objective fallback.
4. Define adapters for old records. Mark them legacy and unverified. Do not infer proof from old status fields.

**Exit check:** Invalid work, result, attempt, blocker, and proof records are rejected by unit tests at the persistence boundary.

### WP1. Mandate 1: Assign, own, and accept work

1. Apply the work contract at every dispatch surface:
   - `coordination/api.py` and `coordination/worker_loop.py`;
   - `agent/delegation/generator.py`, `primary.py`, `worker.py`, and `reporter.py`;
   - `agent/blitz/planner.py`, `supervisor.py`, and `models.py`;
   - the free-form agent specialist dispatch path.
2. Require a canonical objective on creation. A child task can inherit its parent's objective, but only from a real parent objective.
3. Use existing claims and leases as ownership. Persist the owner on claim. On expiry, return the item to the queue or transfer it with a recorded reason.
4. Replace the separate result checks with the shared structured result validator. `TaskWorker` must reject a summary-only result when actions, evidence, and outcome fields are required.
5. Add a dispatch-path conformance test. A new direct specialist dispatch path must fail CI until it uses the contract.

**Exit check:** Tests show that every dispatch path rejects work without an objective, owner, schema, or action evidence. An empty specialist run cannot be accepted.

### WP2. Mandate 2: Replace dead ends with justified approaches

1. Add `needs_replan` as a non-terminal objective state. Failure of a work item moves its objective there unless another accepted work item already settles it.
2. Write an attempt record for every failed, timed-out, rejected, or inconclusive result. Use the shared failure classes.
3. Make every failure create one durable replan request keyed by objective. Do this in:
   - commander tick for failed tasks and rejected submissions;
   - Blitz after a stopped, failed, or rejected agent;
   - delegation after a failed subtask, even when the refiner fails;
   - the free-form path after an inconclusive result.
4. Make the planner produce one of two records:
   - an alternative work item that names the failed attempt, gives a different approach, and has a different technique fingerprint;
   - a valid blocker record.
5. Accept these approach changes: different hypothesis, tool, input or payload class, endpoint or parameter, or auth context. A retry with the same fingerprint is rejected.
6. Reuse Blitz's material-change check, tool selection, hypothesis store, and incremental intelligence ranking. Move the common rule into the contract service.
7. Change commander tick so it creates concrete alternative work. Reprioritising discovered targets is not a replan. A rejected verification must create either another verification approach or a test-and-replan item.
8. Apply the engagement attempt limit. When the limit is reached, keep the objective `partially_completed` unless a valid blocker record exists.

**Exit check:** An injected tool failure creates one distinct alternative, not a silent stop. The same technique cannot retry. A blocked outcome requires a valid precondition and no viable alternative. Budget exhaustion stays partial.

### WP3. Mandate 3: Connect discoveries to the graph and planner

1. Define a discovery record from accepted results:
   - source work item, objective, agent, and evidence;
   - discovery type: asset, service, endpoint, technology, auth mechanism, hypothesis, finding candidate, or negative result;
   - dedupe key and confidence or proof status.
2. Ingest discoveries through the existing graph write owner. Reuse graph nodes, edges, observations, and outbox events. Do not add another graph.
3. Add lineage from each graph node or edge to its source result and evidence. Preserve provenance on dedupe.
4. Make graph ingestion part of acceptance. A submission with uningested discoveries stays pending or fails retryably. It is not accepted.
5. Make the planner consume every new or changed graph item. Persist one decision for each:
   - create or update a work item;
   - add a dependency or chain edge;
   - change priority;
   - no change, with a specific reason such as duplicate, already covered, or outside scope.
6. Map common discoveries to planning effects:
   - new endpoint -> endpoint node and a coverage work item, unless covered;
   - auth signal -> auth objective or dependency;
   - confirmed finding -> chain edge and dependent hypothesis;
   - negative result -> attempt record and avoidance of the same technique;
   - historical intelligence -> unverified hypothesis only.
7. Keep scope authority unchanged. A discovery can propose work. It cannot authorize it.

**Exit check:** A discovery from an accepted result appears in the graph and changes the next plan. A graph ingest failure prevents acceptance. A no-change decision is visible and reasoned. Scope checks still block out-of-scope targets.

### WP4. Mandate 4: Require independent reproducible proof

1. Use one proof validator for finding persistence, promotion, objective verification, graph goal conclusion, report rendering, and outcome calculation. Reuse `spec/verification_authority.py` and `database/verification_provenance.py`.
2. Make verification a separate work item owned by a verifier role. Record the producer work item and verifier work item. Reject proof from the same execution, agent, or copied producer evidence.
3. Require each verification contract to define:
   - inputs, target, and auth or preconditions;
   - expected observable result;
   - required control and its expected result;
   - evidence capture;
   - replay steps and success criteria.
4. Store a verification receipt:
   - contract id and version;
   - verifier id and version;
   - producer and verifier work item ids;
   - target and auth context;
   - observed result, control result, evidence references, and artifact hashes;
   - timestamp and expiry;
   - replay steps.
5. Require the authoritative `verification_results` row to be supported, completed, real-interaction, and `reproduced`. Require a fresh record, readable artifacts with matching hashes, and a control when the contract requires one.
6. Give `blocked`, `inconclusive`, `unsupported`, and `not_reproduced` their existing meanings. None is a positive proof. Only a completed `not_reproduced` can support a clean coverage negative.
7. Change objective verification so `verification_refs` must resolve to valid authoritative records. Remove acceptance based on a non-empty reference list. For proof outcomes, require the specific `verification_result_id` that proves the published claim.
8. Keep unverified candidates in reports under their true labels. Do not drop them. Do not show stored `CONFIRMED` or `VERIFIED` text without a passing gate result.

**Exit check:** Producer self-claims, same-run verification, missing contracts, missing required controls, stale records, missing artifacts, and unordered reference lists all fail. A separate registered verifier with valid evidence passes. Unsupported issues remain unsupported.

### WP5. Mandate 5: Compute one truthful engagement outcome

1. Add a pure outcome calculator in `assessment_outcome.py`. It accepts recorded facts:
   - goal and required outcomes;
   - objective states and acceptance modes;
   - open, ready, running, accepted, and blocked work;
   - valid proof checks;
   - blocker records;
   - execution failure or interruption;
   - persistence and authorization results.
2. Apply the vocabulary in Section 5. Never accept a final outcome label from a worker, model, CLI caller, or report generator.
3. Store the calculated outcome with policy version, timestamp, input digest, and unresolved outcome ids. Recompute before publication. If facts changed, replace the displayed result.
4. Make all surfaces call the calculator:
   - `finalize_engagement`, `assessment_outcome`, and engagement closeout;
   - CLI and TUI status;
   - API responses and exported reports;
   - `CommanderService.investigation_status`;
   - the graph goal display.
5. Keep closeout status as teardown status. It may show the engagement outcome. It must not define it. Rename operational "complete" flags in the commander so they cannot read as goal completion.
6. Set exit codes so only `verified` and `completed` return success. Give `partially_completed` and `blocked` distinct non-zero codes. Keep existing distinct codes for failed, interrupted, authorization refusal, and persistence failure.
7. Treat active legacy engagements as having no contract. On resume, require an operator or parser to attach one before dispatch. Never backfill a proof claim.

**Exit check:** The full truth table passes. No path can store `verified` without proof or `completed` with an unsettled proof outcome. CLI, TUI, API, and report show the same label. A run with no goal is partial. Partial and blocked runs use non-zero exit codes.

### WP6. Integration proof and rollout

1. Build one controlled lab run with five required outcomes:
   - one independently proven finding;
   - one technique that fails and needs a different approach;
   - one discovery that changes the next work item;
   - one objective blocked by a real external precondition;
   - one objective that remains unfinished after its attempt limit.
2. Run this scenario through the coordination path and through the Blitz/delegation path. Assert the stored records: ownership, attempts, graph edges, planner decisions, verification receipts, blockers, and outcome.
3. Add negative tests at each gate and invariant tests that scan dispatch paths. Keep the existing proof, scope, and graph ownership tests.
4. Roll out for new engagements first. Require reconciliation before a legacy engagement resumes. Do not add a flag that disables the five rules.
5. Remove the old bypasses after the new path passes: synthetic `"root"` objectives, summary-only acceptance, reprioritise-only auto replan, non-resolving verification refs, and separate completion calculators.
6. Update the README and operator docs to use the new labels and explain how to clear a blocker.

## 7. Order and Milestones

| Milestone | Work packages | Why this order |
|---|---|---|
| M1. Contract and ownership | WP0, WP1 | Later rules need valid objectives, work items, owners, and structured results. |
| M2. Continuity and intelligence | WP2, WP3 | Failure attempts and discoveries now have durable records to drive the planner and graph. |
| M3. Proof and truthful outcome | WP4, WP5 | Proof becomes a prerequisite for objective and engagement conclusions. |
| M4. Controlled proof and rollout | WP6 | One lab run proves all five rules together before old paths are removed. |

Each milestone is complete only when its exit checks pass. Do not enable a later rule through a separate prompt or optional code path.

## 8. Non-Goals and Constraints

- Do not add a second graph, objective store, finding store, or planning loop.
- Do not change scope or authorization rules. Discoveries and historical intelligence cannot grant permission.
- Do not make unsupported finding classes verified. They stay unsupported, and any goal that requires proof for them stays incomplete.
- Do not use prompts or model self-report as evidence of compliance. Enforce the rules at state boundaries.
- Do not rewrite historical results as verified. Show them as legacy and unverified until a new proof exists.

## 9. Main Risks and Controls

| Risk | Control |
|---|---|
| Replan loops or repeated attempts | Distinct fingerprint, attempt limit, one replan request per failed attempt, and an explicit stop condition. |
| Graph noise or duplicate work | Dedupe keys, source lineage, and a recorded planner decision for every discovery. |
| Strict proof blocks useful work | Keep candidates visible, show exact missing proof, and provide an operator unblock action. Do not add a bypass. |
| Different runtimes drift | One contract validator, persistence-boundary checks, and a conformance test for every dispatch path. |
| Old records or reports break | Additive migration, adapters that keep legacy data read-only and unverified, and one shared outcome calculator. |
| Workers appear busy without progress | Liveness events do not count as progress. Only accepted results, graph decisions, and proofs count. |
