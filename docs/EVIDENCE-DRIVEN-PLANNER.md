# Evidence-driven graph planner

The default graph planner now reasons over accumulated engagement evidence and
proposes prioritized investigations. The deterministic `ExplorationPlanner`
remains the automatic fallback.

## Runtime path

```
engagement wake (outbox)
  -> tasks.graph_planner.run_planner_turn
    -> DispatcherGraph.planner_overview (bounded conversation context)
    -> orchestrator_pkg.planning.evidence_engine.EvidenceDrivenPlanningEngine
       (ContextBuilder -> configured LLMClient -> parser -> ProposalValidator)
    -> DispatcherGraph.apply_hypothesis_proposals
    -> DispatcherGraph.apply_intent_proposals
    -> existing worker claim / execution / evidence persistence
    -> graph_outbox wake -> next planning turn
```

The engine is proposal-only. The dispatcher remains the only writer.

## Configuration

`ARGUS_LLM_GRAPH_PLANNER` accepts `off`, `shadow`, `on`; the default is `on`.

- `on`: the LLM proposes. Provider/parse/validation failures fall back to the
  deterministic planner with a recorded failure class and reason.
- `shadow`: the deterministic planner stays authoritative and the LLM decision is
  recorded in `planner_shadow_records` without dispatching its work.
- `off`: deterministic planner only.

The model/provider/credentials resolve through the existing `LLMClient`
configuration (`config/llm_env.py`, worker run config, `LLM_MODEL`/`LLM_PROVIDER`
or the custom-model registry); no planner-specific provider configuration exists.

## Evidence, lineage and dependencies

- `IntentProposal` keeps its original fields and adds `expected_yield`,
  `hypothesis_id`, typed `evidence_refs`, and investigation/todo dependencies.
- `derived_from` edges link source facts to investigation intents; `yields`
  edges already link intents to resulting facts.
- `claim_intent_node` refuses to claim an intent whose dependency intents have
  not concluded or whose dependency todos are not done.
- Hypothesis creation/reassessment uses the existing `hypotheses` table
  (extended with fact evidence columns in migration 067).

## Fact-and-intent protocol

`ARGUS_FACT_INTENT_PROTOCOL=on` keeps the control-plane reason path as the single
intent writer. The reason job includes the full bounded overview and the shared
`EvidenceDrivenPlanningEngine.reason_payload` adapter produces the existing
strict reason contract (extended with targets, priority, expected yield,
hypotheses, dependencies and evidence references). Both paths share duplicate
suppression and lineage edges.

## Review-fix policies

- A valid no-op is explicit in the reason contract
  (`data.no_new_work = true` with `rationale`). Both intent-creation paths apply
  the same goal-specific progress guard: a no-op is rejected while any unmet goal
  lacks relevant active or scheduled work.
- The hard floor evaluates each outstanding goal. Work explicitly linked to
  another goal never covers it; unlinked work (intents as well as scheduled
  todos) must either overlap the goal's vocabulary or be explicit
  engagement-level prerequisite work.
- A reason decision that creates no intents — including a hypothesis-only
  reassessment — must satisfy the same goal-specific progress guard before any
  hypothesis is persisted.
- A cancelled prerequisite does not satisfy dependency ordering: dependent work
  stays unclaimable until the prerequisite concludes or the planner re-plans it.
- Model-assessed hypothesis status (`CONFIRMED`/`REJECTED`) is stored in
  `planner_meta.model_assessed_status`; it never overwrites verifier-backed
  `hypotheses.status`.
- When the fact-intent protocol owns intent creation, the deferred graph planning
  turn does not call the model again; the authoritative reason path invokes the
  shared engine once.
- When exactly one goal is outstanding, proposals that omit a goal link are
  attributed to that goal; with several goals attribution is never guessed.
- Trace evidence references carry actual `graph_traces.id` values.

## Operational visibility

`tasks.graph_planner.planner_status(engagement_id)` and `planner_turns` report the
actual outcome: `llm_planner_active`, `llm_planner_unavailable`,
`deterministic_fallback_active`, `proposal_rejected`, `planner_shadow`,
`planner_disabled`, `planning_turn_failed`. Each turn records provider, model,
latency, token usage, fallback reason and failure class.

## Verification

- `tests/test_evidence_driven_planner.py` — engine, validation, fallback, flags,
  shadow, hypotheses, lineage, dependency gating, governance.
- `tests/test_evidence_planner_lifecycle.py` — restart persistence, protocol
  integration, and model -> intent -> worker -> evidence -> replanning lifecycle.
- `tests/test_evidence_planner_benchmark.py` + `scripts/benchmark_evidence_planner.py`
  — frozen-snapshot deterministic vs LLM comparison.
- `tests/test_evidence_planner_live_provider.py` — end-to-end run through the
  real configured `LLMClient` against a local OpenAI-compatible HTTP provider
  (no scripted engine or mocked client).
