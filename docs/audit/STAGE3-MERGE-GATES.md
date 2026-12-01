# Stage 3 merge gates

Binding constraints for the live continuity integration (Stages 3.0–3.4 and
Workflow F). Written from the independent engineering review of `ba414a3b` and
the Phase 0 acceptance review of `bb9cebdf`.

**Stage 3 is not accepted, and must not be merged, until every gate below is
satisfied with test evidence.** The journal is a recovery mechanism; it is not a
proof authority and not an authorization grant.

Phase 0 (already on `master`) corrected these nearby contracts and must stay
correct:

| Commit | Correction |
|---|---|
| `bd194cfb` | Goal conclusion uses the same proof predicate as the confidence engine |
| `9f4859fb` | Audit bundle reconciles findings by identity, content and proof |
| `49894d44` | Unknown execution outcomes render as unknown; budget cannot truncate mandatory rules |
| `bb9cebdf` | Audit documentation |

---

## Gate F3 — finding identity and proof integrity

The current reducer (`agent/continuity_memory.py`) uses
`(title, endpoint)` as identity and reads confirmation from the payload:

```python
key = (finding.get("title"), finding.get("endpoint"))
...
"confirmed": bool(event.payload.get("verified", False))
```

Two different vulnerabilities can share a title and endpoint (different
parameter, identity or authorization condition), so they merge and can share a
confirmation. And any event may assert `verified: true`.

Required:

- Identity is the canonical finding id. Title/endpoint may be carried, never
  used as the key.
- A finding record carries: `finding_id`, `type`, `endpoint`, `parameter`,
  `source_tool`, canonical verification status, proof status, verifier
  provenance, evidence references.
- **No journal payload field can confirm a finding.** Confirmation comes from
  the authoritative finding/verification records (or is left PENDING).
- Rejected and dismissed findings never appear as confirmed, and never conclude
  a goal.
- Do not promote from reconstructed memory alone; reconciliation against the
  durable finding records decides.

Regression test (must exist and fail before the fix):

```
two findings, same title and endpoint, different parameters
  -> two distinct entries
event carrying verified: true for an unverified finding
  -> status stays PENDING
a REJECTED finding with historical reproduction evidence
  -> not confirmed, no goal
```

## Gate F4 — execution identity and honest outcomes

Current reducer:

```python
"success": bool(event.payload.get("success", True))
```

| Input | Stored `success` | Honest meaning |
|---|---|---|
| `true` | `True` | success |
| `false` | `False` | failure |
| `null` | `False` | **unknown** |
| missing | `True` | **unknown** |

Required tri-state:

```python
raw_success = event.payload.get("success")
success_recorded = isinstance(raw_success, bool)
success = raw_success if success_recorded else None
```

`None` means unknown/inconclusive and must never render, compact or schedule as
a clean result. Compaction must treat it as inconclusive.

Action identity:

- `action_id` is **required** for `TOOL_STARTED`, `TOOL_COMPLETED` and
  `OBSERVATION_RECORDED`. Reject the event otherwise; do not fall back to
  `tool@sequence` (start and completion have different sequences and cannot
  pair).
- One stable `action_id` across: planner selection → dispatch → completion →
  observation → recovery after restart.
- Add `attempt_id` for retries: the action id names the logical operation, the
  attempt id names one execution of it.
- A driver acknowledgement is not an execution result. Only the actual result
  may write `TOOL_COMPLETED`.

## Gate 3.0/3.1 — the writer

One authoritative recorder; modules do not hand-build payloads. Events:
`AGENT_STARTED`, `CONTEXT_SUBMITTED`, `LLM_DECISION`, `TOOL_STARTED`,
`TOOL_COMPLETED`, `OBSERVATION_RECORDED`, `HYPOTHESIS_RECORDED`,
`BUDGET_RECORDED`, `AGENT_PAUSED`, `AGENT_RESUMED`.

- Writes are idempotent; secrets stay redacted at rest.
- Instrument both execution paths: Python `ReActAgent` and MCP
  (`handle_agent_init`, `handle_agent_next`, `handle_agent_observe`,
  `handle_call_tool`).
- The `action_id` returned by `agent_next` must reach the actual tool dispatch
  boundary.
- A journal write failure is an explicit continuity degradation, surfaced to
  the caller — never swallowed and then described as "fully recoverable".

## Gate 3.2 — reconstruction before resume

1. Resolve the authoritative engagement.
2. Load the latest snapshot; replay the journal tail past its cursor.
3. Report the high-water mark and covered sequence.
4. Identify incomplete actions and reconcile them against tool checkpoints,
   decision checkpoints and execution records — determine what happened, do not
   assume no result means no execution.
5. **Revalidate scope** against the engagement service. A scope reference in a
   snapshot is recovery data, never an authorization grant.
6. Restore a fresh session from reconstructed state before the next planning
   decision.

## Gate 3.4 — compaction

Use the existing `ContinuityCompactor` (versioned snapshot, full-journal and
snapshot-plus-tail equivalence, late-writer protection, idempotency,
authorization references, unfinished executions, verification state). The
journal stays append-only. The snapshot never replaces authoritative findings,
checkpoints or scope.

## Workflow F — the acceptance gate

Real worker process, real PostgreSQL, controlled authorized target.

| Crash window | Setup | Required after restart |
|---|---|---|
| 1 — before dispatch | decision recorded, tool never started | Argus knows the action was selected but not executed; it may execute it |
| 2 — after dispatch | `TOOL_STARTED`, no completion | the execution is reported unresolved and reconciled before any retry; it is never assumed complete or clean |
| 3 — after completion | tool completed, worker died before observation ack | the result is recovered from the journal and the tool is **not** executed again |

Also verify after recovery: findings, hypotheses, budget, action identities,
proof status, scope, and that completed actions are not repeated. Compare
reconstructed state against the independent durable records, not against itself.

## Definition of done

- F3 and F4 gates pass with the listed regressions.
- Real runtime events are persisted and reconstruction consumes them.
- Workflow F passes all three crash windows on PostgreSQL and on SQLite.
- D1–D9 and Phase 0 regressions stay green:
  `tests/test_goal_semantics.py`, `tests/test_verification_persistence.py`,
  `tests/test_autonomy_workflows_integration.py`,
  `Argus-Tui/.../test/argus/unit/engagement/{goal-conclusion,reconciliation}.test.ts`.
- No new memory framework, no parallel journal, no weakened scope or proof.
