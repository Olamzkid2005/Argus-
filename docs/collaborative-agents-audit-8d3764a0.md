# Adversarial audit — `8d3764a0` collaborative recursive agents

Scope: commit `8d3764a0` on `feat/collaborative-recursive-agents`.
Method: source read plus executed probes against the real modules (not the test doubles).
Verdict: **do not merge.** The delegation authority is sound; the integration layer is not.

---

## Verdict on the five questions

| Question | Answer | Evidence |
|---|---|---|
| Can a grandchild initiate and complete a task without the root coordinating every step? | **Yes, execution is genuinely recursive.** But in free conversation the root never sees the result (finding 2). | `ReActAgent._child_executor_factory`, `runtime.run_child` |
| Can two agents exchange information while both are actively investigating? | **Partially.** `delegate_agents_parallel` runs children concurrently (3 × 1 s finished in 1.05 s), but a plain `delegate_agent` blocks the parent for the child's full runtime (2.01 s for a 2 s child). The parent cannot read or send while a child works. | executed probe, finding 4 |
| Can one agent challenge another's finding and trigger independent verification? | **No.** `CHALLENGE` / `VERIFICATION_REQUEST` / `VERIFICATION_RESULT` exist in the message enum and are deliverable, but no code path consumes them. Verification is still driven only by `PhaseSupervisor._verify_findings` over reports. | grep: types appear only in `models.py` and tests |
| Does Blitz replan based on discoveries arriving during an active wave? | **No, not through the planner.** `context` is built once before the wave loop; `context.findings` is refreshed after each wave, `context.notes` is not. A discovery published mid-phase is invisible to `review_wave` and `replan_wave`. | executed probe, finding 3 |
| Can interrupted parent/child hierarchies resume without losing relationships, messages or outstanding tasks? | **No.** `root_for_session` only reuses an *active* root; after a root completes, a resume creates a fresh hierarchy. Orphaned children stay `running` forever. No startup reconciliation exists. | executed probe, finding 5 |

---

## Findings

### 1. Tool authorization escalates across generations (security) — P0

`authority.delegate` computes `effective_tools = requested_tools or parent_tools` (line 358) but writes the **raw request** into the row:

```python
"tool_authorization": _as_list(tool_authorization),   # line 420 — not effective_tools
```

A child that requests no tools is stored with `[]`. `_tools_covered` then returns `True` when the parent's list is empty, so the next generation may request anything.

Executed:

```
root tool_authorization: ['httpx', 'nmap']
child (no tools requested) stored: []
grandchild requests ['sqlmap'] -> ALLOWED, stored ['sqlmap']
```

Scope is handled correctly (`effective_scope` is stored; a scope escape was refused). Only tools are affected. `docs/collaborative-agents.md` claims "Child scope and tool authorization can only narrow the parent's authorization" — that is false for tools.

Worse in free conversation: `ReActAgent._ensure_collaboration` creates the root with no `tool_authorization`, so the root is `[]` and every descendant is unrestricted by this layer.

Fix: store `effective_tools`, and make `_tools_covered` fail closed when the parent has no recorded authorization.

### 2. Free-conversation collaboration tools return `None` to the model — P0

`register_collaboration_tools` wraps each callable without returning its result:

```python
def _wrapped(*args, _func=func, timeout=None, **kwargs):
    _func(*args, **kwargs)          # no return
```

`ToolRegistry.dispatch` therefore produces `AgentResult(success=True, output="None")`. Executed:

```
success: True
output repr: 'None'
```

Every `delegate_agent`, `query_discoveries`, `read_agent_messages`, `collaboration_hierarchy` call in the ReAct loop is a black hole: the child runs, its findings land on the agent row, and the parent model is told the output was `None`. The integration test passes because it only asserts `registry.get_tool(name) is not None` and inspects `handle` state directly — it never checks what the model received.

Fix: `return _func(*args, **kwargs)`.

### 3. Blitz planner context is stale within a phase — P1

`context = self._context()` is called once (line 2228) before the wave loop. `_shared_discoveries_lines()` is evaluated inside `_context()`, so the notes snapshot is frozen at phase start. After wave 0 the loop refreshes `context.findings` (line 2455) but never `context.notes`.

Executed:

```
fresh _context() sees the discovery: True
the loop's ctx sees it:            False
```

So a discovery published by a depth-3 specialist during wave 0 does not reach `review_wave` or `replan_wave`. The integration test asserts `supervisor._shared_discoveries_lines()` (a fresh call) contains the discovery — which is true and proves nothing about the planner.

Fix: refresh `context.notes` alongside `context.findings` after each wave.

### 4. `delegate_agent` is synchronous; no concurrent collaboration — P1

`handle.delegate(..., wait=True)` → `run_child(wait=True)` → `_run()` executes on the caller's thread. Executed: a 2 s child blocked the parent for 2.01 s.

`delegate_agents_parallel` does run children concurrently, but then blocks collecting every result before returning. The parent still cannot act, read messages, or react to a partial result while children run. Two children can message each other during a parallel call; the parent cannot participate.

This is the "sequential coordination disguised as collaboration" risk. The durable messaging layer is real, but nothing in either execution mode reads messages mid-run — `read_agent_messages` is only reachable if the model chooses to call it, and in Blitz the agent loop is strictly sequential per agent.

### 5. Resume does not preserve the hierarchy — P1

Executed:

```
root completed -> root_for_session(...) -> new root created (different id, status running)
parent completed while child running -> child status remains 'running'
```

`root_for_session` filters on `status in {created, running, waiting}`. A completed phase therefore starts a brand-new root; prior relationships, messages and outstanding tasks are orphaned. A child left `running` by a crashed worker is never reconciled — no startup sweep marks stale active agents failed/cancelled.

The test `test_interrupted_worker_does_not_lose_accepted_messages` only checks that messages survive a store reopen, not that the hierarchy resumes.

### 6. MCP delegation reports success but runs nothing — P1

`mcp_server.call_tool` builds a fresh `CollaborativeRuntime()` with no executor factory and dispatches `delegate_agent`. Executed:

```
isError: False
content: {"status": "created", "summary": "agent created without an executor", ...}
child row status: created
```

The tool returns success, the child is persisted, and nothing ever executes it. A caller cannot distinguish this from a completed delegation.

### 7. Continuity integration is dead code — P1 (matches the flagged gap)

`DelegationAuthority.__init__` accepts `journal`, and `_record_event` writes to it when present. No production caller passes one: `runtime.py:31` and `supervisor.py:584` both construct `DelegationAuthority(store=store)`. `self.journal is None` on every real path, so `_record_event` always returns after the store write. Collaboration events never reach the continuity journal.

### 8. PostgreSQL backend absent — P1 (matches the flagged gap)

`store.py` imports `sqlite3` directly; `TABLES_SQL` is SQLite DDL. `database/migrations/074_collaborative_agents.sql` exists with `TIMESTAMPTZ` for Postgres, but no Postgres implementation of `CollaborationStore` exists. The store is SQLite-only.

### 9. TUI collaboration tools absent — P1 (matches the flagged gap)

`Argus-Tui/packages` contains no reference to `send_agent_message`, `publish_discovery`, `query_discoveries` or `collaboration_hierarchy`. Only `task.ts` gained depth/children enforcement. Free-conversation TUI users get task delegation limits but none of the communication surface.

### 10. Minor

- `delegate_agents_parallel` hardcodes `parsed[:5]`, ignoring `max_direct_children`.
- `count_children` counts terminal children too, so `max_direct_children` is a lifetime cap per parent, not a concurrent one. Consistent with the docs wording ("may create") but worth stating explicitly.
- `_wrapped` accepts `timeout` and discards it; collaboration tools have no timeout path.

---

## What is genuinely solid

- Depth and direct-child limits are computed from persisted rows inside one `BEGIN IMMEDIATE` transaction; caller-supplied limits are ignored. Concurrency test passes.
- Scope narrowing is enforced correctly and stored correctly.
- Message durability, cross-engagement refusal, invalid-type refusal, 500-message flood cap.
- Discovery dedupe by content hash, conflict detection by fingerprint, provenance preservation.
- Config re-read per request, validation with sane ceilings, `/config` wiring.
- Recursive execution itself works: a depth-3 child runs its own loop and can publish discoveries.

## Recommended order

1. Fix finding 1 (store `effective_tools`, fail closed).
2. Fix finding 2 (`return` in the wrapper) — without it, free-conversation collaboration is unusable.
3. Fix finding 3 (refresh `context.notes` per wave).
4. Add resume reconciliation (finding 5) and wire the journal (finding 7).
5. Then the three flagged P1s: Postgres store, TUI tools, MCP executor.
6. Add tests that assert on tool *output* and on planner *context*, not on fresh helper calls.
