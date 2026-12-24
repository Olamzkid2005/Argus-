# Collaborative Recursive Agent Configuration

Argus enforces recursive delegation limits centrally for both Blitz mode and
free conversation mode. The limits are exposed through the existing `/config`
slash command (interactive overlay and `--cli` listing).

## Configuration keys

| Key | Default | Validation | Meaning |
|---|---:|---|---|
| `delegation.max_depth` | `3` | integer 0–10; negative values rejected | Maximum delegation depth below the root agent (root depth is 0). Level 3 agents cannot create children at the default. |
| `delegation.max_direct_children` | `5` | integer 1–50; 0/negative rejected | Maximum direct children each individual agent may create. Applies per agent, not globally. |

Environment overrides (highest precedence):

- `ARGUS_DELEGATION_MAX_DEPTH`
- `ARGUS_DELEGATION_MAX_DIRECT_CHILDREN`

Resolution order: environment → `$ARGUS_DELEGATION_CONFIG` → project
`argus.config.yaml` → user `~/.argus/config.yaml` → worker
`install/config/argus_config.yaml` → defaults. Limits are re-read per
delegation request, so a `/config` change takes effect immediately.

## Usage

In the TUI:

```
/config
/config delegation
```

Select `Max delegation depth` or `Max direct children`, choose a value with
Tab, and press Enter to save. `--cli` prints the effective values and their
source.

Lowering a limit never destroys existing sessions or hierarchy records. It only
prevents agents at or beyond the new limit from delegating further.

Configuration YAML example (`argus.config.yaml` or `~/.argus/config.yaml`):

```yaml
delegation:
  max_depth: 3
  max_direct_children: 5
```

## Runtime guarantees

- Every delegation goes through `agent.collaboration.authority.DelegationAuthority`.
- Depth and direct-child counts are computed from persisted rows inside one
  atomic transaction (SQLite `BEGIN IMMEDIATE` or PostgreSQL advisory lock);
  caller-supplied limits are ignored.
- Child scope and tool authorization can only narrow the parent's effective
  authorization.
- Children cannot escape the engagement boundary; cross-engagement messaging
  and discovery queries are refused.
- Shared discoveries persist in the collaboration store and are exposed through
  the existing `SwarmMemory` API (`publish_discovery`, `query_discoveries`,
  `update_discovery_status`, `discovery_conflicts`).
- Every agent has an individual context in the hierarchy store; messages are
  durable and only acknowledged explicitly.

## Tool authorization

Delegation grants are explicit and fail closed:

| Value | Meaning |
|---|---|
| `["*"]` | Unrestricted tools within the engagement boundary (free-conversation roots use this). |
| `[]` (empty list on a root/child record) | Deny-all: the agent may not call execution tools. |
| Empty requested list on a delegation | Inherit the parent's effective tool grant. |

The authority persists the resolved `effective_tools` on every child. A child
request may only name tools already covered by the parent's grant; an
additional tool is refused with `DelegationDenied(reason="tool_escape")`.
The effective grant is enforced at the actual execution boundaries:

- ReAct (`agent/react_agent.py`): direct tool dispatch is refused unless the
  tool is covered; collaboration meta-tools remain callable for coordination.
- Blitz (`agent/blitz/agent_runner.py`): candidate selection and execution
  intersect the persisted grant, so Blitz agents cannot widen authorization.
- MCP (`mcp_server.py`): collaboration lookups remain available, but tools
  that require an executor (`delegate_agent`, `delegate_agents_parallel`,
  `challenge_discovery`) are refused with `isError: true` because the MCP
  boundary has no child executor.

## Delegation and messaging behavior

- `delegate_agent` and `delegate_agents_parallel` are non-blocking by default:
  they return `status: "running"` plus the child `agent_id`; collect the result
  with `wait_for_agent` (or messages). Pass `wait: "true"` to keep synchronous
  behavior.
- If no executor is configured (MCP/TUI helper), runtime child execution is
  marked `failed` with `status: "unavailable"`; it is never reported as a
  successful delegation.
- Structured messages preserve message id, sender, recipient, engagement,
  timestamp, type, correlation id, payload and evidence refs. The inbox is
  unacknowledged-only until `acknowledge_agent_messages` is called.
- Discovery challenges require an independent verifier: the challenger cannot
  be the discovery origin. `challenge_discovery` creates a `Verification Agent`
  child, sends `CHALLENGE` and a tracked `VERIFICATION_REQUEST`, and runs the
  verifier when an executor exists (non-blocking by default). The verifier's
  `verified`/`disproved` outcome updates the discovery status, appends
  evidence, and sends `VERIFICATION_RESULT` to the requester. An origin agent
  cannot verify its own claim.
- Verification requests create a durable pending assignment in
  `collab_verification_assignments`. `record_verification_result` accepts a
  result only from the assigned verifier in the same engagement while the
  verifier is active, requires at least one non-empty evidence reference, and
  consumes the assignment (`pending` → `completed` with `consumed_at`) in the
  same transaction as the discovery update. An unassigned same-engagement
  verifier is refused with `verification_not_assigned` before the discovery
  changes, and a consumed assignment cannot be reused.

## Lifecycle and recovery

- `root_for_session` reuses an active root, or reopens the latest completed
  root for the same session, preserving hierarchy identity across runs.
- Worker liveness is persisted in `collab_agent_leases` (`owner_id`,
  `expires_at`, `updated_at`). `CollaborativeRuntime` acquires a lease before
  running a child and renews it with a heartbeat; the TTL is configurable with
  `ARGUS_COLLAB_LEASE_TTL_SECONDS` (default 30 seconds).
- Reconciliation marks active agents `failed` when they have no live persisted
  lease (preserving their rows, messages and discoveries), and leaves rows with
  a live lease untouched even when the reconciling process has no local handle
  for them. Completed and other terminal rows are untouched.
- Reconciliation is scoped: `root_agent_id` (or the roots of explicit
  `keep_agent_ids`) limits it to the selected hierarchy. Other active roots in
  the same engagement are protected. `root_for_session` reconciles only the
  selected root hierarchy.
- Recovery is bookkeeping only; interrupted execution contexts are not
  resumed. `resume_agent` explicitly reactivates a terminal agent with a
  recorded event when a session is reopened. Orphan and resume transitions are
  written to the collaboration event table.
- Blitz shared discoveries are refreshed into the planner context before each
  wave review and replan, so findings published during a wave influence the
  next decision.

## Persistence backends and journal wiring

- Default local store: `CollaborationStore` (SQLite; `ARGUS_COLLABORATION_DB`,
  else the local continuity DB path).
- PostgreSQL: `PostgresCollaborationStore` and
  `create_collaboration_store()` select PostgreSQL from `DATABASE_URL` when
  local mode is off. Base schema is migration
  `argus-workers/database/migrations/074_collaborative_agents.sql`. Forward
  migration `075_collaborative_agents_recovery.sql` repairs older TIMESTAMPTZ
  columns to ISO-8601 TEXT, makes optional lifecycle timestamps nullable, and
  adds `collab_agent_leases` and `collab_verification_assignments`; fresh 074
  installs already use TEXT. The store also ensures tables exist and uses a
  transaction-scoped advisory lock per engagement. Live tests are in
  `tests/test_collaboration_postgres.py` (marked `requires_db` and skipped
  without PostgreSQL/pgserver).
- `DelegationAuthority` wires the continuity journal by default
  (`get_continuity_journal()` when no journal is supplied). Significant
  collaboration events are appended as `observation_recorded` entries with an
  `action_id` and `payload.kind = "collaboration.<event>"`; all events also
  remain in the `collab_events` table.

## Native TUI collaboration tool

In `ARGUS_MODE=1`, the TUI registers `argus-collaboration` (in addition to
`argus-intelligence`). It calls
`argus-workers/tools/collaboration_tool.py` and maps each TUI session to one
collaboration agent keyed by its native session id (`tui:<session>` metadata),
with subagent sessions (detected via the session parent id) attached as
children of their parent session. Allowed actions: `publish_discovery`,
`query_discoveries`, `send_message`, `read_messages`, `acknowledge_messages`,
`hierarchy`, `children`, `update_progress`, `request_verification`,
`submit_verification_result`, `wait`, `cancel`. Execution actions
(`delegate_agent`, `delegate_agents_parallel`, `challenge_discovery`) are
refused because the TUI `task` tool owns subagent execution. All five security
roles allow the coordination surface; the free-form prompt advertises it.
Changes in the tool are coordination/planning data only and never widen scope
or permissions.

Native TUI task integration:

- The `task` tool updates the same collaboration agent record through
  `collaboration-lifecycle.ts` for creation (`register`), running, completion,
  failure and cancellation (the bridge also supports progress updates).
  Reopening a terminal task session resumes its existing record in `register`;
  a late `running` event never resurrects a cancelled record.
- Task creation and replacement enforce depth and direct-child limits
  atomically through `DelegationAuthority`. A denied creation removes its
  unused child session. A replacement checks admission before cancelling the
  old task; denial removes the unused replacement session and leaves the old
  task running.
- `wait` uses the native `BackgroundJob` wait when a native task exists. An
  active persisted collaboration row with no native job returns an explicit
  error instead of implying a wait. `cancel` updates the collaboration subtree
  and then cancels native background jobs, session run state and the prompt
  operation for the cancelled ids.

Example tool call (native JSON):

```json
{
  "action": "publish_discovery",
  "engagement_id": "ENG-123",
  "discovery_type": "endpoint",
  "summary": "GET /api/v2/orders exposes order ids",
  "evidence_refs": "ev-42"
}
```

## Test coverage

- `tests/test_collaboration_runtime.py`: hierarchy limits, messages,
  discoveries, isolation, recovery helpers.
- `tests/test_collaboration_integration.py`: Blitz planner context, free
  conversation runtime, MCP refusal semantics.
- `tests/test_collaboration_corrective.py`: three-generation tool escalation,
  ReAct wrapper result propagation, non-blocking delegation, scoped
  lease-based recovery, verification assignment/evidence/one-time consumption,
  challenge/verification workflow, journal wiring, PG backend selection, TUI
  hierarchy mapping and lifecycle bridge idempotency.
- `Argus-Tui/packages/opencode/test/tool/task-supervision.test.ts`: native TUI
  task lifecycle records (including failure and cancellation), atomic depth and
  child-limit enforcement for creation/replacement, and native
  `argus-collaboration` wait/cancel behavior.
- `tests/test_collaboration_postgres.py`: live PostgreSQL store workflow and
  concurrent child-limit race (skipped when no PostgreSQL is available).
- `Argus-Tui/packages/opencode/test/argus/unit/argus-collaboration.test.ts`:
  native tool action mapping, helper invocation and permission coverage.
