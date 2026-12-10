# AEE — task-scoped execution (Argus Agent Execution Environment)

Added by the `feature/aee-task-scoped-execution` branch.

The AEE is the platform's structured, agent-facing execution layer. Instead of
a agent calling host shells or ad-hoc subprocess tools, the agent asks the AEE
to provision a task-scoped workspace, run a stored script through a restricted
subprocess backend, inspect the result as an artifact, collect the artifacts,
and finalize. Execution is engagement-keyed so an interaction always owns its
scripts, logs, and outputs, and a task can be killed if it runs away.

## What it covers

- **Contracts & lifecycle**: `argus-workers/aee/contracts.py` — request profiles,
  session states, execution status, persistence status, finalization manifests,
  transition checks, and the errors the layer surfaces.
- **Profiles & capability selection**: `argus-workers/aee/profiles.py` — a small
  set of deterministic profiles (`python-basic`, `http-testing`,
  `static-analysis`, `web-assessment`) and a selector that rejects requests
  that ask for container, kernel, syscall filtering, or filesystem isolation
  capabilities the host cannot provide.
- **Workspace**: `argus-workers/aee/workspace.py` — per-task workspace under a
  0700 parent, path-traversal and symlink checks, concurrent-safe provisioning,
  and teardown.
- **Execution backend**: `argus-workers/aee/backend.py` — a restricted
  subprocess backend (process group, allowlisted env, controlled cwd, argv-only
  spawn, timeout, capped output, CPU/AS/FSIZE/NOFILE rlimits) with explicit
  reported capabilities. It is **not** a sandbox; see the security section.
- **Artifact persistence**: `argus-workers/aee/persistence.py` — scripts run
  byte-for-byte under the engagement/task tree, execution output and logs
  redacted, replayed, quarantined when persistence fails, with TTL and
  execution counting. It extends the existing `ArtifactStorage`, never replaces it.
- **Manager**: `argus-workers/aee/manager.py` — `AEEManager` with
  `ExecutionBudget`, `ResourceAllocator`, target authorization, lifecycle,
  finalization, and reconciliation. Retrieved per-engagement via
  `get_aee_manager` / `set_aee_manager`.
- **ReAct agent integration**: `argus-workers/aee/agent_tools.py` — five tools
  plus metadata the agent can call; registered near the tool runner on
  engagement initialization, and never added to the planner's discovery list.
- **MCP API**: `argus-workers/aee/mcp_api.py` — `AEE_TOOL_NAMES`, the
  `call_tool` dispatch helper, and the first-class `aee_*` handlers registered
  on the transport when an AEE package is present.
- **Tests**: six modules under `argus-workers/tests/` plus shared
  `tests/aee_support.py`.

## How it fits into the existing test layout

The AEE is gated by the same subsystem grouping the backend already uses.

There is no separate AEE isolation test suite beyond the modules above, because
the AEE does not run container, kernel, or filesystem isolation on this host.
The concurrency, ownership, and tool-proxy pieces belong to their own
boundary tests (`concurrency`, `process_ownership`, `test_tool_runner`) and
are out of scope here. The AEE tests assert only what the AEE can actually
prove about itself: workflow integrity, persistence, quarantine, and the
rejection of requests that reach for unavailable isolation capabilities.

| Group | Why it's there |
| --- | --- |
| `workers` | Contracts, workspace, backend, persistence, and swarm primitives are execution worker infrastructure. |
| `agent` | Agent-facing tools, calling path, and integration with `ReActAgent`. |
| `mcp` | `call_tool` routing and first-class `aee_*` handlers. |
| `security` | Scope validation, isolation claims, quarantine, path/traversal checks. |
| `database` | Persistence via the existing `ArtifactStorage` tree and SQLite-backed stores where used. |

A single module can belong to several groups, so each AEE test is listed more
than once. The full mapping is in the [test inventory](test-inventory.md).
`tests/test_test_grouping.py` runs inside every group and enforces the
classification.

## Running the AEE tests

From `argus-workers/`:

```bash
# One group at a time (fast inner loop)
cd argus-workers
pytest tests/ -m group_workers       # setup, workspace, backend, persistence, swarm
pytest tests/ -m group_agent         # agent tools and integration
pytest tests/ -m group_mcp           # call_tool routing and handlers
pytest tests/ -m group_security      # scope, isolation, quarantine
pytest tests/ -m group_database      # persistence on disk / SQLite
```

A combined run is one pytest invocation, so a shared module runs exactly once:

```bash
make test-groups GROUPS="workers agent mcp security database"
```

Since every AEE module is already classified by `grouping.py`, the same tests
also run through the normal full-suite command — `make test-python`, or
`make test-all` for everything including TUI tests. The CI expression for the
backend is unchanged and still deselects DB/Redis/e2e/docker tests, so the AEE
tests participate in CI wherever the groups they belong to do.

To see what pytest would collect before running:

```bash
cd argus-workers && pytest tests/test_aee_*.py --collect-only -q
```

Each module has its own failing path covered:

| Module | What it exercises |
| --- | --- |
| `test_aee_contracts.py` | Transitions, request/profile/session/script/result/manifest/finalization models, capability and reachability checks, error constructors. |
| `test_aee_workspace.py` | Permissions, path traversal/symlink rejection, concurrent provisioning, teardown. |
| `test_aee_backend.py` | Capabilities report, spawn semantics, timeout, output cap, env and cwd control, rlimits, refused targets, and what environment isolation is unavailable. |
| `test_aee_persistence.py` | Layouts, hashes, redaction, retry, quarantine and expiry, `execution_count`, persistence-failure behavior. |
| `test_aee_agent_integration.py` | Tool registration on the ReAct agent, MCP `call_tool` dispatch into the right tool, and end-to-end request → execute → collect → finalize with persisted artifacts. |
| `test_aee_swarm.py` | Coordinated multi-role execution under the same budget and task ownership. |

## Security limitations (read before relying on the AEE)

The AEE is a **restricted subprocess**, not a sandbox. It reduces the attack
surface of a trusted script, it does not create an untrusted environment.

What the backend enforces, best effort:

- The child is placed in its own process group and session so the task can be
  terminated as a unit rather than leaking into the worker's process tree.
- Only a per-profile allowlist of environment variables is passed through.
- The working directory is controlled (provisioned workspace when available,
  a safe fallback otherwise), not arbitrary host paths.
- Commands are spawned through `argv`-only APIs (`subprocess.run` without
  `shell=True` in the trusted layer; the restricted backend likewise does not
  expose a shell to the script).
- Each run has a timeout and a bounded output cap; output past the cap is
  truncated with a marker rather than streamed unbounded.
- POSIX rlimits are applied for CPU time, address space, file size, and open
  file descriptors.

What the backend **cannot** enforce on this host, and explicitly reports as
unavailable:

- Filesystem isolation (chroot/jail/separate mount namespace) is not applied.
- A distinct, least-privileged OS user per task is not created.
- Network isolation beyond a namespace probe (`unshare -rn`) is not enforced;
  when the host cannot create a network namespace the capability report marks
  network isolation unavailable and rejects tasks that require it.
- A limit on the child's process tree is not enforced through rlimits because
  `RLIMIT_NPROC` is per-user, not per process tree, and breaks forking work that
  legitimately spawns subprocesses.

What the backend does enforce for network egress, when the host offers a
confinement mechanism (see `docs/architecture/phase-6-engagement-policy.md`):

- The child has no usable socket API. On macOS it runs under `sandbox-exec`
  with all network operations denied; on Linux a seccomp filter denies
  `socket(2)`, `io_uring_setup(2)` and the x32 bit. Every connection goes
  through a parent-side broker that re-authorizes the destination against the
  engagement scope and policy.
- The broker takes one DNS snapshot per attempt, validates every resolved
  address, pins the connection to an address from that snapshot, and journals
  the allow decision before dialing (and the observed peer afterwards).
- A live tunnel is revalidated on an interval and shut down when it is no
  longer authorized.

The caps are still real: an HTTPS tunnel is opaque to the broker (connection
level only), and the scheme is inferred from the port. The capability report
distinguishes an enforced boundary from static URL validation
(`target_only_network_enforced`), and strict egress (`ARGUS_STRICT_EGRESS=1`)
refuses a network-capable execution that has neither a boundary nor a durable
audit sink.
- A limit on the child's process tree is not enforced through rlimits because
  `RLIMIT_NPROC` is per-user, not per process tree, and breaks forking work that
  legitimately spawns subprocesses.

As a consequence: the AEE protects against runaway or noisy scripts and reduces
the surface of a known-good script, but it must not be presented to users as if
it provides full sandbox isolation. Tasks that require untrusted isolation they
cannot get are rejected rather than run in a weaker mode.

Other hardening:

- Scripts that reach the AEE are persisted byte-for-byte under the engagement/
  task tree and replayed; execution output and logs are redacted rather than
  dumped wholesale.
- When artifact persistence fails, the session is moved to `QUARANTINED` and
  finalization reports `ok is False`; a persistence failure never reports
  success to the caller.
- Quarantined sessions are read-only with a TTL.

## Relationship to other execution paths

The AEE is a new, structured execution layer. It is distinct from the existing
security tool wrappers in `argus-workers/tools/` (which run scanners and
verification tools, often as external binaries with their own scope) and from ad
hoc subprocess helpers. AEE tools are first-class capabilities: they are routed
through `call_tool` so consumers that already speak that protocol can use them,
and they are also registered directly on the MCP transport. They are not added to
the planner's tool list by design — they are agent-facing execution primitives,
not planner-discoverable commands.

## Docs and inventory

- Source of truth for test classification: `argus-workers/tests/grouping.py`.
- Test inventory: `docs/testing/test-inventory.md` (regenerate after adding or
  moving AEE tests with `python scripts/test_inventory.py --write-doc`).
- Group guide: `docs/testing/TESTING.md`.
