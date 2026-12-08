# Testing Guide

Argus splits its backend tests into **subsystem groups**. Each group selects a
subset of `argus-workers/tests/`, so a change to one subsystem does not require
running the entire suite.

The complete inventory lives in [test-inventory.md](test-inventory.md).

## Quick reference

| Group | Covers | Make target | pytest marker |
| --- | --- | --- | --- |
| `orchestrator` | Orchestrator, workflow execution, phase management, scope handoff | `make test-orchestrator` | `group_orchestrator` |
| `agent` | ReAct agent, initialization, execution, state and reasoning | `make test-agent` | `group_agent` |
| `swarm` | Swarm coordination, specialist agents, delegation, swarm wiring | `make test-swarm` | `group_swarm` |
| `workers` | Worker lifecycle, Celery tasks, dispatch, recovery and retries | `make test-workers` | `group_workers` |
| `tools` | Security tool wrappers, execution, registry, verification | `make test-tools` | `group_tools` |
| `mcp` | MCP server, bridge, RPC communication, tool protocol | `make test-mcp` | `group_mcp` |
| `database` | Repositories, persistence, migrations, transactions, PostgreSQL | `make test-database` | `group_database` |
| `intelligence` | Hypotheses, findings, attack graphs, evidence reasoning | `make test-intelligence` | `group_intelligence` |
| `recon` | Asset discovery, crawling, endpoint discovery, recon pipelines | `make test-recon` | `group_recon` |
| `scanning` | Scanner integrations, vulnerability detection, scan pipelines | `make test-scanning` | `group_scanning` |
| `security` | Authorization, scope validation, authentication, safety policies | `make test-security` | `group_security` |
| `reporting` | Report generation, export, compliance, snapshots | `make test-reporting` | `group_reporting` |
| `continuity` | Checkpoints, resume, engagement state, journal persistence | `make test-continuity` | `group_continuity` |
| `integration` | Cross-subsystem tests | `make test-integration` | `group_integration` |
| `e2e` | Full application workflows, real process-boundary tests | `make test-e2e` | `group_e2e` |
| `aee` | Task-scoped execution (`AEE.md`) | `make test-groups GROUPS="workers agent mcp security database"` | `group_workers`, `group_agent`, `group_mcp`, `group_security`, `group_database` |

**The `group_` prefix is required.** `integration` and `e2e` are pre-existing
markers with their own meaning, and CI selects on them
(`pytest tests/ -m "... and not e2e"`). Subsystem markers therefore live in
their own namespace: `pytest -m group_orchestrator`, never
`pytest -m orchestrator`. A bare group name is rejected with a usage error,
because pytest treats an unknown marker name as "match everything" and would
silently run the whole suite.

Umbrella commands:

| Command | Runs |
| --- | --- |
| `make test` | Fast inner loop: V5 TUI tests + backend unit tests (no tool-verification suite) |
| `make test-python` | Full Python backend suite, all tests |
| `make test-v5` | TypeScript CLI (TUI) tests |
| `make test-all` | Every suite — comprehensive regression command |
| `make test-groups GROUPS="a b"` | Several backend groups in one pytest invocation |

## Running a group

```bash
make test-orchestrator
```

Combining groups runs one pytest invocation, so a test that belongs to two
groups still runs exactly once:

```bash
make test-orchestrator test-swarm
```

Each group target depends on a single `test-groups-run` target; make builds a
prerequisite at most once per invocation, and computes the union from the goals
on the command line. There is no lock file or other state on disk, so two
consecutive runs always both run.

Under the hood that is:

```bash
cd argus-workers && pytest tests/ -m group_orchestrator
```

so a group name can also be passed to pytest directly, alongside any other
pytest flags:

```bash
cd argus-workers
pytest tests/ -m group_orchestrator -x -q
pytest tests/ -m "group_scanning and not slow"
```

To see what a group would run without executing it:

```bash
cd argus-workers && pytest tests/ -m group_orchestrator --collect-only -q
```

### Development workflow

1. Change `orchestrator_pkg/orchestrator.py`.
2. Run `make test-orchestrator`.
3. If the change crosses a subsystem boundary, add the affected groups:
   `make test-orchestrator test-swarm`.
4. Before release or in CI, run `make test-python` (or `make test-all`).

### Group sizes

Module counts per group are stable and live in
[test-inventory.md](test-inventory.md); the test count is not, because tests
marked `requires_db`/`requires_redis` and DB-gated modules skip themselves when
the service is unavailable. Ask pytest for the current numbers:

```bash
cd argus-workers
pytest tests/ --collect-only -q | tail -1                    # whole tree
pytest tests/ -m group_orchestrator --collect-only -q | tail -1
```

Every group is a strict subset of the tree, and the union of all fifteen
groups is the whole tree — `tests/test_test_grouping.py` enforces both — so no
test is dropped by the grouping.

## How grouping works

`argus-workers/tests/grouping.py` is the single source of truth. Each test
module is classified by:

1. an explicit entry in `EXPLICIT_GROUPS`, keyed by the path relative to
   `tests/`, for files whose subject cannot be inferred from a path rule;
2. the path rules in `PATH_RULES` (stem and directories);
3. otherwise the module's imports, via `IMPORT_GROUPS`;
4. anything left over fails `tests/test_test_grouping.py`.

`argus-workers/tests/conftest.py` applies the `group_<name>` markers at
collection time, so every test reports its groups, and the full suite is
unchanged when no `-m` is given.

A test may belong to several groups. Cross-subsystem suites are listed under
`integration`/`e2e` and are not classified as isolated unit tests.

Import-based classification is the least precise rule, so the inventory lists
those modules separately under "Classified from imports". If one of them lands
in a group that does not look right, pin it with an explicit entry.

### Adding a new test

1. Add the test file under `argus-workers/tests/` (or a subdirectory).
2. Most files are classified automatically by their path or imports. Check with:

   ```bash
   cd argus-workers
   pytest tests/test_your_file.py -q --collect-only
   pytest tests/ -m group_orchestrator --collect-only -q   # or the expected group
   ```

3. If the file is reported as unclassified, add it to `EXPLICIT_GROUPS` in
   `tests/grouping.py` with the groups it exercises.
4. Run `tests/test_test_grouping.py` (it also runs inside every group).
5. Regenerate the inventory and confirm it is current:

   ```bash
   python scripts/test_inventory.py --write-doc
   python scripts/test_inventory.py --check
   ```

### Assigning a test to several groups

Add a tuple to `EXPLICIT_GROUPS`, keyed by the path relative to `tests/`:

```python
"test_engagement_budget.py": ("continuity", "orchestrator"),
"test_adaptive_planner/test_orchestrator_integration.py": ("integration",),
```

or widen an existing `PATH_RULES` entry when the whole family of files belongs
to another group. Do not delete or narrow an existing rule to make a file fit —
that silently drops tests from a group.

## Tests that need PostgreSQL, Redis or Docker

The grouping markers are orthogonal to the dependency markers, which are
unchanged:

| Marker | Meaning |
| --- | --- |
| `requires_db` | Needs a reachable PostgreSQL (`DATABASE_URL` / `ARGUS_TEST_DATABASE_URL`) |
| `requires_redis` | Needs a reachable Redis (`REDIS_URL`) |
| `docker` | Needs a Docker daemon |
| `slow` | Long-running test |

Tests that need a service skip themselves when it is not available rather than
failing, so a group runs without extra setup. To run without service-dependent
tests:

```bash
cd argus-workers && pytest tests/ -m "group_orchestrator and not requires_db"
```

To include them, start the services first (`make e2e-up` for Docker targets,
or set `DATABASE_URL`/`REDIS_URL` in `.env`). The inventory labels a module as
needing a service when its markers say so — not when the source merely mentions
the word, so mocked tests are not mislabelled.

The generated tool-verification suite is deliberately outside the group markers'
fast path; run it explicitly:

```bash
make test-tool-verification
```

### The developer `.env` must not change a test's world

Importing `tasks` (via `celery_app`) calls `load_dotenv()`, which walks up from
the test file and can load the repository's `.env` into the test process. That
made a scope test's outcome depend on collection order: with
`ARGUS_ALLOW_UNSCOPED=1` in `.env`, whichever test module imported `tasks`
first silently turned every later scope test into an unscoped run.

`tests/conftest.py` now captures the scope environment
(`ARGUS_ALLOW_UNSCOPED`, `ARGUS_SCOPE_MODE`, `ARGUS_ALLOWED_TARGETS`) at conftest
import — before any test module is loaded — and an autouse fixture restores that
baseline for every test. A test that wants an allowlist or an unscoped run still
sets it with `monkeypatch`; the fixture only removes values `load_dotenv()`
added behind the test's back. Verified by running the `security` group in a
worktree nested under a repository whose `.env` sets
`ARGUS_ALLOW_UNSCOPED=1`: 15 order-dependent failures before, 1280 passed after.

## Evidence-driven verification contracts (P6)

The verification surface has its own focused set. Reproduction tests start real
HTTP fixtures on loopback (never mocks of the engine), persistence tests need
real PostgreSQL:

```bash
cd argus-workers
pytest tests/test_verification_contracts_p6.py \
       tests/test_verification_contract_parity.py \
       tests/test_tool_finding_verifier.py \
       tests/test_reproduction_engine.py \
       tests/test_placeholder_verification.py \
       tests/test_finding_promoter.py \
       tests/test_verification_contract.py \
       tests/test_proof_status.py -q

# requires DATABASE_URL pointing at an explicit test database
pytest tests/test_verification_persistence_p6_pg.py tests/test_verification_persistence.py -q
```

The TypeScript half lives in `Argus-Tui/packages/opencode/test/argus/unit/browser/contracts.test.ts`
plus the dedicated `verifiers/{ssrf,lfi,secrets}.test.ts` behaviour suites, and is
included in `bun test test/argus/`. See
`docs/conformance/evidence-verification-contracts-conformance.md` for the
status of each contract and the remaining limitations.

## Validation

`tests/test_test_grouping.py` runs inside every group and enforces:

- every test module on disk is classified;
- every group is a registered marker and is non-empty;
- a group marker never reuses the pre-existing `integration`/`e2e` names;
- no group selects the entire suite.

`tests/test_test_tooling.py` covers the tooling itself: unknown/empty group
selection, argument parsing (including the `--` separator), marker-expression
composition, exit-code propagation, the absence of the old PID-lock state, and
inventory freshness.

`scripts/test_inventory.py` prints the per-group module counts and exits
non-zero on any unclassified module. `--check` additionally fails when the
committed document is stale, so run it in CI:

```bash
python scripts/test_inventory.py --check
```

The committed inventory is [test-inventory.md](test-inventory.md).

## CI

CI is unchanged: `.github/workflows/python-full-suite.yml` still runs the whole
`tests/` tree with `-m "not requires_db and not docker"`, and `make test-all`
remains available locally for a full regression run.

Group markers are namespaced precisely so that the existing
`lint.yml` selection keeps its original meaning:

```bash
pytest tests/ -m "not requires_db and not requires_redis and not e2e and not docker"
```

That expression deselects the same 74 tests before and after the grouping
change (`bed473b6` versus this branch, same environment); the only difference
is the 27 added tests. `tests/test_test_grouping.py` is not excluded from that
selection, so the registry guard runs in the main CI job.
