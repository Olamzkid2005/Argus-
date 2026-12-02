# Testing Guide

Argus splits its backend tests into **subsystem groups**. Each group selects a
subset of `argus-workers/tests/`, so a change to one subsystem does not require
running the entire suite.

The complete inventory lives in [test-inventory.md](test-inventory.md).

## Quick reference

| Group | Covers | Make target |
| --- | --- | --- |
| `orchestrator` | Orchestrator, workflow execution, phase management, scope handoff | `make test-orchestrator` |
| `agent` | ReAct agent, initialization, execution, state and reasoning | `make test-agent` |
| `swarm` | Swarm coordination, specialist agents, delegation, swarm wiring | `make test-swarm` |
| `workers` | Worker lifecycle, Celery tasks, dispatch, recovery and retries | `make test-workers` |
| `tools` | Security tool wrappers, execution, registry, verification | `make test-tools` |
| `mcp` | MCP server, bridge, RPC communication, tool protocol | `make test-mcp` |
| `database` | Repositories, persistence, migrations, transactions, PostgreSQL | `make test-database` |
| `intelligence` | Hypotheses, findings, attack graphs, evidence reasoning | `make test-intelligence` |
| `recon` | Asset discovery, crawling, endpoint discovery, recon pipelines | `make test-recon` |
| `scanning` | Scanner integrations, vulnerability detection, scan pipelines | `make test-scanning` |
| `security` | Authorization, scope validation, authentication, safety policies | `make test-security` |
| `reporting` | Report generation, export, compliance, snapshots | `make test-reporting` |
| `continuity` | Checkpoints, resume, engagement state, journal persistence | `make test-continuity` |
| `integration` | Cross-subsystem tests | `make test-integration` |
| `e2e` | Full application workflows, real process-boundary tests | `make test-e2e` |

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

Under the hood that is:

```bash
cd argus-workers && pytest tests/ -m orchestrator
```

so a group name can also be passed to pytest directly, alongside any other pytest
flags:

```bash
cd argus-workers
pytest tests/ -m orchestrator -x -q
pytest tests/ -m "scanning and not slow"
```

To see what a group would run without executing it:

```bash
cd argus-workers && pytest tests/ -m orchestrator --collect-only -q
```

### Development workflow

1. Change `orchestrator_pkg/orchestrator.py`.
2. Run `make test-orchestrator`.
3. If the change crosses a subsystem boundary, add the affected groups:
   `make test-orchestrator test-swarm`.
4. Before release or in CI, run `make test-python` (or `make test-all`).

### Verified counts

Measured with `pytest tests/ --collect-only -q` (7,421 tests in the full tree) and
`pytest tests/ -m <group> --collect-only -q`:

| Group | Tests | Group | Tests |
| --- | --- | --- | --- |
| `tools` | 1,613 | `database` | 693 |
| `intelligence` | 1,494 | `agent` | 677 |
| `scanning` | 932 | `reporting` | 399 |
| `orchestrator` | 858 | `continuity` | 299 |
| `security` | 822 | `mcp` | 277 |
| `workers` | 821 | `recon` | 251 |
| `integration` | 233 | `swarm` | 124 |
| `e2e` | 133 | | |

Every group is a strict subset, and their union is the full 7,421 tests, so no
test was dropped by the grouping.

## How grouping works

`argus-workers/tests/grouping.py` is the single source of truth. Each test
module is classified by:

1. an explicit entry in `EXPLICIT_GROUPS`, for files whose subject cannot be
   inferred from a path rule;
2. the path rules in `PATH_RULES` (stem and directories);
3. otherwise the module's imports, via `IMPORT_GROUPS`;
4. anything left over fails `tests/test_test_grouping.py`.

`argus-workers/tests/conftest.py` applies the markers at collection time, so
every test reports its groups (`pytest tests/ -m <group>`), and the full suite is
unchanged when no `-m` is given.

A test may belong to several groups. Cross-subsystem suites are listed under
`integration`/`e2e` and are not classified as isolated unit tests.

### Adding a new test

1. Add the test file under `argus-workers/tests/` (or a subdirectory).
2. Most files are classified automatically by their path or imports. Check with:

   ```bash
   cd argus-workers
   pytest tests/test_your_file.py -q --collect-only
   pytest tests/ -m orchestrator --collect-only -q   # or the expected group
   ```

3. If the file is reported as unclassified, add it to `EXPLICIT_GROUPS` in
   `tests/grouping.py` with the groups it exercises.
4. Run `tests/test_test_grouping.py` (it also runs inside every group).
5. Regenerate the inventory:

   ```bash
   python scripts/test_inventory.py --write-doc
   ```

### Assigning a test to several groups

Add a tuple to `EXPLICIT_GROUPS`:

```python
"test_engagement_budget.py": ("continuity", "orchestrator"),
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
cd argus-workers && pytest tests/ -m "orchestrator and not requires_db"
```

To include them, start the services first (`make e2e-up` for Docker targets,
or set `DATABASE_URL`/`REDIS_URL` in `.env`).

The generated tool-verification suite is deliberately outside the group markers'
fast path; run it explicitly:

```bash
make test-tool-verification
```

## Validation

`tests/test_test_grouping.py` runs inside every group and enforces:

- every test module on disk is classified;
- every group is a registered marker and is non-empty;
- no group selects the entire suite.

`scripts/test_inventory.py` prints the per-group module counts and exits
non-zero on any unclassified module. The committed inventory is
[test-inventory.md](test-inventory.md).

## CI

CI is unchanged. `.github/workflows/python-full-suite.yml` still runs the whole
`tests/` tree with `-m "not requires_db and not docker"`, and `make test-all`
remains available locally for a full regression run.
