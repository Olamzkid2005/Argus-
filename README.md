# Argus

```
    █████╗ ██████╗  ██████╗ ██╗   ██╗███████╗
   ██╔══██╗██╔══██╗██╔════╝ ██║   ██║██╔════╝
   ███████║██████╔╝██║  ███╗██║   ██║███████╗
   ██╔══██║██╔══██╗██║   ██║██║   ██║╚════██║
   ██║  ██║██║  ██║╚██████╔╝╚██████╔╝███████║
   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚══════╝
```

Autonomous Security Assessment Platform.

Terminal-first security agent for autonomous vulnerability discovery, reconnaissance, and AI-powered penetration testing. Built on OpenCode's TUI infrastructure with a custom security assessment engine.

## Quick Start

```bash
# Install dependencies
cd Argus-Tui && bun install

# Run the interactive TUI
bun dev

# Run health checks (via launcher script — recommended)
./start-argus.sh doctor

# Or run health checks directly (from the package directory)
cd Argus-Tui/packages/opencode && bun run src/argus/main.ts doctor

# Run an assessment
./start-argus.sh assess https://example.com

# Make the `argus` CLI available globally (optional)
cd Argus-Tui/packages/opencode && bun link
argus doctor           # now works anywhere
# Windows: bun link writes %USERPROFILE%\.bun\bin\argus.exe, so that directory
# must be on PATH (it also holds bun.exe) — open a new terminal afterwards.

# Run tests
make test-v5
```

## Usage

### CLI Mode

> **Note:** The `argus` CLI is available after running `bun link` from `Argus-Tui/packages/opencode`.
> Alternatively, use `./start-argus.sh <command>` or `bun run src/argus/main.ts <command>` from the package directory.

| Command | Description |
|---------|-------------|
| `argus` | Launch interactive TUI |
| `argus doctor` | Health checks: runtime, Python, MCP worker, toolchain, LLM |
| `argus assess <target>` | Full autonomous security assessment |
| `argus report <id>` | Generate report from stored findings |
| `argus resume <id>` | Resume a paused engagement |
| `argus verify <finding-id>` | Re-run browser verification |
| `argus evidence <action>` | Browse and manage evidence |
| `argus encryption <action>` | Manage encryption at rest (init, status, on, off, export, import, decrypt) |
| `argus engagements` | List saved engagements (`--id`, `--status`, `--json`) |
| `argus findings [id]` | List findings, latest engagement by default (`--severity`, `--status`, `--json`) |
| `argus workflows` | List loaded workflow definitions (`--json`) |
| `argus tools` | List registered MCP tools and capabilities |
| `argus config` | Show configuration |
| `argus spec <action>` | Inspect the SPEC experience catalogue (`list`, `show <id>`, `stats`, `recall <objective>`; `--json`). Reads are tenant-scoped: pass `--engagement-id` unless exactly one tenant owns local records |

### TUI Slash Commands

Inside the interactive TUI (launched with `argus` or `bun dev`):

| Command | Description |
|---------|-------------|
| `/assess <target>` (alias `/scan`) | Run full assessment |
| `/recon <target>` | Run reconnaissance only |
| `/stop` | Request a cooperative stop of the running assessment |
| `/workspace` | Open the assessment workspace |
| `/doctor` (alias `/health`) | Run health checks |
| `/status` | Show system status |
| `/findings` | Browse findings from the current or most recent engagement |
| `/engagements` | List saved engagements |
| `/open <id>` | Open an engagement (`ENG-…`) or a finding (`FIND-…`) |
| `/verify <finding-id>` | Re-run browser verification |
| `/evidence` | Browse captured evidence |
| `/report [id]` | Generate report |
| `/tools` | Show registered MCP tools |
| `/workflows` | Show workflow definitions |
| `/config` | Edit configuration in place (`/config <query>` filters, `/config --cli` prints) |
| `/spec [list\|stats]` | Inspect the SPEC experience catalogue (read-only; delegates to the Python SPEC CLI) |
| `/encryption` (alias `/encrypt`) | Show or change encryption at rest |
| `/help` (alias `/?`) | Show all commands |

Natural language also works — type `"assess https://example.com"` or `"find vulnerabilities in example.com"`.

## Live testing

Official live engagement runs against `www.vulnbank.org`, with screenshots and
backend evidence. Facts only — no credentials are recorded.

- [live-testing/](live-testing/README.md) — run index
  - **Run 1 (failed):** TUI fatal `TextNodeRenderable` crash at phase 5/18. This is the **first persisted run**: engagement `ENG-mx6pa12j-29` kept a 108-finding report, with **0 verified findings and 0 evidence artifacts**.
  - **Run 2 (complete):** two parallel BOLA subagents plus upload/takeover — cross-account BOLA on balances, transactions and virtual cards, a merchant payment BOLA exposing card data, missing-auth bypass, exposed `.env`, `/debug/users`, SSRF to cloud metadata and an open Werkzeug console. No engagement, findings or evidence were stored; deface goal not reached.
  - **Run 3 (privilege escalation):** direct tool-layer probes escalated to admin through BOPLA mass assignment and a leaked-PIN reset; no Argus engagement was created. Secrets masked as `[REDACTED]`.
  - **Run 4 (partial):** first LLM-planned `argus assess` run (`ENG-mxrnkzkb-2i`); 24 findings persisted, 0 verified, 0 evidence packages. Auto-provisioned credentials and authenticated `web_scanner` worked; fixes and remaining gaps are recorded.
  - **Verification capture (2026-12-18):** unauthenticated BOLA on VulnBank balance and transactions, plus a public `.env` exposing secrets. Redacted HTTP captures in `live-testing/verify-bola-apikey-20261218/`.
- [First proven run record](live-testing/FIRST-PROVEN-RUN.md) — what the artifact store actually proves, with hashes, and what is not proven. Start here before citing any live-testing number.
- [Run 2 report](live-testing/run-02-vulnbank-bola-subagents-2026-12-12.md) — full session notes and screenshots.
- [Run 3 report](live-testing/run-03-vulnbank-privilege-escalation-2026-12-16.md) — privilege-escalation chains and redacted evidence.
- [Run 4 report](live-testing/run-04-vulnbank-llm-cli-2026-12-17.md) — LLM CLI run outcome, fixes and gaps.
- [Verification capture](live-testing/verify-bola-apikey-20261218/notes.md) — BOLA and `.env` exposure notes with redacted captures.
- [docs/live-testing/](docs/live-testing/README.md) — session logs and recon artifacts.

## Architecture

```
argus                         # CLI + TUI entry point
  │
  ├── argus doctor            # Health checks
  ├── argus assess <target>   # Assessment mode
  └── (no args)               # Interactive TUI
        │
        ├── ArgusIntentClassifier
        │   ├── slash command? → route to handler
        │   └── natural language? → classify intent
        │
        ├── WorkflowRunner        # Assessment execution
        │   ├── Planner            # Capability-based workflow planning
        │   ├── WorkersBridge      # MCP client → Python workers
        │   ├── InProcessExecutor  # Phase execution engine
        │   └── ConfidenceEngine   # Finding confidence promotion
        │
        └── TUI Routes
            ├── Home (dashboard)
            ├── Scan (live progress)
            └── Findings (browser)

argus-workers/               # Python MCP server
  ├── mcp_server.py           # MCP stdio server (standard MCP methods + Argus bridge methods)
  ├── tools/definitions/      # 88 YAML tool definitions
  │   ├── nuclei.yaml         #  with capabilities,
  │   ├── sqlmap.yaml         #  signal_quality,
  │   ├── nmap.yaml           #  requires gates,
  │   └── ...                 #  priority, cost
  └── tool_definitions.py     # Authoritative Python registry (96 ToolDefinitions)
```

## Project Structure

```
├── Argus-Tui/
│   └── packages/opencode/
│       ├── src/
│       │   ├── argus/           # Argus security platform
│       │   │   ├── agent.ts          # Agent facade
│       │   │   ├── intent-classifier.ts  # NL intent detection
│       │   │   ├── workflow-runner.ts    # Assessment execution
│       │   │   ├── tui-commands.ts       # Slash command defs
│       │   │   ├── tui/                  # TUI routes
│       │   │   │   ├── routes/scan.tsx       # Scan dashboard
│       │   │   │   ├── routes/findings.tsx   # Findings viewer
│       │   │   │   └── navigator.ts          # Route navigation
│       │   │   ├── planner/            # Workflow planning
│       │   │   ├── bridge/             # MCP client
│       │   │   ├── commands/           # CLI commands
│       │   │   ├── engagement/         # State store
│       │   │   ├── evidence/           # Evidence capture
│       │   │   ├── reporting/          # Report generation
│       │   │   ├── browser/            # Playwright verification
│       │   │   └── workflows/          # YAML workflow defs
│       │   ├── cli/                # OpenCode runtime (internal)
│       │   └── index.ts            # OpenCode TUI entry (internal)
│       └── package.json
│
├── argus-workers/            # Python MCP server
│   ├── mcp_server.py              # Tool execution server (standard MCP + bridge adapter)
│   └── tools/definitions/         # 88 tool YAML definitions
│
├── start-argus.sh             # Interactive TUI/CLI launcher
├── stop-argus.sh              # Cleanup script
├── Makefile                   # Build/test targets
└── .github/workflows/lint.yml  # CI: typecheck, tests, lint
```

## Development

```bash
# TypeScript: the Argus CLI/TUI suites (4,543 declared test blocks across 601
# .test.ts / .test.tsx / .spec.ts files)
make test-v5

# Python: the worker and MCP server suite
# Expects the DATABASE_URL / REDIS_URL from .env; without them the tests that
# need PostgreSQL skip themselves rather than fail.
cd argus-workers && ./venv/bin/python -m pytest tests -q

# Type check
make typecheck-v5

# Run specific test file
cd Argus-Tui/packages/opencode
bun test test/argus/unit/commands/doctor.test.ts

# Lint Python workers
cd argus-workers && ruff check .
```

## Docker Networking

When running Argus in Docker, the `worker` container runs on a bridge network.
`localhost` inside the container refers to the container itself, not the host
machine. For macOS and Windows, Docker automatically resolves
`host.docker.internal` to the host. For Linux, the `docker-compose.yml`
includes:

```yaml
extra_hosts:
  - "host.docker.internal:host-gateway"
```

This requires Docker 20.10+. When testing against localhost targets, use
`host.docker.internal` as the hostname instead of `localhost`:

```bash
argus assess http://host.docker.internal:3000
```

For scenarios where host networking is preferred (e.g. testing services on
ephemeral ports), a compose override is provided:

```bash
docker compose -f docker-compose.yml -f docker-compose.override.yml up -d
```

This switches the worker to `network_mode: host`, giving it direct access to
the host network interface.

## Planner Loop (Graph Exploration)

The graph planner loop drains the graph outbox and turns coverage gaps into new
work. Celery Beat schedules it every 15 seconds
(`drain-planner-outbox` → `tasks.graph_planner.drain_planner_outbox`), so the
loop runs with the normal worker/beat deployment — you do not start it by hand.

It is controlled by two flags, both accepted as `off`, `shadow` or `on`:

| Variable | Default in a deployment | Meaning |
| --- | --- | --- |
| `ARGUS_ORCHESTRATION_V2` | `on` | Master switch. `off` is the one-switch rollback and stops the loop regardless of the other flag. |
| `ARGUS_GRAPH_EXPLORATION` | `on` | `on` runs the live loop, `shadow` records planning turns and proposals without writing graph facts or dispatching work, `off` idles the drain. |

The defaults come from the deployment configuration, not from the code:
`docker-compose.yml` (worker and `celery-beat`), `.env.example` and
`start-argus.sh` all set both flags to `on`. A process started without that
configuration falls back to `off`, which is why a bare library import or a test
can never mutate a live graph.

**Rolling it out on an existing deployment.** Set `ARGUS_GRAPH_EXPLORATION=shadow`
first: the drain consumes queued rows and records one planning turn per
engagement while writing no nodes, edges, anchors, intents or conclusions.
Compare those turns with the deterministic coverage scheduler, then switch to
`on`. Flipping back to `on` after a shadow run needs no data repair, and setting
`ARGUS_ORCHESTRATION_V2=off` stops the loop immediately without losing queued
work.

If the drain runs but does nothing, check the worker log: a disabled loop logs a
warning naming the resolved flag values and the variables to set. The resolved
modes are also available programmatically via
`orchestrator_pkg.planning.flags.mode_report()`.

**Goals are concluded by the verifier.** When the verification pipeline promotes
a finding to `CONFIRMED`, the save hook proves the goal that finding is
attributed to (`goal_node_id`/`proves_goal_ids` on the finding or its evidence)
through `prove_goal_from_findings`; the goal, its `proves` edge and the graph
finding node are written in one dispatcher transaction.

Attribution is created where the finding is produced: a claimed intent's package
reports the `goal_node_id` it was proposed for, and the worker stamps it on
everything it produces — `ToolContext.goal_node_id` / `FindingBuilder(goal_node_id=...)`
for scanner findings, and `python tools/run_agent_tool.py <tool> --target <url>
--goal-node-id <id> --intent-node-id <id>` (or the same keys in `--extra`) for
worker tool runs. A tool that sets its own attribution always wins. With several
open goals an unattributed finding proves none, so the stamp is what makes a
multi-goal engagement deterministic instead of guessed.

## Recovery, Budgets and Authorization

An engagement survives a restart with its identity, plan, history and
authorization intact, and a restart does not replay work or reopen a budget
that was already spent.

**Checkpointed replanning.** A replan is written to the engagement checkpoint —
plan, phase records, both replan counters and the effective limits —
synchronously, before any phase it inserted executes. A process that dies in
that window resumes with exactly the phases the plan held and with the cycles
already spent, rather than re-deriving them. Checkpoint persistence failures are
raised: a run whose checkpoint could not be written reports an error instead of
continuing as if it were resumable.

**Effective limits are frozen at run start.** The numeric limits that bound a run
are resolved once — engagement config, then `ARGUS_MAX_REPLANS` /
`ARGUS_LLM_MAX_REPLANS`, then the built-in defaults — and stored in the
checkpoint. A resume restores those values, so a later change to the environment
cannot widen the allowance of an engagement that has already run.

**Independent budgets.** Rule-driven replanning and LLM-driven replanning are
counted separately. Every inserted phase carries the provenance of the
invocation that produced it, so one replan that inserts several phases is
charged once, to the counter that paid for it, and neither counter can spend the
other's allowance.

**Replan recovery.** After a hard process termination in the middle of an
inserted phase, the next run restores the plan, re-executes the phase that never
finished, and keeps the consumed cycle recorded — the same contract for
rule-driven and LLM-driven replanning.

**Engagement budget ledger.** LLM usage accumulates in a ledger
(`argus-workers/runtime/engagement_budget.py`) that persists across runs for
database engagements and stays in memory for CLI-local engagements, whose ids
name the TypeScript SQLite store rather than a PostgreSQL row. Accounting
records usage without ever discarding the plan it accounts for.

**Authorization.** Scope is resolved through `tools/effective_scope`, which reads
the engagement's persisted `authorized_scope` together with the operator's
declared allowlist (`ARGUS_SCOPE_MODE=allowlist` with `ARGUS_ALLOWED_TARGETS`).
An authority that is unreadable or unavailable resolves to deny-all, and a
resolved denial is enforced as resolved: `ARGUS_ALLOW_UNSCOPED` cannot reopen it.
The resolved reference travels with the engagement and is restored and validated
when it resumes.

**Tool metrics.** Every tool execution records its duration and outcome. A
CLI-local engagement id is stored without a PostgreSQL association — the column
is nullable — so the metric is kept either way.

## Air-Gap / Offline Build

The `argus-workers/Dockerfile` supports air-gapped (offline) builds via the `AIRGAP` build argument.
When `AIRGAP=1`, all internet fetch steps are skipped — Go downloads, Go tool installs,
pip dependencies, and apt-get package installs.

### Standard Build

```bash
docker build -t argus .
```

### Air-Gap Build

1. Pre-populate the `argus-workers/vendor/` directory with the required tool binaries
   (these would normally be fetched during the standard build).
2. Build with the `AIRGAP` flag:

```bash
# Pre-populate vendor/ first, then build:
cp -r /path/to/pre-fetched/binaries argus-workers/vendor/
docker build --build-arg AIRGAP=1 -t argus-airgap argus-workers/
```

The `vendor/` directory is `COPY`ed into the image and its contents should include:
- Go tool binaries (nuclei, httpx, subfinder, katana, etc.) on `PATH`
- Python wheels for `requirements.txt` dependencies
- Any other pre-fetched security tool binaries

## Requirements

- **Bun** 1.x — TypeScript runtime
- **Python** 3.11+ — MCP worker
- **Security tools** — nuclei, nmap, nikto, httpx, subfinder, etc.
  (`./scripts/argus-setup.sh` installs them; on Windows the ones written as
  scripts — nikto, testssl, whatweb, wpscan, phpcs — come from
  `python scripts/windows/install-portable-tools.py`, which adds the Perl/bash/
  Ruby/PHP runtime and a launcher `.exe` per tool. sn1per runs with root and a
  PostgreSQL backend, i.e. from WSL or a Kali container.)
- **Playwright** — Browser verification (`npx playwright install chromium`)
- **Zword** (optional) — fast whole-binary decompilation, function discovery,
  cross-references and binary diffing for REA. Not required: without it REA
  keeps using angr/Ghidra/radare2/Qiling. See
  [docs/ZWORD_INTEGRATION.md](docs/ZWORD_INTEGRATION.md)
- **Twinjar** (optional) — authenticated browser traffic inspection, request
  replay and account comparison for authorised testing, exposed as an external
  MCP server (Node.js 22+). Not required: Argus works without it. See
  [docs/TWINJAR_INTEGRATION.md](docs/TWINJAR_INTEGRATION.md)
- **Radiochron** (optional) — local Wi-Fi diagnostics and BLE observation through
  a read-only external MCP server (Node.js 18+). Not an active wireless attack
  or WPA cracking tool. Not required: Argus works without it. See
  [docs/RADIOCHRON_INTEGRATION.md](docs/RADIOCHRON_INTEGRATION.md)
- **mcpAD** (optional) — read-only Active Directory / LDAP inventory and security
  audit through an external MCP server (uv/uvx, 81 read-only tools; optional group
  and account writes are server-opt-in only). Not required: Argus works without
  it. See [docs/ADVANCED_MCP_INTEGRATIONS.md](docs/ADVANCED_MCP_INTEGRATIONS.md#mcpad-active-directory--ldap).
- **Pentester MCP** (optional) — 312 wrappers across 217 security toolkits
  (nmap, ffuf, sqlmap, John the Ripper, Impacket, ...) through a local MCP server
  run from a pinned commit (uv/uvx). Host tool binaries must be installed
  separately. Allowed only for the attacker and vuln-scan roles. Not required:
  Argus works without it. See [docs/ADVANCED_MCP_INTEGRATIONS.md](docs/ADVANCED_MCP_INTEGRATIONS.md#pentester-mcp-217-toolkits-312-tools).
- **Docker** — Containerized deployment (optional, for docker-compose)
- **PostgreSQL** — Database for engagement/finding storage (docker-compose or local)
- **Redis** — Cache and Celery message broker (docker-compose or local)
- **pgvector** — Vector similarity search for AI analysis (PostgreSQL extension)

## License

MIT

## Encryption & Data Security

Argus supports **encryption at rest** for per-engagement data. When enabled (`argus encryption init`), engagement databases and evidence files are encrypted with AES-256-GCM before being written to disk. Only the root engagement index (`~/.argus/argus.db`) — a minimal directory of engagement IDs and statuses — remains plaintext.

### Evidence Integrity & Authentication

Every evidence package carries a `manifest.json` whose `package_hash` covers the manifest (including provenance) and all artifact hashes. By default that hash is plain SHA-256: it detects corruption and naive edits, but anyone with write access can recompute it.

Setting `ARGUS_EVIDENCE_HMAC_KEY` (64 hex characters — `openssl rand -hex 32`) makes new packages use HMAC-SHA256 instead. The manifest records `hash_algorithm: "hmac-sha256"` and a non-secret `signing_key_id`; `argus evidence show` and `argus evidence verify-package` report **integrity** (do the bytes match the record?) separately from **authenticity** (does an HMAC prove the writer?). An unsigned or historical package is reported as intact but not authenticated, never as tampered; a signed package with no key is reported unverifiable, and one that fails its HMAC as an authentication failure.

HMAC is a shared-secret message authentication code, not a public-key signature, so anyone who can verify can also forge. Keep the key secret, back it up, and use `ARGUS_EVIDENCE_HMAC_KEYS` to retain retired keys after a rotation — a package signed with a lost key can never be authenticated again. The chain link (`previous_package_hash`) is a deterministic hash reference, not an append-only ledger: deleting or re-linking packages is not detectable. See `docs/adr/ADR-010.md` and §10 of `docs/CURRENT-REMAINING-GAPS.md`.

### Settings Encryption Key

Separately from engagement encryption above, the Python workers encrypt stored user settings (for example LLM provider API keys in the `user_settings` table) with Fernet, using a key resolved by `argus-workers/config/settings_key.py`:

1. `SETTINGS_ENCRYPTION_KEY`, when set, is used as-is (operator-managed; takes precedence over the file).
2. Otherwise a key is generated once and persisted at `<data dir>/settings-encryption.key` with mode `0600`, where the data dir is `ARGUS_DATA_DIR`, else `storage.base_path` from `argus.config.yaml`, else `~/.argus`.

Resolution fails closed: if no key can be persisted, settings reads and writes refuse rather than falling back to an ephemeral in-memory key that would orphan stored values on the next restart. At runtime the environment wins over the key file (the workers load `.env` without overriding real environment variables), so the sources must agree: if the environment, `.env`, and the key file hold *different* keys, `argus init` refuses to run — it will not pick one, overwrite anything, or print values — and preflight reports the conflict as an error. Align them to the value that encrypted your stored settings, then re-run. An existing key file that is unreadable or malformed is **never replaced automatically** — a replacement key would make every value encrypted under the old one undecryptable, so restore the file from backup or set `SETTINGS_ENCRYPTION_KEY` explicitly. The Python workers' `argus init` reuses an existing key when all sources agree and never rotates one implicitly; it also never prints key values.

Legacy plaintext values (written before encryption existed) remain readable. A value that is structurally a Fernet token but cannot be decrypted with the current key raises an error instead of being returned as if it were the secret.

> **Back up the key.** Losing the key file (without `SETTINGS_ENCRYPTION_KEY` set to the same value) makes every stored setting undecryptable, and there is deliberately no recovery path. See §13 of `docs/CURRENT-REMAINING-GAPS.md`.

### Cloud Sync & Backup Warnings

> **⚠️ Do not place `~/.argus/` in a cloud-synced directory** (iCloud Drive, Dropbox, OneDrive, Google Drive, etc.) for high-security environments. While the encrypted data at rest is safe, the following edge cases create risk:

| Risk | Details |
|------|---------|
| **Temp file exposure during active sessions** | When an encrypted engagement is open, a decrypted temp file exists in `~/.argus/engagements/ENG-xxx/.tmp-*.db`. If a cloud sync or backup runs during an active session, this temp file (plaintext SQLite) could be uploaded. |
| **Migration snapshots** | When migrating existing plaintext engagements to encrypted format, the old plaintext `.db` file is deleted after the encrypted file is written atomically. However, filesystem snapshots (APFS, ZFS, Time Machine, Windows Volume Shadow Copy) may retain the plaintext version indefinitely. |
| **SSD ghost data** | Standard file deletion does not guarantee erasure on SSDs. Wear-leveling and over-provisioned blocks may retain plaintext copies even after deletion. |
| **Key stored separately** | The master encryption key lives in the OS keychain (macOS) or in `~/.argus/.master-key.enc` (Linux). Syncing `~/.argus/` does **not** sync the key, but if both the data directory **and** the key file end up on the same cloud service, the encryption is bypassed. |

**Recommendations:**
- For high-security environments, **start fresh** with encryption enabled rather than migrating existing data
- Exclude `~/.argus/` from cloud sync services (see your provider's settings for folder exclusion)
- Exclude `~/.argus/` from automatic backup tools if plaintext exposure during active sessions is unacceptable
- Store the exported master key backup (`argus encryption export-key`) **offline** — never in the same cloud as `~/.argus/`
- Enable filesystem-level encryption (FileVault on macOS, LUKS on Linux, BitLocker on Windows) for additional protection

### Security Notice

This platform is designed for authorized penetration testing only. Users must:
- Obtain written authorization before testing any target
- Respect scope limitations
- Comply with all applicable laws and regulations

Unauthorized use for malicious purposes is strictly prohibited.
