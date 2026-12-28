# Runtime Integrity — Remediation Report

Branch: `fix/runtime-integrity-investigation-governance`
Baseline: `58b5fabf7db9848ee7977512f8fdf1b672eb3e2e`
Worktree: `.worktrees/fix-runtime-integrity-investigation-governance`

## Changes made

### Workstream 1 — Universal shell/webfetch egress gate
- New `Argus-Tui/packages/opencode/src/argus/security/shell-egress.ts`:
  dependency-free command analysis and decision logic.
  - Detects network tools (`curl`, `wget`, `nc`, `ssh`, `python3`, `node`,
    scanners, `git` network subcommands, `/dev/tcp`, etc.).
  - Extracts literal destinations (URLs, host:port, quoted hosts).
  - Refuses network clients whose destination cannot be determined (dynamic
    variables, computed strings, unreadable scripts).
  - Recurses into `bash -c`, command substitution, backticks and readable
    script files (`./api.sh`).
  - Local commands (file, text, local `python3 -c "print(...)"`) still pass.
- New `Argus-Tui/packages/opencode/src/argus/security/shell-egress-runtime.ts`:
  wires the gate to `checkShellDestination`, appends one JSONL decision record
  to `<ARGUS_DATA_DIR|~/.argus>/audit/shell-egress.jsonl` for every network
  decision, refuses an allowed network command when the audit write fails,
  redacts credentials in logged commands, and emits an activity/blocked event
  to the Python supervision store when the run has an engagement.
- `src/tool/shell.ts`: calls `enforceShellEgress(params.command, cwd)` before
  spawning; a denial throws before any process starts.
- `src/tool/webfetch.ts`: calls `enforceFetchEgress(params.url)` before the
  HTTP request.
- New `checkShellDestination` in `src/tool/argus-tools.ts`: strict
  destination verdict for shell/webfetch. Unlike the legacy
  `checkNativeScope`, it requires an explicit `allowlist`/`enforce` scope
  with a non-empty allowlist. Unset/warn/open/empty scope authorizes nothing.
  Loopback/link-local/metadata destinations are always refused.

### Workstream 2 — Engagement target binding
- `src/argus/engagement/run-context.ts`:
  - Added `targetHost()` (canonical host) and `canReuseEngagement()`.
  - `engagementForRun` now reuses the run engagement only for the same host
    (or a local artifact path). A different host returns `undefined` with a
    warning, so the native runner refuses the tool call instead of silently
    inheriting the old engagement. An explicit `ARGUS_ENGAGEMENT_ID` still
    wins (operator-controlled rebind).

### Workstream 3 — Native execution telemetry
- New `src/argus/security/runtime-telemetry.ts`: builds and sends one
  `investigation_supervision.py activity` event per native registry tool run
  (and shell egress decision). Events are engagement-bound, marked
  `material: false`, with `execution_completed` / `execution_failed` /
  `network_denied` outcomes. Best-effort; never blocks a tool call.
- `runRegistryInvocation` and `runRegistryInvocationAsync` now record activity
  after every invocation (including refusals/failures).

### Workstream 4 — Investigation graph sync reconciliation
- `argus-workers/investigation_intelligence/offensive_engine.py`:
  `process_due_graph_sync` now treats `attempts >= graph_sync_max_attempts` on
  lease recovery as terminal, so a crashed worker at the attempt ceiling cannot
  get an extra retry or be marked synced.

### Workstream 5 — Verification / evidence / CTF lifecycle
- `argus-workers/supervision/objectives.py` (`seed_ctf_objectives`):
  a verified flag objective is re-verified when the CTF ledger value or
  evidence reference changes, removing the stale-proof mismatch that blocked
  completion.

### Workstream 6 — SPEC / Incremental Intelligence
- `argus-workers/tools/run_intel_brief.py` (`_spec_recall_block`): in local
  SQLite mode, an engagement with no owning tenant returns an explicit
  unavailable SPEC recall instead of falling through to the default
  `SpecService()` (production/global store).

### Workstream 7 — Hypothesis management
- `argus-workers/investigation_intelligence/offensive_hypotheses.py`
  (`_dedupe_drafts`): duplicate drafts for the same question, target and family
  now merge their observations, evidence references, criteria, uncertainty and
  confidence instead of dropping the later evidence.

### Workstream 8 — Subagent governance
- `Argus-Tui/packages/opencode/src/tool/task.ts`: `retrieve=true` with a
  `task_id` is a read-only retrieval. It no longer requires `description`,
  `prompt` or `subagent_type`, does not ask for start permission, and fails
  with a clear message when no durable record exists.
- New test case in `Argus-Tui/packages/opencode/test/tool/task.test.ts`
  retrieves a completed task with `task_id` + `retrieve` only.

### Workstream 9 — Completion / reporting integrity
- `argus-workers/supervision/objectives.py` (`finalize_engagement`): a blocked
  re-finalization clears `completed_at` along with resetting the status, so no
  surface reports a withdrawn completion as completed.
- `Argus-Tui/packages/opencode/src/argus/prompt/auto-brief.ts`: the automatic
  brief now reads outstanding hypotheses from `graph.hypotheses` when no
  top-level list is present.

### Review follow-ups
- `shell-egress.ts`: `splitSegments` is quote-aware, so quoted separators in
  `python3 -c` or script bodies no longer hide a literal destination.
- `shell-egress-runtime.ts`: an allowed `webfetch` decision fails closed when
  its audit record cannot be written and emits an activity event; shell and
  webfetch payloads include `unsuccessful`.
- `runtime-telemetry.ts`: activity payloads include `unsuccessful`.
- `run-context.ts`: docstring updated to match host-bound engagement reuse.
- `objectives.py`: a stale verified CTF objective with invalid refreshed proof
  is left to the objective audit instead of attempting an illegal
  `verified -> blocked` transition. The stale check tests membership in the
  stored evidence references, so an unchanged ledger is idempotent.
- Line-by-line review pass:
  - `shell-egress.ts`: a single `&` now separates commands; wrapper commands
    (`timeout`, `sudo`, `xargs`, `nice`, `watch`, `env`, `flock`, `strace`,
    etc.) are unwrapped; grouping/negation (`(`, `{`, `!`), `eval` and shell
    `-c` option bundles (`-xc`, `-lc`) are analysed; an unreadable interpreter
    script is refused regardless of command-line text; heredoc bodies and
    code piped to an interpreter are scanned.
  - `run-context.ts`: `looksLikeLocalPath` no longer treats bare host:port
    strings such as `localhost:8080` as local artifact paths, so they cannot
    reuse another host's engagement.

## Migrations
None. No persistent schema changes.

## Security implications
- An engagement with no explicit allowlist now blocks shell/webfetch network
  commands. This is intentional fail-closed behaviour; operators must
  configure `security.scope.mode: allowlist` and `allowed_targets` (or
  `ARGUS_SCOPE_MODE`/`ARGUS_ALLOWED_TARGETS`) before shell network access is
  allowed.
- The gate is static analysis of the command plus script files. It cannot see
  network activity performed by arbitrary compiled binaries, environment-only
  tools, or a script that is unreadable or generated during execution; those
  are refused when a network tool is named, but a local binary that opens a
  socket internally is not detected. Documented as a remaining limitation.
- Loopback/private targets are always refused by `checkShellDestination`, even
  if listed in the allowlist. Explicit internal-target support would need the
  existing SSRF opt-in path.
- Redirects in shell tools are not revalidated per hop (no HTTP client
  interception in the shell tool). Registry/Python HTTP paths keep their
  existing redirect handling.

## Remaining limitations
- The fixes above address the concrete defects traced in this pass. The
  investigation graph still does not receive native TUI findings/evidence
  directly; it reconciles the Python engine's persisted observations,
  hypotheses and objectives. Native findings reach reports and the TUI store.
- The hypothesis merge fix applies to observation-derived hypotheses; the
  legacy findings-based generator keeps its existing grouping behaviour.
- Browser/Playwright shell-level egress is covered only where the browser scan
  goes through existing gated paths; browser traffic itself was not changed.
- Python engagement-policy `deny_all` legacy allow semantics were not changed,
  to avoid breaking existing tests/contracts; the shell gate closes the
  observed bypass.
