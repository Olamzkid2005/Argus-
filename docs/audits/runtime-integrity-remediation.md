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

## Remaining limitations / not implemented in this pass
- Investigation graph reconciliation (workstream 4) not changed.
- Verification/evidence/CTF lifecycle (workstream 5) not changed.
- SPEC/Incremental Intelligence (workstream 6) not changed.
- Hypothesis management (workstream 7) not changed; depends on telemetry.
- Subagent governance (workstream 8) not changed.
- Completion/reporting integrity (workstream 9) not changed.
- Browser/Playwright shell-level egress is covered only where the browser scan
  goes through existing gated paths; browser traffic itself was not changed.
- Python engagement-policy `deny_all` legacy allow semantics were not changed,
  to avoid breaking existing tests/contracts; the shell gate closes the
  observed bypass.
