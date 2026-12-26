# Milestone 3 — capability discovery and role-specific tool access

Status: implemented on `remediation/programme-2026-12-26`, awaiting independent
review. Built on the existing 88-tool generated registry and the existing
permission evaluator; the registry and policy system were not replaced.

## 1. What changed

### Runtime-derived capability catalogue (AC3.1)

New module `Argus-Tui/packages/opencode/src/argus/capabilities/catalog.ts`.
Every call derives a fresh catalogue from live runtime state:

| Dimension | Source |
|---|---|
| registered | `ToolRegistry` ids (generated registry tools + built-ins + connected MCP/plugins) |
| source | `registry` (from `REGISTRY_TOOL_SPECS`), `builtin`, `mcp`, `custom` |
| enabled | the tool surface exposed for this model/provider/agent (`SessionTools.resolve`); command-only and flag-gated tools report `enabled: false` with the reason |
| installed | `checkNativeInstallation(spec)` — declared binary, repo launcher script, interpreter, declared engine dependencies (new split-out helper in `argus-tools.ts`; `checkNativeAvailability` still adds required env credentials) |
| available | enabled + installed + required env credentials present + circuit closed |
| permission | `Permission.evaluate(permissionKey, "*")` against the effective ruleset (agent role rules merged with derived session/parent rules); edit family uses the `edit` key exactly as `Permission.disabled` does |
| permitted | whole-tool allow, or pattern-scoped allow |
| requires_approval | whole-tool `ask`; plus `approval_patterns` for pattern-level `ask` rules |
| pattern_scoped / allowed_patterns | pattern-scoped allow rules when the whole-tool verdict is deny (e.g. reporter `edit` under `**/evidence/**`, `**/reports/**`) |
| temporarily_unavailable | shared `nativeToolHealth` circuit breaker (`ToolHealthMonitor`) wired to real native run outcomes; preflight refuses while the circuit is open |
| executable | registered + enabled + installed + available + not temporarily unavailable + whole-tool allow |

Every entry reports a `state`, the decisive rule/reason (`permission_reason`,
`enabled_reason`, `installation_reason`, `availability_reason`,
`temporary_reason`, `reason`), and its registry metadata (phases, risk,
command-only, required env, dependencies). The catalogue always carries
`authorization: { grants_execution: false }`; it never executes a tool and never
grants permission.

Unknown tool names return an explicit `state: "not_registered"` entry
(`registered: false`, `executable: false`, no fabricated fields) plus nearest
registered names from `suggestRegisteredTools` (AC3.3).

### Capability tool (AC3.1, AC3.2, AC3.6)

New native tool `argus-capabilities`
(`Argus-Tui/packages/opencode/src/tool/argus-capabilities.ts`), registered only
when `ARGUS_MODE=1` alongside `argus-intelligence` and `argus-collaboration`.

- `action="summary"` (default): counts and tool names by state.
- `action="list"`: per-tool records; optional `state` filter and `limit` (1–200).
- `action="inspect"`: full record for one tool, including the exact deciding
  rule/reason; unknown ids return `found: false`, `state: "not_registered"` and
  registered suggestions.
- Calls `ctx.ask({ permission: "argus-capabilities", ... })` before returning.
- Reads `ctx.extra.toolIDs`, `enabledToolIDs`, `mcpToolIDs` and
  `effectivePermission` supplied by `SessionTools.resolve`; falls back to the
  agent ruleset when the extra ruleset is absent.

### System-prompt capability context (AC3.6)

`Argus-Tui/packages/opencode/src/session/prompt.ts` injects
`renderCapabilityContext(catalogue)` into the system prompt when
`ARGUS_MODE === "1"` (ordinary OpenCode chats are unchanged). The block states
that status is live runtime state, lists tools by state with reasons, and
instructs the model not to claim a tool, installation or permission that is not
listed, and to call `argus-capabilities` for exact status before claiming.
Non-Argus-mode prompt tests are therefore unaffected.

### Runtime permission enforcement (AC3.2, AC3.4)

- `argus-workers/scripts/generate_argus_tools_ts.py` now emits
  `ctx.ask({ permission: <spec>.id, patterns: ["*"], always: ["*"], metadata: {} })`
  at the start of every generated registry wrapper, before engagement resolution
  or process spawn. `argus-tools.generated.ts` was regenerated; `--check` passes.
  Previously generated wrappers had no `ctx.ask` at all.
- `SessionTools.resolve` computes the effective ruleset once
  (`Permission.merge(agent.permission, session.permission ?? [])`) and passes
  `effectivePermission`, `enabledToolIDs` and `mcpToolIDs` in tool context extra.
- `LLMRequestPrep.resolveTools` already hides whole-tool-denied tools from the
  model; role and session restrictions remove tools from the tool map rather
  than relying on the model to respect a prompt. Pattern-scoped tools (e.g.
  reporter `edit`) stay visible and are evaluated per call by the permission
  service.
- `task.ts` `DEFAULT_TOOL_IDS` includes `argus-capabilities` so fallback
  delegation grants include the discovery tool when the role allows it.

### Role-specific tool access (AC3.2)

All changes are derived from the registry specs and existing policy rules in
`Argus-Tui/packages/opencode/src/argus/agents/security-roles.ts`:

- All security roles: `argus-capabilities: allow`.
- `recon`: `nmap` explicitly allowed (medium-risk active port scanner; the
  low-risk recon filter alone excluded it). Katana, HTTPX, WhatWeb and the other
  low-risk recon tools remain registry-derived.
- `vuln-scan`: unchanged scanner surface (all classified registry tools + bash).
- `attacker`: unchanged unrestricted surface (`*` allow, including Hydra,
  SQLmap, Nmap, task delegation and `argus-capabilities`).
- `verifier`: unchanged — read/grep/glob/list for read-only repository access,
  `bash` for test execution, low/medium-risk recon/scan/deep_scan verification
  tools; edit denied.
- `reporter`: report-phase engines derived from the registry
  (`coverage-report`, `engagement-analytics-engine`,
  `evidence-intelligence-engine`, `executive-report-generator`,
  `workflow-intelligence-engine`) plus read/retrieval and pattern-scoped edit
  under `**/evidence/**` and `**/reports/**`.
- `code-refactor` (new role, `mode: "all"`): read/glob/grep/list, `edit`
  (covers write/apply_patch), `bash` (git, worktrees, test execution),
  collaboration/intelligence/capabilities, and classified `repo_scan` /
  `source_analysis` registry tools (`bandit`, `brakeman`, `eslint`, `gitleaks`,
  `gosec`, `infrastructure-security-analyzer`, `npm-audit`, `phpcs`,
  `pip-audit`, `secure-code-intelligence-engine`, `semgrep`, `spotbugs`,
  `trivy`). Offensive tools are denied by `*: deny`.
  New prompt `Argus-Tui/packages/opencode/src/agent/prompt/code-refactor.txt`
  maps in `agent.ts`; full layered operating contracts remain Milestone 4.

`doctor` renders all six role surfaces from the rules; doctor and agent tests
were updated to the new derived surfaces.

## 2. Acceptance criteria mapping

| AC | Evidence |
|---|---|
| AC3.1 Capability catalogue | `catalog.ts` + `argus-capabilities` tool; tests cover full registry coverage, independent dimensions and state invariants |
| AC3.2 Role-specific capabilities | `security-roles.ts` policy changes + `resolveTools` tests for recon, reporter, code-refactor, attacker; live check shows real Agent-layer role catalogues |
| AC3.3 Missing tool | `inspect` on unknown id returns `not_registered`, `executable: false`, suggestions only from registered tools |
| AC3.4 Permission denial | generated wrapper `ctx.ask` before engagement/spawn; test with denying `ask` fails before spawn; session/parent deny removes tool from resolved surface; live check recon `sqlmap` denied at wrapper, attacker `sqlmap` allowed |
| AC3.5 Capability changes | catalogue rebuilt on every call; tests toggle permission, installed state, PATH executable (create/remove), circuit opens after 8 real failures and recovers on success |
| AC3.6 No capability hallucination | runtime-only catalogue, explicit unknown result, prompt block instructs no claims beyond listed state; `authorization.grants_execution=false` everywhere |

## 3. Tests and checks

Evidence: `docs/milestones/milestone-3-evidence/tests.txt`.

- `bun typecheck` — exit 0.
- `generate_argus_tools_ts.py --check` — both generated files consistent.
- Focused test batch (8 files, 174 tests) — **174 pass, 0 fail**:
  - `test/argus/unit/capabilities.test.ts` (new, 16 tests)
  - `test/argus/unit/commands/doctor.test.ts` (updated role surfaces, six roles)
  - `test/argus/unit/security-roles.test.ts` (nmap recon, report engines, code-refactor, capabilities allow)
  - `test/agent/agent.test.ts` (code-refactor registered, role permissions; updated disabled-all fixture)
  - `test/argus/unit/argus-intelligence.test.ts`
  - `test/argus/unit/argus-collaboration.test.ts`
  - `test/argus/unit/tool/argus-tools.test.ts`
  - `test/argus/unit/tool/argus-tools-headsup.test.ts` (recon eligibility updated for explicit nmap grant)

## 4. Live runtime check (LIVE CHECK 3)

Evidence: `docs/milestones/milestone-3-evidence/live-capabilities.txt`.

Ran a live Agent-layer script (`Agent.defaultLayer` + real registry specs +
real native availability/install probes + real permission evaluator) that:

- listed the actual registered security agents: `recon`, `vuln-scan`,
  `attacker`, `verifier`, `reporter`, `code-refactor` (all `mode=all`, native);
- built real catalogues for each role and printed counts/sample states
  (recon: nmap/httpx/katana/whatweb executable, bash/sqlmap/edit denied;
  attacker: hydra/sqlmap/nmap/bash/edit executable; code-refactor: semgrep/
  gitleaks/edit/bash executable, sqlmap denied; reporter: report engines
  executable, edit restricted to patterns, bash/nmap denied);
- executed `argus-capabilities` through the real tool with the recon agent:
  summary asked `argus-capabilities` permission, returned
  `authorization.grants_execution=false`, `source=runtime`, executable includes
  nmap, denied includes bash; unknown tool returned `found=false`,
  `state=not_registered`, `executable=false`;
- executed generated wrappers with real role rules and an enforcing `ctx.ask`:
  - recon `nmap` (authorized): permission ask allowed, reached engagement
    resolution (no session bound, so no spawn);
  - recon `sqlmap` (unauthorized): permission ask denied, wrapper failed before
    engagement resolution;
  - attacker `sqlmap` (authorized): permission ask allowed, reached engagement
    resolution.

### What is not verified

- No interactive TUI model turn was run: natural-language capability claims by a
  live LLM, and the prompt block reaching a real model request, were not
  observed end-to-end. The prompt block rendering and the tool output are
  covered by unit/runtime tests; the prompt wiring is gated to `ARGUS_MODE=1`.
- Target-scope/engagement policy is enforced per call by the existing preflight
  and worker validator; `inspect` reports the tool-level surface, not a
  target-specific scope verdict (no target is selected at inspect time).
- `test/session/prompt.test.ts` was also run: 6 tests fail identically on
  baseline `HEAD` without these changes (for example, the failed-subtask
  error-state test and shell-cancellation timeouts), so they are pre-existing
  failures, not a regression from this milestone.

## 5. Verdict

Milestone 3 is implemented on the branch with runtime behaviour demonstrated by
the focused tests and the live Agent-layer check. Independent review of this
milestone is still pending.
