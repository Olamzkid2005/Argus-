# Milestone 3 — capability discovery and role-specific tool access

Final integration status (2026-12-29): merged into `master` in PR #113 (`e9a23774`). Final integration added `argus-history` and `argus-repair` to the built-in capability catalogue and role permissions. See `docs/reports/final-acceptance-remediation.md`.

Status: implemented on `remediation/programme-2026-12-26`; corrective rounds 2-6
address the independent review findings. The re-review of `38ac4cee` accepted
the union-shadowing correction, the re-review of `c4f02d0e` accepted the
slash-normalization correction, and the re-review of `23c31643` accepted the
round 6 Unicode case-folding parity fix. All original findings are accepted
and the review cycle is closed. Built on the existing 88-tool
generated registry and the existing
permission evaluator; the registry and policy system were not replaced. This
milestone is separate from the FIVE-MANDATES WP4/WP5 self-repair workstream;
see the `code-refactor` runtime boundary below.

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
| patterns | ordered effective rules for the permission key after collapsing duplicate exact patterns to their last occurrence; `permission_reason` and the restricted list state `last matching rule wins` and warn that a later rule can narrow an earlier allow |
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
  The role description and prompt now state the runtime boundary: the role has
  full edit/bash access in the current working tree; the runtime does not
  create or enforce an isolated worktree, a dedicated repair branch, or a block
  on git push/merge/tag. The limits are instructions, not a sandbox; the
  operator must supply isolation. The prompt tells the agent to stop and ask
  the coordinator for a separate worktree session when isolation is needed.

`doctor` renders all six role surfaces from the rules; doctor and agent tests
were updated to the new derived surfaces.

## 2. Corrective round 2 — review findings

An independent review of the first implementation rejected Milestone 3 with
two P1 findings, one P2 finding and one operational limitation. All runtime
findings are fixed; the limitation is now stated truthfully.

### P1 — catalogue inspection consumed the half-open circuit-breaker probe

`ToolHealthMonitor.isHealthy(tool)` acquires the single half-open probe when
its cooldown has expired. The catalogue called the acquiring helper while
building entries, so a status read armed the circuit breaker and the real
invocation immediately refused the tool.

- `ToolHealthMonitor.isHealthyReadOnly(tool)` reports status without mutation
  (never transitions the circuit to half-open and never reserves the probe).
- `argus-tools.ts` adds `inspectNativeTemporarilyUnavailable(tool)`, a
  status-only reader. `catalog.ts` uses it for every entry.
- `preflight` no longer acquires the probe. `runRegistryInvocation` and
  `runRegistryInvocationAsync` call `checkNativeTemporarilyUnavailable` only
  after engagement binding succeeds and immediately before spawning the real
  tool.
- Regression: `capabilities.test.ts` opens a real circuit for a temporary
  executable, expires the cooldown, builds a catalogue (asserts `executable`,
  `temporarily_unavailable: false`, `halfOpen: false`) and then runs the real
  `runRegistryInvocation` with a valid engagement. The probe runs and the
  executable output is returned; the circuit closes. `tool-health.test.ts`
  unit-tests `isHealthyReadOnly` reservation behaviour.

### P1 — plugin/custom tools bypassed `ask`

`ToolRegistry.fromPlugin` bridged `toolCtx.ask` for plugin code but did not
enforce permission itself. A plugin that ignored its `ctx.ask` callback could
run under an `ask` or `deny` policy.

- `fromPlugin` now asks the host permission service before the plugin's
  `execute` function runs (and before bridging `ask`). Round 3 below makes this
  gate pattern-aware and moves it above plugin `tool.execute.before` hooks.
- Regression: `registry.test.ts` loads a fake plugin tool `sensitive-action`
  that never calls `ctx.ask`. Under `ask` with no approval, execution fails and
  the plugin run counter stays at 0, while the host request records permission
  `sensitive-action` and pattern `*`. With approval granted, the plugin runs
  once and returns its output.

### P2 — pattern-scoped capability reporting was too broad

Catalog reporting evaluated glob strings as representative commands, so an
allow pattern could be presented as though it covered everything. The catalogue
now collects the ordered effective rules for the permission key
(`collectEffectiveRules`: duplicate exact patterns collapse to the last
occurrence, relative order is preserved, literal and wildcard permission names
apply) and reports:

- `patterns` as the ordered chain;
- `allowed_patterns` / `approval_patterns` derived from actions in that chain;
- a `permission_reason` and restricted-list description that state evaluation
  order and `last matching rule wins`, warning that a later rule can narrow an
  earlier allow.

Regression: `capabilities.test.ts` covers `"*": deny` + `bash: { "*": deny,
"git *": allow, "git push *": deny }` and an allow/ask/allow overlap, asserting
the ordered chain, approval patterns and reason text.

### Operational limitation — `code-refactor` isolation is not enforced

The runtime does not create or enforce a dedicated worktree, repair branch, or
a git push/merge/tag block for the `code-refactor` role. The role description
and prompt now state that it has full edit/bash access in the current working
tree and that the limits are instructions, not a sandbox. The operator must
supply isolation; the agent is told to stop and ask the coordinator for a
separate worktree session when isolation is needed. No `code-refactor` runtime
isolation feature was added in this milestone.

### M2 wildcard overlap kept open by the review

The review also kept Milestone 2 F1-B open for overlapping wildcard permission
names (`b?sh` / `ba*`). That fix is in Milestone 2 corrective round 7
(`milestone-2-corrective.md`, `subagent-permissions.ts`, real Agent-layer and
TaskTool regressions).

## 2.1 Corrective round 3 — re-review of `e4226f61`

The re-review accepted the circuit-breaker and probe-order fixes and kept one
P1 (pattern-scoped plugin approval) and one P2 (shadowed allow reporting) open.
It also noted that `tool.execute.before` plugin hooks ran before the host
authorization gate.

### P1 — plugin approval must be pattern-aware and run above plugin hooks

`ToolRegistry.fromPlugin` asked the host for only the literal pattern `*`.
`Permission.evaluate` compares the supplied pattern with each rule pattern, so
a rule such as `sensitive-action: { "*": "allow", "secret/*": "deny" }` did
not match `*`: a plugin that ignored `ctx.ask` still ran for
`{ path: "secret/customer.json" }`.

- Plugin API contract: `packages/plugin/src/tool.ts` adds optional
  `permissionPatterns(args) => string[]`, mapping validated tool arguments to
  the concrete permission input patterns the invocation represents.
- Host gate: `registry.ts` adds `authorizePluginTool`. It asks the host for
  permission `<tool id>` with the mapped patterns as both `patterns` and
  `always`. When the effective ruleset has pattern-scoped rules for the tool id
  and no mapping exists (or the mapping throws/returns no valid patterns), it
  fails closed with a permission denial before the tool's `execute` function or
  any `tool.execute.before` hook runs. With no scoped rules and no mapping it
  checks the whole-tool pattern `*`. The mapping itself is declared in the
  plugin's tool definition and is evaluated as part of the host gate.
- Hook ordering: `Tool.Def` gains an optional `authorize` hook exposed by
  `registry.tools()`; `SessionTools.resolve` runs it **before**
  `plugin.trigger("tool.execute.before")`. A per-ctx WeakMap records the
  authorized argument signature, so `fromPlugin.execute` does not ask twice
  for unchanged arguments, while a `tool.execute.before` hook that mutates
  arguments changes the signature and forces a fresh host check.
- Tests: `test/tool/registry.test.ts` adds a plugin tool with
  `permissionPatterns` that ignores `ctx.ask`. Pattern-specific `deny`
  (`secret/customer.json`) fails with the plugin run count at 0 while a
  non-secret path runs; pattern-specific `ask` fails without approval and runs
  once after approval; a tool with scoped rules and no mapping fails closed
  without calling `ask`.

### P2 — candidate allow rules versus genuinely permitted inputs

The catalogue listed an allow pattern even when a later broader denial wholly
shadowed it: `bash: { "git *": "allow", "*": "deny" }` reported
`permitted: true`, `allowed_patterns: ["git *"]`, `state: restricted` even
though no command is permitted.

- `catalog.ts` adds `patternCovers(broad, narrow)`, an NFA check that every
  input matched by `narrow` is also matched by `broad`.
- `candidate_allowed_patterns` and `candidate_approval_patterns` expose every
  allow/ask rule pattern in the ordered chain.
- `allowed_patterns` and `approval_patterns` now include only patterns not
  wholly shadowed by a later broader rule with a different action.
  `pattern_scoped`, `permitted`, `state` and `permission_reason` use the
  genuine patterns; a shadowed allow yields `permitted: false`, `state: denied`
  and a reason that names the candidate as wholly shadowed.
- `argus-capabilities` exposes both candidate fields.
- Regression: `capabilities.test.ts` covers `git *` allow shadowed by `*` deny
  (candidate listed, genuine allowed list empty, permitted false, state denied)
  and an ask pattern shadowed by a later `*` allow.

## 2.2 Corrective round 4 — re-review of `31bbd84d`

The independent re-review accepted the Milestone 2 multi-target rule-ordering
P1 and the Milestone 3 pattern-aware plugin authorization P1, and kept one P2
open: the shadow check tested each later different-action rule individually,
so it missed cases where several later rules collectively cover the candidate
pattern.

### P2 — union reachability for candidate allow/ask patterns

The re-review counterexample:

```ts
permission: {
  "*": "deny",
  bash: { "foo*": "allow", "foo": "deny", "foo?*": "deny" }
}
```

`foo*` matches `foo` and every longer string beginning with `foo`; `foo`
denies the exact input, `foo?*` denies every longer `foo...` input, and the
global `*` denial covers the rest. No input is permitted, yet the single-rule
shadow check left `foo*` in `allowed_patterns` and reported `permitted: true`,
`state: "restricted"`.

- `catalog.ts` replaces the single-rule `patternCovers` / shadow check with
  `patternHasReachableInput(candidate, blockers)`: the candidate and every
  later rule with a different action are walked together as NFAs over the
  `*` / `?` glob semantics. The function returns true only when a string is
  accepted by the candidate and rejected by every blocker (the product
  automaton is exhausted otherwise), so the union of all later opposing rules
  is accounted for.
- `shadowedByLaterRule` now collects all later rules with a different action
  as blockers and marks the candidate shadowed when no reachable input exists.
  The same check governs both `allowed_patterns` and `approval_patterns`.
- `permitted`, `pattern_scoped`, `state` and `permission_reason` keep using
  the genuine (non-shadowed) patterns; the shadowed allow is retained only in
  `candidate_allowed_patterns` and the tool reports `permitted: false`,
  `state: "denied"` with a reason naming the candidate as wholly shadowed.
- Regression: `capabilities.test.ts` adds the `foo*` / `foo` / `foo?*`
  counterexample (asserting `candidate_allowed_patterns: ["foo*"]`,
  `allowed_patterns: []`, `permitted: false`, `state: "denied"`, reason names
  `foo*`), a gap case (`foo??` instead of `foo?*`) that keeps `foo*` reachable
  and `restricted`, and the matching union-shadowed ask case (`foo*` ask
  covered by later `foo` and `foo?*` allow rules, reporting no approval
  patterns and `executable`).
- Trust boundary recorded from the re-review: `permissionPatterns(args)` is
  supplied by the plugin/tool author. The host checks the reported patterns,
  but it does not independently prove that they describe what the plugin will
  do. The mapping is a trusted plugin-author contract and host enforcement for
  tool-interface calls, not process isolation against a malicious plugin
  package.

## 2.3 Corrective round 5 — re-review of `38ac4cee`

The independent re-review accepted the round 4 union-shadowing fix and kept
one capability-catalogue accuracy P2 open: the automaton normalized only
repeated `*` tokens, while the real `Wildcard.match` also converts backslashes
to forward slashes on every platform and matches case-insensitively on
Windows (`process.platform === "win32"`). Backslash/slash-equivalent patterns,
or case-differing patterns on Windows, could therefore be reported as
reachable when the real permission evaluator denies them.

### P2 — wildcard normalization parity in pattern reachability

Re-review counterexample:

```ts
permission: {
  "*": "deny",
  edit: {
    "workspace\\*": "allow",
    "workspace/*": "deny"
  }
}
```

- `catalog.ts` adds `normalizeGlobPattern(pattern, caseInsensitive)`:
  `replaceAll("\\", "/")`, collapse repeated `*`, and lowercase when matching
  is case-insensitive. `patternHasReachableInput` and `shadowedByLaterRule`
  use this canonical form for the candidate and every blocker, so reachability
  is computed over the same pattern language as `Wildcard.match`.
- `CapabilityCatalogueInput` gains an optional `platform` field (default
  `process.platform`); `platform === "win32"` enables case-insensitive
  pattern comparison, matching the `i` flag in `Wildcard.match`. The capability
  tool does not pass it, so runtime calls use the real platform.
- The trailing-space `" *"` quirk remains outside this narrow correction, as
  the re-review accepted.
- Regression: `capabilities.test.ts` adds a test covering the backslash allow
  / slash deny counterexample (`candidate_allowed_patterns: ["workspace\\*"]`,
  `allowed_patterns: []`, `permitted: false`, `state: "denied"`, reason names
  `shadowed`), the reverse slash allow / backslash deny case, Windows
  case-insensitive shadowing (`platform: "win32"`: `Workspace/*` allow covered
  by `workspace/*` deny), the Linux contrast (case-differing allow remains
  reachable and `restricted`), and case-insensitive `?` patterns (a
  case-differing `?` denial covers the allow; `workspace/*` alone leaves a
  reachable gap such as `workxpace/...`).

## 2.4 Corrective round 6 — re-review of `c4f02d0e`

The independent re-review accepted the round 5 slash-normalization fix and kept
one capability-catalogue accuracy P2 open: `normalizeGlobPattern` used
`toLowerCase()` for Windows case folding, but `Wildcard.match` uses the
non-Unicode JavaScript regex `i` flag (`new RegExp("^" + escaped + "$", "si")`).
Lowercase conversion is not the same equivalence relation.

### P2 — Unicode case-folding parity with JavaScript regex `/i`

Re-review counterexamples (Windows):

```ts
// False positive: σ and ς are equal under /i, so the later denial shadows
// the allow, but toLowerCase() keeps them distinct.
{ "*": "deny", edit: { "σ*": "allow", "ς*": "deny" } }

// False negative: k and Kelvin sign K are not equal under non-Unicode /i, so
// `kabc` stays allowed, but toLowerCase() maps both to k.
{ "*": "deny", edit: { "k*": "allow", "K*": "deny" } }
```

- `catalog.ts` keeps slash normalization and repeated-`*` collapsing in
  `normalizeGlobPattern`, and replaces the lowercase fold with
  `buildRegexCaseEquivalenceMap` + `foldPatternCase`. The map classifies the
  literal code units of the candidate and blockers by asking the runtime regex
  engine itself (`^char$` with the `si` flags) which literals are equivalent,
  then rewrites literals to a shared representative before the NFA walk. It
  therefore follows JavaScript regex `/i` semantics directly, instead of
  `toLowerCase()` or an assumed Unicode case table.
- Reachability uses the folded candidate and blockers, so both allow and ask
  shadow analysis have the same equivalence classes as the real matcher. The
  permission evaluator and `Wildcard.match` were not changed.
- Windows regressions in `capabilities.test.ts` cover both examples:
  - `σ*` allow + `ς*` deny: `candidate_allowed_patterns: ["σ*"]`,
    `allowed_patterns: []`, `pattern_scoped: false`, `permitted: false`,
    `state: "denied"`, reason names `shadowed`.
  - `k*` allow + `K*` deny: `candidate_allowed_patterns: ["k*"]`,
    `allowed_patterns: ["k*"]`, `pattern_scoped: true`, `permitted: true`,
    `state: "restricted"`.
- Re-review of `23c31643`: P2 fix accepted. The reviewer independently checked
  the JavaScript regex behavior and the catalogue fields, and closed the review
  cycle with all original M2/M3 findings accepted. The trailing-space `" *"`
  wildcard quirk remains outside the agreed scope.

## 3. Acceptance criteria mapping

| AC | Evidence |
|---|---|
| AC3.1 Capability catalogue | `catalog.ts` + `argus-capabilities` tool; tests cover full registry coverage, independent dimensions and state invariants |
| AC3.2 Role-specific capabilities | `security-roles.ts` policy changes + `resolveTools` tests for recon, reporter, code-refactor, attacker; live check shows real Agent-layer role catalogues |
| AC3.3 Missing tool | `inspect` on unknown id returns `not_registered`, `executable: false`, suggestions only from registered tools |
| AC3.4 Permission denial | generated wrapper `ctx.ask` before engagement/spawn; test with denying `ask` fails before spawn; session/parent deny removes tool from resolved surface; live check recon `sqlmap` denied at wrapper, attacker `sqlmap` allowed |
| AC3.5 Capability changes | catalogue rebuilt on every call; tests toggle permission, installed state, PATH executable (create/remove), circuit opens after 8 real failures and recovers on success |
| AC3.6 No capability hallucination | runtime-only catalogue, explicit unknown result, prompt block instructs no claims beyond listed state; `authorization.grants_execution=false` everywhere |

## 4. Tests and checks

Initial evidence: `docs/milestones/milestone-3-evidence/tests.txt`.
Corrective round 2 evidence: `docs/milestones/milestone-3-evidence/corrective-tests.txt`
— `bun typecheck` exit 0; generator `--check` both files consistent; focused
batch (11 files, 229 tests) **229 pass, 0 fail**, including the new circuit
probe, plugin host-boundary, ordered-rule reporting and M2 wildcard-overlap
tests. The new plugin host-boundary tests are in `test/tool/registry.test.ts`;
the circuit/health and catalogue tests are in
`test/argus/unit/capabilities.test.ts` and `test/argus/unit/tool-health.test.ts`.
Corrective round 3 evidence: `docs/milestones/milestone-3-evidence/corrective-3-tests.txt`
— `bun typecheck` exit 0; focused batch (11 files, 233 tests) **233 pass, 0 fail**,
including the pattern-specific plugin deny/ask/fail-closed host-boundary tests
and the shadowed-allow catalogue regression.
Corrective round 4 evidence: `docs/milestones/milestone-3-evidence/corrective-4-tests.txt`
— `bun typecheck` exit 0; generator `--check` exit 0; focused batch (11 files,
234 tests) **234 pass, 0 fail**, including the new union-shadowing allow/ask
catalogue regression.
Corrective round 5 evidence: `docs/milestones/milestone-3-evidence/corrective-5-tests.txt`
— `bun typecheck` exit 0; generator `--check` exit 0; focused batch (12 files,
243 tests) **243 pass, 0 fail**, including the slash-normalization and Windows
case-folding reachability regression and `test/util/wildcard.test.ts`.
Corrective round 6 evidence: `docs/milestones/milestone-3-evidence/corrective-6-tests.txt`
— `bun typecheck` exit 0; generator `--check` exit 0; focused batch (12 files,
244 tests) **244 pass, 0 fail**, including the new Unicode regex `/i`
case-folding allow/shadow regression.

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

## 5. Live runtime check (LIVE CHECK 3)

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
- The `code-refactor` role's worktree/branch isolation is not enforced at
  runtime (see corrective round 2); only the prompt/description now state that
  boundary. Testing a separately isolated worktree session is future work.
- The re-review of `23c31643` accepted the round 6 Unicode case-folding parity
  fix. No corrective re-review is pending for this milestone.

## 6. Verdict

Milestone 3 is implemented on the branch with runtime behaviour demonstrated by
the focused tests and the live Agent-layer check. Corrective rounds 2-6 fix
the review P1/P2 findings and state the `code-refactor` limitation truthfully.
The re-review of `23c31643` accepted corrective round 6; all original M2/M3
findings are accepted and no findings remain open. The trailing-space `" *"`
wildcard quirk remains outside the agreed scope.
