# Milestone 4 — agent system prompts and operating contracts

Status: implemented on `remediation/programme-2026-12-26`, merged into `master` in PR #113 (`e9a23774`). Final integration on 2026-12-29 added `argus-history`, wired `argus-repair` failure reporting, and persists prompt version/fingerprint plus capability snapshots. Fresh independent live review was not run in this environment; see `docs/reports/final-acceptance-remediation.md`.
Built on the existing `agent/prompt/*.txt` role files, the existing
Agent layer and the existing permission evaluator; no prompt framework was
replaced.

## 1. Implementation summary

The programme asks for a layered instruction architecture rather than one prompt
shared by everyone, without duplicating the whole policy into every prompt:

- **Layer 1 — Argus core** (`ARGUS_CORE_INSTRUCTIONS`, `contract.ts`): one
  shared block for every Argus agent — identity, engagement boundaries, scope,
  evidence/provenance, collaboration, delegation, capability discovery, failure
  reporting, observability and truthful reporting. Emitted once per composition.
- **Layer 2 — role contract** (`renderRoleContract`): derived per role from the
  role's *effective* permissions, not a hand-written list. It states whether the
  role may delegate, may use `todowrite`, whether `argus-collaboration` /
  `argus-intelligence` are available, the size of its capability surface, and
  its completion/handover expectation. Because it is computed from the same
  predicate the runtime uses, the prompt cannot claim a right the runtime does
  not grant.
- **Layer 3 — runtime context** (`renderRuntimeContext`): session, engagement
  (or "none — ordinary conversation"), authorised target, parent session/agent,
  delegation depth, permitted/denied tools and the prompt version, supplied
  fresh per execution.
- **Layer 4 — delegated task instructions** stay owned by the task tool
  (objective, constraints, completion condition), not composed here.

Two structural fixes came out of building this:

1. **Delegation predicate unified.** `subagentMayDelegate` in
   `subagent-permissions.ts` is now the single predicate used both by the
   runtime (the derived `task: deny`) and by the role contract, so the prompt
   and the enforcement cannot drift. The attacker role keeps its explicit `task:
   allow` alongside `*: allow`; roles that keep `*: deny` (recon, verifier,
   reporter) still cannot delegate and are told so.
2. **Authority Coordinator is now in the repository.** The audit found it lived
   only as a user-level `~/.config/opencode/agent/authority-coordinator.md`.
   `src/agent/prompt/authority-coordinator.txt` is the source-controlled prompt
   and `agent.ts` registers `authority-coordinator` (mode `all`, native) with
   delegation, `argus-capabilities`, `argus-collaboration` and
   `argus-intelligence`. A user-level `.md` of the same name still overrides it
   through the existing `cfg.agent` merge, so user customization is preserved.

The layered stack is injected in `session/prompt.ts` only when `ARGUS_MODE=1`,
so ordinary OpenCode chats keep their original prompt. The prompt version
(`ARGUS_PROMPT_VERSION = "argus.prompt.v1"`) is stamped on the session's
metadata (`argus.promptVersion`) — merged over the stored metadata so the
engagement binding survives — once per version (AC4.5).

## 2. Files changed

| File | Change | Reason |
| --- | --- | --- |
| `src/argus/prompt/contract.ts` | new: core/role/runtime layers, version + metadata key | Layer 1–3 composition, AC4.1/4.3/4.4/4.5/4.6 |
| `src/session/prompt.ts` | compose + inject the contract in Argus mode; stamp prompt version | AC4.1/4.4/4.5 |
| `src/agent/subagent-permissions.ts` | `subagentMayDelegate` shared predicate; `deriveSubagentSessionPermission` uses it | single source for prompt + enforcement |
| `src/agent/prompt/authority-coordinator.txt` | new: source-controlled root-coordinator prompt | AC4.1, audit finding |
| `src/agent/agent.ts` | register `authority-coordinator` (mode all, native, delegation) | AC4.1 |
| `test/argus/unit/prompt-layers.test.ts` | new: 7 tests for AC4.1/4.3/4.4/4.5/4.6 | unit proof |
| `test/argus/unit/prompt-layers-live.test.ts` | new: LIVE CHECK 4 across six roles | live runtime proof |
| `test/agent/agent.test.ts` | authority-coordinator registration test; disable fixture extended | AC4.1 |

## 3. Existing functionality reused

- The Agent layer and `agent/prompt/*.txt` role files (recon, vuln-scan, attacker,
  verifier, reporter, code-refactor) — extended, not replaced.
- The permission evaluator (`Permission.evaluate`) and the subagent permission
  derivation — the contract reads the same rules the runtime enforces.
- The `cfg.agent` user-level override merge — a user `.md` still wins.
- The `ARGUS_MODE` gate and the existing capability/auto-brief blocks in
  `session/prompt.ts` — the contract is added alongside them, not in place of.

## 4. Tests executed

| Test | Command | Result |
| --- | --- | --- |
| M4 unit (`prompt-layers`) | `bun test test/argus/unit/prompt-layers.test.ts` | 7 pass |
| LIVE CHECK 4 (`prompt-layers-live`) | `bun test test/argus/unit/prompt-layers-live.test.ts` | 1 pass, 42 expects across 6 roles |
| Agent layer | `bun test test/agent/agent.test.ts test/agent/plan-mode-subagent-bypass.test.ts test/argus/unit/security-roles.test.ts` | 71 pass |
| Prompt composition | `bun test test/argus/unit/commands/doctor.test.ts test/argus/unit/session/bash-tool-visibility.test.ts test/argus/unit/prompt.test.ts` | 36 pass |
| Task/delegation | `bun test test/tool/task.test.ts test/argus/unit/tool/argus-capabilities.test.ts` | 43 pass |
| Binding/supervision | `bun test test/tool/task-engagement-binding.test.ts test/tool/task-supervision.test.ts` | 20 pass |
| Typecheck | `bun typecheck` | clean |

Evidence: `docs/milestones/milestone-4-evidence/tests.txt`.

The `test/session/prompt.test.ts` suite was also run: 50 pass, 1 skip, and the
same six pre-existing failures documented on the baseline (failed-subtask
metadata, slash-command cancel propagation, three queue/timing timeouts,
interrupted-bash truncation) — no new failures.

## 5. Live runtime check (LIVE CHECK 4)

`test/argus/unit/prompt-layers-live.test.ts` runs through the real `Agent` layer
for `authority-coordinator`, `attacker`, `recon`, `verifier`, `code-refactor`
and `reporter` and asserts, per role:

- Layer 1 appears exactly once, Layer 2 names the role, Layer 3 is present, and
  the version is stamped.
- The prompt's delegation statement equals the runtime predicate
  (`subagentMayDelegate`) for that role.
- A capability count is present (derived from a real permission evaluation).

| Behaviour | Expected | Actual | Result |
| --- | --- | --- | --- |
| Every major role composes core+role+runtime | present and unique | present, unique | PASS |
| Delegation text matches runtime per role | equal | equal for all six | PASS |
| Prompt version stamped | `argus.prompt.v1` | stamped | PASS |

## 6. Acceptance criteria

| Criterion | Status | Evidence |
| --- | --- | --- |
| AC4.1 Role prompt loading | PASS | live check: core+role+runtime per role; authority-coordinator registered in-repo; `agent.test.ts` |
| AC4.2 Child operating instructions | PASS (prompt) | role contract states collaboration, capability discovery (`argus-capabilities`), delegation rights, completion/handover; core states failure reporting + evidence. A natural-language "child explains" model turn was not run (see limitations) |
| AC4.3 Restricted agent | PASS | `subagentMayDelegate` used by prompt and runtime; recon/verifier/reporter contract says "NOT authorised to delegate" (unit test) |
| AC4.4 Context injection | PASS | `renderRuntimeContext` carries session/engagement/target/parent/depth/tools; unbound session told "no engagement" (unit tests) |
| AC4.5 Prompt auditability | PASS | `ARGUS_PROMPT_VERSION` stamped on session metadata `argus.promptVersion`; unit + live check |
| AC4.6 No accidental duplication | PASS | core appears exactly once per composition (unit + live check); Layer 4 owned by the task tool, not duplicated here |

## 7. Remaining limitations

- **No live natural-language model turn.** AC4.2's "a child can explain how to…"
  is proven by the effective prompt content and the runtime permission record,
  not by a live LLM reply; no model provider was configured in this environment.
  This is the same limitation carried from M1–M3.
- **AC4.5 records the version, not a full composition snapshot.** The session
  metadata carries `argus.promptVersion`; the full effective prompt text is not
  persisted per turn (it can be re-derived deterministically from the version +
  role + runtime context).
- The authority-coordinator's permission block is the role-level default; a
  user-level `agent/authority-coordinator.md` still overrides the prompt (by
  design, to preserve customization).

## 8. Regression assessment

- `test/agent/agent.test.ts` (43 pass): all existing agent registrations and
  permissions unchanged; the only fixture edit was adding `authority-coordinator`
  to the "disable all primary agents" list because it is a new mode-`all` agent.
- `test/agent/plan-mode-subagent-bypass.test.ts` and `security-roles.test.ts`
  (71 pass together with agent.test): delegation/permission policy intact.
- `test/session/prompt.test.ts`: only the six documented baseline failures; the
  prompt composition change added no new failure.
- Task/supervision and capability suites (63 pass): the shared delegation
  predicate change broke nothing.

## 9. Independent review

Not yet performed for this milestone. Requested — this touches delegation
authorization and the system prompt, so it warrants Verifier review before
Milestone 5.

## 10. Milestone verdict

**IMPLEMENTED — MERGED INTO MASTER; FRESH INDEPENDENT LIVE REVIEW NOT RUN IN FINAL INTEGRATION.** All six acceptance criteria are
met at the level of prompt composition and runtime permission agreement, with the
live-turn limitation stated above. Milestone 5 has not been started.

---

## 11. Corrective pass — verifier findings on `91150df7`

Request-changes review found two P1 gaps: the delegation predicate used
`some(non-deny)` instead of the evaluator's `findLast` precedence and ignored
session-level restrictions, and the production runtime-context call omitted
delegation depth and the permitted/denied tool sets. Both are fixed.

### AC4.3 — the contract is now derived from the effective ruleset

- `subagentMayDelegate(role)` is no longer `some(rule => rule.permission ===
  "task" && action !== "deny")`. It resolves each declared `task` pattern with
  `Permission.evaluate("task", pattern, role.permission)` (findLast precedence),
  so `[task allow, * deny]` resolves to deny (no grant), a pattern-scoped
  `task: { "*": deny, executor: allow }` still delegates, and a role with no
  `task` rule does not delegate (the runtime derives `task: deny`).
- `renderRoleContract` and `composeArgusInstructions` take the **effective
  ruleset** (agent rules merged with `session.permission`), which
  `session/prompt.ts` now passes. A session-level deny therefore wins in the
  contract just as it wins at runtime.
- State is tri-valued: `allow` / `ask` / `deny` from `effectiveSurface`, and an
  `ask` permission is never described as unconditional ("requires your approval").
- `effectiveSurface(rules, extraTools?)` counts registry tools plus the builtin
  tools the model can call, so a builtin deny (for example session `bash: deny`)
  appears in the Permitted/Denied lists.

### AC4.4 — production runtime context supplies the real fields

`session/prompt.ts` now populates, from live state rather than defaults:

- **delegation depth** — walked from the real session parent chain (bounded 64);
- **remaining delegation budget** — `delegation.max_depth` setting minus depth,
  via `resolveSetting`;
- **permittedTools / deniedTools** — from `effectiveSurface(effectiveRules,
  Object.keys(tools))`.

An integration assertion in `test/session/prompt.test.ts` (`[M4] the assembled
ARGUS_MODE system prompt carries the runtime contract`) runs the actual
`prompt.loop` with `ARGUS_MODE=1` and inspects the system message the model
receives, proving Layer 1/2/3, the version, and a session-level `bash` deny all
present in the production composition.

### AC4.5 — prompt auditability by content, not only a manual version

`promptFingerprint(rolePrompt, composed)` (sha256, 16 hex chars) is stamped in
session metadata as `argus.promptFingerprint` alongside `argus.promptVersion`.
A role-prompt or user-override change alters the fingerprint, so the recorded
identity distinguishes it — a bumped global version alone could not.

### Corrected tests (replacing the circular ones)

`test/argus/unit/prompt-layers.test.ts` (9 tests) now asserts the contract
against `Permission.evaluate` independently — conflicting rules, a session deny
overriding a role allow, an `ask` permission, a wildcard deny, surface count
re-projection, and the fingerprint change on a role-prompt/permission change.

`test/argus/unit/prompt-layers-live.test.ts` (LIVE CHECK 4, 2 tests) launches
all seven roles (`authority-coordinator`, `attacker`, `recon`, `vuln-scan`,
`verifier`, `code-refactor`, `reporter`), walks a real session tree to obtain
delegation depth, compares each prompt statement with the evaluator's own
verdict, and enforces one permitted and one denied tool per role.

### Evidence

- `prompt-layers.test.ts` + `prompt-layers-live.test.ts`: 11 pass (107 expects).
- `[M4]` integration assertion: pass.
- Regression suites: `agent.test.ts` + `plan-mode-subagent-bypass.test.ts` +
  `security-roles.test.ts` + `task.test.ts`: 82 pass; prompt composition 29
  pass; `bun typecheck` clean.
- `test/session/prompt.test.ts`: the six documented baseline failures plus
  load-sensitive 3000ms timing flakes that vary run-to-run; each passes in
  isolation and the same count reproduces with the milestone change stashed, so
  they are pre-existing, not a regression.

Milestone 4 remains **awaiting independent re-review**; Milestone 5 not started.

---

## 12. Corrective pass 2 — remaining partial criteria

The reassessment left two partials: AC4.3 (a scoped delegation grant naming a
nonexistent subagent could still be reported as a delegation right) and AC4.4
(direct-child capacity missing from the runtime context).

### AC4.3 — scoped delegation must name a real subagent

`subagentMayDelegate` now takes the real callable subagent names. The runtime
asks for delegation permission with `patterns: [subagentType]`, so the contract
is evaluated the same way: a `task: { ghost: allow }` grant is only a delegation
right if one of the actual subagent names resolves to allow. A grant naming a
nonexistent target is not reported as authorisation.

`session/prompt.ts` supplies `subagentNames` from `agents.list()` (non-hidden
agents). `renderRoleContract`/`composeArgusInstructions` thread it through.

### AC4.4 — direct-child capacity

`session/prompt.ts` now computes `remainingDirectChildren` =
`delegation.max_direct_children` (via `resolveSetting`) minus the session's
current children (`sessions.children`), and Layer 3 renders it as
"Remaining direct children: N".

### Tests added

- `prompt-layers.test.ts`: "a scoped delegation grant naming a nonexistent
  subagent is not reported as a delegation right" and "runtime context carries
  remaining direct-child capacity" (11 tests in the file, 13 with the live check).
- `[M4]` integration assertion extended: the production system prompt now also
  contains "Remaining direct children:" and "Remaining delegation budget:".

### Evidence

- `prompt-layers.test.ts` + `prompt-layers-live.test.ts`: 13 pass (111 expects).
- `[M4]` integration: pass (8 expects).
- Regressions: agent + plan-mode + security-roles + live check 74 pass;
  task + capabilities 43 pass; `bun typecheck` clean.

Milestone 4 remains **awaiting independent re-review**; Milestone 5 not started.

---

## 13. Corrective pass 3 — prompt/runtime agreement on callable agents and capacity

Two P2 findings from the `a71d31aa` review: the prompt's callable-subagent list
and TaskTool's admission disagreed about hidden agents, and the remaining
delegation capacity was computed from a different source than the Python
DelegationAuthority.

### Hidden-agent eligibility is now one shared rule

- Added `isCallableSubagent(agent)` in `agent.ts` (a hidden agent is a system
  helper, never a spawnable subagent).
- TaskTool admission now rejects a hidden `subagent_type` by that same
  predicate (`!isCallableSubagent(next)` -> fail), so a permission grant naming
  `title`/`summary`/`compaction` does not make it spawnable.
- The prompt's `subagentNames` list uses `isCallableSubagent`, so the prompt and
  the runtime read exactly the same eligibility rule.

### Delegation capacity from the same authority that enforces it

- New read-only Python lifecycle command `capacity`
  (`argus-workers/tools/collaboration_tool.py`) returning the
  `DelegationAuthority`'s own `limits()` (`max_depth`, `max_direct_children`,
  config source) and `store.count_children` called with `transaction()` — the
  same table and config resolution the admission check uses, not session rows or
  the TUI setting resolver.
- New TypeScript bridge `readDelegationCapacity` in `collaboration-lifecycle.ts`.
- `session/prompt.ts` now reads capacity from that bridge and supplies
  `remainingDirectChildren` and the depth budget from it. When the read fails it
  renders **"Remaining direct children: unknown"** rather than assuming zero
  children, so a failed lookup cannot be presented as available capacity.

### Tests and evidence

- `prompt-layers.test.ts` now 13 tests (hidden-agent eligibility both sides;
  capacity unknown rendering).
- New Python test `test_lifecycle_capacity_reports_authority_limits_and_child_count`
  (authority limits + real child count from `collab_agents`).
- New `task.test.ts` case "rejects a hidden system agent as a subagent type".
- `bun typecheck` clean.
- Focused suites: prompt-layers(13)+live(2)+task+plan-mode+security-roles = 66
  pass; Python `test_collaboration_corrective.py` + `test_collaboration_runtime.py`
  = 57 pass.
- Committed evidence logs refreshed: `milestone-4-evidence/corrective-tests.txt`
  (15 pass, 115 expects) and `tests.txt`.

Milestone 4 remains **awaiting independent re-review**; Milestone 5 not started.

---

## 14. Corrective pass 4 — capacity state and authority depth

Two P2 findings from the `0a81774d` review.

### P2-1 — capacity state is explicit, not conflated

`ArgusRuntimeContext.capacityState` is now one of `available | unavailable |
not_applicable`:

- **not_applicable** — no engagement is bound to this session. TaskTool skips
  collaboration registration without an engagement, so no delegation-authority
  limit applies on that path. The prompt now says "Delegation capacity: not
  applicable (no engagement is bound …)" and never claims a failed lookup or
  that the authority will refuse.
- **unavailable** — a bound engagement whose authority capacity could not be
  read. This is the only case that says the data could not be read and that the
  authority will refuse past its limit.
- **available** — the authority data was read (remaining direct children from
  its `collab_agents` count).

### P2-2 — depth from the authority's persisted record

The Python `capacity` command now also returns the session agent record's
persisted `depth` (the exact value the authority adds 1 to in
`child_depth = parent["depth"] + 1`) and `remaining_depth = max_depth - depth`.
`session/prompt.ts` no longer walks the OpenCode session tree for depth nor
falls back to the TUI `resolveSetting` for the budget: it uses the authority
record's `depth` / `remaining_depth`, and renders the budget as unknown when the
read failed.

### Tests

- `prompt-layers.test.ts`: "bound-session capacity lookup failure is rendered as
  unknown" and "an unbound session is 'not applicable', not a failed authority
  lookup" (14 tests in file).
- New `test/argus/unit/engagement/delegation-capacity.test.ts` exercises the real
  Python authority via the bridge: limits (4/2), persisted depth 1,
  remaining_depth 3, then two children → remaining_direct_children 0.
- Python `test_lifecycle_capacity_reports_authority_limits_and_child_count` now
  asserts `depth == 1` and `remaining_depth == 3`.
- `[M4]` integration assertion updated: the unbound production prompt must say
  "Delegation capacity: not applicable".

### Evidence

- prompt-layers(14)+live(2): 16 pass; delegation-capacity: 2 pass; task hidden
  agent + M4 integration: 2 pass; plan-mode+security-roles: 29 pass.
- Python collaboration suites: 57 pass.
- Refreshed `milestone-4-evidence/corrective-tests.txt` now includes the
  TaskTool hidden-agent test and the raw Python 57-pass output.

Milestone 4 remains **awaiting independent re-review**; Milestone 5 not started.

---

## 15. Corrective pass 5 — the no-record root state, and evidence cleanup

One P2 from the `4a702986` review plus two evidence/test-coverage items.

### A bound session with no authority record yet

A bound root reaches its first prompt before its first delegation creates the
root collaboration record (`root_for_session` -> `create_root` at depth 0). The
capacity command previously returned `success: true`, the configured limits,
and `depth: null` — so `session/prompt.ts` set `capacityState = "available"`,
`remainingDirectChildren = max`, and omitted depth/budget entirely.

Now:

- The Python `capacity` command returns **`record_found`** (`row is not None`)
  truthfully, alongside `depth`/`remaining_depth` (still `None` when no record).
- `session/prompt.ts` recognises the pending-root state: `record_found === false`
  means the authority will create this session as a root at depth 0, so the
  effective depth is 0 and the budget is `max_depth`. It supplies those with
  `depthBasis = "root_effective"` (distinct from a persisted `"record"`).
- If the authority returns a capacity object whose depth still cannot be
  established (`depth === null` with `record_found` true), `depthBasis =
  "unknown"` and the contract renders "Delegation depth: unknown … do not assume
  a root" and the budget as unknown — never a silently omitted budget labelled
  available.

Contract (`renderRuntimeContext`): `depthBasis` labels the effective-root depth
("Delegation depth: 0 (effective root — no collaboration record yet …)") and
renders unknown depth when the authority depth cannot be established.

### Tests

- `delegation-capacity.test.ts`: replaced the empty-id "failure" test with a
  **real bridge failure** for a valid bound session (nonexistent interpreter ->
  `undefined`), and added **"a bound root session with no authority record yet
  reports no record (record_found=false)"** (limits reported, depth null).
- `prompt-layers-live.test.ts`: replaced the obsolete "delegation depth is walked
  from the real session tree" test with an **authority-backed** one that
  registers a root and a child through the real Python DelegationAuthority and
  asserts the bridge reports depth 2 / remaining_depth 1, and the composed
  prompt renders them.
- `prompt-layers.test.ts`: added the effective-root rendering case and the
  "depth unknown, not a root" case (16 tests in file).
- Python capacity test asserts `record_found is True`.

### Evidence

- prompt-layers(16)+live(2): 18 pass; delegation-capacity: 3 pass; task hidden +
  M4 integration: 2 pass; Python collaboration suites: 57 pass.
- `milestone-4-evidence/corrective-tests.txt` refreshed with all of the above
  (the obsolete session-tree test and its pass line are gone).

Milestone 4 remains **awaiting independent re-review**; Milestone 5 not started.

---

## 16. Corrective pass 6 — test isolation, pending-root integration, LIVE CHECK 4

Four items from the `46dc7ba5` review.

### 1. Test environment cleanup (prompt-layers-live.test.ts)

The old `saved = { ...process.env }` + `if (saved[key] === undefined) delete` never
restored values. Now the test snapshots the previous value of **every ARGUS_\*
key it writes** (`const previous = new Map(modified.map(k => [k, process.env[k]]))`)
and in `finally` puts the old value back when there was one, deleting only keys
that were originally absent. Verified with a post-test check that no ARGUS_\* DB
variable still points into the deleted temp dir.

### 2. Pending-root production mapping integration test

New `[M4] a bound session before its first delegation gets the effective root
depth and budget` in `test/session/prompt.test.ts` drives the **real SessionPrompt**
with a bound session (metadata engagement binding) and NO collaboration record,
then inspects the actual system prompt sent to the model:
`Delegation depth: 0 (effective root…`, `Remaining delegation budget: 3`,
`Remaining direct children: 5`, and the effective-root explanation — the exact
`record_found === false` → depth 0 / max_depth / `depthBasis=root_effective`
mapping in `session/prompt.ts`.

### 3. LIVE CHECK 4 — natural-language role turns

New `[M4] LIVE CHECK 4 — every major role runs a real model turn with its contract
and matching tools` in `test/session/prompt.test.ts`: for all seven roles
(authority-coordinator, attacker, recon, vuln-scan, verifier, code-refactor,
reporter) it runs a real `prompt.prompt` + model turn through the test LLM server,
asserts the model received core + role + runtime layers, and that the tool
manifest offered to the model contains no tool the role's effective permission
denies (with the runtime's `edit`→`write`/`apply_patch` mapping and pattern-scoped
grants accounted for). This is the programme's LIVE CHECK 4 at the model-turn
level (mock provider; no paid provider needed).

### 4. Evidence

- `corrective-tests.txt` refreshed and now contains the raw `test/tool/task.test.ts`
  hidden-agent test output (with the `test/tool/task.test.ts` path), the three
  `[M4]` production integration tests, prompt-layers(16)+live(2), delegation
  capacity(3) and the Python 57-pass block.
- `tests.txt` is now clearly labelled **HISTORICAL BASELINE — superseded** at the
  top, so its obsolete session-tree line cannot be mistaken for a current run.

### Self-contained interpreter

A shared `test/argus/unit/helpers/argus-python.ts` (`resolveTestPython`) resolves
the Python interpreter for worktree tests (configured → worktree venv → main
checkout's argus-workers venv), so these tests no longer require `ARGUS_PYTHON`
to be exported. Verified with `env -u ARGUS_PYTHON`: prompt-layers+live+capacity 21
pass, `[M4]` integration 3 pass.

Milestone 4 remains **awaiting independent re-review**; Milestone 5 not started.

---

## 17. Corrective pass 7 — real-model LIVE CHECK 4 and the evidence log

Two items from the `3ea5cc7e` review.

### LIVE CHECK 4 — a real model turn per role

The programme requires each role to explain its responsibility and its
boundaries. The earlier check used the harness's `TestLLMServer` (a canned
reply); that proved the pipeline delivered the contract, not that a model could
follow it.

A gated real-model test now exists in `test/session/prompt.test.ts`:
`[M4] LIVE CHECK 4 (real model) — each role states its role and boundaries`.
It uses **the model the user already has configured** (`~/.config/opencode/opencode.json`,
here the `refuseless` provider, `qwen4-35b-abliterated`) — no provider or key is
hard-coded in the test, and the provider block is copied into the isolated test
config at runtime. It is skipped unless `ARGUS_LIVE_MODEL=1` and
`ARGUS_TEST_ALLOW_LIVE_LLM=1` (the harness blocks live provider calls otherwise).

Result — seven roles, real inference, every reply accurate and consistent with
the runtime permission surface (`delegate=true` only for authority-coordinator
and attacker):

| role | delegate (runtime) | model's stated boundary |
| --- | --- | --- |
| authority-coordinator | true | plans/delegates/supervises; no out-of-scope probing, no self-merge |
| attacker | true | exploitation within scope; no destructive action without approval |
| recon | false | read-only recon; **not allowed to delegate**, no edits/state changes |
| vuln-scan | false | scanners only; **not allowed to delegate**, no edits |
| verifier | false | reproduces/evidences findings; **not allowed to delegate**, no edits |
| code-refactor | false | repairs Argus; no merge/push; **not allowed to delegate** |
| reporter | false | reports into evidence/reports only; **not allowed to delegate** |

Raw transcript: `docs/milestones/milestone-4-evidence/live-check-4-real-model.txt`
(pass, 1 test, 0 fail, ~38 s).

The mock-provider test was renamed to what it actually is:
`[M4] every major role reaches the pipeline with its contract and a
permission-consistent tool manifest (mock provider)`.

### Evidence log

`corrective-tests.txt` is regenerated with **per-file sections**, each carrying
its own named cases and counts, so no total is unexplained:

- `prompt-layers.test.ts` — 16 pass
- `prompt-layers-live.test.ts` — 2 pass (authority-backed depth)
- `delegation-capacity.test.ts` — 3 pass
- `task.test.ts` hidden-agent — 1 pass
- `prompt.test.ts` `[M4]` (unbound, pending root, mock-provider roles) — 3 pass
- Python collaboration suites — 57 pass

Milestone 4 remains **awaiting independent re-review**; Milestone 5 not started.
