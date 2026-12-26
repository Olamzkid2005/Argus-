# Milestone 2 — corrective work for review findings F1–F5

Date: 2026-12-26
Branch: `remediation/programme-2026-12-26`
Base reviewed commit: `fa1f7c36` (Milestone 2)
Scope: Milestone 2 only. Milestone 3 was not started.

The independent review rejected `fa1f7c36` with five findings. This change fixes
all five in the runtime, adds a regression test for each one, and keeps every
existing test passing.

---

## 1. What changed

### F1 (P1) — parent agent restrictions were lost

`deriveSubagentSessionPermission` copied only the parent agent's `edit` denies.
Every other parent agent `deny` or `ask` rule disappeared when a child was
spawned.

Now it copies **all** parent agent `deny` and `ask` rules with their patterns,
plus the parent session's `deny`, `ask` and `external_directory` rules. The
runtime merges `merge(agent.permission, session.permission)` and resolves with
`findLast`, so the copied restrictions win over a broader child role.

One exception keeps the existing `#26700` contract: when the child role declares
its own named `allow` for a restricted tool, that role's rules govern the tool.
A coordinator's self-restriction (`"*": "deny"`, or a delegation allowlist) must
not erase a specialist child's declared permissions. The implicit
`"*": "allow"` default does not count as a declaration.

### F2 (P1) — `list` returned the whole engagement

`list_subagents` now accepts `descendant_of`. The task tool passes the caller's
session id. The store walks the recorded parent links:

- a root coordinator sees every descendant;
- a child sees only its own subtree;
- a sibling branch is never visible.

The walk stops on a cycle or a missing link and fails closed. With no
`descendant_of`, the old behaviour is unchanged.

### F3 (P2) — the child's tool grant was never persisted

The task tool computed no `tool_authorization`, so `DelegationAuthority`
inherited the parent coordinator's `["*"]` grant for every child.

The new `effectiveToolAuthorization` reads the child's complete ruleset (role
rules, then derived restrictions). A resolved wildcard allow becomes `["*"]`;
otherwise only unscoped `allow` rules are recorded, so a pattern-scoped grant
never widens into a full tool. The value is passed to both `register` calls
(normal task and replacement).

### F4 (P2) — a resolved `success: false` was silent

The collaboration bridge resolves parsed JSON even when the update was refused.
`collaborationBestEffort` now inspects the result and reports a warning through
the same `reportBestEffortFailure` path as a rejected promise.

### F5 (P2) — the coordination note ignored the role rules

`effectiveCanDelegate` evaluated only the derived ruleset plus toggles. A role
that explicitly denies `task` was still told "You may spawn your own
subagents".

It now evaluates the child role's ruleset first, then the derived rules, then
the toggles — the same order as the runtime.

---

## 2. Tests

New and extended tests:

| Finding | Test |
| --- | --- |
| F1 | `test/agent/plan-mode-subagent-bypass.test.ts` — "F1. parent agent deny and ask rules survive into the child ruleset" |
| F2 | `test/tool/task-hierarchy.test.ts` — AC2.1 now asserts a child's `list` shows only its grandchild and the coordinator's shows all three; `argus-workers/tests/test_autonomous_supervision.py` — `test_m2_list_is_scoped_to_the_callers_descendant_tree` |
| F3 | `test/tool/task-hierarchy.test.ts` — stored grants: recon is a named list without `*` or `sqlmap`; attacker is `["*"]`; `test/tool/task-delegation-note.test.ts` unit cases |
| F4 | `test/tool/task-hierarchy.test.ts` — "F4. a resolved collaboration success=false is reported, not silently swallowed" (injects a wrapper Python that returns `{"success": false}` for the `completed` event) |
| F5 | `test/tool/task-delegation-note.test.ts` — role `task: deny` with a broader allow is not told it may delegate |

Evidence: `docs/milestones/milestone-2-evidence/corrective-tests.txt` —
`bun typecheck` exit 0; 23/23 bun tests pass; 25 passed, 1 skipped (PostgreSQL)
in the supervision suite.

`test/argus/unit/argus-collaboration-sharing.test.ts` and the broader task and
supervision batches from Milestone 2 were re-run and still pass.

---

## 3. What is not verified

- No live TUI model turn was run: no LLM provider is configured in this
  environment. The F2/F3/F4 evidence comes from the real `TaskTool` driving the
  real `Session` service and the real Python store, not a mock, but it is not a
  model conversation.
- No independent Verifier re-review was performed: the harness reports
  "Subagents run on the free Particle model, or with credits". The change is
  permission-sensitive, so that review is still required before acceptance.

---

## 4. Verdict

**CORRECTIVE WORK COMPLETE — PENDING INDEPENDENT RE-REVIEW.**

F1–F5 are fixed in the runtime, each has a regression test, and no existing test
was weakened or deleted.

---

## 5. Round 2 — independent re-review of `fd3ca6b2`

The re-review accepted F2, F4 and F5 but kept F1 and F3 open. This round fixes
those two without changing the accepted findings.

### F1 (P1) — the exception was too broad

`childExplicitlyGrants` previously treated any named allow in the child's
merged ruleset as an explicit role grant. Every real agent carries default
named allows (`read: allow`), so a restricted coordinator's `"*": "deny"` was
discarded for `general`. Its built-in `"*": "allow"` then returned.

Fix:

- `agent.ts` now records each built agent's **role-declared rules** (its
  security role, built-in role, or configured agent permission) in a
  `WeakMap`, with the shared built-in defaults and the global user policy
  removed. `declaredRolePermission(agent)` exposes it.
- `deriveSubagentSessionPermission` uses only those role rules for the
  exemption. Agents not built by the Agent layer (manual test agents) fall
  back to their whole ruleset, which is role-only.
- A parent restriction with a non-wildcard pattern (`bash: { "git push *": "deny" }`)
  is **always** forwarded. Only a whole-tool restriction (`pattern: "*"`)
  yields, and only when the child role itself declares the matching grant
  (or an explicit `"*": "allow"`).
- `external_directory` rules are path ceilings, not tool grants; they do not
  trigger the exemption.

Result for the two cases raised:

- Case A: a parent `bash: { "git push *": "deny" }` survives into the real
  `explore` child even though `explore` allows `bash`.
- Case B: a coordinator `{ "*": "deny", task: { general: "allow" } }` keeps
  `general` denied for read, grep, bash and edit. `#26700` still holds for
  roles that do declare their own grants (tested with real `attacker`).

### F3 (P1) — grant computed from rule presence, not resolved verdict

`effectiveToolAuthorization` no longer inspects wildcard or named allow rules.
It now:

1. Builds the candidate tool set from the registered tools the caller supplies
   (the live `ToolRegistry.ids()` plus MCP tool ids, passed in the tool context
   by `SessionTools.resolve`; a built-in + registry-spec fallback otherwise)
   and from every tool name the ruleset names (so a named deny cannot hide
   behind a wildcard).
2. Evaluates each candidate with `Permission.evaluate(name, "*", rules)`
   against the full ordered ruleset. Edit-family tools (`edit`, `write`,
   `apply_patch`) resolve through the `edit` permission, as
   `Permission.disabled` does.
3. Includes only tools whose resolved action is `allow`. `ask` is never turned
   into `allow`; a later parent restriction removes an earlier allow.
4. Returns `["*"]` only when the resolved wildcard verdict is allow **and**
   every candidate resolves to allow. A wildcard allow plus a named denial is
   never `*`.

One Python change supports the empty case: `DelegationAuthority.delegate` now
keeps an explicit empty grant (`tool_authorization=[]`) as "no tools". Omitting
`tool_authorization` (`None`) still inherits the parent's grant, as before, so a
child whose permissions deny every tool is no longer stored with the parent's
`["*"]`. `resolve_handle` no longer converts `[]` to `None`.

### Tests added in this round

| Area | Test |
| --- | --- |
| F1 | `plan-mode-subagent-bypass.test.ts` — restricted coordinator vs real `general` (Case B); pattern-scoped bash deny vs real `explore` (Case A); controller self-restriction vs real `attacker` (#26700) |
| F1 + F3 integration | `task-hierarchy.test.ts` — a real configured `restricted-coordinator` agent delegates through the real `TaskTool` to `general`; the child ruleset denies read/bash/edit, the stored grant is `[]`, and the grandchild spawned from that child also denies read/bash/edit with grant `[]` |
| F3 unit | `task-delegation-note.test.ts` — wildcard allow + named deny; named allow overridden by derived deny; ask not allow; wildcard with named deny does not collapse; pure wildcard does collapse; edit-family mapping |
| F3 persistence | `test_collaboration_corrective.py` — explicit empty grant authorizes no tools and does not inherit the parent's `*` |

Evidence: `docs/milestones/milestone-2-evidence/corrective-2-tests.txt` —
`bun typecheck` exit 0; 32/32 tests in the three task/agent files; 91/91
regression batch; 25/25 doctor; 81 passed, 1 skipped (PostgreSQL) in pytest.

### Still not verified

- No live TUI model turn (no LLM provider configured here).
- No independent Verifier re-review of this round yet.

---

## 6. Round 3 — re-review of `23eb16ec`

The re-review accepted the F3 calculation and the explicit-empty grant, but kept
F1 open for one edge case: the exception for the parent wildcard restriction
(`"*": "deny"`) was true for **any** named role grant. A custom child built on
the shared defaults (`"*": "allow"`) with a single `httpx: "allow"` then lost
the parent's wildcard deny and regained read, bash and edit.

### Fix

- A parent wildcard restriction (`permission: "*"`, `pattern: "*"`) is now
  exempt only when the child ROLE itself declares `"*": "allow"` (for example
  `attacker`). A single named grant no longer drops it.
- When the parent wildcard restriction is forwarded, the child role's declared
  named grants are restated **after** it, each with its own pattern. Only those
  grants survive the wildcard; the inherited `"*": "allow"` default and every
  other tool stay denied.
- A pattern-scoped role grant (`bash: { "git *": "allow" }`) is restated with
  its pattern, so it never becomes a whole-tool grant:
  `Permission.evaluate("bash", "*", rules)` stays deny.
- Pattern-scoped parent restrictions still come after the restated grants, so a
  narrower parent policy (`bash: { "git push *": "deny" }`) still wins.

### Tests added

| Area | Test |
| --- | --- |
| F1 (real Agent layer) | `plan-mode-subagent-bypass.test.ts` — configured `limited-executor` with defaults + `httpx`/`task` allow under a `*: deny` coordinator: `httpx`/`task` allow; read, bash, edit, sqlmap and the edit-family tools deny |
| F1 pattern-scoped child grant | `plan-mode-subagent-bypass.test.ts` — configured `pattern-grant-executor` with `bash: { "git *": "allow" }`: `git status` allow, `rm -rf /` deny, `bash *` deny, read deny |
| F1 + F3 integration (real TaskTool) | `task-hierarchy.test.ts` — restricted coordinator delegates to `limited-executor` through the real TaskTool: `httpx`/`task` allow, read/bash/edit deny, persisted grant is exactly `["httpx","task"]` (never `*`); a grandchild `general` spawned from that child denies read/bash/edit/httpx and stores `[]` |
| F3 unit | `task-delegation-note.test.ts` — pattern-scoped role grant does not survive a parent wildcard deny as a full tool |

Evidence: `docs/milestones/milestone-2-evidence/corrective-3-tests.txt` —
`bun typecheck` exit 0; 36/36 in the three task/agent files; 116/116 regression
batch + doctor; 56/56 pytest (collaboration corrective + runtime).

Still not verified: no live TUI model turn (no LLM provider here); no
independent re-review of this round yet.

---

## 7. Round 4 — re-review of `6ae579cc`

A fourth review rejected `6ae579cc` with two F1 edge cases:

- **F1-A**: a pattern-scoped child grant (`bash: { "git *": "allow" }`)
  cancelled a parent whole-tool bash deny; the child got `git *` allow while
  the tool itself was denied.
- **F1-B**: restating raw role allow rules ignored later deny/ask rules in the
  same role, so a configured override (`vuln-scan`: `bash: "deny"`) was dropped
  from the derived ruleset and bash appeared allowed.

### Fix

- `subagent-permissions.ts`:
  - `roleAllowsWholeTool` resolves the role's `"*"` pattern through
    `Permission.evaluate(P, "*", roleRules)` (excluding `external_directory`),
    so only a role that resolves the whole tool to allow (for example
    `attacker` with `"*": "allow"`) exempts a parent restriction.
  - `childExplicitlyGrants` keeps pattern-scoped parent restrictions dominant: a
    parent wildcard restriction yields only to a role that resolves `"*"` to
    allow; a named parent restriction yields only to a role that resolves that
    whole tool to allow. A pattern-scoped child grant never exempts a parent
    whole-tool deny.
  - `effectiveRoleGrants` restates a role allow rule only when the role's own
    full ruleset resolves that permission/pattern to `"allow"` (so a later role
    deny/ask wins), deduplicates, and excludes `"*"` and `external_directory`.
    Grants shadowed by a forwarded whole-tool restriction are filtered by
    `declaredGrants`.
- Resulting order: whole-tool exemptions, declared/restated grants,
  pattern-scoped grants, forwarded session rules, default todowrite/task
  denies.

### Tests added

| Area | Test |
| --- | --- |
| F1-A (real Agent layer) | `plan-mode-subagent-bypass.test.ts` — configured `pattern-grant-executor` (`bash: { "git *": "allow" }`) under a coordinator with `bash: "deny"`: `git status` allow, `rm -rf /` and `bash *` deny, grant has no bash/`*` and keeps read |
| F1-B (real Agent layer) | `plan-mode-subagent-bypass.test.ts` — configured `vuln-scan` with `bash: "deny"` under a `*: deny` coordinator: bash deny, read/grep allow, grant has no bash/`*` |
| F1-A unit | `task-delegation-note.test.ts` — a parent whole-tool bash denial keeps a pattern-scoped child grant scoped (grant is `["read"]`) |

Evidence: `docs/milestones/milestone-2-evidence/corrective-4-tests.txt` —
`bun typecheck` exit 0; 39/39 in the three task/agent files; 116/116 regression
batch + doctor; 82/82 pytest (collaboration corrective + runtime + supervision).

Still not verified: no live TUI model turn; no independent re-review of this
round yet.

---

## 8. Round 5 — re-review of `d30ecb7a`

The fifth review accepted F1-A and the exact-pattern override case, but kept
F1-B open for overlapping patterns. A child role declaring
`bash: { "git *": "allow", "git push *": "deny" }` under a parent
`bash: "deny"` still had `git push origin` allowed: `effectiveRoleGrants`
tested each allow's own pattern string (`"git *"`) against the role rules,
and the later `"git push *"` deny does not match that literal string. The
broad grant was therefore restated after the parent deny and won at runtime.

### Fix

- `subagent-permissions.ts`: `effectiveRoleGrants` is replaced by
  `roleRestatements(roleRules, wholeTool)`.
  - It collects the tools affected by forwarded parent whole-tool
    restrictions (or every tool the role names when the parent denies `*`).
  - For each affected tool that the role allows, it replays the role's own
    applicable rules (the tool's rules and wildcard `*` rules) in their
    original order, after the forwarded restriction.
  - A restated allow keeps its pattern, and a later role deny or ask still
    shadows it because it appears later in the replay. `git *` allow followed
    by `git push *` deny therefore yields `git status` allow, `git push origin`
    deny, `rm -rf /` deny and whole-tool `bash` deny.
  - Wildcard `*` deny/ask rules are replayed scoped to the affected tool so
    they cannot alter an unaffected tool. Wildcard `*` allow rules are not
    replayed (they already exempt the parent restriction through
    `childExplicitlyGrants`, and replaying them would widen the grant).
  - A tool with no role allow rule gets no restatement, so the parent
    whole-tool restriction stays in force.

### Tests added

| Area | Test |
| --- | --- |
| F1-B overlapping deny (real Agent layer) | `plan-mode-subagent-bypass.test.ts` — configured `overlap-grant-executor` (`bash: { "git *": "allow", "git push *": "deny" }`) under a parent `bash: "deny"`: `git status` allow; `git push origin`, `rm -rf /` and whole-tool `bash` deny; persisted grant has no `bash` and no `*`, and keeps `read` |
| F1-B overlapping ask (real Agent layer) | `plan-mode-subagent-bypass.test.ts` — configured `overlap-ask-executor` (`bash: { "git *": "allow", "git push *": "ask" }`) under a parent `bash: "deny"`: `git status` allow; `git push origin` ask; `rm -rf /` and whole-tool `bash` deny |
| F1-B overlapping deny (real TaskTool) | `task-hierarchy.test.ts` — restricted coordinator (`bash: "deny"`) delegates to `overlap-grant-executor` through the real TaskTool: child session resolves `git status` allow, `git push origin` deny, `rm -rf /` deny, `bash *` deny; stored grant has no `bash` and no `*` and keeps `read` |

Evidence: `docs/milestones/milestone-2-evidence/corrective-5-tests.txt` —
`bun typecheck` exit 0; 42/42 in the three task/agent files; 67/67 agent +
doctor.

Still not verified: no live TUI model turn; no independent re-review of this
round yet.

---

## 9. Round 6 — re-review of `82841e5f`

The sixth review accepted the exact overlapping-pattern fix but kept F1-B
open for wildcard permission names. `roleRestatements` selected role rules
with `rule.permission === permission || rule.permission === "*"`, while
`Permission.evaluate` matches permission names with `Wildcard.match`. A role
rule such as `"ba*": { "git push *": "deny" }` applies to `bash`, but the
replay skipped it. With a role declaring
`bash: { "git *": "allow" }` and `"ba*": { "git push *": "deny" }` under a
parent `bash: "deny"`, the replayed bash allow came last and `git push origin`
resolved to allow.

### Fix

- `subagent-permissions.ts`:
  - New `permissionMatches(tool, permission)` uses `Wildcard.match` (and
    ignores `external_directory`), mirroring the evaluator.
  - `roleRestatements` checks that the role allows the affected tool with any
    matching non-`*` allow rule, then replays every role rule whose permission
    key matches the tool (exact, wildcard permission name such as `ba*`, and
    `*` deny/ask rules) in their original order. A rule whose permission key
    differs from the affected tool is restated with `permission: tool`, so
    `ba*` preserves its precedence for `bash` without widening to other tools.
    Wildcard `*` allow rules are still skipped, and `external_directory`
    rules stay path ceilings.
- `task.ts`: `effectiveToolAuthorization` no longer treats wildcard permission
  names (`ba*`) as candidate tool ids; `Permission.evaluate` applies them to
  each concrete candidate instead, so they are never persisted as a grant.

### Tests added

| Area | Test |
| --- | --- |
| F1-B wildcard-name deny (real Agent layer) | `plan-mode-subagent-bypass.test.ts` — configured `wildcard-name-deny-executor` (`bash: { "git *": "allow" }`, `"ba*": { "git push *": "deny" }`) under a parent `bash: "deny"`: `git status` allow; `git push origin`, `rm -rf /`, `ls` and whole-tool `bash` deny; persisted grant has no `bash`, `ba*` or `*`, and keeps `read` |
| F1-B wildcard-name ask (real Agent layer) | `plan-mode-subagent-bypass.test.ts` — configured `wildcard-name-ask-executor` (`"ba*": { "git push *": "ask" }`): `git status` allow; `git push origin` ask; `rm -rf /`, `ls` and whole-tool `bash` deny; persisted grant has no `bash`, `ba*` or `*`, and keeps `read` |
| F1-B wildcard-name deny (real TaskTool) | `task-hierarchy.test.ts` — restricted coordinator (`bash: "deny"`) delegates to `wildcard-name-deny-executor` through the real TaskTool: child session resolves `git status` allow, `git push origin` deny, `rm -rf /`/`ls`/`bash *` deny; stored grant has no `bash`, `ba*` or `*` and keeps `read` |
| F1-B wildcard-name ask (real TaskTool) | `task-hierarchy.test.ts` — restricted coordinator (`bash: "deny"`) delegates to `wildcard-name-ask-executor` through the real TaskTool: child session resolves `git status` allow, `git push origin` ask, `rm -rf /`/`ls`/`bash *` deny; stored grant has no `bash`, `ba*` or `*` and keeps `read` |

Evidence: `docs/milestones/milestone-2-evidence/corrective-6-tests.txt` —
`bun typecheck` exit 0; 46 pass / 0 fail across the three task/agent files.

Still not verified: no live TUI model turn; no independent re-review of this
round yet.

---

## 10. Round 7 — re-review of `7e88abbe`

The seventh review kept F1-B open for overlapping **wildcard permission
names**. Round 6 matched a wildcard permission key against the affected tool
with `Wildcard.match`, but selected and scoped rules one allow at a time. With
`"b?sh": { "git *": "allow" }` and `"ba*": { "git push *": "deny" }`
under a parent `"*": "deny"`, both keys match `bash`, but `b?sh` and `ba*`
do not match each other as strings. The replay dropped the later `ba*` deny,
so `git push origin` resolved to allow.

### Fix

- `subagent-permissions.ts`:
  - `roleRestatements` now derives targets from each forwarded whole-tool
    restriction:
    - `*` restriction: every role allow permission pattern (including
      wildcard permission names such as `b?sh`);
    - wildcard restriction (`ba*`): every role allow pattern that can overlap
      it;
    - concrete restriction (`bash`): the concrete target when a role allow
      overlaps it.
  - New `hasWildcard`, `permissionOverlaps` and `globsIntersect` (dynamic
    programming over `*` and `?`) decide whether two wildcard permission
    names can match a common tool name.
  - For each target with a role allow, every overlapping role rule is replayed
    in original order: concrete targets are scoped to the target; wildcard
    targets keep the rule's own permission key (so `b?sh`/`ba*` never widen to
    another tool). Global `*` deny/ask rules are replayed scoped to the
    target; global `*` allow rules are skipped.
  - Duplicate restated rules collapse to the **last** occurrence, matching
    `Permission.evaluate`'s `findLast` precedence. Keeping the first
    occurrence dropped a later deny after the scoped global deny and let an
    earlier allow win.

### Tests added

| Area | Test |
| --- | --- |
| F1-B overlapping wildcard names (real Agent layer) | `plan-mode-subagent-bypass.test.ts` — configured `wildcard-overlap-deny-executor` (`"b?sh": { "git *": "allow" }`, `"ba*": { "git push *": "deny" }`) and `wildcard-overlap-ask-executor` (`ba*` `git push *` ask) under a parent `"*": "deny"`: `git status` allow; `git push origin` deny/ask; `ls`, whole-tool `bash` and `read` deny; persisted grant has no `bash`, `b?sh`, `ba*` or `*` |
| F1-B overlapping wildcard names (real TaskTool) | `task-hierarchy.test.ts` — wildcard-denying coordinator (`"*": "deny"`, `task` allow for both children) delegates through the real TaskTool to both executors: child sessions resolve `git status` allow, `git push origin` deny/ask, `ls`/`bash *`/`read` deny; stored grants exclude `bash`, `b?sh`, `ba*` and `*` |

Evidence: `docs/milestones/milestone-2-evidence/corrective-7-tests.txt` —
`bun typecheck` exit 0; 48 pass / 0 fail across the three task/agent files.

Still not verified: no live TUI model turn; no independent re-review of this
round yet.

---

## 11. Round 8 — re-review of `e4226f61`

The eighth review kept F1-B open for **multi-target replay ordering**. Round 7
handled `b?sh` versus `ba*` in isolation, but `roleRestatements` replayed one
target at a time and `push()` removed a duplicate and appended it at the end.
With three rules:

- `b?sh`: `git *` allow;
- `ba*`: `git push *` deny;
- `br*`: `browser *` allow;

and a parent `"*": "deny"`, the targets were `b?sh` and `br*`. Replaying `br*`
pushed the earlier `b?sh` allow after the `ba*` deny, so `git push origin`
resolved to allow again.

### Fix

- `subagent-permissions.ts`:
  - `roleRestatements` now walks the child role's rules once in their original
    order, emitting each rule's scoped form for every allowed affected target.
  - Duplicate restated rules collapse to their last occurrence **in place**
    (keep the index of the last occurrence, filter earlier ones) instead of
    removing and appending. The surviving rule keeps its global position
    relative to every other distinct rule that can match the same concrete
    permission key.

### Tests added

| Area | Test |
| --- | --- |
| F1-B multi-target wildcard replay (real TaskTool) | `task-hierarchy.test.ts` — coordinator `"*": "deny"` delegates to a child with the three rules above: the resulting child session keeps `git status` allow, `git push origin` deny, `ls`/whole-tool `bash`/`read` deny, and the stored grant excludes `bash`, `b?sh`, `ba*`, `br*` and `*` |

Evidence: `docs/milestones/milestone-2-evidence/corrective-8-tests.txt` —
`bun typecheck` exit 0; 49 pass / 0 fail across the three task/agent files.

Still not verified: no live TUI model turn; no independent re-review of this
round yet.
