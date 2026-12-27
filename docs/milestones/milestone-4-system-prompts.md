# Milestone 4 — agent system prompts and operating contracts

Status: implemented on `remediation/programme-2026-12-26`; awaiting independent
review. Built on the existing `agent/prompt/*.txt` role files, the existing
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

**IMPLEMENTED — AWAITING INDEPENDENT REVIEW.** All six acceptance criteria are
met at the level of prompt composition and runtime permission agreement, with the
live-turn limitation stated above. Milestone 5 has not been started.
