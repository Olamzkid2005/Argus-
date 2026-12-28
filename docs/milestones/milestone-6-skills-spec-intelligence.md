# Milestone 6 — skills, SPEC and intelligence integration

Status: implemented on `remediation/programme-2026-12-26` (starting from
`455a6958`, M5 baseline). Implementation commit `9e23104d`, evidence/report
commit `030f3212`, and an independent-review fix commit on the same branch.
**M6 is awaiting independent re-review, is not approved, and has not
progressed to M7.**

> **LIVE CHECK 6 status:** PASSED on 2026-12-28 through the real
> `SessionPrompt` / tool / Python / SQLite runtime path with an isolated
> engagement, seeded SPEC knowledge and a controlled skill library. Raw output
> is in `docs/milestones/milestone-6-evidence/live-check-6.txt`.
>
> **Independent review:** started on revision `030f3212`. The first finding
> (replan path skipped role enforcement and exposed replan skill guidance to
> Code Refactor) is fixed in the follow-up commit with regression tests.
> Re-review is still required, so the milestone verdict remains
> **IMPLEMENTED — AWAITING INDEPENDENT REVIEW**, not `ACCEPTED`.

## 1. Implementation summary

The existing OpenCode filesystem skills and the Argus Skill Intelligence
library are kept as distinct mechanisms and connected through one lifecycle:

- **Discovery and role policy** — added shared role-to-skill-phase policy in
  TS (`src/argus/skills/policy.ts`) and the matching Python policy in
  `argus-workers/supervision/capabilities.py`. Coordinator, attacker, recon,
  scanner and verifier get role-appropriate library phases; generic and
  Code Refactor roles get no security library skills and keep ordinary
  filesystem skills. Relevant candidates rejected by role policy are returned
  with an explanation.
- **Selection and activation** — the Python automatic/intelligence brief
  selects and activates a role-appropriate skill, records the selection/load
  receipt, and reports excluded candidates. TS planning guidance can load the
  exact skill id chosen by the brief (`preferredSkillIds`) instead of running a
  second independent selection. Python `activate_skill` and dispatch of
  `skill-activate` enforce role policy **  before** dedupe lookup or any receipt
  or event write, so an ineligible role cannot reuse another role's receipt.
  The same policy now applies when no role is supplied (default coordinator
  policy) instead of skipping enforcement, and `replan_investigation` passes
  its role into skill selection/activation.
- **Replan role propagation (review fix)** — `replan_investigation` accepts a
  `role`, the `replan` dispatch passes it, and the brief passes the requesting
  role. For roles without library access (for example Code Refactor), the
  brief also strips replan skill activation data, selected skill fields,
  procedures and instructions excerpts as defense in depth.
- **Full document loading** — `skill` tool now loads a role-permitted library
  skill by id or name and returns the full document (bounded by the loader
  cap), framed as untrusted reference data. Filesystem skills retain their
  existing OpenCode precedence and output shape.
- **Activation ledger** — explicit library and filesystem loads append a
  bounded session metadata record (`argus.skillActivations`) and, for library
  loads in a bound session, write the existing engagement `skill_invocations`
  receipt through the Python supervision bridge. Failures are surfaced in the
  tool output rather than reported as silent success.
- **Brief and prompt integration** — `argus-intelligence` and the automatic
  pre-recon brief pass the agent role and brief-selected skill id, show role
  selection/exclusions, and make plan influence explicit (SPEC recall,
  Incremental Intelligence, skills, suggested TODOs). Brief excerpts now state
  explicitly that they are not the full skill and require the `skill` tool.
  Free-form guidance, security tool manifests and the skill prompt describe
  the unified lifecycle.
- **Metadata preservation fix** — prompt version/fingerprint stamping now
  reads the latest session metadata at write time so earlier tool calls (such
  as skill activation receipts) in the same turn are not overwritten.
- **Freshness for subsequent decisions** — the automatic brief is cached
  briefly; an explicit `argus-intelligence` call clears the cache after
  learning/recall so the next model decision sees new verified learning.
- **SPEC learning** — existing verification authority is preserved. Verified
  canonical outcomes are learned; unverified claimed findings are withheld with
  a reason; failed verification outcomes are recorded as diagnostic history
  (`outcome: unsuccessful`, not independently verified) rather than as
  successful techniques. Subsequent briefs recall verified experience with
  applicable filtering and expose the influence in `plan_influence`.
  Incremental Intelligence retrieval continues through the existing service
  and its tenant/project/sharing gates.

## 2. Files changed

| File | Change | Reason |
| --- | --- | --- |
| `Argus-Tui/packages/opencode/src/argus/skills/policy.ts` (new) | Role-to-phase skill policy and denial reasons | Role-specific library skill selection |
| `Argus-Tui/packages/opencode/src/argus/skills/discovery.ts` | Optional exclusion filter and `excluded` results | Explain why relevant skills were not selected |
| `Argus-Tui/packages/opencode/src/argus/skills/types.ts` | `excluded` field on discovery result | Carry role-policy explanations |
| `Argus-Tui/packages/opencode/src/argus/skills/planner-bridge.ts` | Role gating, role-filtered discovery, preferred brief skill id, selected/loaded/excluded metadata | One role-aware selection shared by brief and planning guidance |
| `Argus-Tui/packages/opencode/src/argus/skills/index.ts` | Export policy helpers | Connect skill module API |
| `Argus-Tui/packages/opencode/src/argus/engagement/skill-activation.ts` (new) | Session metadata activation ledger + engagement receipt bridge | Durable, attributable skill activation records |
| `Argus-Tui/packages/opencode/src/tool/skill.ts` | Library skill loading by id/name, role check before load, full-document framing, activation recording | Full skill delivery with role enforcement |
| `Argus-Tui/packages/opencode/src/tool/skill.txt` | Describe Argus library routing and role refusal | Make the tool contract explicit |
| `Argus-Tui/packages/opencode/src/agent/agent.ts` | Allow `skill` on the default agent manifest | Keep filesystem/brief skill loading available |
| `Argus-Tui/packages/opencode/src/argus/agents/security-roles.ts` | Allow `skill` for registered security roles | Let each role load role-appropriate skills |
| `Argus-Tui/packages/opencode/src/session/system.ts` | ARGUS_MODE skill guidance | Tell security sessions about library loading |
| `Argus-Tui/packages/opencode/src/tool/argus-intelligence.ts` | Pass role/brief skill id, role-specific guidance, plan influence, cache clear | Connect brief selection to loading and later decisions |
| `Argus-Tui/packages/opencode/src/argus/prompt/auto-brief.ts` | Role/skill selection, excerpt caveat, plan influence, brief cache | Make brief content truthful and visibly influential |
| `Argus-Tui/packages/opencode/src/argus/prompt/auto-brief-cache.ts` (new) | Bounded TTL cache + clear API | Avoid repeated brief runs while allowing refresh after learning |
| `Argus-Tui/packages/opencode/src/argus/prompt/freeform.ts` | Guidance for role-aware brief and full skill loading | Coordinator operating guidance |
| `Argus-Tui/packages/opencode/src/session/prompt.ts` | Refresh metadata at prompt version stamping write time | Preserve activation metadata written earlier in the turn |
| `argus-workers/supervision/capabilities.py` | Python role policy, role-gated discovery/selection/activation, default coordinator policy when role is omitted, role fields, exclusions | Enforce role policy consistently in brief, replan and dispatch |
| `argus-workers/supervision/progress.py` | `replan_investigation` accepts and forwards `role` to skill selection/activation | Close review finding: replan path bypassed role policy |
| `argus-workers/tools/investigation_supervision.py` | Pass `role` to `skill-activate` and `replan` | Prevent dispatch bypassing role policy |
| `argus-workers/tools/run_intel_brief.py` | Role-aware activation/reuse, replan role propagation, replan skill stripping for ineligible roles, plan-influence block, skill wording, role CLI flag | Brief-driven role selection and explicit planning influence |
| `Argus-Tui/packages/opencode/test/argus/unit/skills/m6-skill-tool.test.ts` (new) | Library full-document, role denial, reporter allow and filesystem precedence tests | Unit/integration coverage for skill tool |
| `Argus-Tui/packages/opencode/test/argus/unit/skills/m6-role-policy.test.ts` (new) | Role policy, attacker/refactor routing, preferred id selection tests | Role-gating coverage |
| `Argus-Tui/packages/opencode/test/argus/unit/skills/helpers.ts` | Fixture library helper updates | Test support for M6 skill fixtures |
| `Argus-Tui/packages/opencode/test/argus/unit/auto-brief.test.ts` | Plan influence/exclusion and excerpt-not-full-skill assertions | Brief contract coverage |
| `Argus-Tui/packages/opencode/test/argus/unit/auto-brief-cache.test.ts` (new) | TTL and cache-clear tests | Freshness after learning |
| `Argus-Tui/packages/opencode/test/session/prompt.test.ts` | `[M6] LIVE CHECK 6` real runtime-path test | End-to-end M6 evidence |
| `argus-workers/tests/test_m6_skills_spec_intelligence.py` (new) | Role activation/dispatch, unverified withholding, negative diagnostic, plan influence tests | Python M6 coverage |
| `docs/milestones/milestone-6-evidence/*` (new) | Raw test and live-check outputs | Evidence preservation |

## 3. Existing functionality reused

- OpenCode `SessionPrompt` loop, session metadata/SQLite storage, prompt
  system, permission enforcement, tool registry and existing filesystem
  `Skill` service/tool behavior.
- Argus Skill Intelligence registry, discovery, loader, sanitization,
  planner bridge and the existing Python `skill_invocations` receipt store.
- Python `run_intel_brief.build_brief`, `run_engagement`, `supervision`
  capabilities, `investigation_supervision.py` dispatch, SPEC learner/store,
  verification contracts and SPEC authority/evidence tests.
- Existing `argus-intelligence` tool and auto-brief pipeline; Extended rather
  than replacing the brief cache path.
- Existing Incremental Intelligence service/access controls for tenant,
  project and sharing restrictions.
- Existing M4 role prompts/policy, M1 engagement binding and M2/M3
  supervision/capability tests (run as regression coverage).

No new competing skill registry, SPEC store, learner, verification authority
or intelligence store was created.

## 4. Tests executed

| Test | Command | Result | Evidence |
| --- | --- | --- | --- |
| TypeScript typecheck | `bun run typecheck` (from `Argus-Tui/packages/opencode`) | **PASS** (exit 0; `tsgo --noEmit`) | `docs/milestones/milestone-6-evidence/ts-tests.txt` |
| Focused TS M6 + related regression suite (21 files) | `bun test --timeout 240000 test/argus/unit/skills test/argus/unit/argus-intelligence.test.ts test/argus/unit/auto-brief.test.ts test/argus/unit/auto-brief-cache.test.ts test/tool/skill.test.ts test/argus/unit/commands/skill-command.test.ts test/argus/unit/prompt-layers.test.ts test/argus/unit/subagent-supervision.test.ts test/argus/unit/engagement/session-binding.test.ts` | **PASS** — 169 pass, 0 fail, 4053 expect() calls, 46.12s | `docs/milestones/milestone-6-evidence/ts-tests.txt` |
| TS prompt M4 regression | `bun test --timeout 180000 test/session/prompt.test.ts -t "M4"` | **PASS** — 3 pass, 1 skipped (gated real-model LIVE CHECK 4), 0 fail, 48 expect() calls, 13.57s | `docs/milestones/milestone-6-evidence/prompt-m4-regression.txt` |
| Python M6 + related regression suite (after review fix) | `python3 -m pytest -q tests/test_m6_skills_spec_intelligence.py tests/test_run_intel_brief.py tests/test_autonomous_supervision.py tests/test_spec_experience.py tests/test_spec_production_integration.py tests/test_spec_tenant_isolation.py tests/test_incremental_intelligence_security.py` (from `argus-workers`) | **PASS** — 112 passed, 1 skipped (`pgserver unavailable` for PostgreSQL brief test), 133.46s | `docs/milestones/milestone-6-evidence/python-tests.txt` |
| Python M6 focused (after review fix) | `python3 -m pytest -q tests/test_m6_skills_spec_intelligence.py` | **PASS** — 11 passed, 23.61s (adds replan role-gating and brief stripping tests) | Standalone run observed 11 pass; final combined run in `python-tests.txt` |
| LIVE CHECK 6 (after review fix) | `bun test --timeout 240000 test/session/prompt.test.ts -t "LIVE CHECK 6"` | **PASS** — 1 pass, 0 fail, 79 expect() calls, 55.29s | `docs/milestones/milestone-6-evidence/live-check-6.txt` |

Notes:

- The focused TS suite includes `test/argus/unit/engagement/session-binding.test.ts`
  (M1), `test/argus/unit/prompt-layers.test.ts` (M4), `test/argus/unit/subagent-supervision.test.ts`
  (M2/M3), existing `test/tool/skill.test.ts` and skill discovery/loader/
  deterministic-delivery tests, plus the new M6 tests.
- The Python suite includes existing Incremental Intelligence security tests
  (`test_incremental_intelligence_security.py`) covering cross-tenant
  isolation, project isolation, sharing opt-out and secret sanitization.
- One PostgreSQL intelligence brief test was skipped because `pgserver` is
  unavailable in this environment; SQLite tests passed.
- A first combined Python run exposed that an updated skill TODO wording broke
  an existing `test_autonomous_supervision.py` assertion
  (`"loaded skill"`). The wording was corrected to retain that contract while
  instructing the `skill` tool, and the full suite was rerun to the clean result
  above.

## 5. Live runtime check

LIVE CHECK 6 is a real runtime-path test in
`Argus-Tui/packages/opencode/test/session/prompt.test.ts`, using:

- the real `SessionPrompt` loop, real session storage/DB, real permission and
  tool execution, real `argus-intelligence` and `skill` tools;
- real Python `run_intel_brief`, engagement/SPEC workers and SQLite;
- an isolated temporary engagement, controlled fixture skill library and
  seeded SPEC knowledge;
- scripted model turns at the provider boundary (`TestLLMServer`), matching
  the accepted M2/M3/M4 runtime-test pattern. No real model inference or
  interactive TUI rendering was used.

| Behaviour | Expected | Actual | Evidence | Result |
| --- | --- | --- | --- | --- |
| Isolated engagement + controlled SPEC/skill seeded | Seeded verified SPEC experience and CTF skill are discoverable in the real path | Engagement `44625e2b-4884-4948-bddf-50fa9a0d39fd`; seeded experience `9c91fde1-2c7e-4eff-bd09-361618a3434f`; fixture skill `ctf-demo--solve-challenge` selected | `live-check-6.txt` | **PASS** |
| Coordinator auto brief + explicit brief | Brief carries seeded recall, selected skill excerpt, plan influence; excerpt is explicitly not the full skill | Model input contained `## Automatic pre-recon intelligence`, `SPEC recall`, seeded id, skill id, start marker, excerpt caveat and `### Plan influence`; did **not** contain full-document end marker; `argus-intelligence` reported role coordinator, selected skill and SPEC recall used in suggested TODOs | `live-check-6.txt` | **PASS** |
| Full skill document load | `skill` tool returns complete `ctf-demo--solve-challenge` document and records activation | Tool output contained both start and end markers, no activation warning; session metadata activation (`library`, role `authority-coordinator`) and durable receipt `skill-f6d9c806-99b4-4168-a66e-a00c4249c031` (`loaded=1`) recorded; suggested TODO contained skill id | `live-check-6.txt` | **PASS** |
| Unverified claim gating | Unverified claimed finding is withheld from SPEC learning | `find-m6-live-claim` decision had `recorded: false`, reason `no canonical verifier record; not learned`; SPEC had one verified experience and zero diagnostics before turn 2 | `live-check-6.txt` | **PASS** |
| Verified + failed outcomes | Verified canonical finding learned; failed verification recorded as diagnostic, not a successful technique | Learned experience `4918317e-8ac5-4896-bdcf-53f345fceda0` (`verified`, `independently_verified=1`); diagnostic experience `91fc894a-811e-4c8d-8034-f7063b5e0beb` (`record_kind=diagnostic`, `outcome=unsuccessful`, `independently_verified=0`); decisions recorded verified and diagnostic respectively | `live-check-6.txt` | **PASS** |
| Subsequent recall | Next decision recalls new verified learning; diagnostic is not presented as an applicable success | Explicit `argus-intelligence` call learned/recalled and cleared auto-brief cache; next turn's automatic brief contained seeded id, new experience id and plan influence; `argus-intelligence` applicable recall included seeded + new id, excluded diagnostic id, and plan influence included new id with `suggested_todos` | `live-check-6.txt` | **PASS** |
| Attacker child | Attacker gets CTF skill guidance and full load | Attacker session `ses_d43133f38ffehrKvCj8Xn8btUb` received role attacker, CTF skill excerpt, and full-document load; activation metadata recorded for role `attacker` | `live-check-6.txt` | **PASS** |
| Code Refactor child | No offensive skill guidance or successful activation | Code Refactor session `ses_d43132bf1ffe28Y7LRVZZ1l4bh` received role code-refactor, no CTF skill id/start marker and explicit “does not receive Argus security library skills”; direct `skill` attempt errored with role refusal; zero activation records and zero receipts | `live-check-6.txt` | **PASS** |

Raw live output (summary line):

```text
LIVE-CHECK-6 {"engagementId":"44625e2b-4884-4948-bddf-50fa9a0d39fd", ... ,"claimedFindingWithheld":true, ... ,"activationReceipts":[{"id":"skill-f6d9c806-99b4-4168-a66e-a00c4249c031","skill_id":"ctf-demo--solve-challenge","loaded":1}], ...}
(pass) [M6] LIVE CHECK 6 — seeded SPEC recall, skill discovery/activation, evidence-gated learning and subsequent recall [50631.80ms]
1 pass, 0 fail, 79 expect() calls
```

## 6. Acceptance criteria

| Criterion | Status | Evidence reference |
| --- | --- | --- |
| AC6.1 Skill discovery | **PASS** | Live check turn 1: seeded CTF request discovers `ctf-demo--solve-challenge` in brief, loads full document with `skill` tool, records session activation + durable receipt. TS `m6-skill-tool.test.ts`, `m6-role-policy.test.ts`, `auto-brief.test.ts`; Python `test_m6_skills_spec_intelligence.py` and `test_autonomous_supervision.py` (final suite). |
| AC6.2 Subagent skills | **PASS** | Live attacker receives CTF guidance and full load; live Code Refactor receives no CTF guidance and a role refusal with no activation/receipt. TS `m6-role-policy.test.ts` (Attacker guidance, Code Refactor none), `m6-skill-tool.test.ts` (attacker allowed, reporter phase denied, code-refactor denied, reporter reporting skill allowed); Python role policy/dispatch tests. |
| AC6.3 SPEC recall | **PASS** | Live seeded experience `9c91fde1-2c7e-4eff-bd09-361618a3434f` appeared in automatic brief and `argus-intelligence` `plan_influence.spec_recall.experience_ids` with `used_in: ["suggested_todos"]`, and seeded id was present before skill guidance. Python `test_build_brief_plan_influence_reports_spec_recall`; existing `test_spec_experience.py`, `test_spec_production_integration.py` in passing suite. |
| AC6.4 Evidence-backed learning | **PASS** | Live unverified `find-m6-live-claim` withheld (`recorded:false`, no canonical verifier record); verified `find-m6-live-new` persisted as verified independently verified experience `4918317e-8ac5-4896-bdcf-53f345fceda0`. Python `test_build_brief_withholds_unverified_claimed_finding`; existing SPEC authority/security tests in passing suite. |
| AC6.5 Negative learning | **PASS** | Live failed verification `find-m6-live-negative` recorded as diagnostic `91fc894a-811e-4c8d-8034-f7063b5e0beb`, outcome `unsuccessful`, `independently_verified=0`, actual result contains `verification outcome: failed`; Python `test_build_brief_negative_verification_is_diagnostic_history`. |
| AC6.6 Subsequent recall | **PASS** | Live explicit `argus-intelligence` learned/recalled and cleared auto-brief cache; next model decision's automatic brief contained new verified id and plan influence; explicit recall included new verified id and excluded diagnostic id. TS `auto-brief-cache.test.ts` (clear makes learning visible); Python plan-influence/recall tests. |
| M6 requirement — Incremental Intelligence project/tenant/sharing constraints | **PASS** (existing constraints preserved; suite run) | `tests/test_incremental_intelligence_security.py` passed in Python suite (cross-tenant isolation, project isolation, explicit sharing controls, non-sharing source exclusion, mixed-project provenance, secret leakage). `run_intel_brief._incremental_intelligence_block` calls the existing service `retrieve(engagement_id, ...)`, and plan influence marks the block without granting execution. No new M6-specific Incremental Intelligence live seed was added. |

## 7. Remaining limitations

- **Live check model boundary:** LIVE CHECK 6 uses scripted provider
  responses (`TestLLMServer`) at the model boundary; no real LLM inference or
  interactive TUI click-through/screenshots were used. The session, prompt
  loop, permissions, tools, Python brief/workers and SQLite persistence are
  real. This matches the M2/M3/M4 runtime-check pattern, but a real-model
  run remains unverified for M6.
- **Independent review still open:** the first independent-review finding
  (replan path skipped role enforcement and exposed replan skill guidance to
  Code Refactor) is fixed and covered by regression tests. M6 changes still
  include role-based skill permission enforcement, dispatch role propagation,
  activation ledger writes and prompt metadata stamping; independent re-review
  and sign-off remain required before approval.
- **PostgreSQL path not run:** one intelligence brief PostgreSQL test was
  skipped because `pgserver` is unavailable; SQLite runs passed.
- **Scope of regression suites:** focused M6/related TS and Python suites were
  run, not the complete repository test suites. `/assess` end-to-end TUI
  execution was not run in M6; existing `test_autonomous_supervision.py`,
  `test_run_intel_brief.py` and SPEC integration tests passed, and
  WorkflowRunner/command orchestration was not changed.
- **Automatic brief cache:** the auto brief is cached for up to 120s per
  engagement/target/role. Out-of-band database changes do not appear in the
  automatic brief until TTL expiry or an explicit `argus-intelligence` call
  clears the cache (tested and used in LIVE CHECK 6).
- **Filesystem skills:** OpenCode filesystem skills remain available by
  existing OpenCode behavior and are not restricted by the Argus library role
  policy; role gating applies to the Argus Skill Intelligence library. This is
  intentional compatibility, but it means a Code Refactor session can still
  load an installed filesystem skill if one is present.
- **Dual policy definitions:** TS and Python role policy tables are separate
  mirrors; tests cover both, but they must be kept in sync by future changes.
- **Activation failure handling:** engagement receipt or session metadata
  write failures are surfaced as warnings in tool output; the document load is
  not converted into a hard refusal. Session metadata failure is explicitly
  reported, but callers should treat activation warnings as tracking failures.

## 8. Regression assessment

- `bun run typecheck` passed with the TypeScript changes.
- Focused TS suite (169 pass, 0 fail) exercised M1 session binding and
  isolation, M4 prompt layers and role contracts, M2/M3 subagent supervision,
  existing `argus-intelligence` scope/limits and environment tests, automatic
  brief formatting/cache, existing filesystem skill tool behavior, skill
  command, skill discovery/loader/deterministic delivery, and all new M6 tests.
- M4 prompt tests passed (3 pass, 1 real-model skip) after the `prompt.ts`
  metadata merge fix, showing role prompt/runtime contract behavior remains
  intact.
- Python suite (109 passed, 1 skipped) exercised existing intelligence brief
  tests, autonomous supervision/brief integration, SPEC experience and
  production integration, SPEC tenant isolation, and Incremental Intelligence
  security/isolation tests, in addition to the new M6 Python tests.
- Ordinary OpenCode filesystem skill output shape is covered by
  `m6-skill-tool.test.ts` and existing `test/tool/skill.test.ts`; no changes
  were made to the filesystem skill loader/registry or OpenCode slash-command
  definitions.
- Not run: full repository test suites, `/assess` live TUI execution,
  PostgreSQL brief test (skipped dependency), real-model provider test.

## 9. Independent review

**IN PROGRESS — AWAITING RE-REVIEW.** Independent review started on revision
`030f3212`. First finding received and fixed in the follow-up commit:

- **Finding 1 (fixed):** `progress.replan_investigation()` called
  `select_skill_for_investigation()` without a role, so selection ran without
  role filtering and activation ran without role policy. In addition,
  `run_intel_brief.py` summarized the replan skill activation (including its
  instructions excerpt) even for a Code Refactor request.
  **Fix:** `replan_investigation` now accepts and forwards `role`; the `replan`
  dispatch passes it; the brief passes the requesting role and strips replan
  skill activation data, selected skill fields, procedures and instructions
  excerpts for roles without library access. `capabilities` now applies the
  default coordinator policy when no role is supplied instead of skipping
  enforcement. Regression tests added in
  `tests/test_m6_skills_spec_intelligence.py`
  (`test_replan_investigation_enforces_role_policy_on_skill`,
  `test_replan_default_role_applies_policy_and_activates_skill`,
  `test_build_brief_replan_strips_skill_for_ineligible_role`).

The following changes are security-sensitive and should receive independent
review before M6 is accepted:

- role-to-skill phase policy and denial paths in
  `src/argus/skills/policy.ts` and `supervision/capabilities.py`;
- ordering of role checks before dedupe/receipt writes in
  `capabilities.activate_skill` and role propagation in
  `tools/investigation_supervision.py`;
- role gating and untrusted-data framing in `src/tool/skill.ts`;
- session metadata merge during prompt version stamping in
  `src/session/prompt.ts` (prevents activation metadata loss);
- brief cache invalidation and subsequent-recall behavior;
- evidence-gated learning and diagnostic exclusion from applicable recall.

No self-approval is claimed. This report records executed evidence only; the
required independent review criterion remains open until re-review completes.

## 10. Milestone verdict

**IMPLEMENTED — AWAITING INDEPENDENT REVIEW (NOT APPROVED, NOT MERGED).**

Executed evidence covers AC6.1–AC6.6 and the M6 Incremental Intelligence
constraint check with passed unit/integration/regression suites and a passed
LIVE CHECK 6 through the real SessionPrompt/tool/Python/SQLite path. Under
PART 7, `ACCEPTED` requires independent review for these security-sensitive
permission and learning-gate changes. The first review finding was fixed and
retested, but independent re-review is still required, so M6 is not marked
accepted and progression to Milestone 7 is not claimed.
