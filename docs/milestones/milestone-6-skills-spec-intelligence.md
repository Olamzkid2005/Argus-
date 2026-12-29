# Milestone 6 — skills, SPEC and intelligence integration

Status: implemented on `remediation/programme-2026-12-26` (starting from
`455a6958`, M5 baseline). Implementation commit `9e23104d`, evidence/report
commit `030f3212`, review fix commit `3a649a15`, an engagement-boundary fix
commit, a proof-ingestion boundary fix commit, a legacy-provenance read
guard commit, and query-paging, stale-projection plus accumulator-consistency
fix commits on the same branch. **Final integration status (2026-12-29): M6 is merged into `master` in PR #113 (`e9a23774`); M7 followed and is also merged.** The earlier awaiting-re-review/not-approved state is historical. Final integration added persisted discovery/replan/skill-invocation receipts to execution history. Fresh independent live review was not run in this environment; see `docs/reports/final-acceptance-remediation.md`.

> **LIVE CHECK 6 status:** PASSED on 2026-12-28 through the real
> `SessionPrompt` / tool / Python / SQLite runtime path with an isolated
> engagement, seeded SPEC knowledge and a controlled skill library. A second
> LIVE CHECK 6 run used **real model inference** (`refuseless/qwen4-35b-abliterated`)
> through the same runtime path and also passed. Raw output is in
> `docs/milestones/milestone-6-evidence/live-check-6.txt` (scripted provider)
> and `docs/milestones/milestone-6-evidence/live-check-6-real-model.txt` (real
> model).
>
> **Independent review:** Finding 1 (replan path skipped role enforcement and
> exposed replan skill guidance to Code Refactor) was independently verified
> as closed in `3a649a15`. Finding 2's recall, intent, lineage and failure
> attribution changes were verified correct by independent re-review, which
> found one remaining proof-ingestion gap: a verified submission for
> engagement B could cite valid verification from engagement A in the same
> tenant. The proof-ingestion fix commit binds proof to the submitting
> engagement centrally and adds regression tests. The milestone is merged into
> `master`; a fresh independent live re-review was not run in final
> integration, so the historical review status remains recorded here. See
> `docs/reports/final-acceptance-remediation.md`.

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
- **SPEC learning (engagement-scoped)** — existing verification authority is
  preserved. Verified canonical outcomes are learned; unverified claimed
  findings are withheld with a reason; failed verification outcomes are recorded
  as diagnostic history (`outcome: unsuccessful`, not independently verified)
  rather than as successful techniques. Recall, operator-intent matching,
  lineage and failure attribution are limited to the current engagement: a
  different engagement in the same tenant cannot recall or mutate this
  engagement's SPEC experience. Subsequent briefs recall verified experience
  with applicable filtering and expose the influence in `plan_influence`.
  Incremental Intelligence remains the cross-engagement path under its
  existing tenant/project/sharing gates.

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
| `argus-workers/spec/service.py` | Recall filters experiences and intents by the current engagement | Enforce SPEC / Incremental Intelligence boundary (review Finding 2) |
| `argus-workers/spec/store.py` | `source_engagement_id` query filter is an exact engagement match | Prevent evidence-engagement fallback from crossing engagements |
| `argus-workers/spec/intent.py` | Intent identity and matching include the engagement | Keep operator intents engagement-scoped |
| `argus-workers/spec/learner.py` | Lineage and failure attribution filter to the candidate's engagement and skip mismatched stored rows; verified submissions require evidence engagement to equal submitting engagement; verified identity keyed by submitting engagement; legacy lookup scoped to submitting engagement | No cross-engagement variants, stale marking or proof ingestion (review Finding 2) |
| `argus-workers/spec/models.py` | `has_consistent_provenance()` rejects a stored row whose source and evidence engagements differ | Shared defensive read check |
| `argus-workers/spec/service.py` | Recall skips mismatched stored rows; `audit_provenance()` pages through the whole catalogue to list them for an operator | Legacy-record read guard and complete audit (P2) |
| `argus-workers/spec/intent.py` | Intent matching skips mismatched stored rows | Legacy-record read guard (P2) |
| `argus-workers/spec/store.py` | Legacy verification-result lookup requires the submitting engagement and a consistent evidence engagement in SQLite and PostgreSQL; engagement-scoped queries filter provenance consistency from the JSON record before `LIMIT`; upserts synchronize the projected provenance columns | Proof lookup and paged reads stay inside the reviewing engagement, including rows updated in place |
| `argus-workers/spec/tenancy.py` | Docstring describes SPEC as engagement-scoped, not cross-engagement | Correct boundary documentation |
| `argus-workers/cli/main.py`, `argus-workers/cli/cmd/spec.py` | `argus spec audit` lists mismatched stored rows with `--json` and tenant scope | One-time audit of existing databases |
| `argus-workers/incremental_intelligence/service.py` | Provenance validation rejects a SPEC record whose source and evidence engagement differ for every record kind and state; fresh verified records keep the additional authoritative verification checks | Defensive cross-engagement provenance guard |
| `docs/architecture/spec-self-learning.md` | Explicit engagement-scoped SPEC boundary | Record the architectural decision |
| `Argus-Tui/packages/opencode/test/argus/unit/skills/m6-skill-tool.test.ts` (new) | Library full-document, role denial, reporter allow and filesystem precedence tests | Unit/integration coverage for skill tool |
| `Argus-Tui/packages/opencode/test/argus/unit/skills/m6-role-policy.test.ts` (new) | Role policy, attacker/refactor routing, preferred id selection tests | Role-gating coverage |
| `Argus-Tui/packages/opencode/test/argus/unit/skills/helpers.ts` | Fixture library helper updates | Test support for M6 skill fixtures |
| `Argus-Tui/packages/opencode/test/argus/unit/auto-brief.test.ts` | Plan influence/exclusion and excerpt-not-full-skill assertions | Brief contract coverage |
| `Argus-Tui/packages/opencode/test/argus/unit/auto-brief-cache.test.ts` (new) | TTL and cache-clear tests | Freshness after learning |
| `Argus-Tui/packages/opencode/test/session/prompt.test.ts` | `[M6] LIVE CHECK 6` real runtime-path test; `[M6] LIVE CHECK 6 (real model)` gated real-inference test | End-to-end M6 evidence with both scripted and real model turns |
| `argus-workers/tests/test_m6_skills_spec_intelligence.py` (new) | Role activation/dispatch, unverified withholding, negative diagnostic, plan influence tests | Python M6 coverage |
| `argus-workers/tests/test_spec_cross_engagement.py` | Now verifies SPEC does not recall, link to or learn from another engagement in a tenant, and a same-procedure failure in B cannot stale A | Engagement-boundary and proof-ingestion regression coverage |
| `argus-workers/tests/test_spec_tenant_isolation.py`, `test_spec_experience.py`, `test_spec_staleness.py`, `test_investigation_learning_persistence.py`, `test_coordination_integration.py`, `test_spec_intent.py` | Updated same-tenant cross-engagement expectations to engagement-scoped behaviour; added cross-engagement intent test | Align existing SPEC tests with the boundary |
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
| Python M6 + related regression suite (after accumulator-consistency fix) | `python3 -m pytest -q tests/test_m6_skills_spec_intelligence.py tests/test_run_intel_brief.py tests/test_autonomous_supervision.py tests/test_spec_cross_engagement.py tests/test_spec_experience.py tests/test_spec_tenant_isolation.py tests/test_spec_postgres_store.py tests/test_spec_production_integration.py tests/test_investigation_learning_persistence.py tests/test_coordination_integration.py tests/test_incremental_intelligence_security.py` (from `argus-workers`) | **PASS** — 143 passed, 1 skipped (`pgserver unavailable` for PostgreSQL brief test), 155.51s; includes the mismatched-record, pre-limit recall, in-place update, audit-pagination and diagnostic/stale/invalidated mismatch tests | `docs/milestones/milestone-6-evidence/python-tests.txt` |
| Additional SPEC / access-control regression run | `python3 -m pytest -q tests/test_spec_deterministic.py tests/test_spec_graph_activation.py tests/test_spec_identity.py tests/test_spec_matching.py tests/test_spec_multi_step_procedure.py tests/test_spec_production_integration.py tests/test_spec_tenant_routing.py tests/test_spec_verification_provenance.py tests/test_investigation_learning.py tests/test_access_control_estate.py tests/test_access_control_tool.py tests/test_access_control_unit.py tests/test_spec_postgres_store.py tests/test_spec_postgres_live.py` | **PASS** — 150 passed, 14 skipped (pgserver/PostgreSQL unavailable) | Observed run; not stored in evidence files |
| Python M6 focused (after review fix) | `python3 -m pytest -q tests/test_m6_skills_spec_intelligence.py` | **PASS** — 11 passed, 23.61s (adds replan role-gating and brief stripping tests) | Standalone run observed 11 pass; included in final combined run in `python-tests.txt` |
| SPEC intent boundary test | `python3 -m pytest -q tests/test_spec_intent.py` | **PASS** — included in 67-passed focused run below | Observed run; not stored in evidence files |
| Focused accumulator mismatch suite (after accumulator-consistency fix) | `python3 -m pytest -q tests/test_incremental_intelligence_security.py -k "mismatched_evidence or mismatched_source"` | **PASS** — 4 passed, 5.69s; covers fresh, diagnostic, stale and invalidated mismatched records | Observed run; included in final combined run in `python-tests.txt` |
| Incremental Intelligence security (after proof-ingestion fix) | `python3 -m pytest -q tests/test_incremental_intelligence_security.py` | **PASS** — 16 passed, 20.33s | Observed run; included in final combined run in `python-tests.txt` |
| LIVE CHECK 6 (after proof-ingestion fix, scripted provider) | `bun test --timeout 240000 test/session/prompt.test.ts -t "LIVE CHECK 6"` | **PASS** — 1 pass, 0 fail, 79 expect() calls, 38.18s file time (test 33115.49ms) | `docs/milestones/milestone-6-evidence/live-check-6.txt` |
| LIVE CHECK 6 (real model) | `ARGUS_LIVE_MODEL=1 ARGUS_TEST_ALLOW_LIVE_LLM=1 bun test --timeout 600000 test/session/prompt.test.ts -t "LIVE CHECK 6 (real model)"` | **PASS** — 1 pass, 0 fail, 65 expect() calls, 134.68s file time (test 130277.81ms), provider `refuseless`, model `qwen4-35b-abliterated`, 10 captured live provider requests | `docs/milestones/milestone-6-evidence/live-check-6-real-model.txt` |
| LIVE CHECK 4 (real model role check) | `ARGUS_LIVE_MODEL=1 ARGUS_TEST_ALLOW_LIVE_LLM=1 bun test --timeout 300000 test/session/prompt.test.ts -t "LIVE CHECK 4 (real model)"` | **PASS** — 1 pass, 0 fail, 7 expect() calls, 44.49s file time (test 40014.89ms) | `docs/milestones/milestone-6-evidence/live-check-4-real-model.txt` |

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
`Argus-Tui/packages/opencode/test/session/prompt.test.ts`. The deterministic
run uses:

- the real `SessionPrompt` loop, real session storage/DB, real permission and
  tool execution, real `argus-intelligence` and `skill` tools;
- real Python `run_intel_brief`, engagement/SPEC workers and SQLite;
- an isolated temporary engagement, controlled fixture skill library and
  seeded SPEC knowledge;
- scripted model turns at the provider boundary (`TestLLMServer`), matching
  the accepted M2/M3/M4 runtime-test pattern. No interactive TUI rendering was
  used.

The gated `[M6] LIVE CHECK 6 (real model)` run uses the same runtime path and
fixtures with real provider calls; see the real-model run section below.

| Behaviour | Expected | Actual | Evidence | Result |
| --- | --- | --- | --- | --- |
| Isolated engagement + controlled SPEC/skill seeded | Seeded verified SPEC experience and CTF skill are discoverable in the real path | Engagement `fd967f11-ed79-4c39-bf44-ba27e56ff66c`; seeded experience `490b7f13-180f-489a-8594-adbf08cb7d9f`; fixture skill `ctf-demo--solve-challenge` selected | `live-check-6.txt` | **PASS** |
| Coordinator auto brief + explicit brief | Brief carries seeded recall, selected skill excerpt, plan influence; excerpt is explicitly not the full skill | Model input contained `## Automatic pre-recon intelligence`, `SPEC recall`, seeded id, skill id, start marker, excerpt caveat and `### Plan influence`; did **not** contain full-document end marker; `argus-intelligence` reported role coordinator, selected skill and SPEC recall used in suggested TODOs | `live-check-6.txt` | **PASS** |
| Full skill document load | `skill` tool returns complete `ctf-demo--solve-challenge` document and records activation | Tool output contained both start and end markers, no activation warning; session metadata activation (`library`, role `authority-coordinator`) and durable receipt `skill-3846bf4c-5e8f-441b-ba24-73e02fcbf6f7` (`loaded=1`) recorded; suggested TODO contained skill id | `live-check-6.txt` | **PASS** |
| Unverified claim gating | Unverified claimed finding is withheld from SPEC learning | `find-m6-live-claim` decision had `recorded: false`, reason `no canonical verifier record; not learned`; SPEC had one verified experience and zero diagnostics before turn 2 | `live-check-6.txt` | **PASS** |
| Verified + failed outcomes | Verified canonical finding learned; failed verification recorded as diagnostic, not a successful technique | Learned experience `3709eca2-212d-40b4-b6d8-fde90d9223d5` (`verified`, `independently_verified=1`); diagnostic experience `77c4cca6-2b43-44e1-a7f1-6db261cd286c` (`record_kind=diagnostic`, `outcome=unsuccessful`, `independently_verified=0`); decisions recorded verified and diagnostic respectively | `live-check-6.txt` | **PASS** |
| Subsequent recall | Next decision recalls new verified learning; diagnostic is not presented as an applicable success | Explicit `argus-intelligence` call learned/recalled and cleared auto-brief cache; next turn's automatic brief contained seeded id, new experience id and plan influence; `argus-intelligence` applicable recall included seeded + new id, excluded diagnostic id, and plan influence included new id with `suggested_todos` | `live-check-6.txt` | **PASS** |
| Attacker child | Attacker gets CTF skill guidance and full load | Attacker session `ses_d42cf0a4bffe4Myh6sT4l9GhZ3` received role attacker, CTF skill excerpt, and full-document load; activation metadata recorded for role `attacker` | `live-check-6.txt` | **PASS** |
| Code Refactor child | No offensive skill guidance or successful activation | Code Refactor session `ses_d42cefa66ffeDKtcOJWQs0E25P` received role code-refactor, no CTF skill id/start marker and explicit “does not receive Argus security library skills”; direct `skill` attempt errored with role refusal; zero activation records and zero receipts | `live-check-6.txt` | **PASS** |

Raw live output (summary line):

```text
LIVE-CHECK-6 {"engagementId":"fd967f11-ed79-4c39-bf44-ba27e56ff66c", ... ,"claimedFindingWithheld":true, ... ,"activationReceipts":[{"id":"skill-3846bf4c-5e8f-441b-ba24-73e02fcbf6f7","skill_id":"ctf-demo--solve-challenge","loaded":1}], ...}
(pass) [M6] LIVE CHECK 6 — seeded SPEC recall, skill discovery/activation, evidence-gated learning and subsequent recall [33115.49ms]
1 pass, 0 fail, 79 expect() calls
```

### Real-model run

`[M6] LIVE CHECK 6 (real model)` repeats the M6 path with real provider calls
instead of scripted model responses. Its assertions match the runtime events
and inspect captured outbound provider request bodies test-side to prove the
automatic brief reached the real model.

- **Provider/model:** `refuseless/qwen4-35b-abliterated` (configured provider;
  no credential hard-coded).
- **Engagement:** `2ac7c066-cf94-4321-81ce-82a9484b8894`; seeded experience
  `e2cb7cfc-41a9-40ce-9387-de979c7c092c`; learned experience
  `7fc7fa6a-c9a8-43ab-a9a3-3573527685d8`; diagnostic experience
  `912bd1ae-a15c-41af-ae51-a9e2f0f5320d`.
- **Sessions:** coordinator `ses_d42b46fc6ffeM8CejWmlkG9uu4`, attacker
  `ses_d42b2f3f4ffeD595VLTOP5UVBC`, code-refactor
  `ses_d42b2be3cffe93My9VqLwy3NyV`.
- **Receipt:** `skill-13bea3cd-edaa-4e64-b9d9-86154359cb23` for
  `ctf-demo--solve-challenge`, `loaded: 1`.
- **Captured live requests:** 10; the first coordinator request contained the
  automatic brief, seeded experience id, role-selected skill excerpt and plan
  influence without the full skill document. The turn-3 automatic brief
  contained the newly learned verified experience id after the explicit brief
  cleared the cache.
- **Real model tool use:** the model called `argus-intelligence` and `skill`
  in turn 1 (full document loaded), called `argus-intelligence` again in turn
  2 (verified finding learned, failed finding recorded as diagnostic and
  excluded from applicable recall), attacker loaded the full CTF skill, and
  code-refactor's `skill` call was refused with a role-policy error and no
  activation or receipt.
- **Result:** 1 pass, 0 fail, 65 expect() calls; raw output in
  `docs/milestones/milestone-6-evidence/live-check-6-real-model.txt`. The
  real-model role check LIVE CHECK 4 also passed in the same run session
  (`live-check-4-real-model.txt`).

## 6. Acceptance criteria

| Criterion | Status | Evidence reference |
| --- | --- | --- |
| AC6.1 Skill discovery | **PASS** | Live check turn 1: seeded CTF request discovers `ctf-demo--solve-challenge` in brief, loads full document with `skill` tool, records session activation + durable receipt. TS `m6-skill-tool.test.ts`, `m6-role-policy.test.ts`, `auto-brief.test.ts`; Python `test_m6_skills_spec_intelligence.py` and `test_autonomous_supervision.py` (final suite). |
| AC6.2 Subagent skills | **PASS** | Live attacker receives CTF guidance and full load; live Code Refactor receives no CTF guidance and a role refusal with no activation/receipt. TS `m6-role-policy.test.ts` (Attacker guidance, Code Refactor none), `m6-skill-tool.test.ts` (attacker allowed, reporter phase denied, code-refactor denied, reporter reporting skill allowed); Python role policy/dispatch tests. |
| AC6.3 SPEC recall | **PASS** | Live seeded experience `490b7f13-180f-489a-8594-adbf08cb7d9f` appeared in automatic brief and `argus-intelligence` `plan_influence.spec_recall.experience_ids` with `used_in: ["suggested_todos"]`, and seeded id was present before skill guidance. Python `test_build_brief_plan_influence_reports_spec_recall`; existing `test_spec_experience.py`, `test_spec_production_integration.py` in passing suite. |
| AC6.4 Evidence-backed learning | **PASS** | Live unverified `find-m6-live-claim` withheld (`recorded:false`, no canonical verifier record); verified `find-m6-live-new` persisted as verified independently verified experience `3709eca2-212d-40b4-b6d8-fde90d9223d5`. Python `test_build_brief_withholds_unverified_claimed_finding`; existing SPEC authority/security tests in passing suite. |
| AC6.5 Negative learning | **PASS** | Live failed verification `find-m6-live-negative` recorded as diagnostic `77c4cca6-2b43-44e1-a7f1-6db261cd286c`, outcome `unsuccessful`, `independently_verified=0`, actual result contains `verification outcome: failed`; Python `test_build_brief_negative_verification_is_diagnostic_history`. |
| AC6.6 Subsequent recall | **PASS** | Live explicit `argus-intelligence` learned/recalled and cleared auto-brief cache; next model decision's automatic brief contained new verified id and plan influence; explicit recall included new verified id and excluded diagnostic id. TS `auto-brief-cache.test.ts` (clear makes learning visible); Python plan-influence/recall tests. |
| M6 requirement — Incremental Intelligence project/tenant/sharing constraints | **PASS** (existing constraints preserved; suite run) | `tests/test_incremental_intelligence_security.py` passed in Python suite (cross-tenant isolation, project isolation, explicit sharing controls, non-sharing source exclusion, mixed-project provenance, secret leakage). `run_intel_brief._incremental_intelligence_block` calls the existing service `retrieve(engagement_id, ...)`, and plan influence marks the block without granting execution. No new M6-specific Incremental Intelligence live seed was added. |

All six acceptance criteria are also exercised by the passed real-model
LIVE CHECK 6 run (real `argus-intelligence` and `skill` tool calls, automatic
brief request capture, learning/recall, attacker full load and code-refactor
role refusal).

## 7. Remaining limitations

- **Live check model boundary:** the original LIVE CHECK 6 retains scripted
  provider responses (`TestLLMServer`) for determinism, and a separate gated
  LIVE CHECK 6 run used real model inference through the same runtime path and
  passed (`refuseless/qwen4-35b-abliterated`, 10 captured provider requests).
  Real-model behavior depends on the external provider and prompt obedience;
  it is re-run only with `ARGUS_LIVE_MODEL=1` and
  `ARGUS_TEST_ALLOW_LIVE_LLM=1`. Interactive TUI click-through/screenshots
  were not used.
- **Independent review still open:** Finding 1 (replan path skipped role
  enforcement and exposed replan skill guidance to Code Refactor) was
  independently verified as closed in `3a649a15`. Finding 2's recall, intent,
  lineage and failure-attribution fixes were verified correct, but re-review
  found a remaining proof-ingestion gap (B could learn from A's verification
  in the same tenant), now fixed in the proof-ingestion boundary commit with
  regression tests. Real-model LIVE CHECK 6 and LIVE CHECK 4 passed after that
  fix. Independent re-review and sign-off remain required before approval.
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
- Python suite (143 passed, 1 skipped) exercised existing intelligence brief
  tests, autonomous supervision/brief integration, SPEC engagement and tenant
  isolation, investigation learning persistence, coordination integration,
  SPEC production integration, and Incremental Intelligence security/isolation
  tests, in addition to the new M6 Python tests.
- Ordinary OpenCode filesystem skill output shape is covered by
  `m6-skill-tool.test.ts` and existing `test/tool/skill.test.ts`; no changes
  were made to the filesystem skill loader/registry or OpenCode slash-command
  definitions.
- Live real-model checks (LIVE CHECK 4 and LIVE CHECK 6) passed; they are
  gated separately from the normal deterministic suite.
- Not run: full repository test suites, `/assess` live TUI execution, and the
  PostgreSQL brief test (skipped dependency).

## 9. Independent review

**IN PROGRESS — AWAITING RE-REVIEW.** Independent review started on revision
`030f3212` and has re-checked `3a649a15`:

- **Finding 1 (closed, verified by independent review):** `progress.replan_investigation()` called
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
  `test_build_brief_replan_strips_skill_for_ineligible_role`). The independent
  reviewer confirmed all four corrective changes and the three regression
  tests, including the real `build_brief()` path.
- **Finding 2 (recall/intent/lineage/failure fixes verified; proof-ingestion remainder fixed, awaiting re-review):** `SpecService.recall_for_objective()`
  resolved the engagement's tenant but recalled experiences across the whole
  tenant catalogue, and SPEC lineage/failure attribution also crossed
  engagements. This conflicted with the programme boundary: SPEC is
  engagement-scoped learning; Incremental Intelligence owns authorized reuse
  across engagements and projects.
  **First fix:** recall now filters experiences to `source_engagement_id ==`
  the current engagement (store filter is an exact source-engagement match,
  not an evidence-engagement fallback). Operator intents are engagement-scoped
  in identity and matching. Learner lineage and failure attribution only
  compare or stale records in the candidate's engagement.
  `test_spec_cross_engagement.py` verifies that a same-tenant engagement cannot
  recall, link to or mutate another engagement's SPEC experience.
  `docs/architecture/spec-self-learning.md` states the boundary.
- **Proof-ingestion remainder (fixed, awaiting re-review):** independent
  re-review confirmed the recall, intent, lineage and failure-attribution
  changes, but found that `SpecLearner.submit()` resolved the submitting
  engagement's tenant while `_proof_is_verified()` validated a persisted
  verification from `evidence_engagement_id`; a submission for tenant-owning
  engagement B could cite valid verification from engagement A in the same
  tenant and store a B-owned experience. The verified-submission identity key
  also used the evidence engagement, and the legacy verification-result
  lookup ignored engagement; Incremental Intelligence's provenance validator
  checked the evidence engagement's tenant but not source/evidence equality.
  **Fix:** `submit()` now refuses any proof-bearing or reproduced submission
  whose explicit `evidence_engagement_id` differs from its submitting
  `engagement_id`, before any record is written; `_proof_is_verified()`
  enforces the same equality defensively. `verification_submission_key()` is
  scoped to the submitting engagement, and `find_by_verification_result()`
  filters to the submitting engagement in both SQLite and PostgreSQL. The
  Incremental Intelligence provenance validator rejects a SPEC record whose
  source and evidence engagement differ. Regression tests add: engagement B
  cannot learn or recall from A's verification in the same tenant; a failure
  in B with the same procedure digest and environment cannot stale A's
  record; Incremental Intelligence rejects a mismatched source/evidence
  record. The submission-key identity test was updated to the engagement-
  scoped contract.
- **Legacy provenance read guard (fixed, awaiting re-review):** independent
  re-review found that `SpecService.recall_for_objective()` filtered stored
  rows only by `source_engagement_id`; a pre-existing or manually altered row
  with source B and evidence A could still be recalled by B even though
  Incremental Intelligence would reject it. **Fix:**
  `ExperienceRecord.has_consistent_provenance()` rejects a stored row whose
  source and evidence engagements are both set and differ. Recall, intent
  matching, lineage parent selection, failure attribution and the legacy
  verification-result SQL lookup now skip such rows.
  `argus spec audit --engagement-id <id>` lists them for an operator to
  quarantine or remove. Regression test
  `test_mismatched_stored_record_is_ignored_at_recall_and_lineage` inserts a
  deliberately inconsistent stored record and verifies it is not recalled, not
  staled by a failure, not used as lineage, and is reported by the audit. The
  outdated `spec/tenancy.py` cross-engagement comment and the proof-validation
  docstring were corrected.
- **Audit pagination and pre-limit filtering (fixed, awaiting re-review):**
  independent re-review found that `audit_provenance()` read only the newest
  10,000 rows, and that recall/intent/lineage/failure queried a limited window
  and filtered mismatched rows afterwards, so enough mismatches could hide a
  valid record. **Fix:** `audit_provenance()` pages through the whole tenant
  catalogue; engagement-scoped store queries in SQLite and PostgreSQL apply the
  source/evidence consistency condition in SQL before `LIMIT`, with the Python
  check kept as defense in depth. Regression tests add
  `test_mismatched_rows_do_not_consume_the_recall_limit` (105 newer mismatched
  rows cannot hide a valid record from recall) and
  `test_audit_provenance_paginates_through_the_whole_catalogue` (multiple
  pages; every mismatch reported).
- **Stale projected provenance columns (fixed, awaiting re-review):**
  independent re-review found that `save()` updated the JSON document and
  counters on conflict but left the projected `source_engagement_id` and
  `evidence_engagement_id` columns stale, so a row changed in place through
  `store.update()` could pass the column-based pre-limit filter and consume a
  recall slot. **Fix:** both upserts now synchronize the projected provenance
  columns, and the pre-limit SQL predicate reads source and evidence from the
  JSON document (SQLite `json_extract`, PostgreSQL `record->>`) so existing
  stale projections cannot bypass it. Incremental Intelligence accumulation
  passes `include_inconsistent=True` to keep its explicit rejection and error
  report. Regression test
  `test_updated_mismatched_records_do_not_consume_the_recall_limit` stores 105
  consistent records, corrupts their evidence engagement through
  `store.update()`, and confirms recall still returns the valid older record.
- **Accumulator provenance consistency for all record kinds and states
  (fixed, awaiting re-review):** independent re-review found that the
  accumulator checked source/evidence consistency only for fresh verified
  experiences. Diagnostic, stale and invalidated records could enter
  Incremental Intelligence or mutate an existing head with mismatched
  provenance. **Fix:** `accumulate_for_engagement()` applies
  `record.has_consistent_provenance()` to every SPEC record before branching by
  kind or state; mismatched rows are reported as skipped with an error.
  `_validate_spec_provenance()` remains for the additional authoritative
  verification checks on fresh verified records. Regression tests cover a
  mismatched diagnostic record (no intelligence record created) and mismatched
  stale and invalidated verified records (existing head state, version and
  provenance unchanged).
- **Acknowledged remaining limitations:** filesystem skills remain unrestricted
  by the Argus library role policy (documented OpenCode compatibility); one
  PostgreSQL brief test is skipped because `pgserver` is unavailable; the
  deterministic LIVE CHECK 6 still uses scripted model responses, while the
  gated LIVE CHECK 6 (real model) and LIVE CHECK 4 real-model runs now pass
  with a live configured provider.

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
- evidence-gated learning and diagnostic exclusion from applicable recall;
- engagement-scoped SPEC recall, intent matching, lineage, failure
  attribution and proof ingestion, the submitting-engagement verification
  lookup, and the boundary with Incremental Intelligence.

No self-approval is claimed. This report records executed evidence only; the
required independent review criterion remains open until re-review completes.

## 10. Milestone verdict

**IMPLEMENTED — AWAITING INDEPENDENT REVIEW (NOT APPROVED, NOT MERGED).**

Executed evidence covers AC6.1–AC6.6 and the M6 Incremental Intelligence
constraint check with passed unit/integration/regression suites, passing
LIVE CHECK 4 and LIVE CHECK 6 real-model runs, and a passed scripted-provider
LIVE CHECK 6 through the real SessionPrompt/tool/Python/SQLite path. Under
PART 7, `ACCEPTED` requires independent review for these security-sensitive
permission and learning-gate changes. Finding 1 was verified closed by
independent review; Finding 2's recall, intent, lineage and failure fixes
were verified and its remaining proof-ingestion gap was fixed and retested,
but independent re-review is still required, so M6 is not marked accepted and
progression to Milestone 7 is not claimed.
