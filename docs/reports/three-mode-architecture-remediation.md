# Three-Mode Architecture Remediation

Date: 2026-12-31
Branch: `fix/three-mode-architecture-remediation`
Worktree: `.worktrees/three-mode-architecture-remediation`
Base: `master` @ `8d53c5cb517a14a5b36af0963ce7e42c7117a46d` (branch rebased onto current `master`)
Review-fix implementation head: `1d452fd8592737c5fcb05744c6dadf3bcd605f2e` (this report is added by the following documentation commit on the same branch)
Status: **review findings addressed in the isolated worktree; not merged or deployed.**

## 1. Executive summary

The audit findings A-F-01 through A-F-09 are implemented as nine sequential
workstreams, then rebased onto current `master` (`8d53c5cb`) and revised for the
five review findings on head `a88ab1d3`. The branch preserves master's
scope-hardening work: engagement identity is resolved from the session binding,
and missing/unavailable engagement scope now fails closed instead of falling
back to the ambient operator allowlist.

Three execution modes share the same safety and evidence spine:

- **`/assess`**: the single assessment command path (`assessCommand`) and
  `runAssessment` service boundary.
- **Free-flow**: the security brief drives a runtime gate in the conversation
  loop. Mandatory replanning, verification claims and completion are enforced at
  the loop boundary, not only in prompt text.
- **Blitz**: `/blitz` is a thin mode adapter over `/assess`; Blitz execution has
  one canonical path, `blitz_phase` -> `agent.blitz.supervisor`, with SPEC
  recall/submission and Incremental Intelligence recall/tracking. The duplicate
  Python orchestrator Blitz path is removed.

## 2. Review findings resolution

| Review finding | Required correction | Resolution and evidence |
| --- | --- | --- |
| 1 (P1) Free-flow supervision was advisory | Enforce replan, verification and completion at runtime and test the conversation/tool loop | Added `src/argus/investigation/freeflow-gate.ts` and integrated it into `SessionPrompt.runLoop`. When the model finishes, the loop reloads a fresh brief (`fresh: true`), evaluates replan priority, natural-language verification claims, contradictory completion and completion gaps, injects a synthetic directive on block, retries at most 2 times, then removes the noncompliant draft and publishes a deterministic limitation. Pure gate tests: 8. Loop test: `[M7] free-flow runtime gate enforces verification in the conversation loop` (real Python brief, real SQLite engagement with one PENDING finding, three failing `nmap` calls, three noncompliant completion claims). It asserts 6 model calls, the injected `Runtime free-flow gate: verification required` directive, the final runtime limitation, removal of the false claim, finding still `PENDING`, and zero `verification_results` rows. Replan selection is covered by the pure gate test. |
| 2 (P1) Bound shell/webfetch scope could fall back to ambient scope | Deny when a non-empty engagement ID has a missing/unavailable lookup; preserve ambient only for unbound sessions; add regression tests | `checkShellDestination()` now resolves any non-empty engagement ID fail-closed: missing lookup, unavailable lookup or a record without a scope snapshot denies network access. `resolveDirectToolScope()` does the same for native registry tools. Ambient `checkNativeScope`/allowlist remains only for genuinely unbound calls. New/updated tests in `test/argus/unit/security/engagement-native-scope.test.ts` cover missing-lookup and unavailable-lookup denial, a real engagement record without scope, store-scope enforcement and changed env; `telemetry-identity.test.ts` sets an operator allowlist so the unbound test reaches the binding refusal instead of an incidental scope denial. |
| 3 (P2) Unbound verifier could exit successfully while unpersisted | Require engagement + finding identity for authoritative verification; label diagnostics; prevent proof promotion/consumption; test successful-but-unpersisted | `tools/verification/result_contract.py` adds `authoritative`, `persisted`, `diagnostic` and `proof_status` fields. `run_finding_verifier.py` requires both `--engagement-id` and `--finding-id` and a persisted row for `success`; an unbound or engagement-only reproduction is labelled non-authoritative, returns `success: false` and exit 1, and does not persist a dangling row. TS `verification-contract.ts` and `workflow-runner.ts` reject explicit `authoritative === false` or `persisted === false`. Tests: `test_unbound_reproduced_result_is_a_failed_diagnostic`, `test_engagement_without_finding_id_does_not_persist`, and the persistence-failure wrapper test (now passes a finding id). |
| 4 (P3) Duplicate orchestrator Blitz path remained | Remove or isolate/deprecate after checking consumers; add routing tests; correct A-F-07 | Removed `orchestrator.py::_run_blitz_specialists`, `_blitz_argv`, `BLITZ_SCAN_PHASES` and all `blitz_mode` payload routing/assignments (kept `_blitz_recon_summary` because business-flow investigation uses it). `test_swarm_wiring.py` now asserts the legacy path and activation hooks are absent; `test_three_mode_consolidation.py` asserts no duplicate orchestrator Blitz route and that a `blitz_mode` job flag cannot activate one. The retired in-ReAct planner bridge remains explicit opt-in (`ARGUS_LEGACY_REACT_BLITZ_PLANNER`, default off); canonical Blitz is MCP `blitz_phase`. A-F-07 status corrected below. |
| 5 (P3) Two `/assess` lifecycle implementations remained | Establish/document supported CLI/TUI split with cross-entry contract tests, or share contracts; do not remove Python CLI | Chose a documented supported split, not removal. `docs/architecture/assessment-lifecycle-contract.md` records the Python CLI lifecycle (`cli/cmd/assess.py` -> `cli/_local_mode.py::_run_phases` -> `assessment_outcome.decide_outcome`) and the TS TUI/CLI lifecycle (`commands/assess.ts` -> `WorkflowRunner` -> `completion-gate.ts::decideRunOutcome`), and the shared invariants. `contracts/assessment-lifecycle-contract.json` holds 1 fixture consumed by `argus-workers/tests/test_assessment_lifecycle_contract.py` and `Argus-Tui/.../test/argus/unit/assessment/lifecycle-contract.test.ts`. Added `authorizationDenied` input to the TS completion gate. A-F-09 status corrected below. |

## 3. Audit findings and corrected status

| Finding | Problem | Resolution | Workstream / commit |
| --- | --- | --- | --- |
| A-F-01 | Telemetry identity did not propagate session-bound engagement identity | Session-bound identity is carried into runtime telemetry for shell, webfetch and native tools; MCP side-effect calls also pass the explicit session engagement ID (restoring the rebase typecheck) | WS1 / `3e508a03` |
| A-F-02 | Free-flow lacked engagement supervision, verification wiring and a completion gate | Runtime supervision helpers, shell-egress runtime delegation, session tool outcomes, auto-brief status; findings connected to verification and completion in `run_intel_brief`; `finding_verifier` accepts `finding_id`; **now enforced at runtime by `freeflow-gate.ts` in `SessionPrompt.runLoop`** | WS4/WS5 + review fix / `b0cdf1e0`, `7f8fef26`, `1d452fd8` |
| A-F-03 | Verification results had divergent persistence contracts | Canonical persistence path for all verifiers; **authoritative success now also requires engagement identity, finding identity and a persisted row; unbound diagnostics are non-authoritative** | WS2 + review fix / `99e904d4`, `1d452fd8` |
| A-F-04 | Blitz verified proof was lost across assessment handoff | `blitz-proof.ts` preserves proof/identity through executor handoff, finding identity, reporting and shared types | WS3 / `3cb93664` |
| A-F-05 | Blitz did not integrate SPEC recall and verified submission | Blitz phase context, agent runner, planner and supervisor recall SPEC; verified submission is gated; service attaches experience services | WS6 / `66c5c16c` |
| A-F-06 | Blitz did not consult or track Incremental Intelligence | Planner, agent runner and supervisor recall II, record usage and produce summaries; service provides II access | WS7 / `6f8ce1f5` |
| A-F-07 | Duplicate Blitz path and a second assessment engine reachable by the model | **Status: resolved.** TS `/blitz` delegates to the one `/assess` publisher; legacy in-ReAct bridge is opt-in only; `assessment_orchestrator` is command-only and removed from the ReAct registry/prompts; **orchestrator `_run_blitz_specialists` and `blitz_mode` routing are removed**, with tests that assert removal and no duplicate route | WS9 + review fix / `2969df60`, `1d452fd8` |
| A-F-08 | Native tool scope could come from ambient config instead of the bound engagement | Python lookup/scope snapshot; TS lookup/cache; bound native tools, child env and shell/webfetch use engagement scope; **any non-empty engagement ID now fails closed on missing/unavailable lookup instead of using ambient scope**; ambient path is only for genuinely unbound calls | WS8 + review fix / `43f5a6aa`, `1d452fd8` |
| A-F-09 | Two assessment engines could diverge in lifecycle/reporting | **Status: resolved as a documented supported split.** TS `/blitz` delegates to the one report/audit-bundle publisher; Python CLI is retained as a separate headless surface with the same outcome invariants pinned by a shared cross-entry contract fixture and tests in both languages | WS9 + review fix / `2969df60`, `1d452fd8` |

## 4. Key implementation notes

### Runtime free-flow gate

- `freeflow-gate.ts` returns `allow` or a typed `block` (`replan`,
  `verification`, `completion`) with a directive and gaps.
- Replan priority: `evaluation.detected && recommended_action == "replan"`
  with no blocker and a selected/active strategy.
- Verification priority: unverified findings or confirmed claims without
  persisted proof, especially when the assistant claims confirmation in natural
  language. Completion with unresolved verification is contradictory and is
  blocked.
- Completion: `completion.complete !== true` with gaps/blockers.
- `SessionPrompt.runLoop` reloads the brief with `fresh: true` at finish,
  persists the directive as a synthetic user part, skips the top-of-loop
  early-exit check while a gate retry is pending, and after 2 retries removes
  noncompliant assistant text and writes the deterministic limitation.

### Fail-closed engagement scope

- `checkShellDestination(target, { engagementId })` denies on any missing,
  unavailable or snapshot-less engagement lookup; only an empty engagement ID
  uses the ambient operator allowlist.
- `resolveDirectToolScope(engagement)` enforces the same rule for native
  registry tools: a non-empty engagement ID without a usable scope resolves to an
  unavailable fail-closed scope, not the legacy ambient checker.
- `boundToolScope()` also fails closed for missing/unavailable lookups.
- This preserves current master's default allowlist configuration: an unbound
  registry call is refused before spawn, and a bound call must have an
  allowlist that permits the target.

### Authoritative verification contract

- Wrapper success: `verified && authoritative && persisted`, where
  `authoritative` requires non-empty engagement and finding IDs, and `persisted`
  requires a verification row ID.
- Unbound or identity-incomplete reproductions remain available as diagnostic
  results (`diagnostic: true`, `authoritative: false`, exit 1) and never write a
  dangling verification row.
- TS contract parser and workflow runner refuse results that explicitly say
  `authoritative: false` or `persisted: false`; promotion/reporting consumers
  cannot treat diagnostics as proof.

### Blitz routing

- The Python orchestrator no longer has `_run_blitz_specialists`, `_blitz_argv`,
  `BLITZ_SCAN_PHASES` or `blitz_mode` payload routing.
- `_blitz_recon_summary` remains because business-flow investigation uses it;
  it is not a Blitz executor.
- `test_swarm_wiring.py` asserts the old attributes are absent;
  `test_three_mode_consolidation.py` asserts no duplicate orchestrator route and
  that the MCP `blitz_phase` path is the canonical Blitz executor.
- The legacy ReAct planner bridge is still gated by
  `ARGUS_LEGACY_REACT_BLITZ_PLANNER` (default off).

### Assessment lifecycle split

- Python CLI: `argus-workers/cli/cmd/assess.py` +
  `cli/_local_mode.py::_run_phases` + `assessment_outcome.decide_outcome`.
- TS TUI/CLI: `commands/assess.ts` + `WorkflowRunner` +
  `engagement/completion-gate.ts::decideRunOutcome`.
- The fixture covers clean verified completion, empty run, unverified
  candidates, persistence failure, authorization refusal, interruption, LLM
  degradation, partial phase, failed phase and missing tools. The split and
  interface differences are documented in
  `docs/architecture/assessment-lifecycle-contract.md`.

## 5. Tests executed (post-rebase, review-fix head)

All commands below were run in the isolated worktree with an isolated temporary
`HOME` (and `ARGUS_DATA_DIR` for Python). No live provider or lab target was
used. `bun run typecheck` passed before the test runs.

### TypeScript fast cross-mode batch

```text
cd Argus-Tui/packages/opencode
ARGUS_ALLOW_PLAINTEXT_FALLBACK=1 bun test \
  test/argus/unit/commands/assess.test.ts \
  test/argus/unit/commands/blitz.test.ts \
  test/argus/unit/commands/blitz-single-path.test.ts \
  test/argus/unit/tui-commands-assessment.test.ts \
  test/argus/unit/tui-commands-blitz.test.ts \
  test/argus/unit/tui/assessment-run.test.ts \
  test/argus/unit/assessment/service.test.ts \
  test/argus/unit/engagement/blitz-proof.test.ts \
  test/argus/unit/engagement/checkpoint-store.test.ts \
  test/argus/unit/engagement/checkpoint.test.ts \
  test/argus/unit/engagement/completion-gate.test.ts \
  test/argus/unit/engagement/session-binding.test.ts \
  test/argus/unit/engagement/lifecycle.test.ts \
  test/argus/unit/engagement/reconciliation.test.ts \
  test/argus/unit/security/telemetry-identity.test.ts \
  test/argus/unit/security/engagement-native-scope.test.ts \
  test/argus/unit/security/supervision-runtime.test.ts \
  test/argus/unit/security/shell-egress.test.ts \
  test/argus/unit/security/run-context-target-binding.test.ts \
  test/argus/unit/tool/zword-native-propagation.test.ts \
  test/argus/unit/tool/argus-tools.test.ts \
  test/argus/unit/auto-brief.test.ts \
  test/argus/unit/argus-collaboration.test.ts \
  test/argus/unit/argus-collaboration-sharing.test.ts \
  test/argus/unit/reporting/generator.test.ts \
  test/argus/unit/commands/report.test.ts \
  test/argus/unit/verify-command.test.ts \
  test/argus/unit/investigation/freeflow-gate.test.ts \
  test/argus/unit/assessment/lifecycle-contract.test.ts \
  --timeout 60000
-> 382 pass, 1 fail, 1773 expect() calls across 29 files
```

The one failure is the existing module-load call in
`test/argus/unit/commands/report.test.ts` under the parallel temporary-HOME
run: it still refused plaintext at load time. Re-running the documented
three-file suite with the fallback set passed:

```text
ARGUS_ALLOW_PLAINTEXT_FALLBACK=1 bun test \
  test/argus/unit/commands/report.test.ts \
  test/argus/integration/assess-flow.test.ts \
  test/argus/integration/verify-flow.test.ts --timeout 60000
-> 34 pass, 0 fail, 197 expect() calls across 3 files (41.52s)
```

Workflow-runner and self-healing suites were rerun and passed:

```text
ARGUS_ALLOW_PLAINTEXT_FALLBACK=1 bun test \
  test/argus/unit/workflow-runner.test.ts \
  test/argus/unit/workflow-runner-self-healing.test.ts --timeout 60000
-> 78 pass, 0 fail, 230 expect() calls across 2 files
```

Focused new gate/identity tests:

```text
bun test test/argus/unit/investigation/freeflow-gate.test.ts \
  test/argus/unit/security/telemetry-identity.test.ts \
  test/argus/unit/assessment/lifecycle-contract.test.ts --timeout 60000
-> 28 pass, 0 fail (8 gate cases, 17 telemetry cases, 3 lifecycle cases)
```

### TS free-flow loop test (real brief + real engagement DB)

```text
bun test test/session/prompt.test.ts \
  -t "free-flow runtime gate enforces" --timeout 180000
-> 1 pass, 0 fail, 14 expect() calls (27.84s)
```

The test seeds a PENDING finding in a real SQLite engagement, runs three
failing `nmap` calls and three noncompliant finish claims through the real
`SessionPrompt` loop with the real Python brief. It verifies the loop forces
additional model turns, injects the verification directive with the finding id,
replaces the final false claim with the runtime limitation, and leaves the
finding `PENDING` with zero verification rows.

### TypeScript typecheck

```text
cd Argus-Tui/packages/opencode
bun run typecheck
-> exit 0 (tsgo --noEmit)
```

### Python cross-mode / review batch

```text
cd argus-workers
python -m pytest \
  tests/test_three_mode_consolidation.py \
  tests/test_blitz_orchestration.py \
  tests/test_blitz_service.py \
  tests/test_blitz_spec_intelligence.py \
  tests/test_freeflow_verification_completion.py \
  tests/test_m7_adaptive_freeflow.py \
  tests/test_react_agent.py \
  tests/test_reasoning_upgrades.py \
  tests/test_agent_prompts.py \
  tests/test_assessment_orchestrator.py \
  tests/test_tool_definitions.py \
  tests/test_engagement_scope_cli.py \
  tests/test_effective_scope.py \
  tests/test_scope_fail_closed.py \
  tests/test_verification_canonical_persistence.py \
  tests/test_finding_verifier.py \
  tests/test_tool_finding_verifier.py \
  tests/test_verification_contract_parity.py \
  tests/test_assessment_identity_wiring.py \
  tests/test_assessment_lifecycle_contract.py \
  -p no:cacheprovider -q
-> 319 passed, 13 warnings in 49.95s
```

Focused review set (random order enabled):

```text
python -m pytest \
  tests/test_swarm_wiring.py tests/test_result_contract.py \
  tests/test_verification_canonical_persistence.py \
  tests/test_three_mode_consolidation.py \
  tests/test_assessment_lifecycle_contract.py \
  tests/test_phase12_outcome_contract.py \
  -p no:cacheprovider -q
-> 65 passed, 8 warnings in 7.83s
```

Note on `test_swarm_wiring.py`: the module-level OpenTelemetry mock in that
file can leave `agent.swarm` bound to an equivalent `tools.scope_validator`
module object that is no longer the one in `sys.modules`. The local-target tests
now patch the module object actually used by `agent.swarm`; the real
`authorize_target` entry point is still the only authorization path, and both
authorized and refused outcomes are asserted. No production control was
weakened.

## 6. Unverified and skipped checks

- **PostgreSQL tests were not run**: no `DATABASE_URL`/PostgreSQL service is
  available here. PostgreSQL-specific suites (`test_spec_postgres_live.py`,
  `test_spec_postgres_store.py`, `test_collaboration_postgres.py`,
  `test_verification_persistence_p6_pg.py`, DB-backed briefing/lifecycle tests)
  remain **unverified**.
- **Live isolated-lab end-to-end runs were not attempted**: no live LLM
  provider or target lab; all evidence above is unit/integration/mock plus one
  loop test with scripted model responses and a real Python brief/SQLite store.
- **Full `prompt.test.ts` suite was not rerun in full**: only the new filtered
  loop test was run post-rebase. Other milestone tests in that file use the
  scripted harness and may need revalidation if their scripted "complete" text
  now triggers the runtime gate.
- The parallel temporary-HOME `report.test.ts` module-load failure is still
  environment-specific; the three-file fallback rerun passed.
- The full PostgreSQL and live-lab checks, plus any matrix CI, must complete
  before merge or release.

## 7. Commit inventory

Branch rebased onto `master` `8d53c5cb517a14a5b36af0963ce7e42c7117a46d`; the
original workstream commits were rewritten as:

| Order | Commit | Subject |
| --- | --- | --- |
| 1 | `3e508a031ed49d9d6922065732894d679bbfb288` | fix(telemetry): propagate session-bound engagement identity |
| 2 | `99e904d41858d23951b617ff787439c627f1415a` | fix(verification): unify verifier persistence contract |
| 3 | `3cb93664ee143e786d3e7d8b90c0f13b0ada9f67` | fix(blitz): preserve verified proof across assessment handoff |
| 4 | `b0cdf1e08436febea7cc7be8f0a5e1d60c5672f9` | fix(freeflow): wire engagement supervision into session tools |
| 5 | `7f8fef269d1bb31c3db1de270223e4a1e1833ad7` | fix(freeflow): connect findings to verification and completion gate |
| 6 | `66c5c16cfc18d021a61acfff3671333e3a3169d2` | fix(blitz): integrate SPEC recall and verified submission |
| 7 | `6f8ce1f5a34a2a7305195eb1407371c2aa27ea52` | fix(blitz): consult and track Incremental Intelligence |
| 8 | `43f5a6aabea038011d712966f286c5871017caed` | fix(tools): resolve native tool scope from bound engagement |
| 9 | `2969df606fc290b2799766ddbf5259bd97571b45` | fix(assessment): consolidate command paths and single Blitz executor |
| 10 | `46971d16778f448885d9e026af41c8e7fdda4c36` | docs(report): record three-mode architecture remediation evidence |
| 11 | `1d452fd8592737c5fcb05744c6dadf3bcd605f2e` | fix(assessment): enforce runtime free-flow gates and close review gaps |
| 12 | (this docs commit) | docs(report): refresh remediation report for review fixes |

## 8. Independent verification checklist

1. Confirm the worktree is on `fix/three-mode-architecture-remediation` at
   `1d452fd8` (or later docs commit) and `git status` is clean.
2. Run `cd Argus-Tui/packages/opencode && bun run typecheck`; expect exit 0.
3. Run the focused TS fast batch from §5 (set
   `ARGUS_ALLOW_PLAINTEXT_FALLBACK=1` for a temporary HOME); expect 382+ pass.
   If the parallel `report.test.ts` module-load failure appears, rerun the
   three-file fallback suite; expect 34 pass.
4. Run the focused free-flow loop test from §5; expect 1 pass.
5. Run `bun test test/argus/unit/workflow-runner.test.ts
   test/argus/unit/workflow-runner-self-healing.test.ts`; expect 78 pass.
6. Run the Python cross-mode/review batch from §5; expect 319+ passed.
7. With an isolated PostgreSQL database, run the skipped DB-backed suites
   (SPEC, collaboration, verification persistence, briefing/lifecycle) and
   confirm migrations/indexes apply cleanly.
8. In an isolated lab (no production targets), run `/assess`, a free-flow
   session and `/blitz` end-to-end:
   - `/assess` and `/blitz` write the same report and audit bundle paths;
     Blitz bundle contains `mode: "blitz"` and `blitz.requests`.
   - Free-flow: a model that claims completion or verification without
     persisted proof is blocked, directed to verify, and after two retries the
     loop publishes the runtime limitation instead of the false claim.
   - Blitz uses `blitz_phase` -> `agent.blitz.supervisor`; no orchestrator
     `_run_blitz_specialists` path and no legacy ReAct bridge unless explicitly
     opted in.
   - Native tools, shell and webfetch use the bound engagement scope; missing
     or unavailable lookup denies network access for a bound session.
   - Unbound `finding_verifier` output is diagnostic only, exit non-zero, and
     never persists or promotes proof.
9. Verify `assessment_orchestrator` is not present in the ReAct registry or
   tool-selection prompt and is marked `commandOnly` in TS specs.
10. Do not merge or deploy until steps 7–8 are complete and reviewed.

## 9. Conclusion

The five review findings are addressed at source and test level: the free-flow
loop now enforces verification/completion/replan decisions at runtime, bound
engagement scope fails closed on lookup failure, unbound verification is
explicitly diagnostic and non-authoritative, the legacy orchestrator Blitz path
is removed, and the CLI/TUI `/assess` split is documented and pinned by a
shared contract fixture. The branch is rebased onto current `master` with its
scope hardening preserved. PostgreSQL-backed checks and live isolated-lab
end-to-end validation remain unverified in this environment.
