# Three-Mode Architecture Remediation

Date: 2026-12-31
Branch: `fix/three-mode-architecture-remediation`
Worktree: `.worktrees/three-mode-architecture-remediation`
Base: `master` @ `35d249ad01861e1c0cccdf22996744a9c37e19fb`
Final implementation head: `c32a796e207bc12bea456eb309df718f5fdf1ad3` (this report is added by the following documentation commit on the same branch)
Status: **implementation complete in the isolated worktree; not merged, pushed, or deployed.**

## 1. Executive summary

The audit findings A-F-01 through A-F-09 are implemented as nine sequential
workstreams. Each workstream has its own commit and focused tests. The changes
reuse the existing assessment service, WorkflowRunner, engagement store,
verification/finding pipeline, reporting, audit bundle, checkpointing, SPEC,
Incremental Intelligence, MCP transport and scope services. No competing
runtime architecture was introduced.

Three execution modes now share the same safety and evidence spine:

- **`/assess`**: the single assessment command path (`assessCommand`) and
  `runAssessment` service boundary.
- **Free-flow**: ordinary ReAct/chat sessions now report bound engagement
  telemetry, supervise engagement actions, verify findings, and use the
  completion gate.
- **Blitz**: `/blitz` is a thin mode adapter over the `/assess` command path;
  Blitz execution has one canonical path, `blitz_phase` ->
  `agent.blitz.supervisor`, with SPEC recall/submission and Incremental
  Intelligence recall/tracking.

Scope is resolved from the bound engagement for native tools, shell egress and
webfetch. Existing safety controls remain fail-closed; no assertion was weakened
to make a test pass.

## 2. Audit findings and resolution

| Finding | Problem | Resolution | Workstream / commit |
| --- | --- | --- | --- |
| A-F-01 | Telemetry identity did not propagate session-bound engagement identity | Session-bound identity is carried into runtime telemetry for shell, webfetch and native tools; provenance fields stay engagement-scoped | WS1 / `d95e882a` |
| A-F-02 | Free-flow lacked engagement supervision, verification wiring and a completion gate | Runtime supervision helpers, shell-egress runtime delegation, session tool outcomes, auto-brief status; findings connected to verification and completion in `run_intel_brief`; `finding_verifier` accepts `finding_id` | WS4, WS5 / `924a92be`, `c46e2dab` |
| A-F-03 | Verification results had divergent persistence contracts | `finding_verifier.py` and `run_finding_verifier.py` share the canonical persistence contract; metrics updated; failure makes output unsuccessful instead of reporting success | WS2 / `85ad2620` |
| A-F-04 | Blitz verified proof was lost across assessment handoff | `blitz-proof.ts` preserves proof/identity through executor handoff, finding identity, reporting and shared types; verification candidate proof is not dropped | WS3 / `468cd0f1` |
| A-F-05 | Blitz did not integrate SPEC recall and verified submission | Blitz phase context, agent runner, planner and supervisor recall SPEC; `submit_verified_experiences` is gated to verified outcomes; service attaches experience services; TS `blitz-phase` passes objective context | WS6 / `dd7ae452` |
| A-F-06 | Blitz did not consult or track Incremental Intelligence | Planner, agent runner and supervisor recall II, record usage and produce summaries; service provides II access | WS7 / `25db20da` |
| A-F-07 | Duplicate Blitz path and a second assessment engine reachable by the model | TS `/blitz` delegates to the one `/assess` command publisher; Python legacy in-ReAct Blitz planner bridge is opt-in only (`ARGUS_LEGACY_REACT_BLITZ_PLANNER`, default off); `assessment_orchestrator` is command-only and removed from the ReAct registry and tool-selection prompt | WS9 / `c32a796e` |
| A-F-08 | Native tool scope could come from ambient config instead of the bound engagement | Python `run_engagement.py --scope` / lookup scope snapshot; TS lookup/caching of engagement scope; `argus-tools.ts` enforces bound engagement scope on native tools, child env and shell/webfetch destinations; session binding cache reset clears scope | WS8 / `0cfc28ab` |
| A-F-09 | Two assessment engines could diverge in lifecycle/reporting | `assessCommand` owns the one report and audit-bundle publisher; `blitzCommand` is a thin delegation; Blitz keeps its bundle `mode: "blitz"` and `blitz.requests` metadata; the legacy Python orchestrator is no longer offered to the agent | WS9 / `c32a796e` |

## 3. Workstream changes

### WS1 — Telemetry identity (`d95e882a`)

- Propagates the session-bound engagement identity into runtime telemetry and
  context (`tool-context.ts`, `runtime-telemetry.ts`, `shell-egress-runtime.ts`).
- Tool invocations for shell, webfetch and native tools report the bound
  engagement instead of an unbound/ambient identity.
- New tests: `test/argus/unit/security/telemetry-identity.test.ts` (17 cases).

### WS2 — Verification persistence (`85ad2620`)

- Unifies the verifier persistence contract between the in-process tool
  (`tools/finding_verifier.py`) and the standalone wrapper
  (`tools/scripts/run_finding_verifier.py`).
- Persistence failures make the wrapper output unsuccessful; assessment metrics
  consume the canonical result shape.
- New tests: `argus-workers/tests/test_verification_canonical_persistence.py`
  covering canonical record creation, wrapper exit/output behavior,
  persistence failure handling and unsupported requests.

### WS3 — Blitz proof preservation (`468cd0f1`)

- Adds `engagement/blitz-proof.ts` and spans it through `browser/proof.ts`,
  `engagement/finding-identity.ts`, `planner/executor.ts`,
  `reporting/generator.ts` and `shared/types.ts`.
- Verified proof survives the Blitz executor -> finding -> report handoff.
- New tests: `test/argus/unit/engagement/blitz-proof.test.ts` (354 lines).

### WS4 — Free-flow supervision (`924a92be`)

- Adds runtime telemetry supervision helpers and delegates shell egress
  decisions through the runtime boundary.
- Session tools record non-self-recorded outcomes; `supervision-bridge.ts`
  emits free-flow outcomes; `auto-brief.ts` includes supervision status.
- New tests: `test/argus/unit/security/supervision-runtime.test.ts` and added
  coverage in `test/argus/unit/auto-brief.test.ts`.

### WS5 — Free-flow verification and completion gate (`c46e2dab`)

- `run_intel_brief.py` connects verified findings to completion blocks and
  guidance; the completion gate cannot be satisfied by an unverified claim.
- `finding_verifier` YAML, regenerated Python tools and TypeScript
  generated specs/tools gain the `finding_id` parameter so verification is
  attached to the canonical finding.
- New tests: `argus-workers/tests/test_freeflow_verification_completion.py`
  and additional `auto-brief.test.ts` cases.

### WS6 — Blitz SPEC integration (`dd7ae452`)

- Blitz `PhaseContext`, planner, agent runner, supervisor and service recall
  relevant SPEC procedures and expose SPEC context to the phase objective.
- Verified Blitz experiences are submitted through
  `submit_verified_experiences`; unverified experiences are refused by the
  existing gate.
- TS `planner/blitz-phase.ts` includes the objective context in RPC payloads.
- New tests: `argus-workers/tests/test_blitz_spec_intelligence.py`.

### WS7 — Blitz Incremental Intelligence (`25db20da`)

- Planner, agent runner and supervisor consult Incremental Intelligence,
  record usage and attach II summaries to the phase state.
- Added tests in `test_blitz_spec_intelligence.py` for II recall, usage
  tracking and summary propagation.

### WS8 — Engagement-resolved native tool scope (`0cfc28ab`)

- Python `tools/run_engagement.py`: `resolve_engagement_scope`, `--scope`
  argument and `scope` in the `--lookup` payload.
- TS `engagement/run-context.ts`: parses `EngagementScopeSnapshot`.
- TS `engagement/session-binding.ts`: `lookupEngagementScope` with
  found/missing/unavailable cache entries validated by TTL and cleared by
  `resetSessionBindingCache`.
- TS `tool/argus-tools.ts`: `ToolEngagementScope`, binding-aware resolution,
  fail-closed `deny_all` for a bound store record without a usable snapshot,
  preflight scope checks, child environment propagation
  (`ARGUS_SCOPE_MODE=allowlist`, `ARGUS_ALLOWED_TARGETS`, deletes
  `ARGUS_ALLOW_UNSCOPED`) and shell destination checks with engagement IDs.
- TS `security/shell-egress-runtime.ts` passes the bound engagement ID to
  shell destination validation.
- Legacy direct calls without a usable lookup still use the existing
  `checkNativeScope` fallback to preserve established behavior; a found
  engagement record without a scope fails closed.
- New tests: `test/argus/unit/security/engagement-native-scope.test.ts` (8
  cases) and `argus-workers/tests/test_engagement_scope_cli.py` (6 cases).

### WS9 — Single command path and single Blitz executor (`c32a796e`)

- `commands/assess.ts`: `assessCommand` accepts `mode?: "assess" | "blitz"`,
  builds the Blitz request (`mode: "blitz"`, `blitz: true`) when requested,
  writes the report and audit bundle once, adds `mode: "blitz"` and
  `blitz.requests` (audit entries whose event type starts with `BLITZ_`) only
  for Blitz, and labels Blitz stderr messages.
- `commands/blitz.ts`: replaced the duplicated ~80 lines of reporting and
  bundle logic with a thin `blitzCommand` delegation to `assessCommand`.
- Python `agent/react_agent.py`: the retired in-ReAct Blitz planner bridge
  (`plan_wave`/`replan_wave`) is gated by `ARGUS_LEGACY_REACT_BLITZ_PLANNER`
  (default off); canonical Blitz remains `blitz_phase` ->
  `agent.blitz.supervisor`.
- Python `tool_definitions.py`: added `is_command_only_tool`.
- Python `react_agent.py`: `assessment_orchestrator` (and all command-only
  tools) are excluded from the ReAct tool registry, including phase tool
  lists.
- Python `agent/agent_prompts.py`: removed the command-only
  `assessment_orchestrator` entry from the meta tool catalogue.
- Existing tests updated to opt in to the legacy bridge and to expect only
  non-command-only engines.
- New tests: `Argus-Tui/.../blitz-single-path.test.ts` (2 cases) and
  `argus-workers/tests/test_three_mode_consolidation.py` (5 cases).

## 4. Cross-mode invariant verification

| Invariant | Evidence | Result |
| --- | --- | --- |
| Ordinary chat/ReAct unaffected | ReAct tests, reasoning upgrades, prompts, legacy bridge opt-in; normal planning test asserts bridge is not called | Pass |
| `/assess` lifecycle single path | `assess.test.ts`, `tui-commands-assessment.test.ts`, `assessment/service.test.ts`, `assess-flow.test.ts` | Pass |
| `/blitz` lifecycle single path | `blitz.test.ts`, `blitz-single-path.test.ts`, `tui-commands-blitz.test.ts` | Pass |
| Deterministic fallback preserved | `workflow-runner.test.ts`, `workflow-runner-self-healing.test.ts` (78 pass), ReAct/reasoning tests | Pass |
| Collaboration preserved | `argus-collaboration.test.ts`, `argus-collaboration-sharing.test.ts` | Pass |
| Scope fail-closed | `engagement-native-scope.test.ts`, `shell-egress.test.ts`, `test_engagement_scope_cli.py`, `test_scope_fail_closed.py` | Pass |
| SPEC / Incremental Intelligence separation | `test_blitz_spec_intelligence.py`, `test_verification_canonical_persistence.py`, SPEC/II focused suites | Pass |
| Evidence provenance / verification | `blitz-proof.test.ts`, `test_verification_canonical_persistence.py`, `test_finding_verifier.py`, `test_tool_finding_verifier.py`, `verify-flow.test.ts` | Pass |
| Reporting / audit bundle | `report.test.ts`, `reporting/generator.test.ts`, `blitz-single-path.test.ts`, `verify-command.test.ts` | Pass |
| Checkpoints / engagement lifecycle | `checkpoint.test.ts`, `checkpoint-store.test.ts`, `completion-gate.test.ts`, `lifecycle.test.ts`, `session-binding.test.ts`, `reconciliation.test.ts` | Pass |

## 5. Tests executed

All commands were run from the isolated worktree with an isolated `HOME` and
`ARGUS_DATA_DIR` for Python tests. Categories are marked as static, unit,
integration, mock, or live. No live provider/lab run is claimed.

### TS typecheck (static)

```text
cd Argus-Tui/packages/opencode
bun run typecheck
-> exit 0 (tsgo --noEmit)
```

### WS9 focused tests (unit)

```text
bun test test/argus/unit/commands/blitz-single-path.test.ts \
  test/argus/unit/commands/blitz.test.ts \
  test/argus/unit/commands/assess.test.ts --timeout 60000
-> 32 pass, 0 fail, 77 expect() calls across 3 files
```

```text
cd argus-workers
python -m pytest tests/test_three_mode_consolidation.py \
  tests/test_reasoning_upgrades.py tests/test_react_agent.py \
  tests/test_agent_prompts.py tests/test_assessment_orchestrator.py \
  -p no:cacheprovider -q
-> 78 passed, 3 warnings in 4.67s
```

### Part 6 cross-mode suite — TypeScript (unit + integration + mocked bridge)

```text
bun test test/argus/unit/commands/assess.test.ts \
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
  --timeout 60000
-> 369 pass, 1 fail, 1694 expect() calls across 27 files
```

The one failure was `test/argus/unit/commands/report.test.ts` under the
isolated temporary `HOME`: macOS keychain had no master key, and the test
correctly refused to write plaintext encrypted engagement data
(`Cannot write protected engagement data ... Refusing to write plaintext`).
This is an environment setup issue, not a code regression. Re-running with
the documented test opt-out passed:

```text
ARGUS_ALLOW_PLAINTEXT_FALLBACK=1 bun test \
  test/argus/unit/commands/report.test.ts \
  test/argus/integration/assess-flow.test.ts \
  test/argus/integration/verify-flow.test.ts --timeout 60000
-> 34 pass, 0 fail, 197 expect() calls across 3 files (23.83s)
```

Workflow-runner and self-healing suites:

```text
bun test test/argus/unit/workflow-runner.test.ts \
  test/argus/unit/workflow-runner-self-healing.test.ts --timeout 60000
-> 78 pass, 0 fail, 230 expect() calls across 2 files (480.58s), exit 0
```

### Part 6 cross-mode suite — Python (unit + integration + mocked external services)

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
  -p no:cacheprovider -q
-> 313 passed, 12 warnings in 52.56s
```

The warnings are dependency deprecation warnings and existing `pytest.mark.asyncio`
marks on synchronous tests; no test was skipped or xfailed in this run.

### Earlier workstream checks (recorded during implementation)

| Workstream | Focused result |
| --- | --- |
| WS1 | `telemetry-identity.test.ts`: 17 pass |
| WS2 | `test_verification_canonical_persistence.py`: passed (included in the 313-pass batch above) |
| WS3 | `blitz-proof.test.ts` and focused suites passed (included in Part 6 batch above) |
| WS4 | `supervision-runtime.test.ts` (4), `auto-brief.test.ts` (9), `telemetry-identity.test.ts` (17), free-flow tests (6) passed; typecheck exit 0 |
| WS5 | `test_freeflow_verification_completion.py` (6), `test_m7_adaptive_freeflow.py` (6), registry/persistence (29) passed |
| WS6 | `test_blitz_spec_intelligence.py` (4) and orchestration suite (29) passed |
| WS7 | `test_blitz_spec_intelligence.py` (6); orchestration + service (43) passed |
| WS8 | `engagement-native-scope.test.ts` (8), `test_engagement_scope_cli.py` (6); security batch (51); existing argus-tools/telemetry/session-binding/capabilities/zword batch (134); Python registry/canonical persistence batch (26) passed; typecheck exit 0 |
| WS9 | TS 32 pass; Python 78 pass; typecheck exit 0 |

## 6. Unverified and skipped checks

- **PostgreSQL tests were not run**: no `DATABASE_URL`/PostgreSQL service is
  available in this environment. PostgreSQL-specific suites (including
  `test_spec_postgres_live.py`, `test_spec_postgres_store.py`,
  `test_collaboration_postgres.py`, `test_verification_persistence_p6_pg.py` and
  DB-backed briefing/lifecycle tests) must be run in CI or an isolated
  PostgreSQL environment. This is **unverified**, not passed.
- **Live isolated-lab end-to-end runs were not attempted**: no live LLM
  provider or target lab was run, and no Docker assumption is made. All
  verification above uses unit/integration/mock fixtures.
- **No push, merge, deploy or live-install change** was performed, by design.
- The temporary-HOME `report.test.ts` keychain failure recorded above was
  re-run with the documented plaintext fallback; keychain-backed encryption
  behavior itself was not exercised in this environment.

## 7. Commit inventory

| Order | Commit | Subject |
| --- | --- | --- |
| 1 | `d95e882a3eabd5339cc446fe535cd04b9aa88cbb` | fix(telemetry): propagate session-bound engagement identity |
| 2 | `85ad26207880a6c5b72b00a50afca6ff942cd04e` | fix(verification): unify verifier persistence contract |
| 3 | `468cd0f1808a26a88171fe63708d2a117925ab25` | fix(blitz): preserve verified proof across assessment handoff |
| 4 | `924a92be4681beac439fac480b82e644872b2a46` | fix(freeflow): wire engagement supervision into session tools |
| 5 | `c46e2dab5fdf3289e09aa2c3311379d4562cc7fc` | fix(freeflow): connect findings to verification and completion gate |
| 6 | `dd7ae452a904479f1b18aa9ca4874b23e865d4be` | fix(blitz): integrate SPEC recall and verified submission |
| 7 | `25db20daa863b73a004f783523734580f19e2f32` | fix(blitz): consult and track Incremental Intelligence |
| 8 | `0cfc28ab85966ebc3f603464e46ea9641a278f02` | fix(tools): resolve native tool scope from bound engagement |
| 9 | `c32a796e207bc12bea456eb309df718f5fdf1ad3` | fix(assessment): consolidate command paths and single Blitz executor |

All nine commits are on `fix/three-mode-architecture-remediation`; the main
checkout remains at base commit with no uncommitted changes.

## 8. Independent verification checklist

1. Confirm the worktree is on `fix/three-mode-architecture-remediation` at
   `c32a796e` and `git status` is clean.
2. Run `cd Argus-Tui/packages/opencode && bun run typecheck`; expect exit 0.
3. Run the three WS9/new TS tests (`blitz-single-path.test.ts`,
   `blitz.test.ts`, `assess.test.ts`); expect 32 pass.
4. Run the new Python consolidation tests plus `test_reasoning_upgrades.py`,
   `test_react_agent.py`, `test_agent_prompts.py`,
   `test_assessment_orchestrator.py`; expect 78 passed.
5. Run the Part 6 Python batch from §5; expect 313 passed (or more if
   environment-specific tests are added).
6. Run the Part 6 TS fast batch and the workflow-runner/self-healing batch;
   set `ARGUS_ALLOW_PLAINTEXT_FALLBACK=1` when using an isolated temporary
   `HOME` without a keychain key.
7. With an isolated PostgreSQL database, run the skipped DB-backed suites
   (SPEC, collaboration, verification persistence, briefing/lifecycle) and
   confirm migrations/indexes apply cleanly.
8. In an isolated lab (no production targets), run `/assess`, a free-flow
   session and `/blitz` end-to-end:
   - `/assess` and `/blitz` write the same report and audit bundle paths;
     Blitz bundle contains `mode: "blitz"` and `blitz.requests`.
   - Free-flow actions are supervised, findings remain unverified until
     verification, and completion does not pass with unverified findings.
   - Blitz uses `blitz_phase` -> `agent.blitz.supervisor`; no legacy ReAct
     plan bridge appears unless `ARGUS_LEGACY_REACT_BLITZ_PLANNER` is set.
   - Native tools, shell and webfetch use the bound engagement scope, and an
     unscoped/deny-all engagement fails closed.
   - SPEC and Incremental Intelligence are consulted and recorded according to
     the verified/unverified rules.
9. Verify `assessment_orchestrator` is not present in the ReAct registry or
   tool-selection prompt and is marked `commandOnly` in TS specs.
10. Do not merge, push or deploy until steps 7–8 are complete and reviewed.

## 9. Conclusion

All nine workstreams are implemented with per-workstream commits and tests in
the isolated worktree. Focused and cross-mode unit/integration/mock checks
pass, along with TypeScript typecheck. PostgreSQL-backed tests and live
isolated-lab end-to-end validation remain unverified in this environment and
must be completed before merge or release.
