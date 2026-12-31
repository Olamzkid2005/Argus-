# Assessment lifecycle contract: Python CLI vs TUI `/assess`

Date: 2026-12-31
Status: supported split, contract-tested through `contracts/assessment-lifecycle-contract.json`

Argus has two supported assessment launch surfaces. They are intentionally
separate processes with separate ownership of reporting, but they must agree on
the safety and evidence invariants that decide whether an assessment may claim
completion. This document records that split and the tests that keep it honest.

## Supported entry points and ownership

| Surface | Entry point | Lifecycle owner | Primary use |
| --- | --- | --- | --- |
| Python CLI | `argus-workers/cli/cmd/assess.py` -> `cli/_local_mode.py::_run_phases` | Python `Orchestrator` phases (`recon`, `scan`, `analyze`, `report`) + `assessment_outcome.decide_outcome`; prints/writes the JSON result and persists engagement/finding/outcome state | Headless/local operator runs, offline lab runs and Python-side integration |
| TUI `/assess` and `/blitz`; TS CLI `argus assess`/`argus blitz` | `Argus-Tui/packages/opencode/src/argus/commands/assess.ts` -> `runAssessment` -> `WorkflowRunner` | TS `WorkflowRunner` -> MCP/Python worker, TS engagement store, `engagement/completion-gate.ts::decideRunOutcome`, markdown report + `audit-bundle.json` | Interactive investigation and the consolidated Blitz mode |

The split is deliberate, not accidental duplication:

- **Python CLI** owns its local engagement setup, phase execution, terminal JSON
  output and Python `assessment_outcome` persistence. It does not publish a TS
  markdown report or `audit-bundle.json`.
- **TUI / TS lifecycle** owns the TS engagement store, WorkflowRunner task
  lifecycle, report generation and audit bundle. `/blitz` is only a mode of the
  same `assessCommand` lifecycle, not a second implementation.
- The Python CLI is retained. Removing it was not a goal; the goal is that both
  surfaces enforce the same decision semantics.

## Shared invariants

Both surfaces consume the same shared inputs and contracts:

- **Scope and authorization** — Effective engagement scope is resolved from the
  engagement (`tools/effective_scope.py` on the Python side, engagement-bound
  scope lookup in `src/tool/argus-tools.ts` on the TS side). An
  authorization refusal stops before work and is recorded as `FAILED` with an
  `authorization_denied` limitation (Python exit code 3).
  **TS distinction:** `WorkflowRunner.run` validates the target before it
  creates or updates an engagement, so a target/scope refusal throws before
  `decideRunOutcome` runs and is **not** persisted as a FAILED assessment for a
  new engagement. The fixture's `authorization_denied_is_failed` case pins the
  decision helper (`decideRunOutcome({ authorizationDenied: true })`), not a
  persisted entry-point outcome. Callers that record an authorization denial in
  an existing engagement must pass that fact to the helper explicitly.
- **Persistence** — A required durable write failure produces `FAILED`, never a
  clean completion (Python exit code 4; TS `decideRunOutcome` returns `FAILED`
  and the runner marks the engagement `FAILED`).
- **Verification and proof** — Only authoritative persisted verification proof
  may promote a finding or satisfy completion. The wrapper requires engagement
  and finding identity for authoritative verification; unbound diagnostic
  reproduction is labelled non-authoritative and is not persisted proof
  (`contracts/verification_contracts.json`, `tools/verification/result_contract.py`,
  `src/argus/bridge/verification-contract.ts`). Python `classify_findings`
  keeps unverified observations in `candidates`; TS `decideRunOutcome` records
  unverified candidates and missing verification evidence as gaps.
- **Completion** — Neither surface may return `COMPLETED` while phases are
  incomplete, candidates are unverified, verification evidence is missing,
  goals are unproven, tools are unavailable or degradations remain. Both
  surface gaps explicitly (`COMPLETED_WITH_GAPS`) and degrade critical failures
  (`DEGRADED`/`FAILED`). A failed phase maps to Python `DEGRADED` and TS
  `PARTIAL`; both are non-clean and non-success, and the cross-entry fixture
  pins this documented mapping.

## Cross-entry contract tests

The normalized facts and expected outcomes live in one shared fixture:

- `contracts/assessment-lifecycle-contract.json` (`argus.assessment_lifecycle.v1`)
- Python side: `argus-workers/tests/test_assessment_lifecycle_contract.py`
- TUI/TS side: `Argus-Tui/packages/opencode/test/argus/unit/assessment/lifecycle-contract.test.ts`

The fixture covers clean verified completion, empty runs, unverified candidates,
persistence failure, authorization refusal, interruption, LLM degradation,
partial phase, failed phase and missing tools. Any change to either
`decide_outcome` or `decideRunOutcome` must keep both tests green together. The
authorization-denial case exercises the shared decision helper on the TS side
only; it does not claim that the `/assess` entry point persists a FAILED
assessment for a pre-validation refusal. The
two surfaces are not claimed to share a report format, resume implementation or
exit-code table; those interface differences are listed above and in the
remediation report.
