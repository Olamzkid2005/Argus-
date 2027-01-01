# Remediation Evidence Artifacts (R1–R9)

Every item records the test(s) that prove it and the observed result. Stored
alongside this file where a file artifact exists.

| Item | Status | Proof (test / artifact) | Observed result |
|---|---|---|---|
| R1 | DONE | `argus-workers/tests/test_delegation_capacity_reclaim.py`; `Argus-Tui/packages/opencode/test/argus/unit/tool/task-delegation-capacity.test.ts` | Python 5 passed (incl. 25-thread cancel+spawn race); Bun 4 passed |
| R2 | DONE | `docs/audits/AUDIT-BASELINE.md` | Two snapshots 61s apart byte-identical; writer identified as external commit actor |
| R3 (a/b) | DONE-WITH-LIMITATION | `argus-workers/tests/test_r3_canary.py`; `docs/audits/evidence/r3-canary/canary-result.json`, `report.md` | 3 passed; confirmed SQLi finding with persisted `verification_results` row; negative controls refused |
| R3 (c) | DONE | `Argus-Tui/packages/opencode/test/argus/unit/reporting/generator.test.ts` (R3 block) | 3 new tests pass; reporting suite 60 passed |
| R4 | DONE | `argus-workers/scripts/check_doc_claims.py`; `argus-workers/tests/test_doc_claims_check.py`; CI step in `.github/workflows/lint.yml` | `--check` PASSED; 4 tests pass; fake number fails |
| R5 | DONE | `argus-workers/scripts/validate_tool_alignment.py`; `argus-workers/tests/test_tool_registry_coverage.py` | `--check` PASSED; 5 tests pass; fake name on either side fails |
| R6 | DONE | `Argus-Tui/packages/opencode/test/argus/unit/intent-classifier.test.ts` (enumeration test) | 80 passed across intent/freeflow/tui-commands; `/recommend`, `/reconcile`, `/history`, `/repairs` now recognised |
| R7 | DONE | Existing wiring `Argus-Tui/.../browser/egress-bridge.ts` → `python -m runtime.browser_egress serve`; tests `test_browser_slots.py`, `egress-attestation.test.ts`, production test `browser-egress-production.test.ts` | 5 Python passed; 61 TS egress tests passed; supervisor is instantiated on the browser path |
| R8 | DONE | Existing `argus coverage` CLI (`argus-workers/cli/cmd/coverage.py`); `argus-workers/tests/test_coverage_cli.py` | `coverage --registry` emits dimension-separated report; `--engagement` without ledger prints explicit `database_not_configured` unavailability |
| R9 | DONE | `docs/audits/VERIFICATION-DOCTRINE.md` | Doc only; no code change |

## Notes / residual risk

- R3: the canary ran the real verification/persistence pipeline and exported a
  report artifact. It was **not** run as a full engine-orchestrated engagement
  with plan/scope/tool-invocation ledger; that remains the limitation.
- R7: no new wiring was needed because the supervisor was already spawned on the
  production browser path; the existing production test is `skipIf(darwin)` and
  was not executed here.
