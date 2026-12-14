# Argus Validation Baseline

Audit date: 2026-12-14
Baseline commit: `afc73e2f`; follow-up checks at `5eadea0a`
Method: repository discovery, implementation tracing, controlled local
execution, existing test suites, and a defensive security review.

Working-tree note: an operator change to
`Argus-Tui/packages/opencode/src/argus/commands/doctor.ts` (planner-provider key
selection and the Refuseless endpoint) was in the tree during the follow-up
checks and is committed with this report. The audit did not make it, and did not
change or revert it; the follow-up `argus doctor` run used it. The only files
this audit created are in this directory.

This directory records what Argus actually does on this host, not what its
documentation says it does. No application code, tests or configuration were
modified. No fix was implemented.

## Status vocabulary

| Status | Meaning |
|---|---|
| **VERIFIED** | Implementation and observed behavioural evidence show it works as intended. |
| **PARTIALLY VERIFIED** | Some behaviour was observed; important requirements remain untested or incomplete. |
| **IMPLEMENTED — UNVERIFIED** | Code exists and is connected, but no sufficient behavioural evidence was collected. |
| **BROKEN** | A reproducible failure prevents the intended behaviour. |
| **BLOCKED** | Required infrastructure, platform or permission was unavailable. |
| **NOT IMPLEMENTED** | The claimed capability cannot be found. |

Test existence is not evidence of function. Only commands and suites that were
executed in this audit are cited as evidence.

## Documents

1. [EXECUTIVE-SUMMARY.md](EXECUTIVE-SUMMARY.md)
2. [FEATURE-INVENTORY.md](FEATURE-INVENTORY.md)
3. [FEATURE-VALIDATION-MATRIX.md](FEATURE-VALIDATION-MATRIX.md)
4. [INTELLIGENCE-AUDIT.md](INTELLIGENCE-AUDIT.md)
5. [SECURITY-AUDIT.md](SECURITY-AUDIT.md)
6. [INTEGRATION-AUDIT.md](INTEGRATION-AUDIT.md)
7. [TEST-COVERAGE-REPORT.md](TEST-COVERAGE-REPORT.md)
8. [DEFECT-REGISTER.md](DEFECT-REGISTER.md)
9. [IMPROVEMENT-ROADMAP.md](IMPROVEMENT-ROADMAP.md)
10. [FINAL-ASSESSMENT.md](FINAL-ASSESSMENT.md)

## Controlled fixtures used

- `scenarios/acme-portal/` — synthetic vulnerable portal, loopback only.
- `/tmp/argus-audit-acme.db` and `/tmp/argus-audit-acme.json` — disposable
  audit database and result set.
- Existing unit/integration suites; no test was edited, skipped or weakened.

No external target was contacted. The only outbound calls were the configured
LLM endpoint (which returned 403), DNS resolution in `doctor`, and package
metadata used by the suites.
