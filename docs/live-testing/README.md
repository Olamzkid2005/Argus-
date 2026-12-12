# Live testing log

This folder records live runs of the Argus TUI and agents. Each file is one session or one test goal.

## Rules for entries

- Record facts only: session IDs, tools, statuses, timings, errors.
- Never write API keys, tokens or credential values.
- Mark each step as observed, inferred or not checked.
- Keep the file updated while the test runs. Add a new file for a new goal.

## Index

| Date | File | Goal | Result |
| --- | --- | --- | --- |
| 2026-12-12 | [2026-12-12-argus-branding-and-recon.md](./2026-12-12-argus-branding-and-recon.md) | Start the Argus TUI, set the local Qwen default, run recon on `www.vulnbank.org` | Partial: 7 tools completed, subagent task still marked running |
| 2026-12-12 | [2026-12-12-backend-capability-check.md](./2026-12-12-backend-capability-check.md) | Check runtime, tools, workflows, attack graph, persistence and encryption | Mostly OK; encryption key created; old encrypted data still blocked; no PostgreSQL or Redis |

## Artifacts

| Date | File | Content |
| --- | --- | --- |
| 2026-12-12 | [artifacts/2026-12-12-vulnbank-recon-report.md](./artifacts/2026-12-12-vulnbank-recon-report.md) | First consolidated recon report from a live Argus session, verbatim from the user paste |
| 2026-12-12 | [artifacts/2026-12-12-capability-assessment.md](./artifacts/2026-12-12-capability-assessment.md) | Six demonstrated capabilities from the first recon, with the limits it reported |
