# 09 — Limitations and unverified items

This document separates what was implemented, what was tested, what was demonstrated by a real run, and what remains unverified or limited.

## Unverified or unavailable in this environment

| Area | Status | Detail |
|---|---|---|
| PostgreSQL-backed durability paths | Unverified here | No PostgreSQL service or `DATABASE_URL` is available in the local environment. Local mode intentionally uses SQLite and logs `verification_results` unavailable, not empty. Existing PostgreSQL-dependent test suites were not run. |
| `argus assess` analyze phase in local mode | Degraded, documented | The outer E2E CLI completes the coverage planner, evidence, finding and timeline persistence, but the analyze phase reports `DATABASE_URL is not set — cannot create snapshot for analysis` and the CLI exits 2 (`DEGRADED`). This is existing local-mode analysis snapshot behaviour. |
| Remote or non-loopback targets | Deliberately not run | Benchmark enforces loopback-only target; no external traffic was sent. Production egress policy still blocks passive tools (`amass`, `subfinder`) and port-scan target parsing warning for port `1000` in recon logs. |
| Mode B planner default budget | Not the default 3-strategy budget | Mode B uses `--coverage-max-strategies 64 --coverage-request-budget 1200` with explicit lab context to allow the normal autonomous planner to select and execute all observed/authorized strategies. The CLI ordinary default remains 3 strategies / 120 requests, and tests verify smaller budgets skip remaining strategies with `run_budget`. |
| Flow strategy negative controls | Weaker than strict endpoint controls | Flow strategies record `negative_control_status=passed` from the existing flow-DSL contract baseline control run (`control_run.baseline_readable`) and state readback, not a separate strict endpoint request. Verifier strategies have independent strict negative-control endpoints/source lines. |
| Performance comparison | Not a speed claim | Mode A/Mode B wall-clock is dominated by the shared target governor after rate-limit tests (1 req/s backpressure), 51 lab resets and source static scan (~16 s first call). Baseline 0.866 s covered only 19 flows with no resets, no rate-limit traffic and no source scan. Request totals and wall-clock ratios are reported for fairness, not as a speedup claim. |
| Full repository test suite | Not run in full | Focused new tests, existing flow/planning/model/matrix tests, grouping/tooling tests and lint were run (see `08-test-results.md`). The full 666-module repository suite and browser/TUI tests were not run. |
| Fixture order dependence without reset | Limitation for ordinary assessments | Flow templates that mutate card seed state can affect later flows if an assessment does not reset the lab between strategies. An initial autonomous run without `--coverage-reset-lab` missed VB-MASS-003 for this reason; Mode B final run uses the explicit lab-reset option. This is an existing template/state coupling, not a fake result. |
| Evidence redaction scope | Limited to known sensitive key/string patterns | String leaves use regex `redact_evidence`; structured objects use `redact_json_payload` to redact sensitive scalar fields without breaking JSON. Post-review checks parse every stored evidence file, verify hashes, and confirm no synthetic lab tokens/passwords appear. New secret field names or encodings still need review. |

## Known local logs and warnings (not hidden)

- `requests`/urllib3 dependency warning from the project virtual environment.
- `REDIS_URL not set — defaulting to redis://localhost:6379` on some library imports; no Redis is required for local SQLite runs.
- Recon logs: `amass` and `subfinder` blocked by egress policy; `naabu` denied for target `1000` because the port is passed as a target by the upstream tool wrapper; 40+ raw observations remain unverified candidate observations and are not counted as verified findings.
- Local mode logs: rate-limit event persistence and verification result persistence unavailable without PostgreSQL; the coverage ledger and SQLite finding/evidence stores carry the proof.

## Checklist immutability confirmation

The checklist `live-testing/vulnbank-gap-checklist.json` was not edited. It retains 51 item ids, 14 classes, the official evidence vocabulary and objectives. The existing baseline artifact `docs/benchmarks/vulnbank-benchmark-baseline-lab.json` was not edited; comparisons are read-only.

## Git and delivery notes

- Branch: `feat/vulnbank-51-item-coverage` in isolated worktree `.worktrees/vulnbank-51-item-coverage`.
- Base commit: `a5edd104fc87c0c0f67d814c51b4f2d566694eda`.
- `master` was not modified; the branch was pushed to `origin/feat/vulnbank-51-item-coverage` at operator request; no merge into `master` was performed.
- Post-review refresh: fixed JSON-corrupting redaction, added flow state/cap evidence, added `required_evidence` to benchmark items, reran Mode A and Mode B, and refreshed the evidence files and benchmark artifacts.
- The final report is `00-final-delivery-report.md`; this package numbers its deliverables 00–09.
