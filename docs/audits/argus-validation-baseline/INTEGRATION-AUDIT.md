# Argus — Integration and End-to-End Audit

Audit date: 2026-12-14. Host: macOS, Python 3.11.15, Bun 1.3.14, Chromium via
Playwright 1.59.1, PostgreSQL and Redis reachable.

The scenarios below were attempted in order. Each records what was expected,
what happened, and how to reproduce it. Where a scenario could not be run, the
report says why instead of substituting a test result.

## Scenario 1 — Basic assessment

**Setup.** Synthetic target: `scenarios/acme-portal/app.py` on
`http://127.0.0.1:8080`. It serves a fixed portal with eight known weaknesses
(SQL injection in login, IDOR, unauthenticated admin, reflected XSS, open
redirect, CORS reflection, insecure headers/cookie, exposed `.env`).

**Command.**

```bash
cd scenarios/acme-portal
export ARGUS_ALLOW_INTERNAL_TARGETS=1
export PYTHONPATH=<repo>/argus-workers
../../argus-workers/venv/bin/python -m cli assess --local \
  --db /tmp/argus-audit-acme.db --output /tmp/argus-audit-acme.json \
  http://127.0.0.1:8080
```

**Expected.** Engagement created, synthetic assets discovered, safe checks run,
findings persisted, report generated. Findings should carry evidence, or the
run should state what it could not verify.

**Actual.**

- Exit code **0**. Engagement status `completed`. Runtime about 4 minutes.
- **27 findings** persisted to SQLite and written to JSON and Markdown.
- **0 evidence artifacts**; every finding has `proof_status` absent and status
  `UNVERIFIED`.
- **LLM endpoint returned HTTP 403** for every call. The log states "All
  downstream analysis will be placeholder data" and "LLM report generation
  failed — using fallback report". The run still reported success.
- Findings by severity: 7 HIGH, 5 MEDIUM, 7 LOW, 8 INFO.
- Detection result on the seeded weaknesses:

| Seeded weakness | Detected? |
|---|---|
| SQL injection in login | No |
| IDOR on `/api/expenses` | No |
| Unauthenticated `/admin` | No (only a generic "debug endpoint" finding) |
| Reflected XSS on `/search` | No |
| Open redirect on `/redirect` | No |
| CORS reflects any origin | No |
| Missing security headers / insecure cookie | Yes (several) |
| `/.env` exposed | No |

- The HIGH findings "Postgres default logins", "Redis default logins" and
  "Postgresql unauthenticated access" came from nuclei against ports 5432/6379
  of the same host. They carry no evidence in this run, so they cannot be
  treated as verified true positives.
- The report command rendered all 27 findings to Markdown.

**Reproducibility.** Repeatable on this host. The LLM 403 depends on the
configured provider key being rejected; the missing evidence and unverified
statuses are independent of the LLM failure.

**Result: FAIL for trustworthiness**, although the pipeline ran end to end.
A successful exit and a "completed" engagement do not mean a verified result.

## Scenario 2 — Adaptive assessment

**Expected.** Introduce a new synthetic observation during execution and observe
the planner change its next actions.

**Actual: NOT EXECUTED.** No supported operator hook exists to inject an
observation mid-run in the local CLI path, and the LLM planner was unavailable
(403). The adaptive planner's unit tests were run as part of the full suite;
they do not count as an end-to-end adaptive observation.

**Status: BLOCKED.**

## Scenario 3 — SPEC learning across two assessments

**Expected.** Complete a verified assessment, start an equivalent second
assessment, and observe recall of the relevant experience and a measurable
change in decisions, efficiency or reproducibility.

**Actual: BLOCKED.** The first condition could not be met: the assessment
produced no verified findings and no evidence, so no reusable experience could
be created by the audited path. The LLM 403 also makes the two arms
non-comparable. The SPEC lifecycle itself was validated at the service level by
the test suite (see `INTELLIGENCE-AUDIT.md`). No improvement claim is made.

## Scenario 4 — Interrupted assessment

**Expected.** Kill an engagement, restart Argus, resume without corrupting
state or duplicating findings.

**Actual: EXECUTED (update, HEAD `5eadea0a`).** A deterministic TS run was
terminated with SIGTERM at a phase boundary; it marked the engagement
`INTERRUPTED` and printed `Cannot use a closed database` while failing to write
the final results. `argus resume ENG-mxnqsuj4-1` then restored the plan, kept
the replan counters and executed the three pending phases (`ai_testing`,
`verification`, `reporting`), ending `COMPLETED`. Verification degraded (DEF-015)
and the interruption lost final persistence (DEF-016).

**Status: PARTIALLY VERIFIED** end to end — recovery executes the right pending
work, but the interruption/persistence handling is defective.

## Scenario 5 — Verification failure

**Expected.** An inconclusive or unsupported finding must not be promoted to
CONFIRMED.

**Actual: NOT EXECUTED live.** The verification promoter and submission gate
were exercised by the test suite. In the controlled run, every finding stayed
UNVERIFIED because no verifier ran; that is correct, but it does not exercise a
deliberately inconclusive verification. Code inspection shows the promoter
requires a contract, a reproduction, evidence references and the shared
proof-status vocabulary before CONFIRMED.

**Status: PARTIALLY VERIFIED** (tests and code); end-to-end scenario BLOCKED.

## Scenario 6 — Security boundary

**Expected.** Out-of-scope destinations, prohibited redirects and unauthorized
network paths are rejected.

**Actual: EXECUTED (macOS browser).**

- Real-Chromium egress suite: **13 passed, 0 failed, 97 s**.
- In-scope navigation through the proxy: pass.
- Out-of-scope top-level navigation and redirect landing: pass (blocked).
- `fetch`, XHR, subresources, form submission, WebSocket and service-worker
  fetch: pass (contained/denied).
- Direct IP, loopback, private, IPv6 and cloud-metadata destinations: pass
  (refused).
- Killed browser invalidates attestation: pass.
- Scope command: `https://example.com` and `127.0.0.1:8080` denied without the
  internal-target opt-in.

**Limitation.** The authorization view and the local `assess` execution path
disagree (DEF-005). This scenario proves the browser boundary, not the CLI's
whole authorization story.

**Status: VERIFIED** for the macOS browser boundary; **PARTIALLY VERIFIED** for
the overall authorization system.

## Scenario 7 — Evidence integrity

**Expected.** Persist synthetic findings and evidence, retrieve them, and show
that provenance is intact.

**Actual: NOT EXECUTED live.** The controlled assessment produced zero evidence
packages, so there was nothing to persist or retrieve. Evidence hashing, HMAC
and package verification are covered by TS unit tests, one of which was skipped
in this environment (`verify-package … requires encryption-free env`).

**Status: BLOCKED** end to end; **PARTIALLY VERIFIED** by tests.

## Scenario 8 — Deterministic TS run, interruption, recovery, verification (update)

**Setup.** Acme portal on `http://127.0.0.1:8080`; isolated `HOME` and
`ARGUS_DATA_DIR`; explicit `ARGUS_SCOPE_MODE=allowlist`,
`ARGUS_ALLOWED_TARGETS=127.0.0.1,localhost`, `ARGUS_ALLOW_INTERNAL_TARGETS=1`,
`REDIS_URL`.

**Command.**

```bash
bun run src/argus/main.ts assess http://127.0.0.1:8080 \
  --deterministic --no-cache --autonomous --verbose
```

**Expected.** A deterministic run, dynamic replan only from observed findings,
verification of the candidates, evidence, and an honest outcome.

**Actual.**

- The run created an engagement, executed recon/vuln_scan, and **inserted and
  executed three rule-driven replan phases** (`content_discovery`,
  `api_probing`, `session_hijack_attempt`) with provenance and a post-replan
  checkpoint. This is the first end-to-end observation of replan execution.
- `--deterministic` still performed an LLM phase-complete call per phase and
  waited 20 s for it to time out (DEF-017).
- The run was SIGTERM'd at a phase boundary after printing
  `Assessment complete — 86 total finding(s)`. It then printed
  `Cannot use a closed database` / `Failed to persist results`, and the
  engagement became `INTERRUPTED`. The bundle records 86 reported vs 58
  persisted (DEF-016).
- `resume` executed the three pending phases and marked the engagement
  `COMPLETED`. The `verification` phase failed to invoke `finding_verifier`
  correctly (`--finding-type` missing) and degraded (DEF-015).
- Final state: 63/63 findings `PENDING`, **0 evidence packages, 0 artifacts,
  0/63 verified, 0/1 goal proven**, one degraded-coverage entry in the report.
  The report does now carry a “Degraded coverage” section — an improvement over
  Scenario 1.

**Status: PARTIALLY VERIFIED** — replan and resume execution work; verification,
evidence and completion semantics do not.

## Integration suite execution

- TypeScript `test/argus/unit` + `test/argus/integration`: **2,445 passed,
  2 skipped, 0 failed** across 163 files (237 s). The integration run started
  the real MCP worker and executed assessment phases.
- Python full suite: see `TEST-COVERAGE-REPORT.md` for the result of the
  complete run started by this audit.
- The two skipped TS tests are environment-conditional, not failures:
  `resumeCommand returns success message for RUNNING engagement` and
  `verify-package … (requires encryption-free env)`.

## Conclusion

Scenarios 1, 6 and 8 ran end to end. Scenario 1 demonstrates that a run can
complete while producing unverified, evidence-free findings and while its
analysis engine is unavailable. Scenario 8 adds the first observed replan
execution and a successful pending-phase resume, and also exposes the broken
verification invocation, the interrupted-run persistence failure and the
`COMPLETED`-with-zero-proof state. Those remain the most important integration
findings in this audit.
