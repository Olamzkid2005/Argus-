# Argus — Improvement Roadmap

This roadmap follows the evidence in this audit. It prefers small, reversible
changes over architectural replacement. No item was implemented during the
audit.

## P0 — Critical correctness and trust

**P0-1. Stop reporting success when analysis is degraded (DEF-001).**
A non-retryable LLM failure, an unavailable toolchain, or a failed evidence
write must produce a `degraded`/`failed` outcome on the engagement and in the
report. Exit code 0 must mean "the run did what it claims", not "the process
finished". Keep the fallback, but label it.

**P0-2. Make one authorization decision govern execution (DEF-005).**
Resolve the run scope through `resolve_effective_scope` (or the same parser and
fingerprint) before dispatching phases. A `job["scope"]` supplied by a caller
must not widen the resolved authority. Add a test that starts with a deny-all
authority and asserts the assessment is refused.

**P0-3. Gate findings on proof or label them as candidates (DEF-003).**
The report must separate `verified` findings from `candidate` observations.
A finding without evidence or a proof status must not appear in the findings
section as an equivalent result. This is the smallest change that restores trust
in a completed report.

## P1 — Important functional deficiencies

**P1-1. Report coverage gaps for untested classes (DEF-002, DEF-007).**
When a phase cannot run (missing binary, no parser, unsupported type), write a
coverage record. The Acme fixture is a good acceptance test: every seeded
weakness must be either detected or listed as not tested.

**P1-2. Connect SPEC to the assessment path that runs (DEF-004).**
Decide the product statement: SPEC applies to ReAct agent decisions only, or it
also applies at phase boundaries. If the latter, recall before the plan and
submit the outcome after the phase; keep the verification gate unchanged.

**P1-3. Make scope granularity explicit (DEF-006).**
A URL target should not silently authorize every port on the host. Either
constrain the default or record each expanded destination in the authorization
journal and the report.

**P1-4. Make non-TTY approval an explicit decision (DEF-008).**
Record who approved which phase/tool and why. Refuse when no policy grants it.

## P2 — Reliability and integration

**P2-1. Run the graph planner loop in a controlled engagement.**
Start Celery Beat and the worker against a disposable PostgreSQL database;
verify a coverage gap becomes a frontier node, is claimed, dispatched and
closed. The repository tests are necessary but not sufficient.

**P2-2. Execute a real interrupt/resume drill.**
Kill the worker mid-phase, restart, and assert: no duplicate findings, consumed
replan counters preserved, scope reference revalidated. This is currently
test-only evidence.

**P2-3. Run an encrypted engagement end to end.**
Create, assess, persist evidence and reopen with encryption enabled. Verify the
temporary plaintext database is removed and the key-loss path fails closed.

**P2-4. Un-skip evidence package verification (DEF-010).**
Provide a deterministic encryption-free fixture so `verify-package` runs in the
default suite.

**P2-5. Surface tool unavailability in the report.**
Connect `health` results to the coverage engine. The current report does not
say that 8 tools were unavailable.

## P3 — Product quality and optimization

**P3-1. Refresh the documentation from the registry.**
Generate tool counts, command tables and the YAML/registry relation. State
which command surface owns each command (DEF-009).

**P3-2. Add a benchmark baseline.**
The repository has one ground-truth fixture manifest and no recorded baseline.
Use the Acme portal and the existing fixtures to record precision/recall and
runtime per release.

**P3-3. Validate report formats against their schemas.**
Add a cross-format consistency test and real SARIF schema validation.

**P3-4. Expose the attack-chain visualizer.**
`src/argus/visualizer` exists but no route imports it. Either wire it or remove
it from the feature claims.

**P3-5. Add provider failover and per-pass metrics.**
This is a larger product investment; do it only after P0/P1 trust issues are
closed.

## Suggested order

1. P0-1 and P0-3 (one release): a run can no longer look successful when it is
   not, and a report no longer mixes candidates with proof.
2. P0-2 (same release): one authorization answer.
3. P1-1 (next release): coverage gaps close the "silent miss" class.
4. P1-2/P1-3/P1-4, then the P2 drills.
5. P3 only after the P0/P1 work has a recorded regression test.
