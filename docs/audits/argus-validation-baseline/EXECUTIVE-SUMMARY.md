# Argus — Executive Summary

Audit date: 2026-12-14. Baseline commit `afc73e2f`. No code changes.

## Overall health

Argus is a large, actively engineered system with real safety work in it. The
macOS browser egress boundary passed a real-Chromium adversarial suite (13/13).
The SPEC experience gate correctly refuses to treat an unverified execution as
reusable knowledge. Scope resolution, test grouping, migrations and CI are
thought through, and the test volume is high.

The central weakness is not missing code. It is that **a run's success signal is
not tied to the quality or provenance of its result**. In a controlled
assessment of a synthetic vulnerable portal:

- the run exited 0 and marked the engagement `completed`;
- the LLM endpoint returned HTTP 403 on every call and the log said all
  downstream analysis would be "placeholder data";
- all 27 findings were `UNVERIFIED`, with no proof status and no evidence
  artifact;
- six of the portal's eight seeded weaknesses were not found;
- the report contained no limitations, no coverage-gap statement and no
  indication that anything was degraded.

That is the difference between "the pipeline ran" and "the assessment is
trustworthy". Argus currently demonstrates the first, not the second.

## Major strengths

1. **Browser egress on macOS is genuinely enforced and attested.** A killed
   browser invalidates the attestation; redirects, WebSocket, service workers,
   private/IPv6/metadata destinations and form submissions were all contained in
   the real-browser suite.
2. **SPEC's verification authority is conservative and well tested.** Reusable
   experience requires a reproduced proof, a versioned contract, verifier
   provenance, evidence and an existing `verification_results` row. Local mode
   fails closed.
3. **The test estate is broad and mostly passing.** The TypeScript unit and
   integration suites passed 2,445 tests with 2 environment skips. The full
   Python suite ran 10,042 tests: 9,894 passed, 29 failed, 3 errored, 102
   skipped, 14 xfailed. The suite is not green (see `TEST-COVERAGE-REPORT.md`).
4. **Operational basics exist.** PostgreSQL with pgvector and Redis were
   reachable; the MCP worker responded over stdio; 58 of 76 probed tools were
   healthy; reports render from persisted findings.
5. **The project documents its own gaps honestly.** `docs/CURRENT-REMAINING-GAPS.md`
   already names many of the same limits found here.

## Critical weaknesses

1. **Unverified output is presented as a completed assessment** (DEF-001,
   DEF-003). No evidence, no proof, no visible degradation.
2. **Missed weaknesses do not become coverage gaps** (DEF-002, DEF-007). The
   report cannot tell a reader what was not tested.
3. **The scope command and the assessment path disagree** (DEF-005). A deny-all
   authorization view coexists with an executing assessment.
4. **SPEC is not on the path that ran** (DEF-004). Recall/learning is attached to
   the ReAct agent only; the deterministic CLI engagement has no tenant, and
   recall is refused.
5. **Planner and graph intelligence are structurally present but not proven in a
   live loop.** No adaptive replan was observed; the graph drain was not run.

## Readiness assessment

| Use | Assessment |
|---|---|
| Development and lab experimentation | Suitable, with supervision |
| Controlled engagements with a human reviewer checking every finding | Conditionally suitable |
| Broader controlled deployment as an autonomous assessment platform | **Not ready** |
| Unattended or client-facing reporting | **Not ready** |

## The five issues to fix first

1. Make degraded analysis produce a degraded/failed run, not a success
   (DEF-001).
2. Separate verified findings from candidate observations, and refuse to call a
   candidate a finding (DEF-003).
3. Make one authorization decision govern the run; a deny-all scope must stop
   execution (DEF-005).
4. Emit coverage gaps for every applicable objective that was not tested
   (DEF-002).
5. Connect SPEC to the path that actually runs, or state clearly that it is
   agent-path only (DEF-004).

## Recommended next milestone

**"Trustworthy result contract."** One release that makes a completed run mean:
the analysis engine was available (or the run says it was not), every reported
finding has proof or is labelled a candidate, every untested objective is a
coverage gap, and the authorization used is the authorization shown by the
scope command. This is smaller than a new capability and it unlocks every later
claim about autonomy and intelligence.

## Update — same audit window, HEAD `5eadea0a`

The baseline commit was amended by a docs commit while the audit ran. Re-running
against it found both new evidence and new defects, added to the register and
integration audit.

New positives:

- Rule-driven dynamic replanning is **not** merely structural: a deterministic
  Acme run inserted and executed three follow-up phases with provenance and a
  post-replan checkpoint.
- Resume works at the plan level: after an interruption, the run restored the
  plan and executed the three pending phases.
- The TS report now prints a “Degraded coverage” section when a phase is partial.
- `argus doctor` is green (15 passed, 0 warnings) on this host when the
  repository `.env` is loaded. Without it, 13 pass and 2 configuration warnings
  appear (Redis and config validation).

New negatives (DEF-015…DEF-019):

- The verification phase invokes `finding_verifier` without `--finding-type`, so
  it always fails and no finding is verified (0/63).
- An interrupted run prints “Assessment complete” then fails to persist
  (`Cannot use a closed database`); the bundle records 86 reported vs 58
  persisted and `consistent: false`.
- `--deterministic` still waits on a 20 s LLM phase-complete timeout per phase.
- A `COMPLETED` engagement can hold 63/63 `PENDING` findings, 0 evidence and an
  unproven goal.
- Two suites are host-environment dependent.
- Python `LLMClient` has no key and still gets HTTP 403 on every call.

The readiness table and the five priority fixes are unchanged; DEF-015 (broken
verification) belongs with them.
