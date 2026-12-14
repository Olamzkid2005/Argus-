# Argus — Final Assessment

## 1. Engineering maturity

**Level: advanced prototype / early production candidate.**

Argus has the shape of a serious product: a TypeScript TUI and CLI, a Python MCP
worker, Celery orchestration, PostgreSQL and SQLite persistence, migrations,
subsystem test groups, CI workflows and design records. The code shows unusual
attention to failure semantics in specific areas — fail-closed scope resolution,
verification contracts, browser attestation, redaction.

It is not yet a mature product in the ways that matter for an assessment tool:
a completed run does not have a trustworthy meaning, the two planners are not
equally wired, and the documentation overstates what the audited path does. The
large test volume is real, but test count is not the same as behavioural
coverage, and several important paths were only exercised by tests in this
audit.

## 2. Functional completeness

**Partial.** The end-to-end mechanics work: engagement creation, recon, scan,
analysis, persistence, report generation, and a real MCP tool bridge. The
controlled run produced a 27-finding report from a real target.

Functional gaps are concentrated where judgement is required:

- Verification covers a narrow set of finding types and was not reached in the
  controlled run.
- Evidence capture did not run at all in the local CLI assessment.
- Unsupported or missing tooling is not converted into a coverage statement.
- The SPEC learning system is not on the deterministic CLI path.
- The graph planner loop is not part of the default CLI assessment.

The TUI, swarm, control plane and several reporting surfaces were not exercised
end to end; their status is "implemented, unverified".

## 3. Intelligence maturity

**Low-to-moderate, and unproven.**

The architecture is ambitious: signal-driven phases, hypotheses, graph coverage,
pre-gate dedup, SPEC recall. The verification gate around SPEC is one of the
strongest parts of the codebase.

What is missing is evidence that any of this improves decisions. In the
controlled run:

- the LLM leg was unavailable and silently replaced with placeholder data;
- the deterministic leg found shallow configuration issues and missed 6 of 8
  seeded application weaknesses;
- no adaptive replan was observed;
- SPEC was not consulted.

Argus should not claim "intelligent" or "learning" behaviour until a controlled
A/B run demonstrates a measurable improvement over the deterministic baseline.

## 4. Security posture

**Strongest subsystem; uneven coverage.**

The macOS browser egress boundary is the standout: a real OS boundary, forced
proxy, process identity, attestation and a real-Chromium adversarial suite that
passed 13/13. Redirect, WebSocket, service-worker, private-IP, metadata and
IPv6 paths were contained. Scope resolution fails closed on unreadable records,
and SPEC's verification authority refuses unverified reuse.

Weak points:

- The authorization answer shown by `argus scope` is not the answer the local
  `assess` path uses (DEF-005).
- A host-level grant can reach unrelated services on other ports (DEF-006).
- Linux browser isolation is network-only and explicitly not production-ready.
- The evidence chain is not an append-only ledger.
- Prompt-injection resistance and non-TTY approval are not behaviourally proven.

## 5. Operational reliability

**Mixed.** PostgreSQL and Redis were available; the MCP worker responded; 58 of
76 probed tools were healthy and the missing ones were reported by `health`.
The run finished reliably and wrote its outputs.

Against that:

- A failed analysis provider did not fail or degrade the run.
- A run that produced no evidence still reported completion.
- Interrupt/resume, Celery dispatch, timeout/retry and policy expiry were tested
  but not drilled in this audit.
- 8 tools were unavailable, including planner-adjacent services; the assessment
  report did not say what that cost in coverage.

## 6. Production readiness

**Not ready for broader controlled deployment as an autonomous platform.**

Suitable now: supervised lab work, developer testing, and controlled engagements
where a human reviews every finding and ignores the "completed" status until
evidence is checked.

Not suitable now: unattended client work, client-facing reports, or any claim
that a green run means the target was assessed to a known standard.

The blocking issues are correctness and trust, not scale.

## 7. Highest-priority next steps

1. **Make the run outcome honest (DEF-001).** Non-retryable LLM failure,
   unavailable critical tools, or failed evidence writes must produce a
   `degraded` or `failed` outcome and a visible limitation.
2. **Make findings mean proof (DEF-003).** Report verified findings separately
   from candidate observations; never present an evidence-free candidate as an
   equivalent finding.
3. **Make authorization singular (DEF-005).** Resolve the run scope once and
   refuse execution when the resolved authority denies.
4. **Make coverage explicit (DEF-002, DEF-007).** Every applicable objective that
   did not run, or could not run, becomes a coverage gap in the report.
5. **Connect or scope SPEC honestly (DEF-004).** Either wire recall and outcome
   submission into the deterministic path, or document agent-path-only
   behaviour and stop advertising SPEC for CLI assessments.
6. **Run the P2 drills**: live graph drain, interrupt/resume, encrypted
   engagement, evidence package verification.

## 8. Bottom line

Argus is a capable engineering effort with a genuinely enforced browser
boundary and a careful verification vocabulary. Its main problem is that it
reports success too easily. Fix the meaning of a completed run before adding
new intelligence or autonomy features. Once a run cannot claim success without
proof, the existing graph, SPEC and planner work can be evaluated on its merits
instead of on a misleading green result.

## 9. Update after the follow-up run (`5eadea0a`)

The concrete run sharpened the picture in §2 and §5. Two mechanisms that were
listed as unverified are real: rule-driven replanning inserted and executed
three phases, and resume executed the pending phases after an interruption.
That is genuine orchestration.

It also exposed why “completed” still cannot be trusted: the verification phase
is mis-invoked and can never verify a finding, the interruption path loses final
persistence and contradicts its own report, and a `COMPLETED` engagement ended
with 0/63 verified, 0 evidence and 0/1 goal proven (DEF-015…DEF-019). The
priority order in §7 stands, with DEF-015 added to item 2: verification must
actually run before its output can be counted.
