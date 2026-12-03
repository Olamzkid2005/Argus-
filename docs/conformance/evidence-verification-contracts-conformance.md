# Evidence-driven verification contracts — conformance record (P6)

**Date:** 3 December 2026
**Priority:** P6 — Evidence-Driven Verification Contracts
**Branch:** `feat/p6-evidence-verification-contracts`
**Baseline:** `d2a56385` (master, post-P4)
**P4 merge:** `2b9a0f4d` — `merge: P4 persistent shared engagement intelligence (#37)`
**Authoritative stores:** PostgreSQL (`argus-workers/database`), dispatcher-owned

Statuses used below: **IMPLEMENTED** (code path exists), **TESTED** (a test in
this checkout exercises it), **INTEGRATION-VERIFIED** (a test drives the
production call chain end to end, not a double), **RUNTIME-VERIFIED** (observed
in a live run of a production entry point), **NOT YET VERIFIED**.

---

## 1. Release state before this pass

- `2b9a0f4d` is on `origin/master`; `feat/p4-shared-engagement-intelligence` is
  merged and no P4 work was redone.
- The latest master CI run (`d2a56385`) has one failing job, `unit (linux)`, and
  the failing set is unchanged on `origin/master` (see §12). Every P4/P3 Python
  test entered this pass green; the failures listed in §12 reproduce at baseline.
- Baseline defects found and not "fixed" by weakening anything:
  - `tests/test_stage4_real_boundary.py` (3) fails at baseline because its
    `_engage()` helper creates an engagement with no owning tenant, so P4's
    tenant-scoped intelligence refuses retrieval before the eslint assertion.
    This pass gives the helper a tenant (P6-17 linkage) but the eslint fixture
    still fails at baseline for environment reasons, so the file remains red for
    the same 3 tests. It is not part of any CI job.
  - `tests/test_benchmark_false_negatives.py` (2),
    `tests/test_api_spec_scan.py::test_absent_graphql_endpoint_is_not_applicable`
    (1) and the order-sensitive LLM configuration tests fail at baseline as well.

---

## 2. The rule P6 enforces

A finding may become `CONFIRMED` only when an authorized verifier independently
reproduced the vulnerability through a versioned contract and the evidence it
left is auditable by a later reader. Scanner output, a confidence score, a
scanner's own `verified: true`, or an analyst feedback verdict is a *claim*, not
a proof.

The canonical proof vocabulary is shared by Python and TypeScript and enforced
in one place:

| Status | Meaning | May be submitted? |
|---|---|---|
| `suspected` | scanner/specialist reported it; no independent reproduction | no — held |
| `reproduced` | an authorized verifier observed the exploit | only after the remaining six gate questions |
| `not_reproduced` | the prescribed test completed and did not reproduce it | no — dropped |
| `inconclusive` | the result cannot establish either outcome (failed check, ambiguity) | no — held |
| `unsupported` | no real verifier exists for the category/implementation | no — dropped |
| `blocked` | scope, authorization, credentials or policy stopped the check | no — dropped |

`NOT_REPRODUCED` never means "absent". A failed tool, timeout, connection error
or blocked request is `INCONCLUSIVE`/`BLOCKED`, and repeated promotion calls can
never walk one of those up to `CONFIRMED`.

---

## 3. Implementation surfaces

```text
contracts/verification_contracts.json                         NEW  shared, versioned catalogue
argus-workers/tools/verification/proof_status.py              EDIT six canonical statuses,
                                                                  evidence_with_proof
argus-workers/tools/verification/contracts.py                 NEW  loader/resolver, catalogue
                                                                  fingerprint, provenance check
argus-workers/tools/verification/http_guard.py                NEW  scope + egress + redirect +
                                                                  evidence redaction guard
argus-workers/tools/verification/reproduction_engine.py       EDIT real SQLi differential,
                                                                  open-redirect chain, LFI
                                                                  differential, JWT alg:none and
                                                                  CSRF token-boundary oracles;
                                                                  placeholders return unsupported
argus-workers/tools/verification/evidence_collector.py        EDIT request/response/control
                                                                  artifacts; error logs are not proof
argus-workers/tools/verification/finding_promoter.py          EDIT contract + evidence gate;
                                                                  confidence never confirms
argus-workers/tools/verification/finding_status.py            EDIT one canonical status contract
argus-workers/tools/verification/submission_gate.py           EDIT holds every non-reproduced
                                                                  status; reproduction mandatory
argus-workers/tools/verification_agent.py                     EDIT contract resolution, canonical
                                                                  verdict, durable persistence
argus-workers/tools/finding_verifier.py                       EDIT thin wrappers over the engine;
                                                                  XSS stays unsupported in Python
argus-workers/database/verification_provenance.py             EDIT canonical provenance validation
                                                                  incl. catalogue-valid contract block
argus-workers/database/repositories/finding_repository.py     EDIT persistence gate uses the shared
                                                                  canonical rule
argus-workers/database/sqlite_backend.py                      EDIT local mode applies the same rule
argus-workers/database/repositories/verification_repository.py NEW durable verification results
argus-workers/database/migrations/048_verification_contracts.sql NEW verification_results + checks
argus-workers/control_plane/intelligence.py                   EDIT reconstruction gate passes the
                                                                  row's source_tool
argus-workers/database/graph_repository.py                    EDIT goal gate passes source_tool
argus-workers/agent/delegation/intelligence_context.py        EDIT provenance carried in the packet
argus-workers/control_plane/intelligence_submission.py        EDIT specialists cannot write proof
                                                                  shaped evidence
Argus-Tui/packages/opencode/src/argus/browser/contracts.ts    NEW  TypeScript catalogue reader and
                                                                  provenance check
Argus-Tui/packages/opencode/src/argus/browser/proof.ts        EDIT canonical proof status helpers
Argus-Tui/packages/opencode/src/argus/workflow-runner.ts      EDIT verifier results carry the
                                                                  contract that ran
```

No new authoritative knowledge store was introduced. Verification results are
execution history; findings and the graph remain the knowledge store.

---

## 4. Verification contracts

The catalogue (`schema_version: 1`) is the single source of truth for both
implementations. A contract is only listed for an implementation that has a real
verifier, and the loader fails closed on a missing/malformed catalogue, a
duplicate id, an unknown implementation, or an entry with no implementation.

Each contract defines prerequisites, authorization/scope, supported target
types, the procedure, positive and negative oracles, required evidence and
controls, per-request/total timeouts, request/redirect limits, failure
semantics and unsupported conditions.

The `Verifier` column below is the catalogue's `verifier_id`: a stable identity
label recorded in evidence and matched back against the catalogue during
provenance validation. It is not an import path — the Python callables live in
`tools/verification/reproduction_engine.py` (`ReproductionEngine`, reached
through the thin `finding_verifier.verify_*` wrappers), and the TypeScript
callables are the named classes in
`src/argus/browser/verifiers/<module>.ts`.

| Category | Implementation | Verifier | Classification |
|---|---|---|---|
| `sql_injection` | Python | `finding_verifier.sqli_differential` | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| `open_redirect` | Python | `finding_verifier.open_redirect_chain` | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| `lfi` | Python | `finding_verifier.lfi_differential` | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| `jwt` | Python | `finding_verifier.jwt_none_algorithm` | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| `csrf` | Python | `finding_verifier.csrf_token_boundary` | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| `xss_reflected` | TypeScript | `xss.StoredXSSVerifier` | IMPLEMENTED · TESTED |
| `xss_stored` | TypeScript | `xss.StoredXSSVerifier` | IMPLEMENTED · TESTED |
| `bola` | TypeScript | `bola.BOLAVerifier` | IMPLEMENTED · TESTED |
| `privilege_escalation` | TypeScript | `priv-esc.PrivilegeEscalationVerifier` | IMPLEMENTED · TESTED |
| `jwt` | TypeScript | `jwt.JWTVerifier` | IMPLEMENTED · TESTED |
| `lfi` | TypeScript | `lfi.LFIVerifier` | IMPLEMENTED · TESTED |
| `ssrf` | TypeScript | `ssrf.SSRFVerifier` | IMPLEMENTED · TESTED |
| `secrets` | TypeScript | `secrets.SecretsExposureVerifier` | IMPLEMENTED · TESTED |

The old catalogue named a `csrf.CSRFVerifier` that did not exist. It is now a
real Python HTTP oracle (`finding_verifier.csrf_token_boundary`) with its own
contract version; the invalid name is gone. Unknown/unsupported categories still
resolve to `None` → `UNSUPPORTED`, never a simulated pass.

---

## 5. Real reproduction

The Python engine sends real requests through `tools.verification.http_guard`:

- the target is authorized against the engagement's effective scope **before**
  a request is built;
- private, loopback, link-local, multicast, reserved and cloud-metadata hosts
  are refused even if a scope entry names them, unless the test-only
  `allow_internal=True` opt-in is set (production never sets it);
- redirects are not followed implicitly: every `Location` hop is re-authorized
  before it is requested, with a hard hop limit;
- the run's own infrastructure (model API, Redis, worker, PostgreSQL) is
  refused as a target;
- requests/responses are bounded and redacted on capture (Authorization/Cookie/
  Set-Cookie/API-key headers, secret query parameters, bearer tokens, session
  ids, passwords, JWTs, private keys, AWS keys and email account fields in
  evidence bodies).

Implemented oracles:

- **SQL injection** — the finding's payload and a benign control are sent to the
  same parameter. The finding reproduces only when SQL error markers appear for
  the injection and are absent from the control. Markers in both responses are
  `INCONCLUSIVE`; no markers and a valid control is `NOT_REPRODUCED`.
- **Open redirect** — the endpoint is requested without implicit redirect
  following; each hop is re-authorized and recorded. The finding reproduces only
  when the chain leaves the original origin for an authorized external
  destination while a same-origin control does not.
- **LFI** — a traversal payload and a benign-filename control are sent to the
  same parameter. File markers present for the traversal and absent from the
  control reproduce; markers in both responses are `INCONCLUSIVE`; markers only
  in the control, or none at all, are `NOT_REPRODUCED`.
- **JWT tampering** — a three-part token is re-signed with `alg: none` and sent
  alongside an invalid-signature control. The finding reproduces only when the
  forged token is accepted while the control is denied; an endpoint that accepts
  both is `INCONCLUSIVE`, because it is not validating signatures at all.
- **CSRF** — a tokenless state-changing request is sent alongside an
  invalid-token control. The finding reproduces only when the tokenless request
  succeeds and the invalid-token control is rejected; an endpoint that accepts
  both is `INCONCLUSIVE`, never a bypass.

XSS on the Python path is explicitly `UNSUPPORTED`: reflection is a suspicion,
not execution proof; the browser verifier owns execution. A blocked check is
`BLOCKED`; a timeout/connection failure is `INCONCLUSIVE`; neither is a negative.

---

## 6. Evidence and provenance

Every verification persists, in `verification_results` (migration 048):

- contract id and version, verifier id and version;
- timestamp, engagement and target/asset identity;
- canonical `proof_status` (CHECK-constrained to the six values);
- request/response/control evidence references and captured artifact metadata
  (paths + hashes), bounded and redacted;
- failure error or blocked reason;
- scope and authorization context;
- a payload digest, so an identical replay is idempotent while a changed result
  is a distinct attempt (the unique key includes the digest).

The table enforces at the database level that `proof_status = 'reproduced'`
carries non-empty contract/verifier provenance. Results survive a process
restart (P6-13) and are isolated per engagement (P6-17).

Scanner evidence cannot impersonate verifier evidence:

- a non-verifier `source_tool` is refused unless the evidence carries the
  **complete** verifier-identity block, and that block is validated against the
  shared catalogue (contract exists, version matches, verifier id/version match,
  timestamp is ISO-8601);
- a partial block is refused;
- a scanner's proof-shaped keys (`proof_status`, `verification.verified`,
  `verification_status`) without that block are refused;
- specialist submissions from the control plane may not write proof-shaped
  evidence keys at all.

No password, token, cookie, session secret or private key is written to
evidence, logs or prompts.

---

## 7. Promotion gate

`promote_finding` writes `CONFIRMED` only when **all** of the following hold:

1. the verifier reported `reproduced is True`;
2. a versioned `VerificationContract` was supplied (a bare string id is not
   enough);
3. the contract names the Python implementation;
4. the recorded verifier id/version and contract version match the contract;
5. at least one evidence or control reference was captured;
6. the proof is not blocked, inconclusive, unsupported or a negative.

Confidence can prioritise verification but never confirms. A scanner calling
`promote_finding` with a forged `reproduced=True` and no contract stops at
`PENDING`. Persistence applies the same rule at the repository boundary
(PostgreSQL and SQLite), and the graph gate revalidates before concluding a goal.

---

## 8. Submission gate

`evaluate_submission` asks seven questions. `SUSPECTED`, `NOT_REPRODUCED`,
`INCONCLUSIVE`, `UNSUPPORTED` and `BLOCKED` are all held or dropped; none may
reach `SUBMIT`. Reproduction is mandatory by default in `annotate_finding`, so a
confirmed vulnerability submission path cannot accept an unverified finding. A
`REPRODUCED` finding still has to pass scope, impact, self-inflicted, duplicate,
evidence and hygiene checks — reproduction is necessary, not sufficient.

---

## 9. Bypass audit

Every path that could turn a claim into `CONFIRMED` or reach submission was
traced, not assumed:

| Path | Result |
|---|---|
| `FindingPersistenceService._preprocess` | applies the provenance gate before any write |
| `FindingRepository.create_finding` / batch upsert | applies the shared gate |
| `SQLiteFindingRepo.create_finding` / batch upsert | now applies the same gate |
| `DispatcherGraph.prove_goal_from_findings` | requires terminal status *and* validated provenance, now including `source_tool` |
| `goal_proof.conclude_proven_goals` | only calls the gated dispatcher method |
| `control_plane/intelligence.py` reconstruction | passes the row's `source_tool` to the gate |
| `control_plane/intelligence_submission.py` | refuses proof-shaped evidence from specialists |
| `tools/verification_agent.py` | the only producer of verifier verdicts; persists through the repository |
| `finding_verifier` wrappers | delegate to the engine; XSS cannot claim execution |
| Bug bounty report/submission tasks | annotate and hold every non-reproduced status |
| ReAct hypothesis confidence (`react_agent`) | hypothesis confidence is a belief, not a finding claim; goal/finding proof still requires verifier provenance |

No remaining route promotes a finding on confidence alone or on scanner
self-report.

---

## 10. Mandatory P6 tests

| Test | What it pins | Location |
|---|---|---|
| P6-01 | scanner self-reported confirmation cannot promote | `tests/test_verification_contracts_p6.py::TestP601ScannerSelfReport` |
| P6-02 | a supported vulnerability is reproduced against a controlled local HTTP fixture | `TestP602RealReproduction` |
| P6-03 | a negative control returns `NOT_REPRODUCED` | `TestP603NegativeControl` |
| P6-04 | insufficient evidence returns `INCONCLUSIVE` | `TestP604InsufficientEvidence` |
| P6-05 | missing verifier capability returns `UNSUPPORTED` | `TestP605MissingVerifier` |
| P6-06 | missing authorization returns `BLOCKED` | `TestP606MissingAuthorization` |
| P6-07 | failed verifier execution does not establish absence | `TestP607FailedExecution` |
| P6-08 | confidence alone cannot establish reproduction | `TestP608ConfidenceIsNotProof` |
| P6-09 | scanner proof-shaped fields cannot satisfy provenance (including a fabricated contract block) | `TestP609ScannerProofShape` |
| P6-10 | required evidence/control references are enforced | `TestP610EvidenceAndControls` |
| P6-11 | out-of-scope destinations are rejected before traffic | `TestP611OutOfScope` |
| P6-12 | redirects to unauthorized destinations are blocked | `TestP612RedirectBlocked` |
| P6-13 | verification results survive a process restart (real PostgreSQL) | `tests/test_verification_persistence_p6_pg.py` |
| P6-14 | failed/empty attempts are never absence | `TestP614EmptyAndFailed` |
| P6-15 | placeholder verifiers cannot produce reproduction | `TestP615NoPlaceholderProof` |
| P6-16 | SubmissionGate holds every non-reproduced status | `TestP616SubmissionGate` |
| P6-17 | findings stay linked to the right engagement/asset (real PostgreSQL) | `tests/test_verification_persistence_p6_pg.py` |
| P6-18 | Python/TypeScript contracts and proof vocabulary stay compatible | `tests/test_verification_contract_parity.py` |
| P6-19 | LFI reproduces only against a clean benign control | `tests/test_verification_contracts_p6.py::TestP619LFI` |
| P6-20 | JWT `alg:none` is accepted while an invalid-signature control is denied | `TestP620JWT` |
| P6-21 | CSRF reproduces only when tokenless succeeds and invalid-token is rejected | `TestP621CSRF` |

Supporting suites pin the rest of the surface: `test_tool_finding_verifier.py`
(wrappers, SSRF guard, dispatch), `test_reproduction_engine.py` (supported vs
unsupported strategies), `test_placeholder_verification.py`,
`test_finding_promoter.py`, `test_verification_contract.py`,
`test_proof_status.py`, `test_advanced_tools.py` and the TypeScript
`test/argus/unit/browser/contracts.test.ts`.

---

## 11. Validation evidence

Commands run in this checkout:

```bash
cd argus-workers && python -m pytest tests/ -m \
  "not requires_db and not requires_redis and not e2e and not docker" -q
ruff check .
python ../scripts/check_graph_import_boundary.py

# Real PostgreSQL (ephemeral pgserver cluster, migrations applied)
python -m pytest tests/test_verification_persistence_p6_pg.py \
  tests/test_verification_persistence.py -q

cd ../Argus-Tui && bun test test/argus/ --timeout 30000
cd packages/opencode && bun typecheck && cd ../.. && bun lint
```

| Gate | Result |
|---|---|
| P6 contract + parity + provenance suites | 46 + 6 + 9 passed |
| Full focused verification set | 194 passed |
| Python full suite (non-DB) | see §12 |
| Real-PostgreSQL P6 persistence/promotion | 10 passed |
| Ruff | clean |
| C-18 graph import boundary | clean |
| `git diff --check` | clean |
| TypeScript browser units | 202 passed / 0 failed |
| TypeScript `test/argus/` full run | 1917 tests, 5 pre-existing baseline failures (2 launcher timeouts, engagement-store legacy schema, 2 tool-scope order-sensitive) |
| `bun typecheck` | clean |
| `bun lint` | 0 errors (pre-existing warnings only) |

No test was weakened, skipped or quarantined to obtain a green result. The
existing stage4/benchmark/api/LLM failures are pre-existing in this checkout
(§1, §12) and are not P6 paths.

---

## 12. Remaining limitations

1. **Runtime verification is not claimed.** The reproduction tests drive real
   local HTTP servers over loopback through the production engine and guard, but
   no engagement was run against a live authorized external target in this pass.
   `sql_injection` and `open_redirect` are INTEGRATION-VERIFIED, not
   RUNTIME-VERIFIED.
2. **Five categories are implemented in Python** (SQL injection, open redirect,
   LFI, JWT tampering and CSRF). XSS, SSRF, secrets and privilege escalation stay
   `UNSUPPORTED` on the Python path because proving them needs a browser
   execution context or an out-of-band callback; the browser verifiers own those.
3. **The browser verifiers for SSRF, LFI and secrets now have dedicated behaviour
   tests** covering positive, clean-control, leaking-control and failed-control
   outcomes. SSRF confirmation is marker-based (generic HTML is excluded) and the
   secrets oracle ignores medium-confidence patterns and a value the target root
   also returns.
4. **CSRF is confirmed by token enforcement only.** A tokenless request that is
   accepted while an invalid-token control is rejected is a reproduction; if the
   endpoint accepts both, the result is `INCONCLUSIVE`, not a bypass.
5. **Pre-existing failures not caused by P6** (identical at baseline `d2a56385`
   or on the untouched P4 tree):
   - `tests/test_stage4_real_boundary.py` (3) — the eslint fixture does not
     produce findings under the local Node/eslint version; the file is not part
     of CI;
   - `tests/test_benchmark_false_negatives.py` (2);
   - `tests/test_api_spec_scan.py::test_absent_graphql_endpoint_is_not_applicable`
     (1);
   - order-sensitive LLM configuration tests (`test_llm_client.py`,
     `test_llm_run_config.py`, 4) pass in isolation and failed only in the full
     run of this checkout;
   - TypeScript `test/argus/` has the same five baseline failures recorded in
     the P4 conformance record (two launcher timeouts, engagement-store legacy
     schema, two tool-scope order-sensitive tests). The new browser verifier
     suites are not among them.
6. **GitHub Actions `unit (linux)` is red at baseline** on `d2a56385` for two
   order-sensitive tests in `test/argus/unit/tool/argus-tools.test.ts`:
   `runRegistryInvocation > missing required env fails fast without spawning` and
   `checkNativeScope > an LLM-supplied target never authorizes itself`. Both pass
   in isolation in this checkout. P6 adds
   `test/argus/unit/browser/contracts.test.ts`, which passes locally and in the
   browser subset (`190 pass`); the pre-existing failure is not masked, skipped or
   retried.

---

## 13. Status matrix

| Capability | Status |
|---|---|
| Six canonical proof statuses, shared by Python and TypeScript | IMPLEMENTED · TESTED |
| Versioned contract catalogue and resolver, fail-closed | IMPLEMENTED · TESTED |
| Python SQL-injection differential reproduction | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| Python open-redirect chain reproduction | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| Authorization, scope, egress and redirect revalidation | IMPLEMENTED · TESTED |
| Evidence capture and secret redaction | IMPLEMENTED · TESTED |
| Durable verification provenance (PostgreSQL) | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| Promotion gate (contract + evidence + provenance) | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| Repository persistence gate (PostgreSQL and SQLite) | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| Submission gate holds every non-reproduced status | IMPLEMENTED · TESTED |
| Engagement/asset linkage isolation | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| TypeScript browser contracts and proof vocabulary | IMPLEMENTED · TESTED |
| Python LFI, JWT tampering and CSRF oracles | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| TypeScript SSRF/LFI/secrets browser verifiers | IMPLEMENTED · TESTED |
| CSRF verifier | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| Live external-target reproduction | **NOT YET VERIFIED** |
