# VulnBank gap closure — Stage 2 to Stage 5 implementation report

Date: 2026-12-18
Scope: W2.1–W2.4, W3.1–W3.6, W4.1–W4.7, W5.1–W5.3 (plus W1.4 fixture proof and
W6.2 promotion gate needed by those workstreams). Every workstream lands with a
real verifier, negative-control tests, contract/catalogue entry where it needs
verification, capability mapping, and only then a taxonomy status change.

## Status

| Workstream | Status | Acceptance evidence |
| --- | --- | --- |
| W1.4 trust-chain proof | Done on controlled fixture | `tests/test_w1_4_trust_chain.py`: two identities → scoped `web_scanner` run → one engagement with findings + evidence file → browser proof row in the Python verification ledger; unbound/out-of-scope/incomplete-proof fail-closed cases. Live two-identity lab run against the operator lab remains open (no authorized lab target/identity set supplied). |
| W2.1 governed provisioning | Done | `security_verification/provisioning.py`, `agent/tools/register_tool.py`, `tools/register.py`: per-engagement opt-in flag (off by default), signup existence check before creation, strict signup produces no role claim, privileged creation requires recorded operator approval, distinct sessions/identities, credentials never in the result (hash ref only), retention + cleanup recorded. |
| W2.2 engagement object map | Done | `security_verification/object_map.py`: one persisted JSON schema per engagement (endpoint, method, object type/id, authoritative owner, owner role, owner-response evidence, other-identity access) from OpenAPI/crawl/observed responses with bounded sampling and truncation flag. TypeScript consumer reads the same schema in `Argus-Tui/packages/opencode/src/argus/security/object-map.ts` (Bun test included). |
| W2.3 unified BOLA/BOPLA | Done | `security_verification/bola.py`: owner response vs accessor response confirmation, unrelated public 200 ignored, protected objects not findings, anonymous denial/owner/wrong-password controls, property-level read and write checks with owner read-back, GET/PUT only, no delete. `tools/scripts/playwright_bola.py` marked legacy and no longer confirms on bare 200; `tools/dual_auth_scanner.py` loads the object map and confirms against the owner session. |
| W2.4 BOLA/BOPLA contract/mapping/taxonomy | Done | `bola-object-access` now lists `python`; new `bopla-property-exposure` contract; evidence persists into the Python verification ledger (`record_verification`); `API.AUTHZ.OBJECT_PROPERTY_LEVEL_AUTHORIZATION` promoted planned→supported with mapping. |
| W3.1 flow schema + dry-run | Done | `security_verification/flows.py`: declarative JSON flow schema (no code execution), bounded limits/concurrency/variation validation, scope-checked dry-run sends zero state-changing requests. |
| W3.2 state observer/evidence | Done | Read-back state snapshots before/after every step with request/response evidence hashes; 200-no-op not a finding; unreadable read-back is `inconclusive`, never a pass. |
| W3.3 variations/concurrency/caps | Done | `VariationController` boundary/amount/recipient/currency/extra-field sets bounded by `max_attempts`; `run_concurrent` barrier groups bounded by `max_parallel`; request/attempt caps recorded; concurrency failures inconclusive. |
| W3.4 approval + lab profile | Done | `approve_flow` records approver/time/target; state-changing flow without approval refused with auditable reason and zero requests; lab-only default refuses external production targets; caps enforced. |
| W3.5 business-flow contract/verifier | Done | `business-flow-abuse` contract (`python`); `verify_flow_result`; `BIZ.LOGIC.BUSINESS_FLOW_ABUSE` promoted supported with mapping. |
| W3.6 VulnBank flow templates | Done (templates validated; live lab run open) | 22 parameterised templates in `argus-workers/flows/vulnbank/` covering transfers, cards, bill payments, weak reset PIN, merchant payments, races and BOLA/BOPLA/mass-assignment history checks. Each has an expected rule, state oracle and regression item id; all validate and dry-run on the lab fixture; verified flow result feeds `ARGUS-VULNBANK-REGRESSION` matrix (`VB-TXN-001` verified in test). Actual authorized VulnBank lab run not performed. |
| W4.1 session lifecycle | Done | `security_verification/session_lifecycle.py`: pre-logout control, old-session replay after logout, expired-session replay, cookie flag checks, browser-reported storage (unavailable browser engine → inconclusive, never inferred from headers). `session-lifecycle-invalidation` contract; `SESS.LIFECYCLE.LOGOUT_AND_TIMEOUT` promoted supported. |
| W4.2 upload/path traversal | Done | `security_verification/upload.py` + fixed unreachable extension branch in `tools/web_scanner.py`: safe control upload/read-back, extension/content-type mismatch, missing extension, traversal filename, bounded oversized file; rejected uploads not findings; active-content artifact only when served as HTML/script. `upload-validation` contract; `BIZ.LOGIC.FILE_UPLOAD_HANDLING` and `WEB.INJECTION.PATH_TRAVERSAL` promoted; traversal evidence uses Python LFI contract. |
| W4.3 CSRF verifier wiring | Done | `security_verification/csrf.py`: discovers state-changing forms with CSRF token, valid-token control must change state, missing-token and invalid-token replays with before/after read-back, cross-origin Origin replay, both-accepted inconclusive; `SESS.LIFECYCLE.CSRF` promoted supported with mapping. |
| W4.4 GraphQL authorization | Done | `security_verification/graphql_authz.py`: introspection recorded as a separate finding/signal; per-role admin-vs-user differential, object-by-id owner check, batching/aliasing, depth, verbose errors, resolver-argument injection differential with error evidence. `graphql-authorization` contract; `API.SPEC.GRAPHQL_TESTING` now requires verification evidence and mapping covers it. |
| W4.5 evidence-based AI checks | Done | `security_verification/ai_security.py`: benign control, seeded canary system-prompt leak, cross-user canary leak, role override, database probe; refusals never findings; keyword-only scanner indicators demoted to LOW candidates with `requires_verification`; `ai-prompt-injection` contract; taxonomy/mapping updated. |
| W4.6 schema-driven mass assignment | Done | `security_verification/mass_assignment.py`: candidates derived from OpenAPI/JSON responses/forms, baseline control, read-back proof, privileged fields refused without approval, ignored extra fields yield no finding; `mass-assignment-readback` contract; new supported `AUTHZ.ACCESS_CONTROL.MASS_ASSIGNMENT` objective. |
| W4.7 controlled rate limiting | Done | `security_verification/rate_limit.py`: bounded bursts per endpoint class (login/reset/payment/card), low-rate control, status codes + Retry-After + burst count recorded, 429 marks limit active, 404/405 inconclusive, policy/hard caps enforced (exceeding raises before traffic); `rate-limit-burst` contract; new supported `API.ABUSE.RATE_LIMITING` objective. |
| W5.1 source target mode + honest coverage | Done | `security_verification/source_mode.py` + `orchestrator_pkg.repo_scan.execute_source_scan`: authorized local path/checkout root checks, URL-only engagement never runs source tools, missing/blocked/unsupported source reports `not_assessable`/`unsupported` with reason for every code objective, never clean; authorized scan binds findings to the engagement with evidence artifact; semgrep run only when installed and partial coverage recorded honestly. |
| W5.2 route correlation/provenance | Done | `security_verification/route_correlation.py`: extracts route/method/object type/auth boundary from source, matches live findings, emits one correlated item with combined provenance (file, line, commit, route, method, object type, live finding id), deduplicates correlated findings, keeps unmatched items `source_only`/`live_only`. |
| W5.3 static proof contracts | Done | `security_verification/static_proofs.py`: five Python contracts (plaintext credential/card storage, code SQLi, hardcoded secret, client-controlled currency, AI prompt/config exposure) requiring file, line, commit, snippet hash and authorized repo root; missing/unsupported/unauthorized returns unsupported/blocked, never verified; negative controls for env/parameterized/server-side/no-secret cases; taxonomy adds `CODE.SAST.PLAINTEXT_CREDENTIAL_STORAGE`, `BIZ.LOGIC.CLIENT_CONTROLLED_CURRENCY`, `AI.SURFACE.PROMPT_CONFIG_EXPOSURE` and static categories on SQLi/secrets. |
| W6.2 coverage promotion gate | Done | `security_coverage/promotion_gate.py` + `tests/test_w6_coverage_gate.py`: every supported objective requiring verification must name a contract category with a real Python oracle or TypeScript verifier; catalogue entries claiming an implementation without a real verifier fail the gate. |

## Verification run

Focused acceptance suites:

```
cd argus-workers
python -m pytest tests/test_w1_4_trust_chain.py tests/test_w2_authorization.py \
  tests/test_w3_business_flows.py tests/test_w4_session_upload_csrf.py \
  tests/test_w4_graphql_ai_mass_rate.py tests/test_w5_source.py \
  tests/test_w6_coverage_gate.py -q
```

Verification ledger tests use `DATABASE_URL=<test database>` when PostgreSQL is
available; they skip cleanly in CI without a database.

TypeScript shared object map test:

```
cd Argus-Tui/packages/opencode
bun test test/argus/unit/security/object-map.test.ts
```

## Honest open items

- W1.4 live lab run and W3.6/ARGUS-VULNBANK-REGRESSION lab execution still need
  an authorized lab target and operator identities (plan §7 open questions).
- `semgrep` is not installed in the local environment, so source scans record
  SAST coverage as partial (`not_assessable` for the incomplete portion) rather
  than clean.
- Browser token storage is reported only when a browser engine is available;
  tests inject a browser reader and verify that unavailable is inconclusive.
