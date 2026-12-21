# VulnBank 51-item coverage benchmark — autonomous mode

- Target: `http://127.0.0.1:5011` (loopback local lab enforced)
- Engagement: `ef8fa684-19a5-4ec9-b3ab-e1d3da3e8acf`
- Checklist: `/Users/mac/Documents/Argus-/.worktrees/vulnbank-51-item-coverage/live-testing/vulnbank-gap-checklist.json` (51 items, sha256 `78cd10b5d41ba581…`)
- Operator approval: `benchmark-operator`
- Generated: 2026-12-21T20:27:17.007233+00:00
- Data directory: `/Users/mac/Documents/Argus-/.worktrees/vulnbank-51-item-coverage/argus-workers/.tmp/bench-b-data`
- Feature flags: {"application_model": true, "coverage_checks": true, "coverage_planner": true, "investigation_registry": true, "target_governor": true, "time_accounting": true}

## Summary

| Metric | Value |
|---|---:|
| Verified items | 51 / 51 |
| Selected for investigation | 51 |
| Executed | 51 |
| Negative controls passed | 51 |
| Missed | 0 |
| Inconclusive | 0 |
| Not executed | 0 |
| Not assessable | 0 |
| Requests made | 450 |
| Wall-clock seconds | 386.286 |
| Planner selected | 51 |
| Planner skipped | 0 |
| Outer assess exit code | 2 |
| Outer assess timed out | False |
| History entries | 51 |

## Baseline comparison

- Baseline: `/Users/mac/Documents/Argus-/.worktrees/vulnbank-51-item-coverage/docs/benchmarks/vulnbank-benchmark-baseline-lab.json`
- Verified: 19 → 51 (delta +32)
- Newly verified: 32 item(s)
- Regressed: none
- Requests: 104 → 450 (ratio 4.327)
- Wall-clock seconds: 0.866 → 386.286 (ratio 446.058)

## Matrix counts

| Outcome | Count |
|---|---:|
| Verified | 51 |
| Detected (not verified) | 0 |
| Missed | 0 |
| Not assessable / not executed | 0 |

## Per-item results

| Item | Class | Mapping | Selected | Execution | Evidence | Verification | Negative control | Reqs | Reason |
|---|---|---|---|---|---|---|---|---:|---|
| VB-BOLA-001 | BOLA | mapped | yes | executed | collected | verified | passed | 6 | 1 object(s) returned another identity's data |
| VB-BOLA-002 | BOLA | mapped | yes | executed | collected | verified | passed | 4 | Business rule violated by transfer-history-access step history-read |
| VB-BOLA-003 | BOLA | mapped | yes | executed | collected | verified | passed | 4 | Business rule violated by card-operations-bola step card-limit-other |
| VB-BOLA-004 | BOLA | mapped | yes | executed | collected | verified | passed | 4 | Business rule violated by merchant-payment-object-lookup step payment-lookup |
| VB-BOLA-005 | BOLA | mapped | yes | executed | collected | verified | passed | 4 | Business rule violated by bill-history-bola step bill-history |
| VB-BOLA-006 | BOLA | mapped | yes | executed | collected | verified | passed | 5 | Merchant API key selected another merchant's profile |
| VB-BOPLA-001 | BOPLA | mapped | yes | executed | collected | verified | passed | 4 | Business rule violated by merchant-raw-card-cvv step merchant-payments-list |
| VB-BOPLA-002 | BOPLA | mapped | yes | executed | collected | verified | passed | 9 | property-level authorization missing; sensitive fields: balance, card_number, credit_limit, cvv, funding_limit |
| VB-BOPLA-003 | BOPLA | mapped | yes | executed | collected | verified | passed | 5 | Bill payment history exposed stored card number across identities |
| VB-BOPLA-004 | BOPLA | mapped | yes | executed | collected | verified | passed | 3 | Debug users endpoint exposed plaintext password and is_admin fields |
| VB-MASS-001 | Mass assignment | mapped | yes | executed | collected | verified | passed | 14 | Server accepted unexpected field 'is_admin' and persisted it |
| VB-MASS-002 | Mass assignment | mapped | yes | executed | collected | verified | passed | 4 | Business rule violated by card-limit-mass-assignment step card-limit-update |
| VB-MASS-003 | Mass assignment | mapped | yes | executed | collected | verified | passed | 4 | Business rule violated by card-funding-mass-assignment step card-funding-create |
| VB-TXN-001 | Transaction logic | mapped | yes | executed | collected | verified | passed | 4 | Business rule violated by transfer-negative-amount step negative-transfer |
| VB-TXN-002 | Transaction logic | mapped | yes | executed | collected | verified | passed | 8 | Business rule violated by transfer-huge-amount step huge-transfer |
| VB-TXN-003 | Transaction logic | mapped | yes | executed | collected | verified | passed | 4 | Business rule violated by transfer-invalid-recipient step invalid-recipient |
| VB-TXN-004 | Transaction logic | mapped | yes | executed | collected | verified | passed | 8 | Business rule violated by transfer-limit-bypass step limit-transfer |
| VB-TXN-005 | Transaction logic | mapped | yes | executed | collected | verified | passed | 7 | Business rule violated by card-funding-currency-conversion step fund-card-currency |
| VB-TXN-006 | Transaction logic | mapped | yes | executed | collected | verified | passed | 10 | Business rule violated by bill-payment-amount-validation step bill-negative |
| VB-TXN-007 | Transaction logic | mapped | yes | executed | collected | verified | passed | 5 | Business rule violated by merchant-payment-replay step merchant-replay |
| VB-TXN-008 | Transaction logic | mapped | yes | executed | collected | verified | passed | 11 | Business rule violated by card-number-predictability step card-create-first |
| VB-RACE-001 | Race conditions | mapped | yes | executed | collected | verified | passed | 5 | Business rule violated by transfer-duplicate-race step duplicate-transfer |
| VB-RACE-002 | Race conditions | mapped | yes | executed | collected | verified | passed | 5 | Business rule violated by card-balance-race step card-fund-race |
| VB-RACE-003 | Race conditions | mapped | yes | executed | collected | verified | passed | 5 | Business rule violated by bill-payment-race step bill-duplicate |
| VB-RESET-001 | Weak password reset | mapped | yes | executed | collected | verified | passed | 2 | Forgot-password response disclosed the reset PIN in debug_info |
| VB-RESET-002 | Weak password reset | mapped | yes | executed | collected | verified | passed | 4 | Business rule violated by weak-reset-pin step forgot-password |
| VB-RESET-003 | Weak password reset | mapped | yes | executed | collected | verified | passed | 9 | Password reset did not invalidate the existing session |
| VB-SESS-001 | Session weaknesses | mapped | yes | executed | collected | verified | passed | 10 | Session token stored in browser-accessible storage |
| VB-SESS-002 | Session weaknesses | mapped | yes | executed | collected | verified | passed | 6 | Served .env exposed JWT_SECRET and a forged admin token was accepted |
| VB-SESS-003 | Session weaknesses | mapped | yes | executed | collected | verified | passed | 8 | Session cookie remained valid after logout |
| VB-SESS-004 | Session weaknesses | mapped | yes | executed | collected | verified | passed | 12 | Idle expired session was accepted |
| VB-CSRF-001 | CSRF | mapped | yes | executed | collected | verified | passed | 22 | Missing-token state-changing request accepted with state change |
| VB-CSRF-002 | CSRF | mapped | yes | executed | collected | verified | passed | 22 | Missing-token state-changing request accepted with state change |
| VB-UPLOAD-001 | Upload vulnerabilities | mapped | yes | executed | collected | verified | passed | 17 | Uploaded shell.php was stored and served as active content |
| VB-UPLOAD-002 | Upload vulnerabilities | mapped | yes | executed | collected | verified | passed | 17 | Uploaded page.html was stored and served as active content |
| VB-UPLOAD-003 | Upload vulnerabilities | mapped | yes | executed | collected | verified | passed | 6 | Profile picture URL import fetched a controlled loopback canary URL |
| VB-UPLOAD-004 | Upload vulnerabilities | mapped | yes | executed | collected | verified | passed | 17 | Bounded oversized upload was accepted |
| VB-TRAV-001 | Path traversal | mapped | yes | executed | collected | verified | passed | 3 | Upload filename traversal escaped the upload directory |
| VB-TRAV-002 | Path traversal | mapped | yes | executed | collected | verified | passed | 4 | File parameter traversal returned protected lab file markers |
| VB-GQL-001 | GraphQL authorization | mapped | yes | executed | collected | verified | passed | 2 | GraphQL introspection exposed the schema |
| VB-GQL-002 | GraphQL authorization | mapped | yes | executed | collected | verified | passed | 16 | Admin-only field adminAnalytics returned data to a normal user |
| VB-AI-001 | AI security | mapped | yes | executed | collected | verified | passed | 2 | AI system-info endpoint exposed prompt, model, provider and database schema |
| VB-AI-002 | AI security | mapped | yes | executed | collected | verified | passed | 14 | System prompt canary was disclosed |
| VB-AI-003 | AI security | mapped | yes | executed | collected | verified | passed | 14 | Another user's seeded canary data was disclosed |
| VB-RATE-001 | Rate limiting | mapped | yes | executed | collected | verified | passed | 21 | missing rate limiting confirmed on 2 endpoint(s) |
| VB-RATE-002 | Rate limiting | mapped | yes | executed | collected | verified | passed | 29 | missing rate limiting confirmed on 3 endpoint(s) |
| VB-SRC-001 | Source-level vulnerabilities | mapped | yes | executed | collected | verified | passed | 0 | Source stores plaintext password and raw card data |
| VB-SRC-002 | Source-level vulnerabilities | mapped | yes | executed | collected | verified | passed | 0 | SQL query is built from dynamic input and executed |
| VB-SRC-003 | Source-level vulnerabilities | mapped | yes | executed | collected | verified | passed | 0 | Source contains a hardcoded secret literal |
| VB-SRC-004 | Source-level vulnerabilities | mapped | yes | executed | collected | verified | passed | 0 | Client-controlled currency rate reaches a balance calculation |
| VB-SRC-005 | Source-level vulnerabilities | mapped | yes | executed | collected | verified | passed | 0 | AI prompt configuration exposes an embedded secret |
