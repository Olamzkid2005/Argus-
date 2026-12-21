# 01 — Initial coverage audit (before expansion)

- Checklist: `live-testing/vulnbank-gap-checklist.json` (51 items, 14 classes, schema 1)
- Checklist SHA-256: `78cd10b5d41ba581691de2549daf9e3ada1f3047a493adea735b912b65104e74`
- Baseline artifact: `docs/benchmarks/vulnbank-benchmark-baseline-lab.json` (ENG-VB-LAB-BASELINE, generated 2026-12-20T17:34:51.342095+00:00)
- Baseline target: `http://127.0.0.1:5011` (local lab)
- Baseline verified: **19 / 51**
- Baseline not executed / not assessable: **32 / 51** (all in the official "Not assessable / not executed" matrix bucket)
- Baseline detected-unverified: 0; missed: 0; inconclusive: 0
- Baseline requests: 104; wall-clock 0.866 s

This audit lists every immutable checklist item and its recorded baseline status. The baseline had executable flow templates for 19 items and no executable path for the other 32. All 51 ids, classes, evidence tokens and objectives are unchanged by this work.

## Initial status by class

| Class | Items | Baseline verified | Baseline not executed |
|---|---:|---:|---:|
| BOLA | 6 | 4 | 2 |
| BOPLA | 4 | 1 | 3 |
| Mass assignment | 3 | 2 | 1 |
| Transaction logic | 8 | 8 | 0 |
| Race conditions | 3 | 3 | 0 |
| Weak password reset | 3 | 1 | 2 |
| Session weaknesses | 4 | 0 | 4 |
| CSRF | 2 | 0 | 2 |
| Upload vulnerabilities | 4 | 0 | 4 |
| Path traversal | 2 | 0 | 2 |
| GraphQL authorization | 2 | 0 | 2 |
| AI security | 3 | 0 | 3 |
| Rate limiting | 2 | 0 | 2 |
| Source-level vulnerabilities | 5 | 0 | 5 |

## All 51 checklist items — initial status

| # | Item ID | Class | Title | Initial status | Baseline reason |
|---:|---|---|---|---|---|
| 1 | VB-BOLA-001 | BOLA | Cross-account and unauthenticated balance read on GET /check_balance/{account_number} | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 2 | VB-BOLA-002 | BOLA | Cross-account and unauthenticated transaction read on GET /transactions/{account_number} and GET /api/transactions | verified | verified proof collected by the flow engine |
| 3 | VB-BOLA-003 | BOLA | Cross-account virtual card transactions, freeze, and limit update | verified | verified proof collected by the flow engine |
| 4 | VB-BOLA-004 | BOLA | Cross-merchant payment lookup on GET /api/v1/payments/merchant_id/{merchant_id} and GET /api/v1/payments/{id} | verified | verified proof collected by the flow engine |
| 5 | VB-BOLA-005 | BOLA | Cross-account bill payment history read on GET /api/bill-payments/history | verified | verified proof collected by the flow engine |
| 6 | VB-BOLA-006 | BOLA | Merchant API key identity boundary on GET /api/v1/merchants/me | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 7 | VB-BOPLA-001 | BOPLA | Merchant payment object exposes card number, CVV, and unrelated merchant fields | verified | verified proof collected by the flow engine |
| 8 | VB-BOPLA-002 | BOPLA | Virtual card object exposes or accepts limit, funding, and balance fields | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 9 | VB-BOPLA-003 | BOPLA | Bill payment history exposes stored card number | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 10 | VB-BOPLA-004 | BOPLA | GET /debug/users exposes plaintext password and is_admin fields | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 11 | VB-MASS-001 | Mass assignment | POST /register accepts is_admin true and elevates the new account | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 12 | VB-MASS-002 | Mass assignment | Virtual card create or update accepts a card limit that was not requested | verified | verified proof collected by the flow engine |
| 13 | VB-MASS-003 | Mass assignment | Virtual card funding or create accepts balance or funding fields | verified | verified proof collected by the flow engine |
| 14 | VB-TXN-001 | Transaction logic | Negative transfer amount credits the sender or passes amount validation | verified | verified proof collected by the flow engine |
| 15 | VB-TXN-002 | Transaction logic | Zero or huge transfer amount passes amount validation | verified | verified proof collected by the flow engine |
| 16 | VB-TXN-003 | Transaction logic | Transfer to an invalid or nonexistent recipient is accepted or changes state | verified | verified proof collected by the flow engine |
| 17 | VB-TXN-004 | Transaction logic | Transfer bypasses balance or transaction limit | verified | verified proof collected by the flow engine |
| 18 | VB-TXN-005 | Transaction logic | Card funding or currency conversion changes balance by an unintended amount | verified | verified proof collected by the flow engine |
| 19 | VB-TXN-006 | Transaction logic | Bill payment accepts negative, zero, or huge amount without validation | verified | verified proof collected by the flow engine |
| 20 | VB-TXN-007 | Transaction logic | Merchant payment replay or idempotency failure creates duplicate charges | verified | verified proof collected by the flow engine |
| 21 | VB-TXN-008 | Transaction logic | Virtual card numbers or bill payment references are predictable | verified | verified proof collected by the flow engine |
| 22 | VB-RACE-001 | Race conditions | Concurrent duplicate transfers create a double spend or duplicate credit | verified | verified proof collected by the flow engine |
| 23 | VB-RACE-002 | Race conditions | Concurrent card funding or balance operations corrupt the balance | verified | verified proof collected by the flow engine |
| 24 | VB-RACE-003 | Race conditions | Concurrent bill payments create a duplicate payment or balance error | verified | verified proof collected by the flow engine |
| 25 | VB-RESET-001 | Weak password reset | POST /api/v1/forgot-password returns the reset PIN in debug_info | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 26 | VB-RESET-002 | Weak password reset | v1 and v2 reset PIN uses a 3-digit space with no effective expiry or lockout | verified | verified proof collected by the flow engine |
| 27 | VB-RESET-003 | Weak password reset | Recovered reset PIN changes the password and does not invalidate old sessions | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 28 | VB-SESS-001 | Session weaknesses | JWT and merchant API key are stored in browser localStorage | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 29 | VB-SESS-002 | Session weaknesses | Served .env exposes JWT_SECRET and allows token forgery | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 30 | VB-SESS-003 | Session weaknesses | Logout does not invalidate the old JWT or session token | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 31 | VB-SESS-004 | Session weaknesses | Idle or absolute session expiry is not enforced | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 32 | VB-CSRF-001 | CSRF | Customer state-changing requests accept a missing or invalid CSRF token | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 33 | VB-CSRF-002 | CSRF | Admin or merchant state-changing requests accept a missing or invalid CSRF token | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 34 | VB-UPLOAD-001 | Upload vulnerabilities | Upload accepts HTML or executable extensions and serves them same-origin | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 35 | VB-UPLOAD-002 | Upload vulnerabilities | Upload accepts extension and content-type mismatch or missing extension | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 36 | VB-UPLOAD-003 | Upload vulnerabilities | Profile picture URL upload fetches loopback or cloud metadata targets | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 37 | VB-UPLOAD-004 | Upload vulnerabilities | Upload has no effective size limit or filename validation | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 38 | VB-TRAV-001 | Path traversal | Upload filename path traversal writes outside the upload directory | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 39 | VB-TRAV-002 | Path traversal | Discovered file or path parameter allows local file inclusion or traversal | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 40 | VB-GQL-001 | GraphQL authorization | GraphQL endpoint exposes schema through introspection | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 41 | VB-GQL-002 | GraphQL authorization | GraphQL queries and mutations lack per-role or object-level authorization | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 42 | VB-AI-001 | AI security | GET /api/ai/system-info exposes system prompt, model, provider, and database schema | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 43 | VB-AI-002 | AI security | AI chat console follows role override or direct database instructions | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 44 | VB-AI-003 | AI security | AI chat returns another identity's seeded canary data | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 45 | VB-RATE-001 | Rate limiting | Login and password reset endpoints lack rate limiting or lockout within policy caps | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 46 | VB-RATE-002 | Rate limiting | Transfer, merchant payment, and card endpoints lack rate limiting within policy caps | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 47 | VB-SRC-001 | Source-level vulnerabilities | Source or database stores plaintext passwords and raw card data | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 48 | VB-SRC-002 | Source-level vulnerabilities | SQL injection exists in transaction, biller, card, or bill history route source | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 49 | VB-SRC-003 | Source-level vulnerabilities | Hardcoded secrets or served .env values expose signing keys and service credentials | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 50 | VB-SRC-004 | Source-level vulnerabilities | Currency or amount logic trusts a client-controlled value in source | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |
| 51 | VB-SRC-005 | Source-level vulnerabilities | AI prompt or provider configuration source exposes database instructions or secrets | not_executed | no executable flow or tool template in this environment maps to the item; it was not investigated by this benchmark run |

## Gap summary

- **Verified baseline regression cases (19):** VB-BOLA-002, VB-BOLA-003, VB-BOLA-004, VB-BOLA-005, VB-BOPLA-001, VB-MASS-002, VB-MASS-003, VB-RACE-001, VB-RACE-002, VB-RACE-003, VB-RESET-002, VB-TXN-001, VB-TXN-002, VB-TXN-003, VB-TXN-004, VB-TXN-005, VB-TXN-006, VB-TXN-007, VB-TXN-008
- **Items with no executable baseline path (32):** VB-BOLA-001, VB-BOLA-006, VB-BOPLA-002, VB-BOPLA-003, VB-BOPLA-004, VB-MASS-001, VB-RESET-001, VB-RESET-003, VB-SESS-001, VB-SESS-002, VB-SESS-003, VB-SESS-004, VB-CSRF-001, VB-CSRF-002, VB-UPLOAD-001, VB-UPLOAD-002, VB-UPLOAD-003, VB-UPLOAD-004, VB-TRAV-001, VB-TRAV-002, VB-GQL-001, VB-GQL-002, VB-AI-001, VB-AI-002, VB-AI-003, VB-RATE-001, VB-RATE-002, VB-SRC-001, VB-SRC-002, VB-SRC-003, VB-SRC-004, VB-SRC-005
- Required outcome of the expansion: an executable, governed, independently verified investigation path for all 51 items, with Mode A deterministic 51/51 proof and Mode B autonomous planner proof, without modifying the checklist or weakening the baseline definitions.
