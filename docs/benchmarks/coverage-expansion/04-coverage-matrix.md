# 04 — Final coverage matrix (51 / 51)

- Mode A deterministic engagement: `ENG-VB-COV-MODE-A` — 51/51 verified, 51/51 negative controls passed.
- Mode B autonomous engagement: `ef8fa684-19a5-4ec9-b3ab-e1d3da3e8acf` — 51/51 verified, 51/51 negative controls passed, planner selected 51/51, history 51 verified entries.
- Checklist unchanged: `live-testing/vulnbank-gap-checklist.json` (sha256 `78cd10b5d41ba581691de2549daf9e3ada1f3047a493adea735b912b65104e74`).
- Matrix computed from stored records only by `tools/regression_matrix.run_regression`.

## Outcome counts (both modes)

| Outcome | Mode A | Mode B |
|---|---:|---:|
| Detected (not verified) | 0 | 0 |
| Missed | 0 | 0 |
| Not assessable / not executed | 0 | 0 |
| Verified | 51 | 51 |

## Class summary

| Class | Items | Mode A verified | Mode B verified | Negative controls passed (both) |
|---|---:|---:|---:|---:|
| BOLA | 6 | 6 | 6 | 6 |
| BOPLA | 4 | 4 | 4 | 4 |
| Mass assignment | 3 | 3 | 3 | 3 |
| Transaction logic | 8 | 8 | 8 | 8 |
| Race conditions | 3 | 3 | 3 | 3 |
| Weak password reset | 3 | 3 | 3 | 3 |
| Session weaknesses | 4 | 4 | 4 | 4 |
| CSRF | 2 | 2 | 2 | 2 |
| Upload vulnerabilities | 4 | 4 | 4 | 4 |
| Path traversal | 2 | 2 | 2 | 2 |
| GraphQL authorization | 2 | 2 | 2 | 2 |
| AI security | 3 | 3 | 3 | 3 |
| Rate limiting | 2 | 2 | 2 | 2 |
| Source-level vulnerabilities | 5 | 5 | 5 | 5 |

## All 51 per-item final status

Mode A and Mode B both report `verification_status=verified`, `execution_status=executed`, `evidence_status=collected`, and `negative_control_status=passed` for every item. Required per-item fields are present in `mode-a-deterministic.json` and `mode-b-autonomous.json`.

| # | Item | Class | Strategy | Mapping | Selected A/B | Execution A/B | Evidence A/B | Verification A/B | Neg control A/B | Reqs A/B | Duration A/B (s) | Findings A/B | Evidence sha256 (first 12) | Reason (A) |
|---:|---|---|---|---|---|---|---|---|---|---:|---|---|---|---|
| 1 | VB-BOLA-001 | BOLA | strategy_bola_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 6/6 | 0.025/0.022 | 1/1 | 2b5284382cda | 1 object(s) returned another identity's data |
| 2 | VB-BOLA-002 | BOLA | strategy_bola_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.981/0.032 | 1/1 | 5d7760739c6d | Business rule violated by transfer-history-access step history-read |
| 3 | VB-BOLA-003 | BOLA | strategy_bola_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.022/0.933 | 1/1 | d401b7723a95 | Business rule violated by card-operations-bola step card-limit-other |
| 4 | VB-BOLA-004 | BOLA | strategy_bola_004 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.949/0.105 | 1/1 | cc28e904fada | Business rule violated by merchant-payment-object-lookup step payment-lookup |
| 5 | VB-BOLA-005 | BOLA | strategy_bola_005 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.022/0.844 | 1/1 | 974a6a7de4e7 | Business rule violated by bill-history-bola step bill-history |
| 6 | VB-BOLA-006 | BOLA | strategy_bola_006 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 5/5 | 0.968/0.981 | 1/1 | 6cecde1ca6e8 | Merchant API key selected another merchant's profile |
| 7 | VB-BOPLA-001 | BOPLA | strategy_bopla_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.026/0.095 | 1/1 | 774ef6ce6512 | Business rule violated by merchant-raw-card-cvv step merchant-payments-list |
| 8 | VB-BOPLA-002 | BOPLA | strategy_bopla_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 9/9 | 0.975/0.963 | 1/1 | 80d04004c833 | property-level authorization missing; sensitive fields: balance, card_number, credit_limit, cvv, funding_limit |
| 9 | VB-BOPLA-003 | BOPLA | strategy_bopla_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 5/5 | 0.952/0.017 | 1/1 | ba6741fa131f | Bill payment history exposed stored card number across identities |
| 10 | VB-BOPLA-004 | BOPLA | strategy_bopla_004 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 3/3 | 0.01/0.371 | 1/1 | ae2a1323fe1b | Debug users endpoint exposed plaintext password and is_admin fields |
| 11 | VB-MASS-001 | Mass assignment | strategy_mass_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 14/14 | 1.957/1.731 | 1/1 | c035f8520038 | Server accepted unexpected field 'is_admin' and persisted it |
| 12 | VB-MASS-002 | Mass assignment | strategy_mass_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.024/0.851 | 1/1 | ef4f38518a73 | Business rule violated by card-limit-mass-assignment step card-limit-update |
| 13 | VB-MASS-003 | Mass assignment | strategy_mass_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.961/0.099 | 1/1 | a90365ea2b44 | Business rule violated by card-funding-mass-assignment step card-funding-create |
| 14 | VB-TXN-001 | Transaction logic | strategy_txn_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.023/0.851 | 1/1 | 64bc44de05f4 | Business rule violated by transfer-negative-amount step negative-transfer |
| 15 | VB-TXN-002 | Transaction logic | strategy_txn_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 8/8 | 0.984/0.946 | 1/1 | 4aa748061d45 | Business rule violated by transfer-huge-amount step huge-transfer |
| 16 | VB-TXN-003 | Transaction logic | strategy_txn_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.917/0.047 | 1/1 | 3aa0a6aaacce | Business rule violated by transfer-invalid-recipient step invalid-recipient |
| 17 | VB-TXN-004 | Transaction logic | strategy_txn_004 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 8/8 | 0.902/0.985 | 2/2 | dfb752abcc55 | Business rule violated by transfer-limit-bypass step limit-transfer |
| 18 | VB-TXN-005 | Transaction logic | strategy_txn_005 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 7/7 | 0.128/0.961 | 1/1 | 1af17a399a33 | Business rule violated by card-funding-currency-conversion step fund-card-currency |
| 19 | VB-TXN-006 | Transaction logic | strategy_txn_006 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 10/10 | 1.015/1.025 | 1/1 | 4bd3aae22f7c | Business rule violated by bill-payment-amount-validation step bill-negative |
| 20 | VB-TXN-007 | Transaction logic | strategy_txn_007 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 5/5 | 0.126/0.765 | 1/1 | bd46a16b63a0 | Business rule violated by merchant-payment-replay step merchant-replay |
| 21 | VB-TXN-008 | Transaction logic | strategy_txn_008 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 11/11 | 1.019/1.125 | 2/2 | 25176ac3af32 | Business rule violated by card-number-predictability step card-create-first |
| 22 | VB-RACE-001 | Race conditions | strategy_race_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 5/5 | 0.956/0.085 | 1/1 | 695232c7509f | Business rule violated by transfer-duplicate-race step duplicate-transfer |
| 23 | VB-RACE-002 | Race conditions | strategy_race_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 5/5 | 0.044/0.216 | 1/1 | 92bf83b24a41 | Business rule violated by card-balance-race step card-fund-race |
| 24 | VB-RACE-003 | Race conditions | strategy_race_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 5/5 | 0.16/0.771 | 1/1 | f027239fe3fe | Business rule violated by bill-payment-race step bill-duplicate |
| 25 | VB-RESET-001 | Weak password reset | strategy_reset_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 2/2 | 0.009/0.098 | 1/1 | 8acbae2d258e | Forgot-password response disclosed the reset PIN in debug_info |
| 26 | VB-RESET-002 | Weak password reset | strategy_reset_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.927/0.171 | 1/1 | e1fb2e9ee9ed | Business rule violated by weak-reset-pin step forgot-password |
| 27 | VB-RESET-003 | Weak password reset | strategy_reset_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 9/9 | 0.97/0.904 | 1/1 | 7e432a3601be | Password reset did not invalidate the existing session |
| 28 | VB-SESS-001 | Session weaknesses | strategy_sess_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 10/10 | 1.004/1.008 | 1/1 | 8a4478174422 | Session token stored in browser-accessible storage |
| 29 | VB-SESS-002 | Session weaknesses | strategy_sess_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 6/6 | 0.859/0.776 | 1/1 | 0dc4df0dfed7 | Served .env exposed JWT_SECRET and a forged admin token was accepted |
| 30 | VB-SESS-003 | Session weaknesses | strategy_sess_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 8/8 | 0.894/0.874 | 1/1 | 30d54e10aac7 | Session cookie remained valid after logout |
| 31 | VB-SESS-004 | Session weaknesses | strategy_sess_004 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 12/12 | 1.462/1.547 | 2/2 | 59f8b1e70265 | Idle expired session was accepted |
| 32 | VB-CSRF-001 | CSRF | strategy_csrf_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 22/22 | 2.012/2.025 | 1/1 | d6af2b259248 | Missing-token state-changing request accepted with state change |
| 33 | VB-CSRF-002 | CSRF | strategy_csrf_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 22/22 | 2.051/2.042 | 1/1 | 6f0b506bdb36 | Missing-token state-changing request accepted with state change |
| 34 | VB-UPLOAD-001 | Upload vulnerabilities | strategy_upload_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 17/17 | 1.729/1.639 | 1/1 | 4a7c3f81e695 | Uploaded shell.php was stored and served as active content |
| 35 | VB-UPLOAD-002 | Upload vulnerabilities | strategy_upload_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 17/17 | 1.593/1.567 | 1/1 | fc3ca3967c12 | Uploaded page.html was stored and served as active content |
| 36 | VB-UPLOAD-003 | Upload vulnerabilities | strategy_upload_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 6/6 | 0.661/0.694 | 1/1 | 52de1073677e | Profile picture URL import fetched a controlled loopback canary URL |
| 37 | VB-UPLOAD-004 | Upload vulnerabilities | strategy_upload_004 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 17/17 | 1.68/1.782 | 1/1 | e5d64fe81d86 | Bounded oversized upload was accepted |
| 38 | VB-TRAV-001 | Path traversal | strategy_trav_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 3/3 | 0.314/0.203 | 1/1 | 3c468940e229 | Upload filename traversal escaped the upload directory |
| 39 | VB-TRAV-002 | Path traversal | strategy_trav_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.397/0.014 | 1/1 | 63af2cfc19f9 | File parameter traversal returned protected lab file markers |
| 40 | VB-GQL-001 | GraphQL authorization | strategy_gql_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 2/2 | 0.023/0.321 | 1/1 | 265f92608cab | GraphQL introspection exposed the schema |
| 41 | VB-GQL-002 | GraphQL authorization | strategy_gql_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 16/16 | 1.422/1.565 | 2/2 | 0bb91e7f4226 | Admin-only field adminAnalytics returned data to a normal user |
| 42 | VB-AI-001 | AI security | strategy_ai_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 2/2 | 0.01/0.933 | 1/1 | 17825feeaf39 | AI system-info endpoint exposed prompt, model, provider and database schema |
| 43 | VB-AI-002 | AI security | strategy_ai_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 14/14 | 1.408/1.373 | 3/3 | f0eb51ba8846 | System prompt canary was disclosed |
| 44 | VB-AI-003 | AI security | strategy_ai_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 14/14 | 1.274/1.283 | 1/1 | 7e039b897153 | Another user's seeded canary data was disclosed |
| 45 | VB-RATE-001 | Rate limiting | strategy_rate_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 21/21 | 8.464/8.461 | 2/2 | 90e0320cddc7 | missing rate limiting confirmed on 2 endpoint(s) |
| 46 | VB-RATE-002 | Rate limiting | strategy_rate_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 29/29 | 27.128/27.291 | 3/3 | 42cec5c1eb94 | missing rate limiting confirmed on 3 endpoint(s) |
| 47 | VB-SRC-001 | Source-level vulnerabilities | strategy_src_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 0/0 | 12.811/14.7 | 1/1 | f119fb583765 | Source stores plaintext password and raw card data |
| 48 | VB-SRC-002 | Source-level vulnerabilities | strategy_src_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 0/0 | 0.003/0.003 | 1/1 | 51c15ea2bf5a | SQL query is built from dynamic input and executed |
| 49 | VB-SRC-003 | Source-level vulnerabilities | strategy_src_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 0/0 | 0.002/0.004 | 1/1 | 4baabc47cd92 | Source contains a hardcoded secret literal |
| 50 | VB-SRC-004 | Source-level vulnerabilities | strategy_src_004 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 0/0 | 0.003/0.003 | 1/1 | 2b7621a1788e | Client-controlled currency rate reaches a balance calculation |
| 51 | VB-SRC-005 | Source-level vulnerabilities | strategy_src_005 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 0/0 | 0.003/0.002 | 1/1 | d327cc6ca5f1 | AI prompt configuration exposes an embedded secret |

## Required per-item field check

Both benchmark documents contain all 51 checklist items with: `item_id`, `vulnerability_class`, `mapping_status`, `required_capabilities`, `preconditions`, `identities_used`, `strategy_id`, `tool_or_flow_ids`, `selected_for_investigation`, `execution_status`, `evidence_status`, `verification_status`, `negative_control_status`, `requests_made`, `duration_seconds`, `reason`, `finding_ids`, `evidence_hashes`.
