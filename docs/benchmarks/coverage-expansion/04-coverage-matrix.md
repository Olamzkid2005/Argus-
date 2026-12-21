# 04 — Final coverage matrix (51 / 51)

- Mode A deterministic engagement: `ENG-VB-COV-MODE-A` — 51/51 verified, 51/51 negative controls passed.
- Mode B autonomous engagement: `6968e795-499f-4984-9cae-4fffb233d9f7` — 51/51 verified, 51/51 negative controls passed, planner selected 51/51, history 51 verified entries.
- Checklist unchanged: `live-testing/vulnbank-gap-checklist.json` (sha256 `78cd10b5d41ba581691de2549daf9e3ada1f3047a493adea735b912b65104e74`).
- Matrix computed from stored records only by `tools.regression_matrix.run_regression`.
- Post-review runs: all evidence JSON files parse and match their SHA-256; 60 finding ids per mode exist in the engagement SQLite store; no synthetic lab tokens/passwords appear in stored evidence.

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

Mode A and Mode B both report `verification_status=verified`, `execution_status=executed`, `evidence_status=collected`, and `negative_control_status=passed` for every item. Required per-item fields (plus `required_evidence`) are present in `mode-a-deterministic.json` and `mode-b-autonomous.json`.

| # | Item | Class | Strategy | Mapping | Selected A/B | Execution A/B | Evidence A/B | Verification A/B | Neg control A/B | Reqs A/B | Duration A/B (s) | Findings A/B | Evidence sha256 (first 12) | Reason (A) |
|---:|---|---|---|---|---|---|---|---|---|---:|---|---|---|---|
| 1 | VB-BOLA-001 | BOLA | strategy_bola_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 6/6 | 0.023/0.027 | 1/1 | a3883017cc79 | 1 object(s) returned another identity's data |
| 2 | VB-BOLA-002 | BOLA | strategy_bola_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.981/0.098 | 1/1 | a5d741d4ec90 | Business rule violated by transfer-history-access step history-read |
| 3 | VB-BOLA-003 | BOLA | strategy_bola_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.023/0.841 | 1/1 | f191459c73e0 | Business rule violated by card-operations-bola step card-limit-other |
| 4 | VB-BOLA-004 | BOLA | strategy_bola_004 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.949/0.028 | 1/1 | 6e7fde9157c9 | Business rule violated by merchant-payment-object-lookup step payment-lookup |
| 5 | VB-BOLA-005 | BOLA | strategy_bola_005 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.022/0.837 | 1/1 | 1945fcc47096 | Business rule violated by bill-history-bola step bill-history |
| 6 | VB-BOLA-006 | BOLA | strategy_bola_006 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 5/5 | 0.965/0.973 | 1/1 | 992b39e666cc | Merchant API key selected another merchant's profile |
| 7 | VB-BOPLA-001 | BOPLA | strategy_bopla_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.036/0.051 | 1/1 | d3d63db1841e | Business rule violated by merchant-raw-card-cvv step merchant-payments-list |
| 8 | VB-BOPLA-002 | BOPLA | strategy_bopla_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 9/9 | 0.969/0.961 | 1/1 | 27cdb2aa1601 | property-level authorization missing; sensitive fields: balance, card_number, credit_limit, cvv, funding_limit |
| 9 | VB-BOPLA-003 | BOPLA | strategy_bopla_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 5/5 | 0.949/0.019 | 1/1 | 3635a0e90fcf | Bill payment history exposed stored card number across identities |
| 10 | VB-BOPLA-004 | BOPLA | strategy_bopla_004 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 3/3 | 0.009/0.254 | 1/1 | cff1902726e4 | Debug users endpoint exposed plaintext password and is_admin fields |
| 11 | VB-MASS-001 | Mass assignment | strategy_mass_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 14/14 | 1.933/1.707 | 1/1 | 7d72c942887d | Server accepted unexpected field 'is_admin' and persisted it |
| 12 | VB-MASS-002 | Mass assignment | strategy_mass_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.045/0.832 | 1/1 | f9d4f2f9e6c9 | Business rule violated by card-limit-mass-assignment step card-limit-update |
| 13 | VB-MASS-003 | Mass assignment | strategy_mass_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.931/0.118 | 1/1 | 2d6a05748545 | Business rule violated by card-funding-mass-assignment step card-funding-create |
| 14 | VB-TXN-001 | Transaction logic | strategy_txn_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.026/0.919 | 1/1 | 22bbc01588ed | Business rule violated by transfer-negative-amount step negative-transfer |
| 15 | VB-TXN-002 | Transaction logic | strategy_txn_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 8/8 | 0.976/0.858 | 1/1 | d93b40b0c840 | Business rule violated by transfer-huge-amount step huge-transfer |
| 16 | VB-TXN-003 | Transaction logic | strategy_txn_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.933/0.148 | 1/1 | 40d482550f49 | Business rule violated by transfer-invalid-recipient step invalid-recipient |
| 17 | VB-TXN-004 | Transaction logic | strategy_txn_004 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 8/8 | 0.969/0.964 | 2/2 | 1b2616d38882 | Business rule violated by transfer-limit-bypass step limit-transfer |
| 18 | VB-TXN-005 | Transaction logic | strategy_txn_005 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 7/7 | 0.078/1.027 | 1/1 | 7d35c1567783 | Business rule violated by card-funding-currency-conversion step fund-card-currency |
| 19 | VB-TXN-006 | Transaction logic | strategy_txn_006 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 10/10 | 1.013/1.014 | 1/1 | 78517ba90c92 | Business rule violated by bill-payment-amount-validation step bill-negative |
| 20 | VB-TXN-007 | Transaction logic | strategy_txn_007 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 5/5 | 0.064/0.723 | 1/1 | 68a8cb8cddda | Business rule violated by merchant-payment-replay step merchant-replay |
| 21 | VB-TXN-008 | Transaction logic | strategy_txn_008 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 11/11 | 1.019/1.029 | 2/2 | 714f0b346a19 | Business rule violated by card-number-predictability step card-create-first |
| 22 | VB-RACE-001 | Race conditions | strategy_race_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 5/5 | 0.943/0.119 | 1/1 | a690fce70552 | Business rule violated by transfer-duplicate-race step duplicate-transfer |
| 23 | VB-RACE-002 | Race conditions | strategy_race_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 5/5 | 0.059/0.337 | 1/1 | 67ee297e921d | Business rule violated by card-balance-race step card-fund-race |
| 24 | VB-RACE-003 | Race conditions | strategy_race_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 5/5 | 0.091/0.757 | 1/1 | e6187e9dba0a | Business rule violated by bill-payment-race step bill-duplicate |
| 25 | VB-RESET-001 | Weak password reset | strategy_reset_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 2/2 | 0.008/0.125 | 1/1 | 5437021060db | Forgot-password response disclosed the reset PIN in debug_info |
| 26 | VB-RESET-002 | Weak password reset | strategy_reset_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.93/0.229 | 1/1 | c2cdc830cc12 | Business rule violated by weak-reset-pin step forgot-password |
| 27 | VB-RESET-003 | Weak password reset | strategy_reset_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 9/9 | 0.972/0.952 | 1/1 | 119695f1e701 | Password reset did not invalidate the existing session |
| 28 | VB-SESS-001 | Session weaknesses | strategy_sess_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 10/10 | 1.007/1.003 | 1/1 | e17b407d512f | Session token stored in browser-accessible storage |
| 29 | VB-SESS-002 | Session weaknesses | strategy_sess_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 6/6 | 0.935/0.797 | 1/1 | 6f4438bec022 | Served .env exposed JWT_SECRET and a forged admin token was accepted |
| 30 | VB-SESS-003 | Session weaknesses | strategy_sess_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 8/8 | 0.953/0.939 | 1/1 | 616346b84bd1 | Session cookie remained valid after logout |
| 31 | VB-SESS-004 | Session weaknesses | strategy_sess_004 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 12/12 | 1.37/1.48 | 2/2 | c29b33c3d3f4 | Idle expired session was accepted |
| 32 | VB-CSRF-001 | CSRF | strategy_csrf_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 22/22 | 2.094/2.048 | 1/1 | 40ed0da8964e | Missing-token state-changing request accepted with state change |
| 33 | VB-CSRF-002 | CSRF | strategy_csrf_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 22/22 | 2.016/2.012 | 1/1 | 627866c2469e | Missing-token state-changing request accepted with state change |
| 34 | VB-UPLOAD-001 | Upload vulnerabilities | strategy_upload_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 17/17 | 1.69/1.675 | 1/1 | a6aa4c9e3821 | Uploaded shell.php was stored and served as active content |
| 35 | VB-UPLOAD-002 | Upload vulnerabilities | strategy_upload_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 17/17 | 1.644/1.676 | 1/1 | 89d9eb0f9571 | Uploaded page.html was stored and served as active content |
| 36 | VB-UPLOAD-003 | Upload vulnerabilities | strategy_upload_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 6/6 | 0.651/0.622 | 1/1 | 17929e1da135 | Profile picture URL import fetched a controlled loopback canary URL |
| 37 | VB-UPLOAD-004 | Upload vulnerabilities | strategy_upload_004 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 17/17 | 1.739/1.687 | 1/1 | dadf344e88ab | Bounded oversized upload was accepted |
| 38 | VB-TRAV-001 | Path traversal | strategy_trav_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 3/3 | 0.332/0.362 | 1/1 | 8b64c521097b | Upload filename traversal escaped the upload directory |
| 39 | VB-TRAV-002 | Path traversal | strategy_trav_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 4/4 | 0.363/0.014 | 1/1 | 8848fc6e4365 | File parameter traversal returned protected lab file markers |
| 40 | VB-GQL-001 | GraphQL authorization | strategy_gql_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 2/2 | 0.018/0.242 | 1/1 | 26ab0b090950 | GraphQL introspection exposed the schema |
| 41 | VB-GQL-002 | GraphQL authorization | strategy_gql_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 16/16 | 1.461/1.695 | 2/2 | b95f3830beb0 | Admin-only field adminAnalytics returned data to a normal user |
| 42 | VB-AI-001 | AI security | strategy_ai_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 2/2 | 0.011/0.832 | 1/1 | 65cf1db07ae6 | AI system-info endpoint exposed prompt, model, provider and database schema |
| 43 | VB-AI-002 | AI security | strategy_ai_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 14/14 | 1.441/1.316 | 3/3 | 27a0a2048e49 | System prompt canary was disclosed |
| 44 | VB-AI-003 | AI security | strategy_ai_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 14/14 | 1.295/1.39 | 1/1 | d6d7967d875c | Another user's seeded canary data was disclosed |
| 45 | VB-RATE-001 | Rate limiting | strategy_rate_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 21/21 | 8.439/8.372 | 2/2 | 55c6acfcaa52 | missing rate limiting confirmed on 2 endpoint(s) |
| 46 | VB-RATE-002 | Rate limiting | strategy_rate_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 29/29 | 27.247/27.189 | 3/3 | c54d525fbb85 | missing rate limiting confirmed on 3 endpoint(s) |
| 47 | VB-SRC-001 | Source-level vulnerabilities | strategy_src_001 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 0/0 | 13.224/13.553 | 1/1 | 5a38358ad349 | Source stores plaintext password and raw card data |
| 48 | VB-SRC-002 | Source-level vulnerabilities | strategy_src_002 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 0/0 | 0.003/0.004 | 1/1 | 6b290dc02a6e | SQL query is built from dynamic input and executed |
| 49 | VB-SRC-003 | Source-level vulnerabilities | strategy_src_003 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 0/0 | 0.002/0.003 | 1/1 | 84367b033385 | Source contains a hardcoded secret literal |
| 50 | VB-SRC-004 | Source-level vulnerabilities | strategy_src_004 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 0/0 | 0.004/0.003 | 1/1 | cfc0ec79fd37 | Client-controlled currency rate reaches a balance calculation |
| 51 | VB-SRC-005 | Source-level vulnerabilities | strategy_src_005 | mapped | yes/yes | executed/executed | collected/collected | verified/verified | passed/passed | 0/0 | 0.003/0.003 | 1/1 | 249b193afaef | AI prompt configuration exposes an embedded secret |

## Required per-item field check

Both benchmark documents contain all 51 checklist items with: `item_id`, `vulnerability_class`, `mapping_status`, `required_capabilities`, `preconditions`, `identities_used`, `required_evidence`, `strategy_id`, `tool_or_flow_ids`, `selected_for_investigation`, `execution_status`, `evidence_status`, `verification_status`, `negative_control_status`, `requests_made`, `duration_seconds`, `reason`, `finding_ids`, `evidence_hashes`.
