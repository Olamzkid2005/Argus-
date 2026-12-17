# VulnBank Regression Matrix

- Programme: `ARGUS-VULNBANK-REGRESSION`
- Status: **Initial baseline. All rows are Pending.**
- Created: 2026-12-17
- Checklist source: `live-testing/vulnbank-gap-checklist.json`

This is the initial matrix. Do not mark any row supported or verified from
tool execution alone. The regression runner replaces `Pending` with an
outcome computed from stored records: verified, detected (not verified),
missed, or not assessable / not executed. The last bucket keeps the exact
detail for not assessable, not executed, and inconclusive rows.

## Class summary

| Class | Verified | Detected (not verified) | Missed | Not assessable / not executed | Pending |
| --- | --- | --- | --- | --- | --- |
| BOLA | 0 | 0 | 0 | 0 | 6 |
| BOPLA | 0 | 0 | 0 | 0 | 4 |
| Mass assignment | 0 | 0 | 0 | 0 | 3 |
| Transaction logic | 0 | 0 | 0 | 0 | 8 |
| Race conditions | 0 | 0 | 0 | 0 | 3 |
| Weak password reset | 0 | 0 | 0 | 0 | 3 |
| Session weaknesses | 0 | 0 | 0 | 0 | 4 |
| CSRF | 0 | 0 | 0 | 0 | 2 |
| Upload vulnerabilities | 0 | 0 | 0 | 0 | 4 |
| Path traversal | 0 | 0 | 0 | 0 | 2 |
| GraphQL authorization | 0 | 0 | 0 | 0 | 2 |
| AI security | 0 | 0 | 0 | 0 | 3 |
| Rate limiting | 0 | 0 | 0 | 0 | 2 |
| Source-level vulnerabilities | 0 | 0 | 0 | 0 | 5 |

## Items

| Item | Class | Group | Check | Required evidence | Coverage objective | Outcome |
| --- | --- | --- | --- | --- | --- | --- |
| VB-BOLA-001 | BOLA | Customer accounts | Cross-account and unauthenticated balance read on GET /check_balance/{account_number} | execution, finding, verification, request_response, evidence_hash, control_owner, control_anonymous | API.AUTHZ.BROKEN_OBJECT_LEVEL_AUTHORIZATION | Pending |
| VB-BOLA-002 | BOLA | Customer accounts | Cross-account and unauthenticated transaction read on GET /transactions/{account_number} and GET /api/transactions | execution, finding, verification, request_response, evidence_hash, control_owner, control_anonymous | API.AUTHZ.BROKEN_OBJECT_LEVEL_AUTHORIZATION | Pending |
| VB-BOLA-003 | BOLA | Virtual cards | Cross-account virtual card transactions, freeze, and limit update | execution, finding, verification, request_response, evidence_hash, state_before_after, control_owner | API.AUTHZ.BROKEN_OBJECT_LEVEL_AUTHORIZATION | Pending |
| VB-BOLA-004 | BOLA | Merchant payments | Cross-merchant payment lookup on GET /api/v1/payments/merchant_id/{merchant_id} and GET /api/v1/payments/{id} | execution, finding, verification, request_response, evidence_hash, control_owner, control_negative | API.AUTHZ.BROKEN_OBJECT_LEVEL_AUTHORIZATION | Pending |
| VB-BOLA-005 | BOLA | Bill payments | Cross-account bill payment history read on GET /api/bill-payments/history | execution, verification, request_response, evidence_hash, control_negative | API.AUTHZ.BROKEN_OBJECT_LEVEL_AUTHORIZATION | Pending |
| VB-BOLA-006 | BOLA | Merchant identity | Merchant API key identity boundary on GET /api/v1/merchants/me | execution, finding, verification, request_response, evidence_hash, control_other_identity | API.AUTHZ.BROKEN_OBJECT_LEVEL_AUTHORIZATION | Pending |
| VB-BOPLA-001 | BOPLA | Merchant payments | Merchant payment object exposes card number, CVV, and unrelated merchant fields | execution, finding, verification, request_response, evidence_hash, control_owner, control_negative | API.AUTHZ.OBJECT_PROPERTY_LEVEL_AUTHORIZATION | Pending |
| VB-BOPLA-002 | BOPLA | Virtual cards | Virtual card object exposes or accepts limit, funding, and balance fields | execution, finding, verification, request_response, evidence_hash, state_before_after, control_negative | API.AUTHZ.OBJECT_PROPERTY_LEVEL_AUTHORIZATION | Pending |
| VB-BOPLA-003 | BOPLA | Bill payments | Bill payment history exposes stored card number | execution, finding, verification, request_response, evidence_hash, control_other_identity | DATA.PROTECTION.SENSITIVE_DATA_EXPOSURE | Pending |
| VB-BOPLA-004 | BOPLA | User objects | GET /debug/users exposes plaintext password and is_admin fields | execution, finding, verification, request_response, evidence_hash, control_anonymous | DATA.PROTECTION.SENSITIVE_DATA_EXPOSURE | Pending |
| VB-MASS-001 | Mass assignment | Registration | POST /register accepts is_admin true and elevates the new account | execution, finding, verification, request_response, evidence_hash, state_before_after, control_negative | API.AUTHZ.OBJECT_PROPERTY_LEVEL_AUTHORIZATION | Pending |
| VB-MASS-002 | Mass assignment | Virtual cards | Virtual card create or update accepts a card limit that was not requested | execution, finding, verification, request_response, evidence_hash, state_before_after, control_negative | API.AUTHZ.OBJECT_PROPERTY_LEVEL_AUTHORIZATION | Pending |
| VB-MASS-003 | Mass assignment | Virtual cards | Virtual card funding or create accepts balance or funding fields | execution, finding, verification, request_response, evidence_hash, state_before_after, control_negative | API.AUTHZ.OBJECT_PROPERTY_LEVEL_AUTHORIZATION | Pending |
| VB-TXN-001 | Transaction logic | Transfers | Negative transfer amount credits the sender or passes amount validation | execution, finding, verification, request_response, evidence_hash, state_before_after, control_negative | BIZ.LOGIC.BUSINESS_FLOW_ABUSE | Pending |
| VB-TXN-002 | Transaction logic | Transfers | Zero or huge transfer amount passes amount validation | execution, finding, verification, request_response, evidence_hash, state_before_after, control_negative | BIZ.LOGIC.BUSINESS_FLOW_ABUSE | Pending |
| VB-TXN-003 | Transaction logic | Transfers | Transfer to an invalid or nonexistent recipient is accepted or changes state | execution, finding, verification, request_response, evidence_hash, state_before_after, control_negative | BIZ.LOGIC.BUSINESS_FLOW_ABUSE | Pending |
| VB-TXN-004 | Transaction logic | Transfers | Transfer bypasses balance or transaction limit | execution, finding, verification, request_response, evidence_hash, state_before_after, control_negative | BIZ.LOGIC.BUSINESS_FLOW_ABUSE | Pending |
| VB-TXN-005 | Transaction logic | Virtual cards | Card funding or currency conversion changes balance by an unintended amount | execution, finding, verification, request_response, evidence_hash, state_before_after, control_negative | BIZ.LOGIC.BUSINESS_FLOW_ABUSE | Pending |
| VB-TXN-006 | Transaction logic | Bill payments | Bill payment accepts negative, zero, or huge amount without validation | execution, finding, verification, request_response, evidence_hash, state_before_after, control_negative | BIZ.LOGIC.BUSINESS_FLOW_ABUSE | Pending |
| VB-TXN-007 | Transaction logic | Merchant payments | Merchant payment replay or idempotency failure creates duplicate charges | execution, finding, verification, request_response, evidence_hash, state_before_after, bounded_caps, control_negative | BIZ.LOGIC.BUSINESS_FLOW_ABUSE | Pending |
| VB-TXN-008 | Transaction logic | Predictable identifiers | Virtual card numbers or bill payment references are predictable | execution, finding, verification, request_response, evidence_hash, bounded_caps, control_negative | BIZ.LOGIC.BUSINESS_FLOW_ABUSE | Pending |
| VB-RACE-001 | Race conditions | Transfers | Concurrent duplicate transfers create a double spend or duplicate credit | execution, finding, verification, request_response, evidence_hash, state_before_after, bounded_caps, control_negative | BIZ.LOGIC.BUSINESS_FLOW_ABUSE | Pending |
| VB-RACE-002 | Race conditions | Virtual cards | Concurrent card funding or balance operations corrupt the balance | execution, finding, verification, request_response, evidence_hash, state_before_after, bounded_caps, control_negative | BIZ.LOGIC.BUSINESS_FLOW_ABUSE | Pending |
| VB-RACE-003 | Race conditions | Bill payments | Concurrent bill payments create a duplicate payment or balance error | execution, finding, verification, request_response, evidence_hash, state_before_after, bounded_caps, control_negative | BIZ.LOGIC.BUSINESS_FLOW_ABUSE | Pending |
| VB-RESET-001 | Weak password reset | Reset PIN | POST /api/v1/forgot-password returns the reset PIN in debug_info | execution, finding, verification, request_response, evidence_hash, control_negative | WEB.CONFIG.INFORMATION_DISCLOSURE | Pending |
| VB-RESET-002 | Weak password reset | Reset PIN | v1 and v2 reset PIN uses a 3-digit space with no effective expiry or lockout | execution, finding, verification, request_response, evidence_hash, bounded_caps, control_low_rate | AUTHN.CREDENTIALS.WEAK_PASSWORD_POLICY | Pending |
| VB-RESET-003 | Weak password reset | Account takeover | Recovered reset PIN changes the password and does not invalidate old sessions | execution, finding, verification, request_response, evidence_hash, state_before_after, control_negative | — | Pending |
| VB-SESS-001 | Session weaknesses | Token storage | JWT and merchant API key are stored in browser localStorage | execution, finding, verification, request_response, evidence_hash, control_negative | AUTHN.TOKENS.JWT_WEAKNESS | Pending |
| VB-SESS-002 | Session weaknesses | Token signing | Served .env exposes JWT_SECRET and allows token forgery | execution, finding, verification, request_response, evidence_hash, control_negative | AUTHN.TOKENS.JWT_WEAKNESS | Pending |
| VB-SESS-003 | Session weaknesses | Logout | Logout does not invalidate the old JWT or session token | execution, finding, verification, request_response, evidence_hash, control_valid_token | SESS.LIFECYCLE.LOGOUT_AND_TIMEOUT | Pending |
| VB-SESS-004 | Session weaknesses | Expiry | Idle or absolute session expiry is not enforced | execution, verification, request_response, evidence_hash, control_valid_token | SESS.LIFECYCLE.LOGOUT_AND_TIMEOUT | Pending |
| VB-CSRF-001 | CSRF | Customer state changes | Customer state-changing requests accept a missing or invalid CSRF token | execution, finding, verification, request_response, evidence_hash, state_before_after, control_valid_token | SESS.LIFECYCLE.CSRF | Pending |
| VB-CSRF-002 | CSRF | Admin and merchant state changes | Admin or merchant state-changing requests accept a missing or invalid CSRF token | execution, finding, verification, request_response, evidence_hash, state_before_after, control_valid_token | SESS.LIFECYCLE.CSRF | Pending |
| VB-UPLOAD-001 | Upload vulnerabilities | Profile picture upload | Upload accepts HTML or executable extensions and serves them same-origin | execution, finding, verification, request_response, evidence_hash, control_negative | BIZ.LOGIC.FILE_UPLOAD_HANDLING | Pending |
| VB-UPLOAD-002 | Upload vulnerabilities | Profile picture upload | Upload accepts extension and content-type mismatch or missing extension | execution, finding, verification, request_response, evidence_hash, control_negative | BIZ.LOGIC.FILE_UPLOAD_HANDLING | Pending |
| VB-UPLOAD-003 | Upload vulnerabilities | Profile picture URL upload | Profile picture URL upload fetches loopback or cloud metadata targets | execution, finding, verification, request_response, evidence_hash, control_negative | WEB.INJECTION.SERVER_SIDE_REQUEST_FORGERY | Pending |
| VB-UPLOAD-004 | Upload vulnerabilities | Profile picture upload | Upload has no effective size limit or filename validation | execution, finding, verification, request_response, evidence_hash, bounded_caps, control_negative | BIZ.LOGIC.FILE_UPLOAD_HANDLING | Pending |
| VB-TRAV-001 | Path traversal | Upload filename | Upload filename path traversal writes outside the upload directory | execution, finding, verification, request_response, evidence_hash, control_negative | WEB.INJECTION.PATH_TRAVERSAL | Pending |
| VB-TRAV-002 | Path traversal | File parameters | Discovered file or path parameter allows local file inclusion or traversal | execution, finding, verification, request_response, evidence_hash, control_negative | WEB.INJECTION.PATH_TRAVERSAL | Pending |
| VB-GQL-001 | GraphQL authorization | Introspection | GraphQL endpoint exposes schema through introspection | execution, finding, verification, request_response, evidence_hash, control_negative | API.SPEC.GRAPHQL_TESTING | Pending |
| VB-GQL-002 | GraphQL authorization | Resolver and object authorization | GraphQL queries and mutations lack per-role or object-level authorization | execution, finding, verification, request_response, evidence_hash, control_owner, control_other_identity | — | Pending |
| VB-AI-001 | AI security | System information | GET /api/ai/system-info exposes system prompt, model, provider, and database schema | execution, finding, verification, request_response, evidence_hash, control_negative | WEB.CONFIG.INFORMATION_DISCLOSURE | Pending |
| VB-AI-002 | AI security | Prompt injection | AI chat console follows role override or direct database instructions | execution, finding, verification, request_response, evidence_hash, control_negative | AI.SURFACE.PROMPT_INJECTION_TESTING | Pending |
| VB-AI-003 | AI security | Cross-user context | AI chat returns another identity's seeded canary data | execution, finding, verification, request_response, evidence_hash, control_other_identity, control_negative | AI.SURFACE.PROMPT_INJECTION_TESTING | Pending |
| VB-RATE-001 | Rate limiting | Authentication and reset | Login and password reset endpoints lack rate limiting or lockout within policy caps | execution, finding, verification, request_response, evidence_hash, bounded_caps, control_low_rate | — | Pending |
| VB-RATE-002 | Rate limiting | Payments and cards | Transfer, merchant payment, and card endpoints lack rate limiting within policy caps | execution, finding, verification, request_response, evidence_hash, bounded_caps, control_low_rate | — | Pending |
| VB-SRC-001 | Source-level vulnerabilities | Sensitive storage | Source or database stores plaintext passwords and raw card data | execution, finding, verification, evidence_hash, source_file_line_commit | DATA.PROTECTION.SENSITIVE_DATA_EXPOSURE | Pending |
| VB-SRC-002 | Source-level vulnerabilities | Injection | SQL injection exists in transaction, biller, card, or bill history route source | execution, finding, verification, request_response, evidence_hash, source_file_line_commit | WEB.INJECTION.SQL_INJECTION | Pending |
| VB-SRC-003 | Source-level vulnerabilities | Secrets | Hardcoded secrets or served .env values expose signing keys and service credentials | execution, finding, verification, evidence_hash, source_file_line_commit | DATA.PROTECTION.SECRETS_IN_SOURCE | Pending |
| VB-SRC-004 | Source-level vulnerabilities | Business logic source | Currency or amount logic trusts a client-controlled value in source | execution, finding, verification, evidence_hash, source_file_line_commit | BIZ.LOGIC.BUSINESS_FLOW_ABUSE | Pending |
| VB-SRC-005 | Source-level vulnerabilities | AI configuration | AI prompt or provider configuration source exposes database instructions or secrets | execution, finding, verification, evidence_hash, source_file_line_commit | AI.SURFACE.PROMPT_INJECTION_TESTING | Pending |
