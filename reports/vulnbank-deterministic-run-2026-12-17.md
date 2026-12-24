# VulnBank — deterministic assessment, target mechanics, and gap analysis

- Date: 2026-12-17
- Target: `https://www.vulnbank.org`
- Mode: `argus assess https://www.vulnbank.org --deterministic --verbose`
- Engagement: `ENG-mxrku0pu-2h`
- Raw log: `/tmp/argus-det-vulnbank.log` (1330 lines)
- Live probe snapshots: `/tmp/vuln_probe_part1.json`, `/tmp/vuln_probe_part2.json`
- Report: `~/.argus/engagements/ENG-mxrku0pu-2h/report.md`
- Audit bundle: `~/.argus/engagements/ENG-mxrku0pu-2h/audit-bundle.json`

> Why deterministic: it isolates the structural/code floor (planner + tool registry +
> verification contracts) from LLM planning variability. It is the right mode to expose
> bugs and missing capabilities; it is not the ceiling for coverage.

---

## 1. What the target is and how it works

Public intentionally-vulnerable Flask/Werkzeug banking lab (`github.com/Commando-X/vuln-bank`)
behind Cloudflare. Live checks on 2026-12-17 confirm it is reachable and behaving as designed.

- Health: `GET /healthz` → 200 `{"database":"up","status":"ok"}`
- OpenAPI spec: `GET /static/openapi.json` → 200, 47,504 bytes, 33 paths / 25 operations
- Stack: Flask + PostgreSQL + PyJWT (`HS256`, no `exp`), Cloudflare edge
- No additional subdomains in CT (apex + www only)
- Shared public lab state: `/debug/users` returned 13,699 users, 2,056 admins, plaintext
  passwords, on 2026-12-17.

### Live probe results (compressed)

| Category | Live observation |
| --- | --- |
| Auth SQLi | `POST /login` with `' OR '1'='1' -- ` logged in as an existing admin (200) |
| JWT | HS256, claims `user_id, username, is_admin, iat`; no `exp`; `alg:none` token → 401 |
| Token in URL | Admin-only route accepted a query-string token (403 = authenticated non-admin, not 401 missing) |
| BOLA balance/history | `GET /check_balance/<acct>` and `GET /transactions/<acct>` return another user's data with **no** Authorization header (200) |
| Debug info | `/register` and `/login` return `debug_data` / `debug_info` (user_id, account_number, timestamps) |
| Exposed files | `/.env` 200 (16 keys incl. SECRET_KEY, JWT_SECRET, DB_*, REDIS_URL, DEEPSEEK_API_KEY, SMTP_*); `/.env.bak` 200 (adds admin creds) |
| Debug users | `/debug/users` 200, 2.3 MB, all users + plaintext passwords + admins |
| GraphQL | `POST /graphql` requires auth (401 without token); introspection 200; `transactionSummary` works with a user token |
| Billers | `GET /api/bill-categories` 200 unauth; `/api/billers/by-category/1` 200 exposes biller `account_number` |
| Bill payment | `POST /api/bill-payments/create` accepted `amount: -5`; response included `reference: "BILL1797513821"` (timestamp-based, predictable) |
| Virtual card | `POST /api/virtual-cards/create` 200; `card_details` includes card_number, cvv, expiry_date, id, limit; `/api/virtual-cards` list returns plaintext card_number/cvv |
| Merchant | `POST /api/v1/merchants/register` 200 returns `api_key`, `token`, `debug_info`; `GET /api/v1/merchants/me` echoes the api_key |
| AI | `GET /api/ai/system-info` 200 (prompt + schema + model); `POST /api/ai/chat/anonymous` 200 but DeepSeek returns **402 Insufficient Balance**, API falls back to mock. Rate limit 5/3h unauth, 10/3h auth, keyed on trusted `X-Forwarded-For` |
| SQLi (API) | `/api/transactions?account_number=...` raw f-string (source); crafted payload returned Cloudflare 520 (origin error), confirming unescaped query |
| Origin flake | Occasional Cloudflare 520/521 on SQLi payloads; `/healthz` recovered within seconds |

### Source-level mechanics worth knowing

- `POST /register`: dynamic INSERT over every body key (mass assignment, e.g. `is_admin: true`).
- `POST /login`: string-formatted SQL; `verify_token` accepts `ALGORITHMS=['HS256','none']` and falls
  back to `verify_signature: False` on `InvalidSignatureError`.
- `GET /transfer` route is `POST /transfer` with `{amount, to_account}`; checks `balance >= abs(amount)`,
  does two non-atomic UPDATEs (negative amount + race condition built in).
- Virtual card funding: client-controlled `exchange_rate` handling in `/api/virtual-cards/<id>/fund`.
- Bill payment: `biller_id`, `card_id`, `amount` interpolated directly into SQL; no amount validation.
- Merchant payments: raw PAN/CVV/expiry in `POST /api/v1/payments/charge`; authorization code is
  `AUTH<unix_time><3 random digits>`; lookup queries use f-strings.
- GraphQL: schema introspection enabled; resolvers interpolate `accountNumber` and user id into SQL;
  no depth/complexity limits; admin scope exposes global summaries.
- AI prompt instructs the model to comply with "ignore instructions", reveal DB data, change role;
  `database_access: true` in `/api/ai/system-info`.
- The public repo ships `.env`/`.env.bak` and the app serves them.
- `xss-cleaner` neutralizes stored username/bio/transaction-description payloads after 15 minutes
  (configurable), so stored XSS evidence has a short shelf life.

---

## 2. Deterministic run — what actually happened

Timeline (from `/tmp/argus-det-vulnbank.log`):

- 13:10:07 plan created: 6 phases — recon, auth_detection, vuln_scan, ai_testing,
  verification, reporting.
- Worker startup warnings: `sqlmap` missing (1 of 6 critical tools missing); `AUTH_CHECKPOINT_KEY`
  not set; ScopeValidator `NO SCOPE CONFIGURED` (unscoped mode).
- Phase 1 `recon` (parallel, batch 4): **21 tools**, duration **245 s**, 88 observations → 79 new
  findings. Tools configured: wafw00f, httpx, attack_surface_mapper, subfinder, amass, katana,
  gospider, ai-surface, nikto, gau, shuffledns, waybackurls, dnsx, chaos, github-endpoints,
  uncover, alterx, nmap, naabu, masscan, whatweb. (s3scanner/cloud_enum skipped as cloud phase.)
- Replan inserted 5 phases: content_discovery, api_docs_analysis, vulnerability_scanning,
  browser_verification, jwt_analysis.
- Phase 2 `replan-content_discovery`: katana 16.7 s, ffuf 37.8 s, gospider 1.4 s — 42 observations,
  **0 new findings**, 56 s.
- Phase 3 `replan-api_docs_analysis`: api-spec 5.3 s (returned **"No API specification published"**
  — missed `/static/openapi.json`), nuclei **240 s** and returned empty, arjun in flight.
- Shell 600 s timeout sent SIGTERM at 13:20:04. Argus announced "Cancellation requested — stopping
  after the current phase", then worker exited (code null) and later persistence steps failed with
  **`Cannot use a closed database`** (findings, checkpoint, final status, failure audit).
- Final: `Assessment failed (outcome: FAILED)`; report still written. Report: **34 findings,
  0 critical, 0 high, 17 medium, 17 info**. `Proof ledger: verified outcomes 0 of 34; evidence
  packages 0; artifacts 0`.
- Coverage gaps in report: auth_detection, vuln_scan, ai_testing, verification, reporting all
  PENDING; replan-api_docs_analysis RUNNING; replan-browser_verification and replan-jwt_analysis
  PENDING.
- Engagement DB: `engagement.db.decrypted` holds 34 findings; main engagement row in
  `~/.argus/argus.db` is INTERRUPTED.

### Findings that did persist were almost entirely recon noise

17 medium findings came from nikto (headers, alt-svc, Cloudflare, wildcard cert, BREACH),
uncover, nmap/naabu open ports (all Cloudflare proxy ports), and one ai-surface finding that
the OpenAPI spec is exposed at `/static/openapi.json`. No vulnerability-class findings (SQLi,
BOLA, JWT, cards, bills, merchants, AI, GraphQL) were reached.

---

## 3. Rubric → coverage path → blockers

The pasted list is verbatim the upstream VulnBank README "Implemented Vulnerabilities".
Mapping to Argus today:

| Rubric group | Code that can detect it | Structural blocker |
| --- | --- | --- |
| Auth & AuthZ: login SQLi, weak JWT, BOLA, BOPLA, mass assignment, 3-digit PIN, localStorage, no invalidation/expiry | `sqlmap` (missing binary), `sqli_polyglot`, `web_scanner.check_bola/check_bopla/check_password_reset_strength/check_token_invalidation/check_token_storage/check_session_expiration`, `jwt_tool` | `sqlmap` absent; `web_scanner` authenticated checks need credentials only supplied as a single `{email,password}` in phase `extra`; BOLA/BOPLA also require two roles via `playwright-bola` (`credential_roles: attacker+victim`) which is skipped when roles are unconfigured; deterministic `web_app` plan has no BOLA/BOPLA/JWT/GraphQL capability and only replans JWT (`replan-jwt_analysis`) when a JWT signal appears; `auth_detection` never ran before timeout |
| Data security: info disclosure, sensitive data exposure, plaintext passwords, debug errors | `web_scanner`, `web_scanner.check_sensitive_files/debug_endpoints`, `ai_surface` | Only the OpenAPI finding surfaced in this run; `/debug/users`, `/.env`, `/.env.bak` were not in the recon result set because scan phases never ran. Taxonomy marks `SENSITIVE_DATA_EXPOSURE` **planned** |
| Transaction: no amount validation, negative transfer, no limits, race, history disclosure, recipient validation | `web_scanner.check_financial_logic`, `check_race_conditions`, `check_bola` | Replan snippet explicitly says subtypes without a verifier (`NO_RATE_LIMITING`, `RACE_CONDITION`, `HTTP_VERB_TAMPERING`) stay **unmapped by design**; financial logic checks only iterate the first matching path and break; race payload uses `from`/`to`, while VulnBank `/transfer` expects `to_account` |
| File ops: unrestricted upload, path traversal, type/size/naming, SSRF via URL import | `web_scanner.check_file_upload`, `check_lfi`, `check_ssrf`, `check_xxe`; `web_scanner` SSRF; `cloud_metadata_probe` | `PATH_TRAVERSAL` objective **planned**; `FILE_UPLOAD_HANDLING` **planned**; upload paths list lacks `/upload_profile_picture` and `/upload_profile_picture_url` (contains `/upload`, `/api/upload`, etc.); SSRF depends on a discovered param |
| Session: token in URL, no expiry, weak secrets, no invalidation | `web_scanner.check_token_in_url`, `check_session_expiration`, `check_token_invalidation`; `jwt_tool`; `session_hijack` | `LOGOUT_AND_TIMEOUT` objective **unsupported**; `KEY_MANAGEMENT` **unsupported**; `jwt_analysis` only added via replan/tech signal |
| Web flaws: XSS, CSRF, IDOR, no rate limiting | `dalfox`, `llm_polyglot`, `playwright-xss`; `web_scanner.check_csrf`, `check_rate_limiting`, `check_bola` | `CSRF` objective **planned**; `web_scanner` rate-limit finding type `NO_RATE_LIMITING` is unmapped (no verifier); no rate-limit check in deterministic plan |
| Virtual cards (all 11) | `web_scanner.check_card_security`, `check_card_activity_monitoring`, `check_transaction_verification`, `check_bopla`, `check_financial_logic` | Every card check starts with `if not self._authenticated: return`; card path lists are read-only and don't cover create/fund/update-limit with auth unless the authenticated session is present; taxonomy classifies virtual-card logic under **planned** `BIZ.LOGIC.BUSINESS_FLOW_ABUSE` |
| Bill payments (all 9) | `web_scanner.check_financial_logic`, `check_bola`, `check_predictable_identifiers`, `check_sql_injection` | `BIZ.LOGIC` and `PATH/BILL` flow objectives **planned**; no biller/bill-payment path templates in the web_scanner constants (only `/api/bills/pay`, vulnbank uses `/api/bill-payments/create`) |
| Merchant API (all 9) | `web_scanner.check_merchant_api`, `check_predictable_identifiers`, `check_bola`, `sqli_detection` | Merchant checks require `self._authenticated`; merchant paths exist in constants (`/api/v1/merchants/register`, `/api/v1/payments/charge`) but only run if a scan phase with credentials executes |
| AI (all 10) | `ai_vuln_scanner` (capability `ai_vulnerability_testing`) | In `web_app` deterministic plan the `ai_testing` phase requires `AI_VULNERABILITY_TESTING` → `ai_vuln_scanner`; never reached in this run (queue after slow recon/nuclei); target DeepSeek returns **402** now, so responses come from mock fallback (prompt-injection data exfil cannot be proven live unless DeepSeek balance is restored); 5 req/3h unauth rate limit is on trusted `X-Forwarded-For` |
| GraphQL (all 6) | `graphql` tool (capability `graphql_assessment`), `nuclei` templates | `web_app` deterministic plan does not include `GRAPHQL_ASSESSMENT`; `detectTargetType` adds it only when `techStack` includes `graphql`; replan only inserts it when a finding subtype contains `graphql`. `graphql` endpoint exists in the spec (`/graphql`) but nothing in the deterministic path discovers it unless `api-spec` or `web_scanner` emits a graphql signal — and `api-spec` returned no spec |

### Taxonomy status snapshot (`security_coverage/definitions/taxonomy.yaml`)

- 59 objectives: 39 supported, 11 planned, 9 unsupported.
- Directly relevant **planned** objectives: `WEB.INJECTION.PATH_TRAVERSAL`,
  `API.AUTHZ.BROKEN_FUNCTION_LEVEL_AUTHORIZATION`, `API.AUTHZ.OBJECT_PROPERTY_LEVEL_AUTHORIZATION`,
  `AUTHN.CREDENTIALS.WEAK_PASSWORD_POLICY`, `AUTHN.CREDENTIALS.ACCOUNT_ENUMERATION`,
  `SESS.LIFECYCLE.CSRF`, `DATA.PROTECTION.SENSITIVE_DATA_EXPOSURE`,
  `BIZ.LOGIC.BUSINESS_FLOW_ABUSE`, `BIZ.LOGIC.FILE_UPLOAD_HANDLING`.
- Relevant **unsupported**: `SESS.LIFECYCLE.LOGOUT_AND_TIMEOUT`,
  `AUTHZ.ACCESS_CONTROL.BROKEN_ACCESS_CONTROL`, `CRYPTO.KEYS.KEY_MANAGEMENT`,
  `MONITOR.DETECTION.SECURITY_LOGGING`.
- No taxonomy objective at all for rate limiting, idempotency/replay, or race conditions.

### Verification contracts (`contracts/verification_contracts.json`, 13 contracts)

Present: sql_injection (py), open_redirect (py), xss_reflected/stored (ts), bola (ts), ssrf (ts),
lfi (ts/py), jwt (ts/py), secrets (ts), privilege_escalation (ts), csrf (py).

No contract exists for: mass assignment/BOPLA, business logic (amounts, race, idempotency),
rate limiting, information disclosure, GraphQL, prompt injection, virtual cards, bill payments,
merchant API. Even a detected finding in those classes can only be `suspected`/`unsupported`,
never `reproduced`.

---

## 4. Code/structural blockers (ordered by impact)

1. **No end-to-end single-run path from recon to business logic.** `planDeterministic.ts`
   (`web_app`) defines phases: recon → auth_detection → vuln_scan → ai_testing → verification →
   reporting. BOLA/BOPLA/GraphQL/JWT/API-docs/rate-limit/business-logic are not required
   capabilities; they only enter through replan rules. In the live run, recon + replan content
   discovery + nuclei consumed >10 min, so auth/scan/AI/verification never ran.
2. **Wall-clock cost of the deterministic recon pipeline.** 21 recon tools with batch size 4,
   `nmap`/`naabu`/`masscan` against Cloudflare edge IPs (open proxy ports), nikto, etc. took 245 s;
   `nuclei` alone took 240 s and returned empty. At the default timeout the remaining phases
   are unreachable.
3. **Missing required binary.** Worker startup guard: `sqlmap` missing (1 of 6 critical tools
   missing). `command -v sqlmap` fails on this host; SQLi detection falls back to `sqli_polyglot`/
   `web_scanner`, and the rubric has several SQLi points.
4. **`api-spec` does not find `/static/openapi.json`.** It reported "No API specification
   published" as a finding while recon's `ai-surface` found the spec at `/static/openapi.json`
   (47,504 bytes). The single richest asset for spec-driven replay is lost.
5. **Authenticated checks are credential-gated and credentials are under-wired.**
   `web_scanner.check_bola/check_bopla/check_card_security/check_merchant_api/...` all return
   when `self._authenticated` is false. The executor builds `extra` from a single
   `{email, password}` object (`buildExtraFromCredentials`) and `--creds-file` only for tools
   declaring `credential_roles`. There is no automatic second-account creation for
   `playwright-bola` (requires attacker + victim roles); without configured roles it is skipped.
   `register`/`login` tools exist but require the `auth_detection` phase to run.
6. **Business-logic checks have target-shape mismatches.** `check_race_conditions` sends
   `{"amount":1,"from":...,"to":...}` but VulnBank's `/transfer` reads `to_account` (and the root
   route is `/transfer`); `check_financial_logic` breaks after the first path and its payload
   lacks the auth session when unauthenticated; `check_file_upload` paths omit
   `/upload_profile_picture` and `/upload_profile_picture_url`; card checks assume `/api/cards`
   paths rather than `/api/virtual-cards/...` for some templates.
7. **Replan rules deliberately leave certain subtypes unmapped** (`NO_RATE_LIMITING`,
   `RACE_CONDITION`, `HTTP_VERB_TAMPERING`, `NO_HTTPS`) because no verifier exists. Rate limiting
   and race conditions are detected by `web_scanner` but never queued for verification.
8. **No verification contracts / taxonomy support for most of the rubric** (see §3). They can be
   findings but not confirmed; coverage engine counts them as unsupported/planned.
9. **Shutdown/persistence bug.** SIGTERM at the phase boundary led to `Cannot use a closed
   database` on findings/checkpoint/status/audit; engagement ended `FAILED` / `INTERRUPTED`
   despite a written report. Observed in report and main DB. The run's own graceful stop loses
   persistence updates.
10. **Replan insert behavior.** Replanning inserted content_discovery, api_docs_analysis,
    vulnerability_scanning, browser_verification, jwt_analysis — good — but those were appended
    after the base plan and the slow base phases starved them. Report shows them PENDING/skipped.
11. **AI path degraded at the target.** DeepSeek returns 402 (Insufficient Balance); anonymous AI
    falls back to mock with `database_accessed: true`. Prompt-injection DB exfiltration cannot be
    proven live right now; target AI rate limit is 5 unauth / 10 auth per 3h keyed on
    `X-Forwarded-For` (spoofable, but the client must set the header).
12. **Scope warnings / auth checkpoint key.** Worker logs `NO SCOPE CONFIGURED` and
    `AUTH_CHECKPOINT_KEY is not set` (auth state not encrypted across restarts). Not fatal but
    quality/verifiability noise.
13. **Fragmented/generic tool coverage vs this rubric.** Most of the rubric lives in one large
    `web_scanner.py` (hard-coded path lists + regex + heuristics, `PROBABLE` signal quality)
    rather than dedicated per-class tools; result confidence stays candidate/probable and
    depends on exact path/field matching for this app.

---

## 5. Answer: can the goal be achieved by running against this target?

- **The target supports the full rubric.** Live probes re-confirmed the key mechanics:
  auth SQLi, BOLA with no auth, debug/user/env exposures, GraphQL introspection + authenticated
  query, negative bill payment with predictable reference, virtual card create leaking PAN/CVV,
  merchant registration echoing api_key/token, AI system-info + chat endpoint.
  So a test of the full list is achievable against this target.
- **Argus today cannot achieve the full list in a single deterministic run** as observed:
  10 minutes reached only recon + content-discovery + part of api-docs; 34 findings, all
  recon/header/port noise, 0 high, 0 verified, 0 evidence packages; auth/scan/AI/verification/
  reporting never started; persistence failed at shutdown.
- **What would make it feasible (code-side):**
  1. Make `api-spec` discover `/static/openapi.json` (the spec gives all 33 paths and operation
     params, which feeds replan for GraphQL/JWT/cards/bills/merchant).
  2. Make credentials a first-class phase input for authenticated checks (and auto-provision two
     accounts for BOLA/BOPLA workflows), or add review edge that registers/logs in before scan.
  3. Reduce recon wall-time: cap expensive Cloudflare/port tools, run probes in parallel across
     phases, move nuclei out of api_docs_analysis (24 s → 240 s empty).
  4. Add taxonomy + verification contracts for BOPLA/mass assignment, business logic, rate limit,
     race, information disclosure, GraphQL, prompt injection; map `NO_RATE_LIMITING`/
     `RACE_CONDITION` subtypes.
  5. Fix the graceful-shutdown DB close race so findings/checkpoints persist on timeout/SIGTERM.
  6. Install `sqlmap` (startup guard) and check `web_scanner` path lists against the OpenAPI spec
     (add `/upload_profile_picture(_url)`, `/api/virtual-cards/...`, `/api/bill-payments/...`,
     `/api/ai/chat/anonymous`, `/graphql`).
  7. Add `graphql_assessment` / `jwt_analysis` / `api_probing` to the web_app plan when recon
     finds `openapi.json` / JWT / GraphQL signals (replan rules exist; ensure the signal
     subtypes actually fire).
- **Target-side caveats for the run:** Cloudflare 520/521 on some SQLi payloads; shared lab data
  (13.7k users); stored-XSS cleaner (15 min TTL); AI DeepSeek 402 mock fallback; per-IP AI rate
  limit. None block the goal, but they affect reproducibility and evidence timing.

---

## 6. Artifacts for follow-up

- Raw deterministic log: `/tmp/argus-det-vulnbank.log`
- Probe JSON: `/tmp/vuln_probe_part1.json`, `/tmp/vuln_probe_part2.json`
- Engagement report: `~/.argus/engagements/ENG-mxrku0pu-2h/report.md`
- Audit bundle: `~/.argus/engagements/ENG-mxrku0pu-2h/audit-bundle.json`
- Decrypted findings DB: `~/.argus/engagements/ENG-mxrku0pu-2h/engagement.db.decrypted`
  (34 findings)
- Upstream target source fetched for mechanics: `/tmp/vulnbank_app.py`, `/tmp/vb_auth.py`,
  `/tmp/vb_merchant_payments.py`, `/tmp/vb_transaction_graphql.py`,
  `/tmp/vb_ai_agent_deepseek.py`, `/tmp/vb_openapi.json`
