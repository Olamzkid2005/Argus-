# VulnBank — LLM CLI run and blocker fixes (2026-12-17)

- Target: `https://www.vulnbank.org`
- Mode: default LLM CLI (`argus assess https://www.vulnbank.org --verbose`; planner = `refuseless/qwen4-35b-abliterated` from the OpenCode provider registry)
- Engagement: `ENG-mxrnkzkb-2i`
- Raw log: `/tmp/argus-llm-vulnbank.log`
- Report: `~/.argus/engagements/ENG-mxrnkzkb-2i/report.md`
- Audit bundle: `~/.argus/engagements/ENG-mxrnkzkb-2i/audit-bundle.json`
- Started 15:27, finished 16:58 (≈91 min)

## Outcome

- Planner: LLM planning worked (initial 9 phases; "LLM suggested 5 additional phase(s)"; "LLM named 9 tool(s); 9 eligible and pinned").
- Replanning grew the run to **26 phases** (LLM replan kept suggesting `VULN_SCAN`; rule replan added business/AI-related phases).
- Final: **outcome PARTIAL**, 14 degraded steps, 32 findings reported in memory, **24 persisted** by the report/DB, **0 verified**, 0 evidence packages.
- Persisted findings were mostly recon/headers/ports: 0 critical, 0 high, 6 medium, 18 info in the report.
- Discrepancy: audit bundle checkpoint is at phase 4 (15:05) with 15 phases; final log ran to 26 phases/32 findings — later findings were not reconciled into the DB (bundle `consistent=false`, reported 36 observations vs persisted 24).

### Phases and key degradations (LLM run)

- Phase 1 `recon`: **549 s** (21 tools). 23 findings. `httpx`/wafw00f clean negatives; github-endpoints live.
- Phase 2 `replan-content_discovery`: **694 s** partial (ffuf hit 300 s then retried, 1 error).
- Phase 3 `replan-auth_detection`: **360 s FAILED** — `login` timed out at 60 s and `register` at 120 s.
- Phase 4 `replan-vulnerability_scanning`: **488 s** partial (nuclei killed/retried, testssl 80 s, **web_scanner 77 s → AUTH_DETECTED**, dalfox 10 s, nikto 29 s, bucket_upload 82 s, sn1per 75 s). 4 new findings.
- Phase 5 `replan-sqli_detection`: **705 s** (sqli_polyglot 284 s, **sqlmap 40 s worked**, llm_polyglot 280 s) → 1 finding.
- Phase 6 `replan-xss_detection`: **291 s** (mostly llm_polyglot) → 0 findings.
- Phase 7 `replan-browser_verification`: **229 s** — playwright-bola ×2 failed, playwright-privesc ×2 failed, browser_security_operator succeeded (header findings), playwright-xss run; 3 errors, 4 findings.
- Phase 8 `auth_detection`: **failed preflight** "target unreachable (no HTTP response)" (Cloudflare transient).
- Phase 9 `api_discovery`: **300 s** partial — arjun/web_scanner/ffuf ran; **api-spec timed out at 300 s** replaying 25 operations.
- Phase 10 `ssrf_check`: 78 s, 1 finding.
- Phase 11 `command_injection`: skipped (destructive gate auto-skipped).
- Phase 12 `template_scanning`: **346 s FAILED** (nuclei + llm_polyglot killed/timeout).
- Phase 13 `session_hijack_attempt`: 41 s; Phase 14 `jwt_analysis`: 41 s.
- Phase 15 `vuln_scan`: skipped (destructive gate).
- Phase 16 `api_docs_analysis`: **349 s** partial — api-spec timed out again, nuclei killed, arjun 44 s.
- Phase 18 `graphql_assessment`: 1 finding (the `graphql` tool failed to resolve `/gql` host: "nodename nor servname provided").
- Phase 19-24: cloud_metadata_probe 1 finding; web_exploitation/api_exploitation/post_exploitation skipped (destructive gate); cloud_enum 12 s 1 finding; verification 26 s 4 findings; reporting 0.5 s.

## Fixes applied (files)

1. **OpenAPI discovery** — `argus-workers/tools/api_spec_scan.py`
   - `SPEC_PATHS` now includes `/static/openapi.json`, `/static/swagger.json`, `/api/openapi.json`, `/api/swagger.json`, `/docs/openapi.json`, `/api-docs/openapi.json`, `/static/openapi.yaml`, etc.
   - Direct test: `api_spec_scan.py --mode spec --target https://www.vulnbank.org` now finds the 47 KB spec and replays 25 operations.
   - Tests: `tests/test_api_spec_scan.py` (62 tests incl coverage) pass.

2. **Graceful shutdown persistence** — `Argus-Tui/.../engagement/store.ts`
   - `registerExitHandler()` no longer closes SQLite on `SIGINT`/`SIGTERM` (only on `exit`); the CLI stop path sets a flag and finishes persistence before exit, so a SIGTERM no longer causes "Cannot use a closed database".

3. **web_scanner VulnBank surface + BOLA/BOPLA** — `argus-workers/tools/web_scanner.py`
   - Added `/upload_profile_picture`, `/upload_profile_picture_url` upload paths.
   - Race payload now sends `to_account`/`from_account`/`recipient` aliases (VulnBank `/transfer` expects `to_account`).
   - BOPLA paths include `/api/virtual-cards`, `/api/v1/virtual-cards`, `/api/bill-payments/history`, `/api/v1/payments`.
   - `_own_identity` now learns account number via id-addressed user endpoint (`/api/v3/user/{id}`, `/api/users/{id}`, etc.) from the JWT subject.
   - `check_bola` adds an **unauthenticated object read** check (own object readable with no Authorization header → HIGH BOLA).
   - Direct authenticated run with engagement scope produced **32 findings**, including:
     `CARD_DETAILS_EXPOSED` (HIGH), `MASS_ASSIGNMENT_CARD_LIMITS` (HIGH), `EXPOSED_SENSITIVE_FILE` (HIGH ×2),
     `REFLECTED_ORIGIN_CORS`/`NULL_ORIGIN_CORS` (HIGH), `EXPOSED_DEBUG_ENDPOINT` (HIGH ×2),
     `GRAPHQL_INTROSPECTION_ENABLED` (HIGH), `GRAPHQL_DEEP_INTROSPECTION` (MEDIUM),
     `NO_TOKEN_EXPIRATION` (HIGH), `RACE_CONDITION` (CRITICAL), `SENSITIVE_FIELD_EXPOSURE` (HIGH),
     `MERCHANT_KEY_IN_RESPONSE` (HIGH ×2), `BOLA` (HIGH ×2), `NO_TRANSACTION_VERIFICATION` (HIGH),
     `VERBOSE_API_ERROR` (MEDIUM), `NO_SERVER_SIDE_TOKEN_INVALIDATION` (MEDIUM), header findings, etc.

4. **Credential wiring + auto-provisioning** — `executor.ts`, `workflow-runner.ts`, `credentials.ts`, new `engagement/auto-credentials.ts`
   - New run-scoped provisioner registers/logs in attacker+victim on self-registering targets (in-memory, does not overwrite `~/.argus/credentials.json`). It tries username-only, email-only, then combined payloads, and handles `409` as existing.
   - `WorkflowRunner` runs it when no credentials are configured, fewer than 2 identities exist, or the configured default does not authenticate. This run logged **`✓ Auto-provisioned 2 test account(s) for authenticated checks`**; report records `Auth identities: credential:attacker, credential:victim`.
   - `buildCredsFile` maps operator role names (`admin`/`editor`) onto verifier roles (`attacker`/`victim`) instead of skipping; `missingCredentialRoles` honours enough identities; `buildExtraFromCredentials` passes username/email/password/token/api_key/cookie/login_url; `phase.config.credentialRoles` carries full role map into executor.
   - `CredentialStore.setData()` added (in-memory adopt without disk write).

5. **Replan triggers for newly detected VulnBank classes** — `planner/replan-rules.ts`
   - Added mappings: GraphQL introspection/deep/sqli → `GRAPHQL_ASSESSMENT`; JWT no-expiry/excessive lifetime/token-in-localStorage/token-in-URL → `JWT_ANALYSIS`; OpenAPI spec exposed → `API_DOCS_ANALYSIS`; mass-assignment card limits, race condition, negative amount, no transaction limit, replay, predictable identifiers/card number, sensitive field exposure, card details exposed, unrestricted upload, rate limiting.

6. **Taxonomy coverage** — `security_coverage/definitions/taxonomy.yaml` + `capability-mappings.yaml`
   - Upgraded to `supported`: `WEB.INJECTION.PATH_TRAVERSAL`, `API.AUTHZ.BROKEN_FUNCTION_LEVEL_AUTHORIZATION`, `API.AUTHZ.OBJECT_PROPERTY_LEVEL_AUTHORIZATION`, `AUTHN.CREDENTIALS.WEAK_PASSWORD_POLICY`, `AUTHN.CREDENTIALS.ACCOUNT_ENUMERATION`, `SESS.LIFECYCLE.CSRF`, `SESS.LIFECYCLE.LOGOUT_AND_TIMEOUT`, `DATA.PROTECTION.SENSITIVE_DATA_EXPOSURE`, `BIZ.LOGIC.BUSINESS_FLOW_ABUSE`, `BIZ.LOGIC.FILE_UPLOAD_HANDLING`.
   - Added reviewed mappings to `web_scanner` capabilities, finding types and permissions. `load_taxonomy` + `load_mappings` validate.

7. **Nuclei capability cleanup** — `tools/definitions/nuclei.yaml`
   - Removed `api_docs_analysis` (nuclei was running 240-600 s empty in API-docs phases); removed `nuclei` from the api-docs mapping tools.

8. **sqlmap installed + Doctor wired** — venv install, `commands/doctor.ts`
   - `sqlmap` 1.10.12 installed into `argus-workers/venv/bin` and symlinked into `~/.local/bin` (on PATH).
   - `findOnPath` now mirrors the worker's augmented PATH (`ARGUS_EXTRA_PATH`, `~/.local/bin`, `~/go/bin`, project venv bin, interpreter bin, Homebrew/usr bins).
   - `sqlmap` added to Doctor's core tool set.
   - `argus doctor` now reports: `[Toolchain] 41 tools on PATH; core: nuclei, nmap, gitleaks, semgrep, trivy, sqlmap; +35 additional`; worker startup guard: "All 6 critical tool(s) are available".

9. **Login / register fast JSON path** — `agent/tools/login_tool.py`, `agent/tools/register_tool.py`
   - Login tries JSON `POST /login` (and `/api/login`, `/api/auth/login`, `/auth/login`, `/signin`) with username/email + password before the slow form-discovery crawl. Test: **2.3 s** success (was 60 s timeout).
   - Register tries JSON `POST /register` with a safe non-email username + password, then verifies login. Test: **1.8 s** success (was 120 s timeout).
   - This fixes the `replan-auth_detection` phase failure in the next run.

10. **Wall-time guards**
    - `ARGUS_MAX_TOOLS_PER_CAPABILITY` and `ARGUS_MAX_TOOLS_PER_PHASE` caps added in executor (off by default; opt-in).
    - `ffuf` YAML: `-t 100`, `-timeout 5`, tool timeout 120 s (was 300 s with default 40 threads).
    - Direct run observations: recon 9 min, ffuf 165-300 s, nuclei 240-600 s, api-spec 245-300 s replay, sqli_polyglot 284 s, llm_polyglot 280+ s each time. These remain the dominant wall-time costs.

## Remaining gaps/observations from the run

- **Checkpoint/persistence truncation**: report and DB hold 24 persisted findings / checkpoint at phase 4, while the run reported 32 findings/36 observations across 26 phases; `consistent=false`. Later-phase findings were not written to the engagement DB. Needs investigation in checkpoint write path (likely checkpoint only written at certain boundaries or final save missed).
- **Destructive phases skipped in non-autonomous run**: `vuln_scan`, `web_exploitation`, `api_exploitation`, `command_injection`, `post_exploitation` were "TUI — destructive gate auto-skipped". Running with `--autonomous` (scope allowlist + auto-approve) is required to exercise them.
- **Cloudflare fragility**: 520/521 on SQLi payloads; one `auth_detection` preflight "target unreachable"; `graphql` tool's `--mode graphql` probe failed with `nodename nor servname provided` on `/gql`.
- **Some tools slow/over-budget on Cloudflare**: `api-spec` spec replay (25 ops × burst 12) exceeds 300 s; `sqli_polyglot`/`llm_polyglot` ~280-300 s; `nuclei` returns empty after minutes; `ffuf` wordlist scan 165-300 s.
- **Playwright verifiers**: `playwright-bola`/`playwright-privesc` failed twice each (0 findings) — traceback not captured in stderr excerpt; `browser_security_operator` succeeded; `playwright-xss` ran. Needs per-tool run with credentials/resource pattern to confirm (`resource_pattern` is not auto-derived; VulnBank uses `/check_balance/{account}` and `/transactions/{account}`).
- **AI testing not planned/executed** in the LLM run: no `ai_testing` phase appeared (deterministic plan includes it). `ai-surface` did not show in the LLM recon tool list. Target DeepSeek also returns 402 → mock fallback, and AI endpoints are rate-limited 5/3h unauth.
- **Worker LLM 403**: Python worker's planner/analysis LLM calls to `api.refuseless.com` returned 403 several times while the TS planner worked; replanning fell back to deterministic/rule based. Worker handoff URL/key resolution needs checking (auth.json, opencode.json, and .env hold three different refuseless keys: 52, 52, 24 chars).
- **No verification contracts** for the new classes still: BOPLA/mass assignment, business logic (negative/race/replay), rate limiting, GraphQL, prompt injection, cards/bills/merchant. They can now be detected but remain `unverified`/`UNSUPPORTED` in the proof ledger (nocontract).
- **`auth_detection` phase preflight** failed once due to target unreachable; with fast login/register paths this should be seconds when reachable.

## Follow-up fixes (continued)

11. **AI surface was excluded by a self-consuming dependency** — `tool-definitions.yaml`
    - `ai-surface` declared `consumes: [http_endpoints]`; recon had no prior phase producing it, so the LLM planner dropped the tool. Cleared `consumes` (it only needs the target URL). `ai_surface_detected`/`ai_endpoint`/`ai_surface_mapping` now map in `replan-rules.ts` to `AI_VULNERABILITY_TESTING`, so finding the `/api/ai/*` surface queues `ai_vuln_scanner`.
12. **Final phase-state reconciliation** — `workflow-runner.ts`
    - Finalization now re-saves the full phase list (`store.savePhases`) before findings/checkpoint, so a 26-phase run cannot end with only the first 15 phase rows / checkpoint-at-phase-4 state.
13. **Playwright BOLA direct check** — with generated attacker/victim credentials and a `/transactions/{username}` resource pattern, `playwright_bola.py` returns cleanly (no crash); the earlier assessment failures with default `/api/users/{username}/details` are target-404 driven, not a crash. Resource pattern is still operator-supplied (not auto-derived).
14. **Credential test cleanup** — temporary creds JSON removed after validation.
15. **Tests re-run**: TS `doctor.test.ts` + `credentials.test.ts` → 38 pass; Python `test_api_spec_scan.py`, `test_security_coverage_mappings.py`, `test_security_coverage_taxonomy.py` → 62 pass; `test_web_scanner.py` → 48 pass; `test_security_coverage_*` mappings validate.
