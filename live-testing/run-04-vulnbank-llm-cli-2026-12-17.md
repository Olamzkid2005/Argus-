# RUN 4 — VulnBank LLM CLI assessment + blocker fixes (2026-12-17)

- Target: `https://www.vulnbank.org`
- Mode: **default LLM CLI** — `argus assess https://www.vulnbank.org --verbose`
  (not `--deterministic`). Planner model: `refuseless/qwen4-35b-abliterated`
  resolved from the OpenCode provider registry (see `argus doctor` → Planner LLM).
- Engagement: `ENG-mxrnkzkb-2i`
- Window: 2026-12-17 15:27–16:58 local (≈91 min)
- Raw log: `/tmp/argus-llm-vulnbank.log`
- Persisted report: `~/.argus/engagements/ENG-mxrnkzkb-2i/report.md`
- Audit bundle: `~/.argus/engagements/ENG-mxrnkzkb-2i/audit-bundle.json`
- Earlier deterministic baseline: `reports/vulnbank-deterministic-run-2026-12-17.md`

> Status honesty: this run reached **PARTIAL** coverage. It is the first LLM-planned
> run against VulnBank after the 2026-12-17 fixes, and it proved auto-generated
> credentials + authenticated scanning work. It did **not** achieve the full
> vulnerability list in one run (0 verified findings, 0 evidence packages).

---

## 1. Run outcome

| Metric | Value |
| --- | --- |
| Initial LLM plan | 9 phases (LLM suggested 5 extra, 9 tools pinned) |
| Final phase count | 26 (replanning kept adding phases) |
| Outcome | **PARTIAL** |
| Degraded steps | 14 |
| Findings reported in memory | 32 (36 observations) |
| Findings persisted (report / DB) | 24 |
| Critical / High in persisted report | 0 / 0 (6 Medium, 18 Info) |
| Verified findings | 0 of 24 |
| Evidence packages / artifacts | 0 / 0 |
| Auth | Auto-provisioned 2 accounts; `AUTH_DETECTED` from web_scanner |

### Phase timeline (compressed)

- `recon` — 21 tools, **549 s**, 23 findings.
- `replan-content_discovery` — 694 s PARTIAL (ffuf 300 s timeout + retry).
- `replan-auth_detection` — **360 s FAILED** (login 60 s timeout, register 120 s timeout — fixed after run).
- `replan-vulnerability_scanning` — 488 s PARTIAL: testssl 80 s, **web_scanner 77 s authenticated**, dalfox 10 s, nikto 29 s, bucket_upload 82 s, sn1per 75 s; nuclei timed out/empty.
- `replan-sqli_detection` — 705 s: sqli_polyglot 284 s, **sqlmap 40 s**, llm_polyglot 280 s → 1 finding.
- `replan-xss_detection` — 291 s (mostly llm_polyglot) → 0 findings.
- `replan-browser_verification` — 229 s: playwright-bola ×2 failed, playwright-privesc ×2 failed, browser_security_operator succeeded, playwright-xss ran → 4 findings.
- `auth_detection` — failed preflight “target unreachable (no HTTP response)” (Cloudflare transient).
- `api_discovery` — 300 s PARTIAL: api-spec timeout replaying 25 ops; arjun/web_scanner/ffuf ran.
- `ssrf_check` — 78 s, 1 finding.
- `command_injection` — skipped (destructive gate).
- `template_scanning` — 346 s FAILED (nuclei + llm_polyglot).
- `session_hijack_attempt` / `jwt_analysis` — 41 s each.
- `vuln_scan` — skipped (destructive gate).
- `api_docs_analysis` — 349 s PARTIAL (api-spec timeout again; nuclei killed; arjun 44 s).
- `graphql_assessment` — 1 finding (tool targeted `/gql`, DNS error).
- `cloud_metadata_probe` — 1 finding; `cloud_enum` 12 s / 1 finding.
- `web_exploitation`, `api_exploitation`, `post_exploitation` — skipped (destructive gate).
- `verification` — 26 s, 4 findings; `reporting` — 0.5 s.

### Persistence anomaly seen

Log reported 32 findings / 26 phases, but the engagement DB ended with **24 findings,
15 phase rows and latest checkpoint at 15:05 UTC (phase 4)**; audit bundle reconciliation
`consistent=false`. Later phases ran and logged but their phase/checkpoint/finding rows
did not land in the engagement DB. A final `store.savePhases(...)` re-save was added
after this run (see Fixes) — a fresh run is required to confirm the truncation is gone.

---

## 2. Target findings proven by direct authenticated `web_scanner`

The LLM assessment's phase-4 `web_scanner` happened during a slow/Cloudflare-degraded
window and only persisted `AUTH_DETECTED`. A direct authenticated re-run with an
engagement scope (same code, same provisioned credentials) produced **32 findings**:

- `BOLA` HIGH ×2 (unauthenticated object read + cross-object)
- `RACE_CONDITION` CRITICAL
- `CARD_DETAILS_EXPOSED` HIGH
- `MASS_ASSIGNMENT_CARD_LIMITS` HIGH
- `EXPOSED_SENSITIVE_FILE` HIGH ×2 (`.env` / debug surface)
- `REFLECTED_ORIGIN_CORS` HIGH, `NULL_ORIGIN_CORS` HIGH
- `EXPOSED_DEBUG_ENDPOINT` HIGH ×2
- `GRAPHQL_INTROSPECTION_ENABLED` HIGH, `GRAPHQL_DEEP_INTROSPECTION` MEDIUM
- `NO_TOKEN_EXPIRATION` HIGH
- `SENSITIVE_FIELD_EXPOSURE` HIGH
- `MERCHANT_KEY_IN_RESPONSE` HIGH ×2
- `NO_TRANSACTION_VERIFICATION` HIGH
- `VERBOSE_API_ERROR` MEDIUM
- `NO_SERVER_SIDE_TOKEN_INVALIDATION` MEDIUM
- security-header findings (`MISSING_CSP`/HSTS/XFO/XCTO/Referrer/Permissions), `WAF_DETECTED`, `PARAMETER_DISCOVERY`, `AUTH_DETECTED`

This proves the fixed scanner now reaches the business/authz classes on VulnBank.
A full list of the pasted rubric items still expects a healthy, longer run (and
verification contracts — see Remaining).

---

## 3. Fixes applied (all files)

### 3.1 Discovery / scanning
- **api-spec discovery** — `argus-workers/tools/api_spec_scan.py`
  - `SPEC_PATHS` now includes `/static/openapi.json`, `/static/swagger.json`,
    `/api/openapi.json`, `/api/swagger.json`, `/docs/openapi.json`,
    `/api-docs/openapi.json`, `/static/openapi.yaml`, etc.
  - Direct test finds the 47,504-byte VulnBank spec and replays 25 operations.
- **web_scanner VulnBank surface** — `argus-workers/tools/web_scanner.py`
  - Upload paths add `/upload_profile_picture`, `/upload_profile_picture_url`.
  - Race payload includes `to_account`/`from_account`/`recipient` aliases.
  - BOPLA paths add virtual-card, bill-history and merchant-payments endpoints.
  - `_own_identity` learns account number from id-addressed user endpoints
    (`/api/v3/user/{id}`, `/api/users/{id}`, …) using the JWT subject.
  - `check_bola` adds an unauthenticated object-read oracle (HIGH BOLA).
- **nuclei** — `tools/definitions/nuclei.yaml`
  - Removed `api_docs_analysis` capability (was a 240–600 s empty run in every
    API-docs phase); removed `nuclei` from that mapping's tools.
- **ffuf** — `tools/definitions/ffuf.yaml`
  - `-t 100`, `-timeout 5`, tool timeout 120 s (was 300 s default 40 threads).

### 3.2 Credentials / authenticated checks
- New `Argus-Tui/packages/opencode/src/argus/engagement/auto-credentials.ts`
  - Run-scoped auto-provisioner: registers + logs in `attacker` and `victim` on
    self-registering targets. In-memory only — never overwrites the operator's
    credentials file. Tries username-only, email-only, then combined payloads;
    409 counts as existing. Handles token in JSON body or Set-Cookie.
- `executor.ts`
  - `buildCredsFile` maps operator role names (`admin`/`editor`) onto verifier
    roles (`attacker`/`victim`) instead of skipping; prefers run-scoped
    `phase.config.credentialRoles`.
  - `buildExtraFromCredentials` passes username/email/password/token/api_key/
    cookie/login_url (and `authToken` → `token`).
  - `missingCredentialRoles` accepts enough available identities when role labels differ.
  - Optional wall-time caps: `ARGUS_MAX_TOOLS_PER_CAPABILITY`,
    `ARGUS_MAX_TOOLS_PER_PHASE` (off by default).
- `workflow-runner.ts`
  - Provisions credentials when none configured, fewer than 2 identities exist, or
    configured default doesn't authenticate; injects `credentialRoles` into all
    phases + replan phases; audit log `CREDENTIALS_PROVISIONED`.
  - Finalization re-saves the full phase list before findings/final checkpoint.
- `credentials.ts`
  - Added in-memory `setData()` (adopt run-scoped provisioned roles without writing disk).

### 3.3 Planner / coverage
- `planner/replan-rules.ts`
  - Added mappings: GraphQL introspection/deep/sqli → `GRAPHQL_ASSESSMENT`;
    JWT no-expiry/excessive lifetime/token in localStorage or URL → `JWT_ANALYSIS`;
    OpenAPI spec exposed → `API_DOCS_ANALYSIS`; mass assignment (including card
    limits), race, negative amount, no transaction limit, replay, predictable
    identifiers/card numbers, sensitive field exposure, card details exposed,
    unrestricted upload, rate limiting; AI surface findings
    (`ai_surface_detected`, `ai_endpoint`, `ai_endpoints`, `ai_surface_mapping`) →
    `AI_VULNERABILITY_TESTING`.
- `workflows/tool-definitions.yaml`
  - Cleared `ai-surface`'s `consumes: [http_endpoints]` — recon has no prior phase
    producing it, so the LLM planner dropped `ai-surface` (and hence AI testing).
- `security_coverage/definitions/taxonomy.yaml` + `capability-mappings.yaml`
  - Upgraded to `supported`: path traversal, BFLA, BOPLA, weak password policy,
    account enumeration, CSRF, logout/timeout, sensitive data exposure,
    business flow abuse, file upload handling — plus reviewed mappings to
    `web_scanner` capabilities/finding types/permissions. Validation passes.

### 3.4 Auth tools (discovered failing in the run)
- `agent/tools/login_tool.py`
  - Fast JSON login path (`/login`, `/api/login`, `/api/auth/login`, `/auth/login`,
    `/signin`) with username/email + password before form discovery.
  - Direct test: **2.3 s** success (was 60 s timeout).
- `agent/tools/register_tool.py`
  - Fast JSON register path (safe non-email username + password), then login
    verification. Direct test: **1.8 s** success (was 120 s timeout).

### 3.5 Shutdown persistence
- `engagement/store.ts`
  - `registerExitHandler()` closes SQLite only on `exit`, not on `SIGINT`/`SIGTERM`.
    The CLI stop flag lets the run reach its phase boundary and persist before exit;
    fixes `Cannot use a closed database` on timeout/cancel.

### 3.6 Tooling / Doctor
- Installed `sqlmap 1.10.12` into `argus-workers/venv` and symlinked
  `~/.local/bin/sqlmap` (on PATH).
- `commands/doctor.ts`
  - `findOnPath` mirrors the worker's augmented PATH: `ARGUS_EXTRA_PATH`,
    `~/.local/bin`, `~/go/bin`, project venvs, interpreter bin, Homebrew/usr bins.
  - `sqlmap` added to core tools.
  - Doctor now reports: `[Toolchain] 41 tools on PATH; core: nuclei, nmap, gitleaks, semgrep, trivy, sqlmap` and Planner LLM `refuseless/qwen4-35b-abliterated`.
- Worker startup guard: `All 6 critical tool(s) are available`.

### 3.7 Auto-compaction ceiling
- `Argus-Tui/packages/opencode/src/session/overflow.ts`
  - Added `COMPACTION_MAX_THRESHOLD = 500_000`.
  - `isOverflow` now always compacts by 500k tokens:
    - unknown model context (`limit.context === 0`, e.g. custom OpenAI-compatible
      models in `opencode.json` with no `limit`) previously **never** auto-compacted
      (`context === 0` early return); now threshold = 500k;
    - context > 500k → still compacts at 500k;
    - smaller context → keeps the model's own safe limit.
  - Tests added in `test/session/compaction.test.ts`; isOverflow suite: **13 pass**.

---

## 4. Tests run after fixes

- Python: `test_api_spec_scan.py`, `test_security_coverage_mappings.py`,
  `test_security_coverage_taxonomy.py` → **62 passed**.
- Python: `test_web_scanner.py` → **48 passed**.
- TS: `doctor.test.ts` + `credentials.test.ts` → **38 passed**.
- TS: `compaction.test.ts -t isOverflow` → **13 passed**.

---

## 5. Remaining gaps / next actions

- **Checkpoint truncation** root cause: fresh LLM run needed to confirm final phase
  re-save eliminates the 26-phase / 15-row mismatch; audit said `consistent=false`.
- **Destructive phases skipped** without `--autonomous` (`vuln_scan`,
  `web_exploitation`, `api_exploitation`, `command_injection`, `post_exploitation`).
- **Verification contracts** still missing for BOPLA/mass assignment, business logic
  (negative/race/replay), rate limiting, GraphQL, prompt injection, cards/bills/
  merchant. Findings can be detected but stay `unverified`/`UNSUPPORTED`.
- **Worker Python LLM 403**: TS planner works, worker's phase analysis/replan calls
  to `api.refuseless.com` intermittently return 403 (three different Refuseless keys
  exist across `.env`, `auth.json`, `opencode.json`: 52 / 52 / 24 chars).
- **Playwright** `playwright-bola`/`privesc` need a valid resource pattern (default
  `/api/users/{username}/details` 404s on VulnBank); `resource_pattern` not auto-derived.
- **AI testing** phase: ai-surface gating + replan trigger fixed, but VulnBank's
  DeepSeek returns **402 (Insufficient Balance)** so the AI endpoint currently answers
  via mock fallback; AI endpoints rate-limit 5/3h unauth (trusts `X-Forwarded-For`).
- **Cloudflare wall-time**: api-spec replay >300 s, sqli_polyglot/llm_polyglot ~280 s,
  nuclei empty after minutes, ffuf 165–300 s; caps/ffuf tuning added, but the planner
  still fans out ~20 recon tools and lingers on verbose phases.
- **Node/TUI shut-down**: `AUTH_CHECKPOINT_KEY` unset warning remains (auth checkpoints
  stored unencrypted fallback); scope validator logs `NO SCOPE CONFIGURED
  (ARGUS_ALLOW_UNSCOPED=1)` in local mode.

---

## 6. Artifacts

- `/tmp/argus-llm-vulnbank.log` — full 26-phase LLM log
- `~/.argus/engagements/ENG-mxrnkzkb-2i/report.md`
- `~/.argus/engagements/ENG-mxrnkzkb-2i/audit-bundle.json`
- `~/.argus/engagements/ENG-mxrnkzkb-2i/engagement.db.decrypted` (24 findings, 15 phases)
- `reports/vulnbank-deterministic-run-2026-12-17.md` — earlier deterministic baseline
- `reports/vulnbank-llm-run-and-fixes-2026-12-17.md` — working notes version of this record
