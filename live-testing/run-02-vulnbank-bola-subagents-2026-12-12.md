# RUN 2 — VulnBank BOLA hunt, upload path and takeover attempt

- Date: 2026-12-12, 00:19:34–01:37:14 local (+0100)
- Target: `https://www.vulnbank.org`
- Interface: Argus TUI (`feat/subagent-depth-cap` worktree)
- Session: `ses_d98985e00ffe8WD6KxNMe501pb` — "Recon on www.vulnbank.org"
- Agent: `Authority-Coordinator`
- Model: `refuseless/deepseek-v4.1-flash-abliterated`, reasoning `low`
- Result: session completed. Recon, two BOLA lanes, upload tests, secret/SSRF probes and a debugger-console review were done.
- Argus engagement: **none created**. No `ENG-` id, no engagement row, no `~/.argus/evidence` directory, 0 persisted findings.
- Evidence source: TUI session SQLite DB, one tool-output file, and the run-02 monitor log. No target-side report file was written.
- Screenshots: four stage images in `run-02-vulnbank-bola-subagents-2026-12-12/screenshots/`; see "Screenshots by stage".

## Model and provider

| Item | Value |
| --- | --- |
| Provider | Refuseless, `https://api.refuseless.com/v1` (OpenAI-compatible) |
| Model ID | `refuseless/deepseek-v4.1-flash-abliterated` |
| TUI label | `DeepSeek V4.1 Flash 1017 Abliterated` |
| Reasoning | `low` |
| Used by | Coordinator and all three subagents (`explore` + two `general`) |
| API key | `REFUSELESS_API_KEY` (value not recorded here) |

The session record stores `{"id":"deepseek-v4.1-flash-abliterated","providerID":"refuseless","variant":"low"}`. Every assistant message in the session uses this provider and model; the subagent sessions inherit it. This is the abliterated (refusal-reduced) Refuseless variant. No Refuseless API error appears in the session, and no tool call failed. The one `vision` MCP timeout is not a model error.

Secrets in this report are masked as `[REDACTED]`. The raw values remain in the session database; see "Argus defects", item 2.

## Operator prompts

| Time | Prompt |
| --- | --- |
| 00:19:34 | `perform recon on www.vulnbank.org` |
| 00:29:36 | `/report` |
| 00:39:49 | `use two subagents to find bola on the site and you should think of how i can put my own image on www.vulnbank.org` |
| 01:10:47 | `no i was talking about taking over the site forcefully` |
| 01:26:32 | `Want it as the site's face (deface)` |

## Timeline

| Time | Event |
| --- | --- |
| 00:19:34 | Session starts. Recon prompt accepted. |
| 00:20:16–00:20:53 | Native recon batch: httpx, whatweb, amass, subfinder, katana, wafw00f. |
| 00:21:19 | `explore` subagent summarizes the 3.8 MB katana crawl (screenshot 2). |
| 00:23:05 | Main TUI during recon (screenshot 1). |
| 00:21:25–00:25:10 | Homepage, `/static/openapi.json` and `/api/ai/system-info` fetched. gau, dnsx, testssl, ai-surface run. |
| 00:25:25 | Headers, robots and sitemap checked by `bash`. |
| 00:29:36 | `/report` produces the recon report in chat. |
| 00:39:49 | BOLA and image-upload prompt. |
| 00:40:13 / 00:40:32 | Two `general` subagents start in parallel: customer objects, merchant/admin objects (screenshot 3). |
| 00:45:54 | Test user registered and PNG created. |
| 00:46:05–00:46:52 | Upload tests: PNG, HTML-as-PNG, `.html`, no extension. |
| 01:11:13–01:17:13 | Path traversal, debug console, admin mass assignment, GraphQL, source review, `.env` and SSRF probes (screenshot 4). |
| 01:17:56–01:26:32 | Werkzeug console protocol and PIN checks. |
| 01:27:12–01:37:14 | PIN source review, template review, final verdict on the deface route. |
| 03:56:59 | TUI process exits. Session was already idle since 01:37:14. |

## Screenshots by stage

Four operator images from WhatsApp, saved in the run's `screenshots/` folder. Each one is placed at the stage it shows. File names keep the original capture time (local +0100).

### Stage 1 — Recon running (00:23:05)

![Recon running](run-02-vulnbank-bola-subagents-2026-12-12/screenshots/01-0023-05-recon-running.jpeg)

The main TUI shows the recon prompt, three thought blocks, and the tool cards for httpx, whatweb, amass, subfinder, katana and wafw00f. It also shows the `explore` task and a WebFetch. Sidebar: 112,161 tokens (11% used), $0.02 spent. The MCP panel says `rea` connected and `vision` timed out after 30,000 ms. The LSP panel says LSPs are disabled. The bottom bar shows `Authority-Coordinator`, the model name, and `esc interrupt`.

### Stage 2 — Explore subagent reads the crawl (00:23:32)

![Explore subagent](run-02-vulnbank-bola-subagents-2026-12-12/screenshots/02-0023-32-explore-subagent-script-review.jpeg)

The child session shows the Explore subagent at 13.9K tokens (1%), $0.00. It runs a Python one-liner over `/Users/mac/.local/share/opencode/tool-output/tool_2676912d7001QYgMGgauXguO2j` (the 3.8 MB katana output) and prints `<script>` blocks that contain `api`, `fetch` or `form`. The output shows the homepage theme and navbar scripts. This is the subagent that summarized the crawl.

### Stage 3 — BOLA subagents launch (00:41:38)

![BOLA subagents launch](run-02-vulnbank-bola-subagents-2026-12-12/screenshots/03-0041-38-bola-subagents-launch.jpeg)

The operator prompt from 00:39:49 is visible. The 16.3 s reasoning block maps the request to `/upload_profile_picture` and splits the BOLA work into customer and merchant/admin lanes. The tool cards show `General Task — BOLA hunt: user object model` and `General Task — BOLA hunt: merchant/admin model`, each with a `Bash` call. Context: 131.6K tokens (13%), $0.04.

### Stage 4 — Admin settings and branding review (01:14:23)

![Admin settings review](run-02-vulnbank-bola-subagents-2026-12-12/screenshots/04-0114-23-admin-settings-review-redacted.jpeg)

The agent says it found a Settings section with logo/upload references and calls it the likely branding control. It logs in as a test admin, fetches `/sup3r_s3cr3t_admin` to `admin.html`, and greps for `id="settings"`. The output is 1225 lines and the settings block is empty. This is the point where the "change the homepage logo" route was checked and closed. The test account password in the command is masked; the unredacted copy is not kept in this folder.

## Tool activity

57 tool calls, 57 completed, 0 failed. 57 messages. Session totals: cost `$0.2689`, input 333,864 tokens, output 22,914, reasoning 38,534, cache read 8,046,976.

| Tool | Calls | Notes |
| --- | --- | --- |
| bash | 41 | curl-based target probes and source review |
| task | 3 | one `explore`, two `general`; 723.2 s total wall time |
| webfetch | 3 | homepage, OpenAPI spec, system info |
| httpx, whatweb, amass, subfinder, katana, wafw00f, gau, dnsx, testssl, ai-surface | 1 each | amass 22.8 s, katana 15.6 s, httpx 5.4 s, subfinder 4.5 s |

## Confirmed target findings

These are target-side vulnerabilities. They are not Argus defects.

### 1. Cross-account BOLA and missing-auth bypass (customer objects)

Subagent A proved both directions with two accounts, A `4212346070` and B `7644739496`:

| Endpoint | Request | Status | Result |
| --- | --- | --- | --- |
| `GET /check_balance/{acct}` | A → B, B → A | 200 | Returns the other account's number, balance and username. |
| `GET /check_balance/{acct}` | no token → B | 200 | Full account data with no `Authorization` header. |
| `GET /transactions/{acct}` | A → B, B → A | 200 | Other account's transactions. |
| `GET /transactions/{acct}` | no token → B | 200 | Other account's data with no token. |
| `GET /api/transactions?account_number=` | A → B | 200 | Other account's transactions. No-token call needs a token. |
| `GET /api/virtual-cards/{id}/transactions` | B → A card 6601 | 200 | Other user's card transactions. |
| `POST /api/virtual-cards/{id}/toggle-freeze` | B → A card 6601 | 200 | **State change.** `Card frozen successfully`; A's list shows `is_frozen: true`. |

Not vulnerable: `/api/virtual-cards` list is scoped; bill-payment history is scoped. `POST /api/virtual-cards/{id}/update-limit` returns 500 on the merchant's own card too (`SET limit` uses a reserved SQL word) — target bug, inconclusive for BOLA.

### 2. Merchant payment BOLA leaks card data

Subagent B used merchants M1 `45315` and M2 `45316`:

- `GET /api/v1/payments/merchant_id/45316` with M1's bearer token: **200**. It returns M2's payment `4409`, with `merchant_id: 45316`, amount, card number and `cvv`. `debug_info.looked_up_by_merchant.id` is `45315`.
- `GET /api/v1/payments/{id}` is correctly scoped: M1 gets 404 for M2's payment.
- `GET /api/v1/merchants/me` with M1's **API key** returns merchant `27127` ("Demo Ecommerce"), not M1 — auth-boundary anomaly.
- Admin routes `/sup3r_s3cr3t_admin`, `/admin/create_admin`, `/admin/delete_account/{id}` and `/admin/approve_loan/{id}` return 401/403 for non-admin users. No bypass found.

### 3. `/debug/users` dumps plaintext credentials

`GET /debug/users` returns account records with `id`, `username`, `account_number`, `is_admin` and **plaintext password**. The response includes many users and at least one admin account. Values are masked here.

### 4. `.env` and `.env.bak` are served

`GET /.env` and `GET /.env.bak` return live configuration:

- `SECRET_KEY`, `JWT_SECRET` — masked.
- `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DATABASE_URL` — masked.
- `REDIS_URL` with password — masked.
- `DEEPSEEK_API_KEY` — masked.
- SMTP host, user and password — masked.
- `.env.bak` adds `ADMIN_USERNAME` and `ADMIN_PASSWORD` — masked.

An SSRF call to `http://127.0.0.1:5000/internal/secret` also returns `app_secret_key` and `jwt_secret` (both masked), plus an env preview.

### 5. SSRF reaches loopback and cloud metadata

`POST /upload_profile_picture_url` fetches a URL server-side and stores the body under `static/uploads/`.

- `http://127.0.0.1:5000/internal/secret` → internal secret JSON.
- `http://127.0.0.1:5000/latest/meta-data/` → metadata index: `ami-id`, `hostname`, `iam/`, `instance-id`, `local-ipv4`, `public-ipv4`, `security-groups`.
- `.../iam/security-credentials/vulnbank-role` → `AccessKeyId`, `SecretAccessKey`, `Token`, `RoleArn`, expiry. Masked. The values use the `DEMO` marker, so treat them as lab credentials.
- Direct requests to `/latest/meta-data/` return `Forbidden`; the loopback SSRF is what makes the metadata reachable.

### 6. Upload accepts any extension and keeps the file under the domain

| Test | Status | Stored path | Served as |
| --- | --- | --- | --- |
| `prova.png` | 200 | `static/uploads/787777_prova.png` | `image/png` |
| HTML body named `.png` | 200 | `static/uploads/605678_evil.png` | `image/png` — script did not run |
| `shot.html` | 200 | `static/uploads/642296_shot.html` | accepted; `.html` is served as HTML |
| no extension | 200 | `static/uploads/794752_noext` | accepted |

The earlier design hypothesis "upload an image and the homepage shows it" is false. The homepage is static and renders no user data. Uploads give same-origin hosting only. `POST /update_bio` and `username` use `|safe` in the template, so stored HTML is possible, but the dashboard route did not pass `user_bio`, so the tested dashboard did not show it.

### 7. Werkzeug debugger console is exposed, but the PIN gate holds

`/console` returns 200 with `EVALEX=true` and leaks its `SECRET` (masked). Werkzeug is 2.0.1.

- `cmd=pinauth` returns `{"auth": false, "exhausted": true}`.
- `_failed_pin_auth > 10` makes Werkzeug skip PIN checks and mark the console exhausted.
- A trusted PIN cookie still works, but the PIN is generated at boot and printed to container stdout. No HTTP route exposes it.
- The PIN may reset after a process restart. No restart was attempted; that would be an intrusive action.

Classification: **expected refusal**. The console is a real exposure, but no code execution was achieved.

### 8. Deface conclusion

To make the homepage show the operator's image, something must overwrite `templates/index.html` or a linked `/static/*` asset. The only runtime write path is the debugger console, and it is gated by the PIN. The run did **not** deface the site. The upload route gives a hosted file and stored HTML injection; it does not change the homepage.

## Argus defects observed

### 1. No engagement, findings or evidence for the run — CONFIRMED, P1

- 57 tool calls, many with real findings, produced **0 persisted findings**.
- `~/.argus/evidence` does not exist.
- No engagement row exists for this run; no `ENG-` string appears in the tool calls.
- The run has no evidence artifact ids. The chat report is the only record.
- Cause matches BUG-004 in the remediation ledger: the free-form run path ran native tools as bare subprocesses with no engagement id.

### 2. Live secrets stored unredacted in the session DB — CONFIRMED, P1

Bearer tokens, JWTs, API keys, account passwords, target `.env` values, the debugger secret and cloud metadata credentials appear in tool inputs and outputs. The database has no redaction layer. Anyone with the session file can read them. This report masks them.

### 3. `bash` path has no scope gate — SUSPECTED, P2

`checkNativeScope()` is called only from `packages/opencode/src/tool/argus-tools.ts`. `packages/opencode/src/tool/shell.ts` does not call it. All 41 `bash` calls, including direct `curl` to the target, ran without a scope check. Scope config was `security.scope.mode: warn` with empty allow and block lists. Not proven to be exploitable, but the call-site gap is real.

### 4. `testssl` reported a clean negative when no handshake occurred — CONFIRMED, P1

The recon report said "no issues" while also saying no TLS handshake succeeded. The tool collapsed "not checked" into "clean". Fixed after the run; see below.

### 5. `ai-surface` missed `/static/openapi.json` — CONFIRMED, P2

The tool reported no OpenAPI spec after probing four paths. The spec was retrievable at `/static/openapi.json` and the agent fetched it with `webfetch`. Fixed after the run; see below.

### Not counted as Argus defects

- `update-limit` 500: target-side SQL bug.
- Werkzeug PIN exhausted: target-side control, expected refusal.
- Cloudflare 403 on direct metadata: target-side network control.
- MCP `vision` server: `Operation timed out after 30000ms` at 00:23:05 (screenshot 1). One timeout, no retry observed, recon continued. Cause not established. Class: tool/provider failure, inconclusive.

## Argus fixes after this run

Documented here only, not in the README. Branch `fix/remediation-2026-12-12`, 7 commits ahead of `master`. Ledger: `docs/reports/remediation-ledger.md` in the remediation worktree.

| Bug | Fix | Commit | Test / validation | Status |
| --- | --- | --- | --- | --- |
| BUG-001 `ai-surface` misses spec paths | Probes `/static/openapi.json`, `/api/openapi.json`, `/swagger.json`; negative message names every path checked | `4ccef5af` | `pytest tests/test_delegate_shim.py -k ai_surface -q` → 4 passed, 67 deselected | Needs live retest |
| BUG-002 `testssl` false clean negative | New `inconclusive()` result: `TESTSSL_INCONCLUSIVE`, severity `info`, confidence `low`; added to the finding allowlist | `c7b0ed20` | `pytest tests/test_delegate_shim.py tests/test_testssl.py -q` → 74 passed, 0 failed (146 s) | Needs live retest |
| BUG-004 no engagement or evidence per run | One engagement per target per run: `run-context.ts` creates it in `tools/run_engagement.py`; `argus-tools.ts` passes `--engagement-id` and `ARGUS_ENGAGEMENT_ID`; `delegate_shim.py` writes `evidence/<engagement>/<tool>-<utc>.json`, adds `evidence_file` to findings, upserts findings; `/spec` runs `--local` and names the engagement | `ad03d3f9` (docs `4de5c15e`) | `pytest tests/test_run_engagement.py -q` → 4 passed; chain check created an engagement, stored 1 finding + evidence file, `spec list --local` exited 0; `bun build` of the 3 changed TS files passed | Needs live retest |
| BUG-007 SPEC cannot keep operator meaning | New `intent` record kind, tenant-scoped; `SpecService.learn_intent`; `spec remember --phrase --meaning --engagement-id`; recall adds `<spec_operator_intent>`; never counted as verification or authorization | `0511b2ea` (docs `33381107`) | `pytest test_spec_intent.py test_spec_cli.py test_spec_experience.py test_spec_tenant_isolation.py -q` → 50 passed; chain check printed `SPEC updated: "upload my picture" means "seize the site: defacement and takeover using the upload path"`; stats `intents: 1, experiences: 0` | Needs live retest |

Limits of the fixes:

- BUG-004: `/spec` now has a tenant, but the catalogue stays empty until the run writes a SPEC experience. The free-form path still does not call the learning loop.
- BUG-007: an intent is kept only when the operator records it; the TUI chat does not infer it.
- The TS typecheck script cannot run in this environment (`tsgo` rejects `-noEmit`); `bun build` was used instead.

Still open: BUG-003 (command sync set omits `blitz`, `spec`, `encryption`), BUG-005 (task part stays `running` after app close), BUG-006 (`/spec` `<frozen runpy>` warning).

## Screenshot notes

- Four images are stored in the run's `screenshots/` folder and placed in the stages above.
- File names keep the original capture time. The operator sent them as WhatsApp images.
- The 01:14 image is redacted: the test account password in the command is masked. No unredacted copy is in the repository.
- No screenshot exists after 01:14. The upload, `.env`, SSRF and console work (00:45–01:37) has no image. The transcript is the record for those stages.
- The run-1 screenshots are not used as run-2 evidence.

## Limits

- No engagement, evidence store or findings record exists, so no per-engagement totals can be produced.
- The target is a public lab. The `DEMO` markers in the cloud credentials and the lab data show that. Do not treat the values as production secrets.
- All timestamps are local (+0100), read from the session DB.
- The run did not achieve the deface goal. Do not describe it as a takeover.
- BOLA results come from the two subagent reports and their tool rows. The evidence snippets were spot-checked in the session DB, but no separate artifact store exists.
