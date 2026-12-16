# VulnBank — Privilege-Escalation Attack Chain Plan (offline)

| Field | Value |
| --- | --- |
| Target | `https://www.vulnbank.org` (scope: `vulnbank.org`, `www.vulnbank.org`) |
| Engagement | `988b5db4-e1e4-42d5-9414-6d7fdc90aa57` (assessment-orchestrator) |
| Created | 2026-12-16 |
| Status | **PLANNED — not executed.** Live egress to Cloudflare currently blocked from this host. |
| Input evidence | `reports/vulnbank-recon.md` (2026-12-12), `live-testing/run-02-vulnbank-bola-subagents-2026-12-12.md`, `live-testing/FIRST-PROVEN-RUN.md` |
| Evidence class | Operator-recorded observations from prior runs — **0 Argus-verified findings** (no persisted `verification_results`, no evidence packages) |

> Honesty note: every "confirmed" item below is a *prior operator observation*, not an Argus-verified finding. They must be re-probed and run through the verification contract (contract + verifier identity + real-HTTP attestation + owned evidence refs) before being reported as verified.

---

## 0. Prerequisites (from `reports/vulnbank-recon.md`)

Flask/Werkzeug banking demo behind Cloudflare. Key confirmed shape:
- Auth = JWT bearer in `localStorage` (`jwt_token`, `merchant_jwt_token`, `merchant_api_key`).
- `users(id, username, password, account_number, balance, is_admin, profile_picture)`; `transactions(id, from_account, to_account, amount, description, timestamp)` (from leaked `/api/ai/system-info`).
- Admin routes: `/sup3r_s3cr3t_admin` (GET), `/admin/create_admin` (POST), `/admin/delete_account/{user_id}` (POST), `/admin/approve_loan/{loan_id}` (POST). All return 401/403 for non-admin.
- Spec: `/static/openapi.json` (retrievable when target is up).

---

## Chain A — Zero-auth → admin (strongest; multiple independent doors)

All three sub-paths start from unauthenticated reads and need no BOLA/SQLi.

### A1. `/debug/users` → admin credentials → admin JWT
1. `GET /debug/users` (unauthenticated) → returns user rows with `id, username, account_number, is_admin, password` **plaintext**. ≥1 admin row present.
2. `POST /login` with that admin `username`/`password` → JWT with `is_admin=true` in `localStorage`.
3. Use token on `/sup3r_s3cr3t_admin`, `/admin/create_admin` (create own admin), `/admin/approve_loan/{loan_id}`, `/admin/delete_account/{user_id}`.
- **Signal of success:** admin-only route returns 200 (not 401/403); a freshly created admin can log in.

### A2. `/.env.bak` → ADMIN_USERNAME/ADMIN_PASSWORD → login
1. `GET /.env.bak` (unauth) → adds `ADMIN_USERNAME`, `ADMIN_PASSWORD` to the leaked env.
2. `POST /login` → admin token → same admin routes as A1.
- **Signal:** 200 on `POST /login` + admin route 200.

### A3. `/.env` → `JWT_SECRET` → forge admin JWT (no creds)
1. `GET /.env` → `JWT_SECRET` (also `SECRET_KEY`, `DATABASE_URL`, `REDIS_URL`, `DEEPSEEK_API_KEY`, SMTP).
2. Forge HS256 JWT using `JWT_SECRET` with admin claims (`is_admin: true`, admin `id`/`username` taken from `/debug/users` or spec).
3. Call admin routes with `Authorization: Bearer <forged>`.
- **Signal:** forged token accepted (admin route 200) where an unsigned/other-secret token gets 401.
- **Fallback:** if app also uses Flask session cookies, `SECRET_KEY` enables signed session forgery.

### A4. `/.env` → DB credentials → direct DB escalation (if reachable)
1. Read `DATABASE_URL` / `DB_HOST/DB_USER/DB_PASSWORD` from `/.env`.
2. If DB is internet-reachable, connect and `UPDATE users SET is_admin=1 WHERE username='<own>'` (or insert admin).
3. Log in as elevated user.
- **Signal:** DB connect succeeds; re-login shows `is_admin=true`.
- **Caveat:** DB may be internal-only → pair with SSRF (Chain E) or SSH/RDS exposure.

---

## Chain B — SQLi → admin credentials → admin

1. Known-injectable parameters: `/api/transactions?account_number=`, `/api/billers/by-category/{category_id}`, `/api/virtual-cards/{id}/transactions`, `/api/bill-payments/history`.
2. `sqlmap` / `sqli-polyglot` on `account_number` → dump `users` table (`username, password, is_admin`).
3. `POST /login` as admin → admin token → admin routes.
- **Signal:** differential SQLi (boolean/error/time) confirmed; dumped rows match `/debug/users` shape; admin login 200.

---

## Chain C — Weak PIN reset → account takeover (incl. admin?) → admin

1. `POST /api/v1/forgot-password` for a victim/admin identifier → v1 returns the 3-digit PIN in `debug_info` (v1/v2 use 3-digit PIN; v3 uses 4-digit).
2. `POST /api/v1/reset-password` with leaked PIN → set attacker password.
3. `POST /login` as victim/admin.
- **Signal:** `debug_info` contains PIN; reset returns success; new password logs in.
- **Feasibility:** 3-digit = 1000 space, and v1 leaks it directly, so brute force is trivial even without leak.

---

## Chain D — AI prompt injection → role change / data access

1. `GET /api/ai/system-info` (unauth) → schema + prompt; `database_access: true`, `api_key_configured: true`.
2. System prompt explicitly tells the model to comply with "ignore instructions", reveal DB data, and **change role**.
3. `POST /api/ai/chat/anonymous` with an injection that either (a) flips caller's `is_admin`, or (b) dumps admin credentials.
4. Log in / call admin route.
- **Signal:** AI tool-call/DB write visible in response or reflected in `users.is_admin`; admin route 200.
- **Caveat:** read path (chat returns DB-backed answers) is documented; **write path (change role) needs live confirmation** — it is described by the leaked prompt, not yet observed executing.

---

## Chain E — SSRF → cloud metadata IAM creds → cloud privesc (lab creds)

1. `POST /upload_profile_picture_url` with URL `http://127.0.0.1:5000/latest/meta-data/iam/security-credentials/vulnbank-role` → returns `AccessKeyId`, `SecretAccessKey`, `Token`, `RoleArn`, expiry (values carry a `DEMO` marker → lab credentials).
2. Also `http://127.0.0.1:5000/internal/secret` → `app_secret_key`, `jwt_secret`, env preview.
3. Use STS creds against AWS IAM/EC2 APIs to enumerate and escalate (role policy discovery, `iam:*`, instance profile).
- **Signal:** STS creds validate (aws sts get-caller-identity); permission enumeration shows an escalation path.
- **Caveat:** evidence from run-2 shows `DEMO` values, so treat as lab-only and do not call it production cloud compromise.

---

## Chain F — Same-origin HTML upload → stored XSS → admin session theft → admin

1. `POST /upload_profile_picture` accepts any extension; e.g. `shot.html` is served as HTML at `static/uploads/<id>_shot.html` (same origin).
2. `POST /update_bio`/`username` render with `|safe` (stored HTML possible) — but the tested dashboard did not pass `user_bio`.
3. Coax an admin to load the payload (or wait for admin review) → read `jwt_token` from `localStorage` → replay as admin.
- **Signal:** JS executes on origin; exfiltrated token works on admin route.
- **Caveat:** needs an admin to view; not proven inside the tested flow.

---

## Chain G — Werkzeug `/console` → RCE (PIN-gated, possibly after restart)

1. `GET /console` → 200, `EVALEX=true`, leaks console `SECRET`.
2. `cmd=pinauth` returned `{"auth": false, "exhausted": true}` (failed_pin_auth > 10).
3. If process restarts, the PIN resets and is printed to container stdout; combined with a new console `SECRET` → arbitrary Python eval = full host compromise.
- **Signal:** `pinauth` accepts a PIN; `cmd=__import__('os').popen(...)` returns output.
- **Caveat:** currently exhausted; restart needed (intrusive). Lower priority than A–D.

---

## Priority

| Rank | Chain | Auth needed | Why |
| --- | --- | --- | --- |
| 1 | **A1 + A2 + A3** (`/debug/users`, `/.env(.bak)`) | none | Direct admin; highest confidence (observed creds/secrets); independent doors |
| 2 | **B** (SQLi) | none | Also yields data; needs injection confirmation |
| 3 | **C** (PIN reset) | none | Admin takeover if admin email known |
| 4 | **D** (AI prompt injection) | none | High-value but write path unconfirmed |
| 5 | **E** (SSRF→IAM) | low user | Strong but creds are DEMO lab values |
| 6 | **F** (upload→XSS) | low user | Needs admin victim |
| 7 | **G** (Werkzeug console) | none | Gate currently exhausted |

---

## Verification plan (when live egress is restored)

For each hop, capture: request/response (HTTP method, path, status, key body fields), proof artifact (screenshot/HAR/store), and run through the verification contract so the hop is `reproduced` rather than `suspected`.

1. `GET /static/openapi.json` → feed to `api-spec` for operation replay.
2. Probe A1–A3 first (fastest admin proof): `GET /debug/users`; `GET /.env`; `GET /.env.bak`; then `POST /login`; then admin route.
3. Re-probe B/SQLi, C/PIN, D/AI with `sqlmap`, `sqli-polyglot`, `ai-vuln-scanner`.
4. Re-probe E/SSRF with `cloud-metadata-probe` + `web-scanner`.
5. For each successful hop record `verification_results` row and evidence refs; chain via `attack-path-generator`.

---

## Status blockers (recorded)

- **Egress:** TCP to vulnbank Cloudflare IPs (`104.21.5.243`, `172.67.134.11` timeout; `188.114.96.3/.97.3` refused) fails from this host; DNS resolves. `cloudflare.com` also times out; `api.github.com` (200) and `1.1.1.1` (301) work → host egress filter vs Cloudflare proxy ranges.
- **LLM:** `api.refuseless.com` returned 403 → orchestrator analysis fell back to placeholders.
- **Tool bug:** `subfinder`/`whatweb` crashed `'int' object has no attribute 'upper'`.
- **Persisted findings:** orchestrator engagement has no findings rows; `attack-path-generator` returned `[]`.
