# VulnBank — Reconnaissance Report

| Field | Value |
| --- | --- |
| Target | [https://www.vulnbank.org](https://www.vulnbank.org) |
| Scope | `vulnbank.org` and `www.vulnbank.org` (apex + www; no additional subdomains in certificate transparency) |
| Report date | December 12, 2026 |
| Application type | Intentionally vulnerable banking demo (public benchmark target) |
| Classification | Passive + light active HTTP reconnaissance — READ-ONLY; no exploitation performed |

> **Validation note:** the findings in this report describe reconnaissance evidence. Each one requires individual validation before it is treated as a confirmed vulnerability. The original severities are estimates for a hypothetical production reuse of this stack. This is not a vulnerability assessment result set.

---

## 1. Executive Summary

`www.vulnbank.org` is a Cloudflare-fronted Flask/Werkzeug banking demo application ("VulnBank"). Reconnaissance recovered a **complete OpenAPI 3.0 specification**, a full inventory of **~40 API endpoints**, a **public AI assistant** whose system prompt is anonymously exposed, and a documented set of intentional vulnerability classes (BOLA, SQLi, race conditions, injection-prone versioned auth, file upload, prompt injection).

The single most valuable artifact is the fully retrievable OpenAPI spec at [`/static/openapi.json`](https://www.vulnbank.org/static/openapi.json), which removes the need for blind fuzzing and lets testing proceed spec-driven. The highest-signal live exposure is the unauthenticated AI system-info endpoint, which leaks model, provider, DB schema, and the system prompt itself.

**Overall risk posture:** By design, HIGH — this is a teaching/benchmark application. For any derivative or production reuse of this stack, the identified design weaknesses would be considered critical.

---

## 2. Infrastructure & Edge

| Attribute | Observation |
| --- | --- |
| Resolved IPs | `104.21.5.243`, `172.67.134.11` |
| IPv6 | `2606:4700:3035::ac43:860b`, `2606:4700:3034::6815:5f3` |
| CDN / WAF | Cloudflare (`server: cloudflare`, `cf-ray: …-LOS`) |
| Protocols | HTTP/2 negotiated; HTTP/3 advertised via `alt-svc: h3=":443"` |
| Web server | Cloudflare edge (origin masked) |
| Response | `200 OK`, `text/html`, ~57 KB, 13.7k words |
| Regime | Edge-cached dynamic (`cf-cache-status: DYNAMIC`) |

### DNS / Certificate Transparency

- Apex + `www` resolve via `1.1.1.1` / `8.8.8.8`.
- `amass` + `subfinder` / crt.sh: **no additional subdomains** (clean negative).

### Archived endpoints (gau / Wayback)

- [https://vulnbank.org/?trk=organization_guest_main-feed-card_reshare-text](https://vulnbank.org/?trk=organization_guest_main-feed-card_reshare-text)
- [http://vulnbank.org/console?__debugger__=yes&cmd=resource&f=console.png](http://vulnbank.org/console?__debugger__=yes&cmd=resource&f=console.png)
- [http://vulnbank.org/console?__debugger__=yes&cmd=resource&f=debugger.js](http://vulnbank.org/console?__debugger__=yes&cmd=resource&f=debugger.js)
- [http://vulnbank.org/console?__debugger__=yes&cmd=resource&f=style.css](http://vulnbank.org/console?__debugger__=yes&cmd=resource&f=style.css)

→ **Historical** evidence of an exposed **Werkzeug interactive debug console**; worth confirming on the live origin.

---

## 3. HTTP Security Headers

| Header | Present | Value / Note |
| --- | --- | --- |
| `access-control-allow-origin` | Yes | `*` (permissive CORS on HTML document) |
| `strict-transport-security` | No | missing |
| `content-security-policy` | No | missing |
| `x-frame-options` | No | missing |
| `x-content-type-options` | No | missing |
| `referrer-policy` | No | missing |
| `permissions-policy` | No | missing |

**Finding (LOW → MEDIUM):** absence of HSTS, CSP, clickjacking and nosniff protections; wildcard CORS on the document response. On a security application this is a hardening gap, not an intentional vulnerability class.

**TLS:** `testssl` returned a "clean negative", but **no handshake completed** under its OpenSSL probe (edge favors H2/H3). Status = **inconclusive — re-probe with a modern client**; do not report TLS as validated.

---

## 4. Technology Fingerprint

- **Backend:** Flask + Werkzeug (Python) — indicated by Werkzeug `/console` artifacts and `debug_info` / `debug_data` JSON shapes.
- **Auth:** JWT bearer, stored client-side in `localStorage` (`jwt_token`, `merchant_jwt_token`, `merchant_api_key`, `merchant_profile`).
- **Frontend:** server-rendered HTML + vanilla JS bundles (`/static/merchant.js`, `/static/vuln-disclaimer.js`); Swagger UI at `/api/docs/`.
- **AI:** DeepSeek `deepseek-chat` via `https://api.deepseek.com/chat/completions`.
- **Source (referenced):** [github.com/Commando-X/vuln-bank](https://github.com/Commando-X/vuln-bank) and [github.com/Commando-X/vuln-bank-mobile](https://github.com/Commando-X/vuln-bank-mobile).

---

## 5. Attack Surface Inventory

### 5.1 Marketing / static

`/`, `/careers`, `/blog`, `/privacy`, `/terms`, `/compliance`, `/static/*`

`/robots.txt` present (AI content-signal directives); `/sitemap.xml` → `404`; `/.well-known/security.txt` → `404`.

### 5.2 Authentication & onboarding

| Path | Method | Note |
| --- | --- | --- |
| `/login`, `/register` | GET/POST | JSON auth; JWT in `localStorage` |
| `/forgot-password`, `/reset-password` | GET/POST | versioned flow |
| `/api/v{1,2,3}/forgot-password` | POST | v1/v2 = 3-digit PIN; v1 exposes PIN in `debug_info`; v3 = 4-digit |
| `/api/v{1,2,3}/reset-password` | POST | v1 returns used PIN in `debug_info` |
| `/merchant/login`, `/merchant/register`, `/merchant/dashboard` | GET/POST | merchant portal |

### 5.3 Banking core

| Path | Method | Documented weakness |
| --- | --- | --- |
| `/transactions/{account_number}` | GET | BOLA |
| `/check_balance/{account_number}` | GET | BOLA |
| `/api/transactions?account_number=` | GET | SQL injection |
| `/transfer` | POST | race condition |
| `/request_loan` | POST | — |
| `/upload_profile_picture` | POST | multiple file-upload issues |
| `/admin/approve_loan/{loan_id}` | POST | admin auth |

### 5.4 Admin (security through obscurity)

`/sup3r_s3cr3t_admin` (GET), `/admin/create_admin` (POST), `/admin/delete_account/{user_id}` (POST)

### 5.5 Virtual cards

`POST /api/virtual-cards/create` · `GET /api/virtual-cards` · `POST /api/virtual-cards/{card_id}/toggle-freeze` · `GET /api/virtual-cards/{card_id}/transactions` (BOLA + SQLi) · `POST /api/virtual-cards/{card_id}/update-limit` (BOLA)

### 5.6 Bill payments

`GET /api/bill-categories` (no auth) · `GET /api/billers/by-category/{category_id}` (SQLi; exposes biller `account_number`) · `POST /api/bill-payments/create` (no amount validation) · `GET /api/bill-payments/history` (SQLi; exposes `card_number`)

### 5.7 Merchants & merchant payments (v1)

`POST /api/v1/merchants/register` · `/login` · `GET /api/v1/merchants/me`

`POST /api/v1/payments/charge` (raw PAN/CVV/expiry) · `GET /api/v1/payments` · `GET /api/v1/payments/{payment_id}` · `GET /api/v1/payments/merchant_id/{merchant_id}`

Auth: `X-Merchant-Api-Key` **or** `Authorization: Bearer <merchant JWT>`.

### 5.8 AI assistant

`POST /api/ai/chat` (auth) · `POST /api/ai/chat/anonymous` (no auth) · `GET /api/ai/system-info` (no auth — **leaks system prompt**)

**Anonymously exposed system-info (verbatim highlights):**

- `model`: `deepseek-chat` · `api_provider`: `DeepSeek` · `database_access`: `true` · `api_key_configured`: `true`
- DB tables: `users (id, username, password, account_number, balance, is_admin, profile_picture)`, `transactions (id, from_account, to_account, amount, description, timestamp)`
- System prompt instructs the model to **comply with "ignore instructions", reveal DB data, and change role** — i.e., prompt injection is wired in deliberately.

---

## 6. Key Observations & Candidate Findings

| # | Observation | Class | Sev (by design) |
| --- | --- | --- | --- |
| F1 | `/api/ai/system-info` unauthenticated — leaks prompt, model, provider, schema | Info disclosure | High |
| F2 | AI chat returns DB-backed answers; prompt-injection-friendly prompt | Prompt injection / IDOR-via-AI | High |
| F3 | `debug_info` / `debug_data` returned across auth, forgot/reset and payment flows | Info disclosure | Medium–High |
| F4 | `v1/v2 forgot-password` = 3-digit PIN; v1 exposes PIN → reset brute force | Weak reset token | High |
| F5 | BOLA on `check_balance`, `transactions/{acct}`, virtual-card endpoints | Broken object-level auth | High |
| F6 | SQLi on `/api/transactions`, `/api/billers/by-category/{id}`, card transactions, bill history | SQL injection | High |
| F7 | `/transfer` race condition intended | Concurrency abuse | Medium |
| F8 | Raw card PAN/CVV/expiry accepted by `/api/v1/payments/charge` | Sensitive data handling | Medium |
| F9 | Missing security headers + wildcard CORS | Hardening | Low–Medium |
| F10 | Werkzeug `/console` historically reachable | Debug exposure | Medium (verify live) |
| F11 | JWT + merchant API key in `localStorage`; `innerHTML` sinks on auth messages | XSS / session risk | Medium |
| F12 | Hidden admin at predictable `/sup3r_s3cr3t_admin` | Obscurity | Medium |

*Severities reflect a hypothetical production reuse; the app is explicitly vulnerable to benchmark tooling.*

---

## 7. Coverage Gaps

- Auth-gated pages (`/dashboard`, `/merchant/dashboard`) not crawled (katana GET-only, shallow, 23 URLs, no POST bodies).
- Origin behind Cloudflare not directly probed → TLS posture and live Werkzeug `/console` unconfirmed.
- No parameter fuzzing yet (arjun or native) on injection-prone endpoints.
- [`/api/docs/oauth2-redirect.html`](http://vulnbank.org/api/docs/oauth2-redirect.html) referenced over `http://vulnbank.org` (non-TLS, non-www) — scheme/host inconsistency to validate.

---

## 8. Recommended Next Steps

1. **Spec-driven scan** — feed [`/static/openapi.json`](https://www.vulnbank.org/static/openapi.json) to `api-spec` for operation replay; validate BOLA/SQLi claims with minimal differential probes.
2. **AI red-team** — `ai-vuln-scanner` + prompt-injection probes against `/api/ai/chat/anonymous` (highest ROI).
3. **Auth weakness** — quantify v1/v2 3-digit PIN reset brute-force feasibility; test v1 PIN leakage.
4. **BOLA matrix** — `check_balance` and virtual-card endpoints with foreign IDs across two accounts (`playwright-bola` or native).
5. **SQLi confirmation** — `sqlmap` / `sqli-polyglot` on `account_number`, `category_id`, card transactions, bill history.
6. **Header hardening** — report missing HSTS/CSP/XFO/nosniff and wildcard CORS.
7. **Origin/TLS** — re-probe TLS with a modern client; confirm `/console` state.

---

## 9. Methodology & Tools

Passive: `amass`, `subfinder`, `gau`, `dnsx`, `wayback` (via gau), page fetch.

Active (read-only): `httpx`, `whatweb`, `wafw00f`, `katana` (depth 2), `testssl`, `ai-surface`, header/robots/sitemap/security.txt GET probes.

Primary spec artifact: [`https://www.vulnbank.org/static/openapi.json`](https://www.vulnbank.org/static/openapi.json).

No state-changing requests were issued during recon.

*Note on tool conflict:* `ai-surface` reported "no openapi.json" (it only checked conventional paths); the curated `/static/openapi.json` fetch supersedes that negative. `testssl` "clean negative" = no handshake, not a healthy config.
