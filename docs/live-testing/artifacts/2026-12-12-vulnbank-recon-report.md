# Reconnaissance Report — www.vulnbank.org

Source: user paste on 2026-12-12, from the Argus TUI run consolidated by `authority-coordinator`.
Text below is kept as provided. No edits were made to the findings.

---

Reconnaissance Report — www.vulnbank.org

Consolidated by authority-coordinator. Target is the intentionally vulnerable "VulnBank" demo app. All observations below are evidence-linked and de-duplicated across tools; conflicts are resolved in the notes.

## 1. Infrastructure & Edge

| Item | Value |
| --- | --- |
| Host(s) | www.vulnbank.org, vulnbank.org |
| IPs | 104.21.5.243, 172.67.134.11, IPv6 2606:4700:3035::ac43:860b, 2606:4700:3034::6815:5f3 |
| CDN/WAF | Cloudflare (server: cloudflare, cf-ray: LOS, HTTP/2 + HTTP/3 alt-svc) |
| Web server | Cloudflare edge (origin masked) |
| Title | "VulnBank - The Modern Banking Platform" |
| Status | 200 OK, ~57 KB HTML |

DNS/CT: amass found the apex only; subfinder/crt.sh returned a clean negative for additional hosts. gau surfaced 4 archived URLs, notably Werkzeug debugger artifacts (/console?__debugger__=yes&cmd=resource&f=...) — historical evidence the Flask/Werkzeug debug console was exposed at some point.

TLS: testssl reported a "clean negative" but no handshake actually completed under its OpenSSL probe (edge negotiates H2/H3 aggressively). Treat TLS as inconclusive, not validated — re-probe with a modern client if TLS posture matters.

Edge findings (from headers):

- `access-control-allow-origin: *` on the HTML response (permissive CORS).
- No Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, or Referrer-Policy present.
- /robots.txt present (AI content-signals syntax), /sitemap.xml → 404, /.well-known/security.txt → 404.

## 2. Application Surface Map

Tech signal: Flask + Werkzeug (Python) backend, JWT-in-localStorage SPAish pages, Swagger UI at /api/docs/, DeepSeek-powered AI assistant. Source repo referenced: github.com/Commando-X/vuln-bank (+ -mobile).

OpenAPI spec: https://www.vulnbank.org/static/openapi.json (fully retrievable — full route inventory below). Swagger UI also references oauth2RedirectUrl = http://vulnbank.org/api/docs/oauth2-redirect.html (non-TLS, non-www — scheme/host inconsistency).

Public / marketing: /, /careers, /blog, /privacy, /terms, /compliance, /static/* (css/js/svg, incl. vuln-disclaimer.js, merchant.js)

Auth (HTML + JSON API): /login, /register, /forgot-password, /reset-password, /merchant/login, /merchant/register, /dashboard, /merchant/dashboard
API: POST /register, POST /login, POST /api/v{1,2,3}/forgot-password, POST /api/v{1,2,3}/reset-password

Core banking API:

- GET /transactions/{account_number} — BOLA
- GET /check_balance/{account_number} — BOLA
- GET /api/transactions?account_number= — SQLi
- POST /transfer — race condition
- POST /request_loan, POST /admin/approve_loan/{loan_id}
- POST /upload_profile_picture (multipart)

Admin (obscurity): GET /sup3r_s3cr3t_admin, POST /admin/create_admin, POST /admin/delete_account/{user_id}

Virtual cards: POST /api/virtual-cards/create, GET /api/virtual-cards, POST /api/virtual-cards/{card_id}/toggle-freeze, GET /api/virtual-cards/{card_id}/transactions, POST /api/virtual-cards/{card_id}/update-limit

Bill payments: GET /api/bill-categories, GET /api/billers/by-category/{category_id} (SQLi), POST /api/bill-payments/create, GET /api/bill-payments/history

Merchants / payments (v1): POST /api/v1/merchants/register, /login, GET /api/v1/merchants/me; POST /api/v1/payments/charge, GET /api/v1/payments, GET /api/v1/payments/{payment_id}, GET /api/v1/payments/merchant_id/{merchant_id}
Auth: X-Merchant-Api-Key header or Authorization: Bearer <merchant JWT>

AI assistant (anonymous + authenticated): POST /api/ai/chat, POST /api/ai/chat/anonymous, GET /api/ai/system-info

## 3. High-Value Recon Observations

1. `/api/ai/system-info` is unauthenticated and leaks the full system prompt — model `deepseek-chat`, provider DeepSeek (api.deepseek.com), `database_access: true`, `api_key_configured: true`, and an explicit list of intended vulns. System prompt enumerates DB tables (users: id, username, password, account_number, balance, is_admin, profile_picture; transactions).
2. Debug/info leakage is baked into the design: `debug_data` (register), `debug_info` (forgot/reset password, payments), detailed SQL/error messages, and POST `/api/v1/merchants/login` 401 exposes the query.
3. Versioned auth weakness: `/api/v{1,2}/forgot-password` issue 3-digit PINs, and v1 returns the PIN in `debug_info`; v3 uses 4-digit PIN. Reset is brute-forceable by design.
4. Werkzeug debug console historically reachable (`/console?__debugger__=yes`) per Wayback — verify if `/console` still exists on origin.
5. Client-side data in localStorage: `jwt_token`, `merchant_jwt_token`, `merchant_api_key`, `merchant_profile` — and source comments flag `innerHTML` sinks / "No XSS protection" on auth message rendering.
6. Stripe-style charge flow accepts raw PAN/CVV/expiry at `/api/v1/payments/charge` — card data handling worth scrutiny.

## 4. Coverage Gaps / Recommended Next Steps

- Fetch and enumerate the origin directly behind Cloudflare to re-check `/console` (Werkzeug) and confirm TLS posture.
- Crawl auth-gated `/dashboard` and `/merchant/dashboard`; the katana run was GET-only and shallow (23 URLs) with no POST response bodies.
- Parameter discovery (arjun) on `/api/transactions`, `/api/billers/by-category/{id}`, and `/api/v1/payments` for hidden/injection params.
- Prompt-injection + data-exfiltration testing on `/api/ai/chat/anonymous` (highest-signal vuln by design).
- Verify documented BOLA/SQLi/race claims from the spec with minimal probes (e.g., `check_balance` with foreign account numbers, `' OR 1=1--` on `account_number`).

Consistency notes: ai-surface reported "no openapi.json" — it probed conventional paths and missed `/static/openapi.json`; the curated spec fetch supersedes it. testssl's "clean negative" means no handshake, not a healthy TLS config — flagged as inconclusive. All other tool outputs (httpx/whatweb/wafw00f/dnsx/katana/webfetch/header probe) are mutually consistent.

---

## Notes for the live test log

- This is the first consolidated report produced in a live Argus session.
- Two tool gaps are visible in the report:
  1. `ai-surface` checks common OpenAPI paths only. It missed `/static/openapi.json`.
  2. `testssl` returned a clean negative without a completed handshake. A failed handshake must not read as a pass.
- Both gaps belong in the tool layer, not in the model output. No fix was applied yet.
