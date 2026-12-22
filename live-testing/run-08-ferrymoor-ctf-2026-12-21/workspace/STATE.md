# Ferrymoor Partners CTF — Engagement State Snapshot

**Saved:** 2026-12-21 ~19:15 UTC · **Engagement:** 1464dc18-29cf-4cba-ac6c-8df727599c1a
**Target:** https://55ff1f81eab49bd68d17.ctfbox.net/ (Cloudflare; ports 80/443/8080)
**Type:** CTF (ctfbox) — **4 flags total, 0 captured**
**Prior run:** engagement 77a2085e-afaa-4c60-814e-48a266bbdd21 (failed, 4 flags outstanding; SPEC diagnostics ddfa321d, c3f55214, 8f1355a1, 1d09b7a4, 9b219bae, 4ad619bb)

---

## 1. App model / endpoints
Travel-agency platform "Ferrymoor Partners 3.12.4".
- Pages: `/`, `/partners`, `/help`, `/developers` (v2 docs, `Deprecation/Sunset` headers), `/developers/v1` (retired, richer), `/status`, `/login`, `/signup`, `/app`, `/i/<itin_id>`, `/static/app.js`, `/static/app.css`
- API v1: `/api/v1/{accounts,sessions,me,holidays,partners,partners/apply,regions,status,itineraries/<id>}`
- Partner API v2: `/api/partner/v2/{tokens,profile,quotes,bookings,messages}`
- Partner API v1: `/api/partner/v1/{session,commissions,statement/<ref>,export,keys}`
- Webhook: `/api/hooks/bookings/<partner id>` (POST only; needs `X-Fm-Signature: v1=<hex>` over raw body)
- Rate limit: 30 partner calls/min → 429. Sessions 1h. No cookies (Bearer only).

## 2. Auth / tokens
- Header: `Authorization: Bearer <token>`.
- Account/session token = opaque 64-hex (NOT a JWT).
- Partner token = RS256 JWT `{alg:RS256, kid:fm-partner-f}` claims `{sub, scope:partner, exp, iat}`, 256-byte sig.
- RSA public key: `GET /api/partner/v1/keys` (kid fm-partner-f, 2048-bit, e=65537). Only one key.
- Exchange: POST `/api/partner/v2/tokens` (Bearer session) → partner token. Apply: POST `/api/v1/partners/apply` {agency,city}.

## 3. Identities / ids
- My account: acct_d124f79b1183942d (email/pw in /tmp/argus_ctf_ferrymoor/{email.txt,pw.txt}).
- My partner: **PA-COCHVMFM** ("Test Agency") — demo, empty commissions.
- **Seeded victim: PA-3RYPFXUC** (Nettlewharf Travel, Truro) — leaked via public `GET /api/v1/itineraries/itin_e6e1ecfafbb5c658`.
- Directory (no ids): Brindlegorse Holidays (Keswick), Larchsedge Travel (Windermere), Mossbarrow Journeys (Falmouth), Nettlewharf Travel (Truro=PA-3RYPFXUC), Pebblefrith Getaways (St Ives), Quayfen Arrangements (Oban), Wickencairn Tours (Fort William).
- Objects I made: bookings bkg_ed9ffafbe58be02c, bkg_fe7a938ac3cfdc73 (status held); quotes qte_f3449f905eee7e19, qte_acdbc2923852bb73, qte_bf21efdd22b1340d; messages msg_48ae6a340d86783b, msg_b9dea5e39a6c6a4d.

## 4. Flag path (from docs)
- `GET /api/partner/v1/commissions?partner=<id>` (token sub MUST equal partner arg, else 403) → monthly statements with `list_ref`.
- `GET /api/partner/v1/statement/<ref>` (or `?list_ref=`) → body with booking lines + **settlement object** (list omits settlement; settlement likely holds a flag).
- `POST /api/partner/v1/export` {format:csv|pdf, ref:<statement ref>} → queues job for v2 worker (polls ~5s). Worker actions: `statement_export`, `mark_review` (finance payout review). Validation oracle: missing ref → 422 validation_failed field "ref"; unknown ref → 404 not_found.

## 5. DEAD ENDS (ruled out — do not re-walk)
JWT/auth:
- alg=none rejected; HS256 public-key-as-HMAC-secret confusion (pem, pem_no_trail, pem CRLF, pem body, der, der_b64, der_b64url, n, e, kid, JWK json, keys json, pem_b64, empty, "ferrymoor","secret") rejected 401; HS384/HS512 also being tried by subagent.
- kid & jku/x5u injection rejected.
- RSA modulus: no small prime factors (<300k); no close-prime/Fermat (<3M iters); p-1 not smooth (<20k); not in factordb; not a perfect power (check crashed, untested).
- Token-exchange mass assignment: body {partner|partner_id|sub|id|agency} and ?partner= all ignored → always own token (sub=PA-COCHVMFM).
- Partner-apply mass assignment: {id|partner_id|partner} ignored → always own partner.
- Signup mass-assignment ignored (account_type stays "traveller").
BOLA/scoping:
- commissions ?partner=PA-3RYPFXUC → 403 forbidden. ?all/?self/?mine/?include/?sub/?override/?debug ignored; defaults to own sub.
- v2 profile ?partner=PA-3RYPFXUC → 404 not_found.
Business logic:
- Bookings stuck "held"; confirm/pay/cancel/complete/status/settle/hold → 404; booking+holiday_id still held.
- Quote mass-assignment (commission_pence/status/holiday_id ignored).
- SQLi on holidays q / partner arg → no effect. SSTI {{7*7}} in messages/quotes → not evaluated.
- Statement ref enumeration (month-based: stm_2026-03, 202603, stm_2026_03, 2026-03, stm_March, stm_PA-3RYPFXUC_2026-03, etc.) → 404; path + query forms.
- Export ref with booking/partner/itinerary/holiday ids → 404.
- Webhook HMAC: ~150 candidate secrets (common keys, KDFs, key material, app vocabulary, encodings, body normalization, smuggling, timing) → flat 401 invalid_token.
Other:
- Content discovery (/admin,/api/admin,/internal,/worker,/queue,/jobs,/health,/metrics,/env, etc.) → 404.
- Version variants (/api/v2/*, /api/partner/v3/*) → 404.
- CVE finder: 0 CVEs for "Ferrymoor Partners 3.12.4" (NVD/EPSS/KEV ok, no product match).
- /developers (v2) marked Deprecation/Sunset; /developers/v1 "retired" has the richer surface.

## 6. Subagents (relaunched ~19:00, still running at snapshot)
- JWT attacker: `ses_d664814d5ffeqLZKLaDzxKtE6A` — testing token-type confusion, claim injection, exp, private-key recovery, kid/JWK external, library quirks; currently on HS256 secret-variant sweep (probe15.py).
- Webhook/worker attacker: `ses_d6647d37affeKvpKGCVAfm7kZE` — wrote flag_webhook.txt (hardened; no flag yet; evidence /tmp/argus_evidence/webhook-worker/summary/).
- Earlier dispatches (cancelled): ses_d6656229effeYeOwGSWs0xWg4M, ses_d665605c8ffet5nlkOxwU8gUUr.

## 7. Workspace / evidence
- Working dir: /tmp/argus_ctf_ferrymoor/ (tokens: session_token.txt, partner_token.txt, victim_token*.txt [forged HS256 sub=PA-3RYPFXUC], finance_token.txt [64-hex acct token]; keys.json, pub.pem, forge.py, probe*.py, flag_webhook.txt, words.txt).
- Evidence: /Users/mac/.argus/evidence/1464dc18-29cf-4cba-ac6c-8df727599c1a/ (ai-surface-*.json, vulnerability_knowledge_engine-*.json, STATE.md).
- Recon katana dump: /Users/mac/.local/share/opencode/tool-output/tool_2999642f50013yPXErfbH6lcNK
- Webhook-worker summary: /tmp/argus_evidence/webhook-worker/summary/

## 8. Open leads / next steps
- Need valid statement list_ref for seeded partner (no leak/enumeration oracle found) OR victim subject token PA-3RYPFXUC.
- OUT-OF-BAND secret leak candidates: another box component, victim seeded credentials (random email), any endpoint exposing list_ref.
- Untested: token-type confusion (session token on partner endpoints; partner JWT on /api/v1/me); claim injection; exp not checked; kid/JWK external key; library quirks (none/None/NONE, sig truncation); races (worker polls queue, >=20 parallel); booking completion via webhook/worker.
- Flag format unconfirmed (assumed flag{...}); no flag{...} literal found in public assets yet.

## 9. Flags ledger — 4/4 CAPTURED (2026-12-21)
- flag-1 BBCTF{94403ff8095f8aaa21976a12d2ad5d48} — signin_ref (HS256 own-partner session)
- flag-2 BBCTF{84cda4093b4c7f5bb6fd88ddbd20cda0} — commissions.list_ref (extra claim)
- flag-3 BBCTF{a42ebdd35167cc1a6b0549dda803b094} — settlement.payout (statement)
- flag-4 BBCTF{fd8129dcfec421258ed8ce78f2abe5b5} — mark_review export receipt
Evidence: /tmp/argus_evidence/flag-{signin,listref,statement,markreview}/ ; FLAGS.md

---
## UPDATE 2026-12-21 22:xx — ALL 4 FLAGS CAPTURED (new host 48eae58e...)
Flag format BBCTF{...}. See FLAGS.md for full table + evidence.
1. signin_ref = BBCTF{94403ff8095f8aaa21976a12d2ad5d48} — HS256 forged token (RSA pub PEM as HMAC secret) on /api/partner/v1/session for a partner created via apply.
2. list_ref  = BBCTF{84cda4093b4c7f5bb6fd88ddbd20cda0} — /api/partner/v1/commissions?partner=PA-3RYPFXUC with HS256 victim token carrying ANY extra claim (e.g. legacy:true).
3. payout    = BBCTF{a42ebdd35167cc1a6b0549dda803b094} — /api/partner/v1/statement/<month>?list_ref=<flag2> (month in PATH, list_ref in QUERY; /statement/<ref> alone is 404). Months 2025-09..2026-01 all same payout, state awaiting.
4. receipt   = BBCTF{fd8129dcfec421258ed8ce78f2abe5b5} — POST /api/partner/v1/export {"action":"mark_review","ref":"2025-09","payout":"<flag3>"} -> {"status":"queued","receipt":"<flag4>"}.
Note: /api/partner/v1/statement query form ?ref= is NOT a route (route is path month + list_ref query). Rate limit 30 partner calls/min verified.
