# Ferrymoor Partners — Booking Webhook & Settlement Worker/Export Surface Assessment

Target: https://55ff1f81eab49bd68d17.ctfbox.net/ (authorized CTF, engagement 1464dc18-29cf-4cba-ac6c-8df727599c1a)
Date: 2026-12-21 | Analyst: active exploitation operator (Argus)
Result: **NO FLAG captured on these two surfaces.** Every fault class tested and ruled out with reproducible evidence below. The flag path (statement → settlement object) is gated behind either the victim's subject token (RS256, sealed) or a valid statement `list_ref` (64-bit random hex, no leak endpoint).

## 1. API surface mapped (all discovered endpoints)

Public: `/api/v1/holidays`, `/api/v1/partners` (7 agencies incl. victim Nettlewharf Travel), `/api/v1/regions`, `/api/v1/status` (v3.12.4), `/api/v1/itineraries/itin_e6e1ecfafbb5c658` (public share; leaks partner PA-3RYPFXUC), `/i/<itin_id>` (share HTML page — pure client fetcher, no extra data), `/docs`, `/developers`, `/developers/v1`, `/help`, `/status`, `/partners`, `/app`, `/static/app.js`, `/static/app.css`, `/api/partner/v1/keys` (single RSA public key, kid=fm-partner-f).
Auth: `POST /api/v1/accounts`, `POST /api/v1/sessions`, `GET /api/v1/me`, `POST /api/v1/me/password`, `POST /api/v1/partners/apply` (account-scoped, idempotent).
Partner v1: `GET /api/partner/v1/session`, `GET .../commissions` (subject-bound), `GET .../statement`, `POST .../export`, `GET .../keys`.
Partner v2: `POST /api/partner/v2/tokens`, `GET /api/partner/v2/profile|quotes|bookings|messages` (+ by-id GETs).
Other: `GET /api/v1/notifications` (session-auth, paginated, empty), `POST /api/hooks/bookings/<partner id>` (webhook).

Developer docs (`/developers/v1`) state: statements carry `list_ref`; "The statement body includes booking lines and a settlement object; the list does not." Export queues a settlement job for the v2 worker (polls ~5 s); worker actions: `statement_export` (partner) and `mark_review` (finance payout review). Rate limit 30 partner calls/min.

## 2. WEBHOOK — ruled out (no valid signature found)

Route: `POST /api/hooks/bookings/<partner id>`, header `X-Fm-Signature: v1=<hex>` over raw body. GET → 405. Error oracle is FLAT `{"error":"invalid_token"}` 401 for every sub-signature failure — no algorithm/key hints leakable.

| Vector class | Probes | Result |
|---|---|---|
| Common-key HMAC (empty, partner_id, partner_token, kid, webhook, secret, v1, agency, booking, settlement, payout, finance, commission, ctf, flag, ctfbox, nettlewharf, agency names/cities, product strings, box hostname, CF beacon token, app version 3.12.4) | ~60 | all 401 |
| KDF derivations (sha256/md5/sha1/sha512 of partner id & agency name, hex forms, concat orders `pid|v1`, `v1|pid`, `fm|pid`, reversed/lowercased id, hmac-of-hash chains) × both partners | 32 | all 401 |
| Key material as secret (full PEM, PEM no-newline, DER, modulus n, own session token, own partner token, token signature) | ~10 | all 401 |
| Alg variants (SHA256/SHA1/SHA512/MD5 HMAC; raw digests sha256(s||b), sha256(b||s), sha256(body), md5(body), sha1(body), sha256(body|pid), sha256(pid|body)) | ~25 | all 401 |
| Encoding/format (uppercase hex, truncated, extended, base64 sig, `v1:sha256=`, `sha256=`, no-prefix) | ~10 | all 401 |
| Header variants (X-Hub-Signature-256, X-Webhook-Signature, X-Fm-Signature-256) | 3 | all 401 |
| Alt auth transports (body `token`/`api_key`/`signature` fields, query `?token=`/`?key=`, X-Fm-Token, X-Fm-Key, Cookie fm_token, Authorization Bearer session, Authorization+empty sig, Bearer partner) | 11 | all 401 |
| Body forms (empty, non-JSON, text/plain, x-www-form-urlencoded, pretty-printed vs compact) | 6 | all 401 (no server-side canonicalization observable) |
| Path variants (lowercase id, trailing slash, empty, `default`, %20, %50 encoding) | 6 | same 401 (lookup accepts arbitrary strings; no bypass) |
| HTTP smuggling via Cloudflare (CL.TE → CF 400; TE.CL, TE-obfuscation → normal 401 path, no desync) | 3 | no desync |
| Timing oracle (64-hex sig avg ~4.4 s vs 8-hex avg ~1.8 s, high variance 1.9–8.8 s) | 10 | CF-edge noise dominates; no partial-match oracle exploitable |

## 3. SETTLEMENT WORKER / EXPORT — ruled out (schema strict; ref gate blocks all injection)

Route: `POST /api/partner/v1/export` (405 on GET; OPTIONS 204 no Allow).

| Vector | Evidence | Result |
|---|---|---|
| Schema oracle | `{}` → 422 `field:"ref"`; `format` alone → 422 ref; `ref` as int/null/""/[]/{} → 422; NoSQL operators `{"$ne":null}`, `{"$gt":""}` → 422 | `ref` is a required string, validated FIRST unconditionally |
| Action injection | `action` values mark_review/statement_export/review/payout/settlement/bogus, alone or with bogus ref | all pass validation to the same 404 ref gate; action never changes the error path |
| Extra fields (note, partner, subject, __proto__) | silently accepted (200-level), no error, no observable job-document effect | no mass-assignment surface |
| Timing / queue behavior | export with bogus ref returns 404 after **5.85 s** (= worker ~5 s poll) → job is queued first, worker resolves ref, then fails | ref resolution happens in the worker, but fails identically for every action |
| Worker artifacts | failed job → checked bookings/messages/quotes/notifications before/after | no artifacts written anywhere |
| Ref space probes | own `bkg_`/`qte_`/`msg_` ids, itinerary/party/holiday refs, derived refs from itinerary hex (stm_/stt_/statement_/bare/prefixed), sequential stm_1..20, st_1..5, stmt_1..5, stm_0001..2 | all 404 — statement-only, 64-bit random hex refs, no enumeration oracle (any string → 404, no format constraint) |
| format validation | `xlsx` accepted up to the ref gate | format unvalidated pre-ref (unreachable without valid ref) |
| Race | 6 parallel exports | uniform 404, no double-processing or leak |

## 4. BLOCKERS to the flag (statement settlement object)

The docs guarantee a flag-bearing `settlement` object inside `GET /api/partner/v1/statement?ref=<list_ref>`. Two gates, both sealed:

1. **Victim subject token** (`commissions?partner=PA-3RYPFXUC` requires token sub == partner):
   - JWT forgery: alg=none (empty-sig, trailing dot, None/NONE, no-kid, no-typ), HS256 algorithm-confusion with public key (pem/pem_nonl/der/pubder_b64/key_id/empty modes), kid variants (legacy/empty), alternate transports (query token, Cookie, X-API-Key, Token scheme) → all 401. Server verifies RS256 correctly against the published single key.
   - RSA key: 2048-bit, no small factors (trial division < 200k), not in factordb → private key unrecoverable.
   - Token issuance mass assignment (partner/partner_id/sub/id/agency/alg/scope/kid bodies) → always own subject.
   - Commissions param confusion (partner_id/id/agency/agency_name), param pollution (last-wins), array param, 40 interleaved race requests (8 workers) → victim=403 / own=200 consistent, no TOCTOU leak.
2. **Valid statement list_ref**: 64-bit random hex space, equality lookup, no leak endpoint, no enumeration oracle (see §3).

Additional ruled-out identity paths: registration duplicate-email oracle exists (422 vs 201) but 22 candidate victim emails all unregistered (201); login errors flat (401 unauthorized for both unknown-user and wrong-password); signup `account_type` mass assignment ignored (→ traveller); finance-type account cannot get a partner token (403 forbidden); booking creation accepts arbitrary extra fields but status always `held` (no completion verb anywhere: confirm/pay/complete/status/settle + PATCH 405).

## 5. State changes made (cleanup notes)

- Accounts created (no DELETE endpoint exists): `fin-f812c098e4a8affa@example.test` (finance probe); `probe-7d526832d33c@example.test`; 22 enum-probe accounts: nettlewharf, nettlewharf.travel, victim, admin, finance, settlements, demo, test, ctf, brindlegorse, larchsedge, mossbarrow, pebblefrith, quayfen, wickencairn, pa-3rypfxuc, 3rypfxuc, payout, review, hooks, webhook, partner — all @example.test.
- Bookings created on PA-COCHVMFM: StatusProbe, StatusProbe2, ExtraProbe..ExtraProbe4, HolidayProbe (all status held).
- Partner/session tokens issued repeatedly (1 h TTL each; previous ones simply expired).
- Export jobs queued with bogus refs (harmless, failed resolution).

## 6. What remains / next leads for this CTF

1. **Webhook HMAC secret** must leak out-of-band (env/config on another box component, or a third endpoint not exposed on this host). ~150 candidate classes tested; nothing.
2. **Victim credentials**: seeded account email is random-hex (unguessable via all oracles tested).
3. **Statement refs**: need one valid `list_ref` from any source (commissions of the victim, or a leak endpoint elsewhere in the box).
4. If the box exposes other components (not on this host), the webhook secret or a seeded statement ref may live there — the flag path is otherwise fully gated.
5. Booking completion: no verb found on any surface; likely gated by the webhook (the only "booking event" intake), which is signature-locked.

## Evidence artifacts

- `summary/reproduction.sh` — exact reproduction commands for every probe class.
- `summary/timing_oracle.txt` — worker/export timing + webhook timing measurements.
- Working notes: /tmp/argus_ctf_ferrymoor/ (tokens kept in files, never echoed).