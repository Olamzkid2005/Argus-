# Durable Result — ctfbox instance d8d94bfc5a08f8333c37 ("Gablewrick" estate app)

Engagement target: https://d8d94bfc5a08f8333c37.ctfbox.net/ (ARGUS engagement 71a4f0f8-4862-4990-96fd-4a7e206a4400)
Platform flag format: `BBCTF{...}` (NOT `flag{...}`).
Canonical evidence store: `/tmp/argus_evidence/` (this file is the durable mirror).
Argus CTF ledger backend reported "unavailable: no results to fetch" on all update attempts; per rigor rule #3 reconciliation below is manual.

## Captured flags (VERIFIED, with evidence refs)

| Flag | Value | Trigger | Evidence |
|---|---|---|---|
| flag-1 (this instance) | `BBCTF{9ff7e6ff5e4b025aaabf7218e4e491b4}` | `POST /api/v1/certificates/upload` (member session) with `supersedes=[<deployed certificate id>]` -> flag in response `proof` field | `/tmp/argus_evidence/chain-ctf2/supersede.json`, `repro.json`, `combo.json` (3 independent reproductions, identical flag), `SUMMARY.md` |

Secondary verified behaviors on this instance (finding-grade):
- Cross-tenant BOLA write via supersede: any member can supersede seed-owned DEPLOYED certificates; seed cert lifecycle active->retired, successor_id set to attacker cert; after deploying successor + replacement-pass, seed endpoint `installed_id` migrated from seed cert to ATTACKER cert (`ep_after.json` before/after).
- Hardening observed: `PATCH /api/v1/endpoints/<id>` silently ignores `installed_id`/`kind` (mass assignment tested-negative).

## Prior-instance captures (Dec 21, ferrymoor/partner app; kept for completeness)

| Flag | Value | Evidence |
|---|---|---|
| commissions/list_ref | `BBCTF{84cda4093b4c7f5bb6fd88ddbd20cda0}` | `/tmp/argus_evidence/ferrymoor-flags/commissions.json`, `flag-listref/commissions_response.json` |
| statement payout 2025-09 | `BBCTF{a42ebdd35167cc1a6b0549dda803b094}` | `/tmp/argus_evidence/ferrymoor-flags/statement-2025-09.json`, `flag-statement/` |
| mark_review receipt | `BBCTF{fd8129dcfec421258ed8ce78f2abe5b5}` | `/tmp/argus_evidence/flag-markreview/response.json` (note.md documents trigger: forged HS256 token + payout field) |
| signin_ref | `BBCTF{94403ff8095f8aaa21976a12d2ad5d48}` | `/tmp/argus_evidence/flag-signin/session_response.json` (note.md: RSA-public-key-as-HMAC-secret forgery) |

## Negative / closed results

- Tonight's path-normalization + method-override matrix (36 cases, `estate-flaghunt2/matrix.log`): zero flag hits; all cases 401 `peer_not_identified` or 405 `method_not_allowed`. No bypass found on `/configuration`, `/distribution`, `//`, `/.`, case variants, `%2e`, `_method` override, PUT/PATCH/DELETE.
- SPEC recall `jwt-none-algorithm-http`: adapted not replayed — prereq check failed (no JWT surface on this target); pruned per its baseline note.
- Session/state changes made (cleanup notes): self-registered member account (creds `/tmp/gw_creds.env`, cookie jar `/tmp/gw_jar.txt`); uploaded/deployed attacker certs `crt_b773e1fd9cd6de36` and superseded seed cert `crt_54ccd82560068aed`; seed endpoint `end_03ab9f96d103ddbe` installed_id now attacker cert. These are intentional test side effects on the CTF instance.

## Manual taxonomy reconciliation (key rows)

| Objective | Status |
|---|---|
| RECON.SURFACE.* (HTTP probe, content discovery, ports, tech) | Executed |
| BIZ.LOGIC.BUSINESS_FLOW_ABUSE | Confirmed+Verified (flag-1, x3) |
| AUTHZ.ACCESS_CONTROL.BROKEN_ACCESS_CONTROL | Confirmed (cross-tenant supersede/installed_id takeover) |
| AUTHZ.ACCESS_CONTROL.MASS_ASSIGNMENT | Tested-negative |
| API.AUTHZ.BROKEN_OBJECT_LEVEL_AUTHORIZATION | Limited |
| AI.SURFACE.* / SESS.* / CRYPTO.TLS | Not pursued (no surface/time) |