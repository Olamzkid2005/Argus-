# Live testing — official runs

Folder for official live engagement test runs, with screenshots + backend evidence.

**Start here:** [`FIRST-PROVEN-RUN.md`](FIRST-PROVEN-RUN.md) — the canonical
record of the first persisted run, with hashes, the exact evidence that survives,
and what is *not* proven. It corrects two impressions the run summaries below can
give: the milestone is **persistence, not verification** (0 of 108 findings were
verified, 0 evidence artifacts exist), and the BUG-004 engagement/evidence chain
has still **never run live** — it is validated by tests only.

## Runs

- `run-01-vulnbank-ENG-mx6pa12j-29/` — **RUN 1 (FAILED — frontend crash)** — 2026-12-02 23:31–23:39 local — target `https://www.vulnbank.org/` — got to phase 5/18 (~22% phases, 4/18 complete) before TUI fatal `TextNodeRenderable` crash. See `RUN-01-REPORT.md` inside.
this was a manual run and it crashed
  - **First persisted run.** Engagement `ENG-mx6pa12j-29`; the persisted report holds 108 findings (0 verified, 0 evidence artifacts). The encrypted engagement DB is no longer readable with the current master key, so the product returns 0 findings for it today. Evidence status and hashes: [`FIRST-PROVEN-RUN.md`](FIRST-PROVEN-RUN.md).
- `run-02-vulnbank-bola-subagents-2026-12-12.md` — **RUN 2 (COMPLETE)** — 2026-12-12 00:19–01:37 — target `www.vulnbank.org` — two parallel BOLA subagents plus an upload and takeover attempt. Confirmed BOLA and a missing-auth bypass on balances and transactions, cross-account BOLA on virtual cards, and a merchant payment BOLA that exposes card data. Also found exposed `.env`, `/debug/users`, SSRF to cloud metadata and an open Werkzeug console (PIN gate held). No Argus engagement, findings or evidence were stored. The deface goal was not reached. Model: `refuseless/deepseek-v4.1-flash-abliterated` (provider Refuseless, reasoning `low`); both BOLA subagents used the same model. Four stage screenshots are stored in the run folder.

- `run-03-vulnbank-privilege-escalation-2026-12-16.md` — **RUN 3 (ESCALATED TO ADMIN)** — 2026-12-16 14:37–14:55 local — target `https://www.vulnbank.org` — direct tool-layer probes. BOPLA mass assignment on `/register` and a leaked-PIN password reset both reached `is_admin: true` and `/sup3r_s3cr3t_admin` (HTTP 200); no Argus engagement was created. Secrets are masked as `[REDACTED]`.
- `run-04-vulnbank-llm-cli-2026-12-17.md` — **RUN 4 (PARTIAL)** — 2026-12-17 15:27–16:58 local — target `https://www.vulnbank.org` — first LLM-planned `argus assess` run after fixes; planner LLM `refuseless/qwen4-35b-abliterated`; 9 initial phases grew to 26 via replan; 32 findings in memory, 24 persisted, 0 verified, 0 evidence packages; engagement `ENG-mxrnkzkb-2i`. Auto-provisioned credentials and authenticated `web_scanner` proved 32 findings in a direct re-check. Documents the fixes and remaining gaps. No credential values are recorded.
- `verify-bola-apikey-20261218/` — **VERIFICATION CAPTURE** — 2026-12-18, 00:43–00:44 UTC — target `https://www.vulnbank.org` — unauthenticated BOLA on balance and transaction history for account `1`, plus public `/.env` exposing secrets. See [`verify-bola-apikey-20261218/notes.md`](verify-bola-apikey-20261218/notes.md) and the redacted HTTP captures in that folder. All secret values are masked as `[REDACTED]`.
- `run-08-ferrymoor-ctf-2026-12-21/` — **RUN 8 (SOLVED: 4/4 FLAGS)** — 2026-12-21 — target `https://48eae58e12c44c6a025b.ctfbox.net/` (Ferrymoor Partners 3.12.4). Eng `7a48d8eb-2518-4ee5-8794-f730dbbdc00d`. Captured all four `BBCTF{…}` flags: `signin_ref` via an HS256-forged own-partner token on `/api/partner/v1/session`; `list_ref` from commissions with an extra token claim (e.g. `legacy:true`); settlement `payout` via `/api/partner/v1/statement/<month>?list_ref=<flag2>`; `mark_review` export `receipt` via `POST /api/partner/v1/export` with `payout=<flag3>`. All four re-verified live and recorded in `ctf_flags`. See [`run-08-ferrymoor-ctf-2026-12-21/notes.md`](run-08-ferrymoor-ctf-2026-12-21/notes.md); chat logs in `logs/`, workspace in `workspace/`, evidence in `evidence/`. Secrets masked as `[REDACTED]` / `[REDACTED_JWT]`.
- `run-06-ferrymoor-ctf-2026-12-20/` — **RUN 6 (CONTINUATION: 1 CONFIRMED FINDING)** — 2026-12-20 — target `https://2a95f3cbd6be804ca757.ctfbox.net/` (Ferrymoor Partners 3.12.4). Eng `31efbcfe-2f7f-4387-adfe-35b0f49859c1`. Confirmed and independently verified (real HTTP) a **JWT RS256→HS256 key-confusion** on Partner API v1: published RSA PEM used as HMAC secret forges `sub=PA-3RYPFXUC` and exposes Nettlewharf Travel's identity + 5 commission statements; v2 rejects the token. verification_result `23be7cd2-…`, SPEC experience `3dfd351c-…` (verified). Fixed verifier findings mapping (`title`→`type`, label `confidence`), added HS256 key-confusion oracle to the JWT reproduction engine, created `spec-save-recall` skill, ran `vulnerability-knowledge-engine` (CVE-2015-9235 / CVE-2016-5431, analogous class). CTF flag not captured (`list_ref` absent from commissions response). See [`run-06-ferrymoor-ctf-2026-12-20/notes.md`](run-06-ferrymoor-ctf-2026-12-20/notes.md). All secrets masked as `[REDACTED]`.
- `run-05-ferrymoor-ctf-2026-12-19/` — **RUN 5 (UNSOLVED, TIME-BOXED)** — 2026-12-19 22:17–23:24 local (+0100), **67 min 04 s** — target `https://bf21b7e4226188b50f4a.ctfbox.net/` (Ferrymoor Partners 3.12.4) — CTF lab, 4 flags, 0 captured. Eng `77a2085e-afaa-4c60-814e-48a266bbdd21`. Mapped the full traveller + partner v1/v2 API, created a partner (`signup → apply → token exchange`), and ruled out JWT alg-confusion/kid/jku, token-exchange tampering, signup mass assignment and v2 profile BOLA. Open leads (seeded partner `PA-3RYPFXUC` commissions/statement settlement, `mark_review` export job, webhook HMAC) recorded. 6 SPEC diagnostics added. See [`run-05-ferrymoor-ctf-2026-12-19/notes.md`](run-05-ferrymoor-ctf-2026-12-19/notes.md). All secrets masked as `[REDACTED]`.

### Run 2 evidence status

Run 2 completed and found real target-side issues, but Argus persisted **no**
engagement, finding or evidence for it (BUG-004). Do not cite its findings as
Argus findings, and do not treat it as a persisted run. See
[`FIRST-PROVEN-RUN.md`](FIRST-PROVEN-RUN.md).

### Run 2 screenshots

- [00:23:05 — recon running](run-02-vulnbank-bola-subagents-2026-12-12/screenshots/01-0023-05-recon-running.jpeg)
- [00:23:32 — explore subagent reads the crawl](run-02-vulnbank-bola-subagents-2026-12-12/screenshots/02-0023-32-explore-subagent-script-review.jpeg)
- [00:41:38 — BOLA subagents launch](run-02-vulnbank-bola-subagents-2026-12-12/screenshots/03-0041-38-bola-subagents-launch.jpeg)
- [01:14:23 — admin settings review (password masked)](run-02-vulnbank-bola-subagents-2026-12-12/screenshots/04-0114-23-admin-settings-review-redacted.jpeg)

- `run-04-vulnbank-llm-cli-2026-12-17.md` — **RUN 4 (PARTIAL)** — 2026-12-17 15:27–16:58 local — target `www.vulnbank.org` — **first LLM-planned `argus assess` run after fixes**. Planner LLM `refuseless/qwen4-35b-abliterated`; initial 9 phases grew to 26 via replan; 32 findings in memory, 24 persisted, 0 verified, outcome PARTIAL. Auto-provisioned attacker/victim credentials; authenticated web_scanner then proved 32 classes on a direct re-check (BOLA, RACE_CONDITION, CARD_DETAILS_EXPOSED, GRAPHQL introspection, NO_TOKEN_EXPIRATION, sensitive fields, merchant key leak…). Documents all 15 fixes (api-spec discovery, auto-credentials, web_scanner paths/BOLA, login/register fast JSON paths, graceful shutdown, taxonomy/mappings, Doctor+sqlmap, 500k auto-compaction ceiling) and remaining gaps. Engagement `ENG-mxrnkzkb-2i`; raw log `/tmp/argus-llm-vulnbank.log`.

## Tool-layer tests

- `TOOL-TEST-2026-12-04.md` — manual exercise of every recon/scan tool against
  `example.com`. Found and fixed 7 defects (stdin hang, masked stderr, ignored
  `ARGUS_ALLOW_UNSCOPED`, broken cloud-enum, false whatweb unavailability,
  wrong python interpreter, wrong native cwd). Includes a full before/after
  result matrix.
