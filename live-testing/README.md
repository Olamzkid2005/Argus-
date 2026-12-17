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
