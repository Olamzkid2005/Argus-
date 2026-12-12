# First proven run — evidence record (2026-12-12, Phase 11)

This is the canonical record of Argus's first live-testing milestone and of what
the artifact store can actually prove about it. It replaces chat summaries and any
earlier agent report as the starting point for verification.

**Read the "What is not proven" section before citing any number here.** The
first milestone is a *persistence* milestone: Argus stored findings and a report
for a real engagement. It is not yet a *verification* milestone — nothing in the
record below was independently verified.

## Runs at a glance

| Run | Date (local +0100) | Target | Engagement | Persisted findings | Verified | Evidence artifacts | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 — TUI assessment | 2026-12-02 23:31–23:39 | `https://www.vulnbank.org/` | `ENG-mx6pa12j-29` | 108 in `report.md`; 45 rows observed in the decrypted DB during the run | **0 of 108** | **0** — no evidence packages, no `~/.argus/evidence` | TUI crash at phase 5/18 |
| 2 — BOLA hunt | 2026-12-12 00:19–01:37 | `https://www.vulnbank.org` | **none** | **0** | 0 | **0** | Session completed; nothing persisted |
| 3 — post-remediation live run | — | — | — | — | — | — | **Never run** |

Run 2 is documented in
[`run-02-vulnbank-bola-subagents-2026-12-12.md`](run-02-vulnbank-bola-subagents-2026-12-12.md).
It is the most technically productive run and the least provable one: the operator
saw real target behaviour, but Argus recorded none of it (BUG-004, fixed after).

## Run 1 — the first persisted run

| Field | Value |
| --- | --- |
| Session | TUI session, local SQLite `~/.argus/argus.db` |
| Engagement | `ENG-mx6pa12j-29` |
| Target | `https://www.vulnbank.org/` |
| Authorized scope | `https://www.vulnbank.org:443` (single host) |
| Start | 2026-12-02T22:31:22Z (engagement created) |
| End | 2026-12-02T23:29:09Z (last persisted update); TUI fatal crash at ~23:39 local |
| Planner model | `refuseless/deepseek-v4.1-flash-abliterated-fast`, reasoning on |
| Phase progress | 4/18 phases complete (~22%); phase 5 `replan-vulnerability_scanning` in flight at crash |
| Interface | Argus TUI free-form path (pre-BUG-004: no engagement binding, no evidence write) |

### Tools actually executed

Recorded in `RUN-01-REPORT.md`: httpx, whatweb, amass, subfinder, katana, wafw00f,
gau, dnsx, testssl, ai-surface, plus the recon/scan phases driven through the
engagement pipeline. The engagement's `tool_execution_log` **was empty** (0 rows);
the tool inventory above is reconstructed from the session transcript, not from a
persisted execution journal. Treat it as narrative, not as a verified tool list.

### Findings

- `report.md` (persisted, 53,475 bytes): **108 findings** — 0 critical, 7 high,
  19 medium, 10 low.
- The in-run inspection in `RUN-01-REPORT.md` counted **45 finding rows** in the
  decrypted engagement DB. The two numbers are not reconciled anywhere, and the
  later 108-finding report is the artifact that survived. Neither number is
  independently reproducible today (see "Evidence integrity").
- Finding IDs are not preserved in any committed artifact. The persisted report
  names a handful (`find-alterx-…`, `find-uncover-…`), and the engagement DB that
  holds the rest is encrypted with a key this host no longer holds.

### Evidence artifact references

**None.** The persisted report states it directly:

```
## Proof ledger
- Verified outcomes: 0 of 108
- Evidence linked: 0 packages, 0 artifacts
- Proof outcomes: reproduced 0, suspected 0, inconclusive 0, ... unverified 108
```

`~/.argus/evidence` did not exist at any point during this run.

### Independent verification

**None.** No finding in the record has a verification result, a verification
contract, a verifier identity or a reproduction artifact. The run predates the
verification-provenance contract, so `CONFIRMED`/`VERIFIED` never appears.

### Report generation

Succeeded and persisted: `~/.argus/engagements/ENG-mx6pa12j-29/report.md`, written
2026-12-03T00:29:09Z by the engagement report pipeline. This is the only
machine-produced evidence that survives, and it is a *self-assessment* of the run.

### Known failures and limitations

1. The TUI crashed in `scan.tsx` with `TextNodeRenderable only accepts strings`;
   the backend was orphaned mid-phase.
2. The engagement was left `RUNNING` in the backend; it was later set to
   `INTERRUPTED` by hand and is `PARTIAL` in `argus.db` today.
3. No engagement binding for free-form tool calls, so no evidence was written
   (BUG-004).
4. `testssl` reported a clean negative with no handshake; `ai-surface` missed
   `/static/openapi.json` (BUG-001, BUG-002).
5. `tool_execution_log` held 0 rows, so the execution journal was unrecoverable.
6. Zero verified findings. Nothing in this run should be described as confirmed.

## Evidence integrity

What exists on the operator's machine, with the hashes needed to detect drift:

| Artifact | Path | Size | SHA-256 | Readable by Argus today |
| --- | --- | --- | --- | --- |
| Engagement report | `~/.argus/engagements/ENG-mx6pa12j-29/report.md` | 53,475 B | `b1d93aae98427c922a492091b9740a8189b0490a9bd80a7f89d3484f75b94919` | Yes (plain text) |
| Encrypted engagement DB | `~/.argus/engagements/ENG-mx6pa12j-29/engagement.db` | 901,165 B | `250dd8f977ba1a4f1ff5981f9b02dedfe59cfb551045eb4de13c2a66836e9cb4` | **No** |

The encrypted DB was written before the master key was re-initialised on
2026-12-12 (see
[`docs/live-testing/2026-12-12-backend-capability-check.md`](../docs/live-testing/2026-12-12-backend-capability-check.md)).
The current key cannot decrypt it, and `argus report ENG-mx6pa12j-29` therefore
returns `total_findings: 0`. The rows are not lost — the bytes are intact and
hashed above — but they are **not currently retrievable through the product**.
Recovering them requires the original master key, which is the operator's to
produce; this repository cannot reconstruct it.

### What is not proven

- **No verified finding exists** for any live run. The milestone is persistence.
- The 45-row / 108-finding discrepancy is unresolved.
- Run 2's target-side findings (BOLA, SSRF, `.env`, debug console) are real
  operator observations with no persisted evidence and no verification record.
  They are written up in the run-2 report and must not be cited as Argus findings.
- The BUG-004 chain (engagement → evidence → finding upsert → report) has **never
  run live**. Its validation is synthetic only: `tests/test_run_engagement.py` and
  the Phase 11 additions. The next live run is what turns that into a proven path.

## Reproducing the checks in this record

Run these on the operator's machine; none of them mutate data.

```bash
# Hashes
shasum -a 256 ~/.argus/engagements/ENG-mx6pa12j-29/report.md \
              ~/.argus/engagements/ENG-mx6pa12j-29/engagement.db

# The persisted report's own verification claim
grep -A3 "^## Proof ledger" ~/.argus/engagements/ENG-mx6pa12j-29/report.md

# What the product can retrieve today (expect total_findings: 0, see above)
cd argus-workers && python -m cli.main report ENG-mx6pa12j-29 --format json -o /tmp/run01.json
python -c "import json;print(json.load(open('/tmp/run01.json'))['total_findings'])"

# Engagement row state
sqlite3 ~/.argus/argus.db "select id,target,status from engagements where id='ENG-mx6pa12j-29';"
```

## Redaction

No credential, token, password, session cookie or unredacted secret appears in
this record or in the run reports. Run 2 masks every value it quotes; the raw
values remain only in the operator's session database and must not be copied into
the repository.
