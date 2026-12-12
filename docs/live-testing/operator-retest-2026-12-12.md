# Operator retest instructions — post-Phase-11 (2026-12-12)

Purpose: turn the remediation fixes that are only proven by tests into fixes
proven by a live run. Nothing here asks you to attack a target you are not
already authorized to test, and nothing here is intrusive.

## What is proven, and how

| Defect | Proven by unit test | Proven by integration test | Needs a live retest |
| --- | --- | --- | --- |
| BUG-001 `ai-surface` misses spec paths | yes | no | **yes** |
| BUG-002 `testssl` false clean negative | yes | no | **yes** |
| BUG-004 run has no engagement/evidence | yes | yes (synthetic store) | **yes** — never run live |
| BUG-005 `task` stays `running` | yes | yes | no (reproducible locally) |
| BUG-007 SPEC loses operator meaning | yes | yes | optional |
| BUG-008 persisted scope bypass (issue #36) | yes | yes (real PostgreSQL) | no |
| BUG-009 failed attachment exits 0 | yes | yes | covered by the BUG-004 retest |

A synthetic test proves the code path. Only a live run proves the path against a
real target, a real tool binary and a real store. Do not record a live validation
from a pytest result.

Use a target you are explicitly authorized to test. The previous runs used the
public lab `www.vulnbank.org`; keep it to read-only recon unless your engagement
letter says otherwise. Do not repeat the upload, SSRF or debugger steps from run 2.

## Before you start

```bash
cd argus-workers && python -m cli.main health   # or: argus doctor
ls ~/.argus/evidence 2>/dev/null || echo "no evidence root yet (expected before the first post-fix run)"
```

Record, in the run note: date, target, authorized scope, model, and the run's
`ENG-` id once it exists.

## Retest 1 — BUG-004 / BUG-009: the engagement, evidence and findings chain

This is the important one. It has never run live.

1. Start a fresh TUI run against the authorized target and let one recon tool
   finish (for example `httpx` or `ai-surface`). Note the time.
2. Confirm the engagement was opened once and recorded:

   ```bash
   cat ~/.argus/run-engagement.json
   sqlite3 ~/.argus/assessments/assessments.db \
     "select id,target,status,org_id from engagements order by rowid desc limit 3;"
   ```

   Expected: one new engagement for the target; `org_id` is non-empty.
3. Confirm the tool's evidence file exists and its findings are stored:

   ```bash
   ls -la ~/.argus/evidence/<ENGAGEMENT_ID>/
   sqlite3 ~/.argus/assessments/assessments.db \
     "select type,severity,endpoint,json_extract(evidence,'$.evidence_file') from findings where engagement_id='<ENGAGEMENT_ID>';"
   ```

   Expected: one file per tool invocation; every `evidence_file` path exists on
   disk; no row has an empty reference.
4. Confirm the report retrieves those findings:

   ```bash
   cd argus-workers && python -m cli.main report <ENGAGEMENT_ID> --format json -o /tmp/rt.json
   python -c "import json;d=json.load(open('/tmp/rt.json'));print(d['total_findings'])"
   ```

   Expected: the count matches the rows from step 3 — not 0. (Run 1's 0 was the
   pre-fix store split plus an unreadable encrypted DB.)
5. Run a second tool for the same target. Expected: the **same** engagement id,
   a second evidence file, and no duplicate finding rows.

Pass criteria: one engagement, one evidence file per tool, every reference
resolves, report count equals stored count, second tool reuses the engagement.

## Retest 2 — BUG-001: `ai-surface` finds `/static/openapi.json`

1. Run `ai-surface` against the target.
2. Expected: the tool reports a discovered spec (for the previous target,
   `/static/openapi.json`) instead of "no openapi.json".
3. If nothing is found, the negative message must now name every path it checked,
   including `/static/openapi.json`, `/api/openapi.json` and `/swagger.json`.

Pass criteria: the spec is reported when present; a negative lists the probed paths.

## Retest 3 — BUG-002: `testssl` does not call "no handshake" a clean negative

1. Run `testssl` against a host that does not complete a TLS handshake (an
   `http://`-only service, or a port with no TLS).
2. Expected: a `TESTSSL_INCONCLUSIVE` result — severity `info`, confidence `low`,
   with the limitation stated in the description.
3. Run it against a host with a working handshake. Expected: a normal result, not
   inconclusive.

Pass criteria: "the check did not run" and "the check was clean" are different
outputs.

## Retest 4 — BUG-007: SPEC keeps the operator's meaning (optional)

Only if SPEC is enabled in your environment (`ARGUS_FF_SPEC_SELF_LEARNING=1`).

```bash
cd argus-workers
python -m cli.main spec remember --phrase "upload my picture" \
  --meaning "takeover: deface the homepage using the upload path" \
  --engagement-id <ENGAGEMENT_ID>
python -m cli.main spec recall "put my picture on the site" --engagement-id <ENGAGEMENT_ID>
python -m cli.main spec stats
```

Pass criteria: `SPEC updated`, the recall shows the `<spec_operator_intent>` block
with your meaning, and `stats` counts an `intent` — never an `experience`, and
never an authorization.

## Retest 5 — BUG-005: no `task` left running after a close

1. Start a subagent (`task`) that takes a while.
2. Kill the TUI while it runs (`Ctrl-C` twice, or close the terminal).
3. Reopen the TUI and open the session.

Pass criteria: the task shows as interrupted/failed, not still running; the
session does not offer to "continue" a task that never returned. This one is
already reproducible without a target, so it is optional in the live pass.

## What to record

For each retest, write into `live-testing/`:

- date, target, authorized scope, engagement id;
- the exact commands and their output;
- pass/fail per criterion, with the reason;
- anything inconclusive (say "inconclusive", not "pass").

Do not paste credentials, tokens, cookies or unredacted target secrets into the
repository. If the run exposes secrets (run 2 did), mask them and say so.
