# Investigation Integrity & Autonomous Execution Programme

Date: 2026-12-20
Branch: `feat/investigation-integrity-programme`
Base: `7e8815cb`

## Purpose

This programme closes the failures found in the Ferrymoor forensic review
(`reports/ferrymoor-forensic-review-2026-12-20.md`). The goal is that an
investigation keeps its evidence, state, objectives and rate budget across
subagents and restarts, and never reports a confirmed result as unverified.

## Workstreams delivered

| # | Failure addressed | Change | Commit |
|---|---|---|---|
| W1 | Subagent results were lost after a foreground timeout or restart | `task` persists and returns child results through the durable job journal; running children stay reachable; child status and final answer are also written to the engagement `subagent_results` table | `4bf41397` |
| W3 | Redaction rewrote `Authorization` literals and broke executable tool input | Redaction keeps executable syntax intact and execution uses the original event payload. The persisted session copy is a syntax-preserving redacted copy, not the raw bytes; masking is pattern-based and does not enforce a file/env-only secret rule | `fd600915` |
| W4 | A CONFIRMED verification left the finding row `UNVERIFIED/verified=0` | Verifier verdicts update the original finding row and keep the SQLite `verified` flag in sync; later scanner reports cannot erase a proof | `88f26850` |
| W2 | CTF objective was lost and flags were not tracked | Durable CTF ledger (`ctf_objectives`, `ctf_flags`, migration 062) with one tracked item per flag, proof required for capture, flag TODOs in the brief, broader `find/locate N flags` objective detection, stored `flag_format` and format inference from captured values | `6e1282a9` |
| W5 | `(finding.evidence ?? []).reduce is not a function` crashed automated assessment | Normalizer, workflow runner and browser proof coerce non-array evidence to arrays | `936637ca` |
| W6 | Skills/SPEC were not automatic; SPEC tenant routing failed; graph started with 0 assets | Brief recalls SPEC experiences with tenant routing fixed, returns skill guidance, hydrates assets/hypotheses/findings from local state, and adds suggested TODOs; the TUI now injects a bounded brief with SPEC recall and skill guidance into the system prompt before recon | `ac82eee7` |
| W7 | Hypotheses and tool outcomes were not persisted | `persist_hypotheses`, durable hypothesis upsert, durable `tool_run_outcomes` rows, zero-finding runs attached, and `outcome_class` covers `TESTED_NO_FINDINGS`, `TESTED_AND_NEGATIVE`, `FINDING`, `VERIFIED_FINDING`, `EXECUTION_FAILED`, `BLOCKED_BY_DEFENSE`, `VERIFIER_UNSUPPORTED` and `INCONCLUSIVE` | `1db464a8` |
| W8 | Subagents shared one IP bucket without a shared budget; origin/edge responses were confused | Durable per-engagement SQLite rate budget shared across Python and TUI shell commands, engagement-aware backpressure, streaming backpressure, and response provenance (`origin`, `edge`, `challenge`) recorded in tool results, evidence and shell metadata | `6aef518e` |
| W9 | Run 7 spent 39 minutes on one blocked lead with no strategy change | Durable progress fingerprint (`investigation_progress_snapshots`, migration 063); repeated unchanged briefs raise a stagnation advisory and a "Strategy change" TODO; free-form sessions also detect repeated identical or near-identical tool calls and inject a bounded stagnation warning | `81db2994` |
| W10 | No model of application components or their dependencies | Brief builds a bounded dependency model from findings, endpoints, hypotheses, graph assets and relationships; it now also extracts business objects, identities, auth/role fields, explicit `depends_on`, related endpoint chains and URLs in hypotheses; endpoint path hierarchy is persisted as graph relationships | `81db2994` |

## Key behaviours

- **Verification:** `attach_run` keeps the original finding row, writes the
  verifier status/evidence and sets `verified=1` only for CONFIRMED results.
  A later scanner re-report does not downgrade it.
- **CTF:** `flag-1 .. flag-N` are durable across restarts. A capture requires
  a value and an evidence reference; verified findings are not flags.
- **SPEC/skills/graph:** the brief attempts SPEC recall for the engagement
  tenant, returns applicable skill guidance, and hydrates the graph from
  findings and hypotheses before showing counts.
- **Rate governance:** all agents for one engagement share one rate window and
  backpressure state in `~/.argus/rate-budget.sqlite` (override with
  `ARGUS_RATE_BUDGET_DB`). If the shared store fails, the existing in-process
  limiter remains the fallback. No engagement id keeps the legacy per-host
  limiter.
- **Provenance:** response classification is metadata-only and advisory. It
  records layer (`origin`, `edge`, `challenge`), `origin_reached`,
  `edge_reached`, `challenge`, and a short marker. It never changes scope or
  approval decisions.
- **Stagnation:** the brief stores a fingerprint of findings, flag states,
  assets and hypotheses. After at least 3 checks and the review window
  (default 300 s, `ARGUS_STAGNATION_REVIEW_SECONDS`), an unchanged engagement
  gets a high-priority strategy-change TODO. New evidence resets the window.
  In free-form sessions, three identical completed tool calls, four calls that
  differ only by ids/numbers, or six consecutive calls of the same tool add a
  synthetic `<stagnation_warning>` reminder.
- **Application model:** each endpoint depends on its parent path, up to its
  host; finding types link to observed endpoints; findings and evidence add
  object, identity, explicit dependency, related endpoint and chain edges;
  hypotheses link to target objectives and to URLs named in their description;
  graph assets and relationships add `runs_on`/related edges. Output is bounded
  (120 components, 240 dependencies).
- **Subagent results:** the durable job journal stores status and result, and
  the engagement DB `subagent_results` table stores task id, parent session,
  agent, objective, status, output and error (wired from `tool/task.ts`).
- **Pre-recon brief:** in Argus mode the system prompt includes a bounded,
  cached SPEC/skill/CTF/hypothesis brief loaded before the first model step;
  `ARGUS_AUTO_BRIEF=0` disables it and failures are non-fatal.

## Compatibility and safety

- Existing scope, authorization, tenant, evidence and approval controls are
  unchanged.
- New SQLite tables are additive and created lazily through `_ensure_tables`.
- PostgreSQL migrations 062, 063 and 064 are additive and idempotent.
- Shared rate budgeting and response provenance are advisory/rate controls;
  they do not authorize any new target or action.
- Redaction preserves executable syntax but is not a guarantee that stored
  session copies match raw bytes or that every secret is masked.

## Tests

New and updated tests cover each workstream (see
`docs/reports/investigation-integrity-acceptance-matrix.md` for the mapping).

Focused Python checks (`argus-workers`):

```bash
/Users/mac/Documents/Argus-/argus-workers/.venv/bin/python -m pytest \
  tests/test_ctf_ledger.py \
  tests/test_run_intel_brief.py \
  tests/test_run_engagement.py \
  tests/test_progress_and_app_model.py \
  tests/test_engagement_rate_budget.py \
  tests/test_investigation_integrity_integration.py \
  tests/test_verification_contract.py \
  tests/test_integrity_gap_closure.py -q
```

Focused TypeScript checks (run from each package directory; the repo blocks
running bun test from the Argus-Tui root):

```bash
cd Argus-Tui/packages/core
bun test test/util/redaction.test.ts

cd ../opencode
bun test test/session/secret-persistence.test.ts \
  test/session/stagnation-reminder.test.ts \
  test/background/durable-job-journal.test.ts \
  test/tool/task.test.ts \
  test/tool/shell.test.ts \
  test/argus/unit/reporting/normalizer.test.ts \
  test/argus/unit/argus-intelligence.test.ts \
  test/argus/unit/auto-brief.test.ts \
  test/argus/unit/rate-budget.test.ts
```

## Limitations and follow-up

- The PostgreSQL-backed brief test and other Postgres tests skip in this
  environment because `pgserver` is unavailable and no reachable
  `DATABASE_URL` is configured. Migration 062/063 SQL was not executed
  against a live PostgreSQL server here.
- No live target test (Ferrymoor or other) was run for this programme. All
  verification is unit/integration tests with fixtures and local SQLite.
- Redaction cannot prove that an arbitrary secret string is not present in
  free-form text; it masks known credential keys/patterns. Persisted session
  copies are redacted, execution uses the original payload, and the
  file/env-only secret rule is not enforced.
- Stagnation is advisory: it adds a TODO, brief field or synthetic reminder
  but does not stop an agent or forcibly change its plan.
- The application dependency model is inferred from existing findings,
  hypotheses and graph state; it is not a source-code call graph or a
  package/SBOM dependency resolver.
- The shared rate budget uses a local SQLite file per machine; a multi-host
  deployment needs a shared store for global coordination.
