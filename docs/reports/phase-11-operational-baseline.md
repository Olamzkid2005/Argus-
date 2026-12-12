# Phase 11 — First proven run closure and operational reliability

Engineering report. Branch `fix/phase-11-reliability-baseline`, draft PR #89.
Every claim below is tied to a command, a test id or a hash. Where something was
not executed, it says so.

## 1. Exact commits

| | SHA |
| --- | --- |
| Starting master (verified against `git ls-remote origin refs/heads/master`) | `c52084bd855391199623313f9ec7cbcb7ddf554d` |
| First code commit | `54e6cecc` fix(scope): persisted scope decisive (issue #36) |
| Second | `b61a4268` test(autonomy): verification provenance with a real contract |
| Third | `6e1cda38` fix(session): interrupt tool parts (BUG-005) |
| Fourth | `5641e4b2` fix(engagement): failed attachment visible (BUG-004/009) |
| Fifth | `0686b08c` docs(live-testing): first proven run + baseline |
| Final code tip (CI green) | `cc7c3d7ea9b87d5ebf3b01e74a6346d76f7fcf5f` |
| This report | the commit that adds this file (docs only) |

No force pushes. No master history was rewritten. The branch is 6 commits ahead
of `c52084bd` and not merged.

## 2. Branch and integration state

- Branch: `fix/phase-11-reliability-baseline`, pushed, tracking `origin/`.
- Draft PR: [#89](https://github.com/Olamzkid2005/Argus-/pull/89), `mergeable=MERGEABLE`, **not merged**.
- Worktrees under `.worktrees/` and the operator's other branches were not
  touched; the working tree was clean at `c52084bd` before the branch was cut.

## 3. Files modified and why

| File | Why |
| --- | --- |
| `argus-workers/orchestrator_pkg/engagement/engagement_service.py` | One `parse_persisted_scope`; `load_authorized_scope` reads the authoritative column first (BUG-008 / #36) |
| `argus-workers/tools/effective_scope.py` | The resolver reads the same three locations with the same parser |
| `argus-workers/tools/tool_runner.py` | The scope gate uses the same parser, so gate and resolver cannot disagree |
| `argus-workers/tools/scripts/delegate_shim.py` | Exit 3 when the scan succeeded but the run could not be persisted (BUG-009) |
| `Argus-Tui/.../tool/argus-tools.ts` | Map exit 3 to a success carrying the reason, in the sync and async paths |
| `Argus-Tui/.../session/interrupted-parts.ts` (new) | Startup repair of orphaned `running`/`pending` tool parts (BUG-005) |
| `Argus-Tui/.../session/session.ts` | Run the repair once per process at Session layer construction |
| `tests/test_scope_persisted_engagement.py` (new) | Issue #36 acceptance, real PostgreSQL |
| `tests/test_persisted_scope_parser.py` (new) | The same readers without a database, for CI coverage |
| `tests/test_run_engagement.py` | Attach-failure visibility, evidence integrity, idempotent upsert |
| `tests/test_autonomy_workflows_integration.py` | Persisted-scope contract, real verifier identity, negative provenance guard |
| `test/argus/unit/tool/argus-tools.test.ts` | Exit-3 contract in both invocation paths |
| `test/session/interrupted-parts.test.ts` (new) | BUG-005 lifecycle states |
| `live-testing/FIRST-PROVEN-RUN.md` (new) | Canonical evidence record |
| `docs/live-testing/operator-retest-2026-12-12.md` (new) | Operator retest matrix |
| `docs/reports/remediation-ledger.md` | BUG-005 closed; BUG-008, BUG-009 added; BUG-004 updated |
| `docs/testing/test-inventory.md` | Regenerated |
| `README.md`, `live-testing/README.md` | Point at the evidence record; state persistence ≠ verification |

## 4. Bugs fixed

- **BUG-008 / issue #36 — a persisted scope was invisible.** Three readers
  disagreed about where the scope lives; only `ToolRunner` read the
  `authorized_scope` column. Reproduced on a real row before the fix:
  `source=explicit_unscoped_override, authorized=True` while a scope was on the
  engagement. One parser, one precedence, all readers. Enforcement is only
  stricter (it adds denials).
- **BUG-009 — a failed persistence step exited 0.** The shim now returns 3 and
  the runner surfaces the reason as a success-with-issue, so the operator and the
  model can see that a run was not recorded.
- **BUG-005 — `task` parts stayed `running` after a kill.** Startup repair marks
  orphaned parts interrupted (`error` + `metadata.interrupted`), never completed.
- **Pre-existing red Workflow C.** The test predated the verification-provenance
  contract and could not pass; fixed in test data with a real catalogue contract,
  plus a negative test that the guard still refuses scanner-only proof.

## 5. Regression tests added

| Test | Covers |
| --- | --- |
| `tests/test_scope_persisted_engagement.py` (15) | #36: in-scope allowed, out-of-scope denied, missing scope fails closed, override cannot bypass a persisted denial, removing the scope removes the authorization, readers agree |
| `tests/test_persisted_scope_parser.py` (26) | Parser branches and both readers, no database |
| `tests/test_run_engagement.py` (+4) | Exit 3 on attach failure, no-engagement exit 0, every `evidence_file` resolves, re-attach upserts one row |
| `tests/test_autonomy_workflows_integration.py` (+1) | Scanner proof without a verifier identity is not CONFIRMED; Workflow C uses a real contract |
| `test/argus/unit/tool/argus-tools.test.ts` (+4) | Exit 3 success-with-reason (sync + async + model-facing), exit 2 still fails |
| `test/session/interrupted-parts.test.ts` (5) | running/pending → interrupted, live part untouched, completed untouched, idempotent |

## 6. Exact test results

Environment: macOS, project venv (`argus-workers/.venv`, Python 3.13), local
PostgreSQL 5432, `ARGUS_ALLOW_UNSCOPED` removed from the environment for every
run below. Bun 1.3.14.

| Suite | Command | Result |
| --- | --- | --- |
| Persisted scope (real PG) | `pytest tests/test_scope_persisted_engagement.py` | **15 passed** |
| Scope parser (no DB) | `pytest tests/test_persisted_scope_parser.py` | **26 passed** |
| Run engagement + shim | `pytest tests/test_delegate_shim.py tests/test_run_engagement.py tests/test_scope_persisted_engagement.py` | **94 passed** (146 s) |
| Autonomy workflows (real PG) | `pytest tests/test_autonomy_workflows_integration.py` | **6 passed** (was 1 failing on master) |
| testssl + workflows + CLI + spec CLI | `pytest tests/test_testssl.py tests/test_autonomy_workflows_integration.py tests/test_cli.py tests/test_spec_cli.py` | **90 passed** |
| Scope regression batch | `pytest tests/test_effective_scope.py test_scope_validator.py test_scope_fail_closed.py test_scope_integration.py test_resume_scope_authorization.py test_orchestrator_scope.py` | **177 passed** |
| Tool runner / scope authority | `pytest tests/test_tool_runner.py test_execution_scope_authority.py test_run_scope_publication.py test_scope_internal_target_policy.py test_agent_pipeline_integration.py test_review_failclosed.py` | **176 passed** |
| Engagement / CLI / MCP | `pytest tests/test_engagement_service.py test_engagement_repository.py test_mcp_bridge.py test_phase4_cli_scope_memory_commands.py test_cli_compliance.py test_spec_identity.py` | **115 passed** |
| SPEC local suites | `pytest tests/test_spec_agent_integration.py test_spec_intent.py test_spec_staleness.py test_spec_verification_provenance.py test_spec_cross_engagement.py test_spec_tenant_isolation.py test_spec_production_integration.py` | **66 passed** |
| SPEC all local | `pytest tests/test_spec_*.py -m "not requires_db"` | **126 passed, 12 skipped** |
| SPEC PostgreSQL live | `ARGUS_TEST_DATABASE_URL=…/argus_phase11_spec_test pytest tests/test_spec_postgres_live.py` | **12 passed** |
| TUI unit batch | `bun test interrupted-parts session argus-tools argus-tools-headsup commands-spec` | **80 passed** |
| Typecheck | `bunx tsgo --noEmit` (packages/opencode) | clean |
| Lint (JS) | `oxlint` on changed/new files | 0 errors |
| Lint (Python) | `ruff check` on changed/new files | clean |
| Inventory | `python scripts/test_inventory.py --check` | exit 0 |
| Diff coverage (local) | `diff-cover /tmp/cov.xml --compare-branch origin/master --fail-under=60` | **84%** |

CI on `cc7c3d7e` — **16 run, 16 passed, 2 skipped by design**:
`unit (linux)`, `typecheck`, `lint (javascript)`, `smoke`, `Python Workers (ruff)`,
`(tests)`, `(graph repository, PostgreSQL)`, three randomized collection-order
jobs, `full-suite (ubuntu)` (includes the 60% diff-coverage gate),
`YAML validation`, `NPM lockfile`, `Tool definitions`.

Two honest notes:

1. The **first** CI run of this branch failed `unit (linux)` with 15 `ConfigDialog`
   tests timing out at exactly 30 s each, and failed `full-suite` on the diff
   coverage gate (40% < 60%) because CI excludes `requires_db`. The coverage
   failure was real and was fixed by adding `test_persisted_scope_parser.py`. The
   `ConfigDialog` failure did not reproduce locally (14 passed in 4.5 s) and passed
   on re-run of the same commit (3m41s); it matches the documented Linux TUI
   termination issue in `docs/testing/tui-unit-ci-termination.md`. It is recorded
   as a flake, not as a fix.

   A **second** `unit (linux)` failure occurred on commit `5ef191f9`, whose only
   delta from the green `cc7c3d7e` was this Markdown report. That job reported
   `failure` with null `startedAt`/`completedAt`, a 47-minute wall time and no
   failed step — a runner loss, not a test failure. It passed on re-run (4m17s).
   The reruns, not any code change, are what made the job green, and that is
   stated rather than hidden.
2. **Skipped suites:** `Python Workers (DB/Redis/E2E full suite)` and
   `(fixture full matrix)` are `skipping` by workflow design on pull requests.
   `requires_db` suites are excluded from every Python job, so at the time of
   that run the #36 and workflow proofs were local-only.

   **Superseded by the review remediation (section 14):** the new
   `Python Workers (persisted scope, PostgreSQL)` job now runs
   `test_scope_persisted_engagement.py` and
   `test_autonomy_workflows_integration.py` in CI, so this gap is closed and the
   P1/P2 work in section 14 is covered by a permanent gate.

## 7. Engagement persistence validation (BUG-004)

| Criterion | Result | Evidence |
| --- | --- | --- |
| One run uses one engagement identity | PASS | `test_a_run_reuses_one_engagement_and_never_forks`; `engagementForRun` caches per target and honours an explicit `ARGUS_ENGAGEMENT_ID` |
| All child executions use the correct id | PASS | `bindRunEngagement` passes `--engagement-id` to the shims and `ARGUS_ENGAGEMENT_ID` to every child; `test_delegate_shim_attaches_the_run_to_its_engagement` |
| Findings belong to that engagement | PASS | `test_attach_run_stores_every_finding_and_writes_evidence` |
| Evidence files are actually written | PASS | `test_attach_writes_the_evidence_file_before_the_rows_so_evidence_always_resolves` |
| Evidence references resolve to real artifacts | PASS | same test: every stored `evidence_file` is a real file |
| Persistence errors are visible | PASS | BUG-009: exit 3 + reason reaches the operator and the model (`formatRegistryResult`) |
| A failed persistence cannot appear successful | PASS | `test_a_failed_attach_is_reported_and_never_looks_like_a_clean_run` |
| Learning/attach is idempotent | PASS | `test_reattaching_the_same_finding_upserts_instead_of_duplicating` |
| Report retrieves what the run stored | PASS (synthetic) | run writes and `cli.main report` read the same `assessments.db` |

**Live status: never exercised.** This chain has only been proven against a
temporary store. A live run is required; see section 11.

## 8. Evidence integrity validation

| Check | Result |
| --- | --- |
| First run's persisted report exists and is hashed | PASS — `b1d93aae…4919`, 53,475 B |
| Encrypted engagement DB intact and hashed | PASS — `250dd8f9…9cb4`, 901,165 B |
| Findings retrievable through the product | **FAIL** — `argus report ENG-mx6pa12j-29` returns `total_findings: 0`; the DB predates the current master key |
| Any verified finding exists | **FAIL** — the persisted report says `Verified outcomes: 0 of 108` |
| Any evidence artifact exists | **FAIL** — `0 packages, 0 artifacts`; `~/.argus/evidence` does not exist |
| 45-row vs 108-finding discrepancy reconciled | **FAIL** — recorded as unresolved |
| No secret in committed artifacts | PASS — run 2 masks every value; no credential is committed |

This is the most important finding of the phase: the milestone is **persistence**,
not verification, and the first run's rows are not currently readable by the
product. `live-testing/FIRST-PROVEN-RUN.md` states this in full.

## 9. Authorization and scope validation (#36)

| Criterion | Result | Evidence |
| --- | --- | --- |
| In-scope action succeeds | PASS | `test_in_scope_action_succeeds_from_the_persisted_scope` |
| Out-of-scope action denied | PASS | `test_out_of_scope_action_is_denied_by_the_persisted_scope` |
| Missing persisted scope fails closed | PASS | `test_missing_persisted_scope_fails_closed` |
| `ARGUS_ALLOW_UNSCOPED` cannot bypass a persisted denial | PASS | `test_allow_unscoped_cannot_bypass_a_persisted_denial` |
| Test obtains no authorization from the environment | PASS | every test asserts the four env sources are absent |
| Removing the stored scope removes the authorization | PASS | `test_removing_the_stored_scope_makes_the_in_scope_action_fail` |
| No policy weakened to make it pass | PASS | the change only reads an additional authoritative source; it can add denials, never remove one |
| Malformed non-empty persisted scope denies execution | PASS | `test_a_malformed_persisted_scope_denies_execution` (real PostgreSQL) |
| Database read failure denies execution | PASS | `test_a_read_failure_denies_and_does_not_fall_back`, `test_a_read_failure_is_unavailable_not_missing` |
| Override cannot reopen a corrupt or unreadable record | PASS | `test_allow_unscoped_cannot_reopen_a_corrupt_record`, unit equivalents |
| All readers agree on one decision (valid and corrupt) | PASS | `test_all_readers_reach_the_same_authorization_decision` |
| Local SQLite run-scope behaviour unchanged | PASS | `test_run_scope_publication.py`, `test_scope_integration.py`; a local `ENG-…` id is never queried |

Local proof, no override:

```
[no override]              resolve=postgres_authorized_scope authorized=True | inside_blocked=False outside_blocked=True
[ARGUS_ALLOW_UNSCOPED=1]   resolve=postgres_authorized_scope authorized=True | inside_blocked=False outside_blocked=True
```

## 10. SPEC recall and learning validation

### Which paths actually consult SPEC

| Path | Entry point | Recall | Submits outcomes | Note |
| --- | --- | --- | --- | --- |
| Normal ReAct / MCP planning | `mcp_server._agentic_plan`, `_replan`, phase-complete analyser via `_spec_attached` | yes (flag on) | yes | The only production path with SPEC |
| CLI assessment | `cli/cmd/assess.py` → `Orchestrator.run` pipeline phases | no | no | Pipeline phases do not construct a ReActAgent; `reporting/llm_refiner` planning does not attach SPEC |
| Free-form TUI | native tools via `delegate_shim.py` / `argus-tools.ts` | no | no | No SPEC call site exists on this path |
| Subagent (Blitz) | `agent/blitz/agent_runner.py` own loop | no | no | Own loop; no ReActAgent, so no recall |
| `AgentRuntime` | `agent/agent_runtime.py` | yes | yes | A facade no production path uses (already documented in `test_spec_production_integration.py`) |

`SPEC_SELF_LEARNING` (`ARGUS_FF_SPEC_SELF_LEARNING`) remains **default off**; it was
enabled explicitly for the PostgreSQL run. No default was changed.

### Acceptance criteria

| Criterion | Result | Evidence |
| --- | --- | --- |
| Recall at the objective boundary | PASS | `test_recall_is_queried_once_per_objective`; recall keyed on the task before planning |
| Only independently verified outcomes become reusable | PASS | `test_unverified_finding_never_becomes_reusable`, `test_verification_provenance.py` (21 tests) |
| Evidence references belong to the source engagement | PASS | `test_a_foreign_evidence_reference_is_refused` (PostgreSQL) |
| Tenant ownership independently resolved | PASS | `resolve_engagement_tenant` in the learner; `test_spec_tenant_isolation.py`; `test_failure_cannot_stale_another_tenants_experience` |
| Unverified results become diagnostics, not procedures | PASS | `test_inconclusive_outcome_is_not_learned`; diagnostic record kind |
| Operator intent separate from technical verification | PASS | `test_spec_intent.py` — intents are never counted as verification |
| SPEC never grants authorization | PASS | recall packet states it; `test_prohibited_method_never_authorizes`; unauthorized verification is refused in the live PG suite |
| Learning is idempotent | PASS | `test_submission_is_idempotent_in_postgres`, `test_concurrent_identical_submissions_create_one_row` |
| Failed execution does not invalidate a verified procedure | PASS | `test_unrelated_failure_cannot_stale_an_experience`, `test_failure_attributed_to_one_procedure_does_not_stale_a_sibling` |

Validation required an authoritative verification record, so it ran on an
**isolated throwaway database** `argus_phase11_spec_test` (created for the run,
`vector` extension pre-installed, dropped/re-created between runs). The
operator's database was not read or altered. Local SQLite has no authoritative
verification store, and `verification_authority` correctly fails closed there.

**Gap, documented not changed:** the CLI assessment path and the free-form TUI
path do not consult SPEC at all, so an operator who never uses the MCP planner
gets no recall and no learning. Extending coverage is a product decision, not a
reliability fix, and was left out of this phase.

## 11. Remaining live operator retests

Full instructions: `docs/live-testing/operator-retest-2026-12-12.md`.

| Defect | Unit | Integration | Live retest |
| --- | --- | --- | --- |
| BUG-001 `ai-surface` spec paths | yes | no | **required** |
| BUG-002 `testssl` inconclusive | yes | no | **required** |
| BUG-004/009 engagement → evidence → report | yes | yes (synthetic) | **required — never run live** |
| BUG-005 task lifecycle | yes | yes | optional (reproducible locally) |
| BUG-007 SPEC operator intent | yes | yes | optional |
| BUG-008 persisted scope | yes | yes (real PG) | not required |
| BUG-003 command sync set | no test | n/a | not required (static) |
| BUG-006 runpy warning | via `test_cli` | n/a | not required |

No intrusive testing was performed against any external target in this phase.

## 12. Remaining blockers

1. **No verified finding exists from any live run.** The verification contract
   exists and is tested; it has never produced proof on a live target. Until it
   does, "Argus found X" is unproven.
2. **The first run's findings are unreadable through the product** (different
   master key). Only the operator can supply the old key.
3. **The BUG-004/009 chain has no live evidence.** One read-only live run closes it.
4. **Unredacted secrets in the session database** (run 2, P1): bearer tokens,
   JWTs, target `.env`, debugger secret and cloud metadata credentials are stored
   as captured. Not addressed in this phase; it is the highest outstanding
   security-relevant defect.
5. **`bash`/`shell.ts` has no scope gate** (run 2, suspected P2): every tool call
   made through the shell path bypasses `checkNativeScope`. The TUI free-form run
   used 41 such calls. Not addressed here; it needs its own fix and tests.
6. **CI does not run the DB integration suites** (`-m "not requires_db"`), so the
   #36 and workflow proofs are local-only. A dedicated PostgreSQL job for
   `test_scope_persisted_engagement.py`, `test_autonomy_workflows_integration.py`
   and the SPEC live suite would make them permanent gates.
7. **SPEC coverage is partial by design** (section 10): CLI assessment and the
   free-form TUI neither recall nor learn.

## 13. Recommendation

**Ready for the next controlled operational evaluation — as a persistence
validation run, not as a verification or exploitation run.**

Concretely: authorize one read-only recon engagement against a lab target, run it
through the TUI free-form path, and check the seven BUG-004 criteria in section 7.
That converts the only unproven part of the chain into evidence. Do not describe
the output of that run as verified findings until the verification pipeline has
produced proof for at least one of them.

Not ready for: an engagement where a confirmed finding or an exploitation claim
is required (blocker 1), or any run where target secrets would be captured
without a redaction layer (blocker 4). Blocker 5 should be fixed before any run
that relies on the shell path for scope safety.

## 14. Review remediation (PR #89 review)

Two blocking findings were raised against the first revision of this branch.

### P1 — persisted authorization must fail closed on corruption

Confirmed defect: `parse_persisted_scope` returned `None` for a non-empty value it
could not interpret, so corruption was indistinguishable from "no scope
recorded". Reproduced on a real row — `authorized_scope = '"corrupt-scope"'`
resolved to `explicit_unscoped_override, authorized=True`, and the tool gate
allowed an out-of-scope host.

Fix: a typed authority. `PersistedScope` carries `missing`, `valid`, `invalid` or
`unavailable`; only `missing` may fall through to another source. Every reader
uses it — `EngagementService.load_authorized_scope_record`,
`effective_scope.resolve_effective_scope`, `ToolRunner._scope_authority`,
`runtime/engagement_policy` (which now raises so its deny-all branch runs) and
both orchestrator scope sites (which install a deny-all `ScopeValidator`). A
corrupt higher-precedence value stops there instead of honouring a stale legacy
key; a read failure is `unavailable`, never `missing`.

Acceptance tests: valid scope beats every override; missing scope still honours
the documented development override; malformed scope denies; a read failure
denies; `ARGUS_ALLOW_UNSCOPED=1` cannot reopen either; all readers agree; and the
local SQLite run-scope path is unchanged (a local `ENG-…` id is a known absence
and never queried).

### P2 — interrupted task recovery is lease-based, not age-based

Confirmed defect: recovery marked every in-flight part older than startup as
interrupted, which would mark another live Argus instance's task interrupted when
two share the database.

Fix: ownership is recorded. Migration `20261212000000_part_owner_lease` adds
`owner_token`/`owner_pid`/`owner_start` to `part`; the projector claims the lease
on `pending`/`running`, never re-claims an existing one, and releases it on a
terminal state. Recovery reclaims only when the owner is gone (this process is
live; another process is live while its pid **and** start fingerprint match; a
dead owner or an ownerless legacy row is reclaimed) and writes conditionally on
the `time_updated` snapshot it read, so a completion that lands in between is
never overwritten. Reclaimed parts are `error` + `metadata.interrupted`, which is
what the transcript already renders; the work stays resumable and is never
presented as successful. Idempotent.

Tests: 8 cross-process recovery cases (live owner in this and another process,
dead owner, legacy ownerless row, reused pid, completion-vs-recovery race at the
conditional-update seam and during a full pass, idempotency) and 4 projector
cases (claim, never-steal, release, non-tool part).

### CI — the PostgreSQL suites are now a permanent gate

New job `Python Workers (persisted scope, PostgreSQL)` provisions a disposable
database, applies all migrations, asserts `engagements.authorized_scope` exists,
and runs `test_scope_persisted_engagement.py` plus
`test_autonomy_workflows_integration.py`. It exports only `DATABASE_URL`, fails if
any authorization override is present in the environment, and fails if any test
skipped — a skip means the database was unreachable and the contract went
unproven.

### Limitations deliberately unchanged

BUG-004 still needs a live run; the first run's findings are still not retrievable
with the current key; no live verified finding exists; SPEC integration is still
partial (CLI assessment and the free-form TUI do not consult it); session-database
secret leakage and the missing `bash`/`shell.ts` scope gate remain outstanding.
None of these was re-classified to improve the tally above.

## Acceptance summary

| # | Criterion | Result |
| --- | --- | --- |
| 1 | Actual baseline established from source and GitHub state | **PASS** |
| 2 | First proven run preserved without fabrication | **PARTIAL** — documented, hashed, committed; the findings themselves are not retrievable and none is verified |
| 3 | Engagement persistence audited and closed | **PARTIAL** — audited, one defect fixed, seven criteria proved synthetically; no live evidence |
| 4 | Persisted authorization gap (#36) closed | **PASS** |
| 5 | BUG-005 lifecycle recovery fixed | **PASS** |
| 6 | SPEC operational integration validated | **PARTIAL** — all criteria pass on isolated PostgreSQL; two paths do not consult SPEC |
| 7 | Outstanding remediation retests separated | **PASS** |
| 8 | CI and validation executed | **PASS** — 16/16 CI checks green; remaining environment-gated suites stated |
| 9 | Engineering boundaries respected | **PASS** — no refactor, no new store, no policy weakening, no merge, no force push |
| 10 | Report with evidence | **PASS** (this document) |

**Tally: 7 PASS, 3 PARTIAL, 0 FAIL.** The three PARTIALs are #2 (the first run's
findings are not retrievable and none is verified), #3 (the engagement chain has
no live evidence yet) and #6 (SPEC is consulted by the MCP path only). None of
them is a code-completion gap; all three need an activity that has not happened
yet — a live run, or the operator's old master key.

> Correction (review remediation): an earlier summary of this report said
> "6 PASS, 3 PARTIAL". The table above was and is 7 PASS / 3 PARTIAL; the count in
> prose was wrong and is corrected here. No status was changed to make the count
> reach seven — the three PARTIAL entries are the same three as before.
