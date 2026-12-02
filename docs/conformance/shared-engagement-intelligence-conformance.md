# Persistent shared engagement intelligence — conformance record (P4)

**Date:** 2 December 2026
**Priority:** P4 — Persistent Shared Engagement Intelligence
**Baseline:** `bed473b6e9840a76524049d4ebe9bc70bc4fa2c1` (master)
**Branch:** `feat/p4-shared-engagement-intelligence`
**Authoritative backend:** PostgreSQL (`argus-workers/database`), dispatcher-owned

Statuses used below: **IMPLEMENTED** (code path exists), **TESTED** (a test in this
checkout exercises it), **INTEGRATION-VERIFIED** (a test drives the production call
chain end to end, not a double), **RUNTIME-VERIFIED** (observed in a live run of a
production entry point), **NOT YET VERIFIED**.

---

## 1. What was missing before this pass

The audit traced callers, not just definitions. Before P4:

| Path | What it received |
|---|---|
| `PostgresControlPlaneStore.claim_explore` → `explore_job` | intent, anchored assets, prerequisite facts, hints. **`worker_intent_package` already returned sanitised traces; `claim_explore` dropped them.** |
| `IntentTaskRunner` → generator | task objective, facts, hints. No engagement history. |
| `TaskWorker` → `RealToolExecutor` → `PrimaryAgent` → specialist | five bounded fields (`facts`, `authorized_targets`, `allowed_tools`, dependencies, objective). **No prior findings, no auth posture, no failed directions.** |
| `SwarmOrchestrator` | `SwarmMemory` only (in-process, dies with the process). |
| ReAct agent | its own `EngagementMemory` (per-engagement journal). |

State ownership before and after P4 is unchanged: canonical assets and exploration
nodes live in the graph; findings/hypotheses in their own tables; per-agent working
memory in the continuity journal; in-flight signals in `SwarmMemory`. P4 adds a
**read model over those stores** plus two pieces of execution history (submission
ledger, attempt ledger).

---

## 2. Implementation surfaces

```text
argus-workers/agent/delegation/intelligence_context.py   NEW  stdlib-only DTO: kinds,
                                                              evidence statuses, execution
                                                              outcomes, allowlists, secret
                                                              filter, bounded packet, render
argus-workers/control_plane/intelligence.py              NEW  authority resolution + scoped
                                                              read model + packet builder
argus-workers/control_plane/intelligence_submission.py    NEW  leased/fenced submission service,
                                                              finding/observation/direction writes
argus-workers/control_plane/store.py                     EDIT claim_explore builds the packet;
                                                              explore_job carries it;
                                                              conclude_explore is resumable and
                                                              submits through one path
argus-workers/control_plane/contracts.py                 EDIT strict Explore contract gains
                                                              `observations`
argus-workers/control_plane/integrated.py                EDIT rebuilds the immutable packet and
                                                              returns observations
argus-workers/control_plane/dispatcher.py                EDIT ConclusionDeferred handling
argus-workers/agent/delegation/{integration,worker,
                                tool_executor,primary}.py EDIT packet plumbing + structured
                                                              discovery output
argus-workers/database/graph_repository.py               EDIT merge_asset_metadata,
                                                              find_fact_for_intent,
                                                              upsert_asset(merge_metadata)
argus-workers/database/dispatcher_graph.py               EDIT dispatcher wrappers for the above
argus-workers/database/graph_ingest.py                   EDIT re-observation merges metadata
argus-workers/database/graph_ownership.py                EDIT allowlist entry for the
                                                              dispatcher-owned submission module
argus-workers/database/migrations/047_shared_intelligence.sql  NEW submission ledger + attempts
argus-workers/tests/test_shared_intelligence.py          NEW  contract tests (no database)
argus-workers/tests/test_shared_intelligence_pg.py       NEW  real-PostgreSQL integration tests
```

No new authoritative knowledge store was introduced. Attempts and receipts are
execution history, exactly like the pre-existing `graph_actions` rows.

---

## 3. Data contract: three separate axes

The review rejected one "trust" enum. The packet now separates three questions.

| Axis | Values | Notes |
|---|---|---|
| `KnowledgeKind` | asset, observation, tech_fingerprint, auth_posture, identity_ref, finding, hypothesis, objective, direction, trace | *what* the item is |
| `EvidenceStatus` | verified, observed, unverified_hypothesis, rejected_hypothesis, untrusted | *how well supported* |
| `ExecutionOutcome` | completed_with_results, completed_no_results, failed, blocked, timed_out, cancelled, partial | *how a run ended* |

Rules enforced in code and in tests:

- `VERIFIED` requires a proven finding status **and** passing
  `database.verification_provenance.verifier_provenance_error` — the same rule the
  graph goal proof applies. A specialist can never submit it.
- A `direction` item carries an `ExecutionOutcome` and **no proof status**; its
  `absence_claim` is a hard `False` (also `CHECK (absence_claim = FALSE)` in SQL).
- `failed`, `blocked`, `timed_out`, `cancelled` and `completed_no_results` are never
  treated as evidence of absence, never as `NOT_REPRODUCED`, and never as proof.
- `AGENT_WORKING_MEMORY` is **not** a kind and does not exist on the packet;
  `EngagementMemory` stays in `agent/continuity_*` and is never read by the reader.
- Authentication intelligence has no field that can hold a credential; identity
  intelligence holds role + reference only.
- `UNTRUSTED` items are rendered after an explicit header, as data rows, after all
  trusted sections. Sanitisation/truncation never reclassifies them as trusted.
- DTO immutability is recursive: frozen dataclass + `MappingProxyType`/tuples, and
  `IntelligenceItem` re-applies the kind allowlist in `__post_init__` so a direct
  constructor call cannot bypass it.
- Every field that can reach specialist output is sanitised: `value` (allowlist +
  secret filter), `label`, `source_id`, `provenance`, `evidence_refs` and
  `observed_at`. A detected opaque reference in a reference field is replaced with
  `[REDACTED]` (or refused, under the strict submission contract) and never reaches
  `_scalar`, the serialized packet or the rendered prompt. Redaction happens before
  truncation, so truncation cannot leave a secret fragment.
- Evidence references are typed identifiers, not free text: only
  `scheme:body` with a scheme from `EVIDENCE_REF_SCHEMES` (`artifact`, `evidence`,
  `tool`, `specialist`, `subtask`, `delegation_subtask`, `submission`,
  `verification`, `findings`, `hypotheses`, `directions`, `graph_assets`,
  `graph_asset_observations`, `graph_nodes`, `graph_traces`) and a bounded
  identifier body are kept. URLs (including credential-bearing query strings),
  free-form notes and secret-looking values are dropped; valid
  `artifact:<path>` references survive, so provenance stays useful.
- URL query credentials are found by **parsing the query string**, not by
  enumerating parameter names in a regex (an enumeration is how OAuth/OIDC
  `code`, `id_token`, `refresh_token`, `client_secret`, `assertion`, `jwt` and
  `sig` slipped through). Parameter names are normalised (lower case, `-` → `_`)
  and matched against `SENSITIVE_QUERY_PARAMETERS` plus `_token`/`_secret`/`_key`/
  `_password`/`_sig` suffixes, so provider variants are covered. Sensitive values
  become `[REDACTED]` while the rest of the URL and its non-sensitive parameters
  (`state`, `page`, `client_id`, …) survive; `client_id` is a public identifier
  and is deliberately not treated as a secret.
- Finding evidence is sanitised at every nesting depth: proof-shaped keys are
  dropped; keys whose name marks a secret (`*token*`, `*secret*`, …) are dropped;
  ambiguous credential-named keys (`assertion`, `code`, `sig`, `samlresponse`)
  keep their place with the value replaced; reference-like keys are validated as
  evidence references; and every other string is redacted for bearer values,
  cookies, private keys, JWT-shaped values, API keys and session identifiers.
  `code` is only treated as a credential when its value is a non-trivial
  non-numeric string, so HTTP status/rule codes stay useful.
- A finding whose *endpoint* carries a query credential keeps the finding with a
  redacted endpoint (a scanner legitimately reports URLs), while an
  *observation* whose value carries one is refused outright — a canonical asset
  identity must never be a URL that contains a token.
- The packet carries no tenant id and no scope authority; the reader keeps the
  authority internally.

---

## 4. Persistence, transactions and idempotency

`engagement_intelligence_submissions` (`UNIQUE (engagement_id, submission_key)`):

- `payload_digest` covers the **facts** (findings, observations, outcome) plus the
  specialist and action identity. Directions are execution history and are excluded
  so a retry after a crash is not turned into a permanent conflict when a subtask
  moved to another terminal state; they are upserted by `direction_key`.
- **same key + same digest** → the stored receipt, no writes (`replayed`);
- **same key + different digest** → `SubmissionConflict`, no writes;
- **pending with a live lease** → `SubmissionInProgress`;
- **pending with an expired lease** (database `NOW()`) → reclaimed with a new fence
  token; only the token holder may commit, so a stale owner gets
  `SubmissionLeaseLost` and cannot claim the receipt;
- every write is idempotent on an existing constraint, so an interrupted submission
  converges when re-driven.

`engagement_intelligence_directions` (`UNIQUE (engagement_id, direction_key)`,
`CHECK (absence_claim = FALSE)`) records attempts and outcomes only.

Conclusion lifecycle (`conclude_explore`), all boundaries re-entrant:

1. fact write — on a lost claim the existing fact is **recovered** from the intent's
   `yields` edge instead of re-claiming;
2. one submission owns findings + observations + attempts (the old separate finding
   writer is gone, so nothing is written twice);
3. anchors and planner todos keep their existing dispatcher-owned writers;
4. the control-plane task is marked `succeeded` **only** after the receipt is
   committed. A live competing lease raises `ConclusionDeferred` and leaves the task
   running; withdrawal of success is impossible because `finish_task` is last.

Conclusion-created planner todos are idempotent too: each carries
`dedupe_key = "conclusion:<control-plane task id>:<index>"` in a partial unique
index (`WHERE dedupe_key IS NOT NULL`). A crash after the todo insert but before
`finish_task` therefore resolves to the same logical todo on retry, and a replay
whose content disagrees raises `GraphTodoConflict` instead of overwriting the
stored row. Ordinary planner todo creation passes no key and is unchanged
(duplicates and NULL keys remain legal).

---

## 5. Scope and tenant enforcement

`resolve_authority(engagement_id)` is the single resolution point:

- unknown engagement → `ScopeViolation`;
- no owning tenant → `ScopeViolation` for **retrieval** (no unscoped read is
  possible); dispatch continues with an explicit
  `intelligence_unavailable` marker instead of a silently empty packet, and
  canonical-asset writes are refused for that engagement;
- every query is `engagement_id = %s`; assets additionally `scope_id = engagement_id`;
- assets with a different `tenant_id` are excluded **and counted** in
  `ownership_rejections`;
- `graph_assets` metadata merges are rejected unless the row belongs to the named
  scope **and** tenant; `upsert_asset` keeps its existing tenant mismatch rejection;
- out-of-scope observations are stored as `accepted = false` audit rows, as before.

---

## 6. Exact call chain (production)

```text
ControlPlaneDispatcher.run_explore
  → PostgresControlPlaneStore.claim_explore
      → DispatcherGraph.claim_intent_node                     (unchanged)
      → SharedIntelligenceReader.packet_for_intent            (new: scoped, bounded)
  → start_task(request={…, "intelligence": packet})           (bounded payload)
  → explore_job → worker bridge → IntegratedWorkerRunner.explore
      → IntelligencePacket.from_dict(job["intelligence"])     (immutable again)
      → IntentTaskRunner.run(intelligence=…)                  (generator request)
      → TaskWorker.step(…, intelligence=…)                    (subtask request)
      → RealToolExecutor.execute
          → _execute_specialist → PrimaryAgent.handle → SpecialistRequest.intelligence
          → ToolCallSpecialistRunner (default production specialist)
  → parse_explore_result (strict contract, incl. `observations`)
  → PostgresControlPlaneStore.conclude_explore
      → _resolve_conclusion_fact (complete, or recover from `yields`)
      → SharedIntelligenceSubmitter.submit  (lease → writes → fenced receipt)
          → DispatcherGraph.ingest_observation / merge_asset_metadata
          → FindingRepository.create_finding (always PENDING)
          → engagement_intelligence_directions upsert
      → _persist_conclusion_anchors, _persist_conclusion_todos (existing writers)
      → finish_task(status="succeeded")   (only after the receipt is committed)
```

Specialists receive the packet as data. They never receive a repository, connection,
claim token or write capability; `dispatcher_write_scope` + the C-18 import boundary
(`scripts/check_graph_import_boundary.py`) still enforce that.

---

## 7. Specialist-path coverage

| Production path | State |
|---|---|
| Delegation hierarchy (`claim_explore` → `IntentTaskRunner` → `PrimaryAgent` → specialist) | **INTEGRATION-VERIFIED**: packet retrieval, plumbing and write-back have end-to-end PostgreSQL tests |
| ReAct agent (`agent/react_agent.py`) | unchanged; it keeps its own `EngagementMemory`, which is explicitly **not** shared intelligence. Not wired to the packet. |
| Swarm specialists (`SwarmOrchestrator` / `SwarmMemory`) | traced, **not integrated**. They still use in-process `SwarmMemory`; nothing was claimed for them. |
| MCP graph tools (`graph_claim_intent`/`graph_search_traces`/…) | unchanged read/RPC surface; no packet exposure was added. |

This pass does **not** claim every specialist is integrated.

---

## 8. Required tests (P4-01 … P4-12) and where they run

All P4 tests execute against a real PostgreSQL server. `tests/test_shared_intelligence.py`
holds pure contract tests; `tests/test_shared_intelligence_pg.py` drives the
dispatcher and repositories for real.

| ID | Test | Real PostgreSQL |
|---|---|---|
| P4-01 | `test_p4_01_specialist_b_retrieves_endpoint_discovered_by_specialist_a` | ✅ |
| P4-02 | `test_p4_02_authentication_context_is_shared_without_credentials` | ✅ |
| P4-03 | `test_p4_03_second_worker_retrieves_intelligence_after_first_terminated` | ✅ |
| P4-04 | `test_p4_04_shared_findings_keep_verification_status_and_provenance` (the CONFIRMED-without-provenance case is part of it) | ✅ |
| P4-05 | `test_p4_05_repeated_observations_and_submissions_stay_single_logical_rows` | ✅ |
| P4-06 | `test_p4_06_cross_engagement_and_cross_tenant_access_is_refused`, `test_p4_06_engagement_without_a_tenant_is_never_read_unscoped` | ✅ |
| P4-07 | `test_p4_07_untrusted_output_cannot_inject_and_credentials_are_refused` + render/redaction unit tests | ✅ |
| P4-08 | `test_p4_08_agent_working_memory_is_not_shared_engagement_knowledge` + DTO test | ✅ |
| P4-09 | `test_p4_09_concurrent_submissions_do_not_corrupt_or_overwrite` (4 real threads) | ✅ |
| P4-10 | `test_p4_10_packet_stays_bounded_as_history_grows` (150+ observations) | ✅ |
| P4-11 | `test_p4_11_failed_directions_are_retrievable_and_not_proof`, `..._cancelled_and_blocked_runs_have_distinct_outcomes`, `..._non_attempts_are_never_directions` | ✅ |
| P4-12 | `test_p4_12_fresh_specialist_reconstructs_context_from_persisted_state` | ✅ |

Additional review-driven coverage:

| Concern | Test |
|---|---|
| Live lease blocks takeover; expired lease reclaimed; stale owner fenced | `test_lease_blocks_reclaim_until_expiry_then_fences_the_stale_owner` |
| Task never succeeds while its submission is pending/in progress | `test_live_submission_defers_the_conclusion_without_finishing_the_task`, `test_task_never_succeeds_while_its_submission_is_pending` |
| Crash between fact and anchors (fact recovered, not duplicated) | `test_recovery_after_crash_between_fact_and_anchors` |
| Crash during finding writes (converges, no duplicates) | `test_recovery_after_crash_during_finding_writes` |
| Crash at receipt commit (reclaimed, one receipt) | `test_recovery_after_crash_at_receipt_commit` |
| Crash between receipt commit and `finish_task` | `test_recovery_after_crash_between_receipt_commit_and_finish_task` |
| Retry recovers the same logical result | `test_retry_recovers_the_same_logical_result`, `test_retry_tolerates_changed_attempt_records` |
| `CANCELLED` distinct from `TIMED_OUT`; `SKIPPED`/`CREATED`/`RUNNING` never attempts; `WAITING` only BLOCKED with an explicit blocker; task timeout adds no direction | `test_subtask_status_to_execution_outcome` (parametrised), `test_p4_11_non_attempts_are_never_directions`, `test_task_level_timeout_is_not_a_subtask_outcome` |
| `CONFIRMED` without verifier provenance is not `VERIFIED` | `test_p4_04_shared_findings_keep_verification_status_and_provenance` |
| Recursive immutability | `test_item_and_packet_are_recursively_immutable`, `test_packet_round_trip_through_json_stays_immutable` |
| Opaque high-entropy authentication reference | `test_opaque_authentication_reference_is_redacted_not_stored` |
| Opaque high-entropy identity reference | `test_opaque_identity_reference_never_reaches_the_packet` |
| Secret-bearing specialist evidence references (kept useful, filtered) | `test_specialist_evidence_references_are_filtered_not_deleted` |
| Secret-bearing direction references from persisted subtask results | `test_direction_references_from_subtask_results_are_filtered`, `test_persistence_path_never_stores_secret_material` |
| Credential-bearing URL query parameters | `test_credential_bearing_url_query_parameters_are_refused` |
| OAuth/OIDC query credentials found by query parsing (`code`, `id_token`, `refresh_token`, `client_secret`, `assertion`, `jwt`, `sig`, custom `*_token`) | `test_oauth_oidc_query_credentials_are_detected_and_redacted` (parametrised), `test_non_sensitive_query_parameters_are_untouched` |
| OAuth/OIDC values refused for observations, redacted (not dropped) in finding endpoints | `test_oauth_query_credentials_are_refused_for_observations`, `test_oauth_query_credential_in_a_finding_endpoint_is_redacted_not_dropped` |
| OAuth/OIDC values absent from persistence, receipts, packets and prompts | `test_oauth_oidc_query_credentials_never_persist_or_render` (real PostgreSQL), `test_oauth_query_credentials_never_reach_packet_fields_or_render` |
| Credential-named evidence keys keep structure, lose the value | `test_credential_named_evidence_keys_keep_structure_but_lose_the_value` |
| Secrets in label / source_id / provenance | `test_secrets_never_appear_in_label_source_id_or_provenance` |
| Serialized packet and rendered prompt are secret-free | `test_secrets_never_appear_in_label_source_id_or_provenance`, `test_persistence_path_never_stores_secret_material`, `test_packet_redacts_legacy_secret_rows_on_read` |
| Valid artifact references remain usable | `test_evidence_references_must_match_a_supported_format`, `test_persistence_path_never_stores_secret_material` |
| Conclusion todo idempotency across a crash | `test_conclusion_todo_creation_is_idempotent_across_a_crash` |
| Conflicting todo replay refused, original retained | `test_conflicting_conclusion_todo_replay_is_refused` |
| Ordinary planner todo creation unchanged | `test_ordinary_planner_todo_creation_is_unchanged` |

---

## 9. Verification commands and observed results

Run on 2 December 2026, Python 3.11, ephemeral PostgreSQL (pgserver) in a dedicated
`argus_test` database with the migration runner applied through
`047_shared_intelligence.sql`.

| Command | Result |
|---|---|
| `pytest tests/test_shared_intelligence.py tests/test_shared_intelligence_pg.py -q` | **83 passed, 0 skipped** (30 of them against real PostgreSQL) |
| `pytest tests/ -q -p no:randomly --timeout=240` with `DATABASE_URL`/`TEST_DATABASE_URL` set | **7406 passed, 44 skipped, 14 xfailed, 22 failed** — every failure reproduced on the untouched baseline (§10.4) |
| `ruff check .` | All checks passed |
| `python scripts/check_graph_import_boundary.py` | C-18 boundary OK |
| `git diff --check` | clean |
| `cd Argus-Tui/packages/opencode && bun typecheck` | exit 0 (`tsgo --noEmit`) |
| `bun test test/argus/ --timeout 30000` (full surface) | 1885 passed, 2 skipped, 5 failed — no TypeScript file is touched by this pass (§10.5); the isolated tool suites pass (`bun test test/argus/unit/tool`: 39 passed, 0 failed) |

The database-backed suites in this repository gate on a reachable server, exactly
like the pre-existing graph/continuity suites: with `DATABASE_URL` set they run (no
skips in the P4 files), and without one they skip with a stated reason. CI does not
add a new database job in this pass, per the delivery instruction.

## 10. Known limitations and pre-existing failures

1. **Swarm specialists are not integrated** (§7). They remain on in-process
   `SwarmMemory`; no retrieval or write-back was added for them.
2. **ReAct agent** is deliberately unchanged: its `EngagementMemory` is working
   memory and must not be published as shared knowledge.
3. **Legacy engagements without an owning tenant** cannot retrieve or create shared
   canonical assets. They still conclude work and persist engagement-scoped findings,
   and the job payload says `intelligence_unavailable` instead of looking empty.
4. **Every full-suite failure is pre-existing in this checkout.** Each set was
   reproduced in a worktree at the untouched baseline `bed473b6`:
   - `tests/test_stage4_real_boundary.py` (3) — all require the local `eslint` binary
     to be reachable through `ToolRunner`'s locked environment;
   - `tests/test_api_spec_scan.py::test_absent_graphql_endpoint_is_not_applicable` (1);
   - `tests/test_benchmark_false_negatives.py` (2);
   - `tests/test_hypothesis_repository.py` (16) — these only run when
     `TEST_DATABASE_URL` is exported (CI leaves them skipped); the same 16 fail on the
     baseline commit, so they are an existing defect in that suite, not a P4 one.
   No test was weakened, skipped or quarantined to obtain a green result.
5. **TypeScript**: this pass changes no `.ts` file. The 5 failing Argus tests in this
   checkout are the engagement-store legacy-schema test, two 186-second terminal-UI
   timeouts and two environment/order-sensitive tool-scope tests. They were not
   re-proven on the baseline worktree because that worktree has no `node_modules`
   installed, so this is stated as observed, not as verified-identical.
6. Supplying `TEST_DATABASE_URL` additionally runs suites that CI normally skips
   (`tests/test_hypothesis_repository.py`), which is why the run above reports 22
   rather than 6 failures. See §10.4.
7. `SwarmMemory` remains a supported in-flight mechanism; it is simply not persistent
   shared intelligence and is not presented as such.

## 11. Migration compatibility and rollback

`047_shared_intelligence.sql`:

- additive only (`CREATE TABLE IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`,
  `ALTER TABLE planner_todos ADD COLUMN IF NOT EXISTS dedupe_key TEXT`), no
  backfill, no constraint replacement, no change to existing rows;
- re-runnable (the runner wraps the file in one transaction; every statement is
  idempotent);
- no redundant indexes: `graph_traces(engagement_id, created_at DESC)` already
  exists (037); `findings`/`hypotheses` already have their engagement indexes;
- no second authoritative fact store: attempts and receipts are execution history.

Rollback:

1. code: revert the two feature commits — the packet is optional
   (`IntelligencePacket.from_dict(None)` yields an empty packet) and `observations`
   is an optional contract field, so old/new dispatcher and worker combinations
   degrade to the previous behaviour;
2. kill switch: `feature_flags.is_enabled("shared_intelligence", default=True)`
   disables *retrieval* (the job carries an explicit `intelligence_unavailable`
   reason). It deliberately does not disable the write path: skipping submission
   would drop the findings the conclusion produced, which is a data loss, not a
   rollback;
3. database: `DROP TABLE IF EXISTS engagement_intelligence_directions,
   engagement_intelligence_submissions;` — no existing table was modified.

---

## 12. Status matrix

| Capability | Status |
|---|---|
| Bounded, classified packet built from canonical stores | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| Delegation-path specialist retrieval (before execution) | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| Dispatcher-owned write-back (findings/observations/attempts) | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| Leased + fenced idempotent submissions | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| Conclusion recovery at every write boundary | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| Scope/tenant enforcement on retrieval and mutation | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| Trust separation incl. verifier provenance | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| Swarm specialist retrieval/write-back | **NOT YET VERIFIED** (not integrated) |
| ReAct agent shared-intelligence wiring | **NOT YET VERIFIED** (deliberately unchanged) |
| Secret-leakage closure (all packet fields, evidence refs, OAuth/OIDC query credentials, persistence) | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| Conclusion todo idempotency (stable identity, conflict refusal) | IMPLEMENTED · TESTED · INTEGRATION-VERIFIED |
| Live production engagement run | **NOT YET VERIFIED** (only dispatcher-level runs) |
