# W1.3 workstream report — browser proof to authoritative Python persistence

- Date: 2026-12-17
- Branch: `feat/vulnbank-gap-closure`
- Worktree: `.worktrees/vulnbank-gap-closure`
- Workstream: W1.3
- Status: implementation and focused checks complete; independent code review completed 2026-12-18; live lab check still pending. Committed on the branch; not pushed.

## Reuse audit

- `contracts/verification_contracts.json` remains the single shared contract catalogue. Both runtimes already read it; no second proof vocabulary was added.
- `database/repositories/verification_repository.py::record` remains the single `verification_results` writer. Browser proofs call it through the existing MCP JSON-RPC transport rather than adding a browser-specific table or store.
- `tools/verification/contracts.py` remains the Python validator (`contract_by_id`, `check_contract_passed`, `resolve_contract`); the new submission module calls it instead of reimplementing provenance checks.
- `security_coverage` continues to read only `verification_results`; no derived coverage state is stored, and only a persisted reproduced row with an auditable reference can verify an objective.
- Scope, egress, approval, and engagement-binding rules from W1.1 were not weakened. The new RPC only records a verification result tied to an engagement/finding; it does not execute a tool.
- Redaction helpers were left unchanged. Browser identity transport stores only non-secret labels (`role`, `username`, `label`, `context`) and never stores passwords or tokens.

## Changes

### Python: validation and persistence

- New `tools/verification/browser_submission.py`:
  - `validate_browser_proof` requires `engagement_id`, `finding_id`, `target`, and a canonical `proof_status`.
  - A `reproduced` proof requires `passed: true`, complete contract provenance (`contract_id`, `contract_version`, `verifier_id`, `verifier_version`), a catalogue contract with a TypeScript implementation, a matching finding-type contract, evidence/control references, non-empty identity, and cannot claim `authorized: false`.
  - Failed/incomplete runs stay `not_reproduced`, `inconclusive`, `unsupported`, or `blocked` with their own status and error detail.
  - `persist_browser_proof` maps statuses to `reproduced`/`supported`/`completed`, writes through `VerificationRepository.record`, and returns a bridge-friendly `{persisted, verification_result_id, proof_status, contract_id, error}` result without raising.
- `argus-workers/mcp_server.py`: added JSON-RPC method `verification_record` (`handle_verification_record`) delegating to `persist_browser_proof`.

### TypeScript: proof emission and submission

- `src/argus/shared/types.ts` / `browser/types.ts`: added non-secret `ProofIdentity`, `verifierId` on stored verification results, `identity` on verifier results, and `verificationResultId`.
- `src/argus/browser/proof.ts`:
  - `verificationResultFrom` now records `verifierId` and identity, and `verificationResultIsProven` requires the verifier identity too.
  - Added `browserProofFrom` (contract-shaped proof with contract provenance, identity, evidence refs, control refs and artifacts) and `browserProofPayload` (snake_case RPC payload).
- `browser/verifiers/{bola,xss,ssrf,lfi,secrets,priv-esc,jwt}.ts`: verifier results now include the non-secret identity used (two real identities for BOLA, victim/injector contexts for XSS, anonymous session for SSRF/LFI/secrets, low-privilege user for priv-esc, attacker context for JWT).
- `src/argus/bridge/mcp-client.ts`: added `recordVerification(proof)` sending the `verification_record` RPC and returning the persistence result.
- `src/argus/workflow-runner.ts`:
  - Every browser verification result is converted to a `BrowserProof` and submitted to the Python ledger.
  - A `reproduced` result gets `verificationResultId` only when Python returned a row id. If persistence is refused or the bridge is unavailable, the stored claim is downgraded to `passed: false`, `proofStatus: INCONCLUSIVE`, with a `VerificationPersistenceError` detail and a warning.
  - Unsupported XSS/object-access plan failures are also submitted as `unsupported`, never as reproduced.
- `src/argus/commands/verify.ts`: `/verify` now submits its browser proof through the shared MCP worker (or an injected bridge in tests) and reports whether the proof was persisted; a reproduced result with no available bridge is explicitly reported as not verified in the ledger.

### Coverage and docs

- Updated the stale claims that browser proofs cannot reach the Python ledger:
  - `metrics/assessment_metrics.py` docstring and `AGENT_PATH_NOTE`.
  - `security_coverage/aggregation.py` methodology.
  - `security_coverage/agentic_failure_modes.py`: “Browser proof ingestion” is now a supported control; failure-mode test updated.
  - `security_coverage/engine.py`: default ledger contract categories now include both Python and TypeScript contracts, since both persist into `verification_results`.
  - Updated `docs/architecture/phase-5-metrics.md`, `phase-9-security-coverage-taxonomy.md`, `phase-9-implementation-report.md`, `source-integration-roadmap.md`, and the historical audit note.

## Tests added or updated

- `argus-workers/tests/test_browser_proof_submission.py`: validation/persistence contracts for BOLA/XSS, bare `passed: true` refusal, provenance/identity/evidence checks, failed/inconclusive/unsupported/not_reproduced statuses, persistence refusal, and coverage only for the verified objective.
- `argus-workers/tests/test_verification_persistence_p6_pg.py`: PostgreSQL integration test that a browser BOLA proof persists with contract provenance and evidence (skipped locally without reachable PostgreSQL).
- `Argus-Tui/packages/opencode/test/argus/unit/browser/{contracts,proof-status}.test.ts`: verifier identity, contract-shaped proof fields, and RPC payload tests.
- `Argus-Tui/packages/opencode/test/argus/unit/workflow-runner.test.ts`: unsupported proof submission through the MCP bridge.
- `Argus-Tui/packages/opencode/test/argus/integration/verify-flow.test.ts`: `/verify` submits a BOLA proof and reports the persisted row id.
- `argus-workers/tests/test_verification_contract.py`: existing subprocess test updated for W1.1 engagement-binding requirement.

## Checks run

- `python -m ruff check` on all new/changed Python files → all checks passed.
- `python3 scripts/test_inventory.py --write-doc` / `--check` → inventory up to date.
- Plan Python command (`tests/test_verification_contract_parity.py tests/test_verification_persistence.py tests/test_verification_contract.py -q`) → **23 passed, 5 skipped** (skips require a reachable PostgreSQL `DATABASE_URL`).
- Broader W1.3 Python batch (`test_browser_proof_submission.py test_verification_persistence_p6_pg.py test_verification_contracts_p6.py test_security_coverage_engine.py test_security_coverage_failure_modes.py test_assessment_metrics.py -q`) → **97 passed, 38 skipped** (all skips are PostgreSQL/fixture-dependent; no failures).
- Plan TypeScript command (`bun test test/argus/unit/browser/contracts.test.ts test/argus/unit/browser/verifiers/bola.test.ts test/argus/unit/browser/proof-status.test.ts`) → **34 passed**.
- Broader TypeScript batch (`workflow-runner.test.ts`, `z-mocked/verify.test.ts`, `verify-flow.test.ts`, all `browser/verifiers/*.test.ts`) → **185 passed** in the first batch plus **24 passed** for verify tests after the final `/verify` warning change.
- `bun run typecheck` in `Argus-Tui/packages/opencode` → passed.

## Open items

- Independent code review is required before merge.
- Live lab two-identity acceptance check was not run; no authorized target or operator identities were used.
- PostgreSQL integration tests (including the new browser-proof persistence test) were skipped locally because no test database is configured; they are written to run in CI with PostgreSQL.
- `verification_record` trusts an authenticated MCP caller for the engagement/finding linkage; it validates proof provenance but does not independently re-run browser evidence retrieval. It is a write of proof metadata, not an execution surface.
- `argus-workers/security_coverage/engine.py` keeps the legacy name `default_python_contract_categories` for compatibility, although it now covers both Python and TypeScript contracts.
- Committed on the branch; not pushed.
