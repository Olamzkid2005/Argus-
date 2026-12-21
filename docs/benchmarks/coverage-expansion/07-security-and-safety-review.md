# 07 — Security and safety review

## Scope and authorization

- **Local lab only:** the benchmark calls `require_loopback_target()` before any traffic and rejects non-loopback hosts, private RFC1918 addresses, public domains, non-HTTP schemes and malformed targets. Mode A and Mode B both enforce this. The target used for the recorded runs is `http://127.0.0.1:5011`.
- **Scope guard:** `InvestigationContext` requires a guard. Every HTTP request in `GovernedSession` calls `guard.authorize(url)` first. `_application_scope_guard()` builds the guard from the effective scope dict (`domains` and `ipRanges`), fixing the previous iteration over dict keys that caused false scope denials.
- **CLI lab context:** The CLI only accepts operator, identities, source repository/allowed roots and coverage budgets as explicit flags. No checklist item ids are accepted or hardcoded in `cli/cmd/assess.py` or the ordinary planner.
- **Source authorization:** Source strategies require an explicit `--source-repo` plus allowed roots. `static_proofs` resolves files under the authorized root and records source file/line/commit refs.

## State-changing action controls

- **Operator approval:** State-changing flow strategies and approval-gated verifiers are blocked before execution when no operator is supplied. Flow strategies also record existing `flows.approve_lab_target` and `flows.approve_flow` approvals. Rate-limit burst strategies require rate-limit approval. Planner skip reasons are persisted (`approval_unavailable`, `missing_identity`, etc.).
- **Bounded traffic:** Each strategy has a declared request budget; `GovernedSession` enforces it and raises `RequestBudgetExceeded` at the ceiling. Planner has separate per-run `max_strategies` and `max_requests` budgets. Flow templates keep their existing `max_requests`, `max_attempts`, `max_parallel` and `max_amount_cents` limits.
- **Shared target governor:** All traffic goes through `PER_HOST_LIMITER.acquire` and `classify_response`. 429 responses with `Retry-After` create host/route backpressure; the planner defers strategies while backpressure is active. No code bypasses or resets the governor to speed up a run.
- **Deterministic reset:** `POST /api/reset` is called through the governed session. Mode A resets before each of the 51 items; Mode B uses `--coverage-reset-lab` to reset before each planner-selected strategy in the local lab. Reset failures are counted and visible, not hidden.
- **Upload sandbox:** Fixture uploads are written only inside a temporary directory created by the fixture; filenames and content are validated against traversal and active content rules. Strategies send boundedly sized test uploads and record evidence; no host filesystem path is writable.
- **SSRF loopback canary:** SSRF checks target only the fixture's own loopback listener (`127.0.0.1:5011`) and strict controls reject external destinations; no internal network scanning or metadata access is performed.
- **GraphQL/AI/rate-limit tests:** Queries are bounded synthetic lab checks with lab-only tokens; rate-limit bursts are bounded by strategy budgets and approvals.

## Evidence integrity and non-fabrication

- Findings are persisted only through `tools.run_engagement.attach_run` when a verifier produces a finding; finding ids are read back from the SQLite store. `regression_matrix` independently re-hashes evidence files inside the engagement evidence root and validates contract/verifier/controls/request-response refs.
- Negative controls are independent checks: verifier strategies test strict control endpoints/source lines; flow strategies rely on the existing flow-DSL contract baseline control run (`control_run.baseline_readable`) plus state-readback. The flow baseline is weaker than a separate endpoint control and is recorded as a limitation; it is not represented as a strict endpoint control.
- Evidence is redacted through `redact_json_payload` (string leaves use `redact_evidence`); focused tests confirm no lab tokens/passwords appear in persisted strategy evidence and every persisted evidence file is valid JSON with a matching SHA-256.
- No skipped test is counted as a pass. Benchmark statuses come from stored records through `regression_matrix`; missing records stay `not_executed`.

## Security findings from this work

- **Fixed evidence redaction JSON corruption (review finding):** `_safe_json_text` previously ran the text regex over serialized JSON. Nested keys such as `invalid_token` or `secret` had part of their object syntax replaced with `[redacted]`, producing invalid JSON in 9 strategy evidence files in both benchmark runs. Replaced with structured recursive `redact_json_payload` (sensitive scalar fields redacted, nested objects preserved, string leaves still pattern-redacted), added assertions in the focused tests and a benchmark-mode check that parses every evidence file and verifies its SHA-256. Both benchmarks were rerun after the fix; all evidence files are valid JSON and contain no lab tokens/passwords.
- **Fixed scope guard bug:** Prior `_application_scope_guard` iterated over the effective scope dict keys (`domains`, `ipRanges`) instead of the values, causing `127.0.0.1` and discovered endpoints to be denied. Fixed in `orchestrator_pkg/orchestrator.py` and covered by E2E/planner tests.
- **Stateful flow ordering risk:** Without per-item lab resets, flow templates that mutate shared seed state (for example card creation toggling card ids) can make a later flow miss its expected readback. This was observed in an initial autonomous run (VB-MASS-003 missed when lab state carried over). The benchmark Mode B path uses the explicit `--coverage-reset-lab` option for fair deterministic comparison; ordinary assessments without resets should expect order-dependent state effects.
- **Local-mode analysis degradation:** `argus assess --local` still reports `Phase analyze failed: DATABASE_URL is not set — cannot create snapshot for analysis` and exits 2 (DEGRADED) while still completing recon/scan coverage planner/report persistence. This is an existing local-mode limitation, not hidden by this work; E2E verification asserts persisted artifacts and reports the exit code honestly.

## Residual risks and review limitations

- The fixture is intentionally vulnerable lab code; it must never be exposed outside loopback.
- API fuzzing/source proof checks operate on the synthetic source fixture; real-world source repositories may have different language/size limits.
- PostgreSQL-backed durability and `verification_results` duplicate-pre-gate paths were not exercised because no PostgreSQL instance or `DATABASE_URL` is available locally. Local mode logs that `verification_results` is unavailable rather than treating it as empty.
- The benchmark uses a single local target and single process; performance numbers include local rate-limit backpressure and source scan time and are not a claim of remote performance.
