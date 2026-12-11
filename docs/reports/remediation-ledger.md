# Remediation ledger

Engineering workstream for defects found during operator live tests. Newest entries on top inside each section. History is append-only.

Batch: `2026-12-12`
Branch: `fix/remediation-2026-12-12`
Base: `origin/master` at `573552bd`

## Entries

### BUG-001 — ai-surface misses known OpenAPI paths

- Reported: 2026-12-12 (live recon report, VulnBank)
- Symptom: `ai-surface` reported "no openapi.json" while `/static/openapi.json` was retrievable.
- Category: TOOL FAILURE
- Priority: P2
- Reproduction: confirmed from the run artifact. Tool output claims a clean negative after probing only 4 paths.
- Root cause: `argus-workers/tools/scripts/delegate_shim.py` `AI_PATHS` contains only `/.well-known/ai-plugin.json`, `/openapi.json`, `/v1/models`, `/api/tags`. No discovery from the page, and no common spec locations such as `/static/openapi.json`.
- Fix: not started.
- Regression test: not written.
- Status: OPEN

### BUG-002 — testssl reports a clean negative when no handshake occurred

- Reported: 2026-12-12 (live recon report, VulnBank)
- Symptom: tool output said "no issues reported by openssl ... Clean negative", while also saying no TLS handshake succeeded. The coordinator had to correct it in prose.
- Category: REPORTING (incorrect security result)
- Priority: P1
- Reproduction: confirmed from the run artifact. `run_testssl` on a host that never completes a handshake returns the shared `negative()` finding, which always uses confidence `high` and the title "no issues reported".
- Root cause: the no-handshake branch reused `negative()`. That helper cannot express "the check did not run". The two states were collapsed into one.
- Fix: added `inconclusive()` in `delegate_shim.py`; the no-handshake branch now emits `TESTSSL_INCONCLUSIVE`, severity `info`, confidence `low`, with an explicit limit in the description. Added the type to the finding allowlist.
- Regression test: `tests/test_delegate_shim.py::test_tls_probe_without_handshake_is_inconclusive_not_a_clean_negative`.
- Validation: `pytest tests/test_delegate_shim.py tests/test_testssl.py -q` → 74 passed, 1 warning, 0 failed (146s). Includes the new regression test. Not yet retested in a live run.
- Status: NEEDS OPERATOR RETEST

### BUG-003 — TUI command sync set omits blitz, spec and encryption

- Reported: 2026-12-12 (operator asked why `/blitz` had no autocomplete match)
- Symptom: `ARGUS_TUI_COMMANDS` in `prompt/index.tsx` is documented as "must be kept in sync" but lacks `blitz`, `spec`, `encryption` and `encrypt`.
- Category: UX / CONFIGURATION
- Priority: P3
- Reproduction: static. The set and `getArgusTuiCommands()` differ.
- Impact: dispatch can route these slashes to a server command if one with the same name exists. It does not cause the empty autocomplete. That was Argus mode not being set.
- Fix: not started.
- Status: OPEN

### BUG-004 — TUI recon runs leave no engagement or evidence records

- Reported: 2026-12-12 (evidence audit of the first recon)
- Symptom: the completed recon produced a report that says observations are evidence-linked, but no engagement, finding or evidence artifact exists. Only the session transcript and one tool-output file are stored.
- Category: EVIDENCE
- Priority: P1
- Reproduction: confirmed. `~/.argus/evidence` does not exist; the reports carry no artifact IDs; the run has no engagement ID.
- Root cause: not established. The TUI recon path is not the assessment path, so it does not create an engagement.
- Fix: not started. Needs a scoped design decision before code.
- Status: OPEN

### BUG-005 — task part stays running after the app closes

- Reported: 2026-12-12 (recon session inspection)
- Symptom: the parent `task` part remains `running` after the TUI closes mid-subagent.
- Category: RECOVERY
- Priority: P3
- Reproduction: confirmed in the session database.
- Root cause: not established.
- Fix: not started.
- Status: OPEN

## Intake rules

- A target vulnerability is not an Argus defect.
- Environmental gaps (no PostgreSQL, no Redis, missing master key) are recorded as environment notes, not code defects, unless Argus mishandles them.
- Every fixed entry needs a regression test and a validation line before it moves to VALIDATED.
