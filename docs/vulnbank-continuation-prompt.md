# Handoff prompt — continue VulnBank gap closure on `feat/vulnbank-gap-closure`

Copy this prompt into the next coding-agent session:

---

Continue the VulnBank gap-closure programme in the Argus repository on the existing branch `feat/vulnbank-gap-closure`.

Repository and worktree:
- Main repository: `/Users/mac/Documents/Argus-`
- Worktree to edit: `/Users/mac/Documents/Argus-/.worktrees/vulnbank-gap-closure`
- Branch: `feat/vulnbank-gap-closure` (already pushed to `origin`)
- Plan: `docs/vulnbank-gap-closure-plan.md`
- Current stage: **Stage 1 — Trust foundation**

Completed on this branch:
- **Stage 0** — W0.1 regression matrix/checklist, W0.2 tool health check, W0.3 regression runner. Report: `docs/vulnbank-stage0-report.md`.
- **W1.1** — engagement binding and strict assessment boundary. Report: `docs/vulnbank-w1.1-report.md`.
- **W1.2** — auth wrappers and transport. Report: `docs/vulnbank-w1.2-report.md`.
- **W1.3** — browser proof to authoritative Python persistence. Report: `docs/vulnbank-w1.3-report.md`.

Next workstream: **W1.4 — Trust-chain proof on a lab target** (plan section around `### W1.4`).

Read first:
1. `docs/vulnbank-gap-closure-plan.md` — especially Stage 1, W1.4, the completion gate, and the non-negotiable rules.
2. `docs/vulnbank-w1.1-report.md`, `docs/vulnbank-w1.2-report.md`, `docs/vulnbank-w1.3-report.md` — what was implemented and the open items.
3. Relevant existing code before editing: `argus-workers/tools/run_engagement.py`, `argus-workers/tools/verification_agent.py`, `argus-workers/tools/verification/`, `argus-workers/security_coverage/`, `argus-workers/database/repositories/verification_repository.py`, `argus-workers/mcp_server.py`, `Argus-Tui/packages/opencode/src/argus/workflow-runner.ts`, `src/argus/browser/`, and the Stage 0 regression/test fixtures.

W1.4 goal and acceptance:
- Build an end-to-end test that registers or uses two identities, runs a scoped scan and a browser verification, and checks that one engagement holds executions, findings, evidence files, and a verification row.
- Test fail-closed cases: unbound call, out-of-scope call, missing proof.
- Acceptance: Stage 1 exit condition met; every stored finding links to an evidence file; browser proof appears in the Python verification store; coverage reports only the verified item as verified.
- Verification required by the plan: integration test with fixture app and local store; then, only with operator approval, the first `ARGUS-VULNBANK-REGRESSION` partial run.
- Do not start Stage 2 work until W1.4 and its review are complete.

Constraints:
- Work only in the worktree unless told otherwise. Do not revert unrelated changes in the main repository.
- Preserve scope checks, egress policy, approval checks, engagement binding, and secret-redaction helpers.
- Every workstream needs an independent code-review pass before merge, checking scope, egress, approval, secret redaction, and evidence honesty.
- Run Bun tests from `/Users/mac/Documents/Argus-/.worktrees/vulnbank-gap-closure/Argus-Tui/packages/opencode` using `--timeout 30000` when needed.
- Run Python tests/Ruff from the worktree's `argus-workers` environment. If new test files are added, regenerate the inventory from the worktree root with `python3 scripts/test_inventory.py --write-doc` and verify with `--check`.
- Do not claim a task is done until the relevant tests or commands actually ran; report skipped/DB-dependent checks honestly.
- Do not commit or push unless the operator explicitly asks in that session.
- Write a concise workstream report (using the existing `docs/vulnbank-w1.*-report.md` style) and include checks run, open items, and evidence honesty notes.

Current known open items:
- Independent code review for W1.1–W1.3 is still pending.
- Live two-identity lab check has not been run.
- PostgreSQL-dependent integration tests were skipped locally because no test database was configured.
- W1.3 added the browser evidence-submission path (`verification_record`) and `/verify` submission; use these when building the W1.4 trust chain.

Start by checking `git status`, reading the W1.4 section of the plan, then implement W1.4 in small, testable steps and report exactly what you ran.

