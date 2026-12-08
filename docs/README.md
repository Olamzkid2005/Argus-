> **Current-status notice (verified 2026-09-01):** This document is a dated decision, plan, audit, or historical record. Its completion claims are not a current implementation guarantee; current source, configuration, and tests are authoritative.

# Argus — Documentation Index

Technical documentation and reference for the Argus security assessment platform.

> **Current-status policy (verified 2026-09-01):** Documents in this directory are a mixture of architecture decisions, implementation plans, dated audits, and historical session reports. A status marker in a historical document is not proof of the current implementation. Current source, configuration, and tests are authoritative.

## Current verification snapshot

Verified against source on **2026-12-05** (master, commit `87c7ffcd`). Every number
below was counted from the tree itself; nothing here is carried over from an
older report.

- `docs/` contains **101 files**: 95 Markdown, 2 text, 3 JSON, 1 Python helper,
  including **24 ADRs** (`docs/adr/ADR-001.md`–`ADR-024.md`), governance
  material, and `scripts/update-audit-docs.py`.
- `argus-workers/tools/definitions/` contains **74 YAML tool definitions**;
  `argus-workers/tool_definitions.py` exposes **82 entries** in `TOOLS`
  (74 generated from YAML plus 8 tools that exist only as inline registrations:
  `intelligence-engine`, `attack-graph`, `post_exploitation`,
  `credential_replay`, `internal_probe`, `report-generator`,
  `compliance-check`, `ai_surface_detected`). `tool_definitions.py` also carries
  33 inline `_register()` overrides of YAML entries, 41 inline calls in total.
- `Argus-Tui/packages/opencode/src/argus/workflows/tool-definitions.yaml` is a
  **separate, intentional** TypeScript planning registry with **80 tools**; the
  two registries are not generated from each other.
- `Argus-Tui/packages/opencode/src/argus/shared/capabilities.ts` defines
  **37 capabilities**.
- `argus-workers/database/migrations/` contains **48 SQL migrations**
  (`001_base_schema.sql` … `048_verification_contracts.sql`).
- The CLI registers **13 commands** in `argus/main.ts` (`assess`, `doctor`,
  `report`, `resume`, `verify`, `evidence`, `config`, `encryption`,
  `engagements`, `findings`, `workflows`, `tools`, `skill`); the TUI exposes
  **17 slash commands** in `argus/tui-commands.ts`.
- The Python CLI (`argus-workers/cli/main.py`) registers **21 commands** after
  the execution-timeline addition (`assess`, `scan`, `recon`, `report`, `list`,
  `init`, `health`, `resume`, `verify`, `trends`, `coverage`,
  `graph-coverage`, `lifecycle`, `scope`, `surface`, `chain`, `diff`, `triage`,
  `remember`, `memory-gc`, `timeline`). It is a separate surface from
  `argus/main.ts`; see `docs/architecture/phase-4-command-surface.md`.
- `contracts/verification_contracts.json` declares **13 verification contracts**
  (schema version 1); `docs/conformance/requirements.json` tracks **35
  requirements**, **25 control-plane requirements**, and **8 integration
  requirements**.
- Test inventory: **389 TypeScript test/spec files** under
  `Argus-Tui/packages/opencode/test` (568 across all packages) and **508 Python test
  modules** under `argus-workers/tests`.

Historical test-run counts recorded in older documents (for example "4,908
passed" or "76/79 focused regression") describe the environment of their own
date and are **not** current baselines. This snapshot records structure, not a
test run; the authoritative result is whatever `make test` prints in your
checkout.

## Document categories

| Area | Documents |
|---|---|
| Architecture and decisions | `ARCHITECTURE_*.md`, `adr/`, tool-registry documents, `SKILL_INTELLIGENCE.md` (skill subsystem) |
| Plans and designs | `*-plan.md`, `implementation-order.txt`, design/prompts |
| Audits and reports | `70-*`, `80-*`, `BUG_SWEEP_REPORT.md`, readiness/autonomy reports |
| Operations and governance | `DB_VOLUME_CLEANUP.md`, `FAILURE_MODE_CHECKLIST.md`, `governance/` |
| Historical records | `comprehensive-change-log.md`, `session-progress-2026-07-13.md`, workstream reports |

## Important interpretation rules

1. A plan describes intended work; it does not establish that the work exists.
2. A dated audit reports what was observed at that date and may be stale.
3. A checkbox is not accepted as evidence without source/configuration/test verification.
4. Environment-dependent tests and external tools must be reported separately from code failures.
5. Destructive operational instructions, especially Docker volume cleanup, must not be run without explicit confirmation.

See each document's current-status notice for its verification scope.