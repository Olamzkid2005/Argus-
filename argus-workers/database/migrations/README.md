# Database Migrations

## Migration Files

- `001_base_schema.sql` — Core tables: engagements, findings, feature_flags, user_settings
- `002_audit_logging.sql` — Audit logging: audit_log, performance_log
- `003_webhooks_loop_budgets.sql` — Webhook dispatch: webhooks, loop_budgets
- `004_*`+ — Higher-numbered migrations (these exist as separate files in this directory)
- `055_spec_experiences.sql` — SPEC cross-engagement procedure experience and
  diagnostic history (`spec_experiences`); never an authorization source, and
  separate from the per-engagement continuity memory in `045`
- `059_incremental_intelligence.sql` — Incremental Intelligence cross-engagement
  lifecycle (`incremental_intelligence`, append-only `..._versions`, `..._links`,
  `..._usage`); consumes SPEC-verified discoveries and never grants authorization
- `060_incremental_intelligence_keyset_indexes.sql` — keyset pagination indexes
  for Incremental Intelligence heads and SPEC experiences on upgraded databases
- `061_stage_plans.sql` — todo-driven stage plans (`stage_plans`,
  `planner_todo_dependencies`, `stage_gate_events`) and planner todo plan/item,
  evidence, outcome and supersession columns
- `067_evidence_driven_planner.sql` — LLM graph-planner telemetry columns on
  `planner_turns`, durable `planner_shadow_records` comparisons, and hypothesis
  evidence columns (`supporting_fact_ids`, `contradicting_fact_ids`, goal link).
- `066_autonomous_investigation_supervision.sql` — additive live supervision,
  objective ledger, replan/strategy, skill/tool receipts and negative-result
  provenance tables (also created on SQLite by `supervision.schema`)
- `070_wp2_replanning.sql` — durable attempts, one replan request per failure,
  and blocker records (also created on SQLite by `supervision.schema`)
- `071_wp3_discoveries.sql` — one planner decision per accepted discovery with
  source work item and evidence lineage (also created on SQLite)

## How to Apply

Migrations are applied automatically by `run_migrations()` in the database connection module.
Base schema (migrations 001-003) is also initialized via `argus-workers/database/init/01-schema.sql`
and `argus-workers/database/init/02-audit.sql` which are mounted as Docker entrypoint scripts.

## Migration Convention

- Each file is numbered sequentially (001, 002, 003, ...)
- Files contain idempotent SQL (CREATE IF NOT EXISTS)
- Migrations are applied in numerical order
- Down migrations are commented out at the bottom of each file
