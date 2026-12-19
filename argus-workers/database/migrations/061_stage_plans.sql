-- Migration 061: todo-driven stage plans, dependency rows and gate events (M2)
--
-- Implements the persistent model from docs/todo-driven-orchestration-plan.md
-- §4. The design document names this migration 048_stage_plans.sql, but 048 is
-- already occupied by 048_verification_contracts.sql, so the next available
-- number is used here.
--
-- Changes:
--   * planner_todos gains plan/item/stage columns, acceptance/targets, evidence
--     refs, outcome and supersession pointers. Existing rows stay valid with
--     plan_id/item_key NULL.
--   * stage_plans stores immutable committed revisions (draft -> committed ->
--     superseded). At most one committed plan exists per (engagement, stage,
--     phase) key.
--   * planner_todo_dependencies stores multi-dependency edges; the legacy
--     single depends_on column remains and is merged into the same checks.
--   * stage_gate_events is the ordered audit trail for gate decisions.
--
-- Additive and idempotent. No explicit BEGIN/COMMIT: the migration runner owns
-- the transaction.

ALTER TABLE planner_todos
    ADD COLUMN IF NOT EXISTS plan_id UUID,
    ADD COLUMN IF NOT EXISTS item_key TEXT,
    ADD COLUMN IF NOT EXISTS stage TEXT,
    ADD COLUMN IF NOT EXISTS phase TEXT,
    ADD COLUMN IF NOT EXISTS intent TEXT,
    ADD COLUMN IF NOT EXISTS acceptance JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS targets JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS priority INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS superseded_by UUID,
    ADD COLUMN IF NOT EXISTS evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS evidence_gap JSONB,
    ADD COLUMN IF NOT EXISTS outcome TEXT,
    ADD COLUMN IF NOT EXISTS outcome_reason TEXT,
    ADD COLUMN IF NOT EXISTS superseded_reason TEXT;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'planner_todos_status_check'
    ) THEN
        ALTER TABLE planner_todos
            ADD CONSTRAINT planner_todos_status_check
            CHECK (status IN (
                'open', 'in_progress', 'done', 'blocked', 'superseded', 'retired'
            ));
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'planner_todos_acceptance_array'
    ) THEN
        ALTER TABLE planner_todos
            ADD CONSTRAINT planner_todos_acceptance_array
            CHECK (jsonb_typeof(acceptance) = 'array');
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'planner_todos_targets_array'
    ) THEN
        ALTER TABLE planner_todos
            ADD CONSTRAINT planner_todos_targets_array
            CHECK (jsonb_typeof(targets) = 'array');
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'planner_todos_evidence_refs_array'
    ) THEN
        ALTER TABLE planner_todos
            ADD CONSTRAINT planner_todos_evidence_refs_array
            CHECK (jsonb_typeof(evidence_refs) = 'array');
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'planner_todos_outcome_check'
    ) THEN
        ALTER TABLE planner_todos
            ADD CONSTRAINT planner_todos_outcome_check
            CHECK (outcome IS NULL OR outcome IN ('done', 'failed', 'blocked'));
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'planner_todos_evidence_gap_object'
    ) THEN
        ALTER TABLE planner_todos
            ADD CONSTRAINT planner_todos_evidence_gap_object
            CHECK (evidence_gap IS NULL OR jsonb_typeof(evidence_gap) = 'object');
    END IF;
END $$;

COMMENT ON COLUMN planner_todos.plan_id IS
    'Stage plan revision that created this todo; null for legacy rows.';
COMMENT ON COLUMN planner_todos.item_key IS
    'Item key within the plan revision; unique together with plan_id.';
COMMENT ON COLUMN planner_todos.superseded_by IS
    'Plan id that replaced this todo during a replan.';
COMMENT ON COLUMN planner_todos.evidence_refs IS
    'Evidence references supplied on completion.';
COMMENT ON COLUMN planner_todos.evidence_gap IS
    'Recorded evidence gap when a done completion is refused; null once resolved.';
COMMENT ON COLUMN planner_todos.outcome IS
    'Completion outcome: done, failed or blocked; null while unresolved.';
COMMENT ON COLUMN planner_todos.outcome_reason IS
    'Reason recorded for a failed or blocked outcome.';
COMMENT ON COLUMN planner_todos.superseded_reason IS
    'Reason recorded when open/in_progress work is superseded by a replan.';
COMMENT ON COLUMN planner_todos.status IS
    'Todo lifecycle: open, in_progress, done, blocked, superseded, retired.';

CREATE UNIQUE INDEX IF NOT EXISTS idx_planner_todos_plan_item
    ON planner_todos(plan_id, item_key)
    WHERE plan_id IS NOT NULL;

-- Stage-plan revisions may carry the same item digest across a replan; the
-- per-plan item_key uniqueness above owns plan rows, while the existing
-- idempotency index keeps owning legacy (plan_id IS NULL) rows.
DROP INDEX IF EXISTS idx_planner_todos_dedupe;
CREATE UNIQUE INDEX IF NOT EXISTS idx_planner_todos_dedupe
    ON planner_todos(engagement_id, dedupe_key)
    WHERE dedupe_key IS NOT NULL AND plan_id IS NULL;

CREATE INDEX IF NOT EXISTS idx_planner_todos_stage_status
    ON planner_todos(engagement_id, stage, phase, status);

CREATE INDEX IF NOT EXISTS idx_planner_todos_superseded_by
    ON planner_todos(superseded_by)
    WHERE superseded_by IS NOT NULL;

CREATE TABLE IF NOT EXISTS stage_plans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id UUID NOT NULL,
    stage TEXT NOT NULL,
    phase TEXT,
    revision INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'draft'
        CHECK (status IN ('draft', 'committed', 'superseded', 'abandoned')),
    plan_digest TEXT NOT NULL DEFAULT '',
    plan_summary TEXT NOT NULL DEFAULT '',
    author TEXT NOT NULL DEFAULT 'llm',
    model TEXT,
    prompt_digest TEXT,
    parent_plan_id UUID REFERENCES stage_plans(id),
    replan_reason TEXT,
    validation_errors JSONB NOT NULL DEFAULT '[]'::jsonb,
    committed_at TIMESTAMPTZ,
    superseded_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE stage_plans IS
    'Immutable committed stage plan revisions; open todos are rebuilt on replan.';
COMMENT ON COLUMN stage_plans.status IS
    'Plan lifecycle: draft, committed, superseded, abandoned.';
COMMENT ON COLUMN stage_plans.plan_digest IS
    'SHA-256 digest of the canonical plan item JSON.';
COMMENT ON COLUMN stage_plans.parent_plan_id IS
    'Committed plan revision replaced by this revision, when this is a replan.';

CREATE UNIQUE INDEX IF NOT EXISTS idx_stage_plans_key_revision
    ON stage_plans(engagement_id, stage, COALESCE(phase, ''), revision);

CREATE UNIQUE INDEX IF NOT EXISTS idx_stage_plans_one_committed
    ON stage_plans(engagement_id, stage, COALESCE(phase, ''))
    WHERE status = 'committed';

CREATE INDEX IF NOT EXISTS idx_stage_plans_engagement
    ON stage_plans(engagement_id, stage, created_at DESC);

CREATE TABLE IF NOT EXISTS planner_todo_dependencies (
    todo_id UUID NOT NULL REFERENCES planner_todos(id) ON DELETE CASCADE,
    depends_on_todo_id UUID NOT NULL REFERENCES planner_todos(id) ON DELETE CASCADE,
    PRIMARY KEY (todo_id, depends_on_todo_id),
    CHECK (todo_id <> depends_on_todo_id)
);

COMMENT ON TABLE planner_todo_dependencies IS
    'Multi-dependency edges between planner todos; merged with legacy depends_on.';

CREATE INDEX IF NOT EXISTS idx_planner_todo_dependencies_depends_on
    ON planner_todo_dependencies(depends_on_todo_id);

CREATE TABLE IF NOT EXISTS stage_gate_events (
    id BIGSERIAL PRIMARY KEY,
    engagement_id UUID NOT NULL,
    stage TEXT NOT NULL,
    phase TEXT,
    plan_id UUID REFERENCES stage_plans(id),
    kind TEXT NOT NULL,
    snapshot_digest TEXT,
    detail JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE stage_gate_events IS
    'Ordered audit trail of stage-gate snapshots, plans, claims and completions.';
COMMENT ON COLUMN stage_gate_events.kind IS
    'snapshot | plan_rejected | plan_committed | stage_started | item_claimed | '
    'item_completed | stage_completed | replan_requested | stage_blocked | gate_failed';

CREATE INDEX IF NOT EXISTS idx_stage_gate_events_engagement
    ON stage_gate_events(engagement_id, created_at);

CREATE INDEX IF NOT EXISTS idx_stage_gate_events_stage
    ON stage_gate_events(engagement_id, stage, created_at);
