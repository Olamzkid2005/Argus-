-- Migration 067: Evidence-driven planning engine
--
-- Adds the durable pieces the LLM graph planner needs without introducing a
-- second source of truth:
--  - planner_turns telemetry columns (planner kind, provider/model, fallback
--    reason, failure class, latency, token usage) so operational status is
--    observable from the database and not only from logs.
--  - planner_shadow_records for durable deterministic-vs-LLM comparisons.
--  - hypotheses evidence columns so persisted hypotheses can reference the
--    canonical facts that support or contradict them.
--  - an edge index for lineage lookups (facts -> intents -> facts).
--
-- NOTE: no explicit BEGIN/COMMIT; the migration runner owns the transaction.

ALTER TABLE planner_turns
    ADD COLUMN IF NOT EXISTS planner_mode TEXT,
    ADD COLUMN IF NOT EXISTS planner_kind TEXT,
    ADD COLUMN IF NOT EXISTS model_provider TEXT,
    ADD COLUMN IF NOT EXISTS model_name TEXT,
    ADD COLUMN IF NOT EXISTS fallback_reason TEXT,
    ADD COLUMN IF NOT EXISTS failure_class TEXT,
    ADD COLUMN IF NOT EXISTS latency_ms INTEGER,
    ADD COLUMN IF NOT EXISTS input_tokens INTEGER,
    ADD COLUMN IF NOT EXISTS output_tokens INTEGER,
    ADD COLUMN IF NOT EXISTS cost_usd DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS decision_summary JSONB;

COMMENT ON COLUMN planner_turns.planner_mode IS
    'Resolved ARGUS_LLM_GRAPH_PLANNER mode: off | shadow | on.';
COMMENT ON COLUMN planner_turns.planner_kind IS
    'Who produced the applied decision: llm | deterministic | fallback | shadow.';
COMMENT ON COLUMN planner_turns.fallback_reason IS
    'Why the LLM planner was not used (provider_unavailable, timeout, malformed_json, ...).';
COMMENT ON COLUMN planner_turns.failure_class IS
    'Machine-readable failure classification for the turn decision.';

CREATE INDEX IF NOT EXISTS idx_planner_turns_kind
    ON planner_turns(engagement_id, planner_kind);

CREATE TABLE IF NOT EXISTS planner_shadow_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id UUID NOT NULL,
    planner_turn_id UUID REFERENCES planner_turns(id) ON DELETE SET NULL,
    snapshot_digest TEXT NOT NULL,
    deterministic_proposals JSONB NOT NULL DEFAULT '[]'::jsonb,
    llm_proposals JSONB NOT NULL DEFAULT '[]'::jsonb,
    model_provider TEXT,
    model_name TEXT,
    validation_results JSONB NOT NULL DEFAULT '{}'::jsonb,
    evidence_references JSONB NOT NULL DEFAULT '[]'::jsonb,
    duplicate_rate DOUBLE PRECISION,
    novel_directions JSONB NOT NULL DEFAULT '[]'::jsonb,
    execution_outcomes JSONB NOT NULL DEFAULT '{}'::jsonb,
    latency_ms INTEGER,
    input_tokens INTEGER,
    output_tokens INTEGER,
    cost_usd DOUBLE PRECISION,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE planner_shadow_records IS
    'Durable deterministic-vs-LLM planner comparison records (shadow mode).';

CREATE INDEX IF NOT EXISTS idx_planner_shadow_records_engagement
    ON planner_shadow_records(engagement_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_planner_shadow_records_turn
    ON planner_shadow_records(planner_turn_id);

ALTER TABLE hypotheses
    ADD COLUMN IF NOT EXISTS origin TEXT,
    ADD COLUMN IF NOT EXISTS goal_node_id UUID,
    ADD COLUMN IF NOT EXISTS supporting_fact_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS contradicting_fact_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS planner_meta JSONB NOT NULL DEFAULT '{}'::jsonb;

COMMENT ON COLUMN hypotheses.supporting_fact_ids IS
    'Canonical graph fact ids supporting this hypothesis.';
COMMENT ON COLUMN hypotheses.contradicting_fact_ids IS
    'Canonical graph fact ids contradicting this hypothesis.';
COMMENT ON COLUMN hypotheses.planner_meta IS
    'Bounded planner metadata (expected yield, last reassessment turn).';

CREATE INDEX IF NOT EXISTS idx_hypotheses_goal
    ON hypotheses(engagement_id, goal_node_id);

CREATE INDEX IF NOT EXISTS idx_graph_node_edges_type
    ON graph_node_edges(engagement_id, edge_type, created_at DESC);
