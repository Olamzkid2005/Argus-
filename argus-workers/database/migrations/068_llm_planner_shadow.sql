-- Migration 068: LLM exploration planner shadow retention + evaluation
--
-- Keeps the complete proposal sets and comparison metrics of a planning turn
-- so an LLM planner can be evaluated against the deterministic ExplorationPlanner
-- before it is enabled. Columns are nullable: existing turns and callers that
-- do not set them keep working unchanged.

ALTER TABLE planner_turns
    ADD COLUMN IF NOT EXISTS planner_mode TEXT,
    ADD COLUMN IF NOT EXISTS proposals JSONB,
    ADD COLUMN IF NOT EXISTS shadow_comparison JSONB;

COMMENT ON COLUMN planner_turns.planner_mode IS
    'Planner selected for the turn: deterministic | llm | llm_shadow (null for legacy rows).';
COMMENT ON COLUMN planner_turns.proposals IS
    'Complete retained proposal sets for shadow evaluation (deterministic + llm).';
COMMENT ON COLUMN planner_turns.shadow_comparison IS
    'Bounded comparison metrics: novelty, target validity, duplicate rate, evidence use, latency, cost.';
