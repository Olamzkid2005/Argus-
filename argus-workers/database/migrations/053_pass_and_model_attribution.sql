-- Migration 053: assessment pass attribution and LLM provider/model identity.
--
-- The columns are nullable so older rows and SQLite/local mode remain valid.
-- A metric that needs a pass id reports "unavailable" when it is NULL; it never
-- groups by phase or invents a pass from timestamps.

ALTER TABLE agent_decisions
    ADD COLUMN IF NOT EXISTS llm_provider TEXT,
    ADD COLUMN IF NOT EXISTS llm_model TEXT,
    ADD COLUMN IF NOT EXISTS assessment_pass_id TEXT;

ALTER TABLE tool_metrics
    ADD COLUMN IF NOT EXISTS assessment_pass_id TEXT;

ALTER TABLE verification_results
    ADD COLUMN IF NOT EXISTS assessment_pass_id TEXT;

CREATE INDEX IF NOT EXISTS idx_agent_decisions_pass
    ON agent_decisions(engagement_id, assessment_pass_id);

CREATE INDEX IF NOT EXISTS idx_tool_metrics_pass
    ON tool_metrics(engagement_id, assessment_pass_id);

CREATE INDEX IF NOT EXISTS idx_verification_results_pass
    ON verification_results(engagement_id, assessment_pass_id);

COMMENT ON COLUMN agent_decisions.llm_provider IS
    'Provider identity at decision time; NULL for rows written before migration 053.';
COMMENT ON COLUMN agent_decisions.llm_model IS
    'Model identity at decision time; NULL is unknown, never a default.';
COMMENT ON COLUMN agent_decisions.assessment_pass_id IS
    'Assessment pass identity; NULL means per-pass attribution is unavailable.';
