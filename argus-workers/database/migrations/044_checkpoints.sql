-- Migration 044: durable checkpoints for pause/resume.
--
-- `CheckpointManager` (checkpoint_manager.py) has always written the
-- per-phase and per-tool checkpoints that resume depends on, but no migration
-- ever created the table. On PostgreSQL every `save_tool_checkpoint` therefore
-- logged "relation checkpoints does not exist" and returned "", and
-- `get_completed_tools` always came back empty: a restarted worker repeated
-- work it had already finished (Workflow E). SQLite had its own schema
-- (`database/sqlite_checkpoint.py`); PostgreSQL did not.
--
-- engagement_id is TEXT rather than UUID for the same reason migration 026
-- widened agent decisions: local engagements ("ENG-…") have no UUID.
--
-- NOTE: no explicit BEGIN/COMMIT; the migration runner owns the transaction.

CREATE TABLE IF NOT EXISTS checkpoints (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id TEXT NOT NULL,
    -- "phase" for a phase checkpoint, "phase:tool" for a per-tool one
    -- (checkpoint_manager.save_tool_checkpoint).
    phase TEXT NOT NULL,
    data JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_checkpoints_engagement_created
    ON checkpoints (engagement_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_checkpoints_engagement_phase
    ON checkpoints (engagement_id, phase);

COMMENT ON TABLE checkpoints IS
    'Per-phase and per-tool resume checkpoints; a completed tool is skipped on resume.';
