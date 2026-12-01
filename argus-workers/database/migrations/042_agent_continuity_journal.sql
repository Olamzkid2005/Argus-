-- Migration 042: durable ReAct continuity journal.
--
-- The agent's session store (agent/session_store.py) is in-memory and
-- ephemeral: tool history, observations and the issued action vanish with the
-- MCP worker process, and `agent_decisions` is an audit/cost record, not a
-- restorable interaction history. This table is that history: an append-only,
-- per-engagement ordered journal of what the agent did, so a fresh worker can
-- reconstruct the interaction and continue instead of repeating work.
--
-- Conventions that matter for recovery:
--   * engagement_id is TEXT, not a UUID FK. Argus supports local engagements
--     ("ENG-muofqp0u-1m") whose row lives in SQLite; see migration 026.
--   * sequence is per engagement and monotonic from 1. The unique index is
--     what makes "the next event" unambiguous; two writers racing for the same
--     sequence get a constraint error instead of a silently interleaved journal.
--   * the table is append-only. Compaction records a context_compacted event
--     that names the sequence it summarizes; it never deletes history.
--
-- NOTE: no explicit BEGIN/COMMIT; the migration runner owns the transaction.

CREATE TABLE IF NOT EXISTS agent_continuity_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id TEXT NOT NULL,
    sequence BIGINT NOT NULL,
    event_type TEXT NOT NULL,
    phase TEXT NOT NULL DEFAULT '',
    session_id TEXT NOT NULL DEFAULT '',
    action_id TEXT NOT NULL DEFAULT '',
    tool TEXT NOT NULL DEFAULT '',
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT agent_continuity_events_sequence_unique
        UNIQUE (engagement_id, sequence)
);

CREATE INDEX IF NOT EXISTS idx_agent_continuity_events_engagement
    ON agent_continuity_events(engagement_id, sequence);

CREATE INDEX IF NOT EXISTS idx_agent_continuity_events_type
    ON agent_continuity_events(engagement_id, event_type, sequence);

COMMENT ON TABLE agent_continuity_events IS
    'Append-only ReAct interaction journal; one ordered stream per engagement. Recovery input, not an LLM prompt.';

COMMENT ON COLUMN agent_continuity_events.sequence IS
    'Monotonic per-engagement position, starting at 1. Compaction references this to say what a summary covers.';

COMMENT ON COLUMN agent_continuity_events.payload IS
    'Event detail. Secret-looking keys and values are redacted before insert; never store credentials here.';
