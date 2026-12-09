-- Migration 051: cross-tool/pass observation identity with provenance.
--
-- The continuity journal remains the canonical observation history. This table
-- is a narrow lookup projection: one row per (engagement, identity) and an
-- append-only provenance list of the tools, actions and passes that saw the
-- same observation. It never replaces an existing source.
--
-- The identity is computed by agent/observation_index.py and deliberately
-- excludes the source tool, while including endpoint, method, parameter,
-- payload digest, finding type and verification contract. Two observations
-- merge only when they describe the same work.

CREATE TABLE IF NOT EXISTS agent_observation_index (
    engagement_id TEXT NOT NULL,
    identity TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    endpoint TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL DEFAULT '',
    parameter TEXT NOT NULL DEFAULT '',
    finding_type TEXT NOT NULL DEFAULT '',
    contract_id TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    provenance JSONB NOT NULL DEFAULT '[]'::jsonb,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (engagement_id, identity)
);

CREATE INDEX IF NOT EXISTS idx_agent_observation_index_engagement
    ON agent_observation_index(engagement_id, last_seen_at DESC);

COMMENT ON TABLE agent_observation_index IS
    'Lookup projection for cross-tool observation identity; the journal remains canonical.';

COMMENT ON COLUMN agent_observation_index.provenance IS
    'Append-only list of source_tool/action_id/pass_id/sequence/evidence entries.';
