-- 074: unified collaborative recursive agent hierarchy, structured messages
-- and shared engagement discoveries.
-- Additive and idempotent.

CREATE TABLE IF NOT EXISTS collab_agents (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    parent_agent_id TEXT,
    root_agent_id TEXT NOT NULL,
    depth INTEGER NOT NULL DEFAULT 0,
    session_id TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT '',
    objective TEXT NOT NULL,
    task_type TEXT NOT NULL DEFAULT 'specialist',
    reason TEXT NOT NULL DEFAULT '',
    deliverables TEXT NOT NULL DEFAULT '[]',
    completion_conditions TEXT NOT NULL DEFAULT '[]',
    scope TEXT NOT NULL DEFAULT '[]',
    tool_authorization TEXT NOT NULL DEFAULT '[]',
    execution_mode TEXT NOT NULL DEFAULT 'conversation',
    target TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'created',
    progress TEXT NOT NULL DEFAULT '',
    resource_budget TEXT NOT NULL DEFAULT '{}',
    budget_remaining TEXT NOT NULL DEFAULT '{}',
    result TEXT NOT NULL DEFAULT '{}',
    error TEXT NOT NULL DEFAULT '',
    dedupe_key TEXT NOT NULL DEFAULT '',
    metadata TEXT NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_collab_agents_engagement ON collab_agents(engagement_id, created_at);
CREATE INDEX IF NOT EXISTS idx_collab_agents_parent ON collab_agents(parent_agent_id);
CREATE INDEX IF NOT EXISTS idx_collab_agents_root ON collab_agents(root_agent_id, depth);

CREATE TABLE IF NOT EXISTS collab_messages (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    message_type TEXT NOT NULL,
    correlation_id TEXT NOT NULL DEFAULT '',
    payload TEXT NOT NULL DEFAULT '{}',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'queued',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivered_at TIMESTAMPTZ,
    read_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_collab_messages_recipient ON collab_messages(engagement_id, recipient_id, created_at);

CREATE TABLE IF NOT EXISTS collab_discoveries (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    origin_agent_id TEXT NOT NULL,
    discovery_type TEXT NOT NULL,
    summary TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    confidence DOUBLE PRECISION NOT NULL DEFAULT 0.5,
    status TEXT NOT NULL DEFAULT 'observed',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    provenance TEXT NOT NULL DEFAULT '{}',
    fingerprint TEXT NOT NULL DEFAULT '',
    content_hash TEXT NOT NULL DEFAULT '',
    conflict_of TEXT NOT NULL DEFAULT '',
    superseded_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_collab_discoveries_engagement ON collab_discoveries(engagement_id, created_at);
CREATE INDEX IF NOT EXISTS idx_collab_discoveries_fingerprint ON collab_discoveries(engagement_id, fingerprint);

CREATE TABLE IF NOT EXISTS collab_events (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    agent_id TEXT NOT NULL DEFAULT '',
    event_type TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_collab_events_engagement ON collab_events(engagement_id, created_at);
