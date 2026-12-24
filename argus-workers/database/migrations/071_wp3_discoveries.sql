-- WP3: discovery planning decisions.
-- Additive only. Discovery graph nodes and edges stay in the existing graph
-- tables; this table records one planner decision for each accepted discovery.

CREATE TABLE IF NOT EXISTS discovery_plan_decisions (
    decision_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    objective_id TEXT NOT NULL DEFAULT '',
    discovery_id TEXT NOT NULL DEFAULT '',
    graph_item_id TEXT NOT NULL DEFAULT '',
    graph_item_type TEXT NOT NULL DEFAULT '',
    decision TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    work_item_id TEXT NOT NULL DEFAULT '',
    priority INTEGER NOT NULL DEFAULT 0,
    payload TEXT NOT NULL DEFAULT '{}',
    contract_version TEXT NOT NULL DEFAULT '1.0',
    consumed_at TEXT NOT NULL DEFAULT '',
    consumed_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_discovery_plan_decisions_engagement
    ON discovery_plan_decisions(engagement_id, created_at);

CREATE UNIQUE INDEX IF NOT EXISTS idx_discovery_plan_decisions_discovery
    ON discovery_plan_decisions(engagement_id, discovery_id);
