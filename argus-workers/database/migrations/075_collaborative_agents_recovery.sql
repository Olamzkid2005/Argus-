-- 075: collaborative agents forward repair and trust tables.
--
-- ADDITIVE AND IDEMPOTENT. The migration runner owns the transaction; do not
-- add explicit BEGIN/COMMIT here.
--
-- 1. Databases that applied the earlier 074 schema have TIMESTAMPTZ columns
--    (and a NOT NULL started_at) while the collaboration store writes portable
--    ISO-8601 TEXT, using '' for "not set" before adaptation to NULL. This
--    forward migration converts those columns to TEXT in place and makes the
--    optional lifecycle timestamps nullable. Fresh databases already created
--    by 074 as TEXT are left unchanged.
-- 2. Adds persisted worker leases for cross-process recovery and explicit
--    verification assignments consumed atomically with a verdict.

DO $$
DECLARE
    item RECORD;
    col_type TEXT;
BEGIN
    FOR item IN
        SELECT * FROM (VALUES
            ('collab_agents', 'created_at'),
            ('collab_agents', 'updated_at'),
            ('collab_agents', 'started_at'),
            ('collab_agents', 'completed_at'),
            ('collab_messages', 'created_at'),
            ('collab_messages', 'delivered_at'),
            ('collab_messages', 'read_at'),
            ('collab_discoveries', 'created_at'),
            ('collab_discoveries', 'updated_at'),
            ('collab_events', 'created_at')
        ) AS columns_to_repair(table_name, column_name)
    LOOP
        SELECT data_type
          INTO col_type
          FROM information_schema.columns
         WHERE table_schema = current_schema()
           AND table_name = item.table_name
           AND column_name = item.column_name;
        IF col_type IN ('timestamp with time zone', 'timestamp without time zone') THEN
            EXECUTE format(
                'ALTER TABLE %I ALTER COLUMN %I DROP DEFAULT',
                item.table_name,
                item.column_name
            );
            IF item.column_name IN ('started_at', 'completed_at', 'delivered_at', 'read_at') THEN
                EXECUTE format(
                    'ALTER TABLE %I ALTER COLUMN %I DROP NOT NULL',
                    item.table_name,
                    item.column_name
                );
            END IF;
            EXECUTE format(
                'ALTER TABLE %I ALTER COLUMN %I TYPE TEXT USING to_char(%I AT TIME ZONE ''UTC'', ''YYYY-MM-DD"T"HH24:MI:SS.US"+00:00"'')',
                item.table_name,
                item.column_name,
                item.column_name
            );
        END IF;
    END LOOP;
END $$;

CREATE TABLE IF NOT EXISTS collab_agent_leases (
    agent_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_collab_agent_leases_engagement
    ON collab_agent_leases(engagement_id, expires_at);

CREATE TABLE IF NOT EXISTS collab_verification_assignments (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    discovery_id TEXT NOT NULL,
    requester_agent_id TEXT NOT NULL,
    verifier_agent_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    request_message_id TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    consumed_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_collab_verification_assignments_pending
    ON collab_verification_assignments(engagement_id, discovery_id, verifier_agent_id, status);
