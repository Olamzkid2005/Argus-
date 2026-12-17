-- Migration 060: Incremental Intelligence keyset pagination indexes
--
-- Migration 059 has already been applied in existing PostgreSQL environments.
-- The keyset pagination queries added for Incremental Intelligence and SPEC
-- accumulation order by (created_at DESC, id ASC/DESC); these indexes support
-- that ordering. They live in a separate migration so databases that already
-- recorded 059 as applied receive them.
--
-- Additive and idempotent: no existing object is altered. Rollback (manual):
--   DROP INDEX IF EXISTS idx_incremental_intelligence_org_created;
--   DROP INDEX IF EXISTS idx_spec_experiences_org_created;
--
-- NOTE: no explicit BEGIN/COMMIT here. The migration runner wraps each file in
-- its own transaction.

CREATE INDEX IF NOT EXISTS idx_incremental_intelligence_org_created
    ON incremental_intelligence(org_id, created_at DESC, intelligence_id);

CREATE INDEX IF NOT EXISTS idx_spec_experiences_org_created
    ON spec_experiences(org_id, created_at DESC, experience_id);
