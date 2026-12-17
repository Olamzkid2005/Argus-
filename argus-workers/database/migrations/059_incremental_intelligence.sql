-- Migration 059: Incremental Intelligence (cross-engagement intelligence lifecycle)
--
-- SPEC (055) owns within-engagement learning: verification, procedure
-- experience and diagnostic history. Incremental Intelligence is the separate
-- across-engagement lifecycle that consumes ONLY verified SPEC discoveries,
-- preserves provenance and version history, and makes historical knowledge
-- available to future authorized engagements as hypotheses.
--
-- Objects:
--   1. incremental_intelligence          — current head of a logical record
--   2. incremental_intelligence_versions — append-only version history (never updated/deleted)
--   3. incremental_intelligence_links    — relationships between records (variant_of, related_to, ...)
--   4. incremental_intelligence_usage    — retrieval/usage history per engagement
--
-- Security:
--   * every row is tenant-scoped by org_id; an empty tenant has no access;
--   * the source engagement of an intelligence record MUST exist and belong to
--     the row's tenant (trigger-enforced, matching SPEC 055);
--   * usage events must reference an intelligence record of the same tenant and
--     an engagement owned by that tenant;
--   * links must connect records of the same tenant;
--   * version history is append-only, and the head can only move forward one
--     version at a time and cannot change identity/tenant/key.
--
-- Additive and idempotent: no existing object is altered. Rollback (manual):
--   DROP TRIGGER IF EXISTS incremental_intelligence_* ON ...; DROP FUNCTION ...;
--   DROP TABLE IF EXISTS incremental_intelligence_usage;
--   DROP TABLE IF EXISTS incremental_intelligence_links;
--   DROP TABLE IF EXISTS incremental_intelligence_versions;
--   DROP TABLE IF EXISTS incremental_intelligence;
--
-- NOTE: no explicit BEGIN/COMMIT here. The migration runner wraps each file in
-- its own transaction.

CREATE TABLE IF NOT EXISTS incremental_intelligence (
    intelligence_id UUID PRIMARY KEY,
    org_id UUID NOT NULL,
    intelligence_key TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    kind TEXT NOT NULL DEFAULT 'verified_angle'
        CHECK (kind IN ('verified_angle', 'ineffective_approach')),
    state TEXT NOT NULL DEFAULT 'current'
        CHECK (state IN ('current', 'stale', 'superseded', 'invalidated', 'conflicted')),
    verification_status TEXT NOT NULL DEFAULT 'verified'
        CHECK (verification_status IN ('verified', 'diagnostic_unverified')),
    source_engagement_id TEXT NOT NULL,
    source_experience_id TEXT NOT NULL DEFAULT '',
    record JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT incremental_intelligence_org_key_unique
        UNIQUE (org_id, intelligence_key),
    CONSTRAINT incremental_intelligence_org_id_unique
        UNIQUE (org_id, intelligence_id)
);

COMMENT ON TABLE incremental_intelligence IS
    'Current head of one cross-engagement intelligence record; history is in incremental_intelligence_versions.';
COMMENT ON COLUMN incremental_intelligence.intelligence_key IS
    'Isolation-scoped deduplication key (tenant + project scope + kind + category + objective + redacted procedure digest).';
COMMENT ON COLUMN incremental_intelligence.verification_status IS
    'verified only for SPEC-verified provenance; diagnostic_unverified is never recommended as verified.';
COMMENT ON COLUMN incremental_intelligence.record IS
    'Sanitized intelligence record with provenance, applicability, confidence and conflict history.';

CREATE INDEX IF NOT EXISTS idx_incremental_intelligence_org_state
    ON incremental_intelligence(org_id, state);
CREATE INDEX IF NOT EXISTS idx_incremental_intelligence_org_kind
    ON incremental_intelligence(org_id, kind, state);
CREATE INDEX IF NOT EXISTS idx_incremental_intelligence_source
    ON incremental_intelligence(org_id, source_engagement_id);
CREATE INDEX IF NOT EXISTS idx_incremental_intelligence_org_created
    ON incremental_intelligence(org_id, created_at DESC, intelligence_id);

CREATE TABLE IF NOT EXISTS incremental_intelligence_versions (
    org_id UUID NOT NULL,
    intelligence_id UUID NOT NULL,
    version INTEGER NOT NULL,
    intelligence_key TEXT NOT NULL,
    kind TEXT NOT NULL,
    state TEXT NOT NULL,
    verification_status TEXT NOT NULL,
    source_engagement_id TEXT NOT NULL DEFAULT '',
    source_experience_id TEXT NOT NULL DEFAULT '',
    record JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (org_id, intelligence_id, version)
);

COMMENT ON TABLE incremental_intelligence_versions IS
    'Append-only history of every knowledge change for an intelligence record.';

CREATE INDEX IF NOT EXISTS idx_incremental_intelligence_versions_key
    ON incremental_intelligence_versions(org_id, intelligence_key, version);

CREATE TABLE IF NOT EXISTS incremental_intelligence_links (
    org_id UUID NOT NULL,
    from_intelligence_id UUID NOT NULL,
    to_intelligence_id UUID NOT NULL,
    relation TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (org_id, from_intelligence_id, to_intelligence_id, relation)
);

COMMENT ON TABLE incremental_intelligence_links IS
    'Relationships between intelligence records (variant_of, related_to); never execution authority.';

CREATE INDEX IF NOT EXISTS idx_incremental_intelligence_links_to
    ON incremental_intelligence_links(org_id, to_intelligence_id);

CREATE TABLE IF NOT EXISTS incremental_intelligence_usage (
    usage_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL,
    intelligence_id UUID NOT NULL,
    intelligence_version INTEGER NOT NULL DEFAULT 0,
    engagement_id TEXT NOT NULL DEFAULT '',
    purpose TEXT NOT NULL DEFAULT 'retrieval',
    decision TEXT NOT NULL DEFAULT 'retrieved',
    objective TEXT NOT NULL DEFAULT '',
    context_digest TEXT NOT NULL DEFAULT '',
    detail JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE incremental_intelligence_usage IS
    'Retrieval and usage history of historical intelligence per authorized engagement.';

CREATE INDEX IF NOT EXISTS idx_incremental_intelligence_usage_engagement
    ON incremental_intelligence_usage(org_id, engagement_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_incremental_intelligence_usage_record
    ON incremental_intelligence_usage(org_id, intelligence_id, created_at DESC);

-- Indexes for the SPEC source-engagement pagination used by accumulation -------

CREATE INDEX IF NOT EXISTS idx_spec_experiences_org_source
    ON spec_experiences(org_id, source_engagement_id);
CREATE INDEX IF NOT EXISTS idx_spec_experiences_org_evidence
    ON spec_experiences(org_id, evidence_engagement_id);
CREATE INDEX IF NOT EXISTS idx_spec_experiences_org_created
    ON spec_experiences(org_id, created_at DESC, experience_id);

-- Tenant and ownership consistency for the intelligence head ------------------

CREATE OR REPLACE FUNCTION incremental_intelligence_tenant_consistent()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.org_id IS NULL THEN
        RAISE EXCEPTION 'incremental intelligence % has no owning tenant', NEW.intelligence_id;
    END IF;
    IF COALESCE(NEW.source_engagement_id, '') = '' THEN
        RAISE EXCEPTION 'incremental intelligence % names no source engagement', NEW.intelligence_id;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM engagements
        WHERE id::text = NEW.source_engagement_id
          AND org_id = NEW.org_id
    ) THEN
        RAISE EXCEPTION
            'incremental intelligence % source engagement % is not owned by tenant %',
            NEW.intelligence_id, NEW.source_engagement_id, NEW.org_id;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF OLD.intelligence_id IS DISTINCT FROM NEW.intelligence_id
           OR OLD.org_id IS DISTINCT FROM NEW.org_id
           OR OLD.intelligence_key IS DISTINCT FROM NEW.intelligence_key THEN
            RAISE EXCEPTION
                'incremental intelligence % cannot change identity, tenant or key',
                NEW.intelligence_id;
        END IF;
        IF NEW.version <= OLD.version THEN
            RAISE EXCEPTION
                'incremental intelligence % head version must move forward',
                NEW.intelligence_id;
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS incremental_intelligence_tenant_guard ON incremental_intelligence;
CREATE TRIGGER incremental_intelligence_tenant_guard
    BEFORE INSERT OR UPDATE ON incremental_intelligence
    FOR EACH ROW EXECUTE FUNCTION incremental_intelligence_tenant_consistent();

CREATE OR REPLACE FUNCTION incremental_intelligence_raise_delete()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION
        'incremental intelligence records cannot be deleted; invalidate them instead';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS incremental_intelligence_no_delete ON incremental_intelligence;
CREATE TRIGGER incremental_intelligence_no_delete
    BEFORE DELETE ON incremental_intelligence
    FOR EACH ROW EXECUTE FUNCTION incremental_intelligence_raise_delete();

-- Version history is append-only -------------------------------------------

CREATE OR REPLACE FUNCTION incremental_intelligence_versions_immutable()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'incremental intelligence version history is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS incremental_intelligence_versions_no_change
    ON incremental_intelligence_versions;
CREATE TRIGGER incremental_intelligence_versions_no_change
    BEFORE UPDATE OR DELETE ON incremental_intelligence_versions
    FOR EACH ROW EXECUTE FUNCTION incremental_intelligence_versions_immutable();

CREATE OR REPLACE FUNCTION incremental_intelligence_version_matches_head()
RETURNS TRIGGER AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM incremental_intelligence
        WHERE org_id = NEW.org_id
          AND intelligence_id = NEW.intelligence_id
          AND version = NEW.version
    ) THEN
        RAISE EXCEPTION
            'intelligence version % for % requires the matching head of the same tenant',
            NEW.version, NEW.intelligence_id;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS incremental_intelligence_versions_guard
    ON incremental_intelligence_versions;
CREATE TRIGGER incremental_intelligence_versions_guard
    BEFORE INSERT ON incremental_intelligence_versions
    FOR EACH ROW EXECUTE FUNCTION incremental_intelligence_version_matches_head();

-- Links and usage must stay inside one tenant ------------------------------

CREATE OR REPLACE FUNCTION incremental_intelligence_link_consistent()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.org_id IS NULL
       OR NOT EXISTS (
           SELECT 1 FROM incremental_intelligence
           WHERE org_id = NEW.org_id AND intelligence_id = NEW.from_intelligence_id
       )
       OR NOT EXISTS (
           SELECT 1 FROM incremental_intelligence
           WHERE org_id = NEW.org_id AND intelligence_id = NEW.to_intelligence_id
       ) THEN
        RAISE EXCEPTION 'intelligence link requires two records of the same tenant';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS incremental_intelligence_link_guard
    ON incremental_intelligence_links;
CREATE TRIGGER incremental_intelligence_link_guard
    BEFORE INSERT ON incremental_intelligence_links
    FOR EACH ROW EXECUTE FUNCTION incremental_intelligence_link_consistent();

CREATE OR REPLACE FUNCTION incremental_intelligence_usage_consistent()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.org_id IS NULL THEN
        RAISE EXCEPTION 'intelligence usage has no owning tenant';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM incremental_intelligence
        WHERE org_id = NEW.org_id AND intelligence_id = NEW.intelligence_id
    ) THEN
        RAISE EXCEPTION 'intelligence usage requires a record of the same tenant';
    END IF;
    IF COALESCE(NEW.engagement_id, '') = ''
       OR NOT EXISTS (
           SELECT 1 FROM engagements
           WHERE id::text = NEW.engagement_id AND org_id = NEW.org_id
       ) THEN
        RAISE EXCEPTION 'intelligence usage requires an engagement owned by the row tenant';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS incremental_intelligence_usage_guard
    ON incremental_intelligence_usage;
CREATE TRIGGER incremental_intelligence_usage_guard
    BEFORE INSERT ON incremental_intelligence_usage
    FOR EACH ROW EXECUTE FUNCTION incremental_intelligence_usage_consistent();

-- Links and usage history are append-only audit records --------------------

CREATE OR REPLACE FUNCTION incremental_intelligence_links_immutable()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'intelligence links are append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS incremental_intelligence_links_immutable
    ON incremental_intelligence_links;
CREATE TRIGGER incremental_intelligence_links_immutable
    BEFORE UPDATE OR DELETE ON incremental_intelligence_links
    FOR EACH ROW EXECUTE FUNCTION incremental_intelligence_links_immutable();

CREATE OR REPLACE FUNCTION incremental_intelligence_usage_immutable()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'intelligence usage history is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS incremental_intelligence_usage_immutable
    ON incremental_intelligence_usage;
CREATE TRIGGER incremental_intelligence_usage_immutable
    BEFORE UPDATE OR DELETE ON incremental_intelligence_usage
    FOR EACH ROW EXECUTE FUNCTION incremental_intelligence_usage_immutable();
