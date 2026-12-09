-- Migration 054: durable finding-emission claims (Phase 11 / P-C G2).
--
-- The scan path used a process-local set to decide whether a finding had
-- already been emitted, so a restarted worker emitted the same scoped finding
-- again. This table is the durable claim behind that decision. It lives beside
-- the observation index (not in a second store) and is keyed by:
--
--   * engagement_id — the authorization/policy boundary;
--   * target        — the normalized asset origin, so one finding on target A
--                     never suppresses the same evidence on target B;
--   * fingerprint   — the existing canonical
--                     type|endpoint|method|parameter|payload identity.

CREATE TABLE IF NOT EXISTS agent_finding_emission_claims (
    engagement_id TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    fingerprint TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'emitted')),
    claim_token TEXT NOT NULL,
    source_tool TEXT NOT NULL DEFAULT '',
    first_claimed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    claimed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    emitted_at TIMESTAMPTZ,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (engagement_id, target, fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_agent_finding_emission_pending
    ON agent_finding_emission_claims(engagement_id, status, claimed_at);

COMMENT ON TABLE agent_finding_emission_claims IS
    'Durable two-phase claim for finding emission; pending claims expire by lease and are recoverable.';
COMMENT ON COLUMN agent_finding_emission_claims.status IS
    'pending = claimed but not yet emitted (recoverable after the lease); emitted = delivered once.';
COMMENT ON COLUMN agent_finding_emission_claims.first_claimed_at IS
    'First claim time, preserved when a stale pending claim is recovered.';

-- Rollback:
-- DROP TABLE IF EXISTS agent_finding_emission_claims;
