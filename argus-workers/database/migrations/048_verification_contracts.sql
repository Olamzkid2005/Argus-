-- Migration 048: Evidence-driven verification results
--
-- P6 makes a verification an audit record, not a transient boolean. Every
-- reproduction attempt is persisted here with:
--
--   * the versioned contract that ran (contract id + version) and the verifier
--     identity that ran it (verifier id + version);
--   * the canonical proof status (suspected / reproduced / not_reproduced /
--     inconclusive / unsupported / blocked), never collapsed into a boolean;
--   * the engagement, target and asset identity the result applies to;
--   * request/response/control evidence references and captured artifact
--     metadata (paths + hashes), never secret values;
--   * the failure or blocking reason, so `inconclusive` and `blocked` remain
--     distinguishable after a restart;
--   * the scope and authorization context the verifier saw.
--
-- A row here is execution history, not authoritative knowledge: findings and
-- the graph remain the knowledge store. `payload_digest` makes a replay of the
-- same verification idempotent while a changed result with the same key is kept
-- as a distinct row (the unique key includes the digest).
--
-- Additive only. Every statement is idempotent, so re-running the runner is safe.
--
-- NOTE: no explicit BEGIN/COMMIT here. The migration runner wraps each file in
-- its own transaction; an embedded COMMIT would let a later failing statement
-- leave a half-applied migration behind.

CREATE TABLE IF NOT EXISTS verification_results (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    engagement_id TEXT NOT NULL,
    finding_id TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    asset_id TEXT NOT NULL DEFAULT '',
    contract_id TEXT NOT NULL DEFAULT '',
    contract_version TEXT NOT NULL DEFAULT '',
    verifier_id TEXT NOT NULL DEFAULT '',
    verifier_version TEXT NOT NULL DEFAULT '',
    proof_status TEXT NOT NULL
        CHECK (proof_status IN (
            'suspected',
            'reproduced',
            'not_reproduced',
            'inconclusive',
            'unsupported',
            'blocked'
        )),
    reproduced BOOLEAN,
    supported BOOLEAN NOT NULL DEFAULT TRUE,
    completed BOOLEAN NOT NULL DEFAULT TRUE,
    evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    control_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    artifacts JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
    error TEXT,
    blocked_reason TEXT,
    scope_context JSONB NOT NULL DEFAULT '{}'::jsonb,
    authorization_context JSONB NOT NULL DEFAULT '{}'::jsonb,
    payload_digest TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT verification_results_unique
        UNIQUE (engagement_id, finding_id, contract_id, contract_version, payload_digest)
);

COMMENT ON TABLE verification_results IS
    'Durable verification attempts with contract/verifier provenance (P6).';
COMMENT ON COLUMN verification_results.proof_status IS
    'Canonical proof vocabulary; blocked/inconclusive are never negatives.';
COMMENT ON COLUMN verification_results.blocked_reason IS
    'Why verification could not proceed (scope, authorization, credentials, policy).';
COMMENT ON COLUMN verification_results.payload_digest IS
    'Digest of the normalised result; same key + same digest replays, different digest is a new attempt.';

CREATE INDEX IF NOT EXISTS idx_verification_results_engagement
    ON verification_results(engagement_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_verification_results_finding
    ON verification_results(engagement_id, finding_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_verification_results_status
    ON verification_results(engagement_id, proof_status);

-- A verification may only be recorded as a proof claim when it names the
-- contract and verifier that produced it. Blocked and unsupported results are
-- allowed to omit them because there is no contract pass to attribute.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'verification_results_provenance_required'
          AND conrelid = 'verification_results'::regclass
    ) THEN
        ALTER TABLE verification_results
            ADD CONSTRAINT verification_results_provenance_required
            CHECK (
                proof_status <> 'reproduced'
                OR (contract_id <> '' AND contract_version <> ''
                    AND verifier_id <> '' AND verifier_version <> '')
            );
    END IF;
END $$;
