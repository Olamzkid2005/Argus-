-- Migration 070: WP4 independent reproducible proof receipts
-- Additive and idempotent. The migration runner owns the transaction.

CREATE TABLE IF NOT EXISTS verification_receipts (
    receipt_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    finding_id TEXT NOT NULL DEFAULT '',
    objective_id TEXT NOT NULL DEFAULT '',
    verification_result_id TEXT NOT NULL DEFAULT '',
    contract_id TEXT NOT NULL DEFAULT '',
    contract_version TEXT NOT NULL DEFAULT '',
    verifier_id TEXT NOT NULL DEFAULT '',
    verifier_version TEXT NOT NULL DEFAULT '',
    producer_work_item_id TEXT NOT NULL DEFAULT '',
    verifier_work_item_id TEXT NOT NULL DEFAULT '',
    producer_agent_id TEXT NOT NULL DEFAULT '',
    verifier_agent_id TEXT NOT NULL DEFAULT '',
    proof_status TEXT NOT NULL DEFAULT 'unverified',
    target TEXT NOT NULL DEFAULT '',
    auth_context JSONB NOT NULL DEFAULT '{}'::jsonb,
    observed_result TEXT NOT NULL DEFAULT '',
    control_result TEXT NOT NULL DEFAULT '',
    evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    artifact_hashes JSONB NOT NULL DEFAULT '{}'::jsonb,
    replay_steps JSONB NOT NULL DEFAULT '[]'::jsonb,
    expires_at TEXT NOT NULL DEFAULT '',
    contract_version_policy TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_verification_receipts_engagement
    ON verification_receipts(engagement_id, created_at);
CREATE INDEX IF NOT EXISTS idx_verification_receipts_finding
    ON verification_receipts(engagement_id, finding_id, created_at);
CREATE INDEX IF NOT EXISTS idx_verification_receipts_result
    ON verification_receipts(engagement_id, verification_result_id, created_at);

COMMENT ON TABLE verification_receipts IS
    'WP4: durable verification receipts for independent, reproducible proof.';
