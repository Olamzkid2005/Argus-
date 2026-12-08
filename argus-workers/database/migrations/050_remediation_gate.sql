-- Migration 050: Failure-to-pass verification gate records
--
-- Phase 10 makes "fixed" an evidenced claim instead of a status label. The
-- chain a fix has to establish is:
--
--     failure (baseline) -> identified issue -> corrective action
--         -> re-execution -> new evidence -> status
--
-- Two append-only tables hold that chain:
--
--   * remediation_claims: one row per assertion that an issue was remediated,
--     carrying the reproduced baseline it has to overturn.
--   * remediation_observations: one row per re-execution attempt, with the
--     canonical proof status, the contract/verifier that ran, and the evidence
--     or control references it captured.
--
-- Both tables refuse UPDATE and DELETE. A caller therefore cannot turn a failed
-- attempt into a pass, rewrite an old observation, or delete the attempt that
-- did not support the claim: "a new evidence record per attempt, not a status
-- edit" is enforced by the schema rather than by convention.
--
-- `decision_*` on an observation is a derived, advisory note of what the gate
-- concluded from that attempt. It is never authoritative: the verdict is
-- recomputed from the observations every time.
--
-- Additive only. Every statement is idempotent, so re-running the runner is safe.
--
-- NOTE: no explicit BEGIN/COMMIT here. The migration runner wraps each file in
-- its own transaction; an embedded COMMIT would let a later failing statement
-- leave a half-applied migration behind.

CREATE TABLE IF NOT EXISTS remediation_claims (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    issue TEXT NOT NULL DEFAULT '',
    corrective_action TEXT NOT NULL DEFAULT '',
    claimed_at TIMESTAMPTZ NOT NULL,
    claimed_by TEXT NOT NULL DEFAULT '',
    baseline_attempt_id TEXT NOT NULL DEFAULT '',
    baseline_contract_id TEXT NOT NULL DEFAULT '',
    baseline_contract_version TEXT NOT NULL DEFAULT '',
    baseline_reproduced_at TIMESTAMPTZ,
    baseline_evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT remediation_claims_unique
        UNIQUE (engagement_id, finding_id, claimed_at)
);

CREATE TABLE IF NOT EXISTS remediation_observations (
    id TEXT PRIMARY KEY,
    claim_id TEXT NOT NULL REFERENCES remediation_claims(id),
    observed_at TIMESTAMPTZ NOT NULL,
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
    completed BOOLEAN NOT NULL DEFAULT TRUE,
    contract_id TEXT NOT NULL DEFAULT '',
    contract_version TEXT NOT NULL DEFAULT '',
    verifier_id TEXT NOT NULL DEFAULT '',
    verifier_version TEXT NOT NULL DEFAULT '',
    evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    control_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    artifacts JSONB NOT NULL DEFAULT '[]'::jsonb,
    error TEXT,
    blocked_reason TEXT NOT NULL DEFAULT '',
    decision_outcome TEXT NOT NULL DEFAULT '',
    decision_reason TEXT NOT NULL DEFAULT '',
    decision_obstacle TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE remediation_claims IS
    'One row per remediation assertion, with the reproduced baseline (Phase 10).';
COMMENT ON TABLE remediation_observations IS
    'Append-only re-execution attempts; the fix gate recomputes its verdict from these.';
COMMENT ON COLUMN remediation_observations.decision_outcome IS
    'Derived advisory note of the gate verdict; never authoritative.';

CREATE INDEX IF NOT EXISTS idx_remediation_claims_finding
    ON remediation_claims(engagement_id, finding_id, claimed_at DESC);

CREATE INDEX IF NOT EXISTS idx_remediation_observations_claim
    ON remediation_observations(claim_id, observed_at ASC);

-- Append-only enforcement. DELETE is refused as well, so the attempt that
-- failed to support a claim cannot be removed to make the claim pass.
CREATE OR REPLACE FUNCTION remediation_records_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION '% is append-only: % denied', TG_TABLE_NAME, TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS remediation_claims_append_only ON remediation_claims;
CREATE TRIGGER remediation_claims_append_only
    BEFORE UPDATE OR DELETE ON remediation_claims
    FOR EACH ROW EXECUTE FUNCTION remediation_records_append_only();

DROP TRIGGER IF EXISTS remediation_observations_append_only ON remediation_observations;
CREATE TRIGGER remediation_observations_append_only
    BEFORE UPDATE OR DELETE ON remediation_observations
    FOR EACH ROW EXECUTE FUNCTION remediation_records_append_only();
