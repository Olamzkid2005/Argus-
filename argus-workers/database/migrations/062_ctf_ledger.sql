-- Migration 062: durable CTF objective and per-flag ledger
--
-- Tracks each CTF challenge separately so a restart keeps progress and a
-- captured flag always has a recorded value or evidence reference.
-- Additive and idempotent. The migration runner owns the transaction.

CREATE TABLE IF NOT EXISTS ctf_objectives (
    engagement_id TEXT PRIMARY KEY,
    objective TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    declared_flags INTEGER NOT NULL DEFAULT 0,
    created_at TEXT,
    updated_at TEXT
);

CREATE TABLE IF NOT EXISTS ctf_flags (
    engagement_id TEXT NOT NULL,
    flag_id TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'not_started',
    value TEXT NOT NULL DEFAULT '',
    evidence_ref TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT,
    updated_at TEXT,
    captured_at TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (engagement_id, flag_id)
);

CREATE INDEX IF NOT EXISTS idx_ctf_flags_engagement
    ON ctf_flags(engagement_id);

COMMENT ON TABLE ctf_objectives IS
    'Per-engagement CTF objective state; declared_flags is the known challenge count.';
COMMENT ON TABLE ctf_flags IS
    'Per-challenge flag state: not_started, in_progress, captured or blocked.';
