-- Migration 057: checkpoint integrity metadata (P1.3).
--
-- Existing rows were written before integrity checks existed: schema_version 1
-- with an empty checksum remains readable as legacy data. New writes record
-- schema_version 2 and a SHA-256 checksum of the canonical payload so a
-- corrupted or incomplete row is never restored as valid.
--
-- NOTE: no explicit BEGIN/COMMIT; the migration runner owns the transaction.

ALTER TABLE checkpoints
    ADD COLUMN IF NOT EXISTS schema_version INTEGER NOT NULL DEFAULT 1;

ALTER TABLE checkpoints
    ADD COLUMN IF NOT EXISTS checksum TEXT NOT NULL DEFAULT '';

COMMENT ON COLUMN checkpoints.schema_version IS
    'Checkpoint payload schema version; 1 = legacy (no checksum), 2 = checksummed.';
COMMENT ON COLUMN checkpoints.checksum IS
    'SHA-256 of canonical JSON payload; required for schema_version >= 2.';
