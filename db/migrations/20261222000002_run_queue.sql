-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Run queue (docs/superpowers/specs/2026-12-19-redis-cache-and-queue-design.md, 6).
-- A new enum value cannot be used in the transaction that adds it, so nothing below names 'queued':
-- the partial index keys on queued_query, which is set only while a run waits (NULL from the claim on).
ALTER TYPE run_status ADD VALUE IF NOT EXISTS 'queued' BEFORE 'running';
ALTER TABLE runs ADD COLUMN queued_query BYTEA;         -- the question, AES-GCM sealed (aad = run id)
ALTER TABLE runs ADD COLUMN queued_at TIMESTAMPTZ;
CREATE INDEX runs_queued_idx ON runs (queued_at, id) WHERE queued_query IS NOT NULL;

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Runs still waiting can no longer be started by anyone: end them. (The enum value itself stays:
-- Postgres cannot drop one, and an unused value is harmless. A later up uses IF NOT EXISTS.)
UPDATE runs SET status = 'failed', error = 'RUN_INTERRUPTED', ended_at = now()
 WHERE queued_query IS NOT NULL AND ended_at IS NULL;
DROP INDEX IF EXISTS runs_queued_idx;
ALTER TABLE runs DROP COLUMN IF EXISTS queued_at;
ALTER TABLE runs DROP COLUMN IF EXISTS queued_query;
