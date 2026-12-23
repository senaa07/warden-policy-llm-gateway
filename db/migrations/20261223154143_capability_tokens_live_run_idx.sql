-- migrate:up transaction:false
-- Ending or halting a run reads and revokes its unrevoked tokens; without this index that scans
-- every token ever issued. Partial: the queries ask for revoked_at IS NULL. One statement per file
-- (see run_events_one_per_step_idx).
CREATE INDEX CONCURRENTLY IF NOT EXISTS capability_tokens_live_run_idx ON capability_tokens (run_id)
    WHERE revoked_at IS NULL;

-- migrate:down transaction:false
DROP INDEX CONCURRENTLY IF EXISTS capability_tokens_live_run_idx;
