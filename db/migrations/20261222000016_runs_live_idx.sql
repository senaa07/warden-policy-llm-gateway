-- migrate:up transaction:false
-- Admission counts and orders live runs (queued, running) under a global lock; without this index each
-- post scans the whole runs table. Partial: only the few open runs are in it. One statement per file
-- (see run_events_one_per_step_idx).
CREATE INDEX CONCURRENTLY IF NOT EXISTS runs_live_idx ON runs (status, user_id)
    WHERE ended_at IS NULL AND status IN ('queued', 'running');

-- migrate:down transaction:false
DROP INDEX CONCURRENTLY IF EXISTS runs_live_idx;
