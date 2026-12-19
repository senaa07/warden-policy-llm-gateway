-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- A step of a run may be tried twice (a stop, a lost lease): its events must not show twice. Each
-- event records the step (run_steps.seq) that wrote it, and one step writes one event of a kind.
-- The index is partial on a column that is empty when it is built: it holds no rows to scan.
ALTER TABLE run_events ADD COLUMN step INT;
CREATE UNIQUE INDEX run_events_one_per_step ON run_events (run_id, step, kind) WHERE step IS NOT NULL;

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DROP INDEX IF EXISTS run_events_one_per_step;
ALTER TABLE run_events DROP COLUMN IF EXISTS step;
