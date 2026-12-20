-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- A step of a run may be tried twice (a stop, a lost lease): its events must not show twice. Each
-- event records the step (run_steps.seq) that wrote it, and one step writes one event of a kind.
-- Nullable without a default: instant. The unique index that enforces it is built without blocking
-- writes in the migration that follows the last one of this series (run_events_one_per_step).
ALTER TABLE run_events ADD COLUMN step INT;

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DROP INDEX IF EXISTS run_events_one_per_step;
ALTER TABLE run_events DROP COLUMN IF EXISTS step;
