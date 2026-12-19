-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Saved answers (docs/superpowers/specs/2026-12-19-redis-cache-and-queue-design.md, 5): a run served
-- from a saved answer names the run it was copied from. Internal only: never returned by any api route.
ALTER TABLE runs ADD COLUMN cached_from TEXT REFERENCES runs (id);

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE runs DROP COLUMN IF EXISTS cached_from;
