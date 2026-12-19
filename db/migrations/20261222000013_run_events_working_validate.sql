-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE run_events VALIDATE CONSTRAINT run_events_kind_check;

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Nothing to undo: validating a constraint changes no data (the previous down replaces it).
SELECT 1;
