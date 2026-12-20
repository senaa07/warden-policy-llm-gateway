-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- A run the user started after LLM_CONFIDENTIALITY_EXCEEDED, confirming that the local model may read
-- restricted data: names the stopped run. Set once at creation, read by the worker; never from the
-- browser or a message. Internal only. A nullable column without default: the add is instant.
ALTER TABLE runs ADD COLUMN restricted_from TEXT REFERENCES runs (id);

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE runs DROP COLUMN IF EXISTS restricted_from;
