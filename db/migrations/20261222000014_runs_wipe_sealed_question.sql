-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The sealed question is wiped by every statement that ends a run. Rows that ended before that
-- (a run served from a saved answer, a restart sweep) still hold one: clear them.
UPDATE runs SET queued_query = NULL WHERE ended_at IS NOT NULL AND queued_query IS NOT NULL;

-- migrate:down
-- nothing to restore: a wiped question is gone for good
SELECT 1;
