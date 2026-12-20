-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Calls that ran before started_at existed: when it cannot be known whether the tool was reached, the
-- call counts as started (its outcome is unknown, never "surely not run"). Only rows that reached or
-- may have reached the tool are touched: still executing, or failed with a code that can follow a start.
UPDATE tool_calls SET started_at = created_at
 WHERE started_at IS NULL
   AND (status = 'executing'
        OR (status = 'failed' AND error_code IN ('EXECUTION_INTERRUPTED', 'SANDBOX_TIMEOUT', 'EXECUTION_FAILED', 'TOOL_ERROR', 'OUTPUT_SHAPE_MISMATCH', 'AUDIT_UNAVAILABLE')));

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The backfill is not undone: started_at stays, and a later down of the column migration drops it.
SELECT 1;
