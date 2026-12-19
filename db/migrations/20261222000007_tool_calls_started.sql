-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Set when the firewall marks a call executing, i.e. just before the tool may be reached. A failed
-- call with started_at set may or may not have changed something: its outcome is unknown. Nullable
-- without a default, so the add is instant and old rows read as never started.
ALTER TABLE tool_calls ADD COLUMN IF NOT EXISTS started_at TIMESTAMPTZ;

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE tool_calls DROP COLUMN IF EXISTS started_at;
