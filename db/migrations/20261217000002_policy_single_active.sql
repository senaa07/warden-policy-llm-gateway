-- migrate:up
-- One active bundle per name (spec 13.4): activation retires the previous one in the same
-- transaction, and this index makes a concurrent double activation fail instead of leaving two.
CREATE UNIQUE INDEX policy_bundles_one_active ON policy_bundles (name) WHERE status = 'active';

-- migrate:down
DROP INDEX IF EXISTS policy_bundles_one_active;
