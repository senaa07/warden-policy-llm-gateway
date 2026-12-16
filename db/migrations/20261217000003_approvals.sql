-- migrate:up
-- Approvals (M2 Task 7). The record binds to one exact call: the pending tool_calls row names the
-- tool and run, args_digest is sha256(JCS(arg refs)), the decision row names the bundle sha.
-- consumed_at makes the endorsement single use (plan proposal 4).
ALTER TABLE approvals
    ADD COLUMN args_digest BYTEA,
    ADD COLUMN consumed_at TIMESTAMPTZ,
    ADD COLUMN reasons TEXT[] NOT NULL DEFAULT '{}';
CREATE INDEX approvals_pending_idx ON approvals (expires_at) WHERE status = 'pending';

INSERT INTO principals (id, kind, name) VALUES ('group:approvers', 'group', 'Approvers')
ON CONFLICT DO NOTHING;

-- migrate:down
DROP INDEX IF EXISTS approvals_pending_idx;
ALTER TABLE approvals DROP COLUMN IF EXISTS reasons, DROP COLUMN IF EXISTS consumed_at, DROP COLUMN IF EXISTS args_digest;
DELETE FROM principals WHERE id = 'group:approvers'
  AND NOT EXISTS (SELECT 1 FROM approvals WHERE requested_from = 'group:approvers');
