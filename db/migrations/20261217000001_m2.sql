-- migrate:up
-- Tool servers run unsandboxed in M2; the profile exists so tool_servers can reference it (M4 tightens it).
INSERT INTO sandbox_profiles (id, network_mode, timeout_ms)
VALUES ('tool-default', 'egress_proxy', 30000)
ON CONFLICT DO NOTHING;

-- Admin identity (plan proposal 3): X-Warden-Principal must carry attributes.roles containing
-- admin (registry, policy, kill switch) or approver (approvals).
UPDATE principals SET attributes = attributes || '{"roles": ["admin", "approver"]}'::jsonb WHERE id = 'sec';
-- design 7.8: priya is an employee (no privileged role, so she cannot approve her own calls); alice approves.
UPDATE principals SET attributes = attributes || '{"roles": ["approver"]}'::jsonb WHERE id = 'alice';

CREATE INDEX IF NOT EXISTS tool_definition_observations_tool_idx
    ON tool_definition_observations (server_id, tool_name, observed_at);

-- migrate:down
DROP INDEX IF EXISTS tool_definition_observations_tool_idx;
UPDATE principals SET attributes = attributes - 'roles' WHERE id IN ('sec', 'alice');
DELETE FROM sandbox_profiles WHERE id = 'tool-default'
  AND NOT EXISTS (SELECT 1 FROM tool_servers WHERE sandbox_profile_id = 'tool-default');
