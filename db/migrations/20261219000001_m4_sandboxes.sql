-- migrate:up
ALTER TABLE tool_servers ADD COLUMN egress_allowlist JSONB NOT NULL DEFAULT '[]';

-- Profiles (spec 16.1). tool-default stays for baseline/legacy rows.
INSERT INTO sandbox_profiles (id, runtime, cpu_millicores, memory_mb, pids_limit, timeout_ms, network_mode, readonly_rootfs, per_call) VALUES
    ('tool-readonly', 'runsc', 500,  256, 64,  10000, 'none',         TRUE, FALSE),
    ('tool-egress',   'runsc', 500,  512, 128, 30000, 'egress_proxy', TRUE, FALSE),
    ('code-exec',     'runsc', 1000, 1024, 64, 60000, 'none',         TRUE, TRUE)
ON CONFLICT DO NOTHING;

-- A tool-server sandbox serves many calls, so a sandbox row is no longer tied to one tool call.
ALTER TABLE sandbox_executions
    ALTER COLUMN tool_call_id DROP NOT NULL,
    ADD COLUMN run_id            TEXT,
    ADD COLUMN server            TEXT,
    ADD COLUMN network           TEXT,
    ADD COLUMN proxy_secret_hash BYTEA,
    ADD COLUMN last_used_at      TIMESTAMPTZ;

-- Sandbox manager role: narrow by design. Placeholder password; `make sandboxmgr-db-password` sets the real one.
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'warden_sandboxmgr') THEN
        CREATE ROLE warden_sandboxmgr LOGIN PASSWORD 'placeholder-reset-by-make';
    END IF;
END $$;
GRANT SELECT ON tool_servers, sandbox_profiles TO warden_sandboxmgr;
GRANT SELECT, INSERT, UPDATE ON sandbox_executions TO warden_sandboxmgr;

-- migrate:down
REVOKE ALL ON tool_servers, sandbox_profiles, sandbox_executions FROM warden_sandboxmgr;
DROP ROLE IF EXISTS warden_sandboxmgr;
ALTER TABLE sandbox_executions
    DROP COLUMN last_used_at, DROP COLUMN proxy_secret_hash, DROP COLUMN network,
    DROP COLUMN server, DROP COLUMN run_id;
-- The proxy records its attempts against these rows (egress_events.sandbox_execution_id), so they go first.
DELETE FROM egress_events WHERE sandbox_execution_id IN (SELECT id FROM sandbox_executions WHERE tool_call_id IS NULL);
DELETE FROM sandbox_executions WHERE tool_call_id IS NULL;
ALTER TABLE sandbox_executions ALTER COLUMN tool_call_id SET NOT NULL;
UPDATE tool_servers SET sandbox_profile_id = 'tool-default'
    WHERE sandbox_profile_id IN ('tool-readonly', 'tool-egress', 'code-exec');
DELETE FROM sandbox_profiles WHERE id IN ('tool-readonly', 'tool-egress', 'code-exec');
ALTER TABLE tool_servers DROP COLUMN egress_allowlist;
