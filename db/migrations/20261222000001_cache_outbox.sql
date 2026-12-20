-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Change queue for the api's answer cache (docs/superpowers/specs/2026-12-19-redis-cache-and-queue-design.md, 4).
-- A statement that changes data a cached answer depends on writes one row (topic only, never content) and
-- wakes the api's worker, which bumps the topic's generation in the cache Redis. New, empty table and new
-- triggers: nothing to scan, nothing to backfill.
CREATE TABLE cache_outbox (
    id         BIGSERIAL PRIMARY KEY,
    topic      TEXT NOT NULL CHECK (topic IN ('org', 'documents', 'policy', 'tools', 'models', 'sessions')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE FUNCTION cache_outbox_bump() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO cache_outbox (topic) VALUES (TG_ARGV[0]);
    PERFORM pg_notify('warden_cache', '');
    RETURN NULL;
END
$$;

-- Statement-level: one row per statement, however many rows it touches.
CREATE TRIGGER cache_outbox_org_principals AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON principals
    FOR EACH STATEMENT EXECUTE FUNCTION cache_outbox_bump('org');
CREATE TRIGGER cache_outbox_org_group_members AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON group_members
    FOR EACH STATEMENT EXECUTE FUNCTION cache_outbox_bump('org');
CREATE TRIGGER cache_outbox_documents_documents AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON documents
    FOR EACH STATEMENT EXECUTE FUNCTION cache_outbox_bump('documents');
CREATE TRIGGER cache_outbox_documents_chunks AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON chunks
    FOR EACH STATEMENT EXECUTE FUNCTION cache_outbox_bump('documents');
CREATE TRIGGER cache_outbox_policy_policy_bundles AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON policy_bundles
    FOR EACH STATEMENT EXECUTE FUNCTION cache_outbox_bump('policy');
CREATE TRIGGER cache_outbox_policy_agents AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON agents
    FOR EACH STATEMENT EXECUTE FUNCTION cache_outbox_bump('policy');
CREATE TRIGGER cache_outbox_tools_tool_definitions AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON tool_definitions
    FOR EACH STATEMENT EXECUTE FUNCTION cache_outbox_bump('tools');
CREATE TRIGGER cache_outbox_tools_tool_servers AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON tool_servers
    FOR EACH STATEMENT EXECUTE FUNCTION cache_outbox_bump('tools');
CREATE TRIGGER cache_outbox_tools_tool_sinks AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON tool_sinks
    FOR EACH STATEMENT EXECUTE FUNCTION cache_outbox_bump('tools');
CREATE TRIGGER cache_outbox_models_served_models AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON served_models
    FOR EACH STATEMENT EXECUTE FUNCTION cache_outbox_bump('models');
CREATE TRIGGER cache_outbox_models_settings AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON settings
    FOR EACH STATEMENT EXECUTE FUNCTION cache_outbox_bump('models');
-- Sessions: only a statement that sets revoked_at. The column list keeps the hot last_seen_at update
-- (every request) from even queuing the trigger. A SET revoked_at that changes nothing over-invalidates, harmless.
CREATE TRIGGER cache_outbox_sessions_user_sessions AFTER UPDATE OF revoked_at ON user_sessions
    FOR EACH STATEMENT EXECUTE FUNCTION cache_outbox_bump('sessions');

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
DROP TRIGGER cache_outbox_org_principals ON principals;
DROP TRIGGER cache_outbox_org_group_members ON group_members;
DROP TRIGGER cache_outbox_documents_documents ON documents;
DROP TRIGGER cache_outbox_documents_chunks ON chunks;
DROP TRIGGER cache_outbox_policy_policy_bundles ON policy_bundles;
DROP TRIGGER cache_outbox_policy_agents ON agents;
DROP TRIGGER cache_outbox_tools_tool_definitions ON tool_definitions;
DROP TRIGGER cache_outbox_tools_tool_servers ON tool_servers;
DROP TRIGGER cache_outbox_tools_tool_sinks ON tool_sinks;
DROP TRIGGER cache_outbox_models_served_models ON served_models;
DROP TRIGGER cache_outbox_models_settings ON settings;
DROP TRIGGER cache_outbox_sessions_user_sessions ON user_sessions;
DROP FUNCTION cache_outbox_bump();
-- queued change rows are transient; the table is rebuilt empty by the up migration
DROP TABLE cache_outbox;
