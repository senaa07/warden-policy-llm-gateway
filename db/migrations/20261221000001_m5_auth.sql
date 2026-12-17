-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
-- M5 secured browser API (design 5): password credentials, server-side sessions, auth events.
CREATE TABLE user_credentials (
    principal_id        TEXT PRIMARY KEY REFERENCES principals(id),
    password_hash       TEXT NOT NULL,
    password_changed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    failed_count        INT NOT NULL DEFAULT 0,
    locked_until        TIMESTAMPTZ
);

-- user_sessions.id now holds the hex sha256 of the session id; the raw id lives only in the cookie.
ALTER TABLE user_sessions
    ADD COLUMN last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    ADD COLUMN revoked_at   TIMESTAMPTZ,
    ADD COLUMN csrf_hash    BYTEA;

-- Every auth and user-admin event; no passwords, no session ids or hashes. Append-only like
-- policy_decisions (a superuser can still disable the trigger).
CREATE TABLE auth_events (
    id           BIGSERIAL PRIMARY KEY,
    at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    kind         TEXT NOT NULL,
    principal_id TEXT,
    actor_id     TEXT,
    ip           TEXT,
    detail       JSONB NOT NULL DEFAULT '{}'
);

CREATE TRIGGER auth_events_no_truncate
    BEFORE TRUNCATE ON auth_events
    FOR EACH STATEMENT EXECUTE FUNCTION forbid_mutation();

CREATE TRIGGER auth_events_append_only
    BEFORE UPDATE OR DELETE ON auth_events
    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
DROP TABLE auth_events;
ALTER TABLE user_sessions
    DROP COLUMN csrf_hash,
    DROP COLUMN revoked_at,
    DROP COLUMN last_seen_at;
DROP TABLE user_credentials;
