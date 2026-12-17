-- migrate:up
-- Rules: docs/runbooks/migrations.md. Inside dbmate's transaction, so SET LOCAL. A file that must run
-- outside one (CREATE INDEX CONCURRENTLY, alone in its file) starts with `-- migrate:up transaction:false`
-- and uses plain SET instead.
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Admin-set switches. A new, empty table: its CHECK and foreign key are created with it (nothing to scan,
-- so no NOT VALID / VALIDATE split). chat_planner is the planner of web runs; anything but "claude" means local.
CREATE TABLE settings (
    key        TEXT PRIMARY KEY,
    value      JSONB NOT NULL,
    updated_by TEXT REFERENCES principals(id),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT settings_chat_planner_value CHECK (key <> 'chat_planner' OR value IN ('"local"'::jsonb, '"claude"'::jsonb))
);
-- Reference data the code relies on (fail closed: local).
INSERT INTO settings (key, value) VALUES ('chat_planner', '"local"');

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
-- the stored settings cannot come back; the table is rebuilt (with its default) by the up migration
DROP TABLE settings;
