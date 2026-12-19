-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
-- Where a run came from: the service-token api (:8000) or a logged-in browser user (:8001).
ALTER TABLE runs ADD COLUMN source TEXT NOT NULL DEFAULT 'service' CHECK (source IN ('service', 'web'));

-- The visible trace of a web run: one row per step, written by the api only. References and
-- labels, the firewall's safe message, never value content and never tool arguments.
-- Append-only like policy_decisions (a superuser can still disable the trigger).
CREATE TABLE run_events (
    run_id  TEXT NOT NULL REFERENCES runs(id),
    seq     INT NOT NULL,
    at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    kind    TEXT NOT NULL CHECK (kind IN ('plan', 'step_decided', 'step_result',
                'approval_requested', 'approval_decided', 'answer', 'run_ended')),
    tool    TEXT,
    decision TEXT,
    code    TEXT,
    message TEXT,
    approval_id TEXT,  -- approval_requested / approval_decided: the firewall's approval id (no content)
    refs    JSONB NOT NULL DEFAULT '[]',
    PRIMARY KEY (run_id, seq)
);

CREATE TRIGGER run_events_no_truncate
    BEFORE TRUNCATE ON run_events
    FOR EACH STATEMENT EXECUTE FUNCTION forbid_mutation();

CREATE TRIGGER run_events_append_only
    BEFORE UPDATE OR DELETE ON run_events
    FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
DROP TABLE run_events;
ALTER TABLE runs DROP COLUMN source;
