-- migrate:up
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- `working`: what a running run is doing now, for the run page ("Planning", "Checking and calling
-- mail.send", "Reading the result"). decision holds plan|call|extract, tool the catalog tool name; no
-- arguments, no content. The new check is added NOT VALID (rule 6) and validated by the next migration.
ALTER TABLE run_events DROP CONSTRAINT run_events_kind_check;
ALTER TABLE run_events ADD CONSTRAINT run_events_kind_check CHECK (kind IN ('plan', 'step_decided',
    'step_result', 'approval_requested', 'approval_decided', 'answer', 'run_ended', 'working')) NOT VALID;

-- migrate:down
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- run_events is append-only: `working` rows cannot be deleted. They stay, and the old check goes back
-- NOT VALID (it is not checked against the rows that exist, only against new ones).
ALTER TABLE run_events DROP CONSTRAINT run_events_kind_check;
ALTER TABLE run_events ADD CONSTRAINT run_events_kind_check CHECK (kind IN ('plan', 'step_decided',
    'step_result', 'approval_requested', 'approval_decided', 'answer', 'run_ended')) NOT VALID;
